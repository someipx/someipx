//! Single-reactor network gateway with direct reads and independent bounded writers.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use crate::context::WorkerContext;
use crate::endpoint_pool::EndpointPool;
use crate::stream_send::RcTcpWrite;
use someipx_config::{ConfigStore, EffectiveProvidedService, Transport};
use someipx_ipc::{Command, Reply, Request, ServerMessage, ServiceKey};
use someipx_runtime::limits::*;
use someipx_runtime::runtime_channel;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{
    Message, Reassembler, TcpDecoder, TpConfig, decode_datagram_owned, segment_parts,
};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, watch},
    task::{JoinHandle, JoinSet},
};
pub type Configs = Rc<RefCell<ConfigStore>>;
type Table = Rc<RefCell<Rc<Vec<EffectiveProvidedService>>>>;
fn key(s: &EffectiveProvidedService) -> ServiceKey {
    ServiceKey {
        domain: s.domain.clone(),
        service_id: s.service_id,
        instance_id: s.instance_id,
        major: s.major,
    }
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
struct Reservation {
    bytes: Rc<Cell<usize>>,
    size: usize,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        let cur = self.bytes.get();
        debug_assert!(cur >= self.size, "writer byte reservation underflow");
        if let Some(next) = cur.checked_sub(self.size) {
            self.bytes.set(next);
        }
    }
}
/// Synchronous liveness flag paired with an async cancellation signal.
///
/// Clearing the flag immediately invalidates synchronous `valid()` checks and
/// wakes any parked async writer awaiting `WriteScope::invalidated()`.
#[derive(Clone)]
pub(crate) struct LivenessFlag {
    alive: Rc<Cell<bool>>,
    notify: Rc<tokio::sync::Notify>,
}

impl LivenessFlag {
    fn new() -> Self {
        Self {
            alive: Rc::new(Cell::new(true)),
            notify: Rc::new(tokio::sync::Notify::new()),
        }
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.get()
    }

    pub(crate) fn revoke(&self) {
        if self.alive.replace(false) {
            self.notify.notify_waiters();
        }
    }

    fn ptr_eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.alive, &other.alive)
    }

    pub(crate) fn notifier(&self) -> Rc<tokio::sync::Notify> {
        Rc::clone(&self.notify)
    }
}

/// Failures belong to the precise SD registration periods participating in this
/// target's transmission. A queued old job never looks up a replacement period.
#[derive(Clone)]
pub struct NotificationFailure {
    pub valid: Rc<dyn Fn() -> bool>,
    pub fail: Rc<dyn Fn()>,
    pub signals: Vec<Rc<tokio::sync::Notify>>,
}
pub struct NotificationTarget {
    pub address: SocketAddr,
    pub failures: Vec<NotificationFailure>,
}
fn peer_unreachable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionRefused
    )
}
enum WriteScope {
    Traced(someipx_runtime::request_trace::RequestTrace, u64),
    Protocol,
    Publication(
        someipx_runtime::PublicationValidity,
        Vec<NotificationFailure>,
    ),
}
impl WriteScope {
    fn writing(&self) {
        if let Self::Traced(t, id) = self {
            t.writing(*id);
        }
    }
    fn sent(&self) {
        if let Self::Traced(t, id) = self {
            t.sent(*id);
        }
    }
    fn valid(&self) -> bool {
        match self {
            Self::Protocol | Self::Traced(..) => true,
            Self::Publication(validity, participants) => {
                validity.is_valid()
                    && (participants.is_empty()
                        || participants.iter().any(|participant| (participant.valid)()))
            }
        }
    }
    fn datagram_failed(&self, error: &io::Error) {
        if peer_unreachable(error)
            && let Self::Publication(_, failures) = self
        {
            for failure in failures {
                (failure.fail)();
            }
        }
    }
    async fn invalidated(&self) {
        match self {
            Self::Protocol | Self::Traced(..) => std::future::pending().await,
            Self::Publication(validity, participants) => {
                let mut pub_invalidated = std::pin::pin!(validity.invalidated());
                let mut waiters: Vec<(
                    &tokio::sync::Notify,
                    std::pin::Pin<Box<tokio::sync::futures::Notified<'_>>>,
                )> = participants
                    .iter()
                    .flat_map(|participant| participant.signals.iter())
                    .map(|signal| {
                        let notify = signal.as_ref();
                        (notify, Box::pin(notify.notified()))
                    })
                    .collect();
                std::future::poll_fn(|cx| {
                    if !self.valid() {
                        return std::task::Poll::Ready(());
                    }
                    if pub_invalidated.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(());
                    }
                    for (notify, waiter) in &mut waiters {
                        if waiter.as_mut().poll(cx).is_ready() {
                            if !self.valid() {
                                return std::task::Poll::Ready(());
                            }
                            *waiter = Box::pin(notify.notified());
                            let _ = waiter.as_mut().poll(cx);
                        }
                    }
                    std::task::Poll::Pending
                })
                .await;
            }
        }
    }
}
// PRS_SOMEIP_00925/00933/00521: each actual notification transmission
// consumes one nonzero ID, including a message whose later TP segment fails.
struct NotificationSession {
    next: Rc<Cell<u16>>,
    committed: Cell<bool>,
}
impl NotificationSession {
    fn commit(&self) {
        if !self.committed.replace(true) {
            let value = self.next.get();
            self.next.set(if value == u16::MAX { 1 } else { value + 1 });
        }
    }
}
#[derive(Clone)]
struct Binding {
    endpoints: Option<Arc<EndpointPool>>,
    check: Rc<dyn Fn() -> bool>,
}
impl Binding {
    fn new(endpoints: Arc<EndpointPool>, check: impl Fn() -> bool + 'static) -> Self {
        Self {
            endpoints: Some(endpoints),
            check: Rc::new(check),
        }
    }
    #[cfg(test)]
    fn from_fn(check: impl Fn() -> bool + 'static) -> Self {
        Self {
            endpoints: None,
            check: Rc::new(check),
        }
    }
    fn is_valid(&self) -> bool {
        (self.check)()
    }
    async fn wait_invalidated(&self) {
        if let Some(endpoints) = &self.endpoints {
            endpoints.wait_invalidated(|| (self.check)()).await;
        } else {
            if !(self.check)() {
                return;
            }
            std::future::pending::<()>().await;
        }
    }
}
enum WriteBody {
    Packets(Vec<bytes::Bytes>),
    Segments(Rc<[someipx_wire::Segment]>),
}
pub(crate) struct WriteJob {
    binding: Binding,
    scope: WriteScope,
    notification: Option<NotificationSession>,
    packets: Vec<bytes::Bytes>,
    segments: Option<Rc<[someipx_wire::Segment]>>,
    stream_header: Option<[u8; 16]>,
    target: SocketAddr,
    tp_separation: Duration,
    _reservation: Reservation,
    flushed: Option<tokio::sync::oneshot::Sender<()>>,
}
impl WriteJob {
    /// Logical SOME/IP stream identity `(target, service_id, method_id)` used to
    /// enforce FIFO serialization on paced TP streams (`PRS_SOMEIP_00742` /
    /// `PRS_SOMEIP_00750`): concurrent messages for the same logical stream wait
    /// behind an active paced TP burst instead of interleaving segments or
    /// overtaking out of order, while distinct streams proceed without blocking.
    fn stream_key(&self) -> Option<(SocketAddr, u16, u16)> {
        let header = if let Some(segments) = &self.segments {
            segments.first().map(|s| s.header())?
        } else {
            self.packets.first().map(|p| p.as_ref())?
        };
        if header.len() < 4 {
            return None;
        }
        let service_id = u16::from_be_bytes([header[0], header[1]]);
        let method_id = u16::from_be_bytes([header[2], header[3]]);
        Some((self.target, service_id, method_id))
    }
    #[cfg(test)]
    fn packet_count(&self) -> usize {
        self.segments
            .as_ref()
            .map_or(self.packets.len(), |segments| segments.len())
    }
    #[cfg(test)]
    fn packet_bytes(&self, index: usize) -> Vec<u8> {
        if let Some(segments) = &self.segments {
            segments[index].encode()
        } else {
            self.packets[index].to_vec()
        }
    }
    #[cfg(test)]
    pub(crate) fn scope_valid_for_test(&self) -> bool {
        self.scope.valid()
    }
}
struct AssociationGuard(LivenessFlag);
impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.0.revoke();
    }
}
// A configuration refresh may omit a service temporarily. Only a takeover
// prohibits restoration. Never discard individual tombstones while a writer
// can still register: retire that connection if exact tracking no longer fits.
pub(crate) const MAX_WRITER_SUPERSEDED_KEYS: usize = 4096;
pub(crate) const MAX_SUPERSEDED_DOMAIN_BYTES: usize = 128 * 1024;
type SupersededKey = (ServiceKey, SocketAddr, Transport);

pub(crate) struct SupersessionState {
    active: LivenessFlag,
    keys: HashSet<SupersededKey>,
    domain_bytes: usize,
}

impl SupersessionState {
    fn mark_superseded(&mut self, key: &SupersededKey) {
        if !self.active.is_alive() || self.keys.contains(key) {
            return;
        }
        let bytes = key.0.domain.len();
        if self.keys.len() >= MAX_WRITER_SUPERSEDED_KEYS
            || bytes > MAX_SUPERSEDED_DOMAIN_BYTES - self.domain_bytes
        {
            self.active.revoke();
            log::warn!(target: "network.connection",
                "event=writer_history_exhausted peer={} keys={} domain_bytes={}",
                key.1, self.keys.len(), self.domain_bytes);
            return;
        }
        self.keys.insert(key.clone());
        self.domain_bytes += bytes;
    }
}

#[derive(Clone)]
pub(crate) struct Writer {
    binding: Binding,
    tx: mpsc::Sender<WriteJob>,
    bytes: Rc<Cell<usize>>,
    active: LivenessFlag,
    superseded: Rc<RefCell<SupersessionState>>,
    notification_session: Rc<Cell<u16>>,
    last_error: Rc<Cell<Option<io::ErrorKind>>>,
}
impl Writer {
    fn channel(binding: Binding) -> (Self, mpsc::Receiver<WriteJob>) {
        let (tx, rx) = mpsc::channel(NETWORK_WRITER_ITEMS);
        let active = LivenessFlag::new();
        (
            Self {
                binding,
                tx,
                bytes: Rc::new(Cell::new(0)),
                superseded: Rc::new(RefCell::new(SupersessionState {
                    active: active.clone(),
                    keys: HashSet::new(),
                    domain_bytes: 0,
                })),
                active,
                notification_session: Rc::new(Cell::new(1)),
                last_error: Rc::new(Cell::new(None)),
            },
            rx,
        )
    }
    #[cfg(test)]
    pub(crate) fn channel_for_test() -> (Self, tokio::sync::mpsc::Receiver<WriteJob>) {
        Self::channel(Binding::from_fn(|| true))
    }

    #[cfg(test)]
    pub(crate) fn mark_inactive_for_test(&self) {
        self.active.revoke();
    }

    #[cfg(test)]
    pub(crate) fn notification_session_for_test(&self) -> u16 {
        self.notification_session.get()
    }

    #[cfg(test)]
    pub(crate) fn queued_bytes_for_test(&self) -> usize {
        self.bytes.get()
    }

    #[cfg(test)]
    pub(crate) fn superseded_len_for_test(&self) -> usize {
        self.superseded.borrow().keys.len()
    }

    #[cfg(test)]
    pub(crate) fn superseded_storage_for_test(&self) -> (usize, usize) {
        let state = self.superseded.borrow();
        (state.keys.capacity(), state.domain_bytes)
    }

    #[cfg(test)]
    pub(crate) fn superseded_weak_for_test(&self) -> std::rc::Weak<RefCell<SupersessionState>> {
        Rc::downgrade(&self.superseded)
    }

    fn downgrade_superseded(&self) -> std::rc::Weak<RefCell<SupersessionState>> {
        Rc::downgrade(&self.superseded)
    }

    pub(crate) fn ready(&self) -> bool {
        self.binding.is_valid() && self.active.is_alive() && !self.tx.is_closed()
    }
    fn send(&self, packets: Vec<Vec<u8>>, target: SocketAddr, scope: WriteScope) -> io::Result<()> {
        let size = packets
            .iter()
            .try_fold(0usize, |acc, p| acc.checked_add(p.len()))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::WouldBlock, "network writer byte quota")
            })?;
        self.enqueue(
            size,
            || WriteBody::Packets(packets.into_iter().map(Into::into).collect()),
            false,
            None,
            target,
            Duration::ZERO,
            scope,
        )
    }
    fn send_message(
        &self,
        message: &Message,
        target: SocketAddr,
        scope: WriteScope,
        fixed_session: bool,
    ) -> io::Result<()> {
        let header = message
            .encode_header()
            .map_err(|e| invalid(&e.to_string()))?;
        let size = message.payload.len().checked_add(16).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "network writer byte quota")
        })?;
        self.enqueue(
            size,
            || WriteBody::Packets(vec![message.payload.clone()]),
            message.message_type == message_type::NOTIFICATION && !fixed_session,
            Some(header),
            target,
            Duration::ZERO,
            scope,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn enqueue(
        &self,
        size: usize,
        body: impl FnOnce() -> WriteBody,
        notification: bool,
        stream_header: Option<[u8; 16]>,
        target: SocketAddr,
        tp_separation: Duration,
        scope: WriteScope,
    ) -> io::Result<()> {
        if !self.ready() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "network association unavailable",
            ));
        }
        if size > NETWORK_QUEUE_BYTES - self.bytes.get() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "network writer byte quota",
            ));
        }
        // Acquire both bounds before the closure can allocate encoded bodies.
        let permit = self.tx.try_reserve().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "network writer queue full or closed",
            )
        })?;
        self.bytes.set(self.bytes.get() + size);
        let reservation = Reservation {
            bytes: self.bytes.clone(),
            size,
        };
        let (packets, segments) = match body() {
            WriteBody::Packets(packets) => (packets, None),
            WriteBody::Segments(segments) => (Vec::new(), Some(segments)),
        };
        permit.send(WriteJob {
            binding: self.binding.clone(),
            scope,
            notification: notification.then(|| NotificationSession {
                next: self.notification_session.clone(),
                committed: Cell::new(false),
            }),
            packets,
            segments,
            stream_header,
            target,
            tp_separation,
            flushed: None,
            _reservation: reservation,
        });
        Ok(())
    }
    async fn flush(&self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let _ = tokio::time::timeout(NETWORK_WRITE_TIMEOUT, async {
            self.tx
                .send(WriteJob {
                    binding: self.binding.clone(),
                    scope: WriteScope::Protocol,
                    notification: None,
                    packets: Vec::new(),
                    segments: None,
                    stream_header: None,
                    target: "127.0.0.1:0".parse().unwrap(),
                    tp_separation: Duration::ZERO,
                    _reservation: Reservation {
                        bytes: self.bytes.clone(),
                        size: 0,
                    },
                    flushed: Some(tx),
                })
                .await
                .map_err(|_| ())?;
            rx.await.map_err(|_| ())
        })
        .await;
    }
}
struct CountedWrite<'a, W> {
    inner: &'a mut W,
    accepted: usize,
    attempted: bool,
    scope: &'a WriteScope,
    binding: &'a Binding,
    notification: Option<&'a NotificationSession>,
}
impl<W: AsyncWrite + Unpin> AsyncWrite for CountedWrite<'_, W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if !self.binding.is_valid() || !self.scope.valid() {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "publication withdrawn",
            )));
        }
        self.attempted = true;
        let result = std::pin::Pin::new(&mut *self.inner).poll_write(cx, bytes);
        if let std::task::Poll::Ready(Ok(size)) = result {
            self.accepted += size;
            if size > 0
                && let Some(notification) = self.notification
            {
                notification.commit();
            }
        }
        result
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if !self.binding.is_valid() || !self.scope.valid() {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "publication withdrawn",
            )));
        }
        self.attempted = true;
        let result = std::pin::Pin::new(&mut *self.inner).poll_write_vectored(cx, bytes);
        if let std::task::Poll::Ready(Ok(size)) = result {
            self.accepted += size;
            if size > 0
                && let Some(notification) = self.notification
            {
                notification.commit();
            }
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}
async fn write_stream_job<W: AsyncWrite + Unpin>(
    write: &mut W,
    job: &mut WriteJob,
    tls: bool,
) -> io::Result<()> {
    if !job.binding.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "endpoint binding ended",
        ));
    }
    if !job.scope.valid() {
        return Ok(());
    }
    let mut counted = CountedWrite {
        inner: write,
        accepted: 0,
        attempted: false,
        scope: &job.scope,
        binding: &job.binding,
        notification: job.notification.as_ref(),
    };
    let mut header = job.stream_header;
    if let (Some(header), Some(notification)) = (&mut header, &job.notification) {
        header[10..12].copy_from_slice(&notification.next.get().to_be_bytes());
    }
    let result = tokio::select! {
        biased;
        _ = job.binding.wait_invalidated() => None,
        _ = job.scope.invalidated() => None,
        result = async {
            for packet in &job.packets {
                if let Some(header) = &header {
                    crate::stream_send::write_frame(&mut counted, header, packet).await?;
                } else {
                    counted.write_all(packet).await?;
                }
            }
            Ok(())
        } => Some(result),
    };
    if !job.binding.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "endpoint binding ended during write",
        ));
    }
    match result {
        // SSL_write WANT_WRITE may already have emitted ciphertext without
        // accepting plaintext. Its next call must repeat the same data/length;
        // never continue with a different frame after cancelling that attempt.
        Some(Err(_))
            if counted.accepted == 0 && !job.scope.valid() && !(tls && counted.attempted) =>
        {
            Ok(())
        }
        Some(result) => result,
        None if counted.accepted == 0 && !(tls && counted.attempted) => Ok(()),
        None => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "publication withdrawn during stream frame",
        )),
    }
}
trait DatagramWrite {
    /// Plain UDP can finish immediately without allocating cancellation waits.
    /// Secure record transports retain their asynchronous send semantics.
    fn try_send(&self, _bytes: &[u8], _target: SocketAddr) -> Option<io::Result<usize>> {
        None
    }
    fn try_send_segments(
        &self,
        _segments: &[someipx_wire::Segment],
        _session: Option<u16>,
        _target: SocketAddr,
    ) -> Option<io::Result<usize>> {
        None
    }
    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize>;
    fn cancellation_retires(&self) -> bool {
        false
    }
}
impl DatagramWrite for tokio::net::UdpSocket {
    fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
        Some(self.try_send_to(bytes, target))
    }
    #[cfg(target_os = "linux")]
    fn try_send_segments(
        &self,
        segments: &[someipx_wire::Segment],
        session: Option<u16>,
        target: SocketAddr,
    ) -> Option<io::Result<usize>> {
        someipx_transport::datagram::try_send_segments(self, Some(target), segments, session)
    }
    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.send_to(bytes, target).await
    }
}
#[cfg(unix)]
impl DatagramWrite for someipx_platform::async_dtls::Session {
    async fn send(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
        self.send(bytes, NETWORK_WRITE_TIMEOUT).await
    }
    fn cancellation_retires(&self) -> bool {
        true
    }
}
async fn send_single_datagram_part(
    socket: &impl DatagramWrite,
    job: &WriteJob,
    session: Option<u16>,
    index: usize,
    scratch: &mut Vec<u8>,
) -> io::Result<bool> {
    if !job.binding.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "endpoint binding ended",
        ));
    }
    if !job.scope.valid() {
        return Ok(false);
    }
    let bytes: &[u8] = if let Some(segments) = &job.segments {
        segments[index].encode_notification_into(session, scratch);
        scratch
    } else if let Some(session) = session {
        scratch.clear();
        scratch.extend_from_slice(&job.packets[index]);
        scratch[10..12].copy_from_slice(&session.to_be_bytes());
        scratch
    } else {
        &job.packets[index]
    };
    let immediate = socket.try_send(bytes, job.target);
    let sent = match immediate {
        Some(Err(ref error)) if error.kind() == io::ErrorKind::WouldBlock => None,
        Some(result) => Some(result),
        None => None,
    };
    let sent = match sent {
        Some(result) => result,
        None => {
            let binding_invalidated = job.binding.wait_invalidated();
            let scope_invalidated = job.scope.invalidated();
            tokio::select! {
                biased;
                _ = binding_invalidated => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "endpoint binding ended during write")),
                _ = scope_invalidated => {
                    if socket.cancellation_retires() {
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "secure publication withdrawn during write"));
                    }
                    return Ok(false);
                },
                result = tokio::time::timeout(NETWORK_WRITE_TIMEOUT, socket.send(bytes, job.target)) => {
                    result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "datagram send deadline"))?
                },
            }
        }
    };
    let sent = match sent {
        Ok(sent) => sent,
        Err(error) => {
            job.scope.datagram_failed(&error);
            return Err(error);
        }
    };
    // An atomic record accepted by UDP/DTLS is one transmission. Consume
    // once even if a later TP fragment fails or the publication is revoked.
    if sent > 0
        && let Some(notification) = &job.notification
    {
        notification.commit();
    }
    if sent != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial datagram send",
        ));
    }
    Ok(true)
}

async fn write_datagram_job(
    socket: &impl DatagramWrite,
    job: &mut WriteJob,
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    if !job.binding.is_valid() {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "endpoint binding ended",
        ));
    }
    if !job.scope.valid() {
        return Ok(());
    }
    let session = job.notification.as_ref().map(|n| n.next.get());
    let total = job
        .segments
        .as_ref()
        .map_or(job.packets.len(), |segments| segments.len());
    let tp_separation = job.tp_separation;
    let pace_tp = total > 1 && !tp_separation.is_zero();
    // These futures register watches lazily on the first blocked record, then
    // retain them across the job instead of subscribing again for each TP part.
    let binding_invalidated = job.binding.wait_invalidated();
    let scope_invalidated = job.scope.invalidated();
    tokio::pin!(binding_invalidated, scope_invalidated);
    let mut index = 0;
    while index < total {
        if !job.binding.is_valid() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "endpoint binding ended",
            ));
        }
        if !job.scope.valid() {
            break;
        }
        let burst_end =
            (((index / NETWORK_DATAGRAM_BURST) + 1) * NETWORK_DATAGRAM_BURST).min(total);
        if !pace_tp
            && let Some(segments) = &job.segments
            && let Some(batch) =
                socket.try_send_segments(&segments[index..burst_end], session, job.target)
        {
            match batch {
                Ok(sent) if sent > 0 => {
                    if let Some(notification) = &job.notification {
                        notification.commit();
                    }
                    index += sent;
                    if total > 1 && index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
                        tokio::task::yield_now().await;
                    }
                    continue;
                }
                Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    job.scope.datagram_failed(&error);
                    return Err(error);
                }
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial datagram send",
                    ));
                }
            }
        }
        let bytes: &[u8] = if let Some(segments) = &job.segments {
            segments[index].encode_notification_into(session, scratch);
            scratch
        } else if let Some(session) = session {
            scratch.clear();
            scratch.extend_from_slice(&job.packets[index]);
            scratch[10..12].copy_from_slice(&session.to_be_bytes());
            scratch
        } else {
            &job.packets[index]
        };
        let immediate = socket.try_send(bytes, job.target);
        let sent = match immediate {
            Some(Err(ref error)) if error.kind() == io::ErrorKind::WouldBlock => None,
            Some(result) => Some(result),
            None => None,
        };
        let sent = match sent {
            Some(result) => result,
            None => tokio::select! {
                biased;
                _ = &mut binding_invalidated => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "endpoint binding ended during write")),
                _ = &mut scope_invalidated => {
                    if socket.cancellation_retires() {
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "secure publication withdrawn during write"));
                    }
                    break;
                },
                result = tokio::time::timeout(NETWORK_WRITE_TIMEOUT, socket.send(bytes, job.target)) => {
                    result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "datagram send deadline"))?
                },
            },
        };
        let sent = match sent {
            Ok(sent) => sent,
            Err(error) => {
                job.scope.datagram_failed(&error);
                return Err(error);
            }
        };
        if sent > 0
            && let Some(notification) = &job.notification
        {
            notification.commit();
        }
        if sent != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial datagram send",
            ));
        }
        index += 1;
        if pace_tp && index < total {
            // PRS_SOMEIP_00731: honor configured separation time between
            // consecutive TP segments to protect low-memory peer ECU rings.
            tokio::select! {
                biased;
                _ = &mut binding_invalidated => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "endpoint binding ended during TP pacing")),
                _ = &mut scope_invalidated => {
                    if socket.cancellation_retires() {
                        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "secure publication withdrawn during TP pacing"));
                    }
                    break;
                },
                _ = tokio::time::sleep(tp_separation) => {}
            }
        } else if total > 1 && index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
            tokio::task::yield_now().await;
        }
    }
    Ok(())
}
// The same error policy applies to an immediate write and the queued writer.
// A failed peer must not retire the endpoint used by other peers.
static UDP_SEND_RATE: someipx_observability::KeyedRateLimiter<8> =
    someipx_observability::KeyedRateLimiter::data_path();

fn continue_after_datagram_error_with(
    rate: &someipx_observability::KeyedRateLimiter<8>,
    target: SocketAddr,
    error: &io::Error,
) -> bool {
    if !matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) {
        let slot = match error.kind() {
            io::ErrorKind::NetworkUnreachable => 0,
            io::ErrorKind::HostUnreachable => 1,
            io::ErrorKind::ConnectionRefused => 2,
            io::ErrorKind::TimedOut => 3,
            io::ErrorKind::PermissionDenied => 4,
            io::ErrorKind::AddrNotAvailable => 5,
            io::ErrorKind::InvalidInput => 6,
            _ => 7,
        };
        if let Some(suppressed) = rate.check(slot) {
            log::warn!(
                target: "network.egress",
                "event=udp_send_failed target={target} kind={:?}{}",
                error.kind(),
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
    peer_unreachable(error)
        || matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::TimedOut
        )
}

fn continue_after_datagram_error(target: SocketAddr, error: &io::Error) -> bool {
    continue_after_datagram_error_with(&UDP_SEND_RATE, target, error)
}

type DatagramStreamKey = (SocketAddr, u16, u16);

struct PacedWriteJob {
    seq: u64,
    stream_key: Option<DatagramStreamKey>,
    job: WriteJob,
    session: Option<u16>,
    index: usize,
    total: usize,
    next_send: tokio::time::Instant,
}

async fn datagram_writer(
    socket: &impl DatagramWrite,
    writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    binding: Binding,
    fatal_on_any_error: bool,
) {
    datagram_writer_inner(socket, writes, active, binding, fatal_on_any_error, None).await;
}

async fn datagram_writer_inner(
    socket: &impl DatagramWrite,
    mut writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    binding: Binding,
    fatal_on_any_error: bool,
    last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>,
) {
    let _association = AssociationGuard(active);
    let mut scratch = Vec::with_capacity(1416);
    let send_rate: someipx_observability::KeyedRateLimiter<8> =
        someipx_observability::KeyedRateLimiter::data_path();
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: park paced multi-segment TP
    // jobs between segments so distinct services/members/targets sharing this
    // endpoint never inherit head-of-line delay, while strictly serializing
    // subsequent messages on the SAME `(target, service_id, method_id)` stream
    // in FIFO order so TP sessions never interleave or overtake each other.
    let mut paced: Vec<PacedWriteJob> = Vec::new();
    let mut deferred: HashMap<DatagramStreamKey, VecDeque<(u64, WriteJob)>> = HashMap::new();
    let mut pending_flushes: Vec<(u64, tokio::sync::oneshot::Sender<()>)> = Vec::new();
    let mut next_seq = 0u64;
    let mut writes_closed = false;
    let binding_invalidated = binding.wait_invalidated();
    tokio::pin!(binding_invalidated);

    let handle_error = |target: SocketAddr, error: &io::Error, job_binding: &Binding| -> bool {
        if fatal_on_any_error {
            if let Some(cell) = &last_error {
                cell.set(Some(error.kind()));
            }
            static DTLS_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = DTLS_SEND_RATE.check() {
                log::warn!(
                    target: "network.egress",
                    "event=dtls_send_failed peer={target} kind={:?} error={error}{}",
                    error.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return true;
        }
        if !job_binding.is_valid() && error.kind() == io::ErrorKind::ConnectionAborted {
            return true;
        }
        !continue_after_datagram_error_with(&send_rate, target, error)
    };

    // Start sending `job` immediately (unpaced runs to completion; paced sends
    // segment 0 and parks the remainder in `paced`). Returns `Ok(started_paced)`
    // or `Err(())` when a fatal writer error requires shutting down the writer.
    macro_rules! dispatch_datagram_job {
        ($seq:expr, $job:expr, $stream_key:expr) => {{
            let mut job: WriteJob = $job;
            let seq: u64 = $seq;
            let stream_key: Option<DatagramStreamKey> = $stream_key;
            if !job.binding.is_valid() {
                return;
            }
            let total = job
                .segments
                .as_ref()
                .map_or(job.packets.len(), |segments| segments.len());
            if total == 0 {
                if let Some(flushed) = job.flushed.take() {
                    if paced.is_empty() && deferred.is_empty() {
                        let _ = flushed.send(());
                    } else {
                        pending_flushes.push((seq, flushed));
                    }
                }
                false
            } else {
                job.scope.writing();
                let pace_tp = total > 1 && !job.tp_separation.is_zero();
                if !pace_tp {
                    if let Err(error) = write_datagram_job(socket, &mut job, &mut scratch).await {
                        if handle_error(job.target, &error, &job.binding) {
                            return;
                        }
                    } else {
                        job.scope.sent();
                    }
                    if let Some(flushed) = job.flushed {
                        let _ = flushed.send(());
                    }
                    false
                } else {
                    let session = job.notification.as_ref().map(|n| n.next.get());
                    match send_single_datagram_part(socket, &job, session, 0, &mut scratch).await {
                        Ok(true) => {
                            let next_send = tokio::time::Instant::now() + job.tp_separation;
                            paced.push(PacedWriteJob {
                                seq,
                                stream_key,
                                job,
                                session,
                                index: 1,
                                total,
                                next_send,
                            });
                            true
                        }
                        Ok(false) => {
                            if let Some(flushed) = job.flushed {
                                let _ = flushed.send(());
                            }
                            false
                        }
                        Err(error) => {
                            if handle_error(job.target, &error, &job.binding) {
                                return;
                            }
                            if let Some(flushed) = job.flushed {
                                let _ = flushed.send(());
                            }
                            false
                        }
                    }
                }
            }
        }};
    }

    macro_rules! drain_deferred_stream {
        ($key:expr) => {{
            if let Some(key) = $key {
                loop {
                    let next_item = deferred.get_mut(&key).and_then(VecDeque::pop_front);
                    if deferred.get(&key).is_some_and(VecDeque::is_empty) {
                        deferred.remove(&key);
                    }
                    let Some((next_seq_item, next_job)) = next_item else {
                        break;
                    };
                    let started_paced = dispatch_datagram_job!(next_seq_item, next_job, Some(key));
                    if started_paced {
                        break;
                    }
                }
            }
        }};
    }

    loop {
        // Deliver flushes whose preceding paced and deferred jobs have all completed.
        let mut ready_flushes = Vec::new();
        let mut idx = 0;
        while idx < pending_flushes.len() {
            let fseq = pending_flushes[idx].0;
            let has_older_paced = paced.iter().any(|p| p.seq < fseq);
            let has_older_deferred = deferred.values().any(|q| q.iter().any(|(s, _)| *s < fseq));
            if !has_older_paced && !has_older_deferred {
                ready_flushes.push(pending_flushes.swap_remove(idx).1);
            } else {
                idx += 1;
            }
        }
        for tx in ready_flushes {
            let _ = tx.send(());
        }
        if writes_closed && paced.is_empty() && deferred.is_empty() {
            break;
        }
        if !binding.is_valid() {
            return;
        }
        let earliest = paced.iter().map(|p| p.next_send).min();
        enum Wake {
            BindingEnded,
            Closed,
            Incoming,
            PacedDue,
        }
        let mut incoming_job = None;
        let wake = tokio::select! {
            _ = &mut binding_invalidated => Wake::BindingEnded,
            incoming = writes.recv(), if !writes_closed => match incoming {
                Some(job) => {
                    incoming_job = Some(job);
                    Wake::Incoming
                }
                None => Wake::Closed,
            },
            _ = async {
                match earliest {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            }, if earliest.is_some() => Wake::PacedDue,
        };
        match wake {
            Wake::BindingEnded => return,
            Wake::Closed => {
                writes_closed = true;
            }
            Wake::Incoming => {
                let job = incoming_job.expect("incoming write job");
                if !job.binding.is_valid() {
                    return;
                }
                let seq = next_seq;
                next_seq += 1;
                let stream_key = job.stream_key();
                if let Some(key) = stream_key
                    && paced.iter().any(|p| p.stream_key == Some(key))
                {
                    deferred.entry(key).or_default().push_back((seq, job));
                    continue;
                }
                let _ = dispatch_datagram_job!(seq, job, stream_key);
            }
            Wake::PacedDue => {
                let now = tokio::time::Instant::now();
                let mut i = 0;
                let mut completed_streams: Vec<Option<DatagramStreamKey>> = Vec::new();
                while i < paced.len() {
                    if !paced[i].job.binding.is_valid() {
                        return;
                    }
                    if !paced[i].job.scope.valid() {
                        let cancelled = paced.swap_remove(i);
                        if let Some(flushed) = cancelled.job.flushed {
                            let _ = flushed.send(());
                        }
                        completed_streams.push(cancelled.stream_key);
                        continue;
                    }
                    if paced[i].next_send > now {
                        i += 1;
                        continue;
                    }
                    let idx = paced[i].index;
                    let session = paced[i].session;
                    match send_single_datagram_part(
                        socket,
                        &paced[i].job,
                        session,
                        idx,
                        &mut scratch,
                    )
                    .await
                    {
                        Ok(true) => {
                            if idx + 1 >= paced[i].total {
                                let finished = paced.swap_remove(i);
                                finished.job.scope.sent();
                                if let Some(flushed) = finished.job.flushed {
                                    let _ = flushed.send(());
                                }
                                completed_streams.push(finished.stream_key);
                            } else {
                                paced[i].index = idx + 1;
                                paced[i].next_send =
                                    tokio::time::Instant::now() + paced[i].job.tp_separation;
                                i += 1;
                            }
                        }
                        Ok(false) => {
                            let cancelled = paced.swap_remove(i);
                            if let Some(flushed) = cancelled.job.flushed {
                                let _ = flushed.send(());
                            }
                            completed_streams.push(cancelled.stream_key);
                        }
                        Err(error) => {
                            let target = paced[i].job.target;
                            let job_binding = paced[i].job.binding.clone();
                            let failed = paced.swap_remove(i);
                            if handle_error(target, &error, &job_binding) {
                                return;
                            }
                            if let Some(flushed) = failed.job.flushed {
                                let _ = flushed.send(());
                            }
                            completed_streams.push(failed.stream_key);
                        }
                    }
                }
                for key in completed_streams {
                    drain_deferred_stream!(key);
                }
            }
        }
    }
}
/// Only arm a timer when an async write actually yields `Pending`.
async fn with_lazy_timeout<F, T>(duration: Duration, future: F) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    let mut future = std::pin::pin!(future);
    let mut deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(result) = future.as_mut().poll(cx) {
            return std::task::Poll::Ready(result);
        }
        let sleep = deadline.get_or_insert_with(|| Box::pin(tokio::time::sleep(duration)));
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "network write deadline",
            )));
        }
        std::task::Poll::Pending
    })
    .await
}
#[cfg(test)]
async fn stream_writer<W: AsyncWrite + Unpin>(
    write: W,
    writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    tls: bool,
) {
    stream_writer_inner(write, writes, active, tls, None, None).await;
}

async fn stream_writer_inner<W: AsyncWrite + Unpin>(
    mut write: W,
    mut writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    tls: bool,
    peer: Option<SocketAddr>,
    last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>,
) {
    let _association = AssociationGuard(active);
    let mut burst = someipx_ipc::FrameBurst::default();
    while let Some(mut job) = burst.receive(writes.recv()).await {
        job.scope.writing();
        if let Err(err) = with_lazy_timeout(
            NETWORK_WRITE_TIMEOUT,
            write_stream_job(&mut write, &mut job, tls),
        )
        .await
        {
            if let Some(cell) = &last_error {
                cell.set(Some(err.kind()));
            }
            static STREAM_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = STREAM_SEND_RATE.check() {
                let peer_str = peer.map_or_else(|| "-".to_owned(), |p| p.to_string());
                log::warn!(
                    target: "network.egress",
                    "event=stream_send_failed transport={} peer={peer_str} kind={:?} error={err}{}",
                    if tls { "tls" } else { "tcp" },
                    err.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
            // Dropping the queue also releases byte reservations and closes any
            // waiting flush result. The connection actor observes tx.closed(),
            // disconnects its Runtime session and cancels pending invocations.
            return;
        }
        job.scope.sent();
        if let Some(flushed) = job.flushed {
            let _ = flushed.send(());
        }
    }
    let _ = write.shutdown().await;
}
struct Notification {
    // Only events that encountered pressure retain a starting target.
    next_udp_target: RefCell<HashMap<u16, SocketAddr>>,
    generation: u64,
    registered: LivenessFlag,
    writer: Writer,
    udp: Option<Rc<tokio::net::UdpSocket>>,
    service: EffectiveProvidedService,
    domain_tp_separation_time_us: u32,
    budget: usize,
}
type TcpAcceptHook = Rc<dyn Fn(&ServiceKey)>;

struct ActiveRegistrationTask {
    generation: u64,
    superseded: std::rc::Weak<RefCell<SupersessionState>>,
}

impl ActiveRegistrationTask {
    fn is_live(&self) -> bool {
        self.superseded
            .upgrade()
            .is_some_and(|s| s.borrow().active.is_alive())
    }
}

#[derive(Default)]
pub(crate) struct GatewayRegistry {
    entries: RefCell<HashMap<(ServiceKey, SocketAddr, Transport), Notification>>,
    /// Live registration tasks per `(peer, transport)` holding only `Weak`
    /// references to writer history and liveness. Pruned on
    /// `unregister` and `register` so memory stays bounded by active tasks.
    active_tasks: RefCell<HashMap<(SocketAddr, Transport), Vec<ActiveRegistrationTask>>>,
    tcp_acceptors: RefCell<BTreeMap<u64, TcpAcceptHook>>,
    next_acceptor_id: Cell<u64>,
}

impl Drop for GatewayRegistry {
    fn drop(&mut self) {
        for entry in self.entries.get_mut().values() {
            entry.registered.revoke();
        }
    }
}

struct TcpAcceptHookGuard {
    ctx: Rc<WorkerContext>,
    id: u64,
}
impl Drop for TcpAcceptHookGuard {
    fn drop(&mut self) {
        self.ctx
            .gateway()
            .tcp_acceptors
            .borrow_mut()
            .remove(&self.id);
    }
}

impl GatewayRegistry {
    fn register_tcp_acceptor(
        &self,
        ctx: Rc<WorkerContext>,
        hook: TcpAcceptHook,
    ) -> TcpAcceptHookGuard {
        let id = self.next_acceptor_id.get().wrapping_add(1);
        self.next_acceptor_id.set(id);
        self.tcp_acceptors.borrow_mut().insert(id, hook);
        TcpAcceptHookGuard { ctx, id }
    }

    /// PRS_SOMEIPSD_00712: a remote subscriber completes TCP connect() before
    /// sending SubscribeEventgroup over UDP. Drain any already-completed kernel
    /// TCP handshakes before deciding SD admission so UDP SD polling cannot
    /// outrun the local listener task.
    pub fn drain_pending_tcp_accepts(&self, service: &ServiceKey) {
        let hooks: Vec<TcpAcceptHook> = self.tcp_acceptors.borrow().values().cloned().collect();
        for hook in hooks {
            hook(service);
        }
    }

    /// Snapshot all currently ready connection-oriented provider associations in `domain`.
    pub fn active_associations_for_domain(
        &self,
        domain: &str,
    ) -> BTreeMap<someipx_protocol::id::AssociationKey, someipx_protocol::id::AssociationGeneration>
    {
        let mut out = BTreeMap::new();
        for ((service, peer, transport), entry) in self.entries.borrow().iter() {
            if service.domain != domain || !entry.writer.ready() || !entry.registered.is_alive() {
                continue;
            }
            let Some(proto_transport) = (match transport {
                Transport::Udp => None,
                Transport::Tcp => Some(someipx_protocol::id::ProviderTransport::Tcp),
                Transport::Tls => Some(someipx_protocol::id::ProviderTransport::Tls),
                Transport::Dtls => Some(someipx_protocol::id::ProviderTransport::Dtls),
            }) else {
                continue;
            };
            out.insert(
                someipx_protocol::id::AssociationKey {
                    service: someipx_protocol::id::ServiceKey {
                        service: service.service_id,
                        instance: service.instance_id,
                        major: service.major,
                    },
                    peer: *peer,
                    transport: proto_transport,
                },
                someipx_protocol::id::AssociationGeneration(entry.generation),
            );
        }
        out
    }

    pub fn udp_ready(&self, service: &ServiceKey) -> bool {
        self.entries.borrow().iter().any(|((k, _, t), entry)| {
            k == service
                && *t == Transport::Udp
                && entry.writer.ready()
                && entry.registered.is_alive()
        })
    }

    /// Capture live transport-readiness flags (`entry.registered` and
    /// `entry.writer.active`) for every transport dependency recorded when an
    /// SD provider subscription was admitted, pinned to each registration's
    /// exact monotonic generation.
    ///
    /// Because `AssociationGuard::drop` revokes `writer.active` synchronously on
    /// the worker thread and `GatewayRegistry::register` / `unregister`
    /// synchronously revoke `entry.registered` whenever a registration is
    /// replaced, filtered out, or removed (without harming unrelated services
    /// sharing the same `Writer` or same-generation refreshes), any queued or
    /// already-pending notification on a sibling transport observes invalidation
    /// immediately before the next SD discovery poll runs, closing the
    /// stale-delivery window in both disconnect-first and replace-first orders.
    pub fn capture_transport_liveness(
        &self,
        domain: &str,
        service: &ServiceKey,
        deps: &someipx_protocol::sd::ProviderSubscriptionDeps,
    ) -> Option<Vec<LivenessFlag>> {
        let entries = self.entries.borrow();
        let mut flags = Vec::with_capacity(
            (usize::from(deps.requires_udp_ready) + deps.required_associations.len()) * 2,
        );
        if deps.requires_udp_ready {
            let (registered, active) = entries.iter().find_map(|((k, _, t), entry)| {
                (k == service
                    && *t == Transport::Udp
                    && entry.writer.ready()
                    && entry.registered.is_alive())
                .then(|| (entry.registered.clone(), entry.writer.active.clone()))
            })?;
            flags.push(registered);
            flags.push(active);
        }
        for (assoc_key, expected_gen) in &deps.required_associations {
            let transport = match assoc_key.transport {
                someipx_protocol::id::ProviderTransport::Udp => Transport::Udp,
                someipx_protocol::id::ProviderTransport::Tcp => Transport::Tcp,
                someipx_protocol::id::ProviderTransport::Tls => Transport::Tls,
                someipx_protocol::id::ProviderTransport::Dtls => Transport::Dtls,
            };
            let lookup_key = (
                ServiceKey {
                    domain: domain.to_string(),
                    service_id: assoc_key.service.service,
                    instance_id: assoc_key.service.instance,
                    major: assoc_key.service.major,
                },
                assoc_key.peer,
                transport,
            );
            let entry = entries.get(&lookup_key)?;
            if entry.generation != expected_gen.raw()
                || !entry.writer.ready()
                || !entry.registered.is_alive()
            {
                return None;
            }
            flags.push(entry.registered.clone());
            flags.push(entry.writer.active.clone());
        }
        Some(flags)
    }

    pub fn send_udp_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(
            fixed_session,
            service,
            message,
            targets,
            Some(Transport::Udp),
            validity,
        )
    }

    pub fn send_tcp_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(
            fixed_session,
            service,
            message,
            targets,
            Some(Transport::Tcp),
            validity,
        )
    }

    pub fn send_secure_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(fixed_session, service, message, targets, None, validity)
    }

    pub fn notify(
        &self,
        fixed_session: bool,
        service: &ServiceKey,
        message: &Message,
        targets: &[NotificationTarget],
        transport: Option<Transport>,
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        if message.message_type != message_type::NOTIFICATION
            || message.service_id != service.service_id
            || message.interface_version != service.major
        {
            return Err(invalid("notification header or payload"));
        }
        if targets.is_empty() {
            return Ok(());
        }
        let registry = self.entries.borrow();
        let unavailable = || {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "notification endpoint unavailable",
            )
        };
        let supports = |entry: &Notification, t: &Transport| {
            entry
                .service
                .events
                .iter()
                .any(|e| e.id == message.method_id && e.transport == *t)
        };
        let enqueue = |entry: &Notification, target: &NotificationTarget, datagram| {
            let tp_separation = if datagram {
                Duration::from_micros(u64::from(entry.service.effective_tp_separation_time_us(
                    message.method_id,
                    entry.domain_tp_separation_time_us,
                )))
            } else {
                Duration::ZERO
            };
            encode_send(
                &entry.writer,
                message,
                target.address,
                &TpConfig {
                    datagram_budget: entry.budget,
                },
                datagram,
                fixed_session,
                tp_separation,
                WriteScope::Publication(validity.clone(), target.failures.clone()),
            )
        };
        if transport == Some(Transport::Udp) {
            // All UDP destinations share a single writer and the same wire size.
            // No slot or bytes can be released until this synchronous pass returns.
            let entry = registry
                .iter()
                .find(|((k, _, t), entry)| {
                    k == service && *t == Transport::Udp && supports(entry, t)
                })
                .map(|(_, entry)| entry)
                .ok_or_else(unavailable)?;
            let try_direct_udp = |slice: &[NotificationTarget],
                                  start: usize|
             -> io::Result<Option<usize>> {
                if fixed_session
                    || entry.writer.bytes.get() != 0
                    || entry.writer.tx.capacity() != entry.writer.tx.max_capacity()
                    || !entry.writer.ready()
                    || message.payload.len() > 1400
                    || message.payload.len() + 16 > entry.budget
                {
                    return Ok(Some(0));
                }
                let Some(udp) = &entry.udp else {
                    return Ok(Some(0));
                };
                if !validity.is_valid() {
                    return Ok(None);
                }
                let Ok(header) = message.encode_header() else {
                    return Ok(Some(0));
                };
                #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
                let mut sent_offset = 0usize;
                #[cfg(target_os = "linux")]
                if slice.len() > 1 {
                    let mut batch = [(SocketAddr::from(([0, 0, 0, 0], 0)), None); 24];
                    let mut offsets = [0usize; 24];
                    let mut sid = entry.writer.notification_session.get();
                    let next_sid = |s: u16| if s == u16::MAX { 1 } else { s + 1 };
                    let mut iter = slice[start..].iter().chain(&slice[..start]).enumerate();
                    loop {
                        let mut count = 0usize;
                        for (offset, target) in iter.by_ref() {
                            if !target.failures.is_empty()
                                && !target.failures.iter().any(|f| (f.valid)())
                            {
                                sent_offset = offset + 1;
                                continue;
                            }
                            batch[count] = (target.address, Some(sid));
                            offsets[count] = offset;
                            sid = next_sid(sid);
                            count += 1;
                            if count == batch.len() {
                                break;
                            }
                        }
                        if count == 0 {
                            return Ok(None);
                        }
                        if count == 1 {
                            break;
                        }
                        match someipx_transport::datagram::try_send_to_many(
                            udp.as_ref(),
                            header,
                            &message.payload,
                            &batch[..count],
                        ) {
                            Some(Ok(sent)) => {
                                let mut cur = entry.writer.notification_session.get();
                                for _ in 0..sent {
                                    cur = next_sid(cur);
                                }
                                entry.writer.notification_session.set(cur);
                                if sent == count {
                                    sent_offset = offsets[count - 1] + 1;
                                    if sent_offset >= slice.len() {
                                        return Ok(None);
                                    }
                                    sid = cur;
                                } else {
                                    sent_offset = offsets[sent];
                                    break;
                                }
                            }
                            Some(Err(ref error)) if error.kind() == io::ErrorKind::WouldBlock => {
                                return Ok(Some(offsets[0]));
                            }
                            Some(Err(_)) | None => {
                                sent_offset = offsets[0];
                                break;
                            }
                        }
                    }
                }
                let mut packet = [0u8; 1416];
                let n = 16 + message.payload.len();
                packet[..16].copy_from_slice(&header);
                packet[16..n].copy_from_slice(&message.payload);
                for (offset, target) in slice[start..]
                    .iter()
                    .chain(&slice[..start])
                    .enumerate()
                    .skip(sent_offset)
                {
                    if !validity.is_valid()
                        || (!target.failures.is_empty()
                            && !target.failures.iter().any(|f| (f.valid)()))
                    {
                        continue;
                    }
                    let sid = entry.writer.notification_session.get();
                    packet[10..12].copy_from_slice(&sid.to_be_bytes());
                    match udp.try_send_to(&packet[..n], target.address) {
                        Ok(sent) if sent == n => {
                            entry.writer.notification_session.set(if sid == u16::MAX {
                                1
                            } else {
                                sid + 1
                            });
                        }
                        Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                            return Ok(Some(offset));
                        }
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "partial datagram send",
                            ));
                        }
                        Err(error) => {
                            if peer_unreachable(&error) {
                                for failure in &target.failures {
                                    (failure.fail)();
                                }
                            }
                            if !continue_after_datagram_error(target.address, &error) {
                                return Err(error);
                            }
                        }
                    }
                }
                Ok(None)
            };
            if let [target] = targets {
                if try_direct_udp(targets, 0)?.is_none() {
                    return Ok(());
                }
                return enqueue(entry, target, true);
            }
            let mut cursors = entry.next_udp_target.borrow_mut();
            let start = cursors
                .remove(&message.method_id)
                .and_then(|address| targets.iter().position(|target| target.address == address))
                .unwrap_or(0);
            let Some(skip) = try_direct_udp(targets, start)? else {
                return Ok(());
            };
            let shared_parts = {
                let tp = TpConfig {
                    datagram_budget: entry.budget,
                };
                let parts = segment_parts(message, &tp).map_err(|e| invalid(&e.to_string()))?;
                let bytes = datagram_wire_bytes(parts.len(), message.payload.len())?;
                (
                    bytes,
                    std::cell::Cell::new(Some(parts)),
                    std::cell::OnceCell::new(),
                )
            };
            let (bytes, parts, shared) = &shared_parts;
            let tp_separation =
                Duration::from_micros(u64::from(entry.service.effective_tp_separation_time_us(
                    message.method_id,
                    entry.domain_tp_separation_time_us,
                )));
            for target in targets[start..].iter().chain(&targets[..start]).skip(skip) {
                let result = entry.writer.enqueue(
                    *bytes,
                    || {
                        WriteBody::Segments(Rc::clone(
                            shared.get_or_init(|| parts.take().unwrap().collect()),
                        ))
                    },
                    message.message_type == message_type::NOTIFICATION && !fixed_session,
                    None,
                    target.address,
                    tp_separation,
                    WriteScope::Publication(validity.clone(), target.failures.clone()),
                );
                if let Err(error) = result {
                    if error.kind() == io::ErrorKind::WouldBlock {
                        cursors.insert(message.method_id, target.address);
                    }
                    return Err(error);
                }
            }
            return Ok(());
        }
        let mut first_error = None;
        for target in targets {
            let result = registry
                .iter()
                .find(|((k, p, t), entry)| {
                    k == service
                        && (*t == Transport::Udp || *p == target.address)
                        && transport.as_ref().is_none_or(|want| want == t)
                        && supports(entry, t)
                })
                .ok_or_else(unavailable)
                .and_then(|((_, _, t), entry)| {
                    enqueue(entry, target, matches!(t, Transport::Udp | Transport::Dtls))
                });
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    #[cfg(test)]
    pub(crate) fn register_for_test(
        &self,
        services: &[EffectiveProvidedService],
        peer: SocketAddr,
        transport: &Transport,
        writer: &Writer,
        generation: u64,
    ) {
        self.register(services, peer, transport, writer, None, 1416, 0, generation);
    }

    #[cfg(test)]
    pub(crate) fn unregister_for_test(&self, generation: u64) {
        self.unregister(generation);
    }

    #[cfg(test)]
    pub(crate) fn active_task_count_for_test(&self) -> usize {
        self.active_tasks.borrow().values().map(Vec::len).sum()
    }

    fn unregister(&self, generation: u64) {
        self.entries.borrow_mut().retain(|_, v| {
            let keep = v.generation != generation;
            if !keep {
                v.registered.revoke();
            }
            keep
        });
        self.active_tasks.borrow_mut().retain(|_, tasks| {
            tasks.retain(|task| task.generation != generation && task.is_live());
            !tasks.is_empty()
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn register(
        &self,
        table: &[EffectiveProvidedService],
        peer: SocketAddr,
        t: &Transport,
        writer: &Writer,
        udp: Option<Rc<tokio::net::UdpSocket>>,
        budget: usize,
        domain_tp_separation_time_us: u32,
        generation: u64,
    ) {
        let mut r = self.entries.borrow_mut();
        let mut active_tasks = self.active_tasks.borrow_mut();
        if !writer.ready() {
            r.retain(|_, v| {
                let keep = v.generation != generation;
                if !keep {
                    v.registered.revoke();
                }
                keep
            });
            active_tasks.retain(|_, tasks| {
                tasks.retain(|task| task.generation != generation && task.is_live());
                !tasks.is_empty()
            });
            return;
        }
        let peer_tasks = active_tasks.entry((peer, t.clone())).or_default();
        peer_tasks.retain(ActiveRegistrationTask::is_live);
        let current_task = ActiveRegistrationTask {
            generation,
            superseded: writer.downgrade_superseded(),
        };
        if let Some(existing_task) = peer_tasks
            .iter_mut()
            .find(|task| task.generation == generation)
        {
            *existing_task = current_task;
        } else {
            peer_tasks.push(current_task);
        }
        r.retain(|k, v| {
            let keep = v.generation != generation || table.iter().any(|s| key(s) == k.0);
            if !keep {
                v.registered.revoke();
            }
            keep
        });
        for s in table {
            let entry_key = (key(s), peer, t.clone());
            if writer.superseded.borrow().keys.contains(&entry_key) {
                continue;
            }
            let registered = match r.get(&entry_key) {
                Some(existing) if existing.generation > generation => {
                    writer.superseded.borrow_mut().mark_superseded(&entry_key);
                    if !writer.active.is_alive() {
                        break;
                    }
                    continue;
                }
                Some(existing)
                    if existing.generation == generation
                        && existing.writer.active.ptr_eq(&writer.active)
                        && existing.registered.is_alive() =>
                {
                    existing.registered.clone()
                }
                Some(existing) => {
                    existing.registered.revoke();
                    // The live-task walk below also covers the previous owner.
                    LivenessFlag::new()
                }
                None => LivenessFlag::new(),
            };
            // Mark every still-live older connection task on the same
            // `(peer, transport)` as superseded for `entry_key`, even when that
            // older task had temporarily filtered `entry_key` out of `entries`.
            for task in peer_tasks.iter() {
                if task.generation < generation
                    && let Some(superseded) = task.superseded.upgrade()
                {
                    superseded.borrow_mut().mark_superseded(&entry_key);
                }
            }
            r.insert(
                entry_key,
                Notification {
                    next_udp_target: RefCell::default(),
                    generation,
                    registered,
                    writer: writer.clone(),
                    udp: udp.clone(),
                    service: s.clone(),
                    domain_tp_separation_time_us,
                    budget,
                },
            );
        }
    }
}
struct RegistryGuard {
    ctx: Rc<WorkerContext>,
    generation: u64,
}
impl Drop for RegistryGuard {
    fn drop(&mut self) {
        self.ctx.gateway().unregister(self.generation);
    }
}
struct SessionGuard {
    registry: RegistryGuard,
    session: someipx_runtime::SessionHandle,
}
impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry
            .ctx
            .gateway()
            .unregister(self.registry.generation);
        self.registry.ctx.runtime().disconnect(&self.session);
    }
}
fn header(m: &Message) -> Message {
    Message {
        service_id: m.service_id,
        method_id: m.method_id,
        client_id: m.client_id,
        session_id: m.session_id,
        interface_version: m.interface_version,
        message_type: m.message_type,
        return_code: m.return_code,
        payload: Default::default(),
    }
}
fn error(m: &Message, code: u8) -> Option<Message> {
    if m.message_type != message_type::REQUEST {
        return None;
    }
    Some(Message {
        message_type: message_type::ERROR,
        return_code: code,
        ..header(m)
    })
}
// PRS_SOMEIP_00181, PRS_SOMEIP_00191: preserve the reason of a
// rejected request. Internal timeout/reachability errors never go on the wire.
fn runtime_error_code(code: someipx_ipc::ErrorCode) -> u8 {
    use someipx_ipc::ErrorCode;
    match code {
        ErrorCode::InvalidMessage => return_code::MALFORMED_MESSAGE,
        ErrorCode::ResourceExhausted | ErrorCode::Unavailable => return_code::NOT_READY,
        _ => return_code::NOT_OK,
    }
}
// PRS_SOMEIP_00537: configured Event/FF remains silent even with a forged type.
fn configured_silent(service: Option<&EffectiveProvidedService>, method: u16) -> bool {
    service.is_some_and(|s| {
        s.events.iter().any(|e| e.id == method)
            || s.methods
                .iter()
                .any(|m| m.id == method && m.fire_and_forget)
    })
}
static INGRESS_RATE: someipx_observability::KeyedRateLimiter<13> =
    someipx_observability::KeyedRateLimiter::data_path();
const INGRESS_RATE_LOOKUP: usize = 10;
const INGRESS_RATE_PEER_CAP: usize = 11;
const INGRESS_RATE_ROUTE_CAP: usize = 12;

fn decode_error_slot(error: &someipx_wire::Error) -> usize {
    match error {
        someipx_wire::Error::Truncated => 0,
        someipx_wire::Error::Length => 1,
        someipx_wire::Error::TooLarge => 2,
        someipx_wire::Error::Version => 3,
        someipx_wire::Error::MessageType => 4,
        someipx_wire::Error::ReturnCode => 5,
        someipx_wire::Error::Configuration => 6,
        someipx_wire::Error::ResourceExhausted => 7,
        someipx_wire::Error::InvalidSegment => 8,
        someipx_wire::Error::InvalidOption => 9,
    }
}

fn log_decode_error(
    transport: &Transport,
    peer: SocketAddr,
    header: &[u8],
    error: &someipx_wire::Error,
) {
    let Some(suppressed) = INGRESS_RATE.check(decode_error_slot(error)) else {
        return;
    };
    let transport = crate::execution::transport(transport);
    if header.len() < 16 {
        log::warn!(
            target: "network.ingress",
            "stage=decode transport={transport} peer={peer} reason={error:?} complete_header=false{}",
            someipx_observability::Suppressed(suppressed)
        );
        return;
    }
    let word = |at| u16::from_be_bytes([header[at], header[at + 1]]);
    log::warn!(
        target: "network.ingress",
        "stage=decode transport={transport} peer={peer} reason={error:?} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x}{}",
        word(0),
        word(2),
        word(8),
        word(10),
        someipx_observability::Suppressed(suppressed)
    );
}
fn reply_allowed_for_raw(services: &[EffectiveProvidedService], raw: &[u8]) -> bool {
    if raw.len() < 16 {
        return false;
    }
    let u = |at| u16::from_be_bytes([raw[at], raw[at + 1]]);
    let m = Message {
        service_id: u(0),
        method_id: u(2),
        client_id: u(8),
        session_id: u(10),
        interface_version: raw[13],
        message_type: raw[14],
        return_code: raw[15],
        payload: Default::default(),
    };
    let service = selected(services, &m);
    // PRS_SOMEIP_00195 Figure 4.12: protocol/length failures precede
    // service/method lookup. Unknown identities do not imply configured FF.
    !configured_silent(service, m.method_id)
}
fn selected<'a>(
    services: &'a [EffectiveProvidedService],
    m: &Message,
) -> Option<&'a EffectiveProvidedService> {
    services
        .iter()
        .find(|s| s.service_id == m.service_id && s.major == m.interface_version)
        .or_else(|| services.iter().find(|s| s.service_id == m.service_id))
}
fn datagram_wire_bytes(parts: usize, payload_len: usize) -> io::Result<usize> {
    let headers = parts.checked_mul(if parts == 1 { 16 } else { 20 });
    headers
        .and_then(|n| n.checked_add(payload_len))
        .ok_or_else(|| invalid("datagram byte count overflow"))
}

#[allow(clippy::too_many_arguments)]
fn encode_send(
    writer: &Writer,
    message: &Message,
    peer: SocketAddr,
    cfg: &TpConfig,
    datagram: bool,
    fixed_session: bool,
    tp_separation: Duration,
    scope: WriteScope,
) -> io::Result<()> {
    if !datagram {
        return writer.send_message(message, peer, scope, fixed_session);
    }
    let parts = segment_parts(message, cfg).map_err(|e| invalid(&e.to_string()))?;
    // Reserve exact wire bytes and a queue slot before building segment metadata.
    // Datagram buffers are encoded on the writer task into reusable scratch space.
    let bytes = datagram_wire_bytes(parts.len(), message.payload.len())?;
    writer.enqueue(
        bytes,
        || WriteBody::Segments(parts.collect()),
        message.message_type == message_type::NOTIFICATION && !fixed_session,
        None,
        peer,
        tp_separation,
        scope,
    )
}
/// Attempt one atomic response on the endpoint's own worker. Never pass a
/// queued item (including a flush), an in-flight write or a binding change.
/// Ok(false) leaves the entire datagram to normal bounded admission.
fn try_idle_udp_response(
    socket: &impl DatagramWrite,
    writer: &Writer,
    message: &Message,
    target: SocketAddr,
    config: &TpConfig,
    scope: &WriteScope,
) -> io::Result<bool> {
    if writer.bytes.get() != 0
        || writer.tx.capacity() != writer.tx.max_capacity()
        || !writer.ready()
        || message.payload.len() > 1400
        || message.payload.len() + 16 > config.datagram_budget
    {
        return Ok(false);
    }
    let header = message
        .encode_header()
        .map_err(|e| invalid(&e.to_string()))?;
    let mut packet = [0u8; 1416];
    let n = 16 + message.payload.len();
    packet[..16].copy_from_slice(&header);
    packet[16..n].copy_from_slice(&message.payload);
    scope.writing();
    match socket.try_send(&packet[..n], target) {
        None => Ok(false),
        Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Some(Ok(sent)) if sent == n => {
            scope.sent();
            Ok(true)
        }
        Some(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial UDP response",
        )),
        Some(Err(e)) => {
            if continue_after_datagram_error(target, &e) {
                Ok(true)
            } else {
                Err(e)
            }
        }
    }
}
/// Attempt an idle plain-TCP response directly on the connection's worker.
/// Never overtake queued frames; any short write enqueues its exact tail bytes
/// before returning, preserving stream framing.
fn try_idle_tcp_response(
    stream: &tokio::net::TcpStream,
    writer: &Writer,
    message: &Message,
    target: SocketAddr,
    scope: WriteScope,
) -> io::Result<Option<WriteScope>> {
    let total = 16usize.saturating_add(message.payload.len());
    if writer.bytes.get() != 0
        || writer.tx.capacity() != writer.tx.max_capacity()
        || !writer.ready()
        || total > NETWORK_QUEUE_BYTES
    {
        return Ok(Some(scope));
    }
    let header = message
        .encode_header()
        .map_err(|e| invalid(&e.to_string()))?;
    let parts = [
        io::IoSlice::new(&header),
        io::IoSlice::new(&message.payload),
    ];
    let active = if message.payload.is_empty() {
        &parts[..1]
    } else {
        &parts[..]
    };
    scope.writing();
    match stream.try_write_vectored(active) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Some(scope)),
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(Some(scope)),
        Err(e) => Err(e),
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial TCP response",
        )),
        Ok(n) if n == total => {
            scope.sent();
            Ok(None)
        }
        Ok(n) => {
            let mut rest = Vec::with_capacity(total - n);
            if n < 16 {
                rest.extend_from_slice(&header[n..]);
                rest.extend_from_slice(&message.payload);
            } else {
                rest.extend_from_slice(&message.payload[n - 16..]);
            }
            writer.send(vec![rest], target, scope)?;
            Ok(None)
        }
    }
}
#[derive(Clone)]
enum DirectResponder {
    None,
    Udp(Rc<tokio::net::UdpSocket>),
    Tcp(Rc<tokio::net::TcpStream>),
}
enum Received<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}
impl Received<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
    fn into_bytes(self) -> bytes::Bytes {
        match self {
            Self::Borrowed(bytes) => bytes::Bytes::copy_from_slice(bytes),
            Self::Owned(bytes) => bytes.into(),
        }
    }
}
enum Reader {
    Stream(Box<dyn AsyncRead + Unpin>, SocketAddr),
    Tcp(Rc<tokio::net::TcpStream>, SocketAddr),
    Udp(Rc<tokio::net::UdpSocket>),
    #[cfg(unix)]
    Dtls(someipx_platform::async_dtls::Session, SocketAddr),
}
enum ReceiveChunk<'a> {
    Single(Received<'a>, SocketAddr),
    UdpBatch(usize),
}
impl Reader {
    fn direct_responder(&self) -> DirectResponder {
        match self {
            Self::Udp(socket) => DirectResponder::Udp(socket.clone()),
            Self::Tcp(stream, _) => DirectResponder::Tcp(stream.clone()),
            _ => DirectResponder::None,
        }
    }
    fn direct_udp(&self) -> Option<Rc<tokio::net::UdpSocket>> {
        match self {
            Self::Udp(socket) => Some(socket.clone()),
            _ => None,
        }
    }
    async fn receive<'a>(
        &mut self,
        buffer: &'a mut [u8],
        udp_batch: &mut Option<someipx_transport::datagram::UdpRecvBatch>,
    ) -> io::Result<ReceiveChunk<'a>> {
        match self {
            Self::Stream(read, peer) => {
                let n = read.read(buffer).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
                }
                Ok(ReceiveChunk::Single(
                    Received::Borrowed(&buffer[..n]),
                    *peer,
                ))
            }
            Self::Tcp(stream, peer) => loop {
                match stream.try_read(buffer) {
                    Ok(0) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
                    }
                    Ok(n) => {
                        return Ok(ReceiveChunk::Single(
                            Received::Borrowed(&buffer[..n]),
                            *peer,
                        ));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        stream.readable().await?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
            Self::Udp(socket) => {
                let n = udp_batch
                    .as_mut()
                    .expect("UDP reader allocates receive batch")
                    .recv_from_batch(socket, 16)
                    .await?;
                Ok(ReceiveChunk::UdpBatch(n))
            }
            #[cfg(unix)]
            Self::Dtls(session, peer) => Ok(ReceiveChunk::Single(
                Received::Owned(session.receive(IDLE_CONNECTION_TIMEOUT).await?),
                *peer,
            )),
        }
    }
}
struct ConnectionContext {
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    transport: Transport,
    peer: SocketAddr,
    budget: usize,
    tp_timeout_ms: u64,
    domain_tp_separation_time_us: u32,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
}
#[cfg(test)]
async fn connection(context: ConnectionContext, incoming: Reader, writer: Writer) {
    connection_registered(context, incoming, writer, None).await;
}
async fn connection_registered(
    context: ConnectionContext,
    mut incoming: Reader,
    writer: Writer,
    pre_registered: Option<(RegistryGuard, Rc<Vec<EffectiveProvidedService>>)>,
) {
    let ConnectionContext {
        table,
        ctx,
        mut stop,
        transport,
        peer,
        budget,
        tp_timeout_ms,
        domain_tp_separation_time_us,
        receive_return_code,
        diagnostic,
    } = context;
    let runtime = std::sync::Arc::clone(ctx.runtime());
    let (registry_guard, mut registered) = match pre_registered {
        Some((guard, initial)) => (guard, Some(initial)),
        None => (
            RegistryGuard {
                ctx: ctx.clone(),
                generation: ctx.daemon().next_gateway_generation(),
            },
            None,
        ),
    };
    let generation = registry_guard.generation;
    let (tx, mut rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let session = match runtime.attach_network(format!("network-async-{generation}"), tx) {
        Ok(s) => s,
        Err(error) => {
            diagnostic.failed(io::ErrorKind::Other);
            let dom = table
                .borrow()
                .first()
                .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
            static ATTACH_NET_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ATTACH_NET_RATE.check() {
                log::warn!(
                    target: "network.connection",
                    "event=inbound_session_attach_failed domain={dom} peer={peer} transport={} error={:?}{}",
                    crate::execution::transport(&transport),
                    error.code,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return;
        }
    };
    let _guard = SessionGuard {
        registry: registry_guard,
        session: session.clone(),
    };
    let datagram = matches!(transport, Transport::Udp | Transport::Dtls);
    let _association = AssociationGuard(writer.active.clone());
    let mut input = if matches!(incoming, Reader::Udp(_)) {
        Vec::new()
    } else if datagram {
        // DTLS must receive an entire datagram in one read.
        vec![0; 65536]
    } else {
        vec![0; TCP_READ_BYTES]
    };
    let mut udp_batch =
        matches!(incoming, Reader::Udp(_)).then(someipx_transport::datagram::UdpRecvBatch::new);
    let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
    let receiver = diagnostic.clone();
    let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
    if datagram {
        receiver.observe_datagram_budget(&receive_budget);
    }
    let mut reassembly =
        Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms)
            .observe_failures(move |peer, id, failure| {
                receiver.reassembly_failure(Some(peer), id, failure)
            });
    let started = tokio::time::Instant::now();
    let mut operation = 0u64;
    let trace = runtime.request_trace().clone();
    struct ResponseRoute {
        original: Message,
        target: SocketAddr,
        cfg: TpConfig,
        tp_separation: Duration,
        sample: Option<u64>,
    }
    let routes: Rc<RefCell<HashMap<u64, ResponseRoute, someipx_runtime::FastBuildHasher>>> =
        Rc::new(RefCell::new(HashMap::with_hasher(
            someipx_runtime::FastBuildHasher::new(),
        )));
    let mut peers: HashMap<SocketAddr, u64, someipx_runtime::FastBuildHasher> =
        HashMap::with_hasher(someipx_runtime::FastBuildHasher::new());
    let mut tick = tokio::time::interval(NETWORK_RECONCILE);
    let direct = incoming.direct_responder();
    let direct_udp = incoming.direct_udp();
    let responder_routes = routes.clone();
    let responder_writer = writer.clone();
    let responder_trace = trace.clone();
    let responder_transport = crate::execution::transport(&transport);
    let responder_work = async move {
        let mut burst = someipx_ipc::FrameBurst::default();
        while let Some(result) = burst.receive(rx.recv()).await {
            let ServerMessage::Result { id, result } = result else {
                continue;
            };
            let route = responder_routes.borrow_mut().remove(&id);
            if let Some(ResponseRoute {
                original,
                target,
                cfg,
                tp_separation,
                sample,
            }) = route
            {
                let response = match result {
                    Ok(Reply::Response {
                        message_type,
                        return_code,
                        payload,
                        ..
                    }) => Some(Message {
                        message_type,
                        return_code,
                        payload: payload.into_bytes(),
                        ..header(&original)
                    }),
                    // PRS_SOMEIP_00191: E_NOT_REACHABLE(5)/E_TIMEOUT(6) are internal only.
                    Err(e) => error(&original, runtime_error_code(e.code)),
                    _ => None,
                };
                let mut scope = sample.map_or(WriteScope::Protocol, |id| {
                    WriteScope::Traced(responder_trace.clone(), id)
                });
                if let Some(response) = &response {
                    match &direct {
                        DirectResponder::Udp(socket) => {
                            if try_idle_udp_response(
                                socket.as_ref(),
                                &responder_writer,
                                response,
                                target,
                                &cfg,
                                &scope,
                            )? {
                                continue;
                            }
                        }
                        DirectResponder::Tcp(stream) => {
                            match try_idle_tcp_response(
                                stream.as_ref(),
                                &responder_writer,
                                response,
                                target,
                                scope,
                            )? {
                                None => continue,
                                Some(returned) => scope = returned,
                            }
                        }
                        DirectResponder::None => {}
                    }
                }
                if let Some(response) = response
                    && let Err(failure) = encode_send(
                        &responder_writer,
                        &response,
                        target,
                        &cfg,
                        datagram,
                        false,
                        tp_separation,
                        scope,
                    )
                {
                    static RESP_REJECT_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = RESP_REJECT_RATE.check() {
                        log::warn!(
                            target: "network.egress",
                            "event=response_rejected transport={responder_transport} peer={target} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} reason={:?} detail={failure}{}",
                            original.service_id,
                            original.method_id,
                            original.client_id,
                            original.session_id,
                            failure.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    if responder_writer.tx.is_closed() {
                        break;
                    }
                    if let Some(response) = error(&original, return_code::NOT_OK) {
                        let _ = responder_writer.send(
                            vec![response.encode().unwrap_or_default()],
                            target,
                            WriteScope::Protocol,
                        );
                    }
                }
            }
        }
        Ok::<(), io::Error>(())
    };
    let responder = responder_work;
    let binding_invalidated = writer.binding.wait_invalidated();
    let active_notify = writer.active.notifier();
    tokio::pin!(responder, binding_invalidated);
    let mut last_queue: Option<(usize, usize)> = None;
    loop {
        let services = table.borrow().clone();
        let queue_state = (
            writer.tx.max_capacity() - writer.tx.capacity(),
            writer.bytes.get(),
        );
        if last_queue != Some(queue_state) {
            diagnostic.queue(queue_state.0, Some(queue_state.1));
            last_queue = Some(queue_state);
        }
        if services.is_empty() || *stop.borrow() || !writer.binding.is_valid() {
            break;
        }
        if registered
            .as_ref()
            .is_none_or(|previous| !Rc::ptr_eq(previous, &services))
        {
            diagnostic.services(services.iter().map(key).collect());
            ctx.gateway().register(
                &services,
                peer,
                &transport,
                &writer,
                direct_udp.clone(),
                budget,
                domain_tp_separation_time_us,
                generation,
            );
            registered = Some(services.clone());
        }
        if !writer.active.is_alive() {
            break;
        }
        tokio::select! {
            biased;
            _ = active_notify.notified() => break,
            _ = &mut binding_invalidated => break,
            _ = stop.changed() => break,
            _ = writer.tx.closed() => {
                if !*stop.borrow() {
                    diagnostic.failed(writer.last_error.get().unwrap_or(io::ErrorKind::BrokenPipe));
                }
                break
            },
            _ = tick.tick(), if !reassembly.is_empty() || !peers.is_empty() => {
                let now = started.elapsed().as_millis() as u64;
                reassembly.expire(now);
                peers.retain(|_, seen| now.saturating_sub(*seen) < tp_timeout_ms);
            },
            result = &mut responder => {
                if let Err(error) = result {
                    diagnostic.failed(error.kind());
                }
                break;
            },
            data = incoming.receive(&mut input, &mut udp_batch) => {
                let chunk = match data {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        if error.kind() != io::ErrorKind::UnexpectedEof {
                            diagnostic.failed(error.kind());
                        }
                        break;
                    }
                };
                let dispatch_message = |m: Message,
                                            borrowed_payload: Option<&[u8]>,
                                            source: SocketAddr,
                                            received: Option<u64>,
                                            received_ms: u64,
                                            reassembly: &mut Reassembler<SocketAddr>,
                                            peers: &mut HashMap<
                                                SocketAddr,
                                                u64,
                                                someipx_runtime::FastBuildHasher,
                                            >,
                                            operation: &mut u64| {
                    let payload_len = borrowed_payload.map_or(m.payload.len(), <[u8]>::len);
                    let service = selected(&services, &m);
                    if let Some(service) = service {
                        ctx.record_network(&service.domain, payload_len);
                    }
                    let member = service.and_then(|s| {
                        s.methods
                            .iter()
                            .find(|x| x.id == m.method_id && x.transport == transport)
                    });
                    let ordinary = service
                        .and_then(|s| s.member_e2e(m.method_id))
                        .is_some_and(|c| !c.protection.profile.method());
                    // PRS_SOMEIP_00191: early-reject errors are standard unprotected SOME/IP ERROR frames.
                    let reject = |req: &Message, code| error(req, code);
                    let code = match (service, member) {
                        (None, _) => Some(return_code::UNKNOWN_SERVICE),
                        (Some(service), _) if service.major != m.interface_version => {
                            Some(return_code::WRONG_INTERFACE_VERSION)
                        }
                        (_, None) => Some(return_code::UNKNOWN_METHOD),
                        (_, Some(member))
                            if m.message_type & !message_type::TP_FLAG
                                != if member.fire_and_forget {
                                    message_type::REQUEST_NO_RETURN
                                } else {
                                    message_type::REQUEST
                                } =>
                        {
                            Some(return_code::WRONG_MESSAGE_TYPE)
                        }
                        _ => None,
                    };
                    if let Some(code) = code {
                        if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_LOOKUP) {
                            let dom = services.first().map_or("-", |s| s.domain.as_str());
                            log::warn!(
                                target: "network.ingress",
                                "stage=lookup domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} iface_ver={} rc=0x{code:02x}{}",
                                crate::execution::transport(&transport),
                                m.service_id,
                                m.method_id,
                                m.client_id,
                                m.session_id,
                                m.interface_version,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        if !configured_silent(service, m.method_id) {
                            let rejected_req = if let Some(slice) = borrowed_payload {
                                Message {
                                    payload: bytes::Bytes::copy_from_slice(slice),
                                    ..m
                                }
                            } else {
                                m
                            };
                            if let Some(response) = reject(&rejected_req, code) {
                                let _ = writer.send(
                                    vec![response.encode().unwrap_or_default()],
                                    source,
                                    WriteScope::Protocol,
                                );
                            }
                        }
                        return;
                    }
                    let cfg = TpConfig {
                        datagram_budget: budget,
                    };
                    let now = received_ms;
                    if !peers.contains_key(&source) && peers.len() >= UDP_PEERS {
                        peers.retain(|_, seen| now.saturating_sub(*seen) < tp_timeout_ms);
                        if peers.len() >= UDP_PEERS {
                            if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_PEER_CAP) {
                                let dom = services.first().map_or("-", |s| s.domain.as_str());
                                log::warn!(
                                    target: "network.ingress",
                                    "stage=peer_capacity domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} limit={UDP_PEERS}{}",
                                    crate::execution::transport(&transport),
                                    m.service_id,
                                    m.method_id,
                                    m.client_id,
                                    m.session_id,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            let rejected_req = if let Some(slice) = borrowed_payload {
                                Message {
                                    payload: bytes::Bytes::copy_from_slice(slice),
                                    ..m
                                }
                            } else {
                                m
                            };
                            if let Some(response) = reject(&rejected_req, return_code::NOT_READY) {
                                let _ = writer.send(
                                    vec![response.encode().unwrap_or_default()],
                                    source,
                                    WriteScope::Protocol,
                                );
                            }
                            return;
                        }
                    }
                    peers.insert(source, now);
                    let m = if datagram {
                        let is_tp = m.message_type & message_type::TP_FLAG != 0;
                        let (svc, method, cli, ses) =
                            (m.service_id, m.method_id, m.client_id, m.session_id);
                        let res = match borrowed_payload {
                            Some(slice) => reassembly.push_borrowed(source, m, slice, now),
                            None => reassembly.push(source, m, now),
                        };
                        match res {
                            Ok(Some(m)) => m,
                            Ok(None) => return,
                            Err(err) => {
                                if !is_tp {
                                    static BUDGET_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::data_path();
                                    if let Some(suppressed) = BUDGET_RATE.check() {
                                        let dom = services.first().map_or("-", |s| s.domain.as_str());
                                        log::warn!(
                                            target: "network.ingress",
                                            "stage=receive_budget domain={dom} transport={} peer={source} svc=0x{svc:04x} method=0x{method:04x} cli=0x{cli:04x} ses=0x{ses:04x} error={err:?}{}",
                                            crate::execution::transport(&transport),
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                }
                                return;
                            }
                        }
                    } else {
                        m
                    };
                    if m.message_type == message_type::REQUEST
                        && routes.borrow().len() >= UDP_PENDING_ROUTES
                    {
                        if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_ROUTE_CAP) {
                            let dom = services.first().map_or("-", |s| s.domain.as_str());
                            log::warn!(
                                target: "network.ingress",
                                "stage=route_capacity domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} limit={UDP_PENDING_ROUTES}{}",
                                crate::execution::transport(&transport),
                                m.service_id,
                                m.method_id,
                                m.client_id,
                                m.session_id,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        if let Some(response) = reject(&m, return_code::NOT_READY) {
                            let _ = writer.send(
                                vec![response.encode().unwrap_or_default()],
                                source,
                                WriteScope::Protocol,
                            );
                        }
                        return;
                    }
                    let wire_prefix = ordinary.then(|| m.protection_prefix());
                    let payload = m.payload.clone().into();
                    *operation += 1;
                    let op = *operation;
                    let route = (m.message_type == message_type::REQUEST).then(|| header(&m));
                    if let Some(original) = route {
                        let tp_separation = if datagram {
                            Duration::from_micros(u64::from(
                                service.unwrap().effective_tp_separation_time_us(
                                    m.method_id,
                                    domain_tp_separation_time_us,
                                ),
                            ))
                        } else {
                            Duration::ZERO
                        };
                        routes.borrow_mut().insert(
                            op,
                            ResponseRoute {
                                original,
                                target: source,
                                cfg,
                                tp_separation,
                                sample: None,
                            },
                        );
                    }
                    let dispatch = || {
                        runtime.handle_inbound(
                            &session,
                            Request {
                                id: op,
                                session: Some(*session),
                                command: Command::Call {
                                    service: key(service.unwrap()),
                                    method: m.method_id,
                                    payload,
                                    timeout_ms: 5000,
                                    fire_and_forget: m.message_type == message_type::REQUEST_NO_RETURN,
                                    wire_prefix,
                                },
                            },
                            someipx_ipc::RequestOrigin::Network {
                                peer: source,
                                transport: match transport {
                                    Transport::Udp => someipx_ipc::RequestTransport::Udp,
                                    Transport::Tcp => someipx_ipc::RequestTransport::Tcp,
                                    Transport::Tls => someipx_ipc::RequestTransport::Tls,
                                    Transport::Dtls => someipx_ipc::RequestTransport::Dtls,
                                },
                                client_id: m.client_id,
                                session_id: m.session_id,
                            },
                            received,
                        )
                    };
                    let sample = dispatch();
                    if let Some(sample) = sample
                        && let Some(entry) = routes.borrow_mut().get_mut(&op)
                    {
                        entry.sample = Some(sample);
                    }
                };
                match chunk {
                    ReceiveChunk::UdpBatch(mut batch_len) => {
                        let mut udp_burst = 0usize;
                        let mut saw_tp = false;
                        let mut fatal_read_error = false;
                        loop {
                            let received = trace.received();
                            let received_ms = started.elapsed().as_millis() as u64;
                            for slot_idx in 0..batch_len {
                                let (raw_slice, source) = udp_batch
                                    .as_ref()
                                    .expect("UDP batch allocated")
                                    .slot(slot_idx);
                                let Some(source) = source else {
                                    continue;
                                };
                                let single_frame = raw_slice.len() >= 16
                                    && (u32::from_be_bytes(raw_slice[4..8].try_into().unwrap())
                                        as usize)
                                        .checked_add(8)
                                        == Some(raw_slice.len());
                                if single_frame {
                                    match Message::decode_borrowed(
                                        raw_slice,
                                        usize::MAX,
                                        receive_return_code,
                                    ) {
                                        Ok((m, payload_slice)) => {
                                            if m.message_type & message_type::TP_FLAG != 0 {
                                                saw_tp = true;
                                            }
                                            dispatch_message(
                                                m,
                                                Some(payload_slice),
                                                source,
                                                received,
                                                received_ms,
                                                &mut reassembly,
                                                &mut peers,
                                                &mut operation,
                                            );
                                        }
                                        Err(e) => {
                                            log_decode_error(&transport, source, raw_slice, &e);
                                            let reply_allowed =
                                                reply_allowed_for_raw(&services, raw_slice);
                                            if let Some(m) = someipx_wire::malformed_request_response(
                                                raw_slice,
                                                &e,
                                                reply_allowed,
                                                receive_return_code,
                                            ) {
                                                let _ = writer.send(
                                                    vec![m.encode().unwrap_or_default()],
                                                    source,
                                                    WriteScope::Protocol,
                                                );
                                            }
                                        }
                                    }
                                } else {
                                    let mut offset = 0;
                                    let bytes = bytes::Bytes::copy_from_slice(raw_slice);
                                    for item in decode_datagram_owned(
                                        bytes.clone(),
                                        usize::MAX,
                                        receive_return_code,
                                    ) {
                                        let raw = &bytes[offset..];
                                        offset += if raw.len() >= 8 {
                                            (u32::from_be_bytes(raw[4..8].try_into().unwrap())
                                                as usize)
                                                .saturating_add(8)
                                                .min(raw.len())
                                        } else {
                                            raw.len()
                                        };
                                        match item {
                                            Ok(m) => {
                                                if m.message_type & message_type::TP_FLAG != 0 {
                                                    saw_tp = true;
                                                }
                                                dispatch_message(
                                                    m,
                                                    None,
                                                    source,
                                                    received,
                                                    received_ms,
                                                    &mut reassembly,
                                                    &mut peers,
                                                    &mut operation,
                                                );
                                            }
                                            Err(e) => {
                                                log_decode_error(&transport, source, raw, &e);
                                                let reply_allowed =
                                                    reply_allowed_for_raw(&services, raw);
                                                if let Some(m) =
                                                    someipx_wire::malformed_request_response(
                                                        raw,
                                                        &e,
                                                        reply_allowed,
                                                        receive_return_code,
                                                    )
                                                {
                                                    let _ = writer.send(
                                                        vec![m.encode().unwrap_or_default()],
                                                        source,
                                                        WriteScope::Protocol,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                udp_burst += 1;
                            }
                            let limit = if saw_tp { NETWORK_DATAGRAM_BURST } else { 16 };
                            let short_batch = udp_batch
                                .as_ref()
                                .is_some_and(someipx_transport::datagram::UdpRecvBatch::last_was_short);
                            if short_batch || udp_burst >= limit {
                                break;
                            }
                            let Reader::Udp(socket) = &incoming else {
                                break;
                            };
                            match udp_batch
                                .as_mut()
                                .expect("UDP batch allocated")
                                .try_recv_from_batch(socket, (limit - udp_burst).min(16))
                            {
                                Ok(next_len) => batch_len = next_len,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(error) => {
                                    if error.kind() != io::ErrorKind::UnexpectedEof {
                                        diagnostic.failed(error.kind());
                                    }
                                    fatal_read_error = true;
                                    break;
                                }
                            }
                        }
                        if fatal_read_error {
                            break;
                        }
                    }
                    ReceiveChunk::Single(received_data, source) => {
                        let received = trace.received();
                        let received_ms = started.elapsed().as_millis() as u64;
                        let mut failure = None;
                        let mut multi_messages: Vec<Message> = Vec::new();
                        if datagram {
                            let mut offset = 0;
                            let bytes: bytes::Bytes = received_data.into_bytes();
                            for item in decode_datagram_owned(
                                bytes.clone(),
                                usize::MAX,
                                receive_return_code,
                            ) {
                                let raw = &bytes[offset..];
                                offset += if raw.len() >= 8 {
                                    (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize)
                                        .saturating_add(8)
                                        .min(raw.len())
                                } else {
                                    raw.len()
                                };
                                match item {
                                    Ok(m) => multi_messages.push(m),
                                    Err(e) => {
                                        log_decode_error(&transport, source, raw, &e);
                                        let reply_allowed = reply_allowed_for_raw(&services, raw);
                                        if let Some(m) = someipx_wire::malformed_request_response(
                                            raw,
                                            &e,
                                            reply_allowed,
                                            receive_return_code,
                                        ) {
                                            let _ = writer.send(
                                                vec![m.encode().unwrap_or_default()],
                                                source,
                                                WriteScope::Protocol,
                                            );
                                        }
                                    }
                                }
                            }
                        } else {
                            multi_messages = match decoder.push(received_data.as_slice()) {
                                Ok(v) => v,
                                Err(e) => {
                                    failure = Some(e);
                                    decoder.take_valid_prefix()
                                }
                            };
                        }
                        for (index, m) in multi_messages.into_iter().enumerate() {
                            if !datagram && index % 32 == 31 {
                                tokio::task::yield_now().await;
                            }
                            dispatch_message(
                                m,
                                None,
                                source,
                                received,
                                received_ms,
                                &mut reassembly,
                                &mut peers,
                                &mut operation,
                            );
                        }
                        if let Some(error) = failure {
                            diagnostic.failed(io::ErrorKind::InvalidData);
                            log_decode_error(
                                &transport,
                                source,
                                decoder.failure_header().unwrap_or_default(),
                                &error,
                            );
                            if let Some(raw) = decoder.failure_header() {
                                let reply_allowed = reply_allowed_for_raw(&services, raw);
                                if let Some(m) = someipx_wire::malformed_request_response(
                                    raw,
                                    &error,
                                    reply_allowed,
                                    receive_return_code,
                                ) {
                                    let _ = writer.send(
                                        vec![m.encode().unwrap_or_default()],
                                        source,
                                        WriteScope::Protocol,
                                    );
                                }
                            }
                            break;
                        }
                    }
                }
            },
        }
    }
    // Stop accepting subscriptions immediately, before graceful output drain.
    writer.active.revoke();
    writer.flush().await;
}
#[allow(clippy::too_many_arguments)]
async fn tcp_connection(
    stream: Rc<tokio::net::TcpStream>,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
    ),
    writer: Writer,
    writes: mpsc::Receiver<WriteJob>,
    pre_registered: (RegistryGuard, Rc<Vec<EffectiveProvidedService>>),
) {
    let (tp_timeout_ms, receive_return_code, diagnostic) = settings;
    let mut tasks = JoinSet::new();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(stream_writer_inner(
        RcTcpWrite(stream.clone()),
        writes,
        write_active,
        false,
        Some(peer),
        Some(write_error),
    ));
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Tcp,
            peer,
            budget: usize::MAX,
            tp_timeout_ms,
            domain_tp_separation_time_us: 0,
            receive_return_code,
            diagnostic,
        },
        Reader::Tcp(stream, peer),
        writer,
        Some(pre_registered),
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
async fn tls_connection(
    stream: someipx_platform::async_security::TlsStream,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
        Binding,
    ),
) {
    let (tp_timeout_ms, receive_return_code, diagnostic, binding) = settings;
    diagnostic.ready(None, None);
    let (read, write) = someipx_platform::async_security::split_tls(stream, ());
    let (writer, writes) = Writer::channel(binding);
    let registry_guard = RegistryGuard {
        ctx: ctx.clone(),
        generation: ctx.daemon().next_gateway_generation(),
    };
    let initial_services = table.borrow().clone();
    diagnostic.services(initial_services.iter().map(key).collect());
    ctx.gateway().register(
        &initial_services,
        peer,
        &Transport::Tls,
        &writer,
        None,
        usize::MAX,
        0,
        registry_guard.generation,
    );
    let mut tasks = JoinSet::new();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(stream_writer_inner(
        write,
        writes,
        write_active,
        true,
        Some(peer),
        Some(write_error),
    ));
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Tls,
            peer,
            budget: usize::MAX,
            tp_timeout_ms,
            domain_tp_separation_time_us: 0,
            receive_return_code,
            diagnostic,
        },
        Reader::Stream(Box::new(read), peer),
        writer,
        Some((registry_guard, initial_services)),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_millis(50), tasks.join_next()).await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
#[cfg(unix)]
async fn dtls_connection(
    session: someipx_platform::async_dtls::Session,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        u32,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
        Binding,
    ),
) {
    let (tp_timeout_ms, domain_tp_separation_time_us, receive_return_code, diagnostic, binding) =
        settings;
    diagnostic.ready(Some(session.local_addr().unwrap_or(peer)), Some(peer));
    let budget = session.plaintext_budget();
    let (writer, writes) = Writer::channel(binding.clone());
    let mut tasks = JoinSet::new();
    let reader = session.clone();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(async move {
        datagram_writer_inner(
            &session,
            writes,
            write_active,
            binding,
            true,
            Some(write_error),
        )
        .await;
    });
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Dtls,
            peer,
            budget,
            tp_timeout_ms,
            domain_tp_separation_time_us,
            receive_return_code,
            diagnostic,
        },
        Reader::Dtls(reader, peer),
        writer,
        None,
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AcceptErrorAction {
    /// Peer aborted/reset before `accept` completed or syscall interrupted; keep listening.
    Retry,
    /// Descriptor or buffer exhaustion; back off briefly without dropping the listener.
    Backoff,
    /// Listener descriptor itself is invalid; stop this worker for recovery.
    Fatal,
}

fn classify_accept_error(error: &io::Error) -> AcceptErrorAction {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) {
        return AcceptErrorAction::Retry;
    }
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    ) {
        return AcceptErrorAction::Backoff;
    }
    AcceptErrorAction::Fatal
}

struct EndpointConfig {
    epoch: u64,
    interface: String,
    socket_buffers: someipx_config::SocketBuffers,
    socket_qos: someipx_config::SocketQos,
    tcp_keepalive: someipx_config::TcpKeepalive,
    multicast_ttl: Option<u8>,
    addr: SocketAddr,
    transport: Transport,
    budget: usize,
    profile: Option<someipx_config::SecurityProfile>,
    drain: bool,
    tp_timeout_ms: u64,
    tp_separation_time_us: u32,
    receive_return_code: someipx_wire::ReceiveReturnCode,
}
async fn endpoint(
    settings: EndpointConfig,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
) -> io::Result<()> {
    let result = endpoint_work(settings, table, ctx, stop, diagnostic.clone()).await;
    if let Err(error) = &result {
        diagnostic.failed(error.kind());
    }
    result
}
async fn endpoint_work(
    settings: EndpointConfig,
    table: Table,
    ctx: Rc<WorkerContext>,
    mut stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
) -> io::Result<()> {
    let EndpointConfig {
        epoch,
        interface,
        socket_buffers,
        socket_qos,
        tcp_keepalive,
        multicast_ttl,
        addr,
        transport,
        budget,
        profile,
        drain,
        tp_timeout_ms,
        tp_separation_time_us,
        receive_return_code,
    } = settings;
    let contexts = profile
        .as_ref()
        .map(|p| ctx.endpoints().security_profile(p))
        .transpose()?;
    let security = contexts.clone();
    let datagram = matches!(transport, Transport::Udp | Transport::Dtls);
    let secure = matches!(transport, Transport::Tls | Transport::Dtls);
    let endpoints = Arc::clone(ctx.endpoints());
    let endpoints_check = Arc::clone(&endpoints);
    let binding = Binding::new(endpoints, move || {
        endpoints_check.generation(addr, datagram, secure) == Some(epoch)
            && security
                .as_ref()
                .is_none_or(crate::endpoint_pool::SecurityContexts::current)
    });
    let mut children = JoinSet::new();
    match transport {
        Transport::Udp => {
            let raw = ctx.endpoints().udp(addr, false)?;
            crate::udp_diagnostics::observe(&diagnostic, &raw, socket_buffers);
            diagnostic.ready(Some(raw.local_addr()?), None);
            raw.set_nonblocking(true)?;
            if drain {
                drain_udp(&raw).await;
            }
            someipx_platform::set_multicast_interface(&raw, addr)?;
            let socket = Rc::new(tokio::net::UdpSocket::from_std(raw)?);
            let (writer, writes) = Writer::channel(binding.clone());
            let read = socket.clone();
            let write_active = writer.active.clone();
            let writer_binding = binding.clone();
            children.spawn_local(async move {
                datagram_writer(socket.as_ref(), writes, write_active, writer_binding, false).await;
            });
            connection_registered(
                ConnectionContext {
                    table,
                    ctx,
                    stop,
                    transport: Transport::Udp,
                    peer: addr,
                    budget,
                    tp_timeout_ms,
                    domain_tp_separation_time_us: tp_separation_time_us,
                    receive_return_code,
                    diagnostic,
                },
                Reader::Udp(read),
                writer,
                None,
            )
            .await;
        }
        Transport::Tcp | Transport::Tls => {
            let raw = ctx.endpoints().tcp(addr, transport == Transport::Tls)?;
            raw.set_nonblocking(true)?;
            if drain {
                for _ in 0..4096 {
                    match raw.accept() {
                        Ok(_) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::ConnectionAborted
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => break,
                    }
                    tokio::task::yield_now().await;
                }
            }
            let try_raw = if transport == Transport::Tcp {
                Some(raw.try_clone()?)
            } else {
                None
            };
            let listener = tokio::net::TcpListener::from_std(raw)?;
            diagnostic.ready(Some(listener.local_addr()?), None);
            let shared_children: Rc<RefCell<JoinSet<()>>> = Rc::new(RefCell::new(JoinSet::new()));
            let children_added = Rc::new(tokio::sync::Notify::new());
            let tcp_tuning = someipx_config::SocketTuning::new(socket_buffers.tcp(), socket_qos)
                .with_tcp_keepalive(tcp_keepalive);
            let admit_plain_tcp = {
                let shared_children = shared_children.clone();
                let children_added = children_added.clone();
                let table = table.clone();
                let ctx = ctx.clone();
                let stop = stop.clone();
                let binding = binding.clone();
                Rc::new(move |stream: tokio::net::TcpStream, peer: SocketAddr| {
                    if shared_children.borrow().len() >= 64 {
                        static TCP_CAP_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = TCP_CAP_RATE.check() {
                            let dom = table
                                .borrow()
                                .first()
                                .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                            log::warn!(
                                target: "network.listener",
                                "event=connection_cap_rejected domain={dom} transport=tcp local={addr} peer={peer} limit=64{}",
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        return;
                    }
                    let initial_services = table.borrow().clone();
                    let connection = ctx.connection(someipx_runtime::connections::Identity {
                        domain: initial_services
                            .first()
                            .map(|s| s.domain.clone())
                            .unwrap_or_default(),
                        services: initial_services.iter().map(key).collect(),
                        role: "inbound",
                        transport: "tcp",
                        local: Some(addr),
                        peer: Some(peer),
                        recoverable: false,
                    });
                    if let Err(error) =
                        someipx_platform::configure_async_tcp_stream(&stream, tcp_tuning)
                    {
                        connection.failed(error.kind());
                        return;
                    }
                    connection.ready(None, None);
                    connection.services(initial_services.iter().map(key).collect());
                    let stream = Rc::new(stream);
                    let (writer, writes) = Writer::channel(binding.clone());
                    let registry_guard = RegistryGuard {
                        ctx: ctx.clone(),
                        generation: ctx.daemon().next_gateway_generation(),
                    };
                    ctx.gateway().register(
                        &initial_services,
                        peer,
                        &Transport::Tcp,
                        &writer,
                        None,
                        usize::MAX,
                        0,
                        registry_guard.generation,
                    );
                    let was_empty = shared_children.borrow().is_empty();
                    shared_children.borrow_mut().spawn_local(tcp_connection(
                        stream,
                        peer,
                        table.clone(),
                        ctx.clone(),
                        stop.clone(),
                        (tp_timeout_ms, receive_return_code, connection),
                        writer,
                        writes,
                        (registry_guard, initial_services),
                    ));
                    if was_empty {
                        children_added.notify_one();
                    }
                })
            };
            let _tcp_hook_guard = try_raw.map(|try_raw| {
                let table = table.clone();
                let shared_children = shared_children.clone();
                let admit_plain_tcp = admit_plain_tcp.clone();
                let hook_ctx = ctx.clone();
                ctx.gateway().register_tcp_acceptor(
                    hook_ctx,
                    Rc::new(move |wanted: &ServiceKey| {
                        if !table.borrow().iter().any(|s| key(s) == *wanted) {
                            return;
                        }
                        for _ in 0..64 {
                            if shared_children.borrow().len() >= 64 {
                                break;
                            }
                            match try_raw.accept() {
                                Ok((std_stream, peer)) => {
                                    if std_stream.set_nonblocking(true).is_ok()
                                        && let Ok(stream) =
                                            tokio::net::TcpStream::from_std(std_stream)
                                    {
                                        admit_plain_tcp(stream, peer);
                                    }
                                }
                                Err(error)
                                    if error.kind() != io::ErrorKind::WouldBlock
                                        && classify_accept_error(&error)
                                            == AcceptErrorAction::Retry =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                    }),
                )
            });
            loop {
                let has_children = !shared_children.borrow().is_empty();
                tokio::select! {
                    biased;
                    _ = binding.wait_invalidated() => break,
                    _ = stop.changed() => break,
                    _ = children_added.notified(), if !has_children => {},
                    Some(joined) = std::future::poll_fn(|cx| shared_children.borrow_mut().poll_join_next(cx)), if has_children => {
                        if let Err(err) = joined && err.is_panic() {
                            log::error!(
                                target: "network.listener",
                                "event=inbound_connection_panicked transport={} local={addr}",
                                crate::execution::transport(&transport)
                            );
                        }
                    },
                    accepted = listener.accept() => {
                        let (stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(error) => match classify_accept_error(&error) {
                                AcceptErrorAction::Retry => continue,
                                AcceptErrorAction::Backoff => {
                                    static ACCEPT_BACKOFF_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::protocol();
                                    if let Some(suppressed) = ACCEPT_BACKOFF_RATE.check() {
                                        let dom = table
                                            .borrow()
                                            .first()
                                            .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                                        log::warn!(
                                            target: "network.listener",
                                            "event=tcp_accept_backoff domain={dom} transport={} local={addr} error={error}{}",
                                            crate::execution::transport(&transport),
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                    tokio::select! {
                                        biased;
                                        _ = binding.wait_invalidated() => break,
                                        _ = stop.changed() => break,
                                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                                    }
                                    continue;
                                }
                                AcceptErrorAction::Fatal => return Err(error),
                            },
                        };
                        if transport == Transport::Tcp {
                            admit_plain_tcp(stream, peer);
                            continue;
                        }
                        if shared_children.borrow().len() >= 64 {
                            static TLS_CAP_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = TLS_CAP_RATE.check() {
                                let dom = table
                                    .borrow()
                                    .first()
                                    .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                                log::warn!(
                                    target: "network.listener",
                                    "event=connection_cap_rejected domain={dom} transport=tls local={addr} peer={peer} limit=64{}",
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            continue;
                        }
                        let (table, child_ctx, child_stop, p, c, binding) = (
                            table.clone(),
                            ctx.clone(),
                            stop.clone(),
                            profile.clone(),
                            contexts.clone(),
                            binding.clone(),
                        );
                        let connection = ctx.connection(someipx_runtime::connections::Identity {
                            domain: table.borrow().first().map(|s| s.domain.clone()).unwrap_or_default(),
                            services: table.borrow().iter().map(key).collect(),
                            role: "inbound",
                            transport: "tls",
                            local: Some(addr),
                            peer: Some(peer),
                            recoverable: false,
                        });
                        shared_children.borrow_mut().spawn_local(async move {
                            connection.handshaking();
                            if let Some(acceptor) = c.and_then(|c| c.tls_server) {
                                match someipx_platform::async_security::tls_accept(
                                    &acceptor,
                                    stream,
                                    tcp_tuning,
                                    Duration::from_millis(p.unwrap().handshake_timeout_ms),
                                )
                                .await
                                {
                                    Ok(tls) => {
                                        tls_connection(
                                            tls,
                                            peer,
                                            table,
                                            child_ctx,
                                            child_stop,
                                            (tp_timeout_ms, receive_return_code, connection.clone(), binding),
                                        )
                                        .await
                                    }
                                    Err(error) => {
                                        connection.failed(error.kind());
                                        let dom = table.borrow().first().map(|s| s.domain.clone());
                                        child_ctx.runtime().record_flight_event(
                                            "security",
                                            "handshake_failed",
                                            dom.as_deref(),
                                            None,
                                            None,
                                            format!("transport=tls peer={peer} kind={:?}", error.kind()),
                                        );
                                        static TLS_ACCEPT_RATE: someipx_observability::RateLimiter =
                                            someipx_observability::RateLimiter::protocol();
                                        if let Some(suppressed) = TLS_ACCEPT_RATE.check() {
                                            log::warn!(
                                                target: "network.connection",
                                                "event=handshake_failed role=inbound domain={} transport=tls local={addr} peer={peer} kind={:?} detail={error}{}",
                                                dom.as_deref().unwrap_or("-"),
                                                error.kind(),
                                                someipx_observability::Suppressed(suppressed)
                                            );
                                        }
                                    }
                                }
                            } else {
                                connection.failed(io::ErrorKind::InvalidInput);
                            }
                        });
                    },
                }
            }
            drop(_tcp_hook_guard);
            shared_children.borrow_mut().abort_all();
            while std::future::poll_fn(|cx| shared_children.borrow_mut().poll_join_next(cx))
                .await
                .is_some()
            {}
        }
        Transport::Dtls => {
            #[cfg(unix)]
            {
                let raw = ctx.endpoints().udp(addr, true)?;
                crate::udp_diagnostics::observe(&diagnostic, &raw, socket_buffers);
                raw.set_nonblocking(true)?;
                if drain {
                    drain_udp(&raw).await;
                }
                let profile = profile.ok_or_else(|| invalid("DTLS profile"))?;
                let context = contexts
                    .unwrap()
                    .dtls_server
                    .ok_or_else(|| invalid("DTLS identity"))?;
                let mut listener = someipx_platform::async_dtls::Listener::new(raw, context)?;
                diagnostic.ready(Some(listener.local_addr()?), None);
                let peers = Rc::new(RefCell::new(std::collections::BTreeSet::new()));
                loop {
                    tokio::select! {
                        biased;
                        _ = binding.wait_invalidated() => break,
                        _ = stop.changed() => break,
                        Some(joined) = children.join_next(), if !children.is_empty() => {
                            if let Err(err) = joined && err.is_panic() {
                                log::error!(
                                    target: "network.listener",
                                    "event=inbound_connection_panicked transport=dtls local={addr}"
                                );
                            }
                        },
                        verified = listener.listen_verified() => {
                            let (verified_client, raw_peer) = verified?;
                            let peer = match someipx_platform::scope_socket_addr(raw_peer, &interface) {
                                Ok(scoped) => scoped,
                                Err(error) => {
                                    static DTLS_SCOPE_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::protocol();
                                    if let Some(suppressed) = DTLS_SCOPE_RATE.check() {
                                        log::warn!(
                                            target: "network.listener",
                                            "event=dtls_peer_scope_failed local={addr} peer={raw_peer} interface={interface} error={error}{}",
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                    continue;
                                }
                            };
                            if peers.borrow().len() >= 32 || !peers.borrow_mut().insert(peer) {
                                static DTLS_CAP_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = DTLS_CAP_RATE.check() {
                                    let dom = table
                                        .borrow()
                                        .first()
                                        .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                                    let reason = if peers.borrow().len() >= 32 {
                                        "peer_limit"
                                    } else {
                                        "duplicate_peer"
                                    };
                                    log::warn!(
                                        target: "network.listener",
                                        "event=connection_cap_rejected domain={dom} transport=dtls local={addr} peer={peer} reason={reason} active={} limit=32{}",
                                        peers.borrow().len(),
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                continue;
                            }
                            let raw = someipx_platform::bind_reusable_udp(
                                addr,
                                &interface,
                                someipx_config::SocketTuning::new(socket_buffers.udp(), socket_qos)
                                    .with_multicast_ttl(multicast_ttl),
                            )?;
                            let (table, child_ctx, child_stop, peers, binding) = (
                                table.clone(),
                                ctx.clone(),
                                stop.clone(),
                                peers.clone(),
                                binding.clone(),
                            );
                            let timeout = Duration::from_millis(profile.handshake_timeout_ms);
                            let connection=ctx.connection(someipx_runtime::connections::Identity{domain:table.borrow().first().map(|s|s.domain.clone()).unwrap_or_default(),services:table.borrow().iter().map(key).collect(),role:"inbound",transport:"dtls",local:Some(addr),peer:Some(peer),recoverable:false});
                            crate::udp_diagnostics::observe(&connection, &raw, socket_buffers);
                            connection.handshaking();
                            children.spawn_local(async move {
                                match someipx_platform::async_dtls::Session::accept_verified(verified_client,raw,peer,timeout,budget as u32).await {
                                    Ok(session)=>dtls_connection(session,peer,table,child_ctx,child_stop,(tp_timeout_ms,tp_separation_time_us,receive_return_code,connection.clone(),binding)).await,
                                    Err(error)=>{
                                        connection.failed(error.kind());
                                        let dom = table.borrow().first().map(|s| s.domain.clone());
                                        child_ctx.runtime().record_flight_event(
                                            "security",
                                            "handshake_failed",
                                            dom.as_deref(),
                                            None,
                                            None,
                                            format!("transport=dtls peer={peer} kind={:?}", error.kind()),
                                        );
                                        static DTLS_ACCEPT_RATE: someipx_observability::RateLimiter =
                                            someipx_observability::RateLimiter::protocol();
                                        if let Some(suppressed) = DTLS_ACCEPT_RATE.check() {
                                            log::warn!(
                                                target: "network.connection",
                                                "event=handshake_failed role=inbound domain={} transport=dtls local={addr} peer={peer} kind={:?} detail={error}{}",
                                                dom.as_deref().unwrap_or("-"),
                                                error.kind(),
                                                someipx_observability::Suppressed(suppressed)
                                            );
                                        }
                                    }
                                }
                                peers.borrow_mut().remove(&peer);
                            });
                        },
                    }
                }
            }
            #[cfg(not(unix))]
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DTLS backend unavailable",
            ));
        }
    }
    children.abort_all();
    while children.join_next().await.is_some() {}
    Ok(())
}
async fn drain_udp(socket: &std::net::UdpSocket) {
    let mut bytes = [0; 65536];
    for _ in 0..4096 {
        if socket.recv_from(&mut bytes).is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
}
type EndpointKey = (String, SocketAddr, Transport);
type DesiredEndpoint = (
    Vec<EffectiveProvidedService>,
    usize,
    Option<someipx_config::SecurityProfile>,
    u64,
    u32,
    someipx_wire::ReceiveReturnCode,
);
struct Worker {
    tp_timeout_ms: u64,
    tp_separation_time_us: u32,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    epoch: u64,
    security_generation: Option<u64>,
    table: Table,
    budget: usize,
    profile: Option<someipx_config::SecurityProfile>,
    stop: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
    diagnostic: someipx_runtime::connections::Connection,
}
pub fn start(
    ctx: Rc<WorkerContext>,
    configs: Configs,
    mut config_changes: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
    secure: bool,
) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut workers: BTreeMap<(String, SocketAddr, Transport), Worker> = BTreeMap::new();
        let mut used = BTreeMap::<(String, SocketAddr, Transport), u64>::new();
        let mut host_changes = ctx.host().changes();
        let mut binding_changes = ctx.endpoints().binding_changes();
        let mut pause_changes = ctx
            .runtime()
            .domain_pause_changes_for_shard(ctx.shard_index());
        let mut fallback = tokio::time::interval(Duration::from_millis(500));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut first = true;
        loop {
            if !first {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = config_changes.changed() => {},
                    _ = host_changes.changed() => {},
                    _ = binding_changes.changed() => {},
                    _ = pause_changes.changed() => {},
                    _ = fallback.tick() => {},
                }
            }
            first = false;
            if *shutdown.borrow() {
                break;
            }
            used.retain(|(_, addr, t), epoch| {
                ctx.endpoints().generation(
                    *addr,
                    matches!(t, Transport::Udp | Transport::Dtls),
                    secure,
                ) == Some(*epoch)
            });
            let effective = configs.borrow().effective().clone();
            let mut desired: BTreeMap<EndpointKey, DesiredEndpoint> = BTreeMap::new();
            for s in effective.services.values() {
                let Some(d) = effective.domains.get(&s.domain) else {
                    continue;
                };
                if !ctx.host().online(d) || ctx.runtime().is_domain_paused(&d.name) {
                    continue;
                }
                for (t, port) in [
                    (Transport::Udp, s.udp_port),
                    (Transport::Tcp, s.tcp_port),
                    (Transport::Tls, s.tcp_port),
                    (Transport::Dtls, s.udp_port),
                ] {
                    if matches!(t, Transport::Tls | Transport::Dtls) != secure {
                        continue;
                    }
                    let Some(port) = port else { continue };
                    if !s.methods.iter().any(|m| m.transport == t)
                        && !s.events.iter().any(|e| e.transport == t)
                    {
                        continue;
                    }
                    let p = s
                        .security
                        .as_ref()
                        .and_then(|n| effective.security_profiles.get(n))
                        .cloned();
                    let Ok(address) = someipx_platform::scope_socket_addr(
                        SocketAddr::new(d.address, port),
                        &d.interface,
                    ) else {
                        continue;
                    };
                    desired
                        .entry((d.name.clone(), address, t.clone()))
                        .or_insert_with(|| {
                            (
                                Vec::new(),
                                someipx_config::UDP_DATAGRAM_BUDGET,
                                p,
                                d.tp_reassembly_timeout_ms,
                                d.tp_separation_time_us,
                                crate::host::receive_return_code(d),
                            )
                        })
                        .0
                        .push(s.clone());
                }
            }
            let gone: Vec<_> = workers
                .keys()
                .filter(|k| {
                    !desired.contains_key(*k)
                        || ctx
                            .endpoints()
                            .generation(
                                k.1,
                                matches!(k.2, Transport::Udp | Transport::Dtls),
                                secure,
                            )
                            .is_none()
                })
                .cloned()
                .collect();
            for k in gone {
                if let Some(w) = workers.remove(&k) {
                    let _ = w.stop.send(true);
                    let _ = w.task.await;
                    w.diagnostic.abandon();
                }
            }
            for (
                k,
                (
                    services,
                    budget,
                    profile,
                    tp_timeout_ms,
                    tp_separation_time_us,
                    receive_return_code,
                ),
            ) in desired
            {
                let Some(epoch) = ctx.endpoints().generation(
                    k.1,
                    matches!(k.2, Transport::Udp | Transport::Dtls),
                    secure,
                ) else {
                    continue;
                };
                let security_generation = profile.as_ref().and_then(|p| {
                    ctx.endpoints()
                        .security_profile(p)
                        .ok()
                        .map(|c| c.context_generation)
                });
                if let Some(w) = workers.get(&k)
                    && w.epoch == epoch
                    && w.security_generation == security_generation
                    && w.tp_timeout_ms == tp_timeout_ms
                    && w.tp_separation_time_us == tp_separation_time_us
                    && w.receive_return_code == receive_return_code
                    && w.budget == budget
                    && w.profile == profile
                    && !w.task.is_finished()
                {
                    if **w.table.borrow() != services {
                        w.diagnostic.services(services.iter().map(key).collect());
                        *w.table.borrow_mut() = Rc::new(services);
                    }
                    continue;
                }
                if let Some(w) = workers.remove(&k) {
                    let abandoned = **w.table.borrow() != services;
                    let _ = w.stop.send(true);
                    let _ = w.task.await;
                    if abandoned {
                        w.diagnostic.abandon();
                    }
                }
                let (table, (tx, rx)) = (
                    Rc::new(RefCell::new(Rc::new(services))),
                    watch::channel(false),
                );
                let transport = k.2.clone();
                let drain = used.insert(k.clone(), epoch) == Some(epoch);
                let services = table.borrow().iter().map(key).collect::<Vec<_>>();
                let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
                    domain: services
                        .first()
                        .map(|k| k.domain.clone())
                        .unwrap_or_default(),
                    services,
                    role: "listener",
                    transport: crate::execution::transport(&transport),
                    local: Some(k.1),
                    peer: None,
                    recoverable: true,
                });
                let domain = &effective.domains[&k.0];
                let socket_qos = domain
                    .qos
                    .for_transport(&transport)
                    .merge_override(table.borrow().first().map(|s| s.qos).unwrap_or_default());
                let task = tokio::task::spawn_local(endpoint(
                    EndpointConfig {
                        epoch,
                        interface: domain.interface.clone(),
                        socket_buffers: domain.socket_buffers,
                        socket_qos,
                        tcp_keepalive: domain.tcp_keepalive,
                        multicast_ttl: domain.multicast_ttl,
                        addr: k.1,
                        transport,
                        budget,
                        profile: profile.clone(),
                        drain,
                        tp_timeout_ms,
                        tp_separation_time_us,
                        receive_return_code,
                    },
                    table.clone(),
                    ctx.clone(),
                    rx,
                    diagnostic.clone(),
                ));
                workers.insert(
                    k,
                    Worker {
                        tp_timeout_ms,
                        tp_separation_time_us,
                        receive_return_code,
                        epoch,
                        security_generation,
                        table,
                        budget,
                        profile,
                        stop: tx,
                        task,
                        diagnostic,
                    },
                );
            }
        }
        for w in workers.values() {
            let _ = w.stop.send(true);
        }
        for (_, w) in workers {
            let _ = w.task.await;
        }
    })
}

#[cfg(test)]
#[derive(Clone)]
pub(crate) struct GatedDatagramSocket {
    socket: Rc<tokio::net::UdpSocket>,
    pass_immediate: Rc<Cell<usize>>,
    released: Rc<Cell<bool>>,
    release_notify: Rc<tokio::sync::Notify>,
    entered_send: Rc<Cell<usize>>,
    retire_on_cancel: bool,
}

#[cfg(test)]
impl GatedDatagramSocket {
    pub(crate) async fn bind_gated(
        pass_immediate: usize,
        retire_on_cancel: bool,
    ) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        if pass_immediate > 0 {
            socket.writable().await?;
        }
        Ok(Self {
            socket: Rc::new(socket),
            pass_immediate: Rc::new(Cell::new(pass_immediate)),
            released: Rc::new(Cell::new(false)),
            release_notify: Rc::new(tokio::sync::Notify::new()),
            entered_send: Rc::new(Cell::new(0)),
            retire_on_cancel,
        })
    }

    pub(crate) fn entered_send(&self) -> usize {
        self.entered_send.get()
    }

    pub(crate) fn release(&self) {
        self.released.set(true);
        self.release_notify.notify_waiters();
    }
}

#[cfg(test)]
impl DatagramWrite for GatedDatagramSocket {
    fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
        let remaining = self.pass_immediate.get();
        if remaining > 0 {
            self.pass_immediate.set(remaining - 1);
            return Some(self.socket.try_send_to(bytes, target));
        }
        if !self.released.get() {
            return Some(Err(io::Error::from(io::ErrorKind::WouldBlock)));
        }
        Some(self.socket.try_send_to(bytes, target))
    }

    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.entered_send.set(self.entered_send.get() + 1);
        while !self.released.get() {
            self.release_notify.notified().await;
        }
        self.socket.send_to(bytes, target).await
    }

    fn cancellation_retires(&self) -> bool {
        self.retire_on_cancel
    }
}

#[cfg(test)]
pub(crate) async fn flush_datagram_job_for_test(mut job: WriteJob) -> io::Result<()> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    write_datagram_job(&socket, &mut job, &mut Vec::new()).await
}

#[cfg(test)]
pub(crate) async fn flush_datagram_job_with_gate_for_test(
    mut job: WriteJob,
    socket: &GatedDatagramSocket,
) -> io::Result<()> {
    write_datagram_job(socket, &mut job, &mut Vec::new()).await
}

#[cfg(test)]
pub(crate) async fn flush_stream_job_for_test<W: AsyncWrite + Unpin>(
    write: &mut W,
    mut job: WriteJob,
) -> io::Result<()> {
    write_stream_job(write, &mut job, false).await
}

#[cfg(test)]
#[path = "internal_tests/async_gateway_tests.rs"]
mod error_tests;

//! Bounded async writer queue, stream writer loop, and writer supersession state.

use super::{LivenessFlag, NotificationFailure, Reservation, invalid, peer_unreachable};
use crate::endpoint_pool::EndpointPool;
use someipx_config::Transport;
use someipx_ipc::ServiceKey;
use someipx_runtime::limits::*;
use someipx_wire::Message;
use someipx_wire::protocol::message_type;
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

pub(super) enum WriteScope {
    Traced(someipx_runtime::request_trace::RequestTrace, u64),
    Protocol,
    Publication(
        someipx_runtime::PublicationValidity,
        Vec<NotificationFailure>,
    ),
}

impl WriteScope {
    pub(super) fn writing(&self) {
        if let Self::Traced(t, id) = self {
            t.writing(*id);
        }
    }

    pub(super) fn sent(&self) {
        if let Self::Traced(t, id) = self {
            t.sent(*id);
        }
    }

    pub(super) fn valid(&self) -> bool {
        match self {
            Self::Protocol | Self::Traced(..) => true,
            Self::Publication(validity, participants) => {
                validity.is_valid()
                    && (participants.is_empty()
                        || participants.iter().any(|participant| (participant.valid)()))
            }
        }
    }

    pub(super) fn datagram_failed(&self, error: &io::Error) {
        if peer_unreachable(error)
            && let Self::Publication(_, failures) = self
        {
            for failure in failures {
                (failure.fail)();
            }
        }
    }

    pub(super) async fn invalidated(&self) {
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
pub(super) struct NotificationSession {
    pub(super) next: Rc<Cell<u16>>,
    pub(super) committed: Cell<bool>,
}

impl NotificationSession {
    pub(super) fn commit(&self) {
        if !self.committed.replace(true) {
            let value = self.next.get();
            self.next.set(if value == u16::MAX { 1 } else { value + 1 });
        }
    }
}

#[derive(Clone)]
pub(super) struct Binding {
    endpoints: Option<Arc<EndpointPool>>,
    check: Rc<dyn Fn() -> bool>,
}

impl Binding {
    pub(super) fn new(endpoints: Arc<EndpointPool>, check: impl Fn() -> bool + 'static) -> Self {
        Self {
            endpoints: Some(endpoints),
            check: Rc::new(check),
        }
    }

    #[cfg(test)]
    pub(super) fn from_fn(check: impl Fn() -> bool + 'static) -> Self {
        Self {
            endpoints: None,
            check: Rc::new(check),
        }
    }

    pub(super) fn is_valid(&self) -> bool {
        (self.check)()
    }

    pub(super) async fn wait_invalidated(&self) {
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

pub(super) enum WriteBody {
    Packets(Vec<bytes::Bytes>),
    Segments(Rc<[someipx_wire::Segment]>),
}

pub(crate) struct WriteJob {
    pub(super) binding: Binding,
    pub(super) scope: WriteScope,
    pub(super) notification: Option<NotificationSession>,
    pub(super) packets: Vec<bytes::Bytes>,
    pub(super) segments: Option<Rc<[someipx_wire::Segment]>>,
    pub(super) stream_header: Option<[u8; 16]>,
    pub(super) target: SocketAddr,
    pub(super) tp_separation: Duration,
    pub(super) _reservation: Reservation,
    pub(super) flushed: Option<tokio::sync::oneshot::Sender<()>>,
}

impl WriteJob {
    /// Logical SOME/IP stream identity `(target, service_id, method_id)` used to
    /// enforce FIFO serialization on paced TP streams (`PRS_SOMEIP_00742` /
    /// `PRS_SOMEIP_00750`): concurrent messages for the same logical stream wait
    /// behind an active paced TP burst instead of interleaving segments or
    /// overtaking out of order, while distinct streams proceed without blocking.
    pub(super) fn stream_key(&self) -> Option<(SocketAddr, u16, u16)> {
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
    pub(super) fn packet_count(&self) -> usize {
        self.segments
            .as_ref()
            .map_or(self.packets.len(), |segments| segments.len())
    }

    #[cfg(test)]
    pub(super) fn packet_bytes(&self, index: usize) -> Vec<u8> {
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

pub(super) struct AssociationGuard(pub(super) LivenessFlag);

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
pub(super) type SupersededKey = (ServiceKey, SocketAddr, Transport);

pub(crate) struct SupersessionState {
    pub(super) active: LivenessFlag,
    pub(super) keys: HashSet<SupersededKey>,
    pub(super) domain_bytes: usize,
}

impl SupersessionState {
    pub(super) fn mark_superseded(&mut self, key: &SupersededKey) {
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
    pub(super) binding: Binding,
    pub(super) tx: mpsc::Sender<WriteJob>,
    pub(super) bytes: Rc<Cell<usize>>,
    pub(super) active: LivenessFlag,
    pub(super) superseded: Rc<RefCell<SupersessionState>>,
    pub(super) notification_session: Rc<Cell<u16>>,
    pub(super) last_error: Rc<Cell<Option<io::ErrorKind>>>,
}

impl Writer {
    pub(super) fn channel(binding: Binding) -> (Self, mpsc::Receiver<WriteJob>) {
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

    pub(super) fn downgrade_superseded(&self) -> std::rc::Weak<RefCell<SupersessionState>> {
        Rc::downgrade(&self.superseded)
    }

    pub(crate) fn ready(&self) -> bool {
        self.binding.is_valid() && self.active.is_alive() && !self.tx.is_closed()
    }

    pub(super) fn send(
        &self,
        packets: Vec<Vec<u8>>,
        target: SocketAddr,
        scope: WriteScope,
    ) -> io::Result<()> {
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

    pub(super) fn send_message(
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
    pub(super) fn enqueue(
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

    pub(super) async fn flush(&self) {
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

pub(super) async fn write_stream_job<W: AsyncWrite + Unpin>(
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

/// Only arm a timer when an async write actually yields `Pending`.
pub(super) async fn with_lazy_timeout<F, T>(duration: Duration, future: F) -> io::Result<T>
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
pub(super) async fn stream_writer<W: AsyncWrite + Unpin>(
    write: W,
    writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    tls: bool,
) {
    stream_writer_inner(write, writes, active, tls, None, None).await;
}

pub(super) async fn stream_writer_inner<W: AsyncWrite + Unpin>(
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

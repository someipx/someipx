//! Datagram writer loop with TP separation-time pacing and per-stream FIFO ordering.

use super::writer::{AssociationGuard, Binding, WriteJob};
use super::{LivenessFlag, peer_unreachable};
use someipx_runtime::limits::*;
use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    rc::Rc,
};
use tokio::sync::mpsc;

pub(super) trait DatagramWrite {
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

fn encode_datagram_part<'a>(
    job: &'a WriteJob,
    session: Option<u16>,
    index: usize,
    scratch: &'a mut Vec<u8>,
) -> &'a [u8] {
    if let Some(segments) = &job.segments {
        segments[index].encode_notification_into(session, scratch);
        scratch
    } else if let Some(session) = session {
        scratch.clear();
        scratch.extend_from_slice(&job.packets[index]);
        scratch[10..12].copy_from_slice(&session.to_be_bytes());
        scratch
    } else {
        &job.packets[index]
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
    let bytes = encode_datagram_part(job, session, index, scratch);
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

pub(super) async fn write_datagram_job(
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
        let bytes = encode_datagram_part(job, session, index, scratch);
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

pub(super) fn continue_after_datagram_error_with(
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

pub(super) fn continue_after_datagram_error(target: SocketAddr, error: &io::Error) -> bool {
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

struct DatagramWriterState {
    scratch: Vec<u8>,
    send_rate: someipx_observability::KeyedRateLimiter<8>,
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: park paced multi-segment TP
    // jobs between segments so distinct services/members/targets sharing this
    // endpoint never inherit head-of-line delay, while strictly serializing
    // subsequent messages on the SAME `(target, service_id, method_id)` stream
    // in FIFO order so TP sessions never interleave or overtake each other.
    paced: Vec<PacedWriteJob>,
    deferred: HashMap<DatagramStreamKey, VecDeque<(u64, WriteJob)>>,
    pending_flushes: Vec<(u64, tokio::sync::oneshot::Sender<()>)>,
    fatal_on_any_error: bool,
    last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>,
}

impl DatagramWriterState {
    fn new(fatal_on_any_error: bool, last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>) -> Self {
        Self {
            scratch: Vec::with_capacity(1416),
            send_rate: someipx_observability::KeyedRateLimiter::data_path(),
            paced: Vec::new(),
            deferred: HashMap::new(),
            pending_flushes: Vec::new(),
            fatal_on_any_error,
            last_error,
        }
    }

    fn is_fatal_error(&self, target: SocketAddr, error: &io::Error, job_binding: &Binding) -> bool {
        if self.fatal_on_any_error {
            if let Some(cell) = &self.last_error {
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
        !continue_after_datagram_error_with(&self.send_rate, target, error)
    }

    /// Deliver flushes whose preceding paced and deferred jobs have all completed.
    fn deliver_ready_flushes(&mut self) {
        let mut ready_flushes = Vec::new();
        let mut idx = 0;
        while idx < self.pending_flushes.len() {
            let fseq = self.pending_flushes[idx].0;
            let has_older_paced = self.paced.iter().any(|p| p.seq < fseq);
            let has_older_deferred = self
                .deferred
                .values()
                .any(|q| q.iter().any(|(s, _)| *s < fseq));
            if !has_older_paced && !has_older_deferred {
                ready_flushes.push(self.pending_flushes.swap_remove(idx).1);
            } else {
                idx += 1;
            }
        }
        for tx in ready_flushes {
            let _ = tx.send(());
        }
    }

    /// Start sending `job` immediately (unpaced runs to completion; paced sends
    /// segment 0 and parks the remainder in `paced`). Returns `Ok(started_paced)`
    /// or `Err(())` when a fatal writer error requires shutting down the writer.
    async fn dispatch_job(
        &mut self,
        socket: &impl DatagramWrite,
        seq: u64,
        mut job: WriteJob,
        stream_key: Option<DatagramStreamKey>,
    ) -> Result<bool, ()> {
        if !job.binding.is_valid() {
            return Err(());
        }
        let total = job
            .segments
            .as_ref()
            .map_or(job.packets.len(), |segments| segments.len());
        if total == 0 {
            if let Some(flushed) = job.flushed.take() {
                if self.paced.is_empty() && self.deferred.is_empty() {
                    let _ = flushed.send(());
                } else {
                    self.pending_flushes.push((seq, flushed));
                }
            }
            return Ok(false);
        }
        job.scope.writing();
        let pace_tp = total > 1 && !job.tp_separation.is_zero();
        if !pace_tp {
            if let Err(error) = write_datagram_job(socket, &mut job, &mut self.scratch).await {
                if self.is_fatal_error(job.target, &error, &job.binding) {
                    return Err(());
                }
            } else {
                job.scope.sent();
            }
            if let Some(flushed) = job.flushed {
                let _ = flushed.send(());
            }
            return Ok(false);
        }
        let session = job.notification.as_ref().map(|n| n.next.get());
        match send_single_datagram_part(socket, &job, session, 0, &mut self.scratch).await {
            Ok(true) => {
                let next_send = tokio::time::Instant::now() + job.tp_separation;
                self.paced.push(PacedWriteJob {
                    seq,
                    stream_key,
                    job,
                    session,
                    index: 1,
                    total,
                    next_send,
                });
                Ok(true)
            }
            Ok(false) => {
                if let Some(flushed) = job.flushed {
                    let _ = flushed.send(());
                }
                Ok(false)
            }
            Err(error) => {
                if self.is_fatal_error(job.target, &error, &job.binding) {
                    return Err(());
                }
                if let Some(flushed) = job.flushed {
                    let _ = flushed.send(());
                }
                Ok(false)
            }
        }
    }

    async fn drain_deferred_stream(
        &mut self,
        socket: &impl DatagramWrite,
        key: Option<DatagramStreamKey>,
    ) -> Result<(), ()> {
        let Some(key) = key else {
            return Ok(());
        };
        loop {
            let next_item = self.deferred.get_mut(&key).and_then(VecDeque::pop_front);
            if self.deferred.get(&key).is_some_and(VecDeque::is_empty) {
                self.deferred.remove(&key);
            }
            let Some((next_seq_item, next_job)) = next_item else {
                break;
            };
            if self
                .dispatch_job(socket, next_seq_item, next_job, Some(key))
                .await?
            {
                break;
            }
        }
        Ok(())
    }

    async fn advance_due_paced(&mut self, socket: &impl DatagramWrite) -> Result<(), ()> {
        let now = tokio::time::Instant::now();
        let mut i = 0;
        let mut completed_streams: Vec<Option<DatagramStreamKey>> = Vec::new();
        while i < self.paced.len() {
            if !self.paced[i].job.binding.is_valid() {
                return Err(());
            }
            if !self.paced[i].job.scope.valid() {
                let cancelled = self.paced.swap_remove(i);
                if let Some(flushed) = cancelled.job.flushed {
                    let _ = flushed.send(());
                }
                completed_streams.push(cancelled.stream_key);
                continue;
            }
            if self.paced[i].next_send > now {
                i += 1;
                continue;
            }
            let idx = self.paced[i].index;
            let session = self.paced[i].session;
            match send_single_datagram_part(
                socket,
                &self.paced[i].job,
                session,
                idx,
                &mut self.scratch,
            )
            .await
            {
                Ok(true) => {
                    if idx + 1 >= self.paced[i].total {
                        let finished = self.paced.swap_remove(i);
                        finished.job.scope.sent();
                        if let Some(flushed) = finished.job.flushed {
                            let _ = flushed.send(());
                        }
                        completed_streams.push(finished.stream_key);
                    } else {
                        self.paced[i].index = idx + 1;
                        self.paced[i].next_send =
                            tokio::time::Instant::now() + self.paced[i].job.tp_separation;
                        i += 1;
                    }
                }
                Ok(false) => {
                    let cancelled = self.paced.swap_remove(i);
                    if let Some(flushed) = cancelled.job.flushed {
                        let _ = flushed.send(());
                    }
                    completed_streams.push(cancelled.stream_key);
                }
                Err(error) => {
                    let target = self.paced[i].job.target;
                    let job_binding = self.paced[i].job.binding.clone();
                    let failed = self.paced.swap_remove(i);
                    if self.is_fatal_error(target, &error, &job_binding) {
                        return Err(());
                    }
                    if let Some(flushed) = failed.job.flushed {
                        let _ = flushed.send(());
                    }
                    completed_streams.push(failed.stream_key);
                }
            }
        }
        for key in completed_streams {
            self.drain_deferred_stream(socket, key).await?;
        }
        Ok(())
    }
}

pub(super) async fn datagram_writer(
    socket: &impl DatagramWrite,
    writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    binding: Binding,
    fatal_on_any_error: bool,
) {
    datagram_writer_inner(socket, writes, active, binding, fatal_on_any_error, None).await;
}

pub(super) async fn datagram_writer_inner(
    socket: &impl DatagramWrite,
    mut writes: mpsc::Receiver<WriteJob>,
    active: LivenessFlag,
    binding: Binding,
    fatal_on_any_error: bool,
    last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>,
) {
    let _association = AssociationGuard(active);
    let mut state = DatagramWriterState::new(fatal_on_any_error, last_error);
    let mut next_seq = 0u64;
    let mut writes_closed = false;
    let binding_invalidated = binding.wait_invalidated();
    tokio::pin!(binding_invalidated);

    enum Wake {
        BindingEnded,
        Closed,
        Incoming,
        PacedDue,
    }

    loop {
        state.deliver_ready_flushes();
        if writes_closed && state.paced.is_empty() && state.deferred.is_empty() {
            break;
        }
        if !binding.is_valid() {
            return;
        }
        let earliest = state.paced.iter().map(|p| p.next_send).min();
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
                    && state.paced.iter().any(|p| p.stream_key == Some(key))
                {
                    state.deferred.entry(key).or_default().push_back((seq, job));
                    continue;
                }
                if state
                    .dispatch_job(socket, seq, job, stream_key)
                    .await
                    .is_err()
                {
                    return;
                }
            }
            Wake::PacedDue => {
                if state.advance_due_paced(socket).await.is_err() {
                    return;
                }
            }
        }
    }
}

//! Datagram writer loop with TP separation-time pacing and per-stream FIFO ordering.

use super::writer::{
    AssociationGuard, Binding, WriteJob, drive_until_invalidated, with_lazy_timeout,
};
use super::{LivenessFlag, peer_unreachable};
use crate::stream_send::PacedScheduler;
use someipx_runtime::limits::*;
use std::{cell::Cell, io, net::SocketAddr, rc::Rc};
use tokio::{sync::mpsc, time::Instant};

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
    let immediate = loop {
        match socket.try_send(bytes, job.target) {
            Some(Err(ref error)) if error.kind() == io::ErrorKind::Interrupted => continue,
            other => break other,
        }
    };
    let sent = match immediate {
        Some(Err(ref error)) if error.kind() == io::ErrorKind::WouldBlock => None,
        Some(result) => Some(result),
        None => None,
    };
    let sent = match sent {
        Some(result) => result,
        None => {
            let send_fut = async {
                loop {
                    match socket.send(bytes, job.target).await {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        other => return other,
                    }
                }
            };
            match drive_until_invalidated(
                &job.binding,
                &job.scope,
                with_lazy_timeout(NETWORK_WRITE_TIMEOUT, send_fut),
            )
            .await
            {
                Some(result) => result,
                None => {
                    if !job.binding.is_valid() {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "endpoint binding ended during write",
                        ));
                    }
                    if socket.cancellation_retires() {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "secure publication withdrawn during write",
                        ));
                    }
                    return Ok(false);
                }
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
        if let Some(segments) = &job.segments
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
        if !send_single_datagram_part(socket, job, session, index, scratch).await? {
            break;
        }
        index += 1;
        if total > 1 && index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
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
    if error.kind() != io::ErrorKind::WouldBlock {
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
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
}

pub(super) fn continue_after_datagram_error(target: SocketAddr, error: &io::Error) -> bool {
    continue_after_datagram_error_with(&UDP_SEND_RATE, target, error)
}

type DatagramStreamKey = (SocketAddr, u16, u16);

struct PacedWriteJob {
    seq: u64,
    job: WriteJob,
    session: Option<u16>,
    index: usize,
    total: usize,
}

struct DatagramWriterState {
    scratch: Vec<u8>,
    send_rate: someipx_observability::KeyedRateLimiter<8>,
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: park paced multi-segment TP
    // jobs between segments so distinct services/members/targets sharing this
    // endpoint never inherit head-of-line delay, while strictly serializing
    // subsequent messages on the SAME `(target, service_id, method_id)` stream
    // in FIFO order so TP sessions never interleave or overtake each other.
    scheduler: PacedScheduler<DatagramStreamKey, PacedWriteJob, (u64, WriteJob)>,
    pending_flushes: Vec<(u64, tokio::sync::oneshot::Sender<()>)>,
    fatal_on_any_error: bool,
    last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>,
}

impl DatagramWriterState {
    fn new(fatal_on_any_error: bool, last_error: Option<Rc<Cell<Option<io::ErrorKind>>>>) -> Self {
        Self {
            scratch: Vec::with_capacity(1416),
            send_rate: someipx_observability::KeyedRateLimiter::data_path(),
            scheduler: PacedScheduler::new(),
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
            let has_older_paced = self.scheduler.paced.iter().any(|p| p.state.seq < fseq);
            let has_older_deferred = self
                .scheduler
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
    /// segment 0 and parks the remainder in `scheduler`). Returns `Ok(started_paced)`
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
                if self.scheduler.is_empty() {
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
                let next_send = Instant::now() + job.tp_separation;
                self.scheduler.push_paced(
                    stream_key,
                    next_send,
                    PacedWriteJob {
                        seq,
                        job,
                        session,
                        index: 1,
                        total,
                    },
                );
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
        while let Some((next_seq_item, next_job)) = self.scheduler.pop_deferred(&key) {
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
        let now = Instant::now();
        let mut i = 0;
        let mut completed_streams: Vec<Option<DatagramStreamKey>> = Vec::new();
        while i < self.scheduler.paced.len() {
            if !self.scheduler.paced[i].state.job.binding.is_valid() {
                return Err(());
            }
            if !self.scheduler.paced[i].state.job.scope.valid() {
                let cancelled = self.scheduler.paced.swap_remove(i);
                if let Some(flushed) = cancelled.state.job.flushed {
                    let _ = flushed.send(());
                }
                completed_streams.push(cancelled.stream_key);
                continue;
            }
            if self.scheduler.paced[i].next_send > now {
                i += 1;
                continue;
            }
            let idx = self.scheduler.paced[i].state.index;
            let session = self.scheduler.paced[i].state.session;
            match send_single_datagram_part(
                socket,
                &self.scheduler.paced[i].state.job,
                session,
                idx,
                &mut self.scratch,
            )
            .await
            {
                Ok(true) => {
                    if idx + 1 >= self.scheduler.paced[i].state.total {
                        let finished = self.scheduler.paced.swap_remove(i);
                        finished.state.job.scope.sent();
                        if let Some(flushed) = finished.state.job.flushed {
                            let _ = flushed.send(());
                        }
                        completed_streams.push(finished.stream_key);
                    } else {
                        self.scheduler.paced[i].state.index = idx + 1;
                        self.scheduler.paced[i].next_send =
                            Instant::now() + self.scheduler.paced[i].state.job.tp_separation;
                        i += 1;
                    }
                }
                Ok(false) => {
                    let cancelled = self.scheduler.paced.swap_remove(i);
                    if let Some(flushed) = cancelled.state.job.flushed {
                        let _ = flushed.send(());
                    }
                    completed_streams.push(cancelled.stream_key);
                }
                Err(error) => {
                    let target = self.scheduler.paced[i].state.job.target;
                    let job_binding = self.scheduler.paced[i].state.job.binding.clone();
                    let failed = self.scheduler.paced.swap_remove(i);
                    if self.is_fatal_error(target, &error, &job_binding) {
                        return Err(());
                    }
                    if let Some(flushed) = failed.state.job.flushed {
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
    let paced_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(binding_invalidated, paced_sleep);
    let mut armed_deadline: Option<Instant> = None;

    enum Wake {
        BindingEnded,
        Closed,
        Incoming,
        PacedDue,
    }

    loop {
        state.deliver_ready_flushes();
        if writes_closed && state.scheduler.is_empty() {
            break;
        }
        if !binding.is_valid() {
            return;
        }
        let earliest = state.scheduler.earliest_deadline();
        if earliest != armed_deadline {
            if let Some(deadline) = earliest {
                paced_sleep.as_mut().reset(deadline);
            }
            armed_deadline = earliest;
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
            _ = &mut paced_sleep, if earliest.is_some() => {
                armed_deadline = None;
                Wake::PacedDue
            }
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
                    && state.scheduler.has_active_stream(&key)
                {
                    state.scheduler.defer(key, (seq, job));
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

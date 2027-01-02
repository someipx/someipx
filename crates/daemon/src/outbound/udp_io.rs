//! Outbound UDP socket abstraction, datagram decode/reassembly helpers, and batch transmit I/O.

use super::{
    Event, Readiness, SendJob, failure, known_tp, pending_key_of, protocol, remaining, while_bound,
};
use crate::stream_send::PacedScheduler;
use someipx_config::ServiceContract;
use someipx_runtime::limits::*;
use someipx_wire::protocol::{HEADER_BYTES, message_type};
use someipx_wire::{Message, Reassembler, decode_datagram, segment_parts};
use std::{cell::Cell, io, rc::Rc, sync::Weak as SyncWeak};
#[cfg(test)]
use std::{cell::RefCell, collections::VecDeque};
use tokio::{sync::mpsc, time::Instant};

/// Preserve the bounded FIFO send while incomplete TP messages continue to
/// expire. Cancelling and recreating the send on each tick could lose its slot.
pub(super) async fn deliver_datagram_event(
    event: Event,
    sender: &mpsc::Sender<Event>,
    reassembly: &mut Reassembler,
    origin: Instant,
    expiry: &mut tokio::time::Interval,
) -> Result<(), mpsc::error::SendError<Event>> {
    let event = match sender.try_send(event) {
        Ok(()) => return Ok(()),
        Err(mpsc::error::TrySendError::Full(event)) => event,
        Err(mpsc::error::TrySendError::Closed(event)) => return Err(mpsc::error::SendError(event)),
    };
    let send = sender.send(event);
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result,
            // PRS_SOMEIP_00379 applies even when the application cannot yet
            // accept a complete response or its resource-rejection event.
            _ = expiry.tick() => reassembly.expire(origin.elapsed().as_millis() as u64),
        }
    }
}

pub(super) const UDP_BATCH_SIZE: usize = 16;

// A short recvmmsg does not imply Pending: the next datagram may already
// be ready. Bound consecutive work even when every receive completes inline
// so the same reactor can drain SDK session queues.
#[derive(Default)]
pub(super) struct ReceiveBurst {
    pub(super) count: usize,
    pub(super) saw_tp: bool,
}

impl ReceiveBurst {
    pub(super) fn capacity(&self) -> usize {
        let limit = if self.saw_tp {
            NETWORK_DATAGRAM_BURST
        } else {
            UDP_BATCH_SIZE
        };
        (limit - self.count).min(UDP_BATCH_SIZE)
    }

    pub(super) async fn account(&mut self, count: usize, saw_tp: bool) {
        self.count += count;
        self.saw_tp |= saw_tp;
        if self.capacity() == 0 {
            *self = Self::default();
            tokio::task::yield_now().await;
        }
    }
}

/// Process every message in this receive batch before a downstream await.
/// Otherwise a queued prefix could move a later TP segment's reception time.
#[allow(clippy::too_many_arguments)]
pub(super) fn datagram_batch_events(
    mut frames: &[&[u8]],
    receive_return_code: someipx_wire::ReceiveReturnCode,
    members: &parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>,
    reassembly: &mut Reassembler,
    origin: Instant,
    received_at: Instant,
    diagnostic: &someipx_runtime::connections::Connection,
    out: &mut Vec<Event>,
) -> bool {
    let received_ms = received_at.duration_since(origin).as_millis() as u64;
    let mut saw_tp = false;
    while let Some((&raw, rest)) = frames.split_first() {
        frames = rest;
        let single_frame = raw.len() >= HEADER_BYTES
            && (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize).checked_add(8)
                == Some(raw.len());
        if !single_frame {
            saw_tp |= datagram_events(
                decode_datagram(raw, usize::MAX, receive_return_code),
                members,
                reassembly,
                origin,
                received_at,
                diagnostic,
                out,
            );
            continue;
        }
        let (header, payload) = match Message::decode_borrowed(raw, usize::MAX, receive_return_code)
        {
            Ok(decoded) => decoded,
            Err(error) => {
                diagnostic.decode_failure(&error);
                continue;
            }
        };
        let is_tp = header.message_type & message_type::TP_FLAG != 0;
        saw_tp |= is_tp;
        if is_tp && !known_tp(members, &header) {
            continue;
        }
        let fields = Message {
            payload: Default::default(),
            ..header
        };
        match reassembly.push_borrowed(1, header, payload, received_ms) {
            Ok(Some(message)) => out.push(Event::Message(message, received_at)),
            Ok(None) if !frames.is_empty() => {
                // Connected UDP fixes the peer. Equal frame size and identical
                // SOME/IP header imply the same validated member, session and code.
                let mut bodies = [&[][..]; UDP_BATCH_SIZE - 1];
                let mut count = 0;
                for (body, next) in bodies.iter_mut().zip(frames) {
                    if next.len() != raw.len() || next[..HEADER_BYTES] != raw[..HEADER_BYTES] {
                        break;
                    }
                    *body = &next[HEADER_BYTES..];
                    count += 1;
                }
                let used = reassembly.extend_contiguous(1, &fields, &bodies[..count], received_ms);
                frames = &frames[used..];
            }
            Err(someipx_wire::Error::ResourceExhausted) => out.push(Event::Rejected(
                fields,
                protocol(someipx_wire::Error::ResourceExhausted),
                received_at,
            )),
            Ok(None) | Err(_) => {}
        }
    }
    saw_tp
}

pub(super) fn datagram_events(
    messages: Vec<Result<Message, someipx_wire::Error>>,
    members: &parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>,
    reassembly: &mut Reassembler,
    origin: Instant,
    received_at: Instant,
    diagnostic: &someipx_runtime::connections::Connection,
    out: &mut Vec<Event>,
) -> bool {
    let received_ms = received_at.duration_since(origin).as_millis() as u64;
    let mut saw_tp = false;
    for frame in messages {
        let message = match frame {
            Ok(message) => message,
            Err(error) => {
                diagnostic.decode_failure(&error);
                continue;
            }
        };
        let is_tp = message.message_type & message_type::TP_FLAG != 0;
        if is_tp {
            saw_tp = true;
            if !known_tp(members, &message) {
                continue;
            }
        }
        let header_fields = (
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
            message.interface_version,
            message.message_type,
            message.return_code,
        );
        match reassembly.push(1, message, received_ms) {
            Ok(Some(message)) => out.push(Event::Message(message, received_at)),
            Err(someipx_wire::Error::ResourceExhausted) => out.push(Event::Rejected(
                Message {
                    service_id: header_fields.0,
                    method_id: header_fields.1,
                    client_id: header_fields.2,
                    session_id: header_fields.3,
                    interface_version: header_fields.4,
                    message_type: header_fields.5,
                    return_code: header_fields.6,
                    payload: Default::default(),
                },
                protocol(someipx_wire::Error::ResourceExhausted),
                received_at,
            )),
            _ => {}
        }
    }
    saw_tp
}

pub(super) struct PacedSendJob {
    pub(super) job: SendJob,
    pub(super) segments: Vec<someipx_wire::Segment>,
    pub(super) next_index: usize,
}

pub(super) trait OutboundDatagramSink {
    async fn send_segment(
        &mut self,
        job: &SendJob,
        segment: &someipx_wire::Segment,
        bytes: &mut Vec<u8>,
    ) -> io::Result<Instant>;

    async fn send_unpaced(
        &mut self,
        job: &SendJob,
        segments: &[someipx_wire::Segment],
        bytes: &mut Vec<u8>,
    ) -> io::Result<Instant> {
        let mut last = Instant::now();
        for segment in segments {
            last = self.send_segment(job, segment, bytes).await?;
        }
        Ok(last)
    }

    fn is_recoverable_timeout(&self, err: &io::Error) -> bool;
}

impl OutboundDatagramSink for UdpWriteHandle {
    async fn send_segment(
        &mut self,
        job: &SendJob,
        segment: &someipx_wire::Segment,
        bytes: &mut Vec<u8>,
    ) -> io::Result<Instant> {
        send_udp_segment(self, job, segment, bytes).await
    }

    async fn send_unpaced(
        &mut self,
        job: &SendJob,
        segments: &[someipx_wire::Segment],
        bytes: &mut Vec<u8>,
    ) -> io::Result<Instant> {
        write_udp_request_unpaced(self, job, segments, bytes).await
    }

    fn is_recoverable_timeout(&self, err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::TimedOut
    }
}

enum DispatchOutcome {
    Done,
    StartedPaced,
    StopWriter,
}

struct DatagramWriterState<S> {
    sink: S,
    bytes: Vec<u8>,
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: pace multi-segment TP jobs
    // per message without blocking distinct `(service_id, method_id)` streams,
    // while keeping same-stream messages strictly FIFO so TP sessions never
    // interleave or overtake each other on the wire.
    scheduler: PacedScheduler<(u16, u16), PacedSendJob, SendJob>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
}

impl<S: OutboundDatagramSink> DatagramWriterState<S> {
    fn sync_busy(&self) {
        self.busy.set(!self.scheduler.is_empty());
    }

    async fn fail_writer(&self, e: io::Error) {
        self.sync_busy();
        self.writer_readiness.fail(e.kind(), &e.to_string());
        let _ = self.tx.send(Event::Failed(e)).await;
    }

    async fn dispatch_job(&mut self, job: SendJob) -> DispatchOutcome {
        if job.cancelled.get() || Instant::now() >= job.deadline {
            return DispatchOutcome::Done;
        }
        self.busy.set(true);
        let segments: Vec<_> = match segment_parts(&job.message, &job.cfg).map_err(protocol) {
            Ok(parts) => parts.collect(),
            Err(e) => {
                self.fail_writer(e).await;
                return DispatchOutcome::StopWriter;
            }
        };
        if segments.len() <= 1 || job.tp_separation.is_zero() {
            let result = self
                .sink
                .send_unpaced(&job, &segments, &mut self.bytes)
                .await;
            self.sync_busy();
            match result {
                Ok(sent_at) => {
                    job.mark_written_at(sent_at);
                    if job.ff
                        && self
                            .tx
                            .send(Event::Sent(pending_key_of(&job.message), job.job_id))
                            .await
                            .is_err()
                    {
                        return DispatchOutcome::StopWriter;
                    }
                    DispatchOutcome::Done
                }
                Err(e) if self.sink.is_recoverable_timeout(&e) => {
                    // Only this request missed its own deadline; keep shared association alive.
                    DispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    DispatchOutcome::StopWriter
                }
            }
        } else {
            match self
                .sink
                .send_segment(&job, &segments[0], &mut self.bytes)
                .await
            {
                Ok(_) => {
                    let key = (job.message.service_id, job.message.method_id);
                    let next_send = Instant::now() + job.tp_separation;
                    self.scheduler.push_paced(
                        Some(key),
                        next_send,
                        PacedSendJob {
                            job,
                            segments,
                            next_index: 1,
                        },
                    );
                    self.busy.set(true);
                    DispatchOutcome::StartedPaced
                }
                Err(e) if self.sink.is_recoverable_timeout(&e) => {
                    self.sync_busy();
                    DispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    DispatchOutcome::StopWriter
                }
            }
        }
    }

    async fn drain_deferred(&mut self, key: (u16, u16)) -> bool {
        while let Some(job) = self.scheduler.pop_deferred(&key) {
            match self.dispatch_job(job).await {
                DispatchOutcome::StartedPaced => break,
                DispatchOutcome::Done => {}
                DispatchOutcome::StopWriter => return false,
            }
        }
        self.sync_busy();
        true
    }

    async fn advance_due_paced(&mut self) -> bool {
        let now = Instant::now();
        let mut i = 0;
        let mut completed_keys: Vec<(u16, u16)> = Vec::new();
        while i < self.scheduler.paced.len() {
            if self.scheduler.paced[i].state.job.cancelled.get()
                || now >= self.scheduler.paced[i].state.job.deadline
            {
                let removed = self.scheduler.paced.swap_remove(i);
                if let Some(key) = removed.stream_key {
                    completed_keys.push(key);
                }
                continue;
            }
            if self.scheduler.paced[i].next_send > now {
                i += 1;
                continue;
            }
            let idx = self.scheduler.paced[i].state.next_index;
            let result = self
                .sink
                .send_segment(
                    &self.scheduler.paced[i].state.job,
                    &self.scheduler.paced[i].state.segments[idx],
                    &mut self.bytes,
                )
                .await;
            match result {
                Ok(sent_at) => {
                    if idx + 1 >= self.scheduler.paced[i].state.segments.len() {
                        let finished = self.scheduler.paced.swap_remove(i);
                        // A TP request is complete only after its final datagram.
                        finished.state.job.mark_written_at(sent_at);
                        if finished.state.job.ff
                            && self
                                .tx
                                .send(Event::Sent(
                                    pending_key_of(&finished.state.job.message),
                                    finished.state.job.job_id,
                                ))
                                .await
                                .is_err()
                        {
                            self.sync_busy();
                            return false;
                        }
                        if let Some(key) = finished.stream_key {
                            completed_keys.push(key);
                        }
                    } else {
                        self.scheduler.paced[i].state.next_index = idx + 1;
                        self.scheduler.paced[i].next_send =
                            Instant::now() + self.scheduler.paced[i].state.job.tp_separation;
                        i += 1;
                    }
                }
                Err(e) if self.sink.is_recoverable_timeout(&e) => {
                    // Only this paced request missed its own deadline; keep shared association alive.
                    let removed = self.scheduler.paced.swap_remove(i);
                    if let Some(key) = removed.stream_key {
                        completed_keys.push(key);
                    }
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    return false;
                }
            }
        }
        for key in completed_keys {
            if !self.drain_deferred(key).await {
                return false;
            }
        }
        self.sync_busy();
        true
    }
}

pub(super) async fn run_outbound_datagram_writer<S: OutboundDatagramSink>(
    sink: S,
    mut jobs: mpsc::Receiver<SendJob>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
) {
    let mut state = DatagramWriterState {
        sink,
        bytes: Vec::new(),
        scheduler: PacedScheduler::new(),
        busy,
        tx,
        writer_readiness,
    };
    enum Wake {
        Incoming(Option<SendJob>),
        PacedDue,
    }
    let paced_sleep = tokio::time::sleep_until(Instant::now());
    tokio::pin!(paced_sleep);
    let mut armed_deadline: Option<Instant> = None;
    loop {
        let earliest = state.scheduler.earliest_deadline();
        if earliest != armed_deadline {
            if let Some(deadline) = earliest {
                paced_sleep.as_mut().reset(deadline);
            }
            armed_deadline = earliest;
        }
        let wake = tokio::select! {
            incoming = jobs.recv() => Wake::Incoming(incoming),
            _ = &mut paced_sleep, if earliest.is_some() => {
                armed_deadline = None;
                Wake::PacedDue
            }
        };
        match wake {
            Wake::Incoming(None) => break,
            Wake::Incoming(Some(job)) => {
                if job.cancelled.get() || Instant::now() >= job.deadline {
                    continue;
                }
                let key = (job.message.service_id, job.message.method_id);
                if state.scheduler.has_active_stream(&key) {
                    state.scheduler.defer(key, job);
                    state.busy.set(true);
                    continue;
                }
                if matches!(state.dispatch_job(job).await, DispatchOutcome::StopWriter) {
                    break;
                }
            }
            Wake::PacedDue => {
                if !state.advance_due_paced().await {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct UdpSendStats {
    pub(super) direct_sends: Cell<usize>,
    pub(super) direct_would_block: Cell<usize>,
    pub(super) queued_jobs: Cell<usize>,
    pub(super) batch_calls: Cell<usize>,
    pub(super) batch_segments: Cell<usize>,
    pub(super) batch_would_block: Cell<usize>,
    pub(super) single_segment_sends: Cell<usize>,
    pub(super) async_writable_waits: Cell<usize>,
    pub(super) writable_fd_registrations: Cell<usize>,
    pub(super) yields: Cell<usize>,
}

#[cfg(test)]
#[derive(Default)]
pub(super) struct UdpTestFaults {
    pub(super) try_send_would_block: usize,
    pub(super) try_send_error: Option<io::ErrorKind>,
    pub(super) batch_plan: VecDeque<io::Result<usize>>,
}

#[derive(Clone)]
enum UdpSocketKind {
    Local(Rc<tokio::net::UdpSocket>),
    #[cfg(unix)]
    Offloaded(Rc<std::net::UdpSocket>),
}

#[derive(Clone)]
pub(super) struct UdpSocketHandle {
    kind: UdpSocketKind,
    #[cfg(test)]
    pub(super) stats: Rc<UdpSendStats>,
    #[cfg(test)]
    pub(super) faults: Rc<RefCell<UdpTestFaults>>,
}

impl UdpSocketHandle {
    pub(super) fn local(socket: Rc<tokio::net::UdpSocket>) -> Self {
        Self {
            kind: UdpSocketKind::Local(socket),
            #[cfg(test)]
            stats: Rc::new(UdpSendStats::default()),
            #[cfg(test)]
            faults: Rc::new(RefCell::new(UdpTestFaults::default())),
        }
    }

    #[cfg(unix)]
    pub(super) fn offloaded(socket: Rc<std::net::UdpSocket>) -> Self {
        Self {
            kind: UdpSocketKind::Offloaded(socket),
            #[cfg(test)]
            stats: Rc::new(UdpSendStats::default()),
            #[cfg(test)]
            faults: Rc::new(RefCell::new(UdpTestFaults::default())),
        }
    }

    #[cfg(test)]
    pub(super) fn is_local(&self) -> bool {
        matches!(self.kind, UdpSocketKind::Local(_))
    }

    pub(super) fn local_socket(&self) -> Option<&Rc<tokio::net::UdpSocket>> {
        match &self.kind {
            UdpSocketKind::Local(socket) => Some(socket),
            #[cfg(unix)]
            UdpSocketKind::Offloaded(_) => None,
        }
    }

    fn raw_try_send(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let result = match &self.kind {
                UdpSocketKind::Local(socket) => socket.try_send(buf),
                #[cfg(unix)]
                UdpSocketKind::Offloaded(raw) => raw.send(buf),
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    pub(super) fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        {
            let mut faults = self.faults.borrow_mut();
            if let Some(kind) = faults.try_send_error.take() {
                return Err(io::Error::new(kind, "injected udp try_send error"));
            }
            if faults.try_send_would_block > 0 {
                faults.try_send_would_block -= 1;
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
        self.raw_try_send(buf)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn try_send_segments(
        &self,
        segments: &[someipx_wire::Segment],
    ) -> Option<io::Result<usize>> {
        if segments.len() <= 1 {
            return None;
        }
        #[cfg(test)]
        if let Some(scripted) = self.faults.borrow_mut().batch_plan.pop_front() {
            return Some(match scripted {
                Err(e) => Err(e),
                Ok(0) => Ok(0),
                Ok(cap) => {
                    let count = cap.min(segments.len());
                    #[cfg(target_os = "linux")]
                    if count >= 2 {
                        return match &self.kind {
                            UdpSocketKind::Local(socket) => {
                                someipx_transport::datagram::try_send_segments(
                                    socket.as_ref(),
                                    None,
                                    &segments[..count],
                                    None,
                                )
                            }
                            UdpSocketKind::Offloaded(raw) => {
                                someipx_transport::datagram::try_send_segments(
                                    raw.as_ref(),
                                    None,
                                    &segments[..count],
                                    None,
                                )
                            }
                        };
                    }
                    let mut scratch = Vec::new();
                    let mut sent = 0;
                    for segment in &segments[..count] {
                        segment.encode_into(&mut scratch);
                        match self.raw_try_send(&scratch) {
                            Ok(n) if n == scratch.len() => sent += 1,
                            Ok(_) => {
                                return Some(if sent == 0 {
                                    Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"))
                                } else {
                                    Ok(sent)
                                });
                            }
                            Err(e) => {
                                return Some(if sent == 0 { Err(e) } else { Ok(sent) });
                            }
                        }
                    }
                    Ok(sent)
                }
            });
        }
        #[cfg(target_os = "linux")]
        {
            match &self.kind {
                UdpSocketKind::Local(socket) => someipx_transport::datagram::try_send_segments(
                    socket.as_ref(),
                    None,
                    segments,
                    None,
                ),
                UdpSocketKind::Offloaded(raw) => someipx_transport::datagram::try_send_segments(
                    raw.as_ref(),
                    None,
                    segments,
                    None,
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

pub(super) struct UdpWriteHandle {
    pub(super) socket: UdpSocketHandle,
    // Registered with WRITABLE interest only on first WouldBlock so the
    // domain reactor never receives EPOLLIN wakeups for offloaded sockets.
    #[cfg(unix)]
    writable: Option<tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>>,
}

impl UdpWriteHandle {
    pub(super) fn new(socket: UdpSocketHandle) -> Self {
        Self {
            socket,
            #[cfg(unix)]
            writable: None,
        }
    }

    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.socket.try_send(buf)
    }

    #[cfg(any(target_os = "linux", test))]
    fn try_send_segments(&self, segments: &[someipx_wire::Segment]) -> Option<io::Result<usize>> {
        self.socket.try_send_segments(segments)
    }

    pub(super) async fn send(
        &mut self,
        buf: &[u8],
        deadline: Instant,
    ) -> io::Result<(Instant, usize)> {
        #[cfg(test)]
        self.socket
            .stats
            .async_writable_waits
            .set(self.socket.stats.async_writable_waits.get() + 1);
        match &self.socket.kind {
            UdpSocketKind::Local(socket) => loop {
                socket.writable().await?;
                let before_send = Instant::now();
                if before_send >= deadline {
                    return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
                }
                match socket.try_send(buf) {
                    Ok(n) => return Ok((before_send, n)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            },
            #[cfg(unix)]
            UdpSocketKind::Offloaded(raw) => {
                if self.writable.is_none() {
                    let dup = raw.try_clone()?;
                    self.writable = Some(tokio::io::unix::AsyncFd::with_interest(
                        std::os::unix::io::OwnedFd::from(dup),
                        tokio::io::Interest::WRITABLE,
                    )?);
                    #[cfg(test)]
                    self.socket
                        .stats
                        .writable_fd_registrations
                        .set(self.socket.stats.writable_fd_registrations.get() + 1);
                }
                let fd = self.writable.as_ref().unwrap();
                loop {
                    let mut guard = fd.writable().await?;
                    let before_send = Instant::now();
                    if before_send >= deadline {
                        return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
                    }
                    match raw.send(buf) {
                        Ok(n) => return Ok((before_send, n)),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

pub(super) async fn send_udp_segment(
    write: &mut UdpWriteHandle,
    job: &SendJob,
    segment: &someipx_wire::Segment,
    bytes: &mut Vec<u8>,
) -> io::Result<Instant> {
    if !job.binding.binding_current() {
        return Err(failure(
            io::ErrorKind::ConnectionAborted,
            "association binding changed during I/O",
        ));
    }
    remaining(job.deadline)?;
    segment.encode_into(bytes);
    // Capture the send timestamp immediately before the succeeding transmit
    // syscall so an offloaded receiver on another CPU core cannot observe the
    // peer's reply with a monotonic timestamp earlier than `pending.sent`.
    let before_send = Instant::now();
    if before_send >= job.deadline {
        return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
    }
    let (sent_at, sent) = match write.try_send(bytes) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::time::timeout_at(
            job.deadline,
            while_bound(&job.binding, write.send(bytes, job.deadline)),
        )
        .await
        .map_err(|_| failure(io::ErrorKind::TimedOut, "UDP send deadline"))??,
        other => (before_send, other?),
    };
    if sent != bytes.len() {
        return Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"));
    }
    #[cfg(test)]
    write
        .socket
        .stats
        .single_segment_sends
        .set(write.socket.stats.single_segment_sends.get() + 1);
    Ok(sent_at)
}

pub(super) async fn write_udp_request_unpaced(
    write: &mut UdpWriteHandle,
    job: &SendJob,
    segments: &[someipx_wire::Segment],
    bytes: &mut Vec<u8>,
) -> io::Result<Instant> {
    let total = segments.len();
    let mut index = 0;
    let mut last_sent_at = Instant::now();
    while index < total {
        if !job.binding.binding_current() {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "association binding changed during I/O",
            ));
        }
        remaining(job.deadline)?;
        #[cfg(any(target_os = "linux", test))]
        if total > 1 {
            let burst_end =
                (((index / NETWORK_DATAGRAM_BURST) + 1) * NETWORK_DATAGRAM_BURST).min(total);
            let before_batch = Instant::now();
            if let Some(batch) = write.try_send_segments(&segments[index..burst_end]) {
                match batch {
                    Ok(sent) if sent > 0 => {
                        #[cfg(test)]
                        {
                            write
                                .socket
                                .stats
                                .batch_calls
                                .set(write.socket.stats.batch_calls.get() + 1);
                            write
                                .socket
                                .stats
                                .batch_segments
                                .set(write.socket.stats.batch_segments.get() + sent);
                        }
                        index += sent;
                        if index == total {
                            last_sent_at = before_batch;
                        }
                        if index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
                            #[cfg(test)]
                            write
                                .socket
                                .stats
                                .yields
                                .set(write.socket.stats.yields.get() + 1);
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        #[cfg(test)]
                        write
                            .socket
                            .stats
                            .batch_would_block
                            .set(write.socket.stats.batch_would_block.get() + 1);
                    }
                    Err(e) => return Err(e),
                    Ok(_) => {
                        return Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"));
                    }
                }
            }
        }
        last_sent_at = send_udp_segment(write, job, &segments[index], bytes).await?;
        index += 1;
        if index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
            // Yield between bursts, never between the final send and
            // its timestamp: a fast response is gated by that timestamp.
            #[cfg(test)]
            write
                .socket
                .stats
                .yields
                .set(write.socket.stats.yields.get() + 1);
            tokio::task::yield_now().await;
        }
    }
    Ok(last_sent_at)
}

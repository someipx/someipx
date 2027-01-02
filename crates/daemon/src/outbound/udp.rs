//! Outbound UDP receiver offload, receive loop, and paced TP writer loop.

use super::udp_io::{
    PacedSendJob, ReceiveBurst, UDP_BATCH_SIZE, UdpSocketHandle, UdpWriteHandle,
    datagram_batch_events, deliver_datagram_event, send_udp_segment, write_udp_request_unpaced,
};
use super::{
    Connection, Event, Readiness, SendJob, SharedMembers, failure, pending_key_of, protocol,
};
use someipx_runtime::limits::*;
use someipx_wire::{Reassembler, segment_parts};
#[cfg(unix)]
use std::sync::Arc;
use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    io,
    rc::Rc,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::Instant,
};

#[cfg(unix)]
pub(crate) struct UdpReceiverTask {
    pub(super) registered: oneshot::Sender<io::Result<()>>,
    pub(super) socket: std::net::UdpSocket,
    pub(super) members: SharedMembers,
    pub(super) tp_timeout_ms: u64,
    pub(super) receive_return_code: someipx_wire::ReceiveReturnCode,
    pub(super) diagnostic: someipx_runtime::connections::Connection,
    pub(super) reader_tx: mpsc::Sender<Event>,
}

#[cfg(unix)]
pub(crate) async fn run_udp_receiver(
    task: UdpReceiverTask,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    if task.registered.is_closed() || *stop.borrow() {
        return;
    }
    let socket = match tokio::net::UdpSocket::from_std(task.socket) {
        Ok(socket) => socket,
        Err(e) => {
            let _ = task.registered.send(Err(e));
            return;
        }
    };
    if task.registered.send(Ok(())).is_err() {
        return;
    }
    tokio::select! {
        _ = stop.changed() => {},
        _ = datagram_receive_loop(
            &socket,
            task.members,
            task.tp_timeout_ms,
            task.receive_return_code,
            task.diagnostic,
            task.reader_tx,
            None,
        ) => {},
    }
}

pub(super) async fn datagram_receive_loop(
    read: &tokio::net::UdpSocket,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    receiver: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Option<Readiness>,
) {
    let mut batch = someipx_transport::datagram::UdpRecvBatch::new();
    let mut ready_events = Vec::with_capacity(8);
    let decoder_diagnostic = receiver.clone();
    let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
    receiver.observe_datagram_budget(&receive_budget);
    let mut reassembly =
        Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms)
            .observe_failures(move |_, id, failure| receiver.reassembly_failure(None, id, failure));
    let start = Instant::now();
    let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
    let mut burst = ReceiveBurst::default();
    loop {
        if burst.saw_tp {
            // Keep multi-segment TP bursts on recvmmsg instead of dropping
            // back to single-datagram try_recv after a partial read.
            batch.clear_short();
        }
        let received = tokio::select! {
            _ = reader_tx.closed() => break,
            _ = expiry.tick(), if !reassembly.is_empty() => {
                reassembly.expire(start.elapsed().as_millis() as u64);
                continue;
            },
            received = batch.recv_batch(read, burst.capacity()) => received,
        };
        match received {
            Ok(batch_len) => {
                let received_at = Instant::now();
                ready_events.clear();
                let mut frames = [&[][..]; UDP_BATCH_SIZE];
                for (idx, frame) in frames[..batch_len].iter_mut().enumerate() {
                    *frame = batch.slot(idx).0;
                }
                let saw_tp = datagram_batch_events(
                    &frames[..batch_len],
                    receive_return_code,
                    &members,
                    &mut reassembly,
                    start,
                    received_at,
                    &decoder_diagnostic,
                    &mut ready_events,
                );
                for event in ready_events.drain(..) {
                    if deliver_datagram_event(
                        event,
                        &reader_tx,
                        &mut reassembly,
                        start,
                        &mut expiry,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                burst.account(batch_len, saw_tp).await;
            }
            Err(e) => {
                if let Some(readiness) = &reader_readiness {
                    readiness.fail(e.kind(), &e.to_string());
                }
                let _ = deliver_datagram_event(
                    Event::Failed(e),
                    &reader_tx,
                    &mut reassembly,
                    start,
                    &mut expiry,
                )
                .await;
                break;
            }
        }
    }
}

enum UdpDispatchOutcome {
    Done,
    StartedPaced,
    StopWriter,
}

struct UdpWriterState {
    write: UdpWriteHandle,
    bytes: Vec<u8>,
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: pace multi-segment TP jobs
    // per message without blocking distinct `(service_id, method_id)` streams,
    // while keeping same-stream messages strictly FIFO so TP sessions never
    // interleave or overtake each other on the wire.
    paced: Vec<PacedSendJob>,
    deferred: HashMap<(u16, u16), VecDeque<SendJob>>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
}

impl UdpWriterState {
    fn sync_busy(&self) {
        self.busy
            .set(!self.paced.is_empty() || !self.deferred.is_empty());
    }

    async fn fail_writer(&self, e: io::Error) {
        self.sync_busy();
        self.writer_readiness.fail(e.kind(), &e.to_string());
        let _ = self.tx.send(Event::Failed(e)).await;
    }

    async fn dispatch_job(&mut self, job: SendJob) -> UdpDispatchOutcome {
        if job.cancelled.get() || Instant::now() >= job.deadline {
            return UdpDispatchOutcome::Done;
        }
        self.busy.set(true);
        let segments: Vec<_> = match segment_parts(&job.message, &job.cfg).map_err(protocol) {
            Ok(parts) => parts.collect(),
            Err(e) => {
                self.fail_writer(e).await;
                return UdpDispatchOutcome::StopWriter;
            }
        };
        if segments.len() <= 1 || job.tp_separation.is_zero() {
            let result =
                write_udp_request_unpaced(&mut self.write, &job, &segments, &mut self.bytes).await;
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
                        return UdpDispatchOutcome::StopWriter;
                    }
                    UdpDispatchOutcome::Done
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    // Only this request missed its own deadline; keep shared socket alive.
                    UdpDispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    UdpDispatchOutcome::StopWriter
                }
            }
        } else {
            let result =
                send_udp_segment(&mut self.write, &job, &segments[0], &mut self.bytes).await;
            match result {
                Ok(_) => {
                    let next_send = tokio::time::Instant::now() + job.tp_separation;
                    self.paced.push(PacedSendJob {
                        job,
                        segments,
                        next_index: 1,
                        next_send,
                    });
                    self.busy.set(true);
                    UdpDispatchOutcome::StartedPaced
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    self.sync_busy();
                    UdpDispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    UdpDispatchOutcome::StopWriter
                }
            }
        }
    }

    async fn drain_deferred(&mut self, key: (u16, u16)) -> bool {
        loop {
            let next_job = self.deferred.get_mut(&key).and_then(VecDeque::pop_front);
            if self.deferred.get(&key).is_some_and(VecDeque::is_empty) {
                self.deferred.remove(&key);
            }
            let Some(job) = next_job else {
                break;
            };
            match self.dispatch_job(job).await {
                UdpDispatchOutcome::StartedPaced => break,
                UdpDispatchOutcome::Done => {}
                UdpDispatchOutcome::StopWriter => return false,
            }
        }
        self.sync_busy();
        true
    }

    async fn advance_due_paced(&mut self) -> bool {
        let now = tokio::time::Instant::now();
        let mut i = 0;
        let mut completed_keys: Vec<(u16, u16)> = Vec::new();
        while i < self.paced.len() {
            if self.paced[i].job.cancelled.get() || now >= self.paced[i].job.deadline {
                let removed = self.paced.swap_remove(i);
                completed_keys.push((
                    removed.job.message.service_id,
                    removed.job.message.method_id,
                ));
                continue;
            }
            if self.paced[i].next_send > now {
                i += 1;
                continue;
            }
            let idx = self.paced[i].next_index;
            let result = send_udp_segment(
                &mut self.write,
                &self.paced[i].job,
                &self.paced[i].segments[idx],
                &mut self.bytes,
            )
            .await;
            match result {
                Ok(sent_at) => {
                    if idx + 1 >= self.paced[i].segments.len() {
                        let finished = self.paced.swap_remove(i);
                        let key = (
                            finished.job.message.service_id,
                            finished.job.message.method_id,
                        );
                        // A TP request is complete only after its final datagram.
                        finished.job.mark_written_at(sent_at);
                        if finished.job.ff
                            && self
                                .tx
                                .send(Event::Sent(
                                    pending_key_of(&finished.job.message),
                                    finished.job.job_id,
                                ))
                                .await
                                .is_err()
                        {
                            self.sync_busy();
                            return false;
                        }
                        completed_keys.push(key);
                    } else {
                        self.paced[i].next_index = idx + 1;
                        self.paced[i].next_send =
                            tokio::time::Instant::now() + self.paced[i].job.tp_separation;
                        i += 1;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    // Only this paced request missed its own deadline; keep shared socket alive.
                    let removed = self.paced.swap_remove(i);
                    completed_keys.push((
                        removed.job.message.service_id,
                        removed.job.message.method_id,
                    ));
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

async fn run_udp_writer_loop(
    write: UdpWriteHandle,
    mut jobs: mpsc::Receiver<SendJob>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
) {
    let mut state = UdpWriterState {
        write,
        bytes: Vec::new(),
        paced: Vec::new(),
        deferred: HashMap::new(),
        busy,
        tx,
        writer_readiness,
    };
    enum Wake {
        Incoming(Option<SendJob>),
        PacedDue,
    }
    loop {
        let earliest = state.paced.iter().map(|p| p.next_send).min();
        let wake = tokio::select! {
            incoming = jobs.recv() => Wake::Incoming(incoming),
            _ = async {
                match earliest {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            }, if earliest.is_some() => Wake::PacedDue,
        };
        match wake {
            Wake::Incoming(None) => break,
            Wake::Incoming(Some(job)) => {
                if job.cancelled.get() || Instant::now() >= job.deadline {
                    continue;
                }
                let key = (job.message.service_id, job.message.method_id);
                if state
                    .paced
                    .iter()
                    .any(|p| (p.job.message.service_id, p.job.message.method_id) == key)
                {
                    state.deferred.entry(key).or_default().push_back(job);
                    state.busy.set(true);
                    continue;
                }
                if matches!(
                    state.dispatch_job(job).await,
                    UdpDispatchOutcome::StopWriter
                ) {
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

pub(super) async fn datagram(
    socket: std::net::UdpSocket,
    budget: usize,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
    #[cfg(unix)] offload: Option<(&crate::context::DaemonContext, usize, Instant)>,
) -> io::Result<Connection> {
    let local_addr = socket.local_addr()?;
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let local =
        |raw| tokio::net::UdpSocket::from_std(raw).map(|s| UdpSocketHandle::local(Rc::new(s)));
    #[cfg(unix)]
    let udp = if let Some((daemon, target_worker, deadline)) = offload
        && let Ok(raw) = socket.try_clone()
    {
        let (registered, registration) = oneshot::channel();
        let task = UdpReceiverTask {
            registered,
            socket,
            members: Arc::clone(&members),
            tp_timeout_ms,
            receive_return_code,
            diagnostic: diagnostic.clone(),
            reader_tx: tx.clone(),
        };
        match daemon.spawn_udp_receiver(target_worker, task) {
            Ok(()) => {
                // Queue admission only transfers ownership. Do not publish a
                // writable association until its reader is registered.
                tokio::time::timeout_at(deadline, registration)
                    .await
                    .map_err(|_| {
                        failure(
                            io::ErrorKind::TimedOut,
                            "UDP receiver registration deadline",
                        )
                    })?
                    .map_err(|_| {
                        failure(
                            io::ErrorKind::ConnectionAborted,
                            "UDP receiver stopped before registration",
                        )
                    })??;
                UdpSocketHandle::offloaded(Rc::new(raw))
            }
            Err(task) => local(task.socket)?,
        }
    } else {
        local(socket)?
    };
    #[cfg(not(unix))]
    let udp = local(socket)?;
    let write = UdpWriteHandle::new(udp.clone());
    let (writer, jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let readiness = Readiness::new();
    readiness.local.set(Some(local_addr));
    readiness.active.set(true);
    if let Some(read) = udp.local_socket().cloned() {
        let reader_readiness = readiness.clone();
        let reader_tx = tx.clone();
        let receiver = diagnostic.clone();
        tasks.spawn_local(async move {
            datagram_receive_loop(
                &read,
                members,
                tp_timeout_ms,
                receive_return_code,
                receiver,
                reader_tx,
                Some(reader_readiness),
            )
            .await;
        });
    }
    tasks.spawn_local(run_udp_writer_loop(
        write,
        jobs,
        writer_busy.clone(),
        tx,
        readiness.clone(),
    ));
    Ok(Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: Some(udp),
        tcp: None,
        client: None,
        budget,
        diagnostic,
        readiness,
    })
}

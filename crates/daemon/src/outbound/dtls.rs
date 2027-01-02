//! Outbound DTLS reader and paced TP writer tasks.

use super::udp_io::{PacedSendJob, datagram_events, deliver_datagram_event};
use super::{
    Connection, Event, Readiness, SendJob, SharedMembers, pending_key_of, protocol, remaining,
    while_bound,
};
use someipx_runtime::limits::*;
use someipx_wire::{Reassembler, decode_datagram_owned, segment_parts};
use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    io,
    rc::Rc,
};
use tokio::{sync::mpsc, task::JoinSet, time::Instant};

async fn run_dtls_reader_loop(
    read: someipx_platform::async_dtls::Session,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    receiver: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Readiness,
) {
    let mut ready_events = Vec::with_capacity(8);
    let decoder_diagnostic = receiver.clone();
    let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
    receiver.observe_datagram_budget(&receive_budget);
    let mut reassembly =
        Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms)
            .observe_failures(move |_, id, failure| receiver.reassembly_failure(None, id, failure));
    let start = Instant::now();
    let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
    loop {
        let received = tokio::select! {
            _ = expiry.tick(), if !reassembly.is_empty() => {
                reassembly.expire(start.elapsed().as_millis() as u64);
                continue;
            },
            received = read.receive(IDLE_CONNECTION_TIMEOUT) => received,
        };
        match received {
            Ok(bytes) => {
                let received_at = Instant::now();
                ready_events.clear();
                datagram_events(
                    decode_datagram_owned(bytes.into(), usize::MAX, receive_return_code),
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
            }
            Err(e) => {
                reader_readiness.fail(e.kind(), &e.to_string());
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

enum DtlsDispatchOutcome {
    Done,
    StartedPaced,
    StopWriter,
}

struct DtlsWriterState {
    socket: someipx_platform::async_dtls::Session,
    // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: enforce per-(service, method)
    // FIFO serialization for paced DTLS TP bursts while allowing distinct
    // streams to proceed without head-of-line delay.
    paced: Vec<PacedSendJob>,
    deferred: HashMap<(u16, u16), VecDeque<SendJob>>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
}

impl DtlsWriterState {
    fn sync_busy(&self) {
        self.busy
            .set(!self.paced.is_empty() || !self.deferred.is_empty());
    }

    async fn fail_writer(&self, e: io::Error) {
        self.sync_busy();
        self.writer_readiness.fail(e.kind(), &e.to_string());
        let _ = self.tx.send(Event::Failed(e)).await;
    }

    async fn send_segment(
        &self,
        job: &SendJob,
        segment: &someipx_wire::Segment,
    ) -> io::Result<usize> {
        let timeout = remaining(job.deadline)?;
        while_bound(&job.binding, self.socket.send(&segment.encode(), timeout)).await
    }

    async fn dispatch_job(&mut self, job: SendJob) -> DtlsDispatchOutcome {
        if job.cancelled.get() || Instant::now() >= job.deadline {
            return DtlsDispatchOutcome::Done;
        }
        self.busy.set(true);
        let segments: Vec<_> = match segment_parts(&job.message, &job.cfg).map_err(protocol) {
            Ok(parts) => parts.collect(),
            Err(e) => {
                self.fail_writer(e).await;
                return DtlsDispatchOutcome::StopWriter;
            }
        };
        if segments.len() <= 1 || job.tp_separation.is_zero() {
            let result = async {
                for part in &segments {
                    self.send_segment(&job, part).await?;
                }
                Ok::<_, io::Error>(())
            }
            .await;
            self.sync_busy();
            match result {
                Ok(()) => {
                    job.mark_written();
                    if job.ff
                        && self
                            .tx
                            .send(Event::Sent(pending_key_of(&job.message), job.job_id))
                            .await
                            .is_err()
                    {
                        return DtlsDispatchOutcome::StopWriter;
                    }
                    DtlsDispatchOutcome::Done
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut && !self.socket.is_failed() => {
                    // Only this request missed its own deadline before poisoning DTLS state.
                    DtlsDispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    DtlsDispatchOutcome::StopWriter
                }
            }
        } else {
            match self.send_segment(&job, &segments[0]).await {
                Ok(_) => {
                    let next_send = tokio::time::Instant::now() + job.tp_separation;
                    self.paced.push(PacedSendJob {
                        job,
                        segments,
                        next_index: 1,
                        next_send,
                    });
                    self.busy.set(true);
                    DtlsDispatchOutcome::StartedPaced
                }
                Err(e) if e.kind() == io::ErrorKind::TimedOut && !self.socket.is_failed() => {
                    self.sync_busy();
                    DtlsDispatchOutcome::Done
                }
                Err(e) => {
                    self.fail_writer(e).await;
                    DtlsDispatchOutcome::StopWriter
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
                DtlsDispatchOutcome::StartedPaced => break,
                DtlsDispatchOutcome::Done => {}
                DtlsDispatchOutcome::StopWriter => return false,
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
            match self
                .send_segment(&self.paced[i].job, &self.paced[i].segments[idx])
                .await
            {
                Ok(_) => {
                    if idx + 1 >= self.paced[i].segments.len() {
                        let finished = self.paced.swap_remove(i);
                        let key = (
                            finished.job.message.service_id,
                            finished.job.message.method_id,
                        );
                        finished.job.mark_written();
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
                Err(e) if e.kind() == io::ErrorKind::TimedOut && !self.socket.is_failed() => {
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

async fn run_dtls_writer_loop(
    socket: someipx_platform::async_dtls::Session,
    mut jobs: mpsc::Receiver<SendJob>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
) {
    let mut state = DtlsWriterState {
        socket,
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
                    DtlsDispatchOutcome::StopWriter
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

pub(super) async fn dtls(
    socket: someipx_platform::async_dtls::Session,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
) -> Connection {
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let readiness = Readiness::new();
    readiness.local.set(socket.local_addr().ok());
    readiness.active.set(true);
    let budget = socket.plaintext_budget();
    tasks.spawn_local(run_dtls_reader_loop(
        socket.clone(),
        members,
        tp_timeout_ms,
        receive_return_code,
        diagnostic.clone(),
        tx.clone(),
        readiness.clone(),
    ));
    tasks.spawn_local(run_dtls_writer_loop(
        socket,
        jobs,
        writer_busy.clone(),
        tx,
        readiness.clone(),
    ));
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: None,
        client: None,
        budget,
        diagnostic,
        readiness,
    }
}

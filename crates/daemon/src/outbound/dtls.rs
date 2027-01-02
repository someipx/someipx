//! Outbound DTLS reader and shared paced TP writer tasks.

use super::udp_io::{
    OutboundDatagramSink, datagram_batch_events, deliver_datagram_event,
    run_outbound_datagram_writer,
};
use super::{Connection, Event, Readiness, SendJob, SharedMembers, remaining, while_bound};
use someipx_runtime::limits::*;
use someipx_wire::Reassembler;
use std::{cell::Cell, io, rc::Rc};
use tokio::{sync::mpsc, task::JoinSet, time::Instant};

const DTLS_RECV_BUFFER_BYTES: usize = 16 * 1024;

impl OutboundDatagramSink for someipx_platform::async_dtls::Session {
    async fn send_segment(
        &mut self,
        job: &SendJob,
        segment: &someipx_wire::Segment,
        bytes: &mut Vec<u8>,
    ) -> io::Result<Instant> {
        let timeout = remaining(job.deadline)?;
        segment.encode_into(bytes);
        while_bound(&job.binding, self.send(bytes, timeout)).await?;
        Ok(Instant::now())
    }

    fn is_recoverable_timeout(&self, err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::TimedOut && !self.is_failed()
    }
}

async fn run_dtls_reader_loop(
    read: someipx_platform::async_dtls::Session,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    receiver: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Readiness,
) {
    let mut buf = vec![0u8; DTLS_RECV_BUFFER_BYTES];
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
            received = read.receive_into(&mut buf, IDLE_CONNECTION_TIMEOUT) => received,
        };
        match received {
            Ok(n) => {
                let received_at = Instant::now();
                ready_events.clear();
                let frames = [&buf[..n]];
                datagram_batch_events(
                    &frames,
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
    tasks.spawn_local(run_outbound_datagram_writer(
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

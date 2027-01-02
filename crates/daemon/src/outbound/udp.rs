//! Outbound UDP receiver offload, receive loop, and shared paced TP writer task.

use super::udp_io::{
    ReceiveBurst, UDP_BATCH_SIZE, UdpSocketHandle, UdpWriteHandle, datagram_batch_events,
    deliver_datagram_event, run_outbound_datagram_writer,
};
use super::{Connection, Event, Readiness, SendJob, SharedMembers, failure};
use crate::context::WorkerContext;
use someipx_runtime::limits::*;
use someipx_wire::Reassembler;
#[cfg(unix)]
use std::sync::Arc;
use std::{
    cell::{Cell, RefCell},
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
    let udp_batch = RefCell::new(None);
    tokio::select! {
        _ = stop.changed() => {},
        _ = datagram_receive_loop(
            &socket,
            &udp_batch,
            task.members,
            task.tp_timeout_ms,
            task.receive_return_code,
            task.diagnostic,
            task.reader_tx,
            None,
        ) => {},
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn datagram_receive_loop(
    read: &tokio::net::UdpSocket,
    udp_batch: &RefCell<Option<someipx_transport::datagram::UdpRecvBatch>>,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    receiver: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Option<Readiness>,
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
    let mut last_expire_ms = 0u64;
    let expire_interval_ms = NETWORK_RECONCILE.as_millis() as u64;
    let mut burst = ReceiveBurst::default();
    let mut last_was_short = false;
    loop {
        if reader_tx.is_closed() {
            break;
        }
        if burst.saw_tp {
            // Keep multi-segment TP bursts on recvmmsg instead of dropping
            // back to single-datagram try_recv after a partial read.
            last_was_short = false;
        }
        ready_events.clear();
        let received = {
            let mut slot = udp_batch.borrow_mut();
            let batch = slot.get_or_insert_with(someipx_transport::datagram::UdpRecvBatch::new);
            let res = if last_was_short {
                last_was_short = false;
                batch.try_recv_single(read)
            } else {
                let res = batch.try_recv_batch(read, burst.capacity());
                if res.is_ok() {
                    last_was_short = batch.last_was_short();
                }
                res
            };
            res.map(|batch_len| {
                let received_at = Instant::now();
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
                (batch_len, saw_tp, received_at)
            })
        };
        match received {
            Ok((batch_len, saw_tp, received_at)) => {
                let elapsed_ms = received_at.duration_since(start).as_millis() as u64;
                if !reassembly.is_empty()
                    && elapsed_ms.saturating_sub(last_expire_ms) >= expire_interval_ms
                {
                    reassembly.expire(elapsed_ms);
                    last_expire_ms = elapsed_ms;
                }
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
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let ready = tokio::select! {
                    _ = reader_tx.closed() => break,
                    _ = expiry.tick(), if !reassembly.is_empty() => {
                        let now_ms = start.elapsed().as_millis() as u64;
                        reassembly.expire(now_ms);
                        last_expire_ms = now_ms;
                        continue;
                    },
                    ready = read.readable() => ready,
                };
                if let Err(e) = ready {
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn datagram(
    ctx: Rc<WorkerContext>,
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
                ctx.udp_recv_batch_cell(),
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
    tasks.spawn_local(run_outbound_datagram_writer(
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

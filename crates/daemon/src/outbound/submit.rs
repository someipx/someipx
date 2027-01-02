//! Outbound request submission: epoch rotation, direct idle UDP/TCP fast paths, and queued send.

use super::actor::{RetiredSocket, ordinary_e2e_key, rotate_transport_epoch};
use super::connect::connect;
use super::{
    Call, Connection, Definition, PendingKey, PendingResources, SendJob, Shared, failure,
    fine_from_instant, remaining, while_bound,
};
use someipx_config::Transport;
use someipx_protocol::outbound::{OutboundAssociationCore, OutboundSubmitError};
use someipx_protocol::time::FineMonoTime;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{Message, TpConfig};
use std::{
    cell::Cell,
    collections::{HashMap, VecDeque},
    io,
    rc::Rc,
    time::Duration,
};
use tokio::time::Instant;

struct SubmitCall {
    runtime_call: Option<(std::sync::Arc<someipx_runtime::Runtime>, u64)>,
    cancelled: Rc<Cell<bool>>,
    major: u8,
    ff: bool,
    tp_separation: Duration,
    deadline: Instant,
    result: tokio::sync::oneshot::Sender<io::Result<Option<Message>>>,
    permit: super::Permit,
}

enum DirectWriteOutcome {
    /// Request was transmitted completely or failed fatally (caller handled).
    Handled,
    /// Fall back to queued writer with the given already-written stream offset.
    Queue {
        call: SubmitCall,
        message: Message,
        outbound_origin: Option<someipx_ipc::RequestOrigin>,
        stream_offset: usize,
    },
}

#[allow(clippy::too_many_arguments)]
fn record_direct_completion(
    call: SubmitCall,
    outbound_origin: Option<someipx_ipc::RequestOrigin>,
    id: PendingKey,
    job_id: u64,
    deadline_fine: FineMonoTime,
    sent_fine: FineMonoTime,
    sent: Rc<Cell<Option<FineMonoTime>>>,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
) {
    sent.set(Some(sent_fine));
    if let (Some((runtime, token)), Some(origin)) = (&call.runtime_call, outbound_origin) {
        runtime.outbound_dispatched(*token, origin, true);
    }
    if call.ff {
        let _ = call.result.send(Ok(None));
    } else {
        core.insert_pending(
            id,
            job_id,
            call.major,
            false,
            deadline_fine,
            Some(sent_fine),
        );
        pending_res.insert(
            id,
            PendingResources {
                job_id,
                result: call.result,
                sent,
                _permit: call.permit,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn fail_direct_write(
    err: io::Error,
    call: SubmitCall,
    outbound_origin: Option<someipx_ipc::RequestOrigin>,
    origin: Instant,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    connection: &mut Option<Connection>,
    wake_shared: Option<&Shared>,
) {
    if let (Some((runtime, token)), Some(origin)) = (&call.runtime_call, outbound_origin) {
        runtime.outbound_dispatched(*token, origin, false);
    }
    if let Some(c) = connection.as_ref() {
        c.readiness.fail(err.kind(), &err.to_string());
        c.diagnostic.failed(err.kind());
    }
    let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
    for (k, _) in drained {
        if let Some(res) = pending_res.remove(&k) {
            let _ = res.result.send(Err(failure(err.kind(), err.to_string())));
        }
    }
    let _ = call.result.send(Err(err));
    *connection = None;
    if let Some(shared) = wake_shared {
        shared.wake_consumers();
        if !shared.notifications.borrow().is_empty() {
            shared.wake.notify_one();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_direct_udp_write(
    call: SubmitCall,
    message: Message,
    outbound_origin: Option<someipx_ipc::RequestOrigin>,
    id: PendingKey,
    job_id: u64,
    origin: Instant,
    deadline_fine: FineMonoTime,
    sent: &Rc<Cell<Option<FineMonoTime>>>,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    connection: &mut Option<Connection>,
    shared: &Shared,
) -> DirectWriteOutcome {
    let c = connection.as_ref().unwrap();
    let Some(udp) = &c.udp else {
        return DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        };
    };
    if message.payload.len() > 1400 || message.payload.len() + 16 > c.budget {
        return DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        };
    }
    let Ok(encoded_header) = message.encode_header() else {
        return DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        };
    };
    let packet = crate::stream_send::SmallDatagramBuf::encode(&encoded_header, &message.payload);
    let wire = packet.as_slice();
    let total = wire.len();
    // Capture the send timestamp immediately before the non-blocking transmit
    // syscall so an offloaded receiver on another CPU core cannot observe the
    // peer's reply with a monotonic timestamp earlier than `written_at`.
    let before_send = Instant::now();
    if before_send >= call.deadline {
        let _ = call
            .result
            .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
        return DirectWriteOutcome::Handled;
    }
    match udp.try_send(wire) {
        Ok(n) if n == total => {
            #[cfg(test)]
            udp.stats.direct_sends.set(udp.stats.direct_sends.get() + 1);
            let sent_fine = fine_from_instant(origin, before_send);
            record_direct_completion(
                call,
                outbound_origin,
                id,
                job_id,
                deadline_fine,
                sent_fine,
                sent.clone(),
                core,
                pending_res,
            );
            DirectWriteOutcome::Handled
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            #[cfg(test)]
            udp.stats
                .direct_would_block
                .set(udp.stats.direct_would_block.get() + 1);
            DirectWriteOutcome::Queue {
                call,
                message,
                outbound_origin,
                stream_offset: 0,
            }
        }
        Ok(_) => {
            let err = failure(io::ErrorKind::WriteZero, "partial UDP datagram");
            fail_direct_write(
                err,
                call,
                outbound_origin,
                origin,
                core,
                pending_res,
                connection,
                Some(shared),
            );
            DirectWriteOutcome::Handled
        }
        Err(e) => {
            fail_direct_write(
                e,
                call,
                outbound_origin,
                origin,
                core,
                pending_res,
                connection,
                Some(shared),
            );
            DirectWriteOutcome::Handled
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_direct_tcp_write(
    call: SubmitCall,
    message: Message,
    outbound_origin: Option<someipx_ipc::RequestOrigin>,
    id: PendingKey,
    job_id: u64,
    origin: Instant,
    deadline_fine: FineMonoTime,
    sent: &Rc<Cell<Option<FineMonoTime>>>,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    connection: &mut Option<Connection>,
) -> DirectWriteOutcome {
    let c = connection.as_ref().unwrap();
    let Some(tcp) = &c.tcp else {
        return DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        };
    };
    let Ok(encoded_header) = message.encode_header() else {
        return DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        };
    };
    let total = 16 + message.payload.len();
    let parts = [
        io::IoSlice::new(&encoded_header),
        io::IoSlice::new(&message.payload),
    ];
    let active = if message.payload.is_empty() {
        &parts[..1]
    } else {
        &parts[..]
    };
    let write_result = loop {
        match tcp.try_write_vectored(active) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => break other,
        }
    };
    match write_result {
        Ok(n) if n == total => {
            let sent_fine = fine_from_instant(origin, Instant::now());
            record_direct_completion(
                call,
                outbound_origin,
                id,
                job_id,
                deadline_fine,
                sent_fine,
                sent.clone(),
                core,
                pending_res,
            );
            DirectWriteOutcome::Handled
        }
        Ok(0) => {
            let err = failure(io::ErrorKind::WriteZero, "partial stream write");
            fail_direct_write(
                err,
                call,
                outbound_origin,
                origin,
                core,
                pending_res,
                connection,
                None,
            );
            DirectWriteOutcome::Handled
        }
        Ok(n) => DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: n,
        },
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => DirectWriteOutcome::Queue {
            call,
            message,
            outbound_origin,
            stream_offset: 0,
        },
        Err(e) => {
            fail_direct_write(
                e,
                call,
                outbound_origin,
                origin,
                core,
                pending_res,
                connection,
                None,
            );
            DirectWriteOutcome::Handled
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn submit(
    mut call: Call,
    definition: &Rc<Definition>,
    origin: Instant,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    retired_sockets: &mut VecDeque<RetiredSocket>,
    connection: &mut Option<Connection>,
    shared: &Shared,
) {
    if !definition.binding_current() {
        let _ = call.result.send(Err(failure(
            io::ErrorKind::NotConnected,
            "association binding changed",
        )));
        return;
    }

    if call.result.is_closed() {
        return;
    }
    if remaining(call.deadline).is_err() {
        let _ = call.result.send(Err(failure(
            io::ErrorKind::TimedOut,
            "queued request expired",
        )));
        return;
    }
    // Validate Ordinary Profile E2E header ownership before rotating or connecting.
    let ordinary_key = match ordinary_e2e_key(&call) {
        Ok(k) => k,
        Err(e) => {
            let _ = call.result.send(Err(e));
            return;
        }
    };
    if core.needs_epoch_rotation(ordinary_key) {
        // PRS_SOMEIP_00521: Session ID wrapped; change transport epoch before reuse.
        if let Err(e) =
            rotate_transport_epoch(definition, origin, connection, core, retired_sockets)
        {
            let _ = call.result.send(Err(e));
            return;
        }
    }
    if connection.is_none() {
        let result = tokio::select! {
            result = while_bound(definition, connect(definition, call.deadline, shared)) => result,
            _ = call.result.closed() => return,
        };
        match result {
            Ok(c) => *connection = Some(c),
            Err(e) => {
                shared.readiness.borrow().fail(e.kind(), &e.to_string());
                shared.wake_consumers();
                let _ = call.result.send(Err(e));
                return;
            }
        }
    }
    if call.result.is_closed() {
        return;
    }
    if remaining(call.deadline).is_err() {
        let _ = call
            .result
            .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
        return;
    }
    let c_budget = {
        let c = connection.as_ref().unwrap();
        if let Some(lease) = &c.client {
            lease.observe_deadline(call.deadline.into_std());
        }
        c.budget
    };
    let (id, job_id) = match core.allocate_request_ids(
        call.service_id,
        call.method,
        shared.client_id.get(),
        ordinary_key,
    ) {
        Ok(allocated) => allocated,
        Err(OutboundSubmitError::AlreadyPending) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "request (service_id, method_id, client_id, session_id) already pending",
            )));
            return;
        }
        Err(OutboundSubmitError::PendingCapacityFull) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "outbound pending limit",
            )));
            return;
        }
        Err(OutboundSubmitError::RetiredTransportQuota) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "retired transport quota",
            )));
            return;
        }
    };
    let message = Message {
        service_id: call.service_id,
        method_id: call.method,
        client_id: id.client_id,
        session_id: id.session_id,
        interface_version: call.major,
        message_type: if call.ff {
            message_type::REQUEST_NO_RETURN
        } else {
            message_type::REQUEST
        },
        return_code: return_code::OK,
        payload: call.payload.into_bytes(),
    };
    let call = SubmitCall {
        runtime_call: call.runtime_call,
        cancelled: call.cancelled,
        major: call.major,
        ff: call.ff,
        tp_separation: call.tp_separation,
        deadline: call.deadline,
        result: call.result,
        permit: call.permit,
    };
    let outbound_origin = call.runtime_call.as_ref().map(|_| {
        use someipx_ipc::{RequestOrigin, RequestTransport};
        RequestOrigin::Network {
            peer: definition.target,
            transport: match definition.transport {
                Transport::Udp => RequestTransport::Udp,
                Transport::Tcp => RequestTransport::Tcp,
                Transport::Tls => RequestTransport::Tls,
                Transport::Dtls => RequestTransport::Dtls,
            },
            client_id: message.client_id,
            session_id: message.session_id,
        }
    });
    let cfg = TpConfig {
        datagram_budget: c_budget,
    };
    let sent = Rc::new(Cell::new(None));
    let deadline_fine = fine_from_instant(origin, call.deadline);
    let writer_idle = {
        let c = connection.as_ref().unwrap();
        !c.writer_busy.get() && c.writer.capacity() == c.writer.max_capacity()
    };
    let (call, message, outbound_origin, stream_offset) = if writer_idle {
        // Idle plain-UDP direct write: bypass the writer channel/task for single-datagram requests.
        let after_udp = match try_direct_udp_write(
            call,
            message,
            outbound_origin,
            id,
            job_id,
            origin,
            deadline_fine,
            &sent,
            core,
            pending_res,
            connection,
            shared,
        ) {
            DirectWriteOutcome::Handled => return,
            DirectWriteOutcome::Queue {
                call,
                message,
                outbound_origin,
                ..
            } => (call, message, outbound_origin),
        };
        // Idle plain-TCP direct write: write vectored directly and enqueue only any partial tail.
        match try_direct_tcp_write(
            after_udp.0,
            after_udp.1,
            after_udp.2,
            id,
            job_id,
            origin,
            deadline_fine,
            &sent,
            core,
            pending_res,
            connection,
        ) {
            DirectWriteOutcome::Handled => return,
            DirectWriteOutcome::Queue {
                call,
                message,
                outbound_origin,
                stream_offset,
            } => (call, message, outbound_origin, stream_offset),
        }
    } else {
        (call, message, outbound_origin, 0)
    };
    if let (Some((runtime, token)), Some(origin)) = (&call.runtime_call, outbound_origin) {
        runtime.outbound_dispatched(*token, origin, false);
    }
    let c = connection.as_ref().unwrap();
    match c.writer.try_send(SendJob {
        job_id,
        origin,
        runtime_call: call.runtime_call,
        binding: definition.clone(),
        _permit: call.permit.clone(),
        cancelled: call.cancelled,
        sent: sent.clone(),
        message,
        ff: call.ff,
        stream_offset,
        cfg,
        tp_separation: call.tp_separation,
        deadline: call.deadline,
    }) {
        Ok(()) => {
            #[cfg(test)]
            if let Some(udp) = &c.udp {
                udp.stats.queued_jobs.set(udp.stats.queued_jobs.get() + 1);
            }
            core.insert_pending(id, job_id, call.major, call.ff, deadline_fine, None);
            pending_res.insert(
                id,
                PendingResources {
                    job_id,
                    result: call.result,
                    sent,
                    _permit: call.permit,
                },
            );
        }
        Err(_) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "connection write queue full",
            )));
        }
    }
}

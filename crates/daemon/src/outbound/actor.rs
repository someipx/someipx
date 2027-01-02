//! Outbound association actor loop, epoch rotation, and response/fault event handling.

use super::connect::connect;
use super::submit::submit;
use super::udp_io::UdpSocketHandle;
use super::{
    Call, Connection, Definition, Event, PendingKey, PendingResources, Shared, failure,
    fine_from_instant, mono_from_instant, pending_key_of, while_bound, wire_header,
};
use someipx_protocol::call::TerminalKind;
use someipx_protocol::outbound::{
    OrdinaryE2eStreamKey, OutboundAssociationCore, OutboundFfSentDecision,
    OutboundIncomingDecision, OutboundRejectedDecision, OutboundResponseDecision,
    OutboundSubmitError,
};
use someipx_runtime::limits::*;
use someipx_wire::Message;
use someipx_wire::protocol::message_type;
use std::{
    collections::{HashMap, VecDeque},
    io,
    pin::Pin,
    rc::Rc,
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{Instant, Sleep, sleep_until},
};

pub(super) fn ordinary_e2e_key(call: &Call) -> io::Result<Option<(OrdinaryE2eStreamKey, u16)>> {
    match (call.ordinary_e2e, call.wire_prefix) {
        (true, Some(prefix)) => {
            let client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
            let session_id = u16::from_be_bytes([prefix[2], prefix[3]]);
            // PRS_SOMEIP_00521 / PRS_SOMEIP_00932: active session IDs start at 1.
            if session_id == 0 {
                return Err(failure(
                    io::ErrorKind::InvalidInput,
                    "Ordinary Profile E2E session_id must be nonzero",
                ));
            }
            Ok(Some((
                OrdinaryE2eStreamKey {
                    service_id: call.service_id,
                    method_id: call.method,
                    client_id,
                },
                session_id,
            )))
        }
        (true, None) => Err(failure(
            io::ErrorKind::InvalidInput,
            "Ordinary Profile E2E call requires wire_prefix",
        )),
        (false, Some(_)) => Err(failure(
            io::ErrorKind::InvalidInput,
            "wire_prefix is only allowed for Ordinary Profile E2E calls",
        )),
        (false, None) => Ok(None),
    }
}

pub(super) struct RetiredSocket {
    epoch_id: u64,
    _udp: UdpSocketHandle,
    _diagnostic: someipx_runtime::connections::Connection,
}

// PRS_SOMEIP_00521: Before reusing a Session ID (either daemon-allocated `next > 65535`
// or SDK-allocated Ordinary Profile E2E wrapping `65535 -> 1`), rotate the transport
// epoch (new ephemeral UDP source port or new TCP/TLS/DTLS connection) and quarantine the
// retired UDP socket so late responses cannot alias the wrapped request.
pub(super) fn rotate_transport_epoch(
    definition: &Definition,
    origin: Instant,
    connection: &mut Option<Connection>,
    core: &mut OutboundAssociationCore,
    retired: &mut VecDeque<RetiredSocket>,
) -> io::Result<()> {
    let track_retired_udp = connection
        .as_ref()
        .is_some_and(|c| c.udp.is_some() && definition.local.port() == 0);
    let retire_until = mono_from_instant(origin, Instant::now() + UDP_RETIRED_LIFETIME);
    let retired_epoch_id = core
        .rotate_epoch(track_retired_udp, retire_until)
        .map_err(|err| match err {
            OutboundSubmitError::RetiredTransportQuota => {
                failure(io::ErrorKind::WouldBlock, "retired transport quota")
            }
            OutboundSubmitError::AlreadyPending => failure(
                io::ErrorKind::WouldBlock,
                "request (service_id, method_id, client_id, session_id) already pending",
            ),
            OutboundSubmitError::PendingCapacityFull => {
                failure(io::ErrorKind::WouldBlock, "outbound pending limit")
            }
        })?;
    if let Some(mut old) = connection.take() {
        if let (Some(epoch_id), Some(udp)) = (retired_epoch_id, old.udp.take()) {
            old.diagnostic.retired();
            retired.push_back(RetiredSocket {
                epoch_id,
                _udp: udp,
                _diagnostic: old.diagnostic.clone(),
            });
        }
        drop(old);
    }
    Ok(())
}

struct ActorState {
    origin: Instant,
    definition: Rc<Definition>,
    shared: Rc<Shared>,
    core: OutboundAssociationCore,
    pending_res: HashMap<PendingKey, PendingResources>,
    retired_sockets: VecDeque<RetiredSocket>,
    connection: Option<Connection>,
    notifications: VecDeque<(mpsc::Sender<Message>, Rc<tokio::sync::Notify>, Message)>,
    deferred_call: Option<Call>,
    sleep_target: Option<Instant>,
    earliest_deadline: Option<Instant>,
    last_services_version: u64,
    last_queue_depth: Option<usize>,
    had_connection: bool,
}

impl ActorState {
    fn sync_connection_diagnostics(&mut self) {
        if let Some(c) = &self.connection {
            if !self.had_connection {
                self.had_connection = true;
                self.last_services_version = 0;
                self.last_queue_depth = None;
            }
            if c.readiness.active.get()
                && !Rc::ptr_eq(&self.shared.readiness.borrow().active, &c.readiness.active)
            {
                self.shared.publish(c);
            }
            let version = self.shared.members_version.get();
            if version != self.last_services_version {
                c.diagnostic.services(self.shared.service_keys());
                self.last_services_version = version;
            }
            let depth = c.writer.max_capacity() - c.writer.capacity();
            if self.last_queue_depth != Some(depth) {
                c.diagnostic.queue(depth, None);
                self.last_queue_depth = Some(depth);
            }
        } else {
            self.had_connection = false;
        }
    }

    async fn housekeep_and_arm_timer(&mut self, mut expiry_sleep: Pin<&mut Sleep>) {
        let mut now: Option<Instant> = None;
        if self.core.retired_count() > 0 {
            let current = *now.get_or_insert_with(Instant::now);
            let reclaimed = self
                .core
                .reclaim_retired(mono_from_instant(self.origin, current));
            if !reclaimed.is_empty() {
                self.retired_sockets
                    .retain(|r| !reclaimed.contains(&r.epoch_id));
            }
        }
        if !self.core.is_pending_empty()
            && (self.core.pending_len() >= OUTBOUND_PENDING_CALLS
                || self
                    .earliest_deadline
                    .is_none_or(|d| d <= *now.get_or_insert_with(Instant::now)))
        {
            let current = *now.get_or_insert_with(Instant::now);
            let abandoned: Vec<PendingKey> = self
                .pending_res
                .iter()
                .filter_map(|(&k, res)| res.result.is_closed().then_some(k))
                .collect();
            let expired = self
                .core
                .expire_pending(fine_from_instant(self.origin, current), &abandoned);
            for (key, _) in expired {
                if let Some(res) = self.pending_res.remove(&key) {
                    let _ = res
                        .result
                        .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
                }
            }
            self.earliest_deadline = self.core.earliest_pending_deadline().map(|d| {
                self.origin + Duration::from_nanos(d.as_nanos().min(u64::MAX as u128) as u64)
            });
        } else if self.core.is_pending_empty() {
            self.earliest_deadline = None;
        }
        if self.core.is_pending_empty()
            && let Some(call) = self.deferred_call.take()
        {
            let call_deadline = call.deadline;
            submit(
                call,
                &self.definition,
                self.origin,
                &mut self.core,
                &mut self.pending_res,
                &mut self.retired_sockets,
                &mut self.connection,
                &self.shared,
            )
            .await;
            if !self.core.is_pending_empty() {
                self.earliest_deadline = Some(
                    self.earliest_deadline
                        .map_or(call_deadline, |d| d.min(call_deadline)),
                );
            }
        }
        if let Some(call) = self.deferred_call.as_ref()
            && (call.result.is_closed() || call.deadline <= *now.get_or_insert_with(Instant::now))
        {
            let call = self.deferred_call.take().unwrap();
            if !call.result.is_closed() {
                let _ = call.result.send(Err(failure(
                    io::ErrorKind::TimedOut,
                    "queued request expired waiting for transport epoch rotation",
                )));
            }
        }
        if let Some(call) = self.deferred_call.as_ref() {
            self.earliest_deadline = Some(
                self.earliest_deadline
                    .map_or(call.deadline, |d| d.min(call.deadline)),
            );
        }
        let retired_deadline = self
            .core
            .next_retired_expiry()
            .map(|until| self.origin + Duration::from_micros(until.as_micros()));
        let timer_deadline = match (self.earliest_deadline, retired_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let desired_target = timer_deadline
            .unwrap_or_else(|| *now.get_or_insert_with(Instant::now) + IDLE_CONNECTION_TIMEOUT);
        let needs_reset = match self.sleep_target {
            None => true,
            Some(current_target) => match timer_deadline {
                Some(d) => d != current_target,
                // Idle fallback only needs updating when a real deadline cleared
                // or the idle timer actually elapsed.
                None => current_target <= *now.get_or_insert_with(Instant::now),
            },
        };
        if needs_reset {
            expiry_sleep.as_mut().reset(desired_target);
            self.sleep_target = Some(desired_target);
        }
    }

    fn handle_incoming_event(&mut self, event: Option<Event>) {
        match event {
            Some(Event::Message(message, _))
                if message.message_type == message_type::NOTIFICATION =>
            {
                if let Some(sink) = self
                    .shared
                    .notifications
                    .borrow()
                    .get(&(message.service_id, message.interface_version))
                {
                    if self.notifications.is_empty() {
                        match sink.sender.try_send(message) {
                            Ok(()) => sink.wake.notify_one(),
                            Err(mpsc::error::TrySendError::Full(message)) => {
                                self.notifications.push_back((
                                    sink.sender.clone(),
                                    sink.wake.clone(),
                                    message,
                                ));
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    } else {
                        self.notifications.push_back((
                            sink.sender.clone(),
                            sink.wake.clone(),
                            message,
                        ));
                    }
                }
            }
            event => {
                let failure_detail = match &event {
                    None => Some((
                        io::ErrorKind::ConnectionAborted,
                        "transport actor ended".to_string(),
                    )),
                    Some(Event::Failed(error)) => Some((error.kind(), error.to_string())),
                    _ => None,
                };
                handle_event(
                    event,
                    &self.definition,
                    self.origin,
                    &mut self.core,
                    &mut self.pending_res,
                    &mut self.connection,
                );
                if let Some((kind, detail)) = failure_detail {
                    self.shared.readiness.borrow().fail(kind, &detail);
                    self.earliest_deadline = None;
                    self.notifications.clear();
                    self.shared.wake_consumers();
                    if !self.shared.notifications.borrow().is_empty() {
                        self.shared.wake.notify_one();
                    }
                }
            }
        }
    }

    async fn handle_incoming_call(&mut self, call: Call) {
        let call_deadline = call.deadline;
        match ordinary_e2e_key(&call) {
            Ok(ordinary) => match self.core.classify_incoming(ordinary) {
                OutboundIncomingDecision::AlreadyPending => {
                    let _ = call.result.send(Err(failure(
                        io::ErrorKind::WouldBlock,
                        "request (service_id, method_id, client_id, session_id) already pending",
                    )));
                }
                OutboundIncomingDecision::DeferForRotation => {
                    self.deferred_call = Some(call);
                    self.earliest_deadline = Some(
                        self.earliest_deadline
                            .map_or(call_deadline, |d| d.min(call_deadline)),
                    );
                }
                OutboundIncomingDecision::Proceed => {
                    submit(
                        call,
                        &self.definition,
                        self.origin,
                        &mut self.core,
                        &mut self.pending_res,
                        &mut self.retired_sockets,
                        &mut self.connection,
                        &self.shared,
                    )
                    .await;
                    if !self.core.is_pending_empty() {
                        self.earliest_deadline = Some(
                            self.earliest_deadline
                                .map_or(call_deadline, |d| d.min(call_deadline)),
                        );
                    }
                }
            },
            Err(_) => {
                submit(
                    call,
                    &self.definition,
                    self.origin,
                    &mut self.core,
                    &mut self.pending_res,
                    &mut self.retired_sockets,
                    &mut self.connection,
                    &self.shared,
                )
                .await;
                if !self.core.is_pending_empty() {
                    self.earliest_deadline = Some(
                        self.earliest_deadline
                            .map_or(call_deadline, |d| d.min(call_deadline)),
                    );
                }
            }
        }
    }

    fn shutdown(mut self) {
        if let Some(call) = self.deferred_call {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::ConnectionAborted,
                "outbound owner closed",
            )));
        }
        drop(self.connection);
        let k = &self.definition.interface.key();
        let peer = Some(self.definition.target);
        self.definition.ctx.connections().forget_outbound(
            &someipx_ipc::ServiceKey {
                domain: k.domain.clone(),
                service_id: k.service_id,
                instance_id: k.instance_id,
                major: k.major,
            },
            crate::execution::transport(&self.definition.transport),
            peer,
        );
        let drained = self
            .core
            .on_transport_failed(fine_from_instant(self.origin, Instant::now()));
        for (key, _) in drained {
            if let Some(res) = self.pending_res.remove(&key) {
                let _ = res.result.send(Err(failure(
                    io::ErrorKind::ConnectionAborted,
                    "outbound owner closed",
                )));
            }
        }
    }
}

pub(super) async fn actor_at(
    definition: Definition,
    mut requests: mpsc::Receiver<Call>,
    next: u32,
    shared: Rc<Shared>,
) {
    let origin = Instant::now();
    let definition = Rc::new(definition);
    let mut state = ActorState {
        origin,
        definition: definition.clone(),
        shared,
        core: OutboundAssociationCore::new(next, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS),
        pending_res: HashMap::new(),
        retired_sockets: VecDeque::new(),
        connection: None,
        notifications: VecDeque::new(),
        deferred_call: None,
        sleep_target: None,
        earliest_deadline: None,
        last_services_version: 0,
        last_queue_depth: None,
        had_connection: false,
    };

    let binding_invalidated = definition
        .ctx
        .endpoints()
        .wait_invalidated(|| definition.binding_current());
    let expiry_sleep = sleep_until(Instant::now() + IDLE_CONNECTION_TIMEOUT);
    tokio::pin!(binding_invalidated, expiry_sleep);

    loop {
        if !state.definition.binding_current() {
            break;
        }
        state.sync_connection_diagnostics();
        state.housekeep_and_arm_timer(expiry_sleep.as_mut()).await;
        let notification_sender = state
            .notifications
            .front()
            .map(|(sender, _, _)| sender.clone());
        tokio::select! {
            _ = &mut binding_invalidated => break,
            _ = &mut expiry_sleep => {
                state.sleep_target = None;
                state.earliest_deadline = None;
            }
            _ = state.shared.wake.notified() => {
                if state.connection.is_none() && !state.shared.notifications.borrow().is_empty() {
                    let connect_timeout = state.definition.security.as_ref().map_or(
                        EVENT_CONNECT_TIMEOUT,
                        |profile| Duration::from_millis(profile.definition.handshake_timeout_ms),
                    );
                    match while_bound(
                        &state.definition,
                        connect(&state.definition, Instant::now() + connect_timeout, &state.shared),
                    )
                    .await
                    {
                        Ok(c) => {
                            state.shared.publish(&c);
                            state.connection = Some(c);
                        }
                        Err(e) => {
                            state.shared.readiness.borrow().fail(e.kind(), &e.to_string());
                            state.shared.wake_consumers();
                        }
                    }
                }
            }
            permit = async {
                match notification_sender {
                    Some(sender) => Some(sender.reserve_owned().await),
                    None => std::future::pending().await,
                }
            } => {
                let (_, wake, message) = state.notifications.pop_front().unwrap();
                if let Some(Ok(permit)) = permit {
                    permit.send(message);
                    wake.notify_one();
                }
            }
            event = async {
                match &mut state.connection {
                    Some(connection) => connection.events.recv().await,
                    None => std::future::pending().await,
                }
            }, if state.notifications.len() < OUTBOUND_QUEUE_ITEMS => {
                if !state.definition.binding_current() {
                    break;
                }
                state.handle_incoming_event(event);
            },
            call = requests.recv(), if state.deferred_call.is_none() && state.core.can_accept_more() => {
                let Some(call) = call else { break; };
                state.handle_incoming_call(call).await;
            }
        }
    }
    state.shutdown();
}

fn sync_send_completion(
    core: &mut OutboundAssociationCore,
    pending_res: &HashMap<PendingKey, PendingResources>,
    key: PendingKey,
) {
    if let Some(res) = pending_res.get(&key)
        && let Some(written_at) = res.sent.get()
    {
        core.mark_send_completed(key, res.job_id, written_at);
    }
}

fn log_ignored_response(definition: &Definition, message: &Message, reason_str: &'static str) {
    static RESP_RATE: someipx_observability::KeyedRateLimiter<6> =
        someipx_observability::KeyedRateLimiter::data_path();
    let slot = match reason_str {
        "client_id" => 0,
        "session_id" => 1,
        "service_id" => 2,
        "method_id" => 3,
        "interface_version" => 4,
        _ => 5,
    };
    if let Some(suppressed) = RESP_RATE.check(slot) {
        log::warn!(
            target: "network.response",
            "ignored reason={reason_str} domain={} peer={} transport={} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} iface_ver={}{}",
            definition.interface.domain,
            definition.target,
            crate::execution::transport(&definition.transport),
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
            message.interface_version,
            someipx_observability::Suppressed(suppressed)
        );
    }
}

fn log_orphan_rejection(definition: &Definition, message: &Message, error: &io::Error) {
    static ORPHAN_REJ_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::data_path();
    if let Some(suppressed) = ORPHAN_REJ_RATE.check() {
        log::warn!(
            target: "network.response",
            "event=inbound_message_rejected domain={} peer={} transport={} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} kind={:?} error={error}{}",
            definition.interface.domain,
            definition.target,
            crate::execution::transport(&definition.transport),
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
            error.kind(),
            someipx_observability::Suppressed(suppressed)
        );
    }
}

pub(super) fn handle_event(
    event: Option<Event>,
    definition: &Definition,
    origin: Instant,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    connection: &mut Option<Connection>,
) {
    let now = fine_from_instant(origin, Instant::now());
    match event {
        Some(Event::Sent(id, job_id)) => {
            sync_send_completion(core, pending_res, id);
            if let OutboundFfSentDecision::Completed { key, terminal, .. } =
                core.on_ff_sent(id, job_id, now)
                && let Some(res) = pending_res.remove(&key)
            {
                let outcome = if terminal == TerminalKind::Timeout {
                    Err(failure(io::ErrorKind::TimedOut, "request deadline"))
                } else {
                    Ok(None)
                };
                let _ = res.result.send(outcome);
            }
        }
        Some(Event::Message(message, received_at)) => {
            definition
                .ctx
                .record_network(&definition.interface.domain, message.payload.len());
            let key = pending_key_of(&message);
            sync_send_completion(core, pending_res, key);
            let hdr = wire_header(&message);
            let recv_fine = fine_from_instant(origin, received_at);
            match core.on_response(&hdr, recv_fine, now) {
                OutboundResponseDecision::Ignored(reason) => {
                    log_ignored_response(definition, &message, reason.as_str());
                }
                OutboundResponseDecision::Complete { key, terminal, .. } => {
                    if let Some(res) = pending_res.remove(&key) {
                        let outcome = if terminal == TerminalKind::Timeout {
                            Err(failure(io::ErrorKind::TimedOut, "request deadline"))
                        } else {
                            Ok(Some(message))
                        };
                        let _ = res.result.send(outcome);
                    }
                }
            }
        }
        Some(Event::Rejected(message, error, received_at)) => {
            let key = pending_key_of(&message);
            sync_send_completion(core, pending_res, key);
            let hdr = wire_header(&message);
            let recv_fine = fine_from_instant(origin, received_at);
            match core.on_rejected(&hdr, recv_fine, now) {
                OutboundRejectedDecision::FailMatched { key, timed_out, .. } => {
                    if let Some(res) = pending_res.remove(&key) {
                        let err = if timed_out {
                            failure(io::ErrorKind::TimedOut, "request deadline")
                        } else {
                            error
                        };
                        let _ = res.result.send(Err(err));
                    }
                }
                OutboundRejectedDecision::Orphan => {
                    log_orphan_rejection(definition, &message, &error);
                }
            }
        }
        error => {
            let error = match error {
                Some(Event::Failed(e)) => e,
                _ => failure(io::ErrorKind::ConnectionAborted, "transport actor ended"),
            };
            let drained = core.on_transport_failed(now);
            for (key, _) in drained {
                if let Some(res) = pending_res.remove(&key) {
                    let _ = res
                        .result
                        .send(Err(failure(error.kind(), error.to_string())));
                }
            }
            if let Some(c) = connection.as_ref() {
                c.diagnostic.failed(error.kind());
            }
            *connection = None;
        }
    }
}

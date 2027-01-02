//! Service actions: subscriptions, event publication, Field getter/setter,
//! remote/local method call submission, and cancellation.

use super::IntegratedWorld;
use super::types::{
    ECU_A_SD, ECU_A_UDP_PORT, ECU_B_SD, FIELD_GETTER, FIELD_SETTER, MAIN_MAJOR, MAIN_SERVICE_ID,
    METHOD_TCP_FF, METHOD_TCP_RR, METHOD_UDP_FF, METHOD_UDP_RR, PendingRemoteCall, SESS_C1,
    SESS_C2, SESS_C3, SESS_LOCAL_A, SyntheticSimBug, WorldEvent, WorldFailure, main_domain_key,
    main_wire_key,
};
use crate::oracle::OracleCallOutcome;
use crate::payload_digest;
use crate::scenario::{
    ConsumerSlot, EventKind, FaultKind, FaultTarget, NodeId, SimAction, SimTransport,
};
use someipx_protocol::id::SessionId;
use someipx_protocol::service::MethodTargetDecision;
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{ip_protocol, message_type, return_code};
use someipx_wire::{Bytes, Message};
use std::collections::BTreeSet;
use std::net::SocketAddr;

impl IntegratedWorld {
    pub(super) fn subscribe(
        &mut self,
        label: u32,
        consumer: ConsumerSlot,
        events: Vec<EventKind>,
    ) -> Result<(), WorldFailure> {
        let empty = BTreeSet::new();
        let dom = main_domain_key();
        let mut actions = Vec::new();
        let event_ids: BTreeSet<u16> = events.iter().map(|e| e.event_id()).collect();

        match consumer {
            ConsumerSlot::RemoteC1 | ConsumerSlot::RemoteC2 | ConsumerSlot::RemoteC3 => {
                let sess = match consumer {
                    ConsumerSlot::RemoteC1 => SESS_C1,
                    ConsumerSlot::RemoteC2 => SESS_C2,
                    ConsumerSlot::RemoteC3 => SESS_C3,
                    _ => unreachable!(),
                };
                let handle = self.alloc_handle_b();
                let groups = self
                    .ecu_b
                    .registry
                    .resolve_subscription_groups(sess, &dom, &event_ids);
                let _status = self
                    .ecu_b
                    .registry
                    .register_subscription(
                        handle,
                        sess,
                        dom,
                        event_ids,
                        groups,
                        None,
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_b
                    .subs
                    .insert(label, (consumer, handle, events.clone()));
                self.oracle.record_subscribe(label, consumer, &events);
                self.oracle
                    .acquire_resource("sub_b", format!("label={label}"), 1);
                self.record_trace(
                    "ecu-b",
                    format!("sub={label}:{}", consumer.as_str()),
                    "subscribe",
                    format!(
                        "handle={} events={}",
                        handle.raw(),
                        EventKind::format_set(&events)
                    ),
                )?;
            }
            ConsumerSlot::LocalA => {
                let handle = self.alloc_handle_a();
                let groups: BTreeSet<u16> = events
                    .iter()
                    .flat_map(|e| e.groups().iter().copied())
                    .collect();
                let _ = self
                    .ecu_a
                    .registry
                    .register_subscription(
                        handle,
                        SESS_LOCAL_A,
                        dom,
                        event_ids,
                        groups,
                        None,
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_a.local_subs.insert(label, handle);
                self.oracle.record_subscribe(label, consumer, &events);
                self.oracle
                    .acquire_resource("sub_a", format!("label={label}"), 1);
                self.record_trace(
                    "ecu-a",
                    format!("sub={label}:local-a"),
                    "subscribe",
                    format!("handle={}", handle.raw()),
                )?;
            }
            ConsumerSlot::IsolatedC => {}
        }
        Ok(())
    }

    pub(super) fn unsubscribe(&mut self, label: u32) -> Result<(), WorldFailure> {
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        if let Some((consumer, handle, _)) = self.ecu_b.subs.remove(&label) {
            let sess = match consumer {
                ConsumerSlot::RemoteC1 => SESS_C1,
                ConsumerSlot::RemoteC2 => SESS_C2,
                ConsumerSlot::RemoteC3 => SESS_C3,
                _ => SESS_C1,
            };
            let _ = self
                .ecu_b
                .registry
                .release(sess, handle, &empty, &empty, &mut actions);
            self.oracle.record_unsubscribe(label);
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "sub_b",
                    format!("label={label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-b",
                format!("sub={label}"),
                "unsubscribe",
                format!("handle={}", handle.raw()),
            )?;
        } else if let Some(handle) = self.ecu_a.local_subs.remove(&label) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, handle, &empty, &empty, &mut actions);
            self.oracle.record_unsubscribe(label);
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "sub_a",
                    format!("label={label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("sub={label}:local-a"),
                "unsubscribe",
                format!("handle={}", handle.raw()),
            )?;
        }
        Ok(())
    }

    pub(super) fn publish_event(
        &mut self,
        event: EventKind,
        payload_len: usize,
        tag: u8,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        self.publish_event_inner(event, payload_len, tag, extra_delay_us, false)
    }

    pub(super) fn publish_event_inner(
        &mut self,
        event: EventKind,
        payload_len: usize,
        tag: u8,
        extra_delay_us: u64,
        committed_notification: bool,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        if !self.ecu_a.registry.local_available(&dom) {
            return self.record_trace(
                "ecu-a",
                format!("event={}", event.as_str()),
                "publish_skipped",
                "local_offer_unavailable",
            );
        }
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| tag.wrapping_add((i & 0xff) as u8))
            .collect();

        let local_count =
            self.deliver_local_publication(event, &payload, committed_notification)?;
        let active_groups = self.send_network_publication(event, &payload, extra_delay_us)?;
        self.maybe_trigger_synthetic_bug(event)?;

        let digest = payload_digest(&payload);
        self.record_trace(
            "ecu-a",
            format!(
                "event={} len={payload_len} hash=0x{digest:016x}",
                event.as_str()
            ),
            "publish",
            format!("tag=0x{tag:02x} local_recips={local_count} net_groups={active_groups:?}",),
        )
    }

    fn deliver_local_publication(
        &mut self,
        event: EventKind,
        payload: &[u8],
        committed_notification: bool,
    ) -> Result<usize, WorldFailure> {
        let dom = main_domain_key();
        let local_recips =
            self.ecu_a
                .registry
                .local_publication_recipients(&dom, event.event_id(), &[]);
        let local_labels: BTreeSet<u32> = local_recips
            .iter()
            .filter_map(|r| {
                self.ecu_a
                    .local_subs
                    .iter()
                    .find_map(|(&lbl, &h)| (h == r.handle).then_some(lbl))
            })
            .collect();
        self.oracle
            .check_notification_delivery(
                self.step_index,
                self.now(),
                NodeId::EcuA,
                event,
                self.ecu_a.boot,
                true,
                &local_labels,
                Some(payload),
                Some(payload),
            )
            .map_err(WorldFailure::Oracle)?;
        if committed_notification {
            self.oracle
                .check_field_value(
                    self.step_index,
                    self.now(),
                    "local_notifier",
                    payload.first().copied(),
                )
                .map_err(WorldFailure::Oracle)?;
        }
        Ok(local_labels.len())
    }

    fn send_network_publication(
        &mut self,
        event: EventKind,
        payload: &[u8],
        extra_delay_us: u64,
    ) -> Result<Vec<u16>, WorldFailure> {
        // Extract exact subscribed destination UDP ports from `SdMachine::subscribers`.
        let wire_key = main_wire_key();
        let now = self.now();
        let mut active_groups = Vec::new();
        let mut udp_dest_ports = BTreeSet::new();
        for &g in event.groups() {
            let subs = self.ecu_a.sd.subscribers(now, wire_key, g);
            if !subs.is_empty() {
                active_groups.push(g);
                for (_, opts) in subs {
                    for opt in opts {
                        if let Ok((_, port, proto)) = opt.endpoint()
                            && proto == ip_protocol::UDP
                        {
                            udp_dest_ports.insert(port);
                        }
                    }
                }
            }
        }
        if active_groups.is_empty() {
            return Ok(active_groups);
        }

        let session_id = self.ecu_a.next_notif_session;
        self.ecu_a.next_notif_session = if session_id == u16::MAX {
            1
        } else {
            session_id + 1
        };
        let msg = Message {
            service_id: MAIN_SERVICE_ID,
            method_id: event.event_id(),
            client_id: 0,
            session_id,
            interface_version: MAIN_MAJOR,
            message_type: message_type::NOTIFICATION,
            return_code: return_code::OK,
            payload: Bytes::from(payload.to_vec()),
        };
        let origin_boot = self.ecu_a.boot;
        match event.transport() {
            SimTransport::Udp => {
                if self.ecu_a.udp_ready && self.ecu_a.sec_ready {
                    for dest_port in udp_dest_ports {
                        self.send_udp_message(
                            NodeId::EcuA,
                            NodeId::EcuB,
                            SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                            dest_port,
                            origin_boot,
                            None,
                            &msg,
                            Some(payload.to_vec()),
                            extra_delay_us,
                            true,
                        )?;
                    }
                }
            }
            SimTransport::Tcp => {
                if self.ecu_b.tcp_ready && self.ecu_a.tcp_ready {
                    self.send_tcp_message(
                        NodeId::EcuA,
                        NodeId::EcuB,
                        self.tcp_conn_gen,
                        origin_boot,
                        None,
                        &msg,
                        Some(payload.to_vec()),
                        extra_delay_us,
                    )?;
                }
            }
        }
        Ok(active_groups)
    }

    fn maybe_trigger_synthetic_bug(&mut self, event: EventKind) -> Result<(), WorldFailure> {
        // Harness-only synthetic shrinker self-test trigger (inactive in normal runs).
        if matches!(
            self.synthetic_bug,
            Some(SyntheticSimBug::DuplicateCallAfterEvA)
        ) && event == EventKind::EvA
            && self.oracle.verified_call_terminals >= 1
        {
            let target_op = self
                .scenario
                .steps
                .iter()
                .find_map(|s| match s.action {
                    SimAction::CallMethod { op_label, .. } => Some(op_label),
                    _ => None,
                })
                .unwrap_or(11);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    target_op,
                    OracleCallOutcome::ResponseOk,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
        }
        Ok(())
    }

    pub(super) fn submit_field_get(
        &mut self,
        op_label: u32,
        consumer: ConsumerSlot,
        _timeout_ms: u64,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let token = self.ecu_a.next_call_token;
        self.ecu_a.next_call_token += 1;
        let target =
            self.ecu_a
                .registry
                .resolve_method_target(&dom, FIELD_GETTER, false, true, token);
        match target {
            Ok(MethodTargetDecision::FieldGetter { .. }) => {
                let actual_tag = self.ecu_a.field_cached_tag;
                self.oracle
                    .check_field_value(self.step_index, self.now(), "getter", actual_tag)
                    .map_err(WorldFailure::Oracle)?;
                self.record_trace(
                    "ecu-a",
                    format!("getter:op={op_label}:{}", consumer.as_str()),
                    "field_getter_ok",
                    format!("tag={actual_tag:?}"),
                )
            }
            Err(err) => self.record_trace(
                "ecu-a",
                format!("getter:op={op_label}:{}", consumer.as_str()),
                "field_getter_rejected",
                format!("{err:?}"),
            ),
            Ok(_) => Ok(()),
        }
    }

    pub(super) fn submit_field_setter(
        &mut self,
        op_label: u32,
        _consumer: ConsumerSlot,
        tag: u8,
        succeed: bool,
        complete_after_us: u64,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let token = self.ecu_a.next_call_token;
        self.ecu_a.next_call_token += 1;
        let target =
            self.ecu_a
                .registry
                .resolve_method_target(&dom, FIELD_SETTER, false, false, token);
        match target {
            Ok(MethodTargetDecision::FieldSetter(start)) => {
                let at = self
                    .now()
                    .saturating_add(MonoDuration::from_micros(complete_after_us.max(100)));
                self.schedule_event(
                    at,
                    16,
                    WorldEvent::FieldSetterFinish {
                        ecu_a_boot: self.ecu_a.boot,
                        op_label,
                        field_handle: start.field_handle,
                        call_token: token,
                        tag,
                        succeed,
                    },
                )?;
                self.record_trace(
                    "ecu-a",
                    format!("setter:op={op_label}"),
                    "field_setter_start",
                    format!("handle={} token={token}", start.field_handle.raw()),
                )
            }
            Err(err) => self.record_trace(
                "ecu-a",
                format!("setter:op={op_label}"),
                "field_setter_rejected",
                format!("{err:?}"),
            ),
            Ok(_) => Ok(()),
        }
    }

    pub(super) fn record_rejected_call(
        &mut self,
        op_label: u32,
        fire_and_forget: bool,
        deadline: MonoTime,
    ) -> Result<(), WorldFailure> {
        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                None,
                None,
            )
            .map_err(WorldFailure::Oracle)?;
        self.oracle
            .check_call_terminal(
                self.step_index,
                self.now(),
                op_label,
                OracleCallOutcome::Rejected,
                None,
                None,
            )
            .map_err(WorldFailure::Oracle)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_call(
        &mut self,
        op_label: u32,
        consumer: ConsumerSlot,
        transport: SimTransport,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        use_direct: bool,
        reply_rc: u8,
        fine_shift_ns: i32,
    ) -> Result<(), WorldFailure> {
        let deadline = self
            .now()
            .saturating_add(MonoDuration::saturating_from_millis(timeout_ms.max(1)));
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| (op_label as u8).wrapping_add((i & 0xff) as u8))
            .collect();

        // Cross-ECU direct is STRICTLY forbidden per Stage 5 §2.1.
        if use_direct && consumer.node() != NodeId::EcuA {
            self.cross_ecu_direct_denied += 1;
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                consumer.node().as_str(),
                format!("call:op={op_label}"),
                "direct_denied_cross_ecu",
                "forbidden",
            );
        }

        if use_direct
            && consumer == ConsumerSlot::LocalA
            && self.scenario.topology.allow_local_direct
            && self.check_cooperative_direct_denied(op_label)?
        {
            return Ok(());
        }

        // Remote call from ECU-B to ECU-A over real UDP (incl. TP) or TCP!
        if consumer.node() != NodeId::EcuB {
            return Ok(());
        }
        let Some(tcp_fault) =
            self.check_remote_call_preconditions(op_label, transport, fire_and_forget, deadline)?
        else {
            return Ok(());
        };

        self.dispatch_remote_call(
            op_label,
            transport,
            fire_and_forget,
            payload,
            deadline,
            reply_rc,
            fine_shift_ns,
            tcp_fault,
        )
    }

    fn check_cooperative_direct_denied(&mut self, op_label: u32) -> Result<bool, WorldFailure> {
        // Check real sole-provider eligibility on `ecu_a.registry` (PR-011 / runtime/src/direct.rs:200-224).
        // When MAIN_SERVICE_ID is cooperatively provided (`p1` + `p2`), direct grant MUST be denied!
        let dom = main_domain_key();
        let owners: BTreeSet<SessionId> = self
            .ecu_a
            .registry
            .local_provide_handles(&dom)
            .into_iter()
            .map(|(sess, _)| sess)
            .collect();
        if owners.len() != 1 {
            self.cooperative_direct_denied += 1;
            self.record_trace(
                "ecu-a",
                format!("call:op={op_label}"),
                "direct_denied_cooperative",
                format!("owners={}", owners.len()),
            )?;
            return Ok(true);
        }
        if !self.ecu_a.registry.local_available(&dom) {
            self.record_trace(
                "ecu-a",
                format!("call:op={op_label}"),
                "direct_denied_unavailable",
                "local_offer_incomplete",
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns `Ok(Some(tcp_fault))` when the remote call passes all readiness,
    /// endpoint-rotation, wait-budget, and pre-admission fault gates; `Ok(None)`
    /// when skipped or rejected cleanly.
    fn check_remote_call_preconditions(
        &mut self,
        op_label: u32,
        transport: SimTransport,
        fire_and_forget: bool,
        deadline: MonoTime,
    ) -> Result<Option<Option<(u32, FaultKind)>>, WorldFailure> {
        let wire_key = main_wire_key();
        if self.ecu_b.sd.remote_service(self.now(), wire_key).is_none() {
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_skipped",
                "remote_service_unavailable",
            )?;
            return Ok(None);
        }
        // Enforce real link & security readiness on ECU-B BEFORE admitting/sending!
        match transport {
            SimTransport::Udp => {
                if !self.ecu_b.udp_ready || !self.ecu_b.sec_ready {
                    self.record_rejected_call(op_label, fire_and_forget, deadline)?;
                    self.record_trace(
                        "ecu-b",
                        format!("call:op={op_label}"),
                        "call_rejected_link_down",
                        format!(
                            "udp_ready={} sec_ready={}",
                            self.ecu_b.udp_ready, self.ecu_b.sec_ready
                        ),
                    )?;
                    return Ok(None);
                }
            }
            SimTransport::Tcp => {
                if !self.ecu_b.tcp_ready || !self.ecu_a.tcp_ready || !self.ecu_b.sec_ready {
                    self.record_rejected_call(op_label, fire_and_forget, deadline)?;
                    self.record_trace(
                        "ecu-b",
                        format!("call:op={op_label}"),
                        "call_rejected_link_down",
                        format!(
                            "tcp_b={} tcp_a={} sec_b={}",
                            self.ecu_b.tcp_ready, self.ecu_a.tcp_ready, self.ecu_b.sec_ready
                        ),
                    )?;
                    return Ok(None);
                }
            }
        }

        if transport == SimTransport::Udp
            && self.udp.rotation_pending
            && let Err(reason) = self.udp.rotate(self.now())
        {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                reason,
            )?;
            return Ok(None);
        }
        if transport == SimTransport::Tcp
            && self
                .tcp_streams
                .get(&(self.tcp_conn_gen, NodeId::EcuB))
                .is_some_and(|c| c.closed)
        {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "stream_closing",
            )?;
            return Ok(None);
        }

        const WAIT_WEIGHT: usize = 64;
        if self.ecu_b.sdk_wait.can_admit(WAIT_WEIGHT).is_err() {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "sdk_wait_budget",
            )?;
            return Ok(None);
        }

        // Check pre-admission TCP `ResourceReject` fault BEFORE mutating outbound/wait state!
        let tcp_fault = if transport == SimTransport::Tcp {
            self.match_fault(FaultTarget::TcpStreamFrame)
        } else {
            None
        };
        if let Some((rid, FaultKind::ResourceReject)) = tcp_fault {
            self.mark_fault_observed(rid);
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_resource_rejected",
                format!("fault_id={rid}"),
            )?;
            return Ok(None);
        }
        Ok(Some(tcp_fault))
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_remote_call(
        &mut self,
        op_label: u32,
        transport: SimTransport,
        fire_and_forget: bool,
        payload: Vec<u8>,
        deadline: MonoTime,
        reply_rc: u8,
        fine_shift_ns: i32,
        tcp_fault: Option<(u32, FaultKind)>,
    ) -> Result<(), WorldFailure> {
        const WAIT_WEIGHT: usize = 64;
        let payload_len = payload.len();
        let method_id = match (transport, fire_and_forget) {
            (SimTransport::Udp, false) => METHOD_UDP_RR,
            (SimTransport::Tcp, false) => METHOD_TCP_RR,
            (SimTransport::Tcp, true) => METHOD_TCP_FF,
            (SimTransport::Udp, true) => METHOD_UDP_FF,
        };

        let (cid, assoc) = match transport {
            SimTransport::Udp => (self.udp.client_id, &mut self.udp.association),
            SimTransport::Tcp => (0x0200, &mut self.ecu_b.tcp_outbound),
        };
        let Ok((pending_key, job_id)) =
            assoc.allocate_request_ids(MAIN_SERVICE_ID, method_id, cid, None)
        else {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "outbound_id_exhausted",
            );
        };

        let fine_deadline = FineMonoTime::from_mono_time(deadline);
        assoc.insert_pending(
            pending_key,
            job_id,
            MAIN_MAJOR,
            fire_and_forget,
            fine_deadline,
            None,
        );
        let sdk_op_id = u64::from(op_label);
        let _ = self
            .ecu_b
            .sdk_wait
            .insert_method(sdk_op_id, WAIT_WEIGHT, deadline, false);
        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                (!fire_and_forget).then_some(reply_rc),
                (fire_and_forget || reply_rc == 0).then(|| payload.clone()),
            )
            .map_err(WorldFailure::Oracle)?;
        self.oracle
            .acquire_resource("call_b", format!("op={op_label}"), 1);

        self.ecu_b.in_flight_calls.insert(
            op_label,
            PendingRemoteCall {
                transport,
                key: pending_key,
                job_id,
                sdk_op_id,
                deadline,
                fine_shift_ns,
            },
        );
        if !fire_and_forget {
            self.ecu_b.remote_reply_rc.insert(op_label, reply_rc);
        }

        let payload_hash = payload_digest(&payload);
        let req_msg = Message {
            service_id: MAIN_SERVICE_ID,
            method_id,
            client_id: pending_key.client_id,
            session_id: pending_key.session_id,
            interface_version: MAIN_MAJOR,
            message_type: if fire_and_forget {
                message_type::REQUEST_NO_RETURN
            } else {
                message_type::REQUEST
            },
            return_code: return_code::OK,
            payload: Bytes::from(payload),
        };

        // Schedule actual wire transmission and defer `SendWriteComplete` until the
        // LAST segment / LAST byte has actually been written to the wire!
        match transport {
            SimTransport::Udp => {
                let src = SocketAddr::new(ECU_B_SD.ip(), self.udp.port);
                let last_write_at = self.send_udp_message(
                    NodeId::EcuB,
                    NodeId::EcuA,
                    src,
                    ECU_A_UDP_PORT,
                    self.ecu_b.boot,
                    Some(op_label),
                    &req_msg,
                    None,
                    0,
                    false,
                )?;
                let written_at =
                    FineMonoTime::from_nanos(u128::from(last_write_at.as_micros()) * 1_000 + 100);
                self.schedule_event(
                    last_write_at,
                    0,
                    WorldEvent::SendWriteComplete {
                        ecu_b_boot: self.ecu_b.boot,
                        op_label,
                        transport: SimTransport::Udp,
                        conn_gen: None,
                        key: pending_key,
                        job_id,
                        sdk_op_id,
                        fire_and_forget,
                        written_at,
                    },
                )?;
            }
            SimTransport::Tcp => {
                self.queue_tcp_frame(
                    NodeId::EcuB,
                    NodeId::EcuA,
                    self.tcp_conn_gen,
                    self.ecu_b.boot,
                    Some(op_label),
                    &req_msg,
                    None,
                    0,
                    tcp_fault,
                    Some((pending_key, job_id, fire_and_forget)),
                )?;
            }
        }
        self.record_trace(
            "ecu-b",
            format!("call:op={op_label} ses={}", pending_key.session_id),
            "call_submit",
            format!(
                "transport={} ff={fire_and_forget} len={payload_len} rc={reply_rc} hash=0x{payload_hash:016x}",
                transport.as_str()
            ),
        )
    }

    pub(super) fn cancel_call(&mut self, op_label: u32) -> Result<(), WorldFailure> {
        if let Some(call) = self.ecu_b.in_flight_calls.remove(&op_label) {
            self.ecu_b.remote_reply_rc.remove(&op_label);
            let _ = self.ecu_b.sdk_wait.remove(call.sdk_op_id);
            let now_fine = self.fine_now();
            match call.transport {
                SimTransport::Udp => {
                    let _ = self.udp.association.expire_pending(now_fine, &[call.key]);
                }
                SimTransport::Tcp => {
                    let _ = self
                        .ecu_b
                        .tcp_outbound
                        .expire_pending(now_fine, &[call.key]);
                }
            }
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Cancelled,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "call_b",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "cancel_call",
                "cancelled",
            )?;
        } else if let Some((gen_id, direct_op)) = self.direct_ops.remove(&op_label) {
            let _ = self.ecu_a.direct_submit.cancel_call(direct_op, self.now());
            self.finish_direct_drain(gen_id);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Cancelled,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "direct_call_a",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}:gen={gen_id}"),
                "cancel_direct",
                "cancelled",
            )?;
        }
        Ok(())
    }
}

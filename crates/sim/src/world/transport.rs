//! Simulated UDP (including TP segmentation/faults), serial TCP byte-stream
//! framing, generation closure, endpoint invalidation, and assembled message delivery.

use super::IntegratedWorld;
use super::types::{
    ECU_A_SD, ECU_A_UDP_PORT, ECU_B_NOTIF_UDP_BASE_PORT, ECU_B_TCP_BASE_PORT, WorldEvent,
    WorldFailure, event_kind_from_id, main_domain_key,
};
use crate::oracle::{OracleCallOutcome, OracleTpKey, OracleViolation};
use crate::payload_digest;
use crate::scenario::{FaultKind, FaultTarget, NodeId, SimTransport};
use someipx_protocol::call::{SdkReplyInput, TerminalKind, validate_reply_header};
use someipx_protocol::id::HandleId;
use someipx_protocol::outbound::{
    OutboundPendingKey, OutboundResponseDecision, OutboundWireHeader,
};
use someipx_protocol::subscription::ConsumerAction;
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{Bytes, Message, Reassembler, segment_parts};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

impl IntegratedWorld {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_udp_message(
        &mut self,
        from: NodeId,
        to: NodeId,
        source: SocketAddr,
        dest_port: u16,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
        is_notification: bool,
    ) -> Result<MonoTime, WorldFailure> {
        let cfg = self.tp_config();
        let parts: Vec<_> = segment_parts(msg, &cfg).unwrap().collect();
        let is_tp = parts.len() > 1;
        let tp_key = is_tp.then_some(OracleTpKey {
            dest: to,
            dest_port,
            source,
            service_id: msg.service_id,
            method_id: msg.method_id,
            client_id: msg.client_id,
            interface_version: msg.interface_version,
            base_type: msg.message_type & !message_type::TP_FLAG,
        });

        let mut encoded_segments: Vec<Vec<u8>> = parts.iter().map(|s| s.encode()).collect();

        // Check fault rules on TP or UDP notifications.
        let mut reorder_hit = None;
        if is_tp
            && let Some((rid, FaultKind::ReorderTp)) = self.match_fault(FaultTarget::UdpTpMessage)
        {
            encoded_segments.reverse();
            reorder_hit = Some(rid);
            self.udp_tp_reordered += 1;
        }

        let mut dup_hit = None;
        if is_notification && let Some((rid, kind)) = self.match_fault(FaultTarget::UdpNotification)
        {
            match kind {
                FaultKind::DropWire => {
                    self.mark_fault_observed(rid);
                    self.record_trace(
                        from.as_str(),
                        format!("udp:mid=0x{:04x}", msg.method_id),
                        "udp_notif_dropped_wire",
                        format!("fault_id={rid}"),
                    )?;
                    return Ok(self.now());
                }
                FaultKind::Duplicate => {
                    dup_hit = Some(rid);
                }
                _ => {}
            }
        }

        if let Some(key) = tp_key {
            self.oracle
                .register_tp_original(key, msg.session_id, msg.payload.to_vec());
            if dup_hit.is_some() {
                self.oracle
                    .register_tp_original(key, msg.session_id, msg.payload.to_vec());
            }
        }

        let last_write_at = self.schedule_udp_segments(
            from,
            to,
            source,
            dest_port,
            origin_boot,
            op_label,
            encoded_segments,
            expected_payload,
            extra_delay_us,
            dup_hit,
        )?;
        if let Some(rid) = reorder_hit {
            self.mark_fault_observed(rid);
        }
        Ok(last_write_at)
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_udp_segments(
        &mut self,
        from: NodeId,
        to: NodeId,
        source: SocketAddr,
        dest_port: u16,
        origin_boot: u64,
        op_label: Option<u32>,
        encoded_segments: Vec<Vec<u8>>,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
        dup_hit: Option<u32>,
    ) -> Result<MonoTime, WorldFailure> {
        let now = self.now();
        let transit_delay = 1_000u64.saturating_add(extra_delay_us);
        let mut last_write_at = now;
        for (idx, seg_bytes) in encoded_segments.into_iter().enumerate() {
            let write_at = now.saturating_add(MonoDuration::from_micros((idx as u64) * 200));
            last_write_at = write_at;
            let deliver_at = write_at.saturating_add(MonoDuration::from_micros(transit_delay));
            let fine_rx = FineMonoTime::from_nanos(
                u128::from(deliver_at.as_micros()) * 1_000 + 250 + (idx as u128) * 10,
            );
            let len = seg_bytes.len();
            self.schedule_event(
                deliver_at,
                len,
                WorldEvent::UdpDataDeliver {
                    from,
                    to,
                    source,
                    dest_port,
                    origin_boot,
                    op_label,
                    bytes: seg_bytes.clone(),
                    expected_payload: expected_payload.clone(),
                    fine_rx,
                },
            )?;
            if let Some(rid) = dup_hit {
                let dup_at = deliver_at.saturating_add(MonoDuration::from_micros(300));
                let dup_fine =
                    FineMonoTime::from_nanos(u128::from(dup_at.as_micros()) * 1_000 + 300);
                self.schedule_event(
                    dup_at,
                    len,
                    WorldEvent::UdpDataDeliver {
                        from,
                        to,
                        source,
                        dest_port,
                        origin_boot,
                        op_label,
                        bytes: seg_bytes,
                        expected_payload: expected_payload.clone(),
                        fine_rx: dup_fine,
                    },
                )?;
                self.mark_fault_observed(rid);
            }
        }
        Ok(last_write_at)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_tcp_message(
        &mut self,
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        let fault = self.match_fault(FaultTarget::TcpStreamFrame);
        self.queue_tcp_frame(
            from,
            to,
            conn_gen,
            origin_boot,
            op_label,
            msg,
            expected_payload,
            extra_delay_us,
            fault,
            None,
        )
    }

    /// Reserve serial writer time, without committing any bytes before the
    /// writer wakes. A cancelled zero-byte job cannot become a receive event.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn queue_tcp_frame(
        &mut self,
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
        fault: Option<(u32, FaultKind)>,
        request: Option<(OutboundPendingKey, u64, bool)>,
    ) -> Result<(), WorldFailure> {
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        let mut bytes = msg.encode().unwrap();
        let mut chunk_size = bytes.len();
        let mut eof = false;
        let mut pause = 0;
        if let Some((rid, kind)) = fault {
            match kind {
                FaultKind::ResourceReject => {
                    self.mark_fault_observed(rid);
                    return Ok(());
                }
                FaultKind::TcpShortWrite(n) => {
                    self.tcp_short_writes += 1;
                    chunk_size = n.max(1);
                }
                FaultKind::TcpWouldBlock => pause = 10_000,
                FaultKind::TcpHalfFrameEof => {
                    bytes.truncate(bytes.len() / 2);
                    eof = true;
                }
                _ => return Err(WorldFailure::InvalidScenario("invalid TCP fault".into())),
            }
            self.mark_fault_observed(rid);
        }
        let now = self.now();
        let stream = self.tcp_streams.entry((conn_gen, from)).or_default();
        if stream.closed {
            return Ok(());
        }
        let start = stream
            .next_write_at
            .max(now)
            .saturating_add(MonoDuration::from_micros(pause));
        stream.next_write_at = start.saturating_add(MonoDuration::from_micros(
            bytes.len().div_ceil(chunk_size) as u64 * 50,
        ));
        stream.closed = eof;
        self.schedule_event(
            start,
            bytes.len(),
            WorldEvent::TcpBeginWrite {
                from,
                to,
                conn_gen,
                origin_boot,
                op_label,
                bytes,
                chunk_size,
                eof,
                delay_us: 1_000u64.saturating_add(extra_delay_us),
                expected_payload,
                request,
            },
        )
    }

    pub(super) fn close_tcp_generation(&mut self, conn_gen: u64) -> Result<(), WorldFailure> {
        let now = self.now();
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        self.oracle.mark_tcp_generation_closed(conn_gen);
        self.ecu_a.tcp_decoders.remove(&conn_gen);
        self.ecu_b.tcp_decoders.remove(&conn_gen);
        self.tcp_streams.clear();
        self.fail_ecu_b_transport(false, Some(conn_gen), now)?;
        self.ecu_b
            .tcp_outbound
            .rotate_epoch(false, now)
            .expect("TCP uses no retired datagram slots");
        self.tcp_conn_gen += 1;
        self.tcp_local_port = if self.tcp_local_port >= 60_000 {
            ECU_B_TCP_BASE_PORT
        } else {
            self.tcp_local_port + 1
        };
        Ok(())
    }

    /// Process EVERY pending call drained from real `OutboundAssociationCore::on_transport_failed`,
    /// completing its `SdkWaitTable` entry and verifying return value (never dropping real state).
    pub(super) fn fail_ecu_b_transport(
        &mut self,
        fail_udp: bool,
        fail_tcp_gen: Option<u64>,
        now: MonoTime,
    ) -> Result<(), WorldFailure> {
        let fine_now = FineMonoTime::from_mono_time(now);
        let mut drained: Vec<(SimTransport, OutboundPendingKey, u64)> = Vec::new();
        if fail_udp {
            for (key, job_id) in self.udp.association.on_transport_failed(fine_now) {
                drained.push((SimTransport::Udp, key, job_id));
            }
        }
        if fail_tcp_gen.is_some() {
            for (key, job_id) in self.ecu_b.tcp_outbound.on_transport_failed(fine_now) {
                drained.push((SimTransport::Tcp, key, job_id));
            }
        }
        for (transport, key, job_id) in drained {
            let matched_op = self.ecu_b.in_flight_calls.iter().find_map(|(&op, c)| {
                (c.transport == transport && c.key == key && c.job_id == job_id).then_some(op)
            });
            if let Some(op) = matched_op
                && let Some(call) = self.ecu_b.in_flight_calls.remove(&op)
            {
                self.ecu_b.remote_reply_rc.remove(&op);
                let sdk_dec = self.ecu_b.sdk_wait.complete(
                    call.sdk_op_id,
                    SdkReplyInput::Error(TerminalKind::Disconnected),
                    now,
                );
                if sdk_dec.is_none() {
                    return Err(WorldFailure::Oracle(OracleViolation {
                        property: "sdk_wait_completion_matched",
                        step: self.step_index,
                        time: now,
                        identity: format!("call:op={op}"),
                        expected: format!("SdkWaitTable entry for op={}", call.sdk_op_id),
                        actual: "None (missed SDK wait cleanup)".to_owned(),
                    }));
                }
                self.oracle
                    .check_call_terminal(
                        self.step_index,
                        now,
                        op,
                        OracleCallOutcome::Disconnected,
                        None,
                        None,
                    )
                    .map_err(WorldFailure::Oracle)?;
                self.oracle
                    .release_resource(self.step_index, now, "call_b", format!("op={op}"), 1)
                    .map_err(WorldFailure::Oracle)?;
            }
        }
        Ok(())
    }

    pub(super) fn invalidate_endpoints(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        self.ecu_b.ledger = None;
        self.ecu_b.pending_sample_meta.clear();
        self.close_tcp_generation(self.tcp_conn_gen)?;
        self.fail_ecu_b_transport(true, None, now)?;
        // Both UDP receivers have been removed. No old partial assembly may
        // survive, even when acquiring the next outgoing lease must wait.
        self.ecu_b.tp_reassembler = Reassembler::with_budget(
            self.ecu_b.tp_budget.clone(),
            self.scenario.budgets.tp_max_sessions,
            self.scenario.budgets.tp_timeout_ms,
        );
        if let Err(reason) = self.udp.rotate(now) {
            self.record_trace("ecu-b", "udp", "rotation_blocked", reason)?;
        }
        self.notif_udp_port = if self.notif_udp_port >= 60_000 {
            ECU_B_NOTIF_UDP_BASE_PORT
        } else {
            self.notif_udp_port + 1
        };
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn deliver_assembled_message(
        &mut self,
        to: NodeId,
        transport: SimTransport,
        udp_source: Option<SocketAddr>,
        conn_gen: Option<u64>,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: Message,
        expected_payload: Option<&[u8]>,
        fine_rx: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        let now = self.now();
        if to == NodeId::EcuA && msg.message_type == message_type::REQUEST_NO_RETURN {
            self.oracle.expect_ff(op_label.expect("remote FF label"));
        }
        match (to, msg.message_type) {
            (NodeId::EcuA, message_type::REQUEST) => {
                self.deliver_ecu_a_request(transport, udp_source, conn_gen, op_label, msg)
            }
            (NodeId::EcuA, message_type::REQUEST_NO_RETURN) => {
                self.deliver_ecu_a_ff(now, op_label, msg)
            }
            (NodeId::EcuB, message_type::RESPONSE | message_type::ERROR) => {
                self.deliver_ecu_b_response(now, transport, op_label, msg, fine_rx)
            }
            (NodeId::EcuB, message_type::NOTIFICATION) => {
                self.deliver_ecu_b_notification(now, origin_boot, msg, expected_payload)
            }
            _ => Ok(()),
        }
    }

    fn deliver_ecu_a_request(
        &mut self,
        transport: SimTransport,
        udp_source: Option<SocketAddr>,
        conn_gen: Option<u64>,
        op_label: Option<u32>,
        msg: Message,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        if !self.ecu_a.registry.local_available(&dom) {
            return Ok(());
        }
        let reply_rc = op_label
            .and_then(|op| self.ecu_b.remote_reply_rc.remove(&op))
            .unwrap_or(0);
        let (reply_type, reply_code, reply_payload) = if reply_rc == 0 {
            (message_type::RESPONSE, return_code::OK, msg.payload)
        } else {
            (message_type::ERROR, reply_rc, Bytes::new())
        };
        let reply = Message {
            service_id: msg.service_id,
            method_id: msg.method_id,
            client_id: msg.client_id,
            session_id: msg.session_id,
            interface_version: msg.interface_version,
            message_type: reply_type,
            return_code: reply_code,
            payload: reply_payload,
        };
        match transport {
            SimTransport::Udp => {
                if self.ecu_a.udp_ready && self.ecu_a.sec_ready {
                    let _ = self.send_udp_message(
                        NodeId::EcuA,
                        NodeId::EcuB,
                        SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                        udp_source.expect("UDP request source").port(),
                        self.ecu_a.boot,
                        op_label,
                        &reply,
                        None,
                        0,
                        false,
                    )?;
                }
            }
            SimTransport::Tcp => {
                if let Some(cg) = conn_gen
                    && self.ecu_b.tcp_ready
                    && self.ecu_a.tcp_ready
                {
                    self.send_tcp_message(
                        NodeId::EcuA,
                        NodeId::EcuB,
                        cg,
                        self.ecu_a.boot,
                        op_label,
                        &reply,
                        None,
                        0,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn deliver_ecu_a_ff(
        &mut self,
        now: MonoTime,
        op_label: Option<u32>,
        msg: Message,
    ) -> Result<(), WorldFailure> {
        // FF request received on provider: MUST NOT emit any reply!
        self.oracle
            .receive_ff(
                self.step_index,
                now,
                op_label.expect("remote FF label"),
                &msg.payload,
            )
            .map_err(WorldFailure::Oracle)?;
        let digest = payload_digest(&msg.payload);
        self.record_trace(
            "ecu-a",
            format!("ff:mid=0x{:04x}:ses={}", msg.method_id, msg.session_id),
            "ff_received",
            format!("len={} hash=0x{digest:016x}", msg.payload.len()),
        )
    }

    fn deliver_ecu_b_response(
        &mut self,
        now: MonoTime,
        transport: SimTransport,
        op_label: Option<u32>,
        msg: Message,
        fine_rx: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        let hdr = OutboundWireHeader {
            service_id: msg.service_id,
            method_id: msg.method_id,
            client_id: msg.client_id,
            session_id: msg.session_id,
            interface_version: msg.interface_version,
            message_type: msg.message_type,
            return_code: msg.return_code,
        };
        // Apply optional sub-microsecond negative shift to test FineMonoTime rejection!
        let effective_rx = if let Some(lbl) = op_label
            && let Some(call) = self.ecu_b.in_flight_calls.get(&lbl)
            && call.fine_shift_ns < 0
        {
            let shift = (-call.fine_shift_ns) as u128;
            FineMonoTime::from_nanos(fine_rx.as_nanos().saturating_sub(shift))
        } else {
            fine_rx
        };
        let fine_now = self.fine_now();
        let assoc = match transport {
            SimTransport::Udp => &mut self.udp.association,
            SimTransport::Tcp => &mut self.ecu_b.tcp_outbound,
        };
        match assoc.on_response(&hdr, effective_rx, fine_now) {
            OutboundResponseDecision::Complete { key, job_id, .. } => {
                let matched_lbl = self.ecu_b.in_flight_calls.iter().find_map(|(&l, c)| {
                    (c.transport == transport && c.key == key && c.job_id == job_id).then_some(l)
                });
                if let Some(lbl) = matched_lbl
                    && let Some(call) = self.ecu_b.in_flight_calls.remove(&lbl)
                {
                    let valid = validate_reply_header(msg.message_type, msg.return_code).unwrap();
                    let sdk_dec = self.ecu_b.sdk_wait.complete(
                        call.sdk_op_id,
                        SdkReplyInput::Success(valid),
                        now,
                    );
                    if sdk_dec.is_none() {
                        return Err(WorldFailure::Oracle(OracleViolation {
                            property: "sdk_wait_completion_matched",
                            step: self.step_index,
                            time: now,
                            identity: format!("call:op={lbl}"),
                            expected: format!("SdkWaitTable completion for op={}", call.sdk_op_id),
                            actual: "None (SDK wait entry missing or wrong ID)".to_owned(),
                        }));
                    }
                    let out = if msg.message_type == message_type::RESPONSE {
                        OracleCallOutcome::ResponseOk
                    } else {
                        OracleCallOutcome::ResponseError(msg.return_code)
                    };
                    self.oracle
                        .check_call_terminal(
                            self.step_index,
                            now,
                            lbl,
                            out,
                            Some(effective_rx),
                            Some(&msg.payload),
                        )
                        .map_err(WorldFailure::Oracle)?;
                    self.oracle
                        .release_resource(self.step_index, now, "call_b", format!("op={lbl}"), 1)
                        .map_err(WorldFailure::Oracle)?;
                    let digest = payload_digest(&msg.payload);
                    self.record_trace(
                        "ecu-b",
                        format!("call:op={lbl}"),
                        "remote_rr_complete",
                        format!(
                            "type={} rc={} len={} hash=0x{digest:016x} rx_ns={} tie={}",
                            msg.message_type,
                            msg.return_code,
                            msg.payload.len(),
                            effective_rx.as_nanos(),
                            self.last_dispatched_tie_key
                        ),
                    )?;
                }
            }
            OutboundResponseDecision::Ignored(reason) => {
                self.record_trace(
                    "ecu-b",
                    format!("rx_resp:ses={}", msg.session_id),
                    "remote_reply_ignored",
                    format!("{reason:?} rx_ns={}", effective_rx.as_nanos()),
                )?;
            }
        }
        Ok(())
    }

    fn deliver_ecu_b_notification(
        &mut self,
        now: MonoTime,
        origin_boot: u64,
        msg: Message,
        expected_payload: Option<&[u8]>,
    ) -> Result<(), WorldFailure> {
        let Some(event_kind) = event_kind_from_id(msg.method_id) else {
            return Ok(());
        };
        let all_consumers: BTreeMap<HandleId, Vec<u16>> = self
            .ecu_b
            .subs
            .values()
            .map(|(_, h, evs)| (*h, evs.iter().map(|e| e.event_id()).collect()))
            .collect();
        let member = self
            .ecu_b
            .event_members
            .iter()
            .find(|m| m.id == msg.method_id)
            .cloned();
        let mut delivered_labels = BTreeSet::new();
        let require_exact_match = self.oracle.observe_sample(
            event_kind,
            origin_boot,
            expected_payload.ok_or_else(|| {
                WorldFailure::InvalidScenario("missing original notification".into())
            })?,
        );
        if let (Some(ledger), Some(member)) = (&mut self.ecu_b.ledger, member) {
            let mut cactions = Vec::new();
            ledger.on_notification(
                now,
                &member,
                msg.payload.len(),
                &all_consumers,
                &mut cactions,
            );
            for ca in cactions {
                match ca {
                    ConsumerAction::DeliverLive { event_id } => {
                        let recips = self.ecu_b.registry.network_notification_recipients(
                            &main_domain_key(),
                            event_id,
                            None,
                        );
                        for r in recips {
                            if let Some(&lbl) = self
                                .ecu_b
                                .subs
                                .iter()
                                .find_map(|(l, &(_, h, _))| (h == r.handle).then_some(l))
                            {
                                delivered_labels.insert(lbl);
                            }
                        }
                    }
                    ConsumerAction::StorePendingSample { event_id } => {
                        self.ecu_b
                            .pending_sample_meta
                            .insert(event_id, (origin_boot, msg.payload.to_vec()));
                    }
                    ConsumerAction::DropPendingSamples { event_ids } => {
                        for ev_id in event_ids {
                            self.ecu_b.pending_sample_meta.remove(&ev_id);
                        }
                    }
                    _ => {}
                }
            }
        }
        self.oracle
            .check_notification_delivery(
                self.step_index,
                now,
                NodeId::EcuB,
                event_kind,
                origin_boot,
                require_exact_match,
                &delivered_labels,
                expected_payload,
                Some(&msg.payload),
            )
            .map_err(WorldFailure::Oracle)?;
        let digest = payload_digest(&msg.payload);
        self.record_trace(
            "ecu-b",
            format!(
                "notif:ev={} len={} hash=0x{digest:016x}",
                event_kind.as_str(),
                msg.payload.len()
            ),
            "network_notification",
            format!("recipients={delivered_labels:?} origin_boot={origin_boot}"),
        )
    }
}

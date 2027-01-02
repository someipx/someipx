//! Unified event-queue dispatch (`pump_due_events`, `handle_world_event`).

use super::IntegratedWorld;
use super::types::{
    ECU_B_NOTIF_UDP_BASE_PORT, ECU_B_SD, FIELD_GETTER, FIELD_SETTER, SESS_LOCAL_A, SESS_P1,
    SESS_P2, WorldEvent, WorldFailure, main_domain_key, main_wire_key,
};
use crate::oracle::{OracleCallOutcome, OracleTpKey, OracleViolation};
use crate::scenario::{EventKind, NodeId, SimTransport};
use someipx_protocol::call::{ReplyKind, SdkReplyInput};
use someipx_protocol::direct::{DirectClaimDecision, DirectClaimedReplyDecision};
use someipx_protocol::field::ProviderFieldKey;
use someipx_protocol::id::{AssociationGeneration, AssociationKey, HandleId, ProviderTransport};
use someipx_protocol::outbound::{OutboundFfSentDecision, OutboundPendingKey};
use someipx_protocol::sd::SdDatagram;
use someipx_protocol::service::FieldSetterCommit;
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::TcpDecoder;
use someipx_wire::protocol::{message_type, return_code};
use std::net::{IpAddr, SocketAddr};

impl IntegratedWorld {
    pub(super) fn pump_due_events(&mut self) -> Result<(), WorldFailure> {
        while let Some(ev) = self.queue.pop_due(self.now()) {
            self.events_processed += 1;
            self.last_dispatched_tie_key = ev.tie_key;
            self.check_bounds()?;
            self.handle_world_event(ev.payload)?;
            self.oracle
                .check_dispatch(self.step_index, self.now())
                .map_err(WorldFailure::Oracle)?;
            self.drain_sd_events()?;
        }
        Ok(())
    }

    fn handle_world_event(&mut self, event: WorldEvent) -> Result<(), WorldFailure> {
        let now = self.now();
        match event {
            WorldEvent::SdDatagramDeliver {
                to,
                source,
                destination,
                bytes,
            } => {
                self.handle_sd_datagram_deliver(now, to, source, destination, bytes);
                Ok(())
            }
            WorldEvent::TcpBeginWrite {
                from,
                to,
                conn_gen,
                origin_boot,
                op_label,
                bytes,
                chunk_size,
                eof,
                delay_us,
                expected_payload,
                request,
            } => self.handle_tcp_begin_write(
                now,
                from,
                to,
                conn_gen,
                origin_boot,
                op_label,
                bytes,
                chunk_size,
                eof,
                delay_us,
                expected_payload,
                request,
            ),
            WorldEvent::SendWriteComplete {
                ecu_b_boot,
                op_label,
                transport,
                conn_gen,
                key,
                job_id,
                sdk_op_id,
                fire_and_forget,
                written_at,
            } => self.handle_send_write_complete(
                now,
                ecu_b_boot,
                op_label,
                transport,
                conn_gen,
                key,
                job_id,
                sdk_op_id,
                fire_and_forget,
                written_at,
            ),
            WorldEvent::UdpDataDeliver {
                from: _,
                to,
                source,
                dest_port,
                origin_boot,
                op_label,
                bytes,
                expected_payload,
                fine_rx,
            } => self.handle_udp_data_deliver(
                now,
                to,
                source,
                dest_port,
                origin_boot,
                op_label,
                bytes,
                expected_payload,
                fine_rx,
            ),
            WorldEvent::TcpChunkDeliver {
                to,
                conn_gen,
                origin_boot,
                op_label,
                chunk,
                is_eof,
                expected_payload,
                fine_rx,
            } => self.handle_tcp_chunk_deliver(
                now,
                to,
                conn_gen,
                origin_boot,
                op_label,
                chunk,
                is_eof,
                expected_payload,
                fine_rx,
            ),
            WorldEvent::FieldSetterFinish {
                ecu_a_boot,
                op_label,
                field_handle,
                call_token,
                tag,
                succeed,
            } => self.handle_field_setter_finish(
                now,
                ecu_a_boot,
                op_label,
                field_handle,
                call_token,
                tag,
                succeed,
            ),
            WorldEvent::DirectReplyDeliver {
                ecu_a_boot,
                op_label,
                grant_gen,
                direct_op,
                payload,
                return_code: rc,
            } => self.handle_direct_reply_deliver(
                now, ecu_a_boot, op_label, grant_gen, direct_op, payload, rc,
            ),
            WorldEvent::SimRaceReply {
                ecu_a_boot,
                op_label,
                token,
            } => self.handle_sim_race_reply(now, ecu_a_boot, op_label, token),
            WorldEvent::SimRaceCancel {
                ecu_a_boot,
                op_label,
            } => self.handle_sim_race_cancel(now, ecu_a_boot, op_label),
        }
    }

    fn handle_sd_datagram_deliver(
        &mut self,
        now: MonoTime,
        to: NodeId,
        source: SocketAddr,
        destination: IpAddr,
        bytes: Vec<u8>,
    ) {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes.len());
        let dg = SdDatagram {
            bytes,
            source,
            destination,
            interface: 0,
        };
        match to {
            NodeId::EcuA => {
                // Ensure TCP provider association is registered on ECU-A when ECU-B's TCP is ready.
                if self.ecu_a.tcp_ready && self.ecu_b.tcp_ready {
                    self.ecu_a.sd.set_provider_association(
                        AssociationKey {
                            service: main_wire_key(),
                            peer: SocketAddr::new(ECU_B_SD.ip(), self.tcp_local_port),
                            transport: ProviderTransport::Tcp,
                        },
                        Some(AssociationGeneration(self.tcp_conn_gen)),
                    );
                }
                let parsed = self.ecu_a.sd.parse_datagram(&dg);
                for item in parsed.into_iter().flatten() {
                    let _ = self.ecu_a.sd.apply_message(now, item, &mut self.sampler_a);
                }
            }
            NodeId::EcuB => {
                let parsed = self.ecu_b.sd.parse_datagram(&dg);
                for item in parsed.into_iter().flatten() {
                    let _ = self.ecu_b.sd.apply_message(now, item, &mut self.sampler_b);
                }
            }
            NodeId::EcuC => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tcp_begin_write(
        &mut self,
        now: MonoTime,
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        bytes: Vec<u8>,
        chunk_size: usize,
        eof: bool,
        delay_us: u64,
        expected_payload: Option<Vec<u8>>,
        request: Option<(OutboundPendingKey, u64, bool)>,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes -= bytes.len();
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        if let Some((key, job_id, _)) = request {
            let eligible = op_label
                .and_then(|op| self.ecu_b.in_flight_calls.get(&op))
                .is_some_and(|c| {
                    c.transport == SimTransport::Tcp
                        && c.key == key
                        && c.job_id == job_id
                        && now < c.deadline
                });
            if !eligible {
                if eof {
                    self.tcp_streams.entry((conn_gen, from)).or_default().closed = false;
                }
                return Ok(());
            }
        }
        // Once writing starts, finish the frame or close the generation.
        // Ordered arrival is distinct from writer availability.
        let mut written = now;
        let count = bytes.len().div_ceil(chunk_size);
        for (index, chunk) in bytes.chunks(chunk_size).enumerate() {
            written = now.saturating_add(MonoDuration::from_micros(index as u64 * 50));
            let stream = self.tcp_streams.entry((conn_gen, from)).or_default();
            let at = written
                .saturating_add(MonoDuration::from_micros(delay_us))
                .max(stream.next_delivery_at);
            stream.next_delivery_at = at.saturating_add(MonoDuration::from_micros(1));
            let last = index + 1 == count;
            self.schedule_event(
                at,
                chunk.len(),
                WorldEvent::TcpChunkDeliver {
                    to,
                    conn_gen,
                    origin_boot,
                    op_label,
                    chunk: chunk.to_vec(),
                    is_eof: eof && last,
                    expected_payload: if last { expected_payload.clone() } else { None },
                    fine_rx: FineMonoTime::from_nanos(u128::from(at.as_micros()) * 1000 + 250),
                },
            )?;
        }
        if !eof && let Some((key, job_id, fire_and_forget)) = request {
            let op_label = op_label.expect("request operation");
            self.schedule_event(
                written,
                0,
                WorldEvent::SendWriteComplete {
                    ecu_b_boot: origin_boot,
                    op_label,
                    transport: SimTransport::Tcp,
                    conn_gen: Some(conn_gen),
                    key,
                    job_id,
                    sdk_op_id: u64::from(op_label),
                    fire_and_forget,
                    written_at: FineMonoTime::from_nanos(
                        u128::from(written.as_micros()) * 1000 + 100,
                    ),
                },
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_send_write_complete(
        &mut self,
        now: MonoTime,
        ecu_b_boot: u64,
        op_label: u32,
        transport: SimTransport,
        conn_gen: Option<u64>,
        key: OutboundPendingKey,
        job_id: u64,
        sdk_op_id: u64,
        fire_and_forget: bool,
        written_at: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        if ecu_b_boot != self.ecu_b.boot {
            return Ok(());
        }
        if let Some(cg) = conn_gen
            && cg != self.tcp_conn_gen
        {
            return Ok(());
        }
        if !self
            .ecu_b
            .in_flight_calls
            .get(&op_label)
            .is_some_and(|c| c.key == key && c.job_id == job_id && c.transport == transport)
        {
            return Ok(());
        }
        self.oracle.record_call_written(op_label, written_at);
        let assoc = match transport {
            SimTransport::Udp => &mut self.udp.association,
            SimTransport::Tcp => &mut self.ecu_b.tcp_outbound,
        };
        if fire_and_forget {
            let dec = assoc.on_ff_sent(key, job_id, written_at);
            if matches!(dec, OutboundFfSentDecision::Completed { .. }) {
                self.oracle
                    .expect_written_ff(op_label, conn_gen, self.tp_config().datagram_budget);
                self.ecu_b.in_flight_calls.remove(&op_label);
                let sdk_dec =
                    self.ecu_b
                        .sdk_wait
                        .complete(sdk_op_id, SdkReplyInput::AcceptedSend, now);
                if sdk_dec.is_none() {
                    return Err(WorldFailure::Oracle(OracleViolation {
                        property: "sdk_wait_completion_matched",
                        step: self.step_index,
                        time: now,
                        identity: format!("call:op={op_label}"),
                        expected: format!("SdkWaitTable entry for op={sdk_op_id}"),
                        actual: "None on FF send completion".to_owned(),
                    }));
                }
                self.oracle
                    .check_call_terminal(
                        self.step_index,
                        now,
                        op_label,
                        OracleCallOutcome::FfSent,
                        Some(written_at),
                        None,
                    )
                    .map_err(WorldFailure::Oracle)?;
                self.oracle
                    .release_resource(self.step_index, now, "call_b", format!("op={op_label}"), 1)
                    .map_err(WorldFailure::Oracle)?;
                self.record_trace(
                    "ecu-b",
                    format!("call:op={op_label}"),
                    "ff_send_complete",
                    format!(
                        "written_ns={} tie={}",
                        written_at.as_nanos(),
                        self.last_dispatched_tie_key
                    ),
                )?;
            }
        } else {
            let _ = assoc.mark_send_completed(key, job_id, written_at);
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "rr_send_complete",
                format!(
                    "written_ns={} tie={}",
                    written_at.as_nanos(),
                    self.last_dispatched_tie_key
                ),
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_udp_data_deliver(
        &mut self,
        now: MonoTime,
        to: NodeId,
        source: SocketAddr,
        dest_port: u16,
        origin_boot: u64,
        op_label: Option<u32>,
        bytes: Vec<u8>,
        expected_payload: Option<Vec<u8>>,
        fine_rx: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes.len());
        // Demultiplex by the bound local socket, never by a scenario label.
        if to == NodeId::EcuB
            && dest_port != self.notif_udp_port
            && (self.udp.rotation_pending || dest_port != self.udp.port)
        {
            if dest_port >= ECU_B_NOTIF_UDP_BASE_PORT {
                self.stale_notifications_blocked += 1;
            }
            return self.record_trace(
                "ecu-b",
                format!("udp_rx:port={dest_port}"),
                "closed_receiver_port_drop",
                format!(
                    "udp_port={} notif_port={}",
                    self.udp.port, self.notif_udp_port
                ),
            );
        }
        let decoded_list = someipx_wire::decode_datagram(&bytes, 65536, Default::default());
        for item in decoded_list {
            let Ok(msg) = item else {
                continue;
            };
            let is_tp = (msg.message_type & message_type::TP_FLAG) != 0;
            let tp_obs = if is_tp && msg.payload.len() > 4 {
                let h = u32::from_be_bytes(msg.payload[..4].try_into().unwrap());
                let offset = (h & !15) as usize;
                let more = (h & 1) != 0;
                let data = msg.payload[4..].to_vec();
                let key = OracleTpKey {
                    dest: to,
                    dest_port,
                    source,
                    service_id: msg.service_id,
                    method_id: msg.method_id,
                    client_id: msg.client_id,
                    interface_version: msg.interface_version,
                    base_type: msg.message_type & !message_type::TP_FLAG,
                };
                Some((key, msg.session_id, offset, data, more))
            } else {
                None
            };

            let assembled = match to {
                NodeId::EcuA => self
                    .ecu_a
                    .tp_reassembler
                    .push(source, msg, now.as_millis())
                    .unwrap_or(None),
                NodeId::EcuB => self
                    .ecu_b
                    .tp_reassembler
                    .push(source, msg, now.as_millis())
                    .unwrap_or(None),
                NodeId::EcuC => None,
            };

            if let Some((tp_key, ses, offset, data, more)) = tp_obs {
                self.oracle
                    .observe_tp_segment(
                        self.step_index,
                        now,
                        tp_key,
                        ses,
                        offset,
                        &data,
                        more,
                        self.scenario.budgets.tp_timeout_ms,
                        assembled.as_ref().map(|m| m.payload.as_ref()),
                    )
                    .map_err(WorldFailure::Oracle)?;
            }

            if let Some(complete) = assembled {
                self.deliver_assembled_message(
                    to,
                    SimTransport::Udp,
                    Some(source),
                    None,
                    origin_boot,
                    op_label,
                    complete,
                    expected_payload.as_deref(),
                    fine_rx,
                )?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tcp_chunk_deliver(
        &mut self,
        now: MonoTime,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        chunk: Vec<u8>,
        is_eof: bool,
        expected_payload: Option<Vec<u8>>,
        fine_rx: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(chunk.len());
        // Closed TCP connection generation: NEVER recreate decoders on EITHER node!
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        let decoders = match to {
            NodeId::EcuA => &mut self.ecu_a.tcp_decoders,
            NodeId::EcuB => &mut self.ecu_b.tcp_decoders,
            NodeId::EcuC => return Ok(()),
        };
        let dec = decoders.entry(conn_gen).or_insert_with(|| {
            TcpDecoder::new(self.scenario.budgets.tcp_decoder_bytes, Default::default())
        });
        let frames = match dec.push(&chunk) {
            Ok(f) => f,
            Err(_) => {
                // Never silently swallow TCP decode errors: close generation and fail pending!
                self.close_tcp_generation(conn_gen)?;
                return self.record_trace(
                    to.as_str(),
                    format!("tcp:gen={conn_gen}"),
                    "tcp_decode_error_closed",
                    format!("chunk_len={}", chunk.len()),
                );
            }
        };
        if is_eof {
            let _ = dec.finish();
            self.close_tcp_generation(conn_gen)?;
            self.record_trace(
                to.as_str(),
                format!("tcp:gen={conn_gen}"),
                "tcp_eof_closed",
                format!("frames={}", frames.len()),
            )?;
        }
        for frame in frames {
            if to == NodeId::EcuB {
                self.oracle
                    .check_tcp_frame_generation(self.step_index, now, conn_gen)
                    .map_err(WorldFailure::Oracle)?;
            }
            self.deliver_assembled_message(
                to,
                SimTransport::Tcp,
                None,
                Some(conn_gen),
                origin_boot,
                op_label,
                frame,
                expected_payload.as_deref(),
                fine_rx,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_field_setter_finish(
        &mut self,
        now: MonoTime,
        ecu_a_boot: u64,
        op_label: u32,
        field_handle: HandleId,
        call_token: u64,
        tag: u8,
        succeed: bool,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(16);
        if ecu_a_boot != self.ecu_a.boot {
            return Ok(());
        }
        let reg_live = self.ecu_a.registry.registration(field_handle).is_some();
        let offer_complete = self.ecu_a.registry.local_available(&main_domain_key());
        let rc = if succeed {
            return_code::OK
        } else {
            return_code::NOT_OK
        };
        let decision =
            self.ecu_a
                .registry
                .complete_field_setter(field_handle, call_token, SESS_P2, rc, false);
        let (committed, notified) = match decision {
            FieldSetterCommit::CommitAndNotify { .. } => (true, true),
            FieldSetterCommit::CommitSilent => (true, false),
            FieldSetterCommit::DoNotCommit => (false, false),
        };
        self.oracle
            .check_field_commit(
                self.step_index,
                now,
                reg_live,
                offer_complete,
                committed,
                notified,
                tag,
            )
            .map_err(WorldFailure::Oracle)?;
        if committed {
            self.ecu_a.field_cached_tag = Some(tag);
            self.oracle
                .check_field_value(
                    self.step_index,
                    now,
                    "setter_commit",
                    self.ecu_a.field_cached_tag,
                )
                .map_err(WorldFailure::Oracle)?;
            if let (Some(reg_id), Some(bind_id)) =
                (self.ecu_a.field_reg_id, self.ecu_a.field_binding_id)
            {
                let fkey = ProviderFieldKey {
                    service: main_wire_key(),
                    getter: Some(FIELD_GETTER),
                    setter: Some(FIELD_SETTER),
                    notifier: Some(EventKind::FieldNotifier.event_id()),
                };
                if let Some(tok) =
                    self.ecu_a
                        .field_tracker
                        .begin_commit(fkey, reg_id, bind_id, field_handle)
                {
                    assert!(self.ecu_a.field_tracker.record_submitted(tok));
                    let _ = self.ecu_a.field_tracker.try_confirm(tok);
                }
            }
            if notified {
                let cached = self.ecu_a.field_cached_tag.expect("committed Field value");
                self.publish_event_inner(EventKind::FieldNotifier, 32, cached, 0, true)?;
            }
        }
        self.record_trace(
            "ecu-a",
            format!("setter:op={op_label}"),
            "field_setter_commit",
            format!("{decision:?}"),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_direct_reply_deliver(
        &mut self,
        now: MonoTime,
        ecu_a_boot: u64,
        op_label: u32,
        grant_gen: u64,
        direct_op: u64,
        payload: Vec<u8>,
        rc: u8,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(payload.len());
        if ecu_a_boot != self.ecu_a.boot {
            return Ok(());
        }
        let claim = self
            .ecu_a
            .direct_submit
            .claim_reply_waiter(grant_gen, direct_op);
        if !matches!(claim, DirectClaimDecision::Claimed { .. }) {
            return Ok(());
        }
        let msg_type = if rc == 0 {
            message_type::RESPONSE
        } else {
            message_type::ERROR
        };
        let complete = self
            .ecu_a
            .direct_submit
            .complete_claimed_reply(grant_gen, direct_op, msg_type, rc, false, now);
        self.ecu_a
            .direct_submit
            .abort_claimed_reply(grant_gen, direct_op, now);
        self.finish_direct_drain(grant_gen);
        if matches!(complete, DirectClaimedReplyDecision::ReadyToCommit { .. }) {
            self.direct_ops.remove(&op_label);
            self.direct_calls_completed += 1;
            let out = if rc == 0 {
                OracleCallOutcome::ResponseOk
            } else {
                OracleCallOutcome::ResponseError(rc)
            };
            self.oracle
                .check_call_terminal(self.step_index, now, op_label, out, None, Some(&payload))
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    now,
                    "direct_call_a",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_rr_complete",
                format!("{out:?}"),
            )?;
        }
        Ok(())
    }

    fn handle_sim_race_reply(
        &mut self,
        now: MonoTime,
        ecu_a_boot: u64,
        op_label: u32,
        token: u64,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(8);
        if ecu_a_boot != self.ecu_a.boot {
            return Ok(());
        }
        if self
            .ecu_a
            .central_calls
            .complete_reply(token, SESS_P1, ReplyKind::Response, now)
            .is_some()
        {
            self.ecu_a.adm_local.remove_in_flight(u64::from(op_label));
            self.race_ops.remove(&op_label);
            self.simultaneous_race_winner = Some("reply".to_owned());
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    now,
                    op_label,
                    OracleCallOutcome::ResponseOk,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    now,
                    "race_call",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("race:op={op_label}"),
                "sim_race_winner",
                format!("reply tie={}", self.last_dispatched_tie_key),
            )?;
        }
        Ok(())
    }

    fn handle_sim_race_cancel(
        &mut self,
        now: MonoTime,
        ecu_a_boot: u64,
        op_label: u32,
    ) -> Result<(), WorldFailure> {
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(8);
        if ecu_a_boot != self.ecu_a.boot {
            return Ok(());
        }
        if self
            .ecu_a
            .central_calls
            .cancel_by_caller_op(SESS_LOCAL_A, u64::from(op_label), false, now)
            .is_some()
        {
            self.ecu_a.adm_local.remove_in_flight(u64::from(op_label));
            self.race_ops.remove(&op_label);
            self.simultaneous_race_winner = Some("cancel".to_owned());
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    now,
                    op_label,
                    OracleCallOutcome::Cancelled,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    now,
                    "race_call",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("race:op={op_label}"),
                "sim_race_winner",
                format!("cancel tie={}", self.last_dispatched_tie_key),
            )?;
        }
        Ok(())
    }
}

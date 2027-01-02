//! Multi-ECU offline integrated simulation world wiring real `someipx-protocol`
//! and `someipx-wire` state machines together over deterministic virtual time,
//! simulated UDP/TCP links, and controllable fault injection.
//!
//! Zero OS sockets, zero Tokio, zero real clocks, zero OS randomness, and zero
//! reimplemented protocol logic: every Offer, Subscribe, ACK/NACK, route change,
//! Field commit, Method call, TP reassembly, TCP stream decode, and local direct
//! grant is decided exclusively by production state machines.

mod actions_faults;
mod actions_service;
mod direct;
mod events;
mod reconcile;
mod setup;
mod transport;
mod types;

pub use self::types::{
    DIRECT_SERVICE_ID, FIELD_GETTER, FIELD_SETTER, FaultStats, MAIN_INSTANCE_ID, MAIN_MAJOR,
    MAIN_MINOR, MAIN_SERVICE_ID, METHOD_TCP_FF, METHOD_TCP_RR, METHOD_UDP_FF, METHOD_UDP_RR,
    SyntheticSimBug, WorldFailure, WorldReport,
};

use self::types::{
    EcuAState, EcuBState, EcuCState, ExplicitDelaySampler, SESS_LOCAL_A, SESS_P_DIRECT,
    SESS_P_DIRECT_CO, SESS_P1, TcpStreamCursor, UdpEndpoint, WorldEvent,
};
use crate::oracle::{IndependentOracle, OracleViolation};
use crate::scenario::{FaultKind, FaultTarget, NodeId, SimAction, SimScenario};
use crate::{EventQueue, ReplayRecorder, TraceEntry, TraceLog, VirtualClock, payload_digest};
use someipx_protocol::id::HandleId;
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::TpConfig;
use std::collections::{BTreeMap, BTreeSet};

/// Self-contained offline multi-ECU simulation world.
pub struct IntegratedWorld {
    scenario: SimScenario,
    clock: VirtualClock,
    fine_ns_offset: u128,
    queue: EventQueue<WorldEvent>,
    sampler_a: ExplicitDelaySampler,
    sampler_b: ExplicitDelaySampler,
    sampler_c: ExplicitDelaySampler,
    ecu_a: EcuAState,
    ecu_b: EcuBState,
    ecu_c: EcuCState,
    oracle: IndependentOracle,
    trace: TraceLog,
    replay: ReplayRecorder,
    step_index: usize,
    events_processed: usize,
    zero_time_steps: usize,
    in_flight_bytes: usize,
    peak_in_flight_bytes: usize,
    peak_queue_len: usize,
    target_occurrences: BTreeMap<FaultTarget, u32>,
    fault_stats: BTreeMap<u32, FaultStats>,
    sd_packets_sent: usize,
    sd_acks_dropped: usize,
    provider_restarts: usize,
    stale_notifications_blocked: usize,
    tcp_short_writes: usize,
    udp_tp_reordered: usize,
    direct_calls_completed: usize,
    cross_ecu_direct_denied: usize,
    cooperative_direct_denied: usize,
    direct_method_not_granted: usize,
    simultaneous_race_winner: Option<String>,
    direct_ops: BTreeMap<u32, (u64, u64)>, // op_label -> (grant_gen, direct_op_id)
    race_ops: BTreeMap<u32, u64>,          // op_label -> central_token
    udp: UdpEndpoint,
    notif_udp_port: u16,
    tcp_conn_gen: u64,
    tcp_local_port: u16,
    tcp_streams: BTreeMap<(u64, NodeId), TcpStreamCursor>,
    last_dispatched_tie_key: u64,
    /// Optional synthetic test hook (NEVER in production crates!) used exclusively
    /// by `crates/sim` shrinker self-tests to verify failure detection & shrinking.
    synthetic_bug: Option<SyntheticSimBug>,
}

impl IntegratedWorld {
    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn fine_now(&mut self) -> FineMonoTime {
        self.fine_ns_offset = (self.fine_ns_offset + 10) % 900;
        FineMonoTime::from_nanos(u128::from(self.now().as_micros()) * 1_000 + self.fine_ns_offset)
    }

    fn tp_config(&self) -> TpConfig {
        TpConfig {
            datagram_budget: if self.scenario.topology.dtls_enabled {
                self.scenario.budgets.dtls_datagram_budget
            } else {
                1416
            },
        }
    }

    fn check_bounds(&self) -> Result<(), WorldFailure> {
        let b = &self.scenario.budgets;
        let checks = [
            ("max_events", b.max_events, self.events_processed),
            (
                "max_in_flight_bytes",
                b.max_in_flight_bytes,
                self.in_flight_bytes,
            ),
            ("max_queue_len", b.max_queue_len, self.queue.len()),
            (
                "max_zero_time_steps",
                b.max_zero_time_steps,
                self.zero_time_steps,
            ),
            ("max_trace_entries", b.max_trace_entries, self.trace.len()),
        ];
        for (bound, limit, actual) in checks {
            if actual > limit {
                return Err(WorldFailure::BoundExceeded {
                    bound,
                    limit,
                    actual,
                    step: self.step_index,
                    time: self.now(),
                });
            }
        }
        Ok(())
    }

    fn record_trace(
        &mut self,
        node: &str,
        identity: impl Into<String>,
        action: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<(), WorldFailure> {
        self.trace.record(TraceEntry {
            step: self.step_index,
            node: node.to_owned(),
            time: self.now(),
            identity: identity.into(),
            action: action.into(),
            outcome: outcome.into(),
            resources: BTreeMap::from([
                ("in_flight_b".to_owned(), self.in_flight_bytes as u64),
                ("queue".to_owned(), self.queue.len() as u64),
                ("tp_a_b".to_owned(), self.ecu_a.tp_budget.used() as u64),
                ("tp_b_b".to_owned(), self.ecu_b.tp_budget.used() as u64),
                (
                    "calls_b".to_owned(),
                    self.ecu_b.in_flight_calls.len() as u64,
                ),
                (
                    "direct_a".to_owned(),
                    self.ecu_a.direct_coord.grant_count() as u64,
                ),
            ]),
        });
        self.check_bounds()
    }

    fn match_fault(&mut self, target: FaultTarget) -> Option<(u32, FaultKind)> {
        let occ = self.target_occurrences.entry(target).or_insert(0);
        *occ += 1;
        let current = *occ;
        for rule in &self.scenario.faults {
            if rule.target != target {
                continue;
            }
            let stats = self.fault_stats.entry(rule.id).or_default();
            let occ_ok = rule.occurrence == 0 || current >= rule.occurrence;
            if occ_ok && stats.injected < rule.max_hits {
                stats.matched += 1;
                stats.injected += 1;
                return Some((rule.id, rule.kind));
            }
        }
        None
    }

    fn mark_fault_observed(&mut self, rule_id: u32) {
        if let Some(stats) = self.fault_stats.get_mut(&rule_id) {
            stats.observed += 1;
        }
    }

    fn schedule_event(
        &mut self,
        at: MonoTime,
        bytes_weight: usize,
        ev: WorldEvent,
    ) -> Result<(), WorldFailure> {
        let stable_key = Self::event_stable_key(&ev);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(bytes_weight);
        self.peak_in_flight_bytes = self.peak_in_flight_bytes.max(self.in_flight_bytes);
        self.queue.schedule_with_key(at, stable_key, ev);
        self.peak_queue_len = self.peak_queue_len.max(self.queue.len());
        self.check_bounds()
    }

    /// Derive a stable event identity key independent of unrelated earlier steps so
    /// `TieOrder::Seeded` remains stable under failure shrinking.
    fn event_stable_key(ev: &WorldEvent) -> u64 {
        match ev {
            WorldEvent::SdDatagramDeliver { to, bytes, .. } => {
                0x0100_0000_0000_0000u64
                    ^ ((*to as u64) << 48)
                    ^ (payload_digest(bytes) & 0x0000_ffff_ffff_ffff)
            }
            WorldEvent::UdpDataDeliver {
                from,
                to,
                dest_port,
                op_label,
                bytes,
                ..
            } => {
                0x0200_0000_0000_0000u64
                    ^ ((*from as u64) << 52)
                    ^ ((*to as u64) << 48)
                    ^ (u64::from(*dest_port) << 32)
                    ^ u64::from(op_label.unwrap_or(0))
                    ^ (payload_digest(bytes) & 0xffff_ffff)
            }
            WorldEvent::TcpBeginWrite {
                bytes, conn_gen, ..
            } => 0x0900_0000_0000_0000 ^ conn_gen ^ payload_digest(bytes),
            WorldEvent::TcpChunkDeliver {
                to,
                conn_gen,
                op_label,
                is_eof,
                chunk,
                ..
            } => {
                0x0300_0000_0000_0000u64
                    ^ ((*to as u64) << 48)
                    ^ (conn_gen.wrapping_mul(0x9e37_79b9) & 0xffff_0000_0000)
                    ^ (u64::from(*is_eof) << 31)
                    ^ u64::from(op_label.unwrap_or(0))
                    ^ (payload_digest(chunk) & 0xffff)
            }
            WorldEvent::SendWriteComplete {
                op_label,
                transport,
                ..
            } => 0x0400_0000_0000_0000u64 ^ ((*transport as u64) << 48) ^ u64::from(*op_label),
            WorldEvent::FieldSetterFinish { op_label, tag, .. } => {
                0x0500_0000_0000_0000u64 ^ (u64::from(*tag) << 32) ^ u64::from(*op_label)
            }
            WorldEvent::DirectReplyDeliver {
                op_label,
                grant_gen,
                ..
            } => 0x0600_0000_0000_0000u64 ^ (grant_gen << 32) ^ u64::from(*op_label),
            WorldEvent::SimRaceReply { op_label, .. } => {
                0x0700_0000_0000_0000u64 ^ u64::from(*op_label)
            }
            WorldEvent::SimRaceCancel { op_label, .. } => {
                0x0800_0000_0000_0000u64 ^ u64::from(*op_label)
            }
        }
    }

    /// Execute all scenario steps, perform protocol-driven quiescence drain, and
    /// verify the post-quiescence resource baseline via [`IndependentOracle`].
    pub fn run_to_completion(mut self) -> Result<WorldReport, WorldFailure> {
        let steps = self.scenario.steps.clone();
        for step in steps {
            self.step_index += 1;
            self.replay
                .push(self.step_index, self.now(), format!("{:?}", step.action));
            self.execute_action(step.action)?;
            self.reconcile_all()?;
            self.pump_due_events()?;
            self.verify_step_invariants()?;
        }
        self.quiesce_and_verify()?;
        Ok(self.into_report())
    }

    fn into_report(self) -> WorldReport {
        let final_time = self.now();
        let mut call_outcomes = BTreeMap::new();
        for step in &self.scenario.steps {
            let maybe_op = match step.action {
                SimAction::CallMethod { op_label, .. }
                | SimAction::CallDirect { op_label, .. }
                | SimAction::SimultaneousRace { op_label, .. } => Some(op_label),
                _ => None,
            };
            if let Some(op) = maybe_op
                && let Some(out) = self.oracle.call_outcome(op)
            {
                call_outcomes.insert(op, out);
            }
        }
        WorldReport {
            scenario_name: self.scenario.name,
            seed: self.scenario.seed,
            final_time,
            events_processed: self.events_processed,
            zero_time_steps: self.zero_time_steps,
            peak_in_flight_bytes: self.peak_in_flight_bytes,
            peak_queue_len: self.peak_queue_len,
            sd_packets_sent: self.sd_packets_sent,
            sd_acks_dropped: self.sd_acks_dropped,
            provider_restarts: self.provider_restarts,
            stale_notifications_blocked: self.stale_notifications_blocked,
            tcp_short_writes: self.tcp_short_writes,
            udp_tp_reordered: self.udp_tp_reordered,
            direct_calls_completed: self.direct_calls_completed,
            cross_ecu_direct_denied: self.cross_ecu_direct_denied,
            cooperative_direct_denied: self.cooperative_direct_denied,
            direct_method_not_granted: self.direct_method_not_granted,
            isolated_domain_deliveries: self.oracle.verified_isolated_deliveries,
            simultaneous_race_winner: self.simultaneous_race_winner,
            fault_stats: self.fault_stats,
            verified_notifications: self.oracle.verified_notifications,
            verified_remote_notifications: self.oracle.verified_remote_notifications,
            verified_tp_deliveries: self.oracle.verified_tp_deliveries,
            verified_call_terminals: self.oracle.verified_call_terminals,
            verified_field_commits: self.oracle.verified_field_commits,
            verified_field_gets: self.oracle.verified_field_gets,
            call_outcomes,
            trace: self.trace,
        }
    }

    fn execute_action(&mut self, action: SimAction) -> Result<(), WorldFailure> {
        match action {
            SimAction::AdvanceUs { delta_us } => self.advance_by_us(delta_us),
            SimAction::StartProviders { with_p2 } => self.start_providers(with_p2),
            SimAction::WithdrawP2 => self.withdraw_p2(),
            SimAction::RestoreP2 => self.restore_p2(),
            SimAction::SetDomainPaused { node, paused } => self.set_domain_paused(node, paused),
            SimAction::SetLinkReadiness {
                node,
                tcp_ready,
                udp_ready,
                sec_ready,
            } => self.set_link_readiness(node, tcp_ready, udp_ready, sec_ready),
            SimAction::Subscribe {
                label,
                consumer,
                events,
            } => self.subscribe(label, consumer, events),
            SimAction::Unsubscribe { label } => self.unsubscribe(label),
            SimAction::PublishEvent {
                event,
                payload_len,
                tag,
                extra_delay_us,
            } => self.publish_event(event, payload_len, tag, extra_delay_us),
            SimAction::FieldSetter {
                op_label,
                consumer,
                tag,
                succeed,
                complete_after_us,
            } => self.submit_field_setter(op_label, consumer, tag, succeed, complete_after_us),
            SimAction::CallMethod {
                op_label,
                consumer,
                transport,
                fire_and_forget,
                payload_len,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            } => self.submit_call(
                op_label,
                consumer,
                transport,
                fire_and_forget,
                payload_len,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            ),
            SimAction::CancelCall { op_label } => self.cancel_call(op_label),
            SimAction::RestartNode { node } => self.restart_node(node),
            SimAction::IsolatedDomainPulse { payload_len } => {
                self.isolated_domain_pulse(payload_len)
            }
            SimAction::SimultaneousRace {
                op_label,
                timeout_ms,
            } => self.trigger_simultaneous_race(op_label, timeout_ms),
            SimAction::UpdateEffectiveGroups {
                mode,
                reject_budget,
            } => self.update_effective_groups(mode, reject_budget),
            SimAction::FieldGet {
                op_label,
                consumer,
                timeout_ms,
            } => self.submit_field_get(op_label, consumer, timeout_ms),
            SimAction::StartDirectProvider { mode } => self.start_direct_provider(mode),
            SimAction::CallDirect {
                op_label,
                fire_and_forget,
                payload_len,
                timeout_ms,
                reply_rc,
            } => self.call_direct(op_label, fire_and_forget, payload_len, timeout_ms, reply_rc),
            SimAction::AddDirectCoProvider => self.add_direct_coprovider(),
            SimAction::DirectControl { hard_revoke } => self.revoke_local_direct(hard_revoke),
            SimAction::NoopNoise { tag } => {
                self.record_trace("world", format!("noise={tag}"), "noop", "ok")
            }
        }
    }

    fn advance_by_us(&mut self, delta_us: u64) -> Result<(), WorldFailure> {
        let target = self
            .now()
            .checked_add(MonoDuration::from_micros(delta_us))
            .unwrap_or(MonoTime::MAX);
        // Step through scheduled events AND SdMachine deadlines in exact causal order.
        loop {
            let next_q = self.queue.next_deadline();
            let next_sd_a = self.ecu_a.sd.next_deadline(self.now());
            let next_sd_b = self.ecu_b.sd.next_deadline(self.now());
            let next_sd_c = self.ecu_c.sd.next_deadline(self.now());
            let next_call_b = self
                .ecu_b
                .in_flight_calls
                .values()
                .map(|c| c.deadline)
                .min();
            let earliest = [next_q, next_sd_a, next_sd_b, next_sd_c, next_call_b]
                .into_iter()
                .flatten()
                .min();
            match earliest {
                Some(t) if t <= target => {
                    if t > self.now() {
                        self.clock.advance_to(t);
                        self.zero_time_steps = 0;
                    } else {
                        self.zero_time_steps += 1;
                        self.check_bounds()?;
                    }
                    self.tick_all()?;
                    self.pump_due_events()?;
                    self.reconcile_all()?;
                }
                _ => {
                    if target > self.now() {
                        self.clock.advance_to(target);
                        self.zero_time_steps = 0;
                    }
                    self.tick_all()?;
                    self.pump_due_events()?;
                    self.reconcile_all()?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn verify_step_invariants(&self) -> Result<(), WorldFailure> {
        self.ecu_a.direct_coord.check_invariants().map_err(|msg| {
            WorldFailure::Oracle(OracleViolation {
                property: "direct_coord_invariants",
                step: self.step_index,
                time: self.now(),
                identity: "ecu-a:direct_coord".to_owned(),
                expected: "valid invariants".to_owned(),
                actual: msg.to_owned(),
            })
        })?;
        Ok(())
    }

    /// Protocol-driven quiescence drain (never forcefully clears containers or jumps to MonoTime::MAX!):
    /// 1. Stop new work, unsubscribe all consumers, withdraw providers & local direct grants per protocol.
    /// 2. Advance virtual clock in bounded steps to drive all pending SD StopSubscribe/StopOffer,
    ///    in-flight wire packets, call deadlines, TP inactivity timeouts, and FD holds to completion.
    /// 3. Verify oracle zero-leak baseline across EVERY production state owner.
    fn quiesce_and_verify(&mut self) -> Result<(), WorldFailure> {
        self.quiesce_teardown_participants()?;
        self.quiesce_drain_loop()?;
        self.verify_quiescent_baseline()?;
        self.verify_step_invariants()
    }

    fn quiesce_teardown_participants(&mut self) -> Result<(), WorldFailure> {
        let sub_labels: Vec<u32> = self
            .ecu_b
            .subs
            .keys()
            .chain(self.ecu_a.local_subs.keys())
            .copied()
            .collect();
        for lbl in sub_labels {
            self.unsubscribe(lbl)?;
        }
        self.revoke_local_direct(true)?;
        self.withdraw_p2()?;
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        for h in std::mem::take(&mut self.ecu_a.p1_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P1, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_coprovider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT_CO, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_provider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT, h, &empty, &empty, &mut actions);
        }
        if let Some(tok) = self.ecu_a.direct_token_handle.take() {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, tok, &empty, &empty, &mut actions);
        }
        self.reconcile_all()
    }

    fn quiesce_drain_loop(&mut self) -> Result<(), WorldFailure> {
        for _ in 0..48 {
            let done = self.queue.is_empty()
                && self.ecu_b.in_flight_calls.is_empty()
                && self.ecu_b.sdk_wait.is_empty()
                && self.udp.association.pending_len() == 0
                && self.ecu_b.tcp_outbound.pending_len() == 0
                && self.ecu_a.central_calls.is_empty()
                && self.ecu_a.adm_local.in_flight_count() == 0
                && self.direct_ops.is_empty()
                && self.race_ops.is_empty()
                && self.ecu_a.tp_reassembler.is_empty()
                && self.ecu_b.tp_reassembler.is_empty()
                && self.ecu_a.direct_coord.unacked_fd_count() == 0;
            if done {
                break;
            }
            self.advance_by_us(250_000)?;
        }
        Ok(())
    }

    fn verify_quiescent_baseline(&self) -> Result<(), WorldFailure> {
        let container_counts = [
            ("ecu_a.adm_local", self.ecu_a.adm_local.in_flight_count()),
            ("ecu_a.central_calls", self.ecu_a.central_calls.len()),
            ("ecu_b.sdk_wait", self.ecu_b.sdk_wait.len()),
            ("ecu_b.sdk_bytes", self.ecu_b.sdk_wait.pending_bytes()),
            ("udp.association", self.udp.association.pending_len()),
            ("ecu_b.tcp_outbound", self.ecu_b.tcp_outbound.pending_len()),
            ("ecu_b.in_flight_calls", self.ecu_b.in_flight_calls.len()),
            ("ecu_a.tp_entries", self.ecu_a.tp_reassembler.usage().0),
            ("ecu_a.tp_bytes", self.ecu_a.tp_budget.used()),
            ("ecu_b.tp_entries", self.ecu_b.tp_reassembler.usage().0),
            ("ecu_b.tp_bytes", self.ecu_b.tp_budget.used()),
            ("ecu_a.direct_grants", self.ecu_a.direct_coord.grant_count()),
            (
                "ecu_a.direct_unacked_fds",
                self.ecu_a.direct_coord.unacked_fd_count(),
            ),
            (
                "ecu_a.direct_pending_bytes",
                self.ecu_a.direct_submit.pending_bytes(),
            ),
            (
                "ecu_a.direct_submit_nonempty",
                usize::from(!self.ecu_a.direct_submit.is_empty()),
            ),
            (
                "ecu_a.direct_provider_nonempty",
                usize::from(!self.ecu_a.direct_provider.is_empty()),
            ),
            (
                "tcp.incomplete_frames",
                self.ecu_a
                    .tcp_decoders
                    .values()
                    .chain(self.ecu_b.tcp_decoders.values())
                    .filter(|d| d.finish().is_err())
                    .count(),
            ),
            (
                "tcp.stale_streams",
                self.tcp_streams
                    .keys()
                    .filter(|(gen_id, _)| *gen_id != self.tcp_conn_gen)
                    .count(),
            ),
            (
                "udp.retired_over_limit",
                self.udp.association.retired_count().saturating_sub(32),
            ),
            ("ecu_b.reply_plans", self.ecu_b.remote_reply_rc.len()),
            (
                "ecu_b.pending_samples",
                self.ecu_b.pending_sample_meta.len(),
            ),
            (
                "ecu_a.direct_writes",
                usize::from(self.ecu_a.direct_submit.has_any_outstanding_writes()),
            ),
            ("wire.in_flight_bytes", self.in_flight_bytes),
        ];
        self.oracle
            .check_quiescent_baseline(self.step_index, self.now(), &container_counts)
            .map_err(WorldFailure::Oracle)
    }

    fn alloc_handle_a(&mut self) -> HandleId {
        let h = HandleId(self.ecu_a.next_handle);
        self.ecu_a.next_handle += 1;
        h
    }

    fn alloc_handle_b(&mut self) -> HandleId {
        let h = HandleId(self.ecu_b.next_handle);
        self.ecu_b.next_handle += 1;
        h
    }
}

#[cfg(test)]
#[path = "../internal_tests/world_endpoint_tests.rs"]
mod endpoint_tests;

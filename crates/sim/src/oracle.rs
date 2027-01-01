//! Independent read-only specification oracle for Stage 5 integrated simulation.
//!
//! Derives allowed outcomes strictly from raw inputs, static eventgroup/service
//! contracts, virtual logical/fine time, wire packets, and observed external
//! facts — never querying production internal decision helpers or duplicating
//! production state machines.
//!
//! Verifies four orthogonal contract families:
//! 1. Set-algebra subscription demand & exact notification recipient sets
//!    (including independent effective-config admission, unadmitted consumer
//!    exclusion, observed-reboot stale isolation, and cross-domain isolation).
//! 2. Causal single-terminal method call history (`FineMonoTime`
//!    `received_at >= written_at`, strict `now < deadline` commit boundary,
//!    exact OK/ERROR return code and payload byte matching, no double/missing
//!    termination, no committed-result rollback, FF silence).
//! 3. Independent TP coverage intervals keyed by real `SocketAddr` peer
//!    endpoint & exact original payload byte matching (plus TCP byte-stream
//!    frame integrity and cross-generation isolation).
//! 4. Independent Field cached true-value verification and paired resource
//!    acquire/release accounting plus complete post-quiescence baseline checks.

use crate::scenario::{ConsumerSlot, EventKind, NodeId};
use someipx_protocol::id::{SdSubscriptionAttempt, SdSubscriptionGeneration};
use someipx_protocol::sd::{SdSubscriptionAttemptState, SubscriptionState};
use someipx_protocol::time::{FineMonoTime, MonoTime};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::SocketAddr;

/// Structured invariant violation reported by [`IndependentOracle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleViolation {
    pub property: &'static str,
    pub step: usize,
    pub time: MonoTime,
    pub identity: String,
    pub expected: String,
    pub actual: String,
}

impl std::fmt::Display for OracleViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] step={} t={} id={} expected=({}) actual=({})",
            self.property, self.step, self.time, self.identity, self.expected, self.actual
        )
    }
}

/// Stable root-cause fingerprint used by failure shrinking to guarantee the
/// shrunk scenario reproduces the exact same defect class and subject rather
/// than collapsing into a decode error, different operation, or zero-step failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureFingerprint {
    pub property: String,
    pub kind_tag: String,
    pub subject: String,
}

impl OracleViolation {
    pub fn fingerprint(&self) -> FailureFingerprint {
        let mut parts = self.identity.splitn(2, ':');
        let kind_tag = parts.next().unwrap_or(&self.identity).to_owned();
        let subject = parts.next().unwrap_or("").to_owned();
        FailureFingerprint {
            property: self.property.to_owned(),
            kind_tag,
            subject,
        }
    }
}

/// Terminal outcome recorded by the oracle for one method call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleCallOutcome {
    ResponseOk,
    ResponseError(u8),
    FfSent,
    Timeout,
    Cancelled,
    Disconnected,
    Revoked,
    Rejected,
}

#[derive(Clone, Debug)]
struct OracleCallRecord {
    op_label: u32,
    fire_and_forget: bool,
    deadline: MonoTime,
    written_at: Option<FineMonoTime>,
    expected_rc: Option<u8>,
    expected_payload: Option<Vec<u8>>,
    terminal: Option<(MonoTime, OracleCallOutcome)>,
}

/// Independent TP reassembly key including the real wire peer `SocketAddr`,
/// destination node, and destination socket port (matching `someipx_wire::tp::Reassembler`
/// per-socket endpoint isolation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OracleTpKey {
    pub dest: NodeId,
    pub dest_port: u16,
    pub source: SocketAddr,
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub interface_version: u8,
    pub base_type: u8,
}

#[derive(Clone, Debug)]
struct OracleTpAssembly {
    session_id: u16,
    covered: Vec<(usize, usize)>,
    final_end: Option<usize>,
    last_activity_ms: u64,
    bytes: BTreeMap<usize, u8>,
}

impl OracleTpAssembly {
    fn new(session_id: u16, now_ms: u64) -> Self {
        Self {
            session_id,
            covered: Vec::new(),
            final_end: None,
            last_activity_ms: now_ms,
            bytes: BTreeMap::new(),
        }
    }

    fn record_segment(&mut self, offset: usize, data: &[u8], more: bool, now_ms: u64) {
        let end = offset + data.len();
        self.last_activity_ms = now_ms;
        // Last-arrival-wins overlap per PRS_SOMEIP_00752.
        for (i, &b) in data.iter().enumerate() {
            self.bytes.insert(offset + i, b);
        }
        if !more {
            self.final_end = Some(end);
        }
        self.covered.push((offset, end));
        self.covered.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in self.covered.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        self.covered = merged;
    }

    fn complete_payload(&self) -> Option<Vec<u8>> {
        let total = self.final_end?;
        if self.covered.len() != 1 || self.covered[0] != (0, total) {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        for idx in 0..total {
            out.push(*self.bytes.get(&idx)?);
        }
        Some(out)
    }
}

/// Independent per-subscription record tracked purely from raw inputs.
#[derive(Clone, Debug)]
struct OracleSubscription {
    consumer: ConsumerSlot,
    events: BTreeSet<EventKind>,
    admitted_groups: BTreeSet<u16>,
    unadmitted_events: BTreeSet<EventKind>,
    /// True once a dynamic remote Field subscriber has been covered by a confirmed
    /// `SubscribeEventgroupAck` on group 1 (ordinary events inherit an active ACK directly).
    field_confirmed: bool,
}

/// Independent resource obligation tracked by acquire/release pairing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceTag {
    pub category: &'static str,
    pub id: String,
}

/// Pure static effective-group mapping for configuration `mode`.
pub fn effective_groups_for_mode(mode: u8) -> BTreeMap<EventKind, BTreeSet<u16>> {
    match mode {
        1 => BTreeMap::from([
            (EventKind::EvA, BTreeSet::from([1, 3])),
            (EventKind::EvB, BTreeSet::from([1, 2])),
            (EventKind::FieldNotifier, BTreeSet::from([1])),
            (EventKind::EvC, BTreeSet::from([2])),
        ]),
        2 => BTreeMap::from([
            (EventKind::EvA, BTreeSet::from([1])),
            (EventKind::EvB, BTreeSet::from([1])),
            (EventKind::FieldNotifier, BTreeSet::from([1])),
            (EventKind::EvC, BTreeSet::from([2])),
        ]),
        _ => BTreeMap::from([
            (EventKind::EvA, BTreeSet::from([1])),
            (EventKind::EvB, BTreeSet::from([1, 2])),
            (EventKind::FieldNotifier, BTreeSet::from([1])),
            (EventKind::EvC, BTreeSet::from([2])),
        ]),
    }
}

#[derive(Clone, Debug)]
struct PendingSample {
    attempts: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
    labels: BTreeSet<u32>,
    boot: u64,
    bytes: Vec<u8>,
}

/// Read-only specification oracle checking every step and quiescence baseline.
#[derive(Clone, Debug, Default)]
pub struct IndependentOracle {
    /// Active raw subscription intent per subscription label.
    subscriptions: BTreeMap<u32, OracleSubscription>,
    /// Current effective mapping from `EventKind` to group IDs (updated only by raw input).
    effective_groups: BTreeMap<EventKind, BTreeSet<u16>>,
    /// Highest provider boot epoch observed by ECU-B through SD reboot detection.
    /// Before ECU-B observes a reboot, pre-restart UDP packets on the still-open
    /// receiver port are wire-indistinguishable; once ECU-B observes reboot, older
    /// boots must never be delivered.
    ecu_b_observed_boot: u64,
    /// Confirmed remote active groups on ECU-B for current observed boot.
    confirmed_remote_groups: BTreeSet<u16>,
    registrations: BTreeMap<u16, SdSubscriptionGeneration>,
    eligible: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
    pending: BTreeMap<EventKind, PendingSample>,
    due: BTreeMap<EventKind, PendingSample>,
    received_ff: BTreeSet<u32>,
    due_ff: BTreeSet<u32>,
    written_ff: BTreeMap<u32, Option<u64>>,
    /// Method call history by `op_label`.
    calls: BTreeMap<u32, OracleCallRecord>,
    /// Independent TP reassembly reference model keyed by wire 7-tuple (incl. real `SocketAddr`).
    tp_assemblies: BTreeMap<OracleTpKey, OracleTpAssembly>,
    /// Queued expected original payloads per `(OracleTpKey, session_id)` so back-to-back
    /// complete deliveries never overwrite each other while true mixing is always caught.
    tp_expected_originals: BTreeMap<(OracleTpKey, u16), VecDeque<Vec<u8>>>,
    /// Active paired resource obligations (must return to empty on clean quiescence).
    live_resources: BTreeMap<ResourceTag, usize>,
    /// Closed TCP connection generations (neither node may emit frames on closed gens).
    tcp_closed_through: u64,
    /// Observed Field committed value tag (last confirmed initial or Setter commit on ECU-A).
    committed_field_tag: Option<u8>,
    /// Counts of verified deliveries for coverage assertions.
    pub verified_notifications: usize,
    pub verified_remote_notifications: usize,
    pub verified_tp_deliveries: usize,
    pub verified_call_terminals: usize,
    pub verified_field_commits: usize,
    pub verified_field_gets: usize,
    pub verified_isolated_deliveries: usize,
}

impl IndependentOracle {
    pub fn new() -> Self {
        Self {
            effective_groups: effective_groups_for_mode(0),
            ecu_b_observed_boot: 1,
            ..Self::default()
        }
    }

    /// Independently derive effective-group expansion / contraction and budget-rejection
    /// outcomes strictly from raw inputs (`mode`, `reject_budget`) without reading any
    /// computed diff from the SUT.
    pub fn apply_effective_groups(&mut self, mode: u8, reject_budget: bool) {
        let new_map = effective_groups_for_mode(mode);
        self.effective_groups = new_map.clone();
        for sub in self.subscriptions.values_mut() {
            if sub.consumer.node() != NodeId::EcuB {
                continue;
            }
            let target_groups: BTreeSet<u16> = sub
                .events
                .iter()
                .filter_map(|ev| new_map.get(ev))
                .flat_map(|gs| gs.iter().copied())
                .collect();
            let added: BTreeSet<u16> = target_groups
                .difference(&sub.admitted_groups)
                .copied()
                .collect();
            // Removals always take effect immediately (no extra budget needed).
            sub.admitted_groups.retain(|g| target_groups.contains(g));

            if reject_budget && !added.is_empty() {
                sub.unadmitted_events = sub
                    .events
                    .iter()
                    .copied()
                    .filter(|ev| {
                        new_map
                            .get(ev)
                            .is_some_and(|gs| gs.iter().any(|g| added.contains(g)))
                    })
                    .collect();
                if sub.unadmitted_events.contains(&EventKind::FieldNotifier) {
                    sub.field_confirmed = false;
                }
            } else {
                sub.admitted_groups.extend(added);
                sub.unadmitted_events.clear();
            }
        }
    }

    /// Record that ECU-A restarted (resets volatile TP reassembly state on ECU-A only;
    /// removes `tp_expected_originals` only for partial assemblies lost in ECU-A's RAM,
    /// keeping originals for completely in-flight wire packets that arrive after restart).
    pub fn on_ecu_a_restart(&mut self) {
        self.committed_field_tag = None;
        let mut lost = Vec::new();
        self.tp_assemblies.retain(|&k, a| {
            if k.dest == NodeId::EcuA {
                lost.push((k, a.session_id));
                false
            } else {
                true
            }
        });
        for (k, ses) in lost {
            if let Some(q) = self.tp_expected_originals.get_mut(&(k, ses)) {
                q.pop_front();
                if q.is_empty() {
                    self.tp_expected_originals.remove(&(k, ses));
                }
            }
        }
    }

    /// Record that ECU-B observed a peer reboot through SD (`PeerRestarted` / `Unavailable(Rebooted)`).
    pub fn on_ecu_b_observed_reboot(&mut self, new_observed_boot: u64) {
        if new_observed_boot > self.ecu_b_observed_boot {
            self.ecu_b_observed_boot = new_observed_boot;
        }
        self.on_ecu_b_restart();
    }

    /// Retiring both local sockets discards their reassembly contexts and
    /// outstanding originals, including those whose first fragment is in flight.
    pub fn on_ecu_b_restart(&mut self) {
        self.clear_remote_bindings();
        self.tp_assemblies.retain(|k, _| k.dest != NodeId::EcuB);
        self.tp_expected_originals
            .retain(|(k, _), _| k.dest != NodeId::EcuB);
    }

    fn on_remote_group_confirmed(&mut self, group: u16, active: bool) {
        if active {
            self.confirmed_remote_groups.insert(group);
            if group == 1 {
                for sub in self.subscriptions.values_mut() {
                    if sub.consumer.node() == NodeId::EcuB
                        && sub.events.contains(&EventKind::FieldNotifier)
                        && !sub.unadmitted_events.contains(&EventKind::FieldNotifier)
                    {
                        sub.field_confirmed = true;
                    }
                }
            }
        } else {
            self.confirmed_remote_groups.remove(&group);
            if group == 1 {
                for sub in self.subscriptions.values_mut() {
                    if sub.consumer.node() == NodeId::EcuB {
                        sub.field_confirmed = false;
                    }
                }
            }
        }
    }

    pub(crate) fn clear_remote_bindings(&mut self) {
        self.confirmed_remote_groups.clear();
        self.registrations.clear();
        self.eligible.clear();
        self.pending.clear();
        for sub in self.subscriptions.values_mut() {
            if sub.consumer.node() == NodeId::EcuB {
                sub.field_confirmed = false;
            }
        }
    }

    pub(crate) fn unregister_group(&mut self, group: u16) {
        self.registrations.remove(&group);
        self.eligible.remove(&group);
        self.on_remote_group_confirmed(group, false);
        self.pending.retain(|_, p| {
            p.attempts.remove(&group);
            !p.attempts.is_empty()
        });
    }

    pub(crate) fn register_group(&mut self, group: u16, generation: SdSubscriptionGeneration) {
        self.unregister_group(group);
        self.registrations.insert(group, generation);
    }

    pub(crate) fn refresh_attempts(
        &mut self,
        sd: &someipx_protocol::sd::SdMachine,
        service: someipx_protocol::id::ServiceKey,
    ) {
        for (&group, &generation) in &self.registrations {
            let state = sd.subscription_attempt_state(service, group, generation);
            self.eligible.remove(&group);
            if let Some(SdSubscriptionAttemptState {
                attempt,
                pre_ack_eligible: true,
            }) = state
            {
                self.eligible.insert(group, (generation, attempt));
            }
            self.pending.retain(|_, p| {
                if p.attempts
                    .get(&group)
                    .is_some_and(|pair| Some(*pair) != state.map(|st| (generation, st.attempt)))
                {
                    p.attempts.remove(&group);
                }
                !p.attempts.is_empty()
            });
        }
    }

    /// Derive obligations from the wire sample and subscription history before
    /// the consumer ledger runs. Later subscribers cannot inherit this sample.
    pub(crate) fn observe_sample(&mut self, event: EventKind, boot: u64, bytes: &[u8]) -> bool {
        let groups = &self.effective_groups[&event];
        let live = !groups.is_disjoint(&self.confirmed_remote_groups);
        if !live || event == EventKind::FieldNotifier {
            let attempts: BTreeMap<_, _> = self
                .eligible
                .iter()
                .filter(|(g, _)| groups.contains(*g))
                .map(|(&g, &a)| (g, a))
                .collect();
            let labels: BTreeSet<_> = self
                .subscriptions
                .iter()
                .filter(|(_, sub)| {
                    sub.consumer.node() == NodeId::EcuB
                        && sub.events.contains(&event)
                        && (!live || !sub.field_confirmed)
                })
                .map(|(&l, _)| l)
                .collect();
            if !attempts.is_empty() && !labels.is_empty() {
                self.pending.insert(
                    event,
                    PendingSample {
                        attempts,
                        labels,
                        boot,
                        bytes: bytes.to_vec(),
                    },
                );
            }
        }
        live
    }

    pub(crate) fn observe_subscription(
        &mut self,
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        state: &SubscriptionState,
    ) {
        if self.registrations.get(&group) != Some(&generation) {
            return;
        }
        if *state == SubscriptionState::Closed {
            self.unregister_group(group);
            return;
        }
        let active = *state == SubscriptionState::Active;
        self.on_remote_group_confirmed(group, active);
        if *state == SubscriptionState::Pending {
            return;
        }
        self.eligible.remove(&group);
        self.pending.retain(|&event, sample| {
            let admitted = sample.attempts.remove(&group);
            if active
                && admitted == Some((generation, attempt))
                && self.effective_groups[&event].contains(&group)
            {
                self.due.insert(event, sample.clone());
                false
            } else {
                !sample.attempts.is_empty()
            }
        });
    }

    pub(crate) fn check_flush(
        &mut self,
        step: usize,
        now: MonoTime,
        event: EventKind,
        labels: &BTreeSet<u32>,
        meta: Option<&(u64, Vec<u8>)>,
    ) -> Result<(), OracleViolation> {
        let due = self.due.remove(&event);
        if let (Some(sample), Some((boot, bytes))) = (&due, meta)
            && sample.boot == *boot
            && sample.labels == *labels
        {
            return self.check_notification_delivery(
                step,
                now,
                NodeId::EcuB,
                event,
                *boot,
                false,
                labels,
                Some(&sample.bytes),
                Some(bytes),
            );
        }
        Err(OracleViolation {
            property: "pre_ack_exact_delivery",
            step,
            time: now,
            identity: event.as_str().into(),
            expected: format!(
                "recipients and sample from {:?}",
                due.map(|d| (d.labels, d.boot))
            ),
            actual: format!("labels={labels:?} boot={:?}", meta.map(|m| m.0)),
        })
    }

    pub(crate) fn check_dispatch(&self, step: usize, now: MonoTime) -> Result<(), OracleViolation> {
        if !self.due.is_empty() || !self.due_ff.is_empty() {
            return Err(OracleViolation {
                property: "required_delivery_missing",
                step,
                time: now,
                identity: format!("flush={:?} FF={:?}", self.due.keys(), self.due_ff),
                expected: "delivery before dispatch returns".into(),
                actual: "missing".into(),
            });
        }
        Ok(())
    }

    /// An open reliable stream and a single unlost datagram have an
    /// end-to-end delivery obligation. TP loss or supersession is legal.
    pub(crate) fn expect_written_ff(
        &mut self,
        op: u32,
        generation: Option<u64>,
        datagram_budget: usize,
    ) {
        if generation.is_some()
            || self.calls[&op]
                .expected_payload
                .as_ref()
                .is_some_and(|payload| payload.len() + 16 <= datagram_budget)
        {
            self.written_ff.insert(op, generation);
        }
    }

    pub(crate) fn expect_ff(&mut self, op: u32) {
        self.due_ff.insert(op);
    }

    pub(crate) fn receive_ff(
        &mut self,
        step: usize,
        now: MonoTime,
        op: u32,
        bytes: &[u8],
    ) -> Result<(), OracleViolation> {
        self.written_ff.remove(&op);
        if !self.due_ff.remove(&op)
            || !self.received_ff.insert(op)
            || !self.calls.get(&op).is_some_and(|call| {
                call.fire_and_forget && call.expected_payload.as_deref() == Some(bytes)
            })
        {
            return Err(OracleViolation {
                property: "ff_exact_delivery",
                step,
                time: now,
                identity: format!("ff:{op}"),
                expected: "one copy of the submitted FF payload".into(),
                actual: format!("unexpected FF len={}", bytes.len()),
            });
        }
        Ok(())
    }

    /// Record initial Field value published by ECU-A provider startup.
    pub fn record_field_initial(&mut self, tag: u8) {
        self.committed_field_tag = Some(tag);
    }

    /// Record a raw subscription registration input.
    pub fn record_subscribe(&mut self, label: u32, consumer: ConsumerSlot, events: &[EventKind]) {
        let ev_set: BTreeSet<EventKind> = events.iter().copied().collect();
        let admitted_groups: BTreeSet<u16> = ev_set
            .iter()
            .filter_map(|ev| self.effective_groups.get(ev))
            .flat_map(|gs| gs.iter().copied())
            .collect();
        self.subscriptions.insert(
            label,
            OracleSubscription {
                consumer,
                events: ev_set,
                admitted_groups,
                unadmitted_events: BTreeSet::new(),
                field_confirmed: consumer.node() != NodeId::EcuB,
            },
        );
    }

    pub fn record_unsubscribe(&mut self, label: u32) {
        self.subscriptions.remove(&label);
        self.pending.retain(|_, p| {
            p.labels.remove(&label);
            !p.labels.is_empty()
        });
    }

    /// Pure set-algebra derivation of required remote eventgroups on ECU-B (`domain = "ecu"`):
    /// union of `effective_groups[ev]` over all admitted events of live remote consumers.
    /// Crucially, `EvA`'s presence in `G1` never expands demand into `G2` via `EvB`.
    pub fn expected_remote_demand_groups(&self) -> BTreeSet<u16> {
        let mut groups = BTreeSet::new();
        for sub in self.subscriptions.values() {
            if sub.consumer.node() != NodeId::EcuB {
                continue;
            }
            for ev in &sub.events {
                if sub.unadmitted_events.contains(ev) {
                    continue;
                }
                if let Some(ev_groups) = self.effective_groups.get(ev) {
                    groups.extend(ev_groups.iter().copied());
                }
            }
        }
        groups
    }

    /// Check that actual remote demanded eventgroups match the pure set-algebra expectation.
    pub fn check_remote_demand(
        &self,
        step: usize,
        now: MonoTime,
        actual_groups: &BTreeSet<u16>,
    ) -> Result<(), OracleViolation> {
        let expected = self.expected_remote_demand_groups();
        if actual_groups != &expected {
            return Err(OracleViolation {
                property: "subscription_exact_demand_set",
                step,
                time: now,
                identity: "ecu-b:demand".to_owned(),
                expected: format!("{expected:?}"),
                actual: format!("{actual_groups:?}"),
            });
        }
        Ok(())
    }

    /// Derive exact expected recipients on `node` for `event`.
    pub fn expected_recipients(&self, node: NodeId, event: EventKind) -> BTreeSet<u32> {
        self.subscriptions
            .iter()
            .filter(|(_, sub)| {
                sub.consumer.node() == node
                    && sub.events.contains(&event)
                    && !sub.unadmitted_events.contains(&event)
            })
            .map(|(&label, _)| label)
            .collect()
    }

    /// Verify exact notification recipient set equality, post-observed-reboot stale
    /// blocking, cross-domain isolation, and optional exact payload verification.
    ///
    /// When `require_exact_match` is `true` (every live local delivery, every confirmed
    /// remote delivery, and every isolated-domain delivery), `actual_labels` MUST equal
    /// the exact independently derived recipient set — suppressing or misrouting even one
    /// recipient fails immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn check_notification_delivery(
        &mut self,
        step: usize,
        now: MonoTime,
        node: NodeId,
        event: EventKind,
        origin_boot: u64,
        require_exact_match: bool,
        actual_labels: &BTreeSet<u32>,
        expected_payload: Option<&[u8]>,
        actual_payload: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        if node == NodeId::EcuC {
            if origin_boot != 0 {
                return Err(OracleViolation {
                    property: "cross_domain_isolation",
                    step,
                    time: now,
                    identity: format!("iso:event={}", event.as_str()),
                    expected: "no delivery from domain 'ecu' into 'ecu-isolated'".to_owned(),
                    actual: format!("delivered to {actual_labels:?}"),
                });
            }
            let expected = self.expected_recipients(NodeId::EcuC, event);
            if require_exact_match && actual_labels != &expected {
                return Err(OracleViolation {
                    property: "isolated_domain_exact_recipients",
                    step,
                    time: now,
                    identity: format!("iso:event={}", event.as_str()),
                    expected: format!("{expected:?}"),
                    actual: format!("{actual_labels:?}"),
                });
            }
            if let (Some(exp), Some(act)) = (expected_payload, actual_payload)
                && exp != act
            {
                return Err(OracleViolation {
                    property: "notification_payload_exact_match",
                    step,
                    time: now,
                    identity: format!("iso:event={}", event.as_str()),
                    expected: format!("len={}", exp.len()),
                    actual: format!("payload mismatch len={}", act.len()),
                });
            }
            self.verified_isolated_deliveries += 1;
            return Ok(());
        }

        // Once ECU-B has observed a reboot via SD, any delivery from an older provider boot
        // is strictly forbidden! (Before ECU-B observes reboot, packets on the open receiver
        // socket are wire-indistinguishable and legal.)
        if node == NodeId::EcuB
            && origin_boot > 0
            && origin_boot < self.ecu_b_observed_boot
            && !actual_labels.is_empty()
        {
            return Err(OracleViolation {
                property: "stale_pre_restart_notification_blocked",
                step,
                time: now,
                identity: format!("notif:event={} origin_boot={origin_boot}", event.as_str()),
                expected: format!(
                    "empty recipients after reboot observed (observed_boot={})",
                    self.ecu_b_observed_boot
                ),
                actual: format!("{actual_labels:?}"),
            });
        }

        let allowed = self.expected_recipients(node, event);
        for &actual in actual_labels {
            if !allowed.contains(&actual) {
                return Err(OracleViolation {
                    property: "notification_recipient_authorization",
                    step,
                    time: now,
                    identity: format!("notif:node={} event={}", node.as_str(), event.as_str()),
                    expected: format!("subset of allowed={allowed:?}"),
                    actual: format!("unauthorized recipient label={actual} in {actual_labels:?}"),
                });
            }
        }
        if require_exact_match {
            // `ServiceRegistry` delivers once per distinct consumer session (`reg.owner`)
            // for unscoped subscriptions; verify exact consumer-session set equality!
            // For dynamic remote `FieldNotifier`, consumers awaiting their initial-value
            // SubscribeEventgroupAck (`!field_confirmed`) are not yet required to receive
            // live updates before confirmation.
            let expected_consumers: BTreeSet<ConsumerSlot> = allowed
                .iter()
                .filter_map(|l| {
                    let sub = self.subscriptions.get(l)?;
                    if node == NodeId::EcuB
                        && event == EventKind::FieldNotifier
                        && !sub.field_confirmed
                    {
                        None
                    } else {
                        Some(sub.consumer)
                    }
                })
                .collect();
            let actual_consumers: BTreeSet<ConsumerSlot> = actual_labels
                .iter()
                .filter_map(|l| self.subscriptions.get(l).map(|s| s.consumer))
                .collect();
            if actual_consumers != expected_consumers {
                return Err(OracleViolation {
                    property: "notification_exact_recipients",
                    step,
                    time: now,
                    identity: format!("notif:node={} event={}", node.as_str(), event.as_str()),
                    expected: format!("exact consumers={expected_consumers:?}"),
                    actual: format!("consumers={actual_consumers:?} (labels={actual_labels:?})"),
                });
            }
        }

        if let (Some(exp), Some(act)) = (expected_payload, actual_payload)
            && !actual_labels.is_empty()
            && exp != act
        {
            return Err(OracleViolation {
                property: "notification_payload_exact_match",
                step,
                time: now,
                identity: format!("notif:node={} event={}", node.as_str(), event.as_str()),
                expected: format!("len={} first={:?}", exp.len(), exp.first()),
                actual: format!("len={} first={:?}", act.len(), act.first()),
            });
        }

        if !actual_labels.is_empty() {
            self.verified_notifications += 1;
            if node == NodeId::EcuB {
                self.verified_remote_notifications += 1;
            }
        }
        Ok(())
    }

    /// Register a newly admitted method call in the causal oracle.
    #[allow(clippy::too_many_arguments)]
    pub fn record_call_admitted(
        &mut self,
        step: usize,
        now: MonoTime,
        op_label: u32,
        fire_and_forget: bool,
        deadline: MonoTime,
        expected_rc: Option<u8>,
        expected_payload: Option<Vec<u8>>,
    ) -> Result<(), OracleViolation> {
        if self.calls.contains_key(&op_label) {
            return Err(OracleViolation {
                property: "call_unique_operation_id",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "fresh op_label".to_owned(),
                actual: "duplicate op_label".to_owned(),
            });
        }
        self.calls.insert(
            op_label,
            OracleCallRecord {
                op_label,
                fire_and_forget,
                deadline,
                written_at: None,
                expected_rc,
                expected_payload,
                terminal: None,
            },
        );
        Ok(())
    }

    pub fn record_call_written(&mut self, op_label: u32, written_at: FineMonoTime) {
        if let Some(rec) = self.calls.get_mut(&op_label) {
            rec.written_at = Some(written_at);
        }
    }

    pub fn call_outcome(&self, op_label: u32) -> Option<OracleCallOutcome> {
        self.calls
            .get(&op_label)
            .and_then(|r| r.terminal.map(|(_, o)| o))
    }

    /// Check and record a single-terminal call completion, enforcing:
    /// - Unique termination (no duplicate terminal event)
    /// - FF never produces a business response
    /// - FF `FfSent` requires `written_at.is_some()` (last byte actually written!)
    /// - Response/Error requires `written_at.is_some()` and `received_at >= written_at` (ns)
    /// - Positive/Error reply requires `now < deadline` (`now >= deadline` forbids late reply)
    /// - Exact `expected_rc` and payload byte matching
    #[allow(clippy::too_many_arguments)]
    pub fn check_call_terminal(
        &mut self,
        step: usize,
        now: MonoTime,
        op_label: u32,
        outcome: OracleCallOutcome,
        received_at: Option<FineMonoTime>,
        reply_payload: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        let Some(rec) = self.calls.get_mut(&op_label) else {
            return Err(OracleViolation {
                property: "call_known_operation",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "registered call".to_owned(),
                actual: format!("unknown call completed with {outcome:?}"),
            });
        };
        if let Some((prev_t, prev_out)) = rec.terminal {
            return Err(OracleViolation {
                property: "call_single_terminal",
                step,
                time: now,
                identity: format!("call:op={}", rec.op_label),
                expected: format!("single terminal (already {prev_out:?} at {prev_t})"),
                actual: format!("duplicate terminal {outcome:?} at {now}"),
            });
        }
        if rec.fire_and_forget
            && matches!(
                outcome,
                OracleCallOutcome::ResponseOk | OracleCallOutcome::ResponseError(_)
            )
        {
            return Err(OracleViolation {
                property: "ff_no_business_response",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "FF must never yield business Response/Error".to_owned(),
                actual: format!("{outcome:?}"),
            });
        }
        if outcome == OracleCallOutcome::FfSent && rec.written_at.is_none() {
            return Err(OracleViolation {
                property: "ff_send_before_completion",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "written_at recorded after final byte written".to_owned(),
                actual: "FfSent committed before wire write finished".to_owned(),
            });
        }
        if matches!(
            outcome,
            OracleCallOutcome::ResponseOk | OracleCallOutcome::ResponseError(_)
        ) {
            if now >= rec.deadline {
                return Err(OracleViolation {
                    property: "call_deadline_boundary",
                    step,
                    time: now,
                    identity: format!("call:op={op_label}"),
                    expected: format!("commit strictly before deadline {}", rec.deadline),
                    actual: format!("late business reply {outcome:?} at {now}"),
                });
            }
            if let Some(rx_ns) = received_at {
                match rec.written_at {
                    None => {
                        return Err(OracleViolation {
                            property: "call_send_before_receive",
                            step,
                            time: now,
                            identity: format!("call:op={op_label}"),
                            expected: "written_at recorded before reply delivery".to_owned(),
                            actual: format!("reply received at {rx_ns} before send completed"),
                        });
                    }
                    Some(wr_ns) if rx_ns < wr_ns => {
                        return Err(OracleViolation {
                            property: "call_send_before_receive",
                            step,
                            time: now,
                            identity: format!("call:op={op_label}"),
                            expected: format!("received_at >= written_at ({wr_ns})"),
                            actual: format!("early reply received_at={rx_ns} < written_at={wr_ns}"),
                        });
                    }
                    Some(_) => {}
                }
            }
            if let Some(exp_rc) = rec.expected_rc {
                let actual_rc = match outcome {
                    OracleCallOutcome::ResponseOk => 0,
                    OracleCallOutcome::ResponseError(rc) => rc,
                    _ => unreachable!(),
                };
                if actual_rc != exp_rc {
                    return Err(OracleViolation {
                        property: "call_return_code_exact_match",
                        step,
                        time: now,
                        identity: format!("call:op={op_label}"),
                        expected: format!("return_code={exp_rc}"),
                        actual: format!("return_code={actual_rc} ({outcome:?})"),
                    });
                }
            }
            if outcome == OracleCallOutcome::ResponseOk
                && let (Some(expected), Some(actual)) =
                    (rec.expected_payload.as_deref(), reply_payload)
                && expected != actual
            {
                return Err(OracleViolation {
                    property: "call_payload_exact_match",
                    step,
                    time: now,
                    identity: format!("call:op={op_label}"),
                    expected: format!("payload len={}", expected.len()),
                    actual: format!("payload mismatch len={}", actual.len()),
                });
            }
        }
        rec.terminal = Some((now, outcome));
        self.verified_call_terminals += 1;
        Ok(())
    }

    /// Verify all admitted calls reached a terminal state by quiescence (no missing termination).
    pub fn check_all_calls_terminated(
        &self,
        step: usize,
        now: MonoTime,
    ) -> Result<(), OracleViolation> {
        for rec in self.calls.values() {
            if rec.terminal.is_none() {
                return Err(OracleViolation {
                    property: "call_no_missing_termination",
                    step,
                    time: now,
                    identity: format!("call:op={}", rec.op_label),
                    expected: "exactly one terminal outcome before quiescence".to_owned(),
                    actual: "call still pending without terminal outcome".to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Record original payload sent as TP segments so independent oracle can cross-check
    /// reassembly without clobbering back-to-back distinct deliveries on the same key.
    pub fn register_tp_original(&mut self, key: OracleTpKey, session_id: u16, payload: Vec<u8>) {
        self.tp_expected_originals
            .entry((key, session_id))
            .or_default()
            .push_back(payload);
    }

    /// Feed one wire TP segment observation into the independent interval-coverage model,
    /// verifying non-final alignment (`PRS_SOMEIP_00729`), invalid cancellation (`00754`),
    /// and session-supersede (`00742/00750`).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_tp_segment(
        &mut self,
        step: usize,
        now: MonoTime,
        key: OracleTpKey,
        session_id: u16,
        offset: usize,
        data: &[u8],
        more: bool,
        timeout_ms: u64,
        actual_delivered: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        let now_ms = now.as_millis();
        // Expire stale independent assemblies per `now_ms - last_activity >= timeout_ms`
        // and drop the corresponding uncompleted original payload expectation.
        let mut expired_keys = Vec::new();
        self.tp_assemblies.retain(|&k, a| {
            let keep = now_ms.saturating_sub(a.last_activity_ms) < timeout_ms;
            if !keep {
                expired_keys.push((k, a.session_id));
            }
            keep
        });
        for (ek, eses) in expired_keys {
            if let Some(q) = self.tp_expected_originals.get_mut(&(ek, eses)) {
                q.pop_front();
                if q.is_empty() {
                    self.tp_expected_originals.remove(&(ek, eses));
                }
            }
        }

        // Non-final segments must be 16-byte aligned; invalid segments cancel the buffer
        // per PRS_SOMEIP_00754 and must never deliver.
        if more && !data.len().is_multiple_of(16) {
            if let Some(prev) = self.tp_assemblies.remove(&key)
                && let Some(q) = self.tp_expected_originals.get_mut(&(key, prev.session_id))
            {
                q.pop_front();
                if q.is_empty() {
                    self.tp_expected_originals.remove(&(key, prev.session_id));
                }
            }
            if actual_delivered.is_some() {
                return Err(OracleViolation {
                    property: "tp_invalid_segment_rejected",
                    step,
                    time: now,
                    identity: format!(
                        "tp:svc=0x{:04x}:src={}:ses={session_id}",
                        key.service_id, key.source
                    ),
                    expected: "no delivery on unaligned non-final TP segment".to_owned(),
                    actual: "reassembler delivered message".to_owned(),
                });
            }
            return Ok(());
        }

        let entry = self
            .tp_assemblies
            .entry(key)
            .or_insert_with(|| OracleTpAssembly::new(session_id, now_ms));
        if entry.session_id != session_id {
            // New session replaces prior incomplete assembly for same wire key.
            let old_ses = entry.session_id;
            if let Some(q) = self.tp_expected_originals.get_mut(&(key, old_ses)) {
                q.pop_front();
                if q.is_empty() {
                    self.tp_expected_originals.remove(&(key, old_ses));
                }
            }
            *entry = OracleTpAssembly::new(session_id, now_ms);
        } else {
            let end = offset + data.len();
            let max_end = entry.covered.last().map_or(0, |&(_, e)| e);
            let bad_final = entry
                .final_end
                .is_some_and(|last| end > last || (!more && last != end))
                || (!more && max_end > end);
            if bad_final {
                self.tp_assemblies.remove(&key);
                if let Some(q) = self.tp_expected_originals.get_mut(&(key, session_id)) {
                    q.pop_front();
                    if q.is_empty() {
                        self.tp_expected_originals.remove(&(key, session_id));
                    }
                }
                if actual_delivered.is_some() {
                    return Err(OracleViolation {
                        property: "tp_invalid_segment_rejected",
                        step,
                        time: now,
                        identity: format!(
                            "tp:svc=0x{:04x}:src={}:ses={session_id}",
                            key.service_id, key.source
                        ),
                        expected: "no delivery on inconsistent TP final boundary".to_owned(),
                        actual: "reassembler delivered message".to_owned(),
                    });
                }
                return Ok(());
            }
        }
        entry.record_segment(offset, data, more, now_ms);

        let independent_complete = entry.complete_payload();
        match (independent_complete, actual_delivered) {
            (Some(expected_bytes), Some(actual_bytes)) => {
                if expected_bytes.as_slice() != actual_bytes {
                    return Err(OracleViolation {
                        property: "tp_reassembly_exact_bytes",
                        step,
                        time: now,
                        identity: format!(
                            "tp:svc=0x{:04x}:src={}:ses={session_id}",
                            key.service_id, key.source
                        ),
                        expected: format!(
                            "len={} first8={:02x?}",
                            expected_bytes.len(),
                            &expected_bytes[..expected_bytes.len().min(8)]
                        ),
                        actual: format!(
                            "len={} first8={:02x?}",
                            actual_bytes.len(),
                            &actual_bytes[..actual_bytes.len().min(8)]
                        ),
                    });
                }
                if let Some(q) = self.tp_expected_originals.get_mut(&(key, session_id)) {
                    if let Some(orig) = q.pop_front()
                        && orig.as_slice() != actual_bytes
                    {
                        return Err(OracleViolation {
                            property: "tp_matches_original_payload",
                            step,
                            time: now,
                            identity: format!(
                                "tp:svc=0x{:04x}:src={}:ses={session_id}",
                                key.service_id, key.source
                            ),
                            expected: format!(
                                "original len={} first={:?} last={:?}",
                                orig.len(),
                                orig.first(),
                                orig.last()
                            ),
                            actual: format!(
                                "delivered len={} first={:?} last={:?}",
                                actual_bytes.len(),
                                actual_bytes.first(),
                                actual_bytes.last()
                            ),
                        });
                    }
                    if q.is_empty() {
                        self.tp_expected_originals.remove(&(key, session_id));
                    }
                }
                self.tp_assemblies.remove(&key);
                self.verified_tp_deliveries += 1;
                Ok(())
            }
            (None, Some(actual_bytes)) => Err(OracleViolation {
                property: "tp_no_premature_delivery",
                step,
                time: now,
                identity: format!(
                    "tp:svc=0x{:04x}:src={}:ses={session_id}",
                    key.service_id, key.source
                ),
                expected: "no delivery while coverage incomplete or final segment unseen"
                    .to_owned(),
                actual: format!("premature delivery len={}", actual_bytes.len()),
            }),
            (Some(expected_bytes), None) => Err(OracleViolation {
                property: "tp_complete_must_deliver",
                step,
                time: now,
                identity: format!(
                    "tp:svc=0x{:04x}:src={}:ses={session_id}",
                    key.service_id, key.source
                ),
                expected: format!("delivery of complete payload len={}", expected_bytes.len()),
                actual: "None".to_owned(),
            }),
            (None, None) => Ok(()),
        }
    }

    /// Record closed TCP connection generation and check that no decoded frame leaks from it.
    pub fn mark_tcp_generation_closed(&mut self, conn_gen: u64) {
        self.tcp_closed_through = self.tcp_closed_through.max(conn_gen);
        self.written_ff
            .retain(|_, generation| *generation != Some(conn_gen));
    }

    pub fn check_tcp_frame_generation(
        &self,
        step: usize,
        now: MonoTime,
        conn_gen: u64,
    ) -> Result<(), OracleViolation> {
        if conn_gen <= self.tcp_closed_through {
            return Err(OracleViolation {
                property: "tcp_closed_generation_isolated",
                step,
                time: now,
                identity: format!("tcp:gen={conn_gen}"),
                expected: "no frame delivered from closed TCP connection generation".to_owned(),
                actual: format!("frame delivered on closed gen={conn_gen}"),
            });
        }
        Ok(())
    }

    /// Check Field Setter commit decision against registration/offer liveness and
    /// update the independent committed Field truth value.
    #[allow(clippy::too_many_arguments)]
    pub fn check_field_commit(
        &mut self,
        step: usize,
        now: MonoTime,
        registration_live: bool,
        local_offer_complete: bool,
        committed: bool,
        notified: bool,
        new_tag: u8,
    ) -> Result<(), OracleViolation> {
        if !registration_live && committed {
            return Err(OracleViolation {
                property: "field_dead_registration_do_not_commit",
                step,
                time: now,
                identity: format!("field:tag=0x{new_tag:02x}"),
                expected: "DoNotCommit when Field registration ended".to_owned(),
                actual: format!("committed={committed} notified={notified}"),
            });
        }
        if registration_live && !local_offer_complete && notified {
            return Err(OracleViolation {
                property: "field_incomplete_offer_commit_silent",
                step,
                time: now,
                identity: format!("field:tag=0x{new_tag:02x}"),
                expected: "CommitSilent (notified=false) during cooperative offer gap".to_owned(),
                actual: "notified=true during incomplete cooperative offer".to_owned(),
            });
        }
        if committed {
            self.committed_field_tag = Some(new_tag);
            self.verified_field_commits += 1;
        }
        Ok(())
    }

    /// Check a Field Getter or initial-value observation against the independent
    /// committed Field truth value (immediately catching cache corruption).
    pub fn check_field_value(
        &mut self,
        step: usize,
        now: MonoTime,
        source: &'static str,
        actual_tag: Option<u8>,
    ) -> Result<(), OracleViolation> {
        if actual_tag != self.committed_field_tag {
            return Err(OracleViolation {
                property: "field_cached_value_exact_match",
                step,
                time: now,
                identity: format!("field:{source}"),
                expected: format!("{:?}", self.committed_field_tag),
                actual: format!("{actual_tag:?}"),
            });
        }
        if source == "getter" {
            self.verified_field_gets += 1;
        }
        Ok(())
    }

    /// Paired resource acquire / release tracking.
    pub fn acquire_resource(
        &mut self,
        category: &'static str,
        id: impl Into<String>,
        units: usize,
    ) {
        let tag = ResourceTag {
            category,
            id: id.into(),
        };
        *self.live_resources.entry(tag).or_insert(0) += units;
    }

    pub fn release_resource(
        &mut self,
        step: usize,
        now: MonoTime,
        category: &'static str,
        id: impl Into<String>,
        units: usize,
    ) -> Result<(), OracleViolation> {
        let tag = ResourceTag {
            category,
            id: id.into(),
        };
        let Some(held) = self.live_resources.get_mut(&tag) else {
            return Err(OracleViolation {
                property: "resource_no_double_release",
                step,
                time: now,
                identity: format!("res:{}:{}", tag.category, tag.id),
                expected: "held resource before release".to_owned(),
                actual: format!("double/unknown release of {units} units"),
            });
        };
        if *held < units {
            return Err(OracleViolation {
                property: "resource_no_over_release",
                step,
                time: now,
                identity: format!("res:{}:{}", tag.category, tag.id),
                expected: format!("release <= held ({held})"),
                actual: format!("release {units}"),
            });
        }
        *held -= units;
        if *held == 0 {
            self.live_resources.remove(&tag);
        }
        Ok(())
    }

    pub fn live_resource_count(&self) -> usize {
        self.live_resources.len()
    }

    /// Verify post-quiescence resource baseline: every acquired obligation released
    /// and all reported container counts / byte budgets returned to 0.
    pub fn check_quiescent_baseline(
        &self,
        step: usize,
        now: MonoTime,
        container_counts: &[(&str, usize)],
    ) -> Result<(), OracleViolation> {
        self.check_dispatch(step, now)?;
        if !self.written_ff.is_empty() {
            return Err(OracleViolation {
                property: "ff_delivery_after_write",
                step,
                time: now,
                identity: format!("FF={:?}", self.written_ff.keys()),
                expected: "received on intact link".into(),
                actual: "missing after quiescence".into(),
            });
        }
        self.check_all_calls_terminated(step, now)?;
        if !self.live_resources.is_empty() {
            return Err(OracleViolation {
                property: "resource_zero_baseline",
                step,
                time: now,
                identity: "res:paired_ledger".to_owned(),
                expected: "0 leaked paired resource obligations".to_owned(),
                actual: format!("{:?}", self.live_resources),
            });
        }
        for &(name, count) in container_counts {
            if count != 0 {
                return Err(OracleViolation {
                    property: "resource_container_baseline",
                    step,
                    time: now,
                    identity: format!("res:{name}"),
                    expected: "0".to_owned(),
                    actual: count.to_string(),
                });
            }
        }
        Ok(())
    }
}

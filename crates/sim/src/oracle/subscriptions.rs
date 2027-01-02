//! Set-algebra subscription demand, pre-ACK sample flush, and exact notification
//! recipient verification for [`IndependentOracle`].

use super::{IndependentOracle, OracleViolation};
use crate::scenario::{ConsumerSlot, EventKind, NodeId};
use someipx_protocol::id::{SdSubscriptionAttempt, SdSubscriptionGeneration};
use someipx_protocol::sd::{SdSubscriptionAttemptState, SubscriptionState};
use someipx_protocol::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};

/// Independent per-subscription record tracked purely from raw inputs.
#[derive(Clone, Debug)]
pub(super) struct OracleSubscription {
    pub(super) consumer: ConsumerSlot,
    pub(super) events: BTreeSet<EventKind>,
    pub(super) admitted_groups: BTreeSet<u16>,
    pub(super) unadmitted_events: BTreeSet<EventKind>,
    /// True once a dynamic remote Field subscriber has been covered by a confirmed
    /// `SubscribeEventgroupAck` on group 1 (ordinary events inherit an active ACK directly).
    pub(super) field_confirmed: bool,
}

#[derive(Clone, Debug)]
pub(super) struct PendingSample {
    pub(super) attempts: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
    pub(super) labels: BTreeSet<u32>,
    pub(super) boot: u64,
    pub(super) bytes: Vec<u8>,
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

impl IndependentOracle {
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
            return self.check_isolated_notification_delivery(
                step,
                now,
                event,
                origin_boot,
                require_exact_match,
                actual_labels,
                expected_payload,
                actual_payload,
            );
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

        self.check_authorized_and_exact_recipients(
            step,
            now,
            node,
            event,
            require_exact_match,
            actual_labels,
        )?;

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

    #[allow(clippy::too_many_arguments)]
    fn check_isolated_notification_delivery(
        &mut self,
        step: usize,
        now: MonoTime,
        event: EventKind,
        origin_boot: u64,
        require_exact_match: bool,
        actual_labels: &BTreeSet<u32>,
        expected_payload: Option<&[u8]>,
        actual_payload: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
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
        Ok(())
    }

    fn check_authorized_and_exact_recipients(
        &self,
        step: usize,
        now: MonoTime,
        node: NodeId,
        event: EventKind,
        require_exact_match: bool,
        actual_labels: &BTreeSet<u32>,
    ) -> Result<(), OracleViolation> {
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
        if !require_exact_match {
            return Ok(());
        }
        // `ServiceRegistry` delivers once per distinct consumer session (`reg.owner`)
        // for unscoped subscriptions; verify exact consumer-session set equality!
        // For dynamic remote `FieldNotifier`, consumers awaiting their initial-value
        // SubscribeEventgroupAck (`!field_confirmed`) are not yet required to receive
        // live updates before confirmation.
        let expected_consumers: BTreeSet<ConsumerSlot> = allowed
            .iter()
            .filter_map(|l| {
                let sub = self.subscriptions.get(l)?;
                if node == NodeId::EcuB && event == EventKind::FieldNotifier && !sub.field_confirmed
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
        Ok(())
    }
}

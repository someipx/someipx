use super::types::{
    ConsumerAction, EventMemberSpec, GroupSubscriptionBinding, INITIAL_RETRY_DELAY,
    PendingSampleMeta, STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES,
};
use crate::id::{
    EventgroupDemandPeriod, HandleId, ProviderTransport, RemoteInterestPeriod,
    SdSubscriptionAttempt, SdSubscriptionGeneration, SubscriptionPeriod,
};
use crate::sd::SdSubscriptionAttemptState;
use crate::service::SubscriptionStatus;
use crate::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};

/// Authoritative per-service, per-transport consumer subscription ledger.
///
/// Correlates:
/// - Service-level `RemoteInterestPeriod` and `SubscriptionPeriod`,
/// - Per-group `EventgroupDemandPeriod` (from [`crate::service::ServiceRegistry`]),
/// - Per-group `SdSubscriptionGeneration`, `SdSubscriptionAttempt`, and pre-ACK
///   eligibility (from [`crate::sd::SdMachine`]),
/// - Pre-ACK sample admission, Field initial-value requests, cache capacity, and recovery.
#[derive(Debug, Clone)]
pub struct ConsumerGroupLedger {
    interest_period: RemoteInterestPeriod,
    subscription_period: SubscriptionPeriod,
    pub(super) is_static: bool,
    pub(super) cache_capacity: usize,
    pub(super) cache_entry_overhead: usize,

    pub(super) events: BTreeSet<u16>,
    pub(super) groups: BTreeSet<u16>,
    pub(super) group_bindings: BTreeMap<u16, GroupSubscriptionBinding>,
    pub(super) active: BTreeSet<u16>,
    pub(super) failed_multicast: BTreeSet<u16>,

    consumers: BTreeMap<HandleId, BTreeSet<u16>>,
    field_subscribers: BTreeMap<u16, BTreeSet<HandleId>>,
    pub(super) initial_consumers: BTreeMap<u16, BTreeSet<HandleId>>,

    pub(super) field_events: BTreeSet<u16>,
    pub(super) confirmed_events: BTreeSet<u16>,

    pub(super) cached_field_sizes: BTreeMap<u16, usize>,
    pub(super) uncached_fields: BTreeSet<u16>,
    pub(super) missing_initials: BTreeMap<HandleId, BTreeSet<u16>>,
    pub(super) other_missing: BTreeSet<HandleId>,
    pub(super) retry_initial_at: BTreeMap<u16, MonoTime>,
    pub(super) pending_samples: BTreeMap<u16, PendingSampleMeta>,
}

impl ConsumerGroupLedger {
    pub fn new(
        interest_period: RemoteInterestPeriod,
        subscription_period: SubscriptionPeriod,
        is_static: bool,
        dynamic_cache_capacity: usize,
    ) -> Self {
        let (cache_capacity, cache_entry_overhead) = if is_static {
            (STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES)
        } else {
            (dynamic_cache_capacity, 0)
        };
        Self {
            interest_period,
            subscription_period,
            is_static,
            cache_capacity,
            cache_entry_overhead,
            events: BTreeSet::new(),
            groups: BTreeSet::new(),
            group_bindings: BTreeMap::new(),
            active: BTreeSet::new(),
            failed_multicast: BTreeSet::new(),
            consumers: BTreeMap::new(),
            field_subscribers: BTreeMap::new(),
            initial_consumers: BTreeMap::new(),
            field_events: BTreeSet::new(),
            confirmed_events: BTreeSet::new(),
            cached_field_sizes: BTreeMap::new(),
            uncached_fields: BTreeSet::new(),
            missing_initials: BTreeMap::new(),
            other_missing: BTreeSet::new(),
            retry_initial_at: BTreeMap::new(),
            pending_samples: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn interest_period(&self) -> RemoteInterestPeriod {
        self.interest_period
    }

    #[inline]
    pub fn subscription_period(&self) -> SubscriptionPeriod {
        self.subscription_period
    }

    /// Returns true only when BOTH the service's remote interest period AND its
    /// continuous subscription period still match this ledger.
    #[inline]
    pub fn periods_match(
        &self,
        interest_period: Option<RemoteInterestPeriod>,
        subscription_period: Option<SubscriptionPeriod>,
    ) -> bool {
        interest_period == Some(self.interest_period)
            && subscription_period == Some(self.subscription_period)
    }

    #[inline]
    pub fn events(&self) -> &BTreeSet<u16> {
        &self.events
    }

    #[inline]
    pub fn groups(&self) -> &BTreeSet<u16> {
        &self.groups
    }

    #[inline]
    pub fn active_groups(&self) -> &BTreeSet<u16> {
        &self.active
    }

    #[inline]
    pub fn group_binding(&self, group: u16) -> Option<GroupSubscriptionBinding> {
        self.group_bindings.get(&group).copied()
    }

    #[inline]
    pub fn confirmed_events(&self) -> &BTreeSet<u16> {
        &self.confirmed_events
    }

    #[inline]
    pub fn cached_field_ids(&self) -> BTreeSet<u16> {
        self.cached_field_sizes.keys().copied().collect()
    }

    #[inline]
    pub fn uncached_fields(&self) -> &BTreeSet<u16> {
        &self.uncached_fields
    }

    #[inline]
    pub fn missing_initials(&self) -> &BTreeMap<HandleId, BTreeSet<u16>> {
        &self.missing_initials
    }

    #[inline]
    pub fn initial_consumers(&self) -> &BTreeMap<u16, BTreeSet<HandleId>> {
        &self.initial_consumers
    }

    #[inline]
    pub fn pending_sample_count(&self) -> usize {
        self.pending_samples.len()
    }

    pub fn set_other_missing(&mut self, other: BTreeSet<HandleId>) {
        self.other_missing = other;
    }

    /// Check whether a multicast endpoint update belongs to the active SD
    /// subscription generation for `group`.
    #[inline]
    pub fn accepts_multicast_endpoint(
        &self,
        group: u16,
        generation: SdSubscriptionGeneration,
    ) -> bool {
        self.group_bindings
            .get(&group)
            .is_some_and(|b| b.sd_generation == generation)
    }

    pub fn mark_multicast_failed(&mut self, group: u16) {
        self.failed_multicast.insert(group);
    }

    pub fn clear_multicast_failed(&mut self, group: u16) {
        self.failed_multicast.remove(&group);
    }

    /// Deactivate a group whose multicast receiver socket failed locally.
    pub fn deactivate_group(&mut self, group: u16) {
        self.active.remove(&group);
    }

    pub(super) fn strip_group_from_pending(
        &mut self,
        group: u16,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let mut dropped = Vec::new();
        self.pending_samples.retain(|event_id, meta| {
            meta.admitted_groups.remove(&group);
            if meta.admitted_groups.is_empty() {
                dropped.push(*event_id);
                false
            } else {
                true
            }
        });
        if !dropped.is_empty() {
            actions.push(ConsumerAction::DropPendingSamples { event_ids: dropped });
        }
    }

    fn strip_stale_attempt_from_pending(
        &mut self,
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let mut dropped = Vec::new();
        self.pending_samples.retain(|event_id, meta| {
            if meta
                .admitted_groups
                .get(&group)
                .is_some_and(|&(g, a)| g != generation || a != attempt)
            {
                meta.admitted_groups.remove(&group);
                if meta.admitted_groups.is_empty() {
                    dropped.push(*event_id);
                    return false;
                }
            }
            true
        });
        if !dropped.is_empty() {
            actions.push(ConsumerAction::DropPendingSamples { event_ids: dropped });
        }
    }

    /// Bind a dynamic group to its current `(EventgroupDemandPeriod,
    /// SdSubscriptionGeneration, SdSubscriptionAttemptState)` from
    /// `ServiceRegistry` and `SdMachine`.
    ///
    /// If a different `(demand_period, sd_generation)` was previously bound for
    /// `group`, retires all stale active/pending/initial state for the old binding.
    /// If only `attempt` advanced within the same `(demand_period, sd_generation)`,
    /// immediately strips stale pending samples from the superseded attempt while
    /// preserving any active lease or other covering eventgroups.
    pub fn bind_dynamic_group(
        &mut self,
        group: u16,
        demand_period: EventgroupDemandPeriod,
        sd_generation: SdSubscriptionGeneration,
        attempt_state: Option<SdSubscriptionAttemptState>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        if let Some(prev) = self.group_bindings.get_mut(&group) {
            if prev.demand_period == demand_period && prev.sd_generation == sd_generation {
                match attempt_state {
                    Some(st) => {
                        let attempt_changed = prev.attempt != st.attempt;
                        prev.attempt = st.attempt;
                        prev.pre_ack_eligible = st.pre_ack_eligible;
                        if attempt_changed {
                            self.strip_stale_attempt_from_pending(
                                group,
                                sd_generation,
                                st.attempt,
                                actions,
                            );
                        }
                    }
                    None => {
                        prev.pre_ack_eligible = false;
                        self.strip_group_from_pending(group, actions);
                    }
                }
                return;
            }
            self.active.remove(&group);
            self.field_subscribers.remove(&group);
            self.initial_consumers.remove(&group);
            self.failed_multicast.remove(&group);
            self.retry_initial_at.remove(&group);
            actions.push(ConsumerAction::DropMulticast { group });
            self.strip_group_from_pending(group, actions);
        }
        let st = attempt_state.unwrap_or(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(0),
            pre_ack_eligible: false,
        });
        self.groups.insert(group);
        self.group_bindings.insert(
            group,
            GroupSubscriptionBinding {
                demand_period,
                sd_generation,
                attempt: st.attempt,
                pre_ack_eligible: st.pre_ack_eligible,
            },
        );
    }

    /// Synchronize the authoritative `(attempt, pre_ack_eligible)` state for
    /// `(group, sd_generation)` from `SdMachine::subscription_attempt_state`.
    ///
    /// When `attempt` advances (for example due to Offer replacement,
    /// `request_initial_value`, NACK, InvalidAck, or TTL expiry) or the SD
    /// subscription is no longer live/non-closing (`None`), strips `group` from
    /// any pending samples admitted by the superseded attempt and emits
    /// [`ConsumerAction::DropPendingSamples`] for samples that lose all valid
    /// covering groups.
    pub fn sync_group_attempt(
        &mut self,
        group: u16,
        sd_generation: SdSubscriptionGeneration,
        attempt_state: Option<SdSubscriptionAttemptState>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let Some(binding) = self.group_bindings.get_mut(&group) else {
            return;
        };
        if binding.sd_generation != sd_generation {
            return;
        }
        match attempt_state {
            Some(st) => {
                let attempt_changed = binding.attempt != st.attempt;
                binding.attempt = st.attempt;
                binding.pre_ack_eligible = st.pre_ack_eligible;
                if attempt_changed {
                    self.strip_stale_attempt_from_pending(
                        group,
                        sd_generation,
                        st.attempt,
                        actions,
                    );
                }
            }
            None => {
                binding.pre_ack_eligible = false;
                self.strip_group_from_pending(group, actions);
            }
        }
    }

    /// Synchronize group membership and event selection against authoritative
    /// `EventgroupDemandPeriod`s from `ServiceRegistry`, retiring any removed
    /// or demand-period-changed groups and pruning stale pending samples / caches.
    pub fn sync_groups_and_events(
        &mut self,
        members: &[EventMemberSpec],
        supported_events: BTreeSet<u16>,
        target_groups: &BTreeSet<u16>,
        current_demand_periods: &BTreeMap<u16, EventgroupDemandPeriod>,
        live_consumers: &BTreeSet<HandleId>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let removed: BTreeSet<u16> =
            self.groups
                .iter()
                .chain(self.active.iter())
                .chain(self.group_bindings.keys())
                .filter(|g| {
                    !target_groups.contains(*g)
                        || self.group_bindings.get(*g).is_some_and(|b| {
                            current_demand_periods.get(*g) != Some(&b.demand_period)
                        })
                })
                .copied()
                .collect();
        for g in removed {
            self.groups.remove(&g);
            self.group_bindings.remove(&g);
            self.field_subscribers.remove(&g);
            self.initial_consumers.remove(&g);
            self.active.remove(&g);
            self.failed_multicast.remove(&g);
            self.retry_initial_at.remove(&g);
            actions.push(ConsumerAction::DropMulticast { group: g });
            self.strip_group_from_pending(g, actions);
        }
        self.missing_initials
            .retain(|handle, _| live_consumers.contains(handle));
        self.events = supported_events;
        self.retain_current_fields(members, actions);

        let mut dropped_pending = Vec::new();
        self.pending_samples.retain(|id, meta| {
            meta.recipients.retain(|h| live_consumers.contains(h));
            if meta.recipients.is_empty() || !self.events.contains(id) {
                dropped_pending.push(*id);
                return false;
            }
            true
        });
        if !dropped_pending.is_empty() {
            actions.push(ConsumerAction::DropPendingSamples {
                event_ids: dropped_pending,
            });
        }
    }

    /// Recompute `confirmed_events` and `field_events` and evict cached fields
    /// that are no longer active or needed.
    pub fn retain_current_fields(
        &mut self,
        members: &[EventMemberSpec],
        actions: &mut Vec<ConsumerAction>,
    ) {
        self.confirmed_events = members
            .iter()
            .filter(|m| {
                self.events.contains(&m.id) && m.groups.iter().any(|g| self.active.contains(g))
            })
            .map(|m| m.id)
            .collect();
        let mut evicted = Vec::new();
        if !self.is_static && self.missing_initials.is_empty() && self.other_missing.is_empty() {
            evicted.extend(self.cached_field_sizes.keys().copied());
            self.cached_field_sizes.clear();
            self.uncached_fields.clear();
        }
        self.field_events = members
            .iter()
            .filter(|m| m.is_field_notifier)
            .map(|m| m.id)
            .collect();
        self.missing_initials.retain(|_, fields| {
            fields.retain(|id| self.field_events.contains(id));
            !fields.is_empty()
        });
        self.uncached_fields
            .retain(|id| self.confirmed_events.contains(id) && self.field_events.contains(id));
        self.cached_field_sizes.retain(|id, _| {
            let keep = self.field_events.contains(id) && self.confirmed_events.contains(id);
            if !keep {
                evicted.push(*id);
            }
            keep
        });
        evicted.sort_unstable();
        evicted.dedup();
        if !evicted.is_empty() {
            actions.push(ConsumerAction::EvictCachedFields { event_ids: evicted });
        }
    }

    /// Activate static subscription groups and project consumers.
    pub fn reconcile_static(
        &mut self,
        members: &[EventMemberSpec],
        active_groups: BTreeSet<u16>,
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let events: Vec<u16> = members
            .iter()
            .filter(|m| {
                self.events.contains(&m.id) && m.groups.iter().any(|g| active_groups.contains(g))
            })
            .map(|m| m.id)
            .collect();
        self.groups = active_groups.clone();
        self.active = active_groups;
        self.retain_current_fields(members, actions);
        self.project_consumers(members, consumers, actions);
        let accepted: BTreeSet<HandleId> = consumers
            .keys()
            .filter(|h| !self.missing_initials.contains_key(h) && !self.other_missing.contains(h))
            .copied()
            .collect();
        actions.push(ConsumerAction::SetStatus {
            events,
            state: SubscriptionStatus::Active,
            recipients: Some(accepted),
        });
    }

    /// Project newly added consumers onto active groups (inheriting ordinary Events
    /// immediately, or static Field caches when available).
    pub fn project_consumers(
        &mut self,
        members: &[EventMemberSpec],
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        self.missing_initials
            .retain(|handle, _| consumers.contains_key(handle));
        if self.missing_initials.is_empty() {
            self.retry_initial_at.clear();
        }
        let mut added: BTreeSet<HandleId> = consumers
            .iter()
            .filter(|(handle, evs)| match self.consumers.get(handle) {
                None => true,
                // Re-project an already-tracked handle whenever one of its events
                // recovers from `unadmitted_events` and re-enters `subscription_intents`.
                Some(prev) => evs.iter().any(|ev| !prev.contains(ev)),
            })
            .map(|(&handle, _)| handle)
            .collect();
        self.consumers = consumers
            .iter()
            .map(|(&handle, evs)| (handle, evs.iter().copied().collect()))
            .collect();
        if added.is_empty() {
            return;
        }
        let events: Vec<u16> = members
            .iter()
            .filter(|m| {
                self.events.contains(&m.id)
                    && m.groups.iter().any(|g| self.active.contains(g))
                    // Dynamic Field consumers use the tracked initial-value exchange;
                    // only ordinary Events inherit an established ACK directly.
                    && (self.is_static || !m.is_field_notifier)
            })
            .map(|m| m.id)
            .collect();
        if self.is_static {
            let snapshot: Vec<HandleId> = added.iter().copied().collect();
            for handle in snapshot {
                let fields: BTreeSet<u16> = members
                    .iter()
                    .filter(|m| m.is_field_notifier && consumers[&handle].contains(&m.id))
                    .map(|m| m.id)
                    .collect();
                if fields.iter().any(|id| self.uncached_fields.contains(id)) {
                    let missing: Vec<u16> = fields.iter().copied().collect();
                    self.missing_initials.insert(handle, fields);
                    actions.push(ConsumerAction::SetStatus {
                        events: missing,
                        state: SubscriptionStatus::Rejected,
                        recipients: Some(BTreeSet::from([handle])),
                    });
                    added.remove(&handle);
                }
            }
        }
        added.retain(|handle| {
            !self.missing_initials.contains_key(handle) && !self.other_missing.contains(handle)
        });
        actions.push(ConsumerAction::SetStatus {
            events,
            state: SubscriptionStatus::Active,
            recipients: Some(added.clone()),
        });
        if self.is_static && !added.is_empty() {
            for &event_id in self.cached_field_sizes.keys() {
                actions.push(ConsumerAction::DeliverCachedField {
                    event_id,
                    recipients: added.clone(),
                });
            }
        }
    }

    /// Determine for a dynamic group whether new Field consumers require an
    /// initial-value request on `SdMachine`.
    ///
    /// Returns `Some((field_consumers, added_handles, retry))` if this group is
    /// already bound to a live SD subscription and needs evaluation; returns
    /// `None` on initial binding setup.
    pub fn check_dynamic_group_initial_need(
        &mut self,
        now: MonoTime,
        group: u16,
        transport: ProviderTransport,
        members: &[EventMemberSpec],
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        sd_has_subscription: bool,
    ) -> Option<(BTreeSet<HandleId>, BTreeSet<HandleId>, bool)> {
        let field_consumers: BTreeSet<HandleId> = consumers
            .iter()
            .filter(|(_, events)| {
                members.iter().any(|m| {
                    m.is_field_notifier
                        && m.transport == transport
                        && m.groups.contains(&group)
                        && events.contains(&m.id)
                })
            })
            .map(|(&handle, _)| handle)
            .collect();
        if let Some(pending) = self.initial_consumers.get_mut(&group) {
            pending.retain(|handle| field_consumers.contains(handle));
            if pending.is_empty() {
                self.initial_consumers.remove(&group);
            }
        }
        if self.field_subscribers.contains_key(&group) && sd_has_subscription {
            let retry = self
                .retry_initial_at
                .get(&group)
                .is_some_and(|&at| at <= now);
            let previous = self.field_subscribers.get(&group);
            let added: BTreeSet<HandleId> = field_consumers
                .iter()
                .filter(|handle| {
                    previous.is_none_or(|old| !old.contains(handle))
                        || (retry && self.missing_initials.contains_key(handle))
                })
                .copied()
                .collect();
            return Some((field_consumers, added, retry));
        }
        self.groups.insert(group);
        self.field_subscribers.insert(group, field_consumers);
        None
    }

    /// Commit the outcome of a dynamic initial-value request for `group`.
    pub fn commit_dynamic_group_initial_request(
        &mut self,
        now: MonoTime,
        group: u16,
        field_consumers: BTreeSet<HandleId>,
        added: BTreeSet<HandleId>,
        retry: bool,
        requested_ok: bool,
    ) {
        if retry || !requested_ok {
            self.retry_initial_at
                .insert(group, now.saturating_add(INITIAL_RETRY_DELAY));
        }
        if requested_ok {
            if !added.is_empty() {
                self.initial_consumers
                    .entry(group)
                    .or_default()
                    .extend(added);
            }
            self.field_subscribers.insert(group, field_consumers);
        }
    }

    /// Prune retry timers for groups that are no longer tracked or have no missing initials.
    pub fn prune_initial_retries(&mut self, members: &[EventMemberSpec]) {
        self.retry_initial_at.retain(|group, _| {
            self.groups.contains(group)
                && self.missing_initials.values().any(|fields| {
                    fields.iter().any(|id| {
                        members
                            .iter()
                            .any(|m| m.id == *id && m.groups.contains(group))
                    })
                })
        });
    }
}

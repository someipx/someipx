//! Deterministic shared eventgroup subscription mapping, consumer-side initial
//! value / recovery state machine, and provider-side initial value obligations.
//!
//! Pure protocol state and computation: zero OS APIs, sockets, Tokio types,
//! clocks, or closures.

use crate::id::{
    EventgroupDemandPeriod, HandleId, ProviderRegistration, ProviderTransport, PublicationOrigin,
    RemoteInterestPeriod, SdSubscriptionAttempt, SdSubscriptionGeneration, ServiceKey,
    SubscriptionPeriod,
};
use crate::sd::{SdSubscriptionAttemptState, SubscriptionState as SdSubscriptionState};
use crate::service::SubscriptionStatus;
use crate::time::{MonoDuration, MonoTime};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of pre-ACK or pending initial notification samples retained per receiver.
pub const MAX_PENDING_SAMPLES: usize = 32;

/// Default static field replay cache capacity (2 MiB).
pub const STATIC_FIELD_CACHE_BYTES: usize = 2 * 1024 * 1024;

/// Fixed per-entry metadata overhead charged in the static field replay cache.
pub const STATIC_FIELD_CACHE_ENTRY_BYTES: usize = 128;

/// Retry interval for failed dynamic Field initial-value requests or pending-buffer overflows.
pub const INITIAL_RETRY_DELAY: MonoDuration = MonoDuration::from_micros(1_000_000);

/// Normalized event member specification for one service contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMemberSpec {
    pub id: u16,
    pub transport: ProviderTransport,
    pub groups: BTreeSet<u16>,
    pub is_field_notifier: bool,
}

/// Derive the supported event IDs and required eventgroups for a single transport
/// from explicitly selected event IDs.
///
/// Protocol invariant (PRS_SOMEIPSD_00130 / PR-020 / PR-023):
/// - Target eventgroups come ONLY from explicitly selected events; sibling
///   events in those groups never recursively expand subscriptions to other groups.
/// - Within a selected mixed-transport group, every required transport endpoint
///   remains active until the last local consumer of that group leaves.
pub fn select_transport_events(
    members: &[EventMemberSpec],
    selected_events: &BTreeSet<u16>,
    transport: ProviderTransport,
) -> (BTreeSet<u16>, BTreeSet<u16>) {
    let selected_groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| selected_events.contains(&m.id))
        .flat_map(|m| m.groups.iter().copied())
        .collect();
    let groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| m.transport == transport)
        .flat_map(|m| m.groups.iter().copied())
        .filter(|g| selected_groups.contains(g))
        .collect();
    let supported: BTreeSet<u16> = members
        .iter()
        .filter(|m| m.transport == transport && m.groups.iter().any(|g| groups.contains(g)))
        .map(|m| m.id)
        .collect();
    (supported, groups)
}

/// Derive every target eventgroup and the complete set of transports required
/// by that eventgroup from explicitly selected event IDs.
pub fn selected_groups_and_transports(
    members: &[EventMemberSpec],
    selected_events: &BTreeSet<u16>,
) -> BTreeMap<u16, BTreeSet<ProviderTransport>> {
    let selected_groups: BTreeSet<u16> = members
        .iter()
        .filter(|m| selected_events.contains(&m.id))
        .flat_map(|m| m.groups.iter().copied())
        .collect();
    let mut plan: BTreeMap<u16, BTreeSet<ProviderTransport>> = BTreeMap::new();
    for group in selected_groups {
        let transports: BTreeSet<ProviderTransport> = members
            .iter()
            .filter(|m| m.groups.contains(&group))
            .map(|m| m.transport)
            .collect();
        if !transports.is_empty() {
            plan.insert(group, transports);
        }
    }
    plan
}

/// Authoritative binding of one dynamic consumer eventgroup to its continuous
/// [`EventgroupDemandPeriod`], active [`SdSubscriptionGeneration`], current
/// protocol [`SdSubscriptionAttempt`], and whether that attempt is eligible to
/// buffer pre-ACK samples (`SdMachine::subscription_attempt_state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupSubscriptionBinding {
    pub demand_period: EventgroupDemandPeriod,
    pub sd_generation: SdSubscriptionGeneration,
    pub attempt: SdSubscriptionAttempt,
    pub pre_ack_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingSampleMeta {
    /// Exact consumer handles that were eligible when this pre-ACK sample was
    /// admitted. Never empty while retained; intersected with live consumers on
    /// sync and flush so later consumers can never inherit pre-existing samples.
    recipients: BTreeSet<HandleId>,
    /// Exact `(group -> (sd_generation, attempt))` pairs whose `Subscribe`
    /// attempt had completed wire transmission and was actively awaiting ACK
    /// when this sample was admitted.
    admitted_groups: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
}

/// Deterministic actions emitted by [`ConsumerGroupLedger`] for the driver to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumerAction {
    /// Update subscription status in Runtime for matching local handles.
    SetStatus {
        events: Vec<u16>,
        state: SubscriptionStatus,
        recipients: Option<BTreeSet<HandleId>>,
    },
    /// Deliver a cached Field payload to specific local handles.
    DeliverCachedField {
        event_id: u16,
        recipients: BTreeSet<HandleId>,
    },
    /// Deliver the just-received live notification to active local subscribers.
    DeliverLive { event_id: u16 },
    /// Store the just-received payload into the driver's Field cache.
    StoreCachedField { event_id: u16 },
    /// Drop these Field IDs from the driver's Field cache.
    EvictCachedFields { event_ids: Vec<u16> },
    /// Field cache capacity was exceeded for `event_id` (first transition into uncached).
    FieldCacheExhausted { event_id: u16 },
    /// Store the just-received sample in the driver's pending buffer (up to `MAX_PENDING_SAMPLES`).
    StorePendingSample { event_id: u16 },
    /// Pending sample buffer reached capacity for `event_id`.
    PendingBufferExhausted { event_id: u16 },
    /// Flush and deliver the buffered pending sample for `event_id` (optionally caching it)
    /// strictly to the non-empty eligible `recipients` that were alive at admission and remain alive.
    FlushPendingSample {
        event_id: u16,
        recipients: BTreeSet<HandleId>,
        cache_field: bool,
    },
    /// Drop buffered pending samples for these event IDs without delivering.
    DropPendingSamples { event_ids: Vec<u16> },
    /// Abandon multicast receiver socket for `group`.
    DropMulticast { group: u16 },
}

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
    is_static: bool,
    cache_capacity: usize,
    cache_entry_overhead: usize,

    events: BTreeSet<u16>,
    groups: BTreeSet<u16>,
    group_bindings: BTreeMap<u16, GroupSubscriptionBinding>,
    active: BTreeSet<u16>,
    failed_multicast: BTreeSet<u16>,

    consumers: BTreeMap<HandleId, BTreeSet<u16>>,
    field_subscribers: BTreeMap<u16, BTreeSet<HandleId>>,
    initial_consumers: BTreeMap<u16, BTreeSet<HandleId>>,

    field_events: BTreeSet<u16>,
    confirmed_events: BTreeSet<u16>,

    cached_field_sizes: BTreeMap<u16, usize>,
    uncached_fields: BTreeSet<u16>,
    missing_initials: BTreeMap<HandleId, BTreeSet<u16>>,
    other_missing: BTreeSet<HandleId>,
    retry_initial_at: BTreeMap<u16, MonoTime>,
    pending_samples: BTreeMap<u16, PendingSampleMeta>,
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

    fn strip_group_from_pending(&mut self, group: u16, actions: &mut Vec<ConsumerAction>) {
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

    /// Handle an SD subscription state transition for `(group, generation, attempt)`.
    ///
    /// Returns `false` (and performs zero state mutations or actions) if
    /// `generation` does not match the current bound SD subscription for `group`
    /// (for example a late `Closed`, `Active`, `Expired`, or `Recovering` from
    /// an earlier retired demand period).
    #[allow(clippy::too_many_arguments)]
    pub fn on_sd_subscription_state(
        &mut self,
        members: &[EventMemberSpec],
        group: u16,
        generation: SdSubscriptionGeneration,
        attempt: SdSubscriptionAttempt,
        wire_state: SdSubscriptionState,
        live_service_consumers: &BTreeSet<HandleId>,
        actions: &mut Vec<ConsumerAction>,
    ) -> bool {
        if !self
            .group_bindings
            .get(&group)
            .is_some_and(|b| b.sd_generation == generation)
        {
            return false;
        }
        let local_failure =
            wire_state == SdSubscriptionState::Active && self.failed_multicast.contains(&group);
        let accepted = wire_state == SdSubscriptionState::Active && !local_failure;
        let state_value = if local_failure {
            SubscriptionStatus::Rejected
        } else {
            match wire_state {
                SdSubscriptionState::Pending => SubscriptionStatus::PendingAck,
                SdSubscriptionState::Active => SubscriptionStatus::Active,
                SdSubscriptionState::Rejected(_) => SubscriptionStatus::Rejected,
                SdSubscriptionState::Expired => SubscriptionStatus::Expired,
                SdSubscriptionState::Recovering => SubscriptionStatus::Recovering,
                SdSubscriptionState::Closed => SubscriptionStatus::Closed,
            }
        };
        if accepted {
            self.active.insert(group);
            self.initial_consumers.remove(&group);
            if let Some(binding) = self.group_bindings.get_mut(&group)
                && binding.attempt == attempt
            {
                binding.pre_ack_eligible = false;
            }
        } else {
            self.active.remove(&group);
            actions.push(ConsumerAction::DropMulticast { group });
            if wire_state == SdSubscriptionState::Closed {
                self.group_bindings.remove(&group);
                self.groups.remove(&group);
            } else if (matches!(
                wire_state,
                SdSubscriptionState::Rejected(_)
                    | SdSubscriptionState::Expired
                    | SdSubscriptionState::Recovering
            ) || local_failure)
                && let Some(binding) = self.group_bindings.get_mut(&group)
            {
                binding.pre_ack_eligible = false;
            }
        }
        self.retain_current_fields(members, actions);
        let events: Vec<u16> = members
            .iter()
            .filter(|m| m.groups.contains(&group) && self.events.contains(&m.id))
            // Preserve reachability of an Event still covered by another active group.
            .filter(|m| accepted || !m.groups.iter().any(|g| self.active.contains(g)))
            .map(|m| m.id)
            .collect();
        let recipients = if accepted {
            let admitted: BTreeSet<HandleId> = live_service_consumers
                .iter()
                .filter(|h| {
                    !self.missing_initials.contains_key(h) && !self.other_missing.contains(h)
                })
                .copied()
                .collect();
            Some(admitted)
        } else {
            None
        };
        actions.push(ConsumerAction::SetStatus {
            events: events.clone(),
            state: state_value,
            recipients,
        });
        if accepted {
            let mut dropped_stale = Vec::new();
            for event_id in events {
                let matches_attempt = self.pending_samples.get(&event_id).is_some_and(|meta| {
                    meta.admitted_groups.get(&group) == Some(&(generation, attempt))
                });
                if matches_attempt && let Some(mut meta) = self.pending_samples.remove(&event_id) {
                    meta.recipients
                        .retain(|h| live_service_consumers.contains(h));
                    if meta.recipients.is_empty() {
                        dropped_stale.push(event_id);
                    } else {
                        let cache_field = self.field_events.contains(&event_id)
                            && (!self.missing_initials.is_empty()
                                || !self.other_missing.is_empty());
                        actions.push(ConsumerAction::FlushPendingSample {
                            event_id,
                            recipients: meta.recipients,
                            cache_field,
                        });
                    }
                }
            }
            // Strip `group` from any remaining pending samples admitted under an
            // earlier superseded attempt of this same `(group, generation)`.
            self.pending_samples.retain(|event_id, meta| {
                if meta
                    .admitted_groups
                    .get(&group)
                    .is_some_and(|&(g, a)| g != generation || a != attempt)
                {
                    meta.admitted_groups.remove(&group);
                    if meta.admitted_groups.is_empty() {
                        dropped_stale.push(*event_id);
                        return false;
                    }
                }
                true
            });
            if !dropped_stale.is_empty() {
                actions.push(ConsumerAction::DropPendingSamples {
                    event_ids: dropped_stale,
                });
            }
        } else if local_failure
            || matches!(
                wire_state,
                SdSubscriptionState::Rejected(_)
                    | SdSubscriptionState::Expired
                    | SdSubscriptionState::Closed
                    | SdSubscriptionState::Recovering
            )
        {
            self.initial_consumers.remove(&group);
            self.strip_group_from_pending(group, actions);
        }
        true
    }

    /// Account for caching a Field payload of `payload_len` bytes.
    pub fn record_cache_field(
        &mut self,
        event_id: u16,
        payload_len: usize,
        actions: &mut Vec<ConsumerAction>,
    ) {
        self.cached_field_sizes.remove(&event_id);
        let bytes: usize = self
            .cached_field_sizes
            .values()
            .map(|&len| len.saturating_add(self.cache_entry_overhead))
            .fold(0usize, usize::saturating_add);
        let fits = payload_len
            .checked_add(self.cache_entry_overhead)
            .is_some_and(|needed| needed <= self.cache_capacity.saturating_sub(bytes));
        if fits {
            self.cached_field_sizes.insert(event_id, payload_len);
            self.uncached_fields.remove(&event_id);
            actions.push(ConsumerAction::StoreCachedField { event_id });
        } else if self.uncached_fields.insert(event_id) {
            actions.push(ConsumerAction::FieldCacheExhausted { event_id });
        }
    }

    /// Attempt to restore any consumers waiting in `missing_initials` now that
    /// `fresh` has just arrived.
    fn restore_fresh_initials(&mut self, fresh: u16, actions: &mut Vec<ConsumerAction>) {
        let restored: Vec<(HandleId, BTreeSet<u16>)> = self
            .missing_initials
            .iter()
            .filter(|(handle, fields)| {
                !self.other_missing.contains(handle)
                    && !self
                        .initial_consumers
                        .values()
                        .any(|pending| pending.contains(handle))
                    && fields.iter().all(|id| {
                        self.confirmed_events.contains(id)
                            && (*id == fresh || self.cached_field_sizes.contains_key(id))
                    })
            })
            .map(|(&handle, fields)| (handle, fields.clone()))
            .collect();
        for (handle, fields) in restored {
            let recipients = BTreeSet::from([handle]);
            actions.push(ConsumerAction::SetStatus {
                events: self.confirmed_events.iter().copied().collect(),
                state: SubscriptionStatus::Active,
                recipients: Some(recipients.clone()),
            });
            for id in fields.into_iter().filter(|id| *id != fresh) {
                actions.push(ConsumerAction::DeliverCachedField {
                    event_id: id,
                    recipients: recipients.clone(),
                });
            }
            self.missing_initials.remove(&handle);
        }
        if !self.is_static && self.missing_initials.is_empty() && self.other_missing.is_empty() {
            let evicted: Vec<u16> = self.cached_field_sizes.keys().copied().collect();
            self.cached_field_sizes.clear();
            self.uncached_fields.clear();
            if !evicted.is_empty() {
                actions.push(ConsumerAction::EvictCachedFields { event_ids: evicted });
            }
        }
    }

    /// Process an incoming network notification for `member` (after period validation).
    ///
    /// Samples arriving for a non-active group are buffered ONLY when at least
    /// one covering group has an active [`GroupSubscriptionBinding`] whose
    /// current attempt has completed wire transmission (`pre_ack_eligible`),
    /// preventing stale notifications during an unsubscribe/resubscribe gap,
    /// rejection/expiry interval, or superseded Offer attempt from polluting a
    /// replacement subscription.
    pub fn on_notification(
        &mut self,
        now: MonoTime,
        member: &EventMemberSpec,
        payload_len: usize,
        all_service_consumers: &BTreeMap<HandleId, Vec<u16>>,
        actions: &mut Vec<ConsumerAction>,
    ) {
        let active = member.groups.iter().any(|g| self.active.contains(g));
        if active
            && member.is_field_notifier
            && (self.is_static
                || !self.missing_initials.is_empty()
                || !self.other_missing.is_empty())
        {
            self.record_cache_field(member.id, payload_len, actions);
            self.restore_fresh_initials(member.id, actions);
        }
        if active {
            actions.push(ConsumerAction::DeliverLive {
                event_id: member.id,
            });
        }
        let (admitted_groups, recipients): (
            BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
            BTreeSet<HandleId>,
        ) = if !active {
            let admitted: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)> = member
                .groups
                .iter()
                .filter_map(|g| {
                    let b = self.group_bindings.get(g)?;
                    b.pre_ack_eligible
                        .then_some((*g, (b.sd_generation, b.attempt)))
                })
                .collect();
            let recips = if admitted.is_empty() {
                BTreeSet::new()
            } else {
                all_service_consumers
                    .iter()
                    .filter(|(_, events)| events.contains(&member.id))
                    .map(|(&handle, _)| handle)
                    .collect()
            };
            (admitted, recips)
        } else if member.is_field_notifier {
            let mut admitted = BTreeMap::new();
            let mut recips = BTreeSet::new();
            for g in &member.groups {
                if self.active.contains(g)
                    && let Some(handles) = self.initial_consumers.get(g)
                    && !handles.is_empty()
                    && let Some(binding) = self.group_bindings.get(g)
                    && binding.pre_ack_eligible
                {
                    admitted.insert(*g, (binding.sd_generation, binding.attempt));
                    for handle in handles {
                        if all_service_consumers
                            .get(handle)
                            .is_some_and(|events| events.contains(&member.id))
                        {
                            recips.insert(*handle);
                        }
                    }
                }
            }
            (admitted, recips)
        } else {
            (BTreeMap::new(), BTreeSet::new())
        };

        if !admitted_groups.is_empty() && !recipients.is_empty() {
            self.pending_samples.remove(&member.id);
            if self.pending_samples.len() < MAX_PENDING_SAMPLES {
                self.pending_samples.insert(
                    member.id,
                    PendingSampleMeta {
                        recipients,
                        admitted_groups,
                    },
                );
                actions.push(ConsumerAction::StorePendingSample {
                    event_id: member.id,
                });
            } else {
                actions.push(ConsumerAction::PendingBufferExhausted {
                    event_id: member.id,
                });
                let affected: BTreeSet<HandleId> = all_service_consumers
                    .iter()
                    .filter(|(handle, events)| {
                        events.contains(&member.id) && (!active || recipients.contains(handle))
                    })
                    .map(|(&handle, events)| {
                        if member.is_field_notifier {
                            self.missing_initials.insert(
                                handle,
                                events
                                    .iter()
                                    .copied()
                                    .filter(|id| self.field_events.contains(id))
                                    .collect(),
                            );
                        }
                        handle
                    })
                    .collect();
                actions.push(ConsumerAction::SetStatus {
                    events: vec![member.id],
                    state: SubscriptionStatus::Rejected,
                    recipients: Some(affected),
                });
                if member.is_field_notifier {
                    for &group in &member.groups {
                        self.retry_initial_at
                            .entry(group)
                            .or_insert_with(|| now.saturating_add(INITIAL_RETRY_DELAY));
                    }
                }
            }
        }
    }

    /// Remove a restored consumer handle after cross-lane shared initial recovery.
    pub fn mark_consumer_restored(&mut self, handle: HandleId, actions: &mut Vec<ConsumerAction>) {
        self.missing_initials.remove(&handle);
        self.other_missing.remove(&handle);
        if !self.is_static && self.missing_initials.is_empty() && self.other_missing.is_empty() {
            let evicted: Vec<u16> = self.cached_field_sizes.keys().copied().collect();
            self.cached_field_sizes.clear();
            self.uncached_fields.clear();
            if !evicted.is_empty() {
                actions.push(ConsumerAction::EvictCachedFields { event_ids: evicted });
            }
        }
    }
}

/// Provider-side tracker for pending dynamic Field initial-value retries and
/// static subscriber initial-value delivery deduplication.
///
/// Bounded by active SD provider registrations (dynamic) and active static
/// subscriber configurations (static).
#[derive(Debug, Default, Clone)]
pub struct ProviderInitialTracker {
    pending_dynamic: BTreeMap<(ServiceKey, ProviderRegistration), BTreeSet<u16>>,
    static_delivered: BTreeMap<(ServiceKey, u16, u64, u64), PublicationOrigin>,
}

impl ProviderInitialTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Prune pending dynamic retries for services or registrations no longer active.
    pub fn retain_dynamic(
        &mut self,
        active_services: &BTreeSet<ServiceKey>,
        active_registrations: &BTreeSet<ProviderRegistration>,
    ) {
        self.pending_dynamic.retain(|(service, reg), _| {
            active_services.contains(service) && active_registrations.contains(reg)
        });
    }

    /// Plan which Field notifier IDs must be sent for an initial subscription or
    /// retry event. On retry, only previously failed notifier IDs are returned.
    pub fn take_dynamic_plan(
        &mut self,
        service: ServiceKey,
        registration: ProviderRegistration,
        group_events: &[u16],
        is_retry: bool,
    ) -> Vec<u16> {
        let key = (service, registration);
        let pending = self.pending_dynamic.remove(&key);
        if is_retry {
            let Some(failed) = pending else {
                return Vec::new();
            };
            group_events
                .iter()
                .copied()
                .filter(|id| failed.contains(id))
                .collect()
        } else {
            group_events.to_vec()
        }
    }

    /// Record failed notifier IDs for `registration`. Returns `true` if a retry
    /// should be scheduled in `SdMachine`.
    pub fn record_dynamic_failures(
        &mut self,
        service: ServiceKey,
        registration: ProviderRegistration,
        failed: BTreeSet<u16>,
    ) -> bool {
        if failed.is_empty() {
            return false;
        }
        self.pending_dynamic.insert((service, registration), failed);
        true
    }

    /// Immediately cancel any pending retries for `registration` (e.g. unsubscribed/withdrawn).
    pub fn cancel_registration(&mut self, service: ServiceKey, registration: ProviderRegistration) {
        self.pending_dynamic.remove(&(service, registration));
    }

    /// Cancel all pending retries for a given `(service, group, peer)` on unsubscribe.
    pub fn cancel_peer_group(
        &mut self,
        service: ServiceKey,
        group: u16,
        peer: std::net::SocketAddr,
    ) {
        self.pending_dynamic
            .retain(|(svc, reg), _| !(*svc == service && reg.group == group && reg.peer == peer));
    }

    /// Return the currently tracked dynamic `(service, registration)` keys for
    /// external liveness inspection without introducing callbacks into the kernel.
    pub fn pending_dynamic_keys(&self) -> Vec<(ServiceKey, ProviderRegistration)> {
        self.pending_dynamic.keys().copied().collect()
    }

    #[inline]
    pub fn pending_dynamic_count(&self) -> usize {
        self.pending_dynamic.len()
    }

    /// Prune static initial-value records whose service, generation, or publication
    /// origin is no longer valid.
    pub fn retain_static(
        &mut self,
        valid_entries: &BTreeMap<(ServiceKey, u64), u64>,
        valid_origins: &BTreeSet<PublicationOrigin>,
    ) {
        self.static_delivered
            .retain(|(service, _, sub_id, generation), origin| {
                valid_entries.get(&(*service, *sub_id)) == Some(generation)
                    && valid_origins.contains(origin)
            });
    }

    /// Whether a static initial value for `(service, event_id, sub_id, gen)` with
    /// `origin` still needs to be sent.
    pub fn needs_static_initial(
        &self,
        service: ServiceKey,
        event_id: u16,
        subscriber_id: u64,
        static_generation: u64,
        origin: PublicationOrigin,
    ) -> bool {
        self.static_delivered
            .get(&(service, event_id, subscriber_id, static_generation))
            != Some(&origin)
    }

    /// Record that a static initial value was successfully handed to the writer.
    pub fn mark_static_initial_sent(
        &mut self,
        service: ServiceKey,
        event_id: u16,
        subscriber_id: u64,
        static_generation: u64,
        origin: PublicationOrigin,
    ) {
        self.static_delivered.insert(
            (service, event_id, subscriber_id, static_generation),
            origin,
        );
    }

    #[inline]
    pub fn static_delivered_count(&self) -> usize {
        self.static_delivered.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::{LocalOfferPeriod, ProvidePeriod};
    use crate::sd::SubscriptionRejection;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn mixed_members() -> Vec<EventMemberSpec> {
        vec![
            EventMemberSpec {
                id: 0x8001,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: false,
            },
            EventMemberSpec {
                id: 0x8002,
                transport: ProviderTransport::Tcp,
                groups: BTreeSet::from([1, 2]),
                is_field_notifier: true,
            },
            EventMemberSpec {
                id: 0x8003,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([2]),
                is_field_notifier: false,
            },
        ]
    }

    #[test]
    fn eventgroup_selection_never_expands_recursively_and_preserves_mixed_transports() {
        let members = mixed_members();
        let selected = BTreeSet::from([0x8001]);
        let (udp_events, udp_groups) =
            select_transport_events(&members, &selected, ProviderTransport::Udp);
        let (tcp_events, tcp_groups) =
            select_transport_events(&members, &selected, ProviderTransport::Tcp);
        assert_eq!(udp_groups, BTreeSet::from([1]));
        assert_eq!(tcp_groups, BTreeSet::from([1]));
        assert_eq!(udp_events, BTreeSet::from([0x8001]));
        assert_eq!(tcp_events, BTreeSet::from([0x8002]));

        let plan = selected_groups_and_transports(&members, &selected);
        assert_eq!(
            plan.get(&1),
            Some(&BTreeSet::from([
                ProviderTransport::Udp,
                ProviderTransport::Tcp
            ]))
        );
        assert!(!plan.contains_key(&2));
    }

    #[test]
    fn stale_closed_and_gap_samples_are_rejected_while_post_send_pre_ack_initial_is_delivered() {
        let members = vec![
            EventMemberSpec {
                id: 0x8001,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            },
            EventMemberSpec {
                id: 0x8002,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([2]),
                is_field_notifier: false,
            },
        ];
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let supported = BTreeSet::from([0x8001, 0x8002]);
        let consumers =
            BTreeMap::from([(HandleId(64), vec![0x8001]), (HandleId(96), vec![0x8002])]);
        let live: BTreeSet<HandleId> = consumers.keys().copied().collect();
        let demand_v1 = BTreeMap::from([
            (1, EventgroupDemandPeriod(1)),
            (2, EventgroupDemandPeriod(2)),
        ]);
        let mut actions = Vec::new();
        ledger.sync_groups_and_events(
            &members,
            supported.clone(),
            &BTreeSet::from([1, 2]),
            &demand_v1,
            &live,
            &mut actions,
        );
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(10),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        ledger.bind_dynamic_group(
            2,
            EventgroupDemandPeriod(2),
            SdSubscriptionGeneration(11),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        assert!(ledger.on_sd_subscription_state(
            &members,
            2,
            SdSubscriptionGeneration(11),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));

        // Release(64) + Subscribe(176) -> group 1 demand period changes 1 -> 3 while group 2 stays 2!
        let consumers_v2 =
            BTreeMap::from([(HandleId(96), vec![0x8002]), (HandleId(176), vec![0x8001])]);
        let live_v2: BTreeSet<HandleId> = consumers_v2.keys().copied().collect();
        let demand_v2 = BTreeMap::from([
            (1, EventgroupDemandPeriod(3)),
            (2, EventgroupDemandPeriod(2)),
        ]);
        actions.clear();
        ledger.sync_groups_and_events(
            &members,
            supported,
            &BTreeSet::from([1, 2]),
            &demand_v2,
            &live_v2,
            &mut actions,
        );
        // Group 1 binding retired; group 2 stays active!
        assert!(ledger.group_binding(1).is_none());
        assert!(ledger.active_groups().contains(&2));

        // Late Closed from old generation 10 arrives -> MUST BE IGNORED (no Closed on handle 176)!
        actions.clear();
        assert!(!ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(10),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Closed,
            &live_v2,
            &mut actions,
        ));
        assert!(actions.is_empty());

        // GAP sample arrives before replacement Subscribe is even bound -> MUST BE DROPPED!
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[0], 3, &consumers_v2, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(ledger.pending_sample_count(), 0);

        // Replacement Subscribe admitted in SdMachine (gen=12) but NOT YET sent!
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(3),
            SdSubscriptionGeneration(12),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: false,
            }),
            &mut actions,
        );
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[0], 3, &consumers_v2, &mut actions);
        assert!(
            actions.is_empty(),
            "stale sample before Subscribe wire transmission must be dropped"
        );
        assert_eq!(ledger.pending_sample_count(), 0);

        // Replacement Subscribe ACTUALLY sent on the wire -> legitimate pre-ACK initial IS buffered!
        actions.clear();
        ledger.sync_group_attempt(
            1,
            SdSubscriptionGeneration(12),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        actions.clear();
        ledger.on_notification(
            MonoTime::from_micros(1000),
            &members[0],
            4,
            &consumers_v2,
            &mut actions,
        );
        assert!(matches!(
            actions.as_slice(),
            [ConsumerAction::StorePendingSample { event_id: 0x8001 }]
        ));

        // Late ACK from old gen 10 -> ignored!
        actions.clear();
        assert!(!ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(10),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live_v2,
            &mut actions,
        ));
        assert!(actions.is_empty());

        // Matching ACK for gen 12 -> Active + legitimate pre-ACK initial flushed!
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(12),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live_v2,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                ..
            }
        )));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::FlushPendingSample {
                event_id: 0x8001,
                ..
            }
        )));
    }

    #[test]
    fn consumer_ledger_rejects_pending_overflow_and_recovers_on_fresh_sample() {
        let members: Vec<EventMemberSpec> = (0u16..33)
            .map(|i| EventMemberSpec {
                id: 0x8001 + i,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            })
            .collect();
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let supported: BTreeSet<u16> = members.iter().map(|m| m.id).collect();
        let consumers = BTreeMap::from([
            (HandleId(1), vec![0x8001 + 32]),
            (HandleId(2), (0u16..32).map(|i| 0x8001 + i).collect()),
        ]);
        let live = BTreeSet::from([HandleId(1), HandleId(2)]);
        let demand = BTreeMap::from([(1, EventgroupDemandPeriod(1))]);
        let mut actions = Vec::new();
        ledger.sync_groups_and_events(
            &members,
            supported,
            &BTreeSet::from([1]),
            &demand,
            &live,
            &mut actions,
        );
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(1),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        // Fill all 32 pre-ACK pending sample slots after Subscribe is wire-sent.
        for member in &members[..32] {
            actions.clear();
            ledger.on_notification(MonoTime::ZERO, member, 16, &consumers, &mut actions);
            assert!(
                actions
                    .iter()
                    .any(|a| matches!(a, ConsumerAction::StorePendingSample { .. }))
            );
        }
        // 33rd sample overflows pending buffer -> Rejected + recorded in missing_initials.
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[32], 16, &consumers, &mut actions);
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::PendingBufferExhausted { event_id } if *event_id == 0x8001 + 32
        )));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Rejected,
                ..
            }
        )));
        assert!(ledger.missing_initials().contains_key(&HandleId(1)));

        // Group ACK arrives -> unaffected HandleId(2) becomes Active while missing_initials HandleId(1) does NOT!
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(1),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                recipients: Some(r),
                ..
            } if r == &BTreeSet::from([HandleId(2)])
        )));

        // Fresh notification for the missing field arrives -> consumer restored to Active!
        actions.clear();
        ledger.on_notification(
            MonoTime::from_micros(50_000),
            &members[32],
            16,
            &consumers,
            &mut actions,
        );
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                recipients: Some(r),
                ..
            } if r.contains(&HandleId(1))
        )));
        assert!(ledger.missing_initials().is_empty());
        assert!(ledger.cached_field_ids().is_empty());
    }

    #[test]
    fn consumer_ledger_multicast_failure_rejects_group_without_dropping_other_active_group() {
        let members = mixed_members();
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let live = BTreeSet::from([HandleId(1)]);
        let demand = BTreeMap::from([
            (1, EventgroupDemandPeriod(1)),
            (2, EventgroupDemandPeriod(2)),
        ]);
        let mut actions = Vec::new();
        ledger.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001, 0x8002, 0x8003]),
            &BTreeSet::from([1, 2]),
            &demand,
            &live,
            &mut actions,
        );
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(1),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        ledger.bind_dynamic_group(
            2,
            EventgroupDemandPeriod(2),
            SdSubscriptionGeneration(2),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        assert!(ledger.on_sd_subscription_state(
            &members,
            2,
            SdSubscriptionGeneration(2),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(ledger.active_groups().contains(&2));
        assert!(ledger.confirmed_events().contains(&0x8002));

        // Multicast failed on group 1 -> ACK for group 1 rejects 0x8001 only,
        // preserving 0x8002 because group 2 is still active!
        ledger.mark_multicast_failed(1);
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(1),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                events,
                state: SubscriptionStatus::Rejected,
                ..
            } if events == &vec![0x8001]
        )));
        assert!(ledger.confirmed_events().contains(&0x8002));

        // Peer NACK on group 2 clears 0x8002 and 0x8003.
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            2,
            SdSubscriptionGeneration(2),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Rejected(SubscriptionRejection::PeerNack),
            &live,
            &mut actions,
        ));
        assert!(ledger.active_groups().is_empty());
        assert!(ledger.confirmed_events().is_empty());
    }

    #[test]
    fn provider_initial_tracker_retries_only_failed_notifiers_and_stops_on_withdrawal() {
        let mut tracker = ProviderInitialTracker::new();
        let svc = ServiceKey {
            service: 0x1234,
            instance: 1,
            major: 1,
        };
        let reg = ProviderRegistration::with_generation(
            svc,
            1,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30500),
            0,
            1,
        );
        let plan = tracker.take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], false);
        assert_eq!(plan, vec![0x8001, 0x8002, 0x8003]);
        assert!(tracker.record_dynamic_failures(svc, reg, BTreeSet::from([0x8002])));

        // Retry returns ONLY failed notifier 0x8002.
        let retry_plan = tracker.take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], true);
        assert_eq!(retry_plan, vec![0x8002]);
        assert!(tracker.record_dynamic_failures(svc, reg, BTreeSet::from([0x8002])));

        // Registration withdrawn -> pending cleared immediately; stale retry produces empty plan.
        tracker.retain_dynamic(&BTreeSet::from([svc]), &BTreeSet::new());
        assert_eq!(tracker.pending_dynamic_count(), 0);
        assert!(
            tracker
                .take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], true)
                .is_empty()
        );

        // Static initial tracking deduplicates per PublicationOrigin and re-sends on new offer.
        let origin1 = PublicationOrigin {
            registration: HandleId(10),
            provide_period: ProvidePeriod(1),
            local_offer_period: LocalOfferPeriod(1),
        };
        let origin2 = PublicationOrigin {
            registration: HandleId(10),
            provide_period: ProvidePeriod(1),
            local_offer_period: LocalOfferPeriod(2),
        };
        assert!(tracker.needs_static_initial(svc, 0x8001, 7, 1, origin1));
        tracker.mark_static_initial_sent(svc, 0x8001, 7, 1, origin1);
        assert!(!tracker.needs_static_initial(svc, 0x8001, 7, 1, origin1));
        assert!(tracker.needs_static_initial(svc, 0x8001, 7, 1, origin2));
    }

    #[test]
    fn pending_sample_is_bound_to_admission_consumers_and_never_reaches_successors_or_removed_handles()
     {
        let members = vec![
            EventMemberSpec {
                id: 0x8001,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            },
            EventMemberSpec {
                id: 0x8003,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: false,
            },
            EventMemberSpec {
                id: 0x8004,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1, 2]),
                is_field_notifier: false,
            },
        ];
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let demand = BTreeMap::from([
            (1, EventgroupDemandPeriod(1)),
            (2, EventgroupDemandPeriod(2)),
        ]);
        let mut actions = Vec::new();

        // H1 and H2 subscribe to 0x8001; H3 subscribes to sibling 0x8003 (keeps group 1 alive).
        let initial_consumers = BTreeMap::from([
            (HandleId(1), vec![0x8001]),
            (HandleId(2), vec![0x8001]),
            (HandleId(3), vec![0x8003]),
        ]);
        let live_1 = BTreeSet::from([HandleId(1), HandleId(2), HandleId(3)]);
        ledger.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001, 0x8003]),
            &BTreeSet::from([1]),
            &demand,
            &live_1,
            &mut actions,
        );
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(10),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );

        // Pre-ACK sample arrives -> bound strictly to {H1, H2}.
        actions.clear();
        ledger.on_notification(
            MonoTime::ZERO,
            &members[0],
            8,
            &initial_consumers,
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![ConsumerAction::StorePendingSample { event_id: 0x8001 }]
        );

        // H1 releases, successor H4 joins 0x8001; H2 & sibling H3 stay alive.
        let live_2 = BTreeSet::from([HandleId(2), HandleId(3), HandleId(4)]);
        actions.clear();
        ledger.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001, 0x8003]),
            &BTreeSet::from([1]),
            &demand,
            &live_2,
            &mut actions,
        );
        assert_eq!(ledger.pending_sample_count(), 1);

        // ACK arrives -> FlushPendingSample MUST target ONLY {H2} (neither removed H1 nor successor H4!).
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(10),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live_2,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::FlushPendingSample {
                event_id: 0x8001,
                recipients,
                ..
            } if recipients == &BTreeSet::from([HandleId(2)])
        )));

        // Case 2: Sole consumer H10 subscribes to multi-group 0x8004 (G1 & G2) before ACK.
        let mut ledger2 =
            ConsumerGroupLedger::new(RemoteInterestPeriod(2), SubscriptionPeriod(2), false, 65536);
        let live_a = BTreeSet::from([HandleId(10), HandleId(11)]);
        let consumers_a =
            BTreeMap::from([(HandleId(10), vec![0x8004]), (HandleId(11), vec![0x8003])]);
        ledger2.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8003, 0x8004]),
            &BTreeSet::from([1, 2]),
            &demand,
            &live_a,
            &mut actions,
        );
        ledger2.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(20),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        ledger2.bind_dynamic_group(
            2,
            EventgroupDemandPeriod(2),
            SdSubscriptionGeneration(21),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        actions.clear();
        ledger2.on_notification(MonoTime::ZERO, &members[2], 4, &consumers_a, &mut actions);
        assert_eq!(ledger2.pending_sample_count(), 1);

        // G1 NACK removes G1 from admitted_groups while G2 remains eligible.
        actions.clear();
        ledger2.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(20),
            SdSubscriptionAttempt(2),
            SdSubscriptionState::Rejected(SubscriptionRejection::PeerNack),
            &live_a,
            &mut actions,
        );
        assert_eq!(ledger2.pending_sample_count(), 1);

        // H10 releases and successor H12 subscribes BEFORE sync_groups_and_events runs;
        // G2 ACK sees live_b = {H11, H12} (H10 absent) -> MUST emit DropPendingSamples, NEVER Flush!
        let live_b = BTreeSet::from([HandleId(11), HandleId(12)]);
        actions.clear();
        ledger2.on_sd_subscription_state(
            &members,
            2,
            SdSubscriptionGeneration(21),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live_b,
            &mut actions,
        );
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, ConsumerAction::FlushPendingSample { .. })),
            "stale sample must never flush to successor handle"
        );
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::DropPendingSamples { event_ids } if event_ids == &vec![0x8004]
        )));
        assert_eq!(ledger2.pending_sample_count(), 0);
    }

    #[test]
    fn superseded_attempt_pending_sample_is_dropped_and_never_flushed_by_replacement_ack() {
        let members = vec![
            EventMemberSpec {
                id: 0x8001,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            },
            EventMemberSpec {
                id: 0x8002,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1, 2]),
                is_field_notifier: false,
            },
        ];
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let consumers = BTreeMap::from([(HandleId(64), vec![0x8001, 0x8002])]);
        let live = BTreeSet::from([HandleId(64)]);
        let demand = BTreeMap::from([
            (1, EventgroupDemandPeriod(1)),
            (2, EventgroupDemandPeriod(2)),
        ]);
        let mut actions = Vec::new();
        ledger.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001, 0x8002]),
            &BTreeSet::from([1, 2]),
            &demand,
            &live,
            &mut actions,
        );
        // Bind G1 (gen=10, attempt=1, pre_ack_eligible=true) and G2 (gen=20, attempt=1, pre_ack_eligible=true).
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(10),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        ledger.bind_dynamic_group(
            2,
            EventgroupDemandPeriod(2),
            SdSubscriptionGeneration(20),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );

        // Path A: Both 0x8001 (G1 only) and 0x8002 (G1 & G2) are admitted on attempt 1.
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
        ledger.on_notification(MonoTime::ZERO, &members[1], 5, &consumers, &mut actions);
        assert_eq!(ledger.pending_sample_count(), 2);

        // New Offer replaces G1 attempt 1 -> attempt 2 (pre_ack_eligible=false).
        // sync_group_attempt MUST drop 0x8001 immediately while preserving 0x8002 (still covered by G2)!
        actions.clear();
        ledger.sync_group_attempt(
            1,
            SdSubscriptionGeneration(10),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(2),
                pre_ack_eligible: false,
            }),
            &mut actions,
        );
        assert_eq!(
            actions,
            vec![ConsumerAction::DropPendingSamples {
                event_ids: vec![0x8001]
            }]
        );
        assert_eq!(ledger.pending_sample_count(), 1);

        // Sample before attempt 2 completes wire send -> dropped.
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
        assert!(actions.is_empty());

        // Attempt 2 completes wire send -> VALID sample admitted and flushed on attempt 2 ACK!
        ledger.sync_group_attempt(
            1,
            SdSubscriptionGeneration(10),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(2),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
        assert_eq!(
            actions,
            vec![ConsumerAction::StorePendingSample { event_id: 0x8001 }]
        );
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(10),
            SdSubscriptionAttempt(2),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::FlushPendingSample {
                event_id: 0x8001,
                ..
            }
        )));
        // 0x8002 was NOT flushed by G1 attempt 2 ACK, and still flushes on G2 attempt 1 ACK!
        actions.clear();
        assert!(ledger.on_sd_subscription_state(
            &members,
            2,
            SdSubscriptionGeneration(20),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::FlushPendingSample {
                event_id: 0x8002,
                ..
            }
        )));

        // Path B: Active(attempt=2) arrives BEFORE sync_group_attempt ran after an Offer replacement.
        let mut ledger_b =
            ConsumerGroupLedger::new(RemoteInterestPeriod(2), SubscriptionPeriod(2), false, 65536);
        ledger_b.sync_groups_and_events(
            &members,
            BTreeSet::from([0x8001]),
            &BTreeSet::from([1]),
            &demand,
            &live,
            &mut actions,
        );
        ledger_b.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(30),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        actions.clear();
        ledger_b.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
        assert_eq!(ledger_b.pending_sample_count(), 1);

        // Replacement attempt 2 ACK arrives directly -> MUST drop attempt 1 sample, NEVER flush it!
        actions.clear();
        assert!(ledger_b.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(30),
            SdSubscriptionAttempt(2),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, ConsumerAction::FlushPendingSample { .. })),
            "sample from superseded attempt 1 must never flush on attempt 2 ACK"
        );
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::DropPendingSamples { event_ids } if event_ids == &vec![0x8001]
        )));
        assert_eq!(ledger_b.pending_sample_count(), 0);
    }

    #[test]
    fn project_consumers_reactivates_recovered_event_on_existing_multi_event_handle() {
        // HandleId(1) subscribes to both 0x8001 (G1) and 0x8002 (G1, G2).
        // When G1 is temporarily dropped by budget-rejected config expansion, HandleId(1)
        // remains active via 0x8002 on G2. Once 0x8001 is restored into G1/G2,
        // project_consumers MUST re-emit SetStatus::Active for 0x8001.
        let members_initial = vec![
            EventMemberSpec {
                id: 0x8001,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: false,
            },
            EventMemberSpec {
                id: 0x8002,
                transport: ProviderTransport::Tcp,
                groups: BTreeSet::from([1, 2]),
                is_field_notifier: false,
            },
        ];
        let mut ledger =
            ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
        let demand = BTreeMap::from([
            (1, EventgroupDemandPeriod(1)),
            (2, EventgroupDemandPeriod(1)),
        ]);
        let live = BTreeSet::from([HandleId(1)]);
        let mut actions = Vec::new();
        ledger.sync_groups_and_events(
            &members_initial,
            BTreeSet::from([0x8001, 0x8002]),
            &BTreeSet::from([1, 2]),
            &demand,
            &live,
            &mut actions,
        );
        ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(1),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        ledger.bind_dynamic_group(
            2,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(2),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        assert!(ledger.on_sd_subscription_state(
            &members_initial,
            1,
            SdSubscriptionGeneration(1),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert!(ledger.on_sd_subscription_state(
            &members_initial,
            2,
            SdSubscriptionGeneration(2),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));

        // Initial projection activates both 0x8001 and 0x8002 on HandleId(1).
        actions.clear();
        let mut consumers = BTreeMap::from([(HandleId(1), vec![0x8001, 0x8002])]);
        ledger.project_consumers(&members_initial, &consumers, &mut actions);
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                events,
                recipients: Some(r),
            } if events.contains(&0x8001) && r.contains(&HandleId(1))
        )));

        // Budget-rejected config expansion temporarily drops 0x8001 from admitted events
        // while HandleId(1) remains present via 0x8002.
        actions.clear();
        consumers.insert(HandleId(1), vec![0x8002]);
        ledger.project_consumers(&members_initial, &consumers, &mut actions);

        // Config shrinks / recovers 0x8001 on HandleId(1) while G1 is already Active:
        // project_consumers MUST re-project SetStatus::Active for 0x8001!
        actions.clear();
        consumers.insert(HandleId(1), vec![0x8001, 0x8002]);
        ledger.project_consumers(&members_initial, &consumers, &mut actions);
        assert!(
            actions.iter().any(|a| matches!(
                a,
                ConsumerAction::SetStatus {
                    state: SubscriptionStatus::Active,
                    events,
                    recipients: Some(r),
                } if events.contains(&0x8001) && r.contains(&HandleId(1))
            )),
            "recovered event 0x8001 on already-seen multi-event handle must re-emit Active: {actions:?}"
        );
    }

    #[test]
    fn b1_subscription_cache_32_pending_2mib_static_8mib_dynamic_and_recovery() {
        // 1) Exact 32-entry pending buffer boundary and recovery after ACK flush.
        let members: Vec<EventMemberSpec> = (0..33u16)
            .map(|i| EventMemberSpec {
                id: 0x8100 + i,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: false,
            })
            .collect();
        let all_events: BTreeSet<u16> = members.iter().map(|m| m.id).collect();
        let consumers = BTreeMap::from([(HandleId(1), all_events.iter().copied().collect())]);
        let live = BTreeSet::from([HandleId(1)]);

        let mut dyn_ledger = ConsumerGroupLedger::new(
            RemoteInterestPeriod(1),
            SubscriptionPeriod(1),
            false,
            8 * 1024 * 1024,
        );
        let mut actions = Vec::new();
        dyn_ledger.bind_dynamic_group(
            1,
            EventgroupDemandPeriod(1),
            SdSubscriptionGeneration(1),
            Some(SdSubscriptionAttemptState {
                attempt: SdSubscriptionAttempt(1),
                pre_ack_eligible: true,
            }),
            &mut actions,
        );
        dyn_ledger.sync_groups_and_events(
            &members,
            all_events.clone(),
            &BTreeSet::from([1]),
            &BTreeMap::from([(1, EventgroupDemandPeriod(1))]),
            &live,
            &mut actions,
        );
        actions.clear();

        for (i, member) in members.iter().enumerate().take(MAX_PENDING_SAMPLES) {
            dyn_ledger.on_notification(
                MonoTime::from_micros(i as u64),
                member,
                64,
                &consumers,
                &mut actions,
            );
        }
        assert_eq!(dyn_ledger.pending_sample_count(), 32);
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, ConsumerAction::PendingBufferExhausted { .. }))
        );

        // 33rd distinct event triggers PendingBufferExhausted + Rejected for affected consumer.
        actions.clear();
        dyn_ledger.on_notification(
            MonoTime::from_micros(100),
            &members[32],
            64,
            &consumers,
            &mut actions,
        );
        assert_eq!(dyn_ledger.pending_sample_count(), 32);
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::PendingBufferExhausted { event_id: 0x8120 }
        )));
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Rejected,
                events,
                recipients: Some(r),
            } if events == &[0x8120] && r.contains(&HandleId(1))
        )));

        // ACK flushes all 32 pending samples and drops count back to 0.
        actions.clear();
        assert!(dyn_ledger.on_sd_subscription_state(
            &members,
            1,
            SdSubscriptionGeneration(1),
            SdSubscriptionAttempt(1),
            SdSubscriptionState::Active,
            &live,
            &mut actions,
        ));
        assert_eq!(dyn_ledger.pending_sample_count(), 0);
        let flushed = actions
            .iter()
            .filter(|a| matches!(a, ConsumerAction::FlushPendingSample { .. }))
            .count();
        assert_eq!(flushed, 32);

        // 2) Static Field cache exact 2 MiB boundary with 128 B/entry overhead,
        //    checked arithmetic overflow rejection, and recovery on fitting update.
        let field_members = vec![
            EventMemberSpec {
                id: 0x8201,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            },
            EventMemberSpec {
                id: 0x8202,
                transport: ProviderTransport::Udp,
                groups: BTreeSet::from([1]),
                is_field_notifier: true,
            },
        ];
        let mut static_ledger = ConsumerGroupLedger::new(
            RemoteInterestPeriod(1),
            SubscriptionPeriod(1),
            true,
            8 * 1024 * 1024,
        );
        let mut actions = Vec::new();
        static_ledger.sync_groups_and_events(
            &field_members,
            BTreeSet::from([0x8201, 0x8202]),
            &BTreeSet::from([1]),
            &BTreeMap::new(),
            &BTreeSet::from([HandleId(10)]),
            &mut actions,
        );
        static_ledger.reconcile_static(
            &field_members,
            BTreeSet::from([1]),
            &BTreeMap::from([(HandleId(10), vec![0x8201, 0x8202])]),
            &mut actions,
        );
        actions.clear();

        // Exact 2 MiB: two entries of (1 MiB - 128 B) + 128 B overhead each = 2,097,152 B.
        let half = 1024 * 1024 - STATIC_FIELD_CACHE_ENTRY_BYTES;
        static_ledger.record_cache_field(0x8201, half, &mut actions);
        static_ledger.record_cache_field(0x8202, half, &mut actions);
        assert_eq!(
            static_ledger.cached_field_ids(),
            BTreeSet::from([0x8201, 0x8202])
        );
        assert!(static_ledger.uncached_fields().is_empty());

        // +1 byte on 0x8202 overflows 2 MiB -> FieldCacheExhausted & uncached.
        actions.clear();
        static_ledger.record_cache_field(0x8202, half + 1, &mut actions);
        assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8202 }));
        assert!(static_ledger.uncached_fields().contains(&0x8202));
        assert_eq!(static_ledger.cached_field_ids(), BTreeSet::from([0x8201]));

        // Arithmetic overflow (usize::MAX) must reject cleanly without panic.
        actions.clear();
        static_ledger.record_cache_field(0x8201, usize::MAX, &mut actions);
        assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8201 }));
        assert!(static_ledger.cached_field_ids().is_empty());

        // New consumer HandleId(11) gets Rejected while Fields are uncached;
        // fresh fitting notifications restore HandleId(11) to Active!
        actions.clear();
        let both_consumers = BTreeMap::from([
            (HandleId(10), vec![0x8201, 0x8202]),
            (HandleId(11), vec![0x8201, 0x8202]),
        ]);
        static_ledger.project_consumers(&field_members, &both_consumers, &mut actions);
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Rejected,
                recipients: Some(r),
                ..
            } if r.contains(&HandleId(11))
        )));

        actions.clear();
        static_ledger.on_notification(
            MonoTime::from_micros(200),
            &field_members[0],
            512,
            &both_consumers,
            &mut actions,
        );
        static_ledger.on_notification(
            MonoTime::from_micros(201),
            &field_members[1],
            512,
            &both_consumers,
            &mut actions,
        );
        assert!(static_ledger.missing_initials().is_empty());
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                recipients: Some(r),
                ..
            } if r.contains(&HandleId(11))
        )));

        // 3) Dynamic 8 MiB Field recovery cache evicts completely once missing_initials clears.
        let mut dyn_field = ConsumerGroupLedger::new(
            RemoteInterestPeriod(2),
            SubscriptionPeriod(2),
            false,
            8 * 1024 * 1024,
        );
        let mut actions = Vec::new();
        dyn_field.record_cache_field(0x8201, 8 * 1024 * 1024, &mut actions);
        assert_eq!(dyn_field.cached_field_ids(), BTreeSet::from([0x8201]));
        actions.clear();
        dyn_field.record_cache_field(0x8202, 1, &mut actions);
        assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8202 }));
        actions.clear();
        dyn_field.mark_consumer_restored(HandleId(99), &mut actions);
        assert!(dyn_field.cached_field_ids().is_empty());
        assert!(actions.contains(&ConsumerAction::EvictCachedFields {
            event_ids: vec![0x8201]
        }));
    }
}

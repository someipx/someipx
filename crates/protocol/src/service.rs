//! Deterministic domain service registry, cooperative offering, service-token
//! lifecycle, and centralized Field commit / publication eligibility state machine.
//!
//! This module is pure protocol state and computation: it holds no sockets,
//! locks, system clocks, Tokio channels, or external-state closures. Every
//! ordered collection uses `BTreeMap` / `BTreeSet` so identical inputs produce
//! identical observable action sequences across processes.

use crate::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, LocalOfferPeriod, ProvidePeriod,
    PublicationOrigin, RemoteInterestPeriod, ServiceIncarnation, SessionId, SubscriptionPeriod,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of distinct events permitted in a single subscription request.
pub const MAX_EVENTS_PER_SUBSCRIPTION: usize = 1024;

/// Role of a connected application or internal proxy session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRole {
    Local,
    RemoteProxy {
        service: DomainServiceKey,
        period: RemoteInterestPeriod,
    },
    NetworkIngress,
}

/// Normalized Field accessor signature (without transport or config-file metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldSpec {
    pub getter: Option<u16>,
    pub setter: Option<u16>,
    pub notifier: Option<u16>,
}

impl FieldSpec {
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.getter.is_none() && self.setter.is_none() && self.notifier.is_none()
    }

    #[inline]
    pub const fn requires_initial_value(self) -> bool {
        self.getter.is_some() || self.notifier.is_some()
    }
}

/// Normalized service contract facts declared by a session for one service instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredServiceContract {
    pub minor: u32,
    pub required_methods: BTreeSet<u16>,
    pub required_fields: BTreeSet<FieldSpec>,
    /// True if at least one declared event is not a Field notifier.
    pub has_ordinary_events: bool,
    /// True if any event is declared (used for remote proxy capability).
    pub has_any_events: bool,
}

/// Pure protocol discovery query.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryQuery {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: Option<u16>,
    pub major: Option<u8>,
    pub minor: Option<u32>,
}

impl DiscoveryQuery {
    #[inline]
    pub fn matches(&self, service: &DomainServiceKey, minor: u32) -> bool {
        self.domain == service.domain
            && self.service_id == service.service.service
            && self
                .instance_id
                .is_none_or(|id| id == service.service.instance)
            && self.major.is_none_or(|v| v == service.service.major)
            && self.minor.is_none_or(|v| minor >= v)
    }
}

/// Application-observable subscription state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SubscriptionStatus {
    WaitingService,
    PendingAck,
    Active,
    Rejected,
    Expired,
    Recovering,
    Closed,
}

/// Key for a publication lifetime signal (registration, provider cycle, or local offer cycle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LifetimeKey {
    Registration(HandleId),
    Provide(ProvidePeriod),
    LocalOffer(LocalOfferPeriod),
}

/// Reason a service access token ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenEndReason {
    Released,
    IncarnationChanged,
    DomainRemoved,
}

/// Reason remote proxy calls must be terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RemoteCallFailReason {
    ServiceWithdrawn,
    DomainOffline,
    DomainPaused,
}

/// Reason domain direct grants must be revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DomainRevokeReason {
    Offline,
    Paused,
}

/// Protocol-level error for registration, token access, Field, and discovery transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    AlreadyReleased,
    NotOwner,
    InvalidHandle,
    StaleServiceIncarnation,
    ServiceUnavailable,
    MethodConflict,
    EventConflict,
    FieldConflict,
    FieldNeedsCapability,
    FieldIdentifiersConflict,
    FieldSetterPending,
    FieldSetterBusy,
    FieldUninitialized,
    FieldAccessorRequiresRr,
    GetterPayloadMustBeEmpty,
    PublisherNotProviding,
    InvalidEventSelection,
    DiscoveryCacheFull,
}

/// Active setter call slot bound to one specific registered Field handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetterSlot {
    pub call_token: u64,
    pub owner: SessionId,
    pub field_e2e: bool,
}

/// Protocol registration kinds owned by a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationKind {
    Find(DiscoveryQuery),
    Provide(DomainServiceKey),
    Use(DomainServiceKey),
    Method {
        service: DomainServiceKey,
        method: u16,
    },
    Event {
        service: DomainServiceKey,
        event: u16,
    },
    Subscribe {
        service: DomainServiceKey,
        events: BTreeSet<u16>,
        groups: BTreeSet<u16>,
        parent_token: Option<HandleId>,
    },
    Field {
        service: DomainServiceKey,
        field_id: u16,
        spec: FieldSpec,
        initialized: bool,
        has_e2e: bool,
        active_setter: Option<SetterSlot>,
    },
}

impl RegistrationKind {
    pub fn service(&self) -> Option<&DomainServiceKey> {
        match self {
            Self::Provide(s)
            | Self::Use(s)
            | Self::Method { service: s, .. }
            | Self::Event { service: s, .. }
            | Self::Subscribe { service: s, .. }
            | Self::Field { service: s, .. } => Some(s),
            Self::Find(_) => None,
        }
    }
}

/// One registered resource record owned by a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub owner: SessionId,
    pub kind: RegistrationKind,
}

/// Deterministic observable actions emitted by [`ServiceRegistry`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAction {
    LifetimeStarted(LifetimeKey),
    LifetimeEnded(LifetimeKey),
    TokenEnded {
        token: HandleId,
        owner: SessionId,
        reason: TokenEndReason,
    },
    SubscriptionClosed {
        handle: HandleId,
        owner: SessionId,
        cause: &'static str,
    },
    SubscriptionStateChanged {
        handle: HandleId,
        owner: SessionId,
        state: SubscriptionStatus,
    },
    DeliverLocalFieldInitial {
        subscription: HandleId,
        owner: SessionId,
        scoped_subscription: Option<HandleId>,
        service: DomainServiceKey,
        field_handle: HandleId,
        event_id: u16,
    },
    Discovered {
        owner: SessionId,
        service: DomainServiceKey,
        minor: u32,
        available: bool,
    },
    RemoteInterestEnded {
        service: DomainServiceKey,
        period: RemoteInterestPeriod,
    },
    ServiceStateChanged {
        service: DomainServiceKey,
        discovered: bool,
    },
    FailRemoteServiceCalls {
        service: DomainServiceKey,
        reason: RemoteCallFailReason,
    },
    FailRemoteDomainCalls {
        domain: String,
        reason: RemoteCallFailReason,
    },
    RevokeDomainDirectGrants {
        domain: String,
        reason: DomainRevokeReason,
    },
    ControlChanged,
}

/// Decision for a Field Getter invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldGetterDecision {
    RouteToE2eProvider {
        handler: SessionId,
        field_handle: HandleId,
    },
    ReturnCached {
        field_handle: HandleId,
    },
}

/// Decision for starting a Field Setter invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSetterStart {
    pub handler: SessionId,
    pub field_handle: HandleId,
    pub field_e2e: bool,
}

/// Decision when a Field Setter reply arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldSetterCommit {
    /// Commit value into centralized cache and publish notification with this origin.
    CommitAndNotify {
        service: DomainServiceKey,
        notifier: u16,
        origin: PublicationOrigin,
    },
    /// Commit value into centralized cache without sending notification (e.g. cooperative
    /// offer temporarily incomplete, or Field has no notifier).
    CommitSilent,
    /// Do not modify centralized cache (stale registration, timeout, non-zero return code, or E2E deferred).
    DoNotCommit,
}

/// Decision for an explicit `UpdateField` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldUpdateDecision {
    pub service: DomainServiceKey,
    pub became_initialized: bool,
    pub notify_event: Option<u16>,
    pub deliver_local: bool,
    pub origin: Option<PublicationOrigin>,
}

/// Outcome of releasing a non-token or token handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseOutcome {
    pub released: RegistrationKind,
    pub was_token: bool,
    pub provider_withdrawn: Option<DomainServiceKey>,
    pub affected_service: Option<DomainServiceKey>,
    pub removed_handles: Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
}

/// Outcome of disconnecting a session on this registry shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectOutcome {
    pub removed_handles: Vec<(HandleId, RegistrationKind)>,
    pub affected_services: BTreeSet<DomainServiceKey>,
}

/// Decision for routing an ordinary Method or Field accessor call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodTargetDecision {
    Method {
        handler: SessionId,
        handle: HandleId,
    },
    FieldGetter(FieldGetterDecision),
    FieldSetter(FieldSetterStart),
}

/// Resolution result for a service's minor version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinorResolution {
    Resolved(u32),
    /// Neither locally offered nor in the dynamic discovery cache; caller may
    /// inspect static-domain contracts across live sessions.
    CheckStaticContracts,
}

/// Active consumer subscription intent for a remote service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionIntent {
    pub handle: HandleId,
    pub service: DomainServiceKey,
    pub events: Vec<u16>,
}

/// One Field initial value eligible for network delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldInitialTarget {
    pub field_handle: HandleId,
    pub service: DomainServiceKey,
    pub event_id: u16,
    pub origin: PublicationOrigin,
}

/// One local subscriber eligible to receive a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationRecipient {
    pub handle: HandleId,
    pub owner: SessionId,
    pub scoped_subscription: Option<HandleId>,
}

/// Service access token state bound to creation-time incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenState {
    pub owner: SessionId,
    pub service: DomainServiceKey,
    pub incarnation: ServiceIncarnation,
    pub invalidated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroupDemandEntry {
    count: usize,
    /// `0` while the service is locally offered; non-zero `EventgroupDemandPeriod`
    /// while demanded on a remote service instance. Stored inline so local-to-remote
    /// transitions never require extra heap allocations.
    period_raw: u64,
}

impl GroupDemandEntry {
    #[inline]
    fn period(self) -> Option<EventgroupDemandPeriod> {
        (self.period_raw != 0).then_some(EventgroupDemandPeriod(self.period_raw))
    }
}

/// Planned Eventgroup expansion for one live local `Subscribe` handle when the
/// shard's authoritative effective eventgroup configuration changes.
///
/// Shrinking/removing groups is always applied immediately during
/// [`ServiceRegistry::set_effective_event_groups`]; expansions are returned in
/// canonical ascending [`HandleId`] order so the execution layer can check and
/// reserve memory budget before calling
/// [`ServiceRegistry::apply_subscription_group_additions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionGroupUpdate {
    pub handle: HandleId,
    pub service: DomainServiceKey,
    pub added_groups: BTreeSet<u16>,
}

#[derive(Debug, Clone)]
struct SessionEntry {
    alive: bool,
    role: SessionRole,
    provided_contracts: BTreeMap<DomainServiceKey, DeclaredServiceContract>,
    event_groups: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
}

/// Authoritative domain-shard service registry state machine.
///
/// Separates seven distinct lifecycles:
/// 1. Registration handles (`HandleId`)
/// 2. Per-provider Provide cycles (`ProvidePeriod`)
/// 3. Complete local Offer cycles (`LocalOfferPeriod`)
/// 4. Service token incarnations (`ServiceIncarnation`)
/// 5. Remote service interest cycles (`RemoteInterestPeriod`)
/// 6. Remote service subscription cycles (`SubscriptionPeriod`)
/// 7. Shared Eventgroup continuous demand cycles (`EventgroupDemandPeriod`)
#[derive(Debug)]
pub struct ServiceRegistry {
    next_provide_period: u64,
    next_local_offer_period: u64,
    next_incarnation: u64,
    next_interest_period: u64,
    next_subscription_period: u64,
    next_group_demand_period: u64,
    max_discovered: usize,

    sessions: BTreeMap<SessionId, SessionEntry>,
    registrations: BTreeMap<HandleId, Registration>,
    session_handles: BTreeMap<SessionId, BTreeSet<HandleId>>,

    // Derived deterministic indices maintained in lockstep with `registrations`.
    effective_event_groups: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
    method_owners: BTreeMap<(DomainServiceKey, u16), HandleId>,
    event_owners: BTreeMap<(DomainServiceKey, u16), HandleId>,
    field_owners: BTreeMap<(DomainServiceKey, u16), HandleId>,
    subscribers_by_event: BTreeMap<(DomainServiceKey, u16), BTreeSet<HandleId>>,
    providers_by_service: BTreeMap<DomainServiceKey, BTreeMap<SessionId, BTreeSet<HandleId>>>,
    provider_counts: BTreeMap<DomainServiceKey, usize>,
    use_counts: BTreeMap<DomainServiceKey, usize>,
    local_interest_counts: BTreeMap<DomainServiceKey, usize>,
    local_subscription_counts: BTreeMap<DomainServiceKey, usize>,
    group_demands: BTreeMap<DomainServiceKey, BTreeMap<u16, GroupDemandEntry>>,

    // Access tokens and their child subscriptions (BTreeMap -> deterministic P1 order).
    access_tokens: BTreeMap<HandleId, AccessTokenState>,
    access_children: BTreeMap<HandleId, HandleId>,

    // Distinct lifecycle trackers.
    provider_periods: BTreeMap<(SessionId, DomainServiceKey), ProvidePeriod>,
    local_offers: BTreeMap<DomainServiceKey, LocalOfferPeriod>,
    service_incarnations: BTreeMap<DomainServiceKey, ServiceIncarnation>,
    live_services: BTreeSet<DomainServiceKey>,
    suspended_services: BTreeSet<DomainServiceKey>,
    service_interests: BTreeMap<DomainServiceKey, RemoteInterestPeriod>,
    service_subscription_periods: BTreeMap<DomainServiceKey, SubscriptionPeriod>,

    // Subscription status & local initial delivery tracking.
    subscription_states: BTreeMap<HandleId, SubscriptionStatus>,
    local_subscription_periods: BTreeMap<HandleId, LocalOfferPeriod>,
    network_active: BTreeMap<HandleId, BTreeSet<u16>>,
    /// Per-handle subscribed events whose contract-required Eventgroups have not
    /// been admitted (for example because effective-config expansion exceeded
    /// shard registry memory budget). Empty in steady state for O(1) delivery checks.
    unadmitted_events: BTreeMap<HandleId, BTreeSet<u16>>,

    // Discovery, transport readiness, and domain online/pause state.
    found: BTreeMap<DomainServiceKey, u32>,
    discovery: BTreeMap<DomainServiceKey, bool>,
    transport_ready: BTreeMap<DomainServiceKey, bool>,
    offline_domains: BTreeSet<String>,
    paused_domains: BTreeSet<String>,
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

impl ServiceRegistry {
    pub fn new(max_discovered: usize) -> Self {
        Self {
            next_provide_period: 1,
            next_local_offer_period: 1,
            next_incarnation: 1,
            next_interest_period: 1,
            next_subscription_period: 1,
            next_group_demand_period: 1,
            max_discovered,
            sessions: BTreeMap::new(),
            registrations: BTreeMap::new(),
            session_handles: BTreeMap::new(),
            effective_event_groups: BTreeMap::new(),
            method_owners: BTreeMap::new(),
            event_owners: BTreeMap::new(),
            field_owners: BTreeMap::new(),
            subscribers_by_event: BTreeMap::new(),
            providers_by_service: BTreeMap::new(),
            provider_counts: BTreeMap::new(),
            use_counts: BTreeMap::new(),
            local_interest_counts: BTreeMap::new(),
            local_subscription_counts: BTreeMap::new(),
            group_demands: BTreeMap::new(),
            access_tokens: BTreeMap::new(),
            access_children: BTreeMap::new(),
            provider_periods: BTreeMap::new(),
            local_offers: BTreeMap::new(),
            service_incarnations: BTreeMap::new(),
            live_services: BTreeSet::new(),
            suspended_services: BTreeSet::new(),
            service_interests: BTreeMap::new(),
            service_subscription_periods: BTreeMap::new(),
            subscription_states: BTreeMap::new(),
            local_subscription_periods: BTreeMap::new(),
            network_active: BTreeMap::new(),
            unadmitted_events: BTreeMap::new(),
            found: BTreeMap::new(),
            discovery: BTreeMap::new(),
            transport_ready: BTreeMap::new(),
            offline_domains: BTreeSet::new(),
            paused_domains: BTreeSet::new(),
        }
    }

    fn alloc_provide_period(&mut self) -> ProvidePeriod {
        let id = self.next_provide_period;
        self.next_provide_period = id.checked_add(1).expect("provide period exhausted");
        ProvidePeriod(id)
    }

    fn alloc_local_offer_period(&mut self) -> LocalOfferPeriod {
        let id = self.next_local_offer_period;
        self.next_local_offer_period = id.checked_add(1).expect("local offer period exhausted");
        LocalOfferPeriod(id)
    }

    fn alloc_incarnation(&mut self) -> ServiceIncarnation {
        let id = self.next_incarnation;
        self.next_incarnation = id.checked_add(1).expect("service incarnation exhausted");
        ServiceIncarnation(id)
    }

    fn alloc_interest_period(&mut self) -> RemoteInterestPeriod {
        let id = self.next_interest_period;
        self.next_interest_period = id.checked_add(1).expect("interest period exhausted");
        RemoteInterestPeriod(id)
    }

    fn alloc_subscription_period(&mut self) -> SubscriptionPeriod {
        let id = self.next_subscription_period;
        self.next_subscription_period = id.checked_add(1).expect("subscription period exhausted");
        SubscriptionPeriod(id)
    }

    fn alloc_group_demand_period(&mut self) -> EventgroupDemandPeriod {
        let id = self.next_group_demand_period;
        self.next_group_demand_period = id.checked_add(1).expect("group demand period exhausted");
        EventgroupDemandPeriod(id)
    }

    /// Register or refresh a session's metadata and normalized Event-to-Eventgroup
    /// contract mappings on this shard.
    pub fn ensure_session(
        &mut self,
        session: SessionId,
        role: SessionRole,
        provided_contracts: BTreeMap<DomainServiceKey, DeclaredServiceContract>,
        event_groups: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
    ) {
        self.sessions
            .entry(session)
            .and_modify(|entry| {
                entry.alive = true;
            })
            .or_insert(SessionEntry {
                alive: true,
                role,
                provided_contracts,
                event_groups,
            });
    }

    /// Update the authoritative effective-configuration Event-to-Eventgroup
    /// contract map for services routed to this shard (covering both platform
    /// configuration and dynamically attached application configurations) and
    /// reconcile all live `Subscribe` handles against the new mapping.
    ///
    /// Removals/shrinks are applied immediately (ending stale demand periods
    /// and resetting stale network-active status without allocating); additions
    /// are returned in canonical ascending [`HandleId`] order as
    /// [`SubscriptionGroupUpdate`] entries so the caller can enforce resource
    /// budgets before calling [`Self::apply_subscription_group_additions`].
    pub fn set_effective_event_groups(
        &mut self,
        event_groups: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
        actions: &mut Vec<ServiceAction>,
    ) -> Vec<SubscriptionGroupUpdate> {
        self.effective_event_groups = event_groups;
        let subscribe_handles: Vec<HandleId> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                matches!(reg.kind, RegistrationKind::Subscribe { .. }).then_some(handle)
            })
            .collect();
        let mut changed = false;
        let mut pending_additions = Vec::new();
        for handle in subscribe_handles {
            let Some((owner, service, events, old_groups)) = self
                .registrations
                .get(&handle)
                .and_then(|reg| match &reg.kind {
                    RegistrationKind::Subscribe {
                        service,
                        events,
                        groups,
                        ..
                    } => Some((reg.owner, service.clone(), events.clone(), groups.clone())),
                    _ => None,
                })
            else {
                continue;
            };
            let target_groups = self.resolve_subscription_groups(owner, &service, &events);
            let removed: BTreeSet<u16> = old_groups.difference(&target_groups).copied().collect();
            let added: BTreeSet<u16> = target_groups.difference(&old_groups).copied().collect();
            if !removed.is_empty() {
                if let Some(Registration {
                    kind: RegistrationKind::Subscribe { groups, .. },
                    ..
                }) = self.registrations.get_mut(&handle)
                {
                    for &group in &removed {
                        groups.remove(&group);
                    }
                }
                let is_local_owner = self
                    .sessions
                    .get(&owner)
                    .is_some_and(|s| matches!(s.role, SessionRole::Local));
                if is_local_owner {
                    self.decrement_group_demands(&service, &removed);
                }
                let remaining_groups = match self.registrations.get(&handle) {
                    Some(Registration {
                        kind: RegistrationKind::Subscribe { groups, .. },
                        ..
                    }) => groups.clone(),
                    _ => BTreeSet::new(),
                };
                if self.network_active.contains_key(&handle) {
                    let keep_events: BTreeSet<u16> = self
                        .network_active
                        .get(&handle)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|ev| {
                            let ev_groups = self.resolve_subscription_groups(
                                owner,
                                &service,
                                &BTreeSet::from([*ev]),
                            );
                            ev_groups.iter().any(|g| remaining_groups.contains(g))
                        })
                        .collect();
                    if keep_events.is_empty() {
                        self.network_active.remove(&handle);
                    } else {
                        self.network_active.insert(handle, keep_events);
                    }
                }
                if !self.local_available(&service)
                    && self
                        .network_active
                        .get(&handle)
                        .is_none_or(BTreeSet::is_empty)
                    && self.subscription_states.get(&handle) == Some(&SubscriptionStatus::Active)
                {
                    self.subscription_states
                        .insert(handle, SubscriptionStatus::WaitingService);
                    actions.push(ServiceAction::SubscriptionStateChanged {
                        handle,
                        owner,
                        state: SubscriptionStatus::WaitingService,
                    });
                }
                changed = true;
            }
            if !added.is_empty() {
                let missing: BTreeSet<u16> = events
                    .iter()
                    .copied()
                    .filter(|&ev| self.event_has_group_in(owner, &service, ev, &added))
                    .collect();
                if missing.is_empty() {
                    self.unadmitted_events.remove(&handle);
                } else {
                    self.unadmitted_events.insert(handle, missing);
                }
                pending_additions.push(SubscriptionGroupUpdate {
                    handle,
                    service,
                    added_groups: added,
                });
            } else if self.unadmitted_events.remove(&handle).is_some()
                && !self.local_available(&service)
                && self.subscription_states.get(&handle) == Some(&SubscriptionStatus::Rejected)
            {
                self.subscription_states
                    .insert(handle, SubscriptionStatus::WaitingService);
                actions.push(ServiceAction::SubscriptionStateChanged {
                    handle,
                    owner,
                    state: SubscriptionStatus::WaitingService,
                });
                changed = true;
            }
        }
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
        pending_additions
    }

    /// Commit a budgeted Eventgroup expansion for one live `Subscribe` handle
    /// planned by [`Self::set_effective_event_groups`].
    ///
    /// Preserves existing [`EventgroupDemandPeriod`]s for any already-demanded
    /// groups and allocates fresh periods for groups transitioning `0 -> 1` on a
    /// non-locally-offered service. If the handle was previously `Rejected` due
    /// to an earlier failed config expansion and all of its events are now
    /// admitted, transitions it back to `WaitingService` so the event bridge can
    /// activate it. Returns `true` if at least one group was added.
    pub fn apply_subscription_group_additions(
        &mut self,
        handle: HandleId,
        added_groups: BTreeSet<u16>,
        actions: &mut Vec<ServiceAction>,
    ) -> bool {
        let Some((owner, service, events, new_only, admitted_groups)) =
            self.registrations.get_mut(&handle).and_then(|reg| {
                let RegistrationKind::Subscribe {
                    service,
                    events,
                    groups,
                    ..
                } = &mut reg.kind
                else {
                    return None;
                };
                let new_only: BTreeSet<u16> = added_groups.difference(groups).copied().collect();
                if new_only.is_empty() {
                    return None;
                }
                groups.extend(new_only.iter().copied());
                Some((
                    reg.owner,
                    service.clone(),
                    events.clone(),
                    new_only,
                    groups.clone(),
                ))
            })
        else {
            return false;
        };
        let is_local_owner = self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        if is_local_owner {
            self.increment_group_demands(&service, &new_only);
        }
        let remaining_missing: BTreeSet<u16> = events
            .iter()
            .copied()
            .filter(|&ev| self.event_missing_any_group(owner, &service, ev, &admitted_groups))
            .collect();
        if remaining_missing.is_empty() {
            self.unadmitted_events.remove(&handle);
        } else {
            self.unadmitted_events.insert(handle, remaining_missing);
        }
        if !self.local_available(&service)
            && self.subscription_states.get(&handle) == Some(&SubscriptionStatus::Rejected)
            && !self.unadmitted_events.contains_key(&handle)
        {
            self.subscription_states
                .insert(handle, SubscriptionStatus::WaitingService);
            actions.push(ServiceAction::SubscriptionStateChanged {
                handle,
                owner,
                state: SubscriptionStatus::WaitingService,
            });
        }
        actions.push(ServiceAction::ControlChanged);
        true
    }

    /// Record that a planned Eventgroup expansion for `handle` was rejected by
    /// the shard registry memory budget.
    ///
    /// Clears any stale `network_active` events whose required groups are not
    /// admitted and transitions the handle to [`SubscriptionStatus::Rejected`]
    /// so un-admitted consumers receive accurate status and can never enter
    /// `Active` or consume shared network notifications.
    pub fn reject_subscription_group_expansion(
        &mut self,
        handle: HandleId,
        actions: &mut Vec<ServiceAction>,
    ) {
        let Some((owner, service)) =
            self.registrations
                .get(&handle)
                .and_then(|reg| match &reg.kind {
                    RegistrationKind::Subscribe { service, .. } => {
                        Some((reg.owner, service.clone()))
                    }
                    _ => None,
                })
        else {
            return;
        };
        if let Some(blocked) = self.unadmitted_events.get(&handle).cloned()
            && let Some(active) = self.network_active.get_mut(&handle)
        {
            active.retain(|ev| !blocked.contains(ev));
            if active.is_empty() {
                self.network_active.remove(&handle);
            }
        }
        if !self.local_available(&service)
            && self
                .subscription_states
                .insert(handle, SubscriptionStatus::Rejected)
                != Some(SubscriptionStatus::Rejected)
        {
            actions.push(ServiceAction::SubscriptionStateChanged {
                handle,
                owner,
                state: SubscriptionStatus::Rejected,
            });
        }
    }

    fn event_has_group_in(
        &self,
        owner: SessionId,
        service: &DomainServiceKey,
        event_id: u16,
        candidates: &BTreeSet<u16>,
    ) -> bool {
        let map = self.effective_event_groups.get(service).or_else(|| {
            self.sessions
                .get(&owner)
                .and_then(|s| s.event_groups.get(service))
        });
        map.and_then(|m| m.get(&event_id))
            .is_some_and(|req| req.iter().any(|g| candidates.contains(g)))
    }

    fn event_missing_any_group(
        &self,
        owner: SessionId,
        service: &DomainServiceKey,
        event_id: u16,
        admitted_groups: &BTreeSet<u16>,
    ) -> bool {
        let map = self.effective_event_groups.get(service).or_else(|| {
            self.sessions
                .get(&owner)
                .and_then(|s| s.event_groups.get(service))
        });
        map.and_then(|m| m.get(&event_id))
            .is_some_and(|req| req.iter().any(|g| !admitted_groups.contains(g)))
    }

    /// O(1) check whether `event_id` on `handle` has all of its contract-required
    /// Eventgroups admitted and budgeted.
    #[inline]
    fn event_network_admitted(&self, handle: HandleId, event_id: u16) -> bool {
        self.unadmitted_events
            .get(&handle)
            .is_none_or(|blocked| !blocked.contains(&event_id))
    }

    fn increment_group_demands(&mut self, service: &DomainServiceKey, groups: &BTreeSet<u16>) {
        if groups.is_empty() {
            return;
        }
        let local_avail = self.local_available(service);
        for &group in groups {
            let exists = self
                .group_demands
                .get(service)
                .is_some_and(|m| m.contains_key(&group));
            if exists {
                if let Some(entry) = self
                    .group_demands
                    .get_mut(service)
                    .and_then(|m| m.get_mut(&group))
                {
                    entry.count += 1;
                }
            } else {
                let period_raw = if local_avail {
                    0
                } else {
                    self.alloc_group_demand_period().raw()
                };
                self.group_demands
                    .entry(service.clone())
                    .or_default()
                    .insert(
                        group,
                        GroupDemandEntry {
                            count: 1,
                            period_raw,
                        },
                    );
            }
        }
    }

    fn decrement_group_demands(&mut self, service: &DomainServiceKey, groups: &BTreeSet<u16>) {
        if groups.is_empty() {
            return;
        }
        let remove_service = if let Some(by_group) = self.group_demands.get_mut(service) {
            for &group in groups {
                if let Some(entry) = by_group.get_mut(&group) {
                    entry.count = entry.count.saturating_sub(1);
                    if entry.count == 0 {
                        by_group.remove(&group);
                    }
                }
            }
            by_group.is_empty()
        } else {
            false
        };
        if remove_service {
            self.group_demands.remove(service);
        }
    }

    /// Derive the normalized Eventgroup set for `(owner, service, events)` from
    /// the shard's authoritative effective configuration mapping or, when no
    /// effective mapping covers `service`, the owner session's declared contract.
    /// Never recursively expands sibling events in those groups and never depends
    /// on accidental unrelated sessions.
    pub fn resolve_subscription_groups(
        &self,
        owner: SessionId,
        service: &DomainServiceKey,
        events: &BTreeSet<u16>,
    ) -> BTreeSet<u16> {
        let map = self.effective_event_groups.get(service).or_else(|| {
            self.sessions
                .get(&owner)
                .and_then(|s| s.event_groups.get(service))
        });
        let Some(map) = map else {
            return BTreeSet::new();
        };
        events
            .iter()
            .filter_map(|ev| map.get(ev))
            .flat_map(|groups| groups.iter().copied())
            .collect()
    }

    /// Mark a session dead without removing its handles yet (e.g., before disconnect cleanup).
    pub fn mark_session_dead(&mut self, session: SessionId) {
        if let Some(entry) = self.sessions.get_mut(&session) {
            entry.alive = false;
        }
    }

    #[inline]
    pub fn session_role(&self, session: SessionId) -> Option<&SessionRole> {
        self.sessions.get(&session).map(|s| &s.role)
    }

    #[inline]
    fn is_local_session(&self, session: SessionId) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|s| s.alive && matches!(s.role, SessionRole::Local))
    }

    #[inline]
    pub fn proxy_interest_current(&self, session: SessionId) -> bool {
        let Some(entry) = self.sessions.get(&session) else {
            return true;
        };
        match &entry.role {
            SessionRole::RemoteProxy { service, period } => {
                self.service_interests.get(service) == Some(period)
            }
            _ => true,
        }
    }

    /// Returns whether `owner` currently holds an active Provide declaration for `service`.
    pub fn is_provider(&self, owner: SessionId, service: &DomainServiceKey) -> bool {
        let Some(entry) = self.sessions.get(&owner) else {
            return false;
        };
        if !entry.alive || !self.proxy_interest_current(owner) {
            return false;
        }
        if let SessionRole::RemoteProxy { service: bound, .. } = &entry.role
            && bound != service
        {
            return false;
        }
        self.providers_by_service
            .get(service)
            .and_then(|by_owner| by_owner.get(&owner))
            .is_some_and(|handles| !handles.is_empty())
    }

    #[inline]
    pub fn domain_offline(&self, domain: &str) -> bool {
        self.offline_domains.contains(domain)
    }

    #[inline]
    pub fn domain_paused(&self, domain: &str) -> bool {
        self.paused_domains.contains(domain)
    }

    #[inline]
    pub fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.offline_domains.contains(domain) || self.paused_domains.contains(domain)
    }

    #[inline]
    pub fn offline_domains(&self) -> &BTreeSet<String> {
        &self.offline_domains
    }

    #[inline]
    pub fn paused_domains(&self) -> &BTreeSet<String> {
        &self.paused_domains
    }

    #[inline]
    pub fn service_incarnation(&self, service: &DomainServiceKey) -> Option<ServiceIncarnation> {
        self.live_services
            .contains(service)
            .then(|| self.service_incarnations.get(service).copied())
            .flatten()
    }

    #[inline]
    pub fn local_offer_period(&self, service: &DomainServiceKey) -> Option<LocalOfferPeriod> {
        self.local_offers.get(service).copied()
    }

    #[inline]
    pub fn local_available(&self, service: &DomainServiceKey) -> bool {
        self.local_offers.contains_key(service)
    }

    #[inline]
    pub fn offered_services(&self) -> Vec<(DomainServiceKey, LocalOfferPeriod)> {
        self.local_offers
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }

    #[inline]
    pub fn local_offers(&self) -> &BTreeMap<DomainServiceKey, LocalOfferPeriod> {
        &self.local_offers
    }

    #[inline]
    pub fn provider_periods(&self) -> &BTreeMap<(SessionId, DomainServiceKey), ProvidePeriod> {
        &self.provider_periods
    }

    #[inline]
    pub fn service_interests(&self) -> &BTreeMap<DomainServiceKey, RemoteInterestPeriod> {
        &self.service_interests
    }

    #[inline]
    pub fn service_incarnations(&self) -> &BTreeMap<DomainServiceKey, ServiceIncarnation> {
        &self.service_incarnations
    }

    #[inline]
    pub fn live_services(&self) -> &BTreeSet<DomainServiceKey> {
        &self.live_services
    }

    #[inline]
    pub fn suspended_services(&self) -> &BTreeSet<DomainServiceKey> {
        &self.suspended_services
    }

    #[inline]
    pub fn local_subscription_periods(&self) -> &BTreeMap<HandleId, LocalOfferPeriod> {
        &self.local_subscription_periods
    }

    #[inline]
    pub fn service_subscription_period(
        &self,
        service: &DomainServiceKey,
    ) -> Option<SubscriptionPeriod> {
        self.service_subscription_periods.get(service).copied()
    }

    /// Return the authoritative continuous demand period for `(service, group)`.
    ///
    /// Returns `None` when demand is zero or while the service is locally offered.
    #[inline]
    pub fn eventgroup_demand_period(
        &self,
        service: &DomainServiceKey,
        group: u16,
    ) -> Option<EventgroupDemandPeriod> {
        self.group_demands
            .get(service)
            .and_then(|groups| groups.get(&group))
            .and_then(|entry| entry.period())
    }

    /// Return all active continuous Eventgroup demand periods for `service` in
    /// canonical ascending group order.
    pub fn service_group_demand_periods(
        &self,
        service: &DomainServiceKey,
    ) -> BTreeMap<u16, EventgroupDemandPeriod> {
        self.group_demands
            .get(service)
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(|(&group, entry)| entry.period().map(|p| (group, p)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return `(active_services, domain_name_bytes, active_group_entries)` held
    /// in the shared per-service Eventgroup demand index for exact resource budgeting.
    #[inline]
    pub fn group_demand_footprint(&self) -> (usize, usize, usize) {
        let services = self.group_demands.len();
        let domain_bytes: usize = self.group_demands.keys().map(|s| s.domain.len()).sum();
        let group_entries: usize = self.group_demands.values().map(BTreeMap::len).sum();
        (services, domain_bytes, group_entries)
    }

    /// Compute `(added_services, added_domain_bytes, added_group_entries)` that
    /// adding `groups` for a local subscriber on `service` would introduce in the
    /// shared Eventgroup demand index (zero-allocation pre-admission check).
    #[inline]
    pub fn group_demand_footprint_delta_for_add(
        &self,
        service: &DomainServiceKey,
        groups: &BTreeSet<u16>,
    ) -> (usize, usize, usize) {
        if groups.is_empty() {
            return (0, 0, 0);
        }
        match self.group_demands.get(service) {
            Some(existing) => {
                let added_groups = groups.iter().filter(|g| !existing.contains_key(*g)).count();
                (0, 0, added_groups)
            }
            None => (1, service.domain.len(), groups.len()),
        }
    }

    /// Return the current local subscription demand count for `(service, group)`.
    #[cfg(test)]
    #[inline]
    fn eventgroup_demand_count(&self, service: &DomainServiceKey, group: u16) -> usize {
        self.group_demands
            .get(service)
            .and_then(|groups| groups.get(&group))
            .map_or(0, |entry| entry.count)
    }

    #[inline]
    pub fn registration(&self, handle: HandleId) -> Option<&Registration> {
        self.registrations.get(&handle)
    }

    #[inline]
    pub fn registrations(&self) -> &BTreeMap<HandleId, Registration> {
        &self.registrations
    }

    #[inline]
    pub fn access_token(&self, handle: HandleId) -> Option<&AccessTokenState> {
        self.access_tokens.get(&handle)
    }

    #[inline]
    pub fn access_tokens(&self) -> &BTreeMap<HandleId, AccessTokenState> {
        &self.access_tokens
    }

    #[inline]
    pub fn access_children(&self) -> &BTreeMap<HandleId, HandleId> {
        &self.access_children
    }

    #[inline]
    pub fn subscription_status(&self, handle: HandleId) -> Option<SubscriptionStatus> {
        self.subscription_states.get(&handle).copied()
    }

    #[inline]
    pub fn network_active_events(&self, handle: HandleId) -> Option<&BTreeSet<u16>> {
        self.network_active.get(&handle)
    }

    #[inline]
    pub fn found(&self) -> &BTreeMap<DomainServiceKey, u32> {
        &self.found
    }

    #[inline]
    pub fn discovery_flag(&self, service: &DomainServiceKey) -> Option<bool> {
        self.discovery.get(service).copied()
    }

    #[inline]
    pub fn discovery_map(&self) -> &BTreeMap<DomainServiceKey, bool> {
        &self.discovery
    }

    #[inline]
    pub fn transport_ready_flag(&self, service: &DomainServiceKey) -> Option<bool> {
        self.transport_ready.get(service).copied()
    }

    #[inline]
    pub fn transport_ready_map(&self) -> &BTreeMap<DomainServiceKey, bool> {
        &self.transport_ready
    }

    #[inline]
    pub fn provider_count(&self, service: &DomainServiceKey) -> usize {
        self.provider_counts.get(service).copied().unwrap_or(0)
    }

    #[inline]
    pub fn use_count(&self, service: &DomainServiceKey) -> usize {
        self.use_counts.get(service).copied().unwrap_or(0)
    }

    #[inline]
    pub fn local_interest_count(&self, service: &DomainServiceKey) -> usize {
        self.local_interest_counts
            .get(service)
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn has_uncovered_remote_interests(&self) -> bool {
        self.service_interests
            .keys()
            .any(|s| self.local_interest_count(s) == 0)
    }

    #[inline]
    pub fn registered_method_owner(
        &self,
        service: &DomainServiceKey,
        method: u16,
    ) -> Option<(HandleId, SessionId)> {
        let handle = *self.method_owners.get(&(service.clone(), method))?;
        let reg = self.registrations.get(&handle)?;
        Some((handle, reg.owner))
    }

    #[inline]
    pub fn owns_event(&self, service: &DomainServiceKey, event: u16) -> bool {
        self.event_owners.contains_key(&(service.clone(), event))
    }

    /// Returns whether any alive local session other than `provider` owns a
    /// Provide, Method, Event, or Field registration on `service`.
    pub fn has_other_local_service_owner(
        &self,
        provider: SessionId,
        service: &DomainServiceKey,
    ) -> bool {
        self.registrations.values().any(|reg| {
            reg.owner != provider
                && self.is_local_session(reg.owner)
                && matches!(
                    &reg.kind,
                    RegistrationKind::Provide(s)
                        | RegistrationKind::Method { service: s, .. }
                        | RegistrationKind::Event { service: s, .. }
                        | RegistrationKind::Field { service: s, .. }
                    if s == service
                )
        })
    }

    /// Returns all active local Provide handles for `service` in ascending `HandleId` order.
    pub fn local_provide_handles(&self, service: &DomainServiceKey) -> Vec<(SessionId, HandleId)> {
        let mut out = Vec::new();
        if let Some(by_owner) = self.providers_by_service.get(service) {
            for (&owner, handles) in by_owner {
                if self.is_local_session(owner) && self.is_provider(owner, service) {
                    for &handle in handles {
                        out.push((owner, handle));
                    }
                }
            }
        }
        out.sort_by_key(|(_, h)| *h);
        out
    }

    fn declared_ordinary_events(&self, owner: SessionId, service: &DomainServiceKey) -> bool {
        self.sessions
            .get(&owner)
            .and_then(|s| s.provided_contracts.get(service))
            .is_some_and(|c| c.has_ordinary_events)
    }

    /// Whether `owner` has at least one capability supporting `service`.
    fn capable(&self, owner: SessionId, service: &DomainServiceKey) -> bool {
        let remote_events = self.sessions.get(&owner).is_some_and(|s| {
            matches!(s.role, SessionRole::RemoteProxy { .. })
                && s.provided_contracts
                    .get(service)
                    .is_some_and(|c| c.has_any_events)
        });
        if remote_events || self.declared_ordinary_events(owner, service) {
            return true;
        }
        self.session_handles.get(&owner).is_some_and(|handles| {
            handles.iter().any(|h| {
                self.registrations.get(h).is_some_and(|r| match &r.kind {
                    RegistrationKind::Method { service: k, .. }
                    | RegistrationKind::Event { service: k, .. } => k == service,
                    RegistrationKind::Field {
                        service: k,
                        spec,
                        initialized,
                        ..
                    } => k == service && (!spec.requires_initial_value() || *initialized),
                    _ => false,
                })
            })
        })
    }

    /// Whether all declared methods, fields, and required initial values across
    /// all alive local providers of `service` are currently registered.
    fn local_capabilities_complete(&self, service: &DomainServiceKey) -> bool {
        let mut owner_ids = BTreeSet::new();
        if let Some(by_owner) = self.providers_by_service.get(service) {
            for (&owner, handles) in by_owner {
                if !handles.is_empty() && self.is_local_session(owner) {
                    owner_ids.insert(owner);
                }
            }
        }
        let mut required_methods = BTreeSet::new();
        let mut required_fields = BTreeSet::new();
        let mut has_declaration = false;
        for &owner in &owner_ids {
            if let Some(contract) = self
                .sessions
                .get(&owner)
                .and_then(|s| s.provided_contracts.get(service))
            {
                has_declaration = true;
                required_methods.extend(contract.required_methods.iter().copied());
                required_fields.extend(contract.required_fields.iter().copied());
            }
        }
        if !has_declaration {
            return true;
        }
        let mut registered_methods = BTreeSet::new();
        let mut registered_fields = BTreeSet::new();
        for &owner in &owner_ids {
            if let Some(handles) = self.session_handles.get(&owner) {
                for h in handles {
                    if let Some(reg) = self.registrations.get(h) {
                        match &reg.kind {
                            RegistrationKind::Method {
                                service: k, method, ..
                            } if k == service => {
                                registered_methods.insert(*method);
                            }
                            RegistrationKind::Field {
                                service: k,
                                spec,
                                initialized,
                                ..
                            } if k == service => {
                                if *initialized && let Some(getter) = spec.getter {
                                    registered_methods.insert(getter);
                                }
                                if let Some(setter) = spec.setter {
                                    registered_methods.insert(setter);
                                }
                                if !spec.requires_initial_value() || *initialized {
                                    registered_fields.insert(*spec);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        required_methods.is_subset(&registered_methods)
            && required_fields.is_subset(&registered_fields)
    }

    /// Compute whether `service` currently satisfies complete local Offer rules.
    pub fn compute_local_available(&self, service: &DomainServiceKey) -> bool {
        self.local_capabilities_complete(service)
            && self
                .providers_by_service
                .get(service)
                .is_some_and(|by_owner| {
                    by_owner.iter().any(|(&owner, handles)| {
                        !handles.is_empty()
                            && self.is_local_session(owner)
                            && self.capable(owner, service)
                    })
                })
    }

    /// Whether `service` is currently available via a live, capable remote proxy.
    pub fn remote_available(&self, service: &DomainServiceKey) -> bool {
        self.discovery.get(service) != Some(&false)
            && self
                .providers_by_service
                .get(service)
                .is_some_and(|by_owner| {
                    by_owner.iter().any(|(&owner, handles)| {
                        !handles.is_empty()
                            && self
                                .sessions
                                .get(&owner)
                                .is_some_and(|s| matches!(s.role, SessionRole::RemoteProxy { .. }))
                            && self.is_provider(owner, service)
                            && self.capable(owner, service)
                    })
                })
    }

    #[inline]
    pub fn available(&self, service: &DomainServiceKey) -> bool {
        self.local_available(service) || self.remote_available(service)
    }

    #[inline]
    pub fn ready(&self, service: &DomainServiceKey, connection_healthy: bool) -> bool {
        !self.domain_effectively_offline(&service.domain)
            && (self.local_available(service)
                || (connection_healthy
                    && self.discovery.get(service) != Some(&false)
                    && self.transport_ready.get(service).copied().unwrap_or(false)))
    }

    /// Resolve the service minor version from authoritative local/discovery facts.
    pub fn resolve_minor(&self, service: &DomainServiceKey) -> MinorResolution {
        if self.local_available(service) {
            if let Some(by_owner) = self.providers_by_service.get(service) {
                for (&owner, handles) in by_owner {
                    if !handles.is_empty()
                        && self.is_local_session(owner)
                        && self.capable(owner, service)
                        && let Some(contract) = self
                            .sessions
                            .get(&owner)
                            .and_then(|s| s.provided_contracts.get(service))
                    {
                        return MinorResolution::Resolved(contract.minor);
                    }
                }
            }
            return MinorResolution::Resolved(0);
        }
        if let Some(&minor) = self.found.get(service) {
            return MinorResolution::Resolved(minor);
        }
        MinorResolution::CheckStaticContracts
    }

    /// Validate a service access token for `caller` and return its target service.
    pub fn validate_access_token(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<DomainServiceKey, ServiceError> {
        let reg = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::AlreadyReleased)?;
        if reg.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        let token = self
            .access_tokens
            .get(&handle)
            .ok_or(ServiceError::InvalidHandle)?;
        let RegistrationKind::Use(service) = &reg.kind else {
            return Err(ServiceError::InvalidHandle);
        };
        if token.invalidated || Some(token.incarnation) != self.service_incarnation(service) {
            return Err(ServiceError::StaleServiceIncarnation);
        }
        if self.domain_effectively_offline(&service.domain) || !self.available(service) {
            return Err(ServiceError::ServiceUnavailable);
        }
        Ok(service.clone())
    }

    #[inline]
    pub fn scoped_subscription_available(&self, handle: HandleId) -> bool {
        self.access_children.get(&handle).is_none_or(|&parent| {
            self.registrations
                .get(&handle)
                .is_some_and(|reg| self.validate_access_token(reg.owner, parent).is_ok())
        })
    }

    /// Recompute complete local Offers and emit `LifetimeStarted` / `LifetimeEnded`.
    fn refresh_local_offers(&mut self, actions: &mut Vec<ServiceAction>) {
        let current: BTreeSet<DomainServiceKey> = self
            .providers_by_service
            .keys()
            .filter(|service| self.compute_local_available(service))
            .cloned()
            .collect();
        let lost: Vec<DomainServiceKey> = self
            .local_offers
            .keys()
            .filter(|service| !current.contains(*service))
            .cloned()
            .collect();
        for service in lost {
            if let Some(period) = self.local_offers.remove(&service) {
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::LocalOffer(
                    period,
                )));
            }
            // If subscriptions exist while transitioning from local back to remote,
            // assign a fresh SubscriptionPeriod so no prior state can be inherited.
            self.refresh_subscription_period_for_service(&service);
        }
        for service in current {
            if !self.local_offers.contains_key(&service) {
                let period = self.alloc_local_offer_period();
                self.local_offers.insert(service.clone(), period);
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::LocalOffer(
                    period,
                )));
                // Remote subscription lifecycle ends while locally offered.
                self.clear_subscription_periods_for_service(&service);
            }
        }
    }

    fn clear_subscription_periods_for_service(&mut self, service: &DomainServiceKey) {
        self.service_subscription_periods.remove(service);
        if let Some(groups) = self.group_demands.get_mut(service) {
            for entry in groups.values_mut() {
                entry.period_raw = 0;
            }
        }
    }

    fn refresh_subscription_period_for_service(&mut self, service: &DomainServiceKey) {
        if self.local_available(service) {
            self.clear_subscription_periods_for_service(service);
            return;
        }
        if self
            .local_subscription_counts
            .get(service)
            .copied()
            .unwrap_or(0)
            > 0
        {
            if !self.service_subscription_periods.contains_key(service) {
                let period = self.alloc_subscription_period();
                self.service_subscription_periods
                    .insert(service.clone(), period);
            }
            // Assign fresh demand periods inline inside existing `GroupDemandEntry`
            // slots (zero heap allocation during local-to-remote transition).
            let groups: Vec<u16> = self
                .group_demands
                .get(service)
                .map(|by_group| {
                    by_group
                        .iter()
                        .filter_map(|(&group, entry)| {
                            (entry.count > 0 && entry.period_raw == 0).then_some(group)
                        })
                        .collect()
                })
                .unwrap_or_default();
            for group in groups {
                let period = self.alloc_group_demand_period();
                if let Some(entry) = self
                    .group_demands
                    .get_mut(service)
                    .and_then(|by_group| by_group.get_mut(&group))
                {
                    entry.period_raw = period.raw();
                }
            }
        } else {
            self.clear_subscription_periods_for_service(service);
        }
    }

    /// Reconcile local Offers, per-provider Provide periods, service incarnations,
    /// stale token revocations (in canonical ascending HandleId order), and remote
    /// service interest periods.
    pub fn reconcile_lifecycle(
        &mut self,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) {
        self.refresh_local_offers(actions);

        // End per-provider Provide periods whose owner no longer holds any Provide handle.
        let ended_providers: Vec<((SessionId, DomainServiceKey), ProvidePeriod)> = self
            .provider_periods
            .iter()
            .filter(|((owner, service), _)| {
                !self
                    .providers_by_service
                    .get(service)
                    .and_then(|by_owner| by_owner.get(owner))
                    .is_some_and(|handles| !handles.is_empty())
            })
            .map(|(k, &v)| (k.clone(), v))
            .collect();
        for (key, period) in ended_providers {
            self.provider_periods.remove(&key);
            actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Provide(period)));
        }

        // Retain suspended services only while at least one Use registration remains.
        self.suspended_services
            .retain(|service| self.use_counts.contains_key(service));

        // Update live_services and service_incarnations in canonical order.
        let current_provided: BTreeSet<DomainServiceKey> = self
            .providers_by_service
            .iter()
            .filter(|(_, by_owner)| !by_owner.is_empty())
            .map(|(s, _)| s.clone())
            .collect();
        for service in &current_provided {
            if !self.live_services.contains(service) {
                let inc = self.alloc_incarnation();
                self.service_incarnations.insert(service.clone(), inc);
            }
            if !self.domain_effectively_offline(&service.domain) {
                self.suspended_services.remove(service);
            }
        }
        self.live_services.retain(|service| {
            current_provided.contains(service) || self.suspended_services.contains(service)
        });
        self.live_services.extend(current_provided);

        // Invalidate stale service access tokens in deterministic ascending HandleId order.
        let stale_tokens: Vec<HandleId> = self
            .access_tokens
            .iter()
            .filter_map(|(&handle, token)| {
                (!token.invalidated
                    && Some(token.incarnation) != self.service_incarnation(&token.service))
                .then_some(handle)
            })
            .collect();
        for handle in stale_tokens {
            if let Some(token) = self.access_tokens.get_mut(&handle) {
                token.invalidated = true;
            }
            self.end_access_token(
                handle,
                TokenEndReason::IncarnationChanged,
                removed_handles_out,
                actions,
            );
        }

        // Prune retired service incarnations when zero live providers and zero uses remain.
        self.service_incarnations.retain(|service, _| {
            self.live_services.contains(service) || self.use_counts.contains_key(service)
        });

        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
    }

    /// Deterministically terminate one service access token and all of its child
    /// subscriptions in ascending `HandleId` order.
    fn end_access_token(
        &mut self,
        token_handle: HandleId,
        reason: TokenEndReason,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let children: Vec<HandleId> = self
            .access_children
            .iter()
            .filter_map(|(&child, &parent)| (parent == token_handle).then_some(child))
            .collect();
        for child in children {
            self.access_children.remove(&child);
            self.network_active.remove(&child);
            self.subscription_states.remove(&child);
            self.local_subscription_periods.remove(&child);
            if let Some(reg) = self.remove_registration_inner(child, actions) {
                let owner = reg.owner;
                actions.push(ServiceAction::SubscriptionClosed {
                    handle: child,
                    owner,
                    cause: "token_ended",
                });
                removed_handles_out.push((child, owner, reg.kind, "token_ended"));
            }
        }
        if let Some(owner) = self
            .registrations
            .get(&token_handle)
            .map(|r| r.owner)
            .or_else(|| self.access_tokens.get(&token_handle).map(|t| t.owner))
        {
            actions.push(ServiceAction::TokenEnded {
                token: token_handle,
                owner,
                reason,
            });
        }
    }

    /// Compute the active remote service interest set and refresh `service_interests`.
    pub fn refresh_service_interests(
        &mut self,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let mut current: BTreeSet<DomainServiceKey> = self
            .local_interest_counts
            .iter()
            .filter_map(|(s, &count)| (count > 0).then_some(s.clone()))
            .collect();
        current.extend(active_remote_call_services.iter().cloned());

        let mut changed = false;
        let ended: Vec<(DomainServiceKey, RemoteInterestPeriod)> = self
            .service_interests
            .iter()
            .filter(|(service, _)| !current.contains(*service))
            .map(|(s, &p)| (s.clone(), p))
            .collect();
        for (service, period) in ended {
            self.service_interests.remove(&service);
            self.transport_ready.remove(&service);
            actions.push(ServiceAction::RemoteInterestEnded { service, period });
            changed = true;
        }
        for service in current {
            if !self.service_interests.contains_key(&service) {
                let period = self.alloc_interest_period();
                self.service_interests.insert(service, period);
                changed = true;
            }
        }
        self.prune_network_service_state(live_contract_services);
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
    }

    /// Prune discovery and transport-readiness state for services with no live
    /// registrations, no discovered cache entry, and no live session contract.
    fn prune_network_service_state(&mut self, live_contract_services: &BTreeSet<DomainServiceKey>) {
        if self.discovery.is_empty() && self.transport_ready.is_empty() {
            return;
        }
        let mut retained: BTreeSet<DomainServiceKey> = self
            .registrations
            .values()
            .filter_map(|reg| reg.kind.service().cloned())
            .collect();
        retained.extend(self.found.keys().cloned());
        retained.extend(live_contract_services.iter().cloned());
        self.discovery.retain(|s, _| retained.contains(s));
        self.transport_ready.retain(|s, _| retained.contains(s));
    }

    /// Return the active remote interest period for `service` if covered by local
    /// interest or an active remote call.
    pub fn used_service_period(
        &self,
        service: &DomainServiceKey,
        has_active_remote_call: bool,
    ) -> Option<RemoteInterestPeriod> {
        let period = *self.service_interests.get(service)?;
        if self.local_interest_count(service) > 0 || has_active_remote_call {
            Some(period)
        } else {
            None
        }
    }

    /// Return all active remote service interests in canonical order.
    pub fn used_services(
        &self,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
    ) -> Vec<(DomainServiceKey, RemoteInterestPeriod)> {
        if !self.has_uncovered_remote_interests() {
            return self
                .service_interests
                .iter()
                .map(|(s, &p)| (s.clone(), p))
                .collect();
        }
        self.service_interests
            .iter()
            .filter(|(s, _)| {
                self.local_interest_count(s) > 0 || active_remote_call_services.contains(*s)
            })
            .map(|(s, &p)| (s.clone(), p))
            .collect()
    }

    /// Single authoritative protocol validation for Field registration ownership
    /// and identifier conflicts.
    ///
    /// Runtime invokes this pre-check before retaining initial payload bytes or
    /// charging handle quota so conflict/config errors take precedence without
    /// duplicating protocol rules. [`Self::register`] invokes the exact same
    /// method before mutating state.
    pub fn validate_field_registration(
        &self,
        service: &DomainServiceKey,
        field_id: u16,
        spec: FieldSpec,
    ) -> Result<(), ServiceError> {
        if self.field_owners.contains_key(&(service.clone(), field_id)) {
            return Err(ServiceError::FieldConflict);
        }
        if spec.is_empty() {
            return Err(ServiceError::FieldNeedsCapability);
        }
        if (spec.getter.is_some() && spec.getter == spec.setter)
            || spec
                .getter
                .into_iter()
                .chain(spec.setter)
                .any(|m| self.method_owners.contains_key(&(service.clone(), m)))
            || spec
                .notifier
                .is_some_and(|n| self.event_owners.contains_key(&(service.clone(), n)))
        {
            return Err(ServiceError::FieldIdentifiersConflict);
        }
        Ok(())
    }

    /// Insert a new registration handle into the registry and update derived indices.
    pub fn register(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        kind: RegistrationKind,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        // Enforce structural protocol invariants before mutating state.
        match &kind {
            RegistrationKind::Method { service, method } => {
                if self.method_owners.contains_key(&(service.clone(), *method)) {
                    return Err(ServiceError::MethodConflict);
                }
            }
            RegistrationKind::Event { service, event } => {
                if self.event_owners.contains_key(&(service.clone(), *event)) {
                    return Err(ServiceError::EventConflict);
                }
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                self.validate_field_registration(service, *field_id, *spec)?;
            }
            RegistrationKind::Subscribe { events, .. }
                if events.is_empty() || events.len() > MAX_EVENTS_PER_SUBSCRIPTION =>
            {
                return Err(ServiceError::InvalidEventSelection);
            }
            _ => {}
        }

        let is_local_owner = self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        let mut affects_offer = false;
        let mut affects_interest = false;

        match &kind {
            RegistrationKind::Provide(service) => {
                affects_offer = true;
                *self.provider_counts.entry(service.clone()).or_insert(0) += 1;
                self.providers_by_service
                    .entry(service.clone())
                    .or_default()
                    .entry(owner)
                    .or_default()
                    .insert(handle);
                if !self
                    .provider_periods
                    .contains_key(&(owner, service.clone()))
                {
                    let period = self.alloc_provide_period();
                    self.provider_periods
                        .insert((owner, service.clone()), period);
                    actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Provide(period)));
                }
            }
            RegistrationKind::Use(service) => {
                affects_interest = true;
                *self.use_counts.entry(service.clone()).or_insert(0) += 1;
                if is_local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                }
            }
            RegistrationKind::Method { service, method } => {
                affects_offer = true;
                self.method_owners
                    .insert((service.clone(), *method), handle);
            }
            RegistrationKind::Event { service, event } => {
                affects_offer = true;
                self.event_owners.insert((service.clone(), *event), handle);
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                affects_offer = true;
                self.field_owners
                    .insert((service.clone(), *field_id), handle);
                for m in spec.getter.into_iter().chain(spec.setter) {
                    self.method_owners.insert((service.clone(), m), handle);
                }
                if let Some(n) = spec.notifier {
                    self.event_owners.insert((service.clone(), n), handle);
                }
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Subscribe {
                service,
                events,
                groups,
                parent_token,
            } => {
                affects_interest = true;
                if let Some(parent) = *parent_token {
                    self.access_children.insert(handle, parent);
                }
                if is_local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                    let sub_count = self
                        .local_subscription_counts
                        .entry(service.clone())
                        .or_insert(0);
                    *sub_count += 1;
                    if *sub_count == 1 && !self.local_available(service) {
                        let period = self.alloc_subscription_period();
                        self.service_subscription_periods
                            .insert(service.clone(), period);
                    }
                    self.increment_group_demands(service, groups);
                }
                for &ev in events {
                    self.subscribers_by_event
                        .entry((service.clone(), ev))
                        .or_default()
                        .insert(handle);
                }
            }
            RegistrationKind::Find(_) => {}
        }

        self.session_handles
            .entry(owner)
            .or_default()
            .insert(handle);
        self.registrations
            .insert(handle, Registration { owner, kind });

        if affects_offer {
            self.refresh_local_offers(actions);
        }
        if affects_interest {
            self.refresh_service_interests(
                active_remote_call_services,
                live_contract_services,
                actions,
            );
        }
        Ok(())
    }

    /// Acquire a new service access token bound to `service`'s current incarnation.
    pub fn acquire_service_token(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ServiceIncarnation, ServiceError> {
        if !self.available(&service) || self.domain_effectively_offline(&service.domain) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let incarnation = self
            .service_incarnation(&service)
            .unwrap_or(ServiceIncarnation(0));
        self.register(
            handle,
            owner,
            RegistrationKind::Use(service.clone()),
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        self.access_tokens.insert(
            handle,
            AccessTokenState {
                owner,
                service,
                incarnation,
                invalidated: false,
            },
        );
        Ok(incarnation)
    }

    /// Register a `Subscribe` handle using the pre-resolved normalized `groups`
    /// set (matching admission budgeting) and emit its initial state and any
    /// local Field initial values.
    #[allow(clippy::too_many_arguments)]
    pub fn register_subscription(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        events: BTreeSet<u16>,
        groups: BTreeSet<u16>,
        parent_token: Option<HandleId>,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<SubscriptionStatus, ServiceError> {
        self.register(
            handle,
            owner,
            RegistrationKind::Subscribe {
                service: service.clone(),
                events,
                groups,
                parent_token,
            },
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        let state = if self.local_available(&service) {
            SubscriptionStatus::Active
        } else {
            SubscriptionStatus::WaitingService
        };
        self.subscription_states.insert(handle, state);
        actions.push(ServiceAction::SubscriptionStateChanged {
            handle,
            owner,
            state,
        });
        self.deliver_local_initial(handle, actions);
        Ok(state)
    }

    /// Register a `Find` query and emit `Discovered` actions for any already-found
    /// matching services in canonical `DomainServiceKey` order.
    pub fn register_find(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        query: DiscoveryQuery,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.register(
            handle,
            owner,
            RegistrationKind::Find(query.clone()),
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        for (service, &minor) in &self.found {
            if query.matches(service, minor) {
                actions.push(ServiceAction::Discovered {
                    owner,
                    service: service.clone(),
                    minor,
                    available: true,
                });
            }
        }
        Ok(())
    }

    /// Register a `Provide` declaration, reconcile incarnations/offers, and emit
    /// service state + subscription transitions.
    #[allow(clippy::too_many_arguments)]
    pub fn register_provide(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        if self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::RemoteProxy { .. }))
        {
            self.discovery.insert(service.clone(), true);
        }
        self.register(
            handle,
            owner,
            RegistrationKind::Provide(service.clone()),
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            removed_handles_out,
            actions,
        );
        self.notify_service(&service, actions);
        Ok(())
    }

    fn remove_registration_inner(
        &mut self,
        handle: HandleId,
        actions: &mut Vec<ServiceAction>,
    ) -> Option<Registration> {
        let reg = self.registrations.remove(&handle)?;
        if let Some(handles) = self.session_handles.get_mut(&reg.owner) {
            handles.remove(&handle);
            if handles.is_empty() {
                self.session_handles.remove(&reg.owner);
            }
        }
        let is_local_owner = self
            .sessions
            .get(&reg.owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        match &reg.kind {
            RegistrationKind::Provide(service) => {
                if let Some(count) = self.provider_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.provider_counts.remove(service);
                    }
                }
                if let Some(by_owner) = self.providers_by_service.get_mut(service) {
                    if let Some(handles) = by_owner.get_mut(&reg.owner) {
                        handles.remove(&handle);
                        if handles.is_empty() {
                            by_owner.remove(&reg.owner);
                        }
                    }
                    if by_owner.is_empty() {
                        self.providers_by_service.remove(service);
                    }
                }
            }
            RegistrationKind::Use(service) => {
                if let Some(count) = self.use_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.use_counts.remove(service);
                    }
                }
                if is_local_owner && let Some(count) = self.local_interest_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.local_interest_counts.remove(service);
                    }
                }
            }
            RegistrationKind::Method { service, method } => {
                self.method_owners.remove(&(service.clone(), *method));
            }
            RegistrationKind::Event { service, event } => {
                self.event_owners.remove(&(service.clone(), *event));
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                self.field_owners.remove(&(service.clone(), *field_id));
                for m in spec.getter.into_iter().chain(spec.setter) {
                    self.method_owners.remove(&(service.clone(), m));
                }
                if let Some(n) = spec.notifier {
                    self.event_owners.remove(&(service.clone(), n));
                }
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Subscribe {
                service,
                events,
                groups,
                ..
            } => {
                self.unadmitted_events.remove(&handle);
                if is_local_owner {
                    if let Some(count) = self.local_interest_counts.get_mut(service) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.local_interest_counts.remove(service);
                        }
                    }
                    if let Some(count) = self.local_subscription_counts.get_mut(service) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            self.local_subscription_counts.remove(service);
                            self.service_subscription_periods.remove(service);
                        }
                    }
                    self.decrement_group_demands(service, groups);
                }
                for &ev in events {
                    let key = (service.clone(), ev);
                    if let Some(handles) = self.subscribers_by_event.get_mut(&key) {
                        handles.remove(&handle);
                        if handles.is_empty() {
                            self.subscribers_by_event.remove(&key);
                        }
                    }
                }
            }
            RegistrationKind::Find(_) => {}
        }
        Some(reg)
    }

    /// Low-level removal used by test helpers or internal cleanup.
    pub fn remove_registration(
        &mut self,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Option<Registration> {
        let reg = self.remove_registration_inner(handle, actions)?;
        let affects_offer = matches!(
            reg.kind,
            RegistrationKind::Provide(_)
                | RegistrationKind::Method { .. }
                | RegistrationKind::Event { .. }
                | RegistrationKind::Field { .. }
        );
        let affects_interest = matches!(
            reg.kind,
            RegistrationKind::Use(_)
                | RegistrationKind::Subscribe { .. }
                | RegistrationKind::Provide(_)
                | RegistrationKind::Method { .. }
                | RegistrationKind::Event { .. }
                | RegistrationKind::Field { .. }
        );
        if affects_offer {
            self.refresh_local_offers(actions);
        }
        if affects_interest {
            self.refresh_service_interests(
                active_remote_call_services,
                live_contract_services,
                actions,
            );
        }
        Some(reg)
    }

    /// Release a handle (service access token or ordinary registration) owned by `caller`.
    pub fn release(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ReleaseOutcome, ServiceError> {
        let mut removed_handles = Vec::new();
        if self.access_tokens.contains_key(&handle) {
            let owner = self.registrations.get(&handle).map(|r| r.owner);
            if owner != Some(caller) {
                return Err(ServiceError::NotOwner);
            }
            self.end_access_token(
                handle,
                TokenEndReason::Released,
                &mut removed_handles,
                actions,
            );
            self.access_tokens.remove(&handle);
            let reg = self
                .remove_registration_inner(handle, actions)
                .ok_or(ServiceError::AlreadyReleased)?;
            let released = reg.kind.clone();
            removed_handles.push((handle, reg.owner, reg.kind, "released"));
            self.reconcile_lifecycle(
                active_remote_call_services,
                live_contract_services,
                &mut removed_handles,
                actions,
            );
            return Ok(ReleaseOutcome {
                released,
                was_token: true,
                provider_withdrawn: None,
                affected_service: None,
                removed_handles,
            });
        }

        let Some(existing) = self.registrations.get(&handle) else {
            return Err(ServiceError::AlreadyReleased);
        };
        if existing.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        self.access_children.remove(&handle);
        let reg = self
            .remove_registration_inner(handle, actions)
            .ok_or(ServiceError::AlreadyReleased)?;
        self.network_active.remove(&handle);
        self.subscription_states.remove(&handle);
        self.local_subscription_periods.remove(&handle);
        let released = reg.kind.clone();
        removed_handles.push((handle, reg.owner, reg.kind.clone(), "released"));

        let affected_service = match &released {
            RegistrationKind::Provide(s)
            | RegistrationKind::Method { service: s, .. }
            | RegistrationKind::Event { service: s, .. }
            | RegistrationKind::Field { service: s, .. } => Some(s.clone()),
            _ => None,
        };
        let provider_withdrawn = match &released {
            RegistrationKind::Provide(s) if !self.is_provider(caller, s) => Some(s.clone()),
            _ => None,
        };

        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            &mut removed_handles,
            actions,
        );
        if let Some(service) = &affected_service {
            self.notify_service(service, actions);
        }

        match &released {
            RegistrationKind::Use(service) => {
                let still_uses = self.session_handles.get(&caller).is_some_and(|handles| {
                    handles.iter().any(|h| {
                        self.registrations.get(h).is_some_and(
                            |r| matches!(&r.kind, RegistrationKind::Use(s) if s == service),
                        )
                    })
                });
                if !still_uses {
                    let children: Vec<HandleId> = self
                        .session_handles
                        .get(&caller)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|h| {
                            self.registrations.get(h).is_some_and(|r| {
                                matches!(&r.kind, RegistrationKind::Subscribe { service: s, .. } if s == service)
                            })
                        })
                        .collect();
                    for child in children {
                        if let Some(child_reg) = self.remove_registration_inner(child, actions) {
                            removed_handles.push((
                                child,
                                child_reg.owner,
                                child_reg.kind,
                                "use_released",
                            ));
                        }
                        self.network_active.remove(&child);
                        self.subscription_states.remove(&child);
                        self.local_subscription_periods.remove(&child);
                        self.access_children.remove(&child);
                        actions.push(ServiceAction::SubscriptionClosed {
                            handle: child,
                            owner: caller,
                            cause: "use_released",
                        });
                    }
                    self.refresh_service_interests(
                        active_remote_call_services,
                        live_contract_services,
                        actions,
                    );
                }
            }
            RegistrationKind::Subscribe { .. } => {
                actions.push(ServiceAction::SubscriptionClosed {
                    handle,
                    owner: caller,
                    cause: "released",
                });
            }
            _ => {}
        }

        Ok(ReleaseOutcome {
            released,
            was_token: false,
            provider_withdrawn,
            affected_service,
            removed_handles,
        })
    }

    /// Clean up all registrations, access tokens, and subscriptions owned by a
    /// disconnected session and deterministically propagate lifecycle effects.
    pub fn disconnect_session(
        &mut self,
        session: SessionId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> DisconnectOutcome {
        self.mark_session_dead(session);
        let owned: Vec<HandleId> = self
            .session_handles
            .get(&session)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        let mut removed_handles = Vec::with_capacity(owned.len());
        let mut affected_services = BTreeSet::new();
        for handle in owned {
            if let Some(reg) = self.remove_registration_inner(handle, actions) {
                if let RegistrationKind::Provide(s) = &reg.kind {
                    affected_services.insert(s.clone());
                }
                removed_handles.push((handle, reg.kind));
            }
        }
        self.access_tokens
            .retain(|handle, _| self.registrations.contains_key(handle));
        self.access_children.retain(|handle, parent| {
            self.registrations.contains_key(handle) && self.access_tokens.contains_key(parent)
        });
        let mut cascade_removed = Vec::new();
        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            &mut cascade_removed,
            actions,
        );
        for (h, _owner, kind, _cause) in cascade_removed {
            removed_handles.push((h, kind));
        }
        self.network_active
            .retain(|h, _| self.registrations.contains_key(h));
        self.subscription_states
            .retain(|h, _| self.registrations.contains_key(h));
        self.local_subscription_periods
            .retain(|h, _| self.registrations.contains_key(h));

        for service in &affected_services {
            self.notify_service(service, actions);
        }
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        self.sessions.remove(&session);
        self.session_handles.remove(&session);
        actions.push(ServiceAction::ControlChanged);
        DisconnectOutcome {
            removed_handles,
            affected_services,
        }
    }

    /// Emit `ServiceStateChanged`, update local/waiting subscription statuses,
    /// and schedule local Field initial value deliveries for `service`.
    pub fn notify_service(&mut self, service: &DomainServiceKey, actions: &mut Vec<ServiceAction>) {
        let up = self.available(service) && !self.domain_effectively_offline(&service.domain);
        actions.push(ServiceAction::ServiceStateChanged {
            service: service.clone(),
            discovered: up,
        });
        let local = self.local_available(service);
        let subscriptions: Vec<(HandleId, SessionId)> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                matches!(&reg.kind, RegistrationKind::Subscribe { service: k, .. } if k == service)
                    .then_some((handle, reg.owner))
            })
            .collect();
        for (handle, owner) in subscriptions {
            let state = if local {
                SubscriptionStatus::Active
            } else if self.unadmitted_events.contains_key(&handle) {
                SubscriptionStatus::Rejected
            } else {
                self.subscription_states
                    .get(&handle)
                    .copied()
                    .filter(|st| {
                        *st != SubscriptionStatus::Active
                            || self
                                .network_active
                                .get(&handle)
                                .is_some_and(|events| !events.is_empty())
                    })
                    .unwrap_or(SubscriptionStatus::WaitingService)
            };
            if self.subscription_states.insert(handle, state) != Some(state) {
                actions.push(ServiceAction::SubscriptionStateChanged {
                    handle,
                    owner,
                    state,
                });
            }
            if local {
                self.deliver_local_initial(handle, actions);
            }
        }
    }

    /// Deliver local Field initial values to `subscription` at most once per
    /// `LocalOfferPeriod`.
    fn deliver_local_initial(&mut self, subscription: HandleId, actions: &mut Vec<ServiceAction>) {
        let Some(Registration {
            owner,
            kind: RegistrationKind::Subscribe {
                service, events, ..
            },
        }) = self.registrations.get(&subscription)
        else {
            return;
        };
        if !self.local_available(service) || !self.scoped_subscription_available(subscription) {
            return;
        }
        let Some(period) = self.local_offers.get(service).copied() else {
            return;
        };
        if self.local_subscription_periods.get(&subscription) == Some(&period) {
            return;
        }
        let owner = *owner;
        let service = service.clone();
        let events = events.clone();
        self.local_subscription_periods.insert(subscription, period);
        let scoped_subscription = self
            .access_children
            .contains_key(&subscription)
            .then_some(subscription);
        for (&field_handle, reg) in &self.registrations {
            if let RegistrationKind::Field {
                service: key,
                spec:
                    FieldSpec {
                        notifier: Some(event_id),
                        ..
                    },
                initialized: true,
                ..
            } = &reg.kind
                && key == &service
                && events.contains(event_id)
                && self.is_local_session(reg.owner)
                && self.is_provider(reg.owner, key)
            {
                actions.push(ServiceAction::DeliverLocalFieldInitial {
                    subscription,
                    owner,
                    scoped_subscription,
                    service: service.clone(),
                    field_handle,
                    event_id: *event_id,
                });
            }
        }
    }

    /// Update the dynamic discovery cache for `(service, minor)` and emit
    /// `Discovered` notifications to matching `Find` owners in ascending `SessionId` order.
    #[allow(clippy::too_many_arguments)]
    pub fn discovered(
        &mut self,
        service: DomainServiceKey,
        minor: u32,
        available: bool,
        external_cache_admitted: bool,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<isize, ServiceError> {
        let previous = self.found.get(&service).copied();
        let mut delta = 0isize;
        if available {
            if previous == Some(minor) {
                return Ok(0);
            }
            if previous.is_none()
                && (!external_cache_admitted || self.found.len() >= self.max_discovered)
            {
                return Err(ServiceError::DiscoveryCacheFull);
            }
            if let Some(prev_minor) = previous {
                if self.discovery.get(&service) == Some(&true) {
                    self.discovery_status(
                        service.clone(),
                        false,
                        active_remote_call_services,
                        live_contract_services,
                        removed_handles_out,
                        actions,
                    );
                }
                self.found.insert(service.clone(), minor);
                self.emit_discovered_event(&service, prev_minor, false, actions);
            } else {
                self.found.insert(service.clone(), minor);
                delta = 1;
            }
        } else {
            if previous != Some(minor) {
                return Ok(0);
            }
            if self.discovery.get(&service) == Some(&true) {
                self.discovery_status(
                    service.clone(),
                    false,
                    active_remote_call_services,
                    live_contract_services,
                    removed_handles_out,
                    actions,
                );
            }
            if self.found.remove(&service).is_some() {
                delta = -1;
            }
        }
        self.emit_discovered_event(&service, minor, available, actions);
        if !available {
            self.prune_network_service_state(live_contract_services);
        }
        actions.push(ServiceAction::ControlChanged);
        Ok(delta)
    }

    fn emit_discovered_event(
        &self,
        service: &DomainServiceKey,
        minor: u32,
        available: bool,
        actions: &mut Vec<ServiceAction>,
    ) {
        let mut owners = BTreeSet::new();
        for reg in self.registrations.values() {
            if let RegistrationKind::Find(q) = &reg.kind
                && q.matches(service, minor)
            {
                owners.insert(reg.owner);
            }
        }
        for owner in owners {
            actions.push(ServiceAction::Discovered {
                owner,
                service: service.clone(),
                minor,
                available,
            });
        }
    }

    /// Update remote SD route availability for `service`.
    pub fn discovery_status(
        &mut self,
        service: DomainServiceKey,
        discovered: bool,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> bool {
        let previous = self.discovery.insert(service.clone(), discovered);
        let changed = previous != Some(discovered);
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
        if previous == Some(true)
            && !discovered
            && !self.domain_effectively_offline(&service.domain)
            && !self.local_available(&service)
        {
            let inc = self.alloc_incarnation();
            self.service_incarnations.insert(service.clone(), inc);
            self.reconcile_lifecycle(
                active_remote_call_services,
                live_contract_services,
                removed_handles_out,
                actions,
            );
        }
        if !discovered {
            self.transport_ready.insert(service.clone(), false);
            actions.push(ServiceAction::FailRemoteServiceCalls {
                service: service.clone(),
                reason: RemoteCallFailReason::ServiceWithdrawn,
            });
            let handles: Vec<HandleId> = self
                .registrations
                .iter()
                .filter_map(|(&h, r)| {
                    matches!(&r.kind, RegistrationKind::Subscribe { service: s, .. } if s == &service)
                        .then_some(h)
                })
                .collect();
            for h in handles {
                self.subscription_states
                    .insert(h, SubscriptionStatus::WaitingService);
                self.network_active.remove(&h);
            }
        }
        actions.push(ServiceAction::ServiceStateChanged {
            discovered: discovered || self.local_available(&service),
            service,
        });
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        changed
    }

    /// Update remote transport readiness for `service`.
    pub fn set_transport_ready(
        &mut self,
        service: DomainServiceKey,
        ready: bool,
        connection_healthy: bool,
        actions: &mut Vec<ServiceAction>,
    ) {
        let effective_ready = ready
            && self.discovery.get(&service) != Some(&false)
            && !self.domain_effectively_offline(&service.domain);
        if self.transport_ready.get(&service) == Some(&effective_ready) {
            return;
        }
        let before = self.ready(&service, connection_healthy);
        self.transport_ready
            .insert(service.clone(), effective_ready);
        if before == self.ready(&service, connection_healthy) {
            return;
        }
        let discovered = self.local_available(&service)
            || self
                .discovery
                .get(&service)
                .copied()
                .unwrap_or_else(|| self.available(&service));
        actions.push(ServiceAction::ServiceStateChanged {
            service,
            discovered,
        });
        actions.push(ServiceAction::ControlChanged);
    }

    /// Return all known services belonging to `domain` in canonical order.
    pub fn domain_services(&self, domain: &str) -> BTreeSet<DomainServiceKey> {
        self.discovery
            .keys()
            .chain(self.transport_ready.keys())
            .cloned()
            .chain(
                self.registrations
                    .values()
                    .filter_map(|reg| reg.kind.service().cloned()),
            )
            .filter(|s| s.domain == domain)
            .collect()
    }

    fn deactivate_domain(
        &mut self,
        domain: &str,
        revoke_reason: DomainRevokeReason,
        call_reason: RemoteCallFailReason,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) {
        actions.push(ServiceAction::ControlChanged);
        self.suspended_services.extend(
            self.live_services
                .iter()
                .filter(|s| s.domain == domain)
                .cloned(),
        );
        actions.push(ServiceAction::RevokeDomainDirectGrants {
            domain: domain.to_owned(),
            reason: revoke_reason,
        });
        let handles: Vec<HandleId> = self
            .registrations
            .iter()
            .filter_map(|(&h, reg)| {
                matches!(&reg.kind, RegistrationKind::Subscribe { service: s, .. }
                    if s.domain == domain && !self.local_available(s))
                .then_some(h)
            })
            .collect();
        for h in handles {
            self.network_active.remove(&h);
            self.subscription_states
                .insert(h, SubscriptionStatus::WaitingService);
        }
        let keys: Vec<DomainServiceKey> = self
            .transport_ready
            .keys()
            .filter(|s| s.domain == domain)
            .cloned()
            .collect();
        for key in keys {
            // Note: connection_healthy is conservatively false on deactivation,
            // and domain_services broadcast follows immediately below.
            self.transport_ready.insert(key, false);
        }
        actions.push(ServiceAction::FailRemoteDomainCalls {
            domain: domain.to_owned(),
            reason: call_reason,
        });
        for service in self.domain_services(domain) {
            actions.push(ServiceAction::ServiceStateChanged {
                service,
                discovered: false,
            });
        }
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
    }

    /// Transition a domain online or offline. Returns `true` if online status changed.
    pub fn set_domain_online(
        &mut self,
        domain: &str,
        online: bool,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> bool {
        let changed = self.offline_domains.contains(domain) == online;
        if online {
            if self.offline_domains.remove(domain) && !self.paused_domains.contains(domain) {
                self.suspended_services.retain(|s| {
                    s.domain != domain
                        || self
                            .providers_by_service
                            .get(s)
                            .is_none_or(|by_owner| by_owner.is_empty())
                });
                for service in self.domain_services(domain) {
                    let discovered = self.available(&service);
                    actions.push(ServiceAction::ServiceStateChanged {
                        service,
                        discovered,
                    });
                }
                actions.push(ServiceAction::ControlChanged);
            }
            return changed;
        }
        self.offline_domains.insert(domain.to_owned());
        self.deactivate_domain(
            domain,
            DomainRevokeReason::Offline,
            RemoteCallFailReason::DomainOffline,
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        changed
    }

    /// Pause a domain. Returns `true` if the domain transitioned into paused state.
    pub fn pause_domain(
        &mut self,
        domain: &str,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> bool {
        if !self.paused_domains.insert(domain.to_owned()) {
            return false;
        }
        self.deactivate_domain(
            domain,
            DomainRevokeReason::Paused,
            RemoteCallFailReason::DomainPaused,
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        true
    }

    /// Resume a paused domain. Returns `(changed, effective_online)`.
    pub fn resume_domain(
        &mut self,
        domain: &str,
        actions: &mut Vec<ServiceAction>,
    ) -> (bool, bool) {
        if !self.paused_domains.remove(domain) {
            return (false, !self.offline_domains.contains(domain));
        }
        let online = !self.offline_domains.contains(domain);
        if online {
            self.suspended_services.retain(|s| {
                s.domain != domain
                    || self
                        .providers_by_service
                        .get(s)
                        .is_none_or(|by_owner| by_owner.is_empty())
            });
            for service in self.domain_services(domain) {
                let discovered = self.available(&service);
                actions.push(ServiceAction::ServiceStateChanged {
                    service,
                    discovered,
                });
            }
        }
        actions.push(ServiceAction::ControlChanged);
        (true, online)
    }

    /// Permanently forget a removed domain, invalidating its tokens in canonical
    /// order and releasing all domain-scoped state. Returns `(removed_found_count, was_paused)`.
    pub fn forget_domain(
        &mut self,
        domain: &str,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> (usize, bool) {
        self.set_domain_online(
            domain,
            false,
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        let tokens: Vec<HandleId> = self
            .access_tokens
            .iter()
            .filter_map(|(&handle, token)| (token.service.domain == domain).then_some(handle))
            .collect();
        for handle in tokens {
            if let Some(token) = self.access_tokens.get_mut(&handle) {
                token.invalidated = true;
            }
            self.end_access_token(
                handle,
                TokenEndReason::DomainRemoved,
                removed_handles_out,
                actions,
            );
        }
        self.offline_domains.remove(domain);
        let was_paused = self.paused_domains.remove(domain);
        self.discovery.retain(|s, _| s.domain != domain);
        self.transport_ready.retain(|s, _| s.domain != domain);
        let before_found = self.found.len();
        self.found.retain(|s, _| s.domain != domain);
        let removed_found = before_found - self.found.len();
        self.service_incarnations.retain(|s, _| s.domain != domain);
        self.suspended_services.retain(|s| s.domain != domain);
        self.live_services.retain(|s| s.domain != domain);
        self.service_interests.retain(|s, _| s.domain != domain);
        self.service_subscription_periods
            .retain(|s, _| s.domain != domain);
        self.group_demands.retain(|s, _| s.domain != domain);
        self.effective_event_groups
            .retain(|s, _| s.domain != domain);
        (removed_found, was_paused)
    }

    /// Return all unique discovery queries in canonical order.
    pub fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.registrations
            .values()
            .filter_map(|r| match &r.kind {
                RegistrationKind::Find(q) => Some(q.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Return all remote subscription intents whose required Eventgroups have
    /// been admitted and budgeted, in ascending `HandleId` order.
    pub fn subscription_intents(&self) -> Vec<SubscriptionIntent> {
        self.registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                if let RegistrationKind::Subscribe {
                    service, events, ..
                } = &reg.kind
                    && self.is_local_session(reg.owner)
                    && !self.local_available(service)
                {
                    let admitted_events: Vec<u16> = events
                        .iter()
                        .copied()
                        .filter(|&ev| self.event_network_admitted(handle, ev))
                        .collect();
                    if admitted_events.is_empty() {
                        return None;
                    }
                    Some(SubscriptionIntent {
                        handle,
                        service: service.clone(),
                        events: admitted_events,
                    })
                } else {
                    None
                }
            })
            .collect()
    }

    /// Project a network subscription status transition onto matching local
    /// subscription handles whose required Eventgroups are admitted, in
    /// ascending `HandleId` order.
    pub fn network_subscription_status(
        &mut self,
        service: &DomainServiceKey,
        event_ids: &[u16],
        state: SubscriptionStatus,
        recipients: Option<&BTreeSet<HandleId>>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let matching: Vec<(HandleId, SessionId, Vec<u16>)> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                if !recipients.is_none_or(|selected| selected.contains(&handle)) {
                    return None;
                }
                let RegistrationKind::Subscribe {
                    service: s, events, ..
                } = &reg.kind
                else {
                    return None;
                };
                if s != service {
                    return None;
                }
                let admitted: Vec<u16> = event_ids
                    .iter()
                    .copied()
                    .filter(|id| events.contains(id) && self.event_network_admitted(handle, *id))
                    .collect();
                (!admitted.is_empty()).then_some((handle, reg.owner, admitted))
            })
            .collect();
        for (handle, owner, admitted_events) in matching {
            let previous = self.subscription_states.insert(handle, state);
            let active = self.network_active.entry(handle).or_default();
            let mut changed = false;
            for event in admitted_events {
                changed |= if matches!(state, SubscriptionStatus::Active) {
                    active.insert(event)
                } else {
                    active.remove(&event)
                };
            }
            if previous != Some(state) || changed {
                actions.push(ServiceAction::SubscriptionStateChanged {
                    handle,
                    owner,
                    state,
                });
            }
        }
    }

    /// Select eligible local recipients for an incoming network notification in
    /// ascending `HandleId` order, deduplicating by `(owner, scoped_subscription)`.
    pub fn network_notification_recipients(
        &self,
        service: &DomainServiceKey,
        event: u16,
        recipients: Option<&BTreeSet<HandleId>>,
    ) -> Vec<NotificationRecipient> {
        let Some(handles) = self.subscribers_by_event.get(&(service.clone(), event)) else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(handles.len());
        for &handle in handles {
            let Some(reg) = self.registrations.get(&handle) else {
                continue;
            };
            let scoped_subscription = self.access_children.contains_key(&handle).then_some(handle);
            if recipients.is_none_or(|selected| selected.contains(&handle))
                && self.event_network_admitted(handle, event)
                && self
                    .network_active
                    .get(&handle)
                    .is_some_and(|ids| ids.contains(&event))
                && self.scoped_subscription_available(handle)
                && seen.insert((reg.owner, scoped_subscription))
            {
                out.push(NotificationRecipient {
                    handle,
                    owner: reg.owner,
                    scoped_subscription,
                });
            }
        }
        out
    }

    /// Select eligible local recipients for a local publication in ascending
    /// `HandleId` order, skipping handles already delivered directly.
    pub fn local_publication_recipients(
        &self,
        service: &DomainServiceKey,
        event: u16,
        already_delivered: &[HandleId],
    ) -> Vec<NotificationRecipient> {
        let Some(handles) = self.subscribers_by_event.get(&(service.clone(), event)) else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(handles.len());
        for &handle in handles {
            if already_delivered.contains(&handle) {
                continue;
            }
            let Some(reg) = self.registrations.get(&handle) else {
                continue;
            };
            let scoped_subscription = self.access_children.contains_key(&handle).then_some(handle);
            if self.scoped_subscription_available(handle)
                && seen.insert((reg.owner, scoped_subscription))
            {
                out.push(NotificationRecipient {
                    handle,
                    owner: reg.owner,
                    scoped_subscription,
                });
            }
        }
        out
    }

    /// Build the authoritative [`PublicationOrigin`] for an active registered
    /// Event or Field handle on a locally offered service.
    pub fn publication_origin(
        &self,
        publisher: HandleId,
        service: &DomainServiceKey,
    ) -> Option<PublicationOrigin> {
        let reg = self.registrations.get(&publisher)?;
        let provide_period = *self.provider_periods.get(&(reg.owner, service.clone()))?;
        let local_offer_period = *self.local_offers.get(service)?;
        Some(PublicationOrigin {
            registration: publisher,
            provide_period,
            local_offer_period,
        })
    }

    /// Check whether a captured [`PublicationOrigin`] is still valid in current state.
    pub fn publication_origin_valid(&self, origin: PublicationOrigin) -> bool {
        let Some(reg) = self.registrations.get(&origin.registration) else {
            return false;
        };
        let Some(service) = reg.kind.service() else {
            return false;
        };
        self.provider_periods.get(&(reg.owner, service.clone())) == Some(&origin.provide_period)
            && self.local_offers.get(service) == Some(&origin.local_offer_period)
    }

    /// Check eligibility to publish an ordinary Event and return its [`PublicationOrigin`].
    pub fn check_publish_event(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<(DomainServiceKey, u16, PublicationOrigin), ServiceError> {
        let reg = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::AlreadyReleased)?;
        if reg.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        let RegistrationKind::Event { service, event } = &reg.kind else {
            return Err(ServiceError::InvalidHandle);
        };
        if !self.is_provider(caller, service) || !self.local_available(service) {
            return Err(ServiceError::PublisherNotProviding);
        }
        let origin = self
            .publication_origin(handle, service)
            .ok_or(ServiceError::PublisherNotProviding)?;
        Ok((service.clone(), *event, origin))
    }

    /// Return all initialized Field initial values for `service` matching `events`,
    /// in canonical ascending `HandleId` order.
    pub fn field_initial_targets(
        &self,
        service: &DomainServiceKey,
        events: &[u16],
    ) -> Vec<FieldInitialTarget> {
        if !self.local_offers.contains_key(service) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (&handle, reg) in &self.registrations {
            if let RegistrationKind::Field {
                service: s,
                spec:
                    FieldSpec {
                        notifier: Some(event_id),
                        ..
                    },
                initialized: true,
                ..
            } = &reg.kind
                && s == service
                && events.contains(event_id)
                && self.is_provider(reg.owner, s)
                && let Some(origin) = self.publication_origin(handle, s)
            {
                out.push(FieldInitialTarget {
                    field_handle: handle,
                    service: s.clone(),
                    event_id: *event_id,
                    origin,
                });
            }
        }
        out
    }

    /// Route a Method, Field Getter, or Field Setter invocation and claim the
    /// Field setter slot if applicable.
    pub fn resolve_method_target(
        &mut self,
        service: &DomainServiceKey,
        method: u16,
        fire_and_forget: bool,
        payload_empty: bool,
        call_token: u64,
    ) -> Result<MethodTargetDecision, ServiceError> {
        if !self.local_available(service) && !self.remote_available(service) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let handle = *self
            .method_owners
            .get(&(service.clone(), method))
            .ok_or(ServiceError::ServiceUnavailable)?;
        let owner = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::ServiceUnavailable)?
            .owner;
        if !self.is_provider(owner, service) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let reg = self
            .registrations
            .get_mut(&handle)
            .ok_or(ServiceError::ServiceUnavailable)?;
        match &mut reg.kind {
            RegistrationKind::Method { .. } => Ok(MethodTargetDecision::Method {
                handler: owner,
                handle,
            }),
            RegistrationKind::Field {
                spec,
                initialized,
                has_e2e,
                active_setter,
                ..
            } => {
                if spec.getter == Some(method) {
                    if fire_and_forget {
                        return Err(ServiceError::FieldAccessorRequiresRr);
                    }
                    if *has_e2e {
                        return Ok(MethodTargetDecision::FieldGetter(
                            FieldGetterDecision::RouteToE2eProvider {
                                handler: owner,
                                field_handle: handle,
                            },
                        ));
                    }
                    if !payload_empty {
                        return Err(ServiceError::GetterPayloadMustBeEmpty);
                    }
                    if !*initialized {
                        return Err(ServiceError::FieldUninitialized);
                    }
                    return Ok(MethodTargetDecision::FieldGetter(
                        FieldGetterDecision::ReturnCached {
                            field_handle: handle,
                        },
                    ));
                }
                if spec.setter == Some(method) {
                    if fire_and_forget {
                        return Err(ServiceError::FieldAccessorRequiresRr);
                    }
                    if active_setter.is_some() {
                        return Err(ServiceError::FieldSetterBusy);
                    }
                    let field_e2e = *has_e2e;
                    *active_setter = Some(SetterSlot {
                        call_token,
                        owner,
                        field_e2e,
                    });
                    return Ok(MethodTargetDecision::FieldSetter(FieldSetterStart {
                        handler: owner,
                        field_handle: handle,
                        field_e2e,
                    }));
                }
                Err(ServiceError::ServiceUnavailable)
            }
            _ => Err(ServiceError::ServiceUnavailable),
        }
    }

    /// Release an active Field setter slot without modifying the Field's cached value
    /// (called on timeout, cancel, delivery failure, disconnect, or release).
    pub fn abort_field_setter(&mut self, field_handle: HandleId, call_token: u64) {
        if let Some(Registration {
            kind: RegistrationKind::Field { active_setter, .. },
            ..
        }) = self.registrations.get_mut(&field_handle)
            && active_setter.is_some_and(|slot| slot.call_token == call_token)
        {
            *active_setter = None;
        }
    }

    /// Decide whether a completed Field Setter reply commits to centralized storage
    /// and whether a notification should be emitted.
    ///
    /// Distinguishes two required scenarios:
    /// - Scene A: Field registration ended or owner changed -> `DoNotCommit`.
    /// - Scene B: Cooperative sibling provider exited (complete offer temporarily
    ///   unavailable) while this Field registration and owner remain valid ->
    ///   `CommitSilent` (value updates, no notification while offer incomplete;
    ///   when offer restores, initial value delivery sends the latest value once).
    pub fn complete_field_setter(
        &mut self,
        field_handle: HandleId,
        call_token: u64,
        responder: SessionId,
        return_code: u8,
        timed_out: bool,
    ) -> FieldSetterCommit {
        let Some(reg) = self.registrations.get_mut(&field_handle) else {
            return FieldSetterCommit::DoNotCommit;
        };
        let RegistrationKind::Field {
            service,
            spec,
            initialized,
            has_e2e,
            active_setter,
            ..
        } = &mut reg.kind
        else {
            return FieldSetterCommit::DoNotCommit;
        };
        let slot_matches = active_setter.is_some_and(|slot| slot.call_token == call_token);
        if slot_matches {
            *active_setter = None;
        }
        if timed_out || return_code != 0 || *has_e2e || reg.owner != responder || !slot_matches {
            return FieldSetterCommit::DoNotCommit;
        }
        *initialized = true;
        let service = service.clone();
        let notifier = spec.notifier;
        if let Some(notifier) = notifier
            && self.is_provider(responder, &service)
            && self.local_available(&service)
            && let Some(origin) = self.publication_origin(field_handle, &service)
        {
            FieldSetterCommit::CommitAndNotify {
                service,
                notifier,
                origin,
            }
        } else {
            FieldSetterCommit::CommitSilent
        }
    }

    /// Validate an `UpdateField` command before retaining its payload.
    pub fn check_field_update(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<DomainServiceKey, ServiceError> {
        let reg = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::AlreadyReleased)?;
        if reg.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        let RegistrationKind::Field {
            service,
            has_e2e,
            active_setter,
            ..
        } = &reg.kind
        else {
            return Err(ServiceError::InvalidHandle);
        };
        if !*has_e2e && active_setter.is_some() {
            return Err(ServiceError::FieldSetterPending);
        }
        Ok(service.clone())
    }

    /// Commit an `UpdateField` after payload retention succeeded.
    pub fn commit_field_update(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        notify: bool,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<FieldUpdateDecision, ServiceError> {
        let service = self.check_field_update(caller, handle)?;
        let already_local = self.local_available(&service);
        let (became_initialized, notifier) = {
            let reg = self
                .registrations
                .get_mut(&handle)
                .ok_or(ServiceError::AlreadyReleased)?;
            let RegistrationKind::Field {
                spec, initialized, ..
            } = &mut reg.kind
            else {
                return Err(ServiceError::InvalidHandle);
            };
            let was_init = *initialized;
            *initialized = true;
            (!was_init, spec.notifier)
        };
        if became_initialized {
            self.refresh_local_offers(actions);
        }
        let should_notify =
            notify && self.is_provider(caller, &service) && self.available(&service);
        let notify_event = should_notify.then_some(notifier).flatten();
        let origin = notify_event
            .filter(|_| self.local_available(&service))
            .and_then(|_| self.publication_origin(handle, &service));
        Ok(FieldUpdateDecision {
            service,
            became_initialized,
            notify_event,
            deliver_local: already_local,
            origin,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc(domain: &str, id: u16) -> DomainServiceKey {
        DomainServiceKey::new(domain, id, 1, 1)
    }

    fn contract(
        minor: u32,
        methods: &[u16],
        fields: &[FieldSpec],
        ordinary_events: bool,
    ) -> DeclaredServiceContract {
        DeclaredServiceContract {
            minor,
            required_methods: methods.iter().copied().collect(),
            required_fields: fields.iter().copied().collect(),
            has_ordinary_events: ordinary_events,
            has_any_events: ordinary_events || fields.iter().any(|f| f.notifier.is_some()),
        }
    }

    #[test]
    fn cooperative_offer_and_distinct_lifecycles_follow_protocol_invariants() {
        let mut reg = ServiceRegistry::new(64);
        let service = svc("ecu-a", 0x1234);
        let field_spec = FieldSpec {
            getter: Some(2),
            setter: Some(3),
            notifier: Some(0x8001),
        };
        let c = contract(1, &[1, 2, 3], &[field_spec], false);
        let a = SessionId(1);
        let b = SessionId(2);
        let consumer = SessionId(3);
        reg.ensure_session(
            a,
            SessionRole::Local,
            BTreeMap::from([(service.clone(), c.clone())]),
            BTreeMap::new(),
        );
        reg.ensure_session(
            b,
            SessionRole::Local,
            BTreeMap::from([(service.clone(), c)]),
            BTreeMap::new(),
        );
        reg.ensure_session(
            consumer,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );

        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        let mut removed = Vec::new();

        // Provide declaration may precede capability registration.
        reg.register_provide(
            HandleId(10),
            a,
            service.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        assert!(!reg.local_available(&service));
        assert!(reg.service_incarnation(&service).is_some());

        // Exclusive method ownership: duplicate registration rejected without polluting state.
        reg.register(
            HandleId(11),
            a,
            RegistrationKind::Method {
                service: service.clone(),
                method: 1,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert_eq!(
            reg.register(
                HandleId(12),
                b,
                RegistrationKind::Method {
                    service: service.clone(),
                    method: 1,
                },
                &empty,
                &empty,
                &mut actions,
            ),
            Err(ServiceError::MethodConflict)
        );
        assert_eq!(
            reg.registered_method_owner(&service, 1),
            Some((HandleId(11), a))
        );

        // Register uninitialized field on provider B -> still incomplete.
        reg.register_provide(
            HandleId(13),
            b,
            service.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(14),
            b,
            RegistrationKind::Field {
                service: service.clone(),
                field_id: 1,
                spec: field_spec,
                initialized: false,
                has_e2e: false,
                active_setter: None,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert!(!reg.local_available(&service));

        // Initializing the field completes the local offer.
        let update = reg
            .commit_field_update(b, HandleId(14), true, &mut actions)
            .unwrap();
        assert!(update.became_initialized);
        assert!(reg.local_available(&service));
        let first_offer = reg.local_offer_period(&service).unwrap();
        let first_inc = reg.service_incarnation(&service).unwrap();

        // Subsequent value update preserves LocalOfferPeriod and ServiceIncarnation.
        let update2 = reg
            .commit_field_update(b, HandleId(14), true, &mut actions)
            .unwrap();
        assert!(!update2.became_initialized);
        assert_eq!(reg.local_offer_period(&service), Some(first_offer));
        assert_eq!(reg.service_incarnation(&service), Some(first_inc));

        // Consumer subscribes and acquires token.
        let tok_inc = reg
            .acquire_service_token(
                HandleId(20),
                consumer,
                service.clone(),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        assert_eq!(tok_inc, first_inc);
        actions.clear();
        let sub_state = reg
            .register_subscription(
                HandleId(21),
                consumer,
                service.clone(),
                BTreeSet::from([0x8001]),
                BTreeSet::new(),
                Some(HandleId(20)),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        assert_eq!(sub_state, SubscriptionStatus::Active);
        assert!(actions.iter().any(|a| matches!(
            a,
            ServiceAction::DeliverLocalFieldInitial {
                subscription: HandleId(21),
                event_id: 0x8001,
                ..
            }
        )));

        // Scene B: start setter on B, then A releases required method 1 -> offer drops,
        // setter still commits silently, restoring method 1 creates new LocalOfferPeriod
        // and delivers initial value once.
        let target = reg
            .resolve_method_target(&service, 3, false, false, 900)
            .unwrap();
        assert!(matches!(target, MethodTargetDecision::FieldSetter(_)));
        reg.release(a, HandleId(11), &empty, &empty, &mut actions)
            .unwrap();
        assert!(!reg.local_available(&service));
        assert_eq!(reg.local_offer_period(&service), None);
        assert_eq!(reg.service_incarnation(&service), Some(first_inc));

        let commit = reg.complete_field_setter(HandleId(14), 900, b, 0, false);
        assert_eq!(commit, FieldSetterCommit::CommitSilent);

        // Re-register method 1 -> new LocalOfferPeriod, same ServiceIncarnation.
        actions.clear();
        reg.register(
            HandleId(15),
            a,
            RegistrationKind::Method {
                service: service.clone(),
                method: 1,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert!(reg.local_available(&service));
        let second_offer = reg.local_offer_period(&service).unwrap();
        assert_ne!(second_offer, first_offer);
        assert_eq!(reg.service_incarnation(&service), Some(first_inc));
        actions.clear();
        reg.notify_service(&service, &mut actions);
        assert_eq!(
            actions
                .iter()
                .filter(|a| matches!(a, ServiceAction::DeliverLocalFieldInitial { .. }))
                .count(),
            1
        );

        // Disconnect all sessions -> zero accumulated history.
        reg.disconnect_session(a, &empty, &empty, &mut actions);
        reg.disconnect_session(b, &empty, &empty, &mut actions);
        reg.disconnect_session(consumer, &empty, &empty, &mut actions);
        assert!(reg.local_offers().is_empty());
        assert!(reg.provider_periods().is_empty());
        assert!(reg.service_incarnations().is_empty());
        assert!(reg.service_interests().is_empty());
        assert!(reg.registrations().is_empty());
        assert!(reg.access_tokens().is_empty());
        assert!(reg.access_children().is_empty());
    }

    #[test]
    fn deterministic_batch_token_and_subscription_closure_order() {
        let mut reg = ServiceRegistry::new(64);
        let service = svc("demo", 0x1234);
        let p = SessionId(1);
        let c = SessionId(2);
        let contract = contract(0, &[], &[], true);
        reg.ensure_session(
            p,
            SessionRole::Local,
            BTreeMap::from([(service.clone(), contract)]),
            BTreeMap::new(),
        );
        reg.ensure_session(c, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        let mut removed = Vec::new();
        reg.register_provide(
            HandleId(10),
            p,
            service.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();

        // One token with 3 child subscriptions -> release produces ascending HandleId order.
        reg.acquire_service_token(
            HandleId(96),
            c,
            service.clone(),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        for (h, ev) in [(144, 0x8001), (176, 0x8002), (208, 0x8003)] {
            reg.register_subscription(
                HandleId(h),
                c,
                service.clone(),
                BTreeSet::from([ev]),
                BTreeSet::new(),
                Some(HandleId(96)),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        }
        actions.clear();
        reg.release(c, HandleId(96), &empty, &empty, &mut actions)
            .unwrap();
        let closed: Vec<u64> = actions
            .iter()
            .filter_map(|a| match a {
                ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                _ => None,
            })
            .collect();
        assert_eq!(closed, vec![144, 176, 208]);

        // Three tokens -> last provider withdrawal closes children in strictly ascending order.
        for (tok, sub, ev) in [(300, 400, 0x8001), (310, 410, 0x8002), (320, 420, 0x8003)] {
            reg.acquire_service_token(
                HandleId(tok),
                c,
                service.clone(),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
            reg.register_subscription(
                HandleId(sub),
                c,
                service.clone(),
                BTreeSet::from([ev]),
                BTreeSet::new(),
                Some(HandleId(tok)),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        }
        actions.clear();
        reg.release(p, HandleId(10), &empty, &empty, &mut actions)
            .unwrap();
        let closed: Vec<u64> = actions
            .iter()
            .filter_map(|a| match a {
                ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                _ => None,
            })
            .collect();
        assert_eq!(closed, vec![400, 410, 420]);

        // Re-providing creates a new incarnation; old invalidated tokens never revive.
        reg.register_provide(
            HandleId(500),
            p,
            service.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        for tok in [300, 310, 320] {
            assert_eq!(
                reg.validate_access_token(c, HandleId(tok)),
                Err(ServiceError::StaleServiceIncarnation)
            );
        }
    }

    #[test]
    fn last_unsubscribe_and_immediate_resubscribe_advances_subscription_period_while_use_remains() {
        let mut reg = ServiceRegistry::new(64);
        let service = svc("remote", 0x2000);
        let user = SessionId(1);
        let sub = SessionId(2);
        let ev_groups = BTreeMap::from([(
            service.clone(),
            BTreeMap::from([
                (0x8001, BTreeSet::from([1])),
                (0x8002, BTreeSet::from([2])),
                (0x8003, BTreeSet::from([1])),
            ]),
        )]);
        reg.ensure_session(user, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        reg.ensure_session(sub, SessionRole::Local, BTreeMap::new(), ev_groups);
        let empty = BTreeSet::new();
        let mut actions = Vec::new();

        // Keep Use alive throughout.
        reg.register(
            HandleId(1),
            user,
            RegistrationKind::Use(service.clone()),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let interest_p1 = reg.service_interests()[&service];

        // Subscribe event 0x8001 (group 1) -> SubscriptionPeriod SP1 + GroupDemandPeriod GP1.
        let g = reg.resolve_subscription_groups(sub, &service, &BTreeSet::from([0x8001]));
        reg.register_subscription(
            HandleId(2),
            sub,
            service.clone(),
            BTreeSet::from([0x8001]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let sp1 = reg.service_subscription_period(&service).unwrap();
        let gp1 = reg.eventgroup_demand_period(&service, 1).unwrap();
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);

        // Unsubscribe last subscriber while Use remains -> RemoteInterestPeriod unchanged,
        // SubscriptionPeriod AND EventgroupDemandPeriod cleared immediately!
        reg.release(sub, HandleId(2), &empty, &empty, &mut actions)
            .unwrap();
        assert_eq!(reg.service_interests().get(&service), Some(&interest_p1));
        assert_eq!(reg.service_subscription_period(&service), None);
        assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);

        // Immediate resubscribe -> strictly distinct SP2 and GP2!
        let g = reg.resolve_subscription_groups(sub, &service, &BTreeSet::from([0x8001]));
        reg.register_subscription(
            HandleId(3),
            sub,
            service.clone(),
            BTreeSet::from([0x8001]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let sp2 = reg.service_subscription_period(&service).unwrap();
        let gp2 = reg.eventgroup_demand_period(&service, 1).unwrap();
        assert_eq!(reg.service_interests().get(&service), Some(&interest_p1));
        assert_ne!(sp2, sp1);
        assert_ne!(gp2, gp1);
    }

    #[test]
    fn continuous_eventgroup_demand_distinguishes_overlap_from_zero_gap_and_handles_multi_group() {
        let mut reg = ServiceRegistry::new(64);
        let service = svc("remote", 0x2001);
        let app1 = SessionId(1);
        let app2 = SessionId(2);
        // Group 1 = {A=0x8001, C=0x8003}, Group 2 = {B=0x8002, X=0x8004}, X also in Group 1.
        let ev_groups = BTreeMap::from([(
            service.clone(),
            BTreeMap::from([
                (0x8001, BTreeSet::from([1])),
                (0x8002, BTreeSet::from([2])),
                (0x8003, BTreeSet::from([1])),
                (0x8004, BTreeSet::from([1, 2])),
            ]),
        )]);
        reg.ensure_session(app1, SessionRole::Local, BTreeMap::new(), ev_groups.clone());
        reg.ensure_session(app2, SessionRole::Local, BTreeMap::new(), ev_groups);
        let empty = BTreeSet::new();
        let mut actions = Vec::new();

        // A -> A+C -> C while B keeps group 2 alive: group 1 demand is 1 -> 2 -> 1 (NEVER 0!).
        let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8001]));
        reg.register_subscription(
            HandleId(10),
            app1,
            service.clone(),
            BTreeSet::from([0x8001]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8002]));
        reg.register_subscription(
            HandleId(11),
            app1,
            service.clone(),
            BTreeSet::from([0x8002]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let g1_p1 = reg.eventgroup_demand_period(&service, 1).unwrap();
        let g2_p1 = reg.eventgroup_demand_period(&service, 2).unwrap();
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);

        // Subscribe C -> group 1 demand becomes 2, period UNCHANGED!
        let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8003]));
        reg.register_subscription(
            HandleId(12),
            app1,
            service.clone(),
            BTreeSet::from([0x8003]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 2);
        assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(g1_p1));

        // Release A -> group 1 demand becomes 1, period MUST REMAIN g1_p1!
        reg.release(app1, HandleId(10), &empty, &empty, &mut actions)
            .unwrap();
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);
        assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(g1_p1));
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

        // Now C -> empty -> A (zero gap on group 1 while group 2 stays active!).
        reg.release(app1, HandleId(12), &empty, &empty, &mut actions)
            .unwrap();
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);
        assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

        // Immediate resubscribe on A -> strictly NEW group 1 period g1_p2; group 2 still g2_p1!
        let g = reg.resolve_subscription_groups(app2, &service, &BTreeSet::from([0x8004]));
        reg.register_subscription(
            HandleId(13),
            app2,
            service.clone(),
            BTreeSet::from([0x8004]),
            g,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let g1_p2 = reg.eventgroup_demand_period(&service, 1).unwrap();
        assert_ne!(g1_p2, g1_p1);
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);
        assert_eq!(reg.eventgroup_demand_count(&service, 2), 2);

        // Disconnect app2 -> group 1 drops to 0 (cleared), group 2 drops to 1 (preserved!).
        reg.disconnect_session(app2, &empty, &empty, &mut actions);
        assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);
        assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
        assert_eq!(reg.eventgroup_demand_count(&service, 2), 1);
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));
    }

    #[test]
    fn field_registration_validation_is_single_authoritative_check() {
        let mut reg = ServiceRegistry::new(64);
        let s1 = svc("dom-a", 0x1000);
        let s2 = svc("dom-b", 0x1000);
        let p = SessionId(1);
        reg.ensure_session(p, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        let empty = BTreeSet::new();
        let mut actions = Vec::new();

        // Empty capability -> FieldNeedsCapability.
        assert_eq!(
            reg.validate_field_registration(
                &s1,
                1,
                FieldSpec {
                    getter: None,
                    setter: None,
                    notifier: None,
                }
            ),
            Err(ServiceError::FieldNeedsCapability)
        );
        // Getter == Setter -> FieldIdentifiersConflict.
        assert_eq!(
            reg.validate_field_registration(
                &s1,
                1,
                FieldSpec {
                    getter: Some(5),
                    setter: Some(5),
                    notifier: None,
                }
            ),
            Err(ServiceError::FieldIdentifiersConflict)
        );
        // Register method 10 and event 0x8010.
        reg.register(
            HandleId(1),
            p,
            RegistrationKind::Method {
                service: s1.clone(),
                method: 10,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(2),
            p,
            RegistrationKind::Event {
                service: s1.clone(),
                event: 0x8010,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert_eq!(
            reg.validate_field_registration(
                &s1,
                1,
                FieldSpec {
                    getter: Some(10),
                    setter: None,
                    notifier: None,
                }
            ),
            Err(ServiceError::FieldIdentifiersConflict)
        );
        assert_eq!(
            reg.validate_field_registration(
                &s1,
                1,
                FieldSpec {
                    getter: None,
                    setter: None,
                    notifier: Some(0x8010),
                }
            ),
            Err(ServiceError::FieldIdentifiersConflict)
        );
        // Valid Field registration succeeds on s1 and identically numbered Field succeeds on s2.
        let spec = FieldSpec {
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
        };
        assert_eq!(reg.validate_field_registration(&s1, 1, spec), Ok(()));
        reg.register(
            HandleId(3),
            p,
            RegistrationKind::Field {
                service: s1.clone(),
                field_id: 1,
                spec,
                initialized: true,
                has_e2e: false,
                active_setter: None,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert_eq!(
            reg.validate_field_registration(&s1, 1, spec),
            Err(ServiceError::FieldConflict)
        );
        assert_eq!(reg.validate_field_registration(&s2, 1, spec), Ok(()));
    }

    #[test]
    fn remote_proxy_cannot_complete_local_offer_and_domains_are_isolated() {
        let mut reg = ServiceRegistry::new(64);
        let s_a = svc("dom-a", 0x1000);
        let s_b = svc("dom-b", 0x1000);
        let local_p = SessionId(1);
        let user = SessionId(2);
        let proxy = SessionId(3);
        let c = contract(1, &[1, 2], &[], false);
        reg.ensure_session(
            local_p,
            SessionRole::Local,
            BTreeMap::from([(s_a.clone(), c.clone()), (s_b.clone(), c.clone())]),
            BTreeMap::new(),
        );
        reg.ensure_session(user, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        let mut removed = Vec::new();

        reg.register(
            HandleId(1),
            user,
            RegistrationKind::Use(s_a.clone()),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let period = reg.service_interests()[&s_a];
        reg.ensure_session(
            proxy,
            SessionRole::RemoteProxy {
                service: s_a.clone(),
                period,
            },
            BTreeMap::from([(s_a.clone(), c)]),
            BTreeMap::new(),
        );

        // Local provides method 1 only; proxy registers method 2 and provides.
        reg.register(
            HandleId(2),
            local_p,
            RegistrationKind::Method {
                service: s_a.clone(),
                method: 1,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_provide(
            HandleId(3),
            local_p,
            s_a.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(4),
            proxy,
            RegistrationKind::Method {
                service: s_a.clone(),
                method: 2,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_provide(
            HandleId(5),
            proxy,
            s_a.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        assert!(!reg.local_available(&s_a));

        // Domain B is completely isolated from Domain A offline/forget.
        reg.register(
            HandleId(6),
            local_p,
            RegistrationKind::Method {
                service: s_b.clone(),
                method: 1,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(7),
            local_p,
            RegistrationKind::Method {
                service: s_b.clone(),
                method: 2,
            },
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_provide(
            HandleId(8),
            local_p,
            s_b.clone(),
            &empty,
            &empty,
            &mut removed,
            &mut actions,
        )
        .unwrap();
        assert!(reg.local_available(&s_b));

        reg.forget_domain("dom-a", &empty, &empty, &mut removed, &mut actions);
        assert!(reg.local_available(&s_b));
        assert!(!reg.domain_effectively_offline("dom-b"));
    }

    #[test]
    fn effective_event_groups_drive_unconfigured_session_demand_periods_and_reclaim_on_forget_domain()
     {
        let mut reg = ServiceRegistry::new(64);
        let service = svc("platform", 0x1234);
        let unconfigured = SessionId(1);
        let bystander = SessionId(2);
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        let mut removed = Vec::new();

        // Unconfigured app attaches with empty per-session event_groups;
        // another session has a different mapping and must NOT be accidentally used.
        reg.ensure_session(
            unconfigured,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        reg.ensure_session(
            bystander,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::from([(
                service.clone(),
                BTreeMap::from([(0x8001, BTreeSet::from([99]))]),
            )]),
        );
        // Without effective_event_groups, unconfigured session resolves empty (does not borrow bystander).
        assert!(
            reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]))
                .is_empty()
        );

        // Sync authoritative platform effective_event_groups: G1={0x8001, 0x8003}, G2={0x8002}.
        let updates = reg.set_effective_event_groups(
            BTreeMap::from([(
                service.clone(),
                BTreeMap::from([
                    (0x8001, BTreeSet::from([1])),
                    (0x8002, BTreeSet::from([2])),
                    (0x8003, BTreeSet::from([1])),
                ]),
            )]),
            &mut actions,
        );
        assert!(updates.is_empty());

        let g1 = reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]));
        let g2 = reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8002]));
        assert_eq!(g1, BTreeSet::from([1]));
        assert_eq!(g2, BTreeSet::from([2]));
        reg.register_subscription(
            HandleId(10),
            unconfigured,
            service.clone(),
            BTreeSet::from([0x8001]),
            g1,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_subscription(
            HandleId(11),
            unconfigured,
            service.clone(),
            BTreeSet::from([0x8002]),
            g2,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let g1_p1 = reg.eventgroup_demand_period(&service, 1).unwrap();
        let g2_p1 = reg.eventgroup_demand_period(&service, 2).unwrap();

        // Zero gap on group 1 while group 2 stays active -> group 1 period advances, group 2 unchanged.
        reg.release(unconfigured, HandleId(10), &empty, &empty, &mut actions)
            .unwrap();
        assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

        let g1_again =
            reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]));
        reg.register_subscription(
            HandleId(12),
            unconfigured,
            service.clone(),
            BTreeSet::from([0x8001]),
            g1_again,
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        let g1_p2 = reg.eventgroup_demand_period(&service, 1).unwrap();
        assert_ne!(g1_p2, g1_p1);
        assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

        // Domain removal reclaims effective_event_groups and demand periods.
        reg.forget_domain("platform", &empty, &empty, &mut removed, &mut actions);
        assert!(reg.service_group_demand_periods(&service).is_empty());
        assert!(
            reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]))
                .is_empty()
        );
    }

    #[test]
    fn late_effective_event_groups_reconciles_live_subscriptions_and_handles_replace_and_removal() {
        let mut reg = ServiceRegistry::new(64);
        let unconfigured = SessionId(1);
        let service = DomainServiceKey::new("secure", 0x1234, 1, 1);
        let empty = BTreeSet::new();
        let mut actions = Vec::new();

        reg.ensure_session(
            unconfigured,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        // Subscribe BEFORE contract arrives -> accepted with empty groups and no demand period.
        reg.register_subscription(
            HandleId(64),
            unconfigured,
            service.clone(),
            BTreeSet::from([0x8001]),
            BTreeSet::new(),
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        assert!(reg.service_group_demand_periods(&service).is_empty());
        assert_eq!(reg.group_demand_footprint(), (0, 0, 0));

        // 1. Late effective config arrives: Event 0x8001 -> groups {1, 2}.
        actions.clear();
        let updates = reg.set_effective_event_groups(
            BTreeMap::from([(
                service.clone(),
                BTreeMap::from([(0x8001, BTreeSet::from([1, 2]))]),
            )]),
            &mut actions,
        );
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].handle, HandleId(64));
        assert_eq!(updates[0].added_groups, BTreeSet::from([1, 2]));
        assert!(reg.apply_subscription_group_additions(
            updates[0].handle,
            updates[0].added_groups.clone(),
            &mut actions,
        ));
        assert!(actions.contains(&ServiceAction::ControlChanged));
        let p1_initial = reg.eventgroup_demand_period(&service, 1).unwrap();
        let p2_initial = reg.eventgroup_demand_period(&service, 2).unwrap();
        assert_eq!(reg.group_demand_footprint(), (1, "secure".len(), 2));

        // Mark handle Active over network for 0x8001.
        actions.clear();
        reg.network_subscription_status(
            &service,
            &[0x8001],
            SubscriptionStatus::Active,
            None,
            &mut actions,
        );

        // 2. Replace contract: Event 0x8001 -> groups {1, 3}.
        // Group 1 MUST preserve p1_initial; group 2 MUST end immediately; group 3 gets fresh period.
        actions.clear();
        let updates = reg.set_effective_event_groups(
            BTreeMap::from([(
                service.clone(),
                BTreeMap::from([(0x8001, BTreeSet::from([1, 3]))]),
            )]),
            &mut actions,
        );
        assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(p1_initial));
        assert_eq!(reg.eventgroup_demand_period(&service, 2), None);
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].added_groups, BTreeSet::from([3]));
        assert!(reg.apply_subscription_group_additions(
            updates[0].handle,
            updates[0].added_groups.clone(),
            &mut actions,
        ));
        assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(p1_initial));
        let p3 = reg.eventgroup_demand_period(&service, 3).unwrap();
        assert_ne!(p3, p2_initial);

        // 3. Remove contract completely -> groups {1, 3} end, demand footprint drops to 0,
        // and stale Active network status transitions back to WaitingService.
        actions.clear();
        let updates = reg.set_effective_event_groups(BTreeMap::new(), &mut actions);
        assert!(updates.is_empty());
        assert!(reg.service_group_demand_periods(&service).is_empty());
        assert_eq!(reg.group_demand_footprint(), (0, 0, 0));
        assert!(actions.contains(&ServiceAction::ControlChanged));
        assert!(actions.iter().any(|a| matches!(
            a,
            ServiceAction::SubscriptionStateChanged {
                handle: HandleId(64),
                state: SubscriptionStatus::WaitingService,
                ..
            }
        )));

        // 4. Re-attach contract -> group 1 gets a brand new EventgroupDemandPeriod != p1_initial.
        actions.clear();
        let updates = reg.set_effective_event_groups(
            BTreeMap::from([(
                service.clone(),
                BTreeMap::from([(0x8001, BTreeSet::from([1]))]),
            )]),
            &mut actions,
        );
        assert!(reg.apply_subscription_group_additions(
            updates[0].handle,
            updates[0].added_groups.clone(),
            &mut actions,
        ));
        let p1_reborn = reg.eventgroup_demand_period(&service, 1).unwrap();
        assert_ne!(p1_reborn, p1_initial);
    }

    #[test]
    fn rejected_config_expansion_excludes_handle_from_intents_status_and_delivery_until_recovered()
    {
        let mut reg = ServiceRegistry::new(64);
        let s1 = SessionId(1);
        let s2 = SessionId(2);
        let service = DomainServiceKey::new("secure", 0x1234, 1, 1);
        let empty = BTreeSet::new();
        let mut actions = Vec::new();

        reg.ensure_session(s1, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        reg.ensure_session(s2, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        reg.register_subscription(
            HandleId(64),
            s1,
            service.clone(),
            BTreeSet::from([0x8001]),
            BTreeSet::new(),
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_subscription(
            HandleId(128),
            s2,
            service.clone(),
            BTreeSet::from([0x8001]),
            BTreeSet::new(),
            None,
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();

        let contract = BTreeMap::from([(
            service.clone(),
            BTreeMap::from([(0x8001, (1u16..=80).collect::<BTreeSet<u16>>())]),
        )]);
        actions.clear();
        let updates = reg.set_effective_event_groups(contract.clone(), &mut actions);
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].handle, HandleId(64));
        assert_eq!(updates[1].handle, HandleId(128));

        // Admit H1 (64), reject H2 (128) due to budget exhaustion.
        assert!(reg.apply_subscription_group_additions(
            updates[0].handle,
            updates[0].added_groups.clone(),
            &mut actions,
        ));
        reg.reject_subscription_group_expansion(updates[1].handle, &mut actions);
        assert!(actions.iter().any(|a| matches!(
            a,
            ServiceAction::SubscriptionStateChanged {
                handle: HandleId(128),
                state: SubscriptionStatus::Rejected,
                ..
            }
        )));

        // subscription_intents MUST include ONLY H1 (64).
        let intents: Vec<HandleId> = reg
            .subscription_intents()
            .into_iter()
            .map(|i| i.handle)
            .collect();
        assert_eq!(intents, vec![HandleId(64)]);

        // Network Active projection MUST activate ONLY H1 (64), never H2 (128).
        actions.clear();
        reg.network_subscription_status(
            &service,
            &[0x8001],
            SubscriptionStatus::Active,
            None,
            &mut actions,
        );
        assert!(actions.iter().any(|a| matches!(
            a,
            ServiceAction::SubscriptionStateChanged {
                handle: HandleId(64),
                state: SubscriptionStatus::Active,
                ..
            }
        )));
        assert!(!actions.iter().any(|a| matches!(
            a,
            ServiceAction::SubscriptionStateChanged {
                handle: HandleId(128),
                ..
            }
        )));

        // Network notification delivery MUST reach ONLY H1 (64).
        let recips: Vec<HandleId> = reg
            .network_notification_recipients(&service, 0x8001, None)
            .into_iter()
            .map(|r| r.handle)
            .collect();
        assert_eq!(recips, vec![HandleId(64)]);

        // Release H1 -> shared group demand drops to 0 cleanly; H2 still excluded.
        actions.clear();
        reg.release(s1, HandleId(64), &empty, &empty, &mut actions)
            .unwrap();
        assert!(reg.service_group_demand_periods(&service).is_empty());
        assert!(reg.subscription_intents().is_empty());

        // Subsequent effective config sync once capacity is free recovers H2 cleanly.
        actions.clear();
        let retry = reg.set_effective_event_groups(contract, &mut actions);
        assert_eq!(retry.len(), 1);
        assert_eq!(retry[0].handle, HandleId(128));
        assert!(reg.apply_subscription_group_additions(
            retry[0].handle,
            retry[0].added_groups.clone(),
            &mut actions,
        ));
        assert!(actions.iter().any(|a| matches!(
            a,
            ServiceAction::SubscriptionStateChanged {
                handle: HandleId(128),
                state: SubscriptionStatus::WaitingService,
                ..
            }
        )));
        assert_eq!(reg.service_group_demand_periods(&service).len(), 80);
        assert_eq!(
            reg.subscription_intents()
                .into_iter()
                .map(|i| i.handle)
                .collect::<Vec<_>>(),
            vec![HandleId(128)]
        );
        actions.clear();
        reg.network_subscription_status(
            &service,
            &[0x8001],
            SubscriptionStatus::Active,
            None,
            &mut actions,
        );
        assert_eq!(
            reg.network_notification_recipients(&service, 0x8001, None)
                .into_iter()
                .map(|r| r.handle)
                .collect::<Vec<_>>(),
            vec![HandleId(128)]
        );
    }
}

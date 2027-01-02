//! Deterministic domain service registry, cooperative offering, service-token
//! lifecycle, and centralized Field commit / publication eligibility state machine.
//!
//! This module is pure protocol state and computation: it holds no sockets,
//! locks, system clocks, Tokio channels, or external-state closures. Every
//! ordered collection uses `BTreeMap` / `BTreeSet` so identical inputs produce
//! identical observable action sequences across processes.

mod dispatch;
mod domain;
mod groups;
mod lifecycle;
mod queries;
mod registrations;
mod types;

pub use types::{
    AccessTokenState, DeclaredServiceContract, DisconnectOutcome, DiscoveryQuery,
    DomainRevokeReason, FieldGetterDecision, FieldInitialTarget, FieldSetterCommit,
    FieldSetterStart, FieldSpec, FieldUpdateDecision, LifetimeKey, MAX_EVENTS_PER_SUBSCRIPTION,
    MethodTargetDecision, MinorResolution, NotificationRecipient, Registration, RegistrationKind,
    ReleaseOutcome, RemoteCallFailReason, ServiceAction, ServiceError, SessionRole, SetterSlot,
    SubscriptionGroupUpdate, SubscriptionIntent, SubscriptionStatus, TokenEndReason,
};

use crate::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, LocalOfferPeriod, ProvidePeriod,
    RemoteInterestPeriod, ServiceIncarnation, SessionId, SubscriptionPeriod,
};
use std::collections::{BTreeMap, BTreeSet};
use types::{GroupDemandEntry, SessionEntry};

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
}

#[cfg(test)]
#[path = "../internal_tests/service_tests/mod.rs"]
mod tests;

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
    ReleaseOutcome, RemoteCallFailReason, ServiceAction, ServiceError, ServiceRef, SessionRole,
    SetterSlot, SubscriptionIntent, SubscriptionStatus, TokenEndReason,
};

use crate::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, LocalOfferPeriod, ProvidePeriod,
    RemoteInterestPeriod, ServiceIncarnation, ServiceKey, SessionId, SubscriptionPeriod,
};
use std::collections::{BTreeMap, BTreeSet};
use types::{GroupDemandEntry, SessionEntry};

/// Per-domain service indices keyed exclusively by `Copy` [`ServiceKey`] so
/// hot-path lookups never allocate or clone domain `String`s and `forget_domain`
/// clears domain state in O(1) without scanning unrelated domains.
#[derive(Debug, Default)]
struct DomainTable {
    effective_event_groups: BTreeMap<ServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
    method_owners: BTreeMap<(ServiceKey, u16), HandleId>,
    event_owners: BTreeMap<(ServiceKey, u16), HandleId>,
    field_owners: BTreeMap<(ServiceKey, u16), HandleId>,
    subscribers_by_event: BTreeMap<(ServiceKey, u16), BTreeSet<HandleId>>,
    providers_by_service: BTreeMap<ServiceKey, BTreeMap<SessionId, BTreeSet<HandleId>>>,
    provider_counts: BTreeMap<ServiceKey, usize>,
    use_counts: BTreeMap<ServiceKey, usize>,
    local_interest_counts: BTreeMap<ServiceKey, usize>,
    local_subscription_counts: BTreeMap<ServiceKey, usize>,
    group_demands: BTreeMap<ServiceKey, BTreeMap<u16, GroupDemandEntry>>,

    provider_periods: BTreeMap<(SessionId, ServiceKey), ProvidePeriod>,
    local_offers: BTreeMap<ServiceKey, LocalOfferPeriod>,
    service_incarnations: BTreeMap<ServiceKey, ServiceIncarnation>,
    live_services: BTreeSet<ServiceKey>,
    suspended_services: BTreeSet<ServiceKey>,
    service_interests: BTreeMap<ServiceKey, RemoteInterestPeriod>,
    service_subscription_periods: BTreeMap<ServiceKey, SubscriptionPeriod>,

    found: BTreeMap<ServiceKey, u32>,
    discovery: BTreeMap<ServiceKey, bool>,
    transport_ready: BTreeMap<ServiceKey, bool>,
    offline: bool,
    paused: bool,
}

impl DomainTable {
    fn is_empty(&self) -> bool {
        !self.offline
            && !self.paused
            && self.effective_event_groups.is_empty()
            && self.method_owners.is_empty()
            && self.event_owners.is_empty()
            && self.field_owners.is_empty()
            && self.subscribers_by_event.is_empty()
            && self.providers_by_service.is_empty()
            && self.provider_counts.is_empty()
            && self.use_counts.is_empty()
            && self.local_interest_counts.is_empty()
            && self.local_subscription_counts.is_empty()
            && self.group_demands.is_empty()
            && self.provider_periods.is_empty()
            && self.local_offers.is_empty()
            && self.service_incarnations.is_empty()
            && self.live_services.is_empty()
            && self.suspended_services.is_empty()
            && self.service_interests.is_empty()
            && self.service_subscription_periods.is_empty()
            && self.found.is_empty()
            && self.discovery.is_empty()
            && self.transport_ready.is_empty()
    }

    fn clear_domain_state(&mut self) -> (usize, bool) {
        let removed_found = self.found.len();
        let was_paused = self.paused;
        self.offline = false;
        self.paused = false;
        self.discovery.clear();
        self.transport_ready.clear();
        self.found.clear();
        self.service_incarnations.clear();
        self.suspended_services.clear();
        self.live_services.clear();
        self.service_interests.clear();
        self.service_subscription_periods.clear();
        self.group_demands.clear();
        self.effective_event_groups.clear();
        (removed_found, was_paused)
    }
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
pub struct ServiceRegistry<H = ()> {
    next_provide_period: u64,
    next_local_offer_period: u64,
    next_incarnation: u64,
    next_interest_period: u64,
    next_subscription_period: u64,
    next_group_demand_period: u64,
    max_discovered: usize,
    found_count: usize,

    sessions: BTreeMap<SessionId, SessionEntry>,
    registrations: BTreeMap<HandleId, Registration<H>>,
    session_handles: BTreeMap<SessionId, BTreeSet<HandleId>>,

    /// Two-layer per-domain tables keyed by domain name -> `Copy` `ServiceKey`.
    domains: BTreeMap<String, DomainTable>,

    // Access tokens and their child subscriptions (BTreeMap -> deterministic P1 order).
    access_tokens: BTreeMap<HandleId, AccessTokenState>,
    access_children: BTreeMap<HandleId, HandleId>,

    // Subscription status & local initial delivery tracking.
    subscription_states: BTreeMap<HandleId, SubscriptionStatus>,
    local_subscription_periods: BTreeMap<HandleId, LocalOfferPeriod>,
    network_active: BTreeMap<HandleId, BTreeSet<u16>>,
}

impl<H> Default for ServiceRegistry<H> {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

impl<H> ServiceRegistry<H> {
    pub fn new(max_discovered: usize) -> Self {
        Self {
            next_provide_period: 1,
            next_local_offer_period: 1,
            next_incarnation: 1,
            next_interest_period: 1,
            next_subscription_period: 1,
            next_group_demand_period: 1,
            max_discovered,
            found_count: 0,
            sessions: BTreeMap::new(),
            registrations: BTreeMap::new(),
            session_handles: BTreeMap::new(),
            domains: BTreeMap::new(),
            access_tokens: BTreeMap::new(),
            access_children: BTreeMap::new(),
            subscription_states: BTreeMap::new(),
            local_subscription_periods: BTreeMap::new(),
            network_active: BTreeMap::new(),
        }
    }

    #[inline]
    fn domain(&self, name: &str) -> Option<&DomainTable> {
        self.domains.get(name)
    }

    #[inline]
    fn domain_mut(&mut self, name: &str) -> &mut DomainTable {
        if !self.domains.contains_key(name) {
            self.domains.insert(name.to_owned(), DomainTable::default());
        }
        self.domains.get_mut(name).expect("inserted domain table")
    }

    #[inline]
    fn prune_domain_if_empty(&mut self, name: &str) {
        if self.domains.get(name).is_some_and(DomainTable::is_empty) {
            self.domains.remove(name);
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
            .or_insert_with(|| {
                let mut by_domain_contracts: BTreeMap<
                    String,
                    BTreeMap<ServiceKey, DeclaredServiceContract>,
                > = BTreeMap::new();
                for (key, contract) in provided_contracts {
                    by_domain_contracts
                        .entry(key.domain)
                        .or_default()
                        .insert(key.service, contract);
                }
                let mut by_domain_groups: BTreeMap<
                    String,
                    BTreeMap<ServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
                > = BTreeMap::new();
                for (key, groups) in event_groups {
                    by_domain_groups
                        .entry(key.domain)
                        .or_default()
                        .insert(key.service, groups);
                }
                SessionEntry {
                    alive: true,
                    role,
                    provided_contracts: by_domain_contracts,
                    event_groups: by_domain_groups,
                }
            });
    }
}

#[cfg(test)]
#[path = "../internal_tests/service_tests/mod.rs"]
mod tests;

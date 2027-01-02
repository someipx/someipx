use super::ServiceRegistry;
use super::types::{
    FieldSpec, LifetimeKey, Registration, RegistrationKind, ServiceAction, ServiceRef,
    SubscriptionStatus, TokenEndReason,
};
use crate::id::{
    DomainServiceKey, HandleId, ProvidePeriod, RemoteInterestPeriod, ServiceKey, SessionId,
};
use std::collections::{BTreeMap, BTreeSet};

impl<H> ServiceRegistry<H> {
    /// Recompute complete local Offers and emit `LifetimeStarted` / `LifetimeEnded`.
    pub(super) fn refresh_local_offers(&mut self, actions: &mut Vec<ServiceAction>) {
        let mut current: BTreeSet<(String, ServiceKey)> = BTreeSet::new();
        for (domain, dt) in &self.domains {
            for &service in dt.providers_by_service.keys() {
                if self.compute_local_available(ServiceRef::new(domain, service)) {
                    current.insert((domain.clone(), service));
                }
            }
        }
        let mut lost: Vec<(String, ServiceKey)> = Vec::new();
        for (domain, dt) in &self.domains {
            for &service in dt.local_offers.keys() {
                if !current.iter().any(|(d, s)| d == domain && *s == service) {
                    lost.push((domain.clone(), service));
                }
            }
        }
        for (domain, service) in lost {
            if let Some(period) = self
                .domains
                .get_mut(&domain)
                .and_then(|dt| dt.local_offers.remove(&service))
            {
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::LocalOffer(
                    period,
                )));
            }
            // If subscriptions exist while transitioning from local back to remote,
            // assign a fresh SubscriptionPeriod so no prior state can be inherited.
            self.refresh_subscription_period_for_service(ServiceRef::new(&domain, service));
            self.prune_domain_if_empty(&domain);
        }
        for (domain, service) in current {
            if !self.local_available(ServiceRef::new(&domain, service)) {
                let period = self.alloc_local_offer_period();
                self.domain_mut(&domain)
                    .local_offers
                    .insert(service, period);
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::LocalOffer(
                    period,
                )));
                // Remote subscription lifecycle ends while locally offered.
                self.clear_subscription_periods_for_service(ServiceRef::new(&domain, service));
            }
        }
    }

    fn clear_subscription_periods_for_service(&mut self, svc: ServiceRef<'_>) {
        if let Some(dt) = self.domains.get_mut(svc.domain) {
            dt.service_subscription_periods.remove(&svc.service);
            if let Some(groups) = dt.group_demands.get_mut(&svc.service) {
                for entry in groups.values_mut() {
                    entry.period_raw = 0;
                }
            }
        }
    }

    fn refresh_subscription_period_for_service(&mut self, svc: ServiceRef<'_>) {
        if self.local_available(svc) {
            self.clear_subscription_periods_for_service(svc);
            return;
        }
        let sub_count = self
            .domain(svc.domain)
            .and_then(|dt| dt.local_subscription_counts.get(&svc.service).copied())
            .unwrap_or(0);
        if sub_count > 0 {
            let needs_period = self
                .domain(svc.domain)
                .is_none_or(|dt| !dt.service_subscription_periods.contains_key(&svc.service));
            if needs_period {
                let period = self.alloc_subscription_period();
                self.domain_mut(svc.domain)
                    .service_subscription_periods
                    .insert(svc.service, period);
            }
            // Assign fresh demand periods inline inside existing `GroupDemandEntry`
            // slots (zero heap allocation during local-to-remote transition).
            let groups: Vec<u16> = self
                .domain(svc.domain)
                .and_then(|dt| dt.group_demands.get(&svc.service))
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
                    .domains
                    .get_mut(svc.domain)
                    .and_then(|dt| dt.group_demands.get_mut(&svc.service))
                    .and_then(|by_group| by_group.get_mut(&group))
                {
                    entry.period_raw = period.raw();
                }
            }
        } else {
            self.clear_subscription_periods_for_service(svc);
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
        self.end_inactive_provider_periods(actions);
        self.reconcile_service_incarnations();
        self.invalidate_stale_access_tokens(removed_handles_out, actions);
        // Prune retired service incarnations when zero live providers and zero uses remain.
        let mut empty_domains = Vec::new();
        for (domain, dt) in &mut self.domains {
            let live = &dt.live_services;
            let uses = &dt.use_counts;
            dt.service_incarnations
                .retain(|service, _| live.contains(service) || uses.contains_key(service));
            if dt.is_empty() {
                empty_domains.push(domain.clone());
            }
        }
        for domain in empty_domains {
            self.domains.remove(&domain);
        }
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
    }

    fn end_inactive_provider_periods(&mut self, actions: &mut Vec<ServiceAction>) {
        let mut ended_providers: Vec<(String, SessionId, ServiceKey, ProvidePeriod)> = Vec::new();
        for (domain, dt) in &self.domains {
            for (&(owner, service), &period) in &dt.provider_periods {
                let active = dt
                    .providers_by_service
                    .get(&service)
                    .and_then(|by_owner| by_owner.get(&owner))
                    .is_some_and(|handles| !handles.is_empty());
                if !active {
                    ended_providers.push((domain.clone(), owner, service, period));
                }
            }
        }
        for (domain, owner, service, period) in ended_providers {
            if let Some(dt) = self.domains.get_mut(&domain) {
                dt.provider_periods.remove(&(owner, service));
            }
            self.prune_domain_if_empty(&domain);
            actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Provide(period)));
        }
    }

    fn reconcile_service_incarnations(&mut self) {
        let mut newly_live: Vec<(String, ServiceKey)> = Vec::new();
        for (domain, dt) in &mut self.domains {
            // Retain suspended services only while at least one Use registration remains.
            let uses = &dt.use_counts;
            dt.suspended_services
                .retain(|service| uses.contains_key(service));

            let current_provided: BTreeSet<ServiceKey> = dt
                .providers_by_service
                .iter()
                .filter(|(_, by_owner)| !by_owner.is_empty())
                .map(|(&s, _)| s)
                .collect();
            let effectively_offline = dt.offline || dt.paused;
            for &service in &current_provided {
                if !dt.live_services.contains(&service) {
                    newly_live.push((domain.clone(), service));
                }
                if !effectively_offline {
                    dt.suspended_services.remove(&service);
                }
            }
            let suspended = &dt.suspended_services;
            dt.live_services.retain(|service| {
                current_provided.contains(service) || suspended.contains(service)
            });
            dt.live_services.extend(current_provided);
        }
        for (domain, service) in newly_live {
            let inc = self.alloc_incarnation();
            if let Some(dt) = self.domains.get_mut(&domain) {
                dt.service_incarnations.insert(service, inc);
            }
        }
    }

    fn invalidate_stale_access_tokens(
        &mut self,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) {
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
    }

    /// Deterministically terminate one service access token and all of its child
    /// subscriptions in ascending `HandleId` order.
    pub(super) fn end_access_token(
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
        let mut current: BTreeMap<String, BTreeSet<ServiceKey>> = BTreeMap::new();
        for (domain, dt) in &self.domains {
            for (&service, &count) in &dt.local_interest_counts {
                if count > 0 {
                    current.entry(domain.clone()).or_default().insert(service);
                }
            }
        }
        for svc in active_remote_call_services {
            current
                .entry(svc.domain.clone())
                .or_default()
                .insert(svc.service);
        }

        let mut changed = false;
        let mut ended: Vec<(DomainServiceKey, RemoteInterestPeriod)> = Vec::new();
        for (domain, dt) in &self.domains {
            let active_in_domain = current.get(domain);
            for (&service, &period) in &dt.service_interests {
                if !active_in_domain.is_some_and(|set| set.contains(&service)) {
                    ended.push((ServiceRef::new(domain, service).to_owned(), period));
                }
            }
        }
        for (service, period) in ended {
            if let Some(dt) = self.domains.get_mut(&service.domain) {
                dt.service_interests.remove(&service.service);
                dt.transport_ready.remove(&service.service);
            }
            self.prune_domain_if_empty(&service.domain);
            actions.push(ServiceAction::RemoteInterestEnded { service, period });
            changed = true;
        }
        for (domain, services) in current {
            for service in services {
                if self
                    .service_interest(ServiceRef::new(&domain, service))
                    .is_none()
                {
                    let period = self.alloc_interest_period();
                    self.domain_mut(&domain)
                        .service_interests
                        .insert(service, period);
                    changed = true;
                }
            }
        }
        self.prune_network_service_state(live_contract_services);
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
    }

    /// Prune discovery and transport-readiness state for services with no live
    /// registrations, no discovered cache entry, and no live session contract.
    pub(super) fn prune_network_service_state(
        &mut self,
        live_contract_services: &BTreeSet<DomainServiceKey>,
    ) {
        if !self.has_network_state() {
            return;
        }
        let mut retained: BTreeMap<&str, BTreeSet<ServiceKey>> = BTreeMap::new();
        for reg in self.registrations.values() {
            if let Some(s) = reg.kind.service() {
                retained
                    .entry(s.domain.as_str())
                    .or_default()
                    .insert(s.service);
            }
        }
        for s in live_contract_services {
            retained
                .entry(s.domain.as_str())
                .or_default()
                .insert(s.service);
        }
        let mut empty_domains = Vec::new();
        for (domain, dt) in &mut self.domains {
            let keep = retained.get(domain.as_str());
            let found = &dt.found;
            dt.discovery
                .retain(|s, _| found.contains_key(s) || keep.is_some_and(|set| set.contains(s)));
            dt.transport_ready
                .retain(|s, _| found.contains_key(s) || keep.is_some_and(|set| set.contains(s)));
            if dt.is_empty() {
                empty_domains.push(domain.clone());
            }
        }
        for domain in empty_domains {
            self.domains.remove(&domain);
        }
    }

    /// Emit `ServiceStateChanged`, update local/waiting subscription statuses,
    /// and schedule local Field initial value deliveries for `service`.
    pub fn notify_service<'a>(
        &mut self,
        service: impl Into<ServiceRef<'a>>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let svc = service.into();
        let up = self.available(svc) && !self.domain_effectively_offline(svc.domain);
        actions.push(ServiceAction::ServiceStateChanged {
            service: svc.to_owned(),
            discovered: up,
        });
        let local = self.local_available(svc);
        let subscriptions: Vec<(HandleId, SessionId)> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                matches!(&reg.kind, RegistrationKind::Subscribe { service: k, .. } if k == &svc)
                    .then_some((handle, reg.owner))
            })
            .collect();
        for (handle, owner) in subscriptions {
            let state = if local {
                SubscriptionStatus::Active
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
    pub(super) fn deliver_local_initial(
        &mut self,
        subscription: HandleId,
        actions: &mut Vec<ServiceAction>,
    ) {
        let Some(Registration {
            owner,
            kind: RegistrationKind::Subscribe {
                service, events, ..
            },
            ..
        }) = self.registrations.get(&subscription)
        else {
            return;
        };
        if !self.local_available(service) || !self.scoped_subscription_available(subscription) {
            return;
        }
        let Some(period) = self.local_offer_period(service) else {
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
}

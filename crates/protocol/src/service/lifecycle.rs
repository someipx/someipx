use super::ServiceRegistry;
use super::types::{
    FieldSpec, LifetimeKey, Registration, RegistrationKind, ServiceAction, SubscriptionStatus,
    TokenEndReason,
};
use crate::id::{DomainServiceKey, HandleId, ProvidePeriod, RemoteInterestPeriod, SessionId};
use std::collections::BTreeSet;

impl ServiceRegistry {
    /// Recompute complete local Offers and emit `LifetimeStarted` / `LifetimeEnded`.
    pub(super) fn refresh_local_offers(&mut self, actions: &mut Vec<ServiceAction>) {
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
        self.end_inactive_provider_periods(actions);
        self.reconcile_service_incarnations();
        self.invalidate_stale_access_tokens(removed_handles_out, actions);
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

    fn end_inactive_provider_periods(&mut self, actions: &mut Vec<ServiceAction>) {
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
    }

    fn reconcile_service_incarnations(&mut self) {
        // Retain suspended services only while at least one Use registration remains.
        self.suspended_services
            .retain(|service| self.use_counts.contains_key(service));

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
    pub(super) fn prune_network_service_state(
        &mut self,
        live_contract_services: &BTreeSet<DomainServiceKey>,
    ) {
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
}

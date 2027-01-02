use super::ServiceRegistry;
use super::types::{
    GroupDemandEntry, Registration, RegistrationKind, ServiceAction, ServiceRef, SessionRole,
    SubscriptionStatus,
};
use crate::id::{DomainServiceKey, EventgroupDemandPeriod, HandleId, SessionId};
use std::collections::{BTreeMap, BTreeSet};

impl<H> ServiceRegistry<H> {
    /// Update the authoritative effective-configuration Event-to-Eventgroup
    /// contract map for services routed to this shard (covering both platform
    /// configuration and dynamically attached application configurations) and
    /// reconcile all live `Subscribe` handles against the new mapping atomically.
    pub fn set_effective_event_groups(
        &mut self,
        event_groups: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let existing_domains: Vec<String> = self.domains.keys().cloned().collect();
        for domain in &existing_domains {
            if let Some(dt) = self.domains.get_mut(domain) {
                dt.effective_event_groups.clear();
            }
        }
        for (service, map) in event_groups {
            self.domain_mut(&service.domain)
                .effective_event_groups
                .insert(service.service, map);
        }
        for domain in &existing_domains {
            self.prune_domain_if_empty(domain);
        }
        let subscribe_handles: Vec<HandleId> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                matches!(reg.kind, RegistrationKind::Subscribe { .. }).then_some(handle)
            })
            .collect();
        let mut changed = false;
        for handle in subscribe_handles {
            self.reconcile_subscription_groups(handle, &mut changed, actions);
        }
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
    }

    fn reconcile_subscription_groups(
        &mut self,
        handle: HandleId,
        changed: &mut bool,
        actions: &mut Vec<ServiceAction>,
    ) {
        let Some((owner, service, events, old_groups)) =
            self.registrations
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
            return;
        };
        let target_groups = self.resolve_subscription_groups(owner, &service, &events);
        let removed: BTreeSet<u16> = old_groups.difference(&target_groups).copied().collect();
        let added: BTreeSet<u16> = target_groups.difference(&old_groups).copied().collect();
        if !removed.is_empty() {
            self.apply_removed_subscription_groups(handle, owner, &service, &removed, actions);
            *changed = true;
        }
        if !added.is_empty() {
            if let Some(Registration {
                kind: RegistrationKind::Subscribe { groups, .. },
                ..
            }) = self.registrations.get_mut(&handle)
            {
                groups.extend(added.iter().copied());
            }
            let is_local_owner = self
                .sessions
                .get(&owner)
                .is_some_and(|s| matches!(s.role, SessionRole::Local));
            if is_local_owner {
                self.increment_group_demands(&service, &added);
            }
            *changed = true;
        }
    }

    fn apply_removed_subscription_groups(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: &DomainServiceKey,
        removed: &BTreeSet<u16>,
        actions: &mut Vec<ServiceAction>,
    ) {
        if let Some(Registration {
            kind: RegistrationKind::Subscribe { groups, .. },
            ..
        }) = self.registrations.get_mut(&handle)
        {
            for &group in removed {
                groups.remove(&group);
            }
        }
        let is_local_owner = self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        if is_local_owner {
            self.decrement_group_demands(service, removed);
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
                    let ev_groups =
                        self.resolve_subscription_groups(owner, service, &BTreeSet::from([*ev]));
                    ev_groups.iter().any(|g| remaining_groups.contains(g))
                })
                .collect();
            if keep_events.is_empty() {
                self.network_active.remove(&handle);
            } else {
                self.network_active.insert(handle, keep_events);
            }
        }
        if !self.local_available(service)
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
    }

    pub(super) fn increment_group_demands<'a>(
        &mut self,
        service: impl Into<ServiceRef<'a>>,
        groups: &BTreeSet<u16>,
    ) {
        if groups.is_empty() {
            return;
        }
        let svc = service.into();
        let local_avail = self.local_available(svc);
        for &group in groups {
            let exists = self
                .domain(svc.domain)
                .and_then(|dt| dt.group_demands.get(&svc.service))
                .is_some_and(|m| m.contains_key(&group));
            if exists {
                if let Some(entry) = self
                    .domains
                    .get_mut(svc.domain)
                    .and_then(|dt| dt.group_demands.get_mut(&svc.service))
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
                self.domain_mut(svc.domain)
                    .group_demands
                    .entry(svc.service)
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

    pub(super) fn decrement_group_demands<'a>(
        &mut self,
        service: impl Into<ServiceRef<'a>>,
        groups: &BTreeSet<u16>,
    ) {
        if groups.is_empty() {
            return;
        }
        let svc = service.into();
        if let Some(dt) = self.domains.get_mut(svc.domain) {
            let remove_service = if let Some(by_group) = dt.group_demands.get_mut(&svc.service) {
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
                dt.group_demands.remove(&svc.service);
            }
        }
        self.prune_domain_if_empty(svc.domain);
    }

    /// Derive the normalized Eventgroup set for `(owner, service, events)` from
    /// the shard's authoritative effective configuration mapping or, when no
    /// effective mapping covers `service`, the owner session's declared contract.
    /// Never recursively expands sibling events in those groups and never depends
    /// on accidental unrelated sessions.
    pub fn resolve_subscription_groups<'a>(
        &self,
        owner: SessionId,
        service: impl Into<ServiceRef<'a>>,
        events: &BTreeSet<u16>,
    ) -> BTreeSet<u16> {
        let svc = service.into();
        let map = self
            .domain(svc.domain)
            .and_then(|dt| dt.effective_event_groups.get(&svc.service))
            .or_else(|| {
                self.sessions
                    .get(&owner)
                    .and_then(|s| s.event_groups_for(svc))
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

    /// Return the authoritative continuous demand period for `(service, group)`.
    ///
    /// Returns `None` when demand is zero or while the service is locally offered.
    #[inline]
    pub fn eventgroup_demand_period<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        group: u16,
    ) -> Option<EventgroupDemandPeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.group_demands.get(&svc.service))
            .and_then(|groups| groups.get(&group))
            .and_then(|entry| entry.period())
    }

    /// Return all active continuous Eventgroup demand periods for `service` in
    /// canonical ascending group order.
    pub fn service_group_demand_periods<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> BTreeMap<u16, EventgroupDemandPeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.group_demands.get(&svc.service))
            .map(|groups| {
                groups
                    .iter()
                    .filter_map(|(&group, entry)| entry.period().map(|p| (group, p)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Return the current local subscription demand count for `(service, group)`.
    #[cfg(test)]
    #[inline]
    pub(super) fn eventgroup_demand_count<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        group: u16,
    ) -> usize {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.group_demands.get(&svc.service))
            .and_then(|groups| groups.get(&group))
            .map_or(0, |entry| entry.count)
    }
}

use super::ServiceRegistry;
use super::types::{
    GroupDemandEntry, Registration, RegistrationKind, ServiceAction, SessionRole,
    SubscriptionGroupUpdate, SubscriptionStatus,
};
use crate::id::{DomainServiceKey, EventgroupDemandPeriod, HandleId, SessionId};
use std::collections::{BTreeMap, BTreeSet};

impl ServiceRegistry {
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
            if let Some(update) = self.reconcile_subscription_groups(handle, &mut changed, actions)
            {
                pending_additions.push(update);
            }
        }
        if changed {
            actions.push(ServiceAction::ControlChanged);
        }
        pending_additions
    }

    fn reconcile_subscription_groups(
        &mut self,
        handle: HandleId,
        changed: &mut bool,
        actions: &mut Vec<ServiceAction>,
    ) -> Option<SubscriptionGroupUpdate> {
        let (owner, service, events, old_groups) =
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
                })?;
        let target_groups = self.resolve_subscription_groups(owner, &service, &events);
        let removed: BTreeSet<u16> = old_groups.difference(&target_groups).copied().collect();
        let added: BTreeSet<u16> = target_groups.difference(&old_groups).copied().collect();
        if !removed.is_empty() {
            self.apply_removed_subscription_groups(handle, owner, &service, &removed, actions);
            *changed = true;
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
            return Some(SubscriptionGroupUpdate {
                handle,
                service,
                added_groups: added,
            });
        }
        if self.unadmitted_events.remove(&handle).is_some()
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
            *changed = true;
        }
        None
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
    pub(super) fn event_network_admitted(&self, handle: HandleId, event_id: u16) -> bool {
        self.unadmitted_events
            .get(&handle)
            .is_none_or(|blocked| !blocked.contains(&event_id))
    }

    pub(super) fn increment_group_demands(
        &mut self,
        service: &DomainServiceKey,
        groups: &BTreeSet<u16>,
    ) {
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

    pub(super) fn decrement_group_demands(
        &mut self,
        service: &DomainServiceKey,
        groups: &BTreeSet<u16>,
    ) {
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
    pub(super) fn eventgroup_demand_count(&self, service: &DomainServiceKey, group: u16) -> usize {
        self.group_demands
            .get(service)
            .and_then(|groups| groups.get(&group))
            .map_or(0, |entry| entry.count)
    }
}

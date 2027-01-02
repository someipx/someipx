use super::ServiceRegistry;
use super::types::{
    DomainRevokeReason, RegistrationKind, RemoteCallFailReason, ServiceAction, ServiceError,
    SubscriptionStatus, TokenEndReason,
};
use crate::id::{DomainServiceKey, HandleId, SessionId};
use std::collections::BTreeSet;

impl ServiceRegistry {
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
}

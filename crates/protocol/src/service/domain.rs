use super::ServiceRegistry;
use super::types::{
    DomainRevokeReason, RegistrationKind, RemoteCallFailReason, ServiceAction, ServiceError,
    ServiceRef, SubscriptionStatus, TokenEndReason,
};
use crate::id::{DomainServiceKey, HandleId, SessionId};
use std::collections::BTreeSet;

impl<H> ServiceRegistry<H> {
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
        let previous = self.found_minor(&service);
        let mut delta = 0isize;
        if available {
            if previous == Some(minor) {
                return Ok(0);
            }
            if previous.is_none()
                && (!external_cache_admitted || self.found_count >= self.max_discovered)
            {
                return Err(ServiceError::DiscoveryCacheFull);
            }
            if let Some(prev_minor) = previous {
                if self.discovery_flag(&service) == Some(true) {
                    self.discovery_status(
                        service.clone(),
                        false,
                        active_remote_call_services,
                        live_contract_services,
                        removed_handles_out,
                        actions,
                    );
                }
                self.domain_mut(&service.domain)
                    .found
                    .insert(service.service, minor);
                self.emit_discovered_event(&service, prev_minor, false, actions);
            } else {
                self.domain_mut(&service.domain)
                    .found
                    .insert(service.service, minor);
                self.found_count += 1;
                delta = 1;
            }
        } else {
            if previous != Some(minor) {
                return Ok(0);
            }
            if self.discovery_flag(&service) == Some(true) {
                self.discovery_status(
                    service.clone(),
                    false,
                    active_remote_call_services,
                    live_contract_services,
                    removed_handles_out,
                    actions,
                );
            }
            if self
                .domains
                .get_mut(&service.domain)
                .and_then(|dt| dt.found.remove(&service.service))
                .is_some()
            {
                self.found_count = self.found_count.saturating_sub(1);
                delta = -1;
                self.prune_domain_if_empty(&service.domain);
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
        let previous = self
            .domain_mut(&service.domain)
            .discovery
            .insert(service.service, discovered);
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
            self.domain_mut(&service.domain)
                .service_incarnations
                .insert(service.service, inc);
            self.reconcile_lifecycle(
                active_remote_call_services,
                live_contract_services,
                removed_handles_out,
                actions,
            );
        }
        if !discovered {
            self.domain_mut(&service.domain)
                .transport_ready
                .insert(service.service, false);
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
        let local_avail = self.local_available(&service);
        actions.push(ServiceAction::ServiceStateChanged {
            discovered: discovered || local_avail,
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
            && self.discovery_flag(&service) != Some(false)
            && !self.domain_effectively_offline(&service.domain);
        if self.transport_ready_flag(&service) == Some(effective_ready) {
            return;
        }
        let before = self.ready(&service, connection_healthy);
        self.domain_mut(&service.domain)
            .transport_ready
            .insert(service.service, effective_ready);
        if before == self.ready(&service, connection_healthy) {
            return;
        }
        let discovered = self.local_available(&service)
            || self
                .discovery_flag(&service)
                .unwrap_or_else(|| self.available(&service));
        actions.push(ServiceAction::ServiceStateChanged {
            service,
            discovered,
        });
        actions.push(ServiceAction::ControlChanged);
    }

    /// Return all known services belonging to `domain` in canonical order.
    pub fn domain_services(&self, domain: &str) -> BTreeSet<DomainServiceKey> {
        let mut out = BTreeSet::new();
        if let Some(dt) = self.domain(domain) {
            for &service in dt.discovery.keys().chain(dt.transport_ready.keys()) {
                out.insert(ServiceRef::new(domain, service).to_owned());
            }
        }
        for reg in self.registrations.values() {
            if let Some(s) = reg.kind.service()
                && s.domain == domain
            {
                out.insert(s.clone());
            }
        }
        out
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
        if let Some(dt) = self.domains.get_mut(domain) {
            dt.suspended_services
                .extend(dt.live_services.iter().copied());
            for ready in dt.transport_ready.values_mut() {
                *ready = false;
            }
        }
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
        let was_offline = self.domain_offline(domain);
        let changed = was_offline == online;
        if online {
            if was_offline {
                let is_paused = if let Some(dt) = self.domains.get_mut(domain) {
                    dt.offline = false;
                    if !dt.paused {
                        let providers = &dt.providers_by_service;
                        dt.suspended_services.retain(|s| {
                            providers.get(s).is_none_or(|by_owner| by_owner.is_empty())
                        });
                    }
                    dt.paused
                } else {
                    false
                };
                if !is_paused {
                    for service in self.domain_services(domain) {
                        let discovered = self.available(&service);
                        actions.push(ServiceAction::ServiceStateChanged {
                            service,
                            discovered,
                        });
                    }
                    actions.push(ServiceAction::ControlChanged);
                }
                self.prune_domain_if_empty(domain);
            }
            return changed;
        }
        self.domain_mut(domain).offline = true;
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
        let dt = self.domain_mut(domain);
        if dt.paused {
            return false;
        }
        dt.paused = true;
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
        let Some(dt) = self.domains.get_mut(domain) else {
            return (false, true);
        };
        if !dt.paused {
            return (false, !dt.offline);
        }
        dt.paused = false;
        let online = !dt.offline;
        if online {
            let providers = &dt.providers_by_service;
            dt.suspended_services
                .retain(|s| providers.get(s).is_none_or(|by_owner| by_owner.is_empty()));
            for service in self.domain_services(domain) {
                let discovered = self.available(&service);
                actions.push(ServiceAction::ServiceStateChanged {
                    service,
                    discovered,
                });
            }
        }
        self.prune_domain_if_empty(domain);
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
        let (removed_found, was_paused) = if let Some(dt) = self.domains.get_mut(domain) {
            let res = dt.clear_domain_state();
            self.found_count = self.found_count.saturating_sub(res.0);
            res
        } else {
            (0, false)
        };
        self.prune_domain_if_empty(domain);
        (removed_found, was_paused)
    }
}

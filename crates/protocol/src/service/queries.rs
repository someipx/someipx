use super::ServiceRegistry;
use super::types::{
    AccessTokenState, FieldSpec, MinorResolution, Registration, RegistrationKind, ServiceError,
    SessionRole, SubscriptionStatus,
};
use crate::id::{
    DomainServiceKey, HandleId, LocalOfferPeriod, ProvidePeriod, RemoteInterestPeriod,
    ServiceIncarnation, SessionId, SubscriptionPeriod,
};
use std::collections::{BTreeMap, BTreeSet};

impl ServiceRegistry {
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
    pub(super) fn is_local_session(&self, session: SessionId) -> bool {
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
}

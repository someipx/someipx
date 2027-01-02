use super::ServiceRegistry;
use super::types::{
    AccessTokenState, FieldSpec, MinorResolution, Registration, RegistrationKind, ServiceError,
    ServiceRef, SessionRole, SubscriptionStatus,
};
use crate::id::{
    DomainServiceKey, HandleId, LocalOfferPeriod, ProvidePeriod, RemoteInterestPeriod,
    ServiceIncarnation, SessionId, SubscriptionPeriod,
};
use std::collections::{BTreeMap, BTreeSet};

impl<H> ServiceRegistry<H> {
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
                self.service_interest(service) == Some(*period)
            }
            _ => true,
        }
    }

    /// Returns whether `owner` currently holds an active Provide declaration for `service`.
    pub fn is_provider<'a>(&self, owner: SessionId, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        let Some(entry) = self.sessions.get(&owner) else {
            return false;
        };
        if !entry.alive || !self.proxy_interest_current(owner) {
            return false;
        }
        if let SessionRole::RemoteProxy { service: bound, .. } = &entry.role
            && bound != &svc
        {
            return false;
        }
        self.domain(svc.domain)
            .and_then(|dt| dt.providers_by_service.get(&svc.service))
            .and_then(|by_owner| by_owner.get(&owner))
            .is_some_and(|handles| !handles.is_empty())
    }

    #[inline]
    pub fn domain_offline(&self, domain: &str) -> bool {
        self.domain(domain).is_some_and(|dt| dt.offline)
    }

    #[inline]
    pub fn domain_paused(&self, domain: &str) -> bool {
        self.domain(domain).is_some_and(|dt| dt.paused)
    }

    #[inline]
    pub fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.domain(domain)
            .is_some_and(|dt| dt.offline || dt.paused)
    }

    #[inline]
    pub fn offline_domains(&self) -> impl Iterator<Item = &str> {
        self.domains
            .iter()
            .filter_map(|(name, dt)| dt.offline.then_some(name.as_str()))
    }

    #[inline]
    pub fn paused_domains(&self) -> impl Iterator<Item = &str> {
        self.domains
            .iter()
            .filter_map(|(name, dt)| dt.paused.then_some(name.as_str()))
    }

    #[inline]
    pub fn service_incarnation<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<ServiceIncarnation> {
        let svc = service.into();
        let dt = self.domain(svc.domain)?;
        dt.live_services
            .contains(&svc.service)
            .then(|| dt.service_incarnations.get(&svc.service).copied())
            .flatten()
    }

    #[inline]
    pub fn local_offer_period<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<LocalOfferPeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.local_offers.get(&svc.service).copied())
    }

    #[inline]
    pub fn local_available<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        self.domain(svc.domain)
            .is_some_and(|dt| dt.local_offers.contains_key(&svc.service))
    }

    #[inline]
    pub fn offered_services(&self) -> Vec<(DomainServiceKey, LocalOfferPeriod)> {
        self.local_offers()
            .map(|(svc, period)| (svc.to_owned(), period))
            .collect()
    }

    #[inline]
    pub fn local_offers(&self) -> impl Iterator<Item = (ServiceRef<'_>, LocalOfferPeriod)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.local_offers
                .iter()
                .map(move |(&service, &period)| (ServiceRef::new(domain, service), period))
        })
    }

    #[inline]
    pub fn provider_period<'a>(
        &self,
        owner: SessionId,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<ProvidePeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.provider_periods.get(&(owner, svc.service)).copied())
    }

    #[inline]
    pub fn provider_periods(
        &self,
    ) -> impl Iterator<Item = (SessionId, ServiceRef<'_>, ProvidePeriod)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.provider_periods
                .iter()
                .map(move |(&(owner, service), &period)| {
                    (owner, ServiceRef::new(domain, service), period)
                })
        })
    }

    #[inline]
    pub fn service_interest<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<RemoteInterestPeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.service_interests.get(&svc.service).copied())
    }

    #[inline]
    pub fn service_interests(
        &self,
    ) -> impl Iterator<Item = (ServiceRef<'_>, RemoteInterestPeriod)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.service_interests
                .iter()
                .map(move |(&service, &period)| (ServiceRef::new(domain, service), period))
        })
    }

    #[inline]
    pub fn service_incarnations(
        &self,
    ) -> impl Iterator<Item = (ServiceRef<'_>, ServiceIncarnation)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.service_incarnations
                .iter()
                .map(move |(&service, &inc)| (ServiceRef::new(domain, service), inc))
        })
    }

    #[inline]
    pub fn is_live<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        self.domain(svc.domain)
            .is_some_and(|dt| dt.live_services.contains(&svc.service))
    }

    #[inline]
    pub fn live_services(&self) -> impl Iterator<Item = ServiceRef<'_>> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.live_services
                .iter()
                .map(move |&service| ServiceRef::new(domain, service))
        })
    }

    #[inline]
    pub fn is_suspended<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        self.domain(svc.domain)
            .is_some_and(|dt| dt.suspended_services.contains(&svc.service))
    }

    #[inline]
    pub fn suspended_services(&self) -> impl Iterator<Item = ServiceRef<'_>> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.suspended_services
                .iter()
                .map(move |&service| ServiceRef::new(domain, service))
        })
    }

    #[inline]
    pub fn local_subscription_periods(&self) -> &BTreeMap<HandleId, LocalOfferPeriod> {
        &self.local_subscription_periods
    }

    #[inline]
    pub fn service_subscription_period<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<SubscriptionPeriod> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.service_subscription_periods.get(&svc.service).copied())
    }

    #[inline]
    pub fn registration(&self, handle: HandleId) -> Option<&Registration<H>> {
        self.registrations.get(&handle)
    }

    #[inline]
    pub fn registration_mut(&mut self, handle: HandleId) -> Option<&mut Registration<H>> {
        self.registrations.get_mut(&handle)
    }

    #[inline]
    pub fn meta(&self, handle: HandleId) -> Option<&H> {
        self.registrations.get(&handle).map(|reg| &reg.meta)
    }

    #[inline]
    pub fn meta_mut(&mut self, handle: HandleId) -> Option<&mut H> {
        self.registrations.get_mut(&handle).map(|reg| &mut reg.meta)
    }

    #[inline]
    pub fn registrations(&self) -> &BTreeMap<HandleId, Registration<H>> {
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
    pub fn found_len(&self) -> usize {
        self.found_count
    }

    #[inline]
    pub fn found_minor<'a>(&self, service: impl Into<ServiceRef<'a>>) -> Option<u32> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.found.get(&svc.service).copied())
    }

    #[inline]
    pub fn found(&self) -> impl Iterator<Item = (ServiceRef<'_>, u32)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.found
                .iter()
                .map(move |(&service, &minor)| (ServiceRef::new(domain, service), minor))
        })
    }

    #[inline]
    pub fn discovery_flag<'a>(&self, service: impl Into<ServiceRef<'a>>) -> Option<bool> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.discovery.get(&svc.service).copied())
    }

    #[inline]
    pub fn discovery_entries(&self) -> impl Iterator<Item = (ServiceRef<'_>, bool)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.discovery
                .iter()
                .map(move |(&service, &flag)| (ServiceRef::new(domain, service), flag))
        })
    }

    #[inline]
    pub fn transport_ready_flag<'a>(&self, service: impl Into<ServiceRef<'a>>) -> Option<bool> {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.transport_ready.get(&svc.service).copied())
    }

    #[inline]
    pub fn transport_ready_entries(&self) -> impl Iterator<Item = (ServiceRef<'_>, bool)> {
        self.domains.iter().flat_map(|(domain, dt)| {
            dt.transport_ready
                .iter()
                .map(move |(&service, &flag)| (ServiceRef::new(domain, service), flag))
        })
    }

    #[inline]
    pub fn has_network_state(&self) -> bool {
        self.domains
            .values()
            .any(|dt| !dt.discovery.is_empty() || !dt.transport_ready.is_empty())
    }

    #[inline]
    pub fn provider_count<'a>(&self, service: impl Into<ServiceRef<'a>>) -> usize {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.provider_counts.get(&svc.service).copied())
            .unwrap_or(0)
    }

    #[inline]
    pub fn use_count<'a>(&self, service: impl Into<ServiceRef<'a>>) -> usize {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.use_counts.get(&svc.service).copied())
            .unwrap_or(0)
    }

    #[inline]
    pub fn local_interest_count<'a>(&self, service: impl Into<ServiceRef<'a>>) -> usize {
        let svc = service.into();
        self.domain(svc.domain)
            .and_then(|dt| dt.local_interest_counts.get(&svc.service).copied())
            .unwrap_or(0)
    }

    #[inline]
    pub fn has_uncovered_remote_interests(&self) -> bool {
        self.domains.values().any(|dt| {
            dt.service_interests
                .keys()
                .any(|s| dt.local_interest_counts.get(s).copied().unwrap_or(0) == 0)
        })
    }

    #[inline]
    pub fn registered_method_owner<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        method: u16,
    ) -> Option<(HandleId, SessionId)> {
        let svc = service.into();
        let handle = *self
            .domain(svc.domain)?
            .method_owners
            .get(&(svc.service, method))?;
        let reg = self.registrations.get(&handle)?;
        Some((handle, reg.owner))
    }

    #[inline]
    pub fn registered_method_owner_meta<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        method: u16,
    ) -> Option<(HandleId, SessionId, &H)> {
        let svc = service.into();
        let handle = *self
            .domain(svc.domain)?
            .method_owners
            .get(&(svc.service, method))?;
        let reg = self.registrations.get(&handle)?;
        Some((handle, reg.owner, &reg.meta))
    }

    #[inline]
    pub fn owns_event<'a>(&self, service: impl Into<ServiceRef<'a>>, event: u16) -> bool {
        let svc = service.into();
        self.domain(svc.domain)
            .is_some_and(|dt| dt.event_owners.contains_key(&(svc.service, event)))
    }

    /// Return the owner of an ordinary registered `Event` (excluding `Field`
    /// notifiers, which stay on the centralized path for cached initial values).
    #[inline]
    pub fn registered_event_owner<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        event: u16,
    ) -> Option<(HandleId, SessionId)> {
        let svc = service.into();
        let handle = *self
            .domain(svc.domain)?
            .event_owners
            .get(&(svc.service, event))?;
        let reg = self.registrations.get(&handle)?;
        matches!(reg.kind, RegistrationKind::Event { .. }).then_some((handle, reg.owner))
    }

    /// Return all registered ordinary method IDs owned by `provider` for `service`.
    pub fn provider_methods_for_service<'a>(
        &self,
        provider: SessionId,
        service: impl Into<ServiceRef<'a>>,
    ) -> Vec<u16> {
        let svc = service.into();
        let Some(handles) = self.session_handles.get(&provider) else {
            return Vec::new();
        };
        handles
            .iter()
            .filter_map(|h| match &self.registrations.get(h)?.kind {
                RegistrationKind::Method {
                    service: s, method, ..
                } if s == &svc => Some(*method),
                _ => None,
            })
            .collect()
    }

    /// Return active subscriptions scoped to `token_handle` owned by `owner` for `service`.
    pub fn token_subscriptions<'a>(
        &self,
        owner: SessionId,
        token_handle: HandleId,
        service: impl Into<ServiceRef<'a>>,
    ) -> Vec<(HandleId, Vec<u16>)> {
        let svc = service.into();
        let Some(handles) = self.session_handles.get(&owner) else {
            return Vec::new();
        };
        handles
            .iter()
            .filter_map(|&h| {
                if self.access_children.get(&h) != Some(&token_handle) {
                    return None;
                }
                let reg = self.registrations.get(&h)?;
                if let RegistrationKind::Subscribe {
                    service: s, events, ..
                } = &reg.kind
                    && s == &svc
                {
                    Some((h, events.iter().copied().collect()))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Return all currently eligible local subscription handles for `(service, event)`
    /// matching [`Self::local_publication_recipients`].
    pub fn eligible_local_subscribers<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        event: u16,
    ) -> Vec<HandleId> {
        self.local_publication_recipients(service, event, &[])
            .into_iter()
            .map(|r| r.handle)
            .collect()
    }

    /// Returns whether any alive local session other than `provider` owns a
    /// Provide, Method, Event, or Field registration on `service`.
    pub fn has_other_local_service_owner<'a>(
        &self,
        provider: SessionId,
        service: impl Into<ServiceRef<'a>>,
    ) -> bool {
        let svc = service.into();
        self.registrations.values().any(|reg| {
            reg.owner != provider
                && self.is_local_session(reg.owner)
                && matches!(
                    &reg.kind,
                    RegistrationKind::Provide(s)
                        | RegistrationKind::Method { service: s, .. }
                        | RegistrationKind::Event { service: s, .. }
                        | RegistrationKind::Field { service: s, .. }
                    if s == &svc
                )
        })
    }

    /// Returns all active local Provide handles for `service` in ascending `HandleId` order.
    pub fn local_provide_handles<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
    ) -> Vec<(SessionId, HandleId)> {
        let svc = service.into();
        let mut out = Vec::new();
        if let Some(by_owner) = self
            .domain(svc.domain)
            .and_then(|dt| dt.providers_by_service.get(&svc.service))
        {
            for (&owner, handles) in by_owner {
                if self.is_local_session(owner) && self.is_provider(owner, svc) {
                    for &handle in handles {
                        out.push((owner, handle));
                    }
                }
            }
        }
        out.sort_by_key(|(_, h)| *h);
        out
    }

    fn declared_ordinary_events(&self, owner: SessionId, svc: ServiceRef<'_>) -> bool {
        self.sessions
            .get(&owner)
            .and_then(|s| s.provided_contract(svc))
            .is_some_and(|c| c.has_ordinary_events)
    }

    /// Whether `owner` has at least one capability supporting `service`.
    fn capable(&self, owner: SessionId, svc: ServiceRef<'_>) -> bool {
        let remote_events = self.sessions.get(&owner).is_some_and(|s| {
            matches!(s.role, SessionRole::RemoteProxy { .. })
                && s.provided_contract(svc).is_some_and(|c| c.has_any_events)
        });
        if remote_events || self.declared_ordinary_events(owner, svc) {
            return true;
        }
        self.session_handles.get(&owner).is_some_and(|handles| {
            handles.iter().any(|h| {
                self.registrations.get(h).is_some_and(|r| match &r.kind {
                    RegistrationKind::Method { service: k, .. }
                    | RegistrationKind::Event { service: k, .. } => k == &svc,
                    RegistrationKind::Field {
                        service: k,
                        spec,
                        initialized,
                        ..
                    } => k == &svc && (!spec.requires_initial_value() || *initialized),
                    _ => false,
                })
            })
        })
    }

    /// Whether all declared methods, fields, and required initial values across
    /// all alive local providers of `service` are currently registered.
    fn local_capabilities_complete(&self, svc: ServiceRef<'_>) -> bool {
        let mut owner_ids = BTreeSet::new();
        if let Some(by_owner) = self
            .domain(svc.domain)
            .and_then(|dt| dt.providers_by_service.get(&svc.service))
        {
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
                .and_then(|s| s.provided_contract(svc))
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
                            } if k == &svc => {
                                registered_methods.insert(*method);
                            }
                            RegistrationKind::Field {
                                service: k,
                                spec,
                                initialized,
                                ..
                            } if k == &svc => {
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
    pub fn compute_local_available<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        self.local_capabilities_complete(svc)
            && self
                .domain(svc.domain)
                .and_then(|dt| dt.providers_by_service.get(&svc.service))
                .is_some_and(|by_owner| {
                    by_owner.iter().any(|(&owner, handles)| {
                        !handles.is_empty()
                            && self.is_local_session(owner)
                            && self.capable(owner, svc)
                    })
                })
    }

    /// Whether `service` is currently available via a live, capable remote proxy.
    pub fn remote_available<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        let Some(dt) = self.domain(svc.domain) else {
            return false;
        };
        dt.discovery.get(&svc.service) != Some(&false)
            && dt
                .providers_by_service
                .get(&svc.service)
                .is_some_and(|by_owner| {
                    by_owner.iter().any(|(&owner, handles)| {
                        !handles.is_empty()
                            && self
                                .sessions
                                .get(&owner)
                                .is_some_and(|s| matches!(s.role, SessionRole::RemoteProxy { .. }))
                            && self.is_provider(owner, svc)
                            && self.capable(owner, svc)
                    })
                })
    }

    #[inline]
    pub fn available<'a>(&self, service: impl Into<ServiceRef<'a>>) -> bool {
        let svc = service.into();
        self.local_available(svc) || self.remote_available(svc)
    }

    #[inline]
    pub fn ready<'a>(&self, service: impl Into<ServiceRef<'a>>, connection_healthy: bool) -> bool {
        let svc = service.into();
        let Some(dt) = self.domain(svc.domain) else {
            return false;
        };
        !(dt.offline || dt.paused)
            && (dt.local_offers.contains_key(&svc.service)
                || (connection_healthy
                    && dt.discovery.get(&svc.service) != Some(&false)
                    && dt
                        .transport_ready
                        .get(&svc.service)
                        .copied()
                        .unwrap_or(false)))
    }

    /// Resolve the service minor version from authoritative local/discovery facts.
    pub fn resolve_minor<'a>(&self, service: impl Into<ServiceRef<'a>>) -> MinorResolution {
        let svc = service.into();
        if self.local_available(svc) {
            if let Some(by_owner) = self
                .domain(svc.domain)
                .and_then(|dt| dt.providers_by_service.get(&svc.service))
            {
                for (&owner, handles) in by_owner {
                    if !handles.is_empty()
                        && self.is_local_session(owner)
                        && self.capable(owner, svc)
                        && let Some(contract) = self
                            .sessions
                            .get(&owner)
                            .and_then(|s| s.provided_contract(svc))
                    {
                        return MinorResolution::Resolved(contract.minor);
                    }
                }
            }
            return MinorResolution::Resolved(0);
        }
        if let Some(minor) = self.found_minor(svc) {
            return MinorResolution::Resolved(minor);
        }
        MinorResolution::CheckStaticContracts
    }

    /// Validate a service access token for `caller` and borrow its target service
    /// without cloning `DomainServiceKey`.
    pub fn validate_access_token_ref(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<&DomainServiceKey, ServiceError> {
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
        Ok(service)
    }

    /// Validate a service access token for `caller` and return its target service.
    #[inline]
    pub fn validate_access_token(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<DomainServiceKey, ServiceError> {
        self.validate_access_token_ref(caller, handle).cloned()
    }

    #[inline]
    pub fn scoped_subscription_available(&self, handle: HandleId) -> bool {
        self.access_children.get(&handle).is_none_or(|&parent| {
            self.registrations
                .get(&handle)
                .is_some_and(|reg| self.validate_access_token_ref(reg.owner, parent).is_ok())
        })
    }

    /// Return the active remote interest period for `service` if covered by local
    /// interest or an active remote call.
    pub fn used_service_period<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        has_active_remote_call: bool,
    ) -> Option<RemoteInterestPeriod> {
        let svc = service.into();
        let dt = self.domain(svc.domain)?;
        let period = *dt.service_interests.get(&svc.service)?;
        if dt
            .local_interest_counts
            .get(&svc.service)
            .copied()
            .unwrap_or(0)
            > 0
            || has_active_remote_call
        {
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
                .service_interests()
                .map(|(s, p)| (s.to_owned(), p))
                .collect();
        }
        let mut out = Vec::new();
        for (domain, dt) in &self.domains {
            for (&service, &period) in &dt.service_interests {
                if dt.local_interest_counts.get(&service).copied().unwrap_or(0) > 0 {
                    out.push((
                        DomainServiceKey {
                            domain: domain.clone(),
                            service,
                        },
                        period,
                    ));
                } else {
                    let owned = DomainServiceKey {
                        domain: domain.clone(),
                        service,
                    };
                    if active_remote_call_services.contains(&owned) {
                        out.push((owned, period));
                    }
                }
            }
        }
        out
    }

    /// Single authoritative protocol validation for Field registration ownership
    /// and identifier conflicts.
    pub fn validate_field_registration<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        field_id: u16,
        spec: FieldSpec,
    ) -> Result<(), ServiceError> {
        let svc = service.into();
        let dt = self.domain(svc.domain);
        if dt.is_some_and(|dt| dt.field_owners.contains_key(&(svc.service, field_id))) {
            return Err(ServiceError::FieldConflict);
        }
        if spec.is_empty() {
            return Err(ServiceError::FieldNeedsCapability);
        }
        if (spec.getter.is_some() && spec.getter == spec.setter)
            || dt.is_some_and(|dt| {
                spec.getter
                    .into_iter()
                    .chain(spec.setter)
                    .any(|m| dt.method_owners.contains_key(&(svc.service, m)))
                    || spec
                        .notifier
                        .is_some_and(|n| dt.event_owners.contains_key(&(svc.service, n)))
            })
        {
            return Err(ServiceError::FieldIdentifiersConflict);
        }
        Ok(())
    }
}

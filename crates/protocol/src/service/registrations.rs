use super::ServiceRegistry;
use super::types::{
    AccessTokenState, DisconnectOutcome, DiscoveryQuery, LifetimeKey, MAX_EVENTS_PER_SUBSCRIPTION,
    Registration, RegistrationKind, ReleaseOutcome, ServiceAction, ServiceError, ServiceRef,
    SessionRole, SubscriptionStatus, TokenEndReason,
};
use crate::id::{DomainServiceKey, HandleId, ServiceIncarnation, SessionId};
use std::collections::BTreeSet;

impl ServiceRegistry<()> {
    /// Insert a new registration handle into the registry and update derived indices.
    pub fn register(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        kind: RegistrationKind,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.register_with_meta(
            handle,
            owner,
            kind,
            (),
            active_remote_call_services,
            live_contract_services,
            actions,
        )
    }

    /// Acquire a new service access token bound to `service`'s current incarnation.
    pub fn acquire_service_token(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ServiceIncarnation, ServiceError> {
        self.acquire_service_token_with_meta(
            handle,
            owner,
            service,
            (),
            active_remote_call_services,
            live_contract_services,
            actions,
        )
    }

    /// Register a `Subscribe` handle using the pre-resolved normalized `groups`
    /// set and emit its initial state and any local Field initial values.
    #[allow(clippy::too_many_arguments)]
    pub fn register_subscription(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        events: BTreeSet<u16>,
        groups: BTreeSet<u16>,
        parent_token: Option<HandleId>,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<SubscriptionStatus, ServiceError> {
        self.register_subscription_with_meta(
            handle,
            owner,
            service,
            events,
            groups,
            parent_token,
            (),
            active_remote_call_services,
            live_contract_services,
            actions,
        )
    }

    /// Register a `Find` query and emit `Discovered` actions for any already-found
    /// matching services in canonical `DomainServiceKey` order.
    pub fn register_find(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        query: DiscoveryQuery,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.register_find_with_meta(
            handle,
            owner,
            query,
            (),
            active_remote_call_services,
            live_contract_services,
            actions,
        )
    }

    /// Register a `Provide` declaration, reconcile incarnations/offers, and emit
    /// service state + subscription transitions.
    #[allow(clippy::too_many_arguments)]
    pub fn register_provide(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.register_provide_with_meta(
            handle,
            owner,
            service,
            (),
            active_remote_call_services,
            live_contract_services,
            removed_handles_out,
            actions,
        )
    }
}

impl<H> ServiceRegistry<H> {
    /// Insert a new registration handle with inline execution metadata `meta`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_with_meta(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        kind: RegistrationKind,
        meta: H,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.validate_registration_kind(&kind)?;
        let (affects_offer, affects_interest) =
            self.index_registration(handle, owner, &kind, actions);
        self.session_handles
            .entry(owner)
            .or_default()
            .insert(handle);
        self.registrations
            .insert(handle, Registration { owner, kind, meta });

        if affects_offer {
            self.refresh_local_offers(actions);
        }
        if affects_interest {
            self.refresh_service_interests(
                active_remote_call_services,
                live_contract_services,
                actions,
            );
        }
        Ok(())
    }

    fn validate_registration_kind(&self, kind: &RegistrationKind) -> Result<(), ServiceError> {
        match kind {
            RegistrationKind::Method { service, method } => {
                if self
                    .domain(&service.domain)
                    .is_some_and(|dt| dt.method_owners.contains_key(&(service.service, *method)))
                {
                    return Err(ServiceError::MethodConflict);
                }
            }
            RegistrationKind::Event { service, event } => {
                if self
                    .domain(&service.domain)
                    .is_some_and(|dt| dt.event_owners.contains_key(&(service.service, *event)))
                {
                    return Err(ServiceError::EventConflict);
                }
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                self.validate_field_registration(service, *field_id, *spec)?;
            }
            RegistrationKind::Subscribe { events, .. }
                if events.is_empty() || events.len() > MAX_EVENTS_PER_SUBSCRIPTION =>
            {
                return Err(ServiceError::InvalidEventSelection);
            }
            _ => {}
        }
        Ok(())
    }

    fn index_registration(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        kind: &RegistrationKind,
        actions: &mut Vec<ServiceAction>,
    ) -> (bool, bool) {
        let is_local_owner = self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        match kind {
            RegistrationKind::Provide(service) => {
                let svc = service.service;
                let needs_period = {
                    let dt = self.domain_mut(&service.domain);
                    *dt.provider_counts.entry(svc).or_insert(0) += 1;
                    dt.providers_by_service
                        .entry(svc)
                        .or_default()
                        .entry(owner)
                        .or_default()
                        .insert(handle);
                    !dt.provider_periods.contains_key(&(owner, svc))
                };
                if needs_period {
                    let period = self.alloc_provide_period();
                    self.domain_mut(&service.domain)
                        .provider_periods
                        .insert((owner, svc), period);
                    actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Provide(period)));
                }
                (true, false)
            }
            RegistrationKind::Use(service) => {
                let svc = service.service;
                let dt = self.domain_mut(&service.domain);
                *dt.use_counts.entry(svc).or_insert(0) += 1;
                if is_local_owner {
                    *dt.local_interest_counts.entry(svc).or_insert(0) += 1;
                }
                (false, true)
            }
            RegistrationKind::Method { service, method } => {
                self.domain_mut(&service.domain)
                    .method_owners
                    .insert((service.service, *method), handle);
                (true, false)
            }
            RegistrationKind::Event { service, event } => {
                self.domain_mut(&service.domain)
                    .event_owners
                    .insert((service.service, *event), handle);
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Registration(
                    handle,
                )));
                (true, false)
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                let svc = service.service;
                let dt = self.domain_mut(&service.domain);
                dt.field_owners.insert((svc, *field_id), handle);
                for m in spec.getter.into_iter().chain(spec.setter) {
                    dt.method_owners.insert((svc, m), handle);
                }
                if let Some(n) = spec.notifier {
                    dt.event_owners.insert((svc, n), handle);
                }
                actions.push(ServiceAction::LifetimeStarted(LifetimeKey::Registration(
                    handle,
                )));
                (true, false)
            }
            RegistrationKind::Subscribe {
                service,
                events,
                groups,
                parent_token,
            } => {
                let svc = service.service;
                if let Some(parent) = *parent_token {
                    self.access_children.insert(handle, parent);
                }
                if is_local_owner {
                    let local_avail = self.local_available(service);
                    let first_sub = {
                        let dt = self.domain_mut(&service.domain);
                        *dt.local_interest_counts.entry(svc).or_insert(0) += 1;
                        let sub_count = dt.local_subscription_counts.entry(svc).or_insert(0);
                        *sub_count += 1;
                        *sub_count == 1
                    };
                    if first_sub && !local_avail {
                        let period = self.alloc_subscription_period();
                        self.domain_mut(&service.domain)
                            .service_subscription_periods
                            .insert(svc, period);
                    }
                    self.increment_group_demands(service, groups);
                }
                let dt = self.domain_mut(&service.domain);
                for &ev in events {
                    dt.subscribers_by_event
                        .entry((svc, ev))
                        .or_default()
                        .insert(handle);
                }
                (false, true)
            }
            RegistrationKind::Find(_) => (false, false),
        }
    }

    /// Acquire a new service access token bound to `service`'s current incarnation.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_service_token_with_meta(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        meta: H,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ServiceIncarnation, ServiceError> {
        if !self.available(&service) || self.domain_effectively_offline(&service.domain) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let incarnation = self
            .service_incarnation(&service)
            .unwrap_or(ServiceIncarnation(0));
        self.register_with_meta(
            handle,
            owner,
            RegistrationKind::Use(service.clone()),
            meta,
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        self.access_tokens.insert(
            handle,
            AccessTokenState {
                owner,
                service,
                incarnation,
                invalidated: false,
            },
        );
        Ok(incarnation)
    }

    /// Register a `Subscribe` handle with inline metadata `meta` and emit its
    /// initial state and any local Field initial values.
    #[allow(clippy::too_many_arguments)]
    pub fn register_subscription_with_meta(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        events: BTreeSet<u16>,
        groups: BTreeSet<u16>,
        parent_token: Option<HandleId>,
        meta: H,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<SubscriptionStatus, ServiceError> {
        self.register_with_meta(
            handle,
            owner,
            RegistrationKind::Subscribe {
                service: service.clone(),
                events,
                groups,
                parent_token,
            },
            meta,
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        let state = if self.local_available(&service) {
            SubscriptionStatus::Active
        } else {
            SubscriptionStatus::WaitingService
        };
        self.subscription_states.insert(handle, state);
        actions.push(ServiceAction::SubscriptionStateChanged {
            handle,
            owner,
            state,
        });
        self.deliver_local_initial(handle, actions);
        Ok(state)
    }

    /// Register a `Find` query with inline metadata `meta` and emit `Discovered`
    /// actions for any already-found matching services in canonical order.
    #[allow(clippy::too_many_arguments)]
    pub fn register_find_with_meta(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        query: DiscoveryQuery,
        meta: H,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        self.register_with_meta(
            handle,
            owner,
            RegistrationKind::Find(query.clone()),
            meta,
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        if let Some(dt) = self.domain(&query.domain) {
            for (&svc, &minor) in &dt.found {
                let sref = ServiceRef::new(&query.domain, svc);
                if query.matches_ref(sref, minor) {
                    actions.push(ServiceAction::Discovered {
                        owner,
                        service: sref.to_owned(),
                        minor,
                        available: true,
                    });
                }
            }
        }
        Ok(())
    }

    /// Register a `Provide` declaration with inline metadata `meta`, reconcile
    /// incarnations/offers, and emit service state + subscription transitions.
    #[allow(clippy::too_many_arguments)]
    pub fn register_provide_with_meta(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        service: DomainServiceKey,
        meta: H,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles_out: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<(), ServiceError> {
        if self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::RemoteProxy { .. }))
        {
            self.domain_mut(&service.domain)
                .discovery
                .insert(service.service, true);
        }
        self.register_with_meta(
            handle,
            owner,
            RegistrationKind::Provide(service.clone()),
            meta,
            active_remote_call_services,
            live_contract_services,
            actions,
        )?;
        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            removed_handles_out,
            actions,
        );
        self.notify_service(&service, actions);
        Ok(())
    }

    pub(super) fn remove_registration_inner(
        &mut self,
        handle: HandleId,
        actions: &mut Vec<ServiceAction>,
    ) -> Option<Registration<H>> {
        let reg = self.registrations.remove(&handle)?;
        if let Some(handles) = self.session_handles.get_mut(&reg.owner) {
            handles.remove(&handle);
            if handles.is_empty() {
                self.session_handles.remove(&reg.owner);
            }
        }
        self.unindex_registration(handle, reg.owner, &reg.kind, actions);
        Some(reg)
    }

    fn unindex_registration(
        &mut self,
        handle: HandleId,
        owner: SessionId,
        kind: &RegistrationKind,
        actions: &mut Vec<ServiceAction>,
    ) {
        let is_local_owner = self
            .sessions
            .get(&owner)
            .is_some_and(|s| matches!(s.role, SessionRole::Local));
        match kind {
            RegistrationKind::Provide(service) => {
                let svc = service.service;
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    if let Some(count) = dt.provider_counts.get_mut(&svc) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            dt.provider_counts.remove(&svc);
                        }
                    }
                    if let Some(by_owner) = dt.providers_by_service.get_mut(&svc) {
                        if let Some(handles) = by_owner.get_mut(&owner) {
                            handles.remove(&handle);
                            if handles.is_empty() {
                                by_owner.remove(&owner);
                            }
                        }
                        if by_owner.is_empty() {
                            dt.providers_by_service.remove(&svc);
                        }
                    }
                }
                self.prune_domain_if_empty(&service.domain);
            }
            RegistrationKind::Use(service) => {
                let svc = service.service;
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    if let Some(count) = dt.use_counts.get_mut(&svc) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            dt.use_counts.remove(&svc);
                        }
                    }
                    if is_local_owner && let Some(count) = dt.local_interest_counts.get_mut(&svc) {
                        *count = count.saturating_sub(1);
                        if *count == 0 {
                            dt.local_interest_counts.remove(&svc);
                        }
                    }
                }
                self.prune_domain_if_empty(&service.domain);
            }
            RegistrationKind::Method { service, method } => {
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    dt.method_owners.remove(&(service.service, *method));
                }
                self.prune_domain_if_empty(&service.domain);
            }
            RegistrationKind::Event { service, event } => {
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    dt.event_owners.remove(&(service.service, *event));
                }
                self.prune_domain_if_empty(&service.domain);
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Field {
                service,
                field_id,
                spec,
                ..
            } => {
                let svc = service.service;
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    dt.field_owners.remove(&(svc, *field_id));
                    for m in spec.getter.into_iter().chain(spec.setter) {
                        dt.method_owners.remove(&(svc, m));
                    }
                    if let Some(n) = spec.notifier {
                        dt.event_owners.remove(&(svc, n));
                    }
                }
                self.prune_domain_if_empty(&service.domain);
                actions.push(ServiceAction::LifetimeEnded(LifetimeKey::Registration(
                    handle,
                )));
            }
            RegistrationKind::Subscribe {
                service,
                events,
                groups,
                ..
            } => {
                let svc = service.service;
                if is_local_owner {
                    if let Some(dt) = self.domains.get_mut(&service.domain) {
                        if let Some(count) = dt.local_interest_counts.get_mut(&svc) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                dt.local_interest_counts.remove(&svc);
                            }
                        }
                        if let Some(count) = dt.local_subscription_counts.get_mut(&svc) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                dt.local_subscription_counts.remove(&svc);
                                dt.service_subscription_periods.remove(&svc);
                            }
                        }
                    }
                    self.decrement_group_demands(service, groups);
                }
                if let Some(dt) = self.domains.get_mut(&service.domain) {
                    for &ev in events {
                        let key = (svc, ev);
                        if let Some(handles) = dt.subscribers_by_event.get_mut(&key) {
                            handles.remove(&handle);
                            if handles.is_empty() {
                                dt.subscribers_by_event.remove(&key);
                            }
                        }
                    }
                }
                self.prune_domain_if_empty(&service.domain);
            }
            RegistrationKind::Find(_) => {}
        }
    }

    /// Low-level removal used by test helpers or internal cleanup.
    pub fn remove_registration(
        &mut self,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Option<Registration<H>> {
        let reg = self.remove_registration_inner(handle, actions)?;
        let affects_offer = matches!(
            reg.kind,
            RegistrationKind::Provide(_)
                | RegistrationKind::Method { .. }
                | RegistrationKind::Event { .. }
                | RegistrationKind::Field { .. }
        );
        let affects_interest = matches!(
            reg.kind,
            RegistrationKind::Use(_)
                | RegistrationKind::Subscribe { .. }
                | RegistrationKind::Provide(_)
                | RegistrationKind::Method { .. }
                | RegistrationKind::Event { .. }
                | RegistrationKind::Field { .. }
        );
        if affects_offer {
            self.refresh_local_offers(actions);
        }
        if affects_interest {
            self.refresh_service_interests(
                active_remote_call_services,
                live_contract_services,
                actions,
            );
        }
        Some(reg)
    }

    /// Release a handle (service access token or ordinary registration) owned by `caller`.
    pub fn release(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ReleaseOutcome, ServiceError> {
        if self.access_tokens.contains_key(&handle) {
            return self.release_access_token(
                caller,
                handle,
                active_remote_call_services,
                live_contract_services,
                actions,
            );
        }
        self.release_ordinary_handle(
            caller,
            handle,
            active_remote_call_services,
            live_contract_services,
            actions,
        )
    }

    fn release_access_token(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ReleaseOutcome, ServiceError> {
        let owner = self.registrations.get(&handle).map(|r| r.owner);
        if owner != Some(caller) {
            return Err(ServiceError::NotOwner);
        }
        let mut removed_handles = Vec::new();
        self.end_access_token(
            handle,
            TokenEndReason::Released,
            &mut removed_handles,
            actions,
        );
        self.access_tokens.remove(&handle);
        let reg = self
            .remove_registration_inner(handle, actions)
            .ok_or(ServiceError::AlreadyReleased)?;
        let released = reg.kind.clone();
        removed_handles.push((handle, reg.owner, reg.kind, "released"));
        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            &mut removed_handles,
            actions,
        );
        Ok(ReleaseOutcome {
            released,
            was_token: true,
            provider_withdrawn: None,
            affected_service: None,
            removed_handles,
        })
    }

    fn release_ordinary_handle(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<ReleaseOutcome, ServiceError> {
        let Some(existing) = self.registrations.get(&handle) else {
            return Err(ServiceError::AlreadyReleased);
        };
        if existing.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        let mut removed_handles = Vec::new();
        self.access_children.remove(&handle);
        let reg = self
            .remove_registration_inner(handle, actions)
            .ok_or(ServiceError::AlreadyReleased)?;
        self.network_active.remove(&handle);
        self.subscription_states.remove(&handle);
        self.local_subscription_periods.remove(&handle);
        let released = reg.kind.clone();
        removed_handles.push((handle, reg.owner, reg.kind.clone(), "released"));

        let affected_service = match &released {
            RegistrationKind::Provide(s)
            | RegistrationKind::Method { service: s, .. }
            | RegistrationKind::Event { service: s, .. }
            | RegistrationKind::Field { service: s, .. } => Some(s.clone()),
            _ => None,
        };
        let provider_withdrawn = match &released {
            RegistrationKind::Provide(s) if !self.is_provider(caller, s) => Some(s.clone()),
            _ => None,
        };

        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            &mut removed_handles,
            actions,
        );
        if let Some(service) = &affected_service {
            self.notify_service(service, actions);
        }

        match &released {
            RegistrationKind::Use(service) => {
                self.cascade_close_use_subscriptions(
                    caller,
                    service,
                    active_remote_call_services,
                    live_contract_services,
                    &mut removed_handles,
                    actions,
                );
            }
            RegistrationKind::Subscribe { .. } => {
                actions.push(ServiceAction::SubscriptionClosed {
                    handle,
                    owner: caller,
                    cause: "released",
                });
            }
            _ => {}
        }

        Ok(ReleaseOutcome {
            released,
            was_token: false,
            provider_withdrawn,
            affected_service,
            removed_handles,
        })
    }

    fn cascade_close_use_subscriptions(
        &mut self,
        caller: SessionId,
        service: &DomainServiceKey,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        removed_handles: &mut Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let still_uses = self.session_handles.get(&caller).is_some_and(|handles| {
            handles.iter().any(|h| {
                self.registrations
                    .get(h)
                    .is_some_and(|r| matches!(&r.kind, RegistrationKind::Use(s) if s == service))
            })
        });
        if still_uses {
            return;
        }
        let children: Vec<HandleId> = self
            .session_handles
            .get(&caller)
            .into_iter()
            .flatten()
            .copied()
            .filter(|h| {
                self.registrations.get(h).is_some_and(|r| {
                    matches!(&r.kind, RegistrationKind::Subscribe { service: s, .. } if s == service)
                })
            })
            .collect();
        for child in children {
            if let Some(child_reg) = self.remove_registration_inner(child, actions) {
                removed_handles.push((child, child_reg.owner, child_reg.kind, "use_released"));
            }
            self.network_active.remove(&child);
            self.subscription_states.remove(&child);
            self.local_subscription_periods.remove(&child);
            self.access_children.remove(&child);
            actions.push(ServiceAction::SubscriptionClosed {
                handle: child,
                owner: caller,
                cause: "use_released",
            });
        }
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
    }

    /// Clean up all registrations, access tokens, and subscriptions owned by a
    /// disconnected session and deterministically propagate lifecycle effects.
    pub fn disconnect_session(
        &mut self,
        session: SessionId,
        active_remote_call_services: &BTreeSet<DomainServiceKey>,
        live_contract_services: &BTreeSet<DomainServiceKey>,
        actions: &mut Vec<ServiceAction>,
    ) -> DisconnectOutcome {
        self.mark_session_dead(session);
        let owned: Vec<HandleId> = self
            .session_handles
            .get(&session)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default();
        let mut removed_handles = Vec::with_capacity(owned.len());
        let mut affected_services = BTreeSet::new();
        for handle in owned {
            if let Some(reg) = self.remove_registration_inner(handle, actions) {
                if let RegistrationKind::Provide(s) = &reg.kind {
                    affected_services.insert(s.clone());
                }
                removed_handles.push((handle, reg.owner, reg.kind));
            }
        }
        self.access_tokens
            .retain(|handle, _| self.registrations.contains_key(handle));
        self.access_children.retain(|handle, parent| {
            self.registrations.contains_key(handle) && self.access_tokens.contains_key(parent)
        });
        let mut cascade_removed = Vec::new();
        self.reconcile_lifecycle(
            active_remote_call_services,
            live_contract_services,
            &mut cascade_removed,
            actions,
        );
        for (h, owner, kind, _cause) in cascade_removed {
            removed_handles.push((h, owner, kind));
        }
        self.network_active
            .retain(|h, _| self.registrations.contains_key(h));
        self.subscription_states
            .retain(|h, _| self.registrations.contains_key(h));
        self.local_subscription_periods
            .retain(|h, _| self.registrations.contains_key(h));

        for service in &affected_services {
            self.notify_service(service, actions);
        }
        self.refresh_service_interests(
            active_remote_call_services,
            live_contract_services,
            actions,
        );
        self.sessions.remove(&session);
        self.session_handles.remove(&session);
        actions.push(ServiceAction::ControlChanged);
        DisconnectOutcome {
            removed_handles,
            affected_services,
        }
    }
}

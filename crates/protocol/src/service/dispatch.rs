use super::ServiceRegistry;
use super::types::{
    DiscoveryQuery, FieldGetterDecision, FieldInitialTarget, FieldSetterCommit, FieldSetterStart,
    FieldSpec, FieldUpdateDecision, MethodTargetDecision, NotificationRecipient, Registration,
    RegistrationKind, ServiceAction, ServiceError, ServiceRef, SetterSlot, SubscriptionIntent,
    SubscriptionStatus,
};
use crate::id::{DomainServiceKey, HandleId, PublicationOrigin, SessionId};
use std::collections::BTreeSet;

impl<H> ServiceRegistry<H> {
    /// Return all unique discovery queries in canonical order.
    pub fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.registrations
            .values()
            .filter_map(|r| match &r.kind {
                RegistrationKind::Find(q) => Some(q.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Return all remote subscription intents in ascending `HandleId` order.
    pub fn subscription_intents(&self) -> Vec<SubscriptionIntent> {
        self.registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                if let RegistrationKind::Subscribe {
                    service, events, ..
                } = &reg.kind
                    && self.is_local_session(reg.owner)
                    && !self.local_available(service)
                {
                    let event_list: Vec<u16> = events.iter().copied().collect();
                    if event_list.is_empty() {
                        return None;
                    }
                    Some(SubscriptionIntent {
                        handle,
                        service: service.clone(),
                        events: event_list,
                    })
                } else {
                    None
                }
            })
            .collect()
    }

    /// Project a network subscription status transition onto matching local
    /// subscription handles in ascending `HandleId` order.
    pub fn network_subscription_status<'a>(
        &mut self,
        service: impl Into<ServiceRef<'a>>,
        event_ids: &[u16],
        state: SubscriptionStatus,
        recipients: Option<&BTreeSet<HandleId>>,
        actions: &mut Vec<ServiceAction>,
    ) {
        let svc = service.into();
        let matching: Vec<(HandleId, SessionId, Vec<u16>)> = self
            .registrations
            .iter()
            .filter_map(|(&handle, reg)| {
                if !recipients.is_none_or(|selected| selected.contains(&handle)) {
                    return None;
                }
                let RegistrationKind::Subscribe {
                    service: s, events, ..
                } = &reg.kind
                else {
                    return None;
                };
                if s != &svc {
                    return None;
                }
                let matched: Vec<u16> = event_ids
                    .iter()
                    .copied()
                    .filter(|id| events.contains(id))
                    .collect();
                (!matched.is_empty()).then_some((handle, reg.owner, matched))
            })
            .collect();
        for (handle, owner, matched_events) in matching {
            let previous = self.subscription_states.insert(handle, state);
            let active = self.network_active.entry(handle).or_default();
            let mut changed = false;
            for event in matched_events {
                changed |= if matches!(state, SubscriptionStatus::Active) {
                    active.insert(event)
                } else {
                    active.remove(&event)
                };
            }
            if previous != Some(state) || changed {
                actions.push(ServiceAction::SubscriptionStateChanged {
                    handle,
                    owner,
                    state,
                });
            }
        }
    }

    /// Select eligible local recipients for an incoming network notification in
    /// ascending `HandleId` order, deduplicating by `(owner, scoped_subscription)`.
    pub fn network_notification_recipients<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        event: u16,
        recipients: Option<&BTreeSet<HandleId>>,
    ) -> Vec<NotificationRecipient> {
        let svc = service.into();
        let Some(handles) = self
            .domain(svc.domain)
            .and_then(|dt| dt.subscribers_by_event.get(&(svc.service, event)))
        else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(handles.len());
        for &handle in handles {
            let Some(reg) = self.registrations.get(&handle) else {
                continue;
            };
            let scoped_subscription = self.access_children.contains_key(&handle).then_some(handle);
            if recipients.is_none_or(|selected| selected.contains(&handle))
                && self
                    .network_active
                    .get(&handle)
                    .is_some_and(|ids| ids.contains(&event))
                && self.scoped_subscription_available(handle)
                && seen.insert((reg.owner, scoped_subscription))
            {
                out.push(NotificationRecipient {
                    handle,
                    owner: reg.owner,
                    scoped_subscription,
                });
            }
        }
        out
    }

    /// Select eligible local recipients for a local publication in ascending
    /// `HandleId` order, skipping handles already delivered directly.
    pub fn local_publication_recipients<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        event: u16,
        already_delivered: &[HandleId],
    ) -> Vec<NotificationRecipient> {
        let svc = service.into();
        let Some(handles) = self
            .domain(svc.domain)
            .and_then(|dt| dt.subscribers_by_event.get(&(svc.service, event)))
        else {
            return Vec::new();
        };
        let mut sorted_delivered = Vec::new();
        let use_binary = already_delivered.len() > 8;
        if use_binary {
            sorted_delivered.extend_from_slice(already_delivered);
            sorted_delivered.sort_unstable();
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(handles.len());
        for &handle in handles {
            let delivered = if use_binary {
                sorted_delivered.binary_search(&handle).is_ok()
            } else {
                already_delivered.contains(&handle)
            };
            if delivered {
                continue;
            }
            let Some(reg) = self.registrations.get(&handle) else {
                continue;
            };
            let scoped_subscription = self.access_children.contains_key(&handle).then_some(handle);
            if self.scoped_subscription_available(handle)
                && seen.insert((reg.owner, scoped_subscription))
            {
                out.push(NotificationRecipient {
                    handle,
                    owner: reg.owner,
                    scoped_subscription,
                });
            }
        }
        out
    }

    /// Build the authoritative [`PublicationOrigin`] for an active registered
    /// Event or Field handle on a locally offered service.
    pub fn publication_origin<'a>(
        &self,
        publisher: HandleId,
        service: impl Into<ServiceRef<'a>>,
    ) -> Option<PublicationOrigin> {
        let svc = service.into();
        let reg = self.registrations.get(&publisher)?;
        let dt = self.domain(svc.domain)?;
        let provide_period = *dt.provider_periods.get(&(reg.owner, svc.service))?;
        let local_offer_period = *dt.local_offers.get(&svc.service)?;
        Some(PublicationOrigin {
            registration: publisher,
            provide_period,
            local_offer_period,
        })
    }

    /// Check whether a captured [`PublicationOrigin`] is still valid in current state.
    pub fn publication_origin_valid(&self, origin: PublicationOrigin) -> bool {
        let Some(reg) = self.registrations.get(&origin.registration) else {
            return false;
        };
        let Some(service) = reg.kind.service() else {
            return false;
        };
        let Some(dt) = self.domain(&service.domain) else {
            return false;
        };
        dt.provider_periods.get(&(reg.owner, service.service)) == Some(&origin.provide_period)
            && dt.local_offers.get(&service.service) == Some(&origin.local_offer_period)
    }

    /// Check eligibility to publish an ordinary Event and return its borrowed
    /// target service, event ID, and [`PublicationOrigin`] without allocating.
    pub fn check_publish_event(
        &self,
        caller: SessionId,
        handle: HandleId,
    ) -> Result<(&DomainServiceKey, u16, PublicationOrigin), ServiceError> {
        let reg = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::AlreadyReleased)?;
        if reg.owner != caller {
            return Err(ServiceError::NotOwner);
        }
        let RegistrationKind::Event { service, event } = &reg.kind else {
            return Err(ServiceError::InvalidHandle);
        };
        if !self.is_provider(caller, service) || !self.local_available(service) {
            return Err(ServiceError::PublisherNotProviding);
        }
        let origin = self
            .publication_origin(handle, service)
            .ok_or(ServiceError::PublisherNotProviding)?;
        Ok((service, *event, origin))
    }

    /// Return all initialized Field initial values for `service` matching `events`,
    /// in canonical ascending `HandleId` order.
    pub fn field_initial_targets<'a>(
        &self,
        service: impl Into<ServiceRef<'a>>,
        events: &[u16],
    ) -> Vec<FieldInitialTarget> {
        let svc = service.into();
        if !self.local_available(svc) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (&handle, reg) in &self.registrations {
            if let RegistrationKind::Field {
                service: s,
                spec:
                    FieldSpec {
                        notifier: Some(event_id),
                        ..
                    },
                initialized: true,
                ..
            } = &reg.kind
                && s == &svc
                && events.contains(event_id)
                && self.is_provider(reg.owner, s)
                && let Some(origin) = self.publication_origin(handle, s)
            {
                out.push(FieldInitialTarget {
                    field_handle: handle,
                    service: s.clone(),
                    event_id: *event_id,
                    origin,
                });
            }
        }
        out
    }

    /// Route a Method, Field Getter, or Field Setter invocation and claim the
    /// Field setter slot if applicable.
    pub fn resolve_method_target<'a>(
        &mut self,
        service: impl Into<ServiceRef<'a>>,
        method: u16,
        fire_and_forget: bool,
        payload_empty: bool,
        call_token: u64,
    ) -> Result<MethodTargetDecision, ServiceError> {
        let svc = service.into();
        if !self.local_available(svc) && !self.remote_available(svc) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let handle = *self
            .domain(svc.domain)
            .and_then(|dt| dt.method_owners.get(&(svc.service, method)))
            .ok_or(ServiceError::ServiceUnavailable)?;
        let owner = self
            .registrations
            .get(&handle)
            .ok_or(ServiceError::ServiceUnavailable)?
            .owner;
        if !self.is_provider(owner, svc) {
            return Err(ServiceError::ServiceUnavailable);
        }
        let reg = self
            .registrations
            .get_mut(&handle)
            .ok_or(ServiceError::ServiceUnavailable)?;
        match &mut reg.kind {
            RegistrationKind::Method { .. } => Ok(MethodTargetDecision::Method {
                handler: owner,
                handle,
            }),
            RegistrationKind::Field {
                spec,
                initialized,
                has_e2e,
                active_setter,
                ..
            } => {
                if spec.getter == Some(method) {
                    resolve_field_getter(
                        owner,
                        handle,
                        *has_e2e,
                        *initialized,
                        fire_and_forget,
                        payload_empty,
                    )
                } else if spec.setter == Some(method) {
                    resolve_field_setter(
                        owner,
                        handle,
                        *has_e2e,
                        fire_and_forget,
                        call_token,
                        active_setter,
                    )
                } else {
                    Err(ServiceError::ServiceUnavailable)
                }
            }
            _ => Err(ServiceError::ServiceUnavailable),
        }
    }

    /// Release an active Field setter slot without modifying the Field's cached value
    /// (called on timeout, cancel, delivery failure, disconnect, or release).
    pub fn abort_field_setter(&mut self, field_handle: HandleId, call_token: u64) {
        if let Some(Registration {
            kind: RegistrationKind::Field { active_setter, .. },
            ..
        }) = self.registrations.get_mut(&field_handle)
            && active_setter.is_some_and(|slot| slot.call_token == call_token)
        {
            *active_setter = None;
        }
    }

    /// Decide whether a completed Field Setter reply commits to centralized storage
    /// and whether a notification should be emitted.
    ///
    /// Distinguishes two required scenarios:
    /// - Scene A: Field registration ended or owner changed -> `DoNotCommit`.
    /// - Scene B: Cooperative sibling provider exited (complete offer temporarily
    ///   unavailable) while this Field registration and owner remain valid ->
    ///   `CommitSilent` (value updates, no notification while offer incomplete;
    ///   when offer restores, initial value delivery sends the latest value once).
    pub fn complete_field_setter(
        &mut self,
        field_handle: HandleId,
        call_token: u64,
        responder: SessionId,
        return_code: u8,
        timed_out: bool,
    ) -> FieldSetterCommit {
        let Some(reg) = self.registrations.get_mut(&field_handle) else {
            return FieldSetterCommit::DoNotCommit;
        };
        let RegistrationKind::Field {
            service,
            spec,
            initialized,
            has_e2e,
            active_setter,
            ..
        } = &mut reg.kind
        else {
            return FieldSetterCommit::DoNotCommit;
        };
        let slot_matches = active_setter.is_some_and(|slot| slot.call_token == call_token);
        if slot_matches {
            *active_setter = None;
        }
        if timed_out || return_code != 0 || *has_e2e || reg.owner != responder || !slot_matches {
            return FieldSetterCommit::DoNotCommit;
        }
        *initialized = true;
        let service = service.clone();
        let notifier = spec.notifier;
        if let Some(notifier) = notifier
            && self.is_provider(responder, &service)
            && self.local_available(&service)
            && let Some(origin) = self.publication_origin(field_handle, &service)
        {
            FieldSetterCommit::CommitAndNotify {
                service,
                notifier,
                origin,
            }
        } else {
            FieldSetterCommit::CommitSilent
        }
    }

    /// Validate an `UpdateField` command before retaining its payload.
    pub fn check_field_update(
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
        let RegistrationKind::Field {
            service,
            has_e2e,
            active_setter,
            ..
        } = &reg.kind
        else {
            return Err(ServiceError::InvalidHandle);
        };
        if !*has_e2e && active_setter.is_some() {
            return Err(ServiceError::FieldSetterPending);
        }
        Ok(service)
    }

    /// Commit an `UpdateField` after payload retention succeeded.
    pub fn commit_field_update(
        &mut self,
        caller: SessionId,
        handle: HandleId,
        notify: bool,
        actions: &mut Vec<ServiceAction>,
    ) -> Result<FieldUpdateDecision, ServiceError> {
        let service = self.check_field_update(caller, handle)?.clone();
        let already_local = self.local_available(&service);
        let (became_initialized, notifier) = {
            let reg = self
                .registrations
                .get_mut(&handle)
                .ok_or(ServiceError::AlreadyReleased)?;
            let RegistrationKind::Field {
                spec, initialized, ..
            } = &mut reg.kind
            else {
                return Err(ServiceError::InvalidHandle);
            };
            let was_init = *initialized;
            *initialized = true;
            (!was_init, spec.notifier)
        };
        if became_initialized {
            self.refresh_local_offers(actions);
        }
        let should_notify =
            notify && self.is_provider(caller, &service) && self.available(&service);
        let notify_event = should_notify.then_some(notifier).flatten();
        let origin = notify_event
            .filter(|_| self.local_available(&service))
            .and_then(|_| self.publication_origin(handle, &service));
        Ok(FieldUpdateDecision {
            service,
            became_initialized,
            notify_event,
            deliver_local: already_local,
            origin,
        })
    }
}

fn resolve_field_getter(
    owner: SessionId,
    field_handle: HandleId,
    has_e2e: bool,
    initialized: bool,
    fire_and_forget: bool,
    payload_empty: bool,
) -> Result<MethodTargetDecision, ServiceError> {
    if fire_and_forget {
        return Err(ServiceError::FieldAccessorRequiresRr);
    }
    if has_e2e {
        return Ok(MethodTargetDecision::FieldGetter(
            FieldGetterDecision::RouteToE2eProvider {
                handler: owner,
                field_handle,
            },
        ));
    }
    if !payload_empty {
        return Err(ServiceError::GetterPayloadMustBeEmpty);
    }
    if !initialized {
        return Err(ServiceError::FieldUninitialized);
    }
    Ok(MethodTargetDecision::FieldGetter(
        FieldGetterDecision::ReturnCached { field_handle },
    ))
}

fn resolve_field_setter(
    owner: SessionId,
    field_handle: HandleId,
    field_e2e: bool,
    fire_and_forget: bool,
    call_token: u64,
    active_setter: &mut Option<SetterSlot>,
) -> Result<MethodTargetDecision, ServiceError> {
    if fire_and_forget {
        return Err(ServiceError::FieldAccessorRequiresRr);
    }
    if active_setter.is_some() {
        return Err(ServiceError::FieldSetterBusy);
    }
    *active_setter = Some(SetterSlot {
        call_token,
        owner,
        field_e2e,
    });
    Ok(MethodTargetDecision::FieldSetter(FieldSetterStart {
        handler: owner,
        field_handle,
        field_e2e,
    }))
}

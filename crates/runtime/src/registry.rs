//! Resource registration, indexing, access tokens, and capability completeness
//! scoped to a single `DomainShard`.

use crate::AuthorizationContext;
#[cfg(test)]
use crate::Runtime;
#[cfg(test)]
use crate::direct::DirectAttachment;
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::metrics::{FastMap, member_index_key, provide_index_key};
use crate::routing::OperationContext;
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) enum Resource {
    Find(DiscoveryQuery),
    Provide(ServiceKey),
    Use(ServiceKey),
    Method(ServiceKey, u16),
    Event(ServiceKey, u16),
    Subscribe(ServiceKey, Vec<u16>),
    Field {
        service: ServiceKey,
        field_id: u16,
        getter: Option<u16>,
        setter: Option<u16>,
        notifier: Option<u16>,
        value: Option<Payload>,
        value_wire_prefix: Option<[u8; 8]>,
    },
}

pub(crate) struct Owned {
    pub(crate) owner: Arc<SessionRecord>,
    pub(crate) charged_bytes: usize,
    pub(crate) resource: Resource,
}

pub(crate) fn resource_metadata_bytes(resource: &Resource) -> usize {
    // Charge fixed Owned + HashMap/index entry overhead plus dynamic string/vector
    // capacities. Field payload bytes are already accounted in retained_payloads.
    let dynamic = match resource {
        Resource::Find(query) => query.domain.capacity(),
        Resource::Provide(service)
        | Resource::Use(service)
        | Resource::Method(service, _)
        | Resource::Event(service, _)
        | Resource::Field { service, .. } => service.domain.capacity(),
        Resource::Subscribe(service, events) => {
            service.domain.capacity() + events.capacity() * std::mem::size_of::<u16>()
        }
    };
    std::mem::size_of::<Owned>() + 128 + dynamic
}

pub(crate) struct AccessToken {
    pub(crate) epoch: u64,
    pub(crate) invalidated: bool,
}

pub(crate) fn session_member_e2e<'a>(
    app: &'a SessionRecord,
    s: &ServiceKey,
    id: u16,
    consumer: bool,
) -> Option<&'a someipx_config::E2eConfig> {
    let doc = app.config.as_deref()?;
    let contract = doc
        .remote_services
        .iter()
        .filter(|_| consumer)
        .map(|svc| &svc.contract)
        .chain(doc.services.iter().map(|svc| &svc.contract))
        .find(|c| {
            c.domain == s.domain
                && c.service_id == s.service_id
                && c.instance_id == s.instance_id
                && c.major == s.major
        })?;
    contract.member_e2e(id)
}

pub(crate) fn session_field_has_e2e(
    owner: &SessionRecord,
    service: &ServiceKey,
    getter: Option<u16>,
    setter: Option<u16>,
    notifier: Option<u16>,
) -> bool {
    [getter, setter, notifier]
        .into_iter()
        .flatten()
        .any(|id| session_member_e2e(owner, service, id, false).is_some())
}

pub(crate) fn validate_declared_interface(
    application: &SessionRecord,
    command: &Command,
) -> Result<(), Error> {
    let Some(doc) = application.config.as_deref() else {
        return Ok(());
    };
    let find = |key: &ServiceKey, provide: bool| -> Option<&someipx_config::ServiceContract> {
        doc.services
            .iter()
            .map(|s| &s.contract)
            .chain(
                doc.remote_services
                    .iter()
                    .filter(|_| !provide)
                    .map(|r| &r.contract),
            )
            .find(|s| {
                s.domain == key.domain
                    && s.service_id == key.service_id
                    && s.instance_id == key.instance_id
                    && s.major == key.major
            })
    };
    let denied = || {
        GlobalState::err(
            ErrorCode::NotOwner,
            "operation is outside this application's declared interface",
        )
    };
    match command {
        Command::Find {
            domain, service_id, ..
        } => {
            if !doc
                .contracts()
                .any(|s| &s.domain == domain && s.service_id == *service_id)
            {
                return Err(denied());
            }
        }
        Command::Provide { service } => {
            find(service, true).ok_or_else(denied)?;
        }
        Command::Use { service } => {
            find(service, false).ok_or_else(denied)?;
        }
        Command::AcquireService { service, minor } => {
            let interface = find(service, false).ok_or_else(denied)?;
            if *minor < interface.minor {
                return Err(GlobalState::err(
                    ErrorCode::Unavailable,
                    "offered minor is below declared interface minimum",
                ));
            }
        }
        Command::RegisterMethod {
            service, method, ..
        } => {
            if !find(service, true).is_some_and(|s| s.methods.iter().any(|m| m.id == *method)) {
                return Err(denied());
            }
        }
        Command::RegisterEvent { service, event } => {
            if !find(service, true).is_some_and(|s| s.events.iter().any(|e| e.id == *event)) {
                return Err(denied());
            }
        }
        Command::Subscribe { service, events } => {
            let s = find(service, false).ok_or_else(denied)?;
            if events
                .iter()
                .any(|id| !s.events.iter().any(|e| e.id == *id))
            {
                return Err(denied());
            }
        }
        Command::RegisterField {
            service,
            getter,
            setter,
            notifier,
            ..
        } => {
            let s = find(service, true).ok_or_else(denied)?;
            if !s
                .fields
                .iter()
                .any(|f| f.getter == *getter && f.setter == *setter && f.notifier == *notifier)
            {
                return Err(denied());
            }
        }
        Command::Call {
            service,
            method,
            fire_and_forget,
            ..
        } => {
            let s = find(service, false).ok_or_else(denied)?;
            let m = s
                .methods
                .iter()
                .find(|m| m.id == *method)
                .ok_or_else(denied)?;
            if m.fire_and_forget != *fire_and_forget {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "call mode differs from interface",
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

impl DomainShard {
    pub(crate) fn index_resource(
        &mut self,
        handle: u64,
        owner: &SessionRecord,
        resource: &Resource,
    ) {
        let local_owner = owner.role == AppRole::Local;
        let owner_id = owner.id();
        match resource {
            Resource::Use(service) => {
                *self.use_counts.entry(service.clone()).or_insert(0) += 1;
                if local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                }
            }
            Resource::Provide(service) => {
                *self.provider_counts.entry(service.clone()).or_insert(0) += 1;
                self.provide_index
                    .entry(provide_index_key(owner_id, service))
                    .or_default()
                    .push(handle);
            }
            Resource::Method(service, method) => {
                self.method_index
                    .entry(member_index_key(service, *method))
                    .or_default()
                    .push(handle);
            }
            Resource::Field {
                service,
                getter,
                setter,
                ..
            } => {
                for method in (*getter).into_iter().chain(*setter) {
                    self.method_index
                        .entry(member_index_key(service, method))
                        .or_default()
                        .push(handle);
                }
            }
            Resource::Subscribe(service, events) => {
                if local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                }
                for &event in events {
                    self.subscribers_index
                        .entry(member_index_key(service, event))
                        .or_default()
                        .push(handle);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn unindex_resource(
        &mut self,
        handle: u64,
        owner: &SessionRecord,
        resource: &Resource,
    ) {
        fn remove_from<K: Eq + std::hash::Hash>(
            map: &mut FastMap<K, Vec<u64>>,
            key: K,
            handle: u64,
        ) {
            if let Some(handles) = map.get_mut(&key) {
                handles.retain(|&h| h != handle);
                if handles.is_empty() {
                    map.remove(&key);
                }
            }
        }
        let local_owner = owner.role == AppRole::Local;
        let owner_id = owner.id();
        match resource {
            Resource::Use(service) => {
                if let Some(count) = self.use_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.use_counts.remove(service);
                    }
                }
                if local_owner && let Some(count) = self.local_interest_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.local_interest_counts.remove(service);
                    }
                }
            }
            Resource::Provide(service) => {
                if let Some(count) = self.provider_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.provider_counts.remove(service);
                    }
                }
                remove_from(
                    &mut self.provide_index,
                    provide_index_key(owner_id, service),
                    handle,
                );
            }
            Resource::Method(service, method) => {
                remove_from(
                    &mut self.method_index,
                    member_index_key(service, *method),
                    handle,
                );
            }
            Resource::Field {
                service,
                getter,
                setter,
                ..
            } => {
                for method in (*getter).into_iter().chain(*setter) {
                    remove_from(
                        &mut self.method_index,
                        member_index_key(service, method),
                        handle,
                    );
                }
            }
            Resource::Subscribe(service, events) => {
                if local_owner && let Some(count) = self.local_interest_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.local_interest_counts.remove(service);
                    }
                }
                for &event in events {
                    remove_from(
                        &mut self.subscribers_index,
                        member_index_key(service, event),
                        handle,
                    );
                }
            }
            _ => {}
        }
    }

    pub(crate) fn authorize(
        &mut self,
        global: &GlobalState,
        application: &SessionRecord,
        operation: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Result<(), Error> {
        if let Some(policy) = self.current_authorizer(global) {
            let peer = application.peer_identity.read();
            policy.authorize(
                command,
                &AuthorizationContext {
                    application: &application.name,
                    session: application.session,
                    operation_id: operation,
                    peer_identity: peer.as_ref(),
                    request: &context.request,
                },
            )?;
        }
        validate_declared_interface(application, command)
    }

    pub(crate) fn proxy_interest_current(&self, app: &SessionRecord) -> bool {
        app.role != AppRole::RemoteProxy
            || app
                .remote_interest
                .as_ref()
                .is_some_and(|(service, period)| {
                    self.service_interests.get(service) == Some(period)
                })
    }

    pub(crate) fn provider(&self, owner: &SessionRecord, s: &ServiceKey) -> bool {
        if !owner.is_alive_relaxed()
            || !self.proxy_interest_current(owner)
            || owner
                .remote_interest
                .as_ref()
                .is_some_and(|(service, _)| service != s)
        {
            return false;
        }
        let owner_id = owner.id();
        self.provide_index
            .get(&provide_index_key(owner_id, s))
            .is_some_and(|handles| {
                handles.iter().any(|h| {
                    self.resources.get(h).is_some_and(|r| {
                        r.owner.id() == owner_id
                            && matches!(&r.resource, Resource::Provide(k) if k == s)
                    })
                })
            })
    }

    pub(crate) fn provider_generation(&self, service: &ServiceKey) -> u64 {
        if self.live_services.contains(service) {
            self.service_epochs.get(service).copied().unwrap_or(0)
        } else {
            0
        }
    }

    pub(crate) fn access_service(&self, app: u64, handle: u64) -> Result<ServiceKey, Error> {
        let resource = self.resources.get(&handle).ok_or_else(|| {
            GlobalState::err(ErrorCode::AlreadyReleased, "service token released")
        })?;
        if resource.owner.id() != app {
            return Err(GlobalState::err(ErrorCode::NotOwner, "service token owner"));
        }
        let token = self
            .access_tokens
            .get(&handle)
            .ok_or_else(|| GlobalState::err(ErrorCode::InvalidMessage, "not a service token"))?;
        let Resource::Use(service) = &resource.resource else {
            unreachable!()
        };
        if token.invalidated || token.epoch != self.provider_generation(service) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "service incarnation changed; find again",
            ));
        }
        if self.domain_effectively_offline(&service.domain) || !self.available(service) {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "service temporarily unavailable",
            ));
        }
        Ok(service.clone())
    }

    pub(crate) fn scoped_subscription_available(&self, handle: u64) -> bool {
        self.access_children.get(&handle).is_none_or(|parent| {
            self.resources
                .get(&handle)
                .is_some_and(|owned| self.access_service(owned.owner.id(), *parent).is_ok())
        })
    }

    pub(crate) fn method_mode(
        &self,
        caller: &SessionRecord,
        service: &ServiceKey,
        method: u16,
    ) -> Result<bool, Error> {
        let configured = |doc: &someipx_config::ConfigDocument| {
            doc.contracts()
                .find(|s| {
                    s.domain == service.domain
                        && s.service_id == service.service_id
                        && s.instance_id == service.instance_id
                        && s.major == service.major
                })
                .and_then(|s| s.methods.iter().find(|m| m.id == method))
                .map(|m| m.fire_and_forget)
        };
        caller
            .config
            .as_deref()
            .and_then(configured)
            .or_else(|| {
                self.resources
                    .values()
                    .filter(|owned| {
                        matches!(&owned.resource, Resource::Provide(k) if k == service)
                            && self.provider(&owned.owner, service)
                    })
                    .filter_map(|owned| owned.owner.config.as_deref())
                    .find_map(configured)
            })
            .ok_or_else(|| {
                GlobalState::err(
                    ErrorCode::InvalidConfig,
                    "method requires an interface declaration",
                )
            })
    }

    pub(crate) fn end_access(
        &mut self,
        global: &GlobalState,
        handle: u64,
        code: ErrorCode,
        message: &str,
    ) {
        let shard_idx = self.shard_index();
        let children: Vec<_> = self
            .access_children
            .iter()
            .filter_map(|(child, parent)| (*parent == handle).then_some(*child))
            .collect();
        for child in children {
            self.access_children.remove(&child);
            self.network_active.remove(&child);
            self.subscription_states.remove(&child);
            self.local_subscription_periods.remove(&child);
            if let Some(owned) = self.remove_resource(global, child, "token_ended") {
                global.event_to(
                    shard_idx,
                    &owned.owner,
                    Event::Subscription {
                        handle: child,
                        state: SubscriptionState::Closed,
                    },
                );
            }
        }
        let token_ref = self.resources.get(&handle).map(|owned| ControlResourceRef {
            session: owned.owner.session,
            handle,
        });
        if let Some(token_ref) = token_ref {
            let grant_code = if matches!(code, ErrorCode::StaleHandle | ErrorCode::Disconnected) {
                code.clone()
            } else {
                ErrorCode::Cancelled
            };
            self.revoke_grants_matching_with_code(
                global,
                |g| g.token_resource == token_ref,
                grant_code,
                message,
            );
        }
        let pending: Vec<_> = self
            .calls
            .iter()
            .filter_map(|(token, p)| (p.access == Some(handle)).then_some(*token))
            .collect();
        for token in pending {
            if let Some(p) = self.remove_call(global, token) {
                self.finish_call(
                    global,
                    &p,
                    Err(GlobalState::err(code.clone(), message)),
                    "lifecycle",
                );
            }
        }
    }

    pub(crate) fn invalidate_changed_access(&mut self, global: &GlobalState) {
        self.refresh_local_offers();
        self.provider_epochs.retain(|(owner, service), _| {
            self.resources.values().any(|registered| {
                registered.owner.id() == *owner
                    && matches!(&registered.resource, Resource::Provide(key) if key == service)
            })
        });
        self.publication_lifetimes.retain(|handle, lifetime| {
            let live = self.resources.get(handle).is_some_and(|resource| {
                matches!(
                    resource.resource,
                    Resource::Event(..) | Resource::Field { .. }
                )
            }) || self.provider_epochs.values().any(|epoch| epoch == handle)
                || self.local_offers.values().any(|epoch| epoch == handle);
            if !live {
                lifetime.send_replace(false);
            }
            live
        });
        let valid_ids: HashSet<(u64, u64, u64)> = self
            .network_publications
            .domains
            .values()
            .flat_map(|dq| dq.entries.iter())
            .filter(|p| p.validity.is_valid())
            .map(|p| p.validity.identity())
            .collect();
        let released = self
            .network_publications
            .retain(|publication| valid_ids.contains(&publication.validity.identity()));
        if released > 0 {
            self.calls_lease.release(&global.calls_quota, released);
        }
        self.suspended_services.retain(|service| {
            self.resources
                .values()
                .any(|owned| matches!(&owned.resource, Resource::Use(key) if key == service))
        });
        let current: HashSet<_> = self
            .resources
            .values()
            .filter_map(|owned| match &owned.resource {
                Resource::Provide(service) => Some(service.clone()),
                _ => None,
            })
            .collect();
        for service in &current {
            if !self.live_services.contains(service) {
                let epoch = self.next_id();
                self.service_epochs.insert(service.clone(), epoch);
            }
            if !self.domain_effectively_offline(&service.domain) {
                self.suspended_services.remove(service);
            }
        }
        self.live_services.retain(|service| {
            current.contains(service) || self.suspended_services.contains(service)
        });
        self.live_services.extend(current);
        let stale: Vec<_> = self
            .access_tokens
            .iter()
            .filter_map(|(handle, token)| {
                let resource = self.resources.get(handle)?;
                let Resource::Use(service) = &resource.resource else {
                    return None;
                };
                (!token.invalidated && token.epoch != self.provider_generation(service))
                    .then_some(*handle)
            })
            .collect();
        for handle in stale {
            self.access_tokens.get_mut(&handle).unwrap().invalidated = true;
            self.end_access(
                global,
                handle,
                ErrorCode::Unavailable,
                "service incarnation changed",
            );
        }
        self.service_epochs.retain(|service, _| {
            self.live_services.contains(service)
                || self
                    .resources
                    .values()
                    .any(|owned| matches!(&owned.resource, Resource::Use(key) if key == service))
        });
        self.refresh_service_interests(global);
    }

    pub(crate) fn declared_events(&self, owner: &SessionRecord, service: &ServiceKey) -> bool {
        owner.config.as_deref().is_some_and(|doc| {
            doc.services.iter().any(|s| {
                s.domain == service.domain
                    && s.service_id == service.service_id
                    && s.instance_id == service.instance_id
                    && s.major == service.major
                    && s.events.iter().any(|event| {
                        !s.fields
                            .iter()
                            .any(|field| field.notifier == Some(event.id))
                    })
            })
        })
    }

    pub(crate) fn local_capabilities_complete(&self, service: &ServiceKey) -> bool {
        let mut owners: Vec<&SessionRecord> = Vec::new();
        let mut owner_ids = HashSet::new();
        for r in self.resources.values() {
            if matches!(&r.resource, Resource::Provide(k) if k == service)
                && r.owner.role == AppRole::Local
                && r.owner.is_alive_relaxed()
                && owner_ids.insert(r.owner.id())
            {
                owners.push(&r.owner);
            }
        }
        let declarations: Vec<_> = owners
            .into_iter()
            .filter_map(|app| app.config.as_deref())
            .flat_map(|doc| &doc.services)
            .filter(|s| {
                s.domain == service.domain
                    && s.service_id == service.service_id
                    && s.instance_id == service.instance_id
                    && s.major == service.major
            })
            .collect();
        if declarations.is_empty() {
            return true;
        }
        let mut methods = HashSet::new();
        let mut fields = HashSet::new();
        for r in self
            .resources
            .values()
            .filter(|r| owner_ids.contains(&r.owner.id()))
        {
            match &r.resource {
                Resource::Method(k, method) if k == service => {
                    methods.insert(*method);
                }
                Resource::Field {
                    service: k,
                    getter,
                    setter,
                    notifier,
                    value,
                    ..
                } if k == service => {
                    if value.is_some() {
                        methods.extend(getter);
                    }
                    methods.extend(setter);
                    if (getter.is_none() && notifier.is_none()) || value.is_some() {
                        fields.insert((*getter, *setter, *notifier));
                    }
                }
                _ => {}
            }
        }
        declarations.iter().all(|config| {
            config.methods.iter().all(|m| methods.contains(&m.id))
                && config
                    .fields
                    .iter()
                    .all(|f| fields.contains(&(f.getter, f.setter, f.notifier)))
        })
    }

    pub(crate) fn capable(&self, owner: &SessionRecord, s: &ServiceKey) -> bool {
        let remote_events = owner.role == AppRole::RemoteProxy
            && owner.config.as_deref().is_some_and(|doc| {
                doc.services.iter().any(|config| {
                    config.domain == s.domain
                        && config.service_id == s.service_id
                        && config.instance_id == s.instance_id
                        && config.major == s.major
                        && !config.events.is_empty()
                })
            });
        let owner_id = owner.id();
        remote_events
            || self.declared_events(owner, s)
            || self.resources.values().any(|r| {
                r.owner.id() == owner_id
                    && match &r.resource {
                        Resource::Method(k, _) | Resource::Event(k, _) => k == s,
                        Resource::Field {
                            service: k,
                            getter,
                            notifier,
                            value,
                            ..
                        } => {
                            k == s && ((getter.is_none() && notifier.is_none()) || value.is_some())
                        }
                        _ => false,
                    }
            })
    }

    pub(crate) fn owns_event(&self, s: &ServiceKey, e: u16) -> bool {
        self.resources.values().any(|r| match &r.resource {
            Resource::Event(k, id) => k == s && *id == e,
            Resource::Field {
                service, notifier, ..
            } => service == s && *notifier == Some(e),
            _ => false,
        })
    }

    pub(crate) fn alloc(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        resource: Resource,
    ) -> Result<Reply, Error> {
        owner.mark_shard_touched(self.shard_index())?;
        let charged_bytes = resource_metadata_bytes(&resource);
        if !self
            .registry_lease
            .try_acquire(&global.registry_quota, charged_bytes)
        {
            let limit = global.registry_quota.limit();
            let reason = if charged_bytes > limit {
                ResourceReason::SingleItemTooLarge
            } else {
                ResourceReason::BytesExhausted
            };
            global.registry_rejections.record_rejection(
                ResourceKind::DaemonRegistry,
                reason,
                format_args!(
                    "boot={} session={} app={} stage=registry_alloc used={} limit={limit} requested={charged_bytes}",
                    global.boot,
                    owner.id(),
                    owner.name,
                    self.registry_lease.used()
                ),
            );
            return Err(GlobalState::err_resource(
                reason,
                "registry memory byte budget",
            ));
        }
        if global.registry_rejections.has_active() {
            global.registry_rejections.record_recovered(
                ResourceKind::DaemonRegistry,
                ResourceReason::SingleItemTooLarge,
            );
        }
        let h = self.next_id();
        let owner_id = owner.id();
        if let Resource::Provide(service) = &resource {
            self.provider_epochs
                .entry((owner_id, service.clone()))
                .or_insert(h);
        }
        if matches!(
            resource,
            Resource::Event(..) | Resource::Field { .. } | Resource::Provide(..)
        ) {
            self.publication_lifetimes
                .insert(h, tokio::sync::watch::channel(true).0);
        }
        let affects_offer = matches!(
            resource,
            Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        );
        let affects_interest = matches!(resource, Resource::Use(..) | Resource::Subscribe(..));
        if affects_offer
            && !self.direct.grants.is_empty()
            && owner.role == AppRole::Local
            && let Resource::Provide(s)
            | Resource::Method(s, _)
            | Resource::Event(s, _)
            | Resource::Field { service: s, .. } = &resource
        {
            self.revoke_grants_matching(
                global,
                |g| g.service == *s && g.provider.id() != owner_id,
                "additional local provider",
            );
        }
        resource.log_change(global.boot, owner_id, h, "registered");
        self.index_resource(h, owner, &resource);
        self.resources.insert(
            h,
            Owned {
                owner: Arc::clone(owner),
                charged_bytes,
                resource,
            },
        );
        if affects_offer {
            self.refresh_local_offers();
        }
        if affects_interest {
            self.refresh_service_interests(global);
        }
        Ok(Reply::Handle { handle: h })
    }

    pub(crate) fn remove_resource(
        &mut self,
        global: &GlobalState,
        handle: u64,
        cause: &str,
    ) -> Option<Owned> {
        let owned = self.resources.remove(&handle)?;
        self.registry_lease
            .release(&global.registry_quota, owned.charged_bytes);
        if global.registry_rejections.has_active() {
            global
                .registry_rejections
                .record_recovered(ResourceKind::DaemonRegistry, ResourceReason::BytesExhausted);
        }
        self.unindex_resource(handle, &owned.owner, &owned.resource);
        if matches!(
            owned.resource,
            Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        ) {
            self.refresh_local_offers();
        }
        if matches!(
            owned.resource,
            Resource::Use(..)
                | Resource::Subscribe(..)
                | Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        ) {
            self.refresh_service_interests(global);
        }
        owned
            .resource
            .log_change(global.boot, owned.owner.id(), handle, cause);
        Some(owned)
    }

    pub(crate) fn registered_handler(
        &self,
        s: &ServiceKey,
        m: u16,
    ) -> Option<(u64, Arc<SessionRecord>)> {
        let handles = self.method_index.get(&member_index_key(s, m))?;
        handles.iter().find_map(|&handle| {
            let r = self.resources.get(&handle)?;
            let matches = match &r.resource {
                Resource::Method(k, id) => k == s && *id == m,
                Resource::Field {
                    service,
                    getter,
                    setter,
                    ..
                } => service == s && (*getter == Some(m) || *setter == Some(m)),
                _ => false,
            };
            matches.then_some((handle, Arc::clone(&r.owner)))
        })
    }
}

#[cfg(test)]
impl Runtime {
    pub(crate) fn alloc(&self, owner: u64, resource: Resource) -> Result<Reply, Error> {
        let session = self
            .global
            .session_by_id(owner)
            .ok_or_else(|| GlobalState::err(ErrorCode::Disconnected, "application unavailable"))?;
        let domain = match &resource {
            Resource::Find(q) => &q.domain,
            Resource::Provide(s)
            | Resource::Use(s)
            | Resource::Method(s, _)
            | Resource::Event(s, _)
            | Resource::Subscribe(s, _)
            | Resource::Field { service: s, .. } => &s.domain,
        };
        let shard_idx = self.shard_for_domain(domain);
        let mut shard = self.shards[shard_idx].lock();
        shard.alloc(&self.global, &session.0, resource)
    }

    pub(crate) fn remove_resource(&self, handle: u64, cause: &str) -> Option<Owned> {
        let shard_idx = crate::shard::decode_shard_id(handle, self.shards.len())?;
        let mut shard = self.shards[shard_idx].lock();
        shard.remove_resource(&self.global, handle, cause)
    }

    pub(crate) fn access_service(&self, app: u64, handle: u64) -> Result<ServiceKey, Error> {
        let Some(shard_idx) = crate::shard::decode_shard_id(handle, self.shards.len()) else {
            return Err(GlobalState::err(
                ErrorCode::AlreadyReleased,
                "service token released",
            ));
        };
        let shard = self.shards[shard_idx].lock();
        shard.access_service(app, handle)
    }

    pub(crate) fn maybe_propose_direct_for_service(
        &self,
        service: &ServiceKey,
    ) -> Vec<DirectAttachment> {
        let shard_idx = self.shard_for_domain(&service.domain);
        let mut attachments = Vec::new();
        {
            let mut shard = self.shards[shard_idx].lock();
            shard.maybe_propose_direct_for_service(&self.global, service, &mut attachments);
        }
        attachments
    }
}

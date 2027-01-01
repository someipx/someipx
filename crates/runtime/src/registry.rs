//! Execution-layer registration, authorization, quota leasing, and action
//! application bridging `DomainShard` to the authoritative
//! [`someipx_protocol::service::ServiceRegistry`].

use crate::AuthorizationContext;
#[cfg(test)]
use crate::Runtime;
#[cfg(test)]
use crate::direct::DirectAttachment;
use crate::direct::to_proto_resource_ref;
use crate::file_diagnostics::log_registration_change;
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::routing::OperationContext;
use crate::shard::{DomainShard, HandleMeta, RetainedFieldPayload};
use someipx_ipc::*;
use someipx_observability::resource::ResourceReason;
use someipx_protocol::call::{CentralizedCleanupScope, TerminalKind};
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{
    DomainServiceKey, HandleId, RemoteInterestPeriod, ServiceKey as ProtoServiceKey, SessionId,
};
use someipx_protocol::service::{
    DeclaredServiceContract, DiscoveryQuery as ProtoDiscoveryQuery, DomainRevokeReason, FieldSpec,
    RegistrationKind, RemoteCallFailReason, ServiceAction, ServiceError, SessionRole,
    SubscriptionStatus, TokenEndReason,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[inline]
pub(crate) fn to_proto_service(s: &ServiceKey) -> DomainServiceKey {
    DomainServiceKey {
        domain: s.domain.clone(),
        service: ProtoServiceKey {
            service: s.service_id,
            instance: s.instance_id,
            major: s.major,
        },
    }
}

#[inline]
pub(crate) fn from_proto_service(s: &DomainServiceKey) -> ServiceKey {
    ServiceKey {
        domain: s.domain.clone(),
        service_id: s.service.service,
        instance_id: s.service.instance,
        major: s.service.major,
    }
}

#[inline]
pub(crate) fn to_proto_query(q: &DiscoveryQuery) -> ProtoDiscoveryQuery {
    ProtoDiscoveryQuery {
        domain: q.domain.clone(),
        service_id: q.service_id,
        instance_id: q.instance_id,
        major: q.major,
        minor: q.minor,
    }
}

#[inline]
pub(crate) fn from_proto_query(q: &ProtoDiscoveryQuery) -> DiscoveryQuery {
    DiscoveryQuery {
        domain: q.domain.clone(),
        service_id: q.service_id,
        instance_id: q.instance_id,
        major: q.major,
        minor: q.minor,
    }
}

#[inline]
pub(crate) fn to_proto_sub_state(state: SubscriptionState) -> SubscriptionStatus {
    match state {
        SubscriptionState::WaitingService | SubscriptionState::WaitingTransport => {
            SubscriptionStatus::WaitingService
        }
        SubscriptionState::PendingAck => SubscriptionStatus::PendingAck,
        SubscriptionState::Active => SubscriptionStatus::Active,
        SubscriptionState::Rejected => SubscriptionStatus::Rejected,
        SubscriptionState::Expired => SubscriptionStatus::Expired,
        SubscriptionState::Recovering => SubscriptionStatus::Recovering,
        SubscriptionState::Closed => SubscriptionStatus::Closed,
    }
}

#[inline]
pub(crate) fn from_proto_sub_state(state: SubscriptionStatus) -> SubscriptionState {
    match state {
        SubscriptionStatus::WaitingService => SubscriptionState::WaitingService,
        SubscriptionStatus::PendingAck => SubscriptionState::PendingAck,
        SubscriptionStatus::Active => SubscriptionState::Active,
        SubscriptionStatus::Rejected => SubscriptionState::Rejected,
        SubscriptionStatus::Expired => SubscriptionState::Expired,
        SubscriptionStatus::Recovering => SubscriptionState::Recovering,
        SubscriptionStatus::Closed => SubscriptionState::Closed,
    }
}

pub(crate) fn map_service_error(err: ServiceError) -> Error {
    match err {
        ServiceError::AlreadyReleased => {
            GlobalState::err(ErrorCode::AlreadyReleased, "resource released")
        }
        ServiceError::NotOwner => GlobalState::err(ErrorCode::NotOwner, "resource owner"),
        ServiceError::InvalidHandle => {
            GlobalState::err(ErrorCode::InvalidMessage, "invalid resource handle")
        }
        ServiceError::StaleServiceIncarnation => GlobalState::err(
            ErrorCode::StaleHandle,
            "service incarnation changed; find again",
        ),
        ServiceError::ServiceUnavailable => {
            GlobalState::err(ErrorCode::Unavailable, "service temporarily unavailable")
        }
        ServiceError::MethodConflict => {
            GlobalState::err(ErrorCode::Conflict, "invalid or owned method")
        }
        ServiceError::EventConflict => {
            GlobalState::err(ErrorCode::Conflict, "invalid or owned event")
        }
        ServiceError::FieldConflict => GlobalState::err(ErrorCode::Conflict, "Field already owned"),
        ServiceError::FieldNeedsCapability => {
            GlobalState::err(ErrorCode::InvalidConfig, "field needs capability")
        }
        ServiceError::FieldIdentifiersConflict => {
            GlobalState::err(ErrorCode::Conflict, "field identifiers/value invalid")
        }
        ServiceError::FieldSetterPending => {
            GlobalState::err(ErrorCode::Conflict, "field setter pending")
        }
        ServiceError::FieldSetterBusy => {
            GlobalState::err(ErrorCode::ResourceExhausted, "field setter busy")
        }
        ServiceError::FieldUninitialized => {
            GlobalState::err(ErrorCode::Unavailable, "field uninitialized")
        }
        ServiceError::FieldAccessorRequiresRr => {
            GlobalState::err(ErrorCode::InvalidMessage, "Field accessor requires RR")
        }
        ServiceError::GetterPayloadMustBeEmpty => {
            GlobalState::err(ErrorCode::InvalidMessage, "getter payload must be empty")
        }
        ServiceError::PublisherNotProviding => {
            GlobalState::err(ErrorCode::Unavailable, "publisher has no active provide")
        }
        ServiceError::InvalidEventSelection => {
            GlobalState::err(ErrorCode::InvalidConfig, "event selection")
        }
        ServiceError::DiscoveryCacheFull => {
            GlobalState::err(ErrorCode::ResourceExhausted, "discovery cache full")
        }
    }
}

/// Conservative per-group heap charge for `RegistrationKind::Subscribe.groups` (`BTreeSet<u16>`).
pub(crate) const SUBSCRIBE_GROUP_ENTRY_BYTES: usize = 16;

/// Conservative per-service overhead for the shared `ServiceRegistry` Eventgroup
/// demand table (`DomainServiceKey` + outer `BTreeMap` node overhead).
pub(crate) const GROUP_DEMAND_SERVICE_OVERHEAD: usize =
    std::mem::size_of::<DomainServiceKey>() + 64;

/// Conservative per-group entry charge for the shared `ServiceRegistry`
/// Eventgroup demand table (`BTreeMap<u16, GroupDemandEntry>` at worst-case BTree fill).
pub(crate) const GROUP_DEMAND_ENTRY_BYTES: usize = 64;

/// Linear, non-`Copy` registration quota reservation produced by
/// [`DomainShard::prepare_handle_allocation`] and consumed exactly once by
/// either [`DomainShard::commit_handle_allocation`] or
/// [`DomainShard::abort_handle_allocation`].
#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedHandle {
    handle: u64,
    handle_bytes: usize,
    index_delta: usize,
    consumed: bool,
}

impl PreparedHandle {
    #[inline]
    pub(crate) fn handle(&self) -> u64 {
        self.handle
    }

    #[inline]
    fn consume(mut self) -> (u64, usize, usize) {
        self.consumed = true;
        (self.handle, self.handle_bytes, self.index_delta)
    }
}

impl Drop for PreparedHandle {
    fn drop(&mut self) {
        debug_assert!(
            self.consumed || std::thread::panicking(),
            "PreparedHandle {} dropped without commit_handle_allocation or abort_handle_allocation",
            self.handle
        );
    }
}

#[inline]
pub(crate) fn checked_group_demand_bytes_for_counts(
    services: usize,
    domain_bytes: usize,
    group_entries: usize,
) -> Option<usize> {
    let svc_bytes = services.checked_mul(GROUP_DEMAND_SERVICE_OVERHEAD)?;
    let entry_bytes = group_entries.checked_mul(GROUP_DEMAND_ENTRY_BYTES)?;
    svc_bytes
        .checked_add(domain_bytes)?
        .checked_add(entry_bytes)
}

#[inline]
pub(crate) fn group_demand_bytes_for_counts(
    services: usize,
    domain_bytes: usize,
    group_entries: usize,
) -> usize {
    checked_group_demand_bytes_for_counts(services, domain_bytes, group_entries)
        .unwrap_or(usize::MAX)
}

#[inline]
pub(crate) fn group_demand_index_bytes(
    registry: &someipx_protocol::service::ServiceRegistry,
) -> usize {
    let (services, domain_bytes, group_entries) = registry.group_demand_footprint();
    group_demand_bytes_for_counts(services, domain_bytes, group_entries)
}

/// Checked per-handle metadata charge covering the actual stored
/// `RegistrationKind` buffer (`domain.capacity()`), per-handle secondary index
/// copies stored by `ServiceRegistry::register` (`String::clone()` => exact
/// `domain.len()`), and bounded fixed map/node overhead (`128 B`).
/// Shared per-service Eventgroup demand index storage is charged separately via
/// `DomainShard::group_demand_charged_bytes`.
pub(crate) fn checked_registration_metadata_bytes(
    kind: &RegistrationKind,
    is_access_token: bool,
) -> Option<usize> {
    let dynamic = match kind {
        RegistrationKind::Find(query) => query.domain.capacity(),
        RegistrationKind::Provide(service) => {
            // `registrations[h]` + at most one `(owner, service)` entry in `provider_periods`.
            service
                .domain
                .capacity()
                .checked_add(service.domain.len())?
        }
        RegistrationKind::Use(service) => {
            let base = service.domain.capacity();
            if is_access_token {
                // `AcquireService` also stores `AccessTokenState` in `access_tokens[h]`.
                base.checked_add(std::mem::size_of::<
                    someipx_protocol::service::AccessTokenState,
                >())?
                .checked_add(service.domain.len())?
            } else {
                base
            }
        }
        RegistrationKind::Method { service, .. } | RegistrationKind::Event { service, .. } => {
            // `registrations[h]` + per-handle `method_owners` / `event_owners` key clone.
            service
                .domain
                .capacity()
                .checked_add(service.domain.len())?
        }
        RegistrationKind::Field { service, spec, .. } => {
            // `registrations[h]` + `field_owners` + up to 2 `method_owners` + up to 1 `event_owners`.
            let secondary_copies = 1usize
                + usize::from(spec.getter.is_some())
                + usize::from(spec.setter.is_some())
                + usize::from(spec.notifier.is_some());
            let secondary = secondary_copies.checked_mul(service.domain.len())?;
            service.domain.capacity().checked_add(secondary)?
        }
        RegistrationKind::Subscribe {
            service,
            events,
            groups,
            ..
        } => {
            let event_bytes = events.len().checked_mul(std::mem::size_of::<u16>())?;
            let group_bytes = groups.len().checked_mul(SUBSCRIBE_GROUP_ENTRY_BYTES)?;
            service
                .domain
                .capacity()
                .checked_add(event_bytes)?
                .checked_add(group_bytes)?
        }
    };
    std::mem::size_of::<HandleMeta>()
        .checked_add(std::mem::size_of::<RegistrationKind>())?
        .checked_add(128)?
        .checked_add(dynamic)
}

pub(crate) fn extract_session_role(session: &SessionRecord) -> SessionRole {
    match session.role {
        AppRole::Local => SessionRole::Local,
        AppRole::NetworkIngress => SessionRole::NetworkIngress,
        AppRole::RemoteProxy => {
            if let Some((service, period)) = &session.remote_interest {
                SessionRole::RemoteProxy {
                    service: to_proto_service(service),
                    period: RemoteInterestPeriod(*period),
                }
            } else {
                SessionRole::RemoteProxy {
                    service: DomainServiceKey::new("", 0, 0, 0),
                    period: RemoteInterestPeriod(0),
                }
            }
        }
    }
}

pub(crate) fn extract_provided_contracts(
    session: &SessionRecord,
) -> BTreeMap<DomainServiceKey, DeclaredServiceContract> {
    let mut out: BTreeMap<DomainServiceKey, DeclaredServiceContract> = BTreeMap::new();
    let Some(doc) = session.config.as_deref() else {
        return out;
    };
    for svc in &doc.services {
        let key = DomainServiceKey::new(&svc.domain, svc.service_id, svc.instance_id, svc.major);
        let has_ordinary_events = svc.events.iter().any(|event| {
            !svc.fields
                .iter()
                .any(|field| field.notifier == Some(event.id))
        });
        let has_any_events = !svc.events.is_empty();
        let entry = out.entry(key).or_insert_with(|| DeclaredServiceContract {
            minor: svc.minor,
            required_methods: BTreeSet::new(),
            required_fields: BTreeSet::new(),
            has_ordinary_events: false,
            has_any_events: false,
        });
        entry
            .required_methods
            .extend(svc.methods.iter().map(|m| m.id));
        entry
            .required_fields
            .extend(svc.fields.iter().map(|f| FieldSpec {
                getter: f.getter,
                setter: f.setter,
                notifier: f.notifier,
            }));
        entry.has_ordinary_events |= has_ordinary_events;
        entry.has_any_events |= has_any_events;
    }
    out
}

pub(crate) fn extract_event_groups(
    session: &SessionRecord,
) -> BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>> {
    let mut out: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>> = BTreeMap::new();
    let Some(doc) = session.config.as_deref() else {
        return out;
    };
    for contract in doc
        .remote_services
        .iter()
        .map(|r| &r.contract)
        .chain(doc.services.iter().map(|s| &s.contract))
    {
        let key = DomainServiceKey::new(
            &contract.domain,
            contract.service_id,
            contract.instance_id,
            contract.major,
        );
        let entry = out.entry(key).or_default();
        for ev in &contract.events {
            entry
                .entry(ev.id)
                .or_default()
                .extend(ev.groups.iter().copied());
        }
    }
    out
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
    pub(crate) fn sync_session(&mut self, session: &SessionRecord) {
        let sid = SessionId(session.id());
        if !session.is_alive_relaxed() {
            self.registry.mark_session_dead(sid);
            return;
        }
        if self.registry.session_role(sid).is_none() {
            self.registry.ensure_session(
                sid,
                extract_session_role(session),
                extract_provided_contracts(session),
                extract_event_groups(session),
            );
        }
    }

    pub(crate) fn active_remote_call_services(
        &self,
        now: someipx_protocol::time::MonoTime,
    ) -> BTreeSet<DomainServiceKey> {
        let mut out = BTreeSet::new();
        for (&token, rec) in self.calls.iter() {
            let Some(res) = self.call_resources.get(&token) else {
                continue;
            };
            if rec.deadline <= now
                || !res.caller.is_alive_relaxed()
                || !rec.handler_is_remote
                || !res.handler.is_alive_relaxed()
                || rec.access_token.is_some_and(|handle| {
                    self.registry
                        .validate_access_token(rec.caller, handle)
                        .is_err()
                })
            {
                continue;
            }
            if let Some(reg) = self.registry.registration(rec.handler_handle)
                && let RegistrationKind::Method { service, .. }
                | RegistrationKind::Field { service, .. } = &reg.kind
            {
                out.insert(service.clone());
            }
        }
        out
    }

    pub(crate) fn live_contract_services(
        &self,
        global: &GlobalState,
    ) -> BTreeSet<DomainServiceKey> {
        let mut out = BTreeSet::new();
        if self.registry.discovery_map().is_empty()
            && self.registry.transport_ready_map().is_empty()
        {
            return out;
        }
        let sessions = global.sessions.read();
        for app in sessions.apps.values() {
            if !app.is_alive_relaxed() {
                continue;
            }
            if let Some(document) = app.config.as_deref() {
                for service in document.contracts() {
                    out.insert(DomainServiceKey::new(
                        &service.domain,
                        service.service_id,
                        service.instance_id,
                        service.major,
                    ));
                }
            }
        }
        out
    }

    fn release_excess_group_demand_budget(&mut self, global: &GlobalState) {
        let actual = group_demand_index_bytes(&self.registry);
        debug_assert!(
            self.group_demand_charged_bytes >= actual,
            "shared group demand budget under-charged: charged={} actual={actual}",
            self.group_demand_charged_bytes
        );
        let released = self.group_demand_charged_bytes.saturating_sub(actual);
        if released > 0 {
            self.group_demand_charged_bytes = actual;
            self.registry_lease
                .release(&global.registry_quota, released);
        }
    }

    pub(crate) fn sync_effective_event_groups(
        &mut self,
        global: &GlobalState,
        mapping: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
    ) -> Result<(), Error> {
        let mut actions = Vec::new();
        let pending_additions = self
            .registry
            .set_effective_event_groups(mapping, &mut actions);

        // 1. Reclaim bytes from any shrunk Subscribe handle group sets and retired
        //    shared group demand entries before budgeting expansions.
        for (&handle, reg) in self.registry.registrations() {
            if matches!(reg.kind, RegistrationKind::Subscribe { .. })
                && let Some(meta) = self.handle_meta.get_mut(&handle.raw())
                && let Some(actual) = checked_registration_metadata_bytes(&reg.kind, false)
                && actual < meta.charged_bytes
            {
                let diff = meta.charged_bytes - actual;
                meta.charged_bytes = actual;
                self.registry_lease.release(&global.registry_quota, diff);
            }
        }
        self.release_excess_group_demand_budget(global);

        // 2. Budget and admit each live subscription's group additions in canonical HandleId order.
        let mut first_error = None;
        for update in pending_additions {
            let Some(reg) = self.registry.registration(update.handle) else {
                continue;
            };
            let is_local = matches!(
                self.registry.session_role(reg.owner),
                Some(SessionRole::Local)
            );
            let handle_delta = update
                .added_groups
                .len()
                .checked_mul(SUBSCRIBE_GROUP_ENTRY_BYTES);
            let index_delta = if is_local {
                let (add_svcs, add_dom, add_groups) = self
                    .registry
                    .group_demand_footprint_delta_for_add(&update.service, &update.added_groups);
                checked_group_demand_bytes_for_counts(add_svcs, add_dom, add_groups)
            } else {
                Some(0)
            };
            let total_delta = handle_delta
                .zip(index_delta)
                .and_then(|(h, i)| h.checked_add(i));
            let Some((handle_delta, index_delta, total_delta)) = handle_delta
                .zip(index_delta)
                .zip(total_delta)
                .map(|((h, i), t)| (h, i, t))
            else {
                self.registry_lease.reject_overflow(
                    &global.registry_quota,
                    format_args!(
                        "boot={} handle={} stage=effective_event_groups_expand",
                        global.boot,
                        update.handle.raw()
                    ),
                );
                if first_error.is_none() {
                    first_error = Some(GlobalState::err_resource(
                        ResourceReason::SingleItemTooLarge,
                        "registry memory byte budget",
                    ));
                }
                self.registry
                    .reject_subscription_group_expansion(update.handle, &mut actions);
                continue;
            };
            if total_delta > 0
                && let Err(reason) = self.registry_lease.try_acquire(
                    &global.registry_quota,
                    total_delta,
                    format_args!(
                        "boot={} handle={} stage=effective_event_groups_expand",
                        global.boot,
                        update.handle.raw()
                    ),
                )
            {
                if first_error.is_none() {
                    first_error = Some(GlobalState::err_resource(
                        reason,
                        "registry memory byte budget",
                    ));
                }
                self.registry
                    .reject_subscription_group_expansion(update.handle, &mut actions);
                continue;
            }
            if self.registry.apply_subscription_group_additions(
                update.handle,
                update.added_groups,
                &mut actions,
            ) {
                if let Some(meta) = self.handle_meta.get_mut(&update.handle.raw()) {
                    meta.charged_bytes = meta
                        .charged_bytes
                        .checked_add(handle_delta)
                        .expect("charged_bytes bounded by registry_quota.limit()");
                }
                self.group_demand_charged_bytes = self
                    .group_demand_charged_bytes
                    .checked_add(index_delta)
                    .expect("group_demand_charged_bytes bounded by registry_quota.limit()");
            } else if total_delta > 0 {
                self.registry_lease
                    .release(&global.registry_quota, total_delta);
            }
        }
        debug_assert_eq!(
            self.group_demand_charged_bytes,
            group_demand_index_bytes(&self.registry)
        );
        self.apply_service_actions(global, actions);
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    pub(crate) fn finalize_removed_handles(
        &mut self,
        global: &GlobalState,
        removed: Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
    ) {
        for (handle, owner, kind, cause) in removed {
            let raw = handle.raw();
            if let Some(meta) = self.handle_meta.remove(&raw) {
                self.registry_lease
                    .release(&global.registry_quota, meta.charged_bytes);
            }
            self.field_payloads.remove(&raw);
            log_registration_change(&kind, global.boot, owner.raw(), raw, cause);
        }
        self.release_excess_group_demand_budget(global);
    }

    pub(crate) fn prune_invalid_publications(&mut self, global: &GlobalState) {
        let released = self
            .network_publications
            .retain(|publication| publication.validity.is_valid());
        if released > 0 {
            self.calls_lease.release(&global.calls_quota, released);
        }
    }

    pub(crate) fn apply_service_actions(
        &mut self,
        global: &GlobalState,
        actions: Vec<ServiceAction>,
    ) {
        let shard_idx = self.shard_index();
        let mut lifetimes_ended = false;
        for action in actions {
            match action {
                ServiceAction::LifetimeStarted(key) => {
                    self.publication_lifetimes
                        .insert(key, tokio::sync::watch::channel(true).0);
                }
                ServiceAction::LifetimeEnded(key) => {
                    if let Some(tx) = self.publication_lifetimes.remove(&key) {
                        tx.send_replace(false);
                    }
                    lifetimes_ended = true;
                }
                ServiceAction::TokenEnded {
                    token,
                    owner,
                    reason,
                } => {
                    let (code, message) = match reason {
                        TokenEndReason::Released => {
                            (ErrorCode::Cancelled, "service token released")
                        }
                        TokenEndReason::IncarnationChanged => {
                            (ErrorCode::Unavailable, "service incarnation changed")
                        }
                        TokenEndReason::DomainRemoved => {
                            (ErrorCode::Unavailable, "network domain removed")
                        }
                    };
                    let token_handle = token.raw();
                    let owner_session = self
                        .handle_meta
                        .get(&token_handle)
                        .map(|m| m.owner.session)
                        .or_else(|| global.session_by_id(owner.raw()).map(|s| s.0.session));
                    if let Some(session) = owner_session {
                        let token_ref = to_proto_resource_ref(ControlResourceRef {
                            session,
                            handle: token_handle,
                        });
                        // Normal caller token release (`release_service` / `stop_watch_service`)
                        // must detach with `StaleHandle` so providers drain already-sent
                        // Fire-and-Forget frames rather than treating it as hard revocation.
                        let grant_code = if matches!(reason, TokenEndReason::Released) {
                            ErrorCode::StaleHandle
                        } else {
                            ErrorCode::Cancelled
                        };
                        self.revoke_direct_scope(
                            global,
                            DirectRevokeScope::TokenResource(token_ref),
                            grant_code,
                            message,
                            false,
                        );
                    }
                    let now_mono = global.mono_now();
                    let terminated = self.calls.drain_scope(
                        CentralizedCleanupScope::AccessToken(token),
                        TerminalKind::Unavailable,
                        now_mono,
                    );
                    for term in terminated {
                        if let Some(res) = self.release_call_resources(global, &term.record, true) {
                            self.finish_call(
                                global,
                                &term.record,
                                &res,
                                Err(GlobalState::err(code.clone(), message)),
                                "lifecycle",
                            );
                        }
                    }
                }
                ServiceAction::SubscriptionClosed { handle, owner, .. } => {
                    let session = self
                        .handle_meta
                        .get(&handle.raw())
                        .map(|m| Arc::clone(&m.owner))
                        .or_else(|| global.session_by_id(owner.raw()).map(|s| s.0));
                    if let Some(session) = session {
                        global.event_to(
                            shard_idx,
                            &session,
                            Event::Subscription {
                                handle: handle.raw(),
                                state: SubscriptionState::Closed,
                            },
                        );
                    }
                }
                ServiceAction::SubscriptionStateChanged {
                    handle,
                    owner,
                    state,
                } => {
                    let session = self
                        .handle_meta
                        .get(&handle.raw())
                        .map(|m| Arc::clone(&m.owner))
                        .or_else(|| global.session_by_id(owner.raw()).map(|s| s.0));
                    if let Some(session) = session {
                        global.event_to(
                            shard_idx,
                            &session,
                            Event::Subscription {
                                handle: handle.raw(),
                                state: from_proto_sub_state(state),
                            },
                        );
                    }
                }
                ServiceAction::DeliverLocalFieldInitial {
                    subscription,
                    owner,
                    scoped_subscription,
                    service,
                    field_handle,
                    event_id,
                } => {
                    let session = self
                        .handle_meta
                        .get(&subscription.raw())
                        .map(|m| Arc::clone(&m.owner))
                        .or_else(|| global.session_by_id(owner.raw()).map(|s| s.0));
                    if let Some(session) = session
                        && let Some(retained) = self.field_payloads.get(&field_handle.raw())
                        && let Some(payload) = &retained.value
                    {
                        global.event_to(
                            shard_idx,
                            &session,
                            Event::Notification {
                                subscription: scoped_subscription.map(HandleId::raw),
                                service: from_proto_service(&service),
                                event: event_id,
                                wire_prefix: retained.wire_prefix,
                                payload: payload.clone(),
                            },
                        );
                    }
                }
                ServiceAction::Discovered {
                    owner,
                    service,
                    minor,
                    available,
                } => {
                    if let Some(session) = global.session_by_id(owner.raw()) {
                        global.event_to(
                            shard_idx,
                            &session.0,
                            Event::Discovered {
                                service: from_proto_service(&service),
                                minor,
                                available,
                            },
                        );
                    }
                }
                ServiceAction::RemoteInterestEnded { service, .. } => {
                    global
                        .connections
                        .forget_service(&from_proto_service(&service));
                }
                ServiceAction::ServiceStateChanged {
                    service,
                    discovered,
                } => {
                    self.emit_service_state(global, &from_proto_service(&service), discovered);
                }
                ServiceAction::FailRemoteServiceCalls { service, reason } => {
                    let message = match reason {
                        RemoteCallFailReason::ServiceWithdrawn => {
                            "service withdrawn; remote execution may have occurred"
                        }
                        RemoteCallFailReason::DomainOffline => {
                            "network domain offline; remote execution may have occurred"
                        }
                        RemoteCallFailReason::DomainPaused => {
                            "network domain paused; remote execution may have occurred"
                        }
                    };
                    let now_mono = global.mono_now();
                    let terminated = self.calls.drain_scope(
                        CentralizedCleanupScope::RemoteService(&service),
                        TerminalKind::Unavailable,
                        now_mono,
                    );
                    for term in terminated {
                        if let Some(res) = self.release_call_resources(global, &term.record, true) {
                            self.finish_call(
                                global,
                                &term.record,
                                &res,
                                Err(GlobalState::err(ErrorCode::Unavailable, message)),
                                "lifecycle",
                            );
                        }
                    }
                }
                ServiceAction::FailRemoteDomainCalls { domain, reason } => {
                    let message = match reason {
                        RemoteCallFailReason::ServiceWithdrawn => {
                            "service withdrawn; remote execution may have occurred"
                        }
                        RemoteCallFailReason::DomainOffline => {
                            "network domain offline; remote execution may have occurred"
                        }
                        RemoteCallFailReason::DomainPaused => {
                            "network domain paused; remote execution may have occurred"
                        }
                    };
                    let now_mono = global.mono_now();
                    let terminated = self.calls.drain_scope(
                        CentralizedCleanupScope::RemoteDomain(&domain),
                        TerminalKind::Unavailable,
                        now_mono,
                    );
                    for term in terminated {
                        if let Some(res) = self.release_call_resources(global, &term.record, true) {
                            self.finish_call(
                                global,
                                &term.record,
                                &res,
                                Err(GlobalState::err(ErrorCode::Unavailable, message)),
                                "lifecycle",
                            );
                        }
                    }
                }
                ServiceAction::RevokeDomainDirectGrants { domain, reason } => {
                    let reason_str = match reason {
                        DomainRevokeReason::Offline => "domain offline",
                        DomainRevokeReason::Paused => "domain paused",
                    };
                    self.revoke_direct_scope(
                        global,
                        DirectRevokeScope::Domain(&domain),
                        ErrorCode::Cancelled,
                        reason_str,
                        false,
                    );
                }
                ServiceAction::ControlChanged => {
                    self.notify_control();
                }
            }
        }
        if lifetimes_ended {
            self.prune_invalid_publications(global);
        }
        self.uncovered_remote_interests = self.registry.has_uncovered_remote_interests();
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
        if app.role != AppRole::RemoteProxy {
            return true;
        }
        app.remote_interest
            .as_ref()
            .is_some_and(|(service, period)| {
                self.registry
                    .service_interests()
                    .get(&to_proto_service(service))
                    == Some(&RemoteInterestPeriod(*period))
            })
    }

    pub(crate) fn provider(&self, owner: &SessionRecord, s: &ServiceKey) -> bool {
        owner.is_alive_relaxed()
            && self
                .registry
                .is_provider(SessionId(owner.id()), &to_proto_service(s))
    }

    pub(crate) fn provider_generation(&self, service: &ServiceKey) -> u64 {
        self.registry
            .service_incarnation(&to_proto_service(service))
            .map_or(0, |inc| inc.raw())
    }

    pub(crate) fn access_service(&self, app: u64, handle: u64) -> Result<ServiceKey, Error> {
        self.registry
            .validate_access_token(SessionId(app), HandleId(handle))
            .map(|s| from_proto_service(&s))
            .map_err(|err| match err {
                ServiceError::AlreadyReleased => {
                    GlobalState::err(ErrorCode::AlreadyReleased, "service token released")
                }
                ServiceError::NotOwner => {
                    GlobalState::err(ErrorCode::NotOwner, "service token owner")
                }
                ServiceError::InvalidHandle => {
                    GlobalState::err(ErrorCode::InvalidMessage, "not a service token")
                }
                other => map_service_error(other),
            })
    }

    pub(crate) fn scoped_subscription_available(&self, handle: u64) -> bool {
        self.registry
            .scoped_subscription_available(HandleId(handle))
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
        let proto_svc = to_proto_service(service);
        caller
            .config
            .as_deref()
            .and_then(configured)
            .or_else(|| {
                self.registry
                    .registrations()
                    .iter()
                    .filter(|(_, reg)| {
                        matches!(&reg.kind, RegistrationKind::Provide(k) if k == &proto_svc)
                            && self.registry.is_provider(reg.owner, &proto_svc)
                    })
                    .filter_map(|(h, _)| self.handle_meta.get(&h.raw()))
                    .filter_map(|meta| meta.owner.config.as_deref())
                    .find_map(configured)
            })
            .ok_or_else(|| {
                GlobalState::err(
                    ErrorCode::InvalidConfig,
                    "method requires an interface declaration",
                )
            })
    }

    pub(crate) fn invalidate_changed_access(&mut self, global: &GlobalState) {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        self.registry.reconcile_lifecycle(
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        );
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
    }

    pub(crate) fn registered_handler(
        &self,
        s: &ServiceKey,
        m: u16,
    ) -> Option<(u64, Arc<SessionRecord>)> {
        let (handle, _) = self
            .registry
            .registered_method_owner(&to_proto_service(s), m)?;
        let meta = self.handle_meta.get(&handle.raw())?;
        Some((handle.raw(), Arc::clone(&meta.owner)))
    }

    pub(crate) fn prepare_handle_allocation(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        kind: &RegistrationKind,
        is_access_token: bool,
    ) -> Result<PreparedHandle, Error> {
        owner.mark_shard_touched(self.shard_index())?;
        let handle_bytes = checked_registration_metadata_bytes(kind, is_access_token);
        let index_delta = if owner.role == AppRole::Local
            && let RegistrationKind::Subscribe {
                service, groups, ..
            } = kind
        {
            let (add_svcs, add_dom, add_groups) = self
                .registry
                .group_demand_footprint_delta_for_add(service, groups);
            checked_group_demand_bytes_for_counts(add_svcs, add_dom, add_groups)
        } else {
            Some(0)
        };
        let total_bytes = handle_bytes
            .zip(index_delta)
            .and_then(|(h, i)| h.checked_add(i));
        let Some((handle_bytes, index_delta, total_bytes)) = handle_bytes
            .zip(index_delta)
            .zip(total_bytes)
            .map(|((h, i), t)| (h, i, t))
        else {
            self.registry_lease.reject_overflow(
                &global.registry_quota,
                format_args!(
                    "boot={} session={} app={} stage=registry_alloc",
                    global.boot,
                    owner.id(),
                    owner.name
                ),
            );
            return Err(GlobalState::err_resource(
                ResourceReason::SingleItemTooLarge,
                "registry memory byte budget",
            ));
        };
        self.registry_lease
            .try_acquire(
                &global.registry_quota,
                total_bytes,
                format_args!(
                    "boot={} session={} app={} stage=registry_alloc",
                    global.boot,
                    owner.id(),
                    owner.name
                ),
            )
            .map_err(|reason| GlobalState::err_resource(reason, "registry memory byte budget"))?;
        self.sync_session(owner);
        Ok(PreparedHandle {
            handle: self.next_id(),
            handle_bytes,
            index_delta,
            consumed: false,
        })
    }

    /// Consume a prepared handle reservation on failed registration and release
    /// its full pre-acquired byte charge back to `registry_lease` exactly once.
    pub(crate) fn abort_handle_allocation(
        &mut self,
        global: &GlobalState,
        prepared: PreparedHandle,
    ) {
        let (_handle, handle_bytes, index_delta) = prepared.consume();
        let total = handle_bytes
            .checked_add(index_delta)
            .expect("prepared total already admitted within registry_quota.limit()");
        self.registry_lease.release(&global.registry_quota, total);
    }

    /// Consume a prepared handle reservation after `ServiceRegistry` insertion
    /// succeeds, transferring ownership into `handle_meta` and
    /// `group_demand_charged_bytes`.
    pub(crate) fn commit_handle_allocation(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        prepared: PreparedHandle,
        field_payload: Option<RetainedFieldPayload>,
    ) {
        let (handle, handle_bytes, index_delta) = prepared.consume();
        let owner_id = owner.id();
        let other_provider_service =
            if self.direct.grant_count() > 0 && owner.role == AppRole::Local {
                self.registry
                    .registration(HandleId(handle))
                    .and_then(|reg| match &reg.kind {
                        RegistrationKind::Provide(s)
                        | RegistrationKind::Method { service: s, .. }
                        | RegistrationKind::Event { service: s, .. }
                        | RegistrationKind::Field { service: s, .. } => Some(s.clone()),
                        _ => None,
                    })
            } else {
                None
            };
        if let Some(s) = other_provider_service {
            self.revoke_direct_scope(
                global,
                DirectRevokeScope::OtherProviderForService {
                    service: &s,
                    new_provider: SessionId(owner_id),
                },
                ErrorCode::Cancelled,
                "additional local provider",
                false,
            );
        }
        if let Some(reg) = self.registry.registration(HandleId(handle)) {
            log_registration_change(&reg.kind, global.boot, owner_id, handle, "registered");
        }
        self.handle_meta.insert(
            handle,
            HandleMeta {
                owner: Arc::clone(owner),
                charged_bytes: handle_bytes,
            },
        );
        self.group_demand_charged_bytes = self
            .group_demand_charged_bytes
            .checked_add(index_delta)
            .expect("group_demand_charged_bytes bounded by registry_quota.limit()");
        if index_delta > 0 {
            debug_assert_eq!(
                self.group_demand_charged_bytes,
                group_demand_index_bytes(&self.registry)
            );
        }
        if let Some(payload) = field_payload {
            self.field_payloads.insert(handle, payload);
        }
    }

    pub(crate) fn alloc_registration(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        kind: RegistrationKind,
        field_payload: Option<RetainedFieldPayload>,
    ) -> Result<Reply, Error> {
        let prepared = self.prepare_handle_allocation(global, owner, &kind, false)?;
        let handle = prepared.handle();
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if let Err(err) = self.registry.register(
            HandleId(handle),
            SessionId(owner.id()),
            kind,
            &active_remote,
            &live_contracts,
            &mut actions,
        ) {
            self.abort_handle_allocation(global, prepared);
            return Err(map_service_error(err));
        }
        self.commit_handle_allocation(global, owner, prepared, field_payload);
        self.apply_service_actions(global, actions);
        Ok(Reply::Handle { handle })
    }

    #[cfg(test)]
    pub(crate) fn remove_registration_direct(
        &mut self,
        global: &GlobalState,
        handle: u64,
        cause: &'static str,
    ) -> bool {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let Some(reg) = self.registry.remove_registration(
            HandleId(handle),
            &active_remote,
            &live_contracts,
            &mut actions,
        ) else {
            return false;
        };
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, vec![(HandleId(handle), reg.owner, reg.kind, cause)]);
        true
    }
}

#[cfg(test)]
impl Runtime {
    pub(crate) fn alloc_kind(
        &self,
        owner: u64,
        kind: RegistrationKind,
        field_payload: Option<RetainedFieldPayload>,
    ) -> Result<Reply, Error> {
        let session = self
            .global
            .session_by_id(owner)
            .ok_or_else(|| GlobalState::err(ErrorCode::Disconnected, "application unavailable"))?;
        let domain = match &kind {
            RegistrationKind::Find(q) => q.domain.as_str(),
            other => other.service().expect("service key").domain.as_str(),
        };
        let shard_idx = self.shard_for_domain(domain);
        let mut shard = self.shards[shard_idx].lock();
        shard.alloc_registration(&self.global, &session.0, kind, field_payload)
    }

    pub(crate) fn remove_resource(&self, handle: u64, cause: &'static str) -> bool {
        let Some(shard_idx) = crate::shard::decode_shard_id(handle, self.shards.len()) else {
            return false;
        };
        let mut shard = self.shards[shard_idx].lock();
        shard.remove_registration_direct(&self.global, handle, cause)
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

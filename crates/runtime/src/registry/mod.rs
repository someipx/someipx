//! Execution-layer registration, authorization, quota leasing, and action
//! application bridging `DomainShard` to the authoritative
//! [`someipx_protocol::service::ServiceRegistry`].

mod actions;
mod shard_ops;

use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::shard::HandleMeta;
use someipx_ipc::*;
use someipx_protocol::id::{DomainServiceKey, RemoteInterestPeriod, ServiceKey as ProtoServiceKey};
use someipx_protocol::service::{
    DeclaredServiceContract, DiscoveryQuery as ProtoDiscoveryQuery, FieldSpec, RegistrationKind,
    ServiceError, SessionRole, SubscriptionStatus,
};
use std::collections::{BTreeMap, BTreeSet};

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
/// [`crate::shard::DomainShard::prepare_handle_allocation`] and consumed exactly once by
/// either [`crate::shard::DomainShard::commit_handle_allocation`] or
/// [`crate::shard::DomainShard::abort_handle_allocation`].
#[must_use]
#[derive(Debug)]
pub(crate) struct PreparedHandle {
    pub(super) handle: u64,
    pub(super) handle_bytes: usize,
    pub(super) index_delta: usize,
    pub(super) consumed: bool,
}

impl PreparedHandle {
    #[inline]
    pub(crate) fn handle(&self) -> u64 {
        self.handle
    }

    #[inline]
    pub(super) fn consume(mut self) -> (u64, usize, usize) {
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

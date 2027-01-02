//! Per-shard handle quota leasing, session synchronization, authorization,
//! and registration lifecycle operations.

use super::{
    PreparedHandle, SUBSCRIBE_GROUP_ENTRY_BYTES, checked_group_demand_bytes_for_counts,
    checked_registration_metadata_bytes, extract_event_groups, extract_provided_contracts,
    extract_session_role, from_proto_service, group_demand_index_bytes, map_service_error,
    to_proto_service, validate_declared_interface,
};
use crate::AuthorizationContext;
#[cfg(test)]
use crate::Runtime;
#[cfg(test)]
use crate::direct::DirectAttachment;
use crate::file_diagnostics::log_registration_change;
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::routing::OperationContext;
use crate::shard::{DomainShard, HandleMeta, RetainedFieldPayload};
use someipx_ipc::*;
use someipx_observability::resource::ResourceReason;
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{DomainServiceKey, HandleId, RemoteInterestPeriod, SessionId};
use someipx_protocol::service::{RegistrationKind, ServiceError, SessionRole};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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

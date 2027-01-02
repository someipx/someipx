//! Per-shard handle admission, session synchronization, authorization,
//! and registration lifecycle operations.

use super::{
    as_service_ref, extract_event_groups, extract_provided_contracts, extract_session_role,
    from_proto_service, map_service_error, validate_declared_interface,
};
use crate::AuthorizationContext;
#[cfg(test)]
use crate::Runtime;
use crate::file_diagnostics::log_registration_change;
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::routing::OperationContext;
use crate::shard::{DomainShard, HandleMeta, RetainedFieldPayload};
use someipx_ipc::*;
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{DomainServiceKey, HandleId, RemoteInterestPeriod, SessionId};
use someipx_protocol::service::{RegistrationKind, ServiceError};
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
        for (_, rec, res) in self.calls.iter_entries() {
            if rec.deadline <= now
                || !res.caller.is_alive_relaxed()
                || !rec.handler_is_remote
                || !res.handler.is_alive_relaxed()
                || rec.access_token.is_some_and(|handle| {
                    self.registry
                        .validate_access_token_ref(rec.caller, handle)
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
        if !self.registry.has_network_state() {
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

    pub(crate) fn sync_effective_event_groups(
        &mut self,
        global: &GlobalState,
        mapping: BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>,
        network_fanout_domains: BTreeSet<String>,
        static_subscriber_services: BTreeSet<DomainServiceKey>,
    ) {
        self.network_fanout_domains = network_fanout_domains;
        self.static_subscriber_services = static_subscriber_services;
        let mut actions = Vec::new();
        self.registry
            .set_effective_event_groups(mapping, &mut actions);
        self.apply_service_actions(global, actions);
        self.sync_all_direct_event_fanout(global);
    }

    pub(crate) fn finalize_removed_handles(
        &mut self,
        global: &GlobalState,
        removed: Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
    ) {
        let count = removed.len();
        for (handle, owner, kind, cause) in removed {
            log_registration_change(&kind, global.boot, owner.raw(), handle.raw(), cause);
        }
        global.release_registrations(count);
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
    ) -> Result<bool, Error> {
        let mut invoked = false;
        if let Some(policy) = self.current_authorizer(global) {
            invoked = true;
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
        validate_declared_interface(application, command)?;
        Ok(invoked)
    }

    pub(crate) fn proxy_interest_current(&self, app: &SessionRecord) -> bool {
        if app.role != AppRole::RemoteProxy {
            return true;
        }
        app.remote_interest
            .as_ref()
            .is_some_and(|(service, period)| {
                self.registry.service_interest(as_service_ref(service))
                    == Some(RemoteInterestPeriod(*period))
            })
    }

    pub(crate) fn provider(&self, owner: &SessionRecord, s: &ServiceKey) -> bool {
        owner.is_alive_relaxed()
            && self
                .registry
                .is_provider(SessionId(owner.id()), as_service_ref(s))
    }

    pub(crate) fn provider_generation(&self, service: &ServiceKey) -> u64 {
        self.registry
            .service_incarnation(as_service_ref(service))
            .map_or(0, |inc| inc.raw())
    }

    pub(crate) fn access_service(&self, app: u64, handle: u64) -> Result<ServiceKey, Error> {
        self.registry
            .validate_access_token_ref(SessionId(app), HandleId(handle))
            .map(from_proto_service)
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
        let sref = as_service_ref(service);
        caller
            .config
            .as_deref()
            .and_then(configured)
            .or_else(|| {
                self.registry
                    .registrations()
                    .values()
                    .filter(|reg| {
                        matches!(&reg.kind, RegistrationKind::Provide(k) if k == &sref)
                            && self.registry.is_provider(reg.owner, sref)
                    })
                    .filter_map(|reg| reg.meta.owner.config.as_deref())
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
        let (handle, _, meta) = self
            .registry
            .registered_method_owner_meta(as_service_ref(s), m)?;
        Some((handle.raw(), Arc::clone(&meta.owner)))
    }

    /// Reserve one registration slot under the global count ceiling and return
    /// a fresh shard-encoded handle ID.
    pub(crate) fn reserve_handle(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
    ) -> Result<u64, Error> {
        owner.mark_shard_touched(self.shard_index())?;
        global.try_reserve_registration(owner)?;
        self.sync_session(owner);
        Ok(self.next_id())
    }

    /// Perform post-insertion side effects (direct-grant revocation when a
    /// second local provider joins, and lifecycle logging).
    pub(crate) fn post_register_handle(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        handle: u64,
    ) {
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
            );
        }
        if let Some(reg) = self.registry.registration(HandleId(handle)) {
            log_registration_change(&reg.kind, global.boot, owner_id, handle, "registered");
        }
    }

    pub(crate) fn alloc_registration(
        &mut self,
        global: &GlobalState,
        owner: &Arc<SessionRecord>,
        kind: RegistrationKind,
        field_payload: Option<RetainedFieldPayload>,
    ) -> Result<Reply, Error> {
        let handle = self.reserve_handle(global, owner)?;
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let meta = HandleMeta {
            owner: Arc::clone(owner),
            field_payload: field_payload.map(Box::new),
        };
        if let Err(err) = self.registry.register_with_meta(
            HandleId(handle),
            SessionId(owner.id()),
            kind,
            meta,
            &active_remote,
            &live_contracts,
            &mut actions,
        ) {
            global.release_registrations(1);
            return Err(map_service_error(err));
        }
        self.post_register_handle(global, owner, handle);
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

    pub(crate) fn maybe_propose_direct_for_service(&self, service: &ServiceKey) {
        let shard_idx = self.shard_for_domain(&service.domain);
        let mut shard = self.shards[shard_idx].lock();
        shard.maybe_propose_direct_for_service(&self.global, service);
    }
}

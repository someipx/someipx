//! Direct-IPC proposal evaluation and inline 1-step socketpair attachment.

use super::{
    DirectGrantEndpoints, from_proto_grant_key, peer_ref_and_identity, to_proto_resource_ref,
};
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::registry::{as_service_ref, to_proto_service};
use crate::shard::DomainShard;
use crate::{DirectGrantContext, DirectMember};
use someipx_config::valid_method_id;
use someipx_ipc::{
    ControlResourceRef, DirectGrant, DirectPeerRef, DirectRole, Event, GrantKey, ServerMessage,
    ServiceKey,
};
use someipx_protocol::direct::{
    DIRECT_ATTACH_FD_HOLD_MICROS, DirectCandidate, DirectGrantMember, DirectIssuedGrant,
    DirectPeerRole, DirectProposalInput, DirectResourceRef,
};
use someipx_protocol::id::{DomainServiceKey, HandleId, ServiceIncarnation, SessionId};
use someipx_protocol::time::MonoDuration;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    sync::{Arc, atomic::Ordering},
};

#[cfg(unix)]
fn create_direct_socket_pair(
    key: GrantKey,
    service: &ServiceKey,
) -> io::Result<(
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
)> {
    let pair = std::os::unix::net::UnixStream::pair()?;
    for fd in [&pair.0, &pair.1] {
        fd.set_nonblocking(true)?;
        if let Err(e) = someipx_ipc::tune_data_socket(fd) {
            static TUNE_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = TUNE_RATE.check() {
                log::warn!(
                    target: "runtime.direct",
                    "boot={} event=socket_buffer_tune_failed grant={} {} error={e}{}",
                    key.issuer_boot,
                    key.grant_id,
                    crate::file_diagnostics::FmtService(service),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }
    Ok(pair)
}

impl DomainShard {
    pub(crate) fn has_other_local_service_owner(
        &self,
        provider_id: u64,
        service: &ServiceKey,
    ) -> bool {
        self.registry
            .has_other_local_service_owner(SessionId(provider_id), as_service_ref(service))
    }

    pub(super) fn is_sole_local_provider(
        &self,
        provider: &SessionRecord,
        service: &ServiceKey,
    ) -> bool {
        provider.role == AppRole::Local
            && provider.is_alive_relaxed()
            && !self.has_other_local_service_owner(provider.id(), service)
    }

    fn is_ordinary_method(
        &self,
        caller: &SessionRecord,
        provider: &SessionRecord,
        service: &ServiceKey,
        method: u16,
    ) -> bool {
        if !valid_method_id(method) {
            return false;
        }
        self.method_mode(caller, service, method).is_ok_and(|mode| {
            self.method_mode(provider, service, method)
                .is_ok_and(|other| other == mode)
        })
    }

    pub(crate) fn maybe_propose_direct_for_service(
        &mut self,
        global: &GlobalState,
        service: &ServiceKey,
    ) {
        if !cfg!(unix) || global.is_stopping() {
            return;
        }
        let proto_svc = to_proto_service(service);
        if !self.registry.local_available(&proto_svc) {
            return;
        }
        let generation = self.provider_generation(service);
        let Some(minor) = self.service_minor(global, service) else {
            return;
        };
        let tokens: Vec<(Arc<SessionRecord>, u64)> = self
            .registry
            .access_tokens()
            .iter()
            .filter_map(|(&token_handle, token)| {
                if token.invalidated
                    || token.incarnation != ServiceIncarnation(generation)
                    || token.service != proto_svc
                {
                    return None;
                }
                let meta = self.registry.meta(token_handle)?;
                if !meta.owner.is_alive_relaxed() {
                    return None;
                }
                Some((Arc::clone(&meta.owner), token_handle.raw()))
            })
            .collect();
        for (caller, token_handle) in tokens {
            self.maybe_propose_direct_for_token(global, &caller, token_handle, service, minor);
        }
    }

    fn resolve_sole_local_provider(
        &self,
        proto_svc: &DomainServiceKey,
        service: &ServiceKey,
        caller: &SessionRecord,
        shard_idx: usize,
    ) -> Option<(Arc<SessionRecord>, u64)> {
        let providers: Vec<(Arc<SessionRecord>, u64)> = self
            .registry
            .local_provide_handles(proto_svc)
            .into_iter()
            .filter_map(|(_, h)| {
                let meta = self.registry.meta(h)?;
                Some((Arc::clone(&meta.owner), h.raw()))
            })
            .collect();
        let unique_owners: HashSet<u64> = providers.iter().map(|(owner, _)| owner.id()).collect();
        if unique_owners.len() != 1 {
            return None;
        }
        let (provider, provider_handle) = &providers[0];
        let provider = Arc::clone(provider);
        let provider_handle = *provider_handle;
        if caller.id() == provider.id()
            || !self.is_sole_local_provider(&provider, service)
            || provider.mark_shard_touched(shard_idx).is_err()
            || caller.role != AppRole::Local
            || provider.role != AppRole::Local
        {
            return None;
        }
        Some((provider, provider_handle))
    }

    fn collect_direct_candidate_members(
        &self,
        caller: &SessionRecord,
        provider: &SessionRecord,
        service: &ServiceKey,
        proto_svc: &DomainServiceKey,
        token_handle: u64,
        method_paused: bool,
    ) -> Vec<DirectGrantMember> {
        let provider_sid = SessionId(provider.id());
        let mut raw_members: Vec<DirectGrantMember> = Vec::new();
        if !method_paused {
            for method in self
                .registry
                .provider_methods_for_service(provider_sid, proto_svc)
            {
                if self.is_ordinary_method(caller, provider, service, method) {
                    let ff = matches!(self.method_mode(provider, service, method), Ok(true));
                    raw_members.push(DirectGrantMember::Method {
                        id: method,
                        fire_and_forget: ff,
                    });
                }
            }
        }
        for (handle, events) in self.registry.token_subscriptions(
            SessionId(caller.id()),
            HandleId(token_handle),
            proto_svc,
        ) {
            if !self.scoped_subscription_available(handle.raw()) {
                continue;
            }
            for id in events {
                if self
                    .registry
                    .registered_event_owner(proto_svc, id)
                    .is_some_and(|(_, owner)| owner == provider_sid)
                {
                    raw_members.push(DirectGrantMember::Event {
                        id,
                        subscription: handle,
                    });
                }
            }
        }
        raw_members.sort_by_key(|m| (m.subscription(), m.member_id()));
        raw_members.dedup_by_key(|m| (m.subscription(), m.member_id()));
        raw_members
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_direct_candidates(
        &mut self,
        global: &GlobalState,
        caller: &SessionRecord,
        caller_identity: &someipx_ipc::local_auth::PeerIdentity,
        provider: &SessionRecord,
        provider_identity: &someipx_ipc::local_auth::PeerIdentity,
        service: &ServiceKey,
        minor: u32,
        proto_token_ref: DirectResourceRef,
        raw_members: Vec<DirectGrantMember>,
    ) -> Vec<DirectCandidate> {
        let auth_changed = self.cached_auth_gen() != global.authorizer_gen.load(Ordering::Acquire);
        let policy = self.current_authorizer(global);
        // Group raw members by subscription (`None` = token methods, `Some(sub)` = subscription events)
        // so unchanged scopes already covered under the current authorizer skip re-invoking the authorizer.
        let mut grouped: BTreeMap<Option<HandleId>, Vec<DirectGrantMember>> = BTreeMap::new();
        for member in raw_members {
            grouped
                .entry(member.subscription())
                .or_default()
                .push(member);
        }
        let mut candidates = Vec::new();
        for (sub, group_members) in grouped {
            let expected_ids: BTreeSet<u16> = group_members.iter().map(|m| m.member_id()).collect();
            let already_covered = !auth_changed
                && self.direct.iter().any(|(_, g)| {
                    g.token_resource == proto_token_ref
                        && g.scope.subscription() == sub
                        && g.scope.members() == &expected_ids
                });
            if already_covered {
                for member in group_members {
                    candidates.push(DirectCandidate {
                        member,
                        policy_allowed: true,
                    });
                }
                continue;
            }
            for member in group_members {
                let policy_allowed = if let Some(policy) = &policy {
                    let direct_member = match member {
                        DirectGrantMember::Event { id, subscription } => DirectMember::Event {
                            id,
                            subscription: subscription.raw(),
                        },
                        DirectGrantMember::Method {
                            id,
                            fire_and_forget,
                        } => DirectMember::Method {
                            id,
                            fire_and_forget,
                        },
                    };
                    let ctx = DirectGrantContext {
                        caller_application: &caller.name,
                        caller_session: caller.session,
                        caller_identity,
                        provider_application: &provider.name,
                        provider_session: provider.session,
                        provider_identity,
                        service,
                        minor,
                        member: direct_member,
                    };
                    match policy.authorize_direct(&ctx) {
                        Ok(()) => true,
                        Err(err) => {
                            static AUTHZ_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = AUTHZ_RATE.check() {
                                log::warn!(
                                    target: "runtime.direct",
                                    "boot={} event=grant_denied {} member=0x{:04x} caller={} provider={} error={:?}{}",
                                    global.boot,
                                    crate::file_diagnostics::FmtService(service),
                                    member.member_id(),
                                    caller.id(),
                                    provider.id(),
                                    err.code,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            false
                        }
                    }
                } else {
                    true
                };
                candidates.push(DirectCandidate {
                    member,
                    policy_allowed,
                });
            }
        }
        candidates
    }

    #[allow(clippy::too_many_arguments)]
    fn attach_issued_direct_grants(
        &mut self,
        global: &GlobalState,
        issued: Vec<DirectIssuedGrant>,
        shard_idx: usize,
        caller: &Arc<SessionRecord>,
        provider: &Arc<SessionRecord>,
        caller_peer: &DirectPeerRef,
        provider_peer: &DirectPeerRef,
        service: &ServiceKey,
        minor: u32,
        provider_resource: ControlResourceRef,
        token_resource: ControlResourceRef,
    ) {
        for grant_item in issued {
            let proto_key = grant_item.key;
            let ipc_key = from_proto_grant_key(proto_key);

            #[cfg(unix)]
            let (provider_fd, caller_fd) = match create_direct_socket_pair(ipc_key, service) {
                Ok((left, right)) => (Some(Arc::new(left.into())), Some(Arc::new(right.into()))),
                Err(error) => {
                    static PAIR_ERR_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = PAIR_ERR_RATE.check() {
                        log::warn!(
                            target: "runtime.direct",
                            "boot={} event=socketpair_failed grant={} {} caller={} provider={} kind={:?} error={error}{}",
                            global.boot,
                            ipc_key.grant_id,
                            crate::file_diagnostics::FmtService(service),
                            caller.id(),
                            provider.id(),
                            error.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    let actions = self.direct.on_attach_delivery_failed(proto_key, None);
                    self.execute_direct_actions(global, actions, "socketpair creation failed");
                    continue;
                }
            };
            #[cfg(not(unix))]
            let (provider_fd, caller_fd): (
                Option<someipx_ipc::DirectEndpoint>,
                Option<someipx_ipc::DirectEndpoint>,
            ) = {
                let actions = self.direct.on_attach_delivery_failed(proto_key, None);
                self.execute_direct_actions(global, actions, "direct local sockets require Unix");
                continue;
            };

            self.direct_endpoints.insert(
                proto_key,
                DirectGrantEndpoints {
                    caller: Arc::clone(caller),
                    provider: Arc::clone(provider),
                    service: service.clone(),
                    #[cfg(unix)]
                    provider_fd: provider_fd.clone(),
                    #[cfg(unix)]
                    caller_fd: caller_fd.clone(),
                },
            );

            let methods: Vec<u16> = grant_item.scope.members().iter().copied().collect();
            let fire_and_forget: Vec<u16> = grant_item
                .scope
                .fire_and_forget()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let provider_grant = Box::new(DirectGrant {
                key: ipc_key,
                role: DirectRole::Provider,
                service: service.clone(),
                minor,
                methods,
                subscription: grant_item.scope.subscription().map(HandleId::raw),
                fire_and_forget,
                provider_resource,
                token_resource,
                peer: caller_peer.clone(),
            });
            let caller_grant = Box::new(DirectGrant {
                role: DirectRole::Caller,
                peer: provider_peer.clone(),
                ..(*provider_grant).clone()
            });

            global.flight_recorder.record(
                "direct",
                "grant_issued",
                Some(&service.domain),
                Some(service.service_id),
                Some(service.instance_id),
                format!(
                    "grant={} caller={} provider={}",
                    ipc_key.grant_id,
                    caller.id(),
                    provider.id()
                ),
            );
            log::debug!(
                target: "runtime.direct",
                "boot={} event=grant_issued grant={} {} caller={} provider={}",
                global.boot,
                ipc_key.grant_id,
                crate::file_diagnostics::FmtService(service),
                caller.id(),
                provider.id()
            );

            let mut provider_pkg = Some((Arc::clone(provider), provider_grant, provider_fd));
            let mut caller_pkg = Some((Arc::clone(caller), caller_grant, caller_fd));
            let mut delivered_first: Option<SessionId> = None;
            for (idx, role) in [grant_item.first_role, grant_item.second_role]
                .into_iter()
                .enumerate()
            {
                let (app, g, endpoint) = match role {
                    DirectPeerRole::Provider => provider_pkg.take().unwrap(),
                    DirectPeerRole::Caller => caller_pkg.take().unwrap(),
                };
                let service_desc = g.service.clone();
                let event = Event::DirectAttach { grant: g, endpoint };
                if let Err(e) = global.try_send_to(shard_idx, &app, ServerMessage::Event(event)) {
                    static ATTACH_SEND_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = ATTACH_SEND_RATE.check() {
                        log::warn!(
                            target: "runtime.direct",
                            "boot={} event=attach_delivery_failed grant={} {} app={} error={:?}{}",
                            global.boot,
                            ipc_key.grant_id,
                            crate::file_diagnostics::FmtService(&service_desc),
                            app.id(),
                            e.code,
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    let actions = self
                        .direct
                        .on_attach_delivery_failed(proto_key, delivered_first);
                    self.execute_direct_actions(global, actions, &e.message);
                    break;
                }
                if idx == 0 {
                    delivered_first = Some(SessionId(app.id()));
                }
            }
        }
    }

    pub(crate) fn maybe_propose_direct_for_token(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        token_handle: u64,
        service: &ServiceKey,
        minor: u32,
    ) {
        if !cfg!(unix) || global.is_stopping() || self.domain_effectively_offline(&service.domain) {
            return;
        }
        let proto_svc = to_proto_service(service);
        if !self.registry.local_available(&proto_svc) {
            return;
        }
        let shard_idx = self.shard_index();
        if caller.mark_shard_touched(shard_idx).is_err() {
            return;
        }
        let Some((provider, provider_handle)) =
            self.resolve_sole_local_provider(&proto_svc, service, caller, shard_idx)
        else {
            return;
        };
        let (Some((caller_peer, caller_identity)), Some((provider_peer, provider_identity))) = (
            peer_ref_and_identity(caller),
            peer_ref_and_identity(&provider),
        ) else {
            return;
        };
        let token_resource = ControlResourceRef {
            session: caller.session,
            handle: token_handle,
        };
        let provider_resource = ControlResourceRef {
            session: provider.session,
            handle: provider_handle,
        };
        let method_paused = global.is_direct_method_paused(service.service_id);
        let raw_members = self.collect_direct_candidate_members(
            caller,
            &provider,
            service,
            &proto_svc,
            token_handle,
            method_paused,
        );
        let proto_token_ref = to_proto_resource_ref(token_resource);
        let candidates = self.authorize_direct_candidates(
            global,
            caller,
            &caller_identity,
            &provider,
            &provider_identity,
            service,
            minor,
            proto_token_ref,
            raw_members,
        );
        let now = global.mono_now();
        let fd_hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);
        let outcome = self.direct.propose_for_token(
            DirectProposalInput {
                issuer_boot: global.boot,
                platform_supports_direct: cfg!(unix),
                stopping: global.is_stopping(),
                domain_offline: self.domain_effectively_offline(&service.domain),
                local_available: self.registry.local_available(&proto_svc),
                method_paused,
                caller: SessionId(caller.id()),
                provider: SessionId(provider.id()),
                caller_is_local_alive: caller.role == AppRole::Local && caller.is_alive_relaxed(),
                provider_is_sole_local_alive: self.is_sole_local_provider(&provider, service),
                both_have_peer_identity: true,
                service: proto_svc.clone(),
                minor,
                token_resource: proto_token_ref,
                provider_resource: to_proto_resource_ref(provider_resource),
                candidates,
            },
            now,
            fd_hold,
        );
        if !outcome.revocations.is_empty() {
            self.execute_direct_actions(global, outcome.revocations, "direct grant scope updated");
        }
        self.attach_issued_direct_grants(
            global,
            outcome.issued,
            shard_idx,
            caller,
            &provider,
            &caller_peer,
            &provider_peer,
            service,
            minor,
            provider_resource,
            token_resource,
        );
        self.sync_direct_event_fanout_for_service(global, &proto_svc);
    }
}

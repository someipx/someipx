//! Direct-IPC proposal evaluation and two-phase socketpair attachment completion.

use super::{
    DirectAttachment, DirectGrantEndpoints, DirectPair, from_proto_grant_key,
    peer_ref_and_identity, to_proto_grant_key, to_proto_resource_ref,
};
use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::registry::to_proto_service;
use crate::shard::DomainShard;
use crate::{DirectGrantContext, DirectMember};
use someipx_config::valid_method_id;
use someipx_ipc::{
    ControlResourceRef, DirectGrant, DirectPeerRef, DirectRole, Event, ServerMessage, ServiceKey,
};
use someipx_protocol::direct::{
    DIRECT_ATTACH_FD_HOLD_MICROS, DirectCandidate, DirectFinishDecision, DirectGrantMember,
    DirectPairOutcome, DirectPeerRole, DirectProposalInput, DirectRecheckFacts, DirectResourceRef,
};
use someipx_protocol::id::{DomainServiceKey, HandleId, ServiceIncarnation, SessionId};
use someipx_protocol::service::RegistrationKind;
use someipx_protocol::time::MonoDuration;
use std::{collections::HashSet, io, sync::Arc};

impl DomainShard {
    pub(crate) fn has_other_local_service_owner(
        &self,
        provider_id: u64,
        service: &ServiceKey,
    ) -> bool {
        self.registry
            .has_other_local_service_owner(SessionId(provider_id), &to_proto_service(service))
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
        out: &mut Vec<DirectAttachment>,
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
                let meta = self.handle_meta.get(&token_handle.raw())?;
                if !meta.owner.is_alive_relaxed() {
                    return None;
                }
                Some((Arc::clone(&meta.owner), token_handle.raw()))
            })
            .collect();
        for (caller, token_handle) in tokens {
            self.maybe_propose_direct_for_token(global, &caller, token_handle, service, minor, out);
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
                let meta = self.handle_meta.get(&h.raw())?;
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
        let provider_id = provider.id();
        let mut raw_members: Vec<DirectGrantMember> = Vec::new();
        if !method_paused {
            for r in self.registry.registrations().values() {
                if let RegistrationKind::Method { service: s, method } = &r.kind
                    && r.owner == SessionId(provider_id)
                    && s == proto_svc
                    && self.is_ordinary_method(caller, provider, service, *method)
                {
                    let ff = matches!(self.method_mode(provider, service, *method), Ok(true));
                    raw_members.push(DirectGrantMember::Method {
                        id: *method,
                        fire_and_forget: ff,
                    });
                }
            }
        }
        for (&handle, &parent) in self.registry.access_children() {
            if parent != HandleId(token_handle) || !self.scoped_subscription_available(handle.raw())
            {
                continue;
            }
            let Some(RegistrationKind::Subscribe {
                service: s, events, ..
            }) = self.registry.registration(handle).map(|r| &r.kind)
            else {
                continue;
            };
            if s != proto_svc {
                continue;
            }
            for &id in events {
                let provider_owns_event = self.registry.registrations().values().any(|r| {
                    r.owner == SessionId(provider_id)
                        && matches!(
                            &r.kind,
                            RegistrationKind::Event { service: k, event }
                            if k == proto_svc && *event == id
                        )
                });
                if provider_owns_event {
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
    ) -> (u64, Vec<DirectCandidate>) {
        let policy = self.current_authorizer(global);
        let auth_gen = self.cached_auth_gen();
        // Group raw members by subscription (`None` = token methods, `Some(sub)` = subscription events)
        // so unchanged scopes already covered under the current `auth_gen` skip re-invoking the authorizer.
        let mut grouped: std::collections::BTreeMap<Option<HandleId>, Vec<DirectGrantMember>> =
            std::collections::BTreeMap::new();
        for member in raw_members {
            grouped
                .entry(member.subscription())
                .or_default()
                .push(member);
        }
        let mut candidates = Vec::new();
        for (sub, group_members) in grouped {
            let expected_ids: std::collections::BTreeSet<u16> =
                group_members.iter().map(|m| m.member_id()).collect();
            let already_covered = self.direct.iter().any(|(_, g)| {
                g.token_resource == proto_token_ref
                    && g.auth_gen == auth_gen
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
        (auth_gen, candidates)
    }

    #[allow(clippy::too_many_arguments)]
    fn push_planned_direct_attachments(
        &mut self,
        plans: Vec<someipx_protocol::direct::DirectGrantPlan>,
        shard_idx: usize,
        caller: &Arc<SessionRecord>,
        provider: &Arc<SessionRecord>,
        caller_peer: &DirectPeerRef,
        provider_peer: &DirectPeerRef,
        service: &ServiceKey,
        minor: u32,
        provider_resource: ControlResourceRef,
        token_resource: ControlResourceRef,
        out: &mut Vec<DirectAttachment>,
    ) {
        for plan in plans {
            let ipc_key = from_proto_grant_key(plan.key);
            self.direct_endpoints.insert(
                plan.key,
                DirectGrantEndpoints {
                    caller: Arc::clone(caller),
                    provider: Arc::clone(provider),
                    service: service.clone(),
                    #[cfg(unix)]
                    provider_fd: None,
                    #[cfg(unix)]
                    caller_fd: None,
                },
            );
            let methods: Vec<u16> = plan.scope.members().iter().copied().collect();
            let fire_and_forget: Vec<u16> = plan
                .scope
                .fire_and_forget()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let grant = Box::new(DirectGrant {
                key: ipc_key,
                generation: plan.generation,
                role: DirectRole::Provider,
                service: service.clone(),
                minor,
                methods,
                subscription: plan.scope.subscription().map(HandleId::raw),
                fire_and_forget,
                provider_resource,
                token_resource,
                peer: caller_peer.clone(),
            });
            let caller_grant = Box::new(DirectGrant {
                role: DirectRole::Caller,
                peer: provider_peer.clone(),
                ..(*grant).clone()
            });
            out.push(DirectAttachment {
                shard_id: shard_idx,
                auth_gen: plan.auth_gen,
                provider: Arc::clone(provider),
                caller: Arc::clone(caller),
                grant,
                caller_grant,
            });
        }
    }

    pub(crate) fn maybe_propose_direct_for_token(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        token_handle: u64,
        service: &ServiceKey,
        minor: u32,
        out: &mut Vec<DirectAttachment>,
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
        let (auth_gen, candidates) = self.authorize_direct_candidates(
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
        let outcome = self.direct.propose_for_token(DirectProposalInput {
            issuer_boot: global.boot,
            auth_gen,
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
            service: proto_svc,
            minor,
            token_resource: proto_token_ref,
            provider_resource: to_proto_resource_ref(provider_resource),
            candidates,
        });
        if !outcome.revocations.is_empty() {
            self.execute_direct_actions(global, outcome.revocations, "direct grant scope updated");
        }
        self.push_planned_direct_attachments(
            outcome.plans,
            shard_idx,
            caller,
            &provider,
            &caller_peer,
            &provider_peer,
            service,
            minor,
            provider_resource,
            token_resource,
            out,
        );
    }

    fn build_direct_recheck_facts(
        &self,
        global: &GlobalState,
        grant: &DirectGrant,
        caller: &SessionRecord,
        provider: &SessionRecord,
        proto_svc: &DomainServiceKey,
    ) -> DirectRecheckFacts {
        let token_valid = self
            .registry
            .access_token(HandleId(grant.token_resource.handle))
            .is_some_and(|t| {
                !t.invalidated && t.owner == SessionId(caller.id()) && t.service == *proto_svc
            });
        let scope_valid = !grant.methods.is_empty()
            && match grant.subscription {
                Some(sub) => {
                    self.scoped_subscription_available(sub)
                        && grant.methods.iter().all(|event_id| {
                            self.registry.registrations().values().any(|r| {
                                r.owner == SessionId(provider.id())
                                    && matches!(
                                        &r.kind,
                                        RegistrationKind::Event { service: k, event }
                                        if k == proto_svc && event == event_id
                                    )
                            })
                        })
                }
                None => grant.methods.iter().all(|method_id| {
                    self.registry.registrations().values().any(|r| {
                        r.owner == SessionId(provider.id())
                            && matches!(
                                &r.kind,
                                RegistrationKind::Method { service: k, method }
                                if k == proto_svc && method == method_id
                            )
                    })
                }),
            };
        DirectRecheckFacts {
            stopping: global.is_stopping(),
            current_auth_gen: global
                .authorizer_gen
                .load(std::sync::atomic::Ordering::Acquire),
            method_paused: global.is_direct_method_paused(grant.service.service_id),
            domain_offline: self.domain_effectively_offline(&grant.service.domain),
            caller_alive: caller.is_alive(),
            provider_alive: provider.is_alive(),
            local_available: self.registry.local_available(proto_svc),
            sole_provider_valid: self.is_sole_local_provider(provider, &grant.service),
            token_valid,
            scope_valid,
        }
    }

    fn log_aborted_direct_attachment(
        global: &GlobalState,
        grant: &DirectGrant,
        caller: &SessionRecord,
        provider: &SessionRecord,
        pair: io::Result<DirectPair>,
    ) {
        if let Err(error) = pair {
            static PAIR_ERR_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = PAIR_ERR_RATE.check() {
                log::warn!(
                    target: "runtime.direct",
                    "boot={} event=socketpair_failed grant={} gen={} {} caller={} provider={} kind={:?} error={error}{}",
                    global.boot,
                    grant.key.grant_id,
                    grant.generation,
                    crate::file_diagnostics::FmtService(&grant.service),
                    caller.id(),
                    provider.id(),
                    error.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }

    pub(crate) fn finish_direct_attachment(
        &mut self,
        global: &GlobalState,
        plan: DirectAttachment,
        pair: io::Result<DirectPair>,
    ) {
        let DirectAttachment {
            shard_id,
            auth_gen,
            provider,
            caller,
            grant,
            caller_grant,
        } = plan;
        let ipc_key = grant.key;
        let proto_key = to_proto_grant_key(ipc_key);
        let generation = grant.generation;
        let proto_svc = to_proto_service(&grant.service);
        let recheck =
            self.build_direct_recheck_facts(global, &grant, &caller, &provider, &proto_svc);
        let pair_outcome = match &pair {
            Ok(_) => DirectPairOutcome::Created,
            Err(_) => DirectPairOutcome::Failed,
        };

        let now = global.mono_now();
        let fd_hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);
        let decision = self.direct.finish_attachment(
            proto_key,
            generation,
            auth_gen,
            recheck,
            pair_outcome,
            now,
            fd_hold,
        );

        let (first_role, second_role) = match decision {
            DirectFinishDecision::Aborted => {
                self.direct_endpoints.remove(&proto_key);
                Self::log_aborted_direct_attachment(global, &grant, &caller, &provider, pair);
                return;
            }
            DirectFinishDecision::Deliver {
                first_role,
                second_role,
                ..
            } => (first_role, second_role),
        };

        #[cfg(unix)]
        let (provider_fd, caller_fd) = {
            let Ok((left, right)) = pair else {
                unreachable!("protocol coordinator requires Created pair before delivery");
            };
            (Some(Arc::new(left.into())), Some(Arc::new(right.into())))
        };
        #[cfg(not(unix))]
        let (provider_fd, caller_fd): (
            Option<someipx_ipc::DirectEndpoint>,
            Option<someipx_ipc::DirectEndpoint>,
        ) = {
            let _ = pair;
            (None, None)
        };

        #[cfg(unix)]
        if let Some(ep) = self.direct_endpoints.get_mut(&proto_key) {
            ep.provider_fd = provider_fd.clone();
            ep.caller_fd = caller_fd.clone();
        }

        global.flight_recorder.record(
            "direct",
            "grant_issued",
            Some(&grant.service.domain),
            Some(grant.service.service_id),
            Some(grant.service.instance_id),
            format!(
                "grant={} gen={} caller={} provider={}",
                ipc_key.grant_id,
                generation,
                caller.id(),
                provider.id()
            ),
        );
        log::debug!(
            target: "runtime.direct",
            "boot={} event=grant_issued grant={} gen={} {} caller={} provider={}",
            global.boot,
            ipc_key.grant_id,
            generation,
            crate::file_diagnostics::FmtService(&grant.service),
            caller.id(),
            provider.id()
        );

        let mut provider_pkg = Some((provider, grant, provider_fd));
        let mut caller_pkg = Some((caller, caller_grant, caller_fd));
        let mut delivered_first: Option<SessionId> = None;
        for (idx, role) in [first_role, second_role].into_iter().enumerate() {
            let (app, g, endpoint) = match role {
                DirectPeerRole::Provider => provider_pkg.take().unwrap(),
                DirectPeerRole::Caller => caller_pkg.take().unwrap(),
            };
            let service_desc = g.service.clone();
            let event = Event::DirectAttach { grant: g, endpoint };
            if let Err(e) = global.try_send_to(shard_id, &app, ServerMessage::Event(event)) {
                static ATTACH_SEND_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = ATTACH_SEND_RATE.check() {
                    log::warn!(
                        target: "runtime.direct",
                        "boot={} event=attach_delivery_failed grant={} gen={} {} app={} error={:?}{}",
                        global.boot,
                        ipc_key.grant_id,
                        generation,
                        crate::file_diagnostics::FmtService(&service_desc),
                        app.id(),
                        e.code,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                let actions =
                    self.direct
                        .on_attach_delivery_failed(proto_key, generation, delivered_first);
                self.execute_direct_actions(global, actions, &e.message);
                break;
            }
            if idx == 0 {
                delivered_first = Some(SessionId(app.id()));
            }
        }
    }
}

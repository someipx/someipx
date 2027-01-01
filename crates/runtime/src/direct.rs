//! Automatic local direct-IPC grant execution boundary per `DomainShard`.
//!
//! All direct grant eligibility, `Planned`/`Active` lifecycle, shared channel
//! resolution, delivery order, unacked FD expiry, soft drain, and revocation
//! decisions are owned exclusively by
//! [`someipx_protocol::direct::DirectGrantCoordinator`]. This module only
//! handles execution-layer concerns: external `Authorizer::authorize_direct`
//! evaluation, unlocked Unix `socketpair` creation, IPC `DirectAttach`/`DirectDetach`
//! delivery, and holding/dropping OS file descriptors.

use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::registry::to_proto_service;
use crate::shard::DomainShard;
use crate::{DirectGrantContext, DirectGrantInfo, DirectMember, Runtime};
use someipx_config::valid_method_id;
use someipx_ipc::{
    ControlResourceRef, DirectGrant, DirectPeerRef, DirectRole, Error, ErrorCode, Event, GrantKey,
    ServerMessage, ServiceKey, TerminationReason,
};
use someipx_protocol::direct::{
    DIRECT_ATTACH_FD_HOLD_MICROS, DirectCandidate, DirectCoordAction, DirectDetachAuthError,
    DirectDetachCode, DirectFinishDecision, DirectGrantKey, DirectGrantMember, DirectPairOutcome,
    DirectPeerRole, DirectProposalInput, DirectRecheckFacts, DirectResourceRef, DirectRevokeScope,
};
use someipx_protocol::id::{HandleId, ServiceIncarnation, SessionId};
use someipx_protocol::service::RegistrationKind;
use someipx_protocol::time::{MonoDuration, MonoTime};
#[cfg(all(test, unix))]
use std::time::{Duration, Instant};
use std::{collections::HashSet, io, sync::Arc};

/// Upper bound for holding a sent SCM_RIGHTS endpoint open in the daemon while
/// waiting for the target SDK to acknowledge `recvmsg` via `DirectAttachAck`.
#[cfg(all(test, unix))]
pub(crate) const DIRECT_ATTACH_FD_HOLD: Duration =
    Duration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);

#[inline]
pub(crate) fn to_proto_grant_key(key: GrantKey) -> DirectGrantKey {
    DirectGrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[inline]
pub(crate) fn from_proto_grant_key(key: DirectGrantKey) -> GrantKey {
    GrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[inline]
pub(crate) fn to_proto_resource_ref(r: ControlResourceRef) -> DirectResourceRef {
    DirectResourceRef {
        session_boot: r.session.boot,
        session_id: SessionId(r.session.id),
        session_generation: r.session.generation,
        handle: HandleId(r.handle),
    }
}

#[inline]
fn to_proto_detach_code(code: &ErrorCode) -> DirectDetachCode {
    match code {
        ErrorCode::StaleHandle => DirectDetachCode::StaleHandle,
        ErrorCode::Disconnected => DirectDetachCode::Disconnected,
        _ => DirectDetachCode::Cancelled,
    }
}

#[inline]
fn from_proto_detach_code(code: DirectDetachCode) -> ErrorCode {
    match code {
        DirectDetachCode::Cancelled => ErrorCode::Cancelled,
        DirectDetachCode::StaleHandle => ErrorCode::StaleHandle,
        DirectDetachCode::Disconnected => ErrorCode::Disconnected,
    }
}

/// Execution-layer session handles and unacknowledged Unix descriptors for one
/// direct grant, indexed by the same [`DirectGrantKey`] owned by `DomainShard::direct`.
pub(crate) struct DirectGrantEndpoints {
    pub(crate) caller: Arc<SessionRecord>,
    pub(crate) provider: Arc<SessionRecord>,
    pub(crate) service: ServiceKey,
    #[cfg(unix)]
    pub(crate) provider_fd: Option<someipx_ipc::DirectEndpoint>,
    #[cfg(unix)]
    pub(crate) caller_fd: Option<someipx_ipc::DirectEndpoint>,
}

fn peer_ref_and_identity(
    app: &SessionRecord,
) -> Option<(DirectPeerRef, someipx_ipc::local_auth::PeerIdentity)> {
    let identity = app.peer_identity.read().clone()?;
    identity.instance_token?;
    Some((
        DirectPeerRef {
            session: app.session,
            application: app.name.clone(),
        },
        identity,
    ))
}

impl DomainShard {
    pub(crate) fn has_other_local_service_owner(
        &self,
        provider_id: u64,
        service: &ServiceKey,
    ) -> bool {
        self.registry
            .has_other_local_service_owner(SessionId(provider_id), &to_proto_service(service))
    }

    fn is_sole_local_provider(&self, provider: &SessionRecord, service: &ServiceKey) -> bool {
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

    pub(crate) fn maybe_propose_direct_for_token(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        token_handle: u64,
        service: &ServiceKey,
        minor: u32,
        out: &mut Vec<DirectAttachment>,
    ) {
        if !cfg!(unix) || global.is_stopping() {
            return;
        }
        if self.domain_effectively_offline(&service.domain) {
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
        let providers: Vec<(Arc<SessionRecord>, u64)> = self
            .registry
            .local_provide_handles(&proto_svc)
            .into_iter()
            .filter_map(|(_, h)| {
                let meta = self.handle_meta.get(&h.raw())?;
                Some((Arc::clone(&meta.owner), h.raw()))
            })
            .collect();
        let unique_owners: HashSet<u64> = providers.iter().map(|(owner, _)| owner.id()).collect();
        if unique_owners.len() != 1 {
            return;
        }
        let (provider, provider_handle) = &providers[0];
        let provider = Arc::clone(provider);
        let provider_handle = *provider_handle;
        if caller.id() == provider.id()
            || !self.is_sole_local_provider(&provider, service)
            || provider.mark_shard_touched(shard_idx).is_err()
        {
            return;
        }
        if caller.role != AppRole::Local || provider.role != AppRole::Local {
            return;
        }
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
        let provider_id = provider.id();
        let method_paused = global.is_direct_method_paused(service.service_id);

        // Gather candidate methods & scoped event subscriptions, evaluating the
        // external Authorizer policy here so zero closures enter the protocol kernel.
        let mut raw_members: Vec<DirectGrantMember> = Vec::new();
        if !method_paused {
            for r in self.registry.registrations().values() {
                if let RegistrationKind::Method { service: s, method } = &r.kind
                    && r.owner == SessionId(provider_id)
                    && s == &proto_svc
                    && self.is_ordinary_method(caller, &provider, service, *method)
                {
                    let ff = matches!(self.method_mode(&provider, service, *method), Ok(true));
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
            if s != &proto_svc {
                continue;
            }
            for &id in events {
                let provider_owns_event = self.registry.registrations().values().any(|r| {
                    r.owner == SessionId(provider_id)
                        && matches!(
                            &r.kind,
                            RegistrationKind::Event { service: k, event }
                            if k == &proto_svc && *event == id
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

        let policy = self.current_authorizer(global);
        let auth_gen = self.cached_auth_gen();
        let proto_token_ref = to_proto_resource_ref(token_resource);
        let mut candidates = Vec::with_capacity(raw_members.len());
        for member in raw_members {
            // Skip external policy invocation if an active/planned grant already exists
            // (a `Draining` grant must not block restoring a fresh replacement after trace).
            let already_present = self.direct.iter().any(|(_, g)| {
                !g.is_draining()
                    && g.token_resource == proto_token_ref
                    && g.member.subscription() == member.subscription()
                    && g.member.member_id() == member.member_id()
            });
            if already_present {
                continue;
            }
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
                    caller_identity: &caller_identity,
                    provider_application: &provider.name,
                    provider_session: provider.session,
                    provider_identity: &provider_identity,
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

        let plans = self.direct.propose_for_token(DirectProposalInput {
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

        for plan in plans {
            let ipc_key = from_proto_grant_key(plan.key);
            self.direct_endpoints.insert(
                plan.key,
                DirectGrantEndpoints {
                    caller: Arc::clone(caller),
                    provider: Arc::clone(&provider),
                    service: service.clone(),
                    #[cfg(unix)]
                    provider_fd: None,
                    #[cfg(unix)]
                    caller_fd: None,
                },
            );
            let fire_and_forget = if plan.member.is_fire_and_forget() {
                vec![plan.member.member_id()]
            } else {
                Vec::new()
            };
            let grant = Box::new(DirectGrant {
                channel: plan.planned_channel,
                key: ipc_key,
                generation: plan.generation,
                role: DirectRole::Provider,
                service: service.clone(),
                minor,
                methods: vec![plan.member.member_id()],
                subscription: plan.member.subscription().map(HandleId::raw),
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
                needs_socket_pair: plan.needs_socket_pair,
                provider: Arc::clone(&provider),
                caller: Arc::clone(caller),
                grant,
                caller_grant,
            });
        }
    }

    pub(crate) fn finish_direct_attachment(
        &mut self,
        global: &GlobalState,
        plan: DirectAttachment,
        pair: io::Result<Option<DirectPair>>,
    ) {
        let DirectAttachment {
            shard_id,
            auth_gen,
            provider,
            caller,
            mut grant,
            mut caller_grant,
            ..
        } = plan;
        let ipc_key = grant.key;
        let proto_key = to_proto_grant_key(ipc_key);
        let generation = grant.generation;
        let proto_svc = to_proto_service(&grant.service);

        let token_valid = self
            .registry
            .access_token(HandleId(grant.token_resource.handle))
            .is_some_and(|t| {
                !t.invalidated && t.owner == SessionId(caller.id()) && t.service == proto_svc
            });
        let member_valid = match grant.subscription {
            Some(sub) => {
                self.scoped_subscription_available(sub)
                    && self.registry.registrations().values().any(|r| {
                        r.owner == SessionId(provider.id())
                            && matches!(
                                &r.kind,
                                RegistrationKind::Event { service: k, event }
                                if k == &proto_svc && grant.methods.contains(event)
                            )
                    })
            }
            None => self.registry.registrations().values().any(|r| {
                r.owner == SessionId(provider.id())
                    && matches!(
                        &r.kind,
                        RegistrationKind::Method { service: k, method }
                        if k == &proto_svc && grant.methods.contains(method)
                    )
            }),
        };

        let recheck = DirectRecheckFacts {
            stopping: global.is_stopping(),
            current_auth_gen: global
                .authorizer_gen
                .load(std::sync::atomic::Ordering::Acquire),
            method_paused: global.is_direct_method_paused(grant.service.service_id),
            domain_offline: self.domain_effectively_offline(&grant.service.domain),
            caller_alive: caller.is_alive(),
            provider_alive: provider.is_alive(),
            local_available: self.registry.local_available(&proto_svc),
            sole_provider_valid: self.is_sole_local_provider(&provider, &grant.service),
            token_valid,
            member_valid,
        };

        let pair_outcome = match &pair {
            Ok(Some(_)) => DirectPairOutcome::Created,
            Ok(None) => DirectPairOutcome::NotNeeded,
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

        let (channel, send_fds, first_role, second_role) = match decision {
            DirectFinishDecision::Aborted => {
                self.direct_endpoints.remove(&proto_key);
                match pair {
                    Err(error) => {
                        static PAIR_ERR_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = PAIR_ERR_RATE.check() {
                            log::warn!(
                                target: "runtime.direct",
                                "boot={} event=socketpair_failed grant={} gen={} {} caller={} provider={} kind={:?} error={error}{}",
                                global.boot,
                                ipc_key.grant_id,
                                generation,
                                crate::file_diagnostics::FmtService(&grant.service),
                                caller.id(),
                                provider.id(),
                                error.kind(),
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                    Ok(None) => {
                        log::debug!(
                            target: "runtime.direct",
                            "boot={} event=attach_aborted_missing_pair grant={} gen={} {} caller={} provider={}",
                            global.boot,
                            ipc_key.grant_id,
                            generation,
                            crate::file_diagnostics::FmtService(&grant.service),
                            caller.id(),
                            provider.id()
                        );
                    }
                    Ok(Some(_)) => {}
                }
                return;
            }
            DirectFinishDecision::Deliver {
                channel,
                send_fds,
                first_role,
                second_role,
                ..
            } => (channel, send_fds, first_role, second_role),
        };

        grant.channel = channel;
        caller_grant.channel = channel;

        #[cfg(unix)]
        let (provider_fd, caller_fd) = if send_fds {
            let Ok(Some((left, right))) = pair else {
                unreachable!("protocol coordinator requires Created pair when send_fds is true");
            };
            (Some(Arc::new(left.into())), Some(Arc::new(right.into())))
        } else {
            (None, None)
        };
        #[cfg(not(unix))]
        let (provider_fd, caller_fd): (
            Option<someipx_ipc::DirectEndpoint>,
            Option<someipx_ipc::DirectEndpoint>,
        ) = {
            let _ = (pair, send_fds);
            (None, None)
        };

        #[cfg(unix)]
        if (provider_fd.is_some() || caller_fd.is_some())
            && let Some(ep) = self.direct_endpoints.get_mut(&proto_key)
        {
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
            "boot={} event=grant_issued grant={} gen={} channel={} {} caller={} provider={}",
            global.boot,
            ipc_key.grant_id,
            generation,
            grant.channel,
            crate::file_diagnostics::FmtService(&grant.service),
            caller.id(),
            provider.id()
        );

        let mut provider_pkg = Some((provider, grant, provider_fd));
        let mut caller_pkg = Some((caller, caller_grant, caller_fd));
        let order = [first_role, second_role];
        let mut delivered_first: Option<SessionId> = None;

        for (idx, role) in order.into_iter().enumerate() {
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

    pub(crate) fn handle_direct_attach_ack(&mut self, app: u64, key: GrantKey, generation: u64) {
        let proto_key = to_proto_grant_key(key);
        let release = self
            .direct
            .handle_attach_ack(SessionId(app), proto_key, generation);
        #[cfg(unix)]
        if let Some(ep) = self.direct_endpoints.get_mut(&proto_key) {
            if release.release_provider_fd {
                ep.provider_fd = None;
            }
            if release.release_caller_fd {
                ep.caller_fd = None;
            }
        }
        #[cfg(not(unix))]
        let _ = release;
    }

    pub(crate) fn expire_direct_attach_fds(&mut self, now: MonoTime) {
        let expired = self.direct.expire_unacked_fds(now);
        for item in expired {
            #[cfg(unix)]
            if let Some(ep) = self.direct_endpoints.get_mut(&item.key) {
                let provider_unacked = item.provider_unacked && ep.provider_fd.take().is_some();
                let caller_unacked = item.caller_unacked && ep.caller_fd.take().is_some();
                if provider_unacked || caller_unacked {
                    static FD_EXPIRE_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = FD_EXPIRE_RATE.check() {
                        log::warn!(
                            target: "runtime.direct",
                            "boot={} event=attach_ack_timeout grant={} gen={} {} caller={} provider={} caller_unacked={caller_unacked} provider_unacked={provider_unacked}{}",
                            item.key.issuer_boot,
                            item.key.grant_id,
                            item.generation,
                            crate::file_diagnostics::FmtService(&ep.service),
                            ep.caller.id(),
                            ep.provider.id(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
            #[cfg(not(unix))]
            let _ = item;
        }
    }

    #[cfg(test)]
    pub(crate) fn expire_direct_attach_fds_instant(
        &mut self,
        global: &GlobalState,
        now: std::time::Instant,
    ) {
        self.expire_direct_attach_fds(global.mono_from_instant(now));
    }

    pub(crate) fn handle_direct_detach(
        &mut self,
        global: &GlobalState,
        app: u64,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) -> Result<(), Error> {
        let proto_key = to_proto_grant_key(key);
        let actions = self
            .direct
            .handle_peer_detach(
                SessionId(app),
                proto_key,
                generation,
                to_proto_detach_code(&reason.code),
            )
            .map_err(|err| match err {
                DirectDetachAuthError::GenerationMismatch => {
                    GlobalState::err(ErrorCode::StaleHandle, "grant generation mismatch")
                }
                DirectDetachAuthError::NotParticipant => {
                    GlobalState::err(ErrorCode::NotOwner, "not grant participant")
                }
            })?;
        self.execute_direct_actions(global, actions, &reason.message);
        Ok(())
    }

    pub(crate) fn revoke_direct_scope(
        &mut self,
        global: &GlobalState,
        scope: DirectRevokeScope<'_>,
        code: ErrorCode,
        reason: &str,
        drain: bool,
    ) -> usize {
        let (count, actions) = self
            .direct
            .revoke_scope(scope, to_proto_detach_code(&code), drain);
        self.execute_direct_actions(global, actions, reason);
        count
    }

    fn execute_direct_actions(
        &mut self,
        global: &GlobalState,
        actions: Vec<DirectCoordAction>,
        reason: &str,
    ) {
        let shard_idx = self.shard_index();
        // Retain endpoint Arcs across the batch so NotifyDetach actions emitted
        // right after DropEndpoints still have caller/provider SessionRecords.
        let mut dropped_eps: std::collections::HashMap<DirectGrantKey, DirectGrantEndpoints> =
            std::collections::HashMap::new();
        for action in actions {
            match action {
                DirectCoordAction::ReleaseHeldFds { key } => {
                    #[cfg(unix)]
                    if let Some(ep) = self.direct_endpoints.get_mut(&key) {
                        ep.provider_fd = None;
                        ep.caller_fd = None;
                    }
                    #[cfg(not(unix))]
                    let _ = key;
                }
                DirectCoordAction::DropEndpoints { key } => {
                    if let Some(ep) = self.direct_endpoints.remove(&key) {
                        // Drop OS FDs immediately upon removal while keeping session refs
                        // until notifications finish.
                        #[cfg(unix)]
                        let ep = DirectGrantEndpoints {
                            provider_fd: None,
                            caller_fd: None,
                            ..ep
                        };
                        dropped_eps.insert(key, ep);
                    }
                }
                DirectCoordAction::NotifyDetach {
                    target,
                    key,
                    generation,
                    code,
                    drain,
                } => {
                    let ipc_key = from_proto_grant_key(key);
                    let ep = dropped_eps
                        .get(&key)
                        .or_else(|| self.direct_endpoints.get(&key));
                    let target_session = ep
                        .and_then(|ep| {
                            if ep.caller.id() == target.raw() {
                                Some(Arc::clone(&ep.caller))
                            } else if ep.provider.id() == target.raw() {
                                Some(Arc::clone(&ep.provider))
                            } else {
                                None
                            }
                        })
                        .or_else(|| global.session_by_id(target.raw()).map(|s| s.0));
                    if let Some(ep) = ep
                        && ep.caller.id() == target.raw()
                    {
                        global.flight_recorder.record(
                            "direct",
                            if drain {
                                "grant_drained"
                            } else {
                                "grant_revoked"
                            },
                            Some(&ep.service.domain),
                            Some(ep.service.service_id),
                            Some(ep.service.instance_id),
                            format!(
                                "grant={} gen={} drain={drain} reason={reason}",
                                ipc_key.grant_id, generation
                            ),
                        );
                        log::debug!(
                            target: "runtime.direct",
                            "boot={} event={} grant={} gen={} {} caller={} provider={} drain={drain} reason={reason}",
                            global.boot,
                            if drain { "grant_drained" } else { "grant_revoked" },
                            ipc_key.grant_id,
                            generation,
                            crate::file_diagnostics::FmtService(&ep.service),
                            ep.caller.id(),
                            ep.provider.id()
                        );
                    }
                    if let Some(session) = target_session {
                        let err = GlobalState::err(from_proto_detach_code(code), reason);
                        global.event_to(
                            shard_idx,
                            &session,
                            Event::DirectDetach {
                                key: ipc_key,
                                generation,
                                reason: err,
                                drain,
                            },
                        );
                    }
                }
            }
        }
    }

    pub(crate) fn revoke_direct_grants(
        &mut self,
        global: &GlobalState,
        predicate: &impl Fn(&DirectGrantInfo<'_>) -> bool,
        reason: &str,
    ) -> usize {
        let targets: Vec<(DirectGrantKey, u64)> = self
            .direct
            .iter()
            .filter_map(|(&key, g)| {
                let ep = self.direct_endpoints.get(&key)?;
                let caller_peer = ep.caller.peer_identity.read();
                let provider_peer = ep.provider.peer_identity.read();
                let methods = [g.member.member_id()];
                let info = DirectGrantInfo {
                    key: from_proto_grant_key(key),
                    generation: g.generation,
                    caller_session: ep.caller.session,
                    caller_application: &ep.caller.name,
                    caller_identity: caller_peer.as_ref(),
                    provider_session: ep.provider.session,
                    provider_application: &ep.provider.name,
                    provider_identity: provider_peer.as_ref(),
                    service: &ep.service,
                    methods: &methods,
                    subscription: g.member.subscription().map(HandleId::raw),
                };
                predicate(&info).then_some((key, g.generation))
            })
            .collect();
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::ExplicitKeys(targets),
            ErrorCode::Cancelled,
            reason,
            false,
        )
    }

    pub(crate) fn revalidate_direct_grants(&mut self, global: &GlobalState, reason: &str) -> usize {
        let Some(policy) = self.current_authorizer(global) else {
            return 0;
        };
        let targets: Vec<(DirectGrantKey, u64)> = self
            .direct
            .iter()
            .filter_map(|(&key, g)| {
                let Some(ep) = self.direct_endpoints.get(&key) else {
                    return Some((key, g.generation));
                };
                if !ep.caller.is_alive_relaxed() || !ep.provider.is_alive_relaxed() {
                    return Some((key, g.generation));
                }
                let caller_identity = ep.caller.peer_identity.read().clone();
                let provider_identity = ep.provider.peer_identity.read().clone();
                let (Some(caller_identity), Some(provider_identity)) =
                    (caller_identity.as_ref(), provider_identity.as_ref())
                else {
                    return Some((key, g.generation));
                };
                let minor = self.service_minor(global, &ep.service).unwrap_or(0);
                let id = g.member.member_id();
                let member = match g.member.subscription() {
                    Some(subscription) => DirectMember::Event {
                        id,
                        subscription: subscription.raw(),
                    },
                    None => DirectMember::Method {
                        id,
                        fire_and_forget: matches!(
                            self.method_mode(&ep.provider, &ep.service, id),
                            Ok(true)
                        ),
                    },
                };
                let allowed = policy
                    .authorize_direct(&DirectGrantContext {
                        caller_application: &ep.caller.name,
                        caller_session: ep.caller.session,
                        caller_identity,
                        provider_application: &ep.provider.name,
                        provider_session: ep.provider.session,
                        provider_identity,
                        service: &ep.service,
                        minor,
                        member,
                    })
                    .is_ok();
                (!allowed).then_some((key, g.generation))
            })
            .collect();
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::ExplicitKeys(targets),
            ErrorCode::Cancelled,
            reason,
            false,
        )
    }

    pub(crate) fn handle_direct_disconnect(
        &mut self,
        global: &GlobalState,
        app: u64,
        reason: TerminationReason,
    ) {
        let msg = format!("peer disconnected ({reason:?})");
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::SessionDisconnect(SessionId(app)),
            ErrorCode::Cancelled,
            &msg,
            false,
        );
    }
}

impl Runtime {
    pub fn finish_direct_attachment(
        &self,
        plan: DirectAttachment,
        pair: io::Result<Option<DirectPair>>,
    ) {
        let shard_idx = plan.shard_id;
        self.shards[shard_idx]
            .lock()
            .finish_direct_attachment(&self.global, plan, pair);
    }

    // Policy changes originate outside the reactors. Each owner completes
    // its revocations before the caller reports the number of affected grants.
    fn update_grants(
        &self,
        op: impl Fn(&Runtime, usize) -> usize + Send + Sync + 'static,
    ) -> usize {
        let op = Arc::new(op);
        let mut total = 0;
        for index in 0..self.shards.len() {
            let op = op.clone();
            match self.control(index, move |rt| op(rt, index)) {
                Ok(count) => total += count,
                Err(e) => log::error!("grant update on stopped shard {index}: {e:?}"),
            }
        }
        total
    }

    pub fn revoke_direct_grants(
        &self,
        predicate: impl Fn(&DirectGrantInfo<'_>) -> bool + Send + Sync + 'static,
        reason: &str,
    ) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index]
                .lock()
                .revoke_direct_grants(&rt.global, &predicate, &reason)
        })
    }

    pub fn revalidate_direct_grants(&self, reason: &str) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index]
                .lock()
                .revalidate_direct_grants(&rt.global, &reason)
        })
    }

    pub fn revoke_all_direct_grants(&self, reason: &str) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index].lock().revoke_direct_scope(
                &rt.global,
                DirectRevokeScope::All,
                ErrorCode::Cancelled,
                &reason,
                false,
            )
        })
    }
}

#[cfg(all(test, unix))]
#[path = "internal_tests/direct_tests.rs"]
mod tests;

#[cfg(unix)]
pub type DirectPair = (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
);
#[cfg(not(unix))]
pub type DirectPair = ();

pub struct DirectAttachment {
    pub(crate) shard_id: usize,
    auth_gen: u64,
    needs_socket_pair: bool,
    provider: Arc<SessionRecord>,
    caller: Arc<SessionRecord>,
    grant: Box<DirectGrant>,
    caller_grant: Box<DirectGrant>,
}

impl DirectAttachment {
    #[inline]
    pub fn shard_id(&self) -> usize {
        self.shard_id
    }

    pub fn socket_pair(&self) -> io::Result<Option<DirectPair>> {
        if !self.needs_socket_pair {
            return Ok(None);
        }
        #[cfg(unix)]
        {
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
                            self.grant.key.issuer_boot,
                            self.grant.key.grant_id,
                            crate::file_diagnostics::FmtService(&self.grant.service),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
            Ok(Some(pair))
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "direct local sockets require Unix",
            ))
        }
    }
}

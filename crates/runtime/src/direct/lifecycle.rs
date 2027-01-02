//! Direct-IPC ACK, unacked FD expiry, peer detach, revocation, and policy revalidation.

use super::{
    DirectGrantEndpoints, from_proto_detach_code, from_proto_grant_key, to_proto_detach_code,
    to_proto_grant_key,
};
use crate::global::GlobalState;
use crate::shard::DomainShard;
use crate::{DirectGrantContext, DirectGrantInfo, DirectMember};
use someipx_ipc::{Error, ErrorCode, Event, GrantKey, TerminationReason};
use someipx_protocol::direct::{
    DirectCoordAction, DirectDetachAuthError, DirectGrantKey, DirectRevokeScope,
};
use someipx_protocol::id::{HandleId, SessionId};
use someipx_protocol::time::MonoTime;
use std::sync::Arc;

impl DomainShard {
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

    pub(super) fn execute_direct_actions(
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

//! Applying [`someipx_protocol::service::ServiceAction`] side effects on a `DomainShard`.

use super::{from_proto_service, from_proto_sub_state};
use crate::direct::to_proto_resource_ref;
use crate::global::GlobalState;
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_protocol::call::{CentralizedCleanupScope, TerminalKind};
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{DomainServiceKey, HandleId, SessionId};
use someipx_protocol::service::{
    DomainRevokeReason, RemoteCallFailReason, ServiceAction, TokenEndReason,
};
use std::sync::Arc;

fn remote_call_fail_message(reason: RemoteCallFailReason) -> &'static str {
    match reason {
        RemoteCallFailReason::ServiceWithdrawn => {
            "service withdrawn; remote execution may have occurred"
        }
        RemoteCallFailReason::DomainOffline => {
            "network domain offline; remote execution may have occurred"
        }
        RemoteCallFailReason::DomainPaused => {
            "network domain paused; remote execution may have occurred"
        }
    }
}

impl DomainShard {
    fn resolve_handle_or_session_owner(
        &self,
        global: &GlobalState,
        handle: HandleId,
        owner: SessionId,
    ) -> Option<Arc<crate::global::SessionRecord>> {
        self.handle_meta
            .get(&handle.raw())
            .map(|m| Arc::clone(&m.owner))
            .or_else(|| global.session_by_id(owner.raw()).map(|s| s.0))
    }

    fn apply_token_ended(
        &mut self,
        global: &GlobalState,
        token: HandleId,
        owner: SessionId,
        reason: TokenEndReason,
    ) {
        let (code, message) = match reason {
            TokenEndReason::Released => (ErrorCode::Cancelled, "service token released"),
            TokenEndReason::IncarnationChanged => {
                (ErrorCode::Unavailable, "service incarnation changed")
            }
            TokenEndReason::DomainRemoved => (ErrorCode::Unavailable, "network domain removed"),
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

    fn drain_remote_calls_with_reason(
        &mut self,
        global: &GlobalState,
        scope: CentralizedCleanupScope<'_>,
        reason: RemoteCallFailReason,
    ) {
        let message = remote_call_fail_message(reason);
        let now_mono = global.mono_now();
        let terminated = self
            .calls
            .drain_scope(scope, TerminalKind::Unavailable, now_mono);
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

    #[allow(clippy::too_many_arguments)]
    fn deliver_local_field_initial(
        &self,
        global: &GlobalState,
        shard_idx: usize,
        subscription: HandleId,
        owner: SessionId,
        scoped_subscription: Option<HandleId>,
        service: &DomainServiceKey,
        field_handle: HandleId,
        event_id: u16,
    ) {
        let Some(session) = self.resolve_handle_or_session_owner(global, subscription, owner)
        else {
            return;
        };
        if let Some(retained) = self.field_payloads.get(&field_handle.raw())
            && let Some(payload) = &retained.value
        {
            global.event_to(
                shard_idx,
                &session,
                Event::Notification {
                    subscription: scoped_subscription.map(HandleId::raw),
                    service: from_proto_service(service),
                    event: event_id,
                    wire_prefix: retained.wire_prefix,
                    payload: payload.clone(),
                },
            );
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
                } => self.apply_token_ended(global, token, owner, reason),
                ServiceAction::SubscriptionClosed { handle, owner, .. } => {
                    if let Some(session) =
                        self.resolve_handle_or_session_owner(global, handle, owner)
                    {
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
                    if let Some(session) =
                        self.resolve_handle_or_session_owner(global, handle, owner)
                    {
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
                } => self.deliver_local_field_initial(
                    global,
                    shard_idx,
                    subscription,
                    owner,
                    scoped_subscription,
                    &service,
                    field_handle,
                    event_id,
                ),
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
                    self.drain_remote_calls_with_reason(
                        global,
                        CentralizedCleanupScope::RemoteService(&service),
                        reason,
                    );
                }
                ServiceAction::FailRemoteDomainCalls { domain, reason } => {
                    self.drain_remote_calls_with_reason(
                        global,
                        CentralizedCleanupScope::RemoteDomain(&domain),
                        reason,
                    );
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
}

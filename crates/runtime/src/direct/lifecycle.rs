//! Direct-IPC ACK, unacked FD expiry, peer detach, revocation, policy
//! revalidation, and direct-only event fanout notifications (`PR-011`).

use super::{
    DirectGrantEndpoints, from_proto_detach_code, from_proto_grant_key, to_proto_detach_code,
    to_proto_grant_key,
};
use crate::global::GlobalState;
use crate::registry::{from_proto_service, to_proto_service};
use crate::shard::DomainShard;
use crate::{DirectGrantContext, DirectGrantInfo, DirectMember};
use someipx_ipc::{Error, ErrorCode, Event, GrantKey, TerminationReason};
use someipx_protocol::direct::{
    DirectCoordAction, DirectDetachAuthError, DirectGrantKey, DirectGrantScope, DirectRevokeScope,
};
use someipx_protocol::id::{DomainServiceKey, HandleId, SessionId};
use someipx_protocol::time::MonoTime;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

impl DomainShard {
    pub(crate) fn handle_direct_attach_ack(
        &mut self,
        global: &GlobalState,
        app: u64,
        key: GrantKey,
    ) {
        let proto_key = to_proto_grant_key(key);
        let event_service = self.direct.get(&proto_key).and_then(|g| {
            (g.provider == SessionId(app) && matches!(g.scope, DirectGrantScope::Events { .. }))
                .then(|| g.service.clone())
        });
        let release = self.direct.handle_attach_ack(SessionId(app), proto_key);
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
        if let Some(service) = event_service {
            self.sync_direct_event_fanout_for_service(global, &service);
        }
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
                            "boot={} event=attach_ack_timeout grant={} {} caller={} provider={} caller_unacked={caller_unacked} provider_unacked={provider_unacked}{}",
                            item.key.issuer_boot,
                            item.key.grant_id,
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

    #[cfg(all(test, unix))]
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
        reason: Error,
    ) -> Result<(), Error> {
        let proto_key = to_proto_grant_key(key);
        let actions = self
            .direct
            .handle_peer_detach(
                SessionId(app),
                proto_key,
                to_proto_detach_code(&reason.code),
            )
            .map_err(|err| match err {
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
    ) -> usize {
        let (count, actions) = self.direct.revoke_scope(scope, to_proto_detach_code(&code));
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
        let mut dropped_eps: HashMap<DirectGrantKey, DirectGrantEndpoints> = HashMap::new();
        let mut affected_services: BTreeSet<DomainServiceKey> = BTreeSet::new();
        let mut detach_notices = Vec::new();
        for action in actions {
            match action {
                DirectCoordAction::DropEndpoints { key } => {
                    if let Some(ep) = self.direct_endpoints.remove(&key) {
                        affected_services.insert(to_proto_service(&ep.service));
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
                DirectCoordAction::NotifyDetach { target, key, code } => {
                    detach_notices.push((target, key, code));
                }
            }
        }
        // Sync event fanout BEFORE sending DirectDetach so providers observe
        // `has_non_direct = true` ahead of removing the detached event grant.
        for svc in affected_services {
            self.sync_direct_event_fanout_for_service(global, &svc);
        }
        for (target, key, code) in detach_notices {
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
                    "grant_revoked",
                    Some(&ep.service.domain),
                    Some(ep.service.service_id),
                    Some(ep.service.instance_id),
                    format!("grant={} reason={reason}", ipc_key.grant_id),
                );
                log::debug!(
                    target: "runtime.direct",
                    "boot={} event=grant_revoked grant={} {} caller={} provider={} reason={reason}",
                    global.boot,
                    ipc_key.grant_id,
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
                        reason: err,
                    },
                );
            }
        }
    }

    /// Notify affected providers whether any non-direct subscriber (centralized
    /// local or network/static) currently requires daemon fanout for `proto_svc`.
    ///
    /// A provider only receives `has_non_direct = false` when:
    /// - no SD or static network fanout is possible for `proto_svc`,
    /// - the service is locally available, and
    /// - every eligible local subscriber for `(proto_svc, event)` is covered by
    ///   an active, provider-acknowledged direct `Events` grant.
    pub(crate) fn sync_direct_event_fanout_for_service(
        &mut self,
        global: &GlobalState,
        proto_svc: &DomainServiceKey,
    ) {
        let mut pairs: BTreeSet<(SessionId, u16)> = BTreeSet::new();
        for &(provider, ref svc, event) in self.direct_event_fanout_sent.keys() {
            if svc == proto_svc {
                pairs.insert((provider, event));
            }
        }
        for (_, g) in self.direct.iter() {
            if &g.service == proto_svc
                && let DirectGrantScope::Events { events, .. } = &g.scope
            {
                for &event in events {
                    pairs.insert((g.provider, event));
                }
            }
        }
        if pairs.is_empty() {
            return;
        }

        let domain_has_network = self
            .active_sd_domains_tx
            .borrow()
            .contains(&proto_svc.domain)
            || self.network_fanout_domains.contains(&proto_svc.domain)
            || self.static_subscriber_services.contains(proto_svc);
        let local_available = self.registry.local_available(proto_svc)
            && !self.domain_effectively_offline(&proto_svc.domain);
        let shard_idx = self.shard_index();

        for (provider, event) in pairs {
            let provider_session = global.session_by_id(provider.raw());
            let provider_config_has_network = provider_session
                .as_ref()
                .and_then(|s| s.0.config.as_deref())
                .is_some_and(|doc| {
                    doc.domains
                        .iter()
                        .any(|d| d.name == proto_svc.domain && d.discovery.is_some())
                        || doc.services.iter().any(|s| {
                            s.domain == proto_svc.domain
                                && s.service_id == proto_svc.service.service
                                && s.instance_id == proto_svc.service.instance
                                && s.major == proto_svc.service.major
                                && !s.static_subscribers.is_empty()
                        })
                });
            let direct_only = !domain_has_network
                && !provider_config_has_network
                && local_available
                && provider_session
                    .as_ref()
                    .is_some_and(|s| s.0.is_alive_relaxed())
                && {
                    let eligible = self.registry.eligible_local_subscribers(proto_svc, event);
                    !eligible.is_empty()
                        && eligible.iter().all(|&sub_handle| {
                            self.direct.iter().any(|(_, g)| {
                                g.provider == provider
                                    && g.provider_acked
                                    && &g.service == proto_svc
                                    && matches!(
                                        &g.scope,
                                        DirectGrantScope::Events { subscription, events }
                                        if *subscription == sub_handle && events.contains(&event)
                                    )
                            })
                        })
                };
            let has_non_direct = !direct_only;
            let state_key = (provider, proto_svc.clone(), event);
            let prev = self
                .direct_event_fanout_sent
                .get(&state_key)
                .copied()
                .unwrap_or(true);
            if has_non_direct != prev {
                if has_non_direct {
                    self.direct_event_fanout_sent.remove(&state_key);
                } else {
                    self.direct_event_fanout_sent.insert(state_key, false);
                }
                if let Some(session) = provider_session
                    && session.0.is_alive_relaxed()
                {
                    global.event_to(
                        shard_idx,
                        &session.0,
                        Event::DirectEventFanout {
                            service: from_proto_service(proto_svc),
                            event,
                            has_non_direct,
                        },
                    );
                }
            } else if has_non_direct {
                self.direct_event_fanout_sent.remove(&state_key);
            }
        }
    }

    pub(crate) fn sync_all_direct_event_fanout(&mut self, global: &GlobalState) {
        let mut services: BTreeSet<DomainServiceKey> = self
            .direct_event_fanout_sent
            .keys()
            .map(|(_, s, _)| s.clone())
            .collect();
        for (_, g) in self.direct.iter() {
            if matches!(g.scope, DirectGrantScope::Events { .. }) {
                services.insert(g.service.clone());
            }
        }
        for svc in services {
            self.sync_direct_event_fanout_for_service(global, &svc);
        }
    }

    pub(crate) fn revoke_direct_grants(
        &mut self,
        global: &GlobalState,
        predicate: &impl Fn(&DirectGrantInfo<'_>) -> bool,
        reason: &str,
    ) -> usize {
        let targets: Vec<DirectGrantKey> = self
            .direct
            .iter()
            .filter_map(|(&key, g)| {
                let ep = self.direct_endpoints.get(&key)?;
                let caller_peer = ep.caller.peer_identity.read();
                let provider_peer = ep.provider.peer_identity.read();
                let methods: Vec<u16> = g.scope.members().iter().copied().collect();
                let info = DirectGrantInfo {
                    key: from_proto_grant_key(key),
                    caller_session: ep.caller.session,
                    caller_application: &ep.caller.name,
                    caller_identity: caller_peer.as_ref(),
                    provider_session: ep.provider.session,
                    provider_application: &ep.provider.name,
                    provider_identity: provider_peer.as_ref(),
                    service: &ep.service,
                    methods: &methods,
                    subscription: g.scope.subscription().map(HandleId::raw),
                };
                predicate(&info).then_some(key)
            })
            .collect();
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::ExplicitKeys(targets),
            ErrorCode::Cancelled,
            reason,
        )
    }

    pub(crate) fn revalidate_direct_grants(&mut self, global: &GlobalState, reason: &str) -> usize {
        let Some(policy) = self.current_authorizer(global) else {
            return 0;
        };
        let targets: Vec<DirectGrantKey> = self
            .direct
            .iter()
            .filter_map(|(&key, g)| {
                let Some(ep) = self.direct_endpoints.get(&key) else {
                    return Some(key);
                };
                if !ep.caller.is_alive_relaxed() || !ep.provider.is_alive_relaxed() {
                    return Some(key);
                }
                let caller_identity = ep.caller.peer_identity.read().clone();
                let provider_identity = ep.provider.peer_identity.read().clone();
                let (Some(caller_identity), Some(provider_identity)) =
                    (caller_identity.as_ref(), provider_identity.as_ref())
                else {
                    return Some(key);
                };
                let minor = self.service_minor(global, &ep.service).unwrap_or(0);
                let all_allowed = g.scope.members().iter().all(|&id| {
                    let member = match g.scope.subscription() {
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
                    policy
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
                        .is_ok()
                });
                (!all_allowed).then_some(key)
            })
            .collect();
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::ExplicitKeys(targets),
            ErrorCode::Cancelled,
            reason,
        )
    }

    pub(crate) fn handle_direct_disconnect(
        &mut self,
        global: &GlobalState,
        app: u64,
        reason: TerminationReason,
    ) {
        self.direct_event_fanout_sent
            .retain(|(provider, _, _), _| *provider != SessionId(app));
        let msg = format!("peer disconnected ({reason:?})");
        self.revoke_direct_scope(
            global,
            DirectRevokeScope::SessionDisconnect(SessionId(app)),
            ErrorCode::Cancelled,
            &msg,
        );
    }
}

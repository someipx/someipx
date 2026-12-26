//! Automatic local direct-IPC grant coordination per `DomainShard`.
//!
//! On Unix, single-provider ordinary methods and events bypass the
//! daemon data hop over a shared `socketpair` while remaining bound to the
//! online control sessions. Grant plans are returned directly from shard
//! operations so socketpairs are created outside all locks with zero
//! cross-thread staging contention.

use crate::global::{AppRole, GlobalState, SessionRecord};
use crate::registry::Resource;
use crate::shard::{DomainShard, SHARD_BITS, encode_shard_id};
use crate::{DirectGrantContext, DirectGrantInfo, DirectMember, Runtime};
use someipx_config::valid_method_id;
use someipx_ipc::{
    ControlResourceRef, DirectGrant, DirectPeerRef, DirectRole, Error, ErrorCode, Event, GrantKey,
    ServerMessage, ServiceKey, TerminationReason,
};
#[cfg(unix)]
use std::collections::VecDeque;
#[cfg(unix)]
use std::time::Duration;
use std::{
    collections::{HashMap, HashSet},
    io,
    sync::Arc,
    time::Instant,
};

/// Upper bound for holding a sent SCM_RIGHTS endpoint open in the daemon while
/// waiting for the target SDK to acknowledge `recvmsg` via `DirectAttachAck`.
#[cfg(unix)]
const DIRECT_ATTACH_FD_HOLD: Duration = Duration::from_secs(5);

/// Summary counters projected into daemon status snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectSummary {
    pub active_grants: usize,
}

#[derive(Clone)]
pub(crate) struct GrantEntry {
    pub(crate) channel: Option<u64>,
    pub(crate) key: GrantKey,
    pub(crate) generation: u64,
    pub(crate) caller: Arc<SessionRecord>,
    pub(crate) provider: Arc<SessionRecord>,
    pub(crate) service: ServiceKey,
    pub(crate) methods: Vec<u16>,
    pub(crate) subscription: Option<u64>,
    pub(crate) provider_resource: ControlResourceRef,
    pub(crate) token_resource: ControlResourceRef,
    #[cfg(unix)]
    pub(crate) provider_fd: Option<someipx_ipc::DirectEndpoint>,
    #[cfg(unix)]
    pub(crate) caller_fd: Option<someipx_ipc::DirectEndpoint>,
}

pub(crate) struct DirectCoordinator {
    shard_id: u8,
    next_grant_seq: u64,
    pub(crate) grants: HashMap<GrantKey, GrantEntry>,
    #[cfg(unix)]
    unacked_fds: VecDeque<(Instant, GrantKey)>,
}

impl DirectCoordinator {
    pub(crate) fn new(shard_id: u8) -> Self {
        Self {
            shard_id,
            next_grant_seq: 1,
            grants: HashMap::new(),
            #[cfg(unix)]
            unacked_fds: VecDeque::new(),
        }
    }

    pub(crate) fn next_key(&mut self, issuer_boot: u64) -> GrantKey {
        let seq = self.next_grant_seq;
        self.next_grant_seq = seq
            .checked_add(1)
            .filter(|&next| next <= (u64::MAX >> SHARD_BITS))
            .expect("direct grant identity exhausted");
        GrantKey {
            issuer_boot,
            grant_id: encode_shard_id(seq, self.shard_id),
        }
    }

    pub(crate) fn summary(&self) -> DirectSummary {
        DirectSummary {
            active_grants: self.grants.len(),
        }
    }

    pub(crate) fn unacked_fd_count(&self) -> usize {
        #[cfg(unix)]
        {
            self.grants
                .values()
                .filter(|g| g.provider_fd.is_some() || g.caller_fd.is_some())
                .count()
        }
        #[cfg(not(unix))]
        {
            0
        }
    }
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
        self.resources.values().any(|r| {
            r.owner.id() != provider_id
                && r.owner.role == AppRole::Local
                && r.owner.is_alive_relaxed()
                && match &r.resource {
                    Resource::Provide(s)
                    | Resource::Method(s, _)
                    | Resource::Event(s, _)
                    | Resource::Field { service: s, .. } => s == service,
                    _ => false,
                }
        })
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
        if !self.local_offers.contains_key(service) {
            return;
        }
        let generation = self.provider_generation(service);
        let Some(minor) = self.service_minor(global, service) else {
            return;
        };
        let tokens: Vec<(Arc<SessionRecord>, u64)> = self
            .access_tokens
            .iter()
            .filter_map(|(&token_handle, token)| {
                if token.invalidated || token.epoch != generation {
                    return None;
                }
                let owned = self.resources.get(&token_handle)?;
                let Resource::Use(s) = &owned.resource else {
                    return None;
                };
                if s != service || !owned.owner.is_alive_relaxed() {
                    return None;
                }
                Some((Arc::clone(&owned.owner), token_handle))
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
        if !self.local_offers.contains_key(service) {
            return;
        }
        let shard_idx = self.shard_index();
        if caller.mark_shard_touched(shard_idx).is_err() {
            return;
        }
        let providers: Vec<(Arc<SessionRecord>, u64)> = self
            .resources
            .iter()
            .filter_map(|(&h, r)| {
                if let Resource::Provide(s) = &r.resource
                    && s == service
                    && r.owner.role == AppRole::Local
                    && self.provider(&r.owner, service)
                {
                    Some((Arc::clone(&r.owner), h))
                } else {
                    None
                }
            })
            .collect();
        let unique_owners: HashSet<u64> = providers.iter().map(|(owner, _)| owner.id()).collect();
        if unique_owners.len() != 1 {
            return;
        }
        let (provider, provider_handle) = &providers[0];
        if caller.id() == provider.id()
            || !self.is_sole_local_provider(provider, service)
            || provider.mark_shard_touched(shard_idx).is_err()
        {
            return;
        }
        if caller.role != AppRole::Local || provider.role != AppRole::Local {
            return;
        }
        let (Some((caller_peer, caller_identity)), Some((provider_peer, provider_identity))) = (
            peer_ref_and_identity(caller),
            peer_ref_and_identity(provider),
        ) else {
            return;
        };
        let token_resource = ControlResourceRef {
            session: caller.session,
            handle: token_handle,
        };
        let provider_resource = ControlResourceRef {
            session: provider.session,
            handle: *provider_handle,
        };
        let provider_id = provider.id();
        let caller_id = caller.id();
        let candidate_methods: Vec<u16> = self
            .resources
            .values()
            .filter_map(|r| match &r.resource {
                Resource::Method(s, m) if r.owner.id() == provider_id && s == service => Some(*m),
                _ => None,
            })
            .collect();
        let methods: Vec<_> = candidate_methods
            .into_iter()
            .filter(|&method| self.is_ordinary_method(caller, provider, service, method))
            .collect();
        let mut groups = Vec::new();
        if !global.is_direct_method_paused(service.service_id) {
            groups.push((None, methods));
        }
        for (&handle, &parent) in &self.access_children {
            if parent != token_handle || !self.scoped_subscription_available(handle) {
                continue;
            }
            let Some(Resource::Subscribe(s, events)) =
                self.resources.get(&handle).map(|r| &r.resource)
            else {
                continue;
            };
            if s != service {
                continue;
            }
            let allowed = events
                .iter()
                .copied()
                .filter(|&id| {
                    self.resources.values().any(|r| {
                        r.owner.id() == provider_id
                            && matches!(&r.resource, Resource::Event(k, e) if k == service && *e == id)
                    })
                })
                .collect();
            groups.push((Some(handle), allowed));
        }
        let mut planned_channel = self.direct.grants.values().find_map(|g| {
            (g.provider.id() == provider_id && g.caller.id() == caller_id && g.service == *service)
                .then_some(g.channel)
                .flatten()
        });
        let policy = self.current_authorizer(global);
        let auth_gen = self.cached_auth_gen();
        for (subscription, mut members) in groups {
            members.sort_unstable();
            members.dedup();
            members.retain(|m| {
                !self.direct.grants.values().any(|g| {
                    g.token_resource == token_resource
                        && g.subscription == subscription
                        && g.methods.contains(m)
                })
            });
            for member in members {
                let fire_and_forget = if subscription.is_none()
                    && matches!(self.method_mode(provider, service, member), Ok(true))
                {
                    vec![member]
                } else {
                    Vec::new()
                };
                if let Some(policy) = &policy {
                    let direct_member = match subscription {
                        Some(sub) => DirectMember::Event {
                            id: member,
                            subscription: sub,
                        },
                        None => DirectMember::Method {
                            id: member,
                            fire_and_forget: !fire_and_forget.is_empty(),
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
                    if let Err(err) = policy.authorize_direct(&ctx) {
                        static AUTHZ_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = AUTHZ_RATE.check() {
                            log::warn!(
                                target: "runtime.direct",
                                "boot={} event=grant_denied {} member=0x{member:04x} caller={} provider={} error={:?}{}",
                                global.boot,
                                crate::file_diagnostics::FmtService(service),
                                caller.id(),
                                provider.id(),
                                err.code,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        continue;
                    }
                }
                let key = self.direct.next_key(global.boot);
                let generation = key.grant_id;
                let channel = *planned_channel.get_or_insert(generation);

                let entry = GrantEntry {
                    channel: None,
                    key,
                    generation,
                    caller: Arc::clone(caller),
                    provider: Arc::clone(provider),
                    service: service.clone(),
                    methods: vec![member],
                    subscription,
                    provider_resource,
                    token_resource,
                    #[cfg(unix)]
                    provider_fd: None,
                    #[cfg(unix)]
                    caller_fd: None,
                };
                self.direct.grants.insert(key, entry);
                let grant = Box::new(DirectGrant {
                    channel,
                    key,
                    generation,
                    role: DirectRole::Provider,
                    service: service.clone(),
                    minor,
                    methods: vec![member],
                    subscription,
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
                    auth_gen,
                    provider: Arc::clone(provider),
                    caller: Arc::clone(caller),
                    grant,
                    caller_grant,
                });
            }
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
        } = plan;
        let (key, generation) = (grant.key, grant.generation);
        // Re-verify all liveness, domain-online, and policy generation state
        // atomically after unlocked socketpair creation. If `set_authorizer`
        // bumped `authorizer_gen` even before scanning this shard, fail closed
        // and drop the socketpair without emitting DirectAttach.
        if !self.direct.grants.contains_key(&key)
            || global.is_stopping()
            || global
                .authorizer_gen
                .load(std::sync::atomic::Ordering::Acquire)
                != auth_gen
            || (grant.subscription.is_none()
                && global.is_direct_method_paused(grant.service.service_id))
            || self.domain_effectively_offline(&grant.service.domain)
            || !caller.is_alive()
            || !provider.is_alive()
        {
            self.direct.grants.remove(&key);
            return;
        }
        let existing = self.direct.grants.values().find_map(|g| {
            (g.provider.id() == provider.id()
                && g.caller.id() == caller.id()
                && g.service == grant.service)
                .then_some(g.channel)
                .flatten()
        });
        #[cfg(unix)]
        let (provider_fd, caller_fd) = if let Some(channel) = existing {
            grant.channel = channel;
            caller_grant.channel = channel;
            (None, None)
        } else {
            match pair {
                Ok(Some((left, right))) => {
                    grant.channel = generation;
                    caller_grant.channel = generation;
                    (Some(Arc::new(left.into())), Some(Arc::new(right.into())))
                }
                Ok(None) => {
                    self.direct.grants.remove(&key);
                    log::debug!(
                        target: "runtime.direct",
                        "boot={} event=attach_aborted_missing_pair grant={} gen={} {} caller={} provider={}",
                        global.boot,
                        key.grant_id,
                        generation,
                        crate::file_diagnostics::FmtService(&grant.service),
                        caller.id(),
                        provider.id()
                    );
                    return;
                }
                Err(error) => {
                    self.direct.grants.remove(&key);
                    static PAIR_ERR_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = PAIR_ERR_RATE.check() {
                        log::warn!(
                            target: "runtime.direct",
                            "boot={} event=socketpair_failed grant={} gen={} {} caller={} provider={} kind={:?} error={error}{}",
                            global.boot,
                            key.grant_id,
                            generation,
                            crate::file_diagnostics::FmtService(&grant.service),
                            caller.id(),
                            provider.id(),
                            error.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    return;
                }
            }
        };
        #[cfg(not(unix))]
        let (provider_fd, caller_fd): (
            Option<someipx_ipc::DirectEndpoint>,
            Option<someipx_ipc::DirectEndpoint>,
        ) = {
            let _ = pair;
            if let Some(channel) = existing {
                grant.channel = channel;
                caller_grant.channel = channel;
                (None, None)
            } else {
                self.direct.grants.remove(&key);
                return;
            }
        };
        let Some(entry) = self.direct.grants.get_mut(&key) else {
            return;
        };
        entry.channel = Some(grant.channel);
        #[cfg(unix)]
        if provider_fd.is_some() || caller_fd.is_some() {
            entry.provider_fd = provider_fd.clone();
            entry.caller_fd = caller_fd.clone();
            self.direct
                .unacked_fds
                .push_back((global.now() + DIRECT_ATTACH_FD_HOLD, key));
        }
        global.flight_recorder.record(
            "direct",
            "grant_issued",
            Some(&grant.service.domain),
            Some(grant.service.service_id),
            Some(grant.service.instance_id),
            format!(
                "grant={} gen={} caller={} provider={}",
                key.grant_id,
                generation,
                caller.id(),
                provider.id()
            ),
        );
        log::debug!(
            target: "runtime.direct",
            "boot={} event=grant_issued grant={} gen={} channel={} {} caller={} provider={}",
            global.boot,
            key.grant_id,
            generation,
            grant.channel,
            crate::file_diagnostics::FmtService(&grant.service),
            caller.id(),
            provider.id()
        );
        let mut peers = [
            (provider, grant, provider_fd),
            (caller, caller_grant, caller_fd),
        ];
        if peers[0].1.subscription.is_some() {
            peers.swap(0, 1);
        }
        for (app, grant, endpoint) in peers {
            let service_desc = grant.service.clone();
            let event = Event::DirectAttach { grant, endpoint };
            if let Err(e) = global.try_send_to(shard_id, &app, ServerMessage::Event(event)) {
                static ATTACH_SEND_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = ATTACH_SEND_RATE.check() {
                    log::warn!(
                        target: "runtime.direct",
                        "boot={} event=attach_delivery_failed grant={} gen={} {} app={} error={:?}{}",
                        global.boot,
                        key.grant_id,
                        generation,
                        crate::file_diagnostics::FmtService(&service_desc),
                        app.id(),
                        e.code,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                self.abort_grant_internal(global, key, generation, Some(app.id()), &e.message);
                break;
            }
        }
    }

    fn authorize_grant_close(&self, app: u64, key: GrantKey, generation: u64) -> Result<(), Error> {
        if let Some(entry) = self.direct.grants.get(&key) {
            if entry.generation != generation {
                return Err(GlobalState::err(
                    ErrorCode::StaleHandle,
                    "grant generation mismatch",
                ));
            }
            let attached_match = entry.caller.id() == app || entry.provider.id() == app;
            if !attached_match {
                return Err(GlobalState::err(
                    ErrorCode::NotOwner,
                    "not grant participant",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn handle_direct_attach_ack(&mut self, app: u64, key: GrantKey, generation: u64) {
        #[cfg(unix)]
        if let Some(entry) = self.direct.grants.get_mut(&key)
            && entry.generation == generation
        {
            if entry.provider.id() == app {
                entry.provider_fd = None;
            }
            if entry.caller.id() == app {
                entry.caller_fd = None;
            }
        }
        #[cfg(not(unix))]
        let _ = (app, key, generation);
    }

    pub(crate) fn expire_direct_attach_fds(&mut self, now: Instant) {
        #[cfg(unix)]
        while self
            .direct
            .unacked_fds
            .front()
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            if let Some((_, key)) = self.direct.unacked_fds.pop_front()
                && let Some(entry) = self.direct.grants.get_mut(&key)
            {
                let provider_unacked = entry.provider_fd.take().is_some();
                let caller_unacked = entry.caller_fd.take().is_some();
                if provider_unacked || caller_unacked {
                    static FD_EXPIRE_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = FD_EXPIRE_RATE.check() {
                        log::warn!(
                            target: "runtime.direct",
                            "boot={} event=attach_ack_timeout grant={} gen={} {} caller={} provider={} caller_unacked={caller_unacked} provider_unacked={provider_unacked}{}",
                            key.issuer_boot,
                            key.grant_id,
                            entry.generation,
                            crate::file_diagnostics::FmtService(&entry.service),
                            entry.caller.id(),
                            entry.provider.id(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
        }
        #[cfg(not(unix))]
        let _ = now;
    }

    pub(crate) fn handle_direct_detach(
        &mut self,
        global: &GlobalState,
        app: u64,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) -> Result<(), Error> {
        self.authorize_grant_close(app, key, generation)?;
        let code = if self
            .direct
            .grants
            .get(&key)
            .is_some_and(|e| e.caller.id() == app && e.provider.id() != app)
            && matches!(
                reason.code,
                ErrorCode::StaleHandle | ErrorCode::Disconnected
            ) {
            reason.code
        } else {
            ErrorCode::Cancelled
        };
        self.abort_grant_with_code(global, key, generation, Some(app), code, &reason.message);
        Ok(())
    }

    fn abort_grant_internal(
        &mut self,
        global: &GlobalState,
        key: GrantKey,
        generation: u64,
        exclude_app: Option<u64>,
        reason: &str,
    ) {
        self.abort_grant_with_code(
            global,
            key,
            generation,
            exclude_app,
            ErrorCode::Cancelled,
            reason,
        );
    }

    fn abort_grant_with_code(
        &mut self,
        global: &GlobalState,
        key: GrantKey,
        generation: u64,
        exclude_app: Option<u64>,
        code: ErrorCode,
        reason: &str,
    ) {
        self.detach_grant_with_options(global, key, generation, exclude_app, code, reason, false);
    }

    #[allow(clippy::too_many_arguments)]
    fn detach_grant_with_options(
        &mut self,
        global: &GlobalState,
        key: GrantKey,
        generation: u64,
        exclude_app: Option<u64>,
        code: ErrorCode,
        reason: &str,
        drain: bool,
    ) {
        let Some(entry) = self.direct.grants.remove(&key) else {
            return;
        };
        if entry.generation != generation {
            self.direct.grants.insert(key, entry);
            return;
        }
        global.flight_recorder.record(
            "direct",
            if drain {
                "grant_drained"
            } else {
                "grant_revoked"
            },
            Some(&entry.service.domain),
            Some(entry.service.service_id),
            Some(entry.service.instance_id),
            format!(
                "grant={} gen={} drain={drain} reason={reason}",
                key.grant_id, generation
            ),
        );
        log::debug!(
            target: "runtime.direct",
            "boot={} event={} grant={} gen={} {} caller={} provider={} drain={drain} reason={reason}",
            global.boot,
            if drain { "grant_drained" } else { "grant_revoked" },
            key.grant_id,
            generation,
            crate::file_diagnostics::FmtService(&entry.service),
            entry.caller.id(),
            entry.provider.id()
        );
        let shard_idx = self.shard_index();
        let err = GlobalState::err(code, reason);
        if exclude_app != Some(entry.caller.id()) {
            global.event_to(
                shard_idx,
                &entry.caller,
                Event::DirectDetach {
                    key,
                    generation,
                    reason: err.clone(),
                    drain,
                },
            );
        }
        if exclude_app != Some(entry.provider.id()) {
            global.event_to(
                shard_idx,
                &entry.provider,
                Event::DirectDetach {
                    key,
                    generation,
                    reason: err,
                    drain,
                },
            );
        }
    }

    pub(crate) fn revoke_grants_matching(
        &mut self,
        global: &GlobalState,
        predicate: impl Fn(&GrantEntry) -> bool,
        reason: &str,
    ) -> usize {
        self.revoke_grants_matching_with_code(global, predicate, ErrorCode::Cancelled, reason)
    }

    /// Soft-drain matching direct grants (used by `trace --include-direct`):
    /// peers immediately stop routing new calls over the direct channel while
    /// allowing already-submitted in-flight calls to complete normally.
    pub(crate) fn drain_grants_matching(
        &mut self,
        global: &GlobalState,
        predicate: impl Fn(&GrantEntry) -> bool,
        reason: &str,
    ) -> usize {
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter(|g| predicate(g))
            .map(|g| (g.key, g.generation))
            .collect();
        let count = targets.len();
        for (key, generation) in targets {
            self.detach_grant_with_options(
                global,
                key,
                generation,
                None,
                ErrorCode::Cancelled,
                reason,
                true,
            );
        }
        count
    }

    pub(crate) fn revoke_grants_matching_with_code(
        &mut self,
        global: &GlobalState,
        predicate: impl Fn(&GrantEntry) -> bool,
        code: ErrorCode,
        reason: &str,
    ) -> usize {
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter(|g| predicate(g))
            .map(|g| (g.key, g.generation))
            .collect();
        let count = targets.len();
        for (key, generation) in targets {
            self.abort_grant_with_code(global, key, generation, None, code.clone(), reason);
        }
        count
    }

    pub(crate) fn revoke_direct_grants(
        &mut self,
        global: &GlobalState,
        predicate: &impl Fn(&DirectGrantInfo<'_>) -> bool,
        reason: &str,
    ) -> usize {
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter_map(|g| {
                let caller_peer = g.caller.peer_identity.read();
                let provider_peer = g.provider.peer_identity.read();
                let info = DirectGrantInfo {
                    key: g.key,
                    generation: g.generation,
                    caller_session: g.caller.session,
                    caller_application: &g.caller.name,
                    caller_identity: caller_peer.as_ref(),
                    provider_session: g.provider.session,
                    provider_application: &g.provider.name,
                    provider_identity: provider_peer.as_ref(),
                    service: &g.service,
                    methods: &g.methods,
                    subscription: g.subscription,
                };
                predicate(&info).then_some((g.key, g.generation))
            })
            .collect();
        let count = targets.len();
        for (key, generation) in targets {
            self.abort_grant_internal(global, key, generation, None, reason);
        }
        count
    }

    pub(crate) fn revalidate_direct_grants(&mut self, global: &GlobalState, reason: &str) -> usize {
        let Some(policy) = self.current_authorizer(global) else {
            return 0;
        };
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter_map(|g| {
                if !g.caller.is_alive_relaxed() || !g.provider.is_alive_relaxed() {
                    return Some((g.key, g.generation));
                }
                let caller_identity = g.caller.peer_identity.read().clone();
                let provider_identity = g.provider.peer_identity.read().clone();
                let (Some(caller_identity), Some(provider_identity)) =
                    (caller_identity.as_ref(), provider_identity.as_ref())
                else {
                    return Some((g.key, g.generation));
                };
                let minor = self.service_minor(global, &g.service).unwrap_or(0);
                let allowed = g.methods.iter().all(|&id| {
                    let member = match g.subscription {
                        Some(subscription) => DirectMember::Event { id, subscription },
                        None => DirectMember::Method {
                            id,
                            fire_and_forget: matches!(
                                self.method_mode(&g.provider, &g.service, id),
                                Ok(true)
                            ),
                        },
                    };
                    policy
                        .authorize_direct(&DirectGrantContext {
                            caller_application: &g.caller.name,
                            caller_session: g.caller.session,
                            caller_identity,
                            provider_application: &g.provider.name,
                            provider_session: g.provider.session,
                            provider_identity,
                            service: &g.service,
                            minor,
                            member,
                        })
                        .is_ok()
                });
                (!allowed).then_some((g.key, g.generation))
            })
            .collect();
        let count = targets.len();
        for (key, generation) in targets {
            self.abort_grant_internal(global, key, generation, None, reason);
        }
        count
    }

    pub(crate) fn handle_direct_disconnect(
        &mut self,
        global: &GlobalState,
        app: u64,
        reason: TerminationReason,
    ) {
        let targets: Vec<_> = self
            .direct
            .grants
            .values()
            .filter_map(|g| {
                if g.caller.id() == app && g.provider.id() != app {
                    Some((g.key, g.generation, ErrorCode::Disconnected))
                } else if g.caller.id() == app || g.provider.id() == app {
                    Some((g.key, g.generation, ErrorCode::Cancelled))
                } else {
                    None
                }
            })
            .collect();
        let msg = format!("peer disconnected ({reason:?})");
        for (key, generation, code) in targets {
            self.abort_grant_with_code(global, key, generation, Some(app), code, &msg);
        }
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

    /// Revoke active local direct grants matching `predicate` across all shards.
    pub fn revoke_direct_grants(
        &self,
        predicate: impl Fn(&DirectGrantInfo<'_>) -> bool,
        reason: &str,
    ) -> usize {
        let mut total = 0;
        for slot in &self.shards {
            total += slot
                .lock()
                .revoke_direct_grants(&self.global, &predicate, reason);
        }
        total
    }

    /// Re-evaluate all active local direct grants against the current `Authorizer`
    /// and immediately revoke any that are no longer authorized.
    pub fn revalidate_direct_grants(&self, reason: &str) -> usize {
        let mut total = 0;
        for slot in &self.shards {
            total += slot.lock().revalidate_direct_grants(&self.global, reason);
        }
        total
    }

    pub fn revoke_all_direct_grants(&self, reason: &str) -> usize {
        let mut total = 0;
        for slot in &self.shards {
            total += slot
                .lock()
                .revoke_grants_matching(&self.global, |_| true, reason);
        }
        total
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
        if self.grant.channel != self.grant.generation {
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

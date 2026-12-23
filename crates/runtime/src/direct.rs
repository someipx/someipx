//! Automatic local direct-IPC grant coordination.
//!
//! On Unix, single-provider ordinary methods and events bypass the
//! daemon data hop over a shared `socketpair` while remaining bound to the
//! online control sessions.

use crate::{App, Resource, Runtime};
use someipx_config::valid_method_id;
use someipx_ipc::{
    ControlResourceRef, DirectGrant, DirectPeerRef, DirectRole, Error, ErrorCode, Event, GrantKey,
    ServiceKey, TerminationReason,
};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    time::{Duration, Instant},
};

/// Upper bound for holding a sent SCM_RIGHTS endpoint open in the daemon while
/// waiting for the target SDK to acknowledge `recvmsg` via `DirectAttachAck`.
/// Keeping each end open until the receiver installs it prevents macOS XNU's
/// `unp_gc` from disconnecting an in-flight Unix socketpair whose only kernel
/// reference sits in an `SCM_RIGHTS` control buffer.
#[cfg(unix)]
const DIRECT_ATTACH_FD_HOLD: Duration = Duration::from_secs(5);

/// Summary counters projected into daemon status snapshots.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectSummary {
    pub active_grants: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct GrantEntry {
    pub(crate) channel: Option<u64>,
    pub(crate) key: GrantKey,
    pub(crate) generation: u64,
    pub(crate) caller: u64,
    pub(crate) provider: u64,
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

#[derive(Default)]
pub(crate) struct DirectCoordinator {
    pending: Vec<DirectAttachment>,
    next_grant_id: u64,
    pub(crate) grants: HashMap<GrantKey, GrantEntry>,
    #[cfg(unix)]
    unacked_fds: VecDeque<(Instant, GrantKey)>,
}

impl DirectCoordinator {
    pub(crate) fn new() -> Self {
        Self {
            pending: Vec::new(),
            next_grant_id: 1,
            grants: HashMap::new(),
            #[cfg(unix)]
            unacked_fds: VecDeque::new(),
        }
    }

    pub(crate) fn next_key(&mut self, issuer_boot: u64) -> GrantKey {
        let grant_id = self.next_grant_id;
        self.next_grant_id = self
            .next_grant_id
            .checked_add(1)
            .expect("direct grant identity exhausted");
        GrantKey {
            issuer_boot,
            grant_id,
        }
    }

    pub(crate) fn summary(&self) -> DirectSummary {
        DirectSummary {
            active_grants: self.grants.len(),
        }
    }
}

fn peer_ref(app: &App) -> Option<DirectPeerRef> {
    let identity = app.peer_identity.as_ref()?;
    identity.instance_token?;
    Some(DirectPeerRef {
        session: app.session,
        application: app.name.clone(),
    })
}

impl Runtime {
    fn has_other_local_service_owner(&self, provider: u64, service: &ServiceKey) -> bool {
        self.resources.values().any(|r| {
            r.owner != provider
                && self
                    .apps
                    .get(&r.owner)
                    .is_some_and(|a| a.role == crate::AppRole::Local)
                && match &r.resource {
                    Resource::Provide(s)
                    | Resource::Method(s, _)
                    | Resource::Event(s, _)
                    | Resource::Field { service: s, .. } => s == service,
                    _ => false,
                }
        })
    }

    fn is_sole_local_provider(&self, provider: u64, service: &ServiceKey) -> bool {
        self.apps
            .get(&provider)
            .is_some_and(|a| a.role == crate::AppRole::Local)
            && !self.has_other_local_service_owner(provider, service)
    }

    fn is_ordinary_method(
        &self,
        caller: u64,
        provider: u64,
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

    pub(crate) fn maybe_propose_direct_for_service(&mut self, service: &ServiceKey) {
        if !cfg!(unix) || self.stopping {
            return;
        }
        if !self.local_offers.contains_key(service) {
            return;
        }
        let generation = self.provider_generation(service);
        let tokens: Vec<(u64, u64, u32)> = self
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
                if s != service {
                    return None;
                }
                let minor = self.service_minor(service)?;
                Some((owned.owner, token_handle, minor))
            })
            .collect();
        for (caller, token_handle, minor) in tokens {
            self.maybe_propose_direct_for_token(caller, token_handle, service, minor);
        }
    }

    pub(crate) fn maybe_propose_direct_for_token(
        &mut self,
        caller: u64,
        token_handle: u64,
        service: &ServiceKey,
        minor: u32,
    ) {
        if !cfg!(unix) || self.stopping {
            return;
        }
        if self.domain_effectively_offline(&service.domain) {
            return;
        }
        if !self.local_offers.contains_key(service) {
            return;
        }
        // Only single-provider services are eligible for direct communication; collaborative
        // multi-provider services remain on the centralized path.
        let providers: Vec<(u64, u64)> = self
            .resources
            .iter()
            .filter_map(|(&h, r)| {
                if let Resource::Provide(s) = &r.resource
                    && s == service
                    && self
                        .apps
                        .get(&r.owner)
                        .is_some_and(|a| a.role == crate::AppRole::Local)
                    && self.provider(r.owner, service)
                {
                    Some((r.owner, h))
                } else {
                    None
                }
            })
            .collect();
        let unique_owners: HashSet<u64> = providers.iter().map(|(owner, _)| *owner).collect();
        if unique_owners.len() != 1 {
            return;
        }
        let (provider, provider_handle) = providers[0];
        if caller == provider || !self.is_sole_local_provider(provider, service) {
            return;
        }
        let (Some(caller_app), Some(provider_app)) =
            (self.apps.get(&caller), self.apps.get(&provider))
        else {
            return;
        };
        if caller_app.role != crate::AppRole::Local || provider_app.role != crate::AppRole::Local {
            return;
        }
        let (Some(caller_peer), Some(provider_peer)) =
            (peer_ref(caller_app), peer_ref(provider_app))
        else {
            return;
        };
        let (Some(caller_identity), Some(provider_identity)) = (
            caller_app.peer_identity.clone(),
            provider_app.peer_identity.clone(),
        ) else {
            return;
        };
        let caller_name = caller_app.name.clone();
        let caller_session = caller_app.session;
        let provider_name = provider_app.name.clone();
        let provider_session = provider_app.session;
        let token_resource = ControlResourceRef {
            session: caller_app.session,
            handle: token_handle,
        };
        let provider_resource = ControlResourceRef {
            session: provider_app.session,
            handle: provider_handle,
        };
        let candidate_methods: Vec<u16> = self
            .resources
            .values()
            .filter_map(|r| match &r.resource {
                Resource::Method(s, m) if r.owner == provider && s == service => Some(*m),
                _ => None,
            })
            .collect();
        let methods: Vec<_> = candidate_methods
            .into_iter()
            .filter(|&method| self.is_ordinary_method(caller, provider, service, method))
            .collect();
        let mut groups = vec![(None, methods)];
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
                        r.owner == provider
                            && matches!(&r.resource,Resource::Event(k,e) if k==service && *e==id)
                    })
                })
                .collect();
            groups.push((Some(handle), allowed));
        }
        let mut planned_channel = self.direct.grants.values().find_map(|g| {
            (g.provider == provider && g.caller == caller && g.service == *service)
                .then_some(g.channel)
                .flatten()
        });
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
                if let Some(policy) = &self.authorizer {
                    let direct_member = match subscription {
                        Some(sub) => crate::DirectMember::Event {
                            id: member,
                            subscription: sub,
                        },
                        None => crate::DirectMember::Method {
                            id: member,
                            fire_and_forget: !fire_and_forget.is_empty(),
                        },
                    };
                    let ctx = crate::DirectGrantContext {
                        caller_application: &caller_name,
                        caller_session,
                        caller_identity: &caller_identity,
                        provider_application: &provider_name,
                        provider_session,
                        provider_identity: &provider_identity,
                        service,
                        minor,
                        member: direct_member,
                    };
                    if policy.authorize_direct(&ctx).is_err() {
                        continue;
                    }
                }
                let key = self.direct.next_key(self.boot);
                let generation = key.grant_id;
                let channel = *planned_channel.get_or_insert(generation);

                let entry = GrantEntry {
                    channel: None,
                    key,
                    generation,
                    caller,
                    provider,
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
                self.direct.pending.push(DirectAttachment {
                    provider,
                    caller,
                    grant,
                    caller_grant,
                });
            }
        }
    }

    pub fn take_direct_attachments(&mut self) -> Vec<DirectAttachment> {
        std::mem::take(&mut self.direct.pending)
    }

    pub fn finish_direct_attachment(
        &mut self,
        plan: DirectAttachment,
        pair: io::Result<Option<DirectPair>>,
    ) {
        let DirectAttachment {
            provider,
            caller,
            mut grant,
            mut caller_grant,
        } = plan;
        let (key, generation) = (grant.key, grant.generation);
        // A stop or disconnect may have overtaken socket creation.
        if !self.direct.grants.contains_key(&key) {
            return;
        }
        // Another control request can finish opening the same channel while
        // this one was preparing its pair outside the runtime lock.
        let existing = self.direct.grants.values().find_map(|g| {
            (g.provider == provider && g.caller == caller && g.service == grant.service)
                .then_some(g.channel)
                .flatten()
        });
        #[cfg(unix)]
        let (provider_fd, caller_fd) = if let Some(channel) = existing {
            grant.channel = channel;
            caller_grant.channel = channel;
            (None, None)
        } else if let Ok(Some((left, right))) = pair {
            grant.channel = generation;
            caller_grant.channel = generation;
            (
                Some(std::sync::Arc::new(left.into())),
                Some(std::sync::Arc::new(right.into())),
            )
        } else {
            self.direct.grants.remove(&key);
            return;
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
                .push_back((Instant::now() + DIRECT_ATTACH_FD_HOLD, key));
        }
        let mut peers = [
            (provider, grant, provider_fd),
            (caller, caller_grant, caller_fd),
        ];
        // Queue the receiver first. The two control streams can still advance
        // independently, so the SDK also handles data overtaking an extension.
        if peers[0].1.subscription.is_some() {
            peers.swap(0, 1);
        }
        for (app, grant, endpoint) in peers {
            let event = Event::DirectAttach { grant, endpoint };
            if let Err(e) = self.try_send(app, someipx_ipc::ServerMessage::Event(event)) {
                self.abort_grant_internal(key, generation, Some(app), &e.message);
                break;
            }
        }
    }

    fn authorize_grant_close(&self, app: u64, key: GrantKey, generation: u64) -> Result<(), Error> {
        if let Some(entry) = self.direct.grants.get(&key) {
            if entry.generation != generation {
                return Err(Self::err(
                    ErrorCode::StaleHandle,
                    "grant generation mismatch",
                ));
            }
            let attached_match = entry.caller == app || entry.provider == app;
            if !attached_match {
                return Err(Self::err(ErrorCode::NotOwner, "not grant participant"));
            }
            return Ok(());
        }
        Ok(())
    }
    pub(crate) fn handle_direct_attach_ack(&mut self, app: u64, key: GrantKey, generation: u64) {
        #[cfg(unix)]
        if let Some(entry) = self.direct.grants.get_mut(&key)
            && entry.generation == generation
        {
            if entry.provider == app {
                entry.provider_fd = None;
            }
            if entry.caller == app {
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
                entry.provider_fd = None;
                entry.caller_fd = None;
            }
        }
        #[cfg(not(unix))]
        let _ = now;
    }

    pub(crate) fn handle_direct_detach(
        &mut self,
        app: u64,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) -> Result<(), Error> {
        self.authorize_grant_close(app, key, generation)?;
        self.abort_grant_internal(key, generation, Some(app), &reason.message);
        Ok(())
    }

    fn abort_grant_internal(
        &mut self,
        key: GrantKey,
        generation: u64,
        exclude_app: Option<u64>,
        reason: &str,
    ) {
        let Some(entry) = self.direct.grants.remove(&key) else {
            return;
        };
        if entry.generation != generation {
            self.direct.grants.insert(key, entry);
            return;
        }
        let err = Self::err(ErrorCode::Cancelled, reason);
        let caller = entry.caller;
        if exclude_app != Some(caller) {
            self.event(
                caller,
                Event::DirectDetach {
                    key,
                    generation,
                    reason: err.clone(),
                },
            );
        }
        let provider = entry.provider;
        if exclude_app != Some(provider) {
            self.event(
                provider,
                Event::DirectDetach {
                    key,
                    generation,
                    reason: err,
                },
            );
        }
    }

    pub(crate) fn revoke_grants_matching(
        &mut self,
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
            self.abort_grant_internal(key, generation, None, reason);
        }
        count
    }

    /// Revoke active local direct grants matching `predicate` and notify both peers.
    pub fn revoke_direct_grants(
        &mut self,
        predicate: impl Fn(&crate::DirectGrantInfo<'_>) -> bool,
        reason: &str,
    ) -> usize {
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter_map(|g| {
                let caller = self.apps.get(&g.caller)?;
                let provider = self.apps.get(&g.provider)?;
                let info = crate::DirectGrantInfo {
                    key: g.key,
                    generation: g.generation,
                    caller_session: caller.session,
                    caller_application: &caller.name,
                    caller_identity: caller.peer_identity.as_ref(),
                    provider_session: provider.session,
                    provider_application: &provider.name,
                    provider_identity: provider.peer_identity.as_ref(),
                    service: &g.service,
                    methods: &g.methods,
                    subscription: g.subscription,
                };
                predicate(&info).then_some((g.key, g.generation))
            })
            .collect();
        let count = targets.len();
        for (key, generation) in targets {
            self.abort_grant_internal(key, generation, None, reason);
        }
        count
    }

    /// Re-evaluate all active local direct grants against the current `Authorizer`
    /// and immediately revoke any that are no longer authorized.
    pub fn revalidate_direct_grants(&mut self, reason: &str) -> usize {
        let Some(policy) = self.authorizer.as_ref() else {
            return 0;
        };
        let targets: Vec<(GrantKey, u64)> = self
            .direct
            .grants
            .values()
            .filter_map(|g| {
                let (Some(caller), Some(provider)) =
                    (self.apps.get(&g.caller), self.apps.get(&g.provider))
                else {
                    return Some((g.key, g.generation));
                };
                let (Some(caller_identity), Some(provider_identity)) = (
                    caller.peer_identity.as_ref(),
                    provider.peer_identity.as_ref(),
                ) else {
                    return Some((g.key, g.generation));
                };
                let minor = self.service_minor(&g.service).unwrap_or(0);
                let allowed = g.methods.iter().all(|&id| {
                    let member = match g.subscription {
                        Some(subscription) => crate::DirectMember::Event { id, subscription },
                        None => crate::DirectMember::Method {
                            id,
                            fire_and_forget: matches!(
                                self.method_mode(g.provider, &g.service, id),
                                Ok(true)
                            ),
                        },
                    };
                    policy
                        .authorize_direct(&crate::DirectGrantContext {
                            caller_application: &caller.name,
                            caller_session: caller.session,
                            caller_identity,
                            provider_application: &provider.name,
                            provider_session: provider.session,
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
            self.abort_grant_internal(key, generation, None, reason);
        }
        count
    }

    pub(crate) fn handle_direct_disconnect(&mut self, app: u64, reason: TerminationReason) {
        let targets: Vec<_> = self
            .direct
            .grants
            .values()
            .filter(|g| g.caller == app || g.provider == app)
            .map(|g| (g.key, g.generation))
            .collect();
        for (key, generation) in targets {
            self.abort_grant_internal(
                key,
                generation,
                Some(app),
                &format!("peer disconnected ({reason:?})"),
            );
        }
    }

    pub fn revoke_all_direct_grants(&mut self, reason: &str) -> usize {
        self.revoke_grants_matching(|_| true, reason)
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
    provider: u64,
    caller: u64,
    grant: Box<DirectGrant>,
    caller_grant: Box<DirectGrant>,
}
impl DirectAttachment {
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
                    log::warn!("direct socket buffer: {e}");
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

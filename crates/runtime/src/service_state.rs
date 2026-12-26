//! Discovery cache, local offers, domain online/pause state, subscriptions,
//! and domain-isolated event publishing on a single `DomainShard`.

use crate::Runtime;
use crate::direct::DirectAttachment;
use crate::global::{AppRole, GlobalState};
use crate::metrics::member_index_key;
use crate::registry::{Owned, Resource};
use crate::shard::DomainShard;
use someipx_ipc::*;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};
use std::time::Instant;

const SHARD_PUBLICATION_ITEMS: usize = 4096;
const SHARD_PUBLICATION_BYTES: usize = 8 * 1024 * 1024;
/// Per-domain backlog cap inside a shard so one flooding domain sharing a shard
/// (for example under `--workers 1` or hash collision) always leaves headroom for
/// sibling domains while still admitting a single full-size TP payload when idle.
const DOMAIN_BACKLOG_ITEMS: usize = 2048;
const DOMAIN_BACKLOG_BYTES: usize = 6 * 1024 * 1024;

/// A publication's registration, owner Provide period and complete local Offer period.
#[derive(Clone, Debug)]
pub struct PublicationValidity {
    identity: (u64, u64, u64),
    registration: tokio::sync::watch::Receiver<bool>,
    provider: tokio::sync::watch::Receiver<bool>,
    local_offer: tokio::sync::watch::Receiver<bool>,
}

impl PublicationValidity {
    /// (registration, owner Provide period, complete local Offer period).
    pub fn identity(&self) -> (u64, u64, u64) {
        self.identity
    }

    pub fn is_valid(&self) -> bool {
        let registration = *self.registration.borrow();
        let provider = *self.provider.borrow();
        let local_offer = *self.local_offer.borrow();
        registration
            && provider
            && local_offer
            && self.registration.has_changed().is_ok()
            && self.provider.has_changed().is_ok()
            && self.local_offer.has_changed().is_ok()
    }

    pub async fn invalidated(&self) {
        let mut registration = self.registration.clone();
        let mut provider = self.provider.clone();
        let mut local_offer = self.local_offer.clone();
        loop {
            if !*registration.borrow_and_update()
                || !*provider.borrow_and_update()
                || !*local_offer.borrow_and_update()
            {
                return;
            }
            tokio::select! {
                result = registration.changed() => if result.is_err() { return; },
                result = provider.changed() => if result.is_err() { return; },
                result = local_offer.changed() => if result.is_err() { return; },
            }
        }
    }
}

/// Network work retains its origin until the actual writer accepts it.
pub struct NetworkPublication {
    pub service: ServiceKey,
    pub event: u16,
    pub wire_prefix: Option<[u8; 8]>,
    pub payload: Payload,
    pub validity: PublicationValidity,
    pub(crate) global_charged_bytes: usize,
    pub(crate) _session_memory: Option<someipx_wire::Reservation>,
}

#[derive(Default)]
pub(crate) struct DomainPublicationQueue {
    pub(crate) entries: VecDeque<NetworkPublication>,
    pub(crate) bytes: usize,
}

impl std::ops::Deref for DomainPublicationQueue {
    type Target = VecDeque<NetworkPublication>;
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}

#[derive(Default)]
pub(crate) struct PublicationQueue {
    pub(crate) domains: HashMap<String, DomainPublicationQueue>,
    pub(crate) items: usize,
    pub(crate) bytes: usize,
    pub(crate) charged_bytes: usize,
}

impl PublicationQueue {
    #[cfg(test)]
    pub(crate) fn push(&mut self, publication: NetworkPublication) -> bool {
        self.push_isolated(publication, false)
    }

    pub(crate) fn push_isolated(
        &mut self,
        publication: NetworkPublication,
        has_sibling_domain: bool,
    ) -> bool {
        let len = publication.payload.len();
        if self.items >= SHARD_PUBLICATION_ITEMS || len > SHARD_PUBLICATION_BYTES - self.bytes {
            return false;
        }
        if has_sibling_domain
            && let Some(existing) = self.domains.get(&publication.service.domain)
            && !existing.entries.is_empty()
            && (existing.entries.len() >= DOMAIN_BACKLOG_ITEMS
                || existing.bytes.saturating_add(len) > DOMAIN_BACKLOG_BYTES)
        {
            return false;
        }
        self.items += 1;
        self.bytes += len;
        self.charged_bytes = self
            .charged_bytes
            .saturating_add(publication.global_charged_bytes);
        let domain_queue = self
            .domains
            .entry(publication.service.domain.clone())
            .or_default();
        domain_queue.bytes += len;
        domain_queue.entries.push_back(publication);
        true
    }

    pub(crate) fn pop(&mut self, domain: &str) -> Option<NetworkPublication> {
        let queue = self.domains.get_mut(domain)?;
        let publication = queue.entries.pop_front()?;
        let len = publication.payload.len();
        queue.bytes = queue.bytes.saturating_sub(len);
        self.items -= 1;
        self.bytes = self.bytes.saturating_sub(len);
        self.charged_bytes = self
            .charged_bytes
            .saturating_sub(publication.global_charged_bytes);
        if queue.entries.is_empty() {
            self.domains.remove(domain);
        }
        Some(publication)
    }

    pub(crate) fn retain(&mut self, mut valid: impl FnMut(&NetworkPublication) -> bool) -> usize {
        let mut released_charged = 0usize;
        self.domains.retain(|_, queue| {
            queue.entries.retain(|publication| {
                if valid(publication) {
                    true
                } else {
                    let len = publication.payload.len();
                    queue.bytes = queue.bytes.saturating_sub(len);
                    self.items -= 1;
                    self.bytes = self.bytes.saturating_sub(len);
                    self.charged_bytes = self
                        .charged_bytes
                        .saturating_sub(publication.global_charged_bytes);
                    released_charged =
                        released_charged.saturating_add(publication.global_charged_bytes);
                    false
                }
            });
            !queue.entries.is_empty()
        });
        released_charged
    }

    pub(crate) fn clear(&mut self) -> usize {
        self.domains.clear();
        self.items = 0;
        self.bytes = 0;
        std::mem::take(&mut self.charged_bytes)
    }
}

impl DomainShard {
    pub(crate) fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        self.local_offers
            .iter()
            .map(|(key, generation)| (key.clone(), *generation))
            .collect()
    }

    pub(crate) fn refresh_local_offers(&mut self) {
        let current: BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|owned| {
                if let Resource::Provide(service) = &owned.resource {
                    self.compute_local_available(service)
                        .then_some(service.clone())
                } else {
                    None
                }
            })
            .collect();
        let lost: Vec<_> = self
            .local_offers
            .keys()
            .filter(|service| !current.contains(*service))
            .cloned()
            .collect();
        for service in lost {
            let generation = self.local_offers.remove(&service).unwrap();
            if let Some(lifetime) = self.publication_lifetimes.remove(&generation) {
                lifetime.send_replace(false);
            }
        }
        for service in current {
            if !self.local_offers.contains_key(&service) {
                let generation = self.next_id();
                self.local_offers.insert(service, generation);
                self.publication_lifetimes
                    .insert(generation, tokio::sync::watch::channel(true).0);
            }
        }
    }

    pub(crate) fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.resources
            .values()
            .filter_map(|r| {
                if let Resource::Find(q) = &r.resource {
                    Some(q.clone())
                } else {
                    None
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub(crate) fn query_matches(q: &DiscoveryQuery, s: &ServiceKey, minor: u32) -> bool {
        q.domain == s.domain
            && q.service_id == s.service_id
            && q.instance_id.is_none_or(|i| i == s.instance_id)
            && q.major.is_none_or(|v| v == s.major)
            && q.minor.is_none_or(|v| minor >= v)
    }

    pub(crate) fn discovered(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let previous = self.found.get(&service).copied();
        if available {
            if previous == Some(minor) {
                return Ok(());
            }
            if previous.is_none() && !global.try_reserve_discovered() {
                return Err(GlobalState::err(
                    ErrorCode::ResourceExhausted,
                    "discovery cache full",
                ));
            }
            if let Some(previous) = previous {
                if self.discovery.get(&service) == Some(&true) {
                    self.discovery_status(global, service.clone(), false);
                }
                self.found.insert(service.clone(), minor);
                self.discovery_event(global, &service, previous, false);
            } else {
                self.found.insert(service.clone(), minor);
            }
        } else {
            if previous != Some(minor) {
                return Ok(());
            }
            if self.discovery.get(&service) == Some(&true) {
                self.discovery_status(global, service.clone(), false);
            }
            if self.found.remove(&service).is_some() {
                global.release_discovered(1);
            }
        }
        self.discovery_event(global, &service, minor, available);
        if !available {
            self.prune_network_service_state(global);
        }
        self.notify_control();
        Ok(())
    }

    pub(crate) fn discovery_event(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
        minor: u32,
        available: bool,
    ) {
        log::info!(
            target: "network.sd",
            "boot={} event=discovery {} minor={minor} available={available}",
            global.boot,
            crate::file_diagnostics::FmtService(service)
        );
        let shard_idx = self.shard_index();
        let mut owners = HashSet::new();
        for r in self.resources.values() {
            if let Resource::Find(q) = &r.resource
                && Self::query_matches(q, service, minor)
                && owners.insert(r.owner.id())
            {
                global.event_to(
                    shard_idx,
                    &r.owner,
                    Event::Discovered {
                        service: service.clone(),
                        minor,
                        available,
                    },
                );
            }
        }
    }

    pub(crate) fn current_service_interests(&self, now: Instant) -> BTreeSet<ServiceKey> {
        let mut interests: BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|r| {
                if r.owner.role == AppRole::Local && r.owner.is_alive_relaxed() {
                    match &r.resource {
                        Resource::Use(service) | Resource::Subscribe(service, _) => {
                            return Some(service.clone());
                        }
                        _ => {}
                    }
                }
                None
            })
            .collect();
        for pending in self.calls.values() {
            if pending.deadline <= now
                || !pending.caller.is_alive_relaxed()
                || pending.handler.role != AppRole::RemoteProxy
                || !pending.handler.is_alive_relaxed()
                || pending
                    .access
                    .is_some_and(|handle| self.access_service(pending.caller.id(), handle).is_err())
            {
                continue;
            }
            if let Some(owned) = self.resources.get(&pending.handler_handle) {
                match &owned.resource {
                    Resource::Method(service, _) | Resource::Field { service, .. } => {
                        interests.insert(service.clone());
                    }
                    _ => {}
                }
            }
        }
        interests
    }

    pub(crate) fn prune_network_service_state(&mut self, global: &GlobalState) {
        if self.discovery.is_empty() && self.transport_ready.is_empty() {
            return;
        }
        let mut current: BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|owned| match &owned.resource {
                Resource::Provide(service)
                | Resource::Use(service)
                | Resource::Method(service, _)
                | Resource::Event(service, _)
                | Resource::Subscribe(service, _)
                | Resource::Field { service, .. } => Some(service.clone()),
                Resource::Find(_) => None,
            })
            .collect();
        current.extend(self.found.keys().cloned());
        {
            // Level 1 -> Level 2 short read to retain contracts declared by live sessions.
            let sessions = global.sessions.read();
            for app in sessions.apps.values() {
                if !app.is_alive_relaxed() {
                    continue;
                }
                if let Some(document) = app.config.as_deref() {
                    for service in document.contracts() {
                        current.insert(ServiceKey {
                            domain: service.domain.clone(),
                            service_id: service.service_id,
                            instance_id: service.instance_id,
                            major: service.major,
                        });
                    }
                }
            }
        }
        self.discovery
            .retain(|service, _| current.contains(service));
        self.transport_ready
            .retain(|service, _| current.contains(service));
    }

    pub(crate) fn refresh_service_interests_if_needed(&mut self, global: &GlobalState) {
        if self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }

    pub(crate) fn refresh_service_interests(&mut self, global: &GlobalState) {
        let current = self.current_service_interests(global.now());
        let mut changed = false;
        self.service_interests.retain(|service, _| {
            if current.contains(service) {
                true
            } else {
                global.connections.forget_service(service);
                self.transport_ready.remove(service);
                changed = true;
                false
            }
        });
        for service in current {
            if !self.service_interests.contains_key(&service) {
                let period = self.next_id();
                self.service_interests.insert(service, period);
                changed = true;
            }
        }
        self.uncovered_remote_interests = self.service_interests.keys().any(|service| {
            self.local_interest_counts
                .get(service)
                .copied()
                .unwrap_or(0)
                == 0
        });
        self.prune_network_service_state(global);
        if changed {
            self.notify_control();
        }
    }

    pub(crate) fn used_service_period(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
    ) -> Option<u64> {
        let period = *self.service_interests.get(service)?;
        if self
            .local_interest_counts
            .get(service)
            .copied()
            .unwrap_or(0)
            > 0
        {
            return Some(period);
        }
        let now = global.now();
        let active_call = self.calls.values().any(|pending| {
            pending.deadline > now
                && pending.caller.is_alive_relaxed()
                && pending.handler.role == AppRole::RemoteProxy
                && pending.handler.is_alive_relaxed()
                && pending
                    .access
                    .is_none_or(|handle| self.access_service(pending.caller.id(), handle).is_ok())
                && self
                    .resources
                    .get(&pending.handler_handle)
                    .is_some_and(|owned| match &owned.resource {
                        Resource::Method(s, _) | Resource::Field { service: s, .. } => s == service,
                        _ => false,
                    })
        });
        active_call.then_some(period)
    }

    pub(crate) fn used_services(&self, global: &GlobalState) -> Vec<(ServiceKey, u64)> {
        if !self.uncovered_remote_interests {
            return self
                .service_interests
                .iter()
                .map(|(service, period)| (service.clone(), *period))
                .collect();
        }
        let current = self.current_service_interests(global.now());
        self.service_interests
            .iter()
            .filter(|(service, _)| current.contains(*service))
            .map(|(service, period)| (service.clone(), *period))
            .collect()
    }

    pub(crate) fn discovery_status(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        discovered: bool,
    ) {
        let previous = self.discovery.insert(service.clone(), discovered);
        if previous != Some(discovered) {
            self.notify_control();
            log::info!(
                target: "network.sd",
                "boot={} event=discovery_changed {} available={discovered}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
        }
        if previous == Some(true)
            && !discovered
            && !self.domain_effectively_offline(&service.domain)
            && !self.local_available(&service)
        {
            let epoch = self.next_id();
            self.service_epochs.insert(service.clone(), epoch);
            self.invalidate_changed_access(global);
        }
        if !discovered {
            self.transport_ready.insert(service.clone(), false);
            let tokens: Vec<_> = self
                .calls
                .iter()
                .filter(|(_, p)| {
                    p.handler.role == AppRole::RemoteProxy
                        && self.resources.get(&p.handler_handle).is_some_and(|r| {
                            matches!(&r.resource, Resource::Method(s, _) | Resource::Field { service: s, .. } if s == &service)
                        })
                })
                .map(|(t, _)| *t)
                .collect();
            for token in tokens {
                if let Some(p) = self.remove_call(global, token) {
                    self.finish_call(
                        global,
                        &p,
                        Err(GlobalState::err(
                            ErrorCode::Unavailable,
                            "service withdrawn; remote execution may have occurred",
                        )),
                        "lifecycle",
                    );
                }
            }
            let handles: Vec<_> = self
                .resources
                .iter()
                .filter(|(_, r)| matches!(&r.resource, Resource::Subscribe(s, _) if s == &service))
                .map(|(h, _)| *h)
                .collect();
            for h in handles {
                self.subscription_states
                    .insert(h, SubscriptionState::WaitingService);
                self.network_active.remove(&h);
            }
        }
        self.emit_service_state(
            global,
            &service,
            discovered || self.local_available(&service),
        );
        self.refresh_service_interests(global);
    }

    pub(crate) fn emit_service_state(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
        discovered: bool,
    ) {
        let minor = self.service_minor(global, service);
        let effective_discovered = discovered && !self.domain_effectively_offline(&service.domain);
        let transport_ready = self.ready(global, service);
        let shard_idx = self.shard_index();
        // Level 1 -> Level 2 short read; skip sessions already marked !alive (Dekker step 1).
        let sessions = global.sessions.read();
        for app in sessions.apps.values() {
            if !app.is_alive_relaxed() {
                continue;
            }
            global.event_to(
                shard_idx,
                app,
                Event::Service {
                    service: service.clone(),
                    minor,
                    discovered: effective_discovered,
                    transport_ready,
                },
            );
        }
    }

    pub(crate) fn service_minor(&self, global: &GlobalState, service: &ServiceKey) -> Option<u32> {
        let is_local = self.local_available(service);
        if !is_local && let Some(minor) = self.found.get(service) {
            return Some(*minor);
        }
        if is_local {
            let mut checked = HashSet::new();
            for r in self.resources.values() {
                if matches!(&r.resource, Resource::Provide(key) if key == service)
                    && r.owner.role == AppRole::Local
                    && self.capable(&r.owner, service)
                    && checked.insert(r.owner.id())
                    && let Some(doc) = r.owner.config.as_deref()
                    && let Some(interface) = doc.contracts().find(|s| {
                        s.domain == service.domain
                            && s.service_id == service.service_id
                            && s.instance_id == service.instance_id
                            && s.major == service.major
                    })
                {
                    return Some(interface.minor);
                }
            }
            return Some(0);
        }
        let sessions = global.sessions.read();
        let mut ordered: Vec<_> = sessions
            .apps
            .values()
            .filter(|app| app.is_alive_relaxed())
            .collect();
        ordered.sort_by_key(|app| app.id());
        for app in ordered {
            let Some(doc) = app.config.as_deref() else {
                continue;
            };
            if let Some(interface) = doc.contracts().find(|s| {
                s.domain == service.domain
                    && s.service_id == service.service_id
                    && s.instance_id == service.instance_id
                    && s.major == service.major
            }) {
                if doc
                    .domains
                    .iter()
                    .any(|d| d.name == service.domain && d.discovery.is_none())
                {
                    return Some(interface.minor);
                }
                return None;
            }
        }
        Some(0)
    }

    pub(crate) fn compute_local_available(&self, s: &ServiceKey) -> bool {
        self.local_capabilities_complete(s)
            && self.resources.values().any(|r| {
                matches!(&r.resource, Resource::Provide(k) if k == s)
                    && r.owner.role == AppRole::Local
                    && r.owner.is_alive_relaxed()
                    && self.capable(&r.owner, s)
            })
    }

    pub(crate) fn local_available(&self, s: &ServiceKey) -> bool {
        self.local_offers.contains_key(s)
    }

    pub(crate) fn ready(&self, global: &GlobalState, s: &ServiceKey) -> bool {
        !self.domain_effectively_offline(&s.domain)
            && (self.local_available(s)
                || (global.connections.healthy(s)
                    && self.discovery.get(s) != Some(&false)
                    && self.transport_ready.get(s).copied().unwrap_or(false)))
    }

    pub(crate) fn set_transport_ready(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        ready: bool,
    ) {
        let effective_ready = ready
            && self.discovery.get(&service) != Some(&false)
            && !self.domain_effectively_offline(&service.domain);
        if self.transport_ready.get(&service) == Some(&effective_ready) {
            return;
        }
        let before = self.ready(global, &service);
        self.transport_ready
            .insert(service.clone(), effective_ready);
        if before == self.ready(global, &service) {
            return;
        }
        self.emit_service_state(
            global,
            &service,
            self.local_available(&service)
                || self
                    .discovery
                    .get(&service)
                    .copied()
                    .unwrap_or_else(|| self.available(&service)),
        );
        self.notify_control();
    }

    pub(crate) fn domain_services(&self, domain: &str) -> BTreeSet<ServiceKey> {
        self.discovery
            .keys()
            .chain(self.transport_ready.keys())
            .cloned()
            .chain(
                self.resources
                    .values()
                    .filter_map(|owned| match &owned.resource {
                        Resource::Provide(service)
                        | Resource::Use(service)
                        | Resource::Method(service, _)
                        | Resource::Event(service, _)
                        | Resource::Subscribe(service, _)
                        | Resource::Field { service, .. } => Some(service.clone()),
                        Resource::Find(_) => None,
                    }),
            )
            .filter(|service| service.domain == domain)
            .collect()
    }

    pub(crate) fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.offline_domains.contains(domain) || self.paused_domains.contains(domain)
    }

    pub(crate) fn deactivate_domain(
        &mut self,
        global: &GlobalState,
        domain: &str,
        reason: &str,
        error_message: &str,
    ) {
        self.notify_control();
        self.suspended_services.extend(
            self.live_services
                .iter()
                .filter(|service| service.domain == domain)
                .cloned(),
        );
        self.revoke_grants_matching(global, |g| g.service.domain == domain, reason);
        let handles: Vec<_> = self
            .resources
            .iter()
            .filter(|(_, r)| {
                matches!(&r.resource, Resource::Subscribe(s, _) if s.domain == domain && !self.local_available(s))
            })
            .map(|(h, _)| *h)
            .collect();
        for h in handles {
            self.network_active.remove(&h);
            self.subscription_states
                .insert(h, SubscriptionState::WaitingService);
        }
        let keys: Vec<_> = self
            .transport_ready
            .keys()
            .filter(|s| s.domain == domain)
            .cloned()
            .collect();
        for key in keys {
            self.set_transport_ready(global, key, false);
        }
        let tokens: Vec<_> = self
            .calls
            .iter()
            .filter(|(_, p)| {
                p.handler.role == AppRole::RemoteProxy
                    && self.resources.get(&p.handler_handle).is_some_and(|r| {
                        matches!(&r.resource, Resource::Method(s, _) | Resource::Field { service: s, .. } if s.domain == domain)
                    })
            })
            .map(|(t, _)| *t)
            .collect();
        for token in tokens {
            if let Some(p) = self.remove_call(global, token) {
                self.finish_call(
                    global,
                    &p,
                    Err(GlobalState::err(ErrorCode::Unavailable, error_message)),
                    "lifecycle",
                );
            }
        }
        for service in self.domain_services(domain) {
            self.emit_service_state(global, &service, false);
        }
        self.refresh_service_interests(global);
    }

    pub(crate) fn set_domain_online(&mut self, global: &GlobalState, domain: &str, online: bool) {
        let effective_online = online && !self.paused_domains.contains(domain);
        global.connections.domain_state(domain, effective_online);
        if self.offline_domains.contains(domain) == online {
            global.flight_recorder.record(
                "domain",
                if online { "online" } else { "offline" },
                Some(domain),
                None,
                None,
                format!("paused={}", self.paused_domains.contains(domain)),
            );
            log::info!(
                target: "runtime.domain",
                "boot={} domain={domain} online={online} paused={}",
                global.boot,
                self.paused_domains.contains(domain)
            );
        }
        if online {
            if self.offline_domains.remove(domain) && !self.paused_domains.contains(domain) {
                for service in self.domain_services(domain) {
                    self.emit_service_state(global, &service, self.available(&service));
                }
                self.notify_control();
            }
            return;
        }
        self.offline_domains.insert(domain.into());
        self.deactivate_domain(
            global,
            domain,
            "domain offline",
            "network domain offline; remote execution may have occurred",
        );
    }

    pub(crate) fn pause_domain(&mut self, global: &GlobalState, domain: &str) -> bool {
        if !self.paused_domains.insert(domain.to_owned()) {
            return false;
        }
        global
            .flight_recorder
            .record("domain", "paused", Some(domain), None, None, "");
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} paused=true",
            global.boot
        );
        global.connections.domain_state(domain, false);
        self.deactivate_domain(
            global,
            domain,
            "domain paused",
            "network domain paused; remote execution may have occurred",
        );
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        true
    }

    pub(crate) fn resume_domain(
        &mut self,
        global: &GlobalState,
        domain: &str,
        attachments: &mut Vec<DirectAttachment>,
    ) -> bool {
        if !self.paused_domains.remove(domain) {
            return false;
        }
        global.flight_recorder.record(
            "domain",
            "resumed",
            Some(domain),
            None,
            None,
            format!("offline={}", self.offline_domains.contains(domain)),
        );
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} paused=false offline={}",
            global.boot,
            self.offline_domains.contains(domain)
        );
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        if !self.offline_domains.contains(domain) {
            global.connections.domain_state(domain, true);
            for service in self.domain_services(domain) {
                self.emit_service_state(global, &service, self.available(&service));
                if self.local_available(&service) {
                    self.maybe_propose_direct_for_service(global, &service, attachments);
                }
            }
        }
        self.notify_control();
        true
    }

    pub(crate) fn set_sd_domain_active(&mut self, domain: &str, active: bool) {
        self.active_sd_domains_tx.send_modify(|set| {
            if active {
                set.insert(domain.to_owned());
            } else {
                set.remove(domain);
            }
        });
    }

    pub(crate) fn forget_domain(&mut self, global: &GlobalState, domain: &str) {
        self.publication_wakeups.remove(domain);
        self.set_domain_online(global, domain, false);
        let tokens: Vec<_> = self
            .access_tokens
            .keys()
            .filter(|handle| {
                self.resources.get(handle).is_some_and(|owned| {
                    matches!(&owned.resource, Resource::Use(service) if service.domain == domain)
                })
            })
            .copied()
            .collect();
        for handle in tokens {
            self.access_tokens.get_mut(&handle).unwrap().invalidated = true;
            self.end_access(
                global,
                handle,
                ErrorCode::Unavailable,
                "network domain removed",
            );
        }
        self.offline_domains.remove(domain);
        if self.paused_domains.remove(domain) {
            self.domain_pause_tx
                .send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        self.set_sd_domain_active(domain, false);
        global.connections.forget_domain(domain);
        self.discovery.retain(|service, _| service.domain != domain);
        self.transport_ready
            .retain(|service, _| service.domain != domain);
        let before_found = self.found.len();
        self.found.retain(|service, _| service.domain != domain);
        global.release_discovered(before_found - self.found.len());
        self.service_epochs
            .retain(|service, _| service.domain != domain);
        self.suspended_services
            .retain(|service| service.domain != domain);
        self.live_services
            .retain(|service| service.domain != domain);
        self.service_interests
            .retain(|service, _| service.domain != domain);
        let released = self
            .network_publications
            .retain(|pub_item| pub_item.service.domain != domain);
        if released > 0 {
            self.calls_lease.release(&global.calls_quota, released);
        }
        global.flight_recorder.record(
            "domain",
            "forgotten",
            Some(domain),
            None,
            None,
            format!("dropped_pub_bytes={released}"),
        );
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} event=forgotten dropped_pub_bytes={released}",
            global.boot
        );
    }

    pub(crate) fn subscription_intents(&self) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        self.resources
            .iter()
            .filter_map(|(handle, resource)| {
                if let Resource::Subscribe(service, events) = &resource.resource
                    && resource.owner.role == AppRole::Local
                    && resource.owner.is_alive_relaxed()
                    && !self.local_available(service)
                {
                    Some((*handle, service.clone(), events.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    pub(crate) fn network_subscription_status(
        &mut self,
        global: &GlobalState,
        service: &ServiceKey,
        event_ids: &[u16],
        state: SubscriptionState,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let shard_idx = self.shard_index();
        for (h, r) in &self.resources {
            if recipients.is_none_or(|selected| selected.contains(h))
                && matches!(&r.resource, Resource::Subscribe(s, ids) if s == service && ids.iter().any(|id| event_ids.contains(id)))
            {
                let previous = self.subscription_states.insert(*h, state);
                let active = self.network_active.entry(*h).or_default();
                let mut changed = false;
                for event in event_ids {
                    changed |= if matches!(state, SubscriptionState::Active) {
                        active.insert(*event)
                    } else {
                        active.remove(event)
                    };
                }
                if previous != Some(state) || changed {
                    global.event_to(
                        shard_idx,
                        &r.owner,
                        Event::Subscription { handle: *h, state },
                    );
                }
            }
        }
    }

    pub(crate) fn deliver_network_notification(
        &self,
        global: &GlobalState,
        service: ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let Some(handles) = self
            .subscribers_index
            .get(&member_index_key(&service, event))
        else {
            log::debug!(
                target: "runtime.delivery",
                "boot={} event=network_notification_dropped reason=no_subscribers {} event=0x{event:04x}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
            return;
        };
        let shard_idx = self.shard_index();
        if handles.len() == 1 {
            let h = handles[0];
            if let Some(r) = self.resources.get(&h)
                && recipients.is_none_or(|selected| selected.contains(&h))
                && self
                    .network_active
                    .get(&h)
                    .is_some_and(|ids| ids.contains(&event))
                && matches!(&r.resource, Resource::Subscribe(s, _) if s == &service)
                && self.scoped_subscription_available(h)
            {
                global.event_to(
                    shard_idx,
                    &r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service,
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        let mut owners = HashSet::with_capacity(handles.len());
        for &h in handles {
            let Some(r) = self.resources.get(&h) else {
                continue;
            };
            let sub_scope = self.access_children.contains_key(&h).then_some(h);
            if recipients.is_none_or(|selected| selected.contains(&h))
                && self
                    .network_active
                    .get(&h)
                    .is_some_and(|ids| ids.contains(&event))
                && matches!(&r.resource, Resource::Subscribe(s, _) if s == &service)
                && self.scoped_subscription_available(h)
                && owners.insert((r.owner.id(), sub_scope))
            {
                global.event_to(
                    shard_idx,
                    &r.owner,
                    Event::Notification {
                        subscription: sub_scope,
                        service: service.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }

    pub(crate) fn publication_validity(
        &self,
        publisher: u64,
        service: &ServiceKey,
    ) -> PublicationValidity {
        let owner_id = self.resources[&publisher].owner.id();
        let epoch = self.provider_epochs[&(owner_id, service.clone())];
        let local_offer = self.local_offers[service];
        PublicationValidity {
            identity: (publisher, epoch, local_offer),
            registration: self.publication_lifetimes[&publisher].subscribe(),
            provider: self.publication_lifetimes[&epoch].subscribe(),
            local_offer: self.publication_lifetimes[&local_offer].subscribe(),
        }
    }

    pub(crate) fn publication_current(&self, publication: &NetworkPublication) -> bool {
        publication.validity.is_valid()
    }

    pub(crate) fn network_publication_wakeup(&mut self, domain: &str) -> Arc<tokio::sync::Notify> {
        self.publication_wakeups
            .retain(|_, wake| wake.strong_count() != 0);
        if let Some(wake) = self.publication_wakeups.get(domain).and_then(Weak::upgrade) {
            return wake;
        }
        let wake = Arc::new(tokio::sync::Notify::new());
        self.publication_wakeups
            .insert(domain.into(), Arc::downgrade(&wake));
        wake
    }

    pub(crate) fn take_network_publications(
        &mut self,
        global: &GlobalState,
        domain: &str,
        limit: usize,
    ) -> Vec<NetworkPublication> {
        let mut taken = Vec::new();
        while taken.len() < limit {
            let Some(publication) = self.network_publications.pop(domain) else {
                break;
            };
            if publication.global_charged_bytes > 0 {
                self.calls_lease
                    .release(&global.calls_quota, publication.global_charged_bytes);
            }
            if self.publication_current(&publication) && self.local_available(&publication.service)
            {
                taken.push(publication);
            }
        }
        if self.network_publications.domains.contains_key(domain)
            && let Some(wake) = self.publication_wakeups.get(domain).and_then(Weak::upgrade)
        {
            wake.notify_one();
        }
        taken
    }

    pub(crate) fn field_initial_values(
        &self,
        service: &ServiceKey,
        events: &[u16],
    ) -> Vec<NetworkPublication> {
        self.resources
            .iter()
            .filter_map(|(handle, r)| match &r.resource {
                Resource::Field {
                    service: s,
                    notifier: Some(n),
                    value: Some(v),
                    value_wire_prefix,
                    ..
                } if s == service
                    && events.contains(n)
                    && self.provider(&r.owner, s)
                    && self.local_offers.contains_key(s) =>
                {
                    Some(NetworkPublication {
                        service: s.clone(),
                        event: *n,
                        wire_prefix: *value_wire_prefix,
                        payload: v.clone(),
                        validity: self.publication_validity(*handle, s),
                        global_charged_bytes: 0,
                        _session_memory: None,
                    })
                }
                _ => None,
            })
            .collect()
    }

    pub(crate) fn available(&self, s: &ServiceKey) -> bool {
        self.local_available(s) || self.remote_available(s)
    }

    pub(crate) fn remote_available(&self, s: &ServiceKey) -> bool {
        self.discovery.get(s) != Some(&false)
            && self.resources.values().any(|r| {
                matches!(&r.resource, Resource::Provide(k) if k == s)
                    && r.owner.role == AppRole::RemoteProxy
                    && self.provider(&r.owner, s)
                    && self.capable(&r.owner, s)
            })
    }

    pub(crate) fn notify_service(&mut self, global: &GlobalState, s: &ServiceKey) {
        let up = self.available(s) && !self.domain_effectively_offline(&s.domain);
        let ready = self.ready(global, s);
        log::info!(
            target: "runtime.service",
            "boot={} event=service_state {} available={up} transport_ready={ready}",
            global.boot,
            crate::file_diagnostics::FmtService(s)
        );
        self.emit_service_state(global, s, up);
        let local = self.local_available(s);
        let shard_idx = self.shard_index();
        let subscriptions: Vec<_> = self
            .resources
            .iter()
            .filter_map(|(handle, owned)| {
                matches!(&owned.resource, Resource::Subscribe(key, _) if key == s)
                    .then_some((*handle, Arc::clone(&owned.owner)))
            })
            .collect();
        for (handle, owner) in subscriptions {
            let state = if local {
                SubscriptionState::Active
            } else {
                self.subscription_states
                    .get(&handle)
                    .copied()
                    .filter(|state| {
                        *state != SubscriptionState::Active
                            || self
                                .network_active
                                .get(&handle)
                                .is_some_and(|events| !events.is_empty())
                    })
                    .unwrap_or(SubscriptionState::WaitingService)
            };
            if self.subscription_states.insert(handle, state) != Some(state) {
                global.event_to(shard_idx, &owner, Event::Subscription { handle, state });
            }
            if local {
                self.deliver_local_initial(global, handle);
            }
        }
    }

    pub(crate) fn deliver_local_initial(&mut self, global: &GlobalState, handle: u64) {
        let Some(Owned {
            owner,
            resource: Resource::Subscribe(service, events),
            ..
        }) = self.resources.get(&handle)
        else {
            return;
        };
        if !self.local_available(service) || !self.scoped_subscription_available(handle) {
            return;
        }
        let Some(period) = self.local_offers.get(service).copied() else {
            return;
        };
        if self.local_subscription_periods.get(&handle) == Some(&period) {
            return;
        }
        let (owner, service, events) = (Arc::clone(owner), service.clone(), events.clone());
        self.local_subscription_periods.insert(handle, period);
        let shard_idx = self.shard_index();
        let sub_scope = self.access_children.contains_key(&handle).then_some(handle);
        for resource in self.resources.values() {
            if let Resource::Field {
                service: key,
                notifier: Some(event),
                value: Some(value),
                value_wire_prefix,
                ..
            } = &resource.resource
                && key == &service
                && events.contains(event)
                && self.provider(&resource.owner, key)
                && resource.owner.role == AppRole::Local
            {
                global.event_to(
                    shard_idx,
                    &owner,
                    Event::Notification {
                        subscription: sub_scope,
                        service: service.clone(),
                        event: *event,
                        wire_prefix: *value_wire_prefix,
                        payload: value.clone(),
                    },
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish(
        &mut self,
        global: &GlobalState,
        publisher: u64,
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deliver_local: bool,
        delivered: &[u64],
        global_charged_bytes: usize,
        session_memory: Option<someipx_wire::Reservation>,
    ) {
        if !self.local_available(s) {
            if global_charged_bytes > 0 {
                self.calls_lease
                    .release(&global.calls_quota, global_charged_bytes);
            }
            log::debug!(
                target: "runtime.delivery",
                "boot={} event=publication_dropped reason=service_not_local_available {} event=0x{event:04x} handle={publisher}",
                global.boot,
                crate::file_diagnostics::FmtService(s)
            );
            return;
        }
        let shard_idx = self.shard_index();
        let has_sibling_domain = self.local_offers.keys().any(|k| k.domain != s.domain)
            || self.publication_wakeups.keys().any(|d| d != &s.domain);
        let validity = self.publication_validity(publisher, s);
        let need_bytes = payload.len().max(64);
        let (effective_global_bytes, quota_ok) = if global_charged_bytes > 0 {
            (global_charged_bytes, true)
        } else if self
            .calls_lease
            .try_acquire(&global.calls_quota, need_bytes)
        {
            (need_bytes, true)
        } else {
            global.calls_rejections.record_rejection(
                someipx_observability::resource::ResourceKind::DaemonCentralizedCalls,
                someipx_observability::resource::ResourceReason::BytesExhausted,
                format_args!(
                    "boot={} stage=publication_queue {} event=0x{event:04x} handle={publisher} requested={need_bytes}",
                    global.boot,
                    crate::file_diagnostics::FmtService(s),
                ),
            );
            (0, false)
        };
        let pushed = quota_ok
            && self.network_publications.push_isolated(
                NetworkPublication {
                    service: s.clone(),
                    event,
                    wire_prefix,
                    payload: payload.clone(),
                    validity,
                    global_charged_bytes: effective_global_bytes,
                    _session_memory: session_memory,
                },
                has_sibling_domain,
            );
        if !pushed {
            if effective_global_bytes > 0 {
                self.calls_lease
                    .release(&global.calls_quota, effective_global_bytes);
            }
            let cap_reason = if !quota_ok {
                "global_budget"
            } else {
                "publication_queue"
            };
            static PUB_QUEUE_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = PUB_QUEUE_RATE.check() {
                log::warn!(
                    target: "runtime.delivery",
                    "boot={} stage=publication_queue {} event=0x{event:04x} handle={publisher} queued_items={} queued_bytes={} reason={cap_reason}{}",
                    global.boot,
                    crate::file_diagnostics::FmtService(s),
                    self.network_publications.items,
                    self.network_publications.bytes,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            // Scope Event::Gap strictly to the overflowing publisher so a flooded
            // domain never disconnects healthy sessions in sibling services or domains.
            if let Some(owned) = self.resources.get(&publisher) {
                global.event_to(shard_idx, &owned.owner, Event::Gap { dropped: 1 });
            }
        } else if let Some(wake) = self
            .publication_wakeups
            .get(&s.domain)
            .and_then(Weak::upgrade)
        {
            wake.notify_one();
        }
        if !deliver_local {
            return;
        }
        let Some(handles) = self.subscribers_index.get(&member_index_key(s, event)) else {
            return;
        };
        if handles.len() == 1 {
            let h = handles[0];
            if delivered.contains(&h) {
                return;
            }
            if let Some(r) = self.resources.get(&h)
                && matches!(&r.resource, Resource::Subscribe(k, _) if k == s)
                && self.scoped_subscription_available(h)
            {
                global.event_to(
                    shard_idx,
                    &r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service: s.clone(),
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        let delivered_set = (handles.len() > 8 && delivered.len() > 8)
            .then(|| delivered.iter().copied().collect::<HashSet<_>>());
        let already_delivered = |h: u64| {
            delivered_set
                .as_ref()
                .map_or_else(|| delivered.contains(&h), |set| set.contains(&h))
        };
        let mut seen = HashSet::with_capacity(handles.len());
        for &h in handles {
            if already_delivered(h) {
                continue;
            }
            let Some(r) = self.resources.get(&h) else {
                continue;
            };
            let sub_scope = self.access_children.contains_key(&h).then_some(h);
            if matches!(&r.resource, Resource::Subscribe(k, _) if k == s)
                && self.scoped_subscription_available(h)
                && seen.insert((r.owner.id(), sub_scope))
            {
                global.event_to(
                    shard_idx,
                    &r.owner,
                    Event::Notification {
                        subscription: sub_scope,
                        service: s.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }
}

impl Runtime {
    /// Complete local services and their current Offer period across all shards.
    pub fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().offered_services());
        }
        out
    }

    pub fn offered_services_in_shard(&self, shard: usize) -> Vec<(ServiceKey, u64)> {
        self.shards[shard].lock().offered_services()
    }

    pub fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        let mut set = BTreeSet::new();
        for slot in &self.shards {
            set.extend(slot.lock().discovery_queries());
        }
        set.into_iter().collect()
    }

    pub fn discovery_queries_in_shard(&self, shard: usize) -> Vec<DiscoveryQuery> {
        self.shards[shard].lock().discovery_queries()
    }

    pub fn discovery_capacity(&self) -> usize {
        crate::limits::MAX_DISCOVERED_SERVICES.saturating_sub(
            self.global
                .discovered_count
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    pub fn discovered(
        &self,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .discovered(&self.global, service, minor, available)
    }

    pub fn used_service_period(&self, service: &ServiceKey) -> Option<u64> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .used_service_period(&self.global, service)
    }

    pub fn used_services(&self) -> Vec<(ServiceKey, u64)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().used_services(&self.global));
        }
        out
    }

    pub fn used_services_in_shard(&self, shard: usize) -> Vec<(ServiceKey, u64)> {
        self.shards[shard].lock().used_services(&self.global)
    }

    pub fn discovery_status(&self, service: ServiceKey, discovered: bool) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .discovery_status(&self.global, service, discovered);
    }

    pub fn set_transport_ready(&self, service: ServiceKey, ready: bool) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .set_transport_ready(&self.global, service, ready);
    }

    pub fn set_domain_online(&self, domain: &str, online: bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .set_domain_online(&self.global, domain, online);
    }

    pub fn pause_domain(&self, domain: &str) -> bool {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .pause_domain(&self.global, domain)
    }

    /// Atomically pause `domain` and subscribe to its shard's active SD domain set.
    pub fn pause_domain_and_watch_sd(
        &self,
        domain: &str,
    ) -> (bool, tokio::sync::watch::Receiver<BTreeSet<String>>) {
        let shard_idx = self.shard_for_domain(domain);
        let mut shard = self.shards[shard_idx].lock();
        let changed = shard.pause_domain(&self.global, domain);
        let rx = shard.active_sd_domains_tx.subscribe();
        (changed, rx)
    }

    pub fn resume_domain(&self, domain: &str) -> (bool, Vec<DirectAttachment>) {
        let shard_idx = self.shard_for_domain(domain);
        let mut attachments = Vec::new();
        let changed =
            self.shards[shard_idx]
                .lock()
                .resume_domain(&self.global, domain, &mut attachments);
        (changed, attachments)
    }

    pub fn is_domain_paused(&self, domain: &str) -> bool {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .paused_domains
            .contains(domain)
    }

    pub fn domain_pause_changes_for_shard(
        &self,
        shard: usize,
    ) -> tokio::sync::watch::Receiver<u64> {
        self.shards[shard].domain_pause_tx.subscribe()
    }

    pub fn set_sd_domain_active(&self, domain: &str, active: bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .set_sd_domain_active(domain, active);
    }

    pub fn active_sd_domains_for_shard(
        &self,
        shard: usize,
    ) -> tokio::sync::watch::Receiver<BTreeSet<String>> {
        self.shards[shard].active_sd_domains_tx.subscribe()
    }

    pub fn forget_domain(&self, domain: &str) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .forget_domain(&self.global, domain);
    }

    pub fn subscription_intents(&self) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        let mut out = Vec::new();
        for slot in &self.shards {
            out.extend(slot.lock().subscription_intents());
        }
        out
    }

    pub fn subscription_intents_in_shard(&self, shard: usize) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        self.shards[shard].lock().subscription_intents()
    }

    pub fn network_subscription_status(
        &self,
        service: &ServiceKey,
        event_ids: &[u16],
        state: SubscriptionState,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx].lock().network_subscription_status(
            &self.global,
            service,
            event_ids,
            state,
            recipients,
        );
    }

    pub fn deliver_network_notification(
        &self,
        service: ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        recipients: Option<&BTreeSet<u64>>,
    ) {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx].lock().deliver_network_notification(
            &self.global,
            service,
            event,
            wire_prefix,
            payload,
            recipients,
        );
    }

    pub fn network_publication_wakeup(&self, domain: &str) -> Arc<tokio::sync::Notify> {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .network_publication_wakeup(domain)
    }

    pub fn take_network_publications(&self, domain: &str, limit: usize) -> Vec<NetworkPublication> {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx]
            .lock()
            .take_network_publications(&self.global, domain, limit)
    }

    pub fn field_initial_values(
        &self,
        service: &ServiceKey,
        events: &[u16],
    ) -> Vec<NetworkPublication> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .field_initial_values(service, events)
    }
}

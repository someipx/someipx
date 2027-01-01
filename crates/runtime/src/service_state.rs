//! Discovery cache, local offers, domain online/pause state, subscriptions,
//! and domain-isolated event publishing on a single `DomainShard`.
//!
//! Protocol decisions delegate to [`someipx_protocol::service::ServiceRegistry`];
//! this module executes side effects, manages bounded publication queues, and
//! bridges Tokio watch/notify wakeups.

use crate::Runtime;
use crate::direct::DirectAttachment;
use crate::global::GlobalState;
use crate::registry::{
    from_proto_query, from_proto_service, map_service_error, to_proto_service, to_proto_sub_state,
};
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_protocol::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, PublicationOrigin, SubscriptionPeriod,
};
use someipx_protocol::service::{LifetimeKey, MinorResolution};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Weak};

const SHARD_PUBLICATION_ITEMS: usize = 4096;
const SHARD_PUBLICATION_BYTES: usize = 8 * 1024 * 1024;
/// Per-domain backlog cap inside a shard so one flooding domain sharing a shard
/// (for example under `--workers 1` or hash collision) always leaves headroom for
/// sibling domains while still admitting a single full-size TP payload when idle.
const DOMAIN_BACKLOG_ITEMS: usize = 2048;
const DOMAIN_BACKLOG_BYTES: usize = 6 * 1024 * 1024;

pub(crate) fn publication_weight(payload: &Payload) -> usize {
    payload.len().max(64)
}

/// A publication's registration, owner Provide period and complete local Offer period.
#[derive(Clone, Debug)]
pub struct PublicationValidity {
    origin: PublicationOrigin,
    registration: tokio::sync::watch::Receiver<bool>,
    provider: tokio::sync::watch::Receiver<bool>,
    local_offer: tokio::sync::watch::Receiver<bool>,
}

impl PublicationValidity {
    /// (registration, owner Provide period, complete local Offer period).
    pub fn identity(&self) -> (u64, u64, u64) {
        (
            self.origin.registration.raw(),
            self.origin.provide_period.raw(),
            self.origin.local_offer_period.raw(),
        )
    }

    pub fn origin(&self) -> PublicationOrigin {
        self.origin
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
}

impl PublicationQueue {
    #[cfg(test)]
    pub(crate) fn push(&mut self, publication: NetworkPublication) -> bool {
        self.push_isolated(publication, false)
    }

    fn fits(&self, weight: usize) -> bool {
        self.items < SHARD_PUBLICATION_ITEMS
            && self
                .bytes
                .checked_add(weight)
                .is_some_and(|n| n <= SHARD_PUBLICATION_BYTES)
    }

    // A lone publisher may borrow idle capacity for a large TP value.
    // Reclaim the newest borrowed work only if the sibling can fit
    // afterwards. Older work keeps its FIFO position.
    fn borrower(&self, domain: &str, weight: usize) -> Option<String> {
        if self.fits(weight) || weight > SHARD_PUBLICATION_BYTES - DOMAIN_BACKLOG_BYTES {
            return None;
        }
        self.domains.iter().find_map(|(name, q)| {
            let other_items = self.items - q.len();
            let other_bytes = self.bytes - q.bytes;
            (name != domain
                && (q.len() > DOMAIN_BACKLOG_ITEMS || q.bytes > DOMAIN_BACKLOG_BYTES)
                && other_items < SHARD_PUBLICATION_ITEMS - DOMAIN_BACKLOG_ITEMS
                && other_bytes + weight <= SHARD_PUBLICATION_BYTES - DOMAIN_BACKLOG_BYTES)
                .then(|| name.clone())
        })
    }

    fn push_isolated(&mut self, publication: NetworkPublication, has_sibling_domain: bool) -> bool {
        let weight = publication_weight(&publication.payload);
        if !self.fits(weight) {
            return false;
        }
        let name = &publication.service.domain;
        if has_sibling_domain && self.items != 0 {
            let (items, bytes) = self
                .domains
                .get(name)
                .map_or((0, 0), |q| (q.len(), q.bytes));
            if items >= DOMAIN_BACKLOG_ITEMS || weight > DOMAIN_BACKLOG_BYTES.saturating_sub(bytes)
            {
                return false;
            }
        }
        self.items += 1;
        self.bytes += weight;
        let q = self.domains.entry(name.clone()).or_default();
        q.bytes += weight;
        q.entries.push_back(publication);
        true
    }

    fn peek_front_weight(&self, domain: &str) -> Option<usize> {
        self.domains
            .get(domain)?
            .front()
            .map(|p| publication_weight(&p.payload))
    }

    pub(crate) fn pop(&mut self, domain: &str) -> Option<NetworkPublication> {
        self.remove(domain, false)
    }

    fn uncharge(domain_bytes: &mut usize, bytes: &mut usize, items: &mut usize, weight: usize) {
        assert!(
            *domain_bytes >= weight && *bytes >= weight && *items > 0,
            "publication accounting underflow"
        );
        *domain_bytes -= weight;
        *bytes -= weight;
        *items -= 1;
    }

    fn remove(&mut self, domain: &str, newest: bool) -> Option<NetworkPublication> {
        let q = self.domains.get_mut(domain)?;
        let item = if newest {
            q.entries.pop_back()?
        } else {
            q.entries.pop_front()?
        };
        let weight = publication_weight(&item.payload);
        Self::uncharge(&mut q.bytes, &mut self.bytes, &mut self.items, weight);
        if q.entries.is_empty() {
            self.domains.remove(domain);
        }
        Some(item)
    }

    pub(crate) fn retain(&mut self, mut valid: impl FnMut(&NetworkPublication) -> bool) -> usize {
        let before = self.bytes;
        self.domains.retain(|_, q| {
            q.entries.retain(|p| {
                if valid(p) {
                    return true;
                }
                let weight = publication_weight(&p.payload);
                Self::uncharge(&mut q.bytes, &mut self.bytes, &mut self.items, weight);
                false
            });
            !q.entries.is_empty()
        });
        before - self.bytes
    }

    pub(crate) fn clear(&mut self) -> usize {
        self.domains.clear();
        self.items = 0;
        std::mem::take(&mut self.bytes)
    }
}

impl DomainShard {
    pub(crate) fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        self.registry
            .offered_services()
            .into_iter()
            .map(|(k, period)| (from_proto_service(&k), period.raw()))
            .collect()
    }

    pub(crate) fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.registry
            .discovery_queries()
            .iter()
            .map(from_proto_query)
            .collect()
    }

    pub(crate) fn discovered(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let proto_svc = to_proto_service(&service);
        let already_present = self.registry.found().contains_key(&proto_svc);
        let reserved = if available && !already_present {
            global.try_reserve_discovered()
        } else {
            true
        };
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let delta = match self.registry.discovered(
            proto_svc,
            minor,
            available,
            reserved,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        ) {
            Ok(delta) => delta,
            Err(err) => {
                if available && !already_present && reserved {
                    global.release_discovered(1);
                }
                return Err(map_service_error(err));
            }
        };
        if delta < 0 {
            global.release_discovered((-delta) as usize);
        } else if delta == 0 && available && !already_present && reserved {
            global.release_discovered(1);
        }
        if !actions.is_empty() {
            log::info!(
                target: "network.sd",
                "boot={} event=discovery {} minor={minor} available={available}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
        }
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
        Ok(())
    }

    pub(crate) fn refresh_service_interests_if_needed(&mut self, global: &GlobalState) {
        if self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }

    pub(crate) fn refresh_service_interests(&mut self, global: &GlobalState) {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        self.registry
            .refresh_service_interests(&active_remote, &live_contracts, &mut actions);
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn used_service_period(
        &self,
        global: &GlobalState,
        service: &ServiceKey,
    ) -> Option<u64> {
        let proto_svc = to_proto_service(service);
        let has_active_call = if self.registry.local_interest_count(&proto_svc) > 0 {
            false
        } else {
            self.active_remote_call_services(global.mono_now())
                .contains(&proto_svc)
        };
        self.registry
            .used_service_period(&proto_svc, has_active_call)
            .map(|p| p.raw())
    }

    pub(crate) fn used_services(&self, global: &GlobalState) -> Vec<(ServiceKey, u64)> {
        let active_remote = if self.uncovered_remote_interests {
            self.active_remote_call_services(global.mono_now())
        } else {
            BTreeSet::new()
        };
        self.registry
            .used_services(&active_remote)
            .into_iter()
            .map(|(s, p)| (from_proto_service(&s), p.raw()))
            .collect()
    }

    pub(crate) fn discovery_status(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        discovered: bool,
    ) {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let changed = self.registry.discovery_status(
            to_proto_service(&service),
            discovered,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        );
        if changed {
            log::info!(
                target: "network.sd",
                "boot={} event=discovery_changed {} available={discovered}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
        }
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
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
        // Level 1 -> Level 2 short read; sort by session ID for deterministic delivery.
        let sessions = global.sessions.read();
        let mut ordered: Vec<_> = sessions
            .apps
            .values()
            .filter(|app| app.is_alive_relaxed())
            .collect();
        ordered.sort_by_key(|app| app.id());
        for app in ordered {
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
        match self.registry.resolve_minor(&to_proto_service(service)) {
            MinorResolution::Resolved(minor) => Some(minor),
            MinorResolution::CheckStaticContracts => {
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
        }
    }

    pub(crate) fn local_available(&self, s: &ServiceKey) -> bool {
        self.registry.local_available(&to_proto_service(s))
    }

    pub(crate) fn ready(&self, global: &GlobalState, s: &ServiceKey) -> bool {
        self.registry
            .ready(&to_proto_service(s), global.connections.healthy(s))
    }

    pub(crate) fn set_transport_ready(
        &mut self,
        global: &GlobalState,
        service: ServiceKey,
        ready: bool,
    ) {
        let healthy = global.connections.healthy(&service);
        let mut actions = Vec::new();
        self.registry
            .set_transport_ready(to_proto_service(&service), ready, healthy, &mut actions);
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.registry.domain_effectively_offline(domain)
    }

    pub(crate) fn set_domain_online(&mut self, global: &GlobalState, domain: &str, online: bool) {
        let effective_online = online && !self.registry.domain_paused(domain);
        global.connections.domain_state(domain, effective_online);
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let changed = self.registry.set_domain_online(
            domain,
            online,
            &active_remote,
            &live_contracts,
            &mut actions,
        );
        if changed {
            global.flight_recorder.record(
                "domain",
                if online { "online" } else { "offline" },
                Some(domain),
                None,
                None,
                format!("paused={}", self.registry.domain_paused(domain)),
            );
            log::info!(
                target: "runtime.domain",
                "boot={} domain={domain} online={online} paused={}",
                global.boot,
                self.registry.domain_paused(domain)
            );
        }
        self.apply_service_actions(global, actions);
    }

    pub(crate) fn pause_domain(&mut self, global: &GlobalState, domain: &str) -> bool {
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        if !self
            .registry
            .pause_domain(domain, &active_remote, &live_contracts, &mut actions)
        {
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
        self.apply_service_actions(global, actions);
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
        let mut actions = Vec::new();
        let (changed, effective_online) = self.registry.resume_domain(domain, &mut actions);
        if !changed {
            return false;
        }
        global.flight_recorder.record(
            "domain",
            "resumed",
            Some(domain),
            None,
            None,
            format!("offline={}", self.registry.domain_offline(domain)),
        );
        log::info!(
            target: "runtime.domain",
            "boot={} domain={domain} paused=false offline={}",
            global.boot,
            self.registry.domain_offline(domain)
        );
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        if effective_online {
            global.connections.domain_state(domain, true);
        }
        self.apply_service_actions(global, actions);
        if effective_online {
            let local_services: Vec<ServiceKey> = self
                .registry
                .domain_services(domain)
                .into_iter()
                .filter(|s| self.registry.local_available(s))
                .map(|s| from_proto_service(&s))
                .collect();
            for service in local_services {
                self.maybe_propose_direct_for_service(global, &service, attachments);
            }
        }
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
        global.connections.domain_state(domain, false);
        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let (removed_found, was_paused) = self.registry.forget_domain(
            domain,
            &active_remote,
            &live_contracts,
            &mut removed,
            &mut actions,
        );
        self.apply_service_actions(global, actions);
        self.finalize_removed_handles(global, removed);
        if was_paused {
            self.domain_pause_tx
                .send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        self.set_sd_domain_active(domain, false);
        global.connections.forget_domain(domain);
        if removed_found > 0 {
            global.release_discovered(removed_found);
        }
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
        self.registry
            .subscription_intents()
            .into_iter()
            .map(|intent| {
                (
                    intent.handle.raw(),
                    from_proto_service(&intent.service),
                    intent.events,
                )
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
        let proto_recipients =
            recipients.map(|set| set.iter().copied().map(HandleId).collect::<BTreeSet<_>>());
        let mut actions = Vec::new();
        self.registry.network_subscription_status(
            &to_proto_service(service),
            event_ids,
            to_proto_sub_state(state),
            proto_recipients.as_ref(),
            &mut actions,
        );
        self.apply_service_actions(global, actions);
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
        let proto_recipients =
            recipients.map(|set| set.iter().copied().map(HandleId).collect::<BTreeSet<_>>());
        let targets = self.registry.network_notification_recipients(
            &to_proto_service(&service),
            event,
            proto_recipients.as_ref(),
        );
        if targets.is_empty() {
            log::debug!(
                target: "runtime.delivery",
                "boot={} event=network_notification_dropped reason=no_subscribers {} event=0x{event:04x}",
                global.boot,
                crate::file_diagnostics::FmtService(&service)
            );
            return;
        }
        let shard_idx = self.shard_index();
        if targets.len() == 1 {
            let target = targets[0];
            if let Some(meta) = self.handle_meta.get(&target.handle.raw()) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
                        service,
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        for target in targets {
            if let Some(meta) = self.handle_meta.get(&target.handle.raw()) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
                        service: service.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }

    pub(crate) fn publication_validity_from_origin(
        &self,
        origin: PublicationOrigin,
    ) -> PublicationValidity {
        PublicationValidity {
            origin,
            registration: self.publication_lifetimes
                [&LifetimeKey::Registration(origin.registration)]
                .subscribe(),
            provider: self.publication_lifetimes[&LifetimeKey::Provide(origin.provide_period)]
                .subscribe(),
            local_offer: self.publication_lifetimes
                [&LifetimeKey::LocalOffer(origin.local_offer_period)]
                .subscribe(),
        }
    }

    #[cfg(test)]
    pub(crate) fn publication_validity(
        &self,
        publisher: u64,
        service: &ServiceKey,
    ) -> PublicationValidity {
        let origin = self
            .registry
            .publication_origin(HandleId(publisher), &to_proto_service(service))
            .expect("publisher must belong to an active local offer");
        self.publication_validity_from_origin(origin)
    }

    pub(crate) fn publication_current(&self, publication: &NetworkPublication) -> bool {
        publication.validity.is_valid()
            && self
                .registry
                .publication_origin_valid(publication.validity.origin())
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
        max_items: usize,
        max_bytes: usize,
    ) -> (Vec<NetworkPublication>, bool) {
        let mut taken = Vec::new();
        let mut taken_bytes = 0usize;
        while taken.len() < max_items {
            if !taken.is_empty()
                && let Some(next_weight) = self.network_publications.peek_front_weight(domain)
                && next_weight > max_bytes.saturating_sub(taken_bytes)
            {
                break;
            }
            let Some(publication) = self.network_publications.pop(domain) else {
                break;
            };
            self.calls_lease.release(
                &global.calls_quota,
                publication_weight(&publication.payload),
            );
            if self.publication_current(&publication) && self.local_available(&publication.service)
            {
                taken_bytes = taken_bytes.saturating_add(publication_weight(&publication.payload));
                taken.push(publication);
            }
        }
        let has_more = self.network_publications.domains.contains_key(domain);
        if has_more && let Some(wake) = self.publication_wakeups.get(domain).and_then(Weak::upgrade)
        {
            wake.notify_one();
        }
        (taken, has_more)
    }

    pub(crate) fn field_initial_values(
        &self,
        service: &ServiceKey,
        events: &[u16],
    ) -> Vec<NetworkPublication> {
        self.registry
            .field_initial_targets(&to_proto_service(service), events)
            .into_iter()
            .filter_map(|target| {
                let retained = self.field_payloads.get(&target.field_handle.raw())?;
                let payload = retained.value.clone()?;
                Some(NetworkPublication {
                    service: from_proto_service(&target.service),
                    event: target.event_id,
                    wire_prefix: retained.wire_prefix,
                    payload,
                    validity: self.publication_validity_from_origin(target.origin),
                    _session_memory: None,
                })
            })
            .collect()
    }

    pub(crate) fn available(&self, s: &ServiceKey) -> bool {
        self.registry.available(&to_proto_service(s))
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
        let mut actions = Vec::new();
        self.registry
            .notify_service(&to_proto_service(s), &mut actions);
        self.apply_service_actions(global, actions);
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
        let proto_svc = to_proto_service(s);
        let Some(origin) = self
            .registry
            .publication_origin(HandleId(publisher), &proto_svc)
        else {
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
        };
        let shard_idx = self.shard_index();
        let has_sibling_domain = self.network_publications.domains.len()
            > usize::from(self.network_publications.domains.contains_key(&s.domain))
            || self
                .registry
                .local_offers()
                .keys()
                .any(|k| k.domain != s.domain)
            || self
                .publication_wakeups
                .iter()
                .any(|(d, w)| d != &s.domain && w.strong_count() != 0);
        let validity = self.publication_validity_from_origin(origin);
        let need_bytes = publication_weight(&payload);
        debug_assert!(global_charged_bytes == 0 || global_charged_bytes == need_bytes);
        let quota_ok = global_charged_bytes > 0
            || self
                .calls_lease
                .try_acquire(
                    &global.calls_quota,
                    need_bytes,
                    format_args!(
                        "boot={} stage=publication_queue {} event=0x{event:04x} handle={publisher}",
                        global.boot,
                        crate::file_diagnostics::FmtService(s)
                    ),
                )
                .is_ok();
        if quota_ok
            && let Some(borrower) = self.network_publications.borrower(&s.domain, need_bytes)
        {
            // One admission can displace more entries than a session's event lane
            // can hold. Report the exact loss once per affected publisher.
            let mut gaps = BTreeMap::new();
            while !self.network_publications.fits(need_bytes) {
                let displaced = self
                    .network_publications
                    .remove(&borrower, true)
                    .expect("borrowed backlog covers the protected share");
                self.calls_lease
                    .release(&global.calls_quota, publication_weight(&displaced.payload));
                let handle = displaced.validity.origin().registration.raw();
                if displaced.validity.is_valid()
                    && let Some(meta) = self.handle_meta.get(&handle)
                {
                    let (_, count) = gaps.entry(meta.owner.id()).or_insert((&meta.owner, 0u64));
                    *count += 1;
                }
            }
            for (owner, dropped) in gaps.into_values() {
                global.event_to(shard_idx, owner, Event::Gap { dropped });
            }
        }
        let pushed = quota_ok
            && self.network_publications.push_isolated(
                NetworkPublication {
                    service: s.clone(),
                    event,
                    wire_prefix,
                    payload: payload.clone(),
                    validity,
                    _session_memory: session_memory,
                },
                has_sibling_domain,
            );
        if !pushed {
            if quota_ok {
                self.calls_lease.release(&global.calls_quota, need_bytes);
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
            if let Some(meta) = self.handle_meta.get(&publisher) {
                global.event_to(shard_idx, &meta.owner, Event::Gap { dropped: 1 });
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
        let delivered_handles: Vec<HandleId> = delivered.iter().copied().map(HandleId).collect();
        let targets =
            self.registry
                .local_publication_recipients(&proto_svc, event, &delivered_handles);
        if targets.is_empty() {
            return;
        }
        if targets.len() == 1 {
            let target = targets[0];
            if let Some(meta) = self.handle_meta.get(&target.handle.raw()) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
                        service: s.clone(),
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        for target in targets {
            if let Some(meta) = self.handle_meta.get(&target.handle.raw()) {
                global.event_to(
                    shard_idx,
                    &meta.owner,
                    Event::Notification {
                        subscription: target.scoped_subscription.map(HandleId::raw),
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

    /// Continuous local subscription lifecycle for a remote service, strictly
    /// distinct from `used_service_period` so last-unsubscribe + immediate
    /// resubscribe while `Use` remains never inherits prior network state.
    pub fn service_subscription_period(&self, service: &ServiceKey) -> Option<SubscriptionPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .service_subscription_period(&to_proto_service(service))
    }

    /// Authoritative continuous Eventgroup demand periods for a remote service,
    /// owned by `ServiceRegistry`. Demand `0 -> >0` creates a new period; demand
    /// `>0 -> 0` ends it; overlapping changes while demand stays `>0` keep the
    /// exact same period.
    pub fn service_group_demand_periods(
        &self,
        service: &ServiceKey,
    ) -> BTreeMap<u16, EventgroupDemandPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .service_group_demand_periods(&to_proto_service(service))
    }

    /// Authoritative continuous demand period for one `(service, group)`.
    pub fn eventgroup_demand_period(
        &self,
        service: &ServiceKey,
        group: u16,
    ) -> Option<EventgroupDemandPeriod> {
        let shard_idx = self.shard_for_domain(&service.domain);
        self.shards[shard_idx]
            .lock()
            .registry
            .eventgroup_demand_period(&to_proto_service(service), group)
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
    pub async fn pause_domain_and_watch_sd(
        &self,
        domain: String,
    ) -> Result<(bool, tokio::sync::watch::Receiver<BTreeSet<String>>), Error> {
        let index = self.shard_for_domain(&domain);
        self.on_owner(index, 0, move |rt| {
            let mut shard = rt.shards[index].lock();
            let changed = shard.pause_domain(&rt.global, &domain);
            (changed, shard.active_sd_domains_tx.subscribe())
        })
        .await
    }

    pub async fn resume_domain_on_owner(&self, domain: String) -> Result<(), Error> {
        self.on_owner(self.shard_for_domain(&domain), 0, move |rt| {
            let (_, plans) = rt.resume_domain(&domain);
            for plan in plans {
                let pair = plan.socket_pair();
                rt.finish_direct_attachment(plan, pair);
            }
        })
        .await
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
        self.shards[shard_idx].lock().registry.domain_paused(domain)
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

    pub fn take_network_publications(
        &self,
        domain: &str,
        max_items: usize,
        max_bytes: usize,
    ) -> (Vec<NetworkPublication>, bool) {
        let shard_idx = self.shard_for_domain(domain);
        self.shards[shard_idx].lock().take_network_publications(
            &self.global,
            domain,
            max_items,
            max_bytes,
        )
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

    /// Synchronize authoritative normalized Event-to-Eventgroup mappings from
    /// the daemon's effective configuration into every domain shard's
    /// `ServiceRegistry`, reconciling live subscriptions' group sets and
    /// continuous demand periods under the shard registry budget.
    pub fn sync_effective_event_groups(
        &self,
        effective: &someipx_config::EffectiveConfig,
    ) -> Result<(), Error> {
        let mut by_shard: Vec<BTreeMap<DomainServiceKey, BTreeMap<u16, BTreeSet<u16>>>> =
            vec![BTreeMap::new(); self.shards.len()];
        for contract in effective
            .remote_services
            .values()
            .map(|r| &r.contract)
            .chain(effective.services.values().map(|s| &s.contract))
        {
            let shard_idx = self.shard_for_domain(&contract.domain);
            let key = DomainServiceKey::new(
                &contract.domain,
                contract.service_id,
                contract.instance_id,
                contract.major,
            );
            let entry = by_shard[shard_idx].entry(key).or_default();
            for ev in &contract.events {
                entry
                    .entry(ev.id)
                    .or_default()
                    .extend(ev.groups.iter().copied());
            }
        }
        let mut first_error = None;
        for (shard_idx, mapping) in by_shard.into_iter().enumerate() {
            if let Err(err) = self.control(shard_idx, move |rt| {
                rt.shards[shard_idx]
                    .lock()
                    .sync_effective_event_groups(&rt.global, mapping)
            })? && first_error.is_none()
            {
                first_error = Some(err);
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Check whether a service's local offer is currently available (for diagnostics/tests).
    #[cfg(test)]
    pub(crate) fn field_payload_value(&self, handle: u64) -> Option<Payload> {
        let shard_idx = crate::shard::decode_shard_id(handle, self.shards.len())?;
        self.shards[shard_idx]
            .lock()
            .field_payloads
            .get(&handle)
            .and_then(|p| p.value.clone())
    }
}

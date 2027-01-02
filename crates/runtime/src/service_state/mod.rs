//! Discovery cache, local offers, domain online/pause state, subscriptions,
//! and domain-isolated event publishing on a single `DomainShard`.
//!
//! Protocol decisions delegate to [`someipx_protocol::service::ServiceRegistry`];
//! this module executes side effects, manages bounded publication queues, and
//! bridges Tokio watch/notify wakeups.

mod runtime_api;
mod shard_state;

use crate::global::GlobalState;
use crate::registry::{from_proto_service, to_proto_service};
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_protocol::id::{DomainServiceKey, HandleId, PublicationOrigin};
use someipx_protocol::service::LifetimeKey;
use std::collections::{BTreeMap, HashMap, VecDeque};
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

    fn reclaim_borrowed_publications(
        &mut self,
        global: &GlobalState,
        shard_idx: usize,
        borrower: &str,
        need_bytes: usize,
    ) {
        // One admission can displace more entries than a session's event lane
        // can hold. Report the exact loss once per affected publisher.
        let mut gaps = BTreeMap::new();
        while !self.network_publications.fits(need_bytes) {
            let displaced = self
                .network_publications
                .remove(borrower, true)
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

    #[allow(clippy::too_many_arguments)]
    fn enqueue_network_publication(
        &mut self,
        global: &GlobalState,
        shard_idx: usize,
        publisher: u64,
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        validity: PublicationValidity,
        global_charged_bytes: usize,
        session_memory: Option<someipx_wire::Reservation>,
    ) {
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
            self.reclaim_borrowed_publications(global, shard_idx, &borrower, need_bytes);
        }
        let pushed = quota_ok
            && self.network_publications.push_isolated(
                NetworkPublication {
                    service: s.clone(),
                    event,
                    wire_prefix,
                    payload,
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
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_local_publication_recipients(
        &self,
        global: &GlobalState,
        shard_idx: usize,
        proto_svc: &DomainServiceKey,
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        delivered: &[u64],
    ) {
        let delivered_handles: Vec<HandleId> = delivered.iter().copied().map(HandleId).collect();
        let targets =
            self.registry
                .local_publication_recipients(proto_svc, event, &delivered_handles);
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
        let validity = self.publication_validity_from_origin(origin);
        self.enqueue_network_publication(
            global,
            shard_idx,
            publisher,
            s,
            event,
            wire_prefix,
            payload.clone(),
            validity,
            global_charged_bytes,
            session_memory,
        );
        if deliver_local {
            self.deliver_local_publication_recipients(
                global,
                shard_idx,
                &proto_svc,
                s,
                event,
                wire_prefix,
                payload,
                delivered,
            );
        }
    }
}

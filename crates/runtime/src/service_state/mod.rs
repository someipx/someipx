//! Discovery cache, local offers, domain online/pause state, subscriptions,
//! and domain-isolated event publishing on a single `DomainShard`.
//!
//! Protocol decisions delegate to [`someipx_protocol::service::ServiceRegistry`];
//! this module executes side effects, manages bounded per-domain publication
//! queues, and bridges lightweight atomic lifetime signals.

mod runtime_api;
mod shard_state;

use crate::global::GlobalState;
use crate::registry::{as_service_ref, from_proto_service};
use crate::shard::DomainShard;
use someipx_ipc::*;
use someipx_protocol::id::{HandleId, PublicationOrigin};
use someipx_protocol::service::LifetimeKey;
use std::collections::{HashMap, VecDeque};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};

const SHARD_PUBLICATION_ITEMS: usize = 4096;
const SHARD_PUBLICATION_BYTES: usize = 8 * 1024 * 1024;
/// Deterministic per-domain backlog cap inside a shard so one flooding domain
/// sharing a shard (for example under `--workers 1` or hash collision) always
/// leaves headroom for sibling domains while admitting a single oversized TP
/// item when the domain's queue is empty.
const DOMAIN_BACKLOG_ITEMS: usize = 2048;
const DOMAIN_BACKLOG_BYTES: usize = 6 * 1024 * 1024;

pub(crate) fn publication_weight(payload: &Payload) -> usize {
    payload.len().max(64)
}

/// Lightweight lock-free lifetime flag for registration, Provide period, and
/// complete local Offer period. Cloning is one `Arc::clone`; checking validity
/// is one `Acquire` load with zero `RwLock` contention.
#[derive(Debug)]
pub(crate) struct LifetimeFlag {
    alive: AtomicBool,
    notify: tokio::sync::Notify,
}

impl LifetimeFlag {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            alive: AtomicBool::new(true),
            notify: tokio::sync::Notify::new(),
        })
    }

    #[inline]
    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub(crate) fn end(&self) {
        self.alive.store(false, Ordering::Release);
        self.notify.notify_waiters();
    }

    async fn wait_invalidated(&self) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if !self.is_alive() {
            return;
        }
        notified.await;
    }
}

/// A publication's registration, owner Provide period and complete local Offer period.
#[derive(Clone, Debug)]
pub struct PublicationValidity {
    origin: PublicationOrigin,
    registration: Arc<LifetimeFlag>,
    provider: Arc<LifetimeFlag>,
    local_offer: Arc<LifetimeFlag>,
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

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.registration.is_alive() && self.provider.is_alive() && self.local_offer.is_alive()
    }

    pub async fn invalidated(&self) {
        if !self.is_valid() {
            return;
        }
        tokio::select! {
            () = self.registration.wait_invalidated() => {}
            () = self.provider.wait_invalidated() => {}
            () = self.local_offer.wait_invalidated() => {}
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
    #[inline]
    fn fits_shard(&self, weight: usize) -> bool {
        self.items < SHARD_PUBLICATION_ITEMS
            && self
                .bytes
                .checked_add(weight)
                .is_some_and(|n| n <= SHARD_PUBLICATION_BYTES)
    }

    /// Push `publication` under deterministic per-domain and per-shard ceilings.
    /// When a domain's queue is empty, a single oversized TP item (up to
    /// `SHARD_PUBLICATION_BYTES`) is admitted so large payloads still make
    /// progress while steady-state backlog is strictly capped per domain.
    pub(crate) fn push(&mut self, publication: NetworkPublication) -> bool {
        let weight = publication_weight(&publication.payload);
        if !self.fits_shard(weight) {
            return false;
        }
        let name = publication.service.domain.as_str();
        if let Some(q) = self.domains.get_mut(name) {
            if !q.entries.is_empty()
                && (q.entries.len() >= DOMAIN_BACKLOG_ITEMS
                    || weight > DOMAIN_BACKLOG_BYTES.saturating_sub(q.bytes))
            {
                return false;
            }
            self.items += 1;
            self.bytes += weight;
            q.bytes += weight;
            q.entries.push_back(publication);
            return true;
        }
        // First publication for this domain: allocate its warm VecDeque once.
        let mut q = DomainPublicationQueue::default();
        self.items += 1;
        self.bytes += weight;
        q.bytes = weight;
        let domain_key = publication.service.domain.clone();
        q.entries.push_back(publication);
        self.domains.insert(domain_key, q);
        true
    }

    #[inline]
    pub(crate) fn has_entries(&self, domain: &str) -> bool {
        self.domains
            .get(domain)
            .is_some_and(|q| !q.entries.is_empty())
    }

    fn peek_front_weight(&self, domain: &str) -> Option<usize> {
        self.domains
            .get(domain)?
            .front()
            .map(|p| publication_weight(&p.payload))
    }

    pub(crate) fn pop(&mut self, domain: &str) -> Option<NetworkPublication> {
        let q = self.domains.get_mut(domain)?;
        let item = q.entries.pop_front()?;
        let weight = publication_weight(&item.payload);
        Self::uncharge(&mut q.bytes, &mut self.bytes, &mut self.items, weight);
        Some(item)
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

    pub(crate) fn retain(&mut self, mut valid: impl FnMut(&NetworkPublication) -> bool) -> usize {
        let before = self.bytes;
        for q in self.domains.values_mut() {
            q.entries.retain(|p| {
                if valid(p) {
                    return true;
                }
                let weight = publication_weight(&p.payload);
                Self::uncharge(&mut q.bytes, &mut self.bytes, &mut self.items, weight);
                false
            });
        }
        before - self.bytes
    }

    pub(crate) fn forget_domain(&mut self, domain: &str) -> usize {
        let Some(q) = self.domains.remove(domain) else {
            return 0;
        };
        self.items = self.items.saturating_sub(q.entries.len());
        self.bytes = self.bytes.saturating_sub(q.bytes);
        q.bytes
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
            registration: Arc::clone(
                &self.publication_lifetimes[&LifetimeKey::Registration(origin.registration)],
            ),
            provider: Arc::clone(
                &self.publication_lifetimes[&LifetimeKey::Provide(origin.provide_period)],
            ),
            local_offer: Arc::clone(
                &self.publication_lifetimes[&LifetimeKey::LocalOffer(origin.local_offer_period)],
            ),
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
            .publication_origin(HandleId(publisher), as_service_ref(service))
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
        let has_more = self.network_publications.has_entries(domain);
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
            .field_initial_targets(as_service_ref(service), events)
            .into_iter()
            .filter_map(|target| {
                let retained = self
                    .registry
                    .meta(target.field_handle)
                    .and_then(|m| m.field_payload.as_deref())?;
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
        let pushed = quota_ok
            && self.network_publications.push(NetworkPublication {
                service: s.clone(),
                event,
                wire_prefix,
                payload,
                validity,
                _session_memory: session_memory,
            });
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
            if let Some(meta) = self.registry.meta(HandleId(publisher)) {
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
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        delivered: &[u64],
    ) {
        let delivered_handles: Vec<HandleId> = delivered.iter().copied().map(HandleId).collect();
        let targets = self.registry.local_publication_recipients(
            as_service_ref(s),
            event,
            &delivered_handles,
        );
        if targets.is_empty() {
            return;
        }
        if targets.len() == 1 {
            let target = targets[0];
            if let Some(meta) = self.registry.meta(target.handle) {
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
            if let Some(meta) = self.registry.meta(target.handle) {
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
        let Some(origin) = self
            .registry
            .publication_origin(HandleId(publisher), as_service_ref(s))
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
                s,
                event,
                wire_prefix,
                payload,
                delivered,
            );
        }
    }
}

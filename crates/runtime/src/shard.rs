//! Cache-line isolated domain shards (`ShardSlot` / `DomainShard`) and
//! bit-packed shard-affinity identifier encoding.

use crate::Authorizer;
use crate::direct::DirectCoordinator;
use crate::global::{GlobalState, QuotaLease};
use crate::limits::MAX_REACTORS;
use crate::metrics::{FastMap, MemberIndexKey, ProvideIndexKey};
use crate::registry::{AccessToken, Owned};
use crate::routing::Pending;
use crate::service_state::PublicationQueue;
use parking_lot::{Mutex, MutexGuard};
use someipx_ipc::{ServiceKey, SubscriptionState};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
};
use std::time::Instant;
use tokio::sync::{Notify, watch};

pub(crate) const SHARD_BITS: u32 = 4;
pub(crate) const SHARD_MASK: u64 = (1 << SHARD_BITS) - 1;
const _: () = assert!(MAX_REACTORS <= (1 << SHARD_BITS));

#[inline]
pub(crate) const fn encode_shard_id(seq: u64, shard_id: u8) -> u64 {
    assert!(seq > 0 && seq <= (u64::MAX >> SHARD_BITS));
    (seq << SHARD_BITS) | (shard_id as u64)
}

#[inline]
pub(crate) const fn decode_shard_id(id: u64, shard_count: usize) -> Option<usize> {
    let seq = id >> SHARD_BITS;
    let shard = (id & SHARD_MASK) as usize;
    if seq != 0 && shard < shard_count {
        Some(shard)
    } else {
        None
    }
}

#[derive(Default)]
#[repr(align(128))]
pub(crate) struct LockCounters {
    pub(crate) calls: AtomicU64,
    pub(crate) contended: AtomicU64,
    pub(crate) wait_ns: AtomicU64,
    pub(crate) hold_ns: AtomicU64,
}

#[repr(align(128))]
pub(crate) struct ShardSlot {
    mutex: Mutex<DomainShard>,
    pub(crate) control_revision: watch::Sender<u64>,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) active_sd_domains_tx: watch::Sender<BTreeSet<String>>,
    pub(crate) counters: LockCounters,
}

pub(crate) struct ShardGuard<'a> {
    guard: MutexGuard<'a, DomainShard>,
    counters: &'a LockCounters,
    acquired: Option<Instant>,
}

impl Deref for ShardGuard<'_> {
    type Target = DomainShard;
    #[inline]
    fn deref(&self) -> &DomainShard {
        &self.guard
    }
}

impl DerefMut for ShardGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut DomainShard {
        &mut self.guard
    }
}

impl Drop for ShardGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if let Some(acquired) = self.acquired {
            self.counters.hold_ns.fetch_add(
                (acquired.elapsed().as_nanos().min(u64::MAX as u128) as u64).saturating_mul(64),
                Ordering::Relaxed,
            );
        }
    }
}

impl ShardSlot {
    pub(crate) fn new(shard_id: u8) -> Self {
        let control_revision = watch::channel(0u64).0;
        let domain_pause_tx = watch::channel(0u64).0;
        let active_sd_domains_tx = watch::channel(BTreeSet::new()).0;
        let shard = DomainShard::new(
            shard_id,
            control_revision.clone(),
            domain_pause_tx.clone(),
            active_sd_domains_tx.clone(),
        );
        Self {
            mutex: Mutex::new(shard),
            control_revision,
            domain_pause_tx,
            active_sd_domains_tx,
            counters: LockCounters::default(),
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> ShardGuard<'_> {
        let calls = self.counters.calls.fetch_add(1, Ordering::Relaxed);
        let guard = match self.mutex.try_lock() {
            Some(guard) => guard,
            None => {
                let started = Instant::now();
                self.counters.contended.fetch_add(1, Ordering::Relaxed);
                let guard = self.mutex.lock();
                self.counters.wait_ns.fetch_add(
                    started.elapsed().as_nanos().min(u64::MAX as u128) as u64,
                    Ordering::Relaxed,
                );
                guard
            }
        };
        ShardGuard {
            guard,
            counters: &self.counters,
            acquired: (calls & 63 == 0).then(Instant::now),
        }
    }
}

pub(crate) struct DomainShard {
    pub(crate) shard_id: u8,
    next_seq: u64,
    cached_auth_gen: u64,
    cached_authorizer: Option<Arc<dyn Authorizer>>,
    pub(crate) registry_lease: QuotaLease,
    pub(crate) calls_lease: QuotaLease,
    pub(crate) resources: FastMap<u64, Owned>,
    pub(crate) method_index: FastMap<MemberIndexKey, Vec<u64>>,
    pub(crate) subscribers_index: FastMap<MemberIndexKey, Vec<u64>>,
    pub(crate) provide_index: FastMap<ProvideIndexKey, Vec<u64>>,
    pub(crate) provider_counts: FastMap<ServiceKey, usize>,
    pub(crate) use_counts: FastMap<ServiceKey, usize>,
    pub(crate) access_tokens: HashMap<u64, AccessToken>,
    pub(crate) access_children: HashMap<u64, u64>,
    pub(crate) calls: FastMap<u64, Pending>,
    pub(crate) call_deadlines: BinaryHeap<std::cmp::Reverse<(Instant, u64)>>,
    pub(crate) centralized_calls_forwarded: u64,
    pub(crate) subscription_states: HashMap<u64, SubscriptionState>,
    pub(crate) local_subscription_periods: HashMap<u64, u64>,
    pub(crate) found: BTreeMap<ServiceKey, u32>,
    pub(crate) discovery: HashMap<ServiceKey, bool>,
    pub(crate) offline_domains: HashSet<String>,
    pub(crate) paused_domains: HashSet<String>,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) active_sd_domains_tx: watch::Sender<BTreeSet<String>>,
    pub(crate) control_revision: watch::Sender<u64>,
    pub(crate) direct: DirectCoordinator,
    pub(crate) network_publications: PublicationQueue,
    pub(crate) publication_wakeups: HashMap<String, Weak<Notify>>,
    pub(crate) provider_epochs: HashMap<(u64, ServiceKey), u64>,
    pub(crate) local_offers: BTreeMap<ServiceKey, u64>,
    pub(crate) service_interests: BTreeMap<ServiceKey, u64>,
    pub(crate) local_interest_counts: HashMap<ServiceKey, usize>,
    pub(crate) uncovered_remote_interests: bool,
    pub(crate) publication_lifetimes: HashMap<u64, watch::Sender<bool>>,
    pub(crate) network_active: HashMap<u64, HashSet<u16>>,
    pub(crate) transport_ready: HashMap<ServiceKey, bool>,
    pub(crate) service_epochs: HashMap<ServiceKey, u64>,
    pub(crate) live_services: HashSet<ServiceKey>,
    pub(crate) suspended_services: HashSet<ServiceKey>,
}

impl DomainShard {
    pub(crate) fn new(
        shard_id: u8,
        control_revision: watch::Sender<u64>,
        domain_pause_tx: watch::Sender<u64>,
        active_sd_domains_tx: watch::Sender<BTreeSet<String>>,
    ) -> Self {
        Self {
            shard_id,
            next_seq: 1,
            cached_auth_gen: 0,
            cached_authorizer: None,
            registry_lease: QuotaLease::default(),
            calls_lease: QuotaLease::default(),
            resources: FastMap::default(),
            method_index: FastMap::default(),
            subscribers_index: FastMap::default(),
            provide_index: FastMap::default(),
            provider_counts: FastMap::default(),
            use_counts: FastMap::default(),
            access_tokens: HashMap::new(),
            access_children: HashMap::new(),
            calls: FastMap::default(),
            call_deadlines: BinaryHeap::new(),
            centralized_calls_forwarded: 0,
            subscription_states: HashMap::new(),
            local_subscription_periods: HashMap::new(),
            found: BTreeMap::new(),
            discovery: HashMap::new(),
            offline_domains: HashSet::new(),
            paused_domains: HashSet::new(),
            domain_pause_tx,
            active_sd_domains_tx,
            control_revision,
            direct: DirectCoordinator::new(shard_id),
            network_publications: PublicationQueue::default(),
            publication_wakeups: HashMap::new(),
            provider_epochs: HashMap::new(),
            local_offers: BTreeMap::new(),
            service_interests: BTreeMap::new(),
            local_interest_counts: HashMap::new(),
            uncovered_remote_interests: false,
            publication_lifetimes: HashMap::new(),
            network_active: HashMap::new(),
            transport_ready: HashMap::new(),
            service_epochs: HashMap::new(),
            live_services: HashSet::new(),
            suspended_services: HashSet::new(),
        }
    }

    #[inline]
    pub(crate) fn shard_index(&self) -> usize {
        self.shard_id as usize
    }

    #[inline]
    pub(crate) fn next_id(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = seq
            .checked_add(1)
            .filter(|&next| next <= (u64::MAX >> SHARD_BITS))
            .expect("shard identity exhausted");
        encode_shard_id(seq, self.shard_id)
    }

    #[inline]
    pub(crate) fn notify_control(&self) {
        self.control_revision
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }

    #[inline]
    pub(crate) fn cached_auth_gen(&self) -> u64 {
        self.cached_auth_gen
    }

    /// Refresh the shard-cached `Arc<dyn Authorizer>` only when `authorizer_gen`
    /// changed (Level 1 -> Level 2 short read). Steady-state cost is one `Acquire` load.
    #[inline]
    pub(crate) fn current_authorizer(
        &mut self,
        global: &GlobalState,
    ) -> Option<Arc<dyn Authorizer>> {
        let generation = global.authorizer_gen.load(Ordering::Acquire);
        if self.cached_auth_gen != generation {
            self.cached_authorizer = global.authorizer.read().clone();
            self.cached_auth_gen = generation;
        }
        self.cached_authorizer.clone()
    }
}

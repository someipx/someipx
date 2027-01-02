//! Cache-line isolated domain shards (`ShardSlot` / `DomainShard`) and
//! bit-packed shard-affinity identifier encoding.
//!
//! Protocol state (registrations, cooperative offering, lifecycles, service
//! tokens, subscriptions, discovery, centralized calls, Field commit eligibility,
//! and direct-grant coordination) is owned exclusively by `someipx_protocol`
//! state machines (`ServiceRegistry`, `CentralizedCallTable`, `DirectGrantCoordinator`).
//! `DomainShard` retains only execution-layer resources: session references,
//! retained Field payloads, call quota leases/sites, Unix endpoint FDs, and
//! Tokio watch/notify channels.

use crate::Authorizer;
use crate::direct::DirectGrantEndpoints;
use crate::global::{GlobalState, QuotaLease, SessionRecord};
use crate::limits::MAX_REACTORS;
use crate::metrics::FastMap;
use crate::routing::PendingCallResources;
use crate::service_state::PublicationQueue;
use parking_lot::{Mutex, MutexGuard};
use someipx_ipc::Payload;
use someipx_protocol::call::CentralizedCallTable;
use someipx_protocol::direct::{DEFAULT_MAX_DIRECT_GRANTS, DirectGrantCoordinator, DirectGrantKey};
use someipx_protocol::service::{LifetimeKey, ServiceRegistry};
use std::collections::{BTreeSet, HashMap};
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

/// Execution-layer ownership and metadata byte charge for one registered handle.
pub(crate) struct HandleMeta {
    pub(crate) owner: Arc<SessionRecord>,
    pub(crate) charged_bytes: usize,
}

/// Execution-layer retained Field value payload and optional E2E wire prefix.
pub(crate) struct RetainedFieldPayload {
    pub(crate) value: Option<Payload>,
    pub(crate) wire_prefix: Option<[u8; 8]>,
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
    pub(crate) owner: std::sync::OnceLock<crate::owner::Mailbox>,
    pub(crate) control_revision: watch::Sender<u64>,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) counters: LockCounters,
}

pub(crate) struct ShardGuard<'a> {
    guard: MutexGuard<'a, DomainShard>,
    counters: &'a LockCounters,
    acquired: Option<Instant>,
    owner: Option<&'a crate::owner::Mailbox>,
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
        assert!(
            self.owner.is_none_or(|m| m.local() || m.stopped()),
            "write outside domain owner"
        );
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
            owner: std::sync::OnceLock::new(),
            control_revision,
            domain_pause_tx,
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
            owner: self.owner.get(),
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
    /// Bytes currently charged to `registry_lease` for `registry`'s shared
    /// per-service Eventgroup demand index (`group_demand_index_bytes`).
    /// Owned by the group demand lifecycle rather than any single subscriber handle.
    pub(crate) group_demand_charged_bytes: usize,
    /// Single authoritative protocol state machine for services, registrations,
    /// lifecycles, tokens, subscriptions, discovery, and Field commit eligibility.
    pub(crate) registry: ServiceRegistry,
    /// Execution-layer owner session references and byte charges per handle.
    pub(crate) handle_meta: FastMap<u64, HandleMeta>,
    /// Execution-layer retained Field payload values keyed by Field handle.
    pub(crate) field_payloads: FastMap<u64, RetainedFieldPayload>,
    /// Single authoritative protocol state machine for centralized calls & deadlines.
    pub(crate) calls: CentralizedCallTable,
    /// Execution-layer session refs, sites, and byte quota reservations keyed by call token.
    pub(crate) call_resources: FastMap<u64, PendingCallResources>,
    pub(crate) centralized_calls_forwarded: u64,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) active_sd_domains_tx: watch::Sender<BTreeSet<String>>,
    pub(crate) control_revision: watch::Sender<u64>,
    /// Single authoritative protocol state machine for direct-grant coordination.
    pub(crate) direct: DirectGrantCoordinator,
    /// Execution-layer session refs and unacked Unix FDs keyed by direct grant key.
    pub(crate) direct_endpoints: HashMap<DirectGrantKey, DirectGrantEndpoints>,
    pub(crate) network_publications: PublicationQueue,
    pub(crate) publication_wakeups: HashMap<String, Weak<Notify>>,
    pub(crate) publication_lifetimes: HashMap<LifetimeKey, watch::Sender<bool>>,
    pub(crate) uncovered_remote_interests: bool,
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
            group_demand_charged_bytes: 0,
            registry: ServiceRegistry::default(),
            handle_meta: FastMap::default(),
            field_payloads: FastMap::default(),
            calls: CentralizedCallTable::new(),
            call_resources: FastMap::default(),
            centralized_calls_forwarded: 0,
            domain_pause_tx,
            active_sd_domains_tx,
            control_revision,
            direct: DirectGrantCoordinator::new(shard_id, SHARD_BITS, DEFAULT_MAX_DIRECT_GRANTS),
            direct_endpoints: HashMap::new(),
            network_publications: PublicationQueue::default(),
            publication_wakeups: HashMap::new(),
            publication_lifetimes: HashMap::new(),
            uncovered_remote_interests: false,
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

    pub(crate) fn cleanup_disconnected_session(
        &mut self,
        global: &GlobalState,
        disconnected: &SessionRecord,
        reason: someipx_ipc::TerminationReason,
    ) {
        let app = disconnected.id();
        let shard_idx = self.shard_index();
        self.handle_direct_disconnect(global, app, reason);

        let active_remote = self.active_remote_call_services(global.mono_now());
        let live_contracts = self.live_contract_services(global);
        let mut actions = Vec::new();
        let outcome = self.registry.disconnect_session(
            someipx_protocol::id::SessionId(app),
            &active_remote,
            &live_contracts,
            &mut actions,
        );
        self.apply_service_actions(global, actions);
        let finalized: Vec<_> = outcome
            .removed_handles
            .into_iter()
            .map(|(h, kind)| {
                let owner = self
                    .handle_meta
                    .get(&h.raw())
                    .map_or(someipx_protocol::id::SessionId(app), |m| {
                        someipx_protocol::id::SessionId(m.owner.id())
                    });
                (h, owner, kind, "session_ended")
            })
            .collect();
        self.finalize_removed_handles(global, finalized);

        let now_mono = global.mono_now();
        let terminated = self.calls.drain_scope(
            someipx_protocol::call::CentralizedCleanupScope::SessionDisconnect(
                someipx_protocol::id::SessionId(app),
            ),
            someipx_protocol::call::TerminalKind::Disconnected,
            now_mono,
        );
        for term in terminated {
            if let Some(mut res) = self.release_call_resources(global, &term.record, true) {
                if term.record.caller == someipx_protocol::id::SessionId(app) {
                    if res.site.progress.last_confirmed == "handler_queue"
                        && res.handler.wrote_ipc(res.site.trace_id)
                    {
                        res.site.progress.last_confirmed = "handler_ipc_write_complete";
                    }
                    global.record_failure_on_shard(
                        shard_idx,
                        "abandoned_calls",
                        serde_json::json!({
                            "app": app,
                            "operation": term.record.operation,
                            "stage": "lifecycle",
                            "reason": "caller_disconnected",
                            "call": res.site,
                        }),
                    );
                    continue;
                }
                if term.record.handler == someipx_protocol::id::SessionId(app)
                    && res.site.progress.last_confirmed == "handler_queue"
                    && disconnected.wrote_ipc(res.site.trace_id)
                {
                    res.site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                self.finish_call(
                    global,
                    &term.record,
                    &res,
                    Err(GlobalState::err(
                        someipx_ipc::ErrorCode::Disconnected,
                        "handler disconnected; execution may have occurred",
                    )),
                    "lifecycle",
                );
            }
        }
        self.refresh_service_interests(global);
        self.notify_control();
    }
}

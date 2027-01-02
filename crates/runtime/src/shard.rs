//! Cache-line isolated domain shards (`ShardSlot` / `DomainShard`) and
//! bit-packed shard-affinity identifier encoding.
//!
//! Protocol state (registrations, cooperative offering, lifecycles, service
//! tokens, subscriptions, discovery, centralized calls, Field commit eligibility,
//! and direct-grant coordination) is owned exclusively by `someipx_protocol`
//! state machines (`ServiceRegistry`, `CentralizedCallTable`, `DirectGrantCoordinator`).
//! Execution-layer metadata (`HandleMeta`, `PendingCallResources`) is stored
//! inline inside those protocol tables to eliminate shadow maps.

use crate::Authorizer;
use crate::direct::DirectGrantEndpoints;
use crate::file_diagnostics::{AbandonedCallDetails, FailureDetails};
use crate::global::{GlobalState, QuotaLease, SessionRecord};
use crate::limits::MAX_REACTORS;
use crate::routing::PendingCallResources;
use crate::service_state::{LifetimeFlag, PublicationQueue};
use parking_lot::{Mutex, MutexGuard};
use someipx_ipc::Payload;
use someipx_protocol::call::CentralizedCallTable;
use someipx_protocol::direct::{DEFAULT_MAX_DIRECT_GRANTS, DirectGrantCoordinator, DirectGrantKey};
use someipx_protocol::service::{LifetimeKey, ServiceRegistry};
use std::collections::{BTreeSet, HashMap};
use std::ops::{Deref, DerefMut};
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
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

/// Execution-layer ownership and optional retained Field value stored inline
/// inside [`ServiceRegistry<HandleMeta>`].
pub(crate) struct HandleMeta {
    pub(crate) owner: Arc<SessionRecord>,
    pub(crate) field_payload: Option<Box<RetainedFieldPayload>>,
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
}

#[repr(align(128))]
pub(crate) struct ShardSlot {
    mutex: Mutex<DomainShard>,
    pub(crate) owner: std::sync::OnceLock<crate::owner::Mailbox>,
    pub(crate) control_revision: watch::Sender<u64>,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) has_pending_deadlines: AtomicBool,
    pub(crate) counters: LockCounters,
}

pub(crate) struct ShardGuard<'a> {
    guard: MutexGuard<'a, DomainShard>,
    deadline_flag: &'a AtomicBool,
    owner: Option<&'a crate::owner::Mailbox>,
    mutated: bool,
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
        self.mutated = true;
        &mut self.guard
    }
}

impl Drop for ShardGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.mutated {
            let pending = !self.guard.calls.is_empty()
                || self.guard.direct.unacked_fd_count() > 0
                || self.guard.uncovered_remote_interests;
            self.deadline_flag.store(pending, Ordering::Release);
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
            has_pending_deadlines: AtomicBool::new(false),
            counters: LockCounters::default(),
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> ShardGuard<'_> {
        self.counters.calls.fetch_add(1, Ordering::Relaxed);
        let guard = match self.mutex.try_lock() {
            Some(guard) => guard,
            None => {
                self.counters.contended.fetch_add(1, Ordering::Relaxed);
                self.mutex.lock()
            }
        };
        ShardGuard {
            guard,
            deadline_flag: &self.has_pending_deadlines,
            owner: self.owner.get(),
            mutated: false,
        }
    }
}

pub(crate) struct DomainShard {
    pub(crate) shard_id: u8,
    next_seq: u64,
    cached_auth_gen: u64,
    cached_authorizer: Option<Arc<dyn Authorizer>>,
    pub(crate) calls_lease: QuotaLease,
    /// Authoritative protocol state machine for services, registrations,
    /// lifecycles, tokens, subscriptions, discovery, and Field commit eligibility,
    /// carrying `HandleMeta` inline.
    pub(crate) registry: ServiceRegistry<HandleMeta>,
    /// Authoritative protocol state machine for centralized calls & deadlines,
    /// carrying `PendingCallResources` inline.
    pub(crate) calls: CentralizedCallTable<PendingCallResources>,
    pub(crate) centralized_calls_forwarded: u64,
    pub(crate) domain_pause_tx: watch::Sender<u64>,
    pub(crate) active_sd_domains_tx: watch::Sender<BTreeSet<String>>,
    pub(crate) control_revision: watch::Sender<u64>,
    /// Authoritative protocol state machine for direct-grant coordination.
    pub(crate) direct: DirectGrantCoordinator,
    /// Execution-layer session refs and unacked Unix FDs keyed by direct grant key.
    pub(crate) direct_endpoints: HashMap<DirectGrantKey, DirectGrantEndpoints>,
    /// Domains whose effective configuration enables SOME/IP-SD discovery.
    pub(crate) network_fanout_domains: BTreeSet<String>,
    /// Local services whose effective configuration defines `static_subscribers`.
    pub(crate) static_subscriber_services: BTreeSet<someipx_protocol::id::DomainServiceKey>,
    /// Providers currently notified `has_non_direct = false` for `(provider, service, event)`.
    pub(crate) direct_event_fanout_sent: HashMap<
        (
            someipx_protocol::id::SessionId,
            someipx_protocol::id::DomainServiceKey,
            u16,
        ),
        bool,
    >,
    pub(crate) network_publications: PublicationQueue,
    pub(crate) publication_wakeups: HashMap<String, Weak<Notify>>,
    pub(crate) publication_lifetimes: HashMap<LifetimeKey, Arc<LifetimeFlag>>,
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
            calls_lease: QuotaLease::default(),
            registry: ServiceRegistry::default(),
            calls: CentralizedCallTable::new(),
            centralized_calls_forwarded: 0,
            domain_pause_tx,
            active_sd_domains_tx,
            control_revision,
            direct: DirectGrantCoordinator::new(shard_id, SHARD_BITS, DEFAULT_MAX_DIRECT_GRANTS),
            direct_endpoints: HashMap::new(),
            network_fanout_domains: BTreeSet::new(),
            static_subscriber_services: BTreeSet::new(),
            direct_event_fanout_sent: HashMap::new(),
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
            .map(|(h, owner, kind)| (h, owner, kind, "session_ended"))
            .collect();
        self.finalize_removed_handles(global, finalized);
        self.sync_all_direct_event_fanout(global);

        let now_mono = global.mono_now();
        let terminated = self.calls.drain_scope(
            someipx_protocol::call::CentralizedCleanupScope::SessionDisconnect(
                someipx_protocol::id::SessionId(app),
            ),
            someipx_protocol::call::TerminalKind::Disconnected,
            now_mono,
        );
        for mut term in terminated {
            self.release_call_resources(global, &term.record, &mut term.meta, true);
            if term.record.caller == someipx_protocol::id::SessionId(app) {
                if term.meta.site.progress.last_confirmed == "handler_queue"
                    && term.meta.handler.wrote_ipc(term.meta.site.trace_id)
                {
                    term.meta.site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                global.record_failure_on_shard(
                    shard_idx,
                    FailureDetails::AbandonedCall(AbandonedCallDetails {
                        app,
                        operation: term.record.operation,
                        stage: "lifecycle",
                        reason: "caller_disconnected",
                        call: term.meta.site,
                    }),
                );
                continue;
            }
            if term.record.handler == someipx_protocol::id::SessionId(app)
                && term.meta.site.progress.last_confirmed == "handler_queue"
                && disconnected.wrote_ipc(term.meta.site.trace_id)
            {
                term.meta.site.progress.last_confirmed = "handler_ipc_write_complete";
            }
            self.finish_call(
                global,
                &term.record,
                &term.meta,
                Err(GlobalState::err(
                    someipx_ipc::ErrorCode::Disconnected,
                    "handler disconnected; execution may have occurred",
                )),
                "lifecycle",
            );
        }
        self.refresh_service_interests(global);
        self.notify_control();
    }
}

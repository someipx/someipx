//! Process-instance global runtime state (`GlobalState`), lock-free session
//! handles (`SessionHandle`), and hierarchical byte quotas (`ShardedQuota`).
//!
//! Lock hierarchy enforced across `someipx-runtime`:
//! - Level 0: `GlobalState.authorizer_update_mu` (serializes `set_authorizer`)
//! - Level 1: `ShardSlot.mutex` (Single-Shard Rule: at most one shard lock held at a time)
//! - Level 2: `GlobalState.sessions`, `GlobalState.authorizer`, `GlobalState.health`,
//!   `GlobalState.diagnostics`, `GlobalState.connections`
//! - Level 3: `SessionRecord.admission`, `SessionRecord.callback_probes`,
//!   `SessionRecord.peer_identity`, `GlobalState.recent_failures`,
//!   `GlobalState.failed_sessions`, `GlobalState.request_trace`,
//!   `GlobalState.client_ids`, `GlobalState.metrics.other`
//! - Level 4: `RuntimeSender::try_send` (non-blocking channel/semaphore operations)

use crate::channel::*;
use crate::client_id::{ClientIdLease, ClientIdPool};
use crate::file_diagnostics;
use crate::limits::*;
use crate::metrics::{FastMap, RuntimeMetrics};
use crate::routing::{CallSite, OperationContext};
use crate::shard::SHARD_MASK;
use crate::{
    AuthorizationContext, Authorizer, connections, flight_recorder, health, request_trace,
};
use parking_lot::{Mutex, RwLock};
use someipx_ipc::*;
use someipx_observability::resource::{RejectionTracker, ResourceKind, ResourceReason};
use someipx_protocol::call::SessionCallAdmission;
use someipx_protocol::time::MonoTime;
use someipx_wire::protocol::return_code;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use std::time::{Duration, Instant};

pub(crate) const QUOTA_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppRole {
    Local,
    RemoteProxy,
    NetworkIngress,
}

pub(crate) type AdmissionState = SessionCallAdmission;

/// Linear RAII permit for one local session's pending centralized call slot.
/// Non-`Copy` and non-`Clone` so each admitted call releases its slot at most once.
#[must_use]
pub(crate) struct PendingCallPermit {
    counter: Arc<AtomicUsize>,
}

#[inline]
fn checked_release_pending_call_counter(counter: &AtomicUsize) -> Result<(), ()> {
    counter
        .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
            current.checked_sub(1)
        })
        .map(|_| ())
        .map_err(|_| ())
}

impl Drop for PendingCallPermit {
    fn drop(&mut self) {
        if checked_release_pending_call_counter(&self.counter).is_err() {
            static UNDERFLOW_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = UNDERFLOW_RATE.check() {
                log::error!(
                    target: "runtime.quota",
                    "event=session_pending_call_underflow{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
            debug_assert!(
                false,
                "session pending call counter underflow on permit drop"
            );
        }
    }
}

/// Per-local-session centralized admission quotas (anti-noisy-neighbor isolation).
/// Shares one atomic [`ByteBudget`] with `SessionRecord::retained_payloads` so
/// Field retention, centralized pending calls, and centralized event publications
/// all contend on a single atomic byte ledger (zero TOCTOU across shards).
pub(crate) struct SessionQuota {
    memory: ByteBudget,
    pending_calls_limit: usize,
    pending_calls_used: Arc<AtomicUsize>,
}

impl SessionQuota {
    pub(crate) fn new(memory: ByteBudget, pending_calls_limit: usize) -> Self {
        Self {
            memory,
            pending_calls_limit,
            pending_calls_used: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[inline]
    pub(crate) fn memory_used(&self) -> usize {
        self.memory.used()
    }

    #[inline]
    pub(crate) fn pending_calls_used(&self) -> usize {
        self.pending_calls_used.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_pending_call(&self) -> Result<PendingCallPermit, (usize, usize)> {
        self.pending_calls_used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.pending_calls_limit)
                    .then(|| current.checked_add(1))
                    .flatten()
            })
            .map(|_| PendingCallPermit {
                counter: Arc::clone(&self.pending_calls_used),
            })
            .map_err(|actual| (actual, self.pending_calls_limit))
    }

    /// Checked atomic release used for fault/underflow verification without
    /// ever wrapping `0 -> usize::MAX` or racing a read-then-decrement.
    #[cfg(test)]
    pub(crate) fn try_release_pending_call_for_test(&self) -> Result<(), ()> {
        checked_release_pending_call_counter(&self.pending_calls_used)
    }

    pub(crate) fn try_reserve_memory(
        &self,
        bytes: usize,
    ) -> Result<someipx_wire::Reservation, someipx_wire::ByteBudgetRejection> {
        self.memory.try_reserve(bytes)
    }
}

pub(crate) struct SessionRecord {
    pub(crate) role: AppRole,
    pub(crate) remote_interest: Option<(ServiceKey, u64)>,
    pub(crate) retained_payloads: ByteBudget,
    pub(crate) session_quota: SessionQuota,
    pub(crate) session: Session,
    pub(crate) local_client_id: u16,
    pub(crate) e2e_client_ids: RwLock<BTreeMap<String, ClientIdLease>>,
    pub(crate) name: String,
    pub(crate) tx: RwLock<Option<RuntimeSender>>,
    pub(crate) last_ipc_written_by_shard: [AtomicU64; MAX_REACTORS],
    pub(crate) require_service_tokens: AtomicBool,
    pub(crate) peer_identity: RwLock<Option<someipx_ipc::local_auth::PeerIdentity>>,
    pub(crate) callback_probes: Mutex<VecDeque<u64>>,
    pub(crate) admission: Mutex<AdmissionState>,
    pub(crate) cancel_epoch: AtomicU64,
    pub(crate) config: Option<Arc<someipx_config::ConfigDocument>>,
    pub(crate) rejections: RejectionTracker,
    pub(crate) alive: AtomicBool,
    pub(crate) touched_shards: AtomicU16,
    pub(crate) marked_failed: AtomicBool,
    pub(crate) cleaned_up: AtomicBool,
    pub(crate) cleaning: AtomicU16,
    pub(crate) closed: tokio::sync::Notify,
}

impl SessionRecord {
    pub(crate) fn record_memory_admission(&self) {
        if self.rejections.has_active() {
            self.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::BytesExhausted,
            );
            self.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::SingleItemTooLarge,
            );
        }
    }

    #[inline]
    pub(crate) fn id(&self) -> u64 {
        self.session.id
    }

    #[inline]
    pub(crate) fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    #[inline]
    pub(crate) fn is_alive_relaxed(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// Dekker `SeqCst` handshake with `disconnect_with_reason`: publish `shard`
    /// into `touched_shards` before reading `alive`. Either `disconnect` sees
    /// bit `shard` and cleans `Shard[shard]`, or we observe `!alive` and abort.
    #[inline]
    pub(crate) fn mark_shard_touched(&self, shard: usize) -> Result<(), Error> {
        self.touched_shards
            .fetch_or(1u16 << shard, Ordering::SeqCst);
        if !self.alive.load(Ordering::SeqCst) {
            return Err(Error::new(
                ErrorCode::Disconnected,
                "application unavailable",
            ));
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn record_ipc_written(&self, token: u64) {
        let shard = (token & SHARD_MASK) as usize;
        self.last_ipc_written_by_shard[shard].fetch_max(token, Ordering::Release);
    }

    #[inline]
    pub(crate) fn wrote_ipc(&self, trace_id: u64) -> bool {
        if trace_id == 0 {
            return false;
        }
        let shard = (trace_id & SHARD_MASK) as usize;
        self.last_ipc_written_by_shard[shard].load(Ordering::Acquire) >= trace_id
    }
}

/// Direct handle to an attached runtime session, avoiding global session-table
/// lookups on IPC and network hot paths.
#[derive(Clone)]
pub struct SessionHandle(pub(crate) Arc<SessionRecord>);

impl std::fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionHandle")
            .field("session", &self.0.session)
            .field("name", &self.0.name)
            .finish()
    }
}

impl std::ops::Deref for SessionHandle {
    type Target = Session;
    #[inline]
    fn deref(&self) -> &Session {
        &self.0.session
    }
}

impl PartialEq<Session> for SessionHandle {
    fn eq(&self, other: &Session) -> bool {
        self.0.session == *other
    }
}

impl SessionHandle {
    #[inline]
    pub fn id(&self) -> u64 {
        self.0.session.id
    }

    #[inline]
    pub fn session(&self) -> Session {
        self.0.session
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.0.name
    }

    #[inline]
    pub fn local_client_id(&self) -> u16 {
        self.0.local_client_id
    }

    pub fn e2e_client_ids(&self) -> BTreeMap<String, u16> {
        self.0
            .e2e_client_ids
            .read()
            .iter()
            .map(|(domain, lease)| (domain.clone(), lease.value))
            .collect()
    }

    pub fn set_peer_identity(&self, identity: someipx_ipc::local_auth::PeerIdentity) {
        *self.0.peer_identity.write() = Some(identity);
    }

    #[inline]
    pub fn record_ipc_written(&self, token: u64) {
        self.0.record_ipc_written(token);
    }
}

/// Hierarchical byte quota: each shard leases `chunk`-sized blocks from the
/// global ceiling and falls back to exact `needed` bytes when global free space
/// drops below `chunk`, guaranteeing exact single-shard boundaries and zero
/// false OOM near capacity under multi-core load.
pub(crate) struct ShardedQuota {
    kind: ResourceKind,
    pub(crate) rejections: RejectionTracker,
    limit: usize,
    chunk: usize,
    leased: AtomicUsize,
}

impl ShardedQuota {
    pub(crate) const fn new(kind: ResourceKind, limit: usize, chunk: usize) -> Self {
        Self {
            kind,
            rejections: RejectionTracker::new(),
            limit,
            chunk,
            leased: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn admitted(&self) {
        if self.rejections.has_active() {
            self.rejections
                .record_recovered(self.kind, ResourceReason::SingleItemTooLarge);
            self.rejections
                .record_recovered(self.kind, ResourceReason::BytesExhausted);
        }
    }

    #[inline]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    #[inline]
    pub(crate) fn chunk(&self) -> usize {
        self.chunk
    }

    #[inline]
    pub(crate) fn leased(&self) -> usize {
        self.leased.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(crate) fn set_leased_for_test(&self, val: usize) {
        self.leased.store(val, Ordering::Release);
    }
}

#[derive(Default)]
pub(crate) struct QuotaLease {
    used: usize,
    reserved: usize,
}

impl QuotaLease {
    #[inline]
    pub(crate) fn used(&self) -> usize {
        self.used
    }

    #[inline]
    pub(crate) fn reserved(&self) -> usize {
        self.reserved
    }

    // Keep the rejected global lease snapshot from the failed comparison.
    // A later atomic load can already include a concurrent shard's return.
    fn reject(
        &self,
        global: &ShardedQuota,
        leased: usize,
        bytes: usize,
        detail: std::fmt::Arguments<'_>,
    ) -> ResourceReason {
        let reason = if bytes > global.limit {
            ResourceReason::SingleItemTooLarge
        } else {
            ResourceReason::BytesExhausted
        };
        let slack = self.reserved - self.used;
        global.rejections.record_rejection(
            global.kind,
            reason,
            format_args!(
                "{detail} leased={leased} limit={} shard_used={} shard_reserved={} reusable={slack} requested={bytes} needed={}",
                global.limit, self.used, self.reserved, bytes.saturating_sub(slack)
            ),
        );
        reason
    }

    pub(crate) fn reject_overflow(&self, global: &ShardedQuota, detail: std::fmt::Arguments<'_>) {
        self.reject(global, global.leased(), usize::MAX, detail);
    }

    pub(crate) fn try_acquire(
        &mut self,
        global: &ShardedQuota,
        bytes: usize,
        detail: std::fmt::Arguments<'_>,
    ) -> Result<(), ResourceReason> {
        let Some(new_used) = self.used.checked_add(bytes).filter(|n| *n <= global.limit) else {
            return Err(self.reject(global, global.leased(), bytes, detail));
        };
        if new_used <= self.reserved {
            self.used = new_used;
            global.admitted();
            return Ok(());
        }
        let needed = new_used - self.reserved;
        let preferred = needed.max(global.chunk);
        let mut current = global.leased.load(Ordering::Relaxed);
        loop {
            let available = global.limit.saturating_sub(current);
            if available < needed {
                return Err(self.reject(global, current, bytes, detail));
            }
            let borrow = if available >= preferred {
                preferred
            } else {
                needed
            };
            match global.leased.compare_exchange_weak(
                current,
                current + borrow,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    self.reserved += borrow;
                    self.used = new_used;
                    global.admitted();
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    /// Release `bytes` previously acquired from this shard lease. Rejects any
    /// over-release (`bytes > self.used`) without mutating `used`, `reserved`,
    /// or `global.leased`, so an illegal release can never zero active usage.
    pub(crate) fn try_release(
        &mut self,
        global: &ShardedQuota,
        bytes: usize,
    ) -> Result<(), (usize, usize)> {
        let Some(new_used) = self.used.checked_sub(bytes) else {
            return Err((self.used, bytes));
        };
        self.used = new_used;
        let slack = self.reserved - self.used;
        let give_back = if self.used == 0 && self.reserved > 0 {
            self.reserved
        } else if slack >= global.chunk.saturating_mul(2) {
            slack - global.chunk
        } else {
            0
        };
        if give_back > 0 {
            self.reserved -= give_back;
            let decremented =
                global
                    .leased
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                        current.checked_sub(give_back)
                    });
            if decremented.is_ok() && global.rejections.has_active() {
                global
                    .rejections
                    .record_recovered(global.kind, ResourceReason::BytesExhausted);
            }
            debug_assert!(
                decremented.is_ok(),
                "global sharded quota leased underflow: give_back={give_back}"
            );
        }
        Ok(())
    }

    pub(crate) fn release(&mut self, global: &ShardedQuota, bytes: usize) {
        if let Err((used, requested)) = self.try_release(global, bytes) {
            static OVER_RELEASE_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = OVER_RELEASE_RATE.check() {
                log::error!(
                    target: "runtime.quota",
                    "event=quota_lease_over_release used={used} requested={requested} reserved={}{}",
                    self.reserved,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            debug_assert!(
                false,
                "quota lease over-release: used={used} requested={requested}"
            );
        }
    }
}

pub(crate) struct SessionTable {
    pub(crate) apps: FastMap<u64, Arc<SessionRecord>>,
    pub(crate) network_sessions: usize,
    pub(crate) next_session_id: u64,
    pub(crate) next_local_client_id: u16,
    pub(crate) rejections: RejectionTracker,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self {
            apps: FastMap::default(),
            network_sessions: 0,
            next_session_id: 1,
            next_local_client_id: 1,
            rejections: RejectionTracker::new(),
        }
    }
}

pub(crate) struct DiagnosticsState {
    pub(crate) raw: serde_json::Value,
    pub(crate) projected: Arc<serde_json::Value>,
}

impl Default for DiagnosticsState {
    fn default() -> Self {
        Self {
            raw: serde_json::Value::Null,
            projected: Arc::new(serde_json::Value::Null),
        }
    }
}

/// Construction parameters for [`crate::Runtime`]: domain shard count,
/// session and hierarchical byte quotas, and optional monotonic clock source
/// for deterministic virtual-time execution.
pub struct RuntimeConfig {
    pub worker_count: usize,
    pub max_sessions: usize,
    pub registry_quota_bytes: usize,
    pub calls_quota_bytes: usize,
    pub max_session_memory_bytes: usize,
    pub max_session_pending_calls: usize,
    pub quota_chunk_bytes: usize,
    pub clock: Option<Arc<dyn Fn() -> Instant + Send + Sync>>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            worker_count: 1,
            max_sessions: MAX_SESSIONS,
            registry_quota_bytes: REGISTRY_MEMORY_BYTES,
            calls_quota_bytes: CENTRALIZED_CALLS_MEMORY_BYTES,
            max_session_memory_bytes: someipx_config::DEFAULT_MAX_SESSION_MEMORY_BYTES,
            max_session_pending_calls: someipx_config::DEFAULT_MAX_SESSION_PENDING_CALLS,
            quota_chunk_bytes: QUOTA_CHUNK_BYTES,
            clock: None,
        }
    }
}

pub(crate) struct GlobalState {
    pub(crate) boot: u64,
    pub(crate) max_sessions: usize,
    pub(crate) max_session_memory_bytes: usize,
    pub(crate) max_session_pending_calls: usize,
    pub(crate) origin: Instant,
    pub(crate) clock: Option<Arc<dyn Fn() -> Instant + Send + Sync>>,
    pub(crate) stopping: AtomicBool,
    pub(crate) sessions: RwLock<SessionTable>,
    pub(crate) authorizer_update_mu: Mutex<()>,
    pub(crate) authorizer_gen: AtomicU64,
    pub(crate) authorizer: RwLock<Option<Arc<dyn Authorizer>>>,
    pub(crate) client_ids: Arc<ClientIdPool>,
    pub(crate) registry_quota: ShardedQuota,
    pub(crate) calls_quota: ShardedQuota,
    pub(crate) discovered_count: AtomicUsize,
    pub(crate) publish_remaining_rate: someipx_observability::RateLimiter,
    pub(crate) request_trace: request_trace::RequestTrace,
    /// `u32::MAX` when no `--include-direct` trace pause is active; otherwise
    /// holds the paused `service_id` (`u32::from(u16)`).
    pub(crate) direct_trace_paused_service: AtomicU32,
    pub(crate) flight_recorder: Arc<flight_recorder::FlightRecorder>,
    pub(crate) health: Mutex<health::CoreHealth>,
    pub(crate) connections: connections::Monitor,
    pub(crate) diagnostics: Mutex<DiagnosticsState>,
    pub(crate) observer_snapshot_permits: Arc<tokio::sync::Semaphore>,
    pub(crate) app_snapshot_permits: Arc<tokio::sync::Semaphore>,
    pub(crate) recent_failures: Mutex<VecDeque<serde_json::Value>>,
    pub(crate) metrics: RuntimeMetrics,
    pub(crate) scheduler_samples: AtomicU64,
    pub(crate) scheduler_max_us: AtomicU64,
    pub(crate) scheduler_over_10ms: AtomicU64,
    pub(crate) has_failed_sessions: AtomicBool,
    pub(crate) failed_sessions: Mutex<Vec<SessionHandle>>,
}

impl GlobalState {
    pub(crate) fn with_config(boot: u64, config: &RuntimeConfig) -> Self {
        assert!(
            config.max_sessions > 0
                && config.registry_quota_bytes > 0
                && config.calls_quota_bytes > 0
                && config.max_session_memory_bytes > 0
                && config.max_session_pending_calls > 0,
            "quota limits must be positive"
        );
        assert!(
            config.quota_chunk_bytes > 0,
            "quota_chunk_bytes must be positive"
        );
        let flight_recorder = Arc::new(flight_recorder::FlightRecorder::default());
        let origin = match &config.clock {
            Some(clock) => clock(),
            None => Instant::now(),
        };
        let client_ids = match &config.clock {
            Some(clock) => {
                let c = Arc::clone(clock);
                Arc::new(ClientIdPool::with_clock(move || c()))
            }
            None => Arc::new(ClientIdPool::new()),
        };
        Self {
            boot,
            max_sessions: config.max_sessions,
            max_session_memory_bytes: config.max_session_memory_bytes,
            max_session_pending_calls: config.max_session_pending_calls,
            origin,
            clock: config.clock.clone(),
            stopping: AtomicBool::new(false),
            sessions: RwLock::new(SessionTable::default()),
            authorizer_update_mu: Mutex::new(()),
            authorizer_gen: AtomicU64::new(0),
            authorizer: RwLock::new(None),
            client_ids,
            registry_quota: ShardedQuota::new(
                ResourceKind::DaemonRegistry,
                config.registry_quota_bytes,
                config.quota_chunk_bytes,
            ),
            calls_quota: ShardedQuota::new(
                ResourceKind::DaemonCentralizedCalls,
                config.calls_quota_bytes,
                config.quota_chunk_bytes,
            ),
            discovered_count: AtomicUsize::new(0),
            publish_remaining_rate: someipx_observability::RateLimiter::data_path(),
            request_trace: Default::default(),
            direct_trace_paused_service: AtomicU32::new(u32::MAX),
            connections: connections::Monitor::with_flight_recorder(Arc::clone(&flight_recorder)),
            flight_recorder,
            health: Mutex::new(health::CoreHealth::default()),
            diagnostics: Mutex::new(DiagnosticsState::default()),
            observer_snapshot_permits: Arc::new(tokio::sync::Semaphore::new(OBSERVER_SLOTS)),
            app_snapshot_permits: Arc::new(tokio::sync::Semaphore::new(APP_SNAPSHOT_SLOTS)),
            recent_failures: Mutex::new(VecDeque::new()),
            metrics: RuntimeMetrics::default(),
            scheduler_samples: AtomicU64::new(0),
            scheduler_max_us: AtomicU64::new(0),
            scheduler_over_10ms: AtomicU64::new(0),
            has_failed_sessions: AtomicBool::new(false),
            failed_sessions: Mutex::new(Vec::new()),
        }
    }

    #[inline]
    pub(crate) fn now(&self) -> Instant {
        match &self.clock {
            Some(clock) => clock(),
            None => Instant::now(),
        }
    }

    #[inline]
    pub(crate) fn mono_from_instant(&self, instant: Instant) -> MonoTime {
        MonoTime::from_micros(
            instant
                .saturating_duration_since(self.origin)
                .as_micros()
                .min(u64::MAX as u128) as u64,
        )
    }

    #[inline]
    pub(crate) fn mono_now(&self) -> MonoTime {
        self.mono_from_instant(self.now())
    }

    #[inline]
    pub(crate) fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_direct_method_paused(&self, service_id: u16) -> bool {
        self.direct_trace_paused_service.load(Ordering::Acquire) == u32::from(service_id)
    }

    pub(crate) fn err(code: ErrorCode, msg: &str) -> Error {
        Error::new(code, msg)
    }

    pub(crate) fn err_resource(reason: ResourceReason, msg: &str) -> Error {
        let cause = match reason {
            ResourceReason::ItemsExhausted => ResourceCause::ItemsExhausted,
            ResourceReason::BytesExhausted => ResourceCause::BytesExhausted,
            ResourceReason::SingleItemTooLarge => ResourceCause::SingleItemTooLarge,
            ResourceReason::IdSpaceExhausted => ResourceCause::IdSpaceExhausted,
            ResourceReason::AllocFailed => ResourceCause::AllocFailed,
        };
        Error::resource_exhausted(cause, msg)
    }

    pub(crate) fn try_reserve_discovered(&self) -> bool {
        let mut current = self.discovered_count.load(Ordering::Relaxed);
        loop {
            if current >= MAX_DISCOVERED_SERVICES {
                return false;
            }
            match self.discovered_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn release_discovered(&self, count: usize) {
        if count > 0 {
            self.discovered_count.fetch_sub(count, Ordering::Release);
        }
    }

    pub(crate) fn attach_session(
        &self,
        name: String,
        tx: RuntimeSender,
        role: AppRole,
        config: Option<someipx_config::ConfigDocument>,
        remote_interest: Option<(ServiceKey, u64)>,
    ) -> Result<SessionHandle, Error> {
        if self.is_stopping() {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        if name.is_empty() || (role == AppRole::Local && name.len() > 128) {
            return Err(Self::err(ErrorCode::InvalidConfig, "application name"));
        }
        let mut table = self.sessions.write();
        if self.is_stopping() {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        if role == AppRole::NetworkIngress {
            if table.network_sessions >= MAX_NETWORK_SESSIONS {
                table.rejections.record_rejection(
                    ResourceKind::DaemonSessions,
                    ResourceReason::ItemsExhausted,
                    format_args!(
                        "boot={} app={name} stage=network_session_attach used={} limit={MAX_NETWORK_SESSIONS} requested=1",
                        self.boot, table.network_sessions
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "network session quota",
                ));
            }
        } else {
            let application_sessions = table.apps.len().saturating_sub(table.network_sessions);
            if application_sessions >= self.max_sessions {
                table.rejections.record_rejection(
                    ResourceKind::DaemonSessions,
                    ResourceReason::ItemsExhausted,
                    format_args!(
                        "boot={} app={name} stage=session_attach used={application_sessions} limit={} requested=1",
                        self.boot, self.max_sessions
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "application quota",
                ));
            }
        }
        if table.rejections.has_active() {
            table
                .rejections
                .record_recovered(ResourceKind::DaemonSessions, ResourceReason::ItemsExhausted);
        }
        if table
            .apps
            .values()
            .any(|a| a.name == name && a.role == role)
        {
            return Err(Self::err(
                ErrorCode::Conflict,
                "application name already active",
            ));
        }

        let mut e2e_client_ids = BTreeMap::new();
        if role == AppRole::Local
            && let Some(doc) = &config
        {
            let domains: BTreeSet<_> = doc
                .remote_services
                .iter()
                .filter(|r| {
                    r.contract.methods.iter().any(|m| {
                        r.contract
                            .member_e2e(m.id)
                            .is_some_and(|c| !c.protection.profile.method())
                    }) || r.contract.fields.iter().any(|f| {
                        [f.getter, f.setter].into_iter().flatten().any(|id| {
                            r.contract
                                .member_e2e(id)
                                .is_some_and(|c| !c.protection.profile.method())
                        })
                    })
                })
                .map(|r| r.contract.domain.as_str())
                .collect();
            for domain_name in domains {
                let domain = doc
                    .domains
                    .iter()
                    .find(|d| d.name == domain_name)
                    .ok_or_else(|| {
                        Self::err(
                            ErrorCode::InvalidConfig,
                            "remote service references unknown domain",
                        )
                    })?;
                let uses_datagram = doc
                    .remote_services
                    .iter()
                    .filter(|r| r.contract.domain == domain_name)
                    .any(|r| {
                        r.contract.methods.iter().any(|m| {
                            matches!(
                                m.transport,
                                someipx_config::Transport::Udp | someipx_config::Transport::Dtls
                            ) && r
                                .contract
                                .member_e2e(m.id)
                                .is_some_and(|c| !c.protection.profile.method())
                        })
                    });
                let quarantine = uses_datagram.then(|| {
                    DATAGRAM_CLIENT_ID_QUARANTINE
                        .max(Duration::from_millis(domain.tp_reassembly_timeout_ms))
                });
                let lease = self
                    .client_ids
                    .allocate(domain.client_id_prefix, quarantine)
                    .map_err(|io_err| {
                        table.rejections.record_rejection(
                            ResourceKind::DaemonSessions,
                            ResourceReason::IdSpaceExhausted,
                            format_args!(
                                "boot={} app={name} domain={domain_name} stage=e2e_client_id reason={:?}",
                                self.boot,
                                io_err.kind()
                            ),
                        );
                        Self::err_resource(
                            ResourceReason::IdSpaceExhausted,
                            "E2E Client ID prefix exhausted",
                        )
                    })?;
                e2e_client_ids.insert(domain_name.to_string(), lease);
            }
        }

        let local_client_id = if role == AppRole::NetworkIngress {
            0
        } else {
            let mut candidate = table.next_local_client_id;
            let mut tries = 0usize;
            loop {
                if candidate == 0 {
                    candidate = 1;
                }
                if !table.apps.values().any(|a| a.local_client_id == candidate) {
                    table.next_local_client_id = candidate.wrapping_add(1);
                    if table.next_local_client_id == 0 {
                        table.next_local_client_id = 1;
                    }
                    break candidate;
                }
                candidate = candidate.wrapping_add(1);
                tries += 1;
                if tries >= usize::from(u16::MAX) {
                    table.rejections.record_rejection(
                        ResourceKind::DaemonSessions,
                        ResourceReason::IdSpaceExhausted,
                        format_args!(
                            "boot={} app={name} stage=local_client_id used={} limit={}",
                            self.boot,
                            u16::MAX,
                            u16::MAX
                        ),
                    );
                    return Err(Self::err_resource(
                        ResourceReason::IdSpaceExhausted,
                        "local Client ID space exhausted",
                    ));
                }
            }
        };

        let id = table.next_session_id;
        table.next_session_id = table
            .next_session_id
            .checked_add(1)
            .expect("session identity exhausted");
        let session = Session {
            boot: self.boot,
            id,
            generation: id,
        };
        if role == AppRole::NetworkIngress {
            table.network_sessions += 1;
        }
        let session_memory_limit = if role == AppRole::Local {
            self.max_session_memory_bytes
        } else {
            SESSION_QUEUE_BYTES
        };
        let session_memory = ByteBudget::new(session_memory_limit);
        let record = Arc::new(SessionRecord {
            role,
            remote_interest,
            retained_payloads: session_memory.clone(),
            session_quota: SessionQuota::new(session_memory, self.max_session_pending_calls),
            session,
            local_client_id,
            e2e_client_ids: RwLock::new(e2e_client_ids),
            name,
            tx: RwLock::new(Some(tx)),
            last_ipc_written_by_shard: std::array::from_fn(|_| AtomicU64::new(0)),
            require_service_tokens: AtomicBool::new(false),
            peer_identity: RwLock::new(None),
            callback_probes: Mutex::new(VecDeque::new()),
            admission: Mutex::new(AdmissionState::default()),
            cancel_epoch: AtomicU64::new(0),
            config: config.map(Arc::new),
            rejections: RejectionTracker::new(),
            alive: AtomicBool::new(true),
            touched_shards: AtomicU16::new(0),
            marked_failed: AtomicBool::new(false),
            cleaned_up: AtomicBool::new(false),
            cleaning: AtomicU16::new(0),
            closed: tokio::sync::Notify::new(),
        });
        table.apps.insert(id, Arc::clone(&record));
        let app_count = table.apps.len();
        drop(table);
        if role == AppRole::Local {
            self.flight_recorder.record(
                "session",
                "attached",
                None,
                None,
                None,
                format!("session={} name={}", session.id, record.name),
            );
        }
        log::info!(
            target: "runtime.session",
            "application attached session={} applications={app_count} name={} role={} boot={}",
            session.id,
            record.name,
            file_diagnostics::app_role_str(role),
            self.boot
        );
        Ok(SessionHandle(record))
    }

    pub(crate) fn retain_payload(
        &self,
        application: &SessionRecord,
        payload: Payload,
    ) -> Result<Payload, Error> {
        if !application.is_alive() {
            return Err(Self::err(
                ErrorCode::Disconnected,
                "application unavailable",
            ));
        }
        // `retained_payloads` shares the exact same atomic `ByteBudget` with
        // `session_quota`, so Field retention, centralized calls, and queued
        // publications contend atomically on one ledger with zero TOCTOU.
        match application
            .retained_payloads
            .retain(payload.into_bytes(), 128)
        {
            Ok(bytes) => {
                if application.rejections.has_active() {
                    application.rejections.record_recovered(
                        ResourceKind::DaemonRetainedField,
                        ResourceReason::BytesExhausted,
                    );
                    application.rejections.record_recovered(
                        ResourceKind::DaemonRetainedField,
                        ResourceReason::SingleItemTooLarge,
                    );
                }
                Ok(Payload::from(bytes))
            }
            Err(rejection) => {
                let reason = if rejection.requested > rejection.limit {
                    ResourceReason::SingleItemTooLarge
                } else {
                    ResourceReason::BytesExhausted
                };
                application.rejections.record_rejection(
                    ResourceKind::DaemonRetainedField,
                    reason,
                    format_args!(
                        "boot={} session={} app={} stage=field_retain used={} limit={} requested={}",
                        self.boot,
                        application.id(),
                        application.name,
                        rejection.used,
                        rejection.limit,
                        rejection.requested
                    ),
                );
                Err(Self::err_resource(reason, "retained Field byte budget"))
            }
        }
    }

    pub(crate) fn mark_session_failed(&self, session: &Arc<SessionRecord>) -> bool {
        if !session.is_alive_relaxed() {
            return false;
        }
        if session.marked_failed.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.failed_sessions
            .lock()
            .push(SessionHandle(Arc::clone(session)));
        self.has_failed_sessions.store(true, Ordering::Release);
        true
    }

    pub(crate) fn take_failed_sessions(&self) -> Vec<SessionHandle> {
        if !self.has_failed_sessions.load(Ordering::Acquire) {
            return Vec::new();
        }
        let mut guard = self.failed_sessions.lock();
        self.has_failed_sessions.store(false, Ordering::Release);
        std::mem::take(&mut *guard)
    }

    pub(crate) fn try_send_to(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
    ) -> Result<(), Error> {
        self.try_send_to_with_permit(metric_shard, application, message, None)
    }

    pub(crate) fn try_send_to_with_permit(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), Error> {
        if !application.is_alive_relaxed() {
            return Err(Self::err(
                ErrorCode::Disconnected,
                "application unavailable",
            ));
        }
        let app = application.id();
        let send_outcome = {
            let tx_guard = application.tx.read();
            let Some(tx) = tx_guard.as_ref() else {
                return Err(Self::err(
                    ErrorCode::Disconnected,
                    "application unavailable",
                ));
            };
            tx.try_send_detailed(message, snapshot_permit)
        };
        match send_outcome {
            Ok(cleared) => {
                if cleared != 0 {
                    if cleared & QUEUE_REJECT_ITEMS != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_BYTES != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_OVERSIZE != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                        );
                    }
                }
                Ok(())
            }
            Err((reject, _)) => {
                self.metrics
                    .inc_shard(metric_shard, "session_queue_failure");
                match reject {
                    QueueReject::Closed => Err(Self::err(
                        ErrorCode::Disconnected,
                        "application receive queue closed",
                    )),
                    QueueReject::Items { limit } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested=1",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::ItemsExhausted,
                            "application receive queue exhausted",
                        ))
                    }
                    QueueReject::Bytes {
                        used,
                        limit,
                        requested,
                    } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue used={used} limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::BytesExhausted,
                            "application receive queue exhausted",
                        ))
                    }
                    QueueReject::SingleItemTooLarge { limit, requested } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::SingleItemTooLarge,
                            "application receive queue exhausted",
                        ))
                    }
                }
            }
        }
    }

    pub(crate) fn event_to(&self, metric_shard: usize, application: &Arc<SessionRecord>, e: Event) {
        if !application.is_alive_relaxed() {
            return;
        }
        let app = application.id();
        let sub_transition = match &e {
            Event::Subscription { handle, state } => Some((*handle, *state)),
            _ => None,
        };
        let send_result = {
            let tx_guard = application.tx.read();
            let Some(tx) = tx_guard.as_ref() else {
                return;
            };
            tx.try_send_detailed(ServerMessage::Event(e), None)
        };
        match send_result {
            Ok(cleared) => {
                if let Some((handle, state)) = sub_transition {
                    log::info!(
                        target: "runtime.subscription",
                        "boot={} app={app} handle={handle} state={}",
                        self.boot,
                        file_diagnostics::subscription_state_str(state)
                    );
                }
                if cleared != 0 {
                    if cleared & QUEUE_REJECT_ITEMS != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_BYTES != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_OVERSIZE != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                        );
                    }
                }
            }
            Err((reject, message)) => {
                let cause = match reject {
                    QueueReject::Closed => "queue_closed",
                    QueueReject::Items { limit } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery limit={limit} requested=1",
                                self.boot, application.name
                            ),
                        );
                        "queue_items_exhausted"
                    }
                    QueueReject::Bytes {
                        used,
                        limit,
                        requested,
                    } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery used={used} limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        "queue_bytes_exhausted"
                    }
                    QueueReject::SingleItemTooLarge { limit, requested } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                            format_args!(
                                "boot={} session={app} app={} stage=event_delivery limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        "single_item_too_large"
                    }
                };
                self.metrics
                    .inc_shard(metric_shard, "session_queue_failure");
                if self.mark_session_failed(application)
                    && let ServerMessage::Event(event) = *message
                {
                    log::warn!(
                        target: "runtime.delivery",
                        "boot={} app={app} name={} action=disconnect reason={cause} {}",
                        self.boot,
                        application.name,
                        file_diagnostics::event_identity(&event)
                    );
                }
            }
        }
    }

    pub(crate) fn record_failure_on_shard(
        &self,
        metric_shard: usize,
        kind: &'static str,
        details: serde_json::Value,
    ) {
        static FAILURE_RATE: someipx_observability::KeyedRateLimiter<8> =
            someipx_observability::KeyedRateLimiter::protocol();
        self.metrics.inc_shard(metric_shard, kind);
        let slot = match kind {
            "call_failures" => 0,
            "subscription_failures" => 1,
            "delivery_failures" => 2,
            _ => 3,
        };
        let formatted = FAILURE_RATE.check(slot).map(|suppressed| {
            (
                file_diagnostics::fmt_failure_kv(self.boot, kind, &details),
                suppressed,
            )
        });
        let event = serde_json::json!({
            "unix_millis": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            "boot": self.boot,
            "kind": kind,
            "details": details,
        });
        {
            let mut history = self.recent_failures.lock();
            if history.len() == 64 {
                history.pop_front();
            }
            history.push_back(event);
        }
        if let Some((formatted, suppressed)) = formatted {
            log::warn!(
                target: "runtime.failure",
                "{formatted}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn deliver_result_to_with_permit(
        &self,
        metric_shard: usize,
        application: &Arc<SessionRecord>,
        id: u64,
        mut result: Result<Reply, Error>,
        site: Option<&CallSite>,
        registered_handler: Option<serde_json::Value>,
        mut stage: &'static str,
        mut snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        let app = application.id();
        loop {
            let reason = result.as_ref().err().and_then(crate::Runtime::call_reason);
            let code = result.as_ref().err().map(|e| e.code.clone());
            let response = match &result {
                Ok(Reply::Response { return_code, .. }) => Some(*return_code),
                _ => None,
            };
            match self.try_send_to_with_permit(
                metric_shard,
                application,
                ServerMessage::Result { id, result },
                snapshot_permit.take(),
            ) {
                Ok(()) => {
                    if let Some(site) = site
                        && site.trace_id != 0
                    {
                        self.request_trace.local_result_enqueued(site.trace_id);
                    }
                    let counter = match (&code, response) {
                        (Some(ErrorCode::Timeout), _) => Some("timeout"),
                        (Some(ErrorCode::Cancelled), _) => Some("cancelled"),
                        (Some(_), _) => Some("operation_error"),
                        (None, Some(return_code::OK)) => Some("call_success"),
                        (None, Some(_)) => Some("call_error"),
                        _ => None,
                    };
                    if let Some(name) = counter {
                        self.metrics.inc_shard(metric_shard, name);
                    }
                    if code.is_some() || response.is_some_and(|rc| rc != return_code::OK) {
                        if let Some(site) = site {
                            let mut details = serde_json::json!({
                                "app": app,
                                "operation": id,
                                "stage": stage,
                                "error": code,
                                "reason": reason,
                                "return_code": response,
                                "call": site,
                            });
                            if reason == Some("no_handler")
                                && let Some(handler_info) = &registered_handler
                            {
                                details["registered_handler"] = handler_info.clone();
                            }
                            self.record_failure_on_shard(metric_shard, "call_failures", details);
                        } else if stage != "dispatch" {
                            static RESULT_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = RESULT_RATE.check() {
                                let mut msg = format!(
                                    "boot={} app={app} operation={id} stage={stage}",
                                    self.boot
                                );
                                if let Some(c) = &code {
                                    let _ = std::fmt::Write::write_fmt(
                                        &mut msg,
                                        format_args!(" error={c:?}"),
                                    );
                                }
                                if let Some(r) = reason {
                                    let _ = std::fmt::Write::write_fmt(
                                        &mut msg,
                                        format_args!(" reason={r}"),
                                    );
                                }
                                if let Some(rc) = response {
                                    let _ = std::fmt::Write::write_fmt(
                                        &mut msg,
                                        format_args!(" rc=0x{rc:02x}"),
                                    );
                                }
                                log::warn!(
                                    target: "runtime.result",
                                    "{msg}{}",
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        }
                    } else {
                        log::debug!(
                            target: "runtime.result",
                            "app={app} operation={id} result queued"
                        );
                    }
                    return;
                }
                Err(error) if response.is_some() && error.code == ErrorCode::ResourceExhausted => {
                    stage = "response_queue";
                    result = Err(match error.resource_cause {
                        Some(cause) => {
                            Error::resource_exhausted(cause, "response queue byte/item budget")
                        }
                        None => Self::err(error.code, "response queue byte/item budget"),
                    });
                }
                Err(error) => {
                    self.record_failure_on_shard(
                        metric_shard,
                        "undelivered_failures",
                        serde_json::json!({
                            "app": app,
                            "operation": id,
                            "stage": "result_delivery",
                            "error": error.code,
                            "attempted_stage": stage,
                            "result_error": code,
                            "reason": reason,
                            "return_code": response,
                            "call": site,
                        }),
                    );
                    self.mark_session_failed(application);
                    return;
                }
            }
        }
    }

    pub(crate) fn authorize_session_only(
        &self,
        application: &SessionRecord,
        operation: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Result<(), Error> {
        let policy = self.authorizer.read().clone();
        if let Some(policy) = policy {
            let peer = application.peer_identity.read();
            policy.authorize(
                command,
                &AuthorizationContext {
                    application: &application.name,
                    session: application.session,
                    operation_id: operation,
                    peer_identity: peer.as_ref(),
                    request: &context.request,
                },
            )?;
        }
        Ok(())
    }

    pub(crate) fn record_publish_remaining_rejected(
        &self,
        metric_shard: usize,
        app: u64,
        handle: u64,
        err: &Error,
    ) {
        self.metrics
            .inc_shard(metric_shard, "publish_remaining_rejected");
        if let Some(suppressed) = self.publish_remaining_rate.check() {
            log::warn!(
                target: "runtime.event",
                "boot={} app={app} handle={handle} kind=publish_remaining reason=rejected error={:?} message={}{}",
                self.boot,
                err.code,
                err.message,
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    pub(crate) fn session_by_id(&self, app: u64) -> Option<SessionHandle> {
        self.sessions
            .read()
            .apps
            .get(&app)
            .cloned()
            .map(SessionHandle)
    }
}

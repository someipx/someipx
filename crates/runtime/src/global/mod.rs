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
//!   `GlobalState.client_ids`
//! - Level 4: `RuntimeSender::try_send` (non-blocking channel/semaphore operations)

mod quota;
mod session_io;

pub(crate) use quota::{QUOTA_CHUNK_BYTES, QuotaLease, ShardedQuota};

use crate::channel::*;
use crate::client_id::{ClientIdLease, ClientIdPool};
use crate::file_diagnostics::FailureRecord;
use crate::limits::*;
use crate::metrics::{FastMap, RuntimeMetrics};
use crate::routing::OperationContext;
use crate::shard::SHARD_MASK;
use crate::{
    AuthorizationContext, Authorizer, connections, flight_recorder, health, request_trace,
};
use parking_lot::{Mutex, RwLock};
use someipx_ipc::*;
use someipx_observability::resource::{
    KindRejectionTracker, RESOURCE_TARGET, ResourceKind, ResourceReason,
};
use someipx_protocol::call::SessionCallAdmission;
use someipx_protocol::time::MonoTime;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AppRole {
    Local,
    RemoteProxy,
    NetworkIngress,
}

pub(crate) type AdmissionState = SessionCallAdmission;

/// Linear RAII permit for one local session's pending centralized call slot.
/// Holds the `Arc<SessionRecord>` directly so no separate per-session
/// `Arc<AtomicUsize>` heap allocation is required.
#[must_use]
pub(crate) struct PendingCallPermit {
    session: Arc<SessionRecord>,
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
        if checked_release_pending_call_counter(&self.session.session_quota.pending_calls_used)
            .is_err()
        {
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
    pending_calls_used: AtomicUsize,
}

impl SessionQuota {
    pub(crate) fn new(memory: ByteBudget, pending_calls_limit: usize) -> Self {
        Self {
            memory,
            pending_calls_limit,
            pending_calls_used: AtomicUsize::new(0),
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
    pub(crate) name: Arc<str>,
    pub(crate) has_any_e2e: bool,
    pub(crate) tx: RwLock<Option<RuntimeSender>>,
    pub(crate) last_ipc_written_by_shard: [AtomicU64; MAX_REACTORS],
    pub(crate) require_service_tokens: AtomicBool,
    pub(crate) peer_identity: RwLock<Option<someipx_ipc::local_auth::PeerIdentity>>,
    pub(crate) callback_probes: Mutex<VecDeque<u64>>,
    pub(crate) admission: Mutex<AdmissionState>,
    pub(crate) cancel_epoch: AtomicU64,
    pub(crate) config: Option<Arc<someipx_config::ConfigDocument>>,
    pub(crate) call_rejections: KindRejectionTracker,
    pub(crate) field_rejections: KindRejectionTracker,
    pub(crate) queue_rejections: KindRejectionTracker,
    pub(crate) ipc_rejections: KindRejectionTracker,
    pub(crate) alive: AtomicBool,
    pub(crate) touched_shards: AtomicU16,
    pub(crate) marked_failed: AtomicBool,
    pub(crate) cleaned_up: AtomicBool,
    pub(crate) cleaning: AtomicU16,
    pub(crate) closed: tokio::sync::Notify,
}

impl SessionRecord {
    pub(crate) fn try_acquire_pending_call(
        self: &Arc<Self>,
    ) -> Result<PendingCallPermit, (usize, usize)> {
        self.session_quota
            .pending_calls_used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                (current < self.session_quota.pending_calls_limit)
                    .then(|| current.checked_add(1))
                    .flatten()
            })
            .map(|_| PendingCallPermit {
                session: Arc::clone(self),
            })
            .map_err(|actual| (actual, self.session_quota.pending_calls_limit))
    }

    pub(crate) fn record_memory_admission(&self) {
        if self.call_rejections.has_active() {
            self.call_rejections.record_recovery(
                ResourceReason::BytesExhausted,
                RESOURCE_TARGET,
                format_args!(""),
            );
            self.call_rejections.record_recovery(
                ResourceReason::SingleItemTooLarge,
                RESOURCE_TARGET,
                format_args!(""),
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
    ///
    /// Steady-state fast path: all callers hold `Shard[shard]`'s mutex, so once
    /// `bit` is already set and `alive` is still true (Acquire), no `SeqCst`
    /// RMW is needed.
    #[inline]
    pub(crate) fn mark_shard_touched(&self, shard: usize) -> Result<(), Error> {
        let bit = 1u16 << shard;
        if (self.touched_shards.load(Ordering::Relaxed) & bit) != 0
            && self.alive.load(Ordering::Acquire)
        {
            return Ok(());
        }
        self.touched_shards.fetch_or(bit, Ordering::SeqCst);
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

pub(crate) struct SessionTable {
    pub(crate) apps: FastMap<u64, Arc<SessionRecord>>,
    pub(crate) network_sessions: usize,
    pub(crate) next_session_id: u64,
    pub(crate) next_local_client_id: u16,
    pub(crate) rejections: KindRejectionTracker,
}

impl Default for SessionTable {
    fn default() -> Self {
        Self {
            apps: FastMap::default(),
            network_sessions: 0,
            next_session_id: 1,
            next_local_client_id: 1,
            rejections: KindRejectionTracker::new(ResourceKind::DaemonSessions),
        }
    }
}

/// Construction parameters for [`crate::Runtime`]: domain shard count,
/// session and hierarchical byte quotas, registration handle ceiling, and
/// optional monotonic clock source for deterministic virtual-time execution.
pub struct RuntimeConfig {
    pub worker_count: usize,
    pub max_sessions: usize,
    pub max_registrations: usize,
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
            max_registrations: MAX_REGISTRATIONS,
            calls_quota_bytes: CENTRALIZED_CALLS_MEMORY_BYTES,
            max_session_memory_bytes: someipx_config::DEFAULT_MAX_SESSION_MEMORY_BYTES,
            max_session_pending_calls: someipx_config::DEFAULT_MAX_SESSION_PENDING_CALLS,
            quota_chunk_bytes: QUOTA_CHUNK_BYTES,
            clock: None,
        }
    }
}

pub(crate) type DiagnosticsProvider = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

pub(crate) struct GlobalState {
    pub(crate) boot: u64,
    pub(crate) max_sessions: usize,
    pub(crate) max_registrations: usize,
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
    pub(crate) registration_count: AtomicUsize,
    pub(crate) registry_rejections: KindRejectionTracker,
    pub(crate) calls_quota: ShardedQuota,
    pub(crate) discovered_count: AtomicUsize,
    pub(crate) publish_remaining_rate: someipx_observability::RateLimiter,
    pub(crate) request_trace: request_trace::RequestTrace,
    /// `u32::MAX` when no `--include-direct` trace pause is active; otherwise
    /// holds the paused `service_id` (`u32::from(u16)`).
    pub(crate) direct_trace_paused_service: AtomicU32,
    pub(crate) flight_recorder: Arc<flight_recorder::FlightRecorder>,
    pub(crate) health: health::CoreHealth,
    pub(crate) connections: connections::Monitor,
    pub(crate) diagnostics: Mutex<serde_json::Value>,
    pub(crate) diagnostics_provider: RwLock<Option<DiagnosticsProvider>>,
    pub(crate) observer_snapshot_permits: Arc<tokio::sync::Semaphore>,
    pub(crate) app_snapshot_permits: Arc<tokio::sync::Semaphore>,
    pub(crate) recent_failures: Mutex<VecDeque<FailureRecord>>,
    pub(crate) metrics: RuntimeMetrics,
    pub(crate) has_failed_sessions: AtomicBool,
    pub(crate) failed_sessions: Mutex<Vec<SessionHandle>>,
}

impl GlobalState {
    pub(crate) fn with_config(boot: u64, config: &RuntimeConfig) -> Self {
        assert!(
            config.max_sessions > 0
                && config.max_registrations > 0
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
            max_registrations: config.max_registrations,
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
            registration_count: AtomicUsize::new(0),
            registry_rejections: KindRejectionTracker::new(ResourceKind::DaemonRegistry),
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
            health: health::CoreHealth::default(),
            diagnostics: Mutex::new(serde_json::Value::Null),
            diagnostics_provider: RwLock::new(None),
            observer_snapshot_permits: Arc::new(tokio::sync::Semaphore::new(OBSERVER_SLOTS)),
            app_snapshot_permits: Arc::new(tokio::sync::Semaphore::new(APP_SNAPSHOT_SLOTS)),
            recent_failures: Mutex::new(VecDeque::new()),
            metrics: RuntimeMetrics::default(),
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

    pub(crate) fn try_reserve_registration(&self, owner: &SessionRecord) -> Result<(), Error> {
        let mut current = self.registration_count.load(Ordering::Relaxed);
        loop {
            if current >= self.max_registrations {
                self.registry_rejections.record_rejection(
                    ResourceReason::ItemsExhausted,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} session={} app={} stage=registry_alloc used={current} limit={} requested=1",
                        self.boot,
                        owner.id(),
                        owner.name,
                        self.max_registrations
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "registration handle limit",
                ));
            }
            match self.registration_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if self.registry_rejections.has_active() {
                        self.registry_rejections.record_recovery(
                            ResourceReason::ItemsExhausted,
                            RESOURCE_TARGET,
                            format_args!(""),
                        );
                    }
                    return Ok(());
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(crate) fn release_registrations(&self, count: usize) {
        if count == 0 {
            return;
        }
        let res =
            self.registration_count
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    current.checked_sub(count)
                });
        debug_assert!(
            res.is_ok(),
            "registration_count underflow on release({count})"
        );
        if res.is_ok() && self.registry_rejections.has_active() {
            self.registry_rejections.record_recovery(
                ResourceReason::ItemsExhausted,
                RESOURCE_TARGET,
                format_args!(""),
            );
        }
    }

    #[inline]
    pub(crate) fn registrations_used(&self) -> usize {
        self.registration_count.load(Ordering::Acquire)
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

    pub(crate) fn session_by_id(&self, app: u64) -> Option<SessionHandle> {
        self.sessions
            .read()
            .apps
            .get(&app)
            .cloned()
            .map(SessionHandle)
    }
}

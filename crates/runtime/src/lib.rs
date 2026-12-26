//! Core SOME/IP runtime state machine: domain-sharded execution, lock-free
//! session handles, direct-grant coordination, and bounded diagnostics.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.

mod channel;
mod client_id;
pub mod connections;
pub mod direct;
mod file_diagnostics;
pub mod flight_recorder;
mod global;
pub mod health;
pub mod limits;
mod metrics;
mod registry;
pub mod request_trace;
mod routing;
mod service_state;
mod shard;
mod snapshot;

pub use channel::{
    QueuedMessage, RuntimeLaneReceiver, RuntimeReceiver, RuntimeSender, runtime_channel,
};
pub use client_id::{ClientIdLease, ClientIdPool, client_id_quarantine};
pub use global::{RuntimeConfig, SessionHandle};
pub use metrics::FastBuildHasher;
pub use service_state::{NetworkPublication, PublicationValidity};
pub use snapshot::{QuotaInspection, RuntimeInspection, ShardInspection, SnapshotData};

#[cfg(test)]
use channel::*;
#[cfg(test)]
use client_id::ClientIds;
use global::{AppRole, GlobalState, SessionRecord};
use limits::*;
use parking_lot::Mutex;
pub(crate) use registry::Resource;
#[cfg(test)]
pub(crate) use routing::{CallSite, Pending};
#[cfg(test)]
pub(crate) use service_state::PublicationQueue;
use shard::{DomainShard, ShardSlot};
use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
#[cfg(test)]
use someipx_wire::protocol::{message_type, return_code};
#[cfg(test)]
use std::time::Instant;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// Role of a daemon-managed background thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonThreadRole {
    Reactor,
    Configuration,
}

/// Metadata passed to the daemon thread-start hook when a worker thread starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonThreadStartInfo<'a> {
    pub role: DaemonThreadRole,
    pub index: usize,
    pub name: &'a str,
}

/// Optional callback invoked once on each newly spawned daemon worker thread.
pub type DaemonThreadStartHook = Arc<dyn Fn(DaemonThreadStartInfo<'_>) + Send + Sync + 'static>;

static DAEMON_THREAD_START_HOOK: Mutex<Option<DaemonThreadStartHook>> = Mutex::new(None);

/// Install or clear the optional daemon thread-start hook.
pub fn set_thread_start_hook(hook: Option<DaemonThreadStartHook>) {
    *DAEMON_THREAD_START_HOOK.lock() = hook;
}

/// Invoke the installed daemon thread-start hook, isolating panics from worker startup.
pub fn invoke_thread_start_hook(role: DaemonThreadRole, index: usize, name: &str) {
    let hook = DAEMON_THREAD_START_HOOK.lock().clone();
    if let Some(hook) = hook
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook(DaemonThreadStartInfo { role, index, name });
        }))
        .is_err()
    {
        log::warn!(
            target: "runtime.lifecycle",
            "reason=thread_start_hook_panic role={role:?} index={index}"
        );
    }
}

/// Trusted operation details supplied by the daemon, never by an IPC payload.
pub struct AuthorizationContext<'a> {
    pub application: &'a str,
    pub session: Session,
    pub operation_id: u64,
    /// Kernel-verified local IPC peer identity, when available.
    pub peer_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    /// The exact context delivered to the method handler.
    pub request: &'a RequestContext,
}

/// Member eligible for local direct (`socketpair`) bypass authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectMember {
    Method { id: u16, fire_and_forget: bool },
    Event { id: u16, subscription: u64 },
}

/// Trusted peer and member context supplied when deciding whether to issue a
/// local direct (`socketpair`) grant.
pub struct DirectGrantContext<'a> {
    pub caller_application: &'a str,
    pub caller_session: Session,
    pub caller_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub provider_application: &'a str,
    pub provider_session: Session,
    pub provider_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub service: &'a ServiceKey,
    pub minor: u32,
    pub member: DirectMember,
}

/// Snapshot of an active direct grant passed to revocation predicates.
pub struct DirectGrantInfo<'a> {
    pub key: GrantKey,
    pub generation: u64,
    pub caller_session: Session,
    pub caller_application: &'a str,
    pub caller_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub provider_session: Session,
    pub provider_application: &'a str,
    pub provider_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub service: &'a ServiceKey,
    pub methods: &'a [u16],
    pub subscription: Option<u64>,
}

/// Synchronous embedding authorization policy.
pub trait Authorizer: Send + Sync {
    fn authorize(&self, command: &Command, context: &AuthorizationContext<'_>)
    -> Result<(), Error>;

    /// Authorize issuing a local direct (`socketpair`) grant for one member.
    /// Defaults to fail-closed so traffic remains on the centralized path.
    fn authorize_direct(&self, _context: &DirectGrantContext<'_>) -> Result<(), Error> {
        Err(Error::new(
            ErrorCode::NotOwner,
            "direct channel denied by default authorizer policy",
        ))
    }
}

/// Domain-sharded SOME/IP runtime state machine. All public entry points take
/// `&self` and synchronize exclusively on fine-grained shard or leaf locks.
/// RAII handle for an active request latency trace window. When `include_direct`
/// is enabled, finishing or dropping this window automatically lifts the direct
/// method pause for the target service and re-proposes direct channels.
pub struct RuntimeTraceWindow {
    window: Option<request_trace::TraceWindow>,
    direct_pause: Option<(Arc<Runtime>, u16, u16)>,
}

impl RuntimeTraceWindow {
    pub fn finish(mut self) -> serde_json::Value {
        if let Some((runtime, service_id, method)) = self.direct_pause.take() {
            runtime.resume_direct_after_trace(service_id, method);
        }
        self.window
            .take()
            .expect("trace window finished once")
            .finish()
    }
}

impl Drop for RuntimeTraceWindow {
    fn drop(&mut self) {
        if let Some((runtime, service_id, method)) = self.direct_pause.take() {
            runtime.resume_direct_after_trace(service_id, method);
        }
        let _ = self.window.take();
    }
}

pub struct Runtime {
    pub(crate) global: Arc<GlobalState>,
    pub(crate) shards: Box<[ShardSlot]>,
}

impl Runtime {
    /// Construct a single-shard runtime (`W = 1`).
    pub fn new(boot: u64) -> Self {
        Self::with_shards(boot, 1)
    }

    /// Construct a runtime with `worker_count` domain shards (`1..=MAX_REACTORS`).
    pub fn with_shards(boot: u64, worker_count: usize) -> Self {
        Self::with_config(
            boot,
            RuntimeConfig {
                worker_count,
                ..RuntimeConfig::default()
            },
        )
    }

    /// Construct a runtime with explicit shard count, hierarchical byte quotas,
    /// and optional monotonic clock source.
    pub fn with_config(boot: u64, config: RuntimeConfig) -> Self {
        assert!(
            (1..=MAX_REACTORS).contains(&config.worker_count),
            "worker_count must be in 1..={MAX_REACTORS}"
        );
        let global = Arc::new(GlobalState::with_config(boot, &config));
        let shards = (0..config.worker_count)
            .map(|s| ShardSlot::new(s as u8))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self { global, shards }
    }

    #[inline]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline]
    pub fn shard_for_domain(&self, domain: &str) -> usize {
        someipx_config::domain_worker(domain, self.shards.len())
    }

    #[inline]
    pub fn is_stopping(&self) -> bool {
        self.global.is_stopping()
    }

    /// Returns true when the runtime is not stopping and every registered
    /// critical task is `Running` with fresh reactor heartbeats.
    #[inline]
    pub fn core_ready(&self) -> bool {
        !self.global.is_stopping() && self.global.health.lock().ready()
    }

    #[inline]
    pub fn max_sessions(&self) -> usize {
        self.global.max_sessions
    }

    #[inline]
    pub fn max_session_memory_bytes(&self) -> usize {
        self.global.max_session_memory_bytes
    }

    #[inline]
    pub fn max_session_pending_calls(&self) -> usize {
        self.global.max_session_pending_calls
    }

    #[inline]
    pub fn boot(&self) -> u64 {
        self.global.boot
    }

    #[inline]
    pub fn request_trace(&self) -> &request_trace::RequestTrace {
        &self.global.request_trace
    }

    /// Start a bounded request latency trace window. When `include_direct` is
    /// true, local method direct-IPC grants for `service_id` are temporarily
    /// revoked and paused for the duration of the window so local calls flow
    /// through centralized tracing, and automatically restored when the
    /// returned [`RuntimeTraceWindow`] finishes or is dropped.
    pub fn start_request_trace(
        self: &Arc<Self>,
        service_id: u16,
        method: u16,
        seconds: u16,
        include_direct: bool,
    ) -> Result<RuntimeTraceWindow, Error> {
        let window = self
            .global
            .request_trace
            .start(service_id, method, seconds)?;
        if !include_direct {
            return Ok(RuntimeTraceWindow {
                window: Some(window),
                direct_pause: None,
            });
        }
        self.global
            .direct_trace_paused_service
            .store(u32::from(service_id), Ordering::Release);
        let mut total_drained = 0usize;
        for slot in &self.shards {
            let mut shard = slot.lock();
            total_drained += shard.drain_grants_matching(
                &self.global,
                |g| g.service.service_id == service_id && g.subscription.is_none(),
                "trace --include-direct",
            );
        }
        self.global.flight_recorder.record(
            "direct",
            "trace_pause",
            None,
            Some(service_id),
            None,
            format!("method=0x{method:04x} seconds={seconds} revoked_grants={total_drained}"),
        );
        log::info!(
            target: "runtime.direct",
            "boot={} event=trace_pause svc=0x{service_id:04x} method=0x{method:04x} seconds={seconds} revoked_grants={total_drained}",
            self.global.boot
        );
        Ok(RuntimeTraceWindow {
            window: Some(window),
            direct_pause: Some((Arc::clone(self), service_id, method)),
        })
    }

    fn resume_direct_after_trace(&self, service_id: u16, method: u16) {
        if self
            .global
            .direct_trace_paused_service
            .compare_exchange(
                u32::from(service_id),
                u32::MAX,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        let mut plans = Vec::new();
        for slot in &self.shards {
            let mut shard = slot.lock();
            let services: Vec<ServiceKey> = shard
                .local_offers
                .keys()
                .filter(|s| s.service_id == service_id)
                .cloned()
                .collect();
            for service in services {
                shard.maybe_propose_direct_for_service(&self.global, &service, &mut plans);
            }
        }
        let restored = plans.len();
        for plan in plans {
            let pair = plan.socket_pair();
            self.finish_direct_attachment(plan, pair);
        }
        self.global.flight_recorder.record(
            "direct",
            "trace_resume",
            None,
            Some(service_id),
            None,
            format!("method=0x{method:04x} restored_grants={restored}"),
        );
        log::info!(
            target: "runtime.direct",
            "boot={} event=trace_resume svc=0x{service_id:04x} method=0x{method:04x} restored_grants={restored}",
            self.global.boot
        );
    }

    #[inline]
    pub fn flight_recorder(&self) -> &Arc<flight_recorder::FlightRecorder> {
        &self.global.flight_recorder
    }

    pub fn record_flight_event(
        &self,
        category: &'static str,
        event: &'static str,
        domain: Option<&str>,
        service_id: Option<u16>,
        instance_id: Option<u16>,
        detail: impl AsRef<str>,
    ) {
        self.global.flight_recorder.record(
            category,
            event,
            domain,
            service_id,
            instance_id,
            detail,
        );
    }

    pub fn observer_flight_events(
        &self,
        operation: u64,
        peer: Option<&someipx_ipc::local_auth::PeerIdentity>,
        domain: Option<String>,
        category: Option<String>,
        limit: u16,
    ) -> Result<someipx_ipc::Reply, someipx_ipc::Error> {
        if let Some(ref d) = domain
            && (d.is_empty() || d.len() > 128)
        {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "invalid domain filter",
            ));
        }
        if let Some(ref c) = category
            && !flight_recorder::valid_category(c)
        {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "invalid flight event category filter",
            ));
        }
        let command = Command::FlightEvents {
            domain: domain.clone(),
            category: category.clone(),
            limit,
        };
        self.authorize_observer(operation, &command, peer)?;
        let cap = if limit == 0 {
            flight_recorder::FLIGHT_RECORDER_CAPACITY
        } else {
            usize::from(limit).min(flight_recorder::FLIGHT_RECORDER_CAPACITY)
        };
        Ok(Reply::Snapshot {
            value: self.global.flight_recorder.export(
                self.global.boot,
                domain.as_deref(),
                category.as_deref(),
                cap,
            ),
        })
    }

    pub fn control_changes_for_shard(&self, shard: usize) -> tokio::sync::watch::Receiver<u64> {
        self.shards[shard].control_revision.subscribe()
    }

    pub fn control_changes_for_domain(&self, domain: &str) -> tokio::sync::watch::Receiver<u64> {
        self.control_changes_for_shard(self.shard_for_domain(domain))
    }

    pub fn connections(&self) -> connections::Monitor {
        self.global.connections.clone()
    }

    pub fn client_id_pool(&self) -> Arc<ClientIdPool> {
        Arc::clone(&self.global.client_ids)
    }

    pub fn expect_task(&self, worker: usize, component: &'static str, heartbeat: bool) {
        self.global
            .health
            .lock()
            .expect(worker, component, heartbeat);
    }

    pub fn task_state(&self, worker: usize, component: &'static str, state: health::TaskState) {
        self.global.health.lock().update(worker, component, state);
    }

    pub fn observe_scheduler_lag(&self, lag: Duration) {
        let micros = lag.as_micros().min(u64::MAX as u128) as u64;
        self.global
            .scheduler_samples
            .fetch_add(1, Ordering::Relaxed);
        self.global
            .scheduler_max_us
            .fetch_max(micros, Ordering::Relaxed);
        if lag > Duration::from_millis(10) {
            self.global
                .scheduler_over_10ms
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Aggregate real-time per-shard lock telemetry without locking any shard.
    pub fn runtime_lock_metrics(&self) -> serde_json::Value {
        let (mut total_calls, mut total_contended, mut total_wait, mut total_hold) =
            (0u64, 0u64, 0u64, 0u64);
        let mut shards = Vec::with_capacity(self.shards.len());
        for (s, slot) in self.shards.iter().enumerate() {
            let calls = slot.counters.calls.load(Ordering::Relaxed);
            let contended = slot.counters.contended.load(Ordering::Relaxed);
            let wait = slot.counters.wait_ns.load(Ordering::Relaxed);
            let hold = slot.counters.hold_ns.load(Ordering::Relaxed);
            total_calls = total_calls.saturating_add(calls);
            total_contended = total_contended.saturating_add(contended);
            total_wait = total_wait.saturating_add(wait);
            total_hold = total_hold.saturating_add(hold);
            shards.push(serde_json::json!({
                "shard": s,
                "lock_calls": calls,
                "lock_contended": contended,
                "lock_wait_ns": wait,
                "lock_hold_ns": hold,
            }));
        }
        serde_json::json!({
            "lock_calls": total_calls,
            "lock_contended": total_contended,
            "lock_wait_ns": total_wait,
            "lock_hold_ns": total_hold,
            "shards": shards,
        })
    }

    pub(crate) fn json_encoded_len(value: &serde_json::Value) -> Option<usize> {
        struct CountingWriter(usize);
        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 = self.0.saturating_add(buf.len());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, value).ok()?;
        Some(counter.0)
    }

    fn refresh_diagnostics_projection(state: &mut global::DiagnosticsState) {
        let size = Self::json_encoded_len(&state.raw).unwrap_or(usize::MAX);
        let projected = if size <= DIAGNOSTIC_BYTES {
            state.raw.clone()
        } else {
            static TRUNC_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = TRUNC_RATE.check() {
                log::warn!(
                    target: "runtime.diagnostics",
                    "event=diagnostics_truncated encoded_bytes={size} limit={DIAGNOSTIC_BYTES}{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
            serde_json::json!({"truncated": true, "encoded_bytes": size})
        };
        state.projected = Arc::new(projected);
    }

    pub fn try_acquire_observer_snapshot_permit(
        &self,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.global
            .observer_snapshot_permits
            .clone()
            .try_acquire_owned()
            .ok()
    }

    pub fn try_acquire_app_snapshot_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.global
            .app_snapshot_permits
            .clone()
            .try_acquire_owned()
            .ok()
    }

    pub fn update_diagnostics(&self, fields: serde_json::Value) {
        let mut state = self.global.diagnostics.lock();
        if let serde_json::Value::Object(entries) = fields {
            if !state.raw.is_object() {
                state.raw = serde_json::Value::Object(serde_json::Map::new());
            }
            let target = state
                .raw
                .as_object_mut()
                .expect("diagnostics initialized as JSON object");
            for (key, value) in entries {
                target.insert(key, value);
            }
        } else {
            state.raw = fields;
        }
        Self::refresh_diagnostics_projection(&mut state);
    }

    pub fn set_sd_diagnostics(&self, domain: &str, status: Option<serde_json::Value>) {
        let mut state = self.global.diagnostics.lock();
        if !state.raw.is_object() {
            if status.is_none() {
                return;
            }
            state.raw = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(status) = status {
            if state.raw.get("sd").is_none() {
                state.raw["sd"] = serde_json::json!({});
            }
            state.raw["sd"][domain] = status;
        } else if let Some(domains) = state
            .raw
            .get_mut("sd")
            .and_then(serde_json::Value::as_object_mut)
        {
            domains.remove(domain);
            if domains.is_empty() {
                state.raw.as_object_mut().unwrap().remove("sd");
            }
        }
        Self::refresh_diagnostics_projection(&mut state);
    }

    /// Atomically replace the embedding authorization policy, bump `authorizer_gen`,
    /// and revalidate all active direct grants across shards sequentially.
    pub fn set_authorizer(&self, authorizer: Box<dyn Authorizer>) {
        let _serial = self.global.authorizer_update_mu.lock();
        {
            let arc: Arc<dyn Authorizer> = Arc::from(authorizer);
            *self.global.authorizer.write() = Some(arc);
            self.global.authorizer_gen.fetch_add(1, Ordering::SeqCst);
        }
        for slot in &self.shards {
            let mut shard = slot.lock();
            let _ = shard.current_authorizer(&self.global);
            shard.revalidate_direct_grants(&self.global, "authorizer updated");
        }
    }

    pub fn set_peer_identity(
        &self,
        session: &SessionHandle,
        identity: someipx_ipc::local_auth::PeerIdentity,
    ) {
        session.set_peer_identity(identity);
    }

    pub fn attach(&self, name: String, tx: RuntimeSender) -> Result<SessionHandle, Error> {
        self.global
            .attach_session(name, tx, AppRole::Local, None, None)
    }

    pub fn attach_network(&self, name: String, tx: RuntimeSender) -> Result<SessionHandle, Error> {
        self.global
            .attach_session(name, tx, AppRole::NetworkIngress, None, None)
    }

    pub fn attach_configured(
        &self,
        name: String,
        tx: RuntimeSender,
        document: &someipx_config::ConfigDocument,
    ) -> Result<SessionHandle, Error> {
        self.global
            .attach_session(name, tx, AppRole::Local, Some(document.clone()), None)
    }

    pub fn attach_remote_proxy(
        &self,
        name: String,
        tx: RuntimeSender,
        document: &someipx_config::ConfigDocument,
        period: u64,
    ) -> Result<SessionHandle, Error> {
        let [interface] = document.services.as_slice() else {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "remote proxy requires one service",
            ));
        };
        let service = ServiceKey {
            domain: interface.domain.clone(),
            service_id: interface.service_id,
            instance_id: interface.instance_id,
            major: interface.major,
        };
        let shard_idx = self.shard_for_domain(&service.domain);
        // Hold Shard[s] (Level 1) while validating `period` and inserting into
        // `sessions.write()` (Level 2) so `period` cannot roll over mid-attach.
        let mut shard = self.shards[shard_idx].lock();
        shard.refresh_service_interests(&self.global);
        if shard.service_interests.get(&service) != Some(&period) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        self.global.attach_session(
            name,
            tx,
            AppRole::RemoteProxy,
            Some(document.clone()),
            Some((service, period)),
        )
    }

    pub fn disconnect(&self, session: &SessionHandle) {
        self.disconnect_with_reason(session, TerminationReason::GracefulShutdown);
    }

    /// Dekker-ordered multi-shard session teardown:
    /// 1. `session.alive.store(false, SeqCst)`
    /// 2. `touched_shards.load(SeqCst)`
    /// 3. Lock and release each touched `Shard[s]` sequentially to clean resources,
    ///    pending calls, and direct grants and broadcast service state updates.
    /// 4. Lock `sessions.write()` (Level 2) to remove the session and name reservation,
    ///    then drop the outbound `RuntimeSender` and E2E Client ID leases.
    pub fn disconnect_with_reason(&self, session: &SessionHandle, reason: TerminationReason) {
        let record = &session.0;
        record.alive.store(false, Ordering::SeqCst);
        let _serial = record.disconnect_mu.lock();
        if record.cleaned_up.load(Ordering::Acquire) {
            return;
        }
        let mask = record.touched_shards.load(Ordering::SeqCst);
        for s in 0..self.shards.len() {
            if (mask & (1u16 << s)) != 0 {
                let mut shard = self.shards[s].lock();
                shard.cleanup_disconnected_session(&self.global, record, reason);
            }
        }
        let app_id = record.id();
        let removed = {
            let mut table = self.global.sessions.write();
            let removed = table.apps.remove(&app_id);
            if removed
                .as_ref()
                .is_some_and(|a| a.role == AppRole::NetworkIngress)
            {
                table.network_sessions = table.network_sessions.saturating_sub(1);
            }
            removed
        };
        if let Some(a) = &removed {
            if a.role == AppRole::Local {
                self.global.flight_recorder.record(
                    "session",
                    "disconnected",
                    None,
                    None,
                    None,
                    format!("session={app_id} name={} reason={reason:?}", a.name),
                );
            }
            log::info!(
                target: "runtime.session",
                "application disconnected session={app_id} name={} role={} reason={reason:?} boot={}",
                a.name,
                file_diagnostics::app_role_str(a.role),
                self.global.boot
            );
        }
        record.tx.write().take();
        record.e2e_client_ids.write().clear();
        record.cleaned_up.store(true, Ordering::Release);
    }

    pub fn shutdown(&self) {
        if self.global.stopping.swap(true, Ordering::AcqRel) {
            return;
        }
        let app_count = self.global.sessions.read().apps.len();
        let (mut pending_total, mut resource_total) = (0usize, 0usize);
        for slot in &self.shards {
            let shard = slot.lock();
            pending_total += shard.calls.len();
            resource_total += shard.resources.len();
        }
        log::info!(
            target: "runtime.lifecycle",
            "shutdown started boot={} applications={app_count} pending_calls={pending_total} resources={resource_total}",
            self.global.boot
        );
        // Deliver direct revocations and pending call terminals before closing
        // any session so peers observe DirectDetach before control EOF.
        for slot in &self.shards {
            let mut shard = slot.lock();
            shard.revoke_grants_matching(&self.global, |_| true, "daemon stopping");
            let tokens: Vec<_> = shard.calls.keys().copied().collect();
            for token in tokens {
                if let Some(pending) = shard.remove_call(&self.global, token) {
                    shard.finish_call(
                        &self.global,
                        &pending,
                        Err(GlobalState::err(
                            ErrorCode::Disconnected,
                            "daemon stopping; execution may have occurred",
                        )),
                        "lifecycle",
                    );
                }
            }
            let released = shard.network_publications.clear();
            if released > 0 {
                shard
                    .calls_lease
                    .release(&self.global.calls_quota, released);
            }
        }
        let handles: Vec<SessionHandle> = self
            .global
            .sessions
            .read()
            .apps
            .values()
            .cloned()
            .map(SessionHandle)
            .collect();
        for handle in handles {
            self.global.event_to(
                MAX_REACTORS,
                &handle.0,
                Event::Closed {
                    reason: GlobalState::err(ErrorCode::Disconnected, "daemon stopping"),
                },
            );
            self.disconnect(&handle);
        }
        let _ = self.global.take_failed_sessions();
    }
}

impl DomainShard {
    pub(crate) fn cleanup_disconnected_session(
        &mut self,
        global: &GlobalState,
        disconnected: &SessionRecord,
        reason: TerminationReason,
    ) {
        let app = disconnected.id();
        let shard_idx = self.shard_index();
        self.handle_direct_disconnect(global, app, reason);
        let mut removed_handles = Vec::new();
        let mut affected = Vec::new();
        for (&handle, r) in &self.resources {
            if r.owner.id() == app {
                removed_handles.push(handle);
                if let Resource::Provide(s) = &r.resource {
                    affected.push(s.clone());
                }
            }
        }
        let had_registry_release = !removed_handles.is_empty();
        for handle in removed_handles {
            if let Some(r) = self.resources.remove(&handle) {
                self.registry_lease
                    .release(&global.registry_quota, r.charged_bytes);
                self.unindex_resource(handle, &r.owner, &r.resource);
                r.resource
                    .log_change(global.boot, app, handle, "session_ended");
            }
        }
        if had_registry_release && global.registry_rejections.has_active() {
            global
                .registry_rejections
                .record_recovered(ResourceKind::DaemonRegistry, ResourceReason::BytesExhausted);
        }
        self.access_tokens
            .retain(|handle, _| self.resources.contains_key(handle));
        self.access_children.retain(|handle, parent| {
            self.resources.contains_key(handle) && self.access_tokens.contains_key(parent)
        });
        self.invalidate_changed_access(global);
        self.network_active
            .retain(|h, _| self.resources.contains_key(h));
        self.subscription_states
            .retain(|h, _| self.resources.contains_key(h));
        self.local_subscription_periods
            .retain(|h, _| self.resources.contains_key(h));

        let ids: Vec<_> = self
            .calls
            .iter()
            .filter(|(_, p)| p.caller.id() == app || p.handler.id() == app)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(mut p) = self.remove_call(global, id) {
                if p.caller.id() == app {
                    if p.site.progress.last_confirmed == "handler_queue"
                        && p.handler.wrote_ipc(p.site.trace_id)
                    {
                        p.site.progress.last_confirmed = "handler_ipc_write_complete";
                    }
                    global.record_failure_on_shard(
                        shard_idx,
                        "abandoned_calls",
                        serde_json::json!({
                            "app": app,
                            "operation": p.operation,
                            "stage": "lifecycle",
                            "reason": "caller_disconnected",
                            "call": p.site,
                        }),
                    );
                    continue;
                }
                if p.handler.id() == app
                    && p.site.progress.last_confirmed == "handler_queue"
                    && disconnected.wrote_ipc(p.site.trace_id)
                {
                    p.site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                self.finish_call(
                    global,
                    &p,
                    Err(GlobalState::err(
                        ErrorCode::Disconnected,
                        "handler disconnected; execution may have occurred",
                    )),
                    "lifecycle",
                );
            }
        }
        for s in affected {
            self.notify_service(global, &s);
        }
        self.refresh_service_interests(global);
        self.notify_control();
    }
}

#[cfg(test)]
impl Runtime {
    pub(crate) fn test_sole_shard(&self) -> shard::ShardGuard<'_> {
        self.shards[0].lock()
    }

    pub(crate) fn test_shard(&self, index: usize) -> shard::ShardGuard<'_> {
        self.shards[index].lock()
    }

    pub(crate) fn test_shard_for_domain(&self, domain: &str) -> shard::ShardGuard<'_> {
        self.shards[self.shard_for_domain(domain)].lock()
    }

    pub(crate) fn ready(&self, s: &ServiceKey) -> bool {
        self.test_shard_for_domain(&s.domain).ready(&self.global, s)
    }

    pub(crate) fn available(&self, s: &ServiceKey) -> bool {
        self.test_shard_for_domain(&s.domain).available(s)
    }

    pub(crate) fn local_available(&self, s: &ServiceKey) -> bool {
        self.test_shard_for_domain(&s.domain).local_available(s)
    }

    pub(crate) fn provider_generation(&self, s: &ServiceKey) -> u64 {
        self.test_shard_for_domain(&s.domain).provider_generation(s)
    }

    pub(crate) fn owns_event(&self, s: &ServiceKey, e: u16) -> bool {
        self.test_shard_for_domain(&s.domain).owns_event(s, e)
    }

    pub(crate) fn service_minor(&self, s: &ServiceKey) -> Option<u32> {
        self.test_shard_for_domain(&s.domain)
            .service_minor(&self.global, s)
    }

    pub(crate) fn notify_service(&self, s: &ServiceKey) {
        self.test_shard_for_domain(&s.domain)
            .notify_service(&self.global, s);
    }

    pub(crate) fn publication_validity(
        &self,
        publisher: u64,
        s: &ServiceKey,
    ) -> PublicationValidity {
        self.test_shard_for_domain(&s.domain)
            .publication_validity(publisher, s)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish(
        &self,
        publisher: u64,
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deliver_local: bool,
        delivered: &[u64],
    ) {
        self.test_shard_for_domain(&s.domain).publish(
            &self.global,
            publisher,
            s,
            event,
            wire_prefix,
            payload,
            deliver_local,
            delivered,
            0,
            None,
        );
    }

    pub(crate) fn try_send(
        &self,
        session: &SessionHandle,
        message: ServerMessage,
    ) -> Result<(), Error> {
        self.global.try_send_to(MAX_REACTORS, &session.0, message)
    }
}

#[cfg(test)]
#[path = "internal_tests/runtime_lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/runtime_payload_budget_tests.rs"]
mod payload_budget_tests;

#[cfg(test)]
#[path = "internal_tests/runtime_rejected_frame_tests.rs"]
mod rejected_frame_tests;

#[cfg(test)]
#[path = "internal_tests/multi_shard_tests.rs"]
mod multi_shard_tests;

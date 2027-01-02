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
mod owner;
pub use owner::ShardDriver;
mod policy;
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
pub use file_diagnostics::SubscriptionFailure;
pub use global::{RuntimeConfig, SessionHandle};
pub use metrics::FastBuildHasher;
pub use policy::{
    AuthorizationContext, Authorizer, DaemonThreadRole, DaemonThreadStartHook,
    DaemonThreadStartInfo, DirectGrantContext, DirectGrantInfo, DirectMember, RuntimeTraceWindow,
    invoke_thread_start_hook, set_thread_start_hook,
};
pub use service_state::{NetworkPublication, PublicationValidity};
pub use snapshot::{QuotaInspection, RuntimeInspection, ShardInspection, SnapshotData};

#[cfg(test)]
use channel::*;
use global::{AppRole, GlobalState, SessionRecord};
use limits::*;
#[cfg(test)]
pub(crate) use routing::{CallSite, PendingCallResources};
#[cfg(test)]
pub(crate) use service_state::PublicationQueue;
use shard::ShardSlot;
use someipx_ipc::*;
use someipx_protocol::id::RemoteInterestPeriod;
#[cfg(test)]
use someipx_wire::protocol::{message_type, return_code};
#[cfg(test)]
use std::time::Instant;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

/// Domain-sharded SOME/IP runtime state machine. All public entry points take
/// `&self` and synchronize exclusively on fine-grained shard or leaf locks.
pub struct Runtime {
    pub(crate) global: Arc<GlobalState>,
    pub(crate) shards: Box<[ShardSlot]>,
    worker_failed: tokio::sync::Notify,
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
        Self {
            global,
            shards,
            worker_failed: tokio::sync::Notify::new(),
        }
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
        !self.global.is_stopping() && self.global.health.ready()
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

    /// Start a bounded request latency trace window (synchronous control path).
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
        let trace = RuntimeTraceWindow {
            window: Some(window),
            direct_pause: Some((Arc::clone(self), service_id, method)),
        };
        let mut total_revoked = 0;
        for index in 0..self.shards.len() {
            total_revoked += self.control(index, move |rt| {
                rt.shards[index].lock().revoke_direct_scope(
                    &rt.global,
                    someipx_protocol::direct::DirectRevokeScope::ServiceMethodsOnly { service_id },
                    ErrorCode::Cancelled,
                    "trace --include-direct",
                )
            })?;
        }
        self.record_trace_pause(service_id, method, seconds, total_revoked);
        Ok(trace)
    }

    /// Start a bounded request latency trace window asynchronously across shards
    /// without blocking any OS thread.
    pub async fn start_request_trace_async(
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
        let trace = RuntimeTraceWindow {
            window: Some(window),
            direct_pause: Some((Arc::clone(self), service_id, method)),
        };
        let mut total_revoked = 0;
        for index in 0..self.shards.len() {
            total_revoked += self
                .control_async(index, move |rt| {
                    rt.shards[index].lock().revoke_direct_scope(
                        &rt.global,
                        someipx_protocol::direct::DirectRevokeScope::ServiceMethodsOnly {
                            service_id,
                        },
                        ErrorCode::Cancelled,
                        "trace --include-direct",
                    )
                })
                .await?;
        }
        self.record_trace_pause(service_id, method, seconds, total_revoked);
        Ok(trace)
    }

    fn record_trace_pause(&self, service_id: u16, method: u16, seconds: u16, total_revoked: usize) {
        self.global.flight_recorder.record(
            "direct",
            "trace_pause",
            None,
            Some(service_id),
            None,
            format!("method=0x{method:04x} seconds={seconds} revoked_grants={total_revoked}"),
        );
        log::info!(
            target: "runtime.direct",
            "boot={} event=trace_pause svc=0x{service_id:04x} method=0x{method:04x} seconds={seconds} revoked_grants={total_revoked}",
            self.global.boot
        );
    }

    pub(crate) fn resume_direct_after_trace(&self, service_id: u16, method: u16) {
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
        for index in 0..self.shards.len() {
            if let Some(owner) = self.remote_owner(index) {
                owner.submit_background(Box::new(move |rt| {
                    rt.restore_trace_shard(index, service_id);
                }));
            } else {
                self.restore_trace_shard(index, service_id);
            }
        }
        self.global.flight_recorder.record(
            "direct",
            "trace_resume",
            None,
            Some(service_id),
            None,
            format!("method=0x{method:04x}"),
        );
        log::info!(
            target: "runtime.direct",
            "boot={} event=trace_resume svc=0x{service_id:04x} method=0x{method:04x}",
            self.global.boot
        );
    }

    #[inline]
    fn restore_trace_shard(&self, index: usize, service_id: u16) {
        if self.is_stopping() {
            return;
        }
        let mut shard = self.shards[index].lock();
        let services: Vec<_> = shard
            .registry
            .local_offers()
            .filter(|(s, _)| s.service.service == service_id)
            .map(|(s, _)| registry::from_proto_service_ref(s))
            .collect();
        for service in services {
            shard.maybe_propose_direct_for_service(&self.global, &service);
        }
    }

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
        self.global.health.expect(worker, component, heartbeat);
    }

    pub fn task_state(&self, worker: usize, component: &'static str, state: health::TaskState) {
        self.global.health.update(worker, component, state);
    }

    /// Lock-free periodic reactor heartbeat for worker `worker`.
    #[inline]
    pub fn reactor_heartbeat(&self, worker: usize) {
        self.global.health.reactor_heartbeat(worker);
    }

    #[inline]
    pub fn observe_scheduler_lag(&self, lag: Duration) {
        self.global.metrics.observe_scheduler_lag(MAX_REACTORS, lag);
    }

    #[inline]
    pub fn observe_scheduler_lag_on_shard(&self, shard: usize, lag: Duration) {
        self.global.metrics.observe_scheduler_lag(shard, lag);
    }

    /// Aggregate real-time per-shard lock telemetry without locking any shard.
    pub fn runtime_lock_metrics(&self) -> serde_json::Value {
        let (mut total_calls, mut total_contended) = (0u64, 0u64);
        let mut shards = Vec::with_capacity(self.shards.len());
        for (s, slot) in self.shards.iter().enumerate() {
            let calls = slot.counters.calls.load(Ordering::Relaxed);
            let contended = slot.counters.contended.load(Ordering::Relaxed);
            total_calls = total_calls.saturating_add(calls);
            total_contended = total_contended.saturating_add(contended);
            shards.push(serde_json::json!({
                "shard": s,
                "execution": slot.owner.get().map(owner::Mailbox::metrics),
                "lock_calls": calls,
                "lock_contended": contended,
                "lock_wait_ns": 0u64,
                "lock_hold_ns": 0u64,
            }));
        }
        serde_json::json!({
            "consistency": "per_shard",
            "lock_calls": total_calls,
            "lock_contended": total_contended,
            "lock_wait_ns": 0u64,
            "lock_hold_ns": 0u64,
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

    /// Install a lazy provider merged into `diagnostics` only during snapshot capture.
    pub fn set_diagnostics_provider(
        &self,
        provider: Arc<dyn Fn() -> serde_json::Value + Send + Sync>,
    ) {
        *self.global.diagnostics_provider.write() = Some(provider);
    }

    pub fn update_diagnostics(&self, fields: serde_json::Value) {
        let mut raw = self.global.diagnostics.lock();
        if let serde_json::Value::Object(entries) = fields {
            if !raw.is_object() {
                *raw = serde_json::Value::Object(serde_json::Map::new());
            }
            let target = raw
                .as_object_mut()
                .expect("diagnostics initialized as JSON object");
            for (key, value) in entries {
                target.insert(key, value);
            }
        } else {
            *raw = fields;
        }
    }

    pub fn set_sd_diagnostics(&self, domain: &str, status: Option<serde_json::Value>) {
        let mut raw = self.global.diagnostics.lock();
        if !raw.is_object() {
            if status.is_none() {
                return;
            }
            *raw = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(status) = status {
            if raw.get("sd").is_none() {
                raw["sd"] = serde_json::json!({});
            }
            raw["sd"][domain] = status;
        } else if let Some(domains) = raw.get_mut("sd").and_then(serde_json::Value::as_object_mut) {
            domains.remove(domain);
            if domains.is_empty() {
                raw.as_object_mut().unwrap().remove("sd");
            }
        }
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
        for index in 0..self.shards.len() {
            if let Err(error) = self.control(index, move |rt| {
                let mut shard = rt.shards[index].lock();
                let _ = shard.current_authorizer(&rt.global);
                shard.revalidate_direct_grants(&rt.global, "authorizer updated");
            }) {
                log::error!("policy revalidation failed on shard {index}: {error:?}");
            }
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
        if shard
            .registry
            .service_interest(registry::as_service_ref(&service))
            != Some(RemoteInterestPeriod(period))
        {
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

    fn finish_disconnect(&self, record: &Arc<SessionRecord>, reason: TerminationReason) {
        // Return identity resources before a new attach can reuse the name.
        *record.admission.lock() = Default::default();
        record.tx.write().take();
        record.e2e_client_ids.write().clear();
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
        record.cleaned_up.store(true, Ordering::Release);
        record.closed.notify_waiters();
    }

    fn stop_shard(&self, index: usize) {
        let now_mono = self.global.mono_now();
        let mut shard = self.shards[index].lock();
        shard.revoke_direct_scope(
            &self.global,
            someipx_protocol::direct::DirectRevokeScope::All,
            ErrorCode::Cancelled,
            "daemon stopping",
        );
        let terminated = shard.calls.drain_scope(
            someipx_protocol::call::CentralizedCleanupScope::All,
            someipx_protocol::call::TerminalKind::Disconnected,
            now_mono,
        );
        for mut term in terminated {
            shard.release_call_resources(&self.global, &term.record, &mut term.meta, true);
            shard.finish_call(
                &self.global,
                &term.record,
                &term.meta,
                Err(GlobalState::err(
                    ErrorCode::Disconnected,
                    "daemon stopping; execution may have occurred",
                )),
                "lifecycle",
            );
        }
        let released = shard.network_publications.clear();
        if released > 0 {
            shard
                .calls_lease
                .release(&self.global.calls_quota, released);
        }
    }

    pub fn shutdown(&self) {
        if self.global.stopping.swap(true, Ordering::AcqRel) {
            return;
        }
        let app_count = self.global.sessions.read().apps.len();
        log::info!(
            target: "runtime.lifecycle",
            "shutdown started boot={} applications={app_count}",
            self.global.boot
        );
        for index in 0..self.shards.len() {
            if self.control(index, move |rt| rt.stop_shard(index)).is_err() {
                // Only a failed, no-longer-running owner permits supervisor reclamation.
                self.stop_shard(index);
            }
        }
        let mut handles: Vec<SessionHandle> = self
            .global
            .sessions
            .read()
            .apps
            .values()
            .cloned()
            .map(SessionHandle)
            .collect();
        handles.sort_by_key(|h| h.0.id());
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
        self.test_shard_for_domain(&s.domain)
            .registry
            .owns_event(registry::as_service_ref(s), e)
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
#[path = "internal_tests/runtime_lib_tests/mod.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/runtime_payload_budget_tests/mod.rs"]
mod payload_budget_tests;

#[cfg(test)]
#[path = "internal_tests/runtime_rejected_frame_tests.rs"]
mod rejected_frame_tests;

#[cfg(test)]
#[path = "internal_tests/multi_shard_tests/mod.rs"]
mod multi_shard_tests;

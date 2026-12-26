//! Bounded, payload-free diagnostic projection captured sequentially across
//! `sessions.read()` -> `Shard[0..W]` -> global atomic/observation stores.

use crate::channel::SESSION_QUEUE_BYTES;
use crate::global::{AppRole, GlobalState};
use crate::limits::*;
use crate::registry::Resource;
use crate::routing::CallSite;
use crate::shard::decode_shard_id;
use crate::{AuthorizationContext, Runtime};
use someipx_ipc::{ServiceKey, SubscriptionState};
use someipx_observability as logging;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, atomic::Ordering};

fn text(value: &str) -> String {
    value.chars().take(DIAGNOSTIC_TEXT_CHARS).collect()
}

fn key(service: &ServiceKey) -> serde_json::Value {
    serde_json::json!({
        "domain": text(&service.domain),
        "service_id": service.service_id,
        "instance_id": service.instance_id,
        "major": service.major,
    })
}

struct AppSnapshot {
    id: u64,
    name: String,
    generation: u64,
    retained_field_bytes: usize,
    centralized_memory_bytes: usize,
    pending_calls: usize,
}

struct NetworkSessionSnapshot {
    id: u64,
    name: String,
    generation: u64,
}

struct ServiceSnapshot {
    service: ServiceKey,
    discovered: bool,
    local_available: bool,
    raw_transport_ready: bool,
    healthy: bool,
    providers: usize,
    uses: usize,
    domain_online: bool,
}

struct SubscriptionSnapshot {
    handle: u64,
    owner: u64,
    service: ServiceKey,
    events: Vec<u16>,
    events_truncated: usize,
    state: SubscriptionState,
}

struct PendingSnapshot {
    token: u64,
    caller: u64,
    handler: u64,
    operation: u64,
    site: CallSite,
    remaining_ms: u128,
    send_only: bool,
}

/// Captured snapshot fields taken sequentially per shard so JSON materialization
/// happens outside all shard and session locks.
pub struct SnapshotData {
    boot: u64,
    application_count: usize,
    network_session_count: usize,
    resources_count: usize,
    pending_count: usize,
    core_ready: bool,
    stopping: bool,
    health: serde_json::Value,
    connections: serde_json::Value,
    scheduler_samples: u64,
    scheduler_max_us: u64,
    scheduler_over_10ms: u64,
    registry_bytes: usize,
    registry_bytes_limit: usize,
    centralized_calls_bytes: usize,
    centralized_calls_bytes_limit: usize,
    max_sessions: usize,
    max_session_memory_bytes: usize,
    max_session_pending_calls: usize,
    active_grants: usize,
    centralized_calls_forwarded: u64,
    recent_failures: Vec<serde_json::Value>,
    metrics: BTreeMap<String, u64>,
    diagnostics: Arc<serde_json::Value>,
    runtime_lock: serde_json::Value,
    network_publication_queue: usize,
    applications: Vec<AppSnapshot>,
    network_sessions: Vec<NetworkSessionSnapshot>,
    services: Vec<ServiceSnapshot>,
    total_services: usize,
    subscriptions: Vec<SubscriptionSnapshot>,
    total_subscriptions: usize,
    pending: Vec<PendingSnapshot>,
    offline_domains: Vec<String>,
    total_offline_domains: usize,
    paused_domains: Vec<String>,
    total_paused_domains: usize,
}

impl SnapshotData {
    /// Materialize the bounded JSON value outside all runtime locks.
    pub fn into_value(self) -> serde_json::Value {
        let limit = DIAGNOSTIC_OBJECTS;
        let applications: Vec<_> = self
            .applications
            .into_iter()
            .map(|app| {
                serde_json::json!({
                    "id": app.id,
                    "name": text(&app.name),
                    "generation": app.generation,
                    "retained_field_bytes": app.retained_field_bytes,
                    "centralized_memory_bytes": app.centralized_memory_bytes,
                    "pending_calls": app.pending_calls,
                })
            })
            .collect();
        let network_sessions: Vec<_> = self
            .network_sessions
            .into_iter()
            .map(|session| {
                serde_json::json!({
                    "id": session.id,
                    "name": text(&session.name),
                    "generation": session.generation,
                })
            })
            .collect();
        let services: Vec<_> = self
            .services
            .into_iter()
            .map(|service| {
                let transport_ready = service.domain_online
                    && (service.local_available
                        || (service.healthy && service.raw_transport_ready));
                serde_json::json!({
                    "service": key(&service.service),
                    "discovered": service.discovered,
                    "transport_ready": transport_ready,
                    "connection_health": if service.healthy { "healthy" } else { "degraded" },
                    "providers": service.providers,
                    "uses": service.uses,
                    "domain_online": service.domain_online,
                })
            })
            .collect();
        let subscriptions: Vec<_> = self
            .subscriptions
            .into_iter()
            .map(|sub| {
                serde_json::json!({
                    "handle": sub.handle,
                    "owner": sub.owner,
                    "service": key(&sub.service),
                    "events": sub.events,
                    "events_truncated": sub.events_truncated,
                    "state": sub.state,
                })
            })
            .collect();
        let pending: Vec<_> = self
            .pending
            .into_iter()
            .map(|call| {
                serde_json::json!({
                    "token": call.token,
                    "caller": call.caller,
                    "handler": call.handler,
                    "operation": call.operation,
                    "call": call.site,
                    "remaining_ms": call.remaining_ms,
                    "send_only": call.send_only,
                })
            })
            .collect();
        let offline: Vec<_> = self
            .offline_domains
            .into_iter()
            .map(|domain| text(&domain))
            .collect();
        let paused: Vec<_> = self
            .paused_domains
            .into_iter()
            .map(|domain| text(&domain))
            .collect();

        let mut diagnostics = Arc::unwrap_or_clone(self.diagnostics);
        let already_truncated = diagnostics
            .get("truncated")
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if !already_truncated {
            if !diagnostics.is_object() {
                diagnostics = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(obj) = diagnostics.as_object_mut() {
                obj.insert("runtime_lock".into(), self.runtime_lock);
            }
            if let Some(size) = Runtime::json_encoded_len(&diagnostics)
                && size > DIAGNOSTIC_BYTES
            {
                diagnostics = serde_json::json!({"truncated": true, "encoded_bytes": size});
            }
        }

        let logging_info = {
            let filter = logging::filter_snapshot();
            let rate_limit = logging::rate_limit().snapshot();
            match logging::stats() {
                Some(stats) => serde_json::json!({
                    "level": filter.level,
                    "filters": filter.filters,
                    "rate_limit": rate_limit,
                    "accepted": stats.accepted,
                    "filtered": stats.filtered,
                    "dropped": stats.dropped,
                    "priority_dropped": stats.priority_dropped,
                    "truncated": stats.truncated,
                    "written": stats.written,
                    "io_errors": stats.io_errors,
                    "queued": stats.queued,
                }),
                None => serde_json::json!({
                    "level": filter.level,
                    "filters": filter.filters,
                    "rate_limit": rate_limit,
                }),
            }
        };
        serde_json::json!({
            "boot": self.boot,
            "applications": self.application_count,
            "network_sessions": self.network_session_count,
            "resources": self.resources_count,
            "pending_calls": self.pending_count,
            "alive": true,
            "core_ready": self.core_ready,
            "ready": self.core_ready,
            "stopping": self.stopping,
            "health": self.health,
            "connections": self.connections,
            "network_runtime": "async_gateway",
            "scheduler": {
                "samples": self.scheduler_samples,
                "max_us": self.scheduler_max_us,
                "over_10ms": self.scheduler_over_10ms,
            },
            "capacity": {
                "sessions_total_including_internal": self.max_sessions,
                "network_sessions_limit": MAX_NETWORK_SESSIONS,
                "registry_bytes_used": self.registry_bytes,
                "registry_bytes_limit": self.registry_bytes_limit,
                "centralized_calls_bytes_used": self.centralized_calls_bytes,
                "centralized_calls_bytes_limit": self.centralized_calls_bytes_limit,
                "max_session_memory_bytes": self.max_session_memory_bytes,
                "max_session_pending_calls": self.max_session_pending_calls,
                "outbound_pending_per_peer": OUTBOUND_PENDING_CALLS,
                "callback_probe_history": CALLBACK_PROBE_HISTORY,
                "session_queue_weight_bytes": SESSION_QUEUE_BYTES,
                "retained_field_bytes_per_application": self.max_session_memory_bytes,
            },
            "direct": {
                "active_grants": self.active_grants,
                "centralized_calls_forwarded": self.centralized_calls_forwarded,
            },
            "recent_failures": self.recent_failures,
            "metrics": self.metrics,
            "logging": logging_info,
            "diagnostics": diagnostics,
            "network_publication_queue": self.network_publication_queue,
            "objects": {
                "applications": applications,
                "network_sessions": network_sessions,
                "services": services,
                "subscriptions": subscriptions,
                "pending": pending,
                "offline_domains": offline,
                "paused_domains": paused,
            },
            "truncated": {
                "applications": self.application_count.saturating_sub(limit),
                "network_sessions": self.network_session_count.saturating_sub(limit),
                "services": self.total_services.saturating_sub(limit),
                "subscriptions": self.total_subscriptions.saturating_sub(limit),
                "pending": self.pending_count.saturating_sub(limit),
                "offline_domains": self.total_offline_domains.saturating_sub(limit),
                "paused_domains": self.total_paused_domains.saturating_sub(limit),
            },
        })
    }
}

impl Runtime {
    /// A device-local observer has no application session, resources or configuration.
    pub fn observer_snapshot(
        &self,
        operation: u64,
    ) -> Result<someipx_ipc::Reply, someipx_ipc::Error> {
        let Some(_permit) = self.try_acquire_observer_snapshot_permit() else {
            return Err(GlobalState::err_resource(
                someipx_observability::resource::ResourceReason::ItemsExhausted,
                "status busy",
            ));
        };
        let captured = self.capture_observer_snapshot(operation, None)?;
        Ok(someipx_ipc::Reply::Snapshot {
            value: captured.into_value(),
        })
    }

    pub fn capture_observer_snapshot(
        &self,
        operation: u64,
        peer_identity: Option<&someipx_ipc::local_auth::PeerIdentity>,
    ) -> Result<SnapshotData, someipx_ipc::Error> {
        self.authorize_observer(operation, &someipx_ipc::Command::Snapshot, peer_identity)?;
        Ok(self.capture_snapshot())
    }

    pub fn authorize_observer(
        &self,
        operation: u64,
        command: &someipx_ipc::Command,
        peer_identity: Option<&someipx_ipc::local_auth::PeerIdentity>,
    ) -> Result<(), someipx_ipc::Error> {
        let policy = self.global.authorizer.read().clone();
        if let Some(policy) = policy {
            let session = someipx_ipc::Session {
                boot: self.global.boot,
                id: 0,
                generation: 0,
            };
            let request = someipx_ipc::RequestContext {
                daemon_boot: self.global.boot,
                ..Default::default()
            };
            policy.authorize(
                command,
                &AuthorizationContext {
                    application: "diagnostics",
                    session,
                    operation_id: operation,
                    peer_identity,
                    request: &request,
                },
            )?;
        }
        Ok(())
    }

    pub fn authorize_admin(
        &self,
        operation: u64,
        command: &someipx_ipc::Command,
        peer_identity: &someipx_ipc::local_auth::PeerIdentity,
    ) -> Result<(), someipx_ipc::Error> {
        let policy = self.global.authorizer.read().clone();
        if let Some(policy) = policy {
            let session = someipx_ipc::Session {
                boot: self.global.boot,
                id: 0,
                generation: 0,
            };
            let request = someipx_ipc::RequestContext {
                daemon_boot: self.global.boot,
                ..Default::default()
            };
            policy.authorize(
                command,
                &AuthorizationContext {
                    application: "admin",
                    session,
                    operation_id: operation,
                    peer_identity: Some(peer_identity),
                    request: &request,
                },
            )?;
        }
        Ok(())
    }

    /// Fixed lock-free-cross-shard capture order:
    /// 1. Lock and release Level 2 `sessions.read()`.
    /// 2. Sequentially lock and release `Shard[0..W]` (Level 1, one at a time).
    /// 3. Read `health`, `connections`, `diagnostics`, and per-shard atomic counters.
    pub(crate) fn capture_snapshot(&self) -> SnapshotData {
        let limit = DIAGNOSTIC_OBJECTS;

        // Phase 1: Level 2 sessions.read() -> release immediately.
        let (application_count, network_session_count, applications, network_sessions) = {
            let table = self.global.sessions.read();
            let mut app_rows = Vec::new();
            let mut network_rows = Vec::new();
            for (&id, app) in &table.apps {
                if !app.is_alive_relaxed() {
                    continue;
                }
                if app.role == AppRole::NetworkIngress {
                    network_rows.push((id, app));
                } else {
                    app_rows.push((id, app));
                }
            }
            app_rows.sort_by_key(|(id, _)| *id);
            network_rows.sort_by_key(|(id, _)| *id);
            let application_count = app_rows.len();
            let network_session_count = network_rows.len();
            let applications: Vec<_> = app_rows
                .into_iter()
                .take(limit)
                .map(|(id, app)| AppSnapshot {
                    id,
                    name: app.name.clone(),
                    generation: app.session.generation,
                    retained_field_bytes: app.retained_payloads.used(),
                    centralized_memory_bytes: app.session_quota.memory_used(),
                    pending_calls: app.session_quota.pending_calls_used(),
                })
                .collect();
            let network_sessions: Vec<_> = network_rows
                .into_iter()
                .take(limit)
                .map(|(id, app)| NetworkSessionSnapshot {
                    id,
                    name: app.name.clone(),
                    generation: app.session.generation,
                })
                .collect();
            (
                application_count,
                network_session_count,
                applications,
                network_sessions,
            )
        };

        // Phase 2: Sequentially lock and release Shard[0..W].
        let now = self.global.now();
        let mut resources_count = 0usize;
        let mut pending_count = 0usize;
        let mut registry_bytes = 0usize;
        let mut centralized_calls_bytes = 0usize;
        let mut active_grants = 0usize;
        let mut centralized_calls_forwarded = 0u64;
        let mut network_publication_queue = 0usize;
        let mut all_services: BTreeMap<ServiceKey, ServiceSnapshot> = BTreeMap::new();
        let mut all_subscriptions: Vec<SubscriptionSnapshot> = Vec::new();
        let mut all_pending: Vec<PendingSnapshot> = Vec::new();
        let mut offline_set: BTreeSet<String> = BTreeSet::new();
        let mut paused_set: BTreeSet<String> = BTreeSet::new();

        for slot in &self.shards {
            let shard = slot.lock();
            resources_count = resources_count.saturating_add(shard.resources.len());
            pending_count = pending_count.saturating_add(shard.calls.len());
            registry_bytes = registry_bytes.saturating_add(shard.registry_lease.used());
            centralized_calls_bytes =
                centralized_calls_bytes.saturating_add(shard.calls_lease.used());
            active_grants = active_grants.saturating_add(shard.direct.summary().active_grants);
            centralized_calls_forwarded =
                centralized_calls_forwarded.saturating_add(shard.centralized_calls_forwarded);
            network_publication_queue =
                network_publication_queue.saturating_add(shard.network_publications.items);

            let mut keys = BTreeSet::new();
            keys.extend(shard.discovery.keys().cloned());
            keys.extend(shard.transport_ready.keys().cloned());
            for (&handle, resource) in &shard.resources {
                match &resource.resource {
                    Resource::Provide(service)
                    | Resource::Use(service)
                    | Resource::Method(service, _)
                    | Resource::Event(service, _)
                    | Resource::Field { service, .. } => {
                        keys.insert(service.clone());
                    }
                    Resource::Subscribe(service, events) => {
                        keys.insert(service.clone());
                        let state = if shard.local_available(service) {
                            SubscriptionState::Active
                        } else if shard.domain_effectively_offline(&service.domain)
                            || shard.discovery.get(service) == Some(&false)
                        {
                            SubscriptionState::WaitingService
                        } else {
                            shard
                                .subscription_states
                                .get(&handle)
                                .copied()
                                .unwrap_or(SubscriptionState::WaitingService)
                        };
                        all_subscriptions.push(SubscriptionSnapshot {
                            handle,
                            owner: resource.owner.id(),
                            service: service.clone(),
                            events: events.iter().take(limit).copied().collect(),
                            events_truncated: events.len().saturating_sub(limit),
                            state,
                        });
                    }
                    Resource::Find(_) => {}
                }
            }
            for service in keys {
                let local_available = shard.local_available(&service);
                let discovered = local_available
                    || shard
                        .discovery
                        .get(&service)
                        .copied()
                        .unwrap_or_else(|| shard.available(&service));
                let raw_transport_ready = shard.discovery.get(&service) != Some(&false)
                    && shard
                        .transport_ready
                        .get(&service)
                        .copied()
                        .unwrap_or(false);
                let providers = shard.provider_counts.get(&service).copied().unwrap_or(0);
                let uses = shard.use_counts.get(&service).copied().unwrap_or(0);
                let domain_online = !shard.domain_effectively_offline(&service.domain);
                all_services.insert(
                    service.clone(),
                    ServiceSnapshot {
                        service,
                        discovered,
                        local_available,
                        raw_transport_ready,
                        healthy: true,
                        providers,
                        uses,
                        domain_online,
                    },
                );
            }
            for (&token, call) in &shard.calls {
                let mut site = call.site.clone();
                if site.progress.last_confirmed == "handler_queue"
                    && call.handler.wrote_ipc(site.trace_id)
                {
                    site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                all_pending.push(PendingSnapshot {
                    token,
                    caller: call.caller.id(),
                    handler: call.handler.id(),
                    operation: call.operation,
                    site,
                    remaining_ms: call.deadline.saturating_duration_since(now).as_millis(),
                    send_only: call.send_only,
                });
            }
            offline_set.extend(shard.offline_domains.iter().cloned());
            paused_set.extend(shard.paused_domains.iter().cloned());
        }

        // Phase 3: Outside all shard and session locks, project bounded views and read
        // global observation stores + atomic per-shard lock & runtime metrics.
        let total_services = all_services.len();
        let mut services: Vec<ServiceSnapshot> = all_services.into_values().take(limit).collect();
        for svc in &mut services {
            svc.healthy = self.global.connections.healthy(&svc.service);
        }

        all_subscriptions.sort_by_key(|s| s.handle);
        let total_subscriptions = all_subscriptions.len();
        all_subscriptions.truncate(limit);

        all_pending.sort_by_key(|p| p.token);
        all_pending.truncate(limit);

        let total_offline_domains = offline_set.len();
        let offline_domains: Vec<_> = offline_set.into_iter().take(limit).collect();
        let total_paused_domains = paused_set.len();
        let paused_domains: Vec<_> = paused_set.into_iter().take(limit).collect();

        let stopping = self.global.is_stopping();
        let (health_ready, health_snapshot) = {
            let health = self.global.health.lock();
            (health.ready(), health.snapshot())
        };
        let core_ready = !stopping && health_ready;
        let connections = self.global.connections.snapshot();
        let diagnostics = Arc::clone(&self.global.diagnostics.lock().projected);
        let runtime_lock = self.runtime_lock_metrics();
        let recent_failures: Vec<_> = self.global.recent_failures.lock().iter().cloned().collect();
        let metrics = self.global.metrics.snapshot();

        SnapshotData {
            boot: self.global.boot,
            application_count,
            network_session_count,
            resources_count,
            pending_count,
            core_ready,
            stopping,
            health: health_snapshot,
            connections,
            scheduler_samples: self.global.scheduler_samples.load(Ordering::Relaxed),
            scheduler_max_us: self.global.scheduler_max_us.load(Ordering::Relaxed),
            scheduler_over_10ms: self.global.scheduler_over_10ms.load(Ordering::Relaxed),
            registry_bytes,
            registry_bytes_limit: self.global.registry_quota.limit(),
            centralized_calls_bytes,
            centralized_calls_bytes_limit: self.global.calls_quota.limit(),
            max_sessions: self.global.max_sessions,
            max_session_memory_bytes: self.global.max_session_memory_bytes,
            max_session_pending_calls: self.global.max_session_pending_calls,
            active_grants,
            centralized_calls_forwarded,
            recent_failures,
            metrics,
            diagnostics,
            runtime_lock,
            network_publication_queue,
            applications,
            network_sessions,
            services,
            total_services,
            subscriptions: all_subscriptions,
            total_subscriptions,
            pending: all_pending,
            offline_domains,
            total_offline_domains,
            paused_domains,
            total_paused_domains,
        }
    }

    pub(crate) fn snapshot(&self) -> serde_json::Value {
        self.capture_snapshot().into_value()
    }

    /// Capture a read-only structural and byte-quota invariant snapshot across
    /// `GlobalState` and all `DomainShard`s in strict lock-hierarchy order.
    pub fn inspect(&self) -> RuntimeInspection {
        let shard_count = self.shards.len();
        let (
            live_sessions,
            active_sessions,
            active_network_sessions,
            retained_field_bytes_total,
            recorded_in_flight,
        ) = {
            let table = self.global.sessions.read();
            let mut live = HashSet::with_capacity(table.apps.len());
            let mut app_sessions = 0usize;
            let mut net_sessions = 0usize;
            let mut retained_bytes = 0usize;
            let mut inflight = HashSet::new();
            for (&id, app) in &table.apps {
                if !app.is_alive() {
                    continue;
                }
                live.insert(id);
                if app.role == AppRole::NetworkIngress {
                    net_sessions += 1;
                } else {
                    app_sessions += 1;
                }
                retained_bytes = retained_bytes.saturating_add(app.retained_payloads.used());
                let adm = app.admission.lock();
                for (&op_id, op) in &adm.in_flight_ops {
                    inflight.insert((id, op_id, op.shard));
                }
            }
            (live, app_sessions, net_sessions, retained_bytes, inflight)
        };

        let mut shards = Vec::with_capacity(shard_count);
        let mut active_shard_calls = HashSet::new();
        let mut total_reg_reserved = 0usize;
        let mut total_reg_used = 0usize;
        let mut total_reg_exact = 0usize;
        let mut total_calls_reserved = 0usize;
        let mut total_calls_used = 0usize;
        let mut total_calls_exact = 0usize;

        for (s, slot) in self.shards.iter().enumerate() {
            let shard = slot.lock();
            let registry_used_bytes = shard.registry_lease.used();
            let registry_reserved_bytes = shard.registry_lease.reserved();
            let exact_resource_charged_bytes: usize =
                shard.resources.values().map(|r| r.charged_bytes).sum();
            let calls_used_bytes = shard.calls_lease.used();
            let calls_reserved_bytes = shard.calls_lease.reserved();
            let exact_call_charged_bytes: usize = shard
                .calls
                .values()
                .map(|c| c.charged_bytes)
                .sum::<usize>()
                .saturating_add(shard.network_publications.charged_bytes);

            total_reg_reserved = total_reg_reserved.saturating_add(registry_reserved_bytes);
            total_reg_used = total_reg_used.saturating_add(registry_used_bytes);
            total_reg_exact = total_reg_exact.saturating_add(exact_resource_charged_bytes);
            total_calls_reserved = total_calls_reserved.saturating_add(calls_reserved_bytes);
            total_calls_used = total_calls_used.saturating_add(calls_used_bytes);
            total_calls_exact = total_calls_exact.saturating_add(exact_call_charged_bytes);

            let mut zombie_session_references = 0usize;
            let mut dangling_token_references = 0usize;
            let mut orphan_direct_grants = 0usize;
            let mut index_inconsistencies = 0usize;

            let mut expected_provider_counts: HashMap<ServiceKey, usize> = HashMap::new();
            let mut expected_use_counts: HashMap<ServiceKey, usize> = HashMap::new();
            let mut expected_local_interests: HashMap<ServiceKey, usize> = HashMap::new();

            for (&handle, r) in &shard.resources {
                if decode_shard_id(handle, shard_count) != Some(s) {
                    index_inconsistencies += 1;
                }
                if !r.owner.is_alive() || !live_sessions.contains(&r.owner.id()) {
                    zombie_session_references += 1;
                }
                let local_owner = r.owner.role == AppRole::Local;
                match &r.resource {
                    Resource::Provide(svc) => {
                        *expected_provider_counts.entry(svc.clone()).or_insert(0) += 1;
                    }
                    Resource::Use(svc) => {
                        *expected_use_counts.entry(svc.clone()).or_insert(0) += 1;
                        if local_owner {
                            *expected_local_interests.entry(svc.clone()).or_insert(0) += 1;
                        }
                    }
                    Resource::Subscribe(svc, _) if local_owner => {
                        *expected_local_interests.entry(svc.clone()).or_insert(0) += 1;
                    }
                    _ => {}
                }
            }

            if shard.provider_counts.len() != expected_provider_counts.len()
                || shard
                    .provider_counts
                    .iter()
                    .any(|(k, v)| expected_provider_counts.get(k) != Some(v))
            {
                index_inconsistencies += 1;
            }
            if shard.use_counts.len() != expected_use_counts.len()
                || shard
                    .use_counts
                    .iter()
                    .any(|(k, v)| expected_use_counts.get(k) != Some(v))
            {
                index_inconsistencies += 1;
            }
            if shard.local_interest_counts.len() != expected_local_interests.len()
                || shard
                    .local_interest_counts
                    .iter()
                    .any(|(k, v)| expected_local_interests.get(k) != Some(v))
            {
                index_inconsistencies += 1;
            }

            for handles in shard.method_index.values() {
                if handles.is_empty()
                    || handles.iter().any(|h| {
                        !matches!(
                            shard.resources.get(h).map(|r| &r.resource),
                            Some(Resource::Method(..) | Resource::Field { .. })
                        )
                    })
                {
                    index_inconsistencies += 1;
                }
            }
            for handles in shard.subscribers_index.values() {
                if handles.is_empty()
                    || handles.iter().any(|h| {
                        !matches!(
                            shard.resources.get(h).map(|r| &r.resource),
                            Some(Resource::Subscribe(..))
                        )
                    })
                {
                    index_inconsistencies += 1;
                }
            }
            for handles in shard.provide_index.values() {
                if handles.is_empty()
                    || handles.iter().any(|h| {
                        !matches!(
                            shard.resources.get(h).map(|r| &r.resource),
                            Some(Resource::Provide(..))
                        )
                    })
                {
                    index_inconsistencies += 1;
                }
            }
            for svc in shard.local_offers.keys() {
                if !shard.compute_local_available(svc) {
                    index_inconsistencies += 1;
                }
            }

            for (owner_id, svc) in shard.provider_epochs.keys() {
                if !live_sessions.contains(owner_id)
                    || !shard.resources.values().any(|r| {
                        r.owner.id() == *owner_id
                            && matches!(&r.resource, Resource::Provide(k) if k == svc)
                    })
                {
                    zombie_session_references += 1;
                }
            }

            for &handle in shard.access_tokens.keys() {
                if !matches!(
                    shard.resources.get(&handle).map(|r| &r.resource),
                    Some(Resource::Use(_))
                ) {
                    dangling_token_references += 1;
                }
            }
            for (&child, &parent) in &shard.access_children {
                if !matches!(
                    shard.resources.get(&child).map(|r| &r.resource),
                    Some(Resource::Subscribe(..))
                ) || !shard.access_tokens.contains_key(&parent)
                {
                    dangling_token_references += 1;
                }
            }
            for &handle in shard.subscription_states.keys() {
                if !matches!(
                    shard.resources.get(&handle).map(|r| &r.resource),
                    Some(Resource::Subscribe(..))
                ) {
                    dangling_token_references += 1;
                }
            }
            for &handle in shard.local_subscription_periods.keys() {
                if !matches!(
                    shard.resources.get(&handle).map(|r| &r.resource),
                    Some(Resource::Subscribe(..))
                ) {
                    dangling_token_references += 1;
                }
            }
            for &handle in shard.network_active.keys() {
                if !matches!(
                    shard.resources.get(&handle).map(|r| &r.resource),
                    Some(Resource::Subscribe(..))
                ) {
                    dangling_token_references += 1;
                }
            }

            for (&token, call) in &shard.calls {
                if decode_shard_id(token, shard_count) != Some(s) {
                    index_inconsistencies += 1;
                }
                if !call.caller.is_alive()
                    || !live_sessions.contains(&call.caller.id())
                    || !call.handler.is_alive()
                    || !live_sessions.contains(&call.handler.id())
                {
                    zombie_session_references += 1;
                }
                if !shard.resources.contains_key(&call.handler_handle)
                    || call.access.is_some_and(|tok| {
                        !shard
                            .access_tokens
                            .get(&tok)
                            .is_some_and(|t| !t.invalidated)
                    })
                {
                    dangling_token_references += 1;
                }
                active_shard_calls.insert((call.caller.id(), call.operation, s as u8));
            }

            for g in shard.direct.grants.values() {
                if !g.caller.is_alive()
                    || !live_sessions.contains(&g.caller.id())
                    || !g.provider.is_alive()
                    || !live_sessions.contains(&g.provider.id())
                {
                    zombie_session_references += 1;
                }
                let provider_ok = shard
                    .resources
                    .get(&g.provider_resource.handle)
                    .is_some_and(|r| {
                        r.owner.id() == g.provider.id()
                            && matches!(&r.resource, Resource::Provide(svc) if svc == &g.service)
                    });
                let token_ok = shard
                    .resources
                    .get(&g.token_resource.handle)
                    .is_some_and(|r| {
                        r.owner.id() == g.caller.id()
                            && matches!(&r.resource, Resource::Use(svc) if svc == &g.service)
                    })
                    && shard
                        .access_tokens
                        .get(&g.token_resource.handle)
                        .is_some_and(|t| {
                            !t.invalidated && t.epoch == shard.provider_generation(&g.service)
                        });
                let members_ok = match g.subscription {
                    Some(sub) => {
                        shard.resources.get(&sub).is_some_and(|r| {
                            r.owner.id() == g.caller.id()
                                && matches!(
                                    &r.resource,
                                    Resource::Subscribe(svc, evs)
                                        if svc == &g.service
                                            && g.methods.iter().all(|e| evs.contains(e))
                                )
                        }) && g.methods.iter().all(|e| {
                            shard.resources.values().any(|r| {
                                r.owner.id() == g.provider.id()
                                    && matches!(
                                        &r.resource,
                                        Resource::Event(svc, id) if svc == &g.service && id == e
                                    )
                            })
                        })
                    }
                    None => g.methods.iter().all(|m| {
                        shard.resources.values().any(|r| {
                            r.owner.id() == g.provider.id()
                                && matches!(
                                    &r.resource,
                                    Resource::Method(svc, id) if svc == &g.service && id == m
                                )
                        })
                    }),
                };
                if g.channel.is_none()
                    || !g.caller.is_alive()
                    || !g.provider.is_alive()
                    || shard.domain_effectively_offline(&g.service.domain)
                    || shard.has_other_local_service_owner(g.provider.id(), &g.service)
                    || !provider_ok
                    || !token_ok
                    || !members_ok
                {
                    orphan_direct_grants += 1;
                }
            }

            shards.push(ShardInspection {
                shard_id: s,
                registry_used_bytes,
                registry_reserved_bytes,
                exact_resource_charged_bytes,
                calls_used_bytes,
                calls_reserved_bytes,
                exact_call_charged_bytes,
                resource_count: shard.resources.len(),
                pending_call_count: shard.calls.len(),
                call_deadline_heap_len: shard.call_deadlines.len(),
                access_token_count: shard.access_tokens.len(),
                access_child_count: shard.access_children.len(),
                direct_grant_count: shard.direct.grants.len(),
                unacked_direct_fd_count: shard.direct.unacked_fd_count(),
                network_publication_items: shard.network_publications.items,
                network_publication_bytes: shard.network_publications.bytes,
                zombie_session_references,
                dangling_token_references,
                orphan_direct_grants,
                index_inconsistencies,
            });
        }

        let orphan_in_flight_ops = recorded_in_flight
            .symmetric_difference(&active_shard_calls)
            .count();

        RuntimeInspection {
            active_sessions,
            active_network_sessions,
            total_in_flight_ops_recorded: recorded_in_flight.len(),
            orphan_in_flight_ops,
            retained_field_bytes_total,
            discovered_count: self.global.discovered_count.load(Ordering::Acquire),
            registry_quota: QuotaInspection {
                limit_bytes: self.global.registry_quota.limit(),
                chunk_bytes: self.global.registry_quota.chunk(),
                global_leased_bytes: self.global.registry_quota.leased(),
                total_shard_reserved_bytes: total_reg_reserved,
                total_shard_used_bytes: total_reg_used,
                exact_live_charged_bytes: total_reg_exact,
            },
            calls_quota: QuotaInspection {
                limit_bytes: self.global.calls_quota.limit(),
                chunk_bytes: self.global.calls_quota.chunk(),
                global_leased_bytes: self.global.calls_quota.leased(),
                total_shard_reserved_bytes: total_calls_reserved,
                total_shard_used_bytes: total_calls_used,
                exact_live_charged_bytes: total_calls_exact,
            },
            shards,
        }
    }
}

/// Exact byte-quota state across global `ShardedQuota` and per-shard leases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuotaInspection {
    pub limit_bytes: usize,
    pub chunk_bytes: usize,
    pub global_leased_bytes: usize,
    pub total_shard_reserved_bytes: usize,
    pub total_shard_used_bytes: usize,
    pub exact_live_charged_bytes: usize,
}

/// Per-shard structural consistency and resource counts for deterministic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardInspection {
    pub shard_id: usize,
    pub registry_used_bytes: usize,
    pub registry_reserved_bytes: usize,
    pub exact_resource_charged_bytes: usize,
    pub calls_used_bytes: usize,
    pub calls_reserved_bytes: usize,
    pub exact_call_charged_bytes: usize,
    pub resource_count: usize,
    pub pending_call_count: usize,
    pub call_deadline_heap_len: usize,
    pub access_token_count: usize,
    pub access_child_count: usize,
    pub direct_grant_count: usize,
    pub unacked_direct_fd_count: usize,
    pub network_publication_items: usize,
    pub network_publication_bytes: usize,
    pub zombie_session_references: usize,
    pub dangling_token_references: usize,
    pub orphan_direct_grants: usize,
    pub index_inconsistencies: usize,
}

/// Read-only structural and quota snapshot across `GlobalState` and all `DomainShard`s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeInspection {
    pub active_sessions: usize,
    pub active_network_sessions: usize,
    pub total_in_flight_ops_recorded: usize,
    pub orphan_in_flight_ops: usize,
    pub retained_field_bytes_total: usize,
    pub discovered_count: usize,
    pub registry_quota: QuotaInspection,
    pub calls_quota: QuotaInspection,
    pub shards: Vec<ShardInspection>,
}

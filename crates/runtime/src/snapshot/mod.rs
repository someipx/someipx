//! Bounded, payload-free diagnostic projection captured sequentially across
//! `sessions.read()` -> `Shard[0..W]` -> global atomic/observation stores.

mod inspect;

pub use inspect::{QuotaInspection, RuntimeInspection, ShardInspection};

use crate::channel::SESSION_QUEUE_BYTES;
use crate::global::{AppRole, GlobalState};
use crate::limits::*;
use crate::registry::{from_proto_service, from_proto_sub_state};
use crate::routing::CallSite;
use crate::shard::DomainShard;
use crate::{AuthorizationContext, Runtime};
use someipx_ipc::{ServiceKey, SubscriptionState};
use someipx_observability as logging;
use someipx_protocol::id::DomainServiceKey;
use someipx_protocol::service::RegistrationKind;
use std::collections::{BTreeMap, BTreeSet};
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

#[derive(Default)]
struct ShardSnapshotRows {
    applications: Vec<AppSnapshot>,
    resources_count: usize,
    pending_count: usize,
    registry_bytes: usize,
    centralized_calls_bytes: usize,
    active_grants: usize,
    centralized_calls_forwarded: u64,
    network_publication_queue: usize,
    all_services: BTreeMap<ServiceKey, ServiceSnapshot>,
    all_subscriptions: Vec<SubscriptionSnapshot>,
    all_pending: Vec<PendingSnapshot>,
    offline_set: BTreeSet<String>,
    paused_set: BTreeSet<String>,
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

fn materialize_diagnostics(
    diagnostics: Arc<serde_json::Value>,
    runtime_lock: serde_json::Value,
) -> serde_json::Value {
    let mut diagnostics = Arc::unwrap_or_clone(diagnostics);
    let already_truncated = diagnostics
        .get("truncated")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if !already_truncated {
        if !diagnostics.is_object() {
            diagnostics = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(obj) = diagnostics.as_object_mut() {
            obj.insert("runtime_lock".into(), runtime_lock);
        }
        if let Some(size) = Runtime::json_encoded_len(&diagnostics)
            && size > DIAGNOSTIC_BYTES
        {
            diagnostics = serde_json::json!({"truncated": true, "encoded_bytes": size});
        }
    }
    diagnostics
}

fn build_logging_info() -> serde_json::Value {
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
}

impl SnapshotData {
    fn build_objects_json(
        applications: Vec<AppSnapshot>,
        network_sessions: Vec<NetworkSessionSnapshot>,
        services: Vec<ServiceSnapshot>,
        subscriptions: Vec<SubscriptionSnapshot>,
        pending: Vec<PendingSnapshot>,
        offline_domains: Vec<String>,
        paused_domains: Vec<String>,
    ) -> serde_json::Value {
        let applications: Vec<_> = applications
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
        let network_sessions: Vec<_> = network_sessions
            .into_iter()
            .map(|session| {
                serde_json::json!({
                    "id": session.id,
                    "name": text(&session.name),
                    "generation": session.generation,
                })
            })
            .collect();
        let services: Vec<_> = services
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
        let subscriptions: Vec<_> = subscriptions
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
        let pending: Vec<_> = pending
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
        let offline: Vec<_> = offline_domains.into_iter().map(|d| text(&d)).collect();
        let paused: Vec<_> = paused_domains.into_iter().map(|d| text(&d)).collect();
        serde_json::json!({
            "applications": applications,
            "network_sessions": network_sessions,
            "services": services,
            "subscriptions": subscriptions,
            "pending": pending,
            "offline_domains": offline,
            "paused_domains": paused,
        })
    }

    /// Materialize the bounded JSON value outside all runtime locks.
    pub fn into_value(self) -> serde_json::Value {
        let limit = DIAGNOSTIC_OBJECTS;
        let objects = Self::build_objects_json(
            self.applications,
            self.network_sessions,
            self.services,
            self.subscriptions,
            self.pending,
            self.offline_domains,
            self.paused_domains,
        );
        let diagnostics = materialize_diagnostics(self.diagnostics, self.runtime_lock);
        let logging_info = build_logging_info();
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
            "objects": objects,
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

fn collect_shard_snapshot(
    shard: &DomainShard,
    global: &GlobalState,
    limit: usize,
    rows: &mut ShardSnapshotRows,
) {
    let now_mono = global.mono_now();
    rows.resources_count = rows
        .resources_count
        .saturating_add(shard.registry.registrations().len());
    rows.pending_count = rows.pending_count.saturating_add(shard.calls.len());
    rows.registry_bytes = rows
        .registry_bytes
        .saturating_add(shard.registry_lease.used());
    rows.centralized_calls_bytes = rows
        .centralized_calls_bytes
        .saturating_add(shard.calls_lease.used());
    rows.active_grants = rows
        .active_grants
        .saturating_add(shard.direct.grant_count());
    rows.centralized_calls_forwarded = rows
        .centralized_calls_forwarded
        .saturating_add(shard.centralized_calls_forwarded);
    rows.network_publication_queue = rows
        .network_publication_queue
        .saturating_add(shard.network_publications.items);

    let mut keys: BTreeSet<DomainServiceKey> = BTreeSet::new();
    keys.extend(shard.registry.discovery_map().keys().cloned());
    keys.extend(shard.registry.transport_ready_map().keys().cloned());
    for (&handle, reg) in shard.registry.registrations() {
        if let Some(value) = shard
            .field_payloads
            .get(&handle.raw())
            .and_then(|f| f.value.as_ref())
            && let Ok(i) = rows
                .applications
                .binary_search_by_key(&reg.owner.raw(), |app| app.id)
        {
            rows.applications[i].retained_field_bytes += value.len() + 128;
        }
        match &reg.kind {
            RegistrationKind::Provide(service)
            | RegistrationKind::Use(service)
            | RegistrationKind::Method { service, .. }
            | RegistrationKind::Event { service, .. }
            | RegistrationKind::Field { service, .. } => {
                keys.insert(service.clone());
            }
            RegistrationKind::Subscribe {
                service, events, ..
            } => {
                keys.insert(service.clone());
                let state = if shard.registry.local_available(service) {
                    SubscriptionState::Active
                } else if shard.registry.domain_effectively_offline(&service.domain)
                    || shard.registry.discovery_flag(service) == Some(false)
                {
                    SubscriptionState::WaitingService
                } else {
                    shard
                        .registry
                        .subscription_status(handle)
                        .map(from_proto_sub_state)
                        .unwrap_or(SubscriptionState::WaitingService)
                };
                rows.all_subscriptions.push(SubscriptionSnapshot {
                    handle: handle.raw(),
                    owner: reg.owner.raw(),
                    service: from_proto_service(service),
                    events: events.iter().take(limit).copied().collect(),
                    events_truncated: events.len().saturating_sub(limit),
                    state,
                });
            }
            RegistrationKind::Find(_) => {}
        }
    }
    for proto_service in keys {
        let local_available = shard.registry.local_available(&proto_service);
        let discovered = local_available
            || shard
                .registry
                .discovery_flag(&proto_service)
                .unwrap_or_else(|| shard.registry.available(&proto_service));
        let raw_transport_ready = shard.registry.discovery_flag(&proto_service) != Some(false)
            && shard
                .registry
                .transport_ready_flag(&proto_service)
                .unwrap_or(false);
        let providers = shard.registry.provider_count(&proto_service);
        let uses = shard.registry.use_count(&proto_service);
        let domain_online = !shard
            .registry
            .domain_effectively_offline(&proto_service.domain);
        let service = from_proto_service(&proto_service);
        rows.all_services.insert(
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
    for (&token, rec) in shard.calls.iter() {
        let Some(res) = shard.call_resources.get(&token) else {
            continue;
        };
        let mut site = res.site.clone();
        if site.progress.last_confirmed == "handler_queue" && res.handler.wrote_ipc(site.trace_id) {
            site.progress.last_confirmed = "handler_ipc_write_complete";
        }
        rows.all_pending.push(PendingSnapshot {
            token,
            caller: rec.caller.raw(),
            handler: rec.handler.raw(),
            operation: rec.operation,
            site,
            remaining_ms: u128::from(rec.deadline.saturating_duration_since(now_mono).as_millis()),
            send_only: rec.is_send_only(),
        });
    }
    rows.offline_set
        .extend(shard.registry.offline_domains().iter().cloned());
    rows.paused_set
        .extend(shard.registry.paused_domains().iter().cloned());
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
        self.capture_snapshot()
    }

    pub fn authorize_observer(
        &self,
        operation: u64,
        command: &someipx_ipc::Command,
        peer_identity: Option<&someipx_ipc::local_auth::PeerIdentity>,
    ) -> Result<(), someipx_ipc::Error> {
        self.authorize_privileged("diagnostics", operation, command, peer_identity)
    }

    pub fn authorize_admin(
        &self,
        operation: u64,
        command: &someipx_ipc::Command,
        peer_identity: &someipx_ipc::local_auth::PeerIdentity,
    ) -> Result<(), someipx_ipc::Error> {
        self.authorize_privileged("admin", operation, command, Some(peer_identity))
    }

    fn authorize_privileged(
        &self,
        application: &'static str,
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
                    application,
                    session,
                    operation_id: operation,
                    peer_identity,
                    request: &request,
                },
            )?;
        }
        Ok(())
    }

    fn capture_session_snapshots(
        &self,
        limit: usize,
    ) -> (usize, usize, Vec<AppSnapshot>, Vec<NetworkSessionSnapshot>) {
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
        let applications = app_rows
            .into_iter()
            .take(limit)
            .map(|(id, app)| AppSnapshot {
                id,
                name: app.name.clone(),
                generation: app.session.generation,
                retained_field_bytes: 0,
                centralized_memory_bytes: app.session_quota.memory_used(),
                pending_calls: app.session_quota.pending_calls_used(),
            })
            .collect();
        let network_sessions = network_rows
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
    }

    /// Fixed lock-free-cross-shard capture order:
    /// 1. Lock and release Level 2 `sessions.read()`.
    /// 2. Collect each local view on its owner, without holding a lock between shards.
    /// 3. Read `health`, `connections`, `diagnostics`, and per-shard atomic counters.
    pub fn capture_snapshot(&self) -> Result<SnapshotData, someipx_ipc::Error> {
        let limit = DIAGNOSTIC_OBJECTS;

        // Phase 1: Level 2 sessions.read() -> release immediately.
        let (application_count, network_session_count, applications, network_sessions) =
            self.capture_session_snapshots(limit);

        // Pass owned rows between workers. Each shard is coherent at its own
        // collection time. Global counters and other shards can advance meanwhile.
        let mut rows = ShardSnapshotRows {
            applications,
            ..Default::default()
        };
        for index in 0..self.shards.len() {
            rows = self.control(index, move |rt| {
                let shard = rt.shards[index].lock();
                collect_shard_snapshot(&shard, &rt.global, limit, &mut rows);
                rows
            })?;
        }

        // Phase 3: Outside all shard and session locks, project bounded views and read
        // global observation stores + atomic per-shard lock & runtime metrics.
        let total_services = rows.all_services.len();
        let mut services: Vec<ServiceSnapshot> =
            rows.all_services.into_values().take(limit).collect();
        for svc in &mut services {
            svc.healthy = self.global.connections.healthy(&svc.service);
        }

        rows.all_subscriptions.sort_by_key(|s| s.handle);
        let total_subscriptions = rows.all_subscriptions.len();
        rows.all_subscriptions.truncate(limit);

        rows.all_pending.sort_by_key(|p| p.token);
        rows.all_pending.truncate(limit);

        let total_offline_domains = rows.offline_set.len();
        let offline_domains: Vec<_> = rows.offline_set.into_iter().take(limit).collect();
        let total_paused_domains = rows.paused_set.len();
        let paused_domains: Vec<_> = rows.paused_set.into_iter().take(limit).collect();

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

        Ok(SnapshotData {
            boot: self.global.boot,
            application_count,
            network_session_count,
            resources_count: rows.resources_count,
            pending_count: rows.pending_count,
            core_ready,
            stopping,
            health: health_snapshot,
            connections,
            scheduler_samples: self.global.scheduler_samples.load(Ordering::Relaxed),
            scheduler_max_us: self.global.scheduler_max_us.load(Ordering::Relaxed),
            scheduler_over_10ms: self.global.scheduler_over_10ms.load(Ordering::Relaxed),
            registry_bytes: rows.registry_bytes,
            registry_bytes_limit: self.global.registry_quota.limit(),
            centralized_calls_bytes: rows.centralized_calls_bytes,
            centralized_calls_bytes_limit: self.global.calls_quota.limit(),
            max_sessions: self.global.max_sessions,
            max_session_memory_bytes: self.global.max_session_memory_bytes,
            max_session_pending_calls: self.global.max_session_pending_calls,
            active_grants: rows.active_grants,
            centralized_calls_forwarded: rows.centralized_calls_forwarded,
            recent_failures,
            metrics,
            diagnostics,
            runtime_lock,
            network_publication_queue: rows.network_publication_queue,
            applications: rows.applications,
            network_sessions,
            services,
            total_services,
            subscriptions: rows.all_subscriptions,
            total_subscriptions,
            pending: rows.all_pending,
            offline_domains,
            total_offline_domains,
            paused_domains,
            total_paused_domains,
        })
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        self.capture_snapshot().unwrap().into_value()
    }
}

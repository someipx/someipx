//! Bounded, payload-free diagnostic projection captured sequentially across
//! `sessions.read()` -> `Shard[0..W]` -> global atomic/observation stores.

mod inspect;

pub use inspect::{QuotaInspection, RuntimeInspection, ShardInspection};

use crate::channel::SESSION_QUEUE_BYTES;
use crate::file_diagnostics::FailureRecord;
use crate::global::{AppRole, GlobalState};
use crate::limits::*;
use crate::registry::{from_proto_service, from_proto_sub_state};
use crate::routing::CallSite;
use crate::shard::DomainShard;
use crate::{AuthorizationContext, Runtime};
use serde::Serialize;
use someipx_ipc::{ServiceKey, SubscriptionState};
use someipx_observability as logging;
use someipx_protocol::id::DomainServiceKey;
use someipx_protocol::service::RegistrationKind;
use std::collections::{BTreeMap, BTreeSet};

fn text(value: &str) -> String {
    value.chars().take(DIAGNOSTIC_TEXT_CHARS).collect()
}

#[derive(Serialize)]
struct TruncatedServiceKey {
    domain: String,
    service_id: u16,
    instance_id: u16,
    major: u8,
}

impl TruncatedServiceKey {
    fn from_key(service: &ServiceKey) -> Self {
        Self {
            domain: text(&service.domain),
            service_id: service.service_id,
            instance_id: service.instance_id,
            major: service.major,
        }
    }
}

#[derive(Serialize)]
struct AppSnapshot {
    id: u64,
    name: String,
    generation: u64,
    retained_field_bytes: usize,
    centralized_memory_bytes: usize,
    pending_calls: usize,
}

#[derive(Serialize)]
struct NetworkSessionSnapshot {
    id: u64,
    name: String,
    generation: u64,
}

struct CollectedService {
    service: ServiceKey,
    discovered: bool,
    local_available: bool,
    raw_transport_ready: bool,
    providers: usize,
    uses: usize,
    domain_online: bool,
}

#[derive(Serialize)]
struct ServiceSnapshot {
    service: TruncatedServiceKey,
    discovered: bool,
    transport_ready: bool,
    connection_health: &'static str,
    providers: usize,
    uses: usize,
    domain_online: bool,
}

#[derive(Serialize)]
struct SubscriptionSnapshot {
    handle: u64,
    owner: u64,
    service: TruncatedServiceKey,
    events: Vec<u16>,
    events_truncated: usize,
    state: SubscriptionState,
}

#[derive(Serialize)]
struct PendingSnapshot {
    token: u64,
    caller: u64,
    handler: u64,
    operation: u64,
    call: CallSite,
    remaining_ms: u128,
    send_only: bool,
}

#[derive(Serialize)]
struct ObjectsSnapshot {
    applications: Vec<AppSnapshot>,
    network_sessions: Vec<NetworkSessionSnapshot>,
    services: Vec<ServiceSnapshot>,
    subscriptions: Vec<SubscriptionSnapshot>,
    pending: Vec<PendingSnapshot>,
    offline_domains: Vec<String>,
    paused_domains: Vec<String>,
}

#[derive(Serialize)]
struct SchedulerSnapshot {
    samples: u64,
    max_us: u64,
    over_10ms: u64,
}

#[derive(Serialize)]
struct CapacitySnapshot {
    sessions_total_including_internal: usize,
    network_sessions_limit: usize,
    registrations_used: usize,
    registrations_limit: usize,
    centralized_calls_bytes_used: usize,
    centralized_calls_bytes_limit: usize,
    max_session_memory_bytes: usize,
    max_session_pending_calls: usize,
    outbound_pending_per_peer: usize,
    callback_probe_history: usize,
    session_queue_weight_bytes: usize,
    retained_field_bytes_per_application: usize,
}

#[derive(Serialize)]
struct DirectSnapshot {
    active_grants: usize,
    centralized_calls_forwarded: u64,
}

#[derive(Serialize)]
struct TruncatedSnapshot {
    applications: usize,
    network_sessions: usize,
    services: usize,
    subscriptions: usize,
    pending: usize,
    offline_domains: usize,
    paused_domains: usize,
}

#[derive(Serialize)]
struct SnapshotPayload {
    boot: u64,
    applications: usize,
    network_sessions: usize,
    resources: usize,
    pending_calls: usize,
    alive: bool,
    core_ready: bool,
    ready: bool,
    stopping: bool,
    health: serde_json::Value,
    connections: serde_json::Value,
    network_runtime: &'static str,
    scheduler: SchedulerSnapshot,
    capacity: CapacitySnapshot,
    direct: DirectSnapshot,
    recent_failures: Vec<FailureRecord>,
    metrics: BTreeMap<String, u64>,
    logging: serde_json::Value,
    diagnostics: serde_json::Value,
    network_publication_queue: usize,
    objects: ObjectsSnapshot,
    truncated: TruncatedSnapshot,
}

#[derive(Default)]
struct ShardSnapshotRows {
    applications: Vec<AppSnapshot>,
    resources_count: usize,
    pending_count: usize,
    centralized_calls_bytes: usize,
    active_grants: usize,
    centralized_calls_forwarded: u64,
    network_publication_queue: usize,
    services: BTreeMap<ServiceKey, CollectedService>,
    total_services: usize,
    subscriptions: BTreeMap<u64, SubscriptionSnapshot>,
    total_subscriptions: usize,
    pending: BTreeMap<u64, PendingSnapshot>,
    offline_domains: BTreeSet<String>,
    total_offline_domains: usize,
    paused_domains: BTreeSet<String>,
    total_paused_domains: usize,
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
    scheduler: SchedulerSnapshot,
    registrations_used: usize,
    registrations_limit: usize,
    centralized_calls_bytes: usize,
    centralized_calls_bytes_limit: usize,
    max_sessions: usize,
    max_session_memory_bytes: usize,
    max_session_pending_calls: usize,
    active_grants: usize,
    centralized_calls_forwarded: u64,
    recent_failures: Vec<FailureRecord>,
    metrics: BTreeMap<String, u64>,
    diagnostics: serde_json::Value,
    dynamic_diagnostics: Option<serde_json::Value>,
    runtime_lock: serde_json::Value,
    network_publication_queue: usize,
    objects: ObjectsSnapshot,
    truncated: TruncatedSnapshot,
}

fn materialize_diagnostics(
    mut diagnostics: serde_json::Value,
    dynamic_diagnostics: Option<serde_json::Value>,
    runtime_lock: serde_json::Value,
) -> serde_json::Value {
    let already_truncated = diagnostics
        .get("truncated")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if !already_truncated {
        if !diagnostics.is_object() {
            diagnostics = serde_json::Value::Object(serde_json::Map::new());
        }
        if let Some(obj) = diagnostics.as_object_mut() {
            if let Some(serde_json::Value::Object(extra)) = dynamic_diagnostics {
                for (k, v) in extra {
                    obj.insert(k, v);
                }
            }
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
    /// Materialize the bounded JSON value outside all runtime locks.
    pub fn into_value(self) -> serde_json::Value {
        let diagnostics = materialize_diagnostics(
            self.diagnostics,
            self.dynamic_diagnostics,
            self.runtime_lock,
        );
        let logging = build_logging_info();
        let payload = SnapshotPayload {
            boot: self.boot,
            applications: self.application_count,
            network_sessions: self.network_session_count,
            resources: self.resources_count,
            pending_calls: self.pending_count,
            alive: true,
            core_ready: self.core_ready,
            ready: self.core_ready,
            stopping: self.stopping,
            health: self.health,
            connections: self.connections,
            network_runtime: "async_gateway",
            scheduler: self.scheduler,
            capacity: CapacitySnapshot {
                sessions_total_including_internal: self.max_sessions,
                network_sessions_limit: MAX_NETWORK_SESSIONS,
                registrations_used: self.registrations_used,
                registrations_limit: self.registrations_limit,
                centralized_calls_bytes_used: self.centralized_calls_bytes,
                centralized_calls_bytes_limit: self.centralized_calls_bytes_limit,
                max_session_memory_bytes: self.max_session_memory_bytes,
                max_session_pending_calls: self.max_session_pending_calls,
                outbound_pending_per_peer: OUTBOUND_PENDING_CALLS,
                callback_probe_history: CALLBACK_PROBE_HISTORY,
                session_queue_weight_bytes: SESSION_QUEUE_BYTES,
                retained_field_bytes_per_application: self.max_session_memory_bytes,
            },
            direct: DirectSnapshot {
                active_grants: self.active_grants,
                centralized_calls_forwarded: self.centralized_calls_forwarded,
            },
            recent_failures: self.recent_failures,
            metrics: self.metrics,
            logging,
            diagnostics,
            network_publication_queue: self.network_publication_queue,
            objects: self.objects,
            truncated: self.truncated,
        };
        serde_json::to_value(payload).expect("snapshot payload serialization is infallible")
    }
}

fn insert_bounded_map<K: Ord, V>(map: &mut BTreeMap<K, V>, limit: usize, key: K, value: V) {
    if limit == 0 {
        return;
    }
    if map.len() < limit {
        map.insert(key, value);
    } else if map.last_key_value().is_some_and(|(last, _)| key < *last) {
        map.pop_last();
        map.insert(key, value);
    }
}

fn insert_bounded_set(set: &mut BTreeSet<String>, limit: usize, value: &str) {
    if limit == 0 {
        return;
    }
    if set.len() < limit {
        set.insert(text(value));
    } else if set.last().is_some_and(|last| value < last.as_str()) {
        set.pop_last();
        set.insert(text(value));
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
    keys.extend(
        shard
            .registry
            .discovery_entries()
            .map(|(svc, _)| svc.to_owned()),
    );
    keys.extend(
        shard
            .registry
            .transport_ready_entries()
            .map(|(svc, _)| svc.to_owned()),
    );
    for (&handle, reg) in shard.registry.registrations() {
        if let Some(value) = reg
            .meta
            .field_payload
            .as_deref()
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
                rows.total_subscriptions = rows.total_subscriptions.saturating_add(1);
                let handle_raw = handle.raw();
                let should_keep = rows.subscriptions.len() < limit
                    || rows
                        .subscriptions
                        .last_key_value()
                        .is_some_and(|(&last, _)| handle_raw < last);
                if should_keep {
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
                    let svc = from_proto_service(service);
                    insert_bounded_map(
                        &mut rows.subscriptions,
                        limit,
                        handle_raw,
                        SubscriptionSnapshot {
                            handle: handle_raw,
                            owner: reg.owner.raw(),
                            service: TruncatedServiceKey::from_key(&svc),
                            events: events.iter().take(limit).copied().collect(),
                            events_truncated: events.len().saturating_sub(limit),
                            state,
                        },
                    );
                }
            }
            RegistrationKind::Find(_) => {}
        }
    }

    rows.total_services = rows.total_services.saturating_add(keys.len());
    for proto_service in keys {
        let service = from_proto_service(&proto_service);
        let should_keep = rows.services.len() < limit
            || rows
                .services
                .last_key_value()
                .is_some_and(|(last, _)| service < *last);
        if !should_keep {
            continue;
        }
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
        insert_bounded_map(
            &mut rows.services,
            limit,
            service.clone(),
            CollectedService {
                service,
                discovered,
                local_available,
                raw_transport_ready,
                providers,
                uses,
                domain_online,
            },
        );
    }

    for (&token, rec, res) in shard.calls.iter_entries() {
        let should_keep = rows.pending.len() < limit
            || rows
                .pending
                .last_key_value()
                .is_some_and(|(&last, _)| token < last);
        if !should_keep {
            continue;
        }
        let mut site = res.site.clone();
        if site.progress.last_confirmed == "handler_queue" && res.handler.wrote_ipc(site.trace_id) {
            site.progress.last_confirmed = "handler_ipc_write_complete";
        }
        insert_bounded_map(
            &mut rows.pending,
            limit,
            token,
            PendingSnapshot {
                token,
                caller: rec.caller.raw(),
                handler: rec.handler.raw(),
                operation: rec.operation,
                call: site,
                remaining_ms: u128::from(
                    rec.deadline.saturating_duration_since(now_mono).as_millis(),
                ),
                send_only: rec.is_send_only(),
            },
        );
    }

    for domain in shard.registry.offline_domains() {
        rows.total_offline_domains = rows.total_offline_domains.saturating_add(1);
        insert_bounded_set(&mut rows.offline_domains, limit, domain);
    }
    for domain in shard.registry.paused_domains() {
        rows.total_paused_domains = rows.total_paused_domains.saturating_add(1);
        insert_bounded_set(&mut rows.paused_domains, limit, domain);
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
        self.capture_snapshot()
    }

    pub async fn capture_observer_snapshot_async(
        &self,
        operation: u64,
        peer_identity: Option<&someipx_ipc::local_auth::PeerIdentity>,
    ) -> Result<SnapshotData, someipx_ipc::Error> {
        self.authorize_observer(operation, &someipx_ipc::Command::Snapshot, peer_identity)?;
        self.capture_snapshot_async().await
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
                name: text(&app.name),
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
                name: text(&app.name),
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

    fn finish_snapshot(
        &self,
        limit: usize,
        application_count: usize,
        network_session_count: usize,
        network_sessions: Vec<NetworkSessionSnapshot>,
        rows: ShardSnapshotRows,
    ) -> SnapshotData {
        // Phase 3: Outside all shard and session locks, project bounded views and read
        // global observation stores + atomic per-shard lock & runtime metrics.
        let services: Vec<ServiceSnapshot> = rows
            .services
            .into_values()
            .map(|svc| {
                let healthy = self.global.connections.healthy(&svc.service);
                let transport_ready = svc.domain_online
                    && (svc.local_available || (healthy && svc.raw_transport_ready));
                ServiceSnapshot {
                    service: TruncatedServiceKey::from_key(&svc.service),
                    discovered: svc.discovered,
                    transport_ready,
                    connection_health: if healthy { "healthy" } else { "degraded" },
                    providers: svc.providers,
                    uses: svc.uses,
                    domain_online: svc.domain_online,
                }
            })
            .collect();

        let stopping = self.global.is_stopping();
        let core_ready = !stopping && self.global.health.ready();
        let health = self.global.health.snapshot();
        let connections = self.global.connections.snapshot();
        let diagnostics = self.global.diagnostics.lock().clone();
        let dynamic_diagnostics = self
            .global
            .diagnostics_provider
            .read()
            .as_ref()
            .map(|f| f());
        let runtime_lock = self.runtime_lock_metrics();
        let recent_failures: Vec<FailureRecord> =
            self.global.recent_failures.lock().iter().cloned().collect();
        let metrics = self.global.metrics.snapshot();
        let (scheduler_samples, scheduler_max_us, scheduler_over_10ms) =
            self.global.metrics.scheduler_snapshot();

        SnapshotData {
            boot: self.global.boot,
            application_count,
            network_session_count,
            resources_count: rows.resources_count,
            pending_count: rows.pending_count,
            core_ready,
            stopping,
            health,
            connections,
            scheduler: SchedulerSnapshot {
                samples: scheduler_samples,
                max_us: scheduler_max_us,
                over_10ms: scheduler_over_10ms,
            },
            registrations_used: self.global.registrations_used(),
            registrations_limit: self.global.max_registrations,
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
            dynamic_diagnostics,
            runtime_lock,
            network_publication_queue: rows.network_publication_queue,
            objects: ObjectsSnapshot {
                applications: rows.applications,
                network_sessions,
                services,
                subscriptions: rows.subscriptions.into_values().collect(),
                pending: rows.pending.into_values().collect(),
                offline_domains: rows.offline_domains.into_iter().collect(),
                paused_domains: rows.paused_domains.into_iter().collect(),
            },
            truncated: TruncatedSnapshot {
                applications: application_count.saturating_sub(limit),
                network_sessions: network_session_count.saturating_sub(limit),
                services: rows.total_services.saturating_sub(limit),
                subscriptions: rows.total_subscriptions.saturating_sub(limit),
                pending: rows.pending_count.saturating_sub(limit),
                offline_domains: rows.total_offline_domains.saturating_sub(limit),
                paused_domains: rows.total_paused_domains.saturating_sub(limit),
            },
        }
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

        Ok(self.finish_snapshot(
            limit,
            application_count,
            network_session_count,
            network_sessions,
            rows,
        ))
    }

    /// Async non-blocking variant of [`capture_snapshot`](Self::capture_snapshot)
    /// that awaits each shard owner directly without blocking a worker thread.
    pub async fn capture_snapshot_async(&self) -> Result<SnapshotData, someipx_ipc::Error> {
        let limit = DIAGNOSTIC_OBJECTS;
        let (application_count, network_session_count, applications, network_sessions) =
            self.capture_session_snapshots(limit);
        let mut rows = ShardSnapshotRows {
            applications,
            ..Default::default()
        };
        for index in 0..self.shards.len() {
            rows = self
                .control_async(index, move |rt| {
                    let shard = rt.shards[index].lock();
                    collect_shard_snapshot(&shard, &rt.global, limit, &mut rows);
                    rows
                })
                .await?;
        }
        Ok(self.finish_snapshot(
            limit,
            application_count,
            network_session_count,
            network_sessions,
            rows,
        ))
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        self.capture_snapshot().unwrap().into_value()
    }
}

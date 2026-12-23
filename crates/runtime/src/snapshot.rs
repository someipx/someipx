//! Bounded, payload-free diagnostic projection. Kept separate from command routing.
use crate::{AppRole, CallSite, Resource, Runtime, SESSION_QUEUE_BYTES, limits::*};
use someipx_ipc::{ServiceKey, SubscriptionState};
use someipx_observability as logging;
use std::sync::Arc;
use std::time::Instant;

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
}
struct NetworkSessionSnapshot {
    id: u64,
    name: String,
    generation: u64,
}
struct ServiceSnapshot {
    service: ServiceKey,
    discovered: bool,
    transport_ready: bool,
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

/// Captured snapshot fields taken under the runtime lock so JSON materialization
/// and cloning of pre-sized diagnostics happen outside the global lock.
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
    centralized_calls_bytes: usize,
    active_grants: usize,
    centralized_calls_forwarded: u64,
    recent_failures: Vec<serde_json::Value>,
    metrics: std::collections::BTreeMap<String, u64>,
    diagnostics: Arc<serde_json::Value>,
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
    /// Materialize the bounded JSON value outside the runtime lock.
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
                serde_json::json!({
                    "service": key(&service.service),
                    "discovered": service.discovered,
                    "transport_ready": service.transport_ready,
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
        let diagnostics = Arc::unwrap_or_clone(self.diagnostics);
        serde_json::json!({
            "boot": self.boot,
            "applications": self.application_count,
            "network_sessions": self.network_session_count,
            "resources": self.resources_count,
            "pending_calls": self.pending_count,
            "alive": true, "core_ready": self.core_ready, "ready": self.core_ready,
            "stopping": self.stopping, "health": self.health,
            "connections": self.connections,
            "network_runtime": "async_gateway",
            "scheduler": {
                "samples": self.scheduler_samples, "max_us": self.scheduler_max_us,
                "over_10ms": self.scheduler_over_10ms,
            },
            "capacity": {
                "sessions_total_including_internal": MAX_SESSIONS,
                "network_sessions_limit": MAX_NETWORK_SESSIONS,
                "registry_bytes_used": self.registry_bytes,
                "registry_bytes_limit": REGISTRY_MEMORY_BYTES,
                "centralized_calls_bytes_used": self.centralized_calls_bytes,
                "centralized_calls_bytes_limit": CENTRALIZED_CALLS_MEMORY_BYTES,
                "outbound_pending_per_peer": OUTBOUND_PENDING_CALLS,
                "callback_probe_history": CALLBACK_PROBE_HISTORY,
                "session_queue_weight_bytes": SESSION_QUEUE_BYTES,
                "retained_field_bytes_per_application": SESSION_QUEUE_BYTES,
            },
            "direct": {
                "active_grants": self.active_grants,
                "centralized_calls_forwarded": self.centralized_calls_forwarded,
            },
            "recent_failures": self.recent_failures,
            "metrics": self.metrics, "logging": logging::stats(),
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
            return Err(someipx_ipc::Error::resource_exhausted(
                someipx_ipc::ResourceCause::ItemsExhausted,
                "status busy",
            ));
        };
        let captured = self.capture_observer_snapshot(operation, None)?;
        Ok(someipx_ipc::Reply::Snapshot {
            value: captured.into_value(),
        })
    }
    /// Capture an observer snapshot under the runtime lock; caller holds a snapshot
    /// permit and calls [`SnapshotData::into_value`] after dropping the lock.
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
        if let Some(policy) = &self.authorizer {
            let session = someipx_ipc::Session {
                boot: self.boot,
                id: 0,
                generation: 0,
            };
            let request = someipx_ipc::RequestContext {
                daemon_boot: self.boot,
                ..Default::default()
            };
            policy.authorize(
                command,
                &crate::AuthorizationContext {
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
    /// Authorize a privileged administrative command (`ReloadSecurity`,
    /// `PauseDomain`, `ResumeDomain`) after kernel UID and socket-channel checks.
    pub fn authorize_admin(
        &self,
        operation: u64,
        command: &someipx_ipc::Command,
        peer_identity: &someipx_ipc::local_auth::PeerIdentity,
    ) -> Result<(), someipx_ipc::Error> {
        if let Some(policy) = &self.authorizer {
            let session = someipx_ipc::Session {
                boot: self.boot,
                id: 0,
                generation: 0,
            };
            let request = someipx_ipc::RequestContext {
                daemon_boot: self.boot,
                ..Default::default()
            };
            policy.authorize(
                command,
                &crate::AuthorizationContext {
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
    pub(super) fn capture_snapshot(&self) -> SnapshotData {
        let limit = DIAGNOSTIC_OBJECTS;
        let mut app_rows = Vec::new();
        let mut network_rows = Vec::new();
        for (&id, app) in &self.apps {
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

        let mut keys = std::collections::BTreeSet::new();
        keys.extend(self.discovery.keys().cloned());
        keys.extend(self.transport_ready.keys().cloned());
        let mut raw_subscriptions = Vec::new();
        for (&handle, resource) in &self.resources {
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
                    raw_subscriptions.push((handle, resource.owner, service, events));
                }
                Resource::Find(_) => {}
            }
        }
        let total_services = keys.len();
        let services: Vec<_> = keys
            .into_iter()
            .take(limit)
            .map(|service| {
                let discovered = self.local_available(&service)
                    || self
                        .discovery
                        .get(&service)
                        .copied()
                        .unwrap_or_else(|| self.available(&service));
                let transport_ready = self.ready(&service);
                let healthy = self.connections.healthy(&service);
                let providers = self.provider_counts.get(&service).copied().unwrap_or(0);
                let uses = self.use_counts.get(&service).copied().unwrap_or(0);
                let domain_online = !self.domain_effectively_offline(&service.domain);
                ServiceSnapshot {
                    service,
                    discovered,
                    transport_ready,
                    healthy,
                    providers,
                    uses,
                    domain_online,
                }
            })
            .collect();

        raw_subscriptions.sort_by_key(|(handle, _, _, _)| *handle);
        let total_subscriptions = raw_subscriptions.len();
        let subscriptions: Vec<_> = raw_subscriptions
            .into_iter()
            .take(limit)
            .map(|(handle, owner, service, events)| {
                let state = if self.local_available(service) {
                    SubscriptionState::Active
                } else if self.domain_effectively_offline(&service.domain)
                    || self.discovery.get(service) == Some(&false)
                {
                    SubscriptionState::WaitingService
                } else {
                    self.subscription_states
                        .get(&handle)
                        .copied()
                        .unwrap_or(SubscriptionState::WaitingService)
                };
                SubscriptionSnapshot {
                    handle,
                    owner,
                    service: service.clone(),
                    events: events.iter().take(limit).copied().collect(),
                    events_truncated: events.len().saturating_sub(limit),
                    state,
                }
            })
            .collect();

        let now = Instant::now();
        let mut pending_rows: Vec<_> = self.calls.iter().collect();
        pending_rows.sort_by_key(|(token, _)| **token);
        let pending_count = pending_rows.len();
        let pending: Vec<_> = pending_rows
            .into_iter()
            .take(limit)
            .map(|(&token, call)| {
                let mut site = call.site.clone();
                if site.progress.last_confirmed == "handler_queue"
                    && self.handler_wrote_ipc(call.handler, site.trace_id)
                {
                    site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                PendingSnapshot {
                    token,
                    caller: call.caller,
                    handler: call.handler,
                    operation: call.operation,
                    site,
                    remaining_ms: call.deadline.saturating_duration_since(now).as_millis(),
                    send_only: call.send_only,
                }
            })
            .collect();

        let mut offline: Vec<_> = self.offline_domains.iter().collect();
        offline.sort();
        let total_offline_domains = offline.len();
        let offline_domains: Vec<_> = offline.into_iter().take(limit).cloned().collect();
        let mut paused: Vec<_> = self.paused_domains.iter().collect();
        paused.sort();
        let total_paused_domains = paused.len();
        let paused_domains: Vec<_> = paused.into_iter().take(limit).cloned().collect();

        let core_ready = !self.stopping && self.health.ready();
        let direct_summary = self.direct.summary();
        let recent_failures: Vec<_> = self.recent_failures.lock().iter().cloned().collect();
        SnapshotData {
            boot: self.boot,
            application_count,
            network_session_count,
            resources_count: self.resources.len(),
            pending_count,
            core_ready,
            stopping: self.stopping,
            health: self.health.snapshot(),
            connections: self.connections.snapshot(),
            scheduler_samples: self.scheduler_samples,
            scheduler_max_us: self.scheduler_max_us,
            scheduler_over_10ms: self.scheduler_over_10ms,
            registry_bytes: self.registry_bytes,
            centralized_calls_bytes: self.centralized_calls_bytes,
            active_grants: direct_summary.active_grants,
            centralized_calls_forwarded: self.centralized_calls_forwarded,
            recent_failures,
            metrics: self.metrics.snapshot(),
            diagnostics: Arc::clone(&self.diagnostics_projected),
            network_publication_queue: self.network_publications.lock().items,
            applications,
            network_sessions,
            services,
            total_services,
            subscriptions,
            total_subscriptions,
            pending,
            offline_domains,
            total_offline_domains,
            paused_domains,
            total_paused_domains,
        }
    }
    pub(super) fn snapshot(&self) -> serde_json::Value {
        self.capture_snapshot().into_value()
    }
}

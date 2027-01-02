//! Per-domain SD workers. Only configured interface templates can create dynamic routes.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.

mod events;
mod policy;
mod worker;

#[cfg(test)]
use policy::{offered_route, reconcile_offers};
#[cfg(test)]
use someipx_protocol::id::LocalOfferPeriod;
#[cfg(test)]
use someipx_protocol::offer::NetworkOfferTracker;
#[cfg(test)]
use someipx_runtime::limits::MAX_DISCOVERED_SERVICES;
#[cfg(test)]
use someipx_transport::discovery::DiscoveryDriver;
#[cfg(test)]
use someipx_wire::sd::{OptionValue, option_type};

use crate::remote::Route;
use someipx_config::{ConfigStore, Domain, ServiceKey};
use someipx_ipc::ServiceKey as ApiService;
use someipx_protocol::id::ServiceKey as WireService;
use someipx_protocol::sd::SdStatus;
use std::{cell::RefCell, collections::BTreeMap, rc::Rc, sync::Arc, time::Duration};

struct SdDiagnostics {
    runtime: Arc<someipx_runtime::Runtime>,
    domain: String,
    last: Option<(SdStatus, usize)>,
}

impl SdDiagnostics {
    fn new(runtime: Arc<someipx_runtime::Runtime>, domain: String) -> Self {
        runtime.set_sd_diagnostics(&domain, None);
        Self {
            runtime,
            domain,
            last: None,
        }
    }

    fn update(&mut self, status: SdStatus, deferred_instances: usize) {
        if self.last == Some((status, deferred_instances)) {
            return;
        }
        if let Some((prev, _)) = self.last
            && prev.receive_paused != status.receive_paused
        {
            log::warn!(
                target: "network.sd",
                "event=receive_paused domain={} paused={} pending_replies={} queued_packets={}",
                self.domain,
                status.receive_paused,
                status.pending_replies,
                status.queued_packets
            );
        }
        self.runtime.set_sd_diagnostics(
            &self.domain,
            Some(serde_json::json!({
                "peer_capacity": status.peer_capacity,
                "peers": status.peers,
                "pending_replies": status.pending_replies,
                "queued_packets": status.queued_packets,
                "peer_capacity_drops": status.peer_capacity_drops,
                "receive_paused": status.receive_paused,
                "send_errors": status.send_errors,
                "deferred_instances": deferred_instances,
            })),
        );
        self.last = Some((status, deferred_instances));
    }
}

impl Drop for SdDiagnostics {
    fn drop(&mut self) {
        self.runtime.set_sd_diagnostics(&self.domain, None);
    }
}

fn wire(k: &ServiceKey) -> WireService {
    WireService {
        service: k.service_id,
        instance: k.instance_id,
        major: k.major,
    }
}

fn api(k: &ServiceKey) -> ApiService {
    ApiService {
        domain: k.domain.clone(),
        service_id: k.service_id,
        instance_id: k.instance_id,
        major: k.major,
    }
}

fn key(domain: &str, k: WireService) -> ServiceKey {
    ServiceKey {
        domain: domain.into(),
        service_id: k.service,
        instance_id: k.instance,
        major: k.major,
    }
}

pub fn start(
    ctx: Rc<crate::context::WorkerContext>,
    configs: Rc<RefCell<ConfigStore>>,
    routes: Rc<RefCell<BTreeMap<ServiceKey, Route>>>,
    routes_changes: tokio::sync::watch::Sender<u64>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let runtime = Arc::clone(ctx.runtime());
        let mut host_changes = ctx.host().changes();
        let mut pause_changes = runtime.domain_pause_changes_for_shard(ctx.shard_index());
        let mut workers: BTreeMap<
            String,
            (
                Domain,
                u64,
                tokio::sync::watch::Sender<bool>,
                tokio::task::JoinHandle<()>,
            ),
        > = BTreeMap::new();
        while !*shutdown.borrow() {
            let effective = configs.borrow().effective().clone();
            let domains = &effective.domains;
            let remove: Vec<_> = workers
                .iter()
                .filter(|(name, (old, generation, _, task))| {
                    domains.get(*name) != Some(old)
                        || ctx.host().generation(old) != Some(*generation)
                        || runtime.is_domain_paused(name)
                        || task.is_finished()
                })
                .map(|(name, _)| name.clone())
                .collect();
            for name in remove {
                if let Some((_, _, stop, join)) = workers.remove(&name) {
                    let _ = stop.send(true);
                    let _ = join.await;
                    if !domains.contains_key(&name) {
                        runtime.connections().forget_domain(&name);
                    }
                }
            }
            for (name, domain) in domains {
                if workers.contains_key(name) || runtime.is_domain_paused(name) {
                    continue;
                }
                let Some(network_generation) = ctx.host().generation(domain) else {
                    continue;
                };
                let (stop, worker_stop) = tokio::sync::watch::channel(false);
                let worker_domain = domain.clone();
                let runtime_for_guard = Arc::clone(&runtime);
                let domain_name = name.clone();
                runtime_for_guard.set_sd_domain_active(&domain_name, true);
                let worker_ctx = ctx.clone();
                let configs = configs.clone();
                let routes = routes.clone();
                let routes_changes = routes_changes.clone();
                let worker_config_changes = config_changes.clone();
                let join = tokio::task::spawn_local(async move {
                    struct ActiveSdGuard {
                        runtime: Arc<someipx_runtime::Runtime>,
                        domain: String,
                    }
                    impl Drop for ActiveSdGuard {
                        fn drop(&mut self) {
                            self.runtime.set_sd_domain_active(&self.domain, false);
                        }
                    }
                    let _active = ActiveSdGuard {
                        runtime: runtime_for_guard,
                        domain: domain_name,
                    };
                    worker::run(
                        worker_domain,
                        network_generation,
                        worker_ctx,
                        configs,
                        routes,
                        routes_changes,
                        worker_config_changes,
                        worker_stop,
                    )
                    .await
                });
                workers.insert(
                    name.clone(),
                    (domain.clone(), network_generation, stop, join),
                );
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = config_changes.changed() => {},
                _ = host_changes.changed() => {},
                _ = pause_changes.changed() => {},
                _ = tokio::time::sleep(Duration::from_millis(500)) => {},
            }
        }
        for (_, (domain, _, stop, join)) in workers {
            let _ = stop.send(true);
            let _ = join.await;
            routes.borrow_mut().retain(|k, _| k.domain != domain.name);
            routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
        }
    })
}

#[cfg(test)]
#[path = "../internal_tests/discovery_tests/mod.rs"]
mod offer_route_tests;

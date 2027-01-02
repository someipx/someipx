//! Gateway worker reconciliation loop: tracks desired endpoints and manages listener tasks.

use super::endpoint::{EndpointConfig, endpoint};
use super::{Configs, Table, key};
use crate::context::WorkerContext;
use someipx_config::{EffectiveConfig, EffectiveProvidedService, Transport};
use std::{cell::RefCell, collections::BTreeMap, io, net::SocketAddr, rc::Rc, time::Duration};
use tokio::{sync::watch, task::JoinHandle};

type EndpointKey = (String, SocketAddr, Transport);
type DesiredEndpoint = (
    Vec<EffectiveProvidedService>,
    usize,
    Option<someipx_config::SecurityProfile>,
    u64,
    u32,
    someipx_wire::ReceiveReturnCode,
);

struct Worker {
    tp_timeout_ms: u64,
    tp_separation_time_us: u32,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    epoch: u64,
    security_generation: Option<u64>,
    table: Table,
    budget: usize,
    profile: Option<someipx_config::SecurityProfile>,
    stop: watch::Sender<bool>,
    task: JoinHandle<io::Result<()>>,
    diagnostic: someipx_runtime::connections::Connection,
}

fn collect_desired_endpoints(
    ctx: &WorkerContext,
    effective: &EffectiveConfig,
    secure: bool,
) -> BTreeMap<EndpointKey, DesiredEndpoint> {
    let mut desired: BTreeMap<EndpointKey, DesiredEndpoint> = BTreeMap::new();
    for s in effective.services.values() {
        let Some(d) = effective.domains.get(&s.domain) else {
            continue;
        };
        if !ctx.host().online(d) || ctx.runtime().is_domain_paused(&d.name) {
            continue;
        }
        for (t, port) in [
            (Transport::Udp, s.udp_port),
            (Transport::Tcp, s.tcp_port),
            (Transport::Tls, s.tcp_port),
            (Transport::Dtls, s.udp_port),
        ] {
            if matches!(t, Transport::Tls | Transport::Dtls) != secure {
                continue;
            }
            let Some(port) = port else { continue };
            if !s.methods.iter().any(|m| m.transport == t)
                && !s.events.iter().any(|e| e.transport == t)
            {
                continue;
            }
            let p = s
                .security
                .as_ref()
                .and_then(|n| effective.security_profiles.get(n))
                .cloned();
            let Ok(address) =
                someipx_platform::scope_socket_addr(SocketAddr::new(d.address, port), &d.interface)
            else {
                continue;
            };
            desired
                .entry((d.name.clone(), address, t.clone()))
                .or_insert_with(|| {
                    (
                        Vec::new(),
                        someipx_config::UDP_DATAGRAM_BUDGET,
                        p,
                        d.tp_reassembly_timeout_ms,
                        d.tp_separation_time_us,
                        crate::host::receive_return_code(d),
                    )
                })
                .0
                .push(s.clone());
        }
    }
    desired
}

async fn reconcile_workers(
    ctx: &Rc<WorkerContext>,
    effective: &EffectiveConfig,
    desired: BTreeMap<EndpointKey, DesiredEndpoint>,
    workers: &mut BTreeMap<EndpointKey, Worker>,
    used: &mut BTreeMap<EndpointKey, u64>,
    secure: bool,
) {
    let gone: Vec<_> = workers
        .keys()
        .filter(|k| {
            !desired.contains_key(*k)
                || ctx
                    .endpoints()
                    .generation(k.1, matches!(k.2, Transport::Udp | Transport::Dtls), secure)
                    .is_none()
        })
        .cloned()
        .collect();
    for k in gone {
        if let Some(w) = workers.remove(&k) {
            let _ = w.stop.send(true);
            let _ = w.task.await;
            w.diagnostic.abandon();
        }
    }
    for (
        k,
        (services, budget, profile, tp_timeout_ms, tp_separation_time_us, receive_return_code),
    ) in desired
    {
        let Some(epoch) = ctx.endpoints().generation(
            k.1,
            matches!(k.2, Transport::Udp | Transport::Dtls),
            secure,
        ) else {
            continue;
        };
        let security_generation = profile.as_ref().and_then(|p| {
            ctx.endpoints()
                .security_profile(p)
                .ok()
                .map(|c| c.context_generation)
        });
        if let Some(w) = workers.get(&k)
            && w.epoch == epoch
            && w.security_generation == security_generation
            && w.tp_timeout_ms == tp_timeout_ms
            && w.tp_separation_time_us == tp_separation_time_us
            && w.receive_return_code == receive_return_code
            && w.budget == budget
            && w.profile == profile
            && !w.task.is_finished()
        {
            if **w.table.borrow() != services {
                w.diagnostic.services(services.iter().map(key).collect());
                *w.table.borrow_mut() = Rc::new(services);
            }
            continue;
        }
        if let Some(w) = workers.remove(&k) {
            let abandoned = **w.table.borrow() != services;
            let _ = w.stop.send(true);
            let _ = w.task.await;
            if abandoned {
                w.diagnostic.abandon();
            }
        }
        let (table, (tx, rx)) = (
            Rc::new(RefCell::new(Rc::new(services))),
            watch::channel(false),
        );
        let transport = k.2.clone();
        let drain = used.insert(k.clone(), epoch) == Some(epoch);
        let services = table.borrow().iter().map(key).collect::<Vec<_>>();
        let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
            domain: services
                .first()
                .map(|k| k.domain.clone())
                .unwrap_or_default(),
            services,
            role: "listener",
            transport: crate::execution::transport(&transport),
            local: Some(k.1),
            peer: None,
            recoverable: true,
        });
        let domain = &effective.domains[&k.0];
        let socket_qos = domain
            .qos
            .for_transport(&transport)
            .merge_override(table.borrow().first().map(|s| s.qos).unwrap_or_default());
        let task = tokio::task::spawn_local(endpoint(
            EndpointConfig {
                epoch,
                interface: domain.interface.clone(),
                socket_buffers: domain.socket_buffers,
                socket_qos,
                tcp_keepalive: domain.tcp_keepalive,
                multicast_ttl: domain.multicast_ttl,
                addr: k.1,
                transport,
                budget,
                profile: profile.clone(),
                drain,
                tp_timeout_ms,
                tp_separation_time_us,
                receive_return_code,
            },
            table.clone(),
            ctx.clone(),
            rx,
            diagnostic.clone(),
        ));
        workers.insert(
            k,
            Worker {
                tp_timeout_ms,
                tp_separation_time_us,
                receive_return_code,
                epoch,
                security_generation,
                table,
                budget,
                profile,
                stop: tx,
                task,
                diagnostic,
            },
        );
    }
}

pub fn start(
    ctx: Rc<WorkerContext>,
    configs: Configs,
    mut config_changes: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
    secure: bool,
) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut workers: BTreeMap<EndpointKey, Worker> = BTreeMap::new();
        let mut used = BTreeMap::<EndpointKey, u64>::new();
        let mut host_changes = ctx.host().changes();
        let mut binding_changes = ctx.endpoints().binding_changes();
        let mut pause_changes = ctx
            .runtime()
            .domain_pause_changes_for_shard(ctx.shard_index());
        let mut fallback = tokio::time::interval(Duration::from_millis(500));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut first = true;
        loop {
            if !first {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = config_changes.changed() => {},
                    _ = host_changes.changed() => {},
                    _ = binding_changes.changed() => {},
                    _ = pause_changes.changed() => {},
                    _ = fallback.tick() => {},
                }
            }
            first = false;
            if *shutdown.borrow() {
                break;
            }
            used.retain(|(_, addr, t), epoch| {
                ctx.endpoints().generation(
                    *addr,
                    matches!(t, Transport::Udp | Transport::Dtls),
                    secure,
                ) == Some(*epoch)
            });
            let effective = configs.borrow().effective().clone();
            let desired = collect_desired_endpoints(&ctx, &effective, secure);
            reconcile_workers(&ctx, &effective, desired, &mut workers, &mut used, secure).await;
        }
        for w in workers.values() {
            let _ = w.stop.send(true);
        }
        for (_, w) in workers {
            let _ = w.task.await;
        }
    })
}

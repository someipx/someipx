//! Per-domain SD workers. Only configured interface templates can create dynamic routes.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.
use crate::remote::Route;
use someipx_config::{ConfigStore, Domain, ServiceKey};
use someipx_ipc::ServiceKey as ApiService;
use someipx_runtime::limits::*;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::option_type;

use someipx_transport::discovery::{
    DiscoveryEngine, DiscoveryStatus, Event, ServiceKey as WireService,
};
use someipx_wire::sd::{OfferTiming, OptionValue};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::Duration,
};
struct SdDiagnostics {
    runtime: Arc<someipx_runtime::Runtime>,
    domain: String,
    last: Option<(DiscoveryStatus, usize)>,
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
    fn update(&mut self, status: DiscoveryStatus, deferred_instances: usize) {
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
// PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00233: required transport options
// must be usable together before an Offer can refresh the discovery cache.
fn offered_route(
    template: &someipx_config::ServiceContract,
    local_address: std::net::IpAddr,
    minor: u32,
    endpoints: &[OptionValue],
) -> Option<Route> {
    let mut interface = template.clone();
    interface.minor = minor;
    // PRS_SOMEIPSD_00476: received endpoints replace static delivery.
    let mut udp_required = false;
    let mut tcp_required = false;
    for transport in template
        .methods
        .iter()
        .map(|m| &m.transport)
        .chain(template.events.iter().map(|e| &e.transport))
    {
        match transport {
            someipx_config::Transport::Udp | someipx_config::Transport::Dtls => udp_required = true,
            someipx_config::Transport::Tcp | someipx_config::Transport::Tls => tcp_required = true,
        }
    }
    // Port numbers are deployment hints, not transport requirements. A client
    // watching only availability can accept either advertised transport.
    let watch_only = !udp_required && !tcp_required;
    interface.udp_port = None;
    interface.tcp_port = None;
    let mut udp = None;
    let mut tcp = None;
    for option in endpoints {
        if !matches!(
            option.kind,
            option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
        ) {
            continue;
        }
        let (ip, port, protocol) = option.endpoint().ok()?;
        if port == 0
            || ip.is_ipv4() != local_address.is_ipv4()
            || (protocol == ip_protocol::UDP && !udp_required && !watch_only)
            || (protocol == ip_protocol::TCP && !tcp_required && !watch_only)
        {
            continue;
        }
        match protocol {
            ip_protocol::UDP => {
                interface.udp_port = Some(port);
                udp = Some(SocketAddr::new(ip, port));
            }
            ip_protocol::TCP => {
                interface.tcp_port = Some(port);
                tcp = Some(SocketAddr::new(ip, port));
            }
            _ => return None,
        }
    }
    if (udp_required && interface.udp_port.is_none())
        || (tcp_required && interface.tcp_port.is_none())
    {
        return None;
    }
    if udp.is_none() && tcp.is_none() {
        return None;
    }
    Some(Route {
        static_subscription: None,
        interface,
        udp,
        tcp,
    })
}
#[derive(Clone, PartialEq, Eq)]
struct OfferedInstance {
    incarnation: u64,
    config: someipx_config::EffectiveProvidedService,
}
fn reconcile_offers(
    domain: &Domain,
    desired: &BTreeMap<ServiceKey, OfferedInstance>,
    offered: &mut BTreeMap<ServiceKey, OfferedInstance>,
    engine: &mut DiscoveryEngine,
    udp_ready: impl Fn(&ServiceKey) -> bool,
) {
    let ready = |key: &ServiceKey, instance: &OfferedInstance| {
        !instance
            .config
            .events
            .iter()
            .any(|event| event.transport == someipx_config::Transport::Udp)
            || udp_ready(key)
    };
    // A final snapshot can contain the same key after a complete stop/start.
    // Compare the local providing incarnation and effective definition, not
    // just set membership; an unrelated configuration revision changes none.
    let changed: Vec<_> = offered
        .iter()
        .filter(|(key, instance)| desired.get(*key) != Some(instance) || !ready(key, instance))
        .map(|(key, _)| key.clone())
        .collect();
    for key in changed {
        match engine.withdraw(wire(&key)) {
            Ok(()) => {
                log::info!(
                    target: "network.sd",
                    "event=offer_withdrawn domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                    domain.name,
                    key.service_id,
                    key.instance_id,
                    key.major
                );
                offered.remove(&key);
            }
            Err(error) => {
                static WITHDRAW_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = WITHDRAW_RATE.check() {
                    log::warn!(
                        target: "network.sd",
                        "event=offer_withdraw_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
                        domain.name,
                        key.service_id,
                        key.instance_id,
                        key.major,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
    }
    for (key, instance) in desired {
        if offered.contains_key(key) || !ready(key, instance) {
            continue;
        }
        let service = &instance.config;
        let mut endpoints = Vec::new();
        if let Some(port) = service.udp_port {
            endpoints.push(OptionValue::ip(domain.address, port, false, false));
        }
        if let Some(port) = service.tcp_port {
            endpoints.push(OptionValue::ip(domain.address, port, true, false));
        }
        if endpoints.is_empty() {
            continue;
        }
        let policy = &service.offer_timing;
        let initial_ms = match someipx_transport::discovery::random_delay(
            policy.initial_delay_min_ms,
            policy.initial_delay_max_ms,
        ) {
            Ok(delay) => delay,
            Err(error) => {
                static INIT_DELAY_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = INIT_DELAY_RATE.check() {
                    log::warn!(
                        target: "network.sd",
                        "event=initial_delay_unavailable domain={} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
                        domain.name,
                        key.service_id,
                        key.instance_id,
                        key.major,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                continue;
            }
        };
        let timing = OfferTiming {
            initial_ms,
            repetition_base_ms: policy.repetition_base_ms,
            repetitions: policy.repetitions,
            cyclic_ms: policy.cyclic_offer_ms,
        };
        // While an earlier Stop is queued or failed, provide refuses reuse of
        // its slot. The new Initial Wait begins only after actual Stop delivery.
        match engine.provide(
            wire(key),
            service.minor,
            service.ttl_seconds,
            endpoints,
            service.groups.clone().unwrap_or_default(),
            someipx_transport::discovery::OfferConfig {
                schedule: timing,
                response_min_ms: policy.request_response_min_ms,
                response_max_ms: policy.request_response_max_ms,
            },
        ) {
            Ok(()) => {
                log::info!(
                    target: "network.sd",
                    "event=offer_started domain={} svc=0x{:04x} inst=0x{:04x} major={} minor={} ttl={} incarnation={} cyclic_ms={}",
                    domain.name,
                    key.service_id,
                    key.instance_id,
                    key.major,
                    service.minor,
                    service.ttl_seconds,
                    instance.incarnation,
                    policy.cyclic_offer_ms
                );
                offered.insert(key.clone(), instance.clone());
            }
            Err(error) => {
                static PROVIDE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = PROVIDE_RATE.check() {
                    log::warn!(
                        target: "network.sd",
                        "event=offer_start_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
                        domain.name,
                        key.service_id,
                        key.instance_id,
                        key.major,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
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
            let domains = configs.borrow_mut().effective().domains.clone();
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
                if workers.contains_key(&name) || runtime.is_domain_paused(&name) {
                    continue;
                }
                let Some(network_generation) = ctx.host().generation(&domain) else {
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
                    run(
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
                workers.insert(name, (domain, network_generation, stop, join));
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
#[allow(clippy::too_many_arguments)]
async fn run(
    domain: Domain,
    network_generation: u64,
    ctx: Rc<crate::context::WorkerContext>,
    configs: Rc<RefCell<ConfigStore>>,
    routes: Rc<RefCell<BTreeMap<ServiceKey, Route>>>,
    routes_changes: tokio::sync::watch::Sender<u64>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let runtime = Arc::clone(ctx.runtime());
    let domain_shard = runtime.shard_for_domain(&domain.name);
    if ctx.host().generation(&domain) != Some(network_generation) {
        return;
    }
    let local_bind = match someipx_platform::scope_socket_addr(
        SocketAddr::new(domain.address, 0),
        &domain.interface,
    ) {
        Ok(addr) => addr,
        Err(error) => {
            log::warn!(
                target: "network.sd",
                "event=bind_scope_failed domain={} addr={} interface={} error={error}",
                domain.name,
                domain.address,
                domain.interface
            );
            return;
        }
    };
    let publications = runtime.network_publication_wakeup(&domain.name);
    let mut control_changes = runtime.control_changes_for_shard(domain_shard);
    let mut host_changes = ctx.host().changes();
    let mut binding_changes = ctx.endpoints().binding_changes();
    let Some(sd) = domain.discovery.clone() else {
        let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
            domain: domain.name.clone(),
            services: Vec::new(),
            role: "static_control",
            transport: "udp",
            local: Some(local_bind),
            peer: None,
            recoverable: true,
        });
        let mut engine = match DiscoveryEngine::bind(
            local_bind,
            {
                let mut address = local_bind;
                address.set_port(9);
                address
            },
            1024,
        ) {
            Ok(engine) => engine,
            Err(error) => {
                log::warn!(
                    target: "network.sd",
                    "event=static_bind_failed domain={} local={local_bind} error={error}",
                    domain.name
                );
                diagnostic.failed(match error {
                    someipx_transport::Error::Io(error) => error.kind(),
                    _ => std::io::ErrorKind::Other,
                });
                return;
            }
        };
        diagnostic.ready(engine.local_addr().ok(), None);
        let mut bridge = crate::event_bridge::Bridge::new(ctx.clone());
        let mut cached_effective = configs.borrow_mut().effective().clone();
        let mut cached_routes: BTreeMap<ServiceKey, Route> = BTreeMap::new();
        let mut reconcile_due = true;
        let mut next_reconcile = tokio::time::Instant::now();
        while !*stop.borrow() && ctx.host().generation(&domain) == Some(network_generation) {
            if reconcile_due {
                let current_rev = configs.borrow().effective().revision;
                if current_rev != cached_effective.revision {
                    cached_effective = configs.borrow().effective().clone();
                }
                cached_routes = cached_effective
                    .remote_services
                    .iter()
                    .filter(|(k, r)| k.domain == domain.name && r.static_subscription.is_some())
                    .filter_map(|(k, r)| Some((k.clone(), Route::from_config(r)?)))
                    .collect();
                bridge.reconcile(
                    &domain,
                    &cached_effective,
                    &cached_routes,
                    &runtime,
                    &mut engine,
                );
                reconcile_due = false;
                next_reconcile = tokio::time::Instant::now() + Duration::from_millis(500);
                // Let the bounded writer drain between full reconcile passes.
                tokio::task::yield_now().await;
            }
            tokio::select! {
                _ = stop.changed() => break,
                _ = control_changes.changed() => { reconcile_due = true; }
                _ = config_changes.changed() => { reconcile_due = true; }
                _ = host_changes.changed() => { reconcile_due = true; }
                _ = binding_changes.changed() => { reconcile_due = true; }
                _ = publications.notified() => {
                    if configs.borrow().effective().revision != cached_effective.revision {
                        cached_effective = configs.borrow().effective().clone();
                    }
                    if bridge.drain_publications(&domain, &cached_effective, &runtime, &engine) {
                        tokio::task::yield_now().await;
                    }
                }
                _ = bridge.notified() => {
                    if bridge.drain_receivers(&cached_routes, &runtime) {
                        reconcile_due = true;
                    }
                }
                _ = tokio::time::sleep_until(next_reconcile) => {
                    reconcile_due = true;
                }
            }
        }
        return;
    };
    let mut sd_diagnostics = SdDiagnostics::new(Arc::clone(&runtime), domain.name.clone());
    let mut local = local_bind;
    local.set_port(sd.bind_port());
    let sd_target = match someipx_platform::scope_socket_addr(sd.target, &domain.interface) {
        Ok(addr) => addr,
        Err(error) => {
            log::warn!(
                target: "network.sd",
                "event=target_scope_failed domain={} target={} interface={} error={error}",
                domain.name,
                sd.target,
                domain.interface
            );
            return;
        }
    };
    let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
        domain: domain.name.clone(),
        services: Vec::new(),
        role: "discovery",
        transport: "udp",
        local: Some(local),
        peer: Some(sd_target),
        recoverable: true,
    });
    let mut engine = match ctx
        .endpoints()
        .discovery(local)
        .map_err(someipx_transport::Error::from)
        .and_then(|socket| DiscoveryEngine::with_datagram(socket, sd_target, DISCOVERY_ITEMS))
    {
        Ok(e) => e,
        Err(e) => {
            diagnostic.failed(std::io::ErrorKind::AddrNotAvailable);
            log::warn!(
                target: "network.sd",
                "event=bind_failed domain={} local={local} error={e}",
                domain.name
            );
            return;
        }
    };
    engine.set_allowed_subscriber_addresses(sd.allowed_subscriber_addresses.clone());
    engine.set_find_without_unicast_flag_reply(
        domain.protocol.find_without_unicast_flag
            == someipx_config::FindWithoutUnicastFlag::MulticastReply,
    );
    if let Err(error) = engine.enable_async() {
        log::warn!(
            target: "network.sd",
            "event=async_setup_failed domain={} error={error}",
            domain.name
        );
        return;
    }
    diagnostic.ready(engine.local_addr().ok(), Some(sd_target));
    sd_diagnostics.update(engine.status(), 0);
    let mut bridge = crate::event_bridge::Bridge::new(ctx.clone());
    engine.set_ack_validator(bridge.acknowledgement_validator(&domain.name, Arc::clone(&runtime)));
    let offer_domain = domain.name.clone();
    let offer_address = domain.address;
    let offer_configs = configs.clone();
    engine.set_offer_validator(Box::new(move |remote, options| {
        let configs = offer_configs.borrow();
        let effective = configs.effective();
        let key = key(&offer_domain, remote);
        let template = effective.remote_contract(&key);
        let accepted = match template {
            Some(template) => {
                offered_route(template, offer_address, template.minor, options).is_some()
            }
            // Discovery-only queries have no transport template, but still
            // cannot use addresses from an unsupported address family.
            None => options.iter().any(|option| {
                option
                    .endpoint()
                    .is_ok_and(|(ip, _, _)| ip.is_ipv4() == offer_address.is_ipv4())
            }),
        };
        if !accepted {
            static OFFER_VAL_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = OFFER_VAL_RATE.check() {
                log::warn!(
                    target: "network.sd",
                    "event=offer_rejected reason=unusable_endpoint domain={} svc=0x{:04x} inst=0x{:04x} major={} options={}{}",
                    offer_domain,
                    remote.service,
                    remote.instance,
                    remote.major,
                    options.len(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        accepted
    }));
    let validator_domain = domain.name.clone();
    let validator_address = domain.address;
    let validator_interface = domain.interface.clone();
    let validator_configs = configs.clone();
    let validator_ctx = ctx.clone();
    engine.set_subscription_validator(Box::new(move |remote, group, options| {
        let key = key(&validator_domain, remote);
        let service = validator_configs
            .borrow()
            .effective()
            .services
            .get(&key)
            .cloned();
        let service = service?;
        let mut lifetimes = Vec::<someipx_transport::discovery::SubscriptionLifetime>::new();
        let valid = service
            .events
            .iter()
            .filter(|e| e.groups.contains(&group))
            .all(|event| {
                // A UDP wire option does not create a DTLS group association.
                // Client multicast delivery is unsupported for secured UDP.
                if event.transport == someipx_config::Transport::Dtls
                    && options.iter().any(|option| {
                        matches!(
                            option.kind,
                            option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                        )
                    })
                {
                    return false;
                }
                let field = service
                    .fields
                    .iter()
                    .any(|field| field.notifier == Some(event.id));
                // PRS_SOMEIPSD_00810: this product's configured multicast
                // group uses the server's fixed multicast endpoint. A plain
                // non-Field event needs no client unicast destination then.
                if event.transport == someipx_config::Transport::Udp
                    && !field
                    && service
                        .multicast_groups
                        .iter()
                        .any(|multicast| multicast.group == group && multicast.threshold == 1)
                    && validator_ctx.gateway().udp_ready(&api(&key))
                {
                    return true;
                }
                options
                    .iter()
                    // PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00810: outside
                    // the fixed-server multicast case above, each required
                    // transport needs a client unicast Endpoint Option. A
                    // client Multicast Option cannot stand in for UDP, even
                    // when an unrelated TCP Endpoint is also present.
                    .filter(|option| {
                        matches!(
                            option.kind,
                            option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                        )
                    })
                    .filter_map(|o| o.endpoint().ok())
                    .any(|(ip, port, protocol)| {
                        // PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00234: a
                        // reachable sender does not make a business endpoint
                        // from an unsupported address family usable.
                        if ip.is_ipv4() != validator_address.is_ipv4() {
                            return false;
                        }
                        let Ok(peer) = someipx_platform::scope_socket_addr(
                            SocketAddr::new(ip, port),
                            &validator_interface,
                        ) else {
                            return false;
                        };
                        if event.transport == someipx_config::Transport::Udp {
                            return protocol == ip_protocol::UDP
                                && validator_ctx.gateway().udp_ready(&api(&key));
                        }
                        if protocol
                            != if event.transport == someipx_config::Transport::Dtls {
                                ip_protocol::UDP
                            } else {
                                ip_protocol::TCP
                            }
                        {
                            return false;
                        }
                        let Some(lifetime) = validator_ctx.gateway().notification_lifetime(
                            &api(&key),
                            peer,
                            &event.transport,
                        ) else {
                            return false;
                        };
                        lifetimes.push(lifetime);
                        true
                    })
            });
        if !valid {
            static SUB_VAL_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = SUB_VAL_RATE.check() {
                log::warn!(
                    target: "network.sd",
                    "event=subscription_validation_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} options={}{}",
                    validator_domain,
                    remote.service,
                    remote.instance,
                    remote.major,
                    options.len(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        valid.then(|| {
            Box::new(move || lifetimes.iter().all(|valid| valid()))
                as someipx_transport::discovery::SubscriptionLifetime
        })
    }));
    engine.set_domain(domain.name.clone());
    if let Err(error) = engine.configure_subscription_response_delay(
        sd.subscription.request_response_min_ms,
        sd.subscription.request_response_max_ms,
    ) {
        log::warn!(
            target: "network.sd",
            "event=policy_config_rejected domain={} stage=subscription_response_delay error={error}",
            domain.name
        );
    }
    if let Err(error) =
        engine.configure_retry(sd.subscription.retry_delay_ms, sd.subscription.retry_max)
    {
        log::warn!(
            target: "network.sd",
            "event=policy_config_rejected domain={} stage=retry error={error}",
            domain.name
        );
    }
    let find_configured = match engine.configure_find(sd.find.as_ref().map(|timing| {
        (
            timing.initial_delay_min_ms,
            timing.initial_delay_max_ms,
            timing.repetition_base_ms,
            u32::from(timing.repetitions),
        )
    })) {
        Ok(()) => sd.find.is_some(),
        Err(error) => {
            log::warn!(
                target: "network.sd",
                "event=policy_config_rejected domain={} stage=find error={error}",
                domain.name
            );
            false
        }
    };
    log::info!(
        target: "network.sd",
        "event=policy_configured domain={} offer_cyclic_ms={} find_enabled={find_configured} retry_delay_ms={} retry_max={}",
        domain.name,
        sd.offer.cyclic_offer_ms,
        sd.subscription.retry_delay_ms,
        sd.subscription.retry_max
    );
    let mut offered: BTreeMap<ServiceKey, OfferedInstance> = BTreeMap::new();
    let mut queries = BTreeSet::new();
    let mut known_minor = BTreeMap::new();
    // Identities only; endpoints and lifetime always come from the bounded SD engine.
    let mut pending_discovery = BTreeSet::new();
    let mut requested: BTreeMap<ServiceKey, u64> = BTreeMap::new();
    let mut discovered: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut poll_had_error = false;
    let poll_error_rate = someipx_observability::RateLimiter::protocol();
    let mut cached_effective = configs.borrow_mut().effective().clone();
    let mut cached_routes: BTreeMap<ServiceKey, Route> = BTreeMap::new();
    let mut reconcile_due = true;
    let mut next_reconcile = tokio::time::Instant::now();
    while !*stop.borrow() && ctx.host().generation(&domain) == Some(network_generation) {
        if reconcile_due {
            if configs.borrow().effective().revision != cached_effective.revision {
                cached_effective = configs.borrow().effective().clone();
            }
            let effective = &cached_effective;
            let provided = runtime.offered_services_in_shard(domain_shard);
            let used = runtime.used_services_in_shard(domain_shard);
            // Watch and Use share one set of wire queries and one domain Find policy.
            // Removing one intent must not cancel the other intent's discovery.
            let mut wanted_queries: BTreeSet<_> = runtime
                .discovery_queries_in_shard(domain_shard)
                .into_iter()
                .filter(|q| q.domain == domain.name)
                .map(|q| {
                    (
                        q.service_id,
                        q.instance_id.unwrap_or(0xffff),
                        q.major.unwrap_or(0xff),
                        q.minor.unwrap_or(0xffffffff),
                    )
                })
                .collect();
            for (k, _) in used.iter().filter(|(k, _)| k.domain == domain.name) {
                let key = ServiceKey {
                    domain: k.domain.clone(),
                    service_id: k.service_id,
                    instance_id: k.instance_id,
                    major: k.major,
                };
                if effective.services.contains_key(&key)
                    || effective.remote_services.contains_key(&key)
                {
                    wanted_queries.insert((k.service_id, k.instance_id, k.major, u32::MAX));
                }
            }
            for query in queries
                .difference(&wanted_queries)
                .copied()
                .collect::<Vec<_>>()
            {
                engine.forget_query(query);
                queries.remove(&query);
            }
            for query in wanted_queries
                .difference(&queries)
                .copied()
                .collect::<Vec<_>>()
            {
                match engine.find(query.0, query.1, query.2, query.3) {
                    Ok(()) => {
                        queries.insert(query);
                    }
                    Err(error) => {
                        static FIND_ERR_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = FIND_ERR_RATE.check() {
                            log::warn!(
                                target: "network.sd",
                                "event=find_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} minor={} error={error}{}",
                                domain.name,
                                query.0,
                                query.1,
                                query.2,
                                query.3,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                }
            }
            let used_keys: BTreeMap<_, _> = used
                .iter()
                .filter(|(k, _)| k.domain == domain.name)
                .map(|(k, period)| {
                    (
                        ServiceKey {
                            domain: k.domain.clone(),
                            service_id: k.service_id,
                            instance_id: k.instance_id,
                            major: k.major,
                        },
                        *period,
                    )
                })
                .collect();
            for k in requested
                .iter()
                .filter(|(key, period)| used_keys.get(*key) != Some(*period))
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
            {
                let _ = engine.release_service(wire(&k));
                requested.remove(&k);
                discovered.remove(&k);
                routes.borrow_mut().remove(&k);
                routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                runtime.discovery_status(api(&k), false);
            }
            let desired: BTreeMap<_, _> = provided
                .into_iter()
                .filter(|(service, _)| service.domain == domain.name)
                .filter_map(|(service, incarnation)| {
                    let key = ServiceKey {
                        domain: service.domain,
                        service_id: service.service_id,
                        instance_id: service.instance_id,
                        major: service.major,
                    };
                    let config = effective.services.get(&key)?.clone();
                    Some((
                        key,
                        OfferedInstance {
                            incarnation,
                            config,
                        },
                    ))
                })
                .collect();
            reconcile_offers(&domain, &desired, &mut offered, &mut engine, |key| {
                ctx.gateway().udp_ready(&api(key))
            });
            // Only acknowledge groups whose transport and Field initial capabilities exist.
            for k in offered.keys() {
                if let Some(service) = effective.services.get(k) {
                    let groups = service
                        .groups
                        .iter()
                        .flatten()
                        .copied()
                        .filter(|g| {
                            let members: Vec<_> = service
                                .events
                                .iter()
                                .filter(|e| e.groups.contains(g))
                                .collect();
                            let Some(first) = members.first() else {
                                return false;
                            };
                            if !matches!(
                                first.transport,
                                someipx_config::Transport::Udp
                                    | someipx_config::Transport::Tcp
                                    | someipx_config::Transport::Tls
                                    | someipx_config::Transport::Dtls
                            ) {
                                return false;
                            }
                            let fields: Vec<_> = service
                                .fields
                                .iter()
                                .filter_map(|f| f.notifier)
                                .filter(|n| members.iter().any(|e| e.id == *n))
                                .collect();
                            runtime.field_initial_values(&api(k), &fields).len() == fields.len()
                        })
                        .collect();
                    engine.update_groups(wire(k), groups);
                    for m in &service.multicast_groups {
                        if let Err(error) =
                            engine.set_multicast(wire(k), m.group, m.endpoint, m.threshold)
                        {
                            static MCAST_CFG_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = MCAST_CFG_RATE.check() {
                                log::warn!(
                                    target: "network.sd",
                                    "event=set_multicast_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} endpoint={} error={error}{}",
                                    domain.name,
                                    k.service_id,
                                    k.instance_id,
                                    k.major,
                                    m.group,
                                    m.endpoint,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        }
                    }
                }
            }
            for (k, period) in used.into_iter().filter(|(k, _)| k.domain == domain.name) {
                let k = ServiceKey {
                    domain: k.domain,
                    service_id: k.service_id,
                    instance_id: k.instance_id,
                    major: k.major,
                };
                if requested.contains_key(&k) {
                    continue;
                }
                let template = effective.remote_contract(&k);
                if template.is_none() {
                    continue;
                }
                match engine.find(k.service_id, k.instance_id, k.major, u32::MAX) {
                    Ok(()) => {
                        requested.insert(k, period);
                    }
                    Err(error) => {
                        static USE_FIND_ERR_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = USE_FIND_ERR_RATE.check() {
                            log::warn!(
                                target: "network.sd",
                                "event=find_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} stage=use error={error}{}",
                                domain.name,
                                k.service_id,
                                k.instance_id,
                                k.major,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                }
            }
            cached_routes = routes.borrow().clone();
            for (k, remote) in &effective.remote_services {
                if k.domain == domain.name
                    && remote.static_subscription.is_some()
                    && let std::collections::btree_map::Entry::Vacant(entry) =
                        cached_routes.entry(k.clone())
                    && let Some(route) = Route::from_config(remote)
                {
                    entry.insert(route);
                }
            }
            bridge.reconcile(&domain, effective, &cached_routes, &runtime, &mut engine);
            match engine.poll_step() {
                Ok(()) => {
                    if poll_had_error {
                        diagnostic.ready(None, None);
                        poll_had_error = false;
                    }
                }
                Err(e) => {
                    poll_had_error = true;
                    if let someipx_transport::Error::Io(error) = &e {
                        diagnostic.failed(error.kind());
                    }
                    if let Some(suppressed) = poll_error_rate.check() {
                        log::warn!(
                            target: "network.sd",
                            "event=poll_failed domain={} error={e}{}",
                            domain.name,
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
            // A new observation may arrive while poll_step handles its bounded
            // batch. Never publish those old-domain results into the new network.
            if ctx.host().generation(&domain) != Some(network_generation) {
                break;
            }
            // Do not rescan rejected instances while the shared cache remains full.
            // Each retry uses the latest live Offer, never a retained stale snapshot.
            let mut retries: std::collections::VecDeque<_> = pending_discovery
                .iter()
                .copied()
                .take(runtime.discovery_capacity())
                .collect();
            loop {
                let event = engine.next_event().or_else(|| {
                    while let Some(remote) = retries.pop_front() {
                        if let Some(remote) = engine.remote_service(remote) {
                            return Some(Event::Available(remote.clone()));
                        }
                        pending_discovery.remove(&remote);
                    }
                    None
                });
                let Some(event) = event else { break };
                if let Event::Available(remote) = &event {
                    let k = key(&domain.name, remote.key);
                    if runtime.discovered(api(&k), remote.minor, true).is_err() {
                        if pending_discovery.insert(remote.key) {
                            log::warn!(
                                target: "network.sd",
                                "event=discovery_cache_full domain={} svc=0x{:04x} inst=0x{:04x} major={} action=defer_offer",
                                domain.name,
                                remote.key.service,
                                remote.key.instance,
                                remote.key.major
                            );
                        }
                        continue;
                    }
                    pending_discovery.remove(&remote.key);
                }
                bridge.event(&domain, effective, &runtime, &mut engine, &event);
                match event {
                    Event::Available(remote) => {
                        let k = key(&domain.name, remote.key);
                        if let Some(previous) = known_minor.insert(k.clone(), remote.minor)
                            && previous != remote.minor
                        {
                            routes.borrow_mut().remove(&k);
                            routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                            cached_routes.remove(&k);
                            discovered.remove(&k);
                        }
                        if !requested.contains_key(&k) {
                            continue;
                        }
                        let template = effective.remote_contract(&k);
                        let Some(template) = template else { continue };
                        if remote.minor < template.minor {
                            static ROUTE_REJECT_RATE: someipx_observability::KeyedRateLimiter<2> =
                                someipx_observability::KeyedRateLimiter::protocol();
                            if let Some(suppressed) = ROUTE_REJECT_RATE.check(0) {
                                log::warn!(
                                    target: "network.sd",
                                    "event=route_rejected domain={} svc=0x{:04x} inst=0x{:04x} major={} peer={} reason=minor_version required={} offered={}{}",
                                    k.domain,
                                    k.service_id,
                                    k.instance_id,
                                    k.major,
                                    remote.peer,
                                    template.minor,
                                    remote.minor,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            runtime.discovery_status(api(&k), false);
                            continue;
                        }
                        if let Some(route) =
                            offered_route(template, domain.address, remote.minor, &remote.endpoints)
                        {
                            if routes.borrow().get(&k) != Some(&route) {
                                let mut msg = format!(
                                    "event=route_selected domain={} svc=0x{:04x} inst=0x{:04x} major={} peer={}",
                                    k.domain, k.service_id, k.instance_id, k.major, remote.peer
                                );
                                if let Some(udp) = route.udp {
                                    let _ = std::fmt::Write::write_fmt(
                                        &mut msg,
                                        format_args!(" udp={udp}"),
                                    );
                                }
                                if let Some(tcp) = route.tcp {
                                    let _ = std::fmt::Write::write_fmt(
                                        &mut msg,
                                        format_args!(" tcp={tcp}"),
                                    );
                                }
                                log::info!(target: "network.sd", "{msg}");
                                runtime.record_flight_event(
                                    "sd",
                                    "offer_available",
                                    Some(&k.domain),
                                    Some(k.service_id),
                                    Some(k.instance_id),
                                    format!("major={} peer={}", k.major, remote.peer),
                                );
                            }
                            routes.borrow_mut().insert(k.clone(), route.clone());
                            routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                            cached_routes.insert(k.clone(), route);
                            discovered.insert(k.clone());
                            runtime.discovery_status(api(&k), true);
                        } else {
                            static ROUTE_REJECT_RATE: someipx_observability::KeyedRateLimiter<2> =
                                someipx_observability::KeyedRateLimiter::protocol();
                            if let Some(suppressed) = ROUTE_REJECT_RATE.check(1) {
                                log::warn!(
                                    target: "network.sd",
                                    "event=route_rejected domain={} svc=0x{:04x} inst=0x{:04x} major={} peer={} reason=no_usable_endpoint{}",
                                    k.domain,
                                    k.service_id,
                                    k.instance_id,
                                    k.major,
                                    remote.peer,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        }
                    }
                    Event::Unavailable {
                        key: remote,
                        peer,
                        cause,
                    } => {
                        let cause_str = match cause {
                            someipx_transport::discovery::RemoteLoss::Withdrawn => "withdrawn",
                            someipx_transport::discovery::RemoteLoss::Expired => "expired",
                            someipx_transport::discovery::RemoteLoss::Rebooted => "rebooted",
                            someipx_transport::discovery::RemoteLoss::Released => "released",
                        };
                        log::info!(
                            target: "network.sd",
                            "event=offer_lost domain={} svc=0x{:04x} inst=0x{:04x} major={} peer={peer} cause={cause_str}",
                            domain.name,
                            remote.service,
                            remote.instance,
                            remote.major
                        );
                        runtime.record_flight_event(
                            "sd",
                            "offer_lost",
                            Some(&domain.name),
                            Some(remote.service),
                            Some(remote.instance),
                            format!("major={} peer={peer} cause={cause_str}", remote.major),
                        );
                        pending_discovery.remove(&remote);
                        let k = key(&domain.name, remote);
                        if let Some(minor) = known_minor.remove(&k) {
                            runtime
                                .discovered(api(&k), minor, false)
                                .expect("removing discovery metadata cannot exhaust capacity");
                        }
                        routes.borrow_mut().remove(&k);
                        routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                        cached_routes.remove(&k);
                        discovered.remove(&k);
                        runtime.discovery_status(api(&k), false);
                    }
                    Event::Subscribed {
                        registration,
                        initial,
                        ..
                    } => {
                        if initial {
                            log::info!(
                                target: "network.sd",
                                "event=subscriber_added domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} peer={} counter={} initial=true",
                                domain.name,
                                registration.key.service,
                                registration.key.instance,
                                registration.key.major,
                                registration.group,
                                registration.peer,
                                registration.counter
                            );
                        } else {
                            log::debug!(
                                target: "network.sd",
                                "event=subscriber_renewed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} peer={} counter={}",
                                domain.name,
                                registration.key.service,
                                registration.key.instance,
                                registration.key.major,
                                registration.group,
                                registration.peer,
                                registration.counter
                            );
                        }
                    }
                    Event::Unsubscribed {
                        key: remote,
                        group,
                        peer,
                    } => {
                        log::info!(
                            target: "network.sd",
                            "event=subscriber_removed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} peer={peer}",
                            domain.name,
                            remote.service,
                            remote.instance,
                            remote.major
                        );
                    }
                    Event::Subscription {
                        key: remote,
                        group,
                        state,
                    } => {
                        let state_str = match state {
                            someipx_transport::discovery::SubscriptionState::Pending => "pending",
                            someipx_transport::discovery::SubscriptionState::Active => "active",
                            someipx_transport::discovery::SubscriptionState::Rejected(
                                someipx_transport::discovery::SubscriptionRejection::PeerNack,
                            ) => "rejected_peer_nack",
                            someipx_transport::discovery::SubscriptionState::Rejected(
                                someipx_transport::discovery::SubscriptionRejection::InvalidAck,
                            ) => "rejected_invalid_ack",
                            someipx_transport::discovery::SubscriptionState::Rejected(
                                someipx_transport::discovery::SubscriptionRejection::LocalEventCapacity,
                            ) => "rejected_local_capacity",
                            someipx_transport::discovery::SubscriptionState::Expired => "expired",
                            someipx_transport::discovery::SubscriptionState::Recovering => {
                                "recovering"
                            }
                            someipx_transport::discovery::SubscriptionState::Closed => "closed",
                        };
                        runtime.record_flight_event(
                            "subscription",
                            "state_changed",
                            Some(&domain.name),
                            Some(remote.service),
                            Some(remote.instance),
                            format!("major={} eg=0x{group:04x} state={state_str}", remote.major),
                        );
                        if matches!(
                            state,
                            someipx_transport::discovery::SubscriptionState::Rejected(_)
                                | someipx_transport::discovery::SubscriptionState::Expired
                        ) {
                            static SUB_STATE_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = SUB_STATE_RATE.check() {
                                log::warn!(
                                    target: "network.sd",
                                    "event=subscription_state domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} state={state_str}{}",
                                    domain.name,
                                    remote.service,
                                    remote.instance,
                                    remote.major,
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        } else {
                            log::info!(
                                target: "network.sd",
                                "event=subscription_state domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} state={state_str}",
                                domain.name,
                                remote.service,
                                remote.instance,
                                remote.major
                            );
                        }
                    }
                    Event::MulticastEndpoint {
                        key: remote,
                        group,
                        endpoint,
                    } => match endpoint {
                        Some(ep) => log::info!(
                            target: "network.sd",
                            "event=multicast_endpoint domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} endpoint={ep}",
                            domain.name,
                            remote.service,
                            remote.instance,
                            remote.major
                        ),
                        None => log::info!(
                            target: "network.sd",
                            "event=multicast_endpoint domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} endpoint=none",
                            domain.name,
                            remote.service,
                            remote.instance,
                            remote.major
                        ),
                    },
                    Event::PeerRestarted(_) | Event::InitialValueRetry { .. } => {}
                }
            }
            sd_diagnostics.update(engine.status(), pending_discovery.len());
            reconcile_due = false;
            let idle_step = if desired.len() == offered.len() && pending_discovery.is_empty() {
                Duration::from_millis(500)
            } else {
                DISCOVERY_STEP
            };
            next_reconcile = tokio::time::Instant::now() + idle_step;
            tokio::task::yield_now().await;
        }
        let wait_step = next_reconcile
            .checked_duration_since(tokio::time::Instant::now())
            .unwrap_or_default();
        if wait_step.is_zero() {
            reconcile_due = true;
            continue;
        }
        tokio::select! {
            _ = stop.changed() => break,
            _ = control_changes.changed() => { reconcile_due = true; }
            _ = config_changes.changed() => { reconcile_due = true; }
            _ = host_changes.changed() => { reconcile_due = true; }
            _ = binding_changes.changed() => { reconcile_due = true; }
            _ = publications.notified() => {
                if configs.borrow().effective().revision != cached_effective.revision {
                    cached_effective = configs.borrow().effective().clone();
                }
                if bridge.drain_publications(&domain, &cached_effective, &runtime, &engine) {
                    tokio::task::yield_now().await;
                }
            }
            _ = bridge.notified() => {
                if bridge.drain_receivers(&cached_routes, &runtime) {
                    reconcile_due = true;
                }
            }
            _ = engine.wait_ready(wait_step) => {
                reconcile_due = true;
            }
        }
    }
    // Release all source associations, multicast memberships and cached Field
    // samples before waiting for the old SD socket's final bounded flush.
    drop(bridge);
    for (k, minor) in known_minor {
        runtime
            .discovered(api(&k), minor, false)
            .expect("removing discovery metadata cannot exhaust capacity");
    }
    for (k, _) in offered {
        let _ = engine.withdraw(wire(&k));
    }
    for k in discovered {
        routes.borrow_mut().remove(&k);
        routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
        runtime.discovery_status(api(&k), false);
    }
    if let Err(error) = engine.close_async(SD_CLOSE_TIMEOUT).await {
        log::warn!(
            target: "network.sd",
            "event=shutdown_flush_failed domain={} error={error}",
            domain.name
        );
    } else {
        log::info!(
            target: "network.sd",
            "event=stopped domain={} stop_offer_and_subscriptions_flushed=true",
            domain.name
        );
    }
}

#[cfg(test)]
#[path = "internal_tests/discovery_tests.rs"]
mod offer_route_tests;

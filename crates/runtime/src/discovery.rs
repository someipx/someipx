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
    time::Duration,
};
struct SdDiagnostics {
    state: crate::execution::SharedState,
    domain: String,
    last: Option<(DiscoveryStatus, usize)>,
}
impl SdDiagnostics {
    fn new(state: crate::execution::SharedState, domain: String) -> Self {
        state.borrow_mut().set_sd_diagnostics(&domain, None);
        Self {
            state,
            domain,
            last: None,
        }
    }
    fn update(&mut self, status: DiscoveryStatus, deferred_instances: usize) {
        if self.last == Some((status, deferred_instances)) {
            return;
        }
        self.state.borrow_mut().set_sd_diagnostics(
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
        self.state
            .borrow_mut()
            .set_sd_diagnostics(&self.domain, None);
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
        if engine.withdraw(wire(&key)).is_ok() {
            offered.remove(&key);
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
                log::warn!("SD initial delay unavailable: {error}");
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
        if engine
            .provide(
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
            )
            .is_ok()
        {
            log::info!(
                "SD Offer policy domain={} service={} instance={} major={} incarnation={} timing={:?}",
                domain.name,
                key.service_id,
                key.instance_id,
                key.major,
                instance.incarnation,
                policy
            );
            offered.insert(key.clone(), instance.clone());
        }
    }
}
pub fn start(
    state: crate::execution::SharedState,
    configs: Rc<RefCell<ConfigStore>>,
    routes: Rc<RefCell<BTreeMap<ServiceKey, Route>>>,
    routes_changes: tokio::sync::watch::Sender<u64>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut host_changes = crate::host::changes();
        let mut pause_changes = state.borrow().domain_pause_changes();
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
                        || crate::host::generation(old) != Some(*generation)
                        || state.borrow().is_domain_paused(name)
                        || task.is_finished()
                })
                .map(|(name, _)| name.clone())
                .collect();
            for name in remove {
                if let Some((_, _, stop, join)) = workers.remove(&name) {
                    let _ = stop.send(true);
                    let _ = join.await;
                    if !domains.contains_key(&name) {
                        state.borrow().connections().forget_domain(&name);
                    }
                }
            }
            for (name, domain) in domains {
                if workers.contains_key(&name) || state.borrow().is_domain_paused(&name) {
                    continue;
                }
                let Some(network_generation) = crate::host::generation(&domain) else {
                    continue;
                };
                let (stop, worker_stop) = tokio::sync::watch::channel(false);
                let worker_domain = domain.clone();
                let state_for_guard = state.clone();
                let domain_name = name.clone();
                state_for_guard
                    .borrow_mut()
                    .set_sd_domain_active(&domain_name, true);
                let state = state.clone();
                let configs = configs.clone();
                let routes = routes.clone();
                let routes_changes = routes_changes.clone();
                let worker_config_changes = config_changes.clone();
                let join = tokio::task::spawn_local(async move {
                    struct ActiveSdGuard {
                        state: crate::execution::SharedState,
                        domain: String,
                    }
                    impl Drop for ActiveSdGuard {
                        fn drop(&mut self) {
                            self.state
                                .borrow_mut()
                                .set_sd_domain_active(&self.domain, false);
                        }
                    }
                    let _active = ActiveSdGuard {
                        state: state_for_guard,
                        domain: domain_name,
                    };
                    run(
                        worker_domain,
                        network_generation,
                        state,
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
    state: crate::execution::SharedState,
    configs: Rc<RefCell<ConfigStore>>,
    routes: Rc<RefCell<BTreeMap<ServiceKey, Route>>>,
    routes_changes: tokio::sync::watch::Sender<u64>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    if crate::host::generation(&domain) != Some(network_generation) {
        return;
    }
    let Ok(local_bind) =
        someipx_platform::scope_socket_addr(SocketAddr::new(domain.address, 0), &domain.interface)
    else {
        return;
    };
    let (publications, mut control_changes) = {
        let mut runtime = state.borrow_mut();
        (
            runtime.network_publication_wakeup(&domain.name),
            runtime.control_changes(),
        )
    };
    let mut host_changes = crate::host::changes();
    let mut binding_changes = crate::endpoint_pool::binding_changes();
    let Some(sd) = domain.discovery.clone() else {
        let diagnostic = crate::execution::connection(someipx_runtime::connections::Identity {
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
                diagnostic.failed(match error {
                    someipx_transport::Error::Io(error) => error.kind(),
                    _ => std::io::ErrorKind::Other,
                });
                return;
            }
        };
        diagnostic.ready(engine.local_addr().ok(), None);
        let mut bridge = crate::event_bridge::Bridge::new();
        let mut cached_effective = configs.borrow_mut().effective().clone();
        let mut cached_routes: BTreeMap<ServiceKey, Route> = BTreeMap::new();
        let mut reconcile_due = true;
        let mut next_reconcile = tokio::time::Instant::now();
        while !*stop.borrow() && crate::host::generation(&domain) == Some(network_generation) {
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
                    &state,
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
                    if bridge.drain_publications(&domain, &cached_effective, &state, &engine) {
                        tokio::task::yield_now().await;
                    }
                }
                _ = bridge.notified() => {
                    if bridge.drain_receivers(&cached_routes, &state) {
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
    let mut sd_diagnostics = SdDiagnostics::new(state.clone(), domain.name.clone());
    let mut local = local_bind;
    local.set_port(sd.bind_port());
    let Ok(sd_target) = someipx_platform::scope_socket_addr(sd.target, &domain.interface) else {
        return;
    };
    let diagnostic = crate::execution::connection(someipx_runtime::connections::Identity {
        domain: domain.name.clone(),
        services: Vec::new(),
        role: "discovery",
        transport: "udp",
        local: Some(local),
        peer: Some(sd_target),
        recoverable: true,
    });
    let mut engine = match crate::endpoint_pool::discovery(local)
        .map_err(someipx_transport::Error::from)
        .and_then(|socket| DiscoveryEngine::with_datagram(socket, sd_target, DISCOVERY_ITEMS))
    {
        Ok(e) => e,
        Err(e) => {
            diagnostic.failed(std::io::ErrorKind::AddrNotAvailable);
            log::warn!("SD domain {} bind failed: {e}", domain.name);
            return;
        }
    };
    engine.set_allowed_subscriber_addresses(sd.allowed_subscriber_addresses.clone());
    engine.set_find_without_unicast_flag_reply(
        domain.protocol.find_without_unicast_flag
            == someipx_config::FindWithoutUnicastFlag::MulticastReply,
    );
    if let Err(error) = engine.enable_async() {
        log::warn!("async SD setup: {error}");
        return;
    }
    diagnostic.ready(engine.local_addr().ok(), Some(sd_target));
    sd_diagnostics.update(engine.status(), 0);
    let mut bridge = crate::event_bridge::Bridge::new();
    engine.set_ack_validator(bridge.acknowledgement_validator(&domain.name, state.clone()));
    let offer_domain = domain.name.clone();
    let offer_address = domain.address;
    let offer_configs = configs.clone();
    engine.set_offer_validator(Box::new(move |remote, options| {
        let configs = offer_configs.borrow();
        let effective = configs.effective();
        let key = key(&offer_domain, remote);
        let template = effective.remote_contract(&key);
        match template {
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
        }
    }));
    let validator_domain = domain.name.clone();
    let validator_address = domain.address;
    let validator_interface = domain.interface.clone();
    let validator_configs = configs.clone();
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
                    && crate::network::udp_notification_ready(&api(&key))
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
                                && crate::network::udp_notification_ready(&api(&key));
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
                        let Some(lifetime) = crate::network::gateway::notification_lifetime(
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
        valid.then(|| {
            Box::new(move || lifetimes.iter().all(|valid| valid()))
                as someipx_transport::discovery::SubscriptionLifetime
        })
    }));
    let _ = engine.configure_subscription_response_delay(
        sd.subscription.request_response_min_ms,
        sd.subscription.request_response_max_ms,
    );
    let _ = engine.configure_retry(sd.subscription.retry_delay_ms, sd.subscription.retry_max);
    let _ = engine.configure_find(sd.find.as_ref().map(|timing| {
        (
            timing.initial_delay_min_ms,
            timing.initial_delay_max_ms,
            timing.repetition_base_ms,
            u32::from(timing.repetitions),
        )
    }));
    log::info!(
        "SD policy domain={} default_offer={:?} find={:?} subscription={:?}",
        domain.name,
        sd.offer,
        sd.find,
        sd.subscription
    );
    let mut offered: BTreeMap<ServiceKey, OfferedInstance> = BTreeMap::new();
    let mut queries = BTreeSet::new();
    let mut known_minor = BTreeMap::new();
    // Identities only; endpoints and lifetime always come from the bounded SD engine.
    let mut pending_discovery = BTreeSet::new();
    let mut requested: BTreeMap<ServiceKey, u64> = BTreeMap::new();
    let mut discovered: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut last_error = std::time::Instant::now() - Duration::from_secs(1);
    let mut cached_effective = configs.borrow_mut().effective().clone();
    let mut cached_routes: BTreeMap<ServiceKey, Route> = BTreeMap::new();
    let mut reconcile_due = true;
    let mut next_reconcile = tokio::time::Instant::now();
    while !*stop.borrow() && crate::host::generation(&domain) == Some(network_generation) {
        if reconcile_due {
            if configs.borrow().effective().revision != cached_effective.revision {
                cached_effective = configs.borrow().effective().clone();
            }
            let effective = &cached_effective;
            let (provided, used) = {
                let r = state.borrow_mut();
                (r.offered_services(), r.used_services())
            };
            // Watch and Use share one set of wire queries and one domain Find policy.
            // Removing one intent must not cancel the other intent's discovery.
            let mut wanted_queries: BTreeSet<_> = state
                .borrow_mut()
                .discovery_queries()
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
                if engine.find(query.0, query.1, query.2, query.3).is_ok() {
                    queries.insert(query);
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
                state.borrow_mut().discovery_status(api(&k), false);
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
                crate::network::udp_notification_ready(&api(key))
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
                            state
                                .borrow_mut()
                                .field_initial_values(&api(k), &fields)
                                .len()
                                == fields.len()
                        })
                        .collect();
                    engine.update_groups(wire(k), groups);
                    for m in &service.multicast_groups {
                        let _ = engine.set_multicast(wire(k), m.group, m.endpoint, m.threshold);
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
                if engine
                    .find(k.service_id, k.instance_id, k.major, u32::MAX)
                    .is_ok()
                {
                    requested.insert(k, period);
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
            bridge.reconcile(&domain, effective, &cached_routes, &state, &mut engine);
            if let Err(e) = engine.poll_step()
                && last_error.elapsed() > Duration::from_secs(1)
            {
                if let someipx_transport::Error::Io(error) = &e {
                    diagnostic.failed(error.kind());
                }
                log::warn!("SD domain {}: {e}", domain.name);
                last_error = std::time::Instant::now();
            }
            // A new observation may arrive while poll_step handles its bounded
            // batch. Never publish those old-domain results into the new network.
            if crate::host::generation(&domain) != Some(network_generation) {
                break;
            }
            // Do not rescan rejected instances while the shared cache remains full.
            // Each retry uses the latest live Offer, never a retained stale snapshot.
            let mut retries: std::collections::VecDeque<_> = pending_discovery
                .iter()
                .copied()
                .take(state.borrow().discovery_capacity())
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
                    if state
                        .borrow_mut()
                        .discovered(api(&k), remote.minor, true)
                        .is_err()
                    {
                        if pending_discovery.insert(remote.key) {
                            log::warn!(
                                "SD discovery cache full domain={} service={:#06x} instance={:#06x} major={}; deferring live Offer",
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
                bridge.event(&domain, effective, &state, &mut engine, &event);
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
                            log::warn!(target:"network.sd","route rejected service={k:?} peer={} reason=minor_version required={} offered={}",remote.peer,template.minor,remote.minor);
                            state.borrow_mut().discovery_status(api(&k), false);
                            continue;
                        }
                        if let Some(route) =
                            offered_route(template, domain.address, remote.minor, &remote.endpoints)
                        {
                            if routes.borrow().get(&k) != Some(&route) {
                                log::info!(target:"network.sd","route selected service={k:?} peer={} udp={:?} tcp={:?}",remote.peer,route.udp,route.tcp);
                            }
                            routes.borrow_mut().insert(k.clone(), route.clone());
                            routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                            cached_routes.insert(k.clone(), route);
                            discovered.insert(k.clone());
                            state.borrow_mut().discovery_status(api(&k), true);
                        } else {
                            log::warn!(target:"network.sd","route rejected service={k:?} peer={} reason=no_usable_endpoint",remote.peer);
                        }
                    }
                    Event::Unavailable {
                        key: remote,
                        peer,
                        cause,
                    } => {
                        log::info!(target:"network.sd","offer lost domain={:?} service={} instance={} major={} peer={peer} cause={cause:?}", domain.name,remote.service,remote.instance,remote.major);
                        pending_discovery.remove(&remote);
                        let k = key(&domain.name, remote);
                        if let Some(minor) = known_minor.remove(&k) {
                            state
                                .borrow_mut()
                                .discovered(api(&k), minor, false)
                                .expect("removing discovery metadata cannot exhaust capacity");
                        }
                        routes.borrow_mut().remove(&k);
                        routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
                        cached_routes.remove(&k);
                        discovered.remove(&k);
                        state.borrow_mut().discovery_status(api(&k), false);
                    }
                    _ => {}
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
                if bridge.drain_publications(&domain, &cached_effective, &state, &engine) {
                    tokio::task::yield_now().await;
                }
            }
            _ = bridge.notified() => {
                if bridge.drain_receivers(&cached_routes, &state) {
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
        state
            .borrow_mut()
            .discovered(api(&k), minor, false)
            .expect("removing discovery metadata cannot exhaust capacity");
    }
    for (k, _) in offered {
        let _ = engine.withdraw(wire(&k));
    }
    for k in discovered {
        routes.borrow_mut().remove(&k);
        routes_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
        state.borrow_mut().discovery_status(api(&k), false);
    }
    if let Err(error) = engine.close_async(SD_CLOSE_TIMEOUT).await {
        log::warn!(
            "SD shutdown flush failed domain={} error={error}",
            domain.name
        );
    } else {
        log::info!(
            "SD stopped domain={} stop_offer_and_subscriptions_flushed=true",
            domain.name
        );
    }
}

#[cfg(test)]
#[path = "internal_tests/discovery_tests.rs"]
mod offer_route_tests;

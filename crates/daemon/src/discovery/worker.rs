//! Per-domain static-control and SOME/IP-SD worker execution loops.

use super::events::handle_sd_event;
use super::policy::{DaemonSync, GatewayReadinessCache, reconcile_offers, sync_domain_policy};
use super::{SdDiagnostics, api, key, wire};
use crate::remote::Route;
use someipx_config::{ConfigStore, Domain, EffectiveConfig, ServiceKey};
use someipx_protocol::id::{LocalOfferPeriod, ServiceKey as WireService};
use someipx_protocol::offer::NetworkOfferTracker;
use someipx_protocol::sd::{FindTiming, SdEvent};
use someipx_runtime::limits::*;
use someipx_transport::discovery::DiscoveryDriver;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

#[allow(clippy::too_many_arguments)]
async fn run_static_domain(
    domain: Domain,
    network_handle: crate::host::NetworkGeneration,
    local_bind: SocketAddr,
    ctx: Rc<crate::context::WorkerContext>,
    runtime: Arc<someipx_runtime::Runtime>,
    configs: Rc<RefCell<ConfigStore>>,
    publications: Arc<tokio::sync::Notify>,
    mut control_changes: tokio::sync::watch::Receiver<u64>,
    mut host_changes: tokio::sync::watch::Receiver<u64>,
    mut binding_changes: tokio::sync::watch::Receiver<u64>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    // Static-only domain: bind zero SD UDP sockets and instantiate no SD
    // state machine. Retain the `static_control` diagnostic for lifecycle
    // and network-generation tracking.
    let diagnostic = ctx.connection(someipx_runtime::connections::Identity {
        domain: domain.name.clone(),
        services: Vec::new(),
        role: "static_control",
        transport: "udp",
        local: Some(local_bind),
        peer: None,
        recoverable: true,
    });
    diagnostic.ready(Some(local_bind), None);
    let mut bridge = crate::event_bridge::Bridge::new(ctx.clone());
    let mut cached_effective = configs.borrow_mut().effective().clone();
    let mut cached_routes: BTreeMap<ServiceKey, Route> = BTreeMap::new();
    let mut reconcile_due = true;
    let mut next_reconcile = tokio::time::Instant::now();
    while !*stop.borrow() && network_handle.is_live() {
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
            bridge.reconcile(&domain, &cached_effective, &cached_routes, &runtime, None);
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
                if bridge.drain_publications(&domain, &cached_effective, &runtime, None) {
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
}

fn setup_sd_driver(
    domain: &Domain,
    sd: &someipx_config::Discovery,
    local_bind: SocketAddr,
    ctx: &crate::context::WorkerContext,
) -> Option<(DiscoveryDriver, someipx_runtime::connections::Connection)> {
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
            return None;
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
    let mut driver = match ctx
        .endpoints()
        .discovery(local)
        .map_err(someipx_transport::Error::from)
        .and_then(|socket| DiscoveryDriver::with_datagram(socket, sd_target, DISCOVERY_ITEMS))
    {
        Ok(e) => e,
        Err(e) => {
            diagnostic.failed(std::io::ErrorKind::AddrNotAvailable);
            log::warn!(
                target: "network.sd",
                "event=bind_failed domain={} local={local} error={e}",
                domain.name
            );
            return None;
        }
    };
    driver.set_allowed_subscriber_addresses(sd.allowed_subscriber_addresses.clone());
    driver.set_find_without_unicast_flag_reply(
        domain.protocol.find_without_unicast_flag
            == someipx_config::FindWithoutUnicastFlag::MulticastReply,
    );
    if let Err(error) = driver.enable_async() {
        log::warn!(
            target: "network.sd",
            "event=async_setup_failed domain={} error={error}",
            domain.name
        );
        return None;
    }
    diagnostic.ready(Some(driver.local_addr()), Some(sd_target));
    driver.set_domain(domain.name.clone());
    if let Err(error) = driver.configure_subscription_response_delay(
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
        driver.configure_retry(sd.subscription.retry_delay_ms, sd.subscription.retry_max)
    {
        log::warn!(
            target: "network.sd",
            "event=policy_config_rejected domain={} stage=retry error={error}",
            domain.name
        );
    }
    let find_configured = match driver.configure_find(sd.find.as_ref().map(|timing| FindTiming {
        initial_min_ms: timing.initial_delay_min_ms,
        initial_max_ms: timing.initial_delay_max_ms,
        repetition_base_ms: timing.repetition_base_ms,
        repetitions: u32::from(timing.repetitions),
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
    Some((driver, diagnostic))
}

struct SdWorkerState {
    domain: Domain,
    domain_shard: usize,
    network_handle: crate::host::NetworkGeneration,
    ctx: Rc<crate::context::WorkerContext>,
    runtime: Arc<someipx_runtime::Runtime>,
    routes: Rc<RefCell<BTreeMap<ServiceKey, Route>>>,
    routes_changes: tokio::sync::watch::Sender<u64>,
    diagnostic: someipx_runtime::connections::Connection,
    sd_diagnostics: SdDiagnostics,
    driver: DiscoveryDriver,
    bridge: crate::event_bridge::Bridge,
    offered: NetworkOfferTracker,
    readiness_cache: GatewayReadinessCache,
    queries: BTreeSet<(u16, u16, u8, u32)>,
    known_minor: BTreeMap<ServiceKey, u32>,
    // Identities only; endpoints and lifetime always come from the bounded SD engine.
    pending_discovery: BTreeSet<WireService>,
    requested: BTreeMap<ServiceKey, u64>,
    discovered: BTreeSet<ServiceKey>,
    poll_had_error: bool,
    poll_error_rate: someipx_observability::RateLimiter,
    cached_effective: Arc<EffectiveConfig>,
    cached_routes: BTreeMap<ServiceKey, Route>,
}

impl SdWorkerState {
    fn sync_queries_and_used_services(
        &mut self,
        effective: &EffectiveConfig,
        used: &[(someipx_ipc::ServiceKey, u64)],
    ) {
        // Watch and Use share one set of wire queries and one domain Find policy.
        // Removing one intent must not cancel the other intent's discovery.
        let mut wanted_queries: BTreeSet<_> = self
            .runtime
            .discovery_queries_in_shard(self.domain_shard)
            .into_iter()
            .filter(|q| q.domain == self.domain.name)
            .map(|q| {
                (
                    q.service_id,
                    q.instance_id.unwrap_or(0xffff),
                    q.major.unwrap_or(0xff),
                    q.minor.unwrap_or(0xffffffff),
                )
            })
            .collect();
        for (k, _) in used.iter().filter(|(k, _)| k.domain == self.domain.name) {
            let key = ServiceKey {
                domain: k.domain.clone(),
                service_id: k.service_id,
                instance_id: k.instance_id,
                major: k.major,
            };
            if effective.services.contains_key(&key) || effective.remote_services.contains_key(&key)
            {
                wanted_queries.insert((k.service_id, k.instance_id, k.major, u32::MAX));
            }
        }
        for query in self
            .queries
            .difference(&wanted_queries)
            .copied()
            .collect::<Vec<_>>()
        {
            self.driver.forget_query(query);
            self.queries.remove(&query);
        }
        for query in wanted_queries
            .difference(&self.queries)
            .copied()
            .collect::<Vec<_>>()
        {
            match self.driver.find(query.0, query.1, query.2, query.3) {
                Ok(()) => {
                    self.queries.insert(query);
                }
                Err(error) => {
                    static FIND_ERR_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = FIND_ERR_RATE.check() {
                        log::warn!(
                            target: "network.sd",
                            "event=find_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} minor={} error={error}{}",
                            self.domain.name,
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
            .filter(|(k, _)| k.domain == self.domain.name)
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
        for k in self
            .requested
            .iter()
            .filter(|(key, period)| used_keys.get(*key) != Some(*period))
            .map(|(key, _)| key.clone())
            .collect::<Vec<_>>()
        {
            let _ = self.driver.release_service(wire(&k));
            self.requested.remove(&k);
            self.discovered.remove(&k);
            self.routes.borrow_mut().remove(&k);
            self.routes_changes
                .send_modify(|rev| *rev = rev.wrapping_add(1));
            self.runtime.discovery_status(api(&k), false);
        }
    }

    fn sync_offered_groups(&mut self, effective: &EffectiveConfig) {
        // Only acknowledge groups whose transport and Field initial capabilities exist.
        for wk in self.offered.offered_keys().copied().collect::<Vec<_>>() {
            let k = &key(&self.domain.name, wk);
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
                        self.runtime.field_initial_values(&api(k), &fields).len() == fields.len()
                    })
                    .collect();
                self.driver.update_groups(wire(k), groups);
                for m in &service.multicast_groups {
                    if let Err(error) =
                        self.driver
                            .set_multicast(wire(k), m.group, m.endpoint, m.threshold)
                    {
                        static MCAST_CFG_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = MCAST_CFG_RATE.check() {
                            log::warn!(
                                target: "network.sd",
                                "event=set_multicast_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} endpoint={} error={error}{}",
                                self.domain.name,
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
    }

    fn issue_new_use_finds(
        &mut self,
        effective: &EffectiveConfig,
        used: Vec<(someipx_ipc::ServiceKey, u64)>,
    ) {
        for (k, period) in used
            .into_iter()
            .filter(|(k, _)| k.domain == self.domain.name)
        {
            let k = ServiceKey {
                domain: k.domain,
                service_id: k.service_id,
                instance_id: k.instance_id,
                major: k.major,
            };
            if self.requested.contains_key(&k) || effective.remote_contract(&k).is_none() {
                continue;
            }
            match self
                .driver
                .find(k.service_id, k.instance_id, k.major, u32::MAX)
            {
                Ok(()) => {
                    self.requested.insert(k, period);
                }
                Err(error) => {
                    static USE_FIND_ERR_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = USE_FIND_ERR_RATE.check() {
                        log::warn!(
                            target: "network.sd",
                            "event=find_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} stage=use error={error}{}",
                            self.domain.name,
                            k.service_id,
                            k.instance_id,
                            k.major,
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
        }
    }

    /// Run one full SD reconciliation and poll step. Returns `Some(idle_step)`
    /// on success, or `None` if the domain's network generation changed mid-poll.
    fn reconcile_step(&mut self, configs: &RefCell<ConfigStore>) -> Option<Duration> {
        if configs.borrow().effective().revision != self.cached_effective.revision {
            self.cached_effective = configs.borrow().effective().clone();
            sync_domain_policy(&self.domain, &self.cached_effective, &mut self.driver);
        }
        let effective = Arc::clone(&self.cached_effective);
        let provided = self.runtime.offered_services_in_shard(self.domain_shard);
        let used = self.runtime.used_services_in_shard(self.domain_shard);
        self.sync_queries_and_used_services(&effective, &used);

        let desired: BTreeMap<_, _> = provided
            .into_iter()
            .filter(|(service, _)| service.domain == self.domain.name)
            .filter_map(|(service, incarnation)| {
                let key = ServiceKey {
                    domain: service.domain,
                    service_id: service.service_id,
                    instance_id: service.instance_id,
                    major: service.major,
                };
                let config = effective.services.get(&key)?.clone();
                let udp_ready = self.ctx.gateway().udp_ready(&api(&key));
                Some((key, (LocalOfferPeriod(incarnation), config, udp_ready)))
            })
            .collect();
        let domain_available =
            !self.runtime.is_domain_paused(&self.domain.name) && self.network_handle.is_live();
        if reconcile_offers(
            &self.domain,
            domain_available,
            &desired,
            &mut self.offered,
            &mut self.driver,
        ) {
            self.readiness_cache.bump_offered();
            sync_domain_policy(&self.domain, &effective, &mut self.driver);
        }
        self.sync_offered_groups(&effective);
        self.issue_new_use_finds(&effective, used);

        self.cached_routes = self.routes.borrow().clone();
        for (k, remote) in &effective.remote_services {
            if k.domain == self.domain.name
                && remote.static_subscription.is_some()
                && let std::collections::btree_map::Entry::Vacant(entry) =
                    self.cached_routes.entry(k.clone())
                && let Some(route) = Route::from_config(remote)
            {
                entry.insert(route);
            }
        }
        self.readiness_cache
            .sync_driver(&self.domain, &self.offered, &self.ctx, &mut self.driver);
        self.bridge.reconcile(
            &self.domain,
            &effective,
            &self.cached_routes,
            &self.runtime,
            Some(&mut self.driver),
        );
        let poll_res = {
            let mut sync = DaemonSync {
                domain: &self.domain,
                offered: &self.offered,
                ctx: &self.ctx,
                runtime: &self.runtime,
                bridge: &self.bridge,
                readiness_cache: &mut self.readiness_cache,
            };
            self.driver.poll_step_with(&mut sync)
        };
        match poll_res {
            Ok(()) => {
                if self.poll_had_error {
                    self.diagnostic.ready(None, None);
                    self.poll_had_error = false;
                }
            }
            Err(e) => {
                self.poll_had_error = true;
                if let someipx_transport::Error::Io(error) = &e {
                    self.diagnostic.failed(error.kind());
                }
                if let Some(suppressed) = self.poll_error_rate.check() {
                    log::warn!(
                        target: "network.sd",
                        "event=poll_failed domain={} error={e}{}",
                        self.domain.name,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
        // A new observation may arrive while poll_step handles its bounded
        // batch. Never publish those old-domain results into the new network.
        if !self.network_handle.is_live() {
            return None;
        }
        // Do not rescan rejected instances while the shared cache remains full.
        // Each retry uses the latest live Offer, never a retained stale snapshot.
        let mut retries: std::collections::VecDeque<_> = self
            .pending_discovery
            .iter()
            .copied()
            .take(self.runtime.discovery_capacity())
            .collect();
        loop {
            let event = self.driver.next_event().or_else(|| {
                while let Some(remote) = retries.pop_front() {
                    if let Some(remote) = self.driver.remote_service(remote) {
                        return Some(SdEvent::Available(remote.clone()));
                    }
                    self.pending_discovery.remove(&remote);
                }
                None
            });
            let Some(event) = event else { break };
            if let SdEvent::Available(remote) = &event {
                let k = key(&self.domain.name, remote.key);
                if self
                    .runtime
                    .discovered(api(&k), remote.minor, true)
                    .is_err()
                {
                    if self.pending_discovery.insert(remote.key) {
                        log::warn!(
                            target: "network.sd",
                            "event=discovery_cache_full domain={} svc=0x{:04x} inst=0x{:04x} major={} action=defer_offer",
                            self.domain.name,
                            remote.key.service,
                            remote.key.instance,
                            remote.key.major
                        );
                    }
                    continue;
                }
                self.pending_discovery.remove(&remote.key);
            }
            self.bridge.event(
                &self.domain,
                &effective,
                &self.runtime,
                &mut self.driver,
                &event,
            );
            handle_sd_event(
                &self.domain,
                &effective,
                &self.runtime,
                event,
                &mut self.pending_discovery,
                &mut self.known_minor,
                &self.requested,
                &mut self.discovered,
                &self.routes,
                &self.routes_changes,
                &mut self.cached_routes,
            );
        }
        self.bridge
            .sync_subscription_attempts(&self.domain.name, &self.runtime, &self.driver);
        self.sd_diagnostics
            .update(self.driver.status(), self.pending_discovery.len());
        let idle_step = if desired.len() == self.offered.len() && self.pending_discovery.is_empty()
        {
            Duration::from_millis(500)
        } else {
            DISCOVERY_STEP
        };
        Some(idle_step)
    }

    async fn shutdown(mut self) {
        // Release all source associations, multicast memberships and cached Field
        // samples before waiting for the old SD socket's final bounded flush.
        drop(self.bridge);
        for (k, minor) in self.known_minor {
            self.runtime
                .discovered(api(&k), minor, false)
                .expect("removing discovery metadata cannot exhaust capacity");
        }
        for wk in self.offered.offered_keys().copied().collect::<Vec<_>>() {
            let _ = self.driver.withdraw(wk);
        }
        for k in self.discovered {
            self.routes.borrow_mut().remove(&k);
            self.routes_changes
                .send_modify(|rev| *rev = rev.wrapping_add(1));
            self.runtime.discovery_status(api(&k), false);
        }
        if let Err(error) = self.driver.close_async(SD_CLOSE_TIMEOUT).await {
            log::warn!(
                target: "network.sd",
                "event=shutdown_flush_failed domain={} error={error}",
                self.domain.name
            );
        } else {
            log::info!(
                target: "network.sd",
                "event=stopped domain={} stop_offer_and_subscriptions_flushed=true",
                self.domain.name
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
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
    let Some(network_handle) = ctx
        .host()
        .handle(&domain)
        .filter(|handle| handle.generation() == network_generation)
    else {
        return;
    };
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
        run_static_domain(
            domain,
            network_handle,
            local_bind,
            ctx,
            runtime,
            configs,
            publications,
            control_changes,
            host_changes,
            binding_changes,
            config_changes,
            stop,
        )
        .await;
        return;
    };
    let mut sd_diagnostics = SdDiagnostics::new(Arc::clone(&runtime), domain.name.clone());
    let Some((mut driver, diagnostic)) = setup_sd_driver(&domain, &sd, local_bind, &ctx) else {
        return;
    };
    sd_diagnostics.update(driver.status(), 0);
    let cached_effective = configs.borrow().effective().clone();
    sync_domain_policy(&domain, &cached_effective, &mut driver);
    let mut state = SdWorkerState {
        bridge: crate::event_bridge::Bridge::new(ctx.clone()),
        domain,
        domain_shard,
        network_handle,
        ctx,
        runtime,
        routes,
        routes_changes,
        diagnostic,
        sd_diagnostics,
        driver,
        offered: NetworkOfferTracker::new(),
        readiness_cache: GatewayReadinessCache::default(),
        queries: BTreeSet::new(),
        known_minor: BTreeMap::new(),
        pending_discovery: BTreeSet::new(),
        requested: BTreeMap::new(),
        discovered: BTreeSet::new(),
        poll_had_error: false,
        poll_error_rate: someipx_observability::RateLimiter::protocol(),
        cached_effective,
        cached_routes: BTreeMap::new(),
    };
    let mut reconcile_due = true;
    let mut next_reconcile = tokio::time::Instant::now();
    while !*stop.borrow() && state.network_handle.is_live() {
        if reconcile_due {
            let Some(idle_step) = state.reconcile_step(&configs) else {
                break;
            };
            reconcile_due = false;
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
                if configs.borrow().effective().revision != state.cached_effective.revision {
                    state.cached_effective = configs.borrow().effective().clone();
                    sync_domain_policy(&state.domain, &state.cached_effective, &mut state.driver);
                }
                state.readiness_cache.sync_driver(
                    &state.domain,
                    &state.offered,
                    &state.ctx,
                    &mut state.driver,
                );
                if state.bridge.drain_publications(
                    &state.domain,
                    &state.cached_effective,
                    &state.runtime,
                    Some(&state.driver),
                ) {
                    tokio::task::yield_now().await;
                }
            }
            _ = state.bridge.notified() => {
                state.bridge.sync_subscription_attempts(
                    &state.domain.name,
                    &state.runtime,
                    &state.driver,
                );
                if state.bridge.drain_receivers(&state.cached_routes, &state.runtime) {
                    reconcile_due = true;
                }
            }
            _ = state.driver.wait_ready(wait_step) => {
                reconcile_due = true;
            }
        }
    }
    state.shutdown().await;
}

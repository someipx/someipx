//! SD offer route selection, gateway readiness synchronization, and offer reconciliation.

use super::{api, key, wire};
use crate::remote::Route;
use someipx_config::{Domain, ServiceKey};
use someipx_protocol::id::{LocalOfferPeriod, ProviderTransport, ServiceKey as WireService};
use someipx_protocol::offer::{
    DesiredNetworkOffer, NetworkMulticastSpec, NetworkOfferAction, NetworkOfferSpec,
    NetworkOfferTimingSpec, NetworkOfferTracker,
};
use someipx_protocol::sd::{
    DecodedSdMessage, OfferConfig, OfferRequirements, OfferTiming, OfferedGroupSpec, SdMachine,
};
use someipx_transport::discovery::{DiscoveryDriver, DriverSync};
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{OptionValue, option_type};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};

// PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00233: required transport options
// must be usable together before an Offer can refresh the discovery cache.
pub(super) fn offered_route(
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

fn offered_group_specs_for_service(
    service: &someipx_config::EffectiveProvidedService,
) -> BTreeMap<u16, OfferedGroupSpec> {
    let mut specs = BTreeMap::new();
    for &group in service.groups.iter().flatten() {
        let mut transports = BTreeSet::new();
        let mut has_udp_field = false;
        for event in service.events.iter().filter(|e| e.groups.contains(&group)) {
            let pt = match event.transport {
                someipx_config::Transport::Udp => ProviderTransport::Udp,
                someipx_config::Transport::Tcp => ProviderTransport::Tcp,
                someipx_config::Transport::Tls => ProviderTransport::Tls,
                someipx_config::Transport::Dtls => ProviderTransport::Dtls,
            };
            transports.insert(pt);
            if event.transport == someipx_config::Transport::Udp
                && service
                    .fields
                    .iter()
                    .any(|field| field.notifier == Some(event.id))
            {
                has_udp_field = true;
            }
        }
        specs.insert(
            group,
            OfferedGroupSpec {
                transports,
                has_udp_field,
            },
        );
    }
    specs
}

pub(super) fn sync_domain_policy(
    domain: &Domain,
    effective: &someipx_config::EffectiveConfig,
    driver: &mut DiscoveryDriver,
) {
    let mut offer_requirements = BTreeMap::new();
    let domain_keys: BTreeSet<&ServiceKey> = effective
        .services
        .keys()
        .chain(effective.remote_services.keys())
        .filter(|k| k.domain == domain.name)
        .collect();
    for k in domain_keys {
        if let Some(template) = effective.remote_contract(k) {
            let mut udp_required = false;
            let mut tcp_required = false;
            for transport in template
                .methods
                .iter()
                .map(|m| &m.transport)
                .chain(template.events.iter().map(|e| &e.transport))
            {
                match transport {
                    someipx_config::Transport::Udp | someipx_config::Transport::Dtls => {
                        udp_required = true;
                    }
                    someipx_config::Transport::Tcp | someipx_config::Transport::Tls => {
                        tcp_required = true;
                    }
                }
            }
            offer_requirements.insert(
                wire(k),
                OfferRequirements {
                    udp_required,
                    tcp_required,
                },
            );
        }
    }
    driver.sync_offer_requirements(offer_requirements);

    let mut all_group_specs = BTreeMap::new();
    for (k, service) in effective
        .services
        .iter()
        .filter(|(k, _)| k.domain == domain.name)
    {
        for (group, spec) in offered_group_specs_for_service(service) {
            all_group_specs.insert((wire(k), group), spec);
        }
    }
    driver.sync_offered_group_specs(all_group_specs);
}

#[derive(Default)]
pub(super) struct GatewayReadinessCache {
    last_key: Option<(u64, u64, u64, u64)>,
    offered_revision: u64,
}

impl GatewayReadinessCache {
    pub(super) fn bump_offered(&mut self) {
        self.offered_revision = self.offered_revision.wrapping_add(1);
    }

    fn collect_if_changed(
        &mut self,
        domain: &Domain,
        offered: &NetworkOfferTracker,
        ctx: &crate::context::WorkerContext,
    ) -> Option<(
        BTreeMap<WireService, bool>,
        BTreeMap<someipx_protocol::id::AssociationKey, someipx_protocol::id::AssociationGeneration>,
    )> {
        let key_tuple = (
            ctx.gateway().readiness_revision(),
            ctx.endpoints().binding_revision(),
            ctx.host().revision(),
            self.offered_revision,
        );
        if self.last_key == Some(key_tuple) {
            return None;
        }
        self.last_key = Some(key_tuple);
        let ready = offered
            .offered_keys()
            .map(|wk| {
                let k = key(&domain.name, *wk);
                (*wk, ctx.gateway().udp_ready(&api(&k)))
            })
            .collect();
        let associations = ctx.gateway().active_associations_for_domain(&domain.name);
        Some((ready, associations))
    }

    pub(super) fn sync_machine(
        &mut self,
        domain: &Domain,
        offered: &NetworkOfferTracker,
        ctx: &crate::context::WorkerContext,
        machine: &mut SdMachine,
    ) {
        if let Some((ready, associations)) = self.collect_if_changed(domain, offered, ctx) {
            machine.sync_service_udp_ready(ready);
            machine.sync_provider_associations(associations);
        }
    }

    pub(super) fn sync_driver(
        &mut self,
        domain: &Domain,
        offered: &NetworkOfferTracker,
        ctx: &crate::context::WorkerContext,
        driver: &mut DiscoveryDriver,
    ) {
        if let Some((ready, associations)) = self.collect_if_changed(domain, offered, ctx) {
            driver.sync_service_udp_ready(ready);
            driver.sync_provider_associations(associations);
        }
    }
}

pub(super) struct DaemonSync<'a> {
    pub(super) domain: &'a Domain,
    pub(super) offered: &'a NetworkOfferTracker,
    pub(super) ctx: &'a crate::context::WorkerContext,
    pub(super) runtime: &'a Arc<someipx_runtime::Runtime>,
    pub(super) bridge: &'a crate::event_bridge::Bridge,
    pub(super) readiness_cache: &'a mut GatewayReadinessCache,
}

impl DriverSync for DaemonSync<'_> {
    fn sync_before_transmit(&mut self, machine: &mut SdMachine) {
        self.readiness_cache
            .sync_machine(self.domain, self.offered, self.ctx, machine);
    }

    fn sync_before_apply(&mut self, machine: &mut SdMachine, message: &DecodedSdMessage) {
        let subscribe_services = message.subscribe_services();
        if !subscribe_services.is_empty() {
            for svc in subscribe_services {
                let service = key(&self.domain.name, svc);
                self.ctx.gateway().drain_pending_tcp_accepts(&api(&service));
            }
            self.readiness_cache
                .sync_machine(self.domain, self.offered, self.ctx, machine);
        }
        if message.has_ack_entries() {
            self.bridge
                .sync_wanted_readiness(&self.domain.name, self.runtime, machine);
        }
    }
}

fn network_offer_spec(service: &someipx_config::EffectiveProvidedService) -> NetworkOfferSpec {
    let event_transports = service
        .events
        .iter()
        .map(|event| {
            let transport = match event.transport {
                someipx_config::Transport::Udp => ProviderTransport::Udp,
                someipx_config::Transport::Tcp => ProviderTransport::Tcp,
                someipx_config::Transport::Tls => ProviderTransport::Tls,
                someipx_config::Transport::Dtls => ProviderTransport::Dtls,
            };
            (
                event.id,
                (transport, event.groups.iter().copied().collect()),
            )
        })
        .collect();
    let field_notifiers = service.fields.iter().filter_map(|f| f.notifier).collect();
    let multicast_groups = service
        .multicast_groups
        .iter()
        .map(|m| NetworkMulticastSpec {
            group: m.group,
            endpoint: m.endpoint,
            threshold: m.threshold as usize,
        })
        .collect();
    let policy = &service.offer_timing;
    NetworkOfferSpec {
        minor: service.minor,
        ttl_seconds: service.ttl_seconds,
        udp_port: service.udp_port,
        tcp_port: service.tcp_port,
        groups: service.groups.iter().flatten().copied().collect(),
        event_transports,
        field_notifiers,
        multicast_groups,
        offer_timing: NetworkOfferTimingSpec {
            initial_delay_min_ms: policy.initial_delay_min_ms,
            initial_delay_max_ms: policy.initial_delay_max_ms,
            repetition_base_ms: policy.repetition_base_ms,
            repetitions: u32::from(policy.repetitions),
            cyclic_offer_ms: policy.cyclic_offer_ms,
            request_response_min_ms: policy.request_response_min_ms,
            request_response_max_ms: policy.request_response_max_ms,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_offer_start(
    domain: &Domain,
    wk: WireService,
    local_offer_period: LocalOfferPeriod,
    service: &someipx_config::EffectiveProvidedService,
    spec: &NetworkOfferSpec,
    offer_tracker: &mut NetworkOfferTracker,
    driver: &mut DiscoveryDriver,
) -> bool {
    let k = key(&domain.name, wk);
    let mut endpoints = Vec::new();
    if let Some(port) = service.udp_port {
        endpoints.push(OptionValue::ip(domain.address, port, false, false));
    }
    if let Some(port) = service.tcp_port {
        endpoints.push(OptionValue::ip(domain.address, port, true, false));
    }
    if endpoints.is_empty() {
        return false;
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
                    k.service_id,
                    k.instance_id,
                    k.major,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return false;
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
    match driver.provide(
        wk,
        service.minor,
        service.ttl_seconds,
        endpoints,
        service.groups.clone().unwrap_or_default(),
        OfferConfig {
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
                k.service_id,
                k.instance_id,
                k.major,
                service.minor,
                service.ttl_seconds,
                local_offer_period.raw(),
                policy.cyclic_offer_ms
            );
            offer_tracker.commit_offer_accepted(wk, local_offer_period, spec.clone());
            true
        }
        Err(error) => {
            static PROVIDE_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = PROVIDE_RATE.check() {
                log::warn!(
                    target: "network.sd",
                    "event=offer_start_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
                    domain.name,
                    k.service_id,
                    k.instance_id,
                    k.major,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            false
        }
    }
}

/// Thin execution adapter for [`NetworkOfferTracker`].
///
/// Protocol eligibility, local incarnation changes, relevant spec changes, and
/// withdraw-before-reoffer ordering are decided solely by `offer_tracker`; this
/// function executes `DiscoveryDriver::withdraw`/`provide` and commits outcomes.
/// Returns `true` when the offered set changed.
pub(super) fn reconcile_offers(
    domain: &Domain,
    domain_available: bool,
    desired_configs: &BTreeMap<
        ServiceKey,
        (
            LocalOfferPeriod,
            someipx_config::EffectiveProvidedService,
            bool,
        ),
    >,
    offer_tracker: &mut NetworkOfferTracker,
    driver: &mut DiscoveryDriver,
) -> bool {
    let desired: BTreeMap<WireService, DesiredNetworkOffer> = desired_configs
        .iter()
        .map(|(k, (local_offer_period, config, udp_ready))| {
            (
                wire(k),
                DesiredNetworkOffer {
                    local_offer_period: *local_offer_period,
                    spec: network_offer_spec(config),
                    udp_ready: *udp_ready,
                },
            )
        })
        .collect();
    let actions = offer_tracker.plan(domain_available, &desired);
    let mut changed = false;
    for action in actions {
        match action {
            NetworkOfferAction::Withdraw(wk) => {
                let k = key(&domain.name, wk);
                match driver.withdraw(wk) {
                    Ok(()) => {
                        log::info!(
                            target: "network.sd",
                            "event=offer_withdrawn domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                            domain.name,
                            k.service_id,
                            k.instance_id,
                            k.major
                        );
                        offer_tracker.commit_withdraw_accepted(wk);
                        changed = true;
                    }
                    Err(error) => {
                        static WITHDRAW_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = WITHDRAW_RATE.check() {
                            log::warn!(
                                target: "network.sd",
                                "event=offer_withdraw_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={error}{}",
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
            NetworkOfferAction::Offer {
                key: wk,
                local_offer_period,
            } => {
                // If an earlier Withdraw in this pass failed, the old slot stays
                // active and blocks starting a replacement until withdrawal succeeds.
                if offer_tracker.is_offered(&wk) {
                    continue;
                }
                let k = key(&domain.name, wk);
                let Some((_, service, _)) = desired_configs.get(&k) else {
                    continue;
                };
                if execute_offer_start(
                    domain,
                    wk,
                    local_offer_period,
                    service,
                    &desired[&wk].spec,
                    offer_tracker,
                    driver,
                ) {
                    changed = true;
                }
            }
        }
    }
    if changed {
        let mut group_specs = BTreeMap::new();
        let mut udp_ready = BTreeMap::new();
        for (k, (_, service, ready)) in desired_configs {
            let wk = wire(k);
            if offer_tracker.is_offered(&wk) {
                for (group, spec) in offered_group_specs_for_service(service) {
                    group_specs.insert((wk, group), spec);
                }
                udp_ready.insert(wk, *ready);
            }
        }
        driver.sync_offered_group_specs(group_specs);
        driver.sync_service_udp_ready(udp_ready);
    }
    changed
}

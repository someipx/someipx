//! Handling of decoded SD events (service availability, route updates, and subscription logs).

use super::policy::offered_route;
use super::{api, key};
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey};
use someipx_protocol::id::ServiceKey as WireService;
use someipx_protocol::sd::{
    RemoteLoss, RemoteService, SdEvent, SubscriptionRejection, SubscriptionState,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[allow(clippy::too_many_arguments)]
fn handle_available_event(
    domain: &Domain,
    effective: &EffectiveConfig,
    runtime: &Arc<someipx_runtime::Runtime>,
    remote: RemoteService,
    known_minor: &mut BTreeMap<ServiceKey, u32>,
    requested: &BTreeMap<ServiceKey, u64>,
    discovered: &mut BTreeSet<ServiceKey>,
    routes: &RefCell<BTreeMap<ServiceKey, Route>>,
    routes_changes: &tokio::sync::watch::Sender<u64>,
    cached_routes: &mut BTreeMap<ServiceKey, Route>,
) {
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
        return;
    }
    let Some(template) = effective.remote_contract(&k) else {
        return;
    };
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
        return;
    }
    if let Some(route) = offered_route(template, domain.address, remote.minor, &remote.endpoints) {
        if routes.borrow().get(&k) != Some(&route) {
            let mut msg = format!(
                "event=route_selected domain={} svc=0x{:04x} inst=0x{:04x} major={} peer={}",
                k.domain, k.service_id, k.instance_id, k.major, remote.peer
            );
            if let Some(udp) = route.udp {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" udp={udp}"));
            }
            if let Some(tcp) = route.tcp {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" tcp={tcp}"));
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

#[allow(clippy::too_many_arguments)]
fn handle_unavailable_event(
    domain: &Domain,
    runtime: &Arc<someipx_runtime::Runtime>,
    remote: WireService,
    peer: std::net::SocketAddr,
    cause: RemoteLoss,
    pending_discovery: &mut BTreeSet<WireService>,
    known_minor: &mut BTreeMap<ServiceKey, u32>,
    discovered: &mut BTreeSet<ServiceKey>,
    routes: &RefCell<BTreeMap<ServiceKey, Route>>,
    routes_changes: &tokio::sync::watch::Sender<u64>,
    cached_routes: &mut BTreeMap<ServiceKey, Route>,
) {
    let cause_str = match cause {
        RemoteLoss::Withdrawn => "withdrawn",
        RemoteLoss::Expired => "expired",
        RemoteLoss::Rebooted => "rebooted",
        RemoteLoss::Released => "released",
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

fn log_subscription_event(
    domain: &Domain,
    runtime: &Arc<someipx_runtime::Runtime>,
    remote: WireService,
    group: u16,
    state: SubscriptionState,
) {
    let state_str = match state {
        SubscriptionState::Pending => "pending",
        SubscriptionState::Active => "active",
        SubscriptionState::Rejected(SubscriptionRejection::PeerNack) => "rejected_peer_nack",
        SubscriptionState::Rejected(SubscriptionRejection::InvalidAck) => "rejected_invalid_ack",
        SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity) => {
            "rejected_local_capacity"
        }
        SubscriptionState::Expired => "expired",
        SubscriptionState::Recovering => "recovering",
        SubscriptionState::Closed => "closed",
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
        SubscriptionState::Rejected(_) | SubscriptionState::Expired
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

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_sd_event(
    domain: &Domain,
    effective: &EffectiveConfig,
    runtime: &Arc<someipx_runtime::Runtime>,
    event: SdEvent,
    pending_discovery: &mut BTreeSet<WireService>,
    known_minor: &mut BTreeMap<ServiceKey, u32>,
    requested: &BTreeMap<ServiceKey, u64>,
    discovered: &mut BTreeSet<ServiceKey>,
    routes: &RefCell<BTreeMap<ServiceKey, Route>>,
    routes_changes: &tokio::sync::watch::Sender<u64>,
    cached_routes: &mut BTreeMap<ServiceKey, Route>,
) {
    match event {
        SdEvent::Available(remote) => {
            handle_available_event(
                domain,
                effective,
                runtime,
                remote,
                known_minor,
                requested,
                discovered,
                routes,
                routes_changes,
                cached_routes,
            );
        }
        SdEvent::Unavailable {
            key: remote,
            peer,
            cause,
        } => {
            handle_unavailable_event(
                domain,
                runtime,
                remote,
                peer,
                cause,
                pending_discovery,
                known_minor,
                discovered,
                routes,
                routes_changes,
                cached_routes,
            );
        }
        SdEvent::Subscribed {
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
        SdEvent::Unsubscribed {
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
        SdEvent::Subscription {
            key: remote,
            group,
            state,
            ..
        } => {
            log_subscription_event(domain, runtime, remote, group, state);
        }
        SdEvent::MulticastEndpoint {
            key: remote,
            group,
            endpoint,
            ..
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
        SdEvent::PeerRestarted(_) | SdEvent::InitialValueRetry { .. } => {}
    }
}

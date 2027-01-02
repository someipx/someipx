//! Shared event subscriptions and provider notification delivery through SD-owned leases
//! and `someipx_protocol::subscription` ledgers.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.

#[path = "../secure_events.rs"]
mod secure_events;

mod bridge;
mod publication;
mod receiver;
mod transport_bridge;

pub use bridge::Bridge;

#[cfg(test)]
use crate::async_gateway::NotificationTarget;
#[cfg(test)]
use crate::context::WorkerContext;
#[cfg(test)]
use crate::remote::Route;
#[cfg(test)]
use bridge::LiveSubscription;
#[cfg(test)]
use receiver::Receiver;
#[cfg(test)]
use someipx_protocol::id::{EventgroupDemandPeriod, SdSubscriptionGeneration};
#[cfg(test)]
use someipx_protocol::sd::{
    SdEvent, SdMachine, SdSubscriptionAttemptState, SubscriptionState as WireState,
};
#[cfg(test)]
use someipx_protocol::subscription::{ConsumerGroupLedger, select_transport_events};
#[cfg(test)]
use someipx_runtime::limits::*;
#[cfg(test)]
use someipx_wire::sd::OptionValue;
#[cfg(test)]
use std::collections::BTreeSet;
#[cfg(test)]
use std::net::SocketAddr;

use crate::async_gateway::NotificationFailure;
use someipx_config::{Domain, ServiceKey, Transport};
use someipx_ipc::{ServiceKey as ApiService, SubscriptionState};
use someipx_protocol::id::{
    HandleId, ProviderRegistration, ProviderTransport, RemoteInterestPeriod,
    ServiceKey as WireService, SubscriptionPeriod,
};
use someipx_protocol::service::SubscriptionStatus;
use someipx_protocol::subscription::EventMemberSpec;
use someipx_protocol::time::MonoTime;
use someipx_transport::discovery::DiscoveryDriver;
use std::{collections::BTreeMap, rc::Rc};

type ReceiverSocket = secure_events::Receiver;
type Group = (ServiceKey, u16);

// All transport receivers share these group decisions during one pass, so a
// new Field consumer requests initial values once even in a mixed group.
struct SubscriptionPass<'a> {
    active: &'a BTreeMap<
        Group,
        (
            someipx_protocol::id::EventgroupDemandPeriod,
            someipx_protocol::id::SdSubscriptionGeneration,
            Option<someipx_protocol::sd::SdSubscriptionAttemptState>,
        ),
    >,
    initial_requests: BTreeMap<Group, bool>,
    other_initials: BTreeMap<ServiceKey, std::collections::BTreeSet<HandleId>>,
}

fn api(k: &ServiceKey) -> ApiService {
    ApiService {
        domain: k.domain.clone(),
        service_id: k.service_id,
        instance_id: k.instance_id,
        major: k.major,
    }
}

fn wire(k: &ServiceKey) -> WireService {
    WireService {
        service: k.service_id,
        instance: k.instance_id,
        major: k.major,
    }
}

fn key(d: &str, k: WireService) -> ServiceKey {
    ServiceKey {
        domain: d.into(),
        service_id: k.service,
        instance_id: k.instance,
        major: k.major,
    }
}

fn proto_transport(transport: &Transport) -> ProviderTransport {
    match transport {
        Transport::Udp => ProviderTransport::Udp,
        Transport::Tcp => ProviderTransport::Tcp,
        Transport::Tls => ProviderTransport::Tls,
        Transport::Dtls => ProviderTransport::Dtls,
    }
}

fn config_transport(transport: ProviderTransport) -> Transport {
    match transport {
        ProviderTransport::Udp => Transport::Udp,
        ProviderTransport::Tcp => Transport::Tcp,
        ProviderTransport::Tls => Transport::Tls,
        ProviderTransport::Dtls => Transport::Dtls,
    }
}

fn from_proto_sub_status(status: SubscriptionStatus) -> SubscriptionState {
    match status {
        SubscriptionStatus::WaitingService => SubscriptionState::WaitingService,
        SubscriptionStatus::PendingAck => SubscriptionState::PendingAck,
        SubscriptionStatus::Active => SubscriptionState::Active,
        SubscriptionStatus::Rejected => SubscriptionState::Rejected,
        SubscriptionStatus::Expired => SubscriptionState::Expired,
        SubscriptionStatus::Recovering => SubscriptionState::Recovering,
        SubscriptionStatus::Closed => SubscriptionState::Closed,
    }
}

fn event_member_specs(contract: &someipx_config::ServiceContract) -> Vec<EventMemberSpec> {
    let field_notifiers: std::collections::BTreeSet<u16> =
        contract.fields.iter().filter_map(|f| f.notifier).collect();
    contract
        .events
        .iter()
        .map(|e| EventMemberSpec {
            id: e.id,
            transport: proto_transport(&e.transport),
            groups: e.groups.iter().copied().collect(),
            is_field_notifier: field_notifiers.contains(&e.id),
        })
        .collect()
}

fn mono_now(origin: tokio::time::Instant) -> MonoTime {
    let micros = tokio::time::Instant::now()
        .saturating_duration_since(origin)
        .as_micros()
        .min(u64::MAX as u128) as u64;
    MonoTime::from_micros(micros)
}

fn static_subscriber_active(
    domain: &Domain,
    key: &ServiceKey,
    subscriber: &someipx_config::StaticSubscriber,
    driver: Option<&DiscoveryDriver>,
) -> bool {
    let Some(driver) = driver else {
        return true;
    };
    subscriber.sd_peer.is_none_or(|peer| {
        someipx_platform::scope_socket_addr(peer, &domain.interface)
            .is_ok_and(|peer| driver.static_subscriber_active(wire(key), subscriber.group, peer))
    })
}

fn subscription_admission_state(error: &someipx_transport::Error) -> SubscriptionState {
    match error {
        someipx_transport::Error::ResourceExhausted
        | someipx_transport::Error::Wire(someipx_wire::Error::ResourceExhausted) => {
            SubscriptionState::Rejected
        }
        someipx_transport::Error::Io(error) if error.kind() == std::io::ErrorKind::OutOfMemory => {
            SubscriptionState::Rejected
        }
        _ => SubscriptionState::Recovering,
    }
}

fn subscription_admission_reason(error: &someipx_transport::Error) -> String {
    match error {
        someipx_transport::Error::ResourceExhausted => "ResourceExhausted".into(),
        someipx_transport::Error::Wire(error) => format!("{error:?}"),
        someipx_transport::Error::Io(error) => format!("{:?}", error.kind()),
        someipx_transport::Error::Timeout => "Timeout".into(),
        someipx_transport::Error::Closed => "Closed".into(),
    }
}

fn current_interest_period(
    runtime: &someipx_runtime::Runtime,
    key: &ServiceKey,
) -> Option<RemoteInterestPeriod> {
    runtime
        .used_service_period(&api(key))
        .map(RemoteInterestPeriod)
}

fn current_subscription_period(
    runtime: &someipx_runtime::Runtime,
    key: &ServiceKey,
) -> Option<SubscriptionPeriod> {
    runtime.service_subscription_period(&api(key))
}

fn current_periods(
    runtime: &someipx_runtime::Runtime,
    key: &ServiceKey,
) -> Option<(RemoteInterestPeriod, SubscriptionPeriod)> {
    let api_key = api(key);
    let interest = RemoteInterestPeriod(runtime.used_service_period(&api_key)?);
    let sub = runtime.service_subscription_period(&api_key)?;
    Some((interest, sub))
}

fn service_consumers_map(
    runtime: &someipx_runtime::Runtime,
    key: &ServiceKey,
) -> BTreeMap<HandleId, Vec<u16>> {
    let target = api(key);
    runtime
        .subscription_intents_in_shard(runtime.shard_for_domain(&key.domain))
        .into_iter()
        .filter(|(_, service, _)| *service == target)
        .map(|(handle, _, events)| (HandleId(handle), events))
        .collect()
}

fn notification_failure(
    gateway: &crate::async_gateway::GatewayRegistry,
    domain: &str,
    service: &someipx_ipc::ServiceKey,
    registration: ProviderRegistration,
    driver: &DiscoveryDriver,
) -> Option<NotificationFailure> {
    let validity = driver.provider_subscription_validity(registration)?;
    let deps = driver.provider_subscription_deps(registration)?;
    let liveness = gateway.capture_transport_liveness(domain, service, &deps)?;
    let signals = liveness
        .iter()
        .map(crate::async_gateway::LivenessFlag::notifier)
        .collect();
    let failure = validity.clone();
    Some(NotificationFailure {
        valid: Rc::new(move || {
            validity.is_valid()
                && liveness
                    .iter()
                    .all(crate::async_gateway::LivenessFlag::is_alive)
        }),
        fail: Rc::new(move || failure.fail()),
        signals,
    })
}

#[cfg(test)]
#[path = "../internal_tests/event_bridge_tests/mod.rs"]
mod selection_tests;

//! Shared UDP event subscriptions and provider notification delivery through SD-owned leases.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.
use crate::async_gateway::{NotificationFailure, NotificationTarget};
use crate::context::WorkerContext;
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey, Transport};
use someipx_ipc::{ServiceKey as ApiService, SubscriptionState};
use someipx_runtime::limits::*;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::sd::option_type;

use someipx_protocol::id::{ProviderRegistration, ServiceKey as WireService};
use someipx_protocol::sd::{RemoteLoss, SdEvent, SdMachine, SubscriptionState as WireState};
use someipx_transport::discovery::DiscoveryDriver;
use someipx_wire::{Message, sd::OptionValue};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    rc::Rc,
};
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
#[path = "secure_events.rs"]
mod secure_events;
type ReceiverSocket = secure_events::Receiver;
// Network groups come only from explicitly selected events. Other group members
// may be received, but must never expand the set of network subscriptions.
fn subscription_selection(
    members: &[someipx_config::Event],
    events: &BTreeSet<u16>,
    transport: &Transport,
) -> (BTreeSet<u16>, BTreeSet<u16>) {
    // PRS_SOMEIPSD_00130 / product PR-023: a subscription belongs to the
    // whole eventgroup, not just the transport of the locally selected event.
    // Keep every transport endpoint required by that group until its last
    // local consumer leaves; otherwise one transport can Stop the shared group
    // while another still has active consumers.
    let selected_groups: BTreeSet<_> = members
        .iter()
        .filter(|e| events.contains(&e.id))
        .flat_map(|e| e.groups.iter().copied())
        .collect();
    let groups: BTreeSet<_> = members
        .iter()
        .filter(|e| &e.transport == transport)
        .flat_map(|e| e.groups.iter().copied())
        .filter(|group| selected_groups.contains(group))
        .collect();
    let supported = members
        .iter()
        .filter(|e| &e.transport == transport && e.groups.iter().any(|g| groups.contains(g)))
        .map(|e| e.id)
        .collect();
    (supported, groups)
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
fn period_in(runtime: &someipx_runtime::Runtime, key: &ServiceKey) -> Option<u64> {
    runtime.used_service_period(&api(key))
}
fn current_period(runtime: &someipx_runtime::Runtime, key: &ServiceKey) -> Option<u64> {
    period_in(runtime, key)
}
fn drain_one_receiver(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &std::sync::Arc<someipx_runtime::Runtime>,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) {
    let expected_period = receiver.period;
    let mut period_ok: Option<bool> = None;
    let check_period = |cache: &mut Option<bool>| {
        *cache.get_or_insert_with(|| current_period(state, k) == Some(expected_period))
    };

    if !receiver.multicast.is_empty() {
        let mut multicast_messages = Vec::new();
        // The group cursor is a key, so a removed group needs no special
        // handling. Split the ordered map into disjoint ranges to wrap once.
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let last = receiver.last_multicast_group;
        let mut remaining = 16;
        let mut failed_multicast = Vec::new();
        for range in [(Excluded(last), Unbounded), (Unbounded, Included(last))] {
            for (&group, (_, socket)) in receiver.multicast.range_mut(range).take(remaining) {
                receiver.last_multicast_group = group;
                remaining -= 1;
                if !receiver.active.contains(&group) {
                    continue;
                }
                match socket.try_recv() {
                    Ok((m, source))
                        if source == receiver.source
                            && m.service_id == k.service_id
                            && m.interface_version == k.major
                            && m.message_type == message_type::NOTIFICATION
                            && receiver.events.contains(&m.method_id) =>
                    {
                        if check_period(&mut period_ok) {
                            multicast_messages.push((m, group));
                        }
                    }
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(e) => {
                        if !check_period(&mut period_ok) {
                            return;
                        }
                        static MCAST_RECV_ERR_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = MCAST_RECV_ERR_RATE.check() {
                            log::warn!(
                                target: "network.event",
                                "event=multicast_receiver_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} peer={} kind={:?} error={e}{}",
                                k.domain,
                                k.service_id,
                                k.instance_id,
                                k.major,
                                receiver.source,
                                e.kind(),
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        state.record_failure(
                            "subscription_failures",
                            serde_json::json!({
                                "service": api(k),
                                "group": group,
                                "peer": receiver.source,
                                "stage": "multicast_receive",
                                "error": format!("{:?}", e.kind()),
                            }),
                        );
                        failed_multicast.push(group);
                    }
                }
            }
        }
        for group in failed_multicast {
            receiver.multicast.remove(&group);
            receiver.active.remove(&group);
            failed.push((k.clone(), SubscriptionState::Recovering));
        }
        for (message, group) in multicast_messages {
            if let Some(remote) = routes.get(k)
                && let Some(member) =
                    remote.interface.events.iter().find(|member| {
                        member.id == message.method_id && member.groups.contains(&group)
                    })
            {
                let field = remote
                    .interface
                    .fields
                    .iter()
                    .any(|field| field.notifier == Some(member.id));
                let wire_prefix = remote
                    .interface
                    .member_e2e(member.id)
                    .is_some_and(|c| !c.protection.profile.method())
                    .then(|| message.protection_prefix());
                receiver.notification(k, member, field, wire_prefix, message.payload.into(), state);
            }
        }
    }

    for _ in 0..16 {
        match receiver.udp.try_recv() {
            Ok((m, source))
                if source == receiver.source
                    && m.service_id == k.service_id
                    && m.interface_version == k.major
                    && m.message_type == message_type::NOTIFICATION
                    && receiver.events.contains(&m.method_id) =>
            {
                if !check_period(&mut period_ok) {
                    break;
                }
                let Some(remote) = routes.get(k) else {
                    continue;
                };
                let Some(member) = remote.interface.events.iter().find(|e| e.id == m.method_id)
                else {
                    continue;
                };
                let field = remote
                    .interface
                    .fields
                    .iter()
                    .any(|field| field.notifier == Some(member.id));
                let wire_prefix = remote
                    .interface
                    .member_e2e(member.id)
                    .is_some_and(|c| !c.protection.profile.method())
                    .then(|| m.protection_prefix());
                receiver.notification(k, member, field, wire_prefix, m.payload.into(), state);
            }
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => {
                if !check_period(&mut period_ok) {
                    break;
                }
                state.record_failure(
                    "subscription_failures",
                    serde_json::json!({
                        "service": api(k),
                        "peer": receiver.source,
                        "stage": "notification_receive",
                        "error": format!("{:?}", e.kind()),
                    }),
                );
                failed.push((
                    k.clone(),
                    if e.kind() == std::io::ErrorKind::OutOfMemory {
                        SubscriptionState::Rejected
                    } else {
                        SubscriptionState::Recovering
                    },
                ));
                break;
            }
        }
    }
}
const STATIC_FIELD_CACHE_BYTES: usize = 2 * 1024 * 1024;
const STATIC_FIELD_CACHE_ENTRY_BYTES: usize = 128;
struct PendingSample {
    wire_prefix: Option<[u8; 8]>,
    payload: someipx_ipc::Payload,
    recipients: Option<BTreeSet<u64>>,
}
struct Receiver {
    period: u64,
    udp: ReceiverSocket,
    source: SocketAddr,
    static_endpoint: Option<SocketAddr>,
    events: BTreeSet<u16>,
    groups: BTreeSet<u16>,
    field_subscribers: BTreeMap<u16, BTreeSet<u64>>,
    initial_consumers: BTreeMap<u16, BTreeSet<u64>>,
    active: BTreeSet<u16>,
    consumers: BTreeSet<u64>,
    known_fields: BTreeMap<u16, (Option<[u8; 8]>, someipx_ipc::Payload)>,
    uncached_fields: BTreeSet<u16>,
    missing_initials: BTreeMap<u64, BTreeSet<u16>>,
    field_events: BTreeSet<u16>,
    confirmed_events: BTreeSet<u16>,
    other_missing: BTreeSet<u64>,
    retry_initial_at: BTreeMap<u16, tokio::time::Instant>,
    pending: BTreeMap<u16, PendingSample>,
    multicast: BTreeMap<u16, (SocketAddr, ReceiverSocket)>,
    last_multicast_group: u16,
    failed_multicast: BTreeSet<u16>,
}
impl Receiver {
    fn retain_current_fields(&mut self, interface: &someipx_config::ServiceContract) {
        self.confirmed_events = interface
            .events
            .iter()
            .filter(|member| {
                self.events.contains(&member.id)
                    && member
                        .groups
                        .iter()
                        .any(|group| self.active.contains(group))
            })
            .map(|member| member.id)
            .collect();
        if self.static_endpoint.is_none()
            && self.missing_initials.is_empty()
            && self.other_missing.is_empty()
        {
            self.known_fields.clear();
            self.uncached_fields.clear();
        }
        self.field_events = interface
            .fields
            .iter()
            .filter_map(|field| field.notifier)
            .collect();
        self.missing_initials.retain(|_, fields| {
            fields.retain(|id| self.field_events.contains(id));
            !fields.is_empty()
        });
        self.uncached_fields.retain(|id| {
            self.confirmed_events.contains(id)
                && interface
                    .fields
                    .iter()
                    .any(|field| field.notifier == Some(*id))
        });
        self.known_fields.retain(|id, _| {
            interface
                .fields
                .iter()
                .any(|field| field.notifier == Some(*id))
                && interface.events.iter().any(|member| {
                    member.id == *id
                        && self.events.contains(id)
                        && member
                            .groups
                            .iter()
                            .any(|group| self.active.contains(group))
                })
        });
    }
    fn project_consumers(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        consumers: &BTreeMap<u64, Vec<u16>>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        static_subscription: bool,
    ) {
        let runtime = state.as_ref();
        if period_in(runtime, key) != Some(self.period) {
            return;
        }
        self.missing_initials
            .retain(|handle, _| consumers.contains_key(handle));
        if self.missing_initials.is_empty() {
            self.retry_initial_at.clear();
        }

        let mut added: BTreeSet<_> = consumers
            .keys()
            .filter(|handle| !self.consumers.contains(handle))
            .copied()
            .collect();
        self.consumers = consumers.keys().copied().collect();
        if added.is_empty() {
            return;
        }
        let events: Vec<_> = interface.events.iter().filter(|member|
            self.events.contains(&member.id)
                && member.groups.iter().any(|group| self.active.contains(group))
                // Dynamic Field consumers use the existing tracked initial-value
                // exchange; only ordinary Events inherit an established ACK.
                && (static_subscription || !interface.fields.iter().any(|field| field.notifier == Some(member.id))))
            .map(|member| member.id).collect();
        if static_subscription {
            for handle in added.clone() {
                let fields: BTreeSet<_> = interface
                    .fields
                    .iter()
                    .filter_map(|field| field.notifier)
                    .filter(|id| consumers[&handle].contains(id))
                    .collect();
                if fields.iter().any(|id| self.uncached_fields.contains(id)) {
                    let missing: Vec<_> = fields.iter().copied().collect();
                    self.missing_initials.insert(handle, fields);
                    runtime.network_subscription_status(
                        &api(key),
                        &missing,
                        SubscriptionState::Rejected,
                        Some(&BTreeSet::from([handle])),
                    );
                    added.remove(&handle);
                }
            }
        }
        added.retain(|handle| {
            !self.missing_initials.contains_key(handle) && !self.other_missing.contains(handle)
        });
        runtime.network_subscription_status(
            &api(key),
            &events,
            SubscriptionState::Active,
            Some(&added),
        );
        if static_subscription {
            // This is the latest value actually received in this still-valid
            // static relationship, not a fresh read from the remote provider.
            for (event, (wire_prefix, payload)) in &self.known_fields {
                runtime.deliver_network_notification(
                    api(key),
                    *event,
                    *wire_prefix,
                    payload.clone(),
                    Some(&added),
                );
            }
        }
    }
    fn cache_field(
        &mut self,
        key: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &someipx_ipc::Payload,
        runtime: &someipx_runtime::Runtime,
    ) {
        self.known_fields.remove(&event);
        // Dynamic recovery retains the original, receive-budgeted Payload,
        // not another encoded body. Its bound follows the stream decoder's
        // IPC_QUEUE_BYTES allowance, not the optional static replay cache.
        let (capacity, overhead) = if self.static_endpoint.is_some() {
            (STATIC_FIELD_CACHE_BYTES, STATIC_FIELD_CACHE_ENTRY_BYTES)
        } else {
            (someipx_ipc::IPC_QUEUE_BYTES, 0)
        };
        let bytes: usize = self
            .known_fields
            .values()
            .map(|(_, value)| value.len().saturating_add(overhead))
            .sum();
        if payload.len().saturating_add(overhead) <= capacity.saturating_sub(bytes) {
            self.known_fields
                .insert(event, (wire_prefix, payload.clone()));
            self.uncached_fields.remove(&event);
        } else if self.uncached_fields.insert(event) {
            runtime.record_failure("subscription_failures",serde_json::json!({"service":api(key),"event":event,"stage":"field_cache","error":"ResourceExhausted"}));
        }
    }
    fn restore_fresh_initials(
        &mut self,
        key: &ServiceKey,
        fresh: u16,
        runtime: &someipx_runtime::Runtime,
    ) {
        let restored: Vec<_> = self
            .missing_initials
            .iter()
            .filter(|(handle, fields)| {
                !self.other_missing.contains(handle)
                    && !self
                        .initial_consumers
                        .values()
                        .any(|pending| pending.contains(handle))
                    && fields.iter().all(|id| {
                        self.confirmed_events.contains(id)
                            && (*id == fresh || self.known_fields.contains_key(id))
                    })
            })
            .map(|(handle, fields)| (*handle, fields.clone()))
            .collect();
        for (handle, fields) in restored {
            let recipients = BTreeSet::from([handle]);
            runtime.network_subscription_status(
                &api(key),
                &self.confirmed_events.iter().copied().collect::<Vec<_>>(),
                SubscriptionState::Active,
                Some(&recipients),
            );
            for id in fields.into_iter().filter(|id| *id != fresh) {
                let (wire_prefix, payload) = self.known_fields[&id].clone();
                runtime.deliver_network_notification(
                    api(key),
                    id,
                    wire_prefix,
                    payload,
                    Some(&recipients),
                );
            }
            self.missing_initials.remove(&handle);
        }
        if self.static_endpoint.is_none()
            && self.missing_initials.is_empty()
            && self.other_missing.is_empty()
        {
            self.known_fields.clear();
            self.uncached_fields.clear();
        }
    }
    fn notification(
        &mut self,
        key: &ServiceKey,
        member: &someipx_config::Event,
        field: bool,
        wire_prefix: Option<[u8; 8]>,
        payload: someipx_ipc::Payload,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) {
        let deliver = || {
            // Identity check and delivery share Runtime's lock: a different reactor
            // cannot replace the last consumer between validation and dispatch.
            let runtime = state.as_ref();
            if period_in(runtime, key) != Some(self.period) {
                return;
            }
            let active = member
                .groups
                .iter()
                .any(|group| self.active.contains(group));
            if active
                && field
                && (self.static_endpoint.is_some()
                    || !self.missing_initials.is_empty()
                    || !self.other_missing.is_empty())
            {
                self.cache_field(key, member.id, wire_prefix, &payload, runtime);
                self.restore_fresh_initials(key, member.id, runtime);
            }
            if active {
                runtime.deliver_network_notification(
                    api(key),
                    member.id,
                    wire_prefix,
                    payload.clone(),
                    None,
                );
            }
            let recipients: BTreeSet<_> = if field {
                member
                    .groups
                    .iter()
                    .filter_map(|group| self.initial_consumers.get(group))
                    .flat_map(|handles| handles.iter().copied())
                    .collect()
            } else {
                BTreeSet::new()
            };
            // One bounded latest sample per Event, sharing the original byte owner.
            // An active group's old consumers keep receiving; only new consumers
            // receive the buffered initial sample after their matching ACK.
            if !active || !recipients.is_empty() {
                self.pending.remove(&member.id);
                if self.pending.len() < 32 {
                    self.pending.insert(
                        member.id,
                        PendingSample {
                            wire_prefix,
                            payload,
                            recipients: active.then_some(recipients),
                        },
                    );
                } else {
                    runtime.record_failure("subscription_failures",serde_json::json!({"service":api(key),"event":member.id,"stage":"pending_notification","error":"ResourceExhausted"}));
                    let affected: BTreeSet<_> = runtime
                        .subscription_intents_in_shard(runtime.shard_for_domain(&key.domain))
                        .into_iter()
                        .filter(|(handle, service, events)| {
                            *service == api(key)
                                && events.contains(&member.id)
                                && (!active || recipients.contains(handle))
                        })
                        .map(|(handle, _, events)| {
                            if field {
                                self.missing_initials.insert(
                                    handle,
                                    events
                                        .into_iter()
                                        .filter(|id| self.field_events.contains(id))
                                        .collect(),
                                );
                            }
                            handle
                        })
                        .collect();
                    runtime.network_subscription_status(
                        &api(key),
                        &[member.id],
                        SubscriptionState::Rejected,
                        Some(&affected),
                    );
                    if field {
                        for group in &member.groups {
                            self.retry_initial_at.entry(*group).or_insert(
                                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                            );
                        }
                    }
                }
            }
        };
        deliver();
    }
}
// All transport receivers share these group decisions during one pass, so a
// new Field consumer requests initial values once even in a mixed group.
struct SubscriptionPass<'a> {
    active: &'a BTreeSet<Group>,
    initial_requests: BTreeMap<Group, bool>,
    other_initials: BTreeMap<ServiceKey, BTreeSet<u64>>,
}
struct TransportBridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
    transport: Transport,
    publications: bool,
    receivers: BTreeMap<ServiceKey, Receiver>,
    reconnect_after: BTreeMap<ServiceKey, tokio::time::Instant>,
    notification_intents: BTreeSet<ServiceKey>,
    cursor: usize,
    static_initial: BTreeMap<
        (ServiceKey, u16, someipx_config::StaticSubscriber, u64),
        someipx_runtime::PublicationValidity,
    >,
    // Only failed notifier IDs, never retained payloads. Every entry belongs
    // to one still-active SD provider registration, so SD admission bounds it.
    pending_initials: BTreeMap<(ServiceKey, ProviderRegistration), BTreeSet<u16>>,
    target_cache: std::collections::HashMap<(u16, u16, u8, u16), CachedEventTargets>,
    pending_publications: std::collections::VecDeque<someipx_runtime::NetworkPublication>,
    runtime_publications_more: bool,
    publication_wakeup: Option<(String, std::sync::Arc<tokio::sync::Notify>)>,
}
struct CachedEventTargets {
    config_revision: u64,
    subscription_revision: u64,
    transport: Transport,
    targets: Rc<[NotificationTarget]>,
}
impl TransportBridge {
    fn new(
        ctx: Rc<WorkerContext>,
        transport: Transport,
        publications: bool,
        wake: Rc<tokio::sync::Notify>,
    ) -> Self {
        Self {
            ctx,
            wake,
            transport,
            publications,
            receivers: BTreeMap::new(),
            reconnect_after: BTreeMap::new(),
            notification_intents: BTreeSet::new(),
            cursor: 0,
            static_initial: BTreeMap::new(),
            pending_initials: BTreeMap::new(),
            target_cache: std::collections::HashMap::new(),
            pending_publications: std::collections::VecDeque::new(),
            runtime_publications_more: false,
            publication_wakeup: None,
        }
    }
    pub fn reconcile(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        mut driver: Option<&mut DiscoveryDriver>,
        subscriptions: &mut SubscriptionPass<'_>,
    ) {
        self.pending_initials.retain(|(service, registration), _| {
            effective.services.contains_key(service)
                && driver
                    .as_deref()
                    .is_some_and(|d| d.provider_subscription_active(*registration))
        });
        let mut intents: BTreeMap<ServiceKey, BTreeSet<u16>> = BTreeMap::new();
        let mut subscribers: BTreeMap<ServiceKey, BTreeMap<u64, Vec<u16>>> = BTreeMap::new();
        for (handle, k, events) in
            state.subscription_intents_in_shard(state.shard_for_domain(&domain.name))
        {
            if k.domain != domain.name {
                continue;
            }
            let k = ServiceKey {
                domain: k.domain,
                service_id: k.service_id,
                instance_id: k.instance_id,
                major: k.major,
            };
            subscribers
                .entry(k.clone())
                .or_default()
                .insert(handle, events.clone());
            intents.entry(k).or_default().extend(events);
        }
        intents.retain(|k, events| {
            effective.remote_contract(k).is_some_and(|interface| {
                !subscription_selection(&interface.events, events, &self.transport)
                    .0
                    .is_empty()
            })
        });
        let intended: BTreeSet<_> = intents.keys().cloned().collect();
        // The subscription intent outlives transient receivers and even a
        // temporarily missing route; only its explicit removal abandons recovery.
        for k in self.notification_intents.difference(&intended) {
            crate::outbound::release_notifications(&self.ctx, &api(k), &self.transport);
            if self.transport == Transport::Udp {
                state.connections().forget_multicast(&api(k));
            }
        }
        self.notification_intents = intended;
        self.reconnect_after.retain(|k, _| intents.contains_key(k));
        let gone: Vec<_> = self
            .receivers
            .keys()
            .filter(|k| !intents.contains_key(*k) || !routes.contains_key(*k))
            .cloned()
            .collect();
        for k in gone {
            if let Some(receiver) = self.receivers.remove(&k) {
                state.network_subscription_status(
                    &api(&k),
                    &receiver.events.into_iter().collect::<Vec<_>>(),
                    SubscriptionState::Recovering,
                    None,
                );
            }
        }
        for (k, events) in intents {
            let Some(period) = current_period(state, &k) else {
                continue;
            };
            let Some(remote) = routes.get(&k) else {
                continue;
            };
            let selected = self.transport.clone();
            let Some(source) = remote.endpoint(&selected) else {
                continue;
            };
            let Ok(source) = someipx_platform::scope_socket_addr(source, &domain.interface) else {
                continue;
            };
            let (supported, groups) =
                subscription_selection(&remote.interface.events, &events, &selected);
            if supported.is_empty() {
                continue;
            }
            let static_endpoint = remote
                .static_subscription
                .as_ref()
                .and_then(|subscription| {
                    someipx_platform::scope_socket_addr(
                        subscription.local_endpoint,
                        &domain.interface,
                    )
                    .ok()
                });
            if self
                .receivers
                .get(&k)
                .is_some_and(|r| r.source != source || r.static_endpoint != static_endpoint)
                && let Some(old) = self.receivers.remove(&k)
            {
                old.udp.abandon();
                for (_, socket) in old.multicast.values() {
                    socket.abandon();
                }
            }
            if !self.receivers.contains_key(&k) {
                if self
                    .reconnect_after
                    .get(&k)
                    .is_some_and(|at| *at > tokio::time::Instant::now())
                {
                    continue;
                }
                if self.receivers.len() >= EVENT_RECEIVERS {
                    state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"stage":"receiver_capacity","error":"ResourceExhausted"}));
                    state.network_subscription_status(
                        &api(&k),
                        &supported.iter().copied().collect::<Vec<_>>(),
                        SubscriptionState::Rejected,
                        Some(&subscribers[&k].keys().copied().collect()),
                    );
                    self.reconnect_after.insert(
                        k.clone(),
                        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                    );
                    continue;
                }
                let profile = remote
                    .interface
                    .security
                    .as_ref()
                    .and_then(|name| effective.security_profiles.get(name))
                    .cloned();
                let udp = if let Some(subscription) = remote
                    .static_subscription
                    .as_ref()
                    .filter(|s| s.local_endpoint.ip().is_multicast())
                {
                    match someipx_platform::scope_socket_addr(
                        subscription.local_endpoint,
                        &domain.interface,
                    )
                    .and_then(|addr| self.ctx.endpoints().static_receiver(addr))
                    .and_then(|socket| {
                        secure_events::Receiver::from_multicast_socket(
                            &self.ctx,
                            socket,
                            subscription.local_endpoint,
                            source,
                            domain,
                            remote,
                            self.wake.clone(),
                        )
                    }) {
                        Ok(receiver) => receiver,
                        Err(error) => {
                            state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"stage":"static_receiver","error":format!("{:?}",error.kind())}));
                            state.network_subscription_status(
                                &api(&k),
                                &supported.iter().copied().collect::<Vec<_>>(),
                                SubscriptionState::Rejected,
                                None,
                            );
                            self.reconnect_after.insert(
                                k.clone(),
                                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                            );
                            continue;
                        }
                    }
                } else {
                    match secure_events::Receiver::unicast(
                        self.ctx.clone(),
                        domain,
                        remote,
                        profile,
                        selected.clone(),
                        self.wake.clone(),
                    ) {
                        Ok(receiver) => receiver,
                        Err(error) => {
                            state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"stage":"notification_association","error":format!("{:?}",error.kind())}));
                            self.reconnect_after.insert(
                                k.clone(),
                                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                            );
                            state.network_subscription_status(
                                &api(&k),
                                &supported.iter().copied().collect::<Vec<_>>(),
                                if error.kind() == std::io::ErrorKind::OutOfMemory {
                                    SubscriptionState::Rejected
                                } else {
                                    SubscriptionState::Recovering
                                },
                                None,
                            );
                            continue;
                        }
                    }
                };
                self.receivers.insert(
                    k.clone(),
                    Receiver {
                        period,
                        udp,
                        source,
                        static_endpoint,
                        events: BTreeSet::new(),
                        groups: BTreeSet::new(),
                        field_subscribers: BTreeMap::new(),
                        initial_consumers: BTreeMap::new(),
                        active: BTreeSet::new(),
                        consumers: BTreeSet::new(),
                        known_fields: BTreeMap::new(),
                        uncached_fields: BTreeSet::new(),
                        missing_initials: BTreeMap::new(),
                        field_events: BTreeSet::new(),
                        confirmed_events: BTreeSet::new(),
                        other_missing: BTreeSet::new(),
                        retry_initial_at: BTreeMap::new(),
                        pending: BTreeMap::new(),
                        multicast: BTreeMap::new(),
                        last_multicast_group: 0,
                        failed_multicast: BTreeSet::new(),
                    },
                );
            }
            let receiver = self.receivers.get_mut(&k).unwrap();
            receiver.other_missing = subscriptions
                .other_initials
                .get(&k)
                .cloned()
                .unwrap_or_default();

            let removed: Vec<_> = receiver.groups.difference(&groups).copied().collect();
            for g in removed {
                receiver.groups.remove(&g);
                receiver.field_subscribers.remove(&g);
                receiver.initial_consumers.remove(&g);
                receiver.active.remove(&g);
                if let Some((_, socket)) = receiver.multicast.remove(&g) {
                    socket.abandon();
                }
            }
            receiver
                .missing_initials
                .retain(|handle, _| subscribers[&k].contains_key(handle));
            receiver.events = supported;
            receiver.retain_current_fields(&remote.interface);
            receiver.pending.retain(|id, sample| {
                if let Some(handles) = &mut sample.recipients {
                    handles.retain(|handle| subscribers[&k].contains_key(handle));
                    if handles.is_empty() {
                        return false;
                    }
                }
                receiver.events.contains(id)
            });
            if let Some(static_subscription) = &remote.static_subscription {
                let active_groups: BTreeSet<_> = groups
                    .intersection(&static_subscription.groups.iter().copied().collect())
                    .copied()
                    .collect();
                let events: Vec<_> = remote
                    .interface
                    .events
                    .iter()
                    .filter(|e| {
                        receiver.events.contains(&e.id)
                            && e.groups.iter().any(|g| active_groups.contains(g))
                    })
                    .map(|e| e.id)
                    .collect();
                receiver.groups = active_groups.clone();
                receiver.active = active_groups;
                receiver.retain_current_fields(&remote.interface);
                receiver.project_consumers(&k, &remote.interface, &subscribers[&k], state, true);
                // A fixed transport is active, but cannot promise a Field
                // initial which local cache capacity has prevented retaining.
                {
                    let runtime = state.as_ref();
                    if period_in(runtime, &k) == Some(receiver.period) {
                        let accepted: BTreeSet<_> = subscribers[&k]
                            .keys()
                            .filter(|handle| {
                                !receiver.missing_initials.contains_key(handle)
                                    && !receiver.other_missing.contains(handle)
                            })
                            .copied()
                            .collect();
                        runtime.network_subscription_status(
                            &api(&k),
                            &events,
                            SubscriptionState::Active,
                            Some(&accepted),
                        );
                    }
                }
                continue;
            }
            let Ok(_) = receiver.udp.local_addr() else {
                continue;
            };
            for group in &groups {
                if !subscriptions.active.contains(&(k.clone(), *group)) {
                    continue;
                }
                // PRS_SOMEIPSD_00862 / product PR-035: group reception includes
                // unrequested members, so new local Field consumers must be
                // detected by subscription handles, not by received Event IDs.
                let field_consumers: BTreeSet<_> = subscribers[&k]
                    .iter()
                    .filter(|(_, events)| {
                        remote
                            .interface
                            .fields
                            .iter()
                            .filter_map(|field| field.notifier)
                            .any(|id| {
                                events.contains(&id)
                                    && remote.interface.events.iter().any(|member| {
                                        member.id == id
                                            && member.transport == selected
                                            && member.groups.contains(group)
                                    })
                            })
                    })
                    .map(|(handle, _)| *handle)
                    .collect();
                if let Some(pending) = receiver.initial_consumers.get_mut(group) {
                    pending.retain(|handle| field_consumers.contains(handle));
                    if pending.is_empty() {
                        receiver.initial_consumers.remove(group);
                    }
                }
                if receiver.groups.contains(group)
                    && driver
                        .as_deref()
                        .is_some_and(|d| d.has_subscription(wire(&k), *group))
                {
                    let retry = receiver
                        .retry_initial_at
                        .get(group)
                        .is_some_and(|at| *at <= tokio::time::Instant::now());
                    let previous = receiver.field_subscribers.get(group);
                    let added: BTreeSet<_> = field_consumers
                        .iter()
                        .filter(|handle| {
                            previous.is_none_or(|old| !old.contains(handle))
                                || (retry && receiver.missing_initials.contains_key(handle))
                        })
                        .copied()
                        .collect();
                    let requested = added.is_empty()
                        || *subscriptions
                            .initial_requests
                            .entry((k.clone(), *group))
                            .or_insert_with(|| {
                                let Some(driver) = driver.as_deref_mut() else {
                                    return false;
                                };
                                match driver.request_initial_value(wire(&k), *group) {
                                    Ok(()) => true,
                                    Err(error) => {
                                        let events: Vec<_> = remote.interface.events.iter().filter(|member| member.groups.contains(group) && receiver.events.contains(&member.id)).map(|member| member.id).collect();
                                        state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"group":group,"stage":"request_field_initial","error":subscription_admission_reason(&error)}));
                                        state.network_subscription_status(&api(&k), &events, subscription_admission_state(&error), Some(&added));
                                        receiver.retry_initial_at.insert(*group, tokio::time::Instant::now()+std::time::Duration::from_secs(1));
                                        false
                                    }
                                }
                            });
                    if retry {
                        receiver.retry_initial_at.insert(
                            *group,
                            tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                        );
                    }
                    if requested {
                        if !added.is_empty() {
                            receiver
                                .initial_consumers
                                .entry(*group)
                                .or_default()
                                .extend(added);
                        }
                        receiver.field_subscribers.insert(*group, field_consumers);
                    }
                    continue;
                }
                receiver.groups.insert(*group);
                receiver.field_subscribers.insert(*group, field_consumers);
            }
            receiver.project_consumers(&k, &remote.interface, &subscribers[&k], state, false);
            receiver.retry_initial_at.retain(|group, _| {
                receiver.groups.contains(group)
                    && receiver.missing_initials.values().any(|fields| {
                        fields.iter().any(|id| {
                            remote
                                .interface
                                .events
                                .iter()
                                .any(|member| member.id == *id && member.groups.contains(group))
                        })
                    })
            });
        }
        if self.publications {
            let provided: BTreeSet<_> = state
                .offered_services_in_shard(state.shard_for_domain(&domain.name))
                .into_iter()
                .map(|(s, _)| ServiceKey {
                    domain: s.domain,
                    service_id: s.service_id,
                    instance_id: s.instance_id,
                    major: s.major,
                })
                .collect();
            self.static_initial
                .retain(|(service, _, subscriber, generation), validity| {
                    provided.contains(service)
                        && validity.is_valid()
                        && effective
                            .static_subscriber_generations
                            .get(service)
                            .and_then(|rows| rows.get(subscriber))
                            == Some(generation)
                });
            for key in provided.iter().filter(|k| k.domain == domain.name) {
                let Some(service) = effective.services.get(key) else {
                    continue;
                };
                for subscriber in &service.static_subscribers {
                    if !static_subscriber_active(domain, key, subscriber, driver.as_deref()) {
                        continue;
                    }
                    let Some(generation) = effective
                        .static_subscriber_generations
                        .get(key)
                        .and_then(|rows| rows.get(subscriber))
                        .copied()
                    else {
                        continue;
                    };
                    let events: Vec<_> = service
                        .events
                        .iter()
                        .filter(|e| e.groups.contains(&subscriber.group))
                        .map(|e| e.id)
                        .collect();
                    let values = state.field_initial_values(&api(key), &events);
                    for publication in values {
                        let someipx_runtime::NetworkPublication {
                            event,
                            wire_prefix,
                            payload,
                            validity,
                            ..
                        } = publication;
                        let endpoint = match someipx_platform::scope_socket_addr(
                            subscriber.endpoint,
                            &domain.interface,
                        ) {
                            Ok(endpoint) => endpoint,
                            Err(error) => {
                                static STATIC_SCOPE_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = STATIC_SCOPE_RATE.check() {
                                    log::warn!(
                                        target: "network.event",
                                        "event=static_initial_scope_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} peer={} error={error}{}",
                                        key.domain,
                                        key.service_id,
                                        key.instance_id,
                                        key.major,
                                        subscriber.endpoint,
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                continue;
                            }
                        };
                        let token = (key.clone(), event, subscriber.clone(), generation);
                        if self.static_initial.get(&token).is_some_and(|old| {
                            old.identity() == validity.identity() && old.is_valid()
                        }) {
                            continue;
                        }
                        let fixed_session = wire_prefix.is_some();
                        let message = Self::message(&api(key), event, wire_prefix, payload);
                        match self.ctx.gateway().send_udp_notification(
                            &api(key),
                            &message,
                            fixed_session,
                            &[NotificationTarget {
                                address: endpoint,
                                failures: vec![NotificationFailure {
                                    valid: Rc::new(|| true),
                                    fail: Rc::new(|| {}),
                                    signals: Vec::new(),
                                }],
                            }],
                            &validity,
                        ) {
                            Ok(()) => {
                                self.static_initial.insert(token, validity);
                            }
                            Err(error) => {
                                static STATIC_SEND_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::data_path();
                                if let Some(suppressed) = STATIC_SEND_RATE.check() {
                                    log::warn!(
                                        target: "network.event",
                                        "event=static_initial_send_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} peer={endpoint} error={error}{}",
                                        key.domain,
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
            }
        }
        // Publish has already completed locally. Report downstream writer rejection in the daemon log.
        if self.publications {
            self.drain_publications(domain, effective, state, driver.as_deref());
        }
        self.drain_receivers(routes, state);
    }
    fn notify_publication_wakeup(
        &mut self,
        domain: &str,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) {
        let needs_lookup = self
            .publication_wakeup
            .as_ref()
            .is_none_or(|(cached, _)| cached != domain);
        if needs_lookup {
            let wake = state.network_publication_wakeup(domain);
            self.publication_wakeup = Some((domain.to_owned(), wake));
        }
        if let Some((_, wake)) = &self.publication_wakeup {
            wake.notify_one();
        }
    }
    fn drain_publications(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        driver: Option<&DiscoveryDriver>,
    ) -> bool {
        if self.pending_publications.is_empty() {
            let batch = state.take_network_publications(&domain.name, NETWORK_PUBLICATION_BATCH);
            self.runtime_publications_more = batch.len() == NETWORK_PUBLICATION_BATCH;
            self.pending_publications.extend(batch);
        }
        let mut target_writes = 0usize;
        while let Some(publication) = self.pending_publications.pop_front() {
            if !publication.validity.is_valid() {
                continue;
            }
            target_writes += self.dispatch_publication(domain, effective, driver, publication);
            // Share the reactor with downstream network writers so large fan-out
            // cannot fill NETWORK_WRITER_ITEMS in a single synchronous pass.
            if target_writes >= NETWORK_DATAGRAM_BURST / 2 {
                break;
            }
        }
        let has_more = !self.pending_publications.is_empty() || self.runtime_publications_more;
        if has_more {
            self.notify_publication_wakeup(&domain.name, state);
        }
        has_more
    }
    fn dispatch_publication(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        driver: Option<&DiscoveryDriver>,
        publication: someipx_runtime::NetworkPublication,
    ) -> usize {
        let someipx_runtime::NetworkPublication {
            service,
            event,
            wire_prefix,
            payload,
            validity,
            ..
        } = publication;
        let cache_key = (
            service.service_id,
            service.instance_id,
            service.major,
            event,
        );
        let sub_rev = driver.map_or(0, |d| d.machine().provider_subscription_revision());
        if let Some(cached) = self.target_cache.get(&cache_key)
            && cached.config_revision == effective.revision
            && cached.subscription_revision == sub_rev
        {
            if cached.targets.is_empty() {
                return 0;
            }
            let target_count = cached.targets.len();
            let fixed_session = wire_prefix.is_some();
            let m = Self::message(&service, event, wire_prefix, payload);
            let result = if matches!(cached.transport, Transport::Tls | Transport::Dtls) {
                self.ctx.gateway().send_secure_notification(
                    &service,
                    &m,
                    fixed_session,
                    &cached.targets,
                    &validity,
                )
            } else if cached.transport == Transport::Tcp {
                self.ctx.gateway().send_tcp_notification(
                    &service,
                    &m,
                    fixed_session,
                    &cached.targets,
                    &validity,
                )
            } else {
                self.ctx.gateway().send_udp_notification(
                    &service,
                    &m,
                    fixed_session,
                    &cached.targets,
                    &validity,
                )
            };
            if let Err(e) = result {
                static EVENT_SEND_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::data_path();
                if let Some(suppressed) = EVENT_SEND_RATE.check() {
                    log::warn!(
                        target: "network.event",
                        "event=notification_send_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} targets={target_count} error={e}{}",
                        service.domain,
                        service.service_id,
                        service.instance_id,
                        service.major,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
            return target_count;
        }
        let k = ServiceKey {
            domain: service.domain.clone(),
            service_id: service.service_id,
            instance_id: service.instance_id,
            major: service.major,
        };
        let Some(config) = effective.services.get(&k) else {
            return 0;
        };
        let Some(member) = config.events.iter().find(|e| e.id == event) else {
            return 0;
        };
        let expected_proto = if matches!(member.transport, Transport::Tcp | Transport::Tls) {
            6
        } else {
            17
        };
        let mut target_list: Vec<(SocketAddr, bool, Vec<ProviderRegistration>)> = Vec::new();
        if let Some(driver) = driver {
            for group in &member.groups {
                for (registration, opts) in driver.subscribers(wire(&k), *group) {
                    for opt in opts {
                        if [
                            option_type::IPV4_ENDPOINT,
                            option_type::IPV6_ENDPOINT,
                            option_type::IPV4_MULTICAST,
                            option_type::IPV6_MULTICAST,
                        ]
                        .contains(&opt.kind)
                            && let Ok((address, port, protocol)) = opt.endpoint()
                            && protocol == expected_proto
                            && let Ok(target) = someipx_platform::scope_socket_addr(
                                SocketAddr::new(address, port),
                                &domain.interface,
                            )
                        {
                            if let Some(existing) =
                                target_list.iter_mut().find(|(addr, _, _)| *addr == target)
                            {
                                if !existing.2.contains(&registration) {
                                    existing.2.push(registration);
                                }
                            } else {
                                target_list.push((target, false, vec![registration]));
                            }
                        }
                    }
                }
            }
        }
        for subscriber in &config.static_subscribers {
            if member.groups.contains(&subscriber.group)
                && static_subscriber_active(domain, &k, subscriber, driver)
                && let Ok(target) =
                    someipx_platform::scope_socket_addr(subscriber.endpoint, &domain.interface)
            {
                if let Some(existing) = target_list.iter_mut().find(|(addr, _, _)| *addr == target)
                {
                    existing.1 = true;
                } else {
                    target_list.push((target, true, Vec::new()));
                }
            }
        }
        target_list.sort_by_key(|(addr, _, _)| *addr);
        let resolved: Vec<_> = target_list
            .into_iter()
            .filter_map(|(address, implicit, registrations)| {
                let mut failures: Vec<_> = registrations
                    .into_iter()
                    .filter_map(|registration| {
                        driver.and_then(|d| {
                            notification_failure(
                                self.ctx.gateway(),
                                &domain.name,
                                &service,
                                registration,
                                d,
                            )
                        })
                    })
                    .collect();
                if implicit {
                    failures.push(NotificationFailure {
                        valid: Rc::new(|| true),
                        fail: Rc::new(|| {}),
                        signals: Vec::new(),
                    });
                }
                (!failures.is_empty()).then_some(NotificationTarget { address, failures })
            })
            .collect();
        let cacheable = config.static_subscribers.is_empty()
            && driver.is_none_or(|d| !d.has_multicast_group(wire(&k)));
        let targets: Rc<[NotificationTarget]> = resolved.into();
        if cacheable {
            if self
                .target_cache
                .values()
                .next()
                .is_some_and(|entry| entry.config_revision != effective.revision)
            {
                self.target_cache.clear();
            }
            self.target_cache.insert(
                cache_key,
                CachedEventTargets {
                    config_revision: effective.revision,
                    subscription_revision: sub_rev,
                    transport: member.transport.clone(),
                    targets: Rc::clone(&targets),
                },
            );
        }
        if targets.is_empty() {
            return 0;
        }
        let target_count = targets.len();
        let fixed_session = wire_prefix.is_some();
        let m = Self::message(&service, event, wire_prefix, payload);
        let result = if matches!(member.transport, Transport::Tls | Transport::Dtls) {
            self.ctx.gateway().send_secure_notification(
                &service,
                &m,
                fixed_session,
                &targets,
                &validity,
            )
        } else if member.transport == Transport::Tcp {
            self.ctx.gateway().send_tcp_notification(
                &service,
                &m,
                fixed_session,
                &targets,
                &validity,
            )
        } else {
            self.ctx.gateway().send_udp_notification(
                &service,
                &m,
                fixed_session,
                &targets,
                &validity,
            )
        };
        if let Err(e) = result {
            static EVENT_SEND_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = EVENT_SEND_RATE.check() {
                log::warn!(
                    target: "network.event",
                    "event=notification_send_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} targets={target_count} error={e}{}",
                    service.domain,
                    service.service_id,
                    service.instance_id,
                    service.major,
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        target_count
    }
    fn drain_receivers(
        &mut self,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) -> bool {
        let total = self.receivers.len();
        if total == 0 {
            return false;
        }
        // Each receive has an absolute deadline; keep the total pass bounded to 16 receivers.
        let start = self.cursor % total;
        let limit = total.min(16);
        let mut failed = Vec::new();
        let mut visited = 0usize;
        for (k, receiver) in self.receivers.iter_mut().skip(start).take(limit) {
            drain_one_receiver(k, receiver, routes, state, &mut failed);
            visited += 1;
        }
        if visited < limit {
            for (k, receiver) in self.receivers.iter_mut().take(limit - visited) {
                drain_one_receiver(k, receiver, routes, state, &mut failed);
            }
        }
        let had_failure = !failed.is_empty();
        for (k, state_value) in failed {
            self.reconnect_after.insert(
                k.clone(),
                tokio::time::Instant::now() + std::time::Duration::from_millis(200),
            );
            if let Some(receiver) = self.receivers.remove(&k) {
                state.network_subscription_status(
                    &api(&k),
                    &receiver.events.into_iter().collect::<Vec<_>>(),
                    state_value,
                    None,
                );
            }
        }
        self.cursor = (start + limit) % total;
        had_failure
    }
    fn message(
        service: &ApiService,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: someipx_ipc::Payload,
    ) -> Message {
        let (client_id, session_id) = match wire_prefix {
            Some(p) => (
                u16::from_be_bytes([p[0], p[1]]),
                u16::from_be_bytes([p[2], p[3]]),
            ),
            // Non-E2E notifications let the physical writer assign session_id.
            None => (0, 1),
        };
        Message {
            service_id: service.service_id,
            method_id: event,
            client_id,
            session_id,
            interface_version: service.major,
            message_type: message_type::NOTIFICATION,
            return_code: return_code::OK,
            payload: payload.into_bytes(),
        }
    }
    pub fn event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        driver: &mut DiscoveryDriver,
        event: &SdEvent,
    ) {
        match event {
            // A reboot and its replacement Offer can arrive in the same poll.
            // Even with the same address the old socket and Field samples belong
            // to the previous peer; retire them before examining the new Offer.
            SdEvent::Unavailable {
                key: remote,
                cause: RemoteLoss::Rebooted,
                ..
            } => {
                let service = key(&domain.name, *remote);
                self.receivers.remove(&service);
                self.reconnect_after.remove(&service);
            }
            SdEvent::MulticastEndpoint {
                key: remote,
                group,
                endpoint,
            } => {
                if self.transport != Transport::Udp {
                    return;
                }
                let k = key(&domain.name, *remote);
                let Some(receiver) = self.receivers.get_mut(&k) else {
                    return;
                };
                if current_period(state, &k) != Some(receiver.period) {
                    return;
                }
                let Some(endpoint) = endpoint else {
                    if let Some((_, socket)) = receiver.multicast.remove(group) {
                        socket.abandon();
                    }
                    receiver.failed_multicast.remove(group);
                    return;
                };
                let scoped_endpoint = match someipx_platform::scope_socket_addr(
                    *endpoint,
                    &domain.interface,
                ) {
                    Ok(endpoint) => endpoint,
                    Err(error) => {
                        receiver.failed_multicast.insert(*group);
                        state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"group":group,"endpoint":endpoint,"stage":"multicast_scope","error":format!("{:?}",error.kind())}));
                        return;
                    }
                };
                let endpoint = &scoped_endpoint;
                if receiver
                    .multicast
                    .get(group)
                    .is_some_and(|(address, _)| address == endpoint)
                {
                    return;
                }
                let Some(interface) = effective.remote_contract(&k).cloned() else {
                    return;
                };
                let remote = Route {
                    static_subscription: None,
                    interface,
                    udp: Some(receiver.source),
                    tcp: None,
                };
                match secure_events::Receiver::multicast(
                    &self.ctx,
                    *endpoint,
                    domain,
                    &remote,
                    receiver.source,
                    self.wake.clone(),
                ) {
                    Ok(socket) => {
                        if let Some((_, old)) =
                            receiver.multicast.insert(*group, (*endpoint, socket))
                        {
                            old.abandon();
                        }
                        receiver.failed_multicast.remove(group);
                    }
                    Err(error) => {
                        receiver.failed_multicast.insert(*group);
                        state.record_failure("subscription_failures",serde_json::json!({"service":api(&k),"group":group,"peer":receiver.source,"endpoint":endpoint,"stage":"multicast_setup","error":format!("{:?}",error.kind())}));
                    }
                }
            }
            SdEvent::Subscription {
                key: remote,
                group,
                state: wire_state,
            } => {
                let k = key(&domain.name, *remote);
                if let Some(receiver) = self.receivers.get_mut(&k) {
                    let runtime = state.as_ref();
                    if period_in(runtime, &k) != Some(receiver.period) {
                        return;
                    }
                    // PRS_SOMEIPSD_00235: failed local multicast setup rejects
                    // this group, without revoking another confirmed alternative.
                    let local_failure = *wire_state == WireState::Active
                        && receiver.failed_multicast.contains(group);
                    let accepted = *wire_state == WireState::Active && !local_failure;
                    let state_value = if local_failure {
                        SubscriptionState::Rejected
                    } else {
                        match wire_state {
                            WireState::Pending => SubscriptionState::PendingAck,
                            WireState::Active => SubscriptionState::Active,
                            WireState::Rejected(_) => SubscriptionState::Rejected,
                            WireState::Expired => SubscriptionState::Expired,
                            WireState::Recovering => SubscriptionState::Recovering,
                            WireState::Closed => SubscriptionState::Closed,
                        }
                    };
                    if accepted {
                        receiver.active.insert(*group);
                        receiver.initial_consumers.remove(group);
                    } else {
                        receiver.active.remove(group);
                        if let Some((_, socket)) = receiver.multicast.remove(group) {
                            socket.abandon();
                        }
                    }
                    let template = effective
                        .services
                        .get(&k)
                        .map(|s| &s.contract)
                        .or_else(|| effective.remote_services.get(&k).map(|r| &r.contract));
                    if let Some(template) = template {
                        receiver.retain_current_fields(template);
                        let events: Vec<_> = template
                            .events
                            .iter()
                            .filter(|e| e.groups.contains(group) && receiver.events.contains(&e.id))
                            // If another group still delivers an Event, preserve
                            // its existing state; only this group's lost reachability
                            // changes on rejection/expiry.
                            .filter(|e| {
                                accepted || !e.groups.iter().any(|g| receiver.active.contains(g))
                            })
                            .map(|e| e.id)
                            .collect();
                        let admitted: BTreeSet<_> = runtime
                            .subscription_intents_in_shard(runtime.shard_for_domain(&k.domain))
                            .into_iter()
                            .filter(|(handle, service, _)| {
                                *service == api(&k)
                                    && !receiver.missing_initials.contains_key(handle)
                                    && !receiver.other_missing.contains(handle)
                            })
                            .map(|(handle, _, _)| handle)
                            .collect();
                        runtime.network_subscription_status(
                            &api(&k),
                            &events,
                            state_value,
                            if accepted { Some(&admitted) } else { None },
                        );
                        if accepted {
                            for event in events {
                                if let Some(sample) = receiver.pending.remove(&event) {
                                    if receiver.field_events.contains(&event)
                                        && (!receiver.missing_initials.is_empty()
                                            || !receiver.other_missing.is_empty())
                                    {
                                        receiver.cache_field(
                                            &k,
                                            event,
                                            sample.wire_prefix,
                                            &sample.payload,
                                            runtime,
                                        );
                                    }
                                    runtime.deliver_network_notification(
                                        api(&k),
                                        event,
                                        sample.wire_prefix,
                                        sample.payload,
                                        sample.recipients.as_ref(),
                                    );
                                }
                            }
                        } else if local_failure
                            || matches!(
                                wire_state,
                                WireState::Rejected(_)
                                    | WireState::Expired
                                    | WireState::Closed
                                    | WireState::Recovering
                            )
                        {
                            receiver.initial_consumers.remove(group);
                            for event in events {
                                receiver.pending.remove(&event);
                            }
                        }
                    }
                }
            }
            SdEvent::Subscribed {
                registration,
                endpoints,
                initial: true,
            }
            | SdEvent::InitialValueRetry {
                registration,
                endpoints,
            } => {
                if !self.publications {
                    return;
                }
                let (remote, group) = (registration.key, registration.group);
                let k = key(&domain.name, remote);
                let Some(config) = effective.services.get(&k) else {
                    return;
                };
                let registration_key = (k.clone(), *registration);
                let pending = self.pending_initials.remove(&registration_key);
                if !driver.provider_subscription_active(*registration) {
                    return;
                }
                let retry = matches!(event, SdEvent::InitialValueRetry { .. });
                if retry && pending.is_none() {
                    return;
                }
                let events: Vec<_> = config
                    .events
                    .iter()
                    .filter(|e| {
                        e.groups.contains(&group)
                            && (!retry || pending.as_ref().is_some_and(|ids| ids.contains(&e.id)))
                    })
                    .map(|e| e.id)
                    .collect();
                let mut failed = BTreeSet::new();
                // PRS_SOMEIPSD_00120, PRS_SOMEIPSD_00465, PRS_SOMEIPSD_00861:
                // only configured/registered Field notifiers have initial values.
                // PRS_SOMEIPSD_00464: SD drains these events after its ACK batch.
                let values = state.field_initial_values(&api(&k), &events);
                for publication in values {
                    let someipx_runtime::NetworkPublication {
                        event,
                        wire_prefix,
                        payload,
                        validity,
                        ..
                    } = publication;
                    let Some(member) = config.events.iter().find(|e| e.id == event) else {
                        continue;
                    };
                    let protocol = if matches!(member.transport, Transport::Tcp | Transport::Tls) {
                        6
                    } else {
                        17
                    };
                    let service = api(&k);
                    let Some(participant_failure) = notification_failure(
                        self.ctx.gateway(),
                        &domain.name,
                        &service,
                        *registration,
                        driver,
                    ) else {
                        return;
                    };
                    let targets: Vec<_> = endpoints
                        .iter()
                        .filter(|o| {
                            [option_type::IPV4_ENDPOINT, option_type::IPV6_ENDPOINT]
                                .contains(&o.kind)
                        })
                        .filter_map(|o| o.endpoint().ok())
                        .filter(|(_, _, p)| *p == protocol)
                        .filter_map(|(ip, port, _)| {
                            someipx_platform::scope_socket_addr(
                                SocketAddr::new(ip, port),
                                &domain.interface,
                            )
                            .ok()
                        })
                        .map(|address| NotificationTarget {
                            address,
                            failures: vec![participant_failure.clone()],
                        })
                        .collect();
                    let fixed_session = wire_prefix.is_some();
                    let m = Self::message(&service, event, wire_prefix, payload);
                    let secure = config
                        .events
                        .iter()
                        .find(|e| e.id == event)
                        .is_some_and(|e| matches!(e.transport, Transport::Tls | Transport::Dtls));
                    let result = if secure {
                        self.ctx.gateway().send_secure_notification(
                            &service,
                            &m,
                            fixed_session,
                            &targets,
                            &validity,
                        )
                    } else if member.transport == Transport::Tcp {
                        self.ctx.gateway().send_tcp_notification(
                            &service,
                            &m,
                            fixed_session,
                            &targets,
                            &validity,
                        )
                    } else {
                        self.ctx.gateway().send_udp_notification(
                            &service,
                            &m,
                            fixed_session,
                            &targets,
                            &validity,
                        )
                    };
                    if let Err(e) = result {
                        failed.insert(event);
                        static INITIAL_SEND_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::data_path();
                        if let Some(suppressed) = INITIAL_SEND_RATE.check() {
                            log::warn!(
                                target: "network.event",
                                "event=field_initial_send_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} event_id=0x{event:04x} peer={} error={e}{}",
                                service.domain,
                                service.service_id,
                                service.instance_id,
                                service.major,
                                registration.group,
                                registration.peer,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                }
                if !failed.is_empty() {
                    self.pending_initials.insert(registration_key, failed);
                    driver.retry_initial_value(*registration);
                }
            }
            _ => {}
        }
    }
}

/// Each transport owns a receiver per service so a mixed-transport selection
/// cannot silently omit events. Provider publications are drained exactly once.
type Group = (ServiceKey, u16);
#[derive(Clone)]
struct ReadySubscription {
    endpoints: Vec<OptionValue>,
    associations: Vec<crate::outbound::Readiness>,
    multicast: bool,
}
impl ReadySubscription {
    fn ready(&self) -> bool {
        self.associations
            .iter()
            .all(|association| association.local_addr().is_some())
    }
}
pub struct Bridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
    lanes: Vec<TransportBridge>,
    subscriptions: BTreeMap<Group, Vec<OptionValue>>,
    counters: BTreeMap<Group, u8>,
    interests: Rc<RefCell<BTreeMap<ServiceKey, u64>>>,
    ready: Rc<RefCell<BTreeMap<Group, ReadySubscription>>>,
}
impl Bridge {
    pub fn new(ctx: Rc<WorkerContext>) -> Self {
        let wake = Rc::new(tokio::sync::Notify::new());
        Self {
            wake: wake.clone(),
            subscriptions: BTreeMap::new(),
            counters: BTreeMap::new(),
            interests: Rc::new(RefCell::new(BTreeMap::new())),
            ready: Rc::new(RefCell::new(BTreeMap::new())),
            lanes: vec![
                TransportBridge::new(ctx.clone(), Transport::Udp, true, wake.clone()),
                TransportBridge::new(ctx.clone(), Transport::Tcp, false, wake.clone()),
                TransportBridge::new(ctx.clone(), Transport::Tls, false, wake.clone()),
                TransportBridge::new(ctx.clone(), Transport::Dtls, false, wake.clone()),
            ],
            ctx,
        }
    }
    /// Synchronize current consumer-side transport readiness and interest period
    /// match into [`SdMachine`] before ACK processing (replaces closure validator).
    pub fn sync_wanted_readiness(
        &self,
        domain: &str,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        machine: &mut SdMachine,
    ) {
        let interests = self.interests.borrow();
        let ready = self.ready.borrow();
        for (service, group) in self.subscriptions.keys() {
            if service.domain != domain {
                continue;
            }
            let is_ready = interests.get(service).copied() == current_period(state, service)
                && ready
                    .get(&(service.clone(), *group))
                    .is_some_and(ReadySubscription::ready);
            machine.set_wanted_readiness(wire(service), *group, is_ready);
        }
    }
    fn ready_subscriptions(
        &self,
        domain: &Domain,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) -> BTreeMap<Group, ReadySubscription> {
        let mut selected: BTreeMap<ServiceKey, BTreeSet<u16>> = BTreeMap::new();
        for (_, service, events) in
            state.subscription_intents_in_shard(state.shard_for_domain(&domain.name))
        {
            if service.domain == domain.name {
                selected
                    .entry(ServiceKey {
                        domain: service.domain,
                        service_id: service.service_id,
                        instance_id: service.instance_id,
                        major: service.major,
                    })
                    .or_default()
                    .extend(events);
            }
        }
        let mut plans = BTreeMap::new();
        for (service, events) in selected {
            let Some(remote) = routes.get(&service) else {
                continue;
            };
            if remote.static_subscription.is_some() {
                continue;
            }
            let groups: BTreeSet<_> = remote
                .interface
                .events
                .iter()
                .filter(|event| events.contains(&event.id))
                .flat_map(|event| event.groups.iter().copied())
                .collect();
            for group in groups {
                let mut transports = Vec::new();
                for event in remote
                    .interface
                    .events
                    .iter()
                    .filter(|event| event.groups.contains(&group))
                {
                    if !transports.contains(&event.transport) {
                        transports.push(event.transport.clone());
                    }
                }
                let mut plan = ReadySubscription {
                    endpoints: Vec::new(),
                    associations: Vec::new(),
                    multicast: transports.contains(&Transport::Udp),
                };
                let ready = transports.iter().all(|transport| {
                    let receiver = self
                        .lanes
                        .iter()
                        .find(|lane| &lane.transport == transport)
                        .and_then(|lane| lane.receivers.get(&service));
                    let Some(receiver) = receiver else {
                        return false;
                    };
                    if Some(receiver.source)
                        != remote.endpoint(transport).and_then(|source| {
                            someipx_platform::scope_socket_addr(source, &domain.interface).ok()
                        })
                        || receiver.static_endpoint.is_some()
                    {
                        return false;
                    }
                    let association = receiver.udp.readiness();
                    let Some(local) = association.local_addr() else {
                        return false;
                    };
                    plan.endpoints.push(OptionValue::ip(
                        domain.address,
                        local.port(),
                        matches!(transport, Transport::Tcp | Transport::Tls),
                        false,
                    ));
                    plan.associations.push(association);
                    true
                });
                if ready {
                    plans.insert((service.clone(), group), plan);
                }
            }
        }
        plans
    }
    pub async fn notified(&self) {
        self.wake.notified().await;
    }
    fn project_other_initial_failures(
        &mut self,
        selected: usize,
    ) -> BTreeMap<ServiceKey, BTreeSet<u64>> {
        let blocked: BTreeMap<ServiceKey, BTreeSet<u64>> = self
            .lanes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != selected)
            .flat_map(|(_, lane)| {
                lane.receivers.iter().flat_map(|(key, receiver)| {
                    receiver
                        .missing_initials
                        .keys()
                        .map(move |handle| (key.clone(), *handle))
                })
            })
            .fold(BTreeMap::new(), |mut blocked, (key, handle)| {
                blocked.entry(key).or_default().insert(handle);
                blocked
            });
        for (key, receiver) in &mut self.lanes[selected].receivers {
            receiver.other_missing = blocked.get(key).cloned().unwrap_or_default();
        }
        blocked
    }
    fn restore_shared_initials(&mut self, state: &std::sync::Arc<someipx_runtime::Runtime>) {
        let mut missing: BTreeMap<(ServiceKey, u64), BTreeSet<u16>> = BTreeMap::new();
        for lane in &self.lanes {
            for (key, receiver) in &lane.receivers {
                for (handle, fields) in &receiver.missing_initials {
                    missing
                        .entry((key.clone(), *handle))
                        .or_default()
                        .extend(fields);
                }
            }
        }
        for ((key, handle), fields) in missing {
            let Some(period) = current_period(state, &key) else {
                continue;
            };
            let receivers: Vec<_> = self
                .lanes
                .iter()
                .filter_map(|lane| lane.receivers.get(&key))
                .filter(|receiver| receiver.period == period)
                .collect();
            if receivers.iter().any(|receiver| {
                receiver
                    .initial_consumers
                    .values()
                    .any(|pending| pending.contains(&handle))
            }) {
                continue;
            }
            let samples: Option<Vec<_>> = fields
                .iter()
                .map(|event| {
                    receivers
                        .iter()
                        .find_map(|receiver| {
                            (receiver.confirmed_events.contains(event))
                                .then(|| receiver.known_fields.get(event).cloned())
                                .flatten()
                        })
                        .map(|(wire_prefix, payload)| (*event, wire_prefix, payload))
                })
                .collect();
            let Some(samples) = samples else { continue };
            let events: BTreeSet<_> = receivers
                .iter()
                .flat_map(|receiver| receiver.confirmed_events.iter().copied())
                .collect();
            drop(receivers);
            let runtime = state.as_ref();
            if period_in(runtime, &key) != Some(period) {
                continue;
            }
            let recipients = BTreeSet::from([handle]);
            runtime.network_subscription_status(
                &api(&key),
                &events.into_iter().collect::<Vec<_>>(),
                SubscriptionState::Active,
                Some(&recipients),
            );
            for (event, wire_prefix, payload) in samples {
                runtime.deliver_network_notification(
                    api(&key),
                    event,
                    wire_prefix,
                    payload,
                    Some(&recipients),
                );
            }
            for lane in &mut self.lanes {
                if let Some(receiver) = lane.receivers.get_mut(&key) {
                    receiver.missing_initials.remove(&handle);
                    receiver.other_missing.remove(&handle);
                    if receiver.missing_initials.is_empty()
                        && receiver.other_missing.is_empty()
                        && receiver.static_endpoint.is_none()
                    {
                        receiver.known_fields.clear();
                        receiver.uncached_fields.clear();
                    }
                }
            }
        }
    }
    pub fn drain_publications(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        driver: Option<&DiscoveryDriver>,
    ) -> bool {
        self.lanes
            .iter_mut()
            .filter(|lane| lane.publications)
            .any(|lane| lane.drain_publications(domain, effective, state, driver))
    }
    /// Fast data-plane notification receive pass. Returns `true` if a receiver
    /// failed or is still establishing/subscribing and therefore needs a full reconcile.
    pub fn drain_receivers(
        &mut self,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) -> bool {
        let mut needs_reconcile = false;
        let mut has_missing_initials = false;
        for lane in &mut self.lanes {
            if lane.drain_receivers(routes, state) {
                needs_reconcile = true;
            }
            for receiver in lane.receivers.values() {
                if receiver.active.is_empty() || receiver.groups.len() != receiver.active.len() {
                    needs_reconcile = true;
                }
                if !receiver.missing_initials.is_empty() {
                    has_missing_initials = true;
                }
            }
        }
        if has_missing_initials {
            self.restore_shared_initials(state);
        }
        if self.lanes.iter().any(|lane| {
            lane.receivers.values().any(|r| {
                r.udp.has_messages() || r.multicast.values().any(|(_, s)| s.has_messages())
            })
        }) {
            self.wake.notify_one();
        }
        needs_reconcile
    }
    pub fn reconcile(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        mut driver: Option<&mut DiscoveryDriver>,
    ) {
        let interests: BTreeMap<_, _> = state
            .used_services_in_shard(state.shard_for_domain(&domain.name))
            .into_iter()
            .filter(|(service, _)| service.domain == domain.name)
            .map(|(service, period)| {
                (
                    key(
                        &domain.name,
                        WireService {
                            service: service.service_id,
                            instance: service.instance_id,
                            major: service.major,
                        },
                    ),
                    period,
                )
            })
            .collect();
        let retired: Vec<_> = self
            .interests
            .borrow()
            .iter()
            .filter(|(service, period)| interests.get(*service) != Some(*period))
            .map(|(service, _)| service.clone())
            .collect();
        for service in retired {
            for lane in &mut self.lanes {
                lane.receivers.remove(&service);
                lane.reconnect_after.remove(&service);
                if lane.notification_intents.remove(&service) {
                    crate::outbound::release_notifications(
                        &self.ctx,
                        &api(&service),
                        &lane.transport,
                    );
                }
            }
            let groups: Vec<_> = self
                .subscriptions
                .keys()
                .filter(|(key, _)| key == &service)
                .cloned()
                .collect();
            for (key, group) in groups {
                if let Some(driver) = driver.as_deref_mut()
                    && let Err(error) = driver.unsubscribe(wire(&key), group)
                {
                    static UNSUB_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = UNSUB_RATE.check() {
                        log::warn!(
                            target: "network.event",
                            "event=unsubscribe_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} stage=interest_retired error={error}{}",
                            key.domain,
                            key.service_id,
                            key.instance_id,
                            key.major,
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
                self.subscriptions.remove(&(key.clone(), group));
                self.ready.borrow_mut().remove(&(key, group));
            }
            state.connections().forget_multicast(&api(&service));
        }
        *self.interests.borrow_mut() = interests;
        if let Some(driver) = driver.as_deref_mut() {
            let bindings = effective
                .services
                .iter()
                .filter(|(service, _)| service.domain == domain.name)
                .flat_map(|(service, config)| {
                    config.static_subscribers.iter().filter_map(|subscriber| {
                        let peer = someipx_platform::scope_socket_addr(
                            subscriber.sd_peer?,
                            &domain.interface,
                        )
                        .ok()?;
                        let generation = *effective
                            .static_subscriber_generations
                            .get(service)?
                            .get(subscriber)?;
                        Some((wire(service), subscriber.group, peer, generation))
                    })
                });
            driver.configure_static_subscribers(bindings);
        }
        // One owner waits for every configured transport in a selected group.
        // In particular, a plain UDP endpoint cannot trigger Subscribe while
        // the same group's TLS/DTLS association is still handshaking.
        let ready = self.ready_subscriptions(domain, routes, state);
        let changed: Vec<_> = self
            .subscriptions
            .iter()
            .filter(|(group, endpoints)| {
                ready
                    .get(*group)
                    .is_none_or(|plan| &plan.endpoints != *endpoints)
            })
            .map(|(group, _)| group.clone())
            .collect();
        for (service, group) in changed {
            if let Some(driver) = driver.as_deref_mut() {
                match driver.unsubscribe(wire(&service), group) {
                    Ok(()) => {
                        self.subscriptions.remove(&(service, group));
                    }
                    Err(error) => {
                        static UNSUB_CHG_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = UNSUB_CHG_RATE.check() {
                            log::warn!(
                                target: "network.event",
                                "event=unsubscribe_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} stage=endpoint_changed error={error}{}",
                                service.domain,
                                service.service_id,
                                service.instance_id,
                                service.major,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                }
            } else {
                self.subscriptions.remove(&(service, group));
            }
        }
        *self.ready.borrow_mut() = ready;
        if let Some(driver) = driver.as_deref_mut() {
            for ((service, group), plan) in self.ready.borrow().iter() {
                if self.subscriptions.contains_key(&(service.clone(), *group))
                    && driver.has_subscription(wire(service), *group)
                {
                    continue;
                }
                let counter = self.counters.entry((service.clone(), *group)).or_insert(0);
                let remote = &routes[service];
                match driver.subscribe(
                    wire(service),
                    *group,
                    *counter,
                    remote.interface.ttl_seconds,
                    plan.endpoints.clone(),
                    plan.multicast,
                ) {
                    Ok(()) => {
                        self.subscriptions
                            .insert((service.clone(), *group), plan.endpoints.clone());
                        *counter = (*counter + 1) & 15;
                    }
                    Err(error) => {
                        let events: Vec<_> = remote
                            .interface
                            .events
                            .iter()
                            .filter(|event| event.groups.contains(group))
                            .map(|event| event.id)
                            .collect();
                        state.record_failure(
                            "subscription_failures",
                            serde_json::json!({
                                "service": api(service),
                                "group": group,
                                "stage": "subscribe_admission",
                                "error": subscription_admission_reason(&error)
                            }),
                        );
                        state.network_subscription_status(
                            &api(service),
                            &events,
                            subscription_admission_state(&error),
                            None,
                        );
                    }
                }
            }
            self.sync_wanted_readiness(&domain.name, state, driver.machine_mut());
        }
        let active = self.subscriptions.keys().cloned().collect();
        let mut subscriptions = SubscriptionPass {
            active: &active,
            initial_requests: BTreeMap::new(),
            other_initials: BTreeMap::new(),
        };
        for index in 0..self.lanes.len() {
            subscriptions.other_initials = self.project_other_initial_failures(index);
            self.lanes[index].reconcile(
                domain,
                effective,
                routes,
                state,
                driver.as_deref_mut(),
                &mut subscriptions,
            );
        }
        self.restore_shared_initials(state);
        if self.lanes.iter().any(|lane| {
            lane.receivers.values().any(|r| {
                r.udp.has_messages() || r.multicast.values().any(|(_, s)| s.has_messages())
            })
        }) {
            self.wake.notify_one();
        }
    }
    pub fn event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        driver: &mut DiscoveryDriver,
        event: &SdEvent,
    ) {
        // Count a wire ACK once, even when its eventgroup spans TCP and UDP.
        if let SdEvent::Subscription {
            key: remote,
            group,
            state: WireState::Rejected(cause),
        } = event
        {
            let service = key(&domain.name, *remote);
            let runtime = state.as_ref();
            if let Some(period) = period_in(runtime, &service)
                && self.lanes.iter().any(|lane| {
                    lane.receivers
                        .get(&service)
                        .is_some_and(|r| r.period == period)
                })
            {
                runtime.record_failure("subscription_failures", serde_json::json!({
                    "service":api(&service),"group":group,"stage":"sd_ack","reason":format!("{cause:?}")
                }));
            }
        }
        for index in 0..self.lanes.len() {
            self.project_other_initial_failures(index);
            self.lanes[index].event(domain, effective, state, driver, event);
        }
        self.restore_shared_initials(state);
    }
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
#[path = "internal_tests/event_bridge_tests.rs"]
mod selection_tests;

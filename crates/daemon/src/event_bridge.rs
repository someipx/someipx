//! Shared event subscriptions and provider notification delivery through SD-owned leases
//! and `someipx_protocol::subscription` ledgers.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.
use crate::async_gateway::{NotificationFailure, NotificationTarget};
use crate::context::WorkerContext;
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey, Transport};
use someipx_ipc::{ServiceKey as ApiService, SubscriptionState};
use someipx_protocol::id::{
    EventgroupDemandPeriod, HandleId, ProviderRegistration, ProviderTransport,
    RemoteInterestPeriod, SdSubscriptionGeneration, ServiceKey as WireService, SubscriptionPeriod,
};
use someipx_protocol::sd::{
    RemoteLoss, SdEvent, SdMachine, SdSubscriptionAttemptState, SubscriptionState as WireState,
};
use someipx_protocol::service::SubscriptionStatus;
use someipx_protocol::subscription::{
    ConsumerAction, ConsumerGroupLedger, EventMemberSpec, ProviderInitialTracker,
    select_transport_events, selected_groups_and_transports,
};
use someipx_protocol::time::MonoTime;
use someipx_runtime::limits::*;
use someipx_transport::discovery::DiscoveryDriver;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::sd::option_type;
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
    let field_notifiers: BTreeSet<u16> =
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

#[path = "secure_events.rs"]
mod secure_events;
type ReceiverSocket = secure_events::Receiver;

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

fn drain_one_receiver(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &std::sync::Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) {
    let expected_interest = receiver.ledger.interest_period();
    let expected_sub = receiver.ledger.subscription_period();
    let mut period_ok: Option<bool> = None;
    let check_period = |cache: &mut Option<bool>| {
        *cache.get_or_insert_with(|| {
            current_periods(state, k) == Some((expected_interest, expected_sub))
        })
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
                if !receiver.ledger.active_groups().contains(&group) {
                    continue;
                }
                match socket.try_recv() {
                    Ok((m, source))
                        if source == receiver.source
                            && m.service_id == k.service_id
                            && m.interface_version == k.major
                            && m.message_type == message_type::NOTIFICATION
                            && receiver.ledger.events().contains(&m.method_id) =>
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
            receiver.ledger.deactivate_group(group);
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
                receiver.notification(
                    k,
                    &remote.interface,
                    member,
                    field,
                    wire_prefix,
                    message.payload.into(),
                    state,
                    mono_now(clock_origin),
                );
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
                    && receiver.ledger.events().contains(&m.method_id) =>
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
                receiver.notification(
                    k,
                    &remote.interface,
                    member,
                    field,
                    wire_prefix,
                    m.payload.into(),
                    state,
                    mono_now(clock_origin),
                );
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

struct PendingSample {
    wire_prefix: Option<[u8; 8]>,
    payload: someipx_ipc::Payload,
}

struct Receiver {
    ledger: ConsumerGroupLedger,
    udp: ReceiverSocket,
    source: SocketAddr,
    static_endpoint: Option<SocketAddr>,
    known_fields: BTreeMap<u16, (Option<[u8; 8]>, someipx_ipc::Payload)>,
    pending: BTreeMap<u16, PendingSample>,
    multicast: BTreeMap<u16, (SocketAddr, ReceiverSocket)>,
    last_multicast_group: u16,
}

impl Receiver {
    fn apply_consumer_actions(
        &mut self,
        key: &ServiceKey,
        runtime: &someipx_runtime::Runtime,
        actions: Vec<ConsumerAction>,
        live_sample: Option<(u16, Option<[u8; 8]>, &someipx_ipc::Payload)>,
    ) {
        let api_key = api(key);
        for action in actions {
            match action {
                ConsumerAction::SetStatus {
                    events,
                    state,
                    recipients,
                } => {
                    let raw_recipients: Option<BTreeSet<u64>> =
                        recipients.map(|set| set.into_iter().map(HandleId::raw).collect());
                    runtime.network_subscription_status(
                        &api_key,
                        &events,
                        from_proto_sub_status(state),
                        raw_recipients.as_ref(),
                    );
                }
                ConsumerAction::DeliverCachedField {
                    event_id,
                    recipients,
                } => {
                    if let Some((wire_prefix, payload)) = self.known_fields.get(&event_id).cloned()
                    {
                        let raw: BTreeSet<u64> =
                            recipients.into_iter().map(HandleId::raw).collect();
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            wire_prefix,
                            payload,
                            Some(&raw),
                        );
                    }
                }
                ConsumerAction::DeliverLive { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            wire_prefix,
                            payload.clone(),
                            None,
                        );
                    }
                }
                ConsumerAction::StoreCachedField { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        self.known_fields
                            .insert(event_id, (wire_prefix, payload.clone()));
                    }
                }
                ConsumerAction::EvictCachedFields { event_ids } => {
                    for event_id in event_ids {
                        self.known_fields.remove(&event_id);
                    }
                }
                ConsumerAction::FieldCacheExhausted { event_id } => {
                    self.known_fields.remove(&event_id);
                    runtime.record_failure(
                        "subscription_failures",
                        serde_json::json!({
                            "service": api_key,
                            "event": event_id,
                            "stage": "field_cache",
                            "error": "ResourceExhausted",
                        }),
                    );
                }
                ConsumerAction::StorePendingSample { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        self.pending.insert(
                            event_id,
                            PendingSample {
                                wire_prefix,
                                payload: payload.clone(),
                            },
                        );
                    }
                }
                ConsumerAction::PendingBufferExhausted { event_id } => {
                    runtime.record_failure(
                        "subscription_failures",
                        serde_json::json!({
                            "service": api_key,
                            "event": event_id,
                            "stage": "pending_notification",
                            "error": "ResourceExhausted",
                        }),
                    );
                }
                ConsumerAction::FlushPendingSample {
                    event_id,
                    recipients,
                    cache_field,
                } => {
                    if let Some(sample) = self.pending.remove(&event_id) {
                        if cache_field {
                            let mut sub_actions = Vec::new();
                            self.ledger.record_cache_field(
                                event_id,
                                sample.payload.len(),
                                &mut sub_actions,
                            );
                            self.apply_consumer_actions(
                                key,
                                runtime,
                                sub_actions,
                                Some((event_id, sample.wire_prefix, &sample.payload)),
                            );
                        }
                        let raw: BTreeSet<u64> =
                            recipients.into_iter().map(HandleId::raw).collect();
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            sample.wire_prefix,
                            sample.payload,
                            Some(&raw),
                        );
                    }
                }
                ConsumerAction::DropPendingSamples { event_ids } => {
                    for event_id in event_ids {
                        self.pending.remove(&event_id);
                    }
                }
                ConsumerAction::DropMulticast { group } => {
                    if let Some((_, socket)) = self.multicast.remove(&group) {
                        socket.abandon();
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn retain_current_fields(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        runtime: &someipx_runtime::Runtime,
    ) {
        let specs = event_member_specs(interface);
        let mut actions = Vec::new();
        self.ledger.retain_current_fields(&specs, &mut actions);
        self.apply_consumer_actions(key, runtime, actions, None);
    }

    fn project_consumers(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
    ) {
        let runtime = state.as_ref();
        if !self.ledger.periods_match(
            current_interest_period(runtime, key),
            current_subscription_period(runtime, key),
        ) {
            return;
        }
        let specs = event_member_specs(interface);
        let mut actions = Vec::new();
        self.ledger
            .project_consumers(&specs, consumers, &mut actions);
        self.apply_consumer_actions(key, runtime, actions, None);
    }

    #[allow(clippy::too_many_arguments)]
    fn notification(
        &mut self,
        key: &ServiceKey,
        _interface: &someipx_config::ServiceContract,
        member: &someipx_config::Event,
        field: bool,
        wire_prefix: Option<[u8; 8]>,
        payload: someipx_ipc::Payload,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        now: MonoTime,
    ) {
        let runtime = state.as_ref();
        if !self.ledger.periods_match(
            current_interest_period(runtime, key),
            current_subscription_period(runtime, key),
        ) {
            return;
        }
        let current_demand = runtime.service_group_demand_periods(&api(key));
        if !current_demand.is_empty()
            && member.groups.iter().all(|g| {
                self.ledger
                    .group_binding(*g)
                    .is_some_and(|b| current_demand.get(g) != Some(&b.demand_period))
            })
        {
            return;
        }
        let spec = EventMemberSpec {
            id: member.id,
            transport: proto_transport(&member.transport),
            groups: member.groups.iter().copied().collect(),
            is_field_notifier: field,
        };
        let all_consumers = service_consumers_map(runtime, key);
        let mut actions = Vec::new();
        self.ledger
            .on_notification(now, &spec, payload.len(), &all_consumers, &mut actions);
        self.apply_consumer_actions(
            key,
            runtime,
            actions,
            Some((member.id, wire_prefix, &payload)),
        );
    }
}

// All transport receivers share these group decisions during one pass, so a
// new Field consumer requests initial values once even in a mixed group.
struct SubscriptionPass<'a> {
    active: &'a BTreeMap<
        Group,
        (
            EventgroupDemandPeriod,
            SdSubscriptionGeneration,
            Option<SdSubscriptionAttemptState>,
        ),
    >,
    initial_requests: BTreeMap<Group, bool>,
    other_initials: BTreeMap<ServiceKey, BTreeSet<HandleId>>,
}

struct TransportBridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
    transport: Transport,
    publications: bool,
    clock_origin: tokio::time::Instant,
    receivers: BTreeMap<ServiceKey, Receiver>,
    reconnect_after: BTreeMap<ServiceKey, tokio::time::Instant>,
    notification_intents: BTreeSet<ServiceKey>,
    cursor: usize,
    initial_tracker: ProviderInitialTracker,
    static_subscriber_ids: BTreeMap<(ServiceKey, someipx_config::StaticSubscriber), u64>,
    next_static_subscriber_id: u64,
    static_validities: BTreeMap<(ServiceKey, u16, u64, u64), someipx_runtime::PublicationValidity>,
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
        clock_origin: tokio::time::Instant,
    ) -> Self {
        Self {
            ctx,
            wake,
            transport,
            publications,
            clock_origin,
            receivers: BTreeMap::new(),
            reconnect_after: BTreeMap::new(),
            notification_intents: BTreeSet::new(),
            cursor: 0,
            initial_tracker: ProviderInitialTracker::new(),
            static_subscriber_ids: BTreeMap::new(),
            next_static_subscriber_id: 1,
            static_validities: BTreeMap::new(),
            target_cache: std::collections::HashMap::new(),
            pending_publications: std::collections::VecDeque::new(),
            runtime_publications_more: false,
            publication_wakeup: None,
        }
    }

    fn static_subscriber_id(
        &mut self,
        service: &ServiceKey,
        subscriber: &someipx_config::StaticSubscriber,
    ) -> u64 {
        if let Some(&id) = self
            .static_subscriber_ids
            .get(&(service.clone(), subscriber.clone()))
        {
            return id;
        }
        let id = self.next_static_subscriber_id;
        self.next_static_subscriber_id = self.next_static_subscriber_id.saturating_add(1);
        self.static_subscriber_ids
            .insert((service.clone(), subscriber.clone()), id);
        id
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
        // Prune dynamic initial-value retries whose service or SD registration is no longer active.
        let active_services: BTreeSet<WireService> = effective
            .services
            .keys()
            .filter(|s| s.domain == domain.name)
            .map(wire)
            .collect();
        let active_regs: BTreeSet<ProviderRegistration> = self
            .initial_tracker
            .pending_dynamic_keys()
            .into_iter()
            .filter_map(|(_, reg)| {
                driver
                    .as_deref()
                    .is_some_and(|d| d.provider_subscription_active(reg))
                    .then_some(reg)
            })
            .collect();
        self.initial_tracker
            .retain_dynamic(&active_services, &active_regs);

        let proto_tr = proto_transport(&self.transport);
        let mut intents: BTreeMap<ServiceKey, BTreeSet<u16>> = BTreeMap::new();
        let mut subscribers: BTreeMap<ServiceKey, BTreeMap<HandleId, Vec<u16>>> = BTreeMap::new();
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
                .insert(HandleId(handle), events.clone());
            intents.entry(k).or_default().extend(events);
        }
        intents.retain(|k, events| {
            effective.remote_contract(k).is_some_and(|interface| {
                let specs = event_member_specs(interface);
                !select_transport_events(&specs, events, proto_tr)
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
                    &receiver.ledger.events().iter().copied().collect::<Vec<_>>(),
                    SubscriptionState::Recovering,
                    None,
                );
            }
        }
        let now_mono = mono_now(self.clock_origin);
        for (k, events) in intents {
            let Some((interest_period, sub_period)) = current_periods(state, &k) else {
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
            let specs = event_member_specs(&remote.interface);
            let (supported, groups) = select_transport_events(&specs, &events, proto_tr);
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
            if self.receivers.get(&k).is_some_and(|r| {
                r.source != source
                    || r.static_endpoint != static_endpoint
                    || !r
                        .ledger
                        .periods_match(Some(interest_period), Some(sub_period))
            }) && let Some(old) = self.receivers.remove(&k)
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
                    state.record_failure(
                        "subscription_failures",
                        serde_json::json!({
                            "service": api(&k),
                            "stage": "receiver_capacity",
                            "error": "ResourceExhausted",
                        }),
                    );
                    let raw_subs: BTreeSet<u64> = subscribers[&k].keys().map(|h| h.raw()).collect();
                    state.network_subscription_status(
                        &api(&k),
                        &supported.iter().copied().collect::<Vec<_>>(),
                        SubscriptionState::Rejected,
                        Some(&raw_subs),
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
                            state.record_failure(
                                "subscription_failures",
                                serde_json::json!({
                                    "service": api(&k),
                                    "stage": "static_receiver",
                                    "error": format!("{:?}", error.kind()),
                                }),
                            );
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
                            state.record_failure(
                                "subscription_failures",
                                serde_json::json!({
                                    "service": api(&k),
                                    "stage": "notification_association",
                                    "error": format!("{:?}", error.kind()),
                                }),
                            );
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
                        ledger: ConsumerGroupLedger::new(
                            interest_period,
                            sub_period,
                            static_endpoint.is_some(),
                            someipx_ipc::IPC_QUEUE_BYTES,
                        ),
                        udp,
                        source,
                        static_endpoint,
                        known_fields: BTreeMap::new(),
                        pending: BTreeMap::new(),
                        multicast: BTreeMap::new(),
                        last_multicast_group: 0,
                    },
                );
            }
            let receiver = self.receivers.get_mut(&k).unwrap();
            receiver.ledger.set_other_missing(
                subscriptions
                    .other_initials
                    .get(&k)
                    .cloned()
                    .unwrap_or_default(),
            );

            let live_consumers: BTreeSet<HandleId> = subscribers[&k].keys().copied().collect();
            let demand_periods = state.service_group_demand_periods(&api(&k));
            let mut actions = Vec::new();
            receiver.ledger.sync_groups_and_events(
                &specs,
                supported,
                &groups,
                &demand_periods,
                &live_consumers,
                &mut actions,
            );
            receiver.apply_consumer_actions(&k, state.as_ref(), actions, None);

            if let Some(static_subscription) = &remote.static_subscription {
                let active_groups: BTreeSet<u16> = groups
                    .intersection(&static_subscription.groups.iter().copied().collect())
                    .copied()
                    .collect();
                if receiver.ledger.periods_match(
                    current_interest_period(state.as_ref(), &k),
                    current_subscription_period(state.as_ref(), &k),
                ) {
                    let mut actions = Vec::new();
                    receiver.ledger.reconcile_static(
                        &specs,
                        active_groups,
                        &subscribers[&k],
                        &mut actions,
                    );
                    receiver.apply_consumer_actions(&k, state.as_ref(), actions, None);
                }
                continue;
            }
            let Ok(_) = receiver.udp.local_addr() else {
                continue;
            };
            for &group in &groups {
                let Some(&(demand_period, sd_generation, attempt_state)) =
                    subscriptions.active.get(&(k.clone(), group))
                else {
                    continue;
                };
                let mut bind_actions = Vec::new();
                receiver.ledger.bind_dynamic_group(
                    group,
                    demand_period,
                    sd_generation,
                    attempt_state,
                    &mut bind_actions,
                );
                receiver.apply_consumer_actions(&k, state.as_ref(), bind_actions, None);
                let sd_has_sub = driver
                    .as_deref()
                    .is_some_and(|d| d.has_subscription(wire(&k), group));
                if let Some((field_consumers, added, retry)) =
                    receiver.ledger.check_dynamic_group_initial_need(
                        now_mono,
                        group,
                        proto_tr,
                        &specs,
                        &subscribers[&k],
                        sd_has_sub,
                    )
                {
                    let requested = added.is_empty()
                        || *subscriptions
                            .initial_requests
                            .entry((k.clone(), group))
                            .or_insert_with(|| {
                                let Some(driver) = driver.as_deref_mut() else {
                                    return false;
                                };
                                match driver.request_initial_value(wire(&k), group) {
                                    Ok(()) => true,
                                    Err(error) => {
                                        let events: Vec<u16> = remote
                                            .interface
                                            .events
                                            .iter()
                                            .filter(|member| {
                                                member.groups.contains(&group)
                                                    && receiver.ledger.events().contains(&member.id)
                                            })
                                            .map(|member| member.id)
                                            .collect();
                                        let raw_added: BTreeSet<u64> =
                                            added.iter().map(|h| h.raw()).collect();
                                        state.record_failure(
                                            "subscription_failures",
                                            serde_json::json!({
                                                "service": api(&k),
                                                "group": group,
                                                "stage": "request_field_initial",
                                                "error": subscription_admission_reason(&error),
                                            }),
                                        );
                                        state.network_subscription_status(
                                            &api(&k),
                                            &events,
                                            subscription_admission_state(&error),
                                            Some(&raw_added),
                                        );
                                        false
                                    }
                                }
                            });
                    receiver.ledger.commit_dynamic_group_initial_request(
                        now_mono,
                        group,
                        field_consumers,
                        added,
                        retry,
                        requested,
                    );
                    if let Some(d) = driver.as_deref() {
                        let mut attempt_actions = Vec::new();
                        receiver.ledger.sync_group_attempt(
                            group,
                            sd_generation,
                            d.subscription_attempt_state(wire(&k), group, sd_generation),
                            &mut attempt_actions,
                        );
                        receiver.apply_consumer_actions(&k, state.as_ref(), attempt_actions, None);
                    }
                }
            }
            receiver.project_consumers(&k, &remote.interface, &subscribers[&k], state);
            receiver.ledger.prune_initial_retries(&specs);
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
            self.static_subscriber_ids.retain(|(service, sub), _| {
                effective
                    .static_subscriber_generations
                    .get(service)
                    .is_some_and(|rows| rows.contains_key(sub))
            });
            let mut valid_entries: BTreeMap<(WireService, u64), u64> = BTreeMap::new();
            for ((service, sub), &sub_id) in &self.static_subscriber_ids {
                if provided.contains(service)
                    && let Some(&gen_num) = effective
                        .static_subscriber_generations
                        .get(service)
                        .and_then(|rows| rows.get(sub))
                {
                    valid_entries.insert((wire(service), sub_id), gen_num);
                }
            }
            self.static_validities
                .retain(|(service, _, sub_id, gen_num), validity| {
                    provided.contains(service)
                        && validity.is_valid()
                        && valid_entries.get(&(wire(service), *sub_id)) == Some(gen_num)
                });
            let valid_origins: BTreeSet<_> = self
                .static_validities
                .values()
                .map(someipx_runtime::PublicationValidity::origin)
                .collect();
            self.initial_tracker
                .retain_static(&valid_entries, &valid_origins);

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
                    let sub_id = self.static_subscriber_id(key, subscriber);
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
                        let origin = validity.origin();
                        if !self.initial_tracker.needs_static_initial(
                            wire(key),
                            event,
                            sub_id,
                            generation,
                            origin,
                        ) && self
                            .static_validities
                            .get(&(key.clone(), event, sub_id, generation))
                            .is_some_and(someipx_runtime::PublicationValidity::is_valid)
                        {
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
                                self.initial_tracker.mark_static_initial_sent(
                                    wire(key),
                                    event,
                                    sub_id,
                                    generation,
                                    origin,
                                );
                                self.static_validities
                                    .insert((key.clone(), event, sub_id, generation), validity);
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
        // Immediately drop any staged publications whose registration, provider,
        // or complete local Offer period ended so session/payload budgets return promptly.
        self.pending_publications
            .retain(|publication| publication.validity.is_valid());
        if self.pending_publications.is_empty() {
            let (batch, has_more) = state.take_network_publications(
                &domain.name,
                NETWORK_PUBLICATION_BATCH,
                NETWORK_PUBLICATION_BATCH_BYTES,
            );
            self.runtime_publications_more = has_more;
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
        let clock_origin = self.clock_origin;
        for (k, receiver) in self.receivers.iter_mut().skip(start).take(limit) {
            drain_one_receiver(k, receiver, routes, state, clock_origin, &mut failed);
            visited += 1;
        }
        if visited < limit {
            for (k, receiver) in self.receivers.iter_mut().take(limit - visited) {
                drain_one_receiver(k, receiver, routes, state, clock_origin, &mut failed);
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
                    &receiver.ledger.events().iter().copied().collect::<Vec<_>>(),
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
            SdEvent::Unsubscribed {
                key: remote,
                group,
                peer,
            } => {
                if self.publications {
                    self.initial_tracker
                        .cancel_peer_group(*remote, *group, *peer);
                }
            }
            SdEvent::MulticastEndpoint {
                key: remote,
                group,
                generation,
                endpoint,
            } => {
                if self.transport != Transport::Udp {
                    return;
                }
                let k = key(&domain.name, *remote);
                let Some(receiver) = self.receivers.get_mut(&k) else {
                    return;
                };
                let demand_periods = state.service_group_demand_periods(&api(&k));
                let demand_ok = receiver
                    .ledger
                    .group_binding(*group)
                    .is_some_and(|b| demand_periods.get(group) == Some(&b.demand_period));
                if !receiver.ledger.periods_match(
                    current_interest_period(state, &k),
                    current_subscription_period(state, &k),
                ) || !demand_ok
                    || !receiver
                        .ledger
                        .accepts_multicast_endpoint(*group, *generation)
                {
                    return;
                }
                let Some(endpoint) = endpoint else {
                    if let Some((_, socket)) = receiver.multicast.remove(group) {
                        socket.abandon();
                    }
                    receiver.ledger.clear_multicast_failed(*group);
                    return;
                };
                let scoped_endpoint =
                    match someipx_platform::scope_socket_addr(*endpoint, &domain.interface) {
                        Ok(endpoint) => endpoint,
                        Err(error) => {
                            receiver.ledger.mark_multicast_failed(*group);
                            state.record_failure(
                                "subscription_failures",
                                serde_json::json!({
                                    "service": api(&k),
                                    "group": group,
                                    "endpoint": endpoint,
                                    "stage": "multicast_scope",
                                    "error": format!("{:?}", error.kind()),
                                }),
                            );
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
                        receiver.ledger.clear_multicast_failed(*group);
                    }
                    Err(error) => {
                        receiver.ledger.mark_multicast_failed(*group);
                        state.record_failure(
                            "subscription_failures",
                            serde_json::json!({
                                "service": api(&k),
                                "group": group,
                                "peer": receiver.source,
                                "endpoint": endpoint,
                                "stage": "multicast_setup",
                                "error": format!("{:?}", error.kind()),
                            }),
                        );
                    }
                }
            }
            SdEvent::Subscription {
                key: remote,
                group,
                generation,
                attempt,
                state: wire_state,
            } => {
                let k = key(&domain.name, *remote);
                if let Some(receiver) = self.receivers.get_mut(&k) {
                    let runtime = state.as_ref();
                    let demand_periods = runtime.service_group_demand_periods(&api(&k));
                    let demand_ok = receiver
                        .ledger
                        .group_binding(*group)
                        .is_some_and(|b| demand_periods.get(group) == Some(&b.demand_period));
                    if !receiver.ledger.periods_match(
                        current_interest_period(runtime, &k),
                        current_subscription_period(runtime, &k),
                    ) || !demand_ok
                    {
                        return;
                    }
                    let template = effective
                        .services
                        .get(&k)
                        .map(|s| &s.contract)
                        .or_else(|| effective.remote_services.get(&k).map(|r| &r.contract));
                    if let Some(template) = template {
                        let specs = event_member_specs(template);
                        let live_consumers: BTreeSet<HandleId> =
                            service_consumers_map(runtime, &k).keys().copied().collect();
                        let mut actions = Vec::new();
                        if receiver.ledger.on_sd_subscription_state(
                            &specs,
                            *group,
                            *generation,
                            *attempt,
                            wire_state.clone(),
                            &live_consumers,
                            &mut actions,
                        ) {
                            receiver.apply_consumer_actions(&k, runtime, actions, None);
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
                if !driver.provider_subscription_active(*registration) {
                    self.initial_tracker
                        .cancel_registration(remote, *registration);
                    return;
                }
                let retry = matches!(event, SdEvent::InitialValueRetry { .. });
                let group_events: Vec<u16> = config
                    .events
                    .iter()
                    .filter(|e| e.groups.contains(&group))
                    .map(|e| e.id)
                    .collect();
                let events = self.initial_tracker.take_dynamic_plan(
                    remote,
                    *registration,
                    &group_events,
                    retry,
                );
                if events.is_empty() {
                    return;
                }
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
                if self
                    .initial_tracker
                    .record_dynamic_failures(remote, *registration, failed)
                {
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

#[derive(Clone, PartialEq, Eq)]
struct LiveSubscription {
    demand_period: EventgroupDemandPeriod,
    sd_generation: SdSubscriptionGeneration,
    endpoints: Vec<OptionValue>,
}

pub struct Bridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
    lanes: Vec<TransportBridge>,
    subscriptions: BTreeMap<Group, LiveSubscription>,
    /// Bounded pending StopSubscribe obligations when `driver.unsubscribe` fails
    /// due to transient SD transmit capacity; blocks re-subscribing the group until drained.
    pending_unsubscribes: BTreeSet<Group>,
    counters: BTreeMap<Group, u8>,
    interests: Rc<RefCell<BTreeMap<ServiceKey, RemoteInterestPeriod>>>,
    subscription_periods: Rc<RefCell<BTreeMap<ServiceKey, SubscriptionPeriod>>>,
    ready: Rc<RefCell<BTreeMap<Group, ReadySubscription>>>,
}

impl Bridge {
    pub fn new(ctx: Rc<WorkerContext>) -> Self {
        let wake = Rc::new(tokio::sync::Notify::new());
        let clock_origin = tokio::time::Instant::now();
        Self {
            wake: wake.clone(),
            subscriptions: BTreeMap::new(),
            pending_unsubscribes: BTreeSet::new(),
            counters: BTreeMap::new(),
            interests: Rc::new(RefCell::new(BTreeMap::new())),
            subscription_periods: Rc::new(RefCell::new(BTreeMap::new())),
            ready: Rc::new(RefCell::new(BTreeMap::new())),
            lanes: vec![
                TransportBridge::new(
                    ctx.clone(),
                    Transport::Udp,
                    true,
                    wake.clone(),
                    clock_origin,
                ),
                TransportBridge::new(
                    ctx.clone(),
                    Transport::Tcp,
                    false,
                    wake.clone(),
                    clock_origin,
                ),
                TransportBridge::new(
                    ctx.clone(),
                    Transport::Tls,
                    false,
                    wake.clone(),
                    clock_origin,
                ),
                TransportBridge::new(
                    ctx.clone(),
                    Transport::Dtls,
                    false,
                    wake.clone(),
                    clock_origin,
                ),
            ],
            ctx,
        }
    }

    /// Synchronize current consumer-side transport readiness, interest period,
    /// service subscription period, and authoritative [`EventgroupDemandPeriod`]
    /// match into [`SdMachine`] before ACK processing.
    pub fn sync_wanted_readiness(
        &self,
        domain: &str,
        state: &std::sync::Arc<someipx_runtime::Runtime>,
        machine: &mut SdMachine,
    ) {
        let interests = self.interests.borrow();
        let sub_periods = self.subscription_periods.borrow();
        let ready = self.ready.borrow();
        for ((service, group), live) in &self.subscriptions {
            if service.domain != domain {
                continue;
            }
            let group_key = (service.clone(), *group);
            let not_pending_unsub = !self.pending_unsubscribes.contains(&group_key);
            let interest_ok =
                interests.get(service).copied() == current_interest_period(state, service);
            let sub_ok =
                sub_periods.get(service).copied() == current_subscription_period(state, service);
            let group_ok =
                state.eventgroup_demand_period(&api(service), *group) == Some(live.demand_period);
            let is_ready = not_pending_unsub
                && interest_ok
                && sub_ok
                && group_ok
                && ready.get(&group_key).is_some_and(ReadySubscription::ready);
            machine.set_wanted_readiness(wire(service), *group, is_ready);
        }
    }

    /// Propagate authoritative `SdMachine` subscription attempt and pre-ACK
    /// eligibility into every lane's [`ConsumerGroupLedger`], immediately
    /// dropping any pending payloads admitted by superseded attempts.
    pub fn sync_subscription_attempts(
        &mut self,
        domain: &str,
        runtime: &someipx_runtime::Runtime,
        driver: &DiscoveryDriver,
    ) {
        for ((service, group), live) in &self.subscriptions {
            if service.domain != domain {
                continue;
            }
            let attempt_state =
                driver.subscription_attempt_state(wire(service), *group, live.sd_generation);
            for lane in &mut self.lanes {
                if let Some(receiver) = lane.receivers.get_mut(service) {
                    let mut actions = Vec::new();
                    receiver.ledger.sync_group_attempt(
                        *group,
                        live.sd_generation,
                        attempt_state,
                        &mut actions,
                    );
                    if !actions.is_empty() {
                        receiver.apply_consumer_actions(service, runtime, actions, None);
                    }
                }
            }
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
            let specs = event_member_specs(&remote.interface);
            let group_transports = selected_groups_and_transports(&specs, &events);
            for (group, proto_transports) in group_transports {
                let transports: Vec<Transport> =
                    proto_transports.into_iter().map(config_transport).collect();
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
    ) -> BTreeMap<ServiceKey, BTreeSet<HandleId>> {
        let blocked: BTreeMap<ServiceKey, BTreeSet<HandleId>> = self
            .lanes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != selected)
            .flat_map(|(_, lane)| {
                lane.receivers.iter().flat_map(|(key, receiver)| {
                    receiver
                        .ledger
                        .missing_initials()
                        .keys()
                        .map(move |handle| (key.clone(), *handle))
                })
            })
            .fold(BTreeMap::new(), |mut blocked, (key, handle)| {
                blocked.entry(key).or_default().insert(handle);
                blocked
            });
        for (key, receiver) in &mut self.lanes[selected].receivers {
            receiver
                .ledger
                .set_other_missing(blocked.get(key).cloned().unwrap_or_default());
        }
        blocked
    }

    fn restore_shared_initials(&mut self, state: &std::sync::Arc<someipx_runtime::Runtime>) {
        let mut missing: BTreeMap<(ServiceKey, HandleId), BTreeSet<u16>> = BTreeMap::new();
        for lane in &self.lanes {
            for (key, receiver) in &lane.receivers {
                for (&handle, fields) in receiver.ledger.missing_initials() {
                    missing
                        .entry((key.clone(), handle))
                        .or_default()
                        .extend(fields);
                }
            }
        }
        for ((key, handle), fields) in missing {
            let Some((interest_period, sub_period)) = current_periods(state, &key) else {
                continue;
            };
            let receivers: Vec<_> = self
                .lanes
                .iter()
                .filter_map(|lane| lane.receivers.get(&key))
                .filter(|receiver| {
                    receiver
                        .ledger
                        .periods_match(Some(interest_period), Some(sub_period))
                })
                .collect();
            if receivers.iter().any(|receiver| {
                receiver
                    .ledger
                    .initial_consumers()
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
                            receiver
                                .ledger
                                .confirmed_events()
                                .contains(event)
                                .then(|| receiver.known_fields.get(event).cloned())
                                .flatten()
                        })
                        .map(|(wire_prefix, payload)| (*event, wire_prefix, payload))
                })
                .collect();
            let Some(samples) = samples else { continue };
            let events: BTreeSet<_> = receivers
                .iter()
                .flat_map(|receiver| receiver.ledger.confirmed_events().iter().copied())
                .collect();
            drop(receivers);
            let runtime = state.as_ref();
            if current_periods(runtime, &key) != Some((interest_period, sub_period)) {
                continue;
            }
            let recipients = BTreeSet::from([handle.raw()]);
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
                    let mut actions = Vec::new();
                    receiver.ledger.mark_consumer_restored(handle, &mut actions);
                    receiver.apply_consumer_actions(&key, runtime, actions, None);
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
                if receiver.ledger.active_groups().is_empty()
                    || receiver.ledger.groups().len() != receiver.ledger.active_groups().len()
                {
                    needs_reconcile = true;
                }
                if !receiver.ledger.missing_initials().is_empty() {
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
        // First retry any previously deferred StopSubscribe obligations.
        if !self.pending_unsubscribes.is_empty() {
            let pending: Vec<Group> = self.pending_unsubscribes.iter().cloned().collect();
            for group_key in pending {
                let (ref service, group) = group_key;
                if let Some(driver) = driver.as_deref_mut() {
                    if driver.unsubscribe(wire(service), group).is_ok() {
                        self.pending_unsubscribes.remove(&group_key);
                        self.subscriptions.remove(&group_key);
                    }
                } else {
                    self.pending_unsubscribes.remove(&group_key);
                    self.subscriptions.remove(&group_key);
                }
            }
        }

        let interests: BTreeMap<ServiceKey, RemoteInterestPeriod> = state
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
                    RemoteInterestPeriod(period),
                )
            })
            .collect();
        let mut sub_periods: BTreeMap<ServiceKey, SubscriptionPeriod> = BTreeMap::new();
        for service in interests.keys() {
            if let Some(period) = current_subscription_period(state, service) {
                sub_periods.insert(service.clone(), period);
            }
        }

        // Retire any service whose remote interest period OR continuous subscription
        // period changed or ended (e.g. last unsubscribe + immediate resubscribe while
        // Use stayed alive).
        let mut retired: BTreeSet<ServiceKey> = self
            .interests
            .borrow()
            .iter()
            .filter(|(service, period)| interests.get(*service) != Some(*period))
            .map(|(service, _)| service.clone())
            .collect();
        retired.extend(
            self.subscription_periods
                .borrow()
                .iter()
                .filter(|(service, period)| sub_periods.get(*service) != Some(*period))
                .map(|(service, _)| service.clone()),
        );

        for service in retired {
            for lane in &mut self.lanes {
                if let Some(old) = lane.receivers.remove(&service) {
                    old.udp.abandon();
                    for (_, socket) in old.multicast.values() {
                        socket.abandon();
                    }
                }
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
                let group_key = (key.clone(), group);
                if let Some(driver) = driver.as_deref_mut() {
                    match driver.unsubscribe(wire(&key), group) {
                        Ok(()) => {
                            self.subscriptions.remove(&group_key);
                            self.pending_unsubscribes.remove(&group_key);
                        }
                        Err(error) => {
                            self.pending_unsubscribes.insert(group_key.clone());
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
                    }
                } else {
                    self.subscriptions.remove(&group_key);
                }
                self.ready.borrow_mut().remove(&group_key);
            }
            state.connections().forget_multicast(&api(&service));
        }
        *self.interests.borrow_mut() = interests;
        *self.subscription_periods.borrow_mut() = sub_periods;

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
            .filter(|(group_key, live)| {
                let demand_changed = state
                    .eventgroup_demand_period(&api(&group_key.0), group_key.1)
                    != Some(live.demand_period);
                demand_changed
                    || ready
                        .get(*group_key)
                        .is_none_or(|plan| plan.endpoints != live.endpoints)
            })
            .map(|(group, _)| group.clone())
            .collect();
        for (service, group) in changed {
            let group_key = (service.clone(), group);
            if let Some(driver) = driver.as_deref_mut() {
                match driver.unsubscribe(wire(&service), group) {
                    Ok(()) => {
                        self.subscriptions.remove(&group_key);
                        self.pending_unsubscribes.remove(&group_key);
                    }
                    Err(error) => {
                        self.pending_unsubscribes.insert(group_key);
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
                self.subscriptions.remove(&group_key);
            }
        }
        *self.ready.borrow_mut() = ready;
        if let Some(driver) = driver.as_deref_mut() {
            for ((service, group), plan) in self.ready.borrow().iter() {
                let group_key = (service.clone(), *group);
                // Never attempt a replacement Subscribe while a StopSubscribe
                // is either still unqueued (`pending_unsubscribes`) OR queued
                // awaiting actual wire transmission (`is_unsubscribing`).
                if self.pending_unsubscribes.contains(&group_key)
                    || driver.is_unsubscribing(wire(service), *group)
                {
                    continue;
                }
                if self.subscriptions.contains_key(&group_key)
                    && driver.has_subscription(wire(service), *group)
                {
                    continue;
                }
                let Some(demand_period) = state.eventgroup_demand_period(&api(service), *group)
                else {
                    continue;
                };
                let counter = self.counters.entry(group_key.clone()).or_insert(0);
                let remote = &routes[service];
                match driver.subscribe(
                    wire(service),
                    *group,
                    *counter,
                    remote.interface.ttl_seconds,
                    plan.endpoints.clone(),
                    plan.multicast,
                ) {
                    Ok(sd_generation) => {
                        self.subscriptions.insert(
                            group_key,
                            LiveSubscription {
                                demand_period,
                                sd_generation,
                                endpoints: plan.endpoints.clone(),
                            },
                        );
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
        let active: BTreeMap<
            Group,
            (
                EventgroupDemandPeriod,
                SdSubscriptionGeneration,
                Option<SdSubscriptionAttemptState>,
            ),
        > = self
            .subscriptions
            .iter()
            .filter(|(g, _)| !self.pending_unsubscribes.contains(*g))
            .map(|(g, live)| {
                let attempt_state = driver.as_deref().and_then(|d| {
                    d.subscription_attempt_state(wire(&g.0), g.1, live.sd_generation)
                });
                (
                    g.clone(),
                    (live.demand_period, live.sd_generation, attempt_state),
                )
            })
            .collect();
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
            generation,
            state: WireState::Rejected(cause),
            ..
        } = event
        {
            let service = key(&domain.name, *remote);
            let runtime = state.as_ref();
            if let Some((interest_period, sub_period)) = current_periods(runtime, &service)
                && self.lanes.iter().any(|lane| {
                    lane.receivers.get(&service).is_some_and(|r| {
                        r.ledger
                            .periods_match(Some(interest_period), Some(sub_period))
                            && r.ledger
                                .group_binding(*group)
                                .is_some_and(|b| b.sd_generation == *generation)
                    })
                })
            {
                runtime.record_failure(
                    "subscription_failures",
                    serde_json::json!({
                        "service": api(&service),
                        "group": group,
                        "stage": "sd_ack",
                        "reason": format!("{cause:?}")
                    }),
                );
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

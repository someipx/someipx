//! Consumer-side notification receiver state, action application, and socket draining.

use super::{
    ReceiverSocket, api, current_interest_period, current_periods, current_subscription_period,
    event_member_specs, from_proto_sub_status, mono_now, proto_transport, service_consumers_map,
};
use crate::remote::Route;
use someipx_config::ServiceKey;
use someipx_ipc::SubscriptionState;
use someipx_protocol::id::HandleId;
use someipx_protocol::subscription::{ConsumerAction, ConsumerGroupLedger, EventMemberSpec};
use someipx_protocol::time::MonoTime;
use someipx_wire::Message;
use someipx_wire::protocol::message_type;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};

pub(super) struct PendingSample {
    pub(super) wire_prefix: Option<[u8; 8]>,
    pub(super) payload: someipx_ipc::Payload,
}

pub(super) struct Receiver {
    pub(super) ledger: ConsumerGroupLedger,
    pub(super) udp: ReceiverSocket,
    pub(super) source: SocketAddr,
    pub(super) static_endpoint: Option<SocketAddr>,
    pub(super) known_fields: BTreeMap<u16, (Option<[u8; 8]>, someipx_ipc::Payload)>,
    pub(super) pending: BTreeMap<u16, PendingSample>,
    pub(super) multicast: BTreeMap<u16, (SocketAddr, ReceiverSocket)>,
    pub(super) last_multicast_group: u16,
}

fn deliver_received_message(
    k: &ServiceKey,
    receiver: &mut Receiver,
    remote: &Route,
    member: &someipx_config::Event,
    message: Message,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
) {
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

#[allow(clippy::too_many_arguments)]
fn drain_multicast_sockets(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    period_ok: &mut Option<bool>,
    check_period: &impl Fn(&mut Option<bool>) -> bool,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) -> bool {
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
                    if check_period(period_ok) {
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
                    if !check_period(period_ok) {
                        return false;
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
            && let Some(member) = remote
                .interface
                .events
                .iter()
                .find(|member| member.id == message.method_id && member.groups.contains(&group))
        {
            deliver_received_message(k, receiver, remote, member, message, state, clock_origin);
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn drain_unicast_socket(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    period_ok: &mut Option<bool>,
    check_period: &impl Fn(&mut Option<bool>) -> bool,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) {
    for _ in 0..16 {
        match receiver.udp.try_recv() {
            Ok((m, source))
                if source == receiver.source
                    && m.service_id == k.service_id
                    && m.interface_version == k.major
                    && m.message_type == message_type::NOTIFICATION
                    && receiver.ledger.events().contains(&m.method_id) =>
            {
                if !check_period(period_ok) {
                    break;
                }
                let Some(remote) = routes.get(k) else {
                    continue;
                };
                let Some(member) = remote.interface.events.iter().find(|e| e.id == m.method_id)
                else {
                    continue;
                };
                deliver_received_message(k, receiver, remote, member, m, state, clock_origin);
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
                if !check_period(period_ok) {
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

pub(super) fn drain_one_receiver(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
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

    if !receiver.multicast.is_empty()
        && !drain_multicast_sockets(
            k,
            receiver,
            routes,
            state,
            clock_origin,
            &mut period_ok,
            &check_period,
            failed,
        )
    {
        return;
    }

    drain_unicast_socket(
        k,
        receiver,
        routes,
        state,
        clock_origin,
        &mut period_ok,
        &check_period,
        failed,
    );
}

impl Receiver {
    pub(super) fn apply_consumer_actions(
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
    pub(super) fn retain_current_fields(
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

    pub(super) fn project_consumers(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        state: &Arc<someipx_runtime::Runtime>,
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
    pub(super) fn notification(
        &mut self,
        key: &ServiceKey,
        _interface: &someipx_config::ServiceContract,
        member: &someipx_config::Event,
        field: bool,
        wire_prefix: Option<[u8; 8]>,
        payload: someipx_ipc::Payload,
        state: &Arc<someipx_runtime::Runtime>,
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

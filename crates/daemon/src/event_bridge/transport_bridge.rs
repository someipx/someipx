//! Per-transport consumer event bridge lane: receiver reconciliation and SD event dispatch.

use super::receiver::{CachedReceiverControl, Receiver, ReceiverSocket, drain_one_receiver};
use super::{
    DomainIntents, DomainSubscribers, SubscriptionPass, api, current_interest_period,
    current_periods, current_subscription_period, event_member_specs, key, mono_now,
    proto_transport, service_consumers_map, subscription_admission_reason,
    subscription_admission_state, wire,
};
use crate::context::WorkerContext;
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey, Transport};
use someipx_ipc::SubscriptionState;
use someipx_protocol::id::{
    HandleId, RemoteInterestPeriod, SdAttemptId, ServiceKey as WireService, SubscriptionPeriod,
};
use someipx_protocol::sd::{RemoteLoss, SdEvent, SubscriptionState as WireState};
use someipx_protocol::subscription::{ConsumerGroupLedger, select_transport_events};
use someipx_runtime::limits::*;
use someipx_transport::discovery::DiscoveryDriver;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
};

pub(super) struct TransportBridge {
    pub(super) ctx: Rc<WorkerContext>,
    pub(super) wake: Rc<tokio::sync::Notify>,
    pub(super) transport: Transport,
    pub(super) clock_origin: tokio::time::Instant,
    pub(super) receivers: BTreeMap<ServiceKey, Receiver>,
    pub(super) reconnect_after: BTreeMap<ServiceKey, tokio::time::Instant>,
    pub(super) notification_intents: BTreeSet<ServiceKey>,
    pub(super) cursor: usize,
}

impl TransportBridge {
    pub(super) fn new(
        ctx: Rc<WorkerContext>,
        transport: Transport,
        wake: Rc<tokio::sync::Notify>,
        clock_origin: tokio::time::Instant,
    ) -> Self {
        Self {
            ctx,
            wake,
            transport,
            clock_origin,
            receivers: BTreeMap::new(),
            reconnect_after: BTreeMap::new(),
            notification_intents: BTreeSet::new(),
            cursor: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_receiver(
        &mut self,
        k: &ServiceKey,
        domain: &Domain,
        effective: &EffectiveConfig,
        remote: &Route,
        source: SocketAddr,
        static_endpoint: Option<SocketAddr>,
        interest_period: RemoteInterestPeriod,
        sub_period: SubscriptionPeriod,
        supported: &BTreeSet<u16>,
        subscribers: &BTreeMap<HandleId, Vec<u16>>,
        state: &Arc<someipx_runtime::Runtime>,
    ) -> bool {
        if self.receivers.get(k).is_some_and(|r| {
            r.source != source
                || r.static_endpoint != static_endpoint
                || !r
                    .ledger
                    .periods_match(Some(interest_period), Some(sub_period))
        }) && let Some(old) = self.receivers.remove(k)
        {
            old.udp.abandon();
            for (_, socket) in old.multicast.values() {
                socket.abandon();
            }
        }
        if self.receivers.contains_key(k) {
            return true;
        }
        if self
            .reconnect_after
            .get(k)
            .is_some_and(|at| *at > tokio::time::Instant::now())
        {
            return false;
        }
        if self.receivers.len() >= EVENT_RECEIVERS {
            state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                service: api(k),
                group: None,
                event: None,
                peer: None,
                endpoint: None,
                stage: "receiver_capacity",
                error: Some(std::borrow::Cow::Borrowed("ResourceExhausted")),
                reason: None,
            });
            let raw_subs: BTreeSet<u64> = subscribers.keys().map(|h| h.raw()).collect();
            state.network_subscription_status(
                &api(k),
                &supported.iter().copied().collect::<Vec<_>>(),
                SubscriptionState::Rejected,
                Some(&raw_subs),
            );
            self.reconnect_after.insert(
                k.clone(),
                tokio::time::Instant::now() + std::time::Duration::from_secs(1),
            );
            return false;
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
                ReceiverSocket::from_multicast_socket(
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
                    state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                        service: api(k),
                        group: None,
                        event: None,
                        peer: None,
                        endpoint: None,
                        stage: "static_receiver",
                        error: Some(std::borrow::Cow::Owned(format!("{:?}", error.kind()))),
                        reason: None,
                    });
                    state.network_subscription_status(
                        &api(k),
                        &supported.iter().copied().collect::<Vec<_>>(),
                        SubscriptionState::Rejected,
                        None,
                    );
                    self.reconnect_after.insert(
                        k.clone(),
                        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                    );
                    return false;
                }
            }
        } else {
            match ReceiverSocket::unicast(
                self.ctx.clone(),
                domain,
                remote,
                profile,
                self.transport.clone(),
                self.wake.clone(),
            ) {
                Ok(receiver) => receiver,
                Err(error) => {
                    state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                        service: api(k),
                        group: None,
                        event: None,
                        peer: None,
                        endpoint: None,
                        stage: "notification_association",
                        error: Some(std::borrow::Cow::Owned(format!("{:?}", error.kind()))),
                        reason: None,
                    });
                    self.reconnect_after.insert(
                        k.clone(),
                        tokio::time::Instant::now() + std::time::Duration::from_secs(1),
                    );
                    state.network_subscription_status(
                        &api(k),
                        &supported.iter().copied().collect::<Vec<_>>(),
                        if error.kind() == std::io::ErrorKind::OutOfMemory {
                            SubscriptionState::Rejected
                        } else {
                            SubscriptionState::Recovering
                        },
                        None,
                    );
                    return false;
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
                control: CachedReceiverControl::default(),
            },
        );
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_dynamic_groups(
        k: &ServiceKey,
        receiver: &mut Receiver,
        remote: &Route,
        specs: &[someipx_protocol::subscription::EventMemberSpec],
        groups: &BTreeSet<u16>,
        proto_tr: someipx_protocol::id::ProviderTransport,
        subscribers: &BTreeMap<HandleId, Vec<u16>>,
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut Option<&mut DiscoveryDriver>,
        subscriptions: &mut SubscriptionPass<'_>,
        now_mono: someipx_protocol::time::MonoTime,
    ) {
        for &group in groups {
            let Some(&(demand_period, sd_subscription, attempt_state)) =
                subscriptions.active.get(&(k.clone(), group))
            else {
                continue;
            };
            let mut bind_actions = Vec::new();
            receiver.ledger.bind_dynamic_group(
                group,
                demand_period,
                sd_subscription,
                attempt_state,
                &mut bind_actions,
            );
            receiver.apply_consumer_actions(k, state.as_ref(), bind_actions, None);
            let sd_has_sub = driver
                .as_deref()
                .is_some_and(|d| d.has_subscription(wire(k), group));
            if let Some((field_consumers, added, retry)) =
                receiver.ledger.check_dynamic_group_initial_need(
                    now_mono,
                    group,
                    proto_tr,
                    specs,
                    subscribers,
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
                            match driver.request_initial_value(wire(k), group) {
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
                                    state.record_subscription_failure(
                                        someipx_runtime::SubscriptionFailure {
                                            service: api(k),
                                            group: Some(group),
                                            event: None,
                                            peer: None,
                                            endpoint: None,
                                            stage: "request_field_initial",
                                            error: Some(std::borrow::Cow::Owned(
                                                subscription_admission_reason(&error),
                                            )),
                                            reason: None,
                                        },
                                    );
                                    state.network_subscription_status(
                                        &api(k),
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
                        sd_subscription,
                        d.subscription_attempt_state(wire(k), group, sd_subscription),
                        &mut attempt_actions,
                    );
                    receiver.apply_consumer_actions(k, state.as_ref(), attempt_actions, None);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn reconcile(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        routes: &BTreeMap<ServiceKey, Route>,
        all_intents: &DomainIntents,
        all_subscribers: &DomainSubscribers,
        state: &Arc<someipx_runtime::Runtime>,
        mut driver: Option<&mut DiscoveryDriver>,
        subscriptions: &mut SubscriptionPass<'_>,
    ) {
        let proto_tr = proto_transport(&self.transport);
        let mut intents: BTreeMap<ServiceKey, &BTreeSet<u16>> = BTreeMap::new();
        for (k, events) in all_intents {
            if effective.remote_contract(k).is_some_and(|interface| {
                let specs = event_member_specs(interface);
                !select_transport_events(&specs, events, proto_tr)
                    .0
                    .is_empty()
            }) {
                intents.insert(k.clone(), events);
            }
        }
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
            let Some(source) = remote.endpoint(&self.transport) else {
                continue;
            };
            let Ok(source) = someipx_platform::scope_socket_addr(source, &domain.interface) else {
                continue;
            };
            let specs = event_member_specs(&remote.interface);
            let (supported, groups) = select_transport_events(&specs, events, proto_tr);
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
            let subscribers = &all_subscribers[&k];
            if !self.ensure_receiver(
                &k,
                domain,
                effective,
                remote,
                source,
                static_endpoint,
                interest_period,
                sub_period,
                &supported,
                subscribers,
                state,
            ) {
                continue;
            }
            let receiver = self.receivers.get_mut(&k).unwrap();
            receiver.ledger.set_other_missing(
                subscriptions
                    .other_initials
                    .get(&k)
                    .cloned()
                    .unwrap_or_default(),
            );

            let live_consumers: BTreeSet<HandleId> = subscribers.keys().copied().collect();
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
                        subscribers,
                        &mut actions,
                    );
                    receiver.apply_consumer_actions(&k, state.as_ref(), actions, None);
                }
                continue;
            }
            let Ok(_) = receiver.udp.local_addr() else {
                continue;
            };
            Self::reconcile_dynamic_groups(
                &k,
                receiver,
                remote,
                &specs,
                &groups,
                proto_tr,
                subscribers,
                state,
                &mut driver,
                subscriptions,
                now_mono,
            );
            receiver.project_consumers(&k, &remote.interface, subscribers, state);
            receiver.ledger.prune_initial_retries(&specs);
        }
        self.drain_receivers(routes, state);
    }

    pub(super) fn drain_receivers(
        &mut self,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &Arc<someipx_runtime::Runtime>,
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

    #[allow(clippy::too_many_arguments)]
    fn handle_multicast_endpoint_event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
        remote: WireService,
        group: u16,
        attempt: SdAttemptId,
        endpoint: Option<SocketAddr>,
    ) {
        if self.transport != Transport::Udp {
            return;
        }
        let k = key(&domain.name, remote);
        let Some(receiver) = self.receivers.get_mut(&k) else {
            return;
        };
        let demand_periods = state.service_group_demand_periods(&api(&k));
        let demand_ok = receiver
            .ledger
            .group_binding(group)
            .is_some_and(|b| demand_periods.get(&group) == Some(&b.demand_period));
        if !receiver.ledger.periods_match(
            current_interest_period(state, &k),
            current_subscription_period(state, &k),
        ) || !demand_ok
            || !receiver.ledger.accepts_multicast_endpoint(group, attempt)
        {
            return;
        }
        let Some(endpoint) = endpoint else {
            if let Some((_, socket)) = receiver.multicast.remove(&group) {
                socket.abandon();
            }
            receiver.ledger.clear_multicast_failed(group);
            return;
        };
        let scoped_endpoint = match someipx_platform::scope_socket_addr(endpoint, &domain.interface)
        {
            Ok(endpoint) => endpoint,
            Err(error) => {
                receiver.ledger.mark_multicast_failed(group);
                state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                    service: api(&k),
                    group: Some(group),
                    event: None,
                    peer: None,
                    endpoint: Some(endpoint),
                    stage: "multicast_scope",
                    error: Some(std::borrow::Cow::Owned(format!("{:?}", error.kind()))),
                    reason: None,
                });
                return;
            }
        };
        if receiver
            .multicast
            .get(&group)
            .is_some_and(|(address, _)| *address == scoped_endpoint)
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
        match ReceiverSocket::multicast(
            &self.ctx,
            scoped_endpoint,
            domain,
            &remote,
            receiver.source,
            self.wake.clone(),
        ) {
            Ok(socket) => {
                if let Some((_, old)) = receiver.multicast.insert(group, (scoped_endpoint, socket))
                {
                    old.abandon();
                }
                receiver.ledger.clear_multicast_failed(group);
            }
            Err(error) => {
                receiver.ledger.mark_multicast_failed(group);
                state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                    service: api(&k),
                    group: Some(group),
                    event: None,
                    peer: Some(receiver.source),
                    endpoint: Some(scoped_endpoint),
                    stage: "multicast_setup",
                    error: Some(std::borrow::Cow::Owned(format!("{:?}", error.kind()))),
                    reason: None,
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_sd_subscription_event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
        remote: WireService,
        group: u16,
        attempt: SdAttemptId,
        wire_state: &WireState,
    ) {
        let k = key(&domain.name, remote);
        let Some(receiver) = self.receivers.get_mut(&k) else {
            return;
        };
        let runtime = state.as_ref();
        let demand_periods = runtime.service_group_demand_periods(&api(&k));
        let demand_ok = receiver
            .ledger
            .group_binding(group)
            .is_some_and(|b| demand_periods.get(&group) == Some(&b.demand_period));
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
                group,
                attempt,
                wire_state.clone(),
                &live_consumers,
                &mut actions,
            ) {
                receiver.apply_consumer_actions(&k, runtime, actions, None);
            }
        }
    }

    pub(super) fn event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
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
                attempt,
                endpoint,
            } => {
                self.handle_multicast_endpoint_event(
                    domain, effective, state, *remote, *group, *attempt, *endpoint,
                );
            }
            SdEvent::Subscription {
                key: remote,
                group,
                attempt,
                state: wire_state,
            } => {
                self.handle_sd_subscription_event(
                    domain, effective, state, *remote, *group, *attempt, wire_state,
                );
            }
            _ => {}
        }
    }
}

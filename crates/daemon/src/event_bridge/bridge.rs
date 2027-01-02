//! Multi-transport event bridge coordinator synchronizing consumer groups and SD leases.

use super::publication::Publisher;
use super::transport_bridge::TransportBridge;
use super::{
    DomainIntents, DomainSubscribers, Group, SubscriptionPass, api, config_transport,
    current_interest_period, current_periods, current_subscription_period, event_member_specs, key,
    subscription_admission_reason, subscription_admission_state, wire,
};
use crate::context::WorkerContext;
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey, Transport};
use someipx_ipc::SubscriptionState;
use someipx_protocol::id::{
    EventgroupDemandPeriod, HandleId, RemoteInterestPeriod, SdAttemptId, ServiceKey as WireService,
    SubscriptionPeriod,
};
use someipx_protocol::sd::{
    SdEvent, SdMachine, SdSubscriptionAttemptState, SubscriptionState as WireState,
};
use someipx_protocol::subscription::selected_groups_and_transports;
use someipx_transport::discovery::DiscoveryDriver;
use someipx_wire::sd::OptionValue;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    sync::Arc,
};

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
pub(super) struct LiveSubscription {
    pub(super) demand_period: EventgroupDemandPeriod,
    pub(super) sd_subscription: SdAttemptId,
    pub(super) endpoints: Vec<OptionValue>,
}

/// Each transport owns a consumer receiver lane so a mixed-transport selection
/// cannot silently omit events. Provider publications live on a single [`Publisher`].
pub struct Bridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
    publisher: Publisher,
    pub(super) lanes: Vec<TransportBridge>,
    pub(super) subscriptions: BTreeMap<Group, LiveSubscription>,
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
            publisher: Publisher::new(ctx.clone()),
            subscriptions: BTreeMap::new(),
            pending_unsubscribes: BTreeSet::new(),
            counters: BTreeMap::new(),
            interests: Rc::new(RefCell::new(BTreeMap::new())),
            subscription_periods: Rc::new(RefCell::new(BTreeMap::new())),
            ready: Rc::new(RefCell::new(BTreeMap::new())),
            lanes: vec![
                TransportBridge::new(ctx.clone(), Transport::Udp, wake.clone(), clock_origin),
                TransportBridge::new(ctx.clone(), Transport::Tcp, wake.clone(), clock_origin),
                TransportBridge::new(ctx.clone(), Transport::Tls, wake.clone(), clock_origin),
                TransportBridge::new(ctx.clone(), Transport::Dtls, wake.clone(), clock_origin),
            ],
            ctx,
        }
    }

    fn collect_domain_intents(
        domain: &Domain,
        state: &someipx_runtime::Runtime,
    ) -> (DomainIntents, DomainSubscribers) {
        let mut intents: DomainIntents = BTreeMap::new();
        let mut subscribers: DomainSubscribers = BTreeMap::new();
        for (handle, service, events) in
            state.subscription_intents_in_shard(state.shard_for_domain(&domain.name))
        {
            if service.domain != domain.name {
                continue;
            }
            let key = ServiceKey {
                domain: service.domain,
                service_id: service.service_id,
                instance_id: service.instance_id,
                major: service.major,
            };
            subscribers
                .entry(key.clone())
                .or_default()
                .insert(HandleId(handle), events.clone());
            intents.entry(key).or_default().extend(events);
        }
        (intents, subscribers)
    }

    fn try_unsubscribe_group(
        &mut self,
        driver: &mut Option<&mut DiscoveryDriver>,
        service: &ServiceKey,
        group: u16,
        stage: &'static str,
    ) {
        let group_key = (service.clone(), group);
        if let Some(driver) = driver.as_deref_mut() {
            match driver.unsubscribe(wire(service), group) {
                Ok(()) => {
                    self.subscriptions.remove(&group_key);
                    self.pending_unsubscribes.remove(&group_key);
                }
                Err(error) => {
                    self.pending_unsubscribes.insert(group_key);
                    static UNSUB_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = UNSUB_RATE.check() {
                        log::warn!(
                            target: "network.event",
                            "event=unsubscribe_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} stage={stage} error={error}{}",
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

    /// Synchronize current consumer-side transport readiness, interest period,
    /// service subscription period, and authoritative [`EventgroupDemandPeriod`]
    /// match into [`SdMachine`] before ACK processing.
    pub fn sync_wanted_readiness(
        &self,
        domain: &str,
        state: &Arc<someipx_runtime::Runtime>,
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
                driver.subscription_attempt_state(wire(service), *group, live.sd_subscription);
            for lane in &mut self.lanes {
                if let Some(receiver) = lane.receivers.get_mut(service) {
                    let mut actions = Vec::new();
                    receiver.ledger.sync_group_attempt(
                        *group,
                        live.sd_subscription,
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
        selected: &BTreeMap<ServiceKey, BTreeSet<u16>>,
    ) -> BTreeMap<Group, ReadySubscription> {
        let mut plans = BTreeMap::new();
        for (service, events) in selected {
            let Some(remote) = routes.get(service) else {
                continue;
            };
            if remote.static_subscription.is_some() {
                continue;
            }
            let specs = event_member_specs(&remote.interface);
            let group_transports = selected_groups_and_transports(&specs, events);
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
                        .and_then(|lane| lane.receivers.get(service));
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

    pub(super) fn project_other_initial_failures(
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

    pub(super) fn restore_shared_initials(&mut self, state: &Arc<someipx_runtime::Runtime>) {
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
        state: &Arc<someipx_runtime::Runtime>,
        driver: Option<&DiscoveryDriver>,
    ) -> bool {
        self.publisher
            .drain_publications(domain, effective, state, driver)
    }

    /// Fast data-plane notification receive pass. Returns `true` if a receiver
    /// failed or is still establishing/subscribing and therefore needs a full reconcile.
    pub fn drain_receivers(
        &mut self,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &Arc<someipx_runtime::Runtime>,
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

    fn retry_pending_unsubscribes(&mut self, driver: &mut Option<&mut DiscoveryDriver>) {
        if self.pending_unsubscribes.is_empty() {
            return;
        }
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

    fn retire_changed_service_periods(
        &mut self,
        domain: &Domain,
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut Option<&mut DiscoveryDriver>,
    ) {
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
                self.try_unsubscribe_group(driver, &key, group, "interest_retired");
                self.ready.borrow_mut().remove(&group_key);
            }
            state.connections().forget_multicast(&api(&service));
        }
        *self.interests.borrow_mut() = interests;
        *self.subscription_periods.borrow_mut() = sub_periods;
    }

    fn reconcile_sd_subscriptions(
        &mut self,
        domain: &Domain,
        routes: &BTreeMap<ServiceKey, Route>,
        selected: &BTreeMap<ServiceKey, BTreeSet<u16>>,
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut Option<&mut DiscoveryDriver>,
    ) {
        // One owner waits for every configured transport in a selected group.
        // In particular, a plain UDP endpoint cannot trigger Subscribe while
        // the same group's TLS/DTLS association is still handshaking.
        let ready = self.ready_subscriptions(domain, routes, selected);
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
            self.try_unsubscribe_group(driver, &service, group, "endpoint_changed");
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
                    Ok(sd_subscription) => {
                        self.subscriptions.insert(
                            group_key,
                            LiveSubscription {
                                demand_period,
                                sd_subscription,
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
                        state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                            service: api(service),
                            group: Some(*group),
                            event: None,
                            peer: None,
                            endpoint: None,
                            stage: "subscribe_admission",
                            error: Some(std::borrow::Cow::Owned(subscription_admission_reason(
                                &error,
                            ))),
                            reason: None,
                        });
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
    }

    pub fn reconcile(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &Arc<someipx_runtime::Runtime>,
        mut driver: Option<&mut DiscoveryDriver>,
    ) {
        self.retry_pending_unsubscribes(&mut driver);
        self.retire_changed_service_periods(domain, state, &mut driver);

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
        // Multicast group configuration (`set_multicast`) and static subscriber
        // policy bindings may have changed prior to or during this reconcile pass.
        self.publisher.invalidate_policy();
        self.publisher
            .prune_dynamic_initial_retries(domain, effective, driver.as_deref());

        let (all_intents, all_subscribers) = Self::collect_domain_intents(domain, state);
        self.reconcile_sd_subscriptions(domain, routes, &all_intents, state, &mut driver);

        let active: BTreeMap<
            Group,
            (
                EventgroupDemandPeriod,
                SdAttemptId,
                Option<SdSubscriptionAttemptState>,
            ),
        > = self
            .subscriptions
            .iter()
            .filter(|(g, _)| !self.pending_unsubscribes.contains(*g))
            .map(|(g, live)| {
                let attempt_state = driver.as_deref().and_then(|d| {
                    d.subscription_attempt_state(wire(&g.0), g.1, live.sd_subscription)
                });
                (
                    g.clone(),
                    (live.demand_period, live.sd_subscription, attempt_state),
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
                &all_intents,
                &all_subscribers,
                state,
                driver.as_deref_mut(),
                &mut subscriptions,
            );
        }
        self.publisher
            .reconcile_static_initial_values(domain, effective, state, driver.as_deref());
        // Publish has already completed locally. Report downstream writer rejection in the daemon log.
        self.publisher
            .drain_publications(domain, effective, state, driver.as_deref());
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
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut DiscoveryDriver,
        event: &SdEvent,
    ) {
        match event {
            SdEvent::Unsubscribed {
                key: remote,
                group,
                peer,
            } => {
                self.publisher.cancel_peer_group(*remote, *group, *peer);
                return;
            }
            SdEvent::Subscribed {
                registration,
                endpoints,
                initial: true,
            } => {
                self.publisher.handle_initial_value_event(
                    domain,
                    effective,
                    state,
                    driver,
                    *registration,
                    endpoints,
                    false,
                );
                return;
            }
            SdEvent::InitialValueRetry {
                registration,
                endpoints,
            } => {
                self.publisher.handle_initial_value_event(
                    domain,
                    effective,
                    state,
                    driver,
                    *registration,
                    endpoints,
                    true,
                );
                return;
            }
            _ => {}
        }

        // Count a wire ACK once, even when its eventgroup spans TCP and UDP.
        if let SdEvent::Subscription {
            key: remote,
            group,
            attempt,
            state: WireState::Rejected(cause),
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
                                .is_some_and(|b| *attempt >= b.subscription)
                    })
                })
            {
                runtime.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                    service: api(&service),
                    group: Some(*group),
                    event: None,
                    peer: None,
                    endpoint: None,
                    stage: "sd_ack",
                    error: None,
                    reason: Some(std::borrow::Cow::Owned(format!("{cause:?}"))),
                });
            }
        }
        for index in 0..self.lanes.len() {
            self.project_other_initial_failures(index);
            self.lanes[index].event(domain, effective, state, event);
        }
        self.restore_shared_initials(state);
    }
}

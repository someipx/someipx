//! Multi-transport event bridge coordinator synchronizing consumer groups and SD leases.

use super::transport_bridge::TransportBridge;
use super::{
    Group, SubscriptionPass, api, config_transport, current_interest_period, current_periods,
    current_subscription_period, event_member_specs, key, subscription_admission_reason,
    subscription_admission_state, wire,
};
use crate::context::WorkerContext;
use crate::remote::Route;
use someipx_config::{Domain, EffectiveConfig, ServiceKey, Transport};
use someipx_ipc::SubscriptionState;
use someipx_protocol::id::{
    EventgroupDemandPeriod, HandleId, RemoteInterestPeriod, SdSubscriptionGeneration,
    ServiceKey as WireService, SubscriptionPeriod,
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
    pub(super) sd_generation: SdSubscriptionGeneration,
    pub(super) endpoints: Vec<OptionValue>,
}

/// Each transport owns a receiver per service so a mixed-transport selection
/// cannot silently omit events. Provider publications are drained exactly once.
pub struct Bridge {
    ctx: Rc<WorkerContext>,
    wake: Rc<tokio::sync::Notify>,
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
        state: &Arc<someipx_runtime::Runtime>,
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
    }

    fn reconcile_sd_subscriptions(
        &mut self,
        domain: &Domain,
        routes: &BTreeMap<ServiceKey, Route>,
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut Option<&mut DiscoveryDriver>,
    ) {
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

        self.reconcile_sd_subscriptions(domain, routes, state, &mut driver);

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
        state: &Arc<someipx_runtime::Runtime>,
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

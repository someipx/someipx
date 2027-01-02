//! Provider-side event publication draining, target resolution, and field initial-value delivery.

use super::{api, key, notification_failure, static_subscriber_active, wire};
use crate::async_gateway::{NotificationParticipant, NotificationTarget};
use crate::context::WorkerContext;
use someipx_config::{Domain, EffectiveConfig, EffectiveProvidedService, ServiceKey, Transport};
use someipx_ipc::ServiceKey as ApiService;
use someipx_protocol::id::{ProviderRegistration, ServiceKey as WireService};
use someipx_protocol::subscription::ProviderInitialTracker;
use someipx_runtime::limits::*;
use someipx_transport::discovery::DiscoveryDriver;
use someipx_wire::Message;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::sd::{OptionValue, option_type};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io,
    net::SocketAddr,
    rc::Rc,
    sync::Arc,
};

struct CachedEventTargets {
    config_revision: u64,
    subscription_revision: u64,
    gateway_revision: u64,
    policy_revision: u64,
    transport: Transport,
    targets: Rc<[NotificationTarget]>,
}

/// Single provider-side publication owner hoisted onto [`super::Bridge`] so
/// per-transport consumer lanes carry zero provider state.
pub(super) struct Publisher {
    ctx: Rc<WorkerContext>,
    initial_tracker: ProviderInitialTracker,
    static_subscriber_ids: BTreeMap<(ServiceKey, someipx_config::StaticSubscriber), u64>,
    next_static_subscriber_id: u64,
    static_validities: BTreeMap<(ServiceKey, u16, u64, u64), someipx_runtime::PublicationValidity>,
    target_cache: HashMap<(u16, u16, u8, u16), CachedEventTargets>,
    policy_revision: u64,
    pending_publications: VecDeque<someipx_runtime::NetworkPublication>,
    runtime_publications_more: bool,
    publication_wakeup: Option<(String, Arc<tokio::sync::Notify>)>,
}

impl Publisher {
    pub(super) fn new(ctx: Rc<WorkerContext>) -> Self {
        Self {
            ctx,
            initial_tracker: ProviderInitialTracker::new(),
            static_subscriber_ids: BTreeMap::new(),
            next_static_subscriber_id: 1,
            static_validities: BTreeMap::new(),
            target_cache: HashMap::new(),
            policy_revision: 0,
            pending_publications: VecDeque::new(),
            runtime_publications_more: false,
            publication_wakeup: None,
        }
    }

    pub(super) fn invalidate_policy(&mut self) {
        self.policy_revision = self.policy_revision.wrapping_add(1);
    }

    pub(super) fn cancel_peer_group(&mut self, remote: WireService, group: u16, peer: SocketAddr) {
        self.initial_tracker.cancel_peer_group(remote, group, peer);
    }

    pub(super) fn prune_dynamic_initial_retries(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        driver: Option<&DiscoveryDriver>,
    ) {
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
                    .is_some_and(|d| d.provider_subscription_active(reg))
                    .then_some(reg)
            })
            .collect();
        self.initial_tracker
            .retain_dynamic(&active_services, &active_regs);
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

    fn send_for_transport(
        &self,
        transport: &Transport,
        service: &ApiService,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.ctx.gateway().notify(
            fixed_session,
            service,
            message,
            targets,
            Some(transport.clone()),
            validity,
        )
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

    pub(super) fn reconcile_static_initial_values(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
        driver: Option<&DiscoveryDriver>,
    ) {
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
                if !static_subscriber_active(domain, key, subscriber, driver) {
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
                for publication in state.field_initial_values(&api(key), &events) {
                    self.send_static_initial_publication(
                        domain,
                        key,
                        subscriber,
                        sub_id,
                        generation,
                        publication,
                    );
                }
            }
        }
    }

    fn send_static_initial_publication(
        &mut self,
        domain: &Domain,
        key: &ServiceKey,
        subscriber: &someipx_config::StaticSubscriber,
        sub_id: u64,
        generation: u64,
        publication: someipx_runtime::NetworkPublication,
    ) {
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
                return;
            }
        };
        let origin = validity.origin();
        if !self
            .initial_tracker
            .needs_static_initial(wire(key), event, sub_id, generation, origin)
            && self
                .static_validities
                .get(&(key.clone(), event, sub_id, generation))
                .is_some_and(someipx_runtime::PublicationValidity::is_valid)
        {
            return;
        }
        let fixed_session = wire_prefix.is_some();
        let message = Self::message(&api(key), event, wire_prefix, payload);
        match self.ctx.gateway().send_udp_notification(
            &api(key),
            &message,
            fixed_session,
            &[NotificationTarget {
                address: endpoint,
                participants: vec![NotificationParticipant::Static],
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

    fn notify_publication_wakeup(&mut self, domain: &str, state: &Arc<someipx_runtime::Runtime>) {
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

    pub(super) fn drain_publications(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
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

    fn resolve_publication_targets(
        &self,
        domain: &Domain,
        service: &ApiService,
        k: &ServiceKey,
        config: &EffectiveProvidedService,
        member: &someipx_config::Event,
        driver: Option<&DiscoveryDriver>,
    ) -> Rc<[NotificationTarget]> {
        let expected_proto = if matches!(member.transport, Transport::Tcp | Transport::Tls) {
            6
        } else {
            17
        };
        let mut target_list: Vec<(SocketAddr, bool, Vec<ProviderRegistration>)> = Vec::new();
        if let Some(driver) = driver {
            for group in &member.groups {
                for (registration, opts) in driver.subscribers(wire(k), *group) {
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
                && static_subscriber_active(domain, k, subscriber, driver)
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
                let mut participants: Vec<_> = registrations
                    .into_iter()
                    .filter_map(|registration| {
                        driver.and_then(|d| {
                            notification_failure(
                                self.ctx.gateway(),
                                &domain.name,
                                service,
                                registration,
                                d,
                            )
                        })
                    })
                    .collect();
                if implicit {
                    participants.push(NotificationParticipant::Static);
                }
                (!participants.is_empty()).then_some(NotificationTarget {
                    address,
                    participants,
                })
            })
            .collect();
        resolved.into()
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
        let gw_rev = self.ctx.gateway().readiness_revision();
        let (transport, targets) = if let Some(cached) = self.target_cache.get(&cache_key)
            && cached.config_revision == effective.revision
            && cached.subscription_revision == sub_rev
            && cached.gateway_revision == gw_rev
            && cached.policy_revision == self.policy_revision
            && cached.targets.iter().all(|target| {
                target
                    .participants
                    .iter()
                    .all(NotificationParticipant::is_valid)
            }) {
            (cached.transport.clone(), Rc::clone(&cached.targets))
        } else {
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
            let targets =
                self.resolve_publication_targets(domain, &service, &k, config, member, driver);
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
                    gateway_revision: gw_rev,
                    policy_revision: self.policy_revision,
                    transport: member.transport.clone(),
                    targets: Rc::clone(&targets),
                },
            );
            (member.transport.clone(), targets)
        };
        if targets.is_empty() {
            return 0;
        }
        let target_count = targets.len();
        let fixed_session = wire_prefix.is_some();
        let m = Self::message(&service, event, wire_prefix, payload);
        if let Err(e) =
            self.send_for_transport(&transport, &service, &m, fixed_session, &targets, &validity)
        {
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_initial_value_event(
        &mut self,
        domain: &Domain,
        effective: &EffectiveConfig,
        state: &Arc<someipx_runtime::Runtime>,
        driver: &mut DiscoveryDriver,
        registration: ProviderRegistration,
        endpoints: &[OptionValue],
        retry: bool,
    ) {
        let (remote, group) = (registration.key, registration.group);
        let k = key(&domain.name, remote);
        let Some(config) = effective.services.get(&k) else {
            return;
        };
        if !driver.provider_subscription_active(registration) {
            self.initial_tracker
                .cancel_registration(remote, registration);
            return;
        }
        let group_events: Vec<u16> = config
            .events
            .iter()
            .filter(|e| e.groups.contains(&group))
            .map(|e| e.id)
            .collect();
        let events =
            self.initial_tracker
                .take_dynamic_plan(remote, registration, &group_events, retry);
        if events.is_empty() {
            return;
        }
        let mut failed = BTreeSet::new();
        // PRS_SOMEIPSD_00120, PRS_SOMEIPSD_00465, PRS_SOMEIPSD_00861:
        // only configured/registered Field notifiers have initial values.
        // PRS_SOMEIPSD_00464: SD drains these events after its ACK batch.
        for publication in state.field_initial_values(&api(&k), &events) {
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
            let Some(participant) = notification_failure(
                self.ctx.gateway(),
                &domain.name,
                &service,
                registration,
                driver,
            ) else {
                return;
            };
            let targets: Vec<_> = endpoints
                .iter()
                .filter(|o| {
                    [option_type::IPV4_ENDPOINT, option_type::IPV6_ENDPOINT].contains(&o.kind)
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
                    participants: vec![participant.clone()],
                })
                .collect();
            let fixed_session = wire_prefix.is_some();
            let m = Self::message(&service, event, wire_prefix, payload);
            if let Err(e) = self.send_for_transport(
                &member.transport,
                &service,
                &m,
                fixed_session,
                &targets,
                &validity,
            ) {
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
            .record_dynamic_failures(remote, registration, failed)
        {
            driver.retry_initial_value(registration);
        }
    }
}

use super::SdMachine;
use super::options::client_delivery;
use super::types::{
    DATAGRAM_REPLY_BYTES, DATAGRAM_REPLY_ENTRIES, ProviderRegistrationInfo,
    ProviderSubscriptionDeps, REPLY_BYTES_CAPACITY, REPLY_ENTRIES_CAPACITY, RemoteService,
    ReplyUsage, SdEvent, SdInspection, SdStatus, SdSubscriptionAttemptState,
    StaticSubscriberBinding, SubscriptionState,
};
use crate::id::{ProviderRegistration, SdSubscriptionGeneration, ServiceKey};
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::OptionValue;
use std::collections::BTreeSet;
use std::net::SocketAddr;

impl SdMachine {
    pub(super) fn multicast_delivery(
        &self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
    ) -> Option<SocketAddr> {
        let policy = self.offered.get(&key)?.multicast.get(&group)?;
        match policy.threshold {
            0 => None,
            1 => Some(policy.endpoint),
            threshold => {
                // PRS_SOMEIPSD_00851: renewals and parallel Counters with the
                // same UDP destination do not count as different clients.
                let endpoints: BTreeSet<_> = self
                    .provided
                    .iter()
                    .filter(|((service, eventgroup, _, _), subscription)| {
                        *service == key
                            && *eventgroup == group
                            && subscription.valid_at(
                                now,
                                &self.service_udp_ready,
                                &self.active_associations,
                            )
                    })
                    .flat_map(|(_, subscription)| client_delivery(&subscription.endpoints))
                    .filter_map(|option| option.endpoint().ok())
                    .filter(|(_, _, protocol)| *protocol == ip_protocol::UDP)
                    .collect();
                (endpoints.len() >= threshold as usize).then_some(policy.endpoint)
            }
        }
    }

    pub fn provider_subscription_revision(&self) -> u64 {
        self.provider_subscription_revision
    }

    pub fn has_multicast_group(&self, key: ServiceKey) -> bool {
        self.offered
            .get(&key)
            .is_some_and(|offer| !offer.multicast.is_empty())
    }

    pub fn subscribers(
        &self,
        now: MonoTime,
        key: ServiceKey,
        group: u16,
    ) -> Vec<(ProviderRegistration, Vec<OptionValue>)> {
        let multicast = self.multicast_delivery(now, key, group);
        self.provided
            .iter()
            .filter(|((service, eventgroup, _, _), subscription)| {
                *service == key
                    && *eventgroup == group
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|(_, subscription)| {
                let options = if let Some(address) = multicast {
                    let mut endpoints: Vec<_> = subscription
                        .endpoints
                        .iter()
                        .filter(|option| {
                            option
                                .endpoint()
                                .is_ok_and(|(_, _, protocol)| protocol == ip_protocol::TCP)
                        })
                        .cloned()
                        .collect();
                    endpoints.push(OptionValue::ip(address.ip(), address.port(), false, true));
                    endpoints
                } else {
                    client_delivery(&subscription.endpoints)
                };
                (subscription.registration, options)
            })
            .collect()
    }

    /// Declare the exact implicit relationships eligible for SD replacement.
    /// Unknown peers never allocate a slot. Provider stop/reoffer and remote
    /// Stop/expiry do not reset a relationship that SD has already superseded.
    pub fn configure_static_subscribers(
        &mut self,
        now: MonoTime,
        bindings: impl IntoIterator<Item = (ServiceKey, u16, SocketAddr, u64)>,
    ) {
        let previous = std::mem::take(&mut self.static_subscribers);
        let active: BTreeSet<_> = self
            .provided
            .iter()
            .filter(|(_, subscription)| {
                subscription.valid_at(now, &self.service_udp_ready, &self.active_associations)
            })
            .map(|((key, group, peer, _), _)| (*key, *group, *peer))
            .collect();
        self.static_subscribers = bindings
            .into_iter()
            .map(|(key, group, peer, generation)| {
                let identity = (key, group, peer);
                let overridden = previous
                    .get(&identity)
                    .is_some_and(|old| old.generation == generation && old.overridden)
                    || active.contains(&identity);
                (
                    identity,
                    StaticSubscriberBinding {
                        generation,
                        overridden,
                    },
                )
            })
            .collect();
    }

    pub fn static_subscriber_active(&self, key: ServiceKey, group: u16, peer: SocketAddr) -> bool {
        self.static_subscribers
            .get(&(key, group, peer))
            .is_some_and(|binding| !binding.overridden)
    }

    pub fn provider_subscription_active(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> bool {
        self.provided
            .get(&registration.identity())
            .is_some_and(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
    }

    pub fn provider_subscription_info(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> Option<ProviderRegistrationInfo> {
        self.provided
            .get(&registration.identity())
            .filter(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|subscription| ProviderRegistrationInfo {
                registration: subscription.registration,
                lease: subscription.lease,
                requires_udp_ready: subscription.requires_udp_ready,
                required_associations: subscription.required_associations.clone(),
            })
    }

    /// Return the pure transport-readiness dependencies recorded when
    /// `registration` was admitted, if it is still valid at `now`.
    pub fn provider_subscription_deps(
        &self,
        now: MonoTime,
        registration: ProviderRegistration,
    ) -> Option<ProviderSubscriptionDeps> {
        self.provided
            .get(&registration.identity())
            .filter(|subscription| {
                subscription.registration == registration
                    && subscription.valid_at(
                        now,
                        &self.service_udp_ready,
                        &self.active_associations,
                    )
            })
            .map(|subscription| ProviderSubscriptionDeps {
                requires_udp_ready: subscription.requires_udp_ready,
                required_associations: subscription.required_associations.clone(),
            })
    }

    /// Report failed Field initial delivery for exactly this still-live
    /// registration. Late failures cannot schedule work for its replacement.
    pub fn retry_initial_value(&mut self, now: MonoTime, registration: ProviderRegistration) {
        if let Some(subscription) = self.provided.get_mut(&registration.identity())
            && subscription.registration == registration
            && subscription.valid_at(now, &self.service_udp_ready, &self.active_associations)
        {
            let delay = MonoDuration::saturating_from_millis(self.retry_delay_ms);
            let deadline = now.saturating_add(delay);
            subscription.initial_retry_at = Some(
                subscription
                    .initial_retry_at
                    .map_or(deadline, |at| at.min(deadline)),
            );
        }
    }

    /// The current accepted Offer, excluding expired or withdrawn instances
    /// whose loss notification may still be waiting for event queue capacity.
    pub fn remote_service(&self, now: MonoTime, key: ServiceKey) -> Option<&RemoteService> {
        self.remote
            .get(&key)
            .filter(|remote| remote.lease.valid(now))
    }

    pub fn next_event(&mut self) -> Option<SdEvent> {
        self.events.pop_front()
    }

    pub fn reply_usage(&self) -> ReplyUsage {
        let mut usage = ReplyUsage::default();
        for pending in self.outbound.iter().filter(|packet| packet.reply) {
            usage.packets += 1;
            usage.entries += pending.packet.entries.len();
            usage.bytes += someipx_wire::protocol::HEADER_BYTES
                + 12
                + pending.packet.entries.len() * someipx_wire::sd::ENTRY_BYTES
                + pending
                    .packet
                    .options
                    .iter()
                    .map(|option| 3 + option.data.len())
                    .sum::<usize>();
        }
        usage
    }

    pub fn status(&self) -> SdStatus {
        let replies = self.reply_usage();
        SdStatus {
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            pending_replies: replies.packets,
            queued_packets: self.outbound.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            receive_paused: replies.entries > REPLY_ENTRIES_CAPACITY - DATAGRAM_REPLY_ENTRIES
                || replies.bytes > REPLY_BYTES_CAPACITY - DATAGRAM_REPLY_BYTES,
            send_errors: self.send_errors,
        }
    }

    pub fn has_peer(&self, peer: SocketAddr) -> bool {
        self.peers.contains_key(&peer)
    }

    pub fn outbound_session(&self, target: SocketAddr) -> Option<(u16, bool)> {
        if target == self.target || target.ip().is_multicast() {
            Some((self.multicast_session.next, self.multicast_session.reboot))
        } else {
            self.peers
                .get(&target)
                .map(|peer| (peer.send.next, peer.send.reboot))
        }
    }

    pub fn inspect(&self, now: MonoTime) -> SdInspection {
        let active_offers = self.offered.values().filter(|o| !o.withdrawing).count();
        let withdrawing_offers = self.offered.values().filter(|o| o.withdrawing).count();
        let active_remotes = self.remote.values().filter(|r| r.lease.valid(now)).count();
        let expired_unreported_remotes =
            self.remote.values().filter(|r| !r.lease.valid(now)).count();
        let wanted_subscriptions = self.wanted.len();
        let active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && s.lease.valid(now))
            .count();
        let expired_active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && !s.lease.valid(now))
            .count();
        let provided_subscriptions = self.provided.len();
        let expired_provided_subscriptions = self
            .provided
            .values()
            .filter(|s| !s.valid_at(now, &self.service_udp_ready, &self.active_associations))
            .count();
        let in_flight_transmits = self
            .outbound
            .iter()
            .filter(|p| p.in_flight.is_some())
            .count();
        SdInspection {
            now,
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            multicast_next_session: self.multicast_session.next,
            multicast_reboot: self.multicast_session.reboot,
            active_offers,
            withdrawing_offers,
            active_remotes,
            expired_unreported_remotes,
            wanted_subscriptions,
            active_wanted_subscriptions,
            expired_active_wanted_subscriptions,
            provided_subscriptions,
            expired_provided_subscriptions,
            delayed_actions: self.delayed.len(),
            scheduled_finds: self.find_schedule.len(),
            queued_events: self.events.len() + self.deferred_events(),
            outbound_packets: self.outbound.len(),
            in_flight_transmits,
            reply_usage: self.reply_usage(),
        }
    }

    pub fn has_subscription(&self, key: ServiceKey, group: u16) -> bool {
        self.wanted
            .get(&(key, group))
            .is_some_and(|subscription| subscription.closing.is_none())
    }

    /// Whether `(key, group)` currently holds a closing `StopSubscribe` slot
    /// that has not yet completed wire transmission and closure notification.
    pub fn is_unsubscribing(&self, key: ServiceKey, group: u16) -> bool {
        self.wanted
            .get(&(key, group))
            .is_some_and(|subscription| subscription.closing.is_some())
    }

    /// Return the current protocol attempt and pre-ACK sample admission
    /// eligibility for `(key, group, generation)`, or `None` if no live
    /// non-closing subscription matches `generation`.
    ///
    /// `pre_ack_eligible` is `true` only after the current `(generation,
    /// attempt)` has completed wire transmission and while it is actively
    /// awaiting its ACK. It is `false` before send completion, after NACK /
    /// InvalidAck / TTL expiry / remote loss / closing, and after confirmation.
    pub fn subscription_attempt_state(
        &self,
        key: ServiceKey,
        group: u16,
        generation: SdSubscriptionGeneration,
    ) -> Option<SdSubscriptionAttemptState> {
        self.wanted.get(&(key, group)).and_then(|subscription| {
            (subscription.closing.is_none() && subscription.generation == generation).then_some(
                SdSubscriptionAttemptState {
                    attempt: subscription.attempt,
                    pre_ack_eligible: subscription.awaiting_ack && subscription.pre_ack_eligible,
                },
            )
        })
    }

    pub fn shutdown_complete(&self) -> bool {
        self.outbound.is_empty() && self.wanted.is_empty() && self.offered.is_empty()
    }

    pub fn initial_offer_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (s, i, major, min) = query;
        (s == key.service)
            && (i == 0xffff || i == key.instance)
            && (major == 0xff || major == key.major)
            && (min == 0xffff_ffff || minor == min)
    }

    // PRS_SOMEIPSD_00827: after initial admission the instance identity,
    // not its current Minor Version, owns subsequent Offers and StopOffers.
    pub fn offer_identity_matches(query: (u16, u16, u8, u32), key: ServiceKey) -> bool {
        query.0 == key.service
            && (query.1 == 0xffff || query.1 == key.instance)
            && (query.2 == 0xff || query.2 == key.major)
    }

    // PRS_SOMEIPSD_00825: a received Find is exact except for explicit wildcards.
    pub fn find_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (service, instance, major, requested_minor) = query;
        (service == 0xffff || service == key.service)
            && (instance == 0xffff || instance == key.instance)
            && (major == 0xff || major == key.major)
            && (requested_minor == u32::MAX || requested_minor == minor)
    }
}

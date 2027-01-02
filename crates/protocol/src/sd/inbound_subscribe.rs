use super::SdMachine;
use super::inbound::StoppedList;
use super::options::scope_endpoint;
use super::timing::Lease;
use super::types::{
    ProviderSubscription, SdDiagnostic, SdError, SdEvent, Sender, SubscribeNackReason,
    SubscriptionRejection, SubscriptionState,
};
use crate::id::{
    AssociationGeneration, AssociationKey, ProviderRegistration, ProviderTransport, ServiceKey,
};
use crate::time::MonoTime;
use someipx_wire::Error as WireError;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{Entry, OptionValue, entry_type, option_type};
use std::net::SocketAddr;

impl SdMachine {
    fn validate_provider_subscription(
        &self,
        key: ServiceKey,
        group: u16,
        opts: &[OptionValue],
        fixed_multicast: bool,
    ) -> Option<(bool, Vec<(AssociationKey, AssociationGeneration)>)> {
        let Some(spec) = self.offered_group_specs.get(&(key, group)) else {
            return Some((false, Vec::new()));
        };
        let udp_ready = self.service_udp_ready.get(&key).copied().unwrap_or(false);
        let mut requires_udp_ready = false;
        let mut associations = Vec::new();
        for &transport in &spec.transports {
            if transport == ProviderTransport::Dtls
                && opts.iter().any(|option| {
                    matches!(
                        option.kind,
                        option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                    )
                })
            {
                return None;
            }
            // PRS_SOMEIPSD_00810: configured fixed server multicast for a plain
            // non-Field UDP event requires no client unicast destination.
            if transport == ProviderTransport::Udp && !spec.has_udp_field && fixed_multicast {
                if !udp_ready {
                    return None;
                }
                requires_udp_ready = true;
                continue;
            }
            if !self.match_transport_endpoint(
                key,
                transport,
                opts,
                udp_ready,
                &mut requires_udp_ready,
                &mut associations,
            ) {
                return None;
            }
        }
        Some((requires_udp_ready, associations))
    }

    fn match_transport_endpoint(
        &self,
        key: ServiceKey,
        transport: ProviderTransport,
        opts: &[OptionValue],
        udp_ready: bool,
        requires_udp_ready: &mut bool,
        associations: &mut Vec<(AssociationKey, AssociationGeneration)>,
    ) -> bool {
        let local_v4 = self.local.is_ipv4();
        let expected_proto = match transport {
            ProviderTransport::Udp | ProviderTransport::Dtls => ip_protocol::UDP,
            ProviderTransport::Tcp | ProviderTransport::Tls => ip_protocol::TCP,
        };
        for option in opts.iter().filter(|option| {
            matches!(
                option.kind,
                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
            )
        }) {
            let Ok((ip, port, protocol)) = option.endpoint() else {
                continue;
            };
            if ip.is_ipv4() != local_v4 || protocol != expected_proto {
                continue;
            }
            if transport == ProviderTransport::Udp {
                if udp_ready {
                    *requires_udp_ready = true;
                    return true;
                }
                continue;
            }
            let peer = scope_endpoint(ip, port, self.interface_index);
            let assoc_key = AssociationKey {
                service: key,
                peer,
                transport,
            };
            if let Some(&assoc_gen) = self.active_associations.get(&assoc_key) {
                associations.push((assoc_key, assoc_gen));
                return true;
            }
        }
        false
    }

    pub(super) fn handle_subscribe_entry(
        &mut self,
        e: &Entry,
        key: ServiceKey,
        sender: Sender,
        now: MonoTime,
        options: Result<Vec<OptionValue>, WireError>,
        stopped: &mut StoppedList,
    ) -> Result<(), SdError> {
        let source = sender.sd;
        let group = e.group();
        let counter = e.counter();
        let sk = (key, group, source, counter);
        let options_valid = options.is_ok();
        let opts = options.unwrap_or_default();
        if e.ttl == 0 {
            if !options_valid {
                self.record_diagnostic(SdDiagnostic::StopSubscribeIgnoredInvalidOptions {
                    peer: source,
                    key,
                    group,
                    counter,
                });
                return Ok(());
            }
            if let Some(subscription) = self.provided.get_mut(&sk) {
                subscription.live = false;
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
            stopped.push(sk);
            self.remove_inactive_provider_subscriptions(now)?;
            return Ok(());
        }
        // PRS_SOMEIPSD_00234: bad referenced Options produce NACK.
        // PRS_SOMEIPSD_00126..00129: unknown service/instance/major/group
        // cannot acquire a subscription.
        // An SD Endpoint Option can select the ACK destination, but cannot
        // authorize forwarding events to a different business address.
        let fixed_multicast = self
            .offered
            .get(&key)
            .and_then(|o| o.multicast.get(&group))
            .is_some_and(|m| m.threshold == 1);
        let trusted = opts.iter().all(|option| {
            option.endpoint().is_ok_and(|(ip, _, _)| {
                (ip.is_multicast() && fixed_multicast)
                    || ip == sender.datagram_ip
                    || (ip != self.local.ip() && self.allowed_subscriber_addresses.contains(&ip))
            })
        });
        let offered = self
            .offered
            .get(&key)
            .is_some_and(|o| !o.withdrawing && o.groups.contains(&group));
        let has_endpoint = self.subscribe_has_required_endpoint(key, group, &opts);
        let pre_valid = options_valid && trusted && offered && has_endpoint;
        let captured = pre_valid
            .then(|| self.validate_provider_subscription(key, group, &opts, fixed_multicast))
            .flatten();
        let valid = captured.is_some();
        // Reclaim expired registrations before checking acceptance.
        // If the bounded event queue is full, keep their records for
        // a later pass but still send the mandatory negative ACK.
        let _ = self.remove_inactive_provider_subscriptions(now);
        let previous_registration = self
            .provided
            .get(&sk)
            .filter(|subscription| {
                subscription.valid_at(now, &self.service_udp_ready, &self.active_associations)
            })
            .map(|subscription| subscription.registration);
        let registration = previous_registration.or_else(|| {
            self.next_provider_registration.map(|generation| {
                ProviderRegistration::with_generation(key, group, source, counter, generation)
            })
        });
        let capacity = (self.provided.contains_key(&sk) || self.provided.len() < self.max_objects)
            && self.events.len() + self.deferred_events() < self.max_objects
            && registration.is_some();
        let accepted = valid && capacity;
        if !accepted {
            let reason = classify_subscribe_nack_reason(
                options_valid,
                trusted,
                offered,
                has_endpoint,
                valid,
            );
            self.record_diagnostic(SdDiagnostic::SubscribeNack {
                reason,
                peer: source,
                key,
                group,
                counter,
            });
        }
        self.queue_subscribe_reply(e, key, group, counter, source, accepted)?;
        if accepted {
            self.commit_provider_subscription(
                sk,
                now,
                e.ttl,
                opts,
                fixed_multicast,
                previous_registration.is_none(),
                registration.unwrap(),
                captured.unwrap(),
                stopped,
            )?;
        }
        Ok(())
    }

    fn subscribe_has_required_endpoint(
        &self,
        key: ServiceKey,
        group: u16,
        opts: &[OptionValue],
    ) -> bool {
        match self.offered.get(&key).and_then(|o| o.multicast.get(&group)) {
            Some(policy) if policy.threshold == 1 => true,
            Some(_) => opts.iter().any(|option| {
                matches!(
                    option.kind,
                    option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                ) && option
                    .endpoint()
                    .is_ok_and(|(_, _, protocol)| protocol == ip_protocol::UDP)
            }),
            None => opts.iter().any(|option| {
                matches!(
                    option.kind,
                    option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                )
            }),
        }
    }

    fn queue_subscribe_reply(
        &mut self,
        e: &Entry,
        key: ServiceKey,
        group: u16,
        counter: u8,
        source: SocketAddr,
        accepted: bool,
    ) -> Result<(), SdError> {
        // PRS_SOMEIPSD_00462: one ACK/NACK for each positive Subscribe.
        let mut ack = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
            key.service,
            key.instance,
            key.major,
            group,
            counter,
            if accepted { e.ttl } else { 0 },
        )?;
        let mut ack_options = Vec::new();
        if accepted
            && let Some(address) = self
                .offered
                .get(&key)
                .and_then(|o| o.multicast.get(&group))
                .filter(|policy| policy.threshold != 0)
        {
            // Announce a potentially used server multicast endpoint
            // before crossing the threshold, so existing clients are
            // already listening when a later subscriber changes fanout.
            ack_options.push(OptionValue::ip(
                address.endpoint.ip(),
                address.endpoint.port(),
                false,
                true,
            ));
        }
        ack.first_count = ack_options.len() as u8;
        self.queue_packet(vec![ack], ack_options, source, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_provider_subscription(
        &mut self,
        sk: (ServiceKey, u16, SocketAddr, u8),
        now: MonoTime,
        ttl: u32,
        mut opts: Vec<OptionValue>,
        fixed_multicast: bool,
        is_new_generation: bool,
        registration: ProviderRegistration,
        (requires_udp_ready, required_associations): (
            bool,
            Vec<(AssociationKey, AssociationGeneration)>,
        ),
        stopped: &mut StoppedList,
    ) -> Result<(), SdError> {
        let (key, group, source, _) = sk;
        // PRS_SOMEIPSD_00571: each group registration owns its initial.
        // PRS_SOMEIPSD_00572: optional cross-group deduplication is not selected.
        // An ignored client multicast option must not become a destination
        // later if the configured provider threshold changes.
        if fixed_multicast {
            opts.retain(|o| {
                !matches!(
                    o.kind,
                    option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                )
            });
        }
        let lease = Lease::from_ttl(now, ttl)?;
        if is_new_generation {
            self.next_provider_registration = registration.generation().checked_add(1);
        }
        let pending = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == source && packet.reply)
            .expect("accepted ACK is queued");
        pending
            .registrations
            .push((pending.packet.entries.len() - 1, registration));
        if let Some(binding) = self.static_subscribers.get_mut(&(key, group, source)) {
            binding.overridden = true;
        }
        let initial =
            self.provided.get(&sk).is_none_or(|s| {
                !s.valid_at(now, &self.service_udp_ready, &self.active_associations)
            }) || stopped.contains(&sk);
        // PRS_SOMEIPSD_00121, PRS_SOMEIPSD_00122: consume
        // preceding Stops once. A further valid renewal in this
        // message must not replay Field initial values again.
        stopped.retain(|previous| previous != &sk);
        let initial_retry_at = if initial {
            None
        } else {
            self.provided.get(&sk).and_then(|s| s.initial_retry_at)
        };
        self.provided.insert(
            sk,
            ProviderSubscription {
                registration,
                live: true,
                lease,
                requires_udp_ready,
                required_associations,
                initial_retry_at,
                endpoints: opts.clone(),
            },
        );
        self.provider_subscription_revision = self.provider_subscription_revision.wrapping_add(1);
        self.emit_after_send(
            source,
            SdEvent::Subscribed {
                registration,
                endpoints: opts,
                initial,
            },
        )
    }

    pub(super) fn handle_subscribe_ack_entry(
        &mut self,
        e: &Entry,
        key: ServiceKey,
        source: SocketAddr,
        now: MonoTime,
        options: Result<Vec<OptionValue>, WireError>,
    ) -> Result<(), SdError> {
        let group = e.group();
        // PRS_SOMEIPSD_00449: an expired/withdrawn Offer cannot
        // authorize a late ACK, even before the next expiry tick.
        if self
            .remote
            .get(&key)
            .is_none_or(|remote| remote.peer != source || !remote.lease.valid(now))
        {
            self.record_diagnostic(SdDiagnostic::SubscribeAckIgnoredUnknownOrExpiredRemote {
                peer: source,
                key,
                group,
                counter: e.counter(),
            });
            return Ok(());
        }
        let Some(wanted) = self.wanted.get(&(key, group)) else {
            return Ok(());
        };
        if wanted.peer != source
            || wanted.counter != e.counter()
            || !wanted.awaiting_ack
            || !wanted.sent_once
        {
            self.record_diagnostic(SdDiagnostic::SubscribeAckIgnoredMismatch {
                peer: source,
                expected_peer: wanted.peer,
                key,
                group,
                counter: e.counter(),
                expected_counter: wanted.counter,
                awaiting_ack: wanted.awaiting_ack,
                sent_once: wanted.sent_once,
            });
            return Ok(());
        }
        // Validate before changing any state or publishing an endpoint.
        // PRS_SOMEIPSD_00235: a bad ACK is processed as unsuccessful.
        let usable = options.as_ref().is_ok_and(|options| {
            wanted.local_ready
                && (options.is_empty() || wanted.allow_multicast)
                && options.iter().all(|option| {
                    matches!(
                        option.kind,
                        option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                    ) && option
                        .endpoint()
                        .is_ok_and(|(ip, _, _)| ip.is_ipv4() == self.local.is_ipv4())
                        && wanted
                            .endpoints
                            .iter()
                            .any(|e| e.endpoint().is_ok_and(|(_, _, p)| p == ip_protocol::UDP))
                })
        });
        // PRS_SOMEIPSD_00132, PRS_SOMEIPSD_00235: reserve room for the
        // entire ACK outcome before publishing an endpoint or marking
        // the subscription Active.
        let free_events = self
            .max_objects
            .saturating_sub(self.events.len() + self.deferred_events());
        if free_events == 0 {
            return Err(SdError::ResourceExhausted);
        }
        let multicast_endpoint = options
            .as_ref()
            .ok()
            .and_then(|options| options.first())
            .and_then(|option| option.endpoint().ok())
            .map(|(ip, port, _)| SocketAddr::new(ip, port));
        // A valid unicast ACK also withdraws a prior multicast address.
        let endpoint_event = multicast_endpoint.is_some() || wanted.multicast_endpoint.is_some();
        let rejection = if e.ttl == 0 {
            Some(SubscriptionRejection::PeerNack)
        } else if !usable {
            Some(SubscriptionRejection::InvalidAck)
        } else if usize::from(endpoint_event) >= free_events {
            Some(SubscriptionRejection::LocalEventCapacity)
        } else {
            None
        };
        if let Some(reason) = rejection {
            self.record_diagnostic(SdDiagnostic::SubscribeRejected {
                reason,
                peer: source,
                key,
                group,
                counter: e.counter(),
            });
        }
        self.apply_subscribe_ack_outcome(
            key,
            group,
            e.counter(),
            e.ttl,
            source,
            now,
            rejection,
            multicast_endpoint,
            endpoint_event,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_subscribe_ack_outcome(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        source: SocketAddr,
        now: MonoTime,
        rejection: Option<SubscriptionRejection>,
        multicast_endpoint: Option<SocketAddr>,
        endpoint_event: bool,
    ) -> Result<(), SdError> {
        let usable = rejection.is_none();
        self.cancel_queued_subscription(key, group, counter, source);
        let rejected_attempt = rejection.map(|_| self.alloc_attempt_id());
        if let Some(s) = self.wanted.get_mut(&(key, group)) {
            s.awaiting_ack = false;
            s.pre_ack_eligible = false;
            s.initial_requested = false;
            s.next_retry = None;
            if let Some(next_attempt) = rejected_attempt {
                s.sent_once = false;
                s.attempt = next_attempt;
            }
            s.lease = if usable {
                Lease::from_ttl(now, ttl)?
            } else {
                Lease::Expired
            };
            s.state = if let Some(reason) = rejection {
                SubscriptionState::Rejected(reason)
            } else {
                SubscriptionState::Active
            };
            let state = s.state.clone();
            s.multicast_endpoint = if ttl > 0 && usable {
                multicast_endpoint
            } else {
                None
            };
            let attempt = s.attempt;
            if ttl > 0 && usable && endpoint_event {
                self.emit(SdEvent::MulticastEndpoint {
                    key,
                    group,
                    attempt,
                    endpoint: multicast_endpoint,
                })?;
            }
            self.emit(SdEvent::Subscription {
                key,
                group,
                attempt,
                state,
            })?;
        }
        Ok(())
    }
}

fn classify_subscribe_nack_reason(
    options_valid: bool,
    trusted: bool,
    offered: bool,
    has_endpoint: bool,
    valid: bool,
) -> SubscribeNackReason {
    if !options_valid {
        SubscribeNackReason::InvalidOptions
    } else if !trusted {
        SubscribeNackReason::UntrustedPeer
    } else if !offered {
        SubscribeNackReason::ServiceOrGroupUnavailable
    } else if !has_endpoint {
        SubscribeNackReason::MissingEndpoint
    } else if !valid {
        SubscribeNackReason::TransportOrAssociationNotReady
    } else {
        SubscribeNackReason::CapacityExhausted
    }
}

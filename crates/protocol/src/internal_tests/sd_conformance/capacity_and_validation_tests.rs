use super::super::*;
use super::*;
use crate::id::{ProviderRegistration, ProviderTransport};
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{Entry, OptionValue, entry_type, option_type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

#[test]
fn changed_offer_cannot_commit_without_availability_event_capacity() {
    let mut h = Harness::provided(1);
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    h.m.emit(lost_event(key())).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let pkt = packet(
        vec![offer],
        vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    );
    assert_eq!(
        h.receive(pkt.clone(), peer_a(), 1, false),
        Err(SdError::ResourceExhausted)
    );
    assert!(!h.m.remote.contains_key(&key()));
    while h.m.next_event().is_some() {}
    h.receive(pkt, peer_a(), 2, false).unwrap();
    assert!(h.m.remote.contains_key(&key()));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
}

#[test]
fn multicast_ack_resource_failure_cannot_publish_half_an_active_subscription() {
    let mut h = Harness::setup_client(30);
    h.m.max_objects = 1;
    let mut mcast_ack = ack(3);
    mcast_ack.entries[0].first_count = 1;
    mcast_ack.options = vec![OptionValue::ipv4([239, 1, 2, 3], 30502, false, true)];
    h.receive(mcast_ack, peer_a(), 2, false).unwrap();
    assert_eq!(
        h.m.wanted[&(key(), 1)].state,
        SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity)
    );
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity),
            ..
        })
    ));
    assert!(h.m.next_event().is_none());
}

#[test]
fn failed_post_ack_initial_retries_at_deadline_without_client_renewal() {
    let mut h = Harness::provided(32);
    h.m.configure_retry(40, 0).unwrap();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
    h.m.retry_initial_value(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1),
    );
    let deadline = h.m.provided[&(key(), 1, peer_a(), 3)]
        .initial_retry_at
        .unwrap();
    assert!(
        h.m.next_delay(h.now, MonoDuration::from_secs(10).unwrap())
            <= MonoDuration::from_millis(40).unwrap()
    );
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
    h.advance_ms(45);
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        None
    );
    assert!(h.now >= deadline);
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
}

#[test]
fn initial_retry_is_cancelled_by_expiry_or_withdrawal_and_never_creates_registration() {
    for withdraw in [false, true] {
        let mut h = Harness::provided(32);
        h.m.configure_retry(40, 0).unwrap();
        h.receive(subscribe(), peer_a(), 1, false).unwrap();
        while h.m.next_event().is_some() {}
        let reg = ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1);
        h.m.retry_initial_value(h.now, reg);
        if withdraw {
            h.withdraw(key()).unwrap();
        } else {
            h.m.provided
                .get_mut(&(key(), 1, peer_a(), 3))
                .unwrap()
                .lease = Lease::Expired;
        }
        h.advance_ms(45);
        h.tick().unwrap();
        while let Some(ev) = h.m.next_event() {
            assert!(!matches!(
                ev,
                SdEvent::Subscribed { initial: true, .. } | SdEvent::InitialValueRetry { .. }
            ));
        }
        assert!(h.m.provided.is_empty());
        h.m.retry_initial_value(h.now, reg);
        assert!(h.m.provided.is_empty());
    }
}

#[test]
fn renewal_keeps_only_failed_initial_retry_and_event_pressure_does_not_lose_it() {
    let mut h = Harness::provided(32);
    h.m.configure_retry(40, 0).unwrap();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    while h.m.next_event().is_some() {}
    let reg = ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1);
    assert!(h.m.provider_subscription_active(h.now, reg));
    assert!(!h.m.provider_subscription_active(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 4, 1)
    ));
    h.m.retry_initial_value(h.now, reg);
    let deadline = h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at;
    h.receive(subscribe(), peer_a(), 2, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: false, .. })
    ));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        deadline
    );
    h.m.max_objects = 1;
    h.m.emit(lost_event(key())).unwrap();
    h.advance_ms(45);
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        deadline
    );
    while h.m.next_event().is_some() {}
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
}

#[test]
fn provider_event_waits_for_actual_ack_transmission() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    assert!(h.m.next_event().is_none());
    h.flush().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
}

#[test]
fn failed_ack_send_never_publishes_initial_and_retry_still_owes_it() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    h.outcomes.push_back(TransmitOutcome::Failed(
        TransmitErrorKind::NetworkUnreachable,
    ));
    assert!(h.flush().is_err());
    assert!(h.m.next_event().is_none());
    assert_eq!(h.m.outbound.len(), 1);
    assert_eq!(h.m.peers[&peer_a()].send.next, 1);
    h.advance_ms(60);
    h.flush().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
}

#[test]
fn flush_batch_limit_keeps_later_provider_events_deferred_and_bounded() {
    let mut h = Harness::provided(64);
    h.auto_flush = false;
    for idx in 0..40u16 {
        let p = SocketAddr::from(([127, 0, 0, 1], 42000 + idx));
        h.receive(subscribe(), p, 1, false).unwrap();
    }
    assert_eq!(h.m.deferred_events(), 40);
    assert!(h.m.events.is_empty());
    h.flush().unwrap();
    assert_eq!(h.m.events.len(), 32);
    assert_eq!(h.m.deferred_events(), 8);
    while h.m.next_event().is_some() {}
    h.flush().unwrap();
    assert_eq!(h.m.events.len(), 8);
    assert_eq!(h.m.deferred_events(), 0);
}

#[test]
fn option_role_conditions_and_unknown_identities_are_entry_local() {
    for unknown in 0..4 {
        for kind in [
            entry_type::FIND_SERVICE,
            entry_type::OFFER_SERVICE,
            entry_type::SUBSCRIBE_EVENTGROUP,
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
        ] {
            if unknown == 3 && kind < 6 {
                continue;
            }
            let mut h = Harness::provided(32);
            h.tick().unwrap();
            let _ = h.pop_tx();
            let mut pkt = subscribe();
            pkt.entries[0].kind = kind;
            match unknown {
                0 => pkt.entries[0].service = 0x4321,
                1 => pkt.entries[0].instance = 2,
                2 => pkt.entries[0].major = 2,
                _ => pkt.entries[0].tail[3] = 2,
            }
            h.receive(pkt, peer_a(), 1, false).unwrap();
            if kind == entry_type::SUBSCRIBE_EVENTGROUP {
                let (_, _, reply) = h.pop_tx().unwrap();
                assert_eq!(reply.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
                assert_eq!(reply.entries[0].ttl, 0);
            } else {
                assert!(h.pop_tx().is_none());
            }
            assert!(h.m.provided.is_empty());
            assert!(h.m.remote.is_empty());
            assert!(h.m.events.is_empty());
        }
    }
    for option in [
        OptionValue::ipv4([127, 0, 0, 1], 30500, false, false),
        OptionValue::ip("::1".parse().unwrap(), 30500, false, false),
        OptionValue::ipv4([239, 1, 2, 3], 30500, false, true),
        OptionValue::ip("ff02::1".parse().unwrap(), 30500, false, true),
    ] {
        for second in [false, true] {
            let mut e = subscribe().entries[0].clone();
            e.kind = entry_type::FIND_SERVICE;
            e.first_count = if second { 0 } else { 1 };
            e.first_option = if second { 255 } else { 0 };
            e.second_count = u8::from(second);
            let p = packet(vec![], vec![option.clone()]);
            assert!(entry_options(&p, &e).unwrap().is_empty());
        }
    }
}

#[test]
fn readiness_and_subscription_or_event_capacity_failures_nack() {
    for reason in [0, 1, 2] {
        let mut h = Harness::provided(32);
        if reason == 0 {
            h.m.set_offered_group_specs(
                key(),
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([ProviderTransport::Udp]),
                        has_udp_field: true,
                    },
                )]),
            );
            h.m.set_service_udp_ready(key(), false);
        }
        if reason == 1 {
            h.m.max_objects = 1;
            h.receive(subscribe(), peer_a(), 1, false).unwrap();
            while h.m.next_event().is_some() {}
            let _ = h.pop_tx();
        }
        if reason == 2 {
            h.m.max_objects = 1;
            h.m.emit(lost_event(key())).unwrap();
        }
        let mut p = subscribe();
        p.entries[0].tail[1] = 4;
        h.receive(p, peer_a(), 2, false).unwrap();
        let (_, _, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
        assert_eq!(reply.entries[0].ttl, 0);
    }
}

#[test]
fn offer_and_subscribe_use_one_address_family_across_both_option_runs() {
    for (kind, tcp) in [
        (entry_type::OFFER_SERVICE, false),
        (entry_type::OFFER_SERVICE, true),
        (entry_type::SUBSCRIBE_EVENTGROUP, false),
        (entry_type::SUBSCRIBE_EVENTGROUP, true),
    ] {
        let mut p = subscribe();
        p.entries[0].kind = kind;
        p.options
            .push(OptionValue::ip("::1".parse().unwrap(), 30502, tcp, false));
        p.entries[0].second_option = 1;
        p.entries[0].second_count = 1;
        assert_eq!(
            entry_options(&p, &p.entries[0]),
            Err(WireError::InvalidOption)
        );
    }
    let mut p = subscribe();
    p.options.push(p.options[0].clone());
    p.entries[0].second_option = 1;
    p.entries[0].second_count = 1;
    assert_eq!(entry_options(&p, &p.entries[0]).unwrap().len(), 1);
    p.options[1] = OptionValue::ipv4([127, 0, 0, 1], 30502, true, false);
    assert_eq!(entry_options(&p, &p.entries[0]).unwrap().len(), 2);
}

#[test]
fn subscription_creation_failure_can_retry_without_partial_endpoint_merging() {
    for pressure in 0..3 {
        let mut h = Harness::provided(1);
        h.auto_flush = false;
        if pressure == 2 {
            h.m.configure_subscription_response_delay(1, 1).unwrap();
        }
        h.m.remote.insert(
            key(),
            RemoteService {
                key: key(),
                minor: 0,
                peer: peer_a(),
                endpoints: subscribe().options,
                lease: Lease::from_ttl(h.now, 3).unwrap(),
                multicast_offer: pressure == 2,
            },
        );
        match pressure {
            0 => h.m.emit(lost_event(key())).unwrap(),
            1 => {
                h.m.queue_normal(
                    vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
                    vec![],
                    peer_a(),
                )
                .unwrap()
            }
            _ => {
                let generation = h.m.offered.get(&key()).map_or(1, |o| o.generation);
                h.m.delayed.push_back((
                    MonoTime::ZERO,
                    Delayed::Offer(key(), generation, peer_a(), false),
                ))
            }
        }
        assert!(h.subscribe(key(), 1, 3, 3, subscribe().options).is_err());
        assert!(!h.m.has_subscription(key(), 1));
        h.m.events.clear();
        h.m.outbound.clear();
        h.m.delayed.clear();
        h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
        let original = h.m.wanted[&(key(), 1)].endpoints.clone();
        assert!(
            h.subscribe(
                key(),
                1,
                4,
                3,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30502, true, false)]
            )
            .is_err()
        );
        assert_eq!(h.m.wanted[&(key(), 1)].endpoints, original);
        assert_eq!(h.m.wanted[&(key(), 1)].counter, 3);
    }
}

#[test]
fn unsubscribe_cancels_blocked_subscribe_without_discarding_other_entries() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: peer_a(),
            endpoints: subscribe().options,
            lease: Lease::from_ttl(h.now, 3).unwrap(),
            multicast_offer: false,
        },
    );
    h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1)],
        vec![],
        peer_a(),
    )
    .unwrap();
    h.unsubscribe(key(), 1).unwrap();
    h.flush().unwrap();
    let (_, _, p) = h.pop_tx().unwrap();
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.entries[0].kind, entry_type::FIND_SERVICE);
    assert_eq!(p.entries[1].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(p.entries[1].ttl, 0);
    assert!(!h.m.has_subscription(key(), 1));
}

#[test]
fn fixed_server_multicast_needs_no_client_endpoint_and_ack_uses_server_address() {
    for client_multicast in [false, true] {
        for server_multicast in [false, true] {
            let mut h = Harness::provided(32);
            let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
            if server_multicast {
                h.m.set_multicast(key(), 1, server, 1).unwrap();
            }
            let mut p = subscribe();
            p.options = if client_multicast {
                vec![OptionValue::ipv4([239, 9, 8, 7], 30503, false, true)]
            } else {
                vec![]
            };
            p.entries[0].first_count = p.options.len() as u8;
            h.receive(p, peer_a(), 1, false).unwrap();
            let (_, _, ack_pkt) = h.pop_tx().unwrap();
            assert_eq!(ack_pkt.entries[0].ttl, if server_multicast { 3 } else { 0 });
            if server_multicast {
                assert_eq!(ack_pkt.options.len(), 1);
                assert_eq!(
                    ack_pkt.options[0].endpoint().unwrap(),
                    (server.ip(), server.port(), ip_protocol::UDP)
                );
                assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
            } else {
                assert!(h.m.provided.is_empty());
                assert!(ack_pkt.options.is_empty());
            }
        }
    }
}

#[test]
fn ipv6_multicast_ack_and_publication_preserve_the_ipv6_endpoint() {
    let local: SocketAddr = "[::1]:30490".parse().unwrap();
    let target: SocketAddr = "[ff02::114]:30490".parse().unwrap();
    let peer: SocketAddr = "[::1]:41001".parse().unwrap();
    let mut h = Harness::with_addrs(local, target, 1, 16);
    h.m.provide(
        h.now,
        key(),
        0,
        3,
        vec![OptionValue::ip("::1".parse().unwrap(), 30500, false, false)],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 100,
                repetitions: 0,
                cyclic_ms: 1000,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        },
    )
    .unwrap();
    let group: SocketAddr = "[ff02::114]:30502".parse().unwrap();
    h.m.set_multicast(key(), 1, group, 1).unwrap();
    let mut p = subscribe();
    p.options = vec![OptionValue::ip(
        "::1".parse().unwrap(),
        peer.port(),
        false,
        false,
    )];
    h.receive(p, peer, 1, false).unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(ack_pkt.options.len(), 1);
    assert_eq!(ack_pkt.options[0].data.len() + 3, 24);
    assert_eq!(
        ack_pkt.encode(1).unwrap().encode().unwrap().len(),
        MAX_ACK_REPLY_BYTES
    );
    assert_eq!(ack_pkt.entries[0].ttl, 3);
    assert_eq!(ack_pkt.options[0].kind, option_type::IPV6_MULTICAST);
    assert_eq!(
        ack_pkt.options[0].endpoint().unwrap(),
        (group.ip(), group.port(), ip_protocol::UDP)
    );
    let subscribers = h.m.subscribers(h.now, key(), 1);
    assert_eq!(subscribers.len(), 1);
    assert_eq!(subscribers[0].1, ack_pkt.options);
    assert!(
        h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 1)
            .is_err()
    );
}

#[test]
fn maximum_finite_retry_count_is_not_an_infinite_alias() {
    let mut h = Harness::new(16);
    h.m.configure_retry(1, u32::MAX).unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0xffffff);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    h.subscribe(
        key(),
        1,
        3,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    )
    .unwrap();
    assert!(h.pop_tx().is_some());
    let wanted = h.m.wanted.get_mut(&(key(), 1)).unwrap();
    wanted.retries = u32::MAX - 1;
    wanted.next_retry = Some(MonoTime::ZERO);
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, u32::MAX);
    h.advance_ms(10);
    h.tick().unwrap();
    assert!(h.pop_tx().is_none());
}

#[test]
fn stop_offer_preserves_raw_identity_minor_and_referenced_endpoint() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let (_, offer) = h.pop_tx_raw().unwrap();
    h.withdraw(key()).unwrap();
    let (_, stop) = h.pop_tx_raw().unwrap();
    assert_eq!(offer.len(), 56);
    assert_eq!(stop.len(), 56);
    assert_eq!(&offer[24..33], &stop[24..33]);
    assert_eq!(&offer[33..36], &[0, 0, 3]);
    assert_eq!(&stop[33..36], &[0, 0, 0]);
    assert_eq!(&offer[36..], &stop[36..]);
    assert_eq!(&stop[44..], &[0, 9, 4, 0, 127, 0, 0, 1, 0, 17, 0x77, 0x24]);
}

#[test]
fn provider_rejects_missing_or_invalid_required_offer_endpoint() {
    let mut h = Harness::new(32);
    for endpoints in [
        vec![],
        vec![OptionValue::ipv4([127, 0, 0, 1], 0, false, false)],
    ] {
        let timing = OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 10,
                repetitions: 0,
                cyclic_ms: 1000,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        };
        assert!(
            h.m.provide(h.now, key(), 0, 3, endpoints, vec![1], timing)
                .is_err()
        );
    }
}

#[test]
fn provider_checks_ttl_cycle_and_timing_before_creating_any_state() {
    for (ttl, cyclic_ms, base, repetitions, accepted) in [
        (1, 999, 10, 0, true),
        (1, 1000, 10, 0, true),
        (1, 1001, 10, 0, false),
        (60, 60_000, 10, 0, true),
        (59, 60_000, 10, 0, false),
        (0xffffff, u64::MAX, 10, 0, true),
        (0, 1000, 10, 0, false),
        (0x1000000, 1000, 10, 0, false),
        (1, 0, 10, 0, false),
        (1, 1000, 0, 0, false),
        (1, 1000, 10, 32, false),
    ] {
        let mut h = Harness::new(1);
        let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30500, false, false);
        let result = h.m.provide(
            h.now,
            key(),
            0,
            ttl,
            vec![endpoint.clone()],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: base,
                    repetitions,
                    cyclic_ms,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        );
        assert_eq!(
            result.is_ok(),
            accepted,
            "ttl={ttl} cycle={cyclic_ms} base={base} repetitions={repetitions}"
        );
        assert!(h.m.outbound.is_empty());
        assert!(h.m.peers.is_empty());
        assert!(h.m.delayed.is_empty());
        assert!(h.m.events.is_empty());
        if !accepted {
            assert_eq!(result, Err(SdError::Wire(WireError::Configuration)));
            assert!(h.m.offered.is_empty());
            h.m.provide(
                h.now,
                key(),
                0,
                1,
                vec![endpoint],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 0,
                        repetition_base_ms: 10,
                        repetitions: 0,
                        cyclic_ms: 1000,
                    },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
        }
        assert_eq!(h.m.offered.len(), 1);
    }
}

#[test]
fn reboot_without_offer_stops_find_but_retains_passive_interest() {
    let mut h = Harness::new(16);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 100,
            initial_max_ms: 100,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        ),
        peer_a(),
        10,
        false,
    )
    .unwrap();
    h.advance_ms(101);
    h.tick().unwrap();
    assert!(h.m.find_schedule.is_empty());
    h.receive(packet(vec![], vec![]), peer_a(), 1, false)
        .unwrap();
    assert!(!h.m.remote.contains_key(&key()));
    assert!(h.m.remote_service(h.now, key()).is_none());
    assert!(h.m.find_schedule.is_empty());
}

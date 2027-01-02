use super::super::*;
use super::*;
use crate::id::ServiceKey;
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::sd::{Entry, OptionValue, entry_type, option_type};
use std::collections::BTreeSet;
use std::net::SocketAddr;

#[test]
fn invalid_ack_has_no_active_lease_or_endpoint_and_fresh_offer_recovers() {
    let mut h = Harness::new(32);
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let offer = packet(
        vec![offer],
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
    );
    h.receive(offer.clone(), peer_a(), 1, false).unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
    h.subscribe(
        key(),
        1,
        3,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    )
    .unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Pending,
            ..
        })
    ));
    let mut bad_ack =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3).unwrap();
    bad_ack.first_count = 1;
    h.receive(
        packet(
            vec![bad_ack.clone()],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, true)],
        ),
        peer_a(),
        2,
        false,
    )
    .unwrap();
    let wanted = &h.m.wanted[&(key(), 1)];
    assert_eq!(
        wanted.state,
        SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
    );
    assert_eq!(wanted.lease, Lease::Expired);
    assert!(!wanted.awaiting_ack);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::InvalidAck),
            ..
        })
    ));
    assert!(h.m.next_event().is_none());
    h.receive(offer, peer_a(), 3, false).unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    bad_ack.first_count = 0;
    h.receive(packet(vec![bad_ack], vec![]), peer_a(), 4, false)
        .unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert!(h.m.wanted[&(key(), 1)].lease.valid(h.now));
}

#[test]
fn sd_endpoint_selects_reply_and_reboot_identity_without_becoming_business_option() {
    let mut h = Harness::new(32);
    let actual = peer_a();
    let logical: SocketAddr = "127.0.0.1:30555".parse().unwrap();
    let mut sd = OptionValue::ipv4([127, 0, 0, 1], logical.port(), false, false);
    sd.kind = option_type::IPV4_SD_ENDPOINT;
    let p = packet(vec![], vec![sd.clone()]);
    h.receive(p.clone(), actual, 1, false).unwrap();
    h.receive(p.clone(), "127.0.0.1:30556".parse().unwrap(), 2, false)
        .unwrap();
    assert_eq!(h.m.peers.len(), 1);
    assert!(h.m.peers.contains_key(&logical));
    h.receive(p, actual, 1, false).unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::PeerRestarted(p)) if p == logical));
    let mut e = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1);
    e.first_count = 1;
    assert!(
        entry_options(&packet(vec![], vec![sd.clone()]), &e)
            .unwrap()
            .is_empty()
    );
    let misplaced = packet(
        vec![],
        vec![
            OptionValue {
                kind: 0x7e,
                data: vec![0x80],
            },
            sd,
        ],
    );
    assert_eq!(resolve_sender(&misplaced, actual, 0), actual);
}

// ---- Delay & Find Conformance ----

#[test]
fn find_uses_exact_minor_and_all_standard_wildcards() {
    let mut h = Harness::new(16);
    h.m.provide(
        h.now,
        key(),
        2,
        60,
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
        vec![],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 100,
                repetitions: 0,
                cyclic_ms: 60_000,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        },
    )
    .unwrap();
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    h.receive(
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 1, 3)],
            vec![],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    assert!(h.pop_tx().is_none(), "Find minor is exact, not a minimum");
    for (n, query) in [
        (0x1234, 1, 1, 2),
        (0xffff, 1, 1, 2),
        (0x1234, 0xffff, 1, 2),
        (0x1234, 1, 0xff, 2),
        (0x1234, 1, 1, 0xffffffff),
        (0xffff, 0xffff, 0xff, 0xffffffff),
    ]
    .into_iter()
    .enumerate()
    {
        h.receive(
            packet(
                vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    query.0,
                    query.1,
                    query.2,
                    query.3,
                    3,
                )],
                vec![],
            ),
            peer_a(),
            (n + 2) as u16,
            false,
        )
        .unwrap();
        assert!(h.pop_tx().is_some());
    }
    assert!(!SdMachine::initial_offer_matches(
        (0x1234, 1, 1, 1),
        key(),
        2
    ));
    assert!(SdMachine::offer_identity_matches((0x1234, 1, 1, 1), key()));
}

#[test]
fn multicast_answers_are_delayed_but_unicast_answers_are_immediate() {
    let mut h = Harness::new(16);
    h.m.provide(
        h.now,
        key(),
        0,
        3,
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 100,
                repetitions: 0,
                cyclic_ms: 1000,
            },
            response_min_ms: 40,
            response_max_ms: 40,
        },
    )
    .unwrap();
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    let find = || {
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
            vec![],
        )
    };
    h.receive(find(), peer_a(), 1, true).unwrap();
    assert!(h.pop_tx().is_none());
    assert_eq!(h.m.delayed.len(), 1);
    h.advance_ms(41);
    h.tick().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::OFFER_SERVICE);
    h.receive(find(), peer_a(), 1, false).unwrap();
    assert!(h.pop_tx().is_some());
    h.receive(find(), peer_a(), 2, true).unwrap();
    h.withdraw(key()).unwrap();
    assert!(h.m.delayed.is_empty());
}

#[test]
fn multicast_offer_delays_initial_subscription_and_unsubscribe_cancels_it() {
    let mut h = Harness::new(16);
    h.m.configure_subscription_response_delay(50, 50).unwrap();
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 60_000,
            initial_max_ms: 60_000,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let offer_packet = |mut entry: Entry| {
        entry.first_count = 1;
        packet(
            vec![entry],
            vec![OptionValue::ipv4(
                [127, 0, 0, 1],
                peer_a().port(),
                false,
                false,
            )],
        )
    };
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    h.subscribe(
        key(),
        1,
        0,
        3,
        vec![OptionValue::ip(
            "127.0.0.1".parse().unwrap(),
            30500,
            false,
            false,
        )],
    )
    .unwrap();
    assert!(h.pop_tx().is_none());
    assert_eq!(h.m.delayed.len(), 1);
    let original_deadline = h.m.delayed.front().unwrap().0;
    h.advance_ms(10);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        2,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    assert_eq!(h.m.delayed.front().unwrap().0, original_deadline);
    h.advance_ms(41);
    h.tick().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        3,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    let before_restart = h.m.delayed.front().unwrap().0;
    h.advance_ms(10);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    assert!(h.m.delayed.is_empty());
    h.subscribe(
        key(),
        1,
        1,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    assert!(
        h.m.delayed.front().unwrap().0
            >= before_restart.saturating_add(MonoDuration::from_millis(10).unwrap())
    );
    h.unsubscribe(key(), 1).unwrap();
    assert!(h.m.delayed.is_empty());
}

#[test]
fn initial_find_delay_is_sampled_per_service_and_stays_in_range() {
    let mut h = Harness::new(256);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 10,
            initial_max_ms: 100,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    let mut delays = BTreeSet::new();
    for service in 1..100 {
        let before = h.now;
        h.m.find(h.now, service, 1, 1, 0, &mut h.sampler).unwrap();
        let at = h.m.finds[&FindQuery::from_tuple((service, 1, 1, 0))]
            .schedule
            .unwrap()
            .deadline;
        let delta_ms = (at.as_micros() - before.as_micros()) / 1000;
        assert!((10..=100).contains(&delta_ms));
        delays.insert(delta_ms);
    }
    assert!(delays.len() > 1);
    assert!(validate_delay_range(2, 1).is_err());
    assert!(validate_delay_range(0, 60_001).is_err());
    assert_eq!(h.sampler.sample_delay_ms(7, 7).unwrap(), 7);
}

#[test]
fn wildcard_find_uses_each_offers_response_policy() {
    let mut h = Harness::new(16);
    for (instance, delay) in [(1, 20), (2, 80)] {
        h.m.provide(
            h.now,
            ServiceKey { instance, ..key() },
            0,
            3,
            vec![OptionValue::ipv4(
                [127, 0, 0, 1],
                30500 + instance,
                false,
                false,
            )],
            vec![],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 1000,
                },
                response_min_ms: delay,
                response_max_ms: delay,
            },
        )
        .unwrap();
    }
    h.tick().unwrap();
    let (_, _, initial) = h.pop_tx().unwrap();
    assert_eq!(
        initial
            .entries
            .iter()
            .map(|e| e.instance)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([1, 2])
    );
    h.receive(
        packet(
            vec![Entry::service(
                entry_type::FIND_SERVICE,
                key().service,
                0xffff,
                1,
                0,
                0,
            )],
            vec![],
        ),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 2);
    h.advance_ms(25);
    h.tick().unwrap();
    let (_, _, offer1) = h.pop_tx().unwrap();
    assert_eq!(offer1.entries[0].instance, 1);
    assert!(h.pop_tx().is_none());
    h.advance_ms(60);
    h.tick().unwrap();
    let (_, _, offer2) = h.pop_tx().unwrap();
    assert_eq!(offer2.entries[0].instance, 2);
}

// ---- Subscription Audit Conformance ----

#[test]
fn a_unicast_ack_explicitly_clears_the_previous_multicast_endpoint() {
    let mut h = Harness::setup_client(30);
    let mut multicast = ack(3);
    multicast.entries[0].first_count = 1;
    multicast.options = vec![OptionValue::ipv4([239, 1, 2, 3], 30505, false, true)];
    h.receive(multicast, peer_a(), 2, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::MulticastEndpoint {
            endpoint: Some(_),
            ..
        })
    ));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    h.flush().unwrap();
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::MulticastEndpoint { endpoint: None, .. })
    ));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    assert_eq!(h.m.wanted[&(key(), 1)].multicast_endpoint, None);
}

#[test]
fn client_expiry_notification_survives_event_queue_pressure() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(1), peer_a(), 2, false).unwrap();
    while h.m.next_event().is_some() {}
    h.m.max_objects = 1;
    h.m.emit(lost_event(key())).unwrap();
    h.advance_ms(1001);
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert!(!h.m.wanted[&(key(), 1)].lease.valid(h.now));
    h.m.next_event().unwrap();
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Expired,
            ..
        })
    ));
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Expired);
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
}

#[test]
fn multicast_recovery_pairs_start_only_after_an_actual_send_including_active_renewal() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    h.auto_flush = false;
    let offer = || {
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
        entry.first_count = 1;
        packet(
            vec![entry],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
    };
    h.receive(offer(), peer_a(), 1, true).unwrap();
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    h.advance_ms(1000);
    h.tick().unwrap();
    h.receive(offer(), peer_a(), 2, true).unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(h.m.wanted[&(key(), 1)].sent_once);
    h.advance_ms(1000);
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    h.receive(offer(), peer_a(), 3, true).unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
}

#[test]
fn retry_count_and_timeout_start_at_actual_send_and_late_ack_cancels_unsent_retry() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.retry_max = 2;
    h.m.wanted.get_mut(&(key(), 1)).unwrap().next_retry = Some(MonoTime::ZERO);
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, Some(MonoTime::ZERO));
    h.flush().unwrap();
    let _ = h.pop_tx();
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound
            .iter()
            .map(|p| p.packet.entries.len())
            .sum::<usize>(),
        1
    );
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    h.outcomes
        .push_back(TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied));
    assert!(h.flush().is_err());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    assert!(h.m.wanted[&(key(), 1)].next_retry.unwrap() > h.now);
    h.advance_ms(100);
    h.tick().unwrap();
    let before = h.now;
    h.flush().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert!(
        h.m.wanted[&(key(), 1)].next_retry.unwrap()
            >= before.saturating_add(MonoDuration::saturating_from_millis(h.m.retry_delay_ms))
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert!(!h.m.outbound.is_empty());
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert!(h.m.outbound.is_empty());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
}

#[test]
fn rejected_initial_request_preserves_the_active_subscription_and_can_be_retried() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(
        h.m.request_initial_value(h.now, key(), 1),
        Err(SdError::ResourceExhausted)
    );
    let wanted = &h.m.wanted[&(key(), 1)];
    assert_eq!(wanted.state, SubscriptionState::Active);
    assert!(wanted.lease.valid(h.now));
    assert!(!wanted.awaiting_ack);
    assert!(!wanted.initial_requested);
    assert!(wanted.sent_once);
    h.flush().unwrap();
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    assert!(h.m.wanted[&(key(), 1)].initial_requested);
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    h.flush().unwrap();
    assert!(h.m.wanted[&(key(), 1)].sent_once);
}

#[test]
fn explicit_initial_exchange_waits_for_send_and_retries_the_stop_subscribe_pair() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    h.auto_flush = false;
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    assert!(
        h.m.wanted[&(key(), 1)].awaiting_ack,
        "old ACK cannot confirm an unsent initial request"
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    h.flush().unwrap();
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    h.receive(ack(3), peer_a(), 4, false).unwrap();
    assert!(h.m.outbound.is_empty());
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
}

#[test]
fn reboot_offer_waits_for_new_receive_endpoint_before_subscribing() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 31002, false, false)],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    assert!(h.m.remote_service(h.now, key()).is_some());
    assert!(!h.m.has_subscription(key(), 1));
    assert!(h.pop_tx().is_none());
    let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30666, false, false);
    h.subscribe(key(), 1, 4, 3, vec![endpoint.clone()]).unwrap();
    let (_, _, sub) = h.pop_tx().unwrap();
    assert_eq!(sub.entries[0].counter(), 4);
    assert_eq!(sub.options, [endpoint]);
}

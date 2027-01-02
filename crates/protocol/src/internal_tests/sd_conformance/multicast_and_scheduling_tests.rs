use super::super::*;
use super::*;
use crate::id::ProviderRegistration;
use crate::time::{MonoDuration, MonoTime};
use someipx_wire::Error as WireError;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};

#[test]
fn expired_offer_cannot_be_reactivated_by_late_ack() {
    let mut h = Harness::setup_client(1);
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
}

#[test]
fn ack_checks_offer_deadline_before_the_expiry_tick() {
    let mut h = Harness::setup_client(1);
    h.advance_ms(1001);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Pending);
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(h.m.next_event().is_none());
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
}

#[test]
fn explicit_field_initial_request_tracks_its_ack_and_new_lease() {
    let mut h = Harness::setup_client(3);
    h.receive(ack(1), peer_a(), 2, false).unwrap();
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    h.flush().unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
}

#[test]
fn stop_marker_is_consumed_before_a_second_valid_renewal() {
    let mut h = Harness::setup_client(3);
    h.m.provide(
        h.now,
        key(),
        0,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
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
    let mut sub =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    sub.first_count = 1;
    let options = vec![OptionValue::ipv4(
        [127, 0, 0, 1],
        peer_a().port(),
        false,
        false,
    )];
    h.receive(
        packet(vec![sub.clone()], options.clone()),
        peer_a(),
        2,
        false,
    )
    .unwrap();
    while h.m.next_event().is_some() {}
    let mut stop = sub.clone();
    stop.ttl = 0;
    h.receive(
        packet(vec![stop, sub.clone(), sub], options),
        peer_a(),
        3,
        false,
    )
    .unwrap();
    let initials: Vec<_> = std::iter::from_fn(|| h.m.next_event())
        .filter_map(|e| match e {
            SdEvent::Subscribed { initial, .. } => Some(initial),
            _ => None,
        })
        .collect();
    assert_eq!(initials, vec![true, false]);
}

// ---- Subscription Input Conformance ----

#[test]
fn incomplete_options_do_not_reset_an_active_subscription() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    let request = subscribe().encode(1).unwrap().encode().unwrap();
    h.receive_datagram(request.clone(), peer_a(), h.m.local.ip())
        .unwrap();
    let active = h.m.provided.values().next().unwrap().registration;
    let mut broken = request;
    broken[40..44].copy_from_slice(&2u32.to_be_bytes());
    h.receive_datagram(broken, peer_a(), h.m.local.ip())
        .unwrap();
    assert_eq!(h.m.provided.values().next().unwrap().registration, active);
    let ttls: Vec<_> =
        h.m.outbound
            .iter()
            .filter(|p| p.reply)
            .flat_map(|p| p.packet.entries.iter().map(|e| e.ttl))
            .collect();
    assert_eq!(ttls, [3, 0]);
}

#[test]
fn subscribe_uses_datagram_source_not_the_sd_reply_address() {
    let source = SocketAddr::from(([127, 0, 0, 2], 30490));
    let alternate: IpAddr = "127.0.0.3".parse().unwrap();
    let mut pkt = subscribe();
    let mut control = OptionValue::ip(alternate, 30490, false, false);
    control.kind = option_type::IPV4_SD_ENDPOINT;
    pkt.options = vec![control, OptionValue::ip(alternate, 30501, false, false)];
    pkt.entries[0].first_option = 1;
    for trusted in [false, true] {
        let mut h = Harness::provided(32);
        h.auto_flush = false;
        if trusted {
            h.m.set_allowed_subscriber_addresses(BTreeSet::from([alternate]));
        }
        h.receive(pkt.clone(), source, 1, false).unwrap();
        let reply = h.m.outbound.iter().find(|p| p.reply).unwrap();
        assert_eq!(reply.target, SocketAddr::new(alternate, 30490));
        assert_eq!(reply.packet.entries[0].ttl, if trusted { 3 } else { 0 });
        assert_eq!(h.m.provided.len(), usize::from(trusted));
    }
}

#[test]
fn find_response_session_wrap_clears_reboot_flag() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    let find = packet(
        vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        vec![],
    );
    let ask = |h: &mut Harness, seq: u16| {
        h.receive(find.clone(), peer_a(), seq, false).unwrap();
        let (_, msg, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::OFFER_SERVICE);
        (msg.session_id, reply.reboot)
    };
    assert_eq!(ask(&mut h, 1), (1, true));
    let session = &mut h.m.peers.get_mut(&peer_a()).unwrap().send;
    for expected in 2..u16::MAX {
        assert_eq!(session.next, expected);
        session.sent();
    }
    assert_eq!(ask(&mut h, 2), (u16::MAX, true));
    assert_eq!(ask(&mut h, 3), (1, false));
}

// ---- Extended Protocol Conformance (migrated from recheck61) ----

#[test]
fn first_offer_uses_exact_minor_but_followups_and_stop_use_instance_identity() {
    for any in [false, true] {
        let mut h = Harness::provided(32);
        h.m.find(h.now, 0x1234, 1, 1, 2, &mut h.sampler).unwrap();
        if any {
            h.m.find(h.now, 0x1234, 1, 1, u32::MAX, &mut h.sampler)
                .unwrap();
        }
        let offer = |minor, ttl| {
            let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, minor, ttl);
            entry.first_count = 1;
            packet(
                vec![entry],
                vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
            )
        };
        h.receive(offer(3, 30), peer_a(), 1, false).unwrap();
        if any {
            assert_eq!(h.m.remote[&key()].minor, 3);
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        } else {
            assert!(h.m.remote.is_empty());
            assert!(h.m.next_event().is_none());
            h.receive(offer(2, 1), peer_a(), 2, false).unwrap();
            assert_eq!(h.m.remote[&key()].minor, 2);
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        }
        h.advance_ms(500);
        h.receive(offer(3, 5), peer_a(), 3, false).unwrap();
        assert_eq!(h.m.remote[&key()].minor, 3);
        if !any {
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        }
        h.advance_ms(501);
        assert!(h.m.remote[&key()].lease.valid(h.now));
        h.receive(offer(1, 7), peer_a(), 4, false).unwrap();
        assert_eq!(h.m.remote[&key()].minor, 1);
        assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        h.receive(offer(99, 0), peer_a(), 5, false).unwrap();
        assert!(h.m.remote.is_empty());
        assert!(matches!(
            h.m.next_event(),
            Some(SdEvent::Unavailable { .. })
        ));
    }
}

#[test]
fn configuration_options_are_supported_without_becoming_business_endpoints() {
    let mut h = Harness::provided(32);
    let config = OptionValue {
        kind: option_type::CONFIGURATION,
        data: b"\0\x03key\x04key=\x05key=v\0".to_vec(),
    };
    let conflict = OptionValue {
        kind: option_type::CONFIGURATION,
        data: b"\0\x09key=other\0".to_vec(),
    };
    for (kind, ttl) in [
        (entry_type::FIND_SERVICE, 1),
        (entry_type::OFFER_SERVICE, 3),
        (entry_type::OFFER_SERVICE, 0),
        (entry_type::SUBSCRIBE_EVENTGROUP, 3),
        (entry_type::SUBSCRIBE_EVENTGROUP, 0),
        (entry_type::SUBSCRIBE_EVENTGROUP_ACK, 3),
        (entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0),
    ] {
        let mut entry = Entry::service(kind, 0x1234, 1, 1, 0, ttl);
        let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30500, false, false);
        let mut options = vec![config.clone(), conflict.clone()];
        if kind == entry_type::OFFER_SERVICE {
            options.push(endpoint.clone());
        }
        entry.first_count = options.len() as u8;
        let pkt = packet(vec![entry.clone()], options);
        let accepted = entry_options(&pkt, &entry).unwrap();
        assert_eq!(
            accepted,
            if kind == entry_type::OFFER_SERVICE {
                vec![endpoint]
            } else {
                vec![]
            }
        );
        let mut invalid = pkt;
        invalid.options[0].data.pop();
        assert_eq!(
            entry_options(&invalid, &entry),
            Err(WireError::InvalidOption)
        );
    }
    let mut request = subscribe();
    request.entries[0].first_count += 1;
    request.options.push(config);
    h.receive(request, peer_a(), 1, false).unwrap();
    assert!(h.m.provider_subscription_active(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1)
    ));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
}

#[test]
fn multicast_threshold_uses_distinct_client_destinations_and_tracks_removal_expiry_and_reboot() {
    let mut h = Harness::provided(32);
    let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
    h.m.set_multicast(key(), 1, server, 2).unwrap();
    let request = |port, counter, ttl| {
        let mut pkt = subscribe();
        pkt.entries[0].tail[1] = counter;
        pkt.entries[0].ttl = ttl;
        pkt.options = vec![OptionValue::ipv4([127, 0, 0, 1], port, false, false)];
        pkt
    };
    let destinations = |h: &Harness| -> HashSet<_> {
        h.m.subscribers(h.now, key(), 1)
            .into_iter()
            .flat_map(|(_, options)| options)
            .filter_map(|option| option.endpoint().ok())
            .collect()
    };
    h.receive(request(30510, 3, 30), peer_a(), 1, false)
        .unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(
        ack_pkt.options[0].endpoint().unwrap(),
        (server.ip(), server.port(), 17)
    );
    assert_eq!(
        destinations(&h),
        HashSet::from([("127.0.0.1".parse().unwrap(), 30510, 17)])
    );
    h.receive(request(30510, 4, 30), peer_a(), 2, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(destinations(&h).len(), 1);
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.max_objects = h.m.provided.len();
    h.receive(request(30519, 9, 30), peer_a(), 3, false)
        .unwrap();
    let _ = h.pop_tx();
    assert!(!h.m.provided.contains_key(&(key(), 1, peer_a(), 9)));
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.max_objects = 32;
    h.receive(request(30511, 3, 1), peer_b(), 1, false).unwrap();
    let _ = h.pop_tx();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(request(30511, 3, 30), peer_c(), 1, false)
        .unwrap();
    let _ = h.pop_tx();
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(request(30511, 3, 0), peer_c(), 2, false).unwrap();
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.receive(request(30512, 3, 30), peer_c(), 3, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(packet(vec![], vec![]), peer_c(), 1, false)
        .unwrap();
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.set_multicast(key(), 1, server, 0).unwrap();
    h.receive(request(30513, 3, 30), peer_b(), 2, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(destinations(&h).len(), 2);
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.set_multicast(key(), 1, server, 1).unwrap();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
}

#[test]
fn client_multicast_regular_delivery_keeps_the_unicast_initial_endpoint() {
    let mut h = Harness::provided(32);
    h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 0)
        .unwrap();
    h.m.set_allowed_subscriber_addresses(BTreeSet::from(["239.1.2.4".parse().unwrap()]));
    let mut pkt = subscribe();
    pkt.entries[0].first_count = 3;
    pkt.options
        .push(OptionValue::ipv4([239, 1, 2, 4], 30503, false, true));
    pkt.options
        .push(OptionValue::ipv4([127, 0, 0, 1], 30504, true, false));
    h.receive(pkt, peer_a(), 1, false).unwrap();
    let targets = h.m.subscribers(h.now, key(), 1)[0].1.clone();
    assert_eq!(targets.len(), 2);
    assert!(
        targets
            .iter()
            .any(|o| o.kind == option_type::IPV4_MULTICAST)
    );
    assert!(targets.iter().any(|o| o.endpoint().unwrap().2 == 6));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { endpoints, .. })
        if endpoints.iter().any(|o| o.kind == option_type::IPV4_ENDPOINT && o.endpoint().unwrap().2 == 17)
    ));
}

#[test]
fn adaptive_or_disabled_server_multicast_requires_udp_and_zero_threshold_ack_has_no_multicast() {
    for threshold in [0, 2, u32::MAX] {
        let mut h = Harness::provided(32);
        h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), threshold)
            .unwrap();
        let mut pkt = subscribe();
        pkt.options = vec![OptionValue::ipv4([127, 0, 0, 1], 30501, true, false)];
        h.receive(pkt, peer_a(), 1, false).unwrap();
        assert_eq!(h.pop_tx().unwrap().2.entries[0].ttl, 0);
        h.receive(subscribe(), peer_a(), 2, false).unwrap();
        let (_, _, ack_pkt) = h.pop_tx().unwrap();
        assert_eq!(ack_pkt.entries[0].ttl, 3);
        assert_eq!(ack_pkt.options.len(), usize::from(threshold != 0));
    }
}

#[test]
fn missing_request_response_delay_sends_multicast_offer_subscription_immediately() {
    let mut h = Harness::provided(32);
    assert_eq!(h.m.subscription_response_range, (0, 0));
    h.m.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: peer_a(),
            endpoints: subscribe().options,
            lease: Lease::from_ttl(h.now, 3).unwrap(),
            multicast_offer: true,
        },
    );
    h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
    assert!(h.m.delayed.is_empty());
    let (_, _, sent) = h.pop_tx().unwrap();
    assert_eq!(sent.entries.len(), 1);
    assert_eq!(sent.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert!(h.m.wanted[&(key(), 1)].sent_once);
}

#[test]
fn passive_find_retains_intent_accepts_offer_and_never_searches_on_ttl_expiry() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 1,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.tick().unwrap();
    assert!(h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    h.m.configure_find(None, h.now, &mut h.sampler).unwrap();
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(
        h.m.finds.keys().copied().collect::<Vec<_>>(),
        vec![FindQuery::from_tuple((0x1234, 1, 1, 0))]
    );
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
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
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
    h.advance_ms(1001);
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(
        h.m.finds.keys().copied().collect::<Vec<_>>(),
        vec![FindQuery::from_tuple((0x1234, 1, 1, 0))]
    );
}

#[test]
fn cancelling_coalesced_entries_preserves_each_remaining_timer_identity() {
    let mut pending = PendingPacket {
        target: "127.0.0.1:30490".parse().unwrap(),
        reply: false,
        packet: Packet {
            reboot: true,
            unicast: true,
            options: vec![],
            entries: vec![
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 1, 1, 1, 1, 1, 3).unwrap(),
                Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3),
                Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 3),
            ],
        },
        after_send: vec![],
        registrations: vec![],
        timers: vec![
            (1, SentTimer::Offer(key(), 1, OfferTrigger::Scheduled)),
            (
                2,
                SentTimer::Find(
                    FindQuery::from_tuple((7, 1, 1, 0)),
                    FindSchedule {
                        deadline: MonoTime::ZERO,
                        sent: 0,
                        base_ms: 100,
                        repetitions: 1,
                    },
                ),
            ),
        ],
    };
    pending.retain_entries(|_, entry| entry.kind != entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(
        pending.timers.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![0, 1]
    );
    pending.retain_entries(|index, _| index != 0);
    assert_eq!(pending.packet.entries.len(), 1);
    assert_eq!(pending.timers.len(), 1);
    assert!(matches!(
        pending.timers[0],
        (0, SentTimer::Find(q, _)) if q == FindQuery::from_tuple((7, 1, 1, 0))
    ));
}

#[test]
fn scheduled_packets_advance_only_after_send_and_retry_without_phase_loss() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 1,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 7, 1, 1, 0, &mut h.sampler).unwrap();
    h.tick().unwrap();
    assert!(h.m.offered[&key()].schedule.in_initial_wait());
    assert_eq!(h.m.offered[&key()].schedule.deadline(), None);
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    let queued = h.m.outbound.len();
    h.tick().unwrap();
    assert_eq!(h.m.outbound.len(), queued);
    let find = packet(
        vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        vec![],
    );
    h.receive(find, peer_a(), 1, false).unwrap();
    assert_eq!(h.m.outbound.len(), queued);
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert_eq!(h.m.offered[&key()].schedule.deadline(), None);
    h.outcomes
        .push_back(TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied));
    assert!(h.flush().is_err());
    assert!(h.m.offered[&key()].schedule.in_initial_wait());
    assert!(h.m.offered[&key()].schedule.deadline().is_some());
    assert_eq!(h.m.finds.values().find_map(|f| f.schedule).unwrap().sent, 0);
    h.advance_ms(500);
    h.tick().unwrap();
    let start = h.now;
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(start.saturating_add(MonoDuration::from_millis(1000).unwrap()))
    );
    assert_eq!(
        h.m.finds
            .values()
            .find_map(|f| f.schedule)
            .unwrap()
            .deadline,
        start.saturating_add(MonoDuration::from_millis(100).unwrap())
    );
    assert_eq!(h.m.finds.values().find_map(|f| f.schedule).unwrap().sent, 1);
}

#[test]
fn find_response_send_resets_timer_and_removes_stale_queued_periodic_offer() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    let find = || {
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
            vec![],
        )
    };
    h.advance_ms(800);
    h.receive(find(), peer_a(), 1, false).unwrap();
    let old_deadline = h.m.offered[&key()].schedule.deadline().unwrap();
    assert!(
        old_deadline
            < h.now
                .saturating_add(MonoDuration::from_millis(300).unwrap())
    );
    h.advance_ms(300);
    h.tick().unwrap();
    assert_eq!(h.m.outbound.len(), 1);
    assert_eq!(h.m.outbound[0].packet.entries.len(), 2);
    h.flush().unwrap();
    assert!(h.m.outbound.is_empty());
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries.len(), 1);
    assert!(h.pop_tx().is_none());
    let expected_deadline = h.m.offered[&key()].schedule.deadline();
    h.receive(find(), peer_a(), 2, false).unwrap();
    h.advance_ms(100);
    h.flush().unwrap();
    assert_eq!(h.m.offered[&key()].schedule.deadline(), expected_deadline);
}

#[test]
fn queue_exhaustion_keeps_due_offer_and_delayed_response_for_retry() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    let deadline = h.m.offered[&key()].schedule.deadline();
    let generation = h.m.offered[&key()].generation;
    h.m.delayed.push_back((
        MonoTime::ZERO,
        Delayed::Offer(key(), generation, peer_a(), false),
    ));
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(h.m.delayed.len(), 1);
    assert_eq!(h.m.offered[&key()].schedule.deadline(), deadline);
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert!(
        h.m.next_delay(h.now, MonoDuration::from_secs(1).unwrap()) > MonoDuration::ZERO,
        "full send queue must wait for writable readiness, not overdue response"
    );
    h.flush().unwrap();
    h.tick().unwrap();
    assert!(h.m.delayed.is_empty());
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(
            h.now
                .saturating_add(MonoDuration::from_millis(1000).unwrap())
        )
    );
    h.advance_ms(1001);
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert!(h.m.offered[&key()].schedule.due(h.now));
    h.flush().unwrap();
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(
            h.now
                .saturating_add(MonoDuration::from_millis(1000).unwrap())
        )
    );
}

#[test]
fn expired_registration_is_reclaimed_before_new_subscribe_between_ticks() {
    let mut h = Harness::provided(2);
    for counter in [3, 4] {
        let mut pkt = subscribe();
        pkt.entries[0].tail[1] = counter;
        h.receive(pkt, peer_a(), u16::from(counter), false).unwrap();
        let _ = h.pop_tx();
        while h.m.next_event().is_some() {}
    }
    h.m.provided
        .get_mut(&(key(), 1, peer_a(), 3))
        .unwrap()
        .lease = Lease::Expired;
    let mut pkt = subscribe();
    pkt.entries[0].tail[1] = 5;
    h.receive(pkt, peer_a(), 5, false).unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(ack_pkt.entries[0].ttl, 3);
    assert_eq!(h.m.provided.len(), 2);
    assert!(!h.m.provided.contains_key(&(key(), 1, peer_a(), 3)));
    assert!(h.m.provided.contains_key(&(key(), 1, peer_a(), 5)));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
}

#[test]
fn expiry_event_pressure_preserves_record_until_cleanup_can_be_reported() {
    let mut h = Harness::provided(1);
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let _ = h.pop_tx();
    h.m.provided
        .get_mut(&(key(), 1, peer_a(), 3))
        .unwrap()
        .lease = Lease::Expired;
    assert_eq!(
        h.m.remove_inactive_provider_subscriptions(h.now),
        Err(SdError::ResourceExhausted)
    );
    assert_eq!(h.m.provided.len(), 1);
    while h.m.next_event().is_some() {}
    h.m.remove_inactive_provider_subscriptions(h.now).unwrap();
    assert!(h.m.provided.is_empty());
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
}

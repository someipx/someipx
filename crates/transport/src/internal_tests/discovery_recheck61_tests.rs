use super::*;
fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}
pub(super) fn engine() -> (DiscoveryEngine, super::test_peer::Peer) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let (mut engine, peer) = super::test_peer::Peer::engine(peer, 32);
    engine
        .provide(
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
    (engine, peer)
}
pub(super) fn subscribe() -> Packet {
    let mut entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    entry.first_count = 1;
    Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    }
}
#[test]
fn declared_static_peer_is_overridden_only_by_admission_and_never_restored_by_protocol_loss() {
    let (mut engine, peer) = engine();
    let logical = peer.local_addr().unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    engine.configure_static_subscribers([(key(), 1, logical, 41)]);
    assert!(engine.static_subscriber_active(key(), 1, logical));
    let mut invalid = subscribe();
    invalid.entries[0].first_option = 255;
    engine.receive(invalid, logical, 1, false).unwrap();
    assert!(
        engine.static_subscriber_active(key(), 1, logical),
        "NACK cannot supersede an implicit relationship"
    );
    engine
        .receive(subscribe(), other.local_addr().unwrap(), 1, false)
        .unwrap();
    assert_eq!(
        engine.static_subscribers.len(),
        1,
        "unknown peers never allocate association history"
    );
    assert!(engine.static_subscriber_active(key(), 1, logical));
    let mut pair = subscribe();
    let mut stop = pair.entries[0].clone();
    stop.ttl = 0;
    pair.entries.push(stop);
    engine.receive(pair, logical, 2, false).unwrap();
    assert!(
        !engine.static_subscriber_active(key(), 1, logical),
        "admission followed by Stop in the same datagram still supersedes static delivery"
    );
    engine.configure_static_subscribers([(key(), 1, logical, 41)]);
    engine.withdraw(key()).unwrap();
    assert!(
        !engine.static_subscriber_active(key(), 1, logical),
        "provider withdrawal does not recreate unchanged configuration"
    );
    engine
        .provide(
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
    let mut expiring = subscribe();
    expiring.entries[0].ttl = 1;
    engine.receive(expiring, logical, 3, false).unwrap();
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert!(!engine.static_subscriber_active(key(), 1, logical));
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: vec![],
            },
            logical,
            1,
            false,
        )
        .unwrap();
    assert!(!engine.static_subscriber_active(key(), 1, logical));
    engine.configure_static_subscribers([]);
    assert!(engine.static_subscribers.is_empty());
    engine.configure_static_subscribers([(key(), 1, logical, 42)]);
    assert!(
        engine.static_subscriber_active(key(), 1, logical),
        "a complete new configuration lifetime can establish static delivery again"
    );
    engine.configure_static_subscribers([]);
    engine.receive(subscribe(), logical, 2, false).unwrap();
    engine.configure_static_subscribers([(key(), 1, logical, 43)]);
    assert!(
        !engine.static_subscriber_active(key(), 1, logical),
        "a newly declared static row cannot displace a currently valid SD registration"
    );
}
#[test]
fn first_offer_uses_exact_minor_but_followups_and_stop_use_instance_identity() {
    for any in [false, true] {
        let (mut engine, peer) = engine();
        engine.find(0x1234, 1, 1, 2).unwrap();
        if any {
            engine.find(0x1234, 1, 1, u32::MAX).unwrap();
        }
        let offer = |minor, ttl| {
            let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, minor, ttl);
            entry.first_count = 1;
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![entry],
                options: vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
            }
        };
        engine
            .receive(offer(3, 30), peer.local_addr().unwrap(), 1, false)
            .unwrap();
        if any {
            assert_eq!(engine.remote[&key()].minor, 3);
            assert!(matches!(engine.next_event(), Some(Event::Available(_))));
        } else {
            assert!(
                engine.remote.is_empty(),
                "00826: a higher but different initial minor is not an exact SD selector match"
            );
            assert!(engine.next_event().is_none());
            engine
                .receive(offer(2, 1), peer.local_addr().unwrap(), 2, false)
                .unwrap();
            assert_eq!(engine.remote[&key()].minor, 2);
            assert!(matches!(engine.next_event(), Some(Event::Available(_))));
        }
        engine.origin -= Duration::from_millis(500);
        engine
            .receive(offer(3, 5), peer.local_addr().unwrap(), 3, false)
            .unwrap();
        assert_eq!(engine.remote[&key()].minor, 3);
        if !any {
            assert!(matches!(engine.next_event(), Some(Event::Available(_))));
        }
        engine.origin -= Duration::from_millis(501);
        assert!(engine.remote[&key()].lease.valid(engine.now()));
        engine
            .receive(offer(1, 7), peer.local_addr().unwrap(), 4, false)
            .unwrap();
        assert_eq!(engine.remote[&key()].minor, 1);
        assert!(matches!(engine.next_event(), Some(Event::Available(_))));
        engine
            .receive(offer(99, 0), peer.local_addr().unwrap(), 5, false)
            .unwrap();
        assert!(
            engine.remote.is_empty(),
            "00827: StopOffer identity excludes Minor Version"
        );
        assert!(matches!(
            engine.next_event(),
            Some(Event::Unavailable { .. })
        ));
    }
}
#[test]
fn configuration_options_are_supported_without_becoming_business_endpoints() {
    let (mut engine, peer) = engine();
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
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry.clone()],
            options,
        };
        let accepted = DiscoveryEngine::entry_options(&packet, &entry).unwrap();
        assert_eq!(
            accepted,
            if kind == entry_type::OFFER_SERVICE {
                vec![endpoint]
            } else {
                vec![]
            }
        );
        let mut invalid = packet;
        invalid.options[0].data.pop();
        assert_eq!(
            DiscoveryEngine::entry_options(&invalid, &entry),
            Err(WireError::InvalidOption)
        );
    }
    let mut request = subscribe();
    request.entries[0].first_count += 1;
    request.options.push(config);
    engine
        .receive(request, peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert!(engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: peer.local_addr().unwrap(),
        counter: 3,
        generation: 1
    }));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { .. })
    ));
}
#[test]
fn multicast_threshold_uses_distinct_client_destinations_and_tracks_removal_expiry_and_reboot() {
    let (mut engine, first) = engine();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    let third = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
    engine.set_multicast(key(), 1, server, 2).unwrap();
    let request = |port, counter, ttl| {
        let mut packet = subscribe();
        packet.entries[0].tail[1] = counter;
        packet.entries[0].ttl = ttl;
        packet.options = vec![OptionValue::ipv4([127, 0, 0, 1], port, false, false)];
        packet
    };
    let destinations = |engine: &DiscoveryEngine| -> HashSet<_> {
        engine
            .subscribers(key(), 1)
            .into_iter()
            .flat_map(|(_, options)| options)
            .filter_map(|option| option.endpoint().ok())
            .collect()
    };
    engine
        .receive(request(30510, 3, 30), first.local_addr().unwrap(), 1, false)
        .unwrap();
    let mut bytes = [0; 2048];
    let (n, _) = first.recv_from(&mut bytes).unwrap();
    let ack = Packet::decode(
        &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(
        ack.options[0].endpoint().unwrap(),
        (server.ip(), server.port(), 17),
        "clients learn the multicast endpoint before the threshold is crossed"
    );
    assert_eq!(
        destinations(&engine),
        HashSet::from([("127.0.0.1".parse().unwrap(), 30510, 17)])
    );
    engine
        .receive(request(30510, 4, 30), first.local_addr().unwrap(), 2, false)
        .unwrap();
    assert_eq!(
        destinations(&engine).len(),
        1,
        "another Counter for the same UDP destination does not add a client"
    );
    assert!(
        destinations(&engine)
            .iter()
            .all(|(ip, _, _)| !ip.is_multicast())
    );
    engine.max_objects = engine.provided.len();
    engine
        .receive(request(30519, 9, 30), first.local_addr().unwrap(), 3, false)
        .unwrap();
    assert!(
        !engine
            .provided
            .contains_key(&(key(), 1, first.local_addr().unwrap(), 9)),
        "a resource-rejected distinct destination cannot contribute to the threshold"
    );
    assert!(
        destinations(&engine)
            .iter()
            .all(|(ip, _, _)| !ip.is_multicast())
    );
    engine.max_objects = 32;
    engine
        .receive(request(30511, 3, 1), second.local_addr().unwrap(), 1, false)
        .unwrap();
    assert_eq!(
        destinations(&engine),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    engine
        .receive(request(30511, 3, 30), third.local_addr().unwrap(), 1, false)
        .unwrap();
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert_eq!(
        destinations(&engine),
        HashSet::from([(server.ip(), server.port(), 17)]),
        "same target remains registered by another client"
    );
    engine
        .receive(request(30511, 3, 0), third.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(
        destinations(&engine)
            .iter()
            .all(|(ip, _, _)| !ip.is_multicast())
    );
    engine
        .receive(request(30512, 3, 30), third.local_addr().unwrap(), 3, false)
        .unwrap();
    assert_eq!(
        destinations(&engine),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: vec![],
            },
            third.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    assert!(
        destinations(&engine)
            .iter()
            .all(|(ip, _, _)| !ip.is_multicast())
    );
    engine.set_multicast(key(), 1, server, 0).unwrap();
    engine
        .receive(
            request(30513, 3, 30),
            second.local_addr().unwrap(),
            2,
            false,
        )
        .unwrap();
    assert_eq!(destinations(&engine).len(), 2);
    assert!(
        destinations(&engine)
            .iter()
            .all(|(ip, _, _)| !ip.is_multicast())
    );
    engine.set_multicast(key(), 1, server, 1).unwrap();
    assert_eq!(
        destinations(&engine),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
}
#[test]
fn client_multicast_regular_delivery_keeps_the_unicast_initial_endpoint() {
    let (mut engine, peer) = engine();
    engine
        .set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 0)
        .unwrap();
    engine.set_allowed_subscriber_addresses(BTreeSet::from(["239.1.2.4".parse().unwrap()]));
    let mut packet = subscribe();
    packet.entries[0].first_count = 3;
    packet
        .options
        .push(OptionValue::ipv4([239, 1, 2, 4], 30503, false, true));
    packet
        .options
        .push(OptionValue::ipv4([127, 0, 0, 1], 30504, true, false));
    engine
        .receive(packet, peer.local_addr().unwrap(), 1, false)
        .unwrap();
    let targets = engine.subscribers(key(), 1)[0].1.clone();
    assert_eq!(targets.len(), 2);
    assert!(
        targets
            .iter()
            .any(|option| option.kind == option_type::IPV4_MULTICAST)
    );
    assert!(
        targets
            .iter()
            .any(|option| option.endpoint().unwrap().2 == 6)
    );
    assert!(
        matches!(engine.next_event(),Some(Event::Subscribed {endpoints,..})
        if endpoints.iter().any(|option| option.kind==option_type::IPV4_ENDPOINT && option.endpoint().unwrap().2==17))
    );
}
#[test]
fn adaptive_or_disabled_server_multicast_requires_udp_and_zero_threshold_ack_has_no_multicast() {
    for threshold in [0, 2, u32::MAX] {
        let (mut engine, peer) = engine();
        engine
            .set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), threshold)
            .unwrap();
        let mut packet = subscribe();
        packet.options = vec![OptionValue::ipv4([127, 0, 0, 1], 30501, true, false)];
        engine
            .receive(packet, peer.local_addr().unwrap(), 1, false)
            .unwrap();
        let mut bytes = [0; 2048];
        let (n, _) = peer.recv_from(&mut bytes).unwrap();
        let nack = Packet::decode(
            &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
            16,
            16,
        )
        .unwrap();
        assert_eq!(nack.entries[0].ttl, 0);
        engine
            .receive(subscribe(), peer.local_addr().unwrap(), 2, false)
            .unwrap();
        let (n, _) = peer.recv_from(&mut bytes).unwrap();
        let ack = Packet::decode(
            &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
            16,
            16,
        )
        .unwrap();
        assert_eq!(ack.entries[0].ttl, 3);
        assert_eq!(ack.options.len(), usize::from(threshold != 0));
    }
}
#[test]
fn missing_request_response_delay_sends_multicast_offer_subscription_immediately() {
    let (mut engine, peer) = engine();
    assert_eq!(engine.subscription_response_range, (0, 0));
    engine.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: peer.local_addr().unwrap(),
            endpoints: subscribe().options,
            lease: Lease::from_ttl(engine.now(), 3).unwrap(),
            multicast_offer: true,
        },
    );
    engine
        .subscribe(key(), 1, 3, 3, subscribe().options)
        .unwrap();
    assert!(engine.delayed.is_empty());
    let mut bytes = [0; 512];
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let sent = Packet::decode(
        &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(sent.entries.len(), 1);
    assert_eq!(sent.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert!(engine.wanted[&(key(), 1)].sent_once);
}
#[test]
fn passive_find_retains_intent_accepts_offer_and_never_searches_on_ttl_expiry() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    engine.find(0x1234, 1, 1, 0).unwrap();
    assert!(engine.find_schedule.is_empty());
    engine.configure_find(Some((0, 0, 100, 1))).unwrap();
    engine.tick().unwrap();
    assert!(engine.outbound.iter().any(|pending| {
        pending
            .packet
            .entries
            .iter()
            .any(|entry| entry.kind == entry_type::FIND_SERVICE)
    }));
    engine.configure_find(None).unwrap();
    assert!(engine.find_schedule.is_empty());
    assert!(!engine.outbound.iter().any(|pending| {
        pending
            .packet
            .entries
            .iter()
            .any(|entry| entry.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(engine.finds, vec![(0x1234, 1, 1, 0)]);
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
    offer.first_count = 1;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![offer],
                options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            },
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    assert!(matches!(engine.next_event(), Some(Event::Available(_))));
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unavailable { .. })
    ));
    assert!(engine.find_schedule.is_empty());
    assert!(!engine.outbound.iter().any(|pending| {
        pending
            .packet
            .entries
            .iter()
            .any(|entry| entry.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(engine.finds, vec![(0x1234, 1, 1, 0)]);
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
            (1, SentTimer::Offer(key(), OfferTrigger::Scheduled)),
            (2, SentTimer::Find((7, 1, 1, 0), (0, 0, 100, 1))),
        ],
    };
    pending.retain_entries(|_, entry| entry.kind != entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(
        pending
            .timers
            .iter()
            .map(|(index, _)| *index)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    pending.retain_entries(|index, _| index != 0);
    assert_eq!(pending.packet.entries.len(), 1);
    assert_eq!(pending.timers.len(), 1);
    assert!(matches!(
        pending.timers[0],
        (0, SentTimer::Find((7, 1, 1, 0), _))
    ));
}
// The scheduler timestamps the send inside flush, not after it returns.
fn flush_and_check_cyclic_offer_deadline(engine: &mut DiscoveryEngine) {
    let start = engine.now();
    engine.flush_outbound().unwrap();
    let deadline = engine.offered[&key()].schedule.deadline().unwrap();
    assert!((start + 1000..=engine.now() + 1000).contains(&deadline));
}
#[test]
fn scheduled_packets_advance_only_after_send_and_retry_without_phase_loss() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    engine.configure_find(Some((0, 0, 100, 1))).unwrap();
    engine.find(7, 1, 1, 0).unwrap();
    engine.tick().unwrap();
    assert!(engine.offered[&key()].schedule.in_initial_wait());
    assert_eq!(engine.offered[&key()].schedule.deadline(), None);
    assert!(engine.find_schedule.is_empty());
    let queued = engine.outbound.len();
    engine.tick().unwrap();
    assert_eq!(engine.outbound.len(), queued);
    let find = Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        options: vec![],
    };
    engine
        .receive(find, peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert_eq!(
        engine.outbound.len(),
        queued,
        "queued first Offer is still Initial Wait"
    );
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.flush_outbound().unwrap();
    assert_eq!(engine.offered[&key()].schedule.deadline(), None);
    engine
        .send_failures
        .push_back(io::ErrorKind::PermissionDenied);
    assert!(engine.flush_outbound().is_err());
    assert!(engine.offered[&key()].schedule.in_initial_wait());
    assert!(engine.offered[&key()].schedule.deadline().is_some());
    assert_eq!(engine.find_schedule.values().next().unwrap().1, 0);
    engine.origin -= Duration::from_millis(500);
    engine.tick().unwrap();
    let start = engine.now();
    engine.flush_outbound().unwrap();
    let end = engine.now();
    assert!(
        (start + 1000..=end + 1000).contains(&engine.offered[&key()].schedule.deadline().unwrap())
    );
    assert!((start + 100..=end + 100).contains(&engine.find_schedule.values().next().unwrap().0));
    assert_eq!(engine.find_schedule.values().next().unwrap().1, 1);
}
#[test]
fn find_response_send_resets_timer_and_removes_stale_queued_periodic_offer() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    response(&peer); // consume the already-sent initial multicast Offer
    engine.nonblocking = true;
    let find = || Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        options: vec![],
    };
    engine.origin -= Duration::from_millis(800);
    engine
        .receive(find(), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    let old_deadline = engine.offered[&key()].schedule.deadline().unwrap();
    assert!(
        old_deadline < engine.now() + 300,
        "enqueue does not reset timer"
    );
    engine.origin -= Duration::from_millis(300);
    // The half-cycle Find response shares its multicast packet with the
    // periodic Offer; only one Entry must reach the wire.
    engine.tick().unwrap();
    assert_eq!(engine.outbound.len(), 1);
    assert_eq!(engine.outbound[0].packet.entries.len(), 2);
    flush_and_check_cyclic_offer_deadline(&mut engine);
    assert!(engine.outbound.is_empty());
    let mut bytes = [0; 2048];
    let (_, packet) = response(&peer);
    assert_eq!(packet.entries.len(), 1); // The one multicast Find response.
    peer.set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    assert!(
        peer.recv_from(&mut bytes).is_err(),
        "superseded multicast periodic Offer was not sent"
    );
    let expected_deadline = engine.offered[&key()].schedule.deadline();
    engine
        .receive(find(), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    engine.origin -= Duration::from_millis(100);
    engine.flush_outbound().unwrap();
    assert_eq!(
        engine.offered[&key()].schedule.deadline(),
        expected_deadline,
        "unicast Find response before half-cycle must not reset multicast cyclic timer"
    );
}
#[test]
fn queue_exhaustion_keeps_due_offer_and_delayed_response_for_retry() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    engine.nonblocking = true;
    engine.max_objects = 1;
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    let deadline = engine.offered[&key()].schedule.deadline();
    engine
        .delayed
        .push_back((0, Delayed::Offer(key(), peer.local_addr().unwrap(), false)));
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert_eq!(engine.delayed.len(), 1);
    assert_eq!(engine.offered[&key()].schedule.deadline(), deadline);
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.flush_outbound().unwrap();
    assert!(
        engine.next_delay(Duration::from_secs(1)) > Duration::ZERO,
        "full send queue must wait for writable readiness, not the overdue response"
    );
    engine.flush_outbound().unwrap();
    engine.tick().unwrap();
    assert!(engine.delayed.is_empty());
    flush_and_check_cyclic_offer_deadline(&mut engine);
    engine.origin -= Duration::from_millis(1001);
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert!(engine.offered[&key()].schedule.due(engine.now()));
    engine.flush_outbound().unwrap();
    engine.tick().unwrap();
    flush_and_check_cyclic_offer_deadline(&mut engine);
}
#[test]
fn unusable_offer_neither_updates_cache_nor_renews_lease() {
    let (mut engine, peer) = engine();
    engine.find(0x1234, 1, 1, 0).unwrap();
    engine.set_offer_validator(Box::new(|_, options| {
        options.iter().any(|option| {
            option
                .endpoint()
                .is_ok_and(|(_, _, protocol)| protocol == ip_protocol::UDP)
        })
    }));
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let packet = |entry, tcp| Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, tcp, false)],
    };
    let address = peer.local_addr().unwrap();
    engine
        .receive(packet(offer.clone(), true), address, 1, false)
        .unwrap();
    assert!(!engine.remote.contains_key(&key()));
    assert!(engine.next_event().is_none());
    engine
        .receive(packet(offer.clone(), false), address, 2, false)
        .unwrap();
    assert!(matches!(engine.next_event(), Some(Event::Available(_))));
    let lease = engine.remote[&key()].lease;
    let endpoints = engine.remote[&key()].endpoints.clone();
    engine.origin -= Duration::from_millis(50);
    offer.ttl = 30;
    engine
        .receive(packet(offer.clone(), true), address, 3, false)
        .unwrap();
    assert_eq!(engine.remote[&key()].lease, lease);
    assert_eq!(engine.remote[&key()].endpoints, endpoints);
    assert!(engine.next_event().is_none());
    // StopOffer must still withdraw the cached service even when its
    // endpoint set does not satisfy the current application requirements.
    offer.ttl = 0;
    engine
        .receive(packet(offer, true), address, 4, false)
        .unwrap();
    assert!(!engine.remote.contains_key(&key()));
}

#[test]
fn expired_registration_is_reclaimed_before_new_subscribe_between_ticks() {
    let (mut engine, peer) = engine();
    engine.max_objects = 2;
    let address = peer.local_addr().unwrap();
    let mut bytes = [0; 512];
    for counter in [3, 4] {
        let mut packet = subscribe();
        packet.entries[0].tail[1] = counter;
        engine
            .receive(packet, address, u16::from(counter), false)
            .unwrap();
        peer.recv_from(&mut bytes).unwrap();
        while engine.next_event().is_some() {}
    }
    engine
        .provided
        .get_mut(&(key(), 1, address, 3))
        .unwrap()
        .validity
        .0
        .lease
        .set(Lease::Expired);
    let mut packet = subscribe();
    packet.entries[0].tail[1] = 5;
    engine.receive(packet, address, 5, false).unwrap();
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let ack = Packet::decode(
        &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        2,
        2,
    )
    .unwrap();
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(engine.provided.len(), 2);
    assert!(!engine.provided.contains_key(&(key(), 1, address, 3)));
    assert!(engine.provided.contains_key(&(key(), 1, address, 5)));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unsubscribed { .. })
    ));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { .. })
    ));
}

#[test]
fn expiry_event_pressure_preserves_record_until_cleanup_can_be_reported() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    let mut bytes = [0; 512];
    peer.recv_from(&mut bytes).unwrap();
    engine
        .provided
        .get_mut(&(key(), 1, address, 3))
        .unwrap()
        .validity
        .0
        .lease
        .set(Lease::Expired);
    assert!(matches!(
        engine.remove_inactive_provider_subscriptions(engine.now()),
        Err(Error::ResourceExhausted)
    ));
    assert_eq!(engine.provided.len(), 1);
    while engine.next_event().is_some() {}
    engine
        .remove_inactive_provider_subscriptions(engine.now())
        .unwrap();
    assert!(engine.provided.is_empty());
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unsubscribed { .. })
    ));
}

#[test]
fn changed_offer_cannot_commit_without_availability_event_capacity() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    engine.find(0x1234, 1, 1, 0).unwrap();
    engine.emit(lost_event(key())).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let packet = Packet {
        reboot: true,
        unicast: true,
        entries: vec![offer],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    };
    assert!(matches!(
        engine.receive(packet.clone(), peer.local_addr().unwrap(), 1, false),
        Err(Error::ResourceExhausted)
    ));
    assert!(!engine.remote.contains_key(&key()));
    while engine.next_event().is_some() {}
    engine
        .receive(packet, peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(engine.remote.contains_key(&key()));
    assert!(matches!(engine.next_event(), Some(Event::Available(_))));
}

#[test]
fn multicast_ack_resource_failure_cannot_publish_half_an_active_subscription() {
    let (mut engine, peer) = engine();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![offer],
                options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            },
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    while engine.next_event().is_some() {}
    engine
        .subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
        )
        .unwrap();
    while engine.next_event().is_some() {}
    engine.max_objects = 1;
    let mut ack =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3).unwrap();
    ack.first_count = 1;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![ack],
                options: vec![OptionValue::ipv4([239, 1, 2, 3], 30502, false, true)],
            },
            peer.local_addr().unwrap(),
            2,
            false,
        )
        .unwrap();
    assert_eq!(
        engine.wanted[&(key(), 1)].state,
        SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity)
    );
    assert_eq!(engine.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity),
            ..
        })
    ));
    assert!(engine.next_event().is_none());
}

#[test]
fn failed_post_ack_initial_retries_at_deadline_without_client_renewal() {
    let (mut engine, peer) = engine();
    engine.configure_retry(40, 0).unwrap();
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { initial: true, .. })
    ));
    engine.retry_initial_value(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1,
    });
    let deadline = engine.provided[&(key(), 1, address, 3)]
        .initial_retry_at
        .unwrap();
    assert!(engine.next_delay(Duration::from_secs(10)) <= Duration::from_millis(40));
    engine.tick().unwrap();
    assert!(engine.next_event().is_none());
    engine.origin -= Duration::from_millis(45);
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
    assert_eq!(
        engine.provided[&(key(), 1, address, 3)].initial_retry_at,
        None
    );
    assert!(engine.now() >= deadline);
    engine.tick().unwrap();
    assert!(engine.next_event().is_none());
}

#[test]
fn initial_retry_is_cancelled_by_expiry_or_withdrawal_and_never_creates_registration() {
    for withdraw in [false, true] {
        let (mut engine, peer) = engine();
        engine.configure_retry(40, 0).unwrap();
        let address = peer.local_addr().unwrap();
        engine.receive(subscribe(), address, 1, false).unwrap();
        while engine.next_event().is_some() {}
        engine.retry_initial_value(ProviderRegistration {
            key: key(),
            group: 1,
            peer: address,
            counter: 3,
            generation: 1,
        });
        if withdraw {
            engine.withdraw(key()).unwrap();
        } else {
            engine
                .provided
                .get_mut(&(key(), 1, address, 3))
                .unwrap()
                .validity
                .0
                .lease
                .set(Lease::Expired);
        }
        engine.origin -= Duration::from_millis(45);
        engine.tick().unwrap();
        while let Some(event) = engine.next_event() {
            assert!(!matches!(
                event,
                Event::Subscribed { initial: true, .. } | Event::InitialValueRetry { .. }
            ));
        }
        assert!(engine.provided.is_empty());
        engine.retry_initial_value(ProviderRegistration {
            key: key(),
            group: 1,
            peer: address,
            counter: 3,
            generation: 1,
        });
        assert!(engine.provided.is_empty());
    }
}

#[test]
fn renewal_keeps_only_failed_initial_retry_and_event_pressure_does_not_lose_it() {
    let (mut engine, peer) = engine();
    engine.configure_retry(40, 0).unwrap();
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    while engine.next_event().is_some() {}
    assert!(engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1
    }));
    assert!(!engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 4,
        generation: 1
    }));
    engine.retry_initial_value(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1,
    });
    let deadline = engine.provided[&(key(), 1, address, 3)].initial_retry_at;
    engine.receive(subscribe(), address, 2, false).unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { initial: false, .. })
    ));
    assert_eq!(
        engine.provided[&(key(), 1, address, 3)].initial_retry_at,
        deadline
    );
    engine.max_objects = 1;
    engine.emit(lost_event(key())).unwrap();
    engine.origin -= Duration::from_millis(45);
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert_eq!(
        engine.provided[&(key(), 1, address, 3)].initial_retry_at,
        deadline
    );
    while engine.next_event().is_some() {}
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
}

#[test]
fn provider_event_waits_for_actual_ack_transmission() {
    let (mut engine, peer) = engine();
    // Async receive batches queue ACKs; no flush has happened at this point.
    engine.nonblocking = true;
    engine
        .receive(subscribe(), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert!(
        engine.next_event().is_none(),
        "PRS_SOMEIPSD_00464: no initial before queued ACK is sent"
    );
    engine.flush_outbound().unwrap();
    let mut bytes = [0; 512];
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(bytes[24], entry_type::SUBSCRIBE_EVENTGROUP_ACK);
    assert!(n >= 44);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { initial: true, .. })
    ));
}
#[test]
fn failed_ack_send_never_publishes_initial_and_retry_still_owes_it() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    engine
        .receive(subscribe(), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.flush_outbound().is_err());
    assert!(engine.next_event().is_none());
    assert_eq!(engine.outbound.len(), 1);
    assert_eq!(engine.peers[&peer.local_addr().unwrap()].send.next, 1);
    engine.origin -= Duration::from_millis(60);
    engine.flush_outbound().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { initial: true, .. })
    ));
}
#[test]
fn flush_batch_limit_keeps_later_provider_events_deferred_and_bounded() {
    let (mut engine, _) = engine();
    engine.max_objects = 64;
    engine.nonblocking = true;
    let mut peers = vec![];
    for _ in 0..40 {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        engine
            .receive(subscribe(), peer.local_addr().unwrap(), 1, false)
            .unwrap();
        peers.push(peer);
    }
    assert_eq!(engine.deferred_events(), 40);
    assert!(engine.events.is_empty());
    engine.flush_outbound().unwrap();
    assert_eq!(engine.events.len(), 32);
    assert_eq!(engine.deferred_events(), 8);
    while engine.next_event().is_some() {}
    engine.flush_outbound().unwrap();
    assert_eq!(engine.events.len(), 8);
    assert_eq!(engine.deferred_events(), 0);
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
            let (mut engine, peer) = engine();
            engine.tick().unwrap();
            let mut b = [0; 512];
            peer.recv_from(&mut b).unwrap();
            let mut packet = subscribe();
            packet.entries[0].kind = kind;
            match unknown {
                0 => packet.entries[0].service = 0x4321,
                1 => packet.entries[0].instance = 2,
                2 => packet.entries[0].major = 2,
                _ => packet.entries[0].tail[3] = 2,
            }
            engine
                .receive(packet, peer.local_addr().unwrap(), 1, false)
                .unwrap();
            if kind == entry_type::SUBSCRIBE_EVENTGROUP {
                let (n, _) = peer.recv_from(&mut b).unwrap();
                assert_eq!(b[24], 7);
                assert_eq!(&b[33..36], &[0, 0, 0]);
                assert!(n >= 44);
            } else {
                assert!(peer.recv_from(&mut b).is_err());
            }
            assert!(engine.provided.is_empty());
            assert!(engine.remote.is_empty());
            assert!(engine.events.is_empty());
        }
    }
    // Both runs, all four endpoint types, malformed lengths/unknown mandatory
    // and ignored optional/SD types follow the same role checks.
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
            let p = Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: vec![option.clone()],
            };
            assert!(DiscoveryEngine::entry_options(&p, &e).unwrap().is_empty());
        }
    }
}
#[test]
fn readiness_and_subscription_or_event_capacity_failures_nack() {
    for reason in [0, 1, 2] {
        let (mut engine, peer) = engine();
        if reason == 0 {
            engine.set_subscription_validator(Box::new(|_, _, _| None));
        }
        if reason == 1 {
            engine.max_objects = 1;
            engine
                .receive(subscribe(), peer.local_addr().unwrap(), 1, false)
                .unwrap();
            while engine.next_event().is_some() {}
            let mut b = [0; 512];
            peer.recv_from(&mut b).unwrap();
        }
        if reason == 2 {
            engine.max_objects = 1;
            engine.emit(lost_event(key())).unwrap();
        }
        let mut p = subscribe();
        p.entries[0].tail[1] = 4;
        engine
            .receive(p, peer.local_addr().unwrap(), 2, false)
            .unwrap();
        let mut b = [0; 512];
        let (n, _) = peer.recv_from(&mut b).unwrap();
        assert!(n >= 44);
        assert_eq!(b[24], 7);
        assert_eq!(&b[33..36], &[0, 0, 0]);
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
            DiscoveryEngine::entry_options(&p, &p.entries[0]),
            Err(WireError::InvalidOption)
        );
    }
    let mut p = subscribe();
    p.options.push(p.options[0].clone());
    p.entries[0].second_option = 1;
    p.entries[0].second_count = 1;
    assert_eq!(
        DiscoveryEngine::entry_options(&p, &p.entries[0])
            .unwrap()
            .len(),
        1
    );
    p.options[1] = OptionValue::ipv4([127, 0, 0, 1], 30502, true, false);
    assert_eq!(
        DiscoveryEngine::entry_options(&p, &p.entries[0])
            .unwrap()
            .len(),
        2
    );
}
#[test]
fn subscription_creation_failure_can_retry_without_partial_endpoint_merging() {
    for pressure in 0..3 {
        let (mut engine, peer) = engine();
        engine.nonblocking = true;
        engine.max_objects = 1;
        if pressure == 2 {
            engine.configure_subscription_response_delay(1, 1).unwrap();
        }
        let address = peer.local_addr().unwrap();
        engine.remote.insert(
            key(),
            RemoteService {
                key: key(),
                minor: 0,
                peer: address,
                endpoints: subscribe().options,
                lease: Lease::from_ttl(engine.now(), 3).unwrap(),
                multicast_offer: pressure == 2,
            },
        );
        match pressure {
            0 => engine.emit(lost_event(key())).unwrap(),
            1 => engine
                .send(
                    vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
                    vec![],
                    address,
                )
                .unwrap(),
            _ => engine
                .delayed
                .push_back((0, Delayed::Offer(key(), address, false))),
        }
        assert!(
            engine
                .subscribe(key(), 1, 3, 3, subscribe().options)
                .is_err()
        );
        assert!(!engine.has_subscription(key(), 1));
        engine.events.clear();
        engine.outbound.clear();
        engine.delayed.clear();
        engine
            .subscribe(key(), 1, 3, 3, subscribe().options)
            .unwrap();
        let original = engine.wanted[&(key(), 1)].endpoints.clone();
        assert!(
            engine
                .subscribe(
                    key(),
                    1,
                    4,
                    3,
                    vec![OptionValue::ipv4([127, 0, 0, 1], 30502, true, false)]
                )
                .is_err()
        );
        assert_eq!(engine.wanted[&(key(), 1)].endpoints, original);
        assert_eq!(engine.wanted[&(key(), 1)].counter, 3);
    }
}
#[test]
fn unsubscribe_cancels_blocked_subscribe_without_discarding_other_entries() {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    engine.nonblocking = true;
    engine.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: address,
            endpoints: subscribe().options,
            lease: Lease::from_ttl(engine.now(), 3).unwrap(),
            multicast_offer: false,
        },
    );
    engine
        .subscribe(key(), 1, 3, 3, subscribe().options)
        .unwrap();
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1)],
            vec![],
            address,
        )
        .unwrap();
    engine.unsubscribe(key(), 1).unwrap();
    engine.flush_outbound().unwrap();
    let (_, p) = response(&peer);
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.entries[0].kind, entry_type::FIND_SERVICE);
    assert_eq!(p.entries[1].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(p.entries[1].ttl, 0);
    assert!(!engine.has_subscription(key(), 1));
}
#[test]
fn fixed_server_multicast_needs_no_client_endpoint_and_ack_uses_server_address() {
    for client_multicast in [false, true] {
        for server_multicast in [false, true] {
            let (mut engine, peer) = engine();
            let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
            if server_multicast {
                engine.set_multicast(key(), 1, server, 1).unwrap();
            }
            let mut p = subscribe();
            p.options = if client_multicast {
                vec![OptionValue::ipv4([239, 9, 8, 7], 30503, false, true)]
            } else {
                vec![]
            };
            p.entries[0].first_count = p.options.len() as u8;
            engine
                .receive(p, peer.local_addr().unwrap(), 1, false)
                .unwrap();
            let (_, ack) = response(&peer);
            assert_eq!(ack.entries[0].ttl, if server_multicast { 3 } else { 0 });
            if server_multicast {
                assert_eq!(ack.options.len(), 1);
                assert_eq!(
                    ack.options[0].endpoint().unwrap(),
                    (server.ip(), server.port(), ip_protocol::UDP)
                );
                assert!(matches!(
                    engine.next_event(),
                    Some(Event::Subscribed { .. })
                ));
            } else {
                assert!(engine.provided.is_empty());
                assert!(ack.options.is_empty());
            }
        }
    }
}
#[test]
fn ipv6_multicast_ack_and_publication_preserve_the_ipv6_endpoint() {
    let peer = UdpSocket::bind("[::1]:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let address = peer.local_addr().unwrap();
    let reservation = UdpSocket::bind("[::1]:0").unwrap();
    let local = reservation.local_addr().unwrap();
    drop(reservation);
    let target = SocketAddr::new("ff02::114".parse().unwrap(), local.port());
    let mut engine = DiscoveryEngine::bind(local, target, 16).unwrap();
    engine
        .provide(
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
    engine.set_multicast(key(), 1, group, 1).unwrap();
    let mut p = subscribe();
    p.options = vec![OptionValue::ip(
        "::1".parse().unwrap(),
        address.port(),
        false,
        false,
    )];
    engine.receive(p, address, 1, false).unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(ack.options.len(), 1);
    assert_eq!(ack.options[0].data.len() + 3, 24);
    assert_eq!(
        ack.encode(1).unwrap().encode().unwrap().len(),
        MAX_ACK_REPLY_BYTES
    );
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(ack.options[0].kind, option_type::IPV6_MULTICAST);
    assert_eq!(
        ack.options[0].endpoint().unwrap(),
        (group.ip(), group.port(), ip_protocol::UDP)
    );
    let subscribers = engine.subscribers(key(), 1);
    assert_eq!(subscribers.len(), 1);
    assert_eq!(subscribers[0].1, ack.options);
    assert!(
        engine
            .set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 1)
            .is_err()
    );
}
#[test]
fn captured_write_validity_follows_renewal_and_every_registration_end_including_engine_drop() {
    for cause in 0..5 {
        let (mut engine, peer) = engine();
        let address = peer.local_addr().unwrap();
        engine.receive(subscribe(), address, 1, false).unwrap();
        response(&peer);
        let registration = engine.provided[&(key(), 1, address, 3)].registration;
        let validity = engine.provider_subscription_validity(registration).unwrap();
        assert!(validity.is_valid());
        engine.receive(subscribe(), address, 2, false).unwrap();
        response(&peer);
        assert!(Rc::ptr_eq(
            &validity.0,
            &engine
                .provider_subscription_validity(registration)
                .unwrap()
                .0
        ));
        match cause {
            0 => {
                let mut stop = subscribe();
                stop.entries[0].ttl = 0;
                engine.receive(stop, address, 3, false).unwrap();
            }
            1 => engine.provided[&registration.identity()]
                .validity
                .0
                .lease
                .set(Lease::Until(0)),
            2 => {
                engine
                    .receive(
                        Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![],
                            options: vec![],
                        },
                        address,
                        1,
                        false,
                    )
                    .unwrap();
            }
            3 => engine.withdraw(key()).unwrap(),
            _ => drop(engine),
        }
        assert!(
            !validity.is_valid(),
            "queued target must be invalid after end cause {cause}"
        );
    }
}
#[test]
fn asynchronous_target_failure_revokes_only_the_captured_registration_not_its_replacement_or_other_peer()
 {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    let old = engine.provided[&(key(), 1, address, 3)].registration;
    let old_failure = engine.provider_subscription_validity(old).unwrap();
    while engine.next_event().is_some() {}
    let mut replacement = subscribe();
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    engine.receive(replacement, address, 2, false).unwrap();
    response(&peer);
    let current = engine.provided[&(key(), 1, address, 3)].registration;
    let current_failure = engine.provider_subscription_validity(current).unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    engine
        .receive(subscribe(), other.local_addr().unwrap(), 1, false)
        .unwrap();
    let unrelated = engine.provided[&(key(), 1, other.local_addr().unwrap(), 3)].registration;
    old_failure.fail();
    assert!(!old_failure.is_valid());
    assert!(engine.provider_subscription_active(current));
    assert!(engine.provider_subscription_active(unrelated));
    current_failure.fail();
    assert!(!engine.provider_subscription_active(current));
    assert!(engine.provider_subscription_active(unrelated));
    assert_eq!(
        engine
            .subscribers(key(), 1)
            .iter()
            .map(|(registration, _)| *registration)
            .collect::<Vec<_>>(),
        vec![unrelated]
    );
    while engine.next_event().is_some() {}
    engine.tick().unwrap();
    assert!(!engine.provided.contains_key(&current.identity()));
    assert!(engine.provided.contains_key(&unrelated.identity()));
}
#[test]
fn an_acked_registration_ends_when_its_exact_connection_fails_even_if_a_replacement_is_ready() {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    let old_connection = Rc::new(Cell::new(true));
    let current = Rc::new(RefCell::new(old_connection.clone()));
    let source = current.clone();
    engine.set_subscription_validator(Box::new(move |_, _, _| {
        let connection = source.borrow().clone();
        connection
            .get()
            .then(|| Box::new(move || connection.get()) as SubscriptionLifetime)
    }));
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    let old = engine.provided[&(key(), 1, address, 3)].registration;
    while engine.next_event().is_some() {}
    engine.retry_initial_value(old);
    // Event/ordinary send capacity exhaustion does not break a connection.
    engine.max_objects = 1;
    engine.emit(lost_event(key())).unwrap();
    assert!(engine.provider_subscription_active(old));
    assert_eq!(engine.subscribers(key(), 1).len(), 1);
    old_connection.set(false);
    *current.borrow_mut() = Rc::new(Cell::new(true));
    // Immediate forwarding/initial guards reject the old association even
    // before a timer can reclaim its record under notification pressure.
    assert!(!engine.provider_subscription_active(old));
    assert!(engine.subscribers(key(), 1).is_empty());
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert!(engine.provided.contains_key(&old.identity()));
    while engine.next_event().is_some() {}
    engine.tick().unwrap();
    assert!(engine.provided.is_empty());
    while let Some(event) = engine.next_event() {
        assert!(!matches!(event, Event::InitialValueRetry { .. }));
    }
    engine.max_objects = 32;
    engine.receive(subscribe(), address, 2, false).unwrap();
    assert_eq!(response(&peer).1.entries[0].ttl, 3);
    let new = engine.provided[&(key(), 1, address, 3)].registration;
    assert_ne!(old, new);
    assert!(engine.provider_subscription_active(new));
    assert!(!engine.provider_subscription_active(old));
    engine.retry_initial_value(old);
    assert_eq!(engine.provided[&new.identity()].initial_retry_at, None);
}
#[test]
fn queued_ack_rechecks_connection_readiness_before_transmission() {
    let (mut engine, peer) = engine();
    let ready = std::rc::Rc::new(std::cell::Cell::new(true));
    let check = ready.clone();
    engine.set_subscription_validator(Box::new(move |_, _, _| {
        let check = check.clone();
        check
            .get()
            .then(|| Box::new(move || check.get()) as SubscriptionLifetime)
    }));
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    ready.set(false);
    engine.flush_outbound().unwrap();
    assert_eq!(response(&peer).1.entries[0].ttl, 0);
    assert!(!engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1
    }));
    assert!(
        engine.next_event().is_none(),
        "no initial value after association loss"
    );
}
#[test]
fn ack_capability_rejection_does_not_publish_multicast_or_active_state() {
    for multicast_supported in [false, true] {
        let (mut engine, peer) = engine();
        engine.find(0x1234, 1, 1, 0).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
        offer.first_count = 1;
        let mut p = subscribe();
        p.entries = vec![offer];
        let address = peer.local_addr().unwrap();
        engine.receive(p, address, 1, false).unwrap();
        while engine.next_event().is_some() {}
        engine.set_ack_validator(Box::new(move |_, _, options| {
            options.is_empty() || multicast_supported
        }));
        for (session, multicast) in [(2, true), (3, false)] {
            engine
                .subscribe(key(), 1, 3, 3, subscribe().options)
                .unwrap();
            while engine.next_event().is_some() {}
            let mut ack =
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3)
                    .unwrap();
            ack.first_count = u8::from(multicast);
            engine
                .receive(
                    Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![ack],
                        options: if multicast {
                            vec![OptionValue::ipv4([239, 1, 2, 3], 30502, false, true)]
                        } else {
                            vec![]
                        },
                    },
                    address,
                    session,
                    false,
                )
                .unwrap();
            let expected = if multicast && !multicast_supported {
                SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
            } else {
                SubscriptionState::Active
            };
            assert_eq!(engine.wanted[&(key(), 1)].state, expected);
            let mut endpoints = 0;
            while let Some(event) = engine.next_event() {
                match event {
                    Event::MulticastEndpoint { .. } => endpoints += 1,
                    Event::Subscription { state, .. } => assert_eq!(state, expected),
                    _ => panic!("unexpected ACK event"),
                }
            }
            assert_eq!(endpoints, usize::from(multicast && multicast_supported));
            engine.unsubscribe(key(), 1).unwrap();
            while engine.next_event().is_some() {}
        }
    }
}
#[test]
fn maximum_finite_retry_count_is_not_an_infinite_alias() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let (mut engine, peer) = super::test_peer::Peer::engine(peer, 16);
    engine.configure_retry(1, u32::MAX).unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0xffffff);
    offer.first_count = 1;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![offer],
                options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            },
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    engine
        .subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
        )
        .unwrap();
    let mut bytes = [0; 512];
    peer.recv_from(&mut bytes).unwrap();
    let wanted = engine.wanted.get_mut(&(key(), 1)).unwrap();
    wanted.retries = u32::MAX - 1;
    wanted.next_retry = Some(0);
    engine.tick().unwrap();
    peer.recv_from(&mut bytes).unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].retries, u32::MAX);
    engine.origin -= Duration::from_millis(10);
    engine.tick().unwrap();
    assert!(peer.recv_from(&mut bytes).is_err());
}
#[test]
fn stop_offer_preserves_raw_identity_minor_and_referenced_endpoint() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    let mut bytes = [0; 512];
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let offer = bytes[..n].to_vec();
    engine.withdraw(key()).unwrap();
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let stop = &bytes[..n];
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
    let (mut engine, _) = engine();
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
            engine
                .provide(key(), 0, 3, endpoints, vec![1], timing)
                .is_err()
        );
    }
}
#[test]
fn provider_checks_ttl_cycle_and_timing_before_creating_any_state() {
    // PRS_SOMEIPSD_00356: seconds-to-milliseconds comparison is exact,
    // including equality and a cyclic interval one millisecond too long.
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
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (mut engine, _peer) = super::test_peer::Peer::engine(peer, 1);
        let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30500, false, false);
        let result = engine.provide(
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
        assert!(engine.outbound.is_empty());
        assert!(engine.peers.is_empty());
        assert!(engine.delayed.is_empty());
        assert!(engine.events.is_empty());
        if !accepted {
            assert!(matches!(result, Err(Error::Wire(WireError::Configuration))));
            assert!(engine.offered.is_empty());
            // Failed admission must leave the same service and capacity
            // available for a corrected declaration, without reset/cleanup.
            engine
                .provide(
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
        assert_eq!(engine.offered.len(), 1);
    }
}
#[test]
fn reboot_without_offer_stops_find_but_retains_passive_interest() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut engine, peer) = super::test_peer::Peer::engine(peer, 16);
    engine.configure_find(Some((100, 100, 100, 0))).unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![offer],
                options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            },
            peer.local_addr().unwrap(),
            10,
            false,
        )
        .unwrap();
    engine.origin -= Duration::from_millis(101);
    engine.tick().unwrap();
    assert!(engine.find_schedule.is_empty());
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: vec![],
            },
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    assert!(!engine.remote.contains_key(&key()));
    assert!(engine.remote_service(key()).is_none());
    assert!(
        engine.find_schedule.is_empty(),
        "PRS_SOMEIPSD_00430/00449: reboot behaves like StopOffer, not TTL expiry"
    );
}
#[test]
fn stop_offer_before_first_offer_cancels_queued_finds_but_keeps_interest() {
    let (mut engine, peer) = engine();
    engine.configure_find(Some((0, 0, 50, 1))).unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    engine.nonblocking = true;
    engine.tick().unwrap();
    assert!(engine.outbound.iter().any(|packet| {
        packet
            .packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0);
    offer.first_count = 1;
    let packet = |entry| Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    };
    engine
        .receive(packet(offer.clone()), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert!(engine.find_schedule.is_empty());
    assert!(!engine.outbound.iter().any(|packet| {
        packet
            .packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(engine.finds, vec![(0x1234, 1, 1, 0)]);
    offer.ttl = 1;
    engine
        .receive(packet(offer), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(matches!(engine.next_event(), Some(Event::Available(_))));
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unavailable { .. })
    ));
    assert!(engine.outbound.iter().any(|packet| {
        packet
            .packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
}

#[test]
fn stopped_loss_reason_survives_event_pressure_and_a_later_timer_tick() {
    let (mut engine, peer) = engine();
    engine.configure_find(Some((0, 0, 50, 0))).unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let packet = |entry| Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    };
    engine
        .receive(packet(offer.clone()), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    // Available occupies the only notification position when Stop arrives.
    engine.max_objects = 1;
    offer.ttl = 0;
    assert!(matches!(
        engine.receive(packet(offer), peer.local_addr().unwrap(), 2, false),
        Err(Error::ResourceExhausted)
    ));
    assert_eq!(engine.remote_losses[&key()], RemoteLoss::Withdrawn);
    assert!(engine.find_schedule.is_empty());
    while engine.next_event().is_some() {}
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unavailable { .. })
    ));
    assert!(engine.remote.is_empty());
    assert!(engine.remote_losses.is_empty());
    assert!(engine.find_schedule.is_empty());
    assert!(engine.finds.contains(&(0x1234, 1, 1, 0)));
}

#[test]
fn default_flag_zero_reply_is_multicast_and_does_not_process_other_entries() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    let mut bytes = [0; 512];
    peer.recv_from(&mut bytes).unwrap();
    engine.nonblocking = true;
    let mut input = subscribe();
    input.unicast = false;
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x2345, 1, 1, 0, 3);
    offer.first_count = 1;
    input.entries.push(offer);
    input
        .entries
        .push(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3));
    engine
        .receive(input, peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert!(engine.provided.is_empty());
    assert!(engine.remote.is_empty());
    assert_eq!(engine.outbound.len(), 1);
    assert_eq!(engine.outbound[0].target, engine.target);
    assert!(
        engine.outbound[0]
            .packet
            .entries
            .iter()
            .all(|e| e.kind == entry_type::OFFER_SERVICE)
    );
    assert!(engine.next_event().is_none());
    engine.flush_outbound().unwrap();
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Message::decode(&bytes[..n], 512, Default::default())
            .unwrap()
            .message_type,
        2
    );
}
#[test]
fn explicit_ignore_policy_ignores_entries_without_admitting_unknown_peers() {
    let (mut engine, peer) = engine();
    engine.set_find_without_unicast_flag_reply(false);
    engine.tick().unwrap();
    let mut bytes = [0; 512];
    peer.recv_from(&mut bytes).unwrap();
    let unknown = UdpSocket::bind("127.0.0.1:0").unwrap();
    unknown
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let peers = engine.peers.len();
    for source in [unknown.local_addr().unwrap(), peer.local_addr().unwrap()] {
        let mut packet = subscribe();
        packet.unicast = false;
        packet
            .entries
            .push(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1));
        engine.receive(packet, source, 10, false).unwrap();
    }
    assert_eq!(engine.peers.len(), peers);
    assert!(engine.provided.is_empty());
    assert!(engine.outbound.is_empty());
    assert!(engine.next_event().is_none());
    assert!(unknown.recv_from(&mut bytes).is_err());
    assert!(peer.recv_from(&mut bytes).is_err());
}

#[test]
fn no_unicast_flag_keeps_existing_reboot_detection_but_cannot_refresh_offer() {
    let (mut engine, peer) = engine();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let packet = |entry, unicast| Packet {
        reboot: true,
        unicast,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    };
    engine
        .receive(
            packet(offer.clone(), true),
            peer.local_addr().unwrap(),
            10,
            false,
        )
        .unwrap();
    while engine.next_event().is_some() {}
    let lease = engine.remote[&key()].lease;
    offer.ttl = 30;
    engine
        .receive(
            packet(offer.clone(), false),
            peer.local_addr().unwrap(),
            11,
            false,
        )
        .unwrap();
    assert_eq!(engine.remote[&key()].lease, lease);
    assert!(engine.next_event().is_none());
    engine
        .receive(packet(offer, false), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert!(!engine.remote.contains_key(&key()));
    assert!(engine.find_schedule.is_empty());
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unavailable { .. })
    ));
    assert!(matches!(engine.next_event(), Some(Event::PeerRestarted(_))));
    assert!(engine.outbound.is_empty());
}

#[test]
fn peer_capacity_rejects_unknown_peers_but_existing_peer_still_gets_nacks() {
    let (mut engine, first) = engine();
    engine.max_objects = 1;
    let known = first.local_addr().unwrap();
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: vec![],
            },
            known,
            1,
            false,
        )
        .unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").unwrap();
    second
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    engine
        .receive(subscribe(), second.local_addr().unwrap(), 1, false)
        .unwrap();
    let mut bytes = [0; 512];
    assert!(second.recv_from(&mut bytes).is_err());
    assert_eq!(engine.status().peer_capacity_drops, 1);
    assert_eq!(engine.peers.len(), 1);
    for unknown in 0..4 {
        let mut packet = subscribe();
        match unknown {
            0 => packet.entries[0].service = 0x9999,
            1 => packet.entries[0].instance = 0x9999,
            2 => packet.entries[0].major = 9,
            _ => packet.entries[0].tail[2..].copy_from_slice(&9u16.to_be_bytes()),
        }
        engine.receive(packet, known, unknown + 2, false).unwrap();
        let (n, _) = first.recv_from(&mut bytes).unwrap();
        assert!(n >= 44);
        assert_eq!(bytes[24], entry_type::SUBSCRIBE_EVENTGROUP_ACK);
        assert_eq!(&bytes[33..36], &[0, 0, 0]);
        assert_eq!(u16::from_be_bytes([bytes[10], bytes[11]]), unknown + 1);
    }
    assert!(engine.peers.contains_key(&known));
    assert!(!engine.peers.contains_key(&second.local_addr().unwrap()));
}
fn response(peer: &impl super::test_peer::Receive) -> (Message, Packet) {
    let mut bytes = [0; 1500];
    let (length, _) = peer.receive(&mut bytes).unwrap();
    let message = Message::decode(&bytes[..length], 1500, Default::default()).unwrap();
    let packet = Packet::decode(&message, 128, 128).unwrap();
    (message, packet)
}
fn nack() -> Entry {
    Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 0).unwrap()
}
#[test]
fn normal_packet_and_event_exhaustion_cannot_consume_reserved_nack_space() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    // 86 entries leave fewer than 16 bytes in this ordinary packet. A
    // Subscribe response therefore needs a new, reserved packet position.
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    engine.send(vec![find; 86], vec![], address).unwrap();
    engine.emit(lost_event(key())).unwrap();
    let mut packet = subscribe();
    packet.entries = (0..5)
        .map(|unknown| {
            let mut entry = packet.entries[0].clone();
            match unknown {
                1 => entry.service = 0x9999,
                2 => entry.instance = 0x9999,
                3 => entry.major = 9,
                4 => entry.tail[2..].copy_from_slice(&9u16.to_be_bytes()),
                _ => {}
            }
            entry
        })
        .collect();
    engine.receive(packet, address, 1, false).unwrap();
    assert_eq!(engine.outbound.len(), 2);
    assert_eq!(engine.status().pending_replies, 1);
    assert_eq!(engine.peers.len(), 1);
    assert!(engine.provided.is_empty());
    engine.flush_outbound().unwrap();
    let (ordinary, _) = response(&peer);
    let (reply, packet) = response(&peer);
    assert_eq!(ordinary.session_id, 1);
    assert_eq!(reply.session_id, 2);
    assert!(packet.reboot);
    assert_eq!(packet.entries.len(), 5);
    assert!(
        packet
            .entries
            .iter()
            .all(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && entry.ttl == 0)
    );
    assert!(!engine.status().receive_paused);
}
// Observe the queued datagram without consuming it or depending on the
// platform-specific readiness registration used inside the engine.
async fn wait_for_queued_unicast(engine: &DiscoveryEngine) {
    let (unicast, _) = engine.udp.nonblocking_descriptors().unwrap();
    let observer = tokio::net::UdpSocket::from_std(unicast).unwrap();
    tokio::time::timeout(Duration::from_secs(1), observer.peek_from(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn would_block_preserves_all_replies_and_does_not_consume_ids() {
    let (mut engine, peer) = engine();
    engine.offered.clear();
    engine.enable_async().unwrap();
    let address = engine.local_addr().unwrap();
    for session in [1, 2] {
        let bytes = subscribe().encode(session).unwrap().encode().unwrap();
        peer.send_to(&bytes, address).unwrap();
    }
    wait_for_queued_unicast(&engine).await;
    engine.send_failures.extend([io::ErrorKind::WouldBlock; 3]);
    engine.poll_step().unwrap();
    assert_eq!(engine.outbound.front().unwrap().packet.entries.len(), 2);
    assert_eq!(engine.peers[&peer.local_addr().unwrap()].send.next, 1);
    engine.poll_step().unwrap();
    assert_eq!(engine.outbound.front().unwrap().packet.entries.len(), 2);
    assert_eq!(engine.status().send_errors, 0);
    engine.poll_step().unwrap();
    let (message, packet) = response(&peer);
    assert_eq!(message.session_id, 1);
    assert!(packet.reboot);
    assert_eq!(packet.entries.len(), 2);
    assert!(packet.entries.iter().all(|entry| entry.ttl == 0));
    assert_eq!(engine.status().pending_replies, 0);
    assert_eq!(engine.status().queued_packets, 0);
}
#[tokio::test]
async fn input_pauses_before_a_whole_datagrams_reply_reserve_is_exhausted() {
    let (mut engine, peer) = engine();
    engine.offered.clear();
    engine.enable_async().unwrap();
    let target = peer.local_addr().unwrap();
    assert!(engine.admit_peer(target));
    // Force the reserve boundary independently of coalescing. Every packet
    // has valid content and a reserved persistent peer counter.
    for _ in 0..=DATAGRAM_REPLY_ENTRIES {
        engine.outbound.push_back(PendingPacket {
            target,
            reply: true,
            packet: Packet {
                reboot: true,
                unicast: true,
                entries: vec![nack()],
                options: vec![],
            },
            after_send: vec![],
            timers: vec![],
            registrations: vec![],
        });
    }
    peer.send_to(
        &subscribe().encode(1).unwrap().encode().unwrap(),
        engine.local_addr().unwrap(),
    )
    .unwrap();
    wait_for_queued_unicast(&engine).await;
    engine.send_failures.extend([io::ErrorKind::WouldBlock; 2]);
    engine.poll_step().unwrap();
    assert!(engine.status().receive_paused);
    assert!(
        !engine.peers[&target].received,
        "readable request must remain in the kernel queue"
    );
    assert_eq!(engine.status().pending_replies, DATAGRAM_REPLY_ENTRIES + 1);
    assert_eq!(engine.peers[&target].send.next, 1);
}
#[test]
fn one_peers_io_failure_does_not_block_another_admitted_peers_nack() {
    let (mut engine, failed) = engine();
    engine.offered.clear();
    engine.nonblocking = true;
    let healthy = UdpSocket::bind("127.0.0.1:0").unwrap();
    healthy
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let failed_address = failed.local_addr().unwrap();
    let healthy_address = healthy.local_addr().unwrap();
    engine
        .queue_packet(vec![nack()], vec![], failed_address, true)
        .unwrap();
    engine
        .queue_packet(vec![nack()], vec![], healthy_address, true)
        .unwrap();
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.flush_outbound().is_err());
    assert_eq!(response(&healthy).0.session_id, 1);
    assert_eq!(engine.peers[&failed_address].send.next, 1);
    assert!(!engine.status().receive_paused);
    engine
        .receive(subscribe(), healthy_address, 1, false)
        .unwrap();
    engine.flush_outbound().unwrap();
    assert_eq!(response(&healthy).0.session_id, 2);
    assert_eq!(engine.status().pending_replies, 1);
    engine.origin -= Duration::from_millis(60);
    engine.flush_outbound().unwrap();
    assert_eq!(response(&failed).0.session_id, 1);
    assert_eq!(engine.status().pending_replies, 0);
}
#[test]
fn send_failure_and_wrap_preserve_per_peer_session_and_reboot_sequence() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    engine
        .queue_packet(vec![nack(); 86], vec![], address, true)
        .unwrap();
    engine
        .queue_packet(vec![nack()], vec![], address, true)
        .unwrap();
    engine.peers.get_mut(&address).unwrap().send.next = u16::MAX;
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.flush_outbound().is_err());
    assert_eq!(engine.status().send_errors, 1);
    assert_eq!(engine.status().pending_replies, 2);
    assert_eq!(engine.peers[&address].send.next, u16::MAX);
    assert!(engine.peers[&address].send.reboot);
    // A permanent IO error is retried on a bounded timer, not a writable
    // socket busy loop. No new receive is enabled during that interval.
    assert!(engine.next_delay(Duration::from_secs(1)) <= Duration::from_millis(50));
    engine.flush_outbound().unwrap();
    assert_eq!(engine.status().pending_replies, 2);
    engine.origin -= Duration::from_millis(60);
    engine.flush_outbound().unwrap();
    let (last, last_packet) = response(&peer);
    let (first, first_packet) = response(&peer);
    assert_eq!(last.session_id, u16::MAX);
    assert!(last_packet.reboot);
    assert_eq!(first.session_id, 1);
    assert!(!first_packet.reboot);
    assert_eq!(engine.peers[&address].send.next, 2);
    assert_eq!(engine.status().pending_replies, 0);
}
#[test]
fn failed_unsent_normal_packet_does_not_leave_a_session_or_consume_first_id() {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.send(vec![find.clone()], vec![], address).is_err());
    assert!(engine.peers.is_empty());
    assert!(engine.outbound.is_empty());
    engine.send(vec![find], vec![], address).unwrap();
    let (message, packet) = response(&peer);
    assert_eq!(message.session_id, 1);
    assert!(packet.reboot);
}
#[test]
fn unrelated_entry_failure_does_not_discard_later_subscribe_nack() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    engine.find(0x4321, 1, 1, 0).unwrap();
    engine.emit(lost_event(key())).unwrap();
    let mut packet = subscribe();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x4321, 1, 1, 0, 3);
    offer.first_count = 1;
    packet.entries.insert(0, offer);
    packet.entries[1].service = 0x9999;
    assert!(matches!(
        engine.receive(packet, peer.local_addr().unwrap(), 1, false),
        Err(Error::ResourceExhausted)
    ));
    let (_, packet) = response(&peer);
    assert_eq!(packet.entries.len(), 1);
    assert_eq!(packet.entries[0].service, 0x9999);
    assert_eq!(packet.entries[0].ttl, 0);
    assert!(engine.remote.is_empty());
}
#[test]
fn live_remote_lookup_never_retries_a_stopped_rebooted_or_expired_offer() {
    for loss in ["stop", "reboot", "expiry"] {
        let (mut engine, peer) = engine();
        engine.find(0x1234, 1, 1, u32::MAX).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 3, 1);
        offer.first_count = 1;
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        };
        let source = peer.local_addr().unwrap();
        engine.receive(packet.clone(), source, 10, false).unwrap();
        assert_eq!(engine.remote_service(key()).unwrap().minor, 3);
        // Read the current accepted version, not a snapshot retained by a
        // previous failed application-cache admission.
        let mut replacement = packet.clone();
        replacement.entries[0].tail = 4u32.to_be_bytes();
        engine.receive(replacement, source, 11, false).unwrap();
        assert_eq!(engine.remote_service(key()).unwrap().minor, 4);
        match loss {
            "stop" => {
                let mut stop = packet;
                stop.entries[0].ttl = 0;
                engine.receive(stop, source, 12, false).unwrap();
            }
            "reboot" => {
                engine
                    .receive(
                        Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![],
                            options: vec![],
                        },
                        source,
                        1,
                        false,
                    )
                    .unwrap();
            }
            "expiry" => {
                engine.origin -= Duration::from_millis(1001);
            }
            _ => unreachable!(),
        }
        assert!(engine.remote_service(key()).is_none(), "{loss}");
    }
}
#[test]
fn expired_remote_waits_for_loss_notifications_and_cannot_be_rediscovered_early() {
    for groups in [0, 2] {
        let (mut engine, peer) = engine();
        engine.max_objects = groups.max(1);
        engine.find(0x1234, 1, 1, 0).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
        offer.first_count = 1;
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        };
        let address = peer.local_addr().unwrap();
        engine.receive(packet.clone(), address, 1, false).unwrap();
        assert!(matches!(engine.next_event(), Some(Event::Available(_))));
        assert!(engine.remote_service(key()).is_some());
        for group in 1..=groups as u16 {
            engine
                .subscribe(
                    key(),
                    group,
                    1,
                    3,
                    vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
                )
                .unwrap();
            response(&peer);
            assert!(matches!(
                engine.next_event(),
                Some(Event::Subscription { .. })
            ));
        }
        for _ in 0..engine.max_objects {
            engine
                .emit(lost_event(ServiceKey {
                    service: 7,
                    ..key()
                }))
                .unwrap();
        }
        engine.origin -= Duration::from_millis(1001);
        assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
        assert_eq!(engine.remote[&key()].lease, Lease::Expired);
        assert!(engine.remote_service(key()).is_none());
        assert!(
            engine
                .wanted
                .values()
                .all(|wanted| !wanted.awaiting_ack && wanted.lease == Lease::Expired)
        );
        // Repeating a Find cannot publish the retained but unusable cache.
        engine.find(0x1234, 1, 1, 0).unwrap();
        while engine.next_event().is_some() {}
        assert!(engine.subscribe(key(), 9, 1, 3, vec![]).is_err());
        assert!(engine.request_initial_value(key(), 1).is_err());
        if groups == 0 {
            engine.tick().unwrap();
            assert!(!engine.remote.contains_key(&key()));
            assert!(matches!(
                engine.next_event(),
                Some(Event::Unavailable { .. })
            ));
            assert!(engine.next_event().is_none());
        } else {
            // Two group notifications fit, but all three outcomes cannot
            // fit atomically. Progress across drains without duplication.
            assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
            assert_eq!(engine.remote[&key()].lease, Lease::Expired);
            assert!(matches!(
                engine.receive(packet.clone(), address, 2, false),
                Err(Error::ResourceExhausted)
            ));
            assert_eq!(engine.remote[&key()].lease, Lease::Expired);
            let mut recovered = std::collections::BTreeSet::new();
            while let Some(event) = engine.next_event() {
                match event {
                    Event::Subscription {
                        group,
                        state: SubscriptionState::Recovering,
                        ..
                    } => {
                        assert!(recovered.insert(group));
                    }
                    _ => panic!("unexpected loss-stage event: {event:?}"),
                }
            }
            assert_eq!(recovered, std::collections::BTreeSet::from([1, 2]));
            engine.receive(packet.clone(), address, 3, false).unwrap();
            assert!(matches!(
                engine.next_event(),
                Some(Event::Unavailable { .. })
            ));
            assert!(matches!(engine.next_event(), Some(Event::Available(_))));
            assert!(engine.next_event().is_none());
            assert!(engine.remote[&key()].lease.valid(engine.now()));
        }
    }
}
#[test]
fn native_self_source_uses_valid_sd_identity_before_loop_filtering() {
    let (mut engine, peer) = engine();
    // Read ACKs only from the peer's real unicast control FD. Its MC
    // observer also sees the locally injected multicast test input.
    UdpSocket::set_nonblocking(&peer, false).unwrap();
    UdpSocket::set_read_timeout(&peer, Some(Duration::from_secs(1))).unwrap();
    let local = engine.local_addr().unwrap();
    let logical = peer.local_addr().unwrap();
    let mut endpoint = OptionValue::ip(logical.ip(), logical.port(), false, false);
    endpoint.kind = option_type::IPV4_SD_ENDPOINT;
    let mut request = subscribe();
    request.entries[0].first_option = 1;
    request.options.insert(0, endpoint.clone());
    let input = |engine: &mut DiscoveryEngine, packet: &Packet, session, multicast| {
        let target = if multicast { engine.target } else { local };
        engine
            .udp
            .send_to(&packet.encode(session).unwrap().encode().unwrap(), target)
            .unwrap();
        let datagram = engine.udp.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(
            datagram.source, local,
            "real source metadata, not a fabricated getsockname"
        );
        assert_eq!(datagram.destination, target.ip());
        engine.receive_datagram(datagram).unwrap();
    };
    input(&mut engine, &request, 100, false);
    let (_, ack) = response(&*peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(engine.peers.len(), 1);
    assert!(engine.peers.contains_key(&logical));
    assert!(!engine.peers.contains_key(&local));
    let original = engine.provided.values().next().unwrap().registration;
    while engine.next_event().is_some() {}
    let header_only = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![endpoint],
    };
    input(&mut engine, &header_only, 50, true);
    input(&mut engine, &header_only, 101, false);
    assert_eq!(
        engine.peers.len(),
        1,
        "both receive channels belong to one logical peer"
    );
    assert!(
        engine.next_event().is_none(),
        "multicast history cannot reset unicast history"
    );
    assert!(engine.provider_subscription_active(original));
    input(&mut engine, &request, 1, false);
    let (_, ack) = response(&*peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert!(!engine.provider_subscription_active(original));
    assert!(
        std::iter::from_fn(|| engine.next_event())
            .any(|event| matches!(event, Event::PeerRestarted(found) if found == logical))
    );
    assert_ne!(
        engine.provided.values().next().unwrap().registration,
        original
    );
}
#[test]
fn native_ipv6_self_source_honours_the_first_ipv6_sd_endpoint() {
    let peer = UdpSocket::bind("[::1]:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let reservation = UdpSocket::bind("[::1]:0").unwrap();
    let local = reservation.local_addr().unwrap();
    drop(reservation);
    let target = SocketAddr::new("ff02::114".parse().unwrap(), local.port());
    let mut engine = DiscoveryEngine::bind(local, target, 8).unwrap();
    engine
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ip(local.ip(), 30500, false, false)],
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
    let logical = peer.local_addr().unwrap();
    let mut endpoint = OptionValue::ip(logical.ip(), logical.port(), false, false);
    endpoint.kind = option_type::IPV6_SD_ENDPOINT;
    let mut request = subscribe();
    request.entries[0].first_option = 1;
    request.options = vec![
        endpoint,
        OptionValue::ip(logical.ip(), logical.port(), false, false),
    ];
    engine
        .udp
        .send_to(&request.encode(1).unwrap().encode().unwrap(), local)
        .unwrap();
    let datagram = engine.udp.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(datagram.source, local);
    assert_eq!(datagram.destination, local.ip());
    engine.receive_datagram(datagram).unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(engine.peers.len(), 1);
    assert!(engine.peers.contains_key(&logical));
    assert!(!engine.peers.contains_key(&local));
}
#[test]
fn native_self_source_keeps_ignoring_missing_invalid_late_cross_family_and_self_options() {
    let (mut engine, peer) = engine();
    let local = engine.local_addr().unwrap();
    let mut endpoint = OptionValue::ip(
        peer.local_addr().unwrap().ip(),
        peer.local_addr().unwrap().port(),
        false,
        false,
    );
    endpoint.kind = option_type::IPV4_SD_ENDPOINT;
    let mut invalid = endpoint.clone();
    invalid.data.pop();
    let mut cross_family = OptionValue::ip(
        "::1".parse().unwrap(),
        peer.local_addr().unwrap().port(),
        false,
        false,
    );
    cross_family.kind = option_type::IPV6_SD_ENDPOINT;
    let mut own = OptionValue::ip(local.ip(), local.port(), false, false);
    own.kind = option_type::IPV4_SD_ENDPOINT;
    let mut wrong_protocol = endpoint.clone();
    wrong_protocol.data[6] = ip_protocol::TCP;
    for options in [
        vec![],
        vec![invalid],
        vec![
            OptionValue {
                kind: 0x7e,
                data: vec![0x80],
            },
            endpoint,
        ],
        vec![cross_family],
        vec![own],
        vec![wrong_protocol],
    ] {
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![],
            options,
        };
        for target in [local, engine.target] {
            engine
                .udp
                .send_to(&packet.encode(1).unwrap().encode().unwrap(), target)
                .unwrap();
            let datagram = engine.udp.recv(Duration::from_secs(1)).unwrap();
            assert_eq!(datagram.source, local);
            assert_eq!(datagram.destination, target.ip());
            assert_eq!(datagram.interface, engine.udp.interface_index());
            engine.receive_datagram(datagram).unwrap();
            assert!(engine.peers.is_empty());
            assert!(engine.outbound.is_empty());
            assert!(engine.next_event().is_none());
        }
    }
}
#[test]
fn active_sd_rejects_unicast_or_zero_multicast_port_without_side_effects() {
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    for target in [
        raw.local_addr().unwrap(),
        "239.255.43.83:0".parse().unwrap(),
    ] {
        let mut engine = DiscoveryEngine::bind("127.0.0.1:0".parse().unwrap(), target, 8).unwrap();
        let result = engine.provide(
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
        );
        assert!(matches!(result, Err(Error::Wire(WireError::Configuration))));
        assert!(matches!(
            engine.configure_find(Some((0, 0, 100, 0))),
            Err(Error::Wire(WireError::Configuration))
        ));
        assert!(
            engine.offered.is_empty()
                && engine.find_timing.is_none()
                && engine.outbound.is_empty()
                && engine.peers.is_empty()
        );
        // A passive/static engine still has a real purpose without active
        // multicast policy: hold intent and process unicast protocol input.
        engine.configure_find(None).unwrap();
        engine.find(key().service, 1, 1, 0).unwrap();
        assert!(engine.find_schedule.is_empty() && engine.outbound.is_empty());
    }
}
#[test]
fn multicast_offer_and_find_use_the_source_sd_port_while_find_reply_is_unicast() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    let mut bytes = [0; 1500];
    let (length, source) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(source, engine.local_addr().unwrap());
    assert_eq!(source.port(), engine.target.port());
    let packet = Packet::decode(
        &Message::decode(&bytes[..length], 1500, Default::default()).unwrap(),
        32,
        32,
    )
    .unwrap();
    assert_eq!(packet.entries[0].kind, entry_type::OFFER_SERVICE);
    engine.configure_find(Some((0, 0, 100, 0))).unwrap();
    engine.find(0x4321, 1, 1, 0).unwrap();
    engine.tick().unwrap();
    let (length, source) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(source.port(), engine.target.port());
    let packet = Packet::decode(
        &Message::decode(&bytes[..length], 1500, Default::default()).unwrap(),
        32,
        32,
    )
    .unwrap();
    assert_eq!(packet.entries[0].kind, entry_type::FIND_SERVICE);
    let find = Entry::service(entry_type::FIND_SERVICE, key().service, 1, 1, 0, 1);
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![find],
                options: vec![],
            },
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    let (_, packet) = response(&peer);
    assert_eq!(packet.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(engine.peers[&peer.local_addr().unwrap()].send.next, 2);
    assert_eq!(engine.multicast_session.next, 3);
}
#[test]
fn cancelling_the_last_offer_entry_preserves_reserved_subscription_cleanup() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    response(&peer);
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { .. })
    ));
    engine.nonblocking = true;
    engine
        .send_offer(key(), OfferTrigger::UnicastFindResponse, address)
        .unwrap();
    engine.provided.values().next().unwrap().validity.fail();
    engine
        .remove_inactive_provider_subscriptions(engine.now())
        .unwrap();
    assert_eq!(engine.deferred_events(), 1);
    assert!(engine.next_event().is_none());
    engine.withdraw(key()).unwrap();
    assert!(
        matches!(engine.next_event(), Some(Event::Unsubscribed { key: found, group: 1, peer }) if found == key() && peer == address),
        "cancelling a transport packet cannot discard a reserved cleanup notification"
    );
    assert_eq!(engine.deferred_events(), 0);
    assert!(engine.next_event().is_none());
}
#[test]
fn withdrawal_removes_unsent_positive_offers_without_dropping_other_entries() {
    let (mut engine, peer) = engine();
    engine.tick().unwrap();
    response(&peer); // First Offer actually leaves Initial Wait.
    engine.nonblocking = true;
    let requester = UdpSocket::bind("127.0.0.1:0").unwrap();
    let find = Entry::service(entry_type::FIND_SERVICE, key().service, 1, 1, 0, 1);
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![find],
                options: vec![],
            },
            requester.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    let unrelated = Entry::service(entry_type::FIND_SERVICE, 0x4321, 1, 1, 0, 1);
    engine
        .send(vec![unrelated.clone()], vec![], peer.local_addr().unwrap())
        .unwrap();
    assert_eq!(
        engine
            .outbound
            .iter()
            .flat_map(|packet| &packet.packet.entries)
            .filter(|entry| entry.kind == entry_type::OFFER_SERVICE && entry.ttl > 0)
            .count(),
        2
    );
    engine.withdraw(key()).unwrap();
    assert!(
        engine
            .outbound
            .iter()
            .flat_map(|packet| &packet.packet.entries)
            .all(|entry| entry.kind != entry_type::OFFER_SERVICE || entry.ttl == 0),
        "a withdrawn service must not become available from an unsent scheduled/Find response Offer"
    );
    assert!(
        engine
            .outbound
            .iter()
            .flat_map(|packet| &packet.packet.entries)
            .any(|entry| entry == &unrelated)
    );
    engine.flush_outbound().unwrap();
    let (_, first) = response(&peer);
    let (_, second) = response(&peer);
    assert_eq!(first.entries.len(), 1);
    assert_eq!(second.entries.len(), 1);
    let entries: Vec<_> = first.entries.into_iter().chain(second.entries).collect();
    assert!(entries.contains(&unrelated));
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == entry_type::OFFER_SERVICE
                && entry.ttl == 0
                && entry.first_count == 1)
    );
    assert!(!engine.offered.contains_key(&key()));
}
#[test]
fn withdrawal_cancels_forwarding_and_initials_before_stop_offer_can_queue_or_send() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    assert!(engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1
    }));
    // Occupy the one ordinary position with a packet too full for StopOffer.
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    engine.send(vec![find; 86], vec![], address).unwrap();
    assert!(matches!(
        engine.withdraw(key()),
        Err(Error::ResourceExhausted)
    ));
    assert!(engine.offered[&key()].withdrawing);
    assert!(engine.provided.is_empty());
    assert!(engine.subscribers(key(), 1).is_empty());
    assert!(!engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1
    }));
    engine.flush_outbound().unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(ack.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
    assert_eq!(ack.entries[0].ttl, 0);
    response(&peer); // ordinary saturated packet
    assert!(
        engine.next_event().is_none(),
        "withdrawn ACK cannot publish Field initials"
    );
    engine.tick().unwrap();
    engine.tick().unwrap();
    assert_eq!(
        engine.outbound.len(),
        1,
        "queued StopOffer must not be duplicated"
    );
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.flush_outbound().is_err());
    assert!(engine.offered[&key()].withdrawing);
    assert!(engine.outbound.is_empty());
    engine.tick().unwrap();
    engine.flush_outbound().unwrap();
    let (_, stop) = response(&peer);
    assert_eq!(stop.entries.len(), 1);
    assert_eq!(stop.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(stop.entries[0].ttl, 0);
    assert!(!engine.offered.contains_key(&key()));
    assert!(engine.next_event().is_none());
}
#[test]
fn a_blocked_ack_cannot_borrow_a_replacement_registration_after_stop_or_expiry() {
    for expire in [false, true] {
        let (mut engine, peer) = engine();
        engine.nonblocking = true;
        let address = peer.local_addr().unwrap();
        let mut first = subscribe();
        first.options = vec![OptionValue::ipv4([127, 0, 0, 1], 31001, false, false)];
        engine.receive(first.clone(), address, 1, false).unwrap();
        let old = engine.provided[&(key(), 1, address, 3)].registration;
        let mut replacement = first.clone();
        replacement.options = vec![OptionValue::ipv4([127, 0, 0, 1], 31002, false, false)];
        if expire {
            engine.origin -= Duration::from_millis(3001);
        } else {
            let mut stop = first.entries[0].clone();
            stop.ttl = 0;
            replacement.entries.insert(0, stop);
        }
        engine.receive(replacement, address, 2, false).unwrap();
        let new = engine.provided[&(key(), 1, address, 3)].registration;
        assert_ne!(old, new);
        engine.retry_initial_value(old);
        assert_eq!(engine.provided[&new.identity()].initial_retry_at, None);
        assert!(!engine.provider_subscription_active(old));
        assert!(engine.provider_subscription_active(new));
        engine.send_failures.push_back(io::ErrorKind::WouldBlock);
        engine.flush_outbound().unwrap();
        assert_eq!(
            engine.status().pending_replies,
            1,
            "both obligations remain coalesced while blocked"
        );
        engine.flush_outbound().unwrap();
        let (_, packet) = response(&peer);
        assert_eq!(
            packet
                .entries
                .iter()
                .map(|entry| entry.ttl)
                .collect::<Vec<_>>(),
            vec![0, 3]
        );
        assert!(
            engine.provider_subscription_active(new),
            "converting the old ACK must not expire its replacement"
        );
        let initials: Vec<_> = std::iter::from_fn(|| engine.next_event())
            .filter_map(|event| match event {
                Event::Subscribed {
                    registration,
                    endpoints,
                    initial,
                } => Some((registration, endpoints, initial)),
                _ => None,
            })
            .collect();
        assert_eq!(initials.len(), 1);
        assert_eq!(initials[0].0, new);
        assert!(initials[0].2);
        assert_eq!(initials[0].1[0].endpoint().unwrap().1, 31002);
    }
}
#[test]
fn a_valid_renewal_preserves_registration_and_moves_a_blocked_initial_to_current_endpoints() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    let mut request = subscribe();
    request.options = vec![OptionValue::ipv4([127, 0, 0, 1], 31001, false, false)];
    engine.receive(request.clone(), address, 1, false).unwrap();
    let registration = engine.provided[&(key(), 1, address, 3)].registration;
    request.options = vec![OptionValue::ipv4([127, 0, 0, 1], 31002, false, false)];
    engine.receive(request, address, 2, false).unwrap();
    assert_eq!(
        engine.provided[&registration.identity()].registration,
        registration
    );
    engine.flush_outbound().unwrap();
    let (_, packet) = response(&peer);
    assert_eq!(
        packet
            .entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![3, 3]
    );
    let events: Vec<_> = std::iter::from_fn(|| engine.next_event())
        .filter_map(|event| match event {
            Event::Subscribed {
                registration: actual,
                endpoints,
                initial,
            } => {
                assert_eq!(actual, registration);
                assert_eq!(endpoints[0].endpoint().unwrap().1, 31002);
                Some(initial)
            }
            _ => None,
        })
        .collect();
    assert_eq!(events, vec![true, false]);
}
#[test]
fn old_failed_initial_work_cannot_schedule_or_validate_against_a_reused_protocol_identity() {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    engine.configure_retry(1, 0).unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    let old = engine.provided[&(key(), 1, address, 3)].registration;
    while engine.next_event().is_some() {}
    engine.retry_initial_value(old);
    engine.origin -= Duration::from_millis(2);
    engine.tick().unwrap();
    let old_retry = std::iter::from_fn(|| engine.next_event())
        .find(|event| matches!(event, Event::InitialValueRetry { .. }))
        .unwrap();
    let mut replacement = subscribe();
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    engine.receive(replacement, address, 2, false).unwrap();
    let new = engine.provided[&(key(), 1, address, 3)].registration;
    let Event::InitialValueRetry { registration, .. } = old_retry else {
        panic!()
    };
    assert_eq!(registration, old);
    assert_ne!(registration, new);
    assert!(!engine.provider_subscription_active(registration));
    engine.retry_initial_value(registration);
    assert_eq!(engine.provided[&new.identity()].initial_retry_at, None);
    engine.retry_initial_value(new);
    let deadline = engine.provided[&new.identity()].initial_retry_at;
    assert!(deadline.is_some());
    engine.retry_initial_value(old);
    assert_eq!(engine.provided[&new.identity()].initial_retry_at, deadline);
}
#[test]
fn provider_registration_identity_exhaustion_nacks_new_relations_but_keeps_valid_renewals() {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    engine.next_provider_registration = Some(u64::MAX);
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    let registration = engine.provided[&(key(), 1, address, 3)].registration;
    assert_eq!(registration.generation, u64::MAX);
    assert_eq!(engine.next_provider_registration, None);
    engine.receive(subscribe(), address, 2, false).unwrap();
    assert_eq!(response(&peer).1.entries[0].ttl, 3);
    let mut replacement = subscribe();
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    engine.receive(replacement, address, 3, false).unwrap();
    assert_eq!(response(&peer).1.entries[0].ttl, 0);
    assert!(engine.provided.is_empty());
}
#[test]
fn writable_ack_is_sent_before_the_next_datagrams_stop_subscribe() {
    let (mut engine, peer) = engine();
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    while engine.next_event().is_some() {}
    engine.nonblocking = true;
    let mut pair = subscribe();
    let mut stop = pair.entries[0].clone();
    stop.ttl = 0;
    pair.entries.insert(0, stop);
    let datagram = |session| crate::datagram::Datagram {
        bytes: pair.encode(session).unwrap().encode().unwrap(),
        source: address,
        destination: "127.0.0.1".parse().unwrap(),
        interface: 0,
    };
    engine.receive_datagram(datagram(2)).unwrap();
    let first = engine.provided[&(key(), 1, address, 3)].registration;
    // An Offer requires another Stop/Subscribe before the queued ACK has
    // been flushed (PRS_SOMEIPSD_00449/00463). The socket is writable.
    engine.receive_datagram(datagram(3)).unwrap();
    let current = engine.provided[&(key(), 1, address, 3)].registration;
    assert_ne!(first, current);
    let (_, ack) = response(&peer);
    assert_eq!(
        ack.entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    engine.flush_outbound().unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(
        ack.entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(!engine.provider_subscription_active(first));
    assert!(engine.provider_subscription_active(current));
}
#[test]
fn queued_positive_ack_becomes_nack_after_registration_ttl_without_initial() {
    let (mut engine, peer) = engine();
    engine.nonblocking = true;
    engine
        .receive(subscribe(), peer.local_addr().unwrap(), 1, false)
        .unwrap();
    assert_eq!(engine.status().pending_replies, 1);
    engine.origin -= Duration::from_millis(3001);
    engine.flush_outbound().unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(ack.entries[0].ttl, 0);
    assert_eq!(
        (ack.entries[0].first_count, ack.entries[0].second_count),
        (0, 0)
    );
    assert!(engine.next_event().is_none());
    assert!(engine.subscribers(key(), 1).is_empty());
}
#[test]
fn stop_subscribe_invalidates_forwarding_before_full_event_queue_can_report_cleanup() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1;
    let address = peer.local_addr().unwrap();
    engine.receive(subscribe(), address, 1, false).unwrap();
    response(&peer);
    let mut stop = subscribe();
    stop.entries[0].ttl = 0;
    assert!(matches!(
        engine.receive(stop, address, 2, false),
        Err(Error::ResourceExhausted)
    ));
    assert!(!engine.provider_subscription_active(ProviderRegistration {
        key: key(),
        group: 1,
        peer: address,
        counter: 3,
        generation: 1
    }));
    assert!(engine.subscribers(key(), 1).is_empty());
    assert!(engine.provided.contains_key(&(key(), 1, address, 3)));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscribed { .. })
    ));
    engine.tick().unwrap();
    assert!(engine.provided.is_empty());
    assert!(matches!(
        engine.next_event(),
        Some(Event::Unsubscribed { .. })
    ));
    engine.tick().unwrap();
    assert!(engine.next_event().is_none());
}
#[tokio::test]
async fn coalesced_large_inputs_pause_before_the_next_whole_reply_window_and_recover() {
    let (mut engine, peer) = engine();
    engine.offered.clear();
    engine.max_objects = 1024;
    engine.enable_async().unwrap();
    socket2::SockRef::from(&*peer)
        .set_send_buffer_size(131072)
        .unwrap();
    let request = Packet {
        reboot: true,
        unicast: true,
        entries: vec![subscribe().entries[0].clone(); 2048],
        options: subscribe().options,
    };
    for session in 1..=3 {
        peer.send_to(
            &request.encode(session).unwrap().encode().unwrap(),
            engine.local_addr().unwrap(),
        )
        .unwrap();
    }
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.poll_step().unwrap();
    let usage = engine.reply_usage();
    assert_eq!(
        usage.entries, 4096,
        "two complete coalesced 2048-Entry input messages"
    );
    assert!(
        usage.packets < 64,
        "coalescing must not hide cumulative Entry use"
    );
    assert_eq!(
        engine.status().pending_replies,
        usage.packets,
        "public metric remains packet count"
    );
    assert!(engine.status().receive_paused);
    assert!(REPLY_ENTRIES_CAPACITY - usage.entries < DATAGRAM_REPLY_ENTRIES);
    assert!(usage.bytes <= REPLY_BYTES_CAPACITY);
    assert_eq!(
        usage.bytes,
        engine
            .outbound
            .iter()
            .map(|pending| pending.packet.encode(1).unwrap().encode().unwrap().len())
            .sum::<usize>()
    );
    let (peek, _) = engine.udp.nonblocking_descriptors().unwrap();
    let mut header = [0; 16];
    let (_, source) = peek.peek_from(&mut header).unwrap();
    assert_eq!(source, peer.local_addr().unwrap());
    assert_eq!(
        u16::from_be_bytes([header[10], header[11]]),
        3,
        "third datagram must remain unread"
    );
    engine
        .send_failures
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(engine.flush_outbound().is_err());
    assert_eq!(
        engine.reply_usage(),
        usage,
        "hard error retains every obligation and byte"
    );
    engine.origin -= Duration::from_millis(51);
    while !engine.outbound.is_empty() {
        engine.flush_outbound().unwrap();
    }
    assert_eq!(engine.reply_usage(), ReplyUsage::default());
    assert!(!engine.status().receive_paused);
    engine.poll_step().unwrap();
    assert_eq!(engine.reply_usage(), ReplyUsage::default());
    let mut replies = 0;
    let mut session = 1;
    while replies < 6144 {
        let (message, packet) = response(&peer);
        assert_eq!(message.session_id, session);
        session += 1;
        assert!(
            packet
                .entries
                .iter()
                .all(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && entry.ttl == 0)
        );
        replies += packet.entries.len();
    }
    assert_eq!(replies, 6144);
    assert_eq!(engine.peers.len(), 1);
    assert!(engine.provided.is_empty() && engine.events.is_empty());
}
#[test]
fn reply_entry_capacity_and_normal_fifo_remain_independent_after_coalescing() {
    let (mut engine, peer) = engine();
    engine.offered.clear();
    engine.max_objects = 2;
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    let normal = Entry::eventgroup(
        entry_type::SUBSCRIBE_EVENTGROUP,
        key().service,
        1,
        1,
        1,
        3,
        0,
    )
    .unwrap();
    for _ in 0..2 {
        engine.send(vec![normal.clone()], vec![], address).unwrap();
        engine
            .queue_packet(vec![nack()], vec![], address, true)
            .unwrap();
    }
    assert_eq!(
        engine
            .outbound
            .iter()
            .map(|packet| packet.reply)
            .collect::<Vec<_>>(),
        [false, true, false, true]
    );
    assert!(
        matches!(
            engine.send(vec![normal], vec![], address),
            Err(Error::ResourceExhausted)
        ),
        "replies cannot free normal positions"
    );
    for _ in 2..REPLY_ENTRIES_CAPACITY {
        engine
            .queue_packet(vec![nack()], vec![], address, true)
            .unwrap();
    }
    let usage = engine.reply_usage();
    assert_eq!(usage.entries, 8190);
    assert!(usage.packets < 128);
    assert_eq!(
        usage.bytes,
        engine
            .outbound
            .iter()
            .filter(|packet| packet.reply)
            .map(|pending| pending.packet.encode(1).unwrap().encode().unwrap().len())
            .sum::<usize>()
    );
    assert!(usage.bytes <= 556920);
    assert_eq!(MAX_ACK_REPLY_BYTES, 68);
    assert_eq!(DATAGRAM_REPLY_BYTES, 278460);
    assert_eq!(REPLY_BYTES_CAPACITY, 556920);
    assert!(matches!(
        engine.queue_packet(vec![nack()], vec![], address, true),
        Err(Error::ResourceExhausted)
    ));
    assert_eq!(engine.reply_usage(), usage);
    while !engine.outbound.is_empty() {
        engine.flush_outbound().unwrap();
    }
    assert_eq!(engine.reply_usage(), ReplyUsage::default());
    for expected in [
        entry_type::SUBSCRIBE_EVENTGROUP,
        entry_type::SUBSCRIBE_EVENTGROUP_ACK,
        entry_type::SUBSCRIBE_EVENTGROUP,
        entry_type::SUBSCRIBE_EVENTGROUP_ACK,
    ] {
        assert!(
            response(&peer)
                .1
                .entries
                .iter()
                .all(|entry| entry.kind == expected)
        );
    }
}
#[test]
fn stopped_expired_or_withdrawn_ack_releases_reply_capacity_only_after_send() {
    for cause in 0..3 {
        let (mut engine, peer) = engine();
        UdpSocket::set_nonblocking(&peer, false).unwrap();
        UdpSocket::set_read_timeout(&peer, Some(Duration::from_secs(1))).unwrap();
        engine.nonblocking = true;
        engine
            .set_multicast(key(), 1, "239.255.43.84:30502".parse().unwrap(), 1)
            .unwrap();
        let address = peer.local_addr().unwrap();
        engine.receive(subscribe(), address, 1, false).unwrap();
        let usage = engine.reply_usage();
        assert_eq!(usage.entries, 1);
        assert_eq!(
            usage.bytes, 56,
            "IPv4 multicast ACK includes its 12-byte Option"
        );
        match cause {
            0 => engine.withdraw(key()).unwrap(),
            1 => engine.origin -= Duration::from_millis(3001),
            _ => {
                let mut stop = subscribe();
                stop.entries[0].ttl = 0;
                engine.receive(stop, address, 2, false).unwrap();
            }
        }
        assert_eq!(
            engine.reply_usage(),
            usage,
            "the ACK obligation remains until its NACK leaves"
        );
        engine.send_failures.push_back(io::ErrorKind::WouldBlock);
        engine.flush_outbound().unwrap();
        assert_eq!(
            engine.reply_usage(),
            usage,
            "cancelled references do not free retained Option bytes"
        );
        assert_eq!(engine.outbound.front().unwrap().packet.entries[0].ttl, 0);
        engine.flush_outbound().unwrap();
        let (_, reply) = response(&*peer);
        assert_eq!(reply.entries[0].ttl, 0);
        assert_eq!(
            (reply.entries[0].first_count, reply.entries[0].second_count),
            (0, 0)
        );
        assert_eq!(engine.reply_usage(), ReplyUsage::default());
        assert_eq!(engine.status().pending_replies, 0);
        assert!(engine.subscribers(key(), 1).is_empty());
    }
}
#[test]
fn one_native_sd_message_beyond_persistent_entry_or_option_capacity_gets_every_nack() {
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (mut engine, peer) = super::test_peer::Peer::engine(raw, 1024);
    // Raise only the raw sender's allowance: macOS defaults to a 9216-byte
    // UDP send buffer. The production receiver keeps its default settings.
    let control: &UdpSocket = &peer;
    socket2::SockRef::from(control)
        .set_send_buffer_size(131072)
        .unwrap();
    UdpSocket::set_nonblocking(control, false).unwrap();
    engine
        .provide(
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
    let admit = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![],
    };
    control
        .send_to(
            &admit.encode(1).unwrap().encode().unwrap(),
            engine.local_addr().unwrap(),
        )
        .unwrap();
    let datagram = engine.udp.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(datagram.source, control.local_addr().unwrap());
    engine.receive_datagram(datagram).unwrap();
    assert_eq!(engine.peers.len(), 1);
    engine.nonblocking = true;
    let mut expected_session = 1;
    for (session, entry_count, option_count) in [(2, 1025, 1), (3, 1, 1025)] {
        let endpoint = OptionValue::ipv4(
            [127, 0, 0, 1],
            control.local_addr().unwrap().port(),
            false,
            false,
        );
        let mut options = vec![endpoint];
        options.resize(
            option_count,
            OptionValue {
                kind: option_type::CONFIGURATION,
                data: vec![0, 0],
            },
        );
        let entries: Vec<_> = (0..entry_count)
            .map(|index| {
                let mut entry = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    key().service,
                    1,
                    1,
                    index as u16 + 2,
                    3,
                    3,
                )
                .unwrap();
                entry.first_count = 1;
                entry
            })
            .collect();
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries,
            options,
        };
        let bytes = packet.encode(session).unwrap().encode().unwrap();
        if entry_count == 1025 {
            assert!(bytes.len() > 16 * 1024);
        }
        assert!(bytes.len() < 65507);
        control
            .send_to(&bytes, engine.local_addr().unwrap())
            .unwrap();
        let datagram = engine.udp.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(
            datagram.bytes, bytes,
            "one real UDP datagram, not smaller concatenated SD messages"
        );
        assert_eq!(datagram.source, control.local_addr().unwrap());
        assert_eq!(datagram.destination, engine.local_addr().unwrap().ip());
        engine.receive_datagram(datagram).unwrap();
        assert_eq!(engine.max_objects, 1024);
        assert_eq!(engine.peers.len(), 1);
        assert!(engine.provided.is_empty() && engine.events.is_empty());
        assert!(engine.outbound.iter().all(|packet| packet.reply));
        assert_eq!(
            engine
                .outbound
                .iter()
                .map(|packet| packet.packet.entries.len())
                .sum::<usize>(),
            entry_count
        );
        assert!(engine.outbound.len() <= DATAGRAM_REPLY_ENTRIES);
        engine.flush_outbound().unwrap();
        let mut confirmed = Vec::new();
        while confirmed.len() < entry_count {
            let (message, reply) = response(control);
            assert_eq!(message.session_id, expected_session);
            expected_session += 1;
            for entry in reply.entries {
                assert_eq!(entry.kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
                assert_eq!(entry.ttl, 0);
                confirmed.push(entry.group());
            }
        }
        assert_eq!(confirmed, (2..entry_count as u16 + 2).collect::<Vec<_>>());
        assert!(engine.outbound.is_empty());
    }
}
#[test]
fn full_datagram_reserves_every_nack_beyond_a_saturated_normal_queue() {
    let (mut engine, peer) = engine();
    engine.max_objects = 1024;
    engine.nonblocking = true;
    let address = peer.local_addr().unwrap();
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    for _ in 0..1024 {
        engine
            .send(vec![find.clone(); 86], vec![], address)
            .unwrap();
    }
    assert_eq!(engine.outbound.len(), 1024);
    // Independently encode a near-maximum UDP payload with four complete
    // SOME/IP-SD messages. Each Subscribe needs a NACK (missing endpoint).
    let mut bytes = Vec::new();
    for (session, count) in [1024usize, 1024, 1024, 1015].into_iter().enumerate() {
        bytes.extend_from_slice(&[0xff, 0xff, 0x81, 0]);
        bytes.extend_from_slice(&((20 + count * 16) as u32).to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&((session + 1) as u16).to_be_bytes());
        bytes.extend_from_slice(&[1, 1, 2, 0, 0xc0, 0, 0, 0]);
        bytes.extend_from_slice(&((count * 16) as u32).to_be_bytes());
        for _ in 0..count {
            bytes.extend_from_slice(&[6, 0, 0, 0, 0x12, 0x34, 0, 1, 1, 0, 0, 3, 0, 3, 0, 1]);
        }
        bytes.extend_from_slice(&0u32.to_be_bytes());
    }
    assert_eq!(bytes.len(), 65_504);
    engine
        .receive_datagram(crate::datagram::Datagram {
            bytes,
            source: address,
            destination: engine.udp.local_addr().ip(),
            interface: 0,
        })
        .unwrap();
    let normal = engine
        .outbound
        .iter()
        .filter(|packet| !packet.reply)
        .count();
    assert_eq!(normal, 1024);
    let replies: Vec<_> = engine
        .outbound
        .iter()
        .filter(|packet| packet.reply)
        .collect();
    assert_eq!(
        replies
            .iter()
            .map(|packet| packet.packet.entries.len())
            .sum::<usize>(),
        4087
    );
    assert!(replies.iter().all(|packet| {
        packet
            .packet
            .entries
            .iter()
            .all(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && entry.ttl == 0)
    }));
    assert!(replies.len() <= DATAGRAM_REPLY_ENTRIES);
    assert!(engine.outbound.len() <= engine.max_objects + DATAGRAM_REPLY_ENTRIES);
    assert!(
        engine
            .outbound
            .iter()
            .all(|packet| packet.packet.encode(1).unwrap().payload.len()
                <= someipx_wire::sd::MAX_PAYLOAD_BYTES)
    );
    assert!(engine.provided.is_empty());
    assert!(engine.events.is_empty());
    assert!(
        !engine.status().receive_paused,
        "another full receive window remains reserved"
    );
}

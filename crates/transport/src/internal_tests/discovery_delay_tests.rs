use super::*;
fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}
fn packet(entry: Entry) -> Packet {
    Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![],
    }
}
#[test]
fn find_is_ignored_during_initial_wait() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = raw.local_addr().unwrap();
    let (mut engine, raw) = super::test_peer::Peer::engine(raw, 16);
    raw.set_nonblocking(true).unwrap();
    engine
        .provide(
            key(),
            2,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], peer.port(), false, false)],
            vec![],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 1000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 1000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    engine
        .receive(
            packet(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 2, 3)),
            peer,
            1,
            false,
        )
        .unwrap();
    let mut bytes = [0; 512];
    assert!(
        raw.recv_from(&mut bytes).is_err(),
        "no unicast reply in initial wait"
    );
    engine
        .receive(
            packet(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 2, 3)),
            peer,
            1,
            true,
        )
        .unwrap();
    assert!(
        engine.delayed.is_empty(),
        "do not defer an ignored initial-wait request"
    );
}
#[test]
fn find_uses_exact_minor_and_all_standard_wildcards() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let peer = raw.local_addr().unwrap();
    let (mut engine, raw) = super::test_peer::Peer::engine(raw, 16);
    engine
        .provide(
            key(),
            2,
            60,
            vec![OptionValue::ipv4([127, 0, 0, 1], peer.port(), false, false)],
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
    engine.tick().unwrap();
    let mut bytes = [0; 512];
    raw.recv_from(&mut bytes).unwrap();
    engine
        .receive(
            packet(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 1, 3)),
            peer,
            1,
            false,
        )
        .unwrap();
    assert!(
        raw.recv_from(&mut bytes).is_err(),
        "Find minor is exact, not a minimum"
    );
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
        engine
            .receive(
                packet(Entry::service(
                    entry_type::FIND_SERVICE,
                    query.0,
                    query.1,
                    query.2,
                    query.3,
                    3,
                )),
                peer,
                (n + 2) as u16,
                false,
            )
            .unwrap();
        raw.recv_from(&mut bytes).unwrap();
    }
    // Offer compatibility remains minimum-minor matching on the client side.
    assert!(!DiscoveryEngine::initial_offer_matches(
        (0x1234, 1, 1, 1),
        key(),
        2
    ));
    assert!(DiscoveryEngine::offer_identity_matches(
        (0x1234, 1, 1, 1),
        key()
    ));
}
#[test]
fn multicast_answers_are_delayed_but_unicast_answers_are_immediate() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = raw.local_addr().unwrap();
    let (mut engine, raw) = super::test_peer::Peer::engine(raw, 16);
    raw.set_nonblocking(true).unwrap();
    engine
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], peer.port(), false, false)],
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
    engine.tick().unwrap();
    raw.set_nonblocking(false).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    raw.recv_from(&mut [0; 512]).unwrap();
    raw.set_nonblocking(true).unwrap();
    let find = || packet(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3));
    engine.receive(find(), peer, 1, true).unwrap();
    let mut bytes = [0; 512];
    assert!(raw.recv_from(&mut bytes).is_err());
    assert_eq!(engine.delayed.len(), 1);
    engine.origin -= Duration::from_millis(41);
    engine.tick().unwrap();
    raw.set_nonblocking(false).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Packet::decode(
            &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
            16,
            16
        )
        .unwrap()
        .entries[0]
            .kind,
        1
    );
    engine.receive(find(), peer, 1, false).unwrap();
    assert!(raw.recv_from(&mut bytes).is_ok());
    engine.receive(find(), peer, 2, true).unwrap();
    engine.withdraw(key()).unwrap();
    assert!(engine.delayed.is_empty());
}
#[test]
fn multicast_offer_delays_initial_subscription_and_unsubscribe_cancels_it() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = raw.local_addr().unwrap();
    let (mut engine, raw) = super::test_peer::Peer::engine(raw, 16);
    raw.set_nonblocking(true).unwrap();
    engine
        .configure_subscription_response_delay(50, 50)
        .unwrap();
    engine
        .configure_find(Some((60_000, 60_000, 100, 0)))
        .unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let offer_packet = |mut entry: Entry| {
        entry.first_count = 1;
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry],
            options: vec![OptionValue::ipv4([127, 0, 0, 1], peer.port(), false, false)],
        }
    };
    engine
        .receive(
            offer_packet(Entry::service(
                entry_type::OFFER_SERVICE,
                0x1234,
                1,
                1,
                0,
                3,
            )),
            peer,
            1,
            true,
        )
        .unwrap();
    engine
        .subscribe(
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
    let mut bytes = [0; 512];
    assert!(raw.recv_from(&mut bytes).is_err());
    assert_eq!(engine.delayed.len(), 1);
    let original_deadline = engine.delayed.front().unwrap().0;
    engine.origin -= Duration::from_millis(10);
    engine
        .receive(
            offer_packet(Entry::service(
                entry_type::OFFER_SERVICE,
                0x1234,
                1,
                1,
                0,
                3,
            )),
            peer,
            2,
            true,
        )
        .unwrap();
    assert_eq!(engine.delayed.len(), 1);
    assert_eq!(engine.delayed.front().unwrap().0, original_deadline);
    engine.origin -= Duration::from_millis(41);
    engine.tick().unwrap();
    raw.set_nonblocking(false).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    assert_eq!(
        Packet::decode(
            &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
            16,
            16
        )
        .unwrap()
        .entries[0]
            .kind,
        6
    );
    engine
        .receive(
            offer_packet(Entry::service(
                entry_type::OFFER_SERVICE,
                0x1234,
                1,
                1,
                0,
                3,
            )),
            peer,
            3,
            true,
        )
        .unwrap();
    assert_eq!(engine.delayed.len(), 1);
    let before_restart = engine.delayed.front().unwrap().0;
    engine.origin -= Duration::from_millis(10);
    engine
        .receive(
            offer_packet(Entry::service(
                entry_type::OFFER_SERVICE,
                0x1234,
                1,
                1,
                0,
                3,
            )),
            peer,
            1,
            true,
        )
        .unwrap();
    assert!(
        engine.delayed.is_empty(),
        "old boot still has a delayed Subscribe"
    );
    // The binding is for a new boot. Delay starts when its new receiver
    // is ready, not when the old receiver's delayed job was first queued.
    engine
        .subscribe(
            key(),
            1,
            1,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
        )
        .unwrap();
    assert_eq!(engine.delayed.len(), 1);
    assert!(engine.delayed.front().unwrap().0 >= before_restart + 10);
    engine.unsubscribe(key(), 1).unwrap();
    assert!(engine.delayed.is_empty());
}
#[test]
fn initial_find_delay_is_sampled_per_service_and_stays_in_range() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut engine, _raw) = super::test_peer::Peer::engine(raw, 256);
    engine.configure_find(Some((10, 100, 100, 0))).unwrap();
    let mut delays = std::collections::BTreeSet::new();
    for service in 1..100 {
        let before = engine.now();
        engine.find(service, 1, 1, 0).unwrap();
        let at = engine.find_schedule[&(service, 1, 1, 0)].0;
        assert!(at >= before + 10 && at <= engine.now() + 100);
        delays.insert(at - before);
    }
    assert!(delays.len() > 1);
    assert!(random_delay(2, 1).is_err());
    assert!(random_delay(0, 60_001).is_err());
    assert_eq!(random_delay(7, 7).unwrap(), 7);
}
#[test]
fn wildcard_find_uses_each_offers_response_policy() {
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let peer = raw.local_addr().unwrap();
    let (mut engine, raw) = super::test_peer::Peer::engine(raw, 16);
    for (instance, delay) in [(1, 20), (2, 80)] {
        engine
            .provide(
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
    engine.tick().unwrap();
    let mut bytes = [0; 512];
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    let initial = Packet::decode(
        &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(
        initial
            .entries
            .iter()
            .map(|e| e.instance)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([1, 2])
    );
    raw.set_nonblocking(true).unwrap();
    engine
        .receive(
            packet(Entry::service(
                entry_type::FIND_SERVICE,
                key().service,
                0xffff,
                1,
                0,
                0,
            )),
            peer,
            1,
            true,
        )
        .unwrap();
    assert_eq!(engine.delayed.len(), 2);
    engine.origin -= Duration::from_millis(25);
    engine.tick().unwrap();
    raw.set_nonblocking(false).unwrap();
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    let offer = Packet::decode(
        &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(offer.entries[0].instance, 1);
    raw.set_nonblocking(true).unwrap();
    assert!(raw.recv_from(&mut bytes).is_err());
    engine.origin -= Duration::from_millis(60);
    engine.tick().unwrap();
    raw.set_nonblocking(false).unwrap();
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    let offer = Packet::decode(
        &Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(offer.entries[0].instance, 2);
}

#[test]
fn simulated_engine_virtual_clock_drives_exact_deadlines_and_validity() {
    let local: SocketAddr = "10.10.0.1:30490".parse().unwrap();
    let multicast: SocketAddr = "239.255.43.91:30490".parse().unwrap();
    let peer: SocketAddr = "10.10.0.2:30490".parse().unwrap();
    let mut engine = DiscoveryEngine::simulated(local, multicast, 64, 0x51a0).unwrap();
    engine
        .provide(
            key(),
            1,
            2,
            vec![OptionValue::ipv4([10, 10, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 50,
                    repetition_base_ms: 100,
                    repetitions: 1,
                    cyclic_ms: 1000,
                },
                response_min_ms: 10,
                response_max_ms: 30,
            },
        )
        .unwrap();
    assert_eq!(engine.clock_ms(), 0);
    engine.advance_clock(49).unwrap();
    assert!(engine.pop_outbound().is_none());
    engine.advance_clock(1).unwrap();
    let (dst, raw) = engine.pop_outbound().expect("initial Offer at t=50ms");
    assert_eq!(dst, multicast);
    assert_eq!(engine.outbound_session(multicast), Some((2, true)));
    let msg = Message::decode(&raw, 1400, Default::default()).unwrap();
    assert_eq!(msg.session_id, 1);

    let mut sub =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 0, 2).unwrap();
    sub.first_count = 1;
    let sub_pkt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![sub],
        options: vec![OptionValue::ipv4([10, 10, 0, 2], 30600, false, false)],
    };
    engine
        .inject_datagram(crate::datagram::Datagram {
            bytes: sub_pkt.encode(1).unwrap().encode().unwrap(),
            source: peer,
            destination: local.ip(),
            interface: 0,
        })
        .unwrap();
    assert!(engine.has_peer(peer));
    let (ack_dst, _) = engine.pop_outbound().expect("unicast ACK");
    assert_eq!(ack_dst, peer);
    assert_eq!(engine.outbound_session(peer), Some((2, true)));
    let Some(Event::Subscribed { registration, .. }) = engine.next_event() else {
        panic!("expected Event::Subscribed");
    };
    let validity = engine
        .provider_subscription_validity(registration)
        .expect("live validity");
    assert!(validity.is_valid());

    // Subscribe accepted at t=50ms with TTL=2s expires at exact t=2050ms.
    engine.advance_clock(1999).unwrap();
    while engine.pop_outbound().is_some() {}
    assert_eq!(engine.clock_ms(), 2049);
    assert!(validity.is_valid());
    assert_eq!(engine.inspect().provided_subscriptions, 1);

    engine.advance_clock(1).unwrap();
    assert_eq!(engine.clock_ms(), 2050);
    assert!(!validity.is_valid());
    assert_eq!(engine.inspect().provided_subscriptions, 0);
    assert_eq!(engine.inspect().expired_provided_subscriptions, 0);
    assert_eq!(
        engine.outbound_session(peer),
        Some((2, true)),
        "subscription TTL expiry must not reset peer outbound Session ID"
    );
}

#[test]
fn cyclic_zero_stops_after_repetitions_and_replies_unicast_to_find() {
    let local: SocketAddr = "10.10.0.1:30490".parse().unwrap();
    let multicast: SocketAddr = "239.255.43.91:30490".parse().unwrap();
    let finder: SocketAddr = "10.10.0.2:41234".parse().unwrap();
    let mut engine = DiscoveryEngine::simulated(local, multicast, 64, 0x51a1).unwrap();
    let endpoints = vec![OptionValue::ipv4([10, 10, 0, 1], 30500, false, false)];
    let make_config = || OfferConfig {
        schedule: OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 1,
            cyclic_ms: 0,
        },
        response_min_ms: 0,
        response_max_ms: 0,
    };
    let decode_pkt = |raw: &[u8]| {
        Packet::decode(
            &Message::decode(raw, 1400, Default::default()).unwrap(),
            16,
            16,
        )
        .unwrap()
    };

    // Finite TTL with cyclic_ms = 0 must be rejected.
    assert!(
        engine
            .provide(key(), 0, 3, endpoints.clone(), vec![], make_config())
            .is_err()
    );

    // MAX_TTL with cyclic_ms = 0 is accepted.
    engine
        .provide(
            key(),
            0,
            someipx_wire::sd::MAX_TTL,
            endpoints.clone(),
            vec![],
            make_config(),
        )
        .unwrap();

    // Initial Wait (t=10): first Offer sent.
    engine.advance_clock(10).unwrap();
    let (target0, raw0) = engine.pop_outbound().expect("initial Offer");
    assert_eq!(target0, multicast);
    let pkt0 = decode_pkt(&raw0);
    assert_eq!(pkt0.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(pkt0.entries[0].ttl, someipx_wire::sd::MAX_TTL);

    // Repetition 1 (t=30): second Offer sent, entering silent Main Phase.
    engine.advance_clock(20).unwrap();
    let (target1, raw1) = engine.pop_outbound().expect("repetition Offer");
    assert_eq!(target1, multicast);
    let pkt1 = decode_pkt(&raw1);
    assert_eq!(pkt1.entries[0].kind, entry_type::OFFER_SERVICE);

    // Advance far into Main Phase: zero periodic multicast Offers emitted.
    engine.advance_clock(600_000).unwrap();
    assert!(
        engine.pop_outbound().is_none(),
        "cyclic_ms = 0 must emit zero periodic Offers in Main Phase"
    );

    // Unicast-flagged FindService receives a unicast Offer to the finder,
    // without restarting any periodic Offer timer.
    let find = packet(Entry::service(
        entry_type::FIND_SERVICE,
        key().service,
        key().instance,
        key().major,
        0xffff_ffff,
        3,
    ));
    engine
        .inject_datagram(crate::datagram::Datagram {
            bytes: find.encode(1).unwrap().encode().unwrap(),
            source: finder,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    engine.tick().unwrap();
    let (reply_target, reply_raw) = engine.pop_outbound().expect("unicast Find reply");
    assert_eq!(reply_target, finder);
    let reply_pkt = decode_pkt(&reply_raw);
    assert_eq!(reply_pkt.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(reply_pkt.entries[0].ttl, someipx_wire::sd::MAX_TTL);

    // Still zero periodic Offers afterwards.
    engine.advance_clock(600_000).unwrap();
    assert!(engine.pop_outbound().is_none());

    // Withdraw emits StopOffer and re-provide restarts Initial Wait cleanly.
    engine.withdraw(key()).unwrap();
    let (stop_target, stop_raw) = engine.pop_outbound().expect("StopOffer");
    assert_eq!(stop_target, multicast);
    assert_eq!(decode_pkt(&stop_raw).entries[0].ttl, 0);

    engine
        .provide(
            key(),
            0,
            someipx_wire::sd::MAX_TTL,
            endpoints,
            vec![],
            make_config(),
        )
        .unwrap();
    engine.advance_clock(10).unwrap();
    assert!(engine.pop_outbound().is_some());
}

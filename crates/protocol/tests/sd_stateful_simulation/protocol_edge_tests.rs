use super::*;

#[test]
fn offer_phases_ignore_find_in_initial_wait_and_enforce_main_phase_half_cycle_rule() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let finder_a = peer_addr(1);
    let finder_b = peer_addr(2);

    for seed in 0..8u64 {
        let mut rng = Prng::new(0x0ffe_0000 + seed);
        let initial_ms = 60 + (rng.range(80) as u64);
        let rep_base_ms = 50 + (rng.range(40) as u64);
        let repetitions = (1 + rng.range(3)) as u8;
        let cyclic_ms = 800 + (rng.range(600) as u64) * 2;
        let response_delay = 15 + (rng.range(25) as u64);

        let mut host = SimSdHost::new(local, multicast, 128, seed);
        let mut verifier = OutboundSessionVerifier::default();
        let svc = ServiceKey {
            service: 0x2100 + seed as u16,
            instance: 1,
            major: 1,
        };

        let now = host.now();
        host.machine
            .provide(
                now,
                svc,
                4,
                10,
                vec![OptionValue::ipv4(ipv4_octets(local), 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms,
                        repetition_base_ms: rep_base_ms,
                        repetitions,
                        cyclic_ms,
                    },
                    response_min_ms: response_delay,
                    response_max_ms: response_delay,
                },
            )
            .unwrap();

        // 1. Initial Wait `[0, initial_ms)`: PRS_SOMEIPSD_00839 ignores unicast/multicast Find.
        host.advance_ms(initial_ms / 2).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());

        let find_pkt = Packet {
            reboot: true,
            unicast: true,
            entries: vec![Entry::service(
                entry_type::FIND_SERVICE,
                svc.service,
                svc.instance,
                svc.major,
                4,
                1,
            )],
            options: vec![],
        };
        for (peer, dst, ses) in [
            (finder_a, local.ip(), 1u16),
            (finder_b, multicast.ip(), 1u16),
        ] {
            host.inject_datagram(find_pkt.encode(ses).unwrap().encode().unwrap(), peer, dst)
                .unwrap();
        }
        assert!(
            verifier.drain_and_verify(&mut host).is_empty(),
            "Initial Wait must ignore unicast Find immediately"
        );
        assert_eq!(
            host.machine.inspect(host.now()).delayed_actions,
            0,
            "Initial Wait must not queue delayed multicast Find responses"
        );

        let rem_before_initial = initial_ms - 1 - host.clock_ms();
        host.advance_ms(rem_before_initial).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());

        host.advance_ms(1).unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, multicast);
        assert_eq!(sent[0].2.entries[0].kind, entry_type::OFFER_SERVICE);

        // 2. Repetition Phase (`PRS_SOMEIPSD_00405..00411`)
        for r in 0..repetitions {
            let wait = rep_base_ms * (1u64 << r);
            host.advance_ms(wait - 1).unwrap();
            assert!(verifier.drain_and_verify(&mut host).is_empty());
            host.advance_ms(1).unwrap();
            let rep_sent = verifier.drain_and_verify(&mut host);
            assert_eq!(
                rep_sent.len(),
                1,
                "expected repetition {r} at exact deadline"
            );
            assert_eq!(rep_sent[0].0, multicast);
        }

        let main_entered_at = host.clock_ms();

        // 3. Main Phase half-cycle rule (`PRS_SOMEIPSD_00423`)
        host.advance_ms(cyclic_ms / 2 - 1).unwrap();
        host.inject_datagram(
            find_pkt.encode(2).unwrap().encode().unwrap(),
            finder_a,
            local.ip(),
        )
        .unwrap();
        let first_half_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(first_half_reply.len(), 1);
        assert_eq!(
            first_half_reply[0].0, finder_a,
            "Find strictly before half-cycle in Main Phase (entered at {main_entered_at}) must reply via unicast"
        );

        host.advance_ms(cyclic_ms / 2).unwrap();
        host.inject_datagram(
            find_pkt.encode(2).unwrap().encode().unwrap(),
            finder_b,
            local.ip(),
        )
        .unwrap();
        let second_half_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(second_half_reply.len(), 1);
        assert_eq!(
            second_half_reply[0].0, multicast,
            "Find at/after half-cycle in Main Phase must reply via multicast"
        );

        host.advance_ms(cyclic_ms / 2 - response_delay).unwrap();
        host.inject_datagram(
            find_pkt.encode(3).unwrap().encode().unwrap(),
            finder_b,
            multicast.ip(),
        )
        .unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());
        host.advance_ms(response_delay).unwrap();
        let delayed_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(delayed_reply.len(), 1);
        assert_eq!(delayed_reply[0].0, multicast);
    }
}

#[test]
fn peer_and_local_session_id_65535_wraparound_and_reboot_flag_transitions() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let remote_peer = peer_addr(10);
    let mut host = SimSdHost::new(local, multicast, 64, 0x7777);
    let mut verifier = OutboundSessionVerifier::default();

    let local_svc = ServiceKey {
        service: 0x3100,
        instance: 1,
        major: 1,
    };
    let remote_svc = ServiceKey {
        service: 0x3200,
        instance: 1,
        major: 1,
    };

    let now = host.now();
    host.machine
        .provide(
            now,
            local_svc,
            1,
            10,
            vec![OptionValue::ipv4(ipv4_octets(local), 30510, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 5_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    host.machine
        .find(
            now,
            remote_svc.service,
            remote_svc.instance,
            remote_svc.major,
            1,
            &mut host.sampler,
        )
        .unwrap();
    host.advance_ms(0).unwrap();
    let _ = verifier.drain_and_verify(&mut host);

    let make_offer = |reboot: bool, ttl: u32| {
        let mut entry = Entry::service(
            entry_type::OFFER_SERVICE,
            remote_svc.service,
            remote_svc.instance,
            remote_svc.major,
            1,
            ttl,
        );
        entry.first_count = 1;
        Packet {
            reboot,
            unicast: true,
            entries: vec![entry],
            options: vec![OptionValue::ipv4(
                ipv4_octets(remote_peer),
                30610,
                false,
                false,
            )],
        }
    };

    let make_sub = |reboot: bool, ttl: u32| {
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            local_svc.service,
            local_svc.instance,
            local_svc.major,
            1,
            0,
            ttl,
        )
        .unwrap();
        entry.first_count = 1;
        Packet {
            reboot,
            unicast: true,
            entries: vec![entry],
            options: vec![OptionValue::ipv4(
                ipv4_octets(remote_peer),
                30611,
                false,
                false,
            )],
        }
    };

    for ses in 1..=u16::MAX {
        let pkt = make_sub(true, 30);
        host.inject_datagram(
            pkt.encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            local.ip(),
        )
        .unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            sent[0].2.reboot,
            "first 65535 local unicast packets carry reboot=true"
        );
        while let Some(ev) = host.machine.next_event() {
            assert!(
                !matches!(ev, SdEvent::PeerRestarted(_)),
                "monotonic initial boot sessions 1..=65535 must never trigger PeerRestarted"
            );
        }
    }

    assert_eq!(host.machine.outbound_session(remote_peer), Some((1, false)));

    for ses in [65534u16, 65535] {
        host.inject_datagram(
            make_offer(true, 30).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            multicast.ip(),
        )
        .unwrap();
    }
    let mut saw_available = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::Available(ref r) if r.key == remote_svc) {
            saw_available = true;
        }
        assert!(!matches!(ev, SdEvent::PeerRestarted(_)));
    }
    assert!(saw_available);

    for ses in 1..=4u16 {
        host.inject_datagram(
            make_offer(false, 30).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            multicast.ip(),
        )
        .unwrap();
        host.inject_datagram(
            make_sub(false, 2).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            local.ip(),
        )
        .unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            !sent[0].2.reboot,
            "local outbound Reboot flag must clear to false after wrapping 65535 -> 1"
        );
        while let Some(ev) = host.machine.next_event() {
            assert!(
                !matches!(ev, SdEvent::PeerRestarted(_) | SdEvent::Unavailable { .. }),
                "normal 65535 -> 1 wraparound with reboot=false must not disrupt Offer or Subscription: {ev:?}"
            );
        }
    }

    host.advance_ms(2000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    let mut saw_unsub = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::Unsubscribed { key, .. } if key == local_svc) {
            saw_unsub = true;
        }
    }
    assert!(saw_unsub);
    assert_eq!(
        host.machine.outbound_session(remote_peer),
        Some((5, false)),
        "subscription TTL expiry must never reset local outbound Session ID or Reboot flag"
    );

    host.inject_datagram(
        make_offer(true, 10).encode(1).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = host.machine.next_event() {
        events.push(ev);
    }
    assert!(events.iter().any(|e| matches!(
        e,
        SdEvent::Unavailable {
            key,
            cause: RemoteLoss::Rebooted,
            ..
        } if *key == remote_svc
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::PeerRestarted(p) if *p == remote_peer))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::Available(r) if r.key == remote_svc))
    );

    host.inject_datagram(
        make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    while host.machine.next_event().is_some() {}
    host.inject_datagram(
        make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    let mut reboot_again = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::PeerRestarted(p) if p == remote_peer) {
            reboot_again = true;
        }
    }
    assert!(
        reboot_again,
        "reboot=true with session <= previous session must trigger reboot recovery"
    );
}

#[test]
fn dropped_subscribe_ack_retries_exhaustion_late_ack_and_stop_subscribe_recovery() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let provider_peer = peer_addr(25);
    let mut host = SimSdHost::new(local, multicast, 64, 0x4630);
    let mut verifier = OutboundSessionVerifier::default();

    let svc = ServiceKey {
        service: 0x4100,
        instance: 1,
        major: 1,
    };
    host.machine.configure_retry(200, 3).unwrap();
    let now = host.now();
    host.machine
        .find(
            now,
            svc.service,
            svc.instance,
            svc.major,
            0,
            &mut host.sampler,
        )
        .unwrap();

    let offer_pkt = |ttl: u32| {
        let mut e = Entry::service(
            entry_type::OFFER_SERVICE,
            svc.service,
            svc.instance,
            svc.major,
            0,
            ttl,
        );
        e.first_count = 1;
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![e],
            options: vec![OptionValue::ipv4(
                ipv4_octets(provider_peer),
                30700,
                false,
                false,
            )],
        }
    };
    host.inject_datagram(
        offer_pkt(5).encode(1).unwrap().encode().unwrap(),
        provider_peer,
        multicast.ip(),
    )
    .unwrap();
    while host.machine.next_event().is_some() {}

    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            2,
            3,
            vec![OptionValue::ipv4(ipv4_octets(local), 30800, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let initial_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(initial_tx.len(), 1);
    assert_eq!(initial_tx[0].0, provider_peer);
    assert_eq!(initial_tx[0].2.entries.len(), 1);
    assert_eq!(
        initial_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(initial_tx[0].2.entries[0].ttl, 3);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Pending,
            ..
        }) if key == svc
    ));

    for retry_idx in 1..=3 {
        host.advance_ms(199).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());
        host.advance_ms(1).unwrap();
        let retry_tx = verifier.drain_and_verify(&mut host);
        assert_eq!(
            retry_tx.len(),
            1,
            "expected retry #{retry_idx} at exact 200ms cadence"
        );
        assert_eq!(retry_tx[0].2.entries.len(), 2);
        assert_eq!(retry_tx[0].2.entries[0].ttl, 0);
        assert_eq!(retry_tx[0].2.entries[1].ttl, 3);
    }

    host.advance_ms(1000).unwrap();
    assert!(verifier.drain_and_verify(&mut host).is_empty());
    assert!(host.machine.next_event().is_none());

    let ack_pkt = |counter: u8, ttl: u32| {
        let ack = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
            svc.service,
            svc.instance,
            svc.major,
            1,
            counter,
            ttl,
        )
        .unwrap();
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![ack],
            options: vec![],
        }
    };
    host.inject_datagram(
        ack_pkt(2, 2).encode(1).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
            ..
        }) if key == svc
    ));

    let session_before_expiry = host.machine.outbound_session(provider_peer).unwrap();
    host.advance_ms(1999).unwrap();
    assert_eq!(host.clock_ms(), 3599);
    assert!(host.machine.next_event().is_none());
    assert_eq!(
        host.machine.inspect(host.now()).active_wanted_subscriptions,
        1
    );

    host.advance_ms(1).unwrap();
    assert_eq!(host.clock_ms(), 3600);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Expired,
            ..
        }) if key == svc
    ));
    assert_eq!(
        host.machine.outbound_session(provider_peer),
        Some(session_before_expiry),
        "consumer subscription TTL expiry must not reset outbound Session ID"
    );

    let now = host.now();
    host.machine.request_initial_value(now, svc, 1).unwrap();
    let rec_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(rec_tx.len(), 1);
    assert_eq!(rec_tx[0].2.entries.len(), 2);
    assert_eq!(rec_tx[0].2.entries[0].ttl, 0);
    assert_eq!(rec_tx[0].2.entries[1].ttl, 3);

    host.inject_datagram(
        offer_pkt(10).encode(2).unwrap().encode().unwrap(),
        provider_peer,
        multicast.ip(),
    )
    .unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    let now = host.now();
    host.machine.unsubscribe(now, svc, 1).unwrap();
    let stop_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(stop_tx.len(), 1);
    assert_eq!(stop_tx[0].2.entries.len(), 1);
    assert_eq!(
        stop_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(stop_tx[0].2.entries[0].ttl, 0);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Closed,
            ..
        }) if key == svc
    ));

    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            3,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30801, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let resub_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(resub_tx.len(), 1);
    assert_eq!(resub_tx[0].2.entries[0].counter(), 3);
    assert_eq!(resub_tx[0].2.entries[0].ttl, 4);
    let _ = host.machine.next_event();
    host.inject_datagram(
        ack_pkt(3, 4).encode(2).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
            ..
        }) if key == svc
    ));

    let now = host.now();
    host.machine.unsubscribe(now, svc, 1).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            4,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30802, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    host.advance_ms(10_000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    assert!(host.machine.remote_service(host.now(), svc).is_none());

    host.inject_datagram(
        ack_pkt(4, 4).encode(3).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(host.machine.next_event().is_none());
    assert_eq!(
        host.machine.inspect(host.now()).active_wanted_subscriptions,
        0
    );
}

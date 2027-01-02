use super::*;

#[test]
fn logical_peer_1024_capacity_assault_preserves_admitted_peers_and_exact_ttl_deadlines() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let mut host = SimSdHost::new(local, multicast, 1024, 0x1024_cafe);
    let mut verifier = OutboundSessionVerifier::default();

    let provided_svc = ServiceKey {
        service: 0x5000,
        instance: 1,
        major: 1,
    };
    let now = host.now();
    host.machine
        .provide(
            now,
            provided_svc,
            1,
            30,
            vec![OptionValue::ipv4(ipv4_octets(local), 30550, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 10_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    host.advance_ms(0).unwrap();
    let _ = verifier.drain_and_verify(&mut host);

    let mut established_peers = Vec::with_capacity(96);
    let mut remote_deadlines: BTreeMap<ServiceKey, u64> = BTreeMap::new();
    let mut sub_deadlines: Vec<(ProviderRegistration, u64)> = Vec::new();
    let mut peer_sessions: BTreeMap<SocketAddr, u16> = BTreeMap::new();

    for i in 0..48u32 {
        let p = peer_addr(100 + i);
        established_peers.push(p);
        let r_svc = ServiceKey {
            service: 0x5100 + i as u16,
            instance: 1,
            major: 1,
        };
        let now = host.now();
        host.machine
            .find(
                now,
                r_svc.service,
                r_svc.instance,
                r_svc.major,
                1,
                &mut host.sampler,
            )
            .unwrap();
        let ttl = 3 + (i % 16);
        let mut offer = Entry::service(
            entry_type::OFFER_SERVICE,
            r_svc.service,
            r_svc.instance,
            r_svc.major,
            1,
            ttl,
        );
        offer.first_count = 1;
        let pkt = Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![OptionValue::ipv4(
                ipv4_octets(p),
                31000 + i as u16,
                false,
                false,
            )],
        };
        host.inject_datagram(pkt.encode(1).unwrap().encode().unwrap(), p, multicast.ip())
            .unwrap();
        peer_sessions.insert(p, 2);
        remote_deadlines.insert(r_svc, host.clock_ms() + u64::from(ttl) * 1000);
        let _ = verifier.drain_and_verify(&mut host);
        while host.machine.next_event().is_some() {}
    }

    for i in 0..48u32 {
        let p = peer_addr(200 + i);
        established_peers.push(p);
        let ttl = 2 + (i % 16);
        let mut sub = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            provided_svc.service,
            provided_svc.instance,
            provided_svc.major,
            1,
            (i % 16) as u8,
            ttl,
        )
        .unwrap();
        sub.first_count = 1;
        let pkt = Packet {
            reboot: true,
            unicast: true,
            entries: vec![sub],
            options: vec![OptionValue::ipv4(
                ipv4_octets(p),
                32000 + i as u16,
                false,
                false,
            )],
        };
        host.inject_datagram(pkt.encode(1).unwrap().encode().unwrap(), p, local.ip())
            .unwrap();
        peer_sessions.insert(p, 2);
        let _ = verifier.drain_and_verify(&mut host);
        while let Some(ev) = host.machine.next_event() {
            if let SdEvent::Subscribed { registration, .. } = ev {
                assert!(
                    host.machine
                        .provider_subscription_active(host.now(), registration)
                );
                sub_deadlines.push((registration, host.clock_ms() + u64::from(ttl) * 1000));
            }
        }
    }

    assert_eq!(established_peers.len(), 96);
    assert_eq!(sub_deadlines.len(), 48);
    for &p in &established_peers {
        assert!(host.machine.has_peer(p));
    }

    for wave in 0..1600u32 {
        let attacker_phys = peer_addr(10_000 + wave);
        let datagram_bytes = match wave % 3 {
            0 => {
                let find = Entry::service(
                    entry_type::FIND_SERVICE,
                    provided_svc.service,
                    provided_svc.instance,
                    provided_svc.major,
                    1,
                    1,
                );
                Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![find],
                    options: vec![],
                }
                .encode(1)
                .unwrap()
                .encode()
                .unwrap()
            }
            1 => {
                let logical = peer_addr(50_000 + wave);
                let sd_opt = ipv4_sd_endpoint_option(ipv4_octets(logical), logical.port());
                let mut sub = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    provided_svc.service,
                    provided_svc.instance,
                    provided_svc.major,
                    99,
                    0,
                    3,
                )
                .unwrap();
                sub.first_option = 0;
                sub.first_count = 1;
                Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![sub],
                    options: vec![sd_opt],
                }
                .encode(1)
                .unwrap()
                .encode()
                .unwrap()
            }
            _ => {
                let mut sub = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    provided_svc.service,
                    provided_svc.instance,
                    provided_svc.major,
                    1,
                    0,
                    3,
                )
                .unwrap();
                sub.first_count = 1;
                let mut msg = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![sub],
                    options: vec![OptionValue::ipv4(
                        ipv4_octets(attacker_phys),
                        39000,
                        false,
                        false,
                    )],
                }
                .encode(1)
                .unwrap();
                let cut = msg.payload.len() - 2;
                msg.payload = msg.payload.slice(..cut);
                msg.encode().unwrap()
            }
        };

        let _ = host.inject_datagram(datagram_bytes, attacker_phys, local.ip());
        let _ = verifier.drain_and_verify(&mut host);
        while host.machine.next_event().is_some() {}

        let snap = host.machine.inspect(host.now());
        assert!(
            snap.peers <= 1024,
            "logical peer table exceeded 1024 ceiling: {}",
            snap.peers
        );

        if wave % 32 == 0 {
            let active_peer = established_peers[(wave as usize / 32) % established_peers.len()];
            let ses = peer_sessions.get_mut(&active_peer).unwrap();
            let find_pkt = Packet {
                reboot: true,
                unicast: true,
                entries: vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    provided_svc.service,
                    provided_svc.instance,
                    provided_svc.major,
                    1,
                    1,
                )],
                options: vec![],
            };
            host.inject_datagram(
                find_pkt.encode(*ses).unwrap().encode().unwrap(),
                active_peer,
                local.ip(),
            )
            .unwrap();
            *ses += 1;
            let replies = verifier.drain_and_verify(&mut host);
            assert_eq!(
                replies.len(),
                1,
                "admitted active peer must continue receiving responses when peer table is full"
            );
        }
    }

    let post_assault = host.machine.inspect(host.now());
    assert_eq!(post_assault.peers, 1024);
    assert!(
        post_assault.peer_capacity_drops > 500,
        "expected >500 peer capacity drops during 1600-peer assault, got {}",
        post_assault.peer_capacity_drops
    );
    for &p in &established_peers {
        assert!(
            host.machine.has_peer(p),
            "admitted active peer {p} was evicted during 1024-peer assault!"
        );
    }

    let mut all_deadlines: BTreeSet<u64> = remote_deadlines.values().copied().collect();
    for &(_, dl) in &sub_deadlines {
        all_deadlines.insert(dl);
    }

    for deadline in all_deadlines {
        let now = host.clock_ms();
        if deadline > now + 1 {
            host.advance_ms(deadline - 1 - now).unwrap();
            let _ = verifier.drain_and_verify(&mut host);
            while host.machine.next_event().is_some() {}
        }
        assert_eq!(host.clock_ms(), deadline - 1);
        for (&svc, &dl) in &remote_deadlines {
            if dl >= deadline {
                assert!(
                    host.machine.remote_service(host.now(), svc).is_some(),
                    "remote service {svc:?} expired prematurely at {} before {dl}",
                    deadline - 1
                );
            }
        }
        for &(reg, dl) in &sub_deadlines {
            if dl >= deadline {
                assert!(
                    host.machine.provider_subscription_active(host.now(), reg),
                    "provider subscription {reg:?} expired prematurely at {} before {dl}",
                    deadline - 1
                );
            }
        }

        host.advance_ms(1).unwrap();
        assert_eq!(host.clock_ms(), deadline);
        let _ = verifier.drain_and_verify(&mut host);
        while host.machine.next_event().is_some() {}

        for (&svc, &dl) in &remote_deadlines {
            if dl <= deadline {
                assert!(
                    host.machine.remote_service(host.now(), svc).is_none(),
                    "remote service {svc:?} failed to expire at exact deadline {dl}"
                );
            }
        }
        for &(reg, dl) in &sub_deadlines {
            if dl <= deadline {
                assert!(
                    !host.machine.provider_subscription_active(host.now(), reg),
                    "provider subscription {reg:?} failed to expire at exact deadline {dl}"
                );
            }
        }

        let snap = host.machine.inspect(host.now());
        assert_eq!(snap.expired_unreported_remotes, 0);
        assert_eq!(snap.expired_provided_subscriptions, 0);
    }

    host.machine.withdraw(provided_svc).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    for &p in &established_peers {
        assert!(host.machine.has_peer(p));
    }
    let drained = host.machine.inspect(host.now());
    assert_eq!(drained.active_offers, 0);
    assert_eq!(drained.withdrawing_offers, 0);
    assert_eq!(drained.active_remotes, 0);
    assert_eq!(drained.provided_subscriptions, 0);
}

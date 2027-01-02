use super::*;

#[derive(Clone, Copy)]
struct SimPeer {
    addr: SocketAddr,
    uni_cursor: SessionCursor,
    mcast_cursor: SessionCursor,
}

impl SimPeer {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            uni_cursor: SessionCursor::default(),
            mcast_cursor: SessionCursor::default(),
        }
    }

    fn reboot(&mut self) {
        self.uni_cursor = SessionCursor::default();
        self.mcast_cursor = SessionCursor::default();
    }
}

/// Runs one deterministic seeded interleaved SD simulation and returns a
/// structured trace covering packets, events, next deadlines, and resources.
fn run_seeded_sd_simulation(seed: u64, steps: usize, tie_order: TieOrder) -> TraceLog {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let mut rng = Prng::new(seed);
    let mut replay = ReplayRecorder::new(seed, tie_order);
    let mut trace = TraceLog::new();
    let mut host = SimSdHost::new(local, multicast, 1024, seed);
    let mut verifier = OutboundSessionVerifier::default();

    host.machine.configure_retry(150, 2).unwrap();
    let init_now = host.now();
    host.machine
        .configure_find(
            Some(FindTiming {
                initial_min_ms: 10,
                initial_max_ms: 40,
                repetition_base_ms: 100,
                repetitions: 2,
            }),
            init_now,
            &mut host.sampler,
        )
        .unwrap();
    host.machine
        .configure_subscription_response_delay(0, 20)
        .unwrap();

    let local_services: Vec<ServiceKey> = (0..4u16)
        .map(|i| ServiceKey {
            service: 0x6100 + i,
            instance: 1,
            major: 1,
        })
        .collect();
    let remote_services: Vec<ServiceKey> = (0..4u16)
        .map(|i| ServiceKey {
            service: 0x6200 + i,
            instance: 1,
            major: 1,
        })
        .collect();

    let mut active_peers: Vec<SimPeer> = (0..12u32)
        .map(|i| SimPeer::new(peer_addr(500 + i)))
        .collect();
    active_peers[0].uni_cursor.next = 65532;
    active_peers[0].mcast_cursor.next = 65532;
    active_peers[1].uni_cursor.next = 65533;
    active_peers[1].mcast_cursor.next = 65533;

    let mut admitted_protected_peers: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut offered_locally: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut active_queries: BTreeSet<(u16, u16, u8, u32)> = BTreeSet::new();
    let mut remote_offer_deadlines: BTreeMap<ServiceKey, (SocketAddr, u64)> = BTreeMap::new();
    let mut wanted_groups: BTreeMap<(ServiceKey, u16), (SocketAddr, u8)> = BTreeMap::new();
    let mut last_completed_tx: Option<TransmitId> = None;
    let mut assailant_cursor = 20_000u32;

    for (p_idx, peer) in active_peers.iter_mut().enumerate() {
        let (ses, reb) = peer.uni_cursor.step();
        let find = Packet {
            reboot: reb,
            unicast: true,
            entries: vec![Entry::service(
                entry_type::FIND_SERVICE,
                0x6100 + (p_idx as u16 % 4),
                1,
                1,
                1,
                1,
            )],
            options: vec![],
        };
        let _ = host.inject_datagram(
            find.encode(ses).unwrap().encode().unwrap(),
            peer.addr,
            local.ip(),
        );
        assert!(host.machine.has_peer(peer.addr));
        admitted_protected_peers.insert(peer.addr);
    }
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    for step in 0..steps {
        let roll = rng.range(100);
        replay.push(step, host.now(), format!("roll={roll}"));
        match roll {
            0..=10 => {
                let svc = local_services[rng.range(local_services.len())];
                if !offered_locally.contains(&svc) {
                    let initial_ms = [0u64, 25, 60][rng.range(3)];
                    let cyclic_ms = [400u64, 800, 1000][rng.range(3)];
                    let now = host.now();
                    if host
                        .machine
                        .provide(
                            now,
                            svc,
                            1,
                            3,
                            vec![OptionValue::ipv4(ipv4_octets(local), 30500, false, false)],
                            vec![1, 2],
                            OfferConfig {
                                schedule: OfferTiming {
                                    initial_ms,
                                    repetition_base_ms: 50,
                                    repetitions: (rng.range(3)) as u8,
                                    cyclic_ms,
                                },
                                response_min_ms: 0,
                                response_max_ms: 15,
                            },
                        )
                        .is_ok()
                    {
                        offered_locally.insert(svc);
                    }
                } else if rng.bool_pct(40) && host.machine.withdraw(svc).is_ok() {
                    offered_locally.remove(&svc);
                }
            }
            11..=18 => {
                let svc = remote_services[rng.range(remote_services.len())];
                let q = (svc.service, svc.instance, svc.major, 1u32);
                if !active_queries.contains(&q) {
                    let now = host.now();
                    if host
                        .machine
                        .find(now, q.0, q.1, q.2, q.3, &mut host.sampler)
                        .is_ok()
                    {
                        active_queries.insert(q);
                    }
                } else if rng.bool_pct(30) {
                    host.machine.forget_query(q);
                    active_queries.remove(&q);
                }
            }
            19..=31 => {
                let svc_idx = rng.range(remote_services.len());
                let svc = remote_services[svc_idx];
                let p_idx = if let Some(&(owner, _)) = remote_offer_deadlines.get(&svc) {
                    active_peers
                        .iter()
                        .position(|p| p.addr == owner)
                        .unwrap_or(svc_idx)
                } else {
                    svc_idx % active_peers.len()
                };
                let multicast_flag = rng.bool_pct(70);
                let ttl = if rng.bool_pct(80) {
                    (1 + rng.range(4)) as u32
                } else {
                    0
                };
                let (ses, reb) = if multicast_flag {
                    active_peers[p_idx].mcast_cursor.step()
                } else {
                    active_peers[p_idx].uni_cursor.step()
                };
                let peer_ip = active_peers[p_idx].addr;
                let mut entry = Entry::service(
                    entry_type::OFFER_SERVICE,
                    svc.service,
                    svc.instance,
                    svc.major,
                    1,
                    ttl,
                );
                entry.first_count = 1;
                let pkt = Packet {
                    reboot: reb,
                    unicast: true,
                    entries: vec![entry],
                    options: vec![OptionValue::ipv4(
                        ipv4_octets(peer_ip),
                        31500 + svc_idx as u16,
                        false,
                        false,
                    )],
                };
                let dst = if multicast_flag {
                    multicast.ip()
                } else {
                    local.ip()
                };
                if host
                    .inject_datagram(pkt.encode(ses).unwrap().encode().unwrap(), peer_ip, dst)
                    .is_ok()
                {
                    if ttl == 0 {
                        remote_offer_deadlines.remove(&svc);
                    } else if host.machine.remote_service(host.now(), svc).is_some() {
                        remote_offer_deadlines
                            .insert(svc, (peer_ip, host.clock_ms() + u64::from(ttl) * 1000));
                    }
                }
            }
            32..=45 => {
                let svc = remote_services[rng.range(remote_services.len())];
                let group = [1u16, 2][rng.range(2)];
                let now = host.now();
                if !host.machine.has_subscription(svc, group) {
                    if let Some(remote) = host.machine.remote_service(now, svc) {
                        let peer = remote.peer;
                        let counter = (rng.range(16)) as u8;
                        let ttl = (1 + rng.range(4)) as u32;
                        if host
                            .machine
                            .subscribe(
                                now,
                                svc,
                                group,
                                counter,
                                ttl,
                                vec![OptionValue::ipv4(
                                    ipv4_octets(local),
                                    32500 + group,
                                    false,
                                    false,
                                )],
                                true,
                                &mut host.sampler,
                            )
                            .is_ok()
                        {
                            wanted_groups.insert((svc, group), (peer, counter));
                        }
                    }
                } else if rng.bool_pct(40) {
                    let _ = host.machine.request_initial_value(now, svc, group);
                } else {
                    let _ = host.machine.unsubscribe(now, svc, group);
                    wanted_groups.remove(&(svc, group));
                }
            }
            46..=56 => {
                if !wanted_groups.is_empty() && rng.bool_pct(75) {
                    let keys: Vec<_> = wanted_groups.keys().copied().collect();
                    let (svc, group) = keys[rng.range(keys.len())];
                    let (peer_ip, counter) = wanted_groups[&(svc, group)];
                    if let Some(p_idx) = active_peers.iter().position(|p| p.addr == peer_ip) {
                        let (ses, reb) = active_peers[p_idx].uni_cursor.step();
                        let ttl = if rng.bool_pct(80) {
                            (1 + rng.range(4)) as u32
                        } else {
                            0
                        };
                        let ack = Entry::eventgroup(
                            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                            svc.service,
                            svc.instance,
                            svc.major,
                            group,
                            counter,
                            ttl,
                        )
                        .unwrap();
                        let pkt = Packet {
                            reboot: reb,
                            unicast: true,
                            entries: vec![ack],
                            options: vec![],
                        };
                        let _ = host.inject_datagram(
                            pkt.encode(ses).unwrap().encode().unwrap(),
                            peer_ip,
                            local.ip(),
                        );
                    }
                }
            }
            57..=68 => {
                let svc = local_services[rng.range(local_services.len())];
                let p_idx = rng.range(active_peers.len());
                let peer_ip = active_peers[p_idx].addr;
                let (ses, reb) = active_peers[p_idx].uni_cursor.step();
                let group = [1u16, 2, 3][rng.range(3)];
                let counter = (rng.range(4)) as u8;
                let ttl = if rng.bool_pct(75) {
                    (1 + rng.range(4)) as u32
                } else {
                    0
                };
                let mut sub = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    svc.service,
                    svc.instance,
                    svc.major,
                    group,
                    counter,
                    ttl,
                )
                .unwrap();
                sub.first_count = 1;
                let pkt = Packet {
                    reboot: reb,
                    unicast: true,
                    entries: vec![sub],
                    options: vec![OptionValue::ipv4(
                        ipv4_octets(peer_ip),
                        33500 + group,
                        false,
                        false,
                    )],
                };
                let _ = host.inject_datagram(
                    pkt.encode(ses).unwrap().encode().unwrap(),
                    peer_ip,
                    local.ip(),
                );
            }
            69..=76 => {
                let svc = local_services[rng.range(local_services.len())];
                let p_idx = rng.range(active_peers.len());
                let peer_ip = active_peers[p_idx].addr;
                let mcast = rng.bool_pct(50);
                let (ses, reb) = if mcast {
                    active_peers[p_idx].mcast_cursor.step()
                } else {
                    active_peers[p_idx].uni_cursor.step()
                };
                let minor = if rng.bool_pct(50) { 1 } else { u32::MAX };
                let find = Packet {
                    reboot: reb,
                    unicast: rng.bool_pct(85),
                    entries: vec![Entry::service(
                        entry_type::FIND_SERVICE,
                        if rng.bool_pct(80) {
                            svc.service
                        } else {
                            0xffff
                        },
                        svc.instance,
                        svc.major,
                        minor,
                        1,
                    )],
                    options: vec![],
                };
                let _ = host.inject_datagram(
                    find.encode(ses).unwrap().encode().unwrap(),
                    peer_ip,
                    if mcast { multicast.ip() } else { local.ip() },
                );
            }
            77..=81 => {
                let p_idx = rng.range(active_peers.len());
                active_peers[p_idx].reboot();
                let peer_ip = active_peers[p_idx].addr;
                let (ses, reb) = active_peers[p_idx].mcast_cursor.step();
                let empty_reboot = Packet {
                    reboot: reb,
                    unicast: true,
                    entries: vec![],
                    options: vec![],
                };
                let _ = host.inject_datagram(
                    empty_reboot.encode(ses).unwrap().encode().unwrap(),
                    peer_ip,
                    multicast.ip(),
                );
                remote_offer_deadlines.retain(|_, (owner, _)| *owner != peer_ip);
                wanted_groups.retain(|_, (owner, _)| *owner != peer_ip);
            }
            82..=85 => {
                // Inject transmit pressure: WouldBlock, hard failure, and stale/duplicate TransmitId completion.
                let now = host.now();
                if let Ok(Some(attempt)) = host.machine.prepare_transmit(now) {
                    if rng.bool_pct(50) {
                        let commit = host
                            .machine
                            .complete_transmit(attempt.id, TransmitOutcome::WouldBlock, now)
                            .unwrap();
                        assert_eq!(commit, TransmitCommit::Deferred);
                    } else {
                        let commit = host
                            .machine
                            .complete_transmit(
                                attempt.id,
                                TransmitOutcome::Failed(TransmitErrorKind::NetworkUnreachable),
                                now,
                            )
                            .unwrap();
                        assert!(matches!(
                            commit,
                            TransmitCommit::ReplyBackedOff | TransmitCommit::Dropped
                        ));
                    }
                    // Duplicate completion on same TransmitId must always be ignored!
                    assert_eq!(
                        host.machine
                            .complete_transmit(attempt.id, TransmitOutcome::Sent, now)
                            .unwrap(),
                        TransmitCommit::IgnoredStale
                    );
                } else if let Some(stale_id) = last_completed_tx {
                    assert_eq!(
                        host.machine
                            .complete_transmit(stale_id, TransmitOutcome::Sent, now)
                            .unwrap(),
                        TransmitCommit::IgnoredStale
                    );
                }
            }
            86..=89 => {
                let burst = 24 + rng.range(64);
                for _ in 0..burst {
                    let attacker = peer_addr(assailant_cursor);
                    assailant_cursor += 1;
                    let find = Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![Entry::service(entry_type::FIND_SERVICE, 0x6100, 1, 1, 1, 1)],
                        options: vec![],
                    };
                    let _ = host.inject_datagram(
                        find.encode(1).unwrap().encode().unwrap(),
                        attacker,
                        local.ip(),
                    );
                }
            }
            _ => {
                let delta = [10u64, 45, 160, 520, 1250][rng.range(5)];
                host.advance_ms(delta).unwrap();
            }
        }

        // Drain frames already sent during this step first (preserving exact send order),
        // then tick and flush any newly queued transmits while recording last TransmitId.
        let now = host.now();
        for (target, raw) in host.sent.drain(..) {
            let (_, ses, pkt) = verifier.verify_frame(target, &raw);
            trace.record(TraceEntry {
                step,
                node: "sd".into(),
                time: now,
                identity: target.to_string(),
                action: "tx".into(),
                outcome: format!("ses={ses}:entries={}", pkt.entries.len()),
                resources: BTreeMap::new(),
            });
        }
        let _ = host.machine.tick(now, &mut host.sampler);
        while let Ok(Some(attempt)) = host.machine.prepare_transmit(now) {
            let target = attempt.target;
            let bytes = attempt.bytes;
            let id = attempt.id;
            let commit = host
                .machine
                .complete_transmit(id, TransmitOutcome::Sent, now)
                .unwrap();
            assert_eq!(commit, TransmitCommit::Sent);
            last_completed_tx = Some(id);
            let (_, ses, pkt) = verifier.verify_frame(target, &bytes);
            trace.record(TraceEntry {
                step,
                node: "sd".into(),
                time: now,
                identity: target.to_string(),
                action: "tx".into(),
                outcome: format!("ses={ses}:entries={}", pkt.entries.len()),
                resources: BTreeMap::new(),
            });
        }
        verifier.verify_machine_sessions(&host.machine);

        while let Some(ev) = host.machine.next_event() {
            if let SdEvent::Subscription {
                state: SubscriptionState::Rejected(reason),
                ..
            } = ev
            {
                assert!(matches!(
                    reason,
                    SubscriptionRejection::PeerNack
                        | SubscriptionRejection::InvalidAck
                        | SubscriptionRejection::LocalEventCapacity
                ));
            }
            trace.record(TraceEntry {
                step,
                node: "sd".into(),
                time: now,
                identity: "event".into(),
                action: "ev".into(),
                outcome: format!("{ev:?}"),
                resources: BTreeMap::new(),
            });
        }

        let snap = host.machine.inspect(now);
        let deadline = host.machine.next_deadline(now).map(|d| d.as_micros());
        trace.record(TraceEntry {
            step,
            node: "sd".into(),
            time: now,
            identity: "state".into(),
            action: "snapshot".into(),
            outcome: format!("dl={deadline:?}"),
            resources: BTreeMap::from([
                ("peers".into(), snap.peers as u64),
                ("offers".into(), snap.active_offers as u64),
                ("remotes".into(), snap.active_remotes as u64),
                ("wanted".into(), snap.wanted_subscriptions as u64),
                ("prov".into(), snap.provided_subscriptions as u64),
                ("out".into(), snap.outbound_packets as u64),
            ]),
        });

        replay.assert_or_report(
            snap.peers <= 1024,
            format!("step={step}: peers {} exceeded 1024 cap", snap.peers),
        );
        for &protected in &admitted_protected_peers {
            replay.assert_or_report(
                host.machine.has_peer(protected),
                format!("step={step}: admitted active peer {protected} was evicted!"),
            );
        }
        assert_eq!(
            snap.expired_unreported_remotes, 0,
            "step={step}: expired remote Offer lingered after clock tick"
        );
        assert_eq!(
            snap.expired_provided_subscriptions, 0,
            "step={step}: expired provider Subscription lingered after clock tick"
        );
        assert_eq!(
            snap.expired_active_wanted_subscriptions, 0,
            "step={step}: expired consumer Subscription remained Active"
        );

        remote_offer_deadlines.retain(|&svc, &mut (_, dl)| {
            if snap.now.as_millis() >= dl {
                assert!(
                    host.machine.remote_service(now, svc).is_none(),
                    "step={step}: remote service {svc:?} still active at {} >= deadline {dl}",
                    snap.now.as_millis()
                );
                false
            } else {
                true
            }
        });
    }

    // Final TTL drain
    for svc in offered_locally {
        let _ = host.machine.withdraw(svc);
    }
    for q in active_queries {
        host.machine.forget_query(q);
    }
    for svc in &remote_services {
        let now = host.now();
        let _ = host.machine.release_service(now, *svc, &mut host.sampler);
    }
    host.advance_ms(30_000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    host.advance_ms(1_000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    for &protected in &admitted_protected_peers {
        assert!(
            host.machine.has_peer(protected),
            "admitted peer {protected} lost after TTL drain"
        );
    }
    let final_snap = host.machine.inspect(host.now());
    assert_eq!(final_snap.active_offers, 0);
    assert_eq!(final_snap.withdrawing_offers, 0);
    assert_eq!(final_snap.active_remotes, 0);
    assert_eq!(final_snap.expired_unreported_remotes, 0);
    assert_eq!(final_snap.wanted_subscriptions, 0);
    assert_eq!(final_snap.active_wanted_subscriptions, 0);
    assert_eq!(final_snap.expired_active_wanted_subscriptions, 0);
    assert_eq!(final_snap.provided_subscriptions, 0);
    assert_eq!(final_snap.expired_provided_subscriptions, 0);
    assert_eq!(final_snap.delayed_actions, 0);
    assert_eq!(final_snap.scheduled_finds, 0);
    assert_eq!(final_snap.outbound_packets, 0);

    trace
}

#[test]
fn seeded_interleaved_sd_stateful_simulation() {
    let config = SimConfig::from_env(24, 350);
    for seed in config.seeds(0x5d5d_0000_0000_0000, 0x1337) {
        let trace = run_seeded_sd_simulation(seed, config.steps, config.tie_order);
        assert!(!trace.entries().is_empty());
    }
}

#[test]
fn simultaneous_event_order_permutation_preserves_sd_invariants() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let peer_a = peer_addr(11);
    let peer_b = peer_addr(12);
    let svc = ServiceKey {
        service: 0x7100,
        instance: 1,
        major: 1,
    };

    #[derive(Clone, Debug)]
    enum SimAction {
        SubscribeA,
        SubscribeB,
        FindA,
        Tick,
    }

    for tie_order in [TieOrder::Fifo, TieOrder::Lifo, TieOrder::Seeded(0xabcd)] {
        let mut host = SimSdHost::new(local, multicast, 64, 0x7100);
        let mut verifier = OutboundSessionVerifier::default();
        let now = host.now();
        host.machine
            .provide(
                now,
                svc,
                1,
                10,
                vec![OptionValue::ipv4(ipv4_octets(local), 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 0,
                        repetition_base_ms: 100,
                        repetitions: 0,
                        cyclic_ms: 5000,
                    },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
        host.advance_ms(0).unwrap();
        let _ = verifier.drain_and_verify(&mut host);

        let mut queue: EventQueue<SimAction> = EventQueue::new(tie_order);
        let t = MonoTime::from_millis(50).unwrap();
        queue.schedule(t, SimAction::SubscribeA);
        queue.schedule(t, SimAction::SubscribeB);
        queue.schedule(t, SimAction::FindA);
        queue.schedule(t, SimAction::Tick);
        if matches!(tie_order, TieOrder::Seeded(_)) {
            queue.permute_simultaneous(t, &mut Prng::new(0xabcd));
        }

        host.clock.advance_to(t);
        let mut a_ses = 1u16;
        while let Some(ev) = queue.pop_due(t) {
            match ev.payload {
                SimAction::SubscribeA => {
                    let mut e = Entry::eventgroup(
                        entry_type::SUBSCRIBE_EVENTGROUP,
                        svc.service,
                        svc.instance,
                        svc.major,
                        1,
                        1,
                        3,
                    )
                    .unwrap();
                    e.first_count = 1;
                    let pkt = Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![e],
                        options: vec![OptionValue::ipv4(ipv4_octets(peer_a), 31001, false, false)],
                    };
                    host.inject_datagram(
                        pkt.encode(a_ses).unwrap().encode().unwrap(),
                        peer_a,
                        local.ip(),
                    )
                    .unwrap();
                    a_ses += 1;
                }
                SimAction::SubscribeB => {
                    let mut e = Entry::eventgroup(
                        entry_type::SUBSCRIBE_EVENTGROUP,
                        svc.service,
                        svc.instance,
                        svc.major,
                        1,
                        2,
                        3,
                    )
                    .unwrap();
                    e.first_count = 1;
                    let pkt = Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![e],
                        options: vec![OptionValue::ipv4(ipv4_octets(peer_b), 31002, false, false)],
                    };
                    host.inject_datagram(
                        pkt.encode(1).unwrap().encode().unwrap(),
                        peer_b,
                        local.ip(),
                    )
                    .unwrap();
                }
                SimAction::FindA => {
                    let pkt = Packet {
                        reboot: true,
                        unicast: true,
                        entries: vec![Entry::service(
                            entry_type::FIND_SERVICE,
                            svc.service,
                            svc.instance,
                            svc.major,
                            1,
                            1,
                        )],
                        options: vec![],
                    };
                    host.inject_datagram(
                        pkt.encode(a_ses).unwrap().encode().unwrap(),
                        peer_a,
                        local.ip(),
                    )
                    .unwrap();
                    a_ses += 1;
                }
                SimAction::Tick => {
                    host.machine.tick(t, &mut host.sampler).unwrap();
                }
            }
            let _ = verifier.drain_and_verify(&mut host);
        }

        // Regardless of tie-breaking order, both peers must be active subscribers and
        // all outbound sessions must remain strictly monotonic.
        assert_eq!(host.machine.subscribers(host.now(), svc, 1).len(), 2);
        assert_eq!(host.machine.inspect(host.now()).provided_subscriptions, 2);
    }
}

#[test]
fn cross_process_identical_sd_replay_matches_packets_events_deadlines_and_resources() {
    const CHILD_ENV: &str = "SOMEIPX_SD_SIM_CROSS_PROCESS_CHILD";
    let seed = 0x5d5d_0000_0000_0042u64;
    let steps = 120usize;

    if std::env::var_os(CHILD_ENV).is_some() {
        let trace = run_seeded_sd_simulation(seed, steps, TieOrder::Fifo);
        println!("SD_TRACE_BEGIN");
        for line in trace.render_lines() {
            println!("{line}");
        }
        println!("SD_TRACE_END");
        return;
    }

    let parent_trace = run_seeded_sd_simulation(seed, steps, TieOrder::Fifo);
    let expected_lines = parent_trace.render_lines();

    let exe = std::env::current_exe().expect("current test executable");
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("seeded_simulation::cross_process_identical_sd_replay_matches_packets_events_deadlines_and_resources")
        .arg("--nocapture")
        .env(CHILD_ENV, "1")
        .output()
        .expect("spawn child process for cross-process SD replay");
    assert!(
        output.status.success(),
        "child replay process failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf-8 child stdout");
    let child_lines: Vec<String> = stdout
        .lines()
        .skip_while(|line| *line != "SD_TRACE_BEGIN")
        .skip(1)
        .take_while(|line| *line != "SD_TRACE_END")
        .map(str::to_owned)
        .collect();
    assert!(!child_lines.is_empty(), "child emitted empty SD trace");
    assert_eq!(
        child_lines, expected_lines,
        "cross-process SD replay diverged in packets, events, deadlines, or resource snapshots!"
    );
}

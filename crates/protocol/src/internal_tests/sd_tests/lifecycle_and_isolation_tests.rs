use super::super::*;
use super::*;
use crate::id::{ProviderTransport, ServiceKey};
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

#[test]
fn writable_ack_pre_flush_before_next_datagram_stop_subscribe() {
    let mut m = make_provided_machine(32);
    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_a()), peer_a(), 1, false).unwrap();
    let _ = flush_all(&mut m, ms(0));
    while m.next_event().is_some() {}

    let mut pair = subscribe_pkt(peer_a());
    let mut stop = pair.entries[0].clone();
    stop.ttl = 0;
    pair.entries.insert(0, stop);

    let d1 = pair.encode(2).unwrap().encode().unwrap();
    let d2 = pair.encode(3).unwrap().encode().unwrap();

    // Deliver d1 (leaves ACK queued).
    let pre1 = deliver_datagram(&mut m, ms(10), d1, peer_a(), local_addr().ip(), true).unwrap();
    assert!(pre1.is_empty());
    let first = m.provided[&(key(), 1, peer_a(), 3)].registration;

    // Deliver d2 with pre_flush=true: flushes d1's ACK BEFORE d2's StopSubscribe runs!
    let pre2 = deliver_datagram(&mut m, ms(10), d2, peer_a(), local_addr().ip(), true).unwrap();
    let current = m.provided[&(key(), 1, peer_a(), 3)].registration;
    assert_ne!(first, current);
    assert_eq!(pre2.len(), 1);
    assert_eq!(
        pre2[0].2.entries.iter().map(|e| e.ttl).collect::<Vec<_>>(),
        vec![3]
    );

    let final_tx = flush_all(&mut m, ms(10));
    assert_eq!(final_tx.len(), 1);
    assert_eq!(
        final_tx[0]
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(!m.provider_subscription_active(ms(10), first));
    assert!(m.provider_subscription_active(ms(10), current));
}

#[test]
fn unsubscribe_then_resubscribe_and_shutdown_drain_under_queue_and_write_pressure() {
    let mut m = make_machine(1);
    let mut sampler = FixedDelaySampler::min();
    m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
    offer.first_count = 1;
    deliver_packet(
        &mut m,
        ms(0),
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![OptionValue::ipv4(ipv4(peer_a()), 30500, false, false)],
        },
        peer_a(),
        1,
        false,
    )
    .unwrap();
    while m.next_event().is_some() {}
    m.subscribe(
        ms(0),
        key(),
        1,
        3,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
        true,
        &mut sampler,
    )
    .unwrap();
    let _ = flush_all(&mut m, ms(0));
    while m.next_event().is_some() {}

    // Saturate the 1-slot normal queue so unsubscribe cannot queue StopSubscribe immediately.
    m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(
        m.unsubscribe(ms(10), key(), 1),
        Err(SdError::ResourceExhausted)
    );
    assert!(!m.has_subscription(key(), 1));
    // Re-subscribing before StopSubscribe finishes must be rejected without reviving intent.
    assert_eq!(
        m.subscribe(
            ms(10),
            key(),
            1,
            4,
            3,
            vec![OptionValue::ipv4(ipv4(local_addr()), 30502, false, false)],
            true,
            &mut sampler,
        ),
        Err(SdError::Wire(WireError::Configuration))
    );

    // Drain blocking normal packet, queue StopSubscribe, inject WouldBlock + PermissionDenied, then succeed.
    let _ = flush_all(&mut m, ms(10));
    m.tick(ms(10), &mut sampler).unwrap();
    assert_eq!(
        m.flush_next(ms(10), |_, _| TransmitOutcome::WouldBlock)
            .unwrap(),
        Some(TransmitCommit::Deferred)
    );
    assert_eq!(
        m.flush_next(ms(10), |_, _| {
            TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied)
        })
        .unwrap(),
        Some(TransmitCommit::Dropped)
    );
    m.tick(ms(70), &mut sampler).unwrap();
    let stop = flush_all(&mut m, ms(70));
    assert_eq!(stop.len(), 1);
    assert_eq!(stop[0].2.entries[0].ttl, 0);
    m.tick(ms(70), &mut sampler).unwrap();
    assert!(matches!(
        m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Closed,
            ..
        })
    ));
    assert!(!m.wanted.contains_key(&(key(), 1)));

    // Resubscribe cleanly with new counter 4 and test begin_shutdown / step_shutdown draining.
    m.subscribe(
        ms(80),
        key(),
        1,
        4,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30502, false, false)],
        true,
        &mut sampler,
    )
    .unwrap();
    let _ = flush_all(&mut m, ms(80));
    // Leave event queue full during shutdown to verify shutdown wire flush does not block on events.
    m.begin_shutdown();
    m.step_shutdown(ms(90));
    let shut = flush_all(&mut m, ms(90));
    assert_eq!(shut.len(), 1);
    assert_eq!(shut[0].2.entries[0].ttl, 0);
    m.step_shutdown(ms(90));
    assert!(m.shutdown_complete());
}

#[test]
fn ack_multicast_capability_and_consumer_readiness_are_explicit_data() {
    for allow_multicast in [false, true] {
        let mut m = make_machine(32);
        let mut sampler = FixedDelaySampler::min();
        m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
        offer.first_count = 1;
        deliver_packet(
            &mut m,
            ms(0),
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![offer],
                options: vec![OptionValue::ipv4(ipv4(peer_a()), 30500, false, false)],
            },
            peer_a(),
            1,
            false,
        )
        .unwrap();
        while m.next_event().is_some() {}

        m.subscribe(
            ms(0),
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
            allow_multicast,
            &mut sampler,
        )
        .unwrap();
        let _ = flush_all(&mut m, ms(0));
        while m.next_event().is_some() {}

        let mut ack =
            Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3).unwrap();
        ack.first_count = 1;
        deliver_packet(
            &mut m,
            ms(10),
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![ack],
                options: vec![OptionValue::ipv4([239, 1, 2, 3], 30502, false, true)],
            },
            peer_a(),
            2,
            false,
        )
        .unwrap();
        let expected = if allow_multicast {
            SubscriptionState::Active
        } else {
            SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
        };
        assert_eq!(m.wanted[&(key(), 1)].state, expected);

        // When consumer readiness is explicitly false, even a unicast ACK is rejected.
        m.unsubscribe(ms(20), key(), 1).unwrap();
        let _ = flush_all(&mut m, ms(20));
        m.tick(ms(20), &mut sampler).unwrap();
        while m.next_event().is_some() {}
        m.subscribe(
            ms(20),
            key(),
            1,
            4,
            3,
            vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
            allow_multicast,
            &mut sampler,
        )
        .unwrap();
        let _ = flush_all(&mut m, ms(20));
        while m.next_event().is_some() {}
        m.set_wanted_readiness(key(), 1, false);
        let uni_ack =
            Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 4, 3).unwrap();
        deliver_packet(
            &mut m,
            ms(25),
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![uni_ack],
                options: vec![],
            },
            peer_a(),
            3,
            false,
        )
        .unwrap();
        assert_eq!(
            m.wanted[&(key(), 1)].state,
            SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
        );
    }
}

#[test]
fn link_local_ipv6_sd_endpoint_option_preserves_scope_id_and_peer_history() {
    let index = 7u32;
    let local = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        30490,
        0,
        index,
    ));
    let mcast = SocketAddr::V6(std::net::SocketAddrV6::new(
        "ff02::114".parse().unwrap(),
        30490,
        0,
        index,
    ));
    let peer = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::2".parse().unwrap(),
        30490,
        0,
        index,
    ));
    let mut m = SdMachine::new(local, mcast, index, 32).unwrap();
    let mut endpoint = OptionValue::ip(peer.ip(), peer.port(), false, false);
    endpoint.kind = option_type::IPV6_SD_ENDPOINT;
    let with_opt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![endpoint],
    };
    let empty = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![],
    };
    deliver_packet(&mut m, ms(0), empty.clone(), peer, 1, false).unwrap();
    m.peers.get_mut(&peer).unwrap().send.sent();
    deliver_packet(&mut m, ms(1), with_opt.clone(), peer, 2, false).unwrap();
    deliver_packet(&mut m, ms(2), empty, peer, 3, false).unwrap();
    assert_eq!(m.peers.len(), 1);
    assert_eq!(m.peers[&peer].send.next, 2);
    assert!(m.next_event().is_none());

    deliver_packet(&mut m, ms(3), with_opt, peer, 2, false).unwrap();
    assert!(matches!(m.next_event(), Some(SdEvent::PeerRestarted(p)) if p == peer));
    assert_eq!(m.peers.len(), 1);
}

#[test]
fn subscription_framing_matrix_controls_reply_and_admission() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Reply {
        None,
        Nack,
        Ack,
    }
    fn word(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    let check = |condition: &str, mutate: fn(&mut Vec<u8>), expected: Reply| {
        let mut sd = make_provided_machine(32);
        let mut bytes = subscribe_pkt(peer_a()).encode(1).unwrap().encode().unwrap();
        mutate(&mut bytes);
        let res = deliver_datagram(&mut sd, ms(0), bytes, peer_a(), local_addr().ip(), false);
        let replies: Vec<_> = sd
            .outbound
            .iter()
            .filter(|item| item.reply)
            .flat_map(|item| {
                assert_eq!(item.target, peer_a());
                &item.packet.entries
            })
            .collect();
        let actual = match replies.as_slice() {
            [] => Reply::None,
            [entry] => {
                assert_eq!(entry.kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
                assert_eq!(
                    (
                        entry.service,
                        entry.instance,
                        entry.major,
                        entry.group(),
                        entry.counter()
                    ),
                    (0x1234, 1, 1, 1, 3)
                );
                match entry.ttl {
                    0 => Reply::Nack,
                    3 => Reply::Ack,
                    ttl => panic!("unexpected TTL {ttl}"),
                }
            }
            _ => panic!("{condition}: extra replies"),
        };
        assert_eq!(actual, expected, "{condition}: {res:?}");
        assert_eq!(
            sd.provided.len(),
            usize::from(actual == Reply::Ack),
            "{condition}: admission"
        );
    };

    check("unspecified endpoint", |b| b[48..52].fill(0), Reply::Nack);
    check(
        "empty option",
        |b| {
            b.truncate(47);
            word(b, 4, 39);
            word(b, 40, 3);
            b[44..46].fill(0);
        },
        Reply::Nack,
    );
    check("missing referenced option", |b| b[27] = 0x20, Reply::Nack);
    check("unknown endpoint type", |b| b[46] = 0x77, Reply::Nack);
    check("unsupported transport", |b| b[53] = 1, Reply::Nack);
    check("entry array overrun", |b| word(b, 20, 64), Reply::None);
    check("empty entry array", |b| word(b, 20, 0), Reply::None);
    check("unavailable option bytes", |b| b[45] = 14, Reply::Nack);
    check(
        "declared array overruns message after complete option",
        |b| word(b, 40, 13),
        Reply::None,
    );
    check(
        "referenced option crosses declared array",
        |b| word(b, 40, 11),
        Reply::Nack,
    );
    check("incomplete SOME/IP frame", |b| word(b, 4, 49), Reply::None);
    check(
        "trailing data after message",
        |b| b.extend(b"00:01"),
        Reply::Ack,
    );
    check("wrong SD method", |b| b[3] ^= 1, Reply::None);
}

#[test]
fn offer_requirements_reject_unusable_offer_without_renewing_lease() {
    let mut m = make_machine(32);
    let mut sampler = FixedDelaySampler::min();
    m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
    m.sync_offer_requirements(BTreeMap::from([(
        key(),
        OfferRequirements {
            udp_required: true,
            tcp_required: false,
        },
    )]));
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let mk = |entry, tcp| Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4(ipv4(peer_a()), 30500, tcp, false)],
    };
    // TCP-only offer rejected.
    deliver_packet(&mut m, ms(0), mk(offer.clone(), true), peer_a(), 1, false).unwrap();
    assert!(!m.remote.contains_key(&key()));
    assert!(m.next_event().is_none());
    // UDP offer admitted.
    deliver_packet(&mut m, ms(0), mk(offer.clone(), false), peer_a(), 2, false).unwrap();
    assert!(matches!(m.next_event(), Some(SdEvent::Available(_))));
    let lease = m.remote[&key()].lease;
    // Later TCP-only offer cannot renew lease.
    offer.ttl = 30;
    deliver_packet(&mut m, ms(50), mk(offer.clone(), true), peer_a(), 3, false).unwrap();
    assert_eq!(m.remote[&key()].lease, lease);
    // StopOffer still withdraws cached service even if options don't satisfy current requirements.
    offer.ttl = 0;
    deliver_packet(&mut m, ms(60), mk(offer, true), peer_a(), 4, false).unwrap();
    assert!(!m.remote.contains_key(&key()));
}

#[test]
fn provider_registration_generation_exhaustion_nacks_new_keeps_renewal() {
    let mut m = make_provided_machine(32);
    m.next_provider_registration = Some(u64::MAX);
    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_a()), peer_a(), 1, false).unwrap();
    let _ = flush_all(&mut m, ms(0));
    let reg = m.provided[&(key(), 1, peer_a(), 3)].registration;
    assert_eq!(reg.generation(), u64::MAX);
    assert_eq!(m.next_provider_registration, None);

    // Renewal still succeeds.
    deliver_packet(&mut m, ms(10), subscribe_pkt(peer_a()), peer_a(), 2, false).unwrap();
    let tx = flush_all(&mut m, ms(10));
    assert_eq!(tx[0].2.entries[0].ttl, 3);

    // Stop + replacement must NACK since generation space is exhausted.
    let mut repl = subscribe_pkt(peer_a());
    let mut stop = repl.entries[0].clone();
    stop.ttl = 0;
    repl.entries.insert(0, stop);
    deliver_packet(&mut m, ms(20), repl, peer_a(), 3, false).unwrap();
    let tx = flush_all(&mut m, ms(20));
    assert_eq!(tx[0].2.entries[0].ttl, 0);
    assert!(m.provided.is_empty());
}

#[test]
fn withdrawn_and_detached_services_do_not_accumulate_policy_or_udp_ready_entries() {
    let mut m = make_machine(8);
    for id in 1..=200u16 {
        let k = ServiceKey {
            service: id,
            ..key()
        };
        m.sync_offered_group_specs(BTreeMap::from([(
            (k, 1),
            OfferedGroupSpec {
                transports: BTreeSet::from([ProviderTransport::Udp]),
                has_udp_field: false,
            },
        )]));
        m.provide(
            ms(0),
            k,
            0,
            3,
            vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
            vec![1],
            default_offer_config(),
        )
        .unwrap();
        m.sync_service_udp_ready(BTreeMap::from([(k, true)]));
        m.withdraw(k).unwrap();
        flush_all(&mut m, ms(0));
    }
    assert_eq!(m.offered.len(), 0);
    assert_eq!(m.offered_group_specs.len(), 0);
    assert_eq!(m.service_udp_ready.len(), 0);

    // Unoffered policy entries synced from dynamic config are pruned by full-snapshot sync.
    let k1 = key();
    let k2 = ServiceKey {
        service: 0x2222,
        ..key()
    };
    let spec = OfferedGroupSpec {
        transports: BTreeSet::from([ProviderTransport::Udp]),
        has_udp_field: false,
    };
    m.sync_offered_group_specs(BTreeMap::from([
        ((k1, 1), spec.clone()),
        ((k2, 1), spec.clone()),
    ]));
    assert_eq!(m.offered_group_specs.len(), 2);
    m.sync_offered_group_specs(BTreeMap::from([((k1, 1), spec)]));
    assert_eq!(m.offered_group_specs.len(), 1);
    assert!(m.offered_group_specs.contains_key(&(k1, 1)));
    assert!(!m.offered_group_specs.contains_key(&(k2, 1)));

    // Syncing UDP readiness prunes withdrawn services and revokes live UDP-dependent registrations.
    m.provide(
        ms(10),
        k1,
        0,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        default_offer_config(),
    )
    .unwrap();
    m.sync_service_udp_ready(BTreeMap::from([(k1, true)]));
    deliver_packet(&mut m, ms(10), subscribe_pkt(peer_a()), peer_a(), 1, false).unwrap();
    let tx = flush_all(&mut m, ms(10));
    assert!(tx.iter().any(|(_, _, p)| {
        p.entries
            .iter()
            .any(|e| e.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && e.ttl == 3)
    }));
    let reg = m.provided[&(k1, 1, peer_a(), 3)].registration;
    assert!(m.provider_subscription_active(ms(10), reg));

    m.sync_service_udp_ready(BTreeMap::new());
    assert!(m.service_udp_ready.is_empty());
    assert!(!m.provider_subscription_active(ms(10), reg));
}

#[test]
fn sd_diagnostic_display_and_log_meta_preserve_structured_format() {
    let diag = SdDiagnostic::SubscribeNack {
        reason: SubscribeNackReason::TransportOrAssociationNotReady,
        peer: peer_a(),
        key: key(),
        group: 0x001a,
        counter: 7,
    };
    assert_eq!(
        diag.log_meta(),
        (SdDiagnosticLevel::Warn, SdDiagnosticBucket::SubscribeNack)
    );
    assert_eq!(
        diag.to_string(),
        "event=subscribe_nack reason=validator_rejected peer=10.10.0.2:30490 svc=0x1234 inst=0x0001 major=1 eg=0x001a counter=7"
    );
    let filtered = SdDiagnostic::DatagramFilteredDestination {
        peer: peer_a(),
        destination: local_addr().ip(),
    };
    assert_eq!(
        filtered.log_meta(),
        (SdDiagnosticLevel::Debug, SdDiagnosticBucket::Decode)
    );
    assert_eq!(
        filtered.to_string(),
        "event=datagram_filtered reason=destination_mismatch peer=10.10.0.2:30490 dst=10.10.0.1"
    );
}

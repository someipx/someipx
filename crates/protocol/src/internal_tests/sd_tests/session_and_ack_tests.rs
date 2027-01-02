use super::super::*;
use super::*;
use crate::id::{AssociationGeneration, AssociationKey, ProviderTransport, TransmitId};
use crate::time::MonoDuration;
use someipx_wire::sd::{Entry, MAX_TTL, OptionValue, Packet, entry_type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

#[test]
fn find_during_initial_wait_then_repetition_half_cycle_and_cyclic_zero() {
    let mut m = make_machine(32);
    let mut sampler = FixedDelaySampler::min();
    m.provide(
        ms(0),
        key(),
        2,
        10,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 100,
                repetition_base_ms: 50,
                repetitions: 1,
                cyclic_ms: 1000,
            },
            response_min_ms: 20,
            response_max_ms: 20,
        },
    )
    .unwrap();

    let find = Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 2, 1)],
        options: vec![],
    };

    // Initial Wait [0, 100ms): ignore unicast & multicast Find.
    deliver_packet(&mut m, ms(50), find.clone(), peer_a(), 1, false).unwrap();
    deliver_packet(&mut m, ms(50), find.clone(), peer_b(), 1, true).unwrap();
    assert!(flush_all(&mut m, ms(50)).is_empty());
    assert_eq!(m.inspect(ms(50)).delayed_actions, 0);

    // 1us before Initial Wait deadline: still silent!
    m.tick(us(99_999), &mut sampler).unwrap();
    assert!(flush_all(&mut m, us(99_999)).is_empty());
    assert_eq!(
        m.next_delay(us(99_999), MonoDuration::from_secs(10).unwrap()),
        MonoDuration::from_micros(1)
    );

    // Exact 100ms: initial multicast Offer fires.
    m.tick(ms(100), &mut sampler).unwrap();
    let tx = flush_all(&mut m, ms(100));
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0.target, mcast_addr());

    // Repetition 1 at +50ms (150ms) transitions into Main Phase.
    m.tick(ms(149), &mut sampler).unwrap();
    assert!(flush_all(&mut m, ms(149)).is_empty());
    m.tick(ms(150), &mut sampler).unwrap();
    let tx = flush_all(&mut m, ms(150));
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0.target, mcast_addr());

    // Main Phase before half-cycle (150 + 499.999ms = 649_999us): unicast reply, cyclic deadline preserved.
    deliver_packet(&mut m, us(649_999), find.clone(), peer_a(), 2, false).unwrap();
    let tx = flush_all(&mut m, us(649_999));
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0.target, peer_a());
    assert_eq!(m.offered[&key()].schedule.deadline(), Some(ms(1150)));

    // At half-cycle (+500ms after unicast reply = 1_149_999us): multicast reply resets cyclic timer.
    deliver_packet(&mut m, us(1_149_999), find.clone(), peer_b(), 2, false).unwrap();
    let tx = flush_all(&mut m, us(1_149_999));
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0.target, mcast_addr());
    assert_eq!(m.offered[&key()].schedule.deadline(), Some(us(2_149_999)));

    // Withdraw and switch to cyclic_ms = 0 with MAX_TTL.
    m.withdraw(key()).unwrap();
    let stop = flush_all(&mut m, ms(1200));
    assert_eq!(stop.len(), 1);
    assert_eq!(stop[0].2.entries[0].ttl, 0);

    // Finite TTL rejected for cyclic_ms = 0.
    assert!(
        m.provide(
            ms(1200),
            key(),
            2,
            10,
            vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 10,
                    repetition_base_ms: 20,
                    repetitions: 1,
                    cyclic_ms: 0,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .is_err()
    );

    m.provide(
        ms(1200),
        key(),
        2,
        MAX_TTL,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 10,
                repetition_base_ms: 20,
                repetitions: 1,
                cyclic_ms: 0,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        },
    )
    .unwrap();
    m.tick(ms(1210), &mut sampler).unwrap();
    assert_eq!(flush_all(&mut m, ms(1210)).len(), 1);
    m.tick(ms(1230), &mut sampler).unwrap();
    assert_eq!(flush_all(&mut m, ms(1230)).len(), 1);
    // Silent Main Phase: zero periodic Offers even after 600s.
    m.tick(ms(601_230), &mut sampler).unwrap();
    assert!(flush_all(&mut m, ms(601_230)).is_empty());
    // Unicast-flagged Find still gets unicast Offer without restarting periodic timer.
    deliver_packet(&mut m, ms(601_230), find, peer_a(), 3, false).unwrap();
    let tx = flush_all(&mut m, ms(601_230));
    assert_eq!(tx.len(), 1);
    assert_eq!(tx[0].0.target, peer_a());
    assert_eq!(m.offered[&key()].schedule.deadline(), None);
}

#[test]
fn single_session_sequence_would_block_failure_success_duplicate_and_wrap() {
    // 1. Unicast peer session sequence at wrap boundary 65535 -> 1.
    let mut m = make_provided_machine(32);
    let mut sampler = FixedDelaySampler::min();
    m.offered.clear(); // force NACKs
    assert!(m.admit_peer(peer_a()));
    m.peers.get_mut(&peer_a()).unwrap().send.next = u16::MAX;

    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_a()), peer_a(), 1, false).unwrap();
    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_a()), peer_a(), 2, false).unwrap();
    // Queue a second separate packet by filling the first or making a separate reply.
    m.queue_packet(
        vec![
            Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 0).unwrap();
            86
        ],
        vec![],
        peer_a(),
        true,
    )
    .unwrap();
    assert_eq!(m.outbound.len(), 2);

    // Prepare #1 (session 65535, reboot=true). While in-flight, second packet for peer_a is blocked!
    let a1 = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(a1.session_id, u16::MAX);
    assert!(a1.reboot);
    assert!(
        m.prepare_transmit(ms(0)).unwrap().is_none(),
        "at most one unconfirmed write attempt per Session sequence"
    );

    // WouldBlock preserves Session ID and obligation.
    assert_eq!(
        m.complete_transmit(a1.id, TransmitOutcome::WouldBlock, ms(0))
            .unwrap(),
        TransmitCommit::Deferred
    );
    assert_eq!(m.outbound_session(peer_a()), Some((u16::MAX, true)));

    // Hard IO failure backs off reply without consuming Session ID.
    let a2 = m.prepare_transmit(ms(1)).unwrap().unwrap();
    assert_ne!(a2.id, a1.id);
    assert_eq!(a2.session_id, u16::MAX);
    assert_eq!(
        m.complete_transmit(
            a2.id,
            TransmitOutcome::Failed(TransmitErrorKind::NetworkUnreachable),
            ms(1)
        )
        .unwrap(),
        TransmitCommit::ReplyBackedOff
    );
    assert_eq!(m.outbound_session(peer_a()), Some((u16::MAX, true)));
    // Still in 50ms backoff at t=50ms.
    assert!(m.prepare_transmit(ms(50)).unwrap().is_none());

    // Succeeds at t=51ms: advances 65535 -> 1 and clears reboot to false!
    let a3 = m.prepare_transmit(ms(51)).unwrap().unwrap();
    assert_eq!(a3.session_id, u16::MAX);
    assert!(a3.reboot);
    assert_eq!(
        m.complete_transmit(a3.id, TransmitOutcome::Sent, ms(51))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m.outbound_session(peer_a()), Some((1, false)));

    // Duplicate Sent completion for a3 AND stale Sent completion for a1/a2 MUST be no-ops!
    for stale in [a1.id, a2.id, a3.id, TransmitId::new(9999)] {
        assert_eq!(
            m.complete_transmit(stale, TransmitOutcome::Sent, ms(51))
                .unwrap(),
            TransmitCommit::IgnoredStale
        );
    }
    assert_eq!(m.outbound_session(peer_a()), Some((1, false)));

    // Second packet now sends with session=1, reboot=false.
    let b1 = m.prepare_transmit(ms(51)).unwrap().unwrap();
    assert_eq!(b1.session_id, 1);
    assert!(!b1.reboot);
    assert_eq!(
        m.complete_transmit(b1.id, TransmitOutcome::Sent, ms(51))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m.outbound_session(peer_a()), Some((2, false)));

    // 2. Multicast session sequence: WouldBlock, Failed, Sent, Duplicate, and wrap 65535 -> 1!
    let mut m2 = make_provided_machine(32);
    m2.multicast_session.next = u16::MAX;
    m2.tick(ms(0), &mut sampler).unwrap();
    let mc1 = m2.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(mc1.target, mcast_addr());
    assert_eq!(mc1.session_id, u16::MAX);
    assert!(mc1.reboot);
    assert_eq!(
        m2.complete_transmit(mc1.id, TransmitOutcome::WouldBlock, ms(0))
            .unwrap(),
        TransmitCommit::Deferred
    );
    assert_eq!(m2.outbound_session(mcast_addr()), Some((u16::MAX, true)));

    let mc2 = m2.prepare_transmit(ms(1)).unwrap().unwrap();
    assert_eq!(
        m2.complete_transmit(
            mc2.id,
            TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied),
            ms(1)
        )
        .unwrap(),
        TransmitCommit::Dropped
    );
    assert_eq!(m2.outbound_session(mcast_addr()), Some((u16::MAX, true)));
    assert!(m2.offered[&key()].schedule.in_initial_wait());

    // Scheduled Offer retries after 50ms backoff at t=51ms and wraps 65535 -> 1, reboot -> false.
    m2.tick(ms(51), &mut sampler).unwrap();
    let mc3 = m2.prepare_transmit(ms(51)).unwrap().unwrap();
    assert_eq!(mc3.session_id, u16::MAX);
    assert!(mc3.reboot);
    assert_eq!(
        m2.complete_transmit(mc3.id, TransmitOutcome::Sent, ms(51))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m2.outbound_session(mcast_addr()), Some((1, false)));
    assert_eq!(
        m2.complete_transmit(mc3.id, TransmitOutcome::Sent, ms(51))
            .unwrap(),
        TransmitCommit::IgnoredStale
    );
    assert_eq!(m2.outbound_session(mcast_addr()), Some((1, false)));

    // Next cyclic Offer at 1051ms carries session=1, reboot=false.
    m2.tick(ms(1051), &mut sampler).unwrap();
    let mc4 = m2.prepare_transmit(ms(1051)).unwrap().unwrap();
    assert_eq!(mc4.session_id, 1);
    assert!(!mc4.reboot);
    assert_eq!(
        m2.complete_transmit(mc4.id, TransmitOutcome::Sent, ms(1051))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m2.outbound_session(mcast_addr()), Some((2, false)));
}

#[test]
fn peer_a_reply_failure_does_not_block_peer_b_and_preserves_order() {
    let mut m = make_provided_machine(32);
    m.offered.clear();
    let nack =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 0).unwrap();
    m.queue_packet(vec![nack.clone()], vec![], peer_a(), true)
        .unwrap();
    m.queue_packet(vec![nack.clone()], vec![], peer_b(), true)
        .unwrap();

    // Peer A's admitted reply fails with NetworkUnreachable -> backed off.
    let a = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(a.target, peer_a());
    assert_eq!(
        m.complete_transmit(
            a.id,
            TransmitOutcome::Failed(TransmitErrorKind::NetworkUnreachable),
            ms(0)
        )
        .unwrap(),
        TransmitCommit::ReplyBackedOff
    );
    assert_eq!(m.outbound_session(peer_a()), Some((1, true)));

    // Peer B proceeds immediately while peer A is backing off!
    let b1 = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(b1.target, peer_b());
    assert_eq!(b1.session_id, 1);
    assert_eq!(
        m.complete_transmit(b1.id, TransmitOutcome::Sent, ms(0))
            .unwrap(),
        TransmitCommit::Sent
    );

    // Another Subscribe from peer B succeeds with session 2 while A's reply stays owed.
    deliver_packet(&mut m, ms(10), subscribe_pkt(peer_b()), peer_b(), 1, false).unwrap();
    let b2 = m.prepare_transmit(ms(10)).unwrap().unwrap();
    assert_eq!(b2.target, peer_b());
    assert_eq!(b2.session_id, 2);
    assert_eq!(
        m.complete_transmit(b2.id, TransmitOutcome::Sent, ms(10))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m.status().pending_replies, 1);

    // Queue a second reply to A (distinct counter 4) while A is still backed off.
    let mut sub_a2 = subscribe_pkt(peer_a());
    sub_a2.entries[0].tail[1] = 4;
    deliver_packet(&mut m, ms(20), sub_a2, peer_a(), 1, false).unwrap();

    // After 50ms backoff expires (t=50ms), A flushes in exact FIFO order [counter 3, counter 4] with session 1.
    let a_recover = flush_all(&mut m, ms(50));
    assert_eq!(a_recover.len(), 1);
    assert_eq!(a_recover[0].0.target, peer_a());
    assert_eq!(a_recover[0].0.session_id, 1);
    assert_eq!(
        a_recover[0]
            .2
            .entries
            .iter()
            .map(|e| e.counter())
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_eq!(m.status().pending_replies, 0);
}

#[test]
fn blocked_ack_with_stop_or_expiry_and_resubscribe_never_confirms_replacement_or_stale_initial() {
    for expire in [false, true] {
        let mut m = make_provided_machine(32);
        let mut first = subscribe_pkt(peer_a());
        first.options = vec![OptionValue::ipv4(ipv4(peer_a()), 31001, false, false)];
        deliver_packet(&mut m, ms(0), first.clone(), peer_a(), 1, false).unwrap();
        let old = m.provided[&(key(), 1, peer_a(), 3)].registration;

        let mut replacement = first.clone();
        replacement.options = vec![OptionValue::ipv4(ipv4(peer_a()), 31002, false, false)];
        let t2 = if expire {
            ms(3001)
        } else {
            let mut stop = first.entries[0].clone();
            stop.ttl = 0;
            replacement.entries.insert(0, stop);
            ms(10)
        };
        deliver_packet(&mut m, t2, replacement, peer_a(), 2, false).unwrap();
        let new_reg = m.provided[&(key(), 1, peer_a(), 3)].registration;
        assert_ne!(old, new_reg);

        // Stale retry_initial_value for old cannot touch replacement.
        m.retry_initial_value(t2, old);
        assert_eq!(m.provided[&new_reg.identity()].initial_retry_at, None);
        assert!(!m.provider_subscription_active(t2, old));
        assert!(m.provider_subscription_active(t2, new_reg));

        // First attempt hits WouldBlock; second succeeds.
        let blocked = m.prepare_transmit(t2).unwrap().unwrap();
        assert_eq!(
            m.complete_transmit(blocked.id, TransmitOutcome::WouldBlock, t2)
                .unwrap(),
            TransmitCommit::Deferred
        );
        let sent = flush_all(&mut m, t2);
        assert_eq!(sent.len(), 1);
        assert_eq!(
            sent[0].2.entries.iter().map(|e| e.ttl).collect::<Vec<_>>(),
            vec![0, 3],
            "old ACK downgraded to NACK while replacement ACK stays valid"
        );
        assert!(m.provider_subscription_active(t2, new_reg));

        let subscribed: Vec<_> = std::iter::from_fn(|| m.next_event())
            .filter_map(|e| match e {
                SdEvent::Subscribed {
                    registration,
                    endpoints,
                    initial,
                } => Some((registration, endpoints, initial)),
                _ => None,
            })
            .collect();
        assert_eq!(subscribed.len(), 1);
        assert_eq!(subscribed[0].0, new_reg);
        assert!(subscribed[0].2);
        assert_eq!(subscribed[0].1[0].endpoint().unwrap().1, 31002);
    }

    // Valid renewal preserves registration and moves blocked initial to current endpoints.
    let mut m = make_provided_machine(32);
    let mut req = subscribe_pkt(peer_a());
    req.options = vec![OptionValue::ipv4(ipv4(peer_a()), 31001, false, false)];
    deliver_packet(&mut m, ms(0), req.clone(), peer_a(), 1, false).unwrap();
    let reg = m.provided[&(key(), 1, peer_a(), 3)].registration;
    req.options = vec![OptionValue::ipv4(ipv4(peer_a()), 31002, false, false)];
    deliver_packet(&mut m, ms(10), req, peer_a(), 2, false).unwrap();
    assert_eq!(m.provided[&reg.identity()].registration, reg);
    let sent = flush_all(&mut m, ms(10));
    assert_eq!(
        sent[0].2.entries.iter().map(|e| e.ttl).collect::<Vec<_>>(),
        vec![3, 3]
    );
    let initials: Vec<_> = std::iter::from_fn(|| m.next_event())
        .filter_map(|e| match e {
            SdEvent::Subscribed {
                registration,
                endpoints,
                initial,
            } => {
                assert_eq!(registration, reg);
                assert_eq!(endpoints[0].endpoint().unwrap().1, 31002);
                Some(initial)
            }
            _ => None,
        })
        .collect();
    assert_eq!(initials, vec![true, false]);
}

#[test]
fn association_generation_loss_and_replacement_invalidate_old_registration_and_queued_ack() {
    let mut m = make_provided_machine(32);
    let mut sampler = FixedDelaySampler::min();
    m.set_offered_group_specs(
        key(),
        BTreeMap::from([(
            1,
            OfferedGroupSpec {
                transports: BTreeSet::from([ProviderTransport::Tcp]),
                has_udp_field: false,
            },
        )]),
    );
    let assoc_peer: SocketAddr = "10.10.0.2:30501".parse().unwrap();
    let assoc_key = AssociationKey {
        service: key(),
        peer: assoc_peer,
        transport: ProviderTransport::Tcp,
    };

    let mut tcp_sub = subscribe_pkt(peer_a());
    tcp_sub.options = vec![OptionValue::ipv4(ipv4(peer_a()), 30501, true, false)];

    // Without active association, Subscribe is NACKed.
    deliver_packet(&mut m, ms(0), tcp_sub.clone(), peer_a(), 1, false).unwrap();
    let tx = flush_all(&mut m, ms(0));
    assert_eq!(tx[0].2.entries[0].ttl, 0);
    assert!(m.provided.is_empty());

    // With association generation 1, Subscribe is ACKed and queued.
    m.set_provider_association(assoc_key, Some(AssociationGeneration(1)));
    deliver_packet(&mut m, ms(10), tcp_sub.clone(), peer_a(), 2, false).unwrap();
    // Drop association BEFORE transmit -> queued ACK downgrades to NACK and emits no initial!
    m.set_provider_association(assoc_key, None);
    let tx = flush_all(&mut m, ms(10));
    assert_eq!(tx[0].2.entries[0].ttl, 0);
    assert!(m.next_event().is_none());

    // Re-establish gen 2, flush ACK, then replace with gen 3 -> old registration ends immediately!
    m.tick(ms(20), &mut sampler).unwrap();
    while m.next_event().is_some() {}
    m.set_provider_association(assoc_key, Some(AssociationGeneration(2)));
    deliver_packet(&mut m, ms(20), tcp_sub.clone(), peer_a(), 3, false).unwrap();
    let tx = flush_all(&mut m, ms(20));
    assert_eq!(tx[0].2.entries[0].ttl, 3);
    let old_reg = m.provided[&(key(), 1, peer_a(), 3)].registration;
    while m.next_event().is_some() {}
    m.retry_initial_value(ms(20), old_reg);

    // Replace connection with gen 3: old registration is immediately inactive even though gen 3 is ready!
    m.set_provider_association(assoc_key, Some(AssociationGeneration(3)));
    assert!(!m.provider_subscription_active(ms(20), old_reg));
    assert!(m.subscribers(ms(20), key(), 1).is_empty());
    m.tick(ms(600), &mut sampler).unwrap();
    let events: Vec<_> = std::iter::from_fn(|| m.next_event()).collect();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::Unsubscribed { .. })),
        "ended association must emit Unsubscribed"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, SdEvent::InitialValueRetry { .. })),
        "ended registration must not emit stale InitialValueRetry"
    );

    // Re-subscribing after association recovery gets a strictly new registration generation.
    deliver_packet(&mut m, ms(600), tcp_sub, peer_a(), 4, false).unwrap();
    let tx = flush_all(&mut m, ms(600));
    assert_eq!(tx[0].2.entries[0].ttl, 3);
    let new_reg = m.provided[&(key(), 1, peer_a(), 3)].registration;
    assert_ne!(old_reg, new_reg);
    assert!(m.provider_subscription_active(ms(600), new_reg));
}

#[test]
fn in_flight_ack_completing_after_stop_advances_session_without_reviving_registration() {
    let mut m = make_provided_machine(32);
    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_a()), peer_a(), 1, false).unwrap();
    let old_reg = m.provided[&(key(), 1, peer_a(), 3)].registration;

    // Prepare ACK (now in-flight on wire with session=1).
    let attempt = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(attempt.session_id, 1);

    // Before write completion arrives, StopSubscribe retires the registration!
    let mut stop = subscribe_pkt(peer_a());
    stop.entries[0].ttl = 0;
    deliver_packet(&mut m, ms(5), stop, peer_a(), 2, false).unwrap();
    assert!(!m.provider_subscription_active(ms(5), old_reg));

    // Actual write completes: Session ID MUST advance to 2, but old registration MUST NOT revive
    // and no Subscribed initial event may be emitted!
    assert_eq!(
        m.complete_transmit(attempt.id, TransmitOutcome::Sent, ms(6))
            .unwrap(),
        TransmitCommit::Sent
    );
    assert_eq!(m.outbound_session(peer_a()), Some((2, true)));
    assert!(!m.provider_subscription_active(ms(6), old_reg));
    let events: Vec<_> = std::iter::from_fn(|| m.next_event()).collect();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, SdEvent::Subscribed { .. }))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::Unsubscribed { .. }))
    );
}

#[test]
fn multi_entry_datagram_reply_capacity_boundary_and_recovery() {
    let mut m = make_provided_machine(1024);
    m.offered.clear();
    let request = Packet {
        reboot: true,
        unicast: true,
        entries: vec![subscribe_pkt(peer_a()).entries[0].clone(); 2048],
        options: subscribe_pkt(peer_a()).options,
    };

    // Deliver two 2048-entry datagrams -> 4096 reply entries queued -> receive_paused becomes true.
    for session in 1..=2 {
        deliver_datagram(
            &mut m,
            ms(0),
            request.encode(session).unwrap().encode().unwrap(),
            peer_a(),
            local_addr().ip(),
            false,
        )
        .unwrap();
    }
    let usage = m.reply_usage();
    assert_eq!(usage.entries, 4096);
    assert!(usage.packets < 64);
    assert_eq!(m.status().pending_replies, usage.packets);
    assert!(m.status().receive_paused);
    assert!(REPLY_ENTRIES_CAPACITY - usage.entries < DATAGRAM_REPLY_ENTRIES);
    assert!(usage.bytes <= REPLY_BYTES_CAPACITY);
    assert_eq!(
        usage.bytes,
        m.outbound
            .iter()
            .map(|p| p.packet.encode(1).unwrap().encode().unwrap().len())
            .sum::<usize>()
    );

    // Once receive_paused is asserted, a worst-case datagram (DATAGRAM_REPLY_ENTRIES)
    // cannot be admitted until capacity recovers (whole-datagram admission).
    let max_datagram_request = Packet {
        reboot: true,
        unicast: true,
        entries: vec![subscribe_pkt(peer_a()).entries[0].clone(); DATAGRAM_REPLY_ENTRIES],
        options: subscribe_pkt(peer_a()).options,
    };
    assert_eq!(
        deliver_datagram(
            &mut m,
            ms(0),
            max_datagram_request.encode(3).unwrap().encode().unwrap(),
            peer_a(),
            local_addr().ip(),
            false,
        ),
        Err(SdError::ResourceExhausted)
    );
    assert_eq!(m.reply_usage(), usage);

    // Hard IO failure retains every reply obligation and byte.
    let first = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(
        m.complete_transmit(
            first.id,
            TransmitOutcome::Failed(TransmitErrorKind::NetworkUnreachable),
            ms(0)
        )
        .unwrap(),
        TransmitCommit::ReplyBackedOff
    );
    assert_eq!(m.reply_usage(), usage);

    // After backoff expires, flush all replies and confirm quota returns to zero and 3rd datagram succeeds.
    let flushed = flush_all(&mut m, ms(51));
    assert_eq!(m.reply_usage(), ReplyUsage::default());
    assert!(!m.status().receive_paused);
    let mut total_nacks = 0usize;
    for (idx, (_, msg, pkt)) in flushed.iter().enumerate() {
        assert_eq!(msg.session_id, (idx + 1) as u16);
        assert!(pkt.entries.iter().all(|e| e.ttl == 0));
        total_nacks += pkt.entries.len();
    }
    assert_eq!(total_nacks, 4096);

    deliver_datagram(
        &mut m,
        ms(51),
        request.encode(3).unwrap().encode().unwrap(),
        peer_a(),
        local_addr().ip(),
        false,
    )
    .unwrap();
    let flushed2 = flush_all(&mut m, ms(51));
    assert_eq!(
        flushed2
            .iter()
            .map(|(_, _, pkt)| pkt.entries.len())
            .sum::<usize>(),
        2048
    );
    assert_eq!(m.reply_usage(), ReplyUsage::default());
}

#[test]
fn dynamic_subscription_supersedes_static_target_without_restoring_and_keeps_unrelated_static() {
    let mut m = make_provided_machine(32);
    let mut sampler = FixedDelaySampler::min();
    m.configure_static_subscribers(ms(0), [(key(), 1, peer_a(), 41), (key(), 1, peer_b(), 42)]);
    assert!(m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    // Invalid Subscribe (NACK) cannot supersede static delivery.
    let mut invalid = subscribe_pkt(peer_a());
    invalid.entries[0].first_option = 255;
    deliver_packet(&mut m, ms(0), invalid, peer_a(), 1, false).unwrap();
    let _ = flush_all(&mut m, ms(0));
    assert!(m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    // Unrelated peer_c does not allocate a static entry or disturb peer_a/peer_b.
    deliver_packet(&mut m, ms(0), subscribe_pkt(peer_c()), peer_c(), 1, false).unwrap();
    let _ = flush_all(&mut m, ms(0));
    assert_eq!(m.static_subscribers.len(), 2);
    assert!(m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    // Admitted Subscribe + Stop in same datagram supersedes peer_a permanently while peer_b stays active!
    let mut pair = subscribe_pkt(peer_a());
    let mut stop = pair.entries[0].clone();
    stop.ttl = 0;
    pair.entries.push(stop);
    deliver_packet(&mut m, ms(10), pair, peer_a(), 2, false).unwrap();
    let _ = flush_all(&mut m, ms(10));
    assert!(!m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    // Re-configuring unchanged generation, withdrawing/re-providing, TTL expiry, and reboot do NOT restore peer_a.
    m.configure_static_subscribers(ms(10), [(key(), 1, peer_a(), 41), (key(), 1, peer_b(), 42)]);
    assert!(!m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    m.withdraw(key()).unwrap();
    let _ = flush_all(&mut m, ms(10));
    assert!(!m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    m.provide(
        ms(20),
        key(),
        0,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        default_offer_config(),
    )
    .unwrap();
    let mut expiring = subscribe_pkt(peer_a());
    expiring.entries[0].ttl = 1;
    deliver_packet(&mut m, ms(20), expiring, peer_a(), 3, false).unwrap();
    let _ = flush_all(&mut m, ms(20));
    m.tick(ms(1021), &mut sampler).unwrap();
    assert!(!m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));

    // New configuration generation establishes static delivery again.
    m.configure_static_subscribers(ms(1021), []);
    m.configure_static_subscribers(
        ms(1021),
        [(key(), 1, peer_a(), 43), (key(), 1, peer_b(), 42)],
    );
    assert!(m.static_subscriber_active(key(), 1, peer_a()));
    assert!(m.static_subscriber_active(key(), 1, peer_b()));
}

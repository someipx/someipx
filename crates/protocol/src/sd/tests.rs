//! Pure offline unit and interleaving tests for [`SdMachine`].
//!
//! Runs with zero real OS sockets, zero sleeps, zero Tokio drivers, and zero
//! system clock calls. Every transmission attempt, blockage, failure, and
//! completion is driven explicitly via `prepare_transmit` / `complete_transmit`.

use super::*;
use someipx_wire::Message;
use std::collections::BTreeSet;

fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}

fn local_addr() -> SocketAddr {
    "10.10.0.1:30490".parse().unwrap()
}

fn mcast_addr() -> SocketAddr {
    "239.255.43.91:30490".parse().unwrap()
}

fn peer_a() -> SocketAddr {
    "10.10.0.2:30490".parse().unwrap()
}

fn peer_b() -> SocketAddr {
    "10.10.0.3:30490".parse().unwrap()
}

fn peer_c() -> SocketAddr {
    "10.10.0.4:30490".parse().unwrap()
}

fn ms(v: u64) -> MonoTime {
    MonoTime::from_millis(v).unwrap()
}

fn us(v: u64) -> MonoTime {
    MonoTime::from_micros(v)
}

fn ipv4(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => unreachable!(),
    }
}

fn default_offer_config() -> OfferConfig {
    OfferConfig {
        schedule: OfferTiming {
            initial_ms: 0,
            repetition_base_ms: 100,
            repetitions: 0,
            cyclic_ms: 1000,
        },
        response_min_ms: 0,
        response_max_ms: 0,
    }
}

fn make_machine(max_objects: usize) -> SdMachine {
    SdMachine::new(local_addr(), mcast_addr(), 1, max_objects).unwrap()
}

fn make_provided_machine(max_objects: usize) -> SdMachine {
    let mut m = make_machine(max_objects);
    m.provide(
        MonoTime::ZERO,
        key(),
        0,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        default_offer_config(),
    )
    .unwrap();
    m
}

fn subscribe_pkt(peer: SocketAddr) -> Packet {
    let mut entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    entry.first_count = 1;
    Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4(ipv4(peer), 30501, false, false)],
    }
}

fn decode_wire(bytes: &[u8]) -> (Message, Packet) {
    let msg = Message::decode(bytes, bytes.len().max(1500), Default::default()).unwrap();
    let pkt = Packet::decode(&msg, 256, 256).unwrap();
    (msg, pkt)
}

fn flush_all(machine: &mut SdMachine, now: MonoTime) -> Vec<(TransmitAttempt, Message, Packet)> {
    let mut out = Vec::new();
    while let Some(attempt) = machine.prepare_transmit(now).unwrap() {
        let (msg, pkt) = decode_wire(&attempt.bytes);
        let commit = machine
            .complete_transmit(attempt.id, TransmitOutcome::Sent, now)
            .unwrap();
        assert_eq!(commit, TransmitCommit::Sent);
        out.push((attempt, msg, pkt));
    }
    out
}

fn deliver_packet(
    machine: &mut SdMachine,
    now: MonoTime,
    packet: Packet,
    source: SocketAddr,
    session: u16,
    multicast: bool,
) -> Result<(), SdError> {
    let mut sampler = FixedDelaySampler::min();
    machine.apply_message(
        now,
        DecodedSdMessage::from_packet(packet, source, session, multicast),
        &mut sampler,
    )
}

fn deliver_datagram(
    machine: &mut SdMachine,
    now: MonoTime,
    bytes: Vec<u8>,
    source: SocketAddr,
    destination: IpAddr,
    pre_flush: bool,
) -> Result<Vec<(TransmitAttempt, Message, Packet)>, SdError> {
    let mut flushed = Vec::new();
    let mut sampler = FixedDelaySampler::min();
    let mut first_err = None;
    let parsed = machine.parse_datagram(&SdDatagram {
        bytes,
        source,
        destination,
        interface: 1,
    });
    for item in parsed {
        match item {
            Ok(msg) => {
                if pre_flush && msg.prefers_outbound_flush_before_apply() {
                    flushed.extend(flush_all(machine, now));
                }
                if let Err(err) = machine.apply_message(now, msg, &mut sampler) {
                    first_err.get_or_insert(err);
                }
            }
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(flushed),
    }
}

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
    let att1 = m.prepare_transmit(ms(10)).unwrap().unwrap();
    assert_eq!(
        m.complete_transmit(att1.id, TransmitOutcome::WouldBlock, ms(10))
            .unwrap(),
        TransmitCommit::Deferred
    );
    let att2 = m.prepare_transmit(ms(10)).unwrap().unwrap();
    assert_eq!(
        m.complete_transmit(
            att2.id,
            TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied),
            ms(10)
        )
        .unwrap(),
        TransmitCommit::Dropped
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
    m.set_offer_requirements(
        key(),
        Some(OfferRequirements {
            udp_required: true,
            tcp_required: false,
        }),
    );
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
        m.set_offered_group_specs(
            k,
            BTreeMap::from([(
                1,
                OfferedGroupSpec {
                    transports: BTreeSet::from([ProviderTransport::Udp]),
                    has_udp_field: false,
                },
            )]),
        );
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
        m.set_service_udp_ready(k, true);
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
fn stale_find_completions_after_disable_reconfigure_offer_or_forget_never_rearm_find() {
    let mut sampler = FixedDelaySampler::min();
    let timing_100 = FindTiming {
        initial_min_ms: 0,
        initial_max_ms: 0,
        repetition_base_ms: 100,
        repetitions: 2,
    };

    // Case 1: configure_find(None) while Find is in-flight (both Sent and Failed).
    for outcome in [
        TransmitOutcome::Sent,
        TransmitOutcome::Failed(TransmitErrorKind::Other),
    ] {
        let mut m = make_machine(16);
        m.configure_find(Some(timing_100), ms(0), &mut sampler)
            .unwrap();
        m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        m.tick(ms(0), &mut sampler).unwrap();
        let attempt = m.prepare_transmit(ms(0)).unwrap().unwrap();
        m.configure_find(None, ms(1), &mut sampler).unwrap();
        m.complete_transmit(attempt.id, outcome, ms(2)).unwrap();
        m.tick(ms(200), &mut sampler).unwrap();
        assert!(
            m.prepare_transmit(ms(200)).unwrap().is_none(),
            "Find must not repeat or retry after policy disabled ({outcome:?})"
        );
    }

    // Case 2: configure_find(Some(new_timing)) replaces generation while old Find is in-flight.
    {
        let mut m = make_machine(16);
        m.configure_find(Some(timing_100), ms(0), &mut sampler)
            .unwrap();
        m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        m.tick(ms(0), &mut sampler).unwrap();
        let old = m.prepare_transmit(ms(0)).unwrap().unwrap();
        m.configure_find(
            Some(FindTiming {
                initial_min_ms: 500,
                initial_max_ms: 500,
                repetition_base_ms: 1000,
                repetitions: 1,
            }),
            ms(1),
            &mut sampler,
        )
        .unwrap();
        m.complete_transmit(old.id, TransmitOutcome::Sent, ms(2))
            .unwrap();
        // Old 100ms repetition must NOT overwrite new 500ms Initial Wait.
        m.tick(ms(150), &mut sampler).unwrap();
        assert!(m.prepare_transmit(ms(150)).unwrap().is_none());
        m.tick(ms(501), &mut sampler).unwrap();
        assert!(m.prepare_transmit(ms(501)).unwrap().is_some());
    }

    // Case 3: Matching Offer arrives while Find is in-flight -> stale Sent/Failed must not restart Find.
    for outcome in [
        TransmitOutcome::Sent,
        TransmitOutcome::Failed(TransmitErrorKind::Other),
    ] {
        let mut m = make_machine(16);
        m.configure_find(Some(timing_100), ms(0), &mut sampler)
            .unwrap();
        m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        m.tick(ms(0), &mut sampler).unwrap();
        let attempt = m.prepare_transmit(ms(0)).unwrap().unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
        offer.first_count = 1;
        let pkt = Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![OptionValue::ipv4(ipv4(peer_a()), 30500, false, false)],
        };
        deliver_packet(&mut m, ms(1), pkt, peer_a(), 1, false).unwrap();
        m.complete_transmit(attempt.id, outcome, ms(2)).unwrap();
        m.tick(ms(150), &mut sampler).unwrap();
        assert!(m.prepare_transmit(ms(150)).unwrap().is_none());
    }

    // Case 4: forget_query + re-find with delayed Initial Wait while old Find is in-flight.
    {
        let mut m = make_machine(16);
        m.configure_find(Some(timing_100), ms(0), &mut sampler)
            .unwrap();
        m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        m.tick(ms(0), &mut sampler).unwrap();
        let old = m.prepare_transmit(ms(0)).unwrap().unwrap();
        m.forget_query((0x1234, 1, 1, 0));
        m.configure_find(
            Some(FindTiming {
                initial_min_ms: 400,
                initial_max_ms: 400,
                repetition_base_ms: 400,
                repetitions: 1,
            }),
            ms(1),
            &mut sampler,
        )
        .unwrap();
        m.find(ms(1), 0x1234, 1, 1, 0, &mut sampler).unwrap();
        m.complete_transmit(
            old.id,
            TransmitOutcome::Failed(TransmitErrorKind::Other),
            ms(2),
        )
        .unwrap();
        m.tick(ms(100), &mut sampler).unwrap();
        assert!(m.prepare_transmit(ms(100)).unwrap().is_none());
    }
}

#[test]
fn stale_offer_completions_after_withdraw_or_reprovide_never_mutate_new_generation() {
    let mut m = make_machine(16);
    let mut sampler = FixedDelaySampler::min();
    m.provide(
        ms(0),
        key(),
        0,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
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
    // Send initial Offer so service enters Main Phase.
    m.tick(ms(0), &mut sampler).unwrap();
    let _ = flush_all(&mut m, ms(0));

    // Unicast Find from peer_a queues a unicast Offer on peer_a's session.
    let find_pkt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry::service(
            entry_type::FIND_SERVICE,
            0x1234,
            1,
            1,
            0,
            0xFFFFFF,
        )],
        options: vec![],
    };
    deliver_packet(&mut m, ms(10), find_pkt, peer_a(), 1, false).unwrap();
    let stale_unicast_offer = m.prepare_transmit(ms(10)).unwrap().unwrap();
    assert_eq!(stale_unicast_offer.target, peer_a());

    // Withdraw on multicast completes while unicast Offer is still in-flight!
    m.withdraw(key()).unwrap();
    let stop_offer = m.prepare_transmit(ms(11)).unwrap().unwrap();
    assert_eq!(stop_offer.target, mcast_addr());
    m.complete_transmit(stop_offer.id, TransmitOutcome::Sent, ms(11))
        .unwrap();
    assert!(!m.offered.contains_key(&key()));

    // Re-provide generation 2 with a 500ms Initial Wait.
    m.provide(
        ms(12),
        key(),
        0,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30500, false, false)],
        vec![1],
        OfferConfig {
            schedule: OfferTiming {
                initial_ms: 500,
                repetition_base_ms: 100,
                repetitions: 0,
                cyclic_ms: 1000,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        },
    )
    .unwrap();
    let gen2_deadline = m.offered[&key()].schedule.deadline();
    assert!(m.offered[&key()].schedule.in_initial_wait());

    // Stale unicast Offer from generation 1 completes -> must NOT touch generation 2!
    m.complete_transmit(stale_unicast_offer.id, TransmitOutcome::Sent, ms(13))
        .unwrap();
    assert!(m.offered[&key()].schedule.in_initial_wait());
    assert_eq!(m.offered[&key()].schedule.deadline(), gen2_deadline);

    // Also verify Failed Scheduled Offer while withdrawing does NOT re-arm schedule.
    m.tick(ms(512), &mut sampler).unwrap();
    let scheduled = m.prepare_transmit(ms(512)).unwrap().unwrap();
    m.withdraw(key()).unwrap();
    assert!(m.offered[&key()].schedule.deadline().is_none());
    m.complete_transmit(
        scheduled.id,
        TransmitOutcome::Failed(TransmitErrorKind::Other),
        ms(513),
    )
    .unwrap();
    assert!(m.offered[&key()].schedule.deadline().is_none());
}

#[test]
fn stale_subscribe_and_stop_subscribe_completions_never_corrupt_replacement_generation() {
    let mut m = make_machine(16);
    let mut sampler = FixedDelaySampler::min();
    m.configure_retry(500, 3).unwrap();
    m.find(ms(0), 0x1234, 1, 1, 0, &mut sampler).unwrap();

    // Receive Offer from peer_a (TTL 1s) and start Subscribe (counter 1) -> put in-flight on peer_a.
    let mut offer_a = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
    offer_a.first_count = 1;
    let pkt_a = Packet {
        reboot: true,
        unicast: true,
        entries: vec![offer_a],
        options: vec![OptionValue::ipv4(ipv4(peer_a()), 30500, false, false)],
    };
    deliver_packet(&mut m, ms(0), pkt_a, peer_a(), 1, false).unwrap();
    m.subscribe(
        ms(0),
        key(),
        1,
        1,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
        false,
        &mut sampler,
    )
    .unwrap();
    let stale_sub_a = m.prepare_transmit(ms(0)).unwrap().unwrap();
    assert_eq!(stale_sub_a.target, peer_a());

    // Peer_a reboots (session=1, reboot=true) -> old wanted subscription is cleared while
    // stale_sub_a is still in-flight on peer_a's session.
    let mut reboot_pkt_a = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![],
    };
    deliver_packet(&mut m, ms(50), reboot_pkt_a.clone(), peer_a(), 1, false).unwrap();
    let _ = &mut reboot_pkt_a;
    assert!(!m.wanted.contains_key(&(key(), 1)));

    // Peer_b offers the same service; consumer subscribes with the EXACT same (key, group=1, counter=1).
    let mut offer_b = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 10);
    offer_b.first_count = 1;
    let pkt_b = Packet {
        reboot: true,
        unicast: true,
        entries: vec![offer_b],
        options: vec![OptionValue::ipv4(ipv4(peer_b()), 30502, false, false)],
    };
    deliver_packet(&mut m, ms(1010), pkt_b, peer_b(), 1, false).unwrap();
    m.subscribe(
        ms(1010),
        key(),
        1,
        1,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
        false,
        &mut sampler,
    )
    .unwrap();
    // Stale Subscribe on peer_a now completes -> must NOT mark peer_b's subscription sent_once or set retry!
    m.complete_transmit(stale_sub_a.id, TransmitOutcome::Sent, ms(1011))
        .unwrap();
    assert!(!m.wanted[&(key(), 1)].sent_once);
    assert!(m.wanted[&(key(), 1)].next_retry.is_none());

    // Now test stale StopSubscribe completion across replacement on another peer:
    // Complete peer_b's Subscribe, then start unsubscribe on peer_b (put StopSubscribe in-flight).
    let sub_b = m.prepare_transmit(ms(1012)).unwrap().unwrap();
    assert_eq!(sub_b.target, peer_b());
    m.complete_transmit(sub_b.id, TransmitOutcome::Sent, ms(1012))
        .unwrap();
    m.unsubscribe(ms(1015), key(), 1).unwrap();
    let stale_stop_b = m.prepare_transmit(ms(1015)).unwrap().unwrap();
    assert_eq!(stale_stop_b.target, peer_b());

    // Peer_b StopOffers, clearing wanted; peer_c offers; consumer subscribes & starts unsubscribe on peer_c.
    let mut stop_offer_b = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0);
    stop_offer_b.first_count = 1;
    let stop_pkt_b = Packet {
        reboot: true,
        unicast: true,
        entries: vec![stop_offer_b],
        options: vec![OptionValue::ipv4(ipv4(peer_b()), 30502, false, false)],
    };
    deliver_packet(&mut m, ms(1020), stop_pkt_b, peer_b(), 2, false).unwrap();
    m.wanted.remove(&(key(), 1));

    let mut offer_c = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 10);
    offer_c.first_count = 1;
    let pkt_c = Packet {
        reboot: true,
        unicast: true,
        entries: vec![offer_c],
        options: vec![OptionValue::ipv4(ipv4(peer_c()), 30503, false, false)],
    };
    deliver_packet(&mut m, ms(1025), pkt_c, peer_c(), 1, false).unwrap();
    m.subscribe(
        ms(1025),
        key(),
        1,
        1,
        3,
        vec![OptionValue::ipv4(ipv4(local_addr()), 30501, false, false)],
        false,
        &mut sampler,
    )
    .unwrap();
    let sub_c = m.prepare_transmit(ms(1025)).unwrap().unwrap();
    m.complete_transmit(sub_c.id, TransmitOutcome::Sent, ms(1025))
        .unwrap();
    m.unsubscribe(ms(1030), key(), 1).unwrap();
    let stop_c = m.prepare_transmit(ms(1030)).unwrap().unwrap();
    assert_eq!(stop_c.target, peer_c());
    let gen_c = m.wanted[&(key(), 1)].generation;

    // Stale StopSubscribe on peer_b completes -> must NOT close or remove peer_c's closing entry!
    m.complete_transmit(stale_stop_b.id, TransmitOutcome::Sent, ms(1031))
        .unwrap();
    assert_eq!(m.wanted.get(&(key(), 1)).map(|w| w.generation), Some(gen_c));
    assert_eq!(
        m.wanted[&(key(), 1)].closing,
        Some(SubscriptionClose::Queued)
    );

    // Actual StopSubscribe on peer_c completes -> now closes cleanly.
    m.complete_transmit(stop_c.id, TransmitOutcome::Sent, ms(1032))
        .unwrap();
    assert!(!m.wanted.contains_key(&(key(), 1)));
}

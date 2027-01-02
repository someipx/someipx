use super::super::*;
use super::*;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};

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

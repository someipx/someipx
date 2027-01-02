use super::super::*;
use super::*;
use crate::id::{SdSubscriptionAttempt, ServiceKey};
use someipx_wire::sd::{Entry, MAX_PAYLOAD_BYTES, OptionValue, Packet, entry_type};

#[test]
fn stop_subscribe_invalidates_forwarding_before_full_event_queue_can_report_cleanup() {
    let mut h = Harness::provided(1);
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let _ = h.pop_tx();
    let mut stop = subscribe();
    stop.entries[0].ttl = 0;
    assert_eq!(
        h.receive(stop, peer_a(), 2, false),
        Err(SdError::ResourceExhausted)
    );
    assert!(!h.m.provider_subscription_active(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1)
    ));
    assert!(h.m.subscribers(h.now, key(), 1).is_empty());
    assert!(h.m.provided.contains_key(&(key(), 1, peer_a(), 3)));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
    h.tick().unwrap();
    assert!(h.m.provided.is_empty());
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
}

#[test]
fn reply_entry_capacity_and_normal_fifo_remain_independent_after_coalescing() {
    let mut h = Harness::provided(2);
    h.m.offered.clear();
    h.auto_flush = false;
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
        h.m.queue_normal(vec![normal.clone()], vec![], peer_a())
            .unwrap();
        h.m.queue_packet(vec![nack()], vec![], peer_a(), true)
            .unwrap();
    }
    assert_eq!(
        h.m.outbound.iter().map(|p| p.reply).collect::<Vec<_>>(),
        [false, true, false, true]
    );
    assert_eq!(
        h.m.queue_normal(vec![normal], vec![], peer_a()),
        Err(SdError::ResourceExhausted)
    );
    for _ in 2..REPLY_ENTRIES_CAPACITY {
        h.m.queue_packet(vec![nack()], vec![], peer_a(), true)
            .unwrap();
    }
    let usage = h.m.reply_usage();
    assert_eq!(usage.entries, 8190);
    assert!(usage.packets < 128);
    assert_eq!(
        usage.bytes,
        h.m.outbound
            .iter()
            .filter(|p| p.reply)
            .map(|p| p.packet.encode(1).unwrap().encode().unwrap().len())
            .sum::<usize>()
    );
    assert!(usage.bytes <= 556920);
    assert_eq!(MAX_ACK_REPLY_BYTES, 68);
    assert_eq!(DATAGRAM_REPLY_BYTES, 278460);
    assert_eq!(REPLY_BYTES_CAPACITY, 556920);
    assert_eq!(
        h.m.queue_packet(vec![nack()], vec![], peer_a(), true),
        Err(SdError::ResourceExhausted)
    );
    assert_eq!(h.m.reply_usage(), usage);
    while !h.m.outbound.is_empty() {
        h.flush().unwrap();
    }
    assert_eq!(h.m.reply_usage(), ReplyUsage::default());
    for expected in [
        entry_type::SUBSCRIBE_EVENTGROUP,
        entry_type::SUBSCRIBE_EVENTGROUP_ACK,
        entry_type::SUBSCRIBE_EVENTGROUP,
        entry_type::SUBSCRIBE_EVENTGROUP_ACK,
    ] {
        assert!(
            h.pop_tx()
                .unwrap()
                .2
                .entries
                .iter()
                .all(|e| e.kind == expected)
        );
    }
}

#[test]
fn stopped_expired_or_withdrawn_ack_releases_reply_capacity_only_after_send() {
    for cause in 0..3 {
        let mut h = Harness::provided(32);
        h.auto_flush = false;
        h.m.set_multicast(key(), 1, "239.255.43.84:30502".parse().unwrap(), 1)
            .unwrap();
        h.receive(subscribe(), peer_a(), 1, false).unwrap();
        let usage = h.m.reply_usage();
        assert_eq!(usage.entries, 1);
        assert_eq!(usage.bytes, 56);
        match cause {
            0 => h.withdraw(key()).unwrap(),
            1 => h.advance_ms(3001),
            _ => {
                let mut stop = subscribe();
                stop.entries[0].ttl = 0;
                h.receive(stop, peer_a(), 2, false).unwrap();
            }
        }
        assert_eq!(h.m.reply_usage(), usage);
        h.outcomes.push_back(TransmitOutcome::WouldBlock);
        h.flush().unwrap();
        assert_eq!(h.m.reply_usage(), usage);
        assert_eq!(h.m.outbound.front().unwrap().packet.entries[0].ttl, 0);
        h.flush().unwrap();
        let (_, _, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].ttl, 0);
        assert_eq!(
            (reply.entries[0].first_count, reply.entries[0].second_count),
            (0, 0)
        );
        assert_eq!(h.m.reply_usage(), ReplyUsage::default());
        assert_eq!(h.m.status().pending_replies, 0);
        assert!(h.m.subscribers(h.now, key(), 1).is_empty());
    }
}

#[test]
fn full_datagram_reserves_every_nack_beyond_a_saturated_normal_queue() {
    let mut h = Harness::provided(1024);
    h.auto_flush = false;
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    for _ in 0..1024 {
        h.m.queue_normal(vec![find.clone(); 86], vec![], peer_a())
            .unwrap();
    }
    assert_eq!(h.m.outbound.len(), 1024);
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
    h.receive_datagram(bytes, peer_a(), h.m.local.ip()).unwrap();
    let normal = h.m.outbound.iter().filter(|p| !p.reply).count();
    assert_eq!(normal, 1024);
    let replies: Vec<_> = h.m.outbound.iter().filter(|p| p.reply).collect();
    assert_eq!(
        replies
            .iter()
            .map(|p| p.packet.entries.len())
            .sum::<usize>(),
        4087
    );
    assert!(replies.iter().all(|p| {
        p.packet
            .entries
            .iter()
            .all(|e| e.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && e.ttl == 0)
    }));
    assert!(replies.len() <= DATAGRAM_REPLY_ENTRIES);
    assert!(h.m.outbound.len() <= h.m.max_objects + DATAGRAM_REPLY_ENTRIES);
    assert!(
        h.m.outbound
            .iter()
            .all(|p| p.packet.encode(1).unwrap().payload.len() <= MAX_PAYLOAD_BYTES)
    );
    assert!(h.m.provided.is_empty());
    assert!(h.m.events.is_empty());
    assert!(!h.m.status().receive_paused);
}

#[test]
fn subscription_pre_ack_eligibility_clears_on_nack_invalid_ack_and_expiry_and_isolates_late_attempt_send()
 {
    let mut h = Harness::new(32);
    h.auto_flush = false;
    let k = ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    };
    let p = peer_a();
    h.m.find(h.now, k.service, k.instance, k.major, 0, &mut h.sampler)
        .unwrap();
    let offer_pkt = || Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry {
            first_count: 1,
            ..Entry::service(
                entry_type::OFFER_SERVICE,
                k.service,
                k.instance,
                k.major,
                0,
                60,
            )
        }],
        options: vec![OptionValue::ipv4([127, 0, 0, 2], 30510, false, false)],
    };
    h.receive(offer_pkt(), p, 1, false).unwrap();
    while h.m.next_event().is_some() {}

    let sd_gen =
        h.m.subscribe(
            h.now,
            k,
            1,
            0,
            60,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30520, false, false)],
            true,
            &mut h.sampler,
        )
        .unwrap();
    // Before Subscribe completes wire transmission -> NOT eligible (attempt 1).
    let st0 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert_eq!(st0.attempt, SdSubscriptionAttempt(1));
    assert!(!st0.pre_ack_eligible);
    let attempt1 = h.m.prepare_transmit(h.now).unwrap().unwrap();
    h.m.complete_transmit(attempt1.id, TransmitOutcome::Sent, h.now)
        .unwrap();
    let st1 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert_eq!(st1.attempt, SdSubscriptionAttempt(1));
    assert!(st1.pre_ack_eligible);

    // 1. Peer NACK clears eligibility immediately and advances attempt.
    h.receive(
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![
                Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    k.service,
                    k.instance,
                    k.major,
                    1,
                    0,
                    0,
                )
                .unwrap(),
            ],
            options: vec![],
        },
        p,
        2,
        false,
    )
    .unwrap();
    let st_nack = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_nack.pre_ack_eligible);
    assert!(st_nack.attempt > st1.attempt);
    while h.m.next_event().is_some() {}

    // New Offer starts a new attempt -> NOT eligible until it actually transmits!
    h.receive(offer_pkt(), p, 3, false).unwrap();
    let st_o1 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_o1.pre_ack_eligible);
    assert!(st_o1.attempt > st_nack.attempt);
    let attempt2 = h.m.prepare_transmit(h.now).unwrap().unwrap();
    // A second Offer supersedes that attempt while it is in flight -> attempt advances again.
    h.receive(offer_pkt(), p, 4, false).unwrap();
    let st_o2 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_o2.pre_ack_eligible);
    assert!(st_o2.attempt > st_o1.attempt);
    // Late Sent completion of superseded attempt MUST NOT flip eligibility on the newer attempt!
    h.m.complete_transmit(attempt2.id, TransmitOutcome::Sent, h.now)
        .unwrap();
    let st_late = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(
        !st_late.pre_ack_eligible,
        "stale send completion from superseded attempt must not open pre-ACK eligibility"
    );
    assert_eq!(st_late.attempt, st_o2.attempt);
    // Actual Sent completion of the newer attempt DOES open pre-ACK eligibility.
    let attempt3 = h.m.prepare_transmit(h.now).unwrap().unwrap();
    h.m.complete_transmit(attempt3.id, TransmitOutcome::Sent, h.now)
        .unwrap();
    let st_sent3 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(st_sent3.pre_ack_eligible);
    assert_eq!(st_sent3.attempt, st_o2.attempt);

    // 2. Invalid ACK (unicast endpoint option in ACK) clears eligibility and advances attempt.
    h.receive(
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![Entry {
                first_count: 1,
                ..Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    k.service,
                    k.instance,
                    k.major,
                    1,
                    0,
                    60,
                )
                .unwrap()
            }],
            options: vec![OptionValue::ipv4([127, 0, 0, 2], 30510, false, false)],
        },
        p,
        5,
        false,
    )
    .unwrap();
    let st_inv = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_inv.pre_ack_eligible);
    assert!(st_inv.attempt > st_sent3.attempt);
    while h.m.next_event().is_some() {}

    // 3. New Offer -> Subscribe sent -> short TTL=1 ACK -> Active (same attempt, eligible=false) -> TTL expire (attempt advances, eligible=false).
    h.receive(offer_pkt(), p, 6, false).unwrap();
    let attempt4 = h.m.prepare_transmit(h.now).unwrap().unwrap();
    h.m.complete_transmit(attempt4.id, TransmitOutcome::Sent, h.now)
        .unwrap();
    let st_sent4 = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(st_sent4.pre_ack_eligible);
    h.receive(
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![
                Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    k.service,
                    k.instance,
                    k.major,
                    1,
                    0,
                    1,
                )
                .unwrap(),
            ],
            options: vec![],
        },
        p,
        7,
        false,
    )
    .unwrap();
    let st_act = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_act.pre_ack_eligible);
    assert_eq!(st_act.attempt, st_sent4.attempt);
    let mut saw_active_attempt = false;
    while let Some(ev) = h.m.next_event() {
        if let SdEvent::Subscription {
            group: 1,
            attempt,
            state: SubscriptionState::Active,
            ..
        } = ev
        {
            assert_eq!(attempt, st_sent4.attempt);
            saw_active_attempt = true;
        }
    }
    assert!(saw_active_attempt);
    h.advance_ms(2000);
    h.m.tick(h.now, &mut h.sampler).unwrap();
    let st_exp = h.m.subscription_attempt_state(k, 1, sd_gen).unwrap();
    assert!(!st_exp.pre_ack_eligible);
    assert!(st_exp.attempt > st_act.attempt);
    let mut saw_expired = false;
    while let Some(event) = h.m.next_event() {
        if matches!(
            event,
            SdEvent::Subscription {
                group: 1,
                state: SubscriptionState::Expired,
                ..
            }
        ) {
            saw_expired = true;
        }
    }
    assert!(saw_expired);
}

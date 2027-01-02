use super::super::*;
use super::*;
use crate::id::{ProviderRegistration, ServiceKey};
use someipx_wire::Error as WireError;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
use std::collections::BTreeSet;

#[test]
fn stop_offer_before_first_offer_cancels_queued_finds_but_keeps_interest() {
    let mut h = Harness::provided(32);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 50,
            repetitions: 1,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    h.auto_flush = false;
    h.tick().unwrap();
    assert!(h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0);
    offer.first_count = 1;
    let pkt = |entry| {
        packet(
            vec![entry],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
    };
    h.receive(pkt(offer.clone()), peer_a(), 1, false).unwrap();
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(
        h.m.finds.keys().copied().collect::<Vec<_>>(),
        vec![FindQuery::from_tuple((0x1234, 1, 1, 0))]
    );
    offer.ttl = 1;
    h.receive(pkt(offer), peer_a(), 2, false).unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
    h.advance_ms(1001);
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
}

#[test]
fn stopped_loss_reason_survives_event_pressure_and_a_later_timer_tick() {
    let mut h = Harness::provided(32);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 50,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let pkt = |entry| {
        packet(
            vec![entry],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
    };
    h.receive(pkt(offer.clone()), peer_a(), 1, false).unwrap();
    h.m.max_objects = 1;
    offer.ttl = 0;
    assert_eq!(
        h.receive(pkt(offer), peer_a(), 2, false),
        Err(SdError::ResourceExhausted)
    );
    assert_eq!(h.m.remote_losses[&key()], RemoteLoss::Withdrawn);
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    while h.m.next_event().is_some() {}
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(h.m.remote.is_empty());
    assert!(h.m.remote_losses.is_empty());
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    assert!(
        h.m.finds
            .contains_key(&FindQuery::from_tuple((0x1234, 1, 1, 0)))
    );
}

#[test]
fn default_flag_zero_reply_is_multicast_and_does_not_process_other_entries() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    let mut input = subscribe();
    input.unicast = false;
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x2345, 1, 1, 0, 3);
    offer.first_count = 1;
    input.entries.push(offer);
    input
        .entries
        .push(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3));
    h.receive(input, peer_a(), 1, false).unwrap();
    assert!(h.m.provided.is_empty());
    assert!(h.m.remote.is_empty());
    assert_eq!(h.m.outbound.len(), 1);
    assert_eq!(h.m.outbound[0].target, h.m.target);
    assert!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .all(|e| e.kind == entry_type::OFFER_SERVICE)
    );
    assert!(h.m.next_event().is_none());
    h.flush().unwrap();
    let (target, msg, _) = h.pop_tx().unwrap();
    assert_eq!(target, mcast_addr());
    assert_eq!(
        msg.message_type,
        someipx_wire::protocol::message_type::NOTIFICATION
    );
}

#[test]
fn explicit_ignore_policy_ignores_entries_without_admitting_unknown_peers() {
    let mut h = Harness::provided(32);
    h.m.set_find_without_unicast_flag_reply(false);
    h.tick().unwrap();
    let _ = h.pop_tx();
    let peers = h.m.peers.len();
    for source in [peer_a(), peer_b()] {
        let mut pkt = subscribe();
        pkt.unicast = false;
        pkt.entries
            .push(Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1));
        h.receive(pkt, source, 10, false).unwrap();
    }
    assert_eq!(h.m.peers.len(), peers);
    assert!(h.m.provided.is_empty());
    assert!(h.m.outbound.is_empty());
    assert!(h.m.next_event().is_none());
    assert!(h.pop_tx().is_none());
}

#[test]
fn no_unicast_flag_keeps_existing_reboot_detection_but_cannot_refresh_offer() {
    let mut h = Harness::provided(32);
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let pkt = |entry, unicast| Packet {
        reboot: true,
        unicast,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    };
    h.receive(pkt(offer.clone(), true), peer_a(), 10, false)
        .unwrap();
    while h.m.next_event().is_some() {}
    let lease = h.m.remote[&key()].lease;
    offer.ttl = 30;
    h.receive(pkt(offer.clone(), false), peer_a(), 11, false)
        .unwrap();
    assert_eq!(h.m.remote[&key()].lease, lease);
    assert!(h.m.next_event().is_none());
    h.receive(pkt(offer, false), peer_a(), 1, false).unwrap();
    assert!(!h.m.remote.contains_key(&key()));
    assert!(h.m.finds.values().all(|f| f.schedule.is_none()));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(matches!(h.m.next_event(), Some(SdEvent::PeerRestarted(_))));
    assert!(h.m.outbound.is_empty());
}

#[test]
fn peer_capacity_rejects_unknown_peers_but_existing_peer_still_gets_nacks() {
    let mut h = Harness::provided(1);
    h.receive(packet(vec![], vec![]), peer_a(), 1, false)
        .unwrap();
    h.receive(subscribe(), peer_b(), 1, false).unwrap();
    assert!(h.pop_tx().is_none());
    assert_eq!(h.m.status().peer_capacity_drops, 1);
    assert_eq!(h.m.peers.len(), 1);
    for unknown in 0..4u16 {
        let mut pkt = subscribe();
        match unknown {
            0 => pkt.entries[0].service = 0x9999,
            1 => pkt.entries[0].instance = 0x9999,
            2 => pkt.entries[0].major = 9,
            _ => pkt.entries[0].tail[2..].copy_from_slice(&9u16.to_be_bytes()),
        }
        h.receive(pkt, peer_a(), unknown + 2, false).unwrap();
        let (_, msg, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
        assert_eq!(reply.entries[0].ttl, 0);
        assert_eq!(msg.session_id, unknown + 1);
    }
    assert!(h.m.peers.contains_key(&peer_a()));
    assert!(!h.m.peers.contains_key(&peer_b()));
}

#[test]
fn normal_packet_and_event_exhaustion_cannot_consume_reserved_nack_space() {
    let mut h = Harness::provided(1);
    h.auto_flush = false;
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    h.m.queue_normal(vec![find; 86], vec![], peer_a()).unwrap();
    h.m.emit(lost_event(key())).unwrap();
    let mut pkt = subscribe();
    pkt.entries = (0..5)
        .map(|unknown| {
            let mut entry = pkt.entries[0].clone();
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
    h.receive(pkt, peer_a(), 1, false).unwrap();
    assert_eq!(h.m.outbound.len(), 2);
    assert_eq!(h.m.status().pending_replies, 1);
    assert_eq!(h.m.peers.len(), 1);
    assert!(h.m.provided.is_empty());
    h.flush().unwrap();
    let (_, ordinary, _) = h.pop_tx().unwrap();
    let (_, reply, reply_pkt) = h.pop_tx().unwrap();
    assert_eq!(ordinary.session_id, 1);
    assert_eq!(reply.session_id, 2);
    assert!(reply_pkt.reboot);
    assert_eq!(reply_pkt.entries.len(), 5);
    assert!(
        reply_pkt
            .entries
            .iter()
            .all(|e| e.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && e.ttl == 0)
    );
    assert!(!h.m.status().receive_paused);
}

#[test]
fn failed_unsent_normal_packet_does_not_leave_a_session_or_consume_first_id() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    h.m.queue_normal(vec![find.clone()], vec![], peer_a())
        .unwrap();
    h.outcomes.push_back(TransmitOutcome::Failed(
        TransmitErrorKind::NetworkUnreachable,
    ));
    assert!(h.flush().is_err());
    assert!(h.m.peers.is_empty());
    assert!(h.m.outbound.is_empty());
    h.m.queue_normal(vec![find], vec![], peer_a()).unwrap();
    h.flush().unwrap();
    let (_, msg, pkt) = h.pop_tx().unwrap();
    assert_eq!(msg.session_id, 1);
    assert!(pkt.reboot);
}

#[test]
fn unrelated_entry_failure_does_not_discard_later_subscribe_nack() {
    let mut h = Harness::provided(1);
    h.m.find(h.now, 0x4321, 1, 1, 0, &mut h.sampler).unwrap();
    h.m.emit(lost_event(key())).unwrap();
    let mut pkt = subscribe();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x4321, 1, 1, 0, 3);
    offer.first_count = 1;
    pkt.entries.insert(0, offer);
    pkt.entries[1].service = 0x9999;
    assert_eq!(
        h.receive(pkt, peer_a(), 1, false),
        Err(SdError::ResourceExhausted)
    );
    let (_, _, reply) = h.pop_tx().unwrap();
    assert_eq!(reply.entries.len(), 1);
    assert_eq!(reply.entries[0].service, 0x9999);
    assert_eq!(reply.entries[0].ttl, 0);
    assert!(h.m.remote.is_empty());
}

#[test]
fn live_remote_lookup_never_retries_a_stopped_rebooted_or_expired_offer() {
    for loss in ["stop", "reboot", "expiry"] {
        let mut h = Harness::provided(32);
        h.m.find(h.now, 0x1234, 1, 1, u32::MAX, &mut h.sampler)
            .unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 3, 1);
        offer.first_count = 1;
        let pkt = packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        );
        h.receive(pkt.clone(), peer_a(), 10, false).unwrap();
        assert_eq!(h.m.remote_service(h.now, key()).unwrap().minor, 3);
        let mut replacement = pkt.clone();
        replacement.entries[0].tail = 4u32.to_be_bytes();
        h.receive(replacement, peer_a(), 11, false).unwrap();
        assert_eq!(h.m.remote_service(h.now, key()).unwrap().minor, 4);
        match loss {
            "stop" => {
                let mut stop = pkt;
                stop.entries[0].ttl = 0;
                h.receive(stop, peer_a(), 12, false).unwrap();
            }
            "reboot" => {
                h.receive(packet(vec![], vec![]), peer_a(), 1, false)
                    .unwrap();
            }
            "expiry" => h.advance_ms(1001),
            _ => unreachable!(),
        }
        assert!(h.m.remote_service(h.now, key()).is_none(), "{loss}");
    }
}

#[test]
fn expired_remote_waits_for_loss_notifications_and_cannot_be_rediscovered_early() {
    for groups in [0, 2] {
        let mut h = Harness::provided(groups.max(1));
        h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
        offer.first_count = 1;
        let pkt = packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        );
        h.receive(pkt.clone(), peer_a(), 1, false).unwrap();
        assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        assert!(h.m.remote_service(h.now, key()).is_some());
        for group in 1..=groups as u16 {
            h.subscribe(
                key(),
                group,
                1,
                3,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
            )
            .unwrap();
            let _ = h.pop_tx();
            assert!(matches!(
                h.m.next_event(),
                Some(SdEvent::Subscription { .. })
            ));
        }
        for _ in 0..h.m.max_objects {
            h.m.emit(lost_event(ServiceKey {
                service: 7,
                ..key()
            }))
            .unwrap();
        }
        h.advance_ms(1001);
        assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
        assert_eq!(h.m.remote[&key()].lease, Lease::Expired);
        assert!(h.m.remote_service(h.now, key()).is_none());
        assert!(
            h.m.wanted
                .values()
                .all(|w| !w.awaiting_ack && w.lease == Lease::Expired)
        );
        h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
        while h.m.next_event().is_some() {}
        assert!(h.subscribe(key(), 9, 1, 3, vec![]).is_err());
        assert!(h.m.request_initial_value(h.now, key(), 1).is_err());
        if groups == 0 {
            h.tick().unwrap();
            assert!(!h.m.remote.contains_key(&key()));
            assert!(matches!(
                h.m.next_event(),
                Some(SdEvent::Unavailable { .. })
            ));
            assert!(h.m.next_event().is_none());
        } else {
            assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
            assert_eq!(h.m.remote[&key()].lease, Lease::Expired);
            assert_eq!(
                h.receive(pkt.clone(), peer_a(), 2, false),
                Err(SdError::ResourceExhausted)
            );
            assert_eq!(h.m.remote[&key()].lease, Lease::Expired);
            let mut recovered = BTreeSet::new();
            while let Some(ev) = h.m.next_event() {
                match ev {
                    SdEvent::Subscription {
                        group,
                        state: SubscriptionState::Recovering,
                        ..
                    } => {
                        assert!(recovered.insert(group));
                    }
                    _ => panic!("unexpected loss-stage event: {ev:?}"),
                }
            }
            assert_eq!(recovered, BTreeSet::from([1, 2]));
            h.receive(pkt, peer_a(), 3, false).unwrap();
            assert!(matches!(
                h.m.next_event(),
                Some(SdEvent::Unavailable { .. })
            ));
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
            assert!(h.m.next_event().is_none());
            assert!(h.m.remote[&key()].lease.valid(h.now));
        }
    }
}

#[test]
fn active_sd_rejects_unicast_or_zero_multicast_port_without_side_effects() {
    for target in [peer_a(), "239.255.43.83:0".parse().unwrap()] {
        let mut h = Harness::with_addrs(local_addr(), target, 0, 8);
        let result = h.m.provide(
            h.now,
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
        assert_eq!(result, Err(SdError::Wire(WireError::Configuration)));
        assert_eq!(
            h.m.configure_find(
                Some(FindTiming {
                    initial_min_ms: 0,
                    initial_max_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                }),
                h.now,
                &mut h.sampler,
            ),
            Err(SdError::Wire(WireError::Configuration))
        );
        assert!(
            h.m.offered.is_empty()
                && h.m.find_timing.is_none()
                && h.m.outbound.is_empty()
                && h.m.peers.is_empty()
        );
        h.m.configure_find(None, h.now, &mut h.sampler).unwrap();
        h.m.find(h.now, key().service, 1, 1, 0, &mut h.sampler)
            .unwrap();
        assert!(h.m.finds.values().all(|f| f.schedule.is_none()) && h.m.outbound.is_empty());
    }
}

#[test]
fn cancelling_the_last_offer_entry_preserves_reserved_subscription_cleanup() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let _ = h.pop_tx();
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
    h.auto_flush = false;
    h.m.queue_offer(key(), OfferTrigger::UnicastFindResponse, peer_a())
        .unwrap();
    let reg = h.m.provided.values().next().unwrap().registration;
    h.m.fail_provider_registration(reg);
    h.m.remove_inactive_provider_subscriptions(h.now).unwrap();
    assert_eq!(h.m.deferred_events(), 1);
    assert!(h.m.next_event().is_none());
    h.withdraw(key()).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { key: found, group: 1, peer })
        if found == key() && peer == peer_a()
    ));
    assert_eq!(h.m.deferred_events(), 0);
    assert!(h.m.next_event().is_none());
}

#[test]
fn withdrawal_removes_unsent_positive_offers_without_dropping_other_entries() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    let find = Entry::service(entry_type::FIND_SERVICE, key().service, 1, 1, 0, 1);
    h.receive(packet(vec![find], vec![]), peer_b(), 1, false)
        .unwrap();
    h.advance_ms(1001);
    h.tick().unwrap();
    let unrelated = Entry::service(entry_type::FIND_SERVICE, 0x4321, 1, 1, 0, 1);
    h.m.queue_normal(vec![unrelated.clone()], vec![], peer_a())
        .unwrap();
    assert_eq!(
        h.m.outbound
            .iter()
            .flat_map(|p| &p.packet.entries)
            .filter(|e| e.kind == entry_type::OFFER_SERVICE && e.ttl > 0)
            .count(),
        2
    );
    h.withdraw(key()).unwrap();
    assert!(
        h.m.outbound
            .iter()
            .flat_map(|p| &p.packet.entries)
            .all(|e| e.kind != entry_type::OFFER_SERVICE || e.ttl == 0)
    );
    assert!(
        h.m.outbound
            .iter()
            .flat_map(|p| &p.packet.entries)
            .any(|e| e == &unrelated)
    );
    h.flush().unwrap();
    let (_, _, first) = h.pop_tx().unwrap();
    let (_, _, second) = h.pop_tx().unwrap();
    assert_eq!(first.entries.len(), 1);
    assert_eq!(second.entries.len(), 1);
    let entries: Vec<_> = first.entries.into_iter().chain(second.entries).collect();
    assert!(entries.contains(&unrelated));
    assert!(
        entries
            .iter()
            .any(|e| e.kind == entry_type::OFFER_SERVICE && e.ttl == 0 && e.first_count == 1)
    );
    assert!(!h.m.offered.contains_key(&key()));
}

#[test]
fn withdrawal_cancels_forwarding_and_initials_before_stop_offer_can_queue_or_send() {
    let mut h = Harness::provided(1);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let reg = ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1);
    assert!(h.m.provider_subscription_active(h.now, reg));
    let find = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3);
    h.m.queue_normal(vec![find; 86], vec![], peer_a()).unwrap();
    assert_eq!(h.withdraw(key()), Err(SdError::ResourceExhausted));
    assert!(h.m.offered[&key()].withdrawing);
    assert!(h.m.provided.is_empty());
    assert!(h.m.subscribers(h.now, key(), 1).is_empty());
    assert!(!h.m.provider_subscription_active(h.now, reg));
    h.flush().unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(
        ack_pkt.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP_ACK
    );
    assert_eq!(ack_pkt.entries[0].ttl, 0);
    let _ = h.pop_tx();
    assert!(h.m.next_event().is_none());
    h.tick().unwrap();
    h.tick().unwrap();
    assert_eq!(h.m.outbound.len(), 1);
    h.outcomes.push_back(TransmitOutcome::Failed(
        TransmitErrorKind::NetworkUnreachable,
    ));
    assert!(h.flush().is_err());
    assert!(h.m.offered[&key()].withdrawing);
    assert!(h.m.outbound.is_empty());
    h.tick().unwrap();
    h.flush().unwrap();
    let (_, _, stop) = h.pop_tx().unwrap();
    assert_eq!(stop.entries.len(), 1);
    assert_eq!(stop.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(stop.entries[0].ttl, 0);
    assert!(!h.m.offered.contains_key(&key()));
    assert!(h.m.next_event().is_none());
}

#[test]
fn old_failed_initial_work_cannot_schedule_or_validate_against_a_reused_protocol_identity() {
    let mut h = Harness::provided(32);
    h.m.configure_retry(1, 0).unwrap();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let old = h.m.provided[&(key(), 1, peer_a(), 3)].registration;
    while h.m.next_event().is_some() {}
    h.m.retry_initial_value(h.now, old);
    h.advance_ms(2);
    h.tick().unwrap();
    let old_retry = std::iter::from_fn(|| h.m.next_event())
        .find(|e| matches!(e, SdEvent::InitialValueRetry { .. }))
        .unwrap();
    let mut replacement = subscribe();
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    h.receive(replacement, peer_a(), 2, false).unwrap();
    let new = h.m.provided[&(key(), 1, peer_a(), 3)].registration;
    let SdEvent::InitialValueRetry { registration, .. } = old_retry else {
        panic!()
    };
    assert_eq!(registration, old);
    assert_ne!(registration, new);
    assert!(!h.m.provider_subscription_active(h.now, registration));
    h.m.retry_initial_value(h.now, registration);
    assert_eq!(h.m.provided[&new.identity()].initial_retry_at, None);
    h.m.retry_initial_value(h.now, new);
    let deadline = h.m.provided[&new.identity()].initial_retry_at;
    assert!(deadline.is_some());
    h.m.retry_initial_value(h.now, old);
    assert_eq!(h.m.provided[&new.identity()].initial_retry_at, deadline);
}

#[test]
fn queued_positive_ack_becomes_nack_after_registration_ttl_without_initial() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    assert_eq!(h.m.status().pending_replies, 1);
    h.advance_ms(3001);
    h.flush().unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(ack_pkt.entries[0].ttl, 0);
    assert_eq!(
        (
            ack_pkt.entries[0].first_count,
            ack_pkt.entries[0].second_count
        ),
        (0, 0)
    );
    assert!(h.m.next_event().is_none());
    assert!(h.m.subscribers(h.now, key(), 1).is_empty());
}

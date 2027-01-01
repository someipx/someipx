//! Pure offline protocol conformance tests migrated from the transport layer.
//!
//! Exercises AUTOSAR Foundation R24-11 SOME/IP-SD edge cases directly on
//! [`SdMachine`] with explicit [`MonoTime`] and [`DelaySampler`] inputs — zero
//! OS sockets, zero sleeps, and zero wall-clock jitter.

use super::*;
use someipx_sim::Prng;
use someipx_wire::Message;
use std::collections::{BTreeSet, HashSet, VecDeque};

struct SeededSampler(Prng);

impl DelaySampler for SeededSampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, SdError> {
        validate_delay_range(min_ms, max_ms)?;
        let span = max_ms - min_ms;
        if span == 0 {
            Ok(min_ms)
        } else {
            Ok(min_ms + (self.0.next_u64() % (span + 1)))
        }
    }
}

fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}

fn local_addr() -> SocketAddr {
    "127.0.0.1:30490".parse().unwrap()
}

fn mcast_addr() -> SocketAddr {
    "239.255.43.91:30490".parse().unwrap()
}

fn peer_a() -> SocketAddr {
    "127.0.0.1:41001".parse().unwrap()
}

fn peer_b() -> SocketAddr {
    "127.0.0.1:41002".parse().unwrap()
}

fn peer_c() -> SocketAddr {
    "127.0.0.1:41003".parse().unwrap()
}

fn packet(entries: Vec<Entry>, options: Vec<OptionValue>) -> Packet {
    Packet {
        reboot: true,
        unicast: true,
        entries,
        options,
    }
}

fn subscribe() -> Packet {
    let mut entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    entry.first_count = 1;
    packet(
        vec![entry],
        vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    )
}

fn ack(ttl: u32) -> Packet {
    packet(
        vec![
            Entry::eventgroup(
                entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                0x1234,
                1,
                1,
                1,
                3,
                ttl,
            )
            .unwrap(),
        ],
        vec![],
    )
}

fn nack() -> Entry {
    Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 0).unwrap()
}

fn lost_event(k: ServiceKey) -> SdEvent {
    SdEvent::Unavailable {
        key: k,
        peer: "127.0.0.1:30490".parse().unwrap(),
        cause: RemoteLoss::Expired,
    }
}

fn decode_wire(bytes: &[u8]) -> (Message, Packet) {
    let msg = Message::decode(bytes, bytes.len().max(1500), Default::default()).unwrap();
    let pkt = Packet::decode(&msg, 256, 256).unwrap();
    (msg, pkt)
}

struct Harness {
    m: SdMachine,
    now: MonoTime,
    sampler: SeededSampler,
    auto_flush: bool,
    sent: VecDeque<(SocketAddr, Vec<u8>)>,
    outcomes: VecDeque<TransmitOutcome>,
}

impl Harness {
    fn new(max_objects: usize) -> Self {
        Self::with_addrs(local_addr(), mcast_addr(), 0, max_objects)
    }

    fn with_addrs(
        local: SocketAddr,
        target: SocketAddr,
        interface_index: u32,
        max_objects: usize,
    ) -> Self {
        Self {
            m: SdMachine::new(local, target, interface_index, max_objects).unwrap(),
            now: MonoTime::ZERO,
            sampler: SeededSampler(Prng::new(0x5d00_c0de)),
            auto_flush: true,
            sent: VecDeque::new(),
            outcomes: VecDeque::new(),
        }
    }

    fn provided(max_objects: usize) -> Self {
        let mut h = Self::new(max_objects);
        h.m.provide(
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
        )
        .unwrap();
        h
    }

    fn setup_client(ttl: u32) -> Self {
        let mut h = Self::new(32);
        h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
        let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, ttl);
        offer.first_count = 1;
        h.receive(
            packet(
                vec![offer],
                vec![OptionValue::ipv4(
                    [127, 0, 0, 1],
                    peer_a().port(),
                    false,
                    false,
                )],
            ),
            peer_a(),
            1,
            false,
        )
        .unwrap();
        h.subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
        .unwrap();
        while h.m.next_event().is_some() {}
        h
    }

    fn advance_ms(&mut self, ms: u64) {
        self.now = self
            .now
            .saturating_add(MonoDuration::from_millis(ms).unwrap());
    }

    fn flush(&mut self) -> Result<(), SdError> {
        let mut first_err = None;
        for _ in 0..32 {
            let Some(attempt) = self.m.prepare_transmit(self.now)? else {
                break;
            };
            let outcome = self.outcomes.pop_front().unwrap_or(TransmitOutcome::Sent);
            let commit = self.m.complete_transmit(attempt.id, outcome, self.now)?;
            match outcome {
                TransmitOutcome::Sent => {
                    assert_eq!(commit, TransmitCommit::Sent);
                    self.sent.push_back((attempt.target, attempt.bytes));
                }
                TransmitOutcome::WouldBlock => {
                    assert_eq!(commit, TransmitCommit::Deferred);
                    break;
                }
                TransmitOutcome::Failed(_) => {
                    first_err.get_or_insert(SdError::ResourceExhausted);
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn tick(&mut self) -> Result<(), SdError> {
        self.m.tick(self.now, &mut self.sampler)?;
        if self.auto_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn receive(
        &mut self,
        pkt: Packet,
        source: SocketAddr,
        session: u16,
        multicast: bool,
    ) -> Result<(), SdError> {
        let dst = if multicast {
            self.m.target.ip()
        } else {
            self.m.local.ip()
        };
        self.receive_datagram(pkt.encode(session).unwrap().encode().unwrap(), source, dst)
    }

    fn receive_datagram(
        &mut self,
        bytes: Vec<u8>,
        source: SocketAddr,
        destination: IpAddr,
    ) -> Result<(), SdError> {
        let parsed = self.m.parse_datagram(&SdDatagram {
            bytes,
            source,
            destination,
            interface: 0,
        });
        let mut first_err = None;
        for item in parsed {
            match item {
                Ok(msg) => {
                    if msg.prefers_outbound_flush_before_apply() && self.auto_flush {
                        let _ = self.flush();
                    }
                    if let Err(err) = self.m.apply_message(self.now, msg, &mut self.sampler) {
                        first_err.get_or_insert(err);
                    }
                }
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }
        if self.auto_flush {
            let _ = self.flush();
        }
        first_err.map_or(Ok(()), Err)
    }

    fn subscribe(
        &mut self,
        k: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        endpoints: Vec<OptionValue>,
    ) -> Result<(), SdError> {
        self.m.subscribe(
            self.now,
            k,
            group,
            counter,
            ttl,
            endpoints,
            true,
            &mut self.sampler,
        )?;
        if self.auto_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn unsubscribe(&mut self, k: ServiceKey, group: u16) -> Result<(), SdError> {
        self.m.unsubscribe(self.now, k, group)?;
        if self.auto_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn withdraw(&mut self, k: ServiceKey) -> Result<(), SdError> {
        self.m.withdraw(k)?;
        if self.auto_flush {
            self.flush()?;
        }
        Ok(())
    }

    fn pop_tx(&mut self) -> Option<(SocketAddr, Message, Packet)> {
        self.sent.pop_front().map(|(target, bytes)| {
            let (msg, pkt) = decode_wire(&bytes);
            (target, msg, pkt)
        })
    }

    fn pop_tx_raw(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        self.sent.pop_front()
    }
}

// ---- Option Audit Conformance ----

#[test]
fn invalid_ack_has_no_active_lease_or_endpoint_and_fresh_offer_recovers() {
    let mut h = Harness::new(32);
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let offer = packet(
        vec![offer],
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
    );
    h.receive(offer.clone(), peer_a(), 1, false).unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
    h.subscribe(
        key(),
        1,
        3,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    )
    .unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Pending,
            ..
        })
    ));
    let mut bad_ack =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3).unwrap();
    bad_ack.first_count = 1;
    h.receive(
        packet(
            vec![bad_ack.clone()],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, true)],
        ),
        peer_a(),
        2,
        false,
    )
    .unwrap();
    let wanted = &h.m.wanted[&(key(), 1)];
    assert_eq!(
        wanted.state,
        SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
    );
    assert_eq!(wanted.lease, Lease::Expired);
    assert!(!wanted.awaiting_ack);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::InvalidAck),
            ..
        })
    ));
    assert!(h.m.next_event().is_none());
    h.receive(offer, peer_a(), 3, false).unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    bad_ack.first_count = 0;
    h.receive(packet(vec![bad_ack], vec![]), peer_a(), 4, false)
        .unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert!(h.m.wanted[&(key(), 1)].lease.valid(h.now));
}

#[test]
fn sd_endpoint_selects_reply_and_reboot_identity_without_becoming_business_option() {
    let mut h = Harness::new(32);
    let actual = peer_a();
    let logical: SocketAddr = "127.0.0.1:30555".parse().unwrap();
    let mut sd = OptionValue::ipv4([127, 0, 0, 1], logical.port(), false, false);
    sd.kind = option_type::IPV4_SD_ENDPOINT;
    let p = packet(vec![], vec![sd.clone()]);
    h.receive(p.clone(), actual, 1, false).unwrap();
    h.receive(p.clone(), "127.0.0.1:30556".parse().unwrap(), 2, false)
        .unwrap();
    assert_eq!(h.m.peers.len(), 1);
    assert!(h.m.peers.contains_key(&logical));
    h.receive(p, actual, 1, false).unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::PeerRestarted(p)) if p == logical));
    let mut e = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1);
    e.first_count = 1;
    assert!(
        entry_options(&packet(vec![], vec![sd.clone()]), &e)
            .unwrap()
            .is_empty()
    );
    let misplaced = packet(
        vec![],
        vec![
            OptionValue {
                kind: 0x7e,
                data: vec![0x80],
            },
            sd,
        ],
    );
    assert_eq!(resolve_sender(&misplaced, actual, 0), actual);
}

// ---- Delay & Find Conformance ----

#[test]
fn find_uses_exact_minor_and_all_standard_wildcards() {
    let mut h = Harness::new(16);
    h.m.provide(
        h.now,
        key(),
        2,
        60,
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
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
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    h.receive(
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 1, 3)],
            vec![],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    assert!(h.pop_tx().is_none(), "Find minor is exact, not a minimum");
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
        h.receive(
            packet(
                vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    query.0,
                    query.1,
                    query.2,
                    query.3,
                    3,
                )],
                vec![],
            ),
            peer_a(),
            (n + 2) as u16,
            false,
        )
        .unwrap();
        assert!(h.pop_tx().is_some());
    }
    assert!(!SdMachine::initial_offer_matches(
        (0x1234, 1, 1, 1),
        key(),
        2
    ));
    assert!(SdMachine::offer_identity_matches((0x1234, 1, 1, 1), key()));
}

#[test]
fn multicast_answers_are_delayed_but_unicast_answers_are_immediate() {
    let mut h = Harness::new(16);
    h.m.provide(
        h.now,
        key(),
        0,
        3,
        vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer_a().port(),
            false,
            false,
        )],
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
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    let find = || {
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
            vec![],
        )
    };
    h.receive(find(), peer_a(), 1, true).unwrap();
    assert!(h.pop_tx().is_none());
    assert_eq!(h.m.delayed.len(), 1);
    h.advance_ms(41);
    h.tick().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::OFFER_SERVICE);
    h.receive(find(), peer_a(), 1, false).unwrap();
    assert!(h.pop_tx().is_some());
    h.receive(find(), peer_a(), 2, true).unwrap();
    h.withdraw(key()).unwrap();
    assert!(h.m.delayed.is_empty());
}

#[test]
fn multicast_offer_delays_initial_subscription_and_unsubscribe_cancels_it() {
    let mut h = Harness::new(16);
    h.m.configure_subscription_response_delay(50, 50).unwrap();
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 60_000,
            initial_max_ms: 60_000,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let offer_packet = |mut entry: Entry| {
        entry.first_count = 1;
        packet(
            vec![entry],
            vec![OptionValue::ipv4(
                [127, 0, 0, 1],
                peer_a().port(),
                false,
                false,
            )],
        )
    };
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    h.subscribe(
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
    assert!(h.pop_tx().is_none());
    assert_eq!(h.m.delayed.len(), 1);
    let original_deadline = h.m.delayed.front().unwrap().0;
    h.advance_ms(10);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        2,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    assert_eq!(h.m.delayed.front().unwrap().0, original_deadline);
    h.advance_ms(41);
    h.tick().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        3,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    let before_restart = h.m.delayed.front().unwrap().0;
    h.advance_ms(10);
    h.receive(
        offer_packet(Entry::service(
            entry_type::OFFER_SERVICE,
            0x1234,
            1,
            1,
            0,
            3,
        )),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    assert!(h.m.delayed.is_empty());
    h.subscribe(
        key(),
        1,
        1,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 1);
    assert!(
        h.m.delayed.front().unwrap().0
            >= before_restart.saturating_add(MonoDuration::from_millis(10).unwrap())
    );
    h.unsubscribe(key(), 1).unwrap();
    assert!(h.m.delayed.is_empty());
}

#[test]
fn initial_find_delay_is_sampled_per_service_and_stays_in_range() {
    let mut h = Harness::new(256);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 10,
            initial_max_ms: 100,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    let mut delays = BTreeSet::new();
    for service in 1..100 {
        let before = h.now;
        h.m.find(h.now, service, 1, 1, 0, &mut h.sampler).unwrap();
        let at = h.m.find_schedule[&(service, 1, 1, 0)].0;
        let delta_ms = (at.as_micros() - before.as_micros()) / 1000;
        assert!((10..=100).contains(&delta_ms));
        delays.insert(delta_ms);
    }
    assert!(delays.len() > 1);
    assert!(validate_delay_range(2, 1).is_err());
    assert!(validate_delay_range(0, 60_001).is_err());
    assert_eq!(h.sampler.sample_delay_ms(7, 7).unwrap(), 7);
}

#[test]
fn wildcard_find_uses_each_offers_response_policy() {
    let mut h = Harness::new(16);
    for (instance, delay) in [(1, 20), (2, 80)] {
        h.m.provide(
            h.now,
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
    h.tick().unwrap();
    let (_, _, initial) = h.pop_tx().unwrap();
    assert_eq!(
        initial
            .entries
            .iter()
            .map(|e| e.instance)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([1, 2])
    );
    h.receive(
        packet(
            vec![Entry::service(
                entry_type::FIND_SERVICE,
                key().service,
                0xffff,
                1,
                0,
                0,
            )],
            vec![],
        ),
        peer_a(),
        1,
        true,
    )
    .unwrap();
    assert_eq!(h.m.delayed.len(), 2);
    h.advance_ms(25);
    h.tick().unwrap();
    let (_, _, offer1) = h.pop_tx().unwrap();
    assert_eq!(offer1.entries[0].instance, 1);
    assert!(h.pop_tx().is_none());
    h.advance_ms(60);
    h.tick().unwrap();
    let (_, _, offer2) = h.pop_tx().unwrap();
    assert_eq!(offer2.entries[0].instance, 2);
}

// ---- Subscription Audit Conformance ----

#[test]
fn a_unicast_ack_explicitly_clears_the_previous_multicast_endpoint() {
    let mut h = Harness::setup_client(30);
    let mut multicast = ack(3);
    multicast.entries[0].first_count = 1;
    multicast.options = vec![OptionValue::ipv4([239, 1, 2, 3], 30505, false, true)];
    h.receive(multicast, peer_a(), 2, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::MulticastEndpoint {
            endpoint: Some(_),
            ..
        })
    ));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    h.flush().unwrap();
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::MulticastEndpoint { endpoint: None, .. })
    ));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    assert_eq!(h.m.wanted[&(key(), 1)].multicast_endpoint, None);
}

#[test]
fn client_expiry_notification_survives_event_queue_pressure() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(1), peer_a(), 2, false).unwrap();
    while h.m.next_event().is_some() {}
    h.m.max_objects = 1;
    h.m.emit(lost_event(key())).unwrap();
    h.advance_ms(1001);
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert!(!h.m.wanted[&(key(), 1)].lease.valid(h.now));
    h.m.next_event().unwrap();
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Expired,
            ..
        })
    ));
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Expired);
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
}

#[test]
fn multicast_recovery_pairs_start_only_after_an_actual_send_including_active_renewal() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    h.auto_flush = false;
    let offer = || {
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
        entry.first_count = 1;
        packet(
            vec![entry],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
    };
    h.receive(offer(), peer_a(), 1, true).unwrap();
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    h.advance_ms(1000);
    h.tick().unwrap();
    h.receive(offer(), peer_a(), 2, true).unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    assert!(h.m.wanted[&(key(), 1)].sent_once);
    h.advance_ms(1000);
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    h.receive(offer(), peer_a(), 3, true).unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.pop_tx()
            .unwrap()
            .2
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
}

#[test]
fn retry_count_and_timeout_start_at_actual_send_and_late_ack_cancels_unsent_retry() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.retry_max = 2;
    h.m.wanted.get_mut(&(key(), 1)).unwrap().next_retry = Some(MonoTime::ZERO);
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, Some(MonoTime::ZERO));
    h.flush().unwrap();
    let _ = h.pop_tx();
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound
            .iter()
            .map(|p| p.packet.entries.len())
            .sum::<usize>(),
        1
    );
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    h.outcomes
        .push_back(TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied));
    assert!(h.flush().is_err());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 0);
    assert!(h.m.wanted[&(key(), 1)].next_retry.unwrap() > h.now);
    h.advance_ms(100);
    h.tick().unwrap();
    let before = h.now;
    h.flush().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert!(
        h.m.wanted[&(key(), 1)].next_retry.unwrap()
            >= before.saturating_add(MonoDuration::saturating_from_millis(h.m.retry_delay_ms))
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert!(!h.m.outbound.is_empty());
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert!(h.m.outbound.is_empty());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, 1);
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
}

#[test]
fn rejected_initial_request_preserves_the_active_subscription_and_can_be_retried() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(
        h.m.request_initial_value(h.now, key(), 1),
        Err(SdError::ResourceExhausted)
    );
    let wanted = &h.m.wanted[&(key(), 1)];
    assert_eq!(wanted.state, SubscriptionState::Active);
    assert!(wanted.lease.valid(h.now));
    assert!(!wanted.awaiting_ack);
    assert!(!wanted.initial_requested);
    assert!(wanted.sent_once);
    h.flush().unwrap();
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    assert!(h.m.wanted[&(key(), 1)].initial_requested);
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    h.flush().unwrap();
    assert!(h.m.wanted[&(key(), 1)].sent_once);
}

#[test]
fn explicit_initial_exchange_waits_for_send_and_retries_the_stop_subscribe_pair() {
    let mut h = Harness::setup_client(30);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    h.auto_flush = false;
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].next_retry, None);
    assert!(!h.m.wanted[&(key(), 1)].sent_once);
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    assert!(
        h.m.wanted[&(key(), 1)].awaiting_ack,
        "old ACK cannot confirm an unsent initial request"
    );
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    h.flush().unwrap();
    h.advance_ms(1000);
    h.tick().unwrap();
    assert_eq!(
        h.m.outbound[0]
            .packet
            .entries
            .iter()
            .map(|e| e.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    h.receive(ack(3), peer_a(), 4, false).unwrap();
    assert!(h.m.outbound.is_empty());
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
}

#[test]
fn reboot_offer_waits_for_new_receive_endpoint_before_subscribing() {
    let mut h = Harness::setup_client(30);
    let _ = h.pop_tx();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 31002, false, false)],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    assert!(h.m.remote_service(h.now, key()).is_some());
    assert!(!h.m.has_subscription(key(), 1));
    assert!(h.pop_tx().is_none());
    let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30666, false, false);
    h.subscribe(key(), 1, 4, 3, vec![endpoint.clone()]).unwrap();
    let (_, _, sub) = h.pop_tx().unwrap();
    assert_eq!(sub.entries[0].counter(), 4);
    assert_eq!(sub.options, [endpoint]);
}

#[test]
fn expired_offer_cannot_be_reactivated_by_late_ack() {
    let mut h = Harness::setup_client(1);
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
}

#[test]
fn ack_checks_offer_deadline_before_the_expiry_tick() {
    let mut h = Harness::setup_client(1);
    h.advance_ms(1001);
    h.receive(ack(3), peer_a(), 2, false).unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Pending);
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(h.m.next_event().is_none());
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Recovering);
}

#[test]
fn explicit_field_initial_request_tracks_its_ack_and_new_lease() {
    let mut h = Harness::setup_client(3);
    h.receive(ack(1), peer_a(), 2, false).unwrap();
    assert!(!h.m.wanted[&(key(), 1)].awaiting_ack);
    h.m.request_initial_value(h.now, key(), 1).unwrap();
    h.flush().unwrap();
    assert!(h.m.wanted[&(key(), 1)].awaiting_ack);
    h.receive(ack(3), peer_a(), 3, false).unwrap();
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(h.m.wanted[&(key(), 1)].state, SubscriptionState::Active);
}

#[test]
fn stop_marker_is_consumed_before_a_second_valid_renewal() {
    let mut h = Harness::setup_client(3);
    h.m.provide(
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
    )
    .unwrap();
    let mut sub =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    sub.first_count = 1;
    let options = vec![OptionValue::ipv4(
        [127, 0, 0, 1],
        peer_a().port(),
        false,
        false,
    )];
    h.receive(
        packet(vec![sub.clone()], options.clone()),
        peer_a(),
        2,
        false,
    )
    .unwrap();
    while h.m.next_event().is_some() {}
    let mut stop = sub.clone();
    stop.ttl = 0;
    h.receive(
        packet(vec![stop, sub.clone(), sub], options),
        peer_a(),
        3,
        false,
    )
    .unwrap();
    let initials: Vec<_> = std::iter::from_fn(|| h.m.next_event())
        .filter_map(|e| match e {
            SdEvent::Subscribed { initial, .. } => Some(initial),
            _ => None,
        })
        .collect();
    assert_eq!(initials, vec![true, false]);
}

// ---- Subscription Input Conformance ----

#[test]
fn incomplete_options_do_not_reset_an_active_subscription() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    let request = subscribe().encode(1).unwrap().encode().unwrap();
    h.receive_datagram(request.clone(), peer_a(), h.m.local.ip())
        .unwrap();
    let active = h.m.provided.values().next().unwrap().registration;
    let mut broken = request;
    broken[40..44].copy_from_slice(&2u32.to_be_bytes());
    h.receive_datagram(broken, peer_a(), h.m.local.ip())
        .unwrap();
    assert_eq!(h.m.provided.values().next().unwrap().registration, active);
    let ttls: Vec<_> =
        h.m.outbound
            .iter()
            .filter(|p| p.reply)
            .flat_map(|p| p.packet.entries.iter().map(|e| e.ttl))
            .collect();
    assert_eq!(ttls, [3, 0]);
}

#[test]
fn subscribe_uses_datagram_source_not_the_sd_reply_address() {
    let source = SocketAddr::from(([127, 0, 0, 2], 30490));
    let alternate: IpAddr = "127.0.0.3".parse().unwrap();
    let mut pkt = subscribe();
    let mut control = OptionValue::ip(alternate, 30490, false, false);
    control.kind = option_type::IPV4_SD_ENDPOINT;
    pkt.options = vec![control, OptionValue::ip(alternate, 30501, false, false)];
    pkt.entries[0].first_option = 1;
    for trusted in [false, true] {
        let mut h = Harness::provided(32);
        h.auto_flush = false;
        if trusted {
            h.m.set_allowed_subscriber_addresses(BTreeSet::from([alternate]));
        }
        h.receive(pkt.clone(), source, 1, false).unwrap();
        let reply = h.m.outbound.iter().find(|p| p.reply).unwrap();
        assert_eq!(reply.target, SocketAddr::new(alternate, 30490));
        assert_eq!(reply.packet.entries[0].ttl, if trusted { 3 } else { 0 });
        assert_eq!(h.m.provided.len(), usize::from(trusted));
    }
}

#[test]
fn find_response_session_wrap_clears_reboot_flag() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    let find = packet(
        vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        vec![],
    );
    let ask = |h: &mut Harness, seq: u16| {
        h.receive(find.clone(), peer_a(), seq, false).unwrap();
        let (_, msg, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::OFFER_SERVICE);
        (msg.session_id, reply.reboot)
    };
    assert_eq!(ask(&mut h, 1), (1, true));
    let session = &mut h.m.peers.get_mut(&peer_a()).unwrap().send;
    for expected in 2..u16::MAX {
        assert_eq!(session.next, expected);
        session.sent();
    }
    assert_eq!(ask(&mut h, 2), (u16::MAX, true));
    assert_eq!(ask(&mut h, 3), (1, false));
}

// ---- Extended Protocol Conformance (migrated from recheck61) ----

#[test]
fn first_offer_uses_exact_minor_but_followups_and_stop_use_instance_identity() {
    for any in [false, true] {
        let mut h = Harness::provided(32);
        h.m.find(h.now, 0x1234, 1, 1, 2, &mut h.sampler).unwrap();
        if any {
            h.m.find(h.now, 0x1234, 1, 1, u32::MAX, &mut h.sampler)
                .unwrap();
        }
        let offer = |minor, ttl| {
            let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, minor, ttl);
            entry.first_count = 1;
            packet(
                vec![entry],
                vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
            )
        };
        h.receive(offer(3, 30), peer_a(), 1, false).unwrap();
        if any {
            assert_eq!(h.m.remote[&key()].minor, 3);
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        } else {
            assert!(h.m.remote.is_empty());
            assert!(h.m.next_event().is_none());
            h.receive(offer(2, 1), peer_a(), 2, false).unwrap();
            assert_eq!(h.m.remote[&key()].minor, 2);
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        }
        h.advance_ms(500);
        h.receive(offer(3, 5), peer_a(), 3, false).unwrap();
        assert_eq!(h.m.remote[&key()].minor, 3);
        if !any {
            assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        }
        h.advance_ms(501);
        assert!(h.m.remote[&key()].lease.valid(h.now));
        h.receive(offer(1, 7), peer_a(), 4, false).unwrap();
        assert_eq!(h.m.remote[&key()].minor, 1);
        assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
        h.receive(offer(99, 0), peer_a(), 5, false).unwrap();
        assert!(h.m.remote.is_empty());
        assert!(matches!(
            h.m.next_event(),
            Some(SdEvent::Unavailable { .. })
        ));
    }
}

#[test]
fn configuration_options_are_supported_without_becoming_business_endpoints() {
    let mut h = Harness::provided(32);
    let config = OptionValue {
        kind: option_type::CONFIGURATION,
        data: b"\0\x03key\x04key=\x05key=v\0".to_vec(),
    };
    let conflict = OptionValue {
        kind: option_type::CONFIGURATION,
        data: b"\0\x09key=other\0".to_vec(),
    };
    for (kind, ttl) in [
        (entry_type::FIND_SERVICE, 1),
        (entry_type::OFFER_SERVICE, 3),
        (entry_type::OFFER_SERVICE, 0),
        (entry_type::SUBSCRIBE_EVENTGROUP, 3),
        (entry_type::SUBSCRIBE_EVENTGROUP, 0),
        (entry_type::SUBSCRIBE_EVENTGROUP_ACK, 3),
        (entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0),
    ] {
        let mut entry = Entry::service(kind, 0x1234, 1, 1, 0, ttl);
        let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30500, false, false);
        let mut options = vec![config.clone(), conflict.clone()];
        if kind == entry_type::OFFER_SERVICE {
            options.push(endpoint.clone());
        }
        entry.first_count = options.len() as u8;
        let pkt = packet(vec![entry.clone()], options);
        let accepted = entry_options(&pkt, &entry).unwrap();
        assert_eq!(
            accepted,
            if kind == entry_type::OFFER_SERVICE {
                vec![endpoint]
            } else {
                vec![]
            }
        );
        let mut invalid = pkt;
        invalid.options[0].data.pop();
        assert_eq!(
            entry_options(&invalid, &entry),
            Err(WireError::InvalidOption)
        );
    }
    let mut request = subscribe();
    request.entries[0].first_count += 1;
    request.options.push(config);
    h.receive(request, peer_a(), 1, false).unwrap();
    assert!(h.m.provider_subscription_active(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1)
    ));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
}

#[test]
fn multicast_threshold_uses_distinct_client_destinations_and_tracks_removal_expiry_and_reboot() {
    let mut h = Harness::provided(32);
    let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
    h.m.set_multicast(key(), 1, server, 2).unwrap();
    let request = |port, counter, ttl| {
        let mut pkt = subscribe();
        pkt.entries[0].tail[1] = counter;
        pkt.entries[0].ttl = ttl;
        pkt.options = vec![OptionValue::ipv4([127, 0, 0, 1], port, false, false)];
        pkt
    };
    let destinations = |h: &Harness| -> HashSet<_> {
        h.m.subscribers(h.now, key(), 1)
            .into_iter()
            .flat_map(|(_, options)| options)
            .filter_map(|option| option.endpoint().ok())
            .collect()
    };
    h.receive(request(30510, 3, 30), peer_a(), 1, false)
        .unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(
        ack_pkt.options[0].endpoint().unwrap(),
        (server.ip(), server.port(), 17)
    );
    assert_eq!(
        destinations(&h),
        HashSet::from([("127.0.0.1".parse().unwrap(), 30510, 17)])
    );
    h.receive(request(30510, 4, 30), peer_a(), 2, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(destinations(&h).len(), 1);
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.max_objects = h.m.provided.len();
    h.receive(request(30519, 9, 30), peer_a(), 3, false)
        .unwrap();
    let _ = h.pop_tx();
    assert!(!h.m.provided.contains_key(&(key(), 1, peer_a(), 9)));
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.max_objects = 32;
    h.receive(request(30511, 3, 1), peer_b(), 1, false).unwrap();
    let _ = h.pop_tx();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(request(30511, 3, 30), peer_c(), 1, false)
        .unwrap();
    let _ = h.pop_tx();
    h.advance_ms(1001);
    h.tick().unwrap();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(request(30511, 3, 0), peer_c(), 2, false).unwrap();
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.receive(request(30512, 3, 30), peer_c(), 3, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
    h.receive(packet(vec![], vec![]), peer_c(), 1, false)
        .unwrap();
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.set_multicast(key(), 1, server, 0).unwrap();
    h.receive(request(30513, 3, 30), peer_b(), 2, false)
        .unwrap();
    let _ = h.pop_tx();
    assert_eq!(destinations(&h).len(), 2);
    assert!(destinations(&h).iter().all(|(ip, _, _)| !ip.is_multicast()));
    h.m.set_multicast(key(), 1, server, 1).unwrap();
    assert_eq!(
        destinations(&h),
        HashSet::from([(server.ip(), server.port(), 17)])
    );
}

#[test]
fn client_multicast_regular_delivery_keeps_the_unicast_initial_endpoint() {
    let mut h = Harness::provided(32);
    h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 0)
        .unwrap();
    h.m.set_allowed_subscriber_addresses(BTreeSet::from(["239.1.2.4".parse().unwrap()]));
    let mut pkt = subscribe();
    pkt.entries[0].first_count = 3;
    pkt.options
        .push(OptionValue::ipv4([239, 1, 2, 4], 30503, false, true));
    pkt.options
        .push(OptionValue::ipv4([127, 0, 0, 1], 30504, true, false));
    h.receive(pkt, peer_a(), 1, false).unwrap();
    let targets = h.m.subscribers(h.now, key(), 1)[0].1.clone();
    assert_eq!(targets.len(), 2);
    assert!(
        targets
            .iter()
            .any(|o| o.kind == option_type::IPV4_MULTICAST)
    );
    assert!(targets.iter().any(|o| o.endpoint().unwrap().2 == 6));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { endpoints, .. })
        if endpoints.iter().any(|o| o.kind == option_type::IPV4_ENDPOINT && o.endpoint().unwrap().2 == 17)
    ));
}

#[test]
fn adaptive_or_disabled_server_multicast_requires_udp_and_zero_threshold_ack_has_no_multicast() {
    for threshold in [0, 2, u32::MAX] {
        let mut h = Harness::provided(32);
        h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), threshold)
            .unwrap();
        let mut pkt = subscribe();
        pkt.options = vec![OptionValue::ipv4([127, 0, 0, 1], 30501, true, false)];
        h.receive(pkt, peer_a(), 1, false).unwrap();
        assert_eq!(h.pop_tx().unwrap().2.entries[0].ttl, 0);
        h.receive(subscribe(), peer_a(), 2, false).unwrap();
        let (_, _, ack_pkt) = h.pop_tx().unwrap();
        assert_eq!(ack_pkt.entries[0].ttl, 3);
        assert_eq!(ack_pkt.options.len(), usize::from(threshold != 0));
    }
}

#[test]
fn missing_request_response_delay_sends_multicast_offer_subscription_immediately() {
    let mut h = Harness::provided(32);
    assert_eq!(h.m.subscription_response_range, (0, 0));
    h.m.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: peer_a(),
            endpoints: subscribe().options,
            lease: Lease::from_ttl(h.now, 3).unwrap(),
            multicast_offer: true,
        },
    );
    h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
    assert!(h.m.delayed.is_empty());
    let (_, _, sent) = h.pop_tx().unwrap();
    assert_eq!(sent.entries.len(), 1);
    assert_eq!(sent.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert!(h.m.wanted[&(key(), 1)].sent_once);
}

#[test]
fn passive_find_retains_intent_accepts_offer_and_never_searches_on_ttl_expiry() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    assert!(h.m.find_schedule.is_empty());
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 1,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.tick().unwrap();
    assert!(h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    h.m.configure_find(None, h.now, &mut h.sampler).unwrap();
    assert!(h.m.find_schedule.is_empty());
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(h.m.finds, vec![(0x1234, 1, 1, 0)]);
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
    h.advance_ms(1001);
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(h.m.find_schedule.is_empty());
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(h.m.finds, vec![(0x1234, 1, 1, 0)]);
}

#[test]
fn cancelling_coalesced_entries_preserves_each_remaining_timer_identity() {
    let mut pending = PendingPacket {
        target: "127.0.0.1:30490".parse().unwrap(),
        reply: false,
        packet: Packet {
            reboot: true,
            unicast: true,
            options: vec![],
            entries: vec![
                Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 1, 1, 1, 1, 1, 3).unwrap(),
                Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3),
                Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 3),
            ],
        },
        after_send: vec![],
        registrations: vec![],
        timers: vec![
            (1, SentTimer::Offer(key(), 1, OfferTrigger::Scheduled)),
            (
                2,
                SentTimer::Find((7, 1, 1, 0), 1, (MonoTime::ZERO, 0, 100, 1)),
            ),
        ],
        in_flight: None,
    };
    pending.retain_entries(|_, entry| entry.kind != entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(
        pending.timers.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        vec![0, 1]
    );
    pending.retain_entries(|index, _| index != 0);
    assert_eq!(pending.packet.entries.len(), 1);
    assert_eq!(pending.timers.len(), 1);
    assert!(matches!(
        pending.timers[0],
        (0, SentTimer::Find((7, 1, 1, 0), 1, _))
    ));
}

#[test]
fn scheduled_packets_advance_only_after_send_and_retry_without_phase_loss() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 1,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 7, 1, 1, 0, &mut h.sampler).unwrap();
    h.tick().unwrap();
    assert!(h.m.offered[&key()].schedule.in_initial_wait());
    assert_eq!(h.m.offered[&key()].schedule.deadline(), None);
    assert!(h.m.find_schedule.is_empty());
    let queued = h.m.outbound.len();
    h.tick().unwrap();
    assert_eq!(h.m.outbound.len(), queued);
    let find = packet(
        vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        vec![],
    );
    h.receive(find, peer_a(), 1, false).unwrap();
    assert_eq!(h.m.outbound.len(), queued);
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert_eq!(h.m.offered[&key()].schedule.deadline(), None);
    h.outcomes
        .push_back(TransmitOutcome::Failed(TransmitErrorKind::PermissionDenied));
    assert!(h.flush().is_err());
    assert!(h.m.offered[&key()].schedule.in_initial_wait());
    assert!(h.m.offered[&key()].schedule.deadline().is_some());
    assert_eq!(h.m.find_schedule.values().next().unwrap().1, 0);
    h.advance_ms(500);
    h.tick().unwrap();
    let start = h.now;
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(start.saturating_add(MonoDuration::from_millis(1000).unwrap()))
    );
    assert_eq!(
        h.m.find_schedule.values().next().unwrap().0,
        start.saturating_add(MonoDuration::from_millis(100).unwrap())
    );
    assert_eq!(h.m.find_schedule.values().next().unwrap().1, 1);
}

#[test]
fn find_response_send_resets_timer_and_removes_stale_queued_periodic_offer() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    let find = || {
        packet(
            vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
            vec![],
        )
    };
    h.advance_ms(800);
    h.receive(find(), peer_a(), 1, false).unwrap();
    let old_deadline = h.m.offered[&key()].schedule.deadline().unwrap();
    assert!(
        old_deadline
            < h.now
                .saturating_add(MonoDuration::from_millis(300).unwrap())
    );
    h.advance_ms(300);
    h.tick().unwrap();
    assert_eq!(h.m.outbound.len(), 1);
    assert_eq!(h.m.outbound[0].packet.entries.len(), 2);
    h.flush().unwrap();
    assert!(h.m.outbound.is_empty());
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries.len(), 1);
    assert!(h.pop_tx().is_none());
    let expected_deadline = h.m.offered[&key()].schedule.deadline();
    h.receive(find(), peer_a(), 2, false).unwrap();
    h.advance_ms(100);
    h.flush().unwrap();
    assert_eq!(h.m.offered[&key()].schedule.deadline(), expected_deadline);
}

#[test]
fn queue_exhaustion_keeps_due_offer_and_delayed_response_for_retry() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let _ = h.pop_tx();
    h.auto_flush = false;
    h.m.max_objects = 1;
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    let deadline = h.m.offered[&key()].schedule.deadline();
    let generation = h.m.offered[&key()].generation;
    h.m.delayed.push_back((
        MonoTime::ZERO,
        Delayed::Offer(key(), generation, peer_a(), false),
    ));
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(h.m.delayed.len(), 1);
    assert_eq!(h.m.offered[&key()].schedule.deadline(), deadline);
    h.outcomes.push_back(TransmitOutcome::WouldBlock);
    h.flush().unwrap();
    assert!(
        h.m.next_delay(h.now, MonoDuration::from_secs(1).unwrap()) > MonoDuration::ZERO,
        "full send queue must wait for writable readiness, not overdue response"
    );
    h.flush().unwrap();
    h.tick().unwrap();
    assert!(h.m.delayed.is_empty());
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(
            h.now
                .saturating_add(MonoDuration::from_millis(1000).unwrap())
        )
    );
    h.advance_ms(1001);
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
        vec![],
        peer_a(),
    )
    .unwrap();
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert!(h.m.offered[&key()].schedule.due(h.now));
    h.flush().unwrap();
    h.tick().unwrap();
    h.flush().unwrap();
    assert_eq!(
        h.m.offered[&key()].schedule.deadline(),
        Some(
            h.now
                .saturating_add(MonoDuration::from_millis(1000).unwrap())
        )
    );
}

#[test]
fn expired_registration_is_reclaimed_before_new_subscribe_between_ticks() {
    let mut h = Harness::provided(2);
    for counter in [3, 4] {
        let mut pkt = subscribe();
        pkt.entries[0].tail[1] = counter;
        h.receive(pkt, peer_a(), u16::from(counter), false).unwrap();
        let _ = h.pop_tx();
        while h.m.next_event().is_some() {}
    }
    h.m.provided
        .get_mut(&(key(), 1, peer_a(), 3))
        .unwrap()
        .lease = Lease::Expired;
    let mut pkt = subscribe();
    pkt.entries[0].tail[1] = 5;
    h.receive(pkt, peer_a(), 5, false).unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(ack_pkt.entries[0].ttl, 3);
    assert_eq!(h.m.provided.len(), 2);
    assert!(!h.m.provided.contains_key(&(key(), 1, peer_a(), 3)));
    assert!(h.m.provided.contains_key(&(key(), 1, peer_a(), 5)));
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
}

#[test]
fn expiry_event_pressure_preserves_record_until_cleanup_can_be_reported() {
    let mut h = Harness::provided(1);
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    let _ = h.pop_tx();
    h.m.provided
        .get_mut(&(key(), 1, peer_a(), 3))
        .unwrap()
        .lease = Lease::Expired;
    assert_eq!(
        h.m.remove_inactive_provider_subscriptions(h.now),
        Err(SdError::ResourceExhausted)
    );
    assert_eq!(h.m.provided.len(), 1);
    while h.m.next_event().is_some() {}
    h.m.remove_inactive_provider_subscriptions(h.now).unwrap();
    assert!(h.m.provided.is_empty());
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
}

#[test]
fn changed_offer_cannot_commit_without_availability_event_capacity() {
    let mut h = Harness::provided(1);
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    h.m.emit(lost_event(key())).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let pkt = packet(
        vec![offer],
        vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
    );
    assert_eq!(
        h.receive(pkt.clone(), peer_a(), 1, false),
        Err(SdError::ResourceExhausted)
    );
    assert!(!h.m.remote.contains_key(&key()));
    while h.m.next_event().is_some() {}
    h.receive(pkt, peer_a(), 2, false).unwrap();
    assert!(h.m.remote.contains_key(&key()));
    assert!(matches!(h.m.next_event(), Some(SdEvent::Available(_))));
}

#[test]
fn multicast_ack_resource_failure_cannot_publish_half_an_active_subscription() {
    let mut h = Harness::setup_client(30);
    h.m.max_objects = 1;
    let mut mcast_ack = ack(3);
    mcast_ack.entries[0].first_count = 1;
    mcast_ack.options = vec![OptionValue::ipv4([239, 1, 2, 3], 30502, false, true)];
    h.receive(mcast_ack, peer_a(), 2, false).unwrap();
    assert_eq!(
        h.m.wanted[&(key(), 1)].state,
        SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity)
    );
    assert_eq!(h.m.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::LocalEventCapacity),
            ..
        })
    ));
    assert!(h.m.next_event().is_none());
}

#[test]
fn failed_post_ack_initial_retries_at_deadline_without_client_renewal() {
    let mut h = Harness::provided(32);
    h.m.configure_retry(40, 0).unwrap();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
    h.m.retry_initial_value(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1),
    );
    let deadline = h.m.provided[&(key(), 1, peer_a(), 3)]
        .initial_retry_at
        .unwrap();
    assert!(
        h.m.next_delay(h.now, MonoDuration::from_secs(10).unwrap())
            <= MonoDuration::from_millis(40).unwrap()
    );
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
    h.advance_ms(45);
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        None
    );
    assert!(h.now >= deadline);
    h.tick().unwrap();
    assert!(h.m.next_event().is_none());
}

#[test]
fn initial_retry_is_cancelled_by_expiry_or_withdrawal_and_never_creates_registration() {
    for withdraw in [false, true] {
        let mut h = Harness::provided(32);
        h.m.configure_retry(40, 0).unwrap();
        h.receive(subscribe(), peer_a(), 1, false).unwrap();
        while h.m.next_event().is_some() {}
        let reg = ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1);
        h.m.retry_initial_value(h.now, reg);
        if withdraw {
            h.withdraw(key()).unwrap();
        } else {
            h.m.provided
                .get_mut(&(key(), 1, peer_a(), 3))
                .unwrap()
                .lease = Lease::Expired;
        }
        h.advance_ms(45);
        h.tick().unwrap();
        while let Some(ev) = h.m.next_event() {
            assert!(!matches!(
                ev,
                SdEvent::Subscribed { initial: true, .. } | SdEvent::InitialValueRetry { .. }
            ));
        }
        assert!(h.m.provided.is_empty());
        h.m.retry_initial_value(h.now, reg);
        assert!(h.m.provided.is_empty());
    }
}

#[test]
fn renewal_keeps_only_failed_initial_retry_and_event_pressure_does_not_lose_it() {
    let mut h = Harness::provided(32);
    h.m.configure_retry(40, 0).unwrap();
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    while h.m.next_event().is_some() {}
    let reg = ProviderRegistration::with_generation(key(), 1, peer_a(), 3, 1);
    assert!(h.m.provider_subscription_active(h.now, reg));
    assert!(!h.m.provider_subscription_active(
        h.now,
        ProviderRegistration::with_generation(key(), 1, peer_a(), 4, 1)
    ));
    h.m.retry_initial_value(h.now, reg);
    let deadline = h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at;
    h.receive(subscribe(), peer_a(), 2, false).unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: false, .. })
    ));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        deadline
    );
    h.m.max_objects = 1;
    h.m.emit(lost_event(key())).unwrap();
    h.advance_ms(45);
    assert_eq!(h.tick(), Err(SdError::ResourceExhausted));
    assert_eq!(
        h.m.provided[&(key(), 1, peer_a(), 3)].initial_retry_at,
        deadline
    );
    while h.m.next_event().is_some() {}
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::InitialValueRetry {
            registration: ProviderRegistration { counter: 3, .. },
            ..
        })
    ));
}

#[test]
fn provider_event_waits_for_actual_ack_transmission() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    assert!(h.m.next_event().is_none());
    h.flush().unwrap();
    let (_, _, pkt) = h.pop_tx().unwrap();
    assert_eq!(pkt.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
}

#[test]
fn failed_ack_send_never_publishes_initial_and_retry_still_owes_it() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.receive(subscribe(), peer_a(), 1, false).unwrap();
    h.outcomes.push_back(TransmitOutcome::Failed(
        TransmitErrorKind::NetworkUnreachable,
    ));
    assert!(h.flush().is_err());
    assert!(h.m.next_event().is_none());
    assert_eq!(h.m.outbound.len(), 1);
    assert_eq!(h.m.peers[&peer_a()].send.next, 1);
    h.advance_ms(60);
    h.flush().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
}

#[test]
fn flush_batch_limit_keeps_later_provider_events_deferred_and_bounded() {
    let mut h = Harness::provided(64);
    h.auto_flush = false;
    for idx in 0..40u16 {
        let p = SocketAddr::from(([127, 0, 0, 1], 42000 + idx));
        h.receive(subscribe(), p, 1, false).unwrap();
    }
    assert_eq!(h.m.deferred_events(), 40);
    assert!(h.m.events.is_empty());
    h.flush().unwrap();
    assert_eq!(h.m.events.len(), 32);
    assert_eq!(h.m.deferred_events(), 8);
    while h.m.next_event().is_some() {}
    h.flush().unwrap();
    assert_eq!(h.m.events.len(), 8);
    assert_eq!(h.m.deferred_events(), 0);
}

#[test]
fn option_role_conditions_and_unknown_identities_are_entry_local() {
    for unknown in 0..4 {
        for kind in [
            entry_type::FIND_SERVICE,
            entry_type::OFFER_SERVICE,
            entry_type::SUBSCRIBE_EVENTGROUP,
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
        ] {
            if unknown == 3 && kind < 6 {
                continue;
            }
            let mut h = Harness::provided(32);
            h.tick().unwrap();
            let _ = h.pop_tx();
            let mut pkt = subscribe();
            pkt.entries[0].kind = kind;
            match unknown {
                0 => pkt.entries[0].service = 0x4321,
                1 => pkt.entries[0].instance = 2,
                2 => pkt.entries[0].major = 2,
                _ => pkt.entries[0].tail[3] = 2,
            }
            h.receive(pkt, peer_a(), 1, false).unwrap();
            if kind == entry_type::SUBSCRIBE_EVENTGROUP {
                let (_, _, reply) = h.pop_tx().unwrap();
                assert_eq!(reply.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
                assert_eq!(reply.entries[0].ttl, 0);
            } else {
                assert!(h.pop_tx().is_none());
            }
            assert!(h.m.provided.is_empty());
            assert!(h.m.remote.is_empty());
            assert!(h.m.events.is_empty());
        }
    }
    for option in [
        OptionValue::ipv4([127, 0, 0, 1], 30500, false, false),
        OptionValue::ip("::1".parse().unwrap(), 30500, false, false),
        OptionValue::ipv4([239, 1, 2, 3], 30500, false, true),
        OptionValue::ip("ff02::1".parse().unwrap(), 30500, false, true),
    ] {
        for second in [false, true] {
            let mut e = subscribe().entries[0].clone();
            e.kind = entry_type::FIND_SERVICE;
            e.first_count = if second { 0 } else { 1 };
            e.first_option = if second { 255 } else { 0 };
            e.second_count = u8::from(second);
            let p = packet(vec![], vec![option.clone()]);
            assert!(entry_options(&p, &e).unwrap().is_empty());
        }
    }
}

#[test]
fn readiness_and_subscription_or_event_capacity_failures_nack() {
    for reason in [0, 1, 2] {
        let mut h = Harness::provided(32);
        if reason == 0 {
            h.m.set_offered_group_specs(
                key(),
                BTreeMap::from([(
                    1,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([ProviderTransport::Udp]),
                        has_udp_field: true,
                    },
                )]),
            );
            h.m.set_service_udp_ready(key(), false);
        }
        if reason == 1 {
            h.m.max_objects = 1;
            h.receive(subscribe(), peer_a(), 1, false).unwrap();
            while h.m.next_event().is_some() {}
            let _ = h.pop_tx();
        }
        if reason == 2 {
            h.m.max_objects = 1;
            h.m.emit(lost_event(key())).unwrap();
        }
        let mut p = subscribe();
        p.entries[0].tail[1] = 4;
        h.receive(p, peer_a(), 2, false).unwrap();
        let (_, _, reply) = h.pop_tx().unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
        assert_eq!(reply.entries[0].ttl, 0);
    }
}

#[test]
fn offer_and_subscribe_use_one_address_family_across_both_option_runs() {
    for (kind, tcp) in [
        (entry_type::OFFER_SERVICE, false),
        (entry_type::OFFER_SERVICE, true),
        (entry_type::SUBSCRIBE_EVENTGROUP, false),
        (entry_type::SUBSCRIBE_EVENTGROUP, true),
    ] {
        let mut p = subscribe();
        p.entries[0].kind = kind;
        p.options
            .push(OptionValue::ip("::1".parse().unwrap(), 30502, tcp, false));
        p.entries[0].second_option = 1;
        p.entries[0].second_count = 1;
        assert_eq!(
            entry_options(&p, &p.entries[0]),
            Err(WireError::InvalidOption)
        );
    }
    let mut p = subscribe();
    p.options.push(p.options[0].clone());
    p.entries[0].second_option = 1;
    p.entries[0].second_count = 1;
    assert_eq!(entry_options(&p, &p.entries[0]).unwrap().len(), 1);
    p.options[1] = OptionValue::ipv4([127, 0, 0, 1], 30502, true, false);
    assert_eq!(entry_options(&p, &p.entries[0]).unwrap().len(), 2);
}

#[test]
fn subscription_creation_failure_can_retry_without_partial_endpoint_merging() {
    for pressure in 0..3 {
        let mut h = Harness::provided(1);
        h.auto_flush = false;
        if pressure == 2 {
            h.m.configure_subscription_response_delay(1, 1).unwrap();
        }
        h.m.remote.insert(
            key(),
            RemoteService {
                key: key(),
                minor: 0,
                peer: peer_a(),
                endpoints: subscribe().options,
                lease: Lease::from_ttl(h.now, 3).unwrap(),
                multicast_offer: pressure == 2,
            },
        );
        match pressure {
            0 => h.m.emit(lost_event(key())).unwrap(),
            1 => {
                h.m.queue_normal(
                    vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
                    vec![],
                    peer_a(),
                )
                .unwrap()
            }
            _ => {
                let generation = h.m.offered.get(&key()).map_or(1, |o| o.generation);
                h.m.delayed.push_back((
                    MonoTime::ZERO,
                    Delayed::Offer(key(), generation, peer_a(), false),
                ))
            }
        }
        assert!(h.subscribe(key(), 1, 3, 3, subscribe().options).is_err());
        assert!(!h.m.has_subscription(key(), 1));
        h.m.events.clear();
        h.m.outbound.clear();
        h.m.delayed.clear();
        h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
        let original = h.m.wanted[&(key(), 1)].endpoints.clone();
        assert!(
            h.subscribe(
                key(),
                1,
                4,
                3,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30502, true, false)]
            )
            .is_err()
        );
        assert_eq!(h.m.wanted[&(key(), 1)].endpoints, original);
        assert_eq!(h.m.wanted[&(key(), 1)].counter, 3);
    }
}

#[test]
fn unsubscribe_cancels_blocked_subscribe_without_discarding_other_entries() {
    let mut h = Harness::provided(32);
    h.auto_flush = false;
    h.m.remote.insert(
        key(),
        RemoteService {
            key: key(),
            minor: 0,
            peer: peer_a(),
            endpoints: subscribe().options,
            lease: Lease::from_ttl(h.now, 3).unwrap(),
            multicast_offer: false,
        },
    );
    h.subscribe(key(), 1, 3, 3, subscribe().options).unwrap();
    h.m.queue_normal(
        vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1)],
        vec![],
        peer_a(),
    )
    .unwrap();
    h.unsubscribe(key(), 1).unwrap();
    h.flush().unwrap();
    let (_, _, p) = h.pop_tx().unwrap();
    assert_eq!(p.entries.len(), 2);
    assert_eq!(p.entries[0].kind, entry_type::FIND_SERVICE);
    assert_eq!(p.entries[1].kind, entry_type::SUBSCRIBE_EVENTGROUP);
    assert_eq!(p.entries[1].ttl, 0);
    assert!(!h.m.has_subscription(key(), 1));
}

#[test]
fn fixed_server_multicast_needs_no_client_endpoint_and_ack_uses_server_address() {
    for client_multicast in [false, true] {
        for server_multicast in [false, true] {
            let mut h = Harness::provided(32);
            let server: SocketAddr = "239.1.2.3:30502".parse().unwrap();
            if server_multicast {
                h.m.set_multicast(key(), 1, server, 1).unwrap();
            }
            let mut p = subscribe();
            p.options = if client_multicast {
                vec![OptionValue::ipv4([239, 9, 8, 7], 30503, false, true)]
            } else {
                vec![]
            };
            p.entries[0].first_count = p.options.len() as u8;
            h.receive(p, peer_a(), 1, false).unwrap();
            let (_, _, ack_pkt) = h.pop_tx().unwrap();
            assert_eq!(ack_pkt.entries[0].ttl, if server_multicast { 3 } else { 0 });
            if server_multicast {
                assert_eq!(ack_pkt.options.len(), 1);
                assert_eq!(
                    ack_pkt.options[0].endpoint().unwrap(),
                    (server.ip(), server.port(), ip_protocol::UDP)
                );
                assert!(matches!(h.m.next_event(), Some(SdEvent::Subscribed { .. })));
            } else {
                assert!(h.m.provided.is_empty());
                assert!(ack_pkt.options.is_empty());
            }
        }
    }
}

#[test]
fn ipv6_multicast_ack_and_publication_preserve_the_ipv6_endpoint() {
    let local: SocketAddr = "[::1]:30490".parse().unwrap();
    let target: SocketAddr = "[ff02::114]:30490".parse().unwrap();
    let peer: SocketAddr = "[::1]:41001".parse().unwrap();
    let mut h = Harness::with_addrs(local, target, 1, 16);
    h.m.provide(
        h.now,
        key(),
        0,
        3,
        vec![OptionValue::ip("::1".parse().unwrap(), 30500, false, false)],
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
    let group: SocketAddr = "[ff02::114]:30502".parse().unwrap();
    h.m.set_multicast(key(), 1, group, 1).unwrap();
    let mut p = subscribe();
    p.options = vec![OptionValue::ip(
        "::1".parse().unwrap(),
        peer.port(),
        false,
        false,
    )];
    h.receive(p, peer, 1, false).unwrap();
    let (_, _, ack_pkt) = h.pop_tx().unwrap();
    assert_eq!(ack_pkt.options.len(), 1);
    assert_eq!(ack_pkt.options[0].data.len() + 3, 24);
    assert_eq!(
        ack_pkt.encode(1).unwrap().encode().unwrap().len(),
        MAX_ACK_REPLY_BYTES
    );
    assert_eq!(ack_pkt.entries[0].ttl, 3);
    assert_eq!(ack_pkt.options[0].kind, option_type::IPV6_MULTICAST);
    assert_eq!(
        ack_pkt.options[0].endpoint().unwrap(),
        (group.ip(), group.port(), ip_protocol::UDP)
    );
    let subscribers = h.m.subscribers(h.now, key(), 1);
    assert_eq!(subscribers.len(), 1);
    assert_eq!(subscribers[0].1, ack_pkt.options);
    assert!(
        h.m.set_multicast(key(), 1, "239.1.2.3:30502".parse().unwrap(), 1)
            .is_err()
    );
}

#[test]
fn maximum_finite_retry_count_is_not_an_infinite_alias() {
    let mut h = Harness::new(16);
    h.m.configure_retry(1, u32::MAX).unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 0xffffff);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        ),
        peer_a(),
        1,
        false,
    )
    .unwrap();
    h.subscribe(
        key(),
        1,
        3,
        3,
        vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    )
    .unwrap();
    assert!(h.pop_tx().is_some());
    let wanted = h.m.wanted.get_mut(&(key(), 1)).unwrap();
    wanted.retries = u32::MAX - 1;
    wanted.next_retry = Some(MonoTime::ZERO);
    h.tick().unwrap();
    assert!(h.pop_tx().is_some());
    assert_eq!(h.m.wanted[&(key(), 1)].retries, u32::MAX);
    h.advance_ms(10);
    h.tick().unwrap();
    assert!(h.pop_tx().is_none());
}

#[test]
fn stop_offer_preserves_raw_identity_minor_and_referenced_endpoint() {
    let mut h = Harness::provided(32);
    h.tick().unwrap();
    let (_, offer) = h.pop_tx_raw().unwrap();
    h.withdraw(key()).unwrap();
    let (_, stop) = h.pop_tx_raw().unwrap();
    assert_eq!(offer.len(), 56);
    assert_eq!(stop.len(), 56);
    assert_eq!(&offer[24..33], &stop[24..33]);
    assert_eq!(&offer[33..36], &[0, 0, 3]);
    assert_eq!(&stop[33..36], &[0, 0, 0]);
    assert_eq!(&offer[36..], &stop[36..]);
    assert_eq!(&stop[44..], &[0, 9, 4, 0, 127, 0, 0, 1, 0, 17, 0x77, 0x24]);
}

#[test]
fn provider_rejects_missing_or_invalid_required_offer_endpoint() {
    let mut h = Harness::new(32);
    for endpoints in [
        vec![],
        vec![OptionValue::ipv4([127, 0, 0, 1], 0, false, false)],
    ] {
        let timing = OfferConfig {
            schedule: OfferTiming {
                initial_ms: 0,
                repetition_base_ms: 10,
                repetitions: 0,
                cyclic_ms: 1000,
            },
            response_min_ms: 0,
            response_max_ms: 0,
        };
        assert!(
            h.m.provide(h.now, key(), 0, 3, endpoints, vec![1], timing)
                .is_err()
        );
    }
}

#[test]
fn provider_checks_ttl_cycle_and_timing_before_creating_any_state() {
    for (ttl, cyclic_ms, base, repetitions, accepted) in [
        (1, 999, 10, 0, true),
        (1, 1000, 10, 0, true),
        (1, 1001, 10, 0, false),
        (60, 60_000, 10, 0, true),
        (59, 60_000, 10, 0, false),
        (0xffffff, u64::MAX, 10, 0, true),
        (0, 1000, 10, 0, false),
        (0x1000000, 1000, 10, 0, false),
        (1, 0, 10, 0, false),
        (1, 1000, 0, 0, false),
        (1, 1000, 10, 32, false),
    ] {
        let mut h = Harness::new(1);
        let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30500, false, false);
        let result = h.m.provide(
            h.now,
            key(),
            0,
            ttl,
            vec![endpoint.clone()],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: base,
                    repetitions,
                    cyclic_ms,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        );
        assert_eq!(
            result.is_ok(),
            accepted,
            "ttl={ttl} cycle={cyclic_ms} base={base} repetitions={repetitions}"
        );
        assert!(h.m.outbound.is_empty());
        assert!(h.m.peers.is_empty());
        assert!(h.m.delayed.is_empty());
        assert!(h.m.events.is_empty());
        if !accepted {
            assert_eq!(result, Err(SdError::Wire(WireError::Configuration)));
            assert!(h.m.offered.is_empty());
            h.m.provide(
                h.now,
                key(),
                0,
                1,
                vec![endpoint],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 0,
                        repetition_base_ms: 10,
                        repetitions: 0,
                        cyclic_ms: 1000,
                    },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
        }
        assert_eq!(h.m.offered.len(), 1);
    }
}

#[test]
fn reboot_without_offer_stops_find_but_retains_passive_interest() {
    let mut h = Harness::new(16);
    h.m.configure_find(
        Some(FindTiming {
            initial_min_ms: 100,
            initial_max_ms: 100,
            repetition_base_ms: 100,
            repetitions: 0,
        }),
        h.now,
        &mut h.sampler,
    )
    .unwrap();
    h.m.find(h.now, 0x1234, 1, 1, 0, &mut h.sampler).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    h.receive(
        packet(
            vec![offer],
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        ),
        peer_a(),
        10,
        false,
    )
    .unwrap();
    h.advance_ms(101);
    h.tick().unwrap();
    assert!(h.m.find_schedule.is_empty());
    h.receive(packet(vec![], vec![]), peer_a(), 1, false)
        .unwrap();
    assert!(!h.m.remote.contains_key(&key()));
    assert!(h.m.remote_service(h.now, key()).is_none());
    assert!(h.m.find_schedule.is_empty());
}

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
    assert!(h.m.find_schedule.is_empty());
    assert!(!h.m.outbound.iter().any(|p| {
        p.packet
            .entries
            .iter()
            .any(|e| e.kind == entry_type::FIND_SERVICE)
    }));
    assert_eq!(h.m.finds, vec![(0x1234, 1, 1, 0)]);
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
    assert!(h.m.find_schedule.is_empty());
    while h.m.next_event().is_some() {}
    h.tick().unwrap();
    assert!(matches!(
        h.m.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(h.m.remote.is_empty());
    assert!(h.m.remote_losses.is_empty());
    assert!(h.m.find_schedule.is_empty());
    assert!(h.m.finds.contains(&(0x1234, 1, 1, 0)));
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
    assert!(h.m.find_schedule.is_empty());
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
        assert!(h.m.find_schedule.is_empty() && h.m.outbound.is_empty());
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

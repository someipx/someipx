//! Deterministic virtual-clock stateful simulation for the SOME/IP-SD engine.
//!
//! Verifies AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol state
//! machines under randomized interleaved schedules, peer frame injections, and
//! 1024-peer capacity assaults without wall-clock sleeps or OS socket jitter:
//! - Offer `Initial Wait` (`PRS_SOMEIPSD_00839`), `Repetition Phase`
//!   (`PRS_SOMEIPSD_00405..00411`, `PRS_SOMEIPSD_00434`), and `Main Phase`
//!   half-cycle unicast vs multicast `Find` replies (`PRS_SOMEIPSD_00423`);
//! - Remote peer and local outbound `Session ID` `65535 -> 1` wraparound and
//!   `Reboot` flag transitions (`PRS_SOMEIPSD_00157..00159`,
//!   `PRS_SOMEIPSD_00257..00258`, `PRS_SOMEIPSD_00449`);
//! - Dropped `SubscribeEventgroupAck` retry schedules, retry exhaustion
//!   (`PRS_SOMEIPSD_00808`), late ACK handling, and `[StopSubscribe, Subscribe]`
//!   recovery (`PRS_SOMEIPSD_00122`, `PRS_SOMEIPSD_00463`);
//! - 1024 logical peer capacity ceiling assault (`PRS_SOMEIPSD_00549`,
//!   `PRS_SOMEIPSD_00556`), asserting admitted active peers are never evicted,
//!   local outbound `Session ID` never resets on subscription TTL expiration,
//!   and Offers/Subscriptions expire at exact virtual-clock TTL deadlines.

use someipx_transport::datagram::Datagram;
use someipx_transport::discovery::{
    DiscoveryEngine, Event, OfferConfig, ProviderRegistration, RemoteLoss, ServiceKey,
    SubscriptionRejection, SubscriptionState, SubscriptionValidity,
};
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OfferTiming, OptionValue, Packet, entry_type, option_type};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

struct Prng(u64);

impl Prng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0xa076_1d64_78bd_642f)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        assert!(upper > 0);
        (self.next_u64() as usize) % upper
    }

    fn bool_pct(&mut self, pct: u32) -> bool {
        (self.next_u64() % 100) < u64::from(pct)
    }
}

fn sim_seeds() -> usize {
    match std::env::var("SOMEIPX_SIM_SEEDS") {
        Ok(val) => val
            .parse::<usize>()
            .expect("SOMEIPX_SIM_SEEDS must be a positive usize")
            .max(1),
        Err(std::env::VarError::NotPresent) => 24,
        Err(err) => panic!("{err}"),
    }
}

fn sim_steps() -> usize {
    match std::env::var("SOMEIPX_SIM_STEPS") {
        Ok(val) => val
            .parse::<usize>()
            .expect("SOMEIPX_SIM_STEPS must be a positive usize")
            .max(1),
        Err(std::env::VarError::NotPresent) => 350,
        Err(err) => panic!("{err}"),
    }
}

fn local_sd_addr() -> SocketAddr {
    SocketAddr::from(([10, 20, 0, 1], 30490))
}

fn multicast_sd_addr() -> SocketAddr {
    SocketAddr::from(([239, 255, 43, 91], 30490))
}

fn peer_addr(index: u32) -> SocketAddr {
    let b2 = ((index >> 8) & 0xff) as u8;
    let b3 = (index & 0xff) as u8;
    let port = 30490 + ((index >> 16) as u16 % 1000);
    SocketAddr::from(([10, 21, b2, b3.max(1)], port))
}

fn ipv4_octets(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets(),
        IpAddr::V6(_) => unreachable!("IPv4 test topology"),
    }
}

fn ipv4_sd_endpoint_option(ip: [u8; 4], port: u16) -> OptionValue {
    let mut opt = OptionValue::ipv4(ip, port, false, false);
    opt.kind = option_type::IPV4_SD_ENDPOINT;
    opt
}

fn decode_sd_frame(raw: &[u8]) -> (u16, Packet) {
    let msg = Message::decode(raw, raw.len().max(1400), Default::default())
        .expect("outbound SD frame must decode as valid SOME/IP message");
    let pkt = Packet::decode(&msg, 256, 256).expect("outbound SD payload must decode cleanly");
    (msg.session_id, pkt)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SessionCursor {
    next: u16,
    reboot: bool,
}

impl Default for SessionCursor {
    fn default() -> Self {
        Self {
            next: 1,
            reboot: true,
        }
    }
}

impl SessionCursor {
    /// Advance per AUTOSAR R24-11 `PRS_SOMEIPSD_00157` / `PRS_SOMEIPSD_00158`:
    /// `1..=65535` wraps to `1` and clears `reboot` to `false`.
    fn step(&mut self) -> (u16, bool) {
        let current = (self.next, self.reboot);
        if self.next == u16::MAX {
            self.next = 1;
            self.reboot = false;
        } else {
            self.next += 1;
        }
        current
    }
}

/// Shadow tracker verifying that local outbound `Session ID`s advance strictly by
/// transmitted frames (`1..=65535 -> 1` with `reboot = false`) and NEVER reset
/// due to subscription TTL expiration, remote Offer expiration, or peer churn.
#[derive(Default)]
struct OutboundSessionVerifier {
    expected: HashMap<SocketAddr, SessionCursor>,
}

impl OutboundSessionVerifier {
    fn drain_and_verify(&mut self, engine: &mut DiscoveryEngine) -> Vec<(SocketAddr, u16, Packet)> {
        let mut out = Vec::new();
        while let Some((target, raw)) = engine.pop_outbound() {
            let (wire_session, pkt) = decode_sd_frame(&raw);
            let cursor = self.expected.entry(target).or_default();
            let (exp_session, exp_reboot) = cursor.step();
            assert_eq!(
                wire_session, exp_session,
                "outbound Session ID for {target} jumped/reset: got {wire_session}, expected {exp_session}"
            );
            assert_eq!(
                pkt.reboot, exp_reboot,
                "outbound Reboot flag for {target} mismatch at session {wire_session}"
            );
            out.push((target, wire_session, pkt));
        }
        for (&target, cursor) in &self.expected {
            assert_eq!(
                engine.outbound_session(target),
                Some((cursor.next, cursor.reboot)),
                "outbound Session ID state for {target} mutated or reset without transmission!"
            );
        }
        out
    }
}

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
        let cyclic_ms = 800 + (rng.range(600) as u64) * 2; // even ms for exact half-cycle check
        let response_delay = 15 + (rng.range(25) as u64);

        let mut engine = DiscoveryEngine::simulated(local, multicast, 128, seed).unwrap();
        let mut verifier = OutboundSessionVerifier::default();
        let svc = ServiceKey {
            service: 0x2100 + seed as u16,
            instance: 1,
            major: 1,
        };

        engine
            .provide(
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

        // 1. Initial Wait `[0, initial_ms)`: PRS_SOMEIPSD_00839 requires ignoring
        //    both unicast and multicast Find without queueing delayed responses.
        engine.advance_clock(initial_ms / 2).unwrap();
        assert!(verifier.drain_and_verify(&mut engine).is_empty());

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
            engine
                .inject_datagram(Datagram {
                    bytes: find_pkt.encode(ses).unwrap().encode().unwrap(),
                    source: peer,
                    destination: dst,
                    interface: 0,
                })
                .unwrap();
        }
        assert!(
            verifier.drain_and_verify(&mut engine).is_empty(),
            "Initial Wait must ignore unicast Find immediately"
        );
        assert_eq!(
            engine.inspect().delayed_actions,
            0,
            "Initial Wait must not queue delayed multicast Find responses"
        );

        // Advance to `initial_ms - 1`: still silent.
        let rem_before_initial = initial_ms - 1 - engine.clock_ms();
        engine.advance_clock(rem_before_initial).unwrap();
        assert!(verifier.drain_and_verify(&mut engine).is_empty());

        // Advance 1 ms to exact `initial_ms`: initial multicast Offer fires!
        engine.advance_clock(1).unwrap();
        let sent = verifier.drain_and_verify(&mut engine);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, multicast);
        assert_eq!(sent[0].2.entries[0].kind, entry_type::OFFER_SERVICE);

        // 2. Repetition Phase (`PRS_SOMEIPSD_00405..00411`): step through every
        //    exponential repetition `rep_base_ms * (1 << r)` into Main Phase.
        for r in 0..repetitions {
            let wait = rep_base_ms * (1u64 << r);
            engine.advance_clock(wait - 1).unwrap();
            assert!(verifier.drain_and_verify(&mut engine).is_empty());
            engine.advance_clock(1).unwrap();
            let rep_sent = verifier.drain_and_verify(&mut engine);
            assert_eq!(
                rep_sent.len(),
                1,
                "expected repetition {r} at exact deadline"
            );
            assert_eq!(rep_sent[0].0, multicast);
        }

        // Now in Main Phase (`last_sent = engine.clock_ms()`):
        // Verify first cyclic multicast Offer fires at `+cyclic_ms` to enter Main Phase cleanly.
        // Wait: after the last repetition is sent (`sent == repetitions`), the NEXT scheduled
        // Offer at `+rep_base_ms * (1 << (repetitions - 1))`? Let's check OfferScheduler:
        // At `initial_ms`, `sent` goes `0 -> 1` (delay `base * 1`), ..., at `r = repetitions - 1`,
        // `sent` goes `repetitions - 1 -> repetitions` (delay `base * (1 << (repetitions - 1))`),
        // and THEN the next scheduled Offer enters `self.main = true` with delay `cyclic_ms`!
        // Wait: in the loop above, at `initial_ms` `sent` became `1`! So for `r in 1..repetitions`
        // (repetitions - 1 steps) `sent` reached `repetitions`, and the final iteration `r = repetitions - 1`
        // ALREADY transitioned `self.main = true` with `next = now + cyclic_ms`!
        let main_entered_at = engine.clock_ms();

        // 3. Main Phase half-cycle rule (`PRS_SOMEIPSD_00423`):
        //    At `elapsed = cyclic_ms / 2 - 1` (`2 * elapsed < cyclic_ms`), a unicast Find
        //    MUST receive a UNICAST Offer to `finder_a` without resetting the multicast
        //    cyclic timer anchored at `main_entered_at`.
        engine.advance_clock(cyclic_ms / 2 - 1).unwrap();
        engine
            .inject_datagram(Datagram {
                bytes: find_pkt.encode(2).unwrap().encode().unwrap(),
                source: finder_a,
                destination: local.ip(),
                interface: 0,
            })
            .unwrap();
        let first_half_reply = verifier.drain_and_verify(&mut engine);
        assert_eq!(first_half_reply.len(), 1);
        assert_eq!(
            first_half_reply[0].0, finder_a,
            "Find strictly before half-cycle in Main Phase (entered at {main_entered_at}) must reply via unicast"
        );

        // `last_sent` was refreshed by the unicast Find reply while the scheduled
        // multicast cyclic Offer deadline remained at `main_entered_at + cyclic_ms`.
        // Advance `cyclic_ms / 2` (reaching `main_entered_at + cyclic_ms - 1`, 1 ms
        // before the scheduled cyclic Offer and `cyclic_ms / 2` after `last_sent`):
        // a unicast Find from `finder_b` MUST receive a MULTICAST Offer to `multicast`!
        engine.advance_clock(cyclic_ms / 2).unwrap();
        engine
            .inject_datagram(Datagram {
                bytes: find_pkt.encode(2).unwrap().encode().unwrap(),
                source: finder_b,
                destination: local.ip(),
                interface: 0,
            })
            .unwrap();
        let second_half_reply = verifier.drain_and_verify(&mut engine);
        assert_eq!(second_half_reply.len(), 1);
        assert_eq!(
            second_half_reply[0].0, multicast,
            "Find at/after half-cycle in Main Phase must reply via multicast"
        );

        // Multicast Find arriving early, whose delayed response fires at/after half-cycle,
        // also evaluates half-cycle at actual send time and replies via multicast.
        engine
            .advance_clock(cyclic_ms / 2 - response_delay)
            .unwrap();
        engine
            .inject_datagram(Datagram {
                bytes: find_pkt.encode(3).unwrap().encode().unwrap(),
                source: finder_b,
                destination: multicast.ip(),
                interface: 0,
            })
            .unwrap();
        assert!(verifier.drain_and_verify(&mut engine).is_empty());
        engine.advance_clock(response_delay).unwrap();
        let delayed_reply = verifier.drain_and_verify(&mut engine);
        assert_eq!(delayed_reply.len(), 1);
        assert_eq!(delayed_reply[0].0, multicast);
    }
}

#[test]
fn peer_and_local_session_id_65535_wraparound_and_reboot_flag_transitions() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let remote_peer = peer_addr(10);
    let mut engine = DiscoveryEngine::simulated(local, multicast, 64, 0x7777).unwrap();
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

    engine
        .provide(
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
    engine
        .find(remote_svc.service, remote_svc.instance, remote_svc.major, 1)
        .unwrap();
    engine.advance_clock(0).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);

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

    // 1. Drive remote peer unicast Session ID across `1..=65535 -> 1..=16` (`reboot: true -> false`),
    //     simultaneously driving local unicast ACK Session ID across `1..=65535 -> 1..=16`!
    for ses in 1..=u16::MAX {
        let pkt = if ses == 1 || ses == u16::MAX {
            make_sub(true, 30)
        } else {
            // Keep majority as lightweight empty/subscribe packets; trigger local unicast ACK every packet
            // so local outbound Session ID to `remote_peer` ALSO wraps `65535 -> 1`!
            make_sub(true, 30)
        };
        engine
            .inject_datagram(Datagram {
                bytes: pkt.encode(ses).unwrap().encode().unwrap(),
                source: remote_peer,
                destination: local.ip(),
                interface: 0,
            })
            .unwrap();
        let sent = verifier.drain_and_verify(&mut engine);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            sent[0].2.reboot,
            "first 65535 local unicast packets carry reboot=true"
        );
        while let Some(ev) = engine.next_event() {
            assert!(
                !matches!(ev, Event::PeerRestarted(_)),
                "monotonic initial boot sessions 1..=65535 must never trigger PeerRestarted"
            );
        }
    }

    // Both remote peer unicast and local outbound unicast to `remote_peer` are now at wraparound boundary!
    assert_eq!(engine.outbound_session(remote_peer), Some((1, false)));

    // Inject multicast Offer at `(reboot=true, session=65534..=65535)` then wrap multicast to `(reboot=false, session=1..=4)`
    // AND wrap unicast to `(reboot=false, session=1..=4)` (`PRS_SOMEIPSD_00157..00159`, `PRS_SOMEIPSD_00257`):
    for ses in [65534u16, 65535] {
        engine
            .inject_datagram(Datagram {
                bytes: make_offer(true, 30).encode(ses).unwrap().encode().unwrap(),
                source: remote_peer,
                destination: multicast.ip(),
                interface: 0,
            })
            .unwrap();
    }
    let mut saw_available = false;
    while let Some(ev) = engine.next_event() {
        if matches!(ev, Event::Available(ref r) if r.key == remote_svc) {
            saw_available = true;
        }
        assert!(!matches!(ev, Event::PeerRestarted(_)));
    }
    assert!(saw_available);

    for ses in 1..=4u16 {
        // Post-wraparound multicast Offer renewal (`reboot=false`)
        engine
            .inject_datagram(Datagram {
                bytes: make_offer(false, 30).encode(ses).unwrap().encode().unwrap(),
                source: remote_peer,
                destination: multicast.ip(),
                interface: 0,
            })
            .unwrap();
        // Post-wraparound unicast Subscribe renewal (`reboot=false`) -> local ACK also has `reboot=false, ses=1..=4`!
        engine
            .inject_datagram(Datagram {
                bytes: make_sub(false, 2).encode(ses).unwrap().encode().unwrap(),
                source: remote_peer,
                destination: local.ip(),
                interface: 0,
            })
            .unwrap();
        let sent = verifier.drain_and_verify(&mut engine);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            !sent[0].2.reboot,
            "local outbound Reboot flag must clear to false after wrapping 65535 -> 1"
        );
        while let Some(ev) = engine.next_event() {
            assert!(
                !matches!(ev, Event::PeerRestarted(_) | Event::Unavailable { .. }),
                "normal 65535 -> 1 wraparound with reboot=false must not disrupt Offer or Subscription: {ev:?}"
            );
        }
    }

    // 2. Expire the provider-side subscription (TTL=2s -> +2000ms) and verify local outbound
    //    `(next_session=5, reboot=false)` is NOT reset!
    engine.advance_clock(2000).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    let mut saw_unsub = false;
    while let Some(ev) = engine.next_event() {
        if matches!(ev, Event::Unsubscribed { key, .. } if key == local_svc) {
            saw_unsub = true;
        }
    }
    assert!(saw_unsub);
    assert_eq!(
        engine.outbound_session(remote_peer),
        Some((5, false)),
        "subscription TTL expiry must never reset local outbound Session ID or Reboot flag"
    );

    // 3. Actual peer reboot: peer transitions from `(reboot=false, ses=4)` to `(reboot=true, ses=1)`
    //    on multicast (`PRS_SOMEIPSD_00258`, `PRS_SOMEIPSD_00449`) -> must emit `Unavailable(Rebooted)`
    //    for the old Offer and `PeerRestarted`, then admit the new boot's Offer!
    engine
        .inject_datagram(Datagram {
            bytes: make_offer(true, 10).encode(1).unwrap().encode().unwrap(),
            source: remote_peer,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = engine.next_event() {
        events.push(ev);
    }
    assert!(events.iter().any(|e| matches!(
        e,
        Event::Unavailable {
            key,
            cause: RemoteLoss::Rebooted,
            ..
        } if *key == remote_svc
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::PeerRestarted(p) if *p == remote_peer))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Available(r) if r.key == remote_svc))
    );

    // 4. Second reboot variant: while `reboot=true` at `ses=5`, peer sends `(reboot=true, ses=5)`
    //    (`session <= previous_session` with `reboot=true`) -> also detected as reboot!
    engine
        .inject_datagram(Datagram {
            bytes: make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
            source: remote_peer,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    while engine.next_event().is_some() {}
    engine
        .inject_datagram(Datagram {
            bytes: make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
            source: remote_peer,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    let mut reboot_again = false;
    while let Some(ev) = engine.next_event() {
        if matches!(ev, Event::PeerRestarted(p) if p == remote_peer) {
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
    let mut engine = DiscoveryEngine::simulated(local, multicast, 64, 0x4630).unwrap();
    let mut verifier = OutboundSessionVerifier::default();

    let svc = ServiceKey {
        service: 0x4100,
        instance: 1,
        major: 1,
    };
    engine.configure_retry(200, 3).unwrap();
    engine
        .find(svc.service, svc.instance, svc.major, 0)
        .unwrap();

    // Multicast Offer with TTL = 5s (`t = 0`, expires at `t = 5000 ms`).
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
    engine
        .inject_datagram(Datagram {
            bytes: offer_pkt(5).encode(1).unwrap().encode().unwrap(),
            source: provider_peer,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    while engine.next_event().is_some() {}

    // Subscribe to group 1 with TTL = 3s: initial Subscribe sent immediately at `t = 0`.
    engine
        .subscribe(
            svc,
            1,
            2,
            3,
            vec![OptionValue::ipv4(ipv4_octets(local), 30800, false, false)],
        )
        .unwrap();
    let initial_tx = verifier.drain_and_verify(&mut engine);
    assert_eq!(initial_tx.len(), 1);
    assert_eq!(initial_tx[0].0, provider_peer);
    assert_eq!(initial_tx[0].2.entries.len(), 1);
    assert_eq!(
        initial_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(initial_tx[0].2.entries[0].ttl, 3);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Pending,
        }) if key == svc
    ));

    // Drop all ACKs across `retry_max = 3` retry intervals (`t = 200, 400, 600 ms`).
    // Because the Offer arrived over multicast (`monitor_ack = true`), each retransmission
    // uses an ordered `[StopSubscribe(TTL=0), Subscribe(TTL=3)]` pair (`PRS_SOMEIPSD_00463`).
    for retry_idx in 1..=3 {
        engine.advance_clock(199).unwrap();
        assert!(verifier.drain_and_verify(&mut engine).is_empty());
        engine.advance_clock(1).unwrap();
        let retry_tx = verifier.drain_and_verify(&mut engine);
        assert_eq!(
            retry_tx.len(),
            1,
            "expected retry #{retry_idx} at exact 200ms cadence"
        );
        assert_eq!(retry_tx[0].2.entries.len(), 2);
        assert_eq!(retry_tx[0].2.entries[0].ttl, 0);
        assert_eq!(retry_tx[0].2.entries[1].ttl, 3);
    }

    // Retry exhaustion (`retries == 3`, `PRS_SOMEIPSD_00808`): advancing another 1000 ms
    // sends ZERO further retransmissions and emits ZERO synthetic NACKs (`state` stays `Pending`).
    engine.advance_clock(1000).unwrap();
    assert!(verifier.drain_and_verify(&mut engine).is_empty());
    assert!(engine.next_event().is_none());

    // Late matching ACK arrives at `t = 1600 ms` (Offer TTL = 5000 ms is still valid!) with ACK TTL = 2s:
    // Must be accepted and activate the subscription until exact `t = 3600 ms`!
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
    engine
        .inject_datagram(Datagram {
            bytes: ack_pkt(2, 2).encode(1).unwrap().encode().unwrap(),
            source: provider_peer,
            destination: local.ip(),
            interface: 0,
        })
        .unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
        }) if key == svc
    ));

    // Exact subscription TTL boundary (`t = 3599 ms` active, `t = 3600 ms` Expired) without resetting Session ID!
    let session_before_expiry = engine.outbound_session(provider_peer).unwrap();
    engine.advance_clock(1999).unwrap();
    assert_eq!(engine.clock_ms(), 3599);
    assert!(engine.next_event().is_none());
    assert_eq!(engine.inspect().active_wanted_subscriptions, 1);

    engine.advance_clock(1).unwrap();
    assert_eq!(engine.clock_ms(), 3600);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Expired,
        }) if key == svc
    ));
    assert_eq!(
        engine.outbound_session(provider_peer),
        Some(session_before_expiry),
        "consumer subscription TTL expiry must not reset outbound Session ID"
    );

    // Explicit `request_initial_value` (`[StopSubscribe, Subscribe]` recovery) + `unsubscribe` + `subscribe` recovery:
    engine.request_initial_value(svc, 1).unwrap();
    let rec_tx = verifier.drain_and_verify(&mut engine);
    assert_eq!(rec_tx.len(), 1);
    assert_eq!(rec_tx[0].2.entries.len(), 2);
    assert_eq!(rec_tx[0].2.entries[0].ttl, 0);
    assert_eq!(rec_tx[0].2.entries[1].ttl, 3);

    // Refresh Offer at `t = 3600 ms` so Offer stays valid, then unsubscribe (`StopSubscribe`) and re-subscribe!
    engine
        .inject_datagram(Datagram {
            bytes: offer_pkt(10).encode(2).unwrap().encode().unwrap(),
            source: provider_peer,
            destination: multicast.ip(),
            interface: 0,
        })
        .unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    while engine.next_event().is_some() {}

    engine.unsubscribe(svc, 1).unwrap();
    let stop_tx = verifier.drain_and_verify(&mut engine);
    assert_eq!(stop_tx.len(), 1);
    assert_eq!(stop_tx[0].2.entries.len(), 1);
    assert_eq!(
        stop_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(stop_tx[0].2.entries[0].ttl, 0);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Closed,
        }) if key == svc
    ));

    engine
        .subscribe(
            svc,
            1,
            3,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30801, false, false)],
        )
        .unwrap();
    let resub_tx = verifier.drain_and_verify(&mut engine);
    assert_eq!(resub_tx.len(), 1);
    assert_eq!(resub_tx[0].2.entries[0].counter(), 3);
    assert_eq!(resub_tx[0].2.entries[0].ttl, 4);
    let _ = engine.next_event();
    engine
        .inject_datagram(Datagram {
            bytes: ack_pkt(3, 4).encode(2).unwrap().encode().unwrap(),
            source: provider_peer,
            destination: local.ip(),
            interface: 0,
        })
        .unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
        }) if key == svc
    ));

    // Finally verify that if Offer expires BEFORE a late ACK arrives, the late ACK is ignored (`PRS_SOMEIPSD_00449`).
    engine.unsubscribe(svc, 1).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    while engine.next_event().is_some() {}
    engine
        .subscribe(
            svc,
            1,
            4,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30802, false, false)],
        )
        .unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    while engine.next_event().is_some() {}

    // Advance 10_000 ms so the Offer (TTL = 10s at t = 3600 ms -> expires at t = 13600 ms) expires!
    engine.advance_clock(10_000).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    while engine.next_event().is_some() {}
    assert!(engine.remote_service(svc).is_none());

    // Inject late ACK after Offer expiry -> must be ignored without activating subscription!
    engine
        .inject_datagram(Datagram {
            bytes: ack_pkt(4, 4).encode(3).unwrap().encode().unwrap(),
            source: provider_peer,
            destination: local.ip(),
            interface: 0,
        })
        .unwrap();
    assert!(engine.next_event().is_none());
    assert_eq!(engine.inspect().active_wanted_subscriptions, 0);
}

#[test]
fn logical_peer_1024_capacity_assault_preserves_admitted_peers_and_exact_ttl_deadlines() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let mut engine = DiscoveryEngine::simulated(local, multicast, 1024, 0x1024_cafe).unwrap();
    let mut verifier = OutboundSessionVerifier::default();

    let provided_svc = ServiceKey {
        service: 0x5000,
        instance: 1,
        major: 1,
    };
    engine
        .provide(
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
    engine.advance_clock(0).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);

    // 1. Establish 96 active peers before the assault:
    //    - 48 remote providers offering services `0x5100..0x5130` with staggered finite TTLs (`3..18s`);
    //    - 48 remote subscribers subscribing to `provided_svc` group 1 with staggered finite TTLs (`2..17s`).
    let mut established_peers = Vec::with_capacity(96);
    let mut remote_deadlines: BTreeMap<ServiceKey, u64> = BTreeMap::new();
    let mut sub_deadlines: Vec<(ProviderRegistration, SubscriptionValidity, u64)> = Vec::new();
    let mut peer_sessions: HashMap<SocketAddr, u16> = HashMap::new();

    for i in 0..48u32 {
        let p = peer_addr(100 + i);
        established_peers.push(p);
        let r_svc = ServiceKey {
            service: 0x5100 + i as u16,
            instance: 1,
            major: 1,
        };
        engine
            .find(r_svc.service, r_svc.instance, r_svc.major, 1)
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
        engine
            .inject_datagram(Datagram {
                bytes: pkt.encode(1).unwrap().encode().unwrap(),
                source: p,
                destination: multicast.ip(),
                interface: 0,
            })
            .unwrap();
        peer_sessions.insert(p, 2);
        remote_deadlines.insert(r_svc, engine.clock_ms() + u64::from(ttl) * 1000);
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}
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
        engine
            .inject_datagram(Datagram {
                bytes: pkt.encode(1).unwrap().encode().unwrap(),
                source: p,
                destination: local.ip(),
                interface: 0,
            })
            .unwrap();
        peer_sessions.insert(p, 2);
        let _ = verifier.drain_and_verify(&mut engine);
        while let Some(ev) = engine.next_event() {
            if let Event::Subscribed { registration, .. } = ev {
                let validity = engine
                    .provider_subscription_validity(registration)
                    .expect("accepted provider subscription validity");
                sub_deadlines.push((
                    registration,
                    validity,
                    engine.clock_ms() + u64::from(ttl) * 1000,
                ));
            }
        }
    }

    assert_eq!(established_peers.len(), 96);
    assert_eq!(sub_deadlines.len(), 48);
    for &p in &established_peers {
        assert!(engine.has_peer(p));
    }

    // 2. Assault the 1024-peer ceiling with 1,600 distinct unestablished peer identities
    //    (mixing direct source addresses, `IPV4_SD_ENDPOINT` logical sender options per
    //    `PRS_SOMEIPSD_00549` / `PRS_SOMEIPSD_00556`, and truncated-option Subscribe NACK triggers),
    //    interleaved with traffic from the 96 established active peers!
    for wave in 0..1600u32 {
        let attacker_phys = peer_addr(10_000 + wave);
        let datagram_bytes = match wave % 3 {
            0 => {
                // Unicast Find from distinct physical source IP:port.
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
                // Logical peer disguised behind `IPV4_SD_ENDPOINT` first Option on a shared carrier IP!
                let logical = peer_addr(50_000 + wave);
                let sd_opt = ipv4_sd_endpoint_option(ipv4_octets(logical), logical.port());
                let mut sub = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    provided_svc.service,
                    provided_svc.instance,
                    provided_svc.major,
                    99, // unoffered group -> triggers NACK if peer admitted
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
                // Malformed truncated-Options Subscribe triggering `DecodeError::RejectSubscriptions`.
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

        let _ = engine.inject_datagram(Datagram {
            bytes: datagram_bytes,
            source: attacker_phys,
            destination: local.ip(),
            interface: 0,
        });
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}

        let snap = engine.inspect();
        assert!(
            snap.peers <= 1024,
            "logical peer table exceeded 1024 ceiling: {}",
            snap.peers
        );

        // Interleave unicast Find queries from established peers even while table is at 1024/1024 capacity!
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
            engine
                .inject_datagram(Datagram {
                    bytes: find_pkt.encode(*ses).unwrap().encode().unwrap(),
                    source: active_peer,
                    destination: local.ip(),
                    interface: 0,
                })
                .unwrap();
            *ses += 1;
            let replies = verifier.drain_and_verify(&mut engine);
            assert_eq!(
                replies.len(),
                1,
                "admitted active peer must continue receiving responses when peer table is full"
            );
        }
    }

    let post_assault = engine.inspect();
    assert_eq!(post_assault.peers, 1024);
    assert!(
        post_assault.peer_capacity_drops > 500,
        "expected >500 peer capacity drops during 1600-peer assault, got {}",
        post_assault.peer_capacity_drops
    );
    for &p in &established_peers {
        assert!(
            engine.has_peer(p),
            "admitted active peer {p} was evicted during 1024-peer assault!"
        );
    }

    // 3. Step virtual clock millisecond-by-millisecond across every exact TTL deadline `2000..=18000 ms`
    //    and verify that EVERY remote Offer and EVERY provider Subscription remains valid at `deadline - 1`
    //    and expires cleanly at exact `deadline`, without resetting ANY outbound Session ID!
    let mut all_deadlines: BTreeSet<u64> = remote_deadlines.values().copied().collect();
    for &(_, _, dl) in &sub_deadlines {
        all_deadlines.insert(dl);
    }

    for deadline in all_deadlines {
        let now = engine.clock_ms();
        if deadline > now + 1 {
            engine.advance_clock(deadline - 1 - now).unwrap();
            let _ = verifier.drain_and_verify(&mut engine);
            while engine.next_event().is_some() {}
        }
        assert_eq!(engine.clock_ms(), deadline - 1);
        for (&svc, &dl) in &remote_deadlines {
            if dl >= deadline {
                assert!(
                    engine.remote_service(svc).is_some(),
                    "remote service {svc:?} expired prematurely at {} before {dl}",
                    deadline - 1
                );
            }
        }
        for (reg, validity, dl) in &sub_deadlines {
            if *dl >= deadline {
                assert!(
                    engine.provider_subscription_active(*reg) && validity.is_valid(),
                    "provider subscription {reg:?} expired prematurely at {} before {dl}",
                    deadline - 1
                );
            }
        }

        // Advance 1 ms to exact `deadline`!
        engine.advance_clock(1).unwrap();
        assert_eq!(engine.clock_ms(), deadline);
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}

        for (&svc, &dl) in &remote_deadlines {
            if dl <= deadline {
                assert!(
                    engine.remote_service(svc).is_none(),
                    "remote service {svc:?} failed to expire at exact deadline {dl}"
                );
            }
        }
        for (reg, validity, dl) in &sub_deadlines {
            if *dl <= deadline {
                assert!(
                    !engine.provider_subscription_active(*reg) && !validity.is_valid(),
                    "provider subscription {reg:?} failed to expire at exact deadline {dl}"
                );
            }
        }

        let snap = engine.inspect();
        assert_eq!(snap.expired_unreported_remotes, 0);
        assert_eq!(snap.expired_provided_subscriptions, 0);
    }

    // Withdraw local offer and confirm complete TTL drain while all 96 peers remain admitted.
    engine.withdraw(provided_svc).unwrap();
    let _ = verifier.drain_and_verify(&mut engine);
    while engine.next_event().is_some() {}
    for &p in &established_peers {
        assert!(engine.has_peer(p));
    }
    let drained = engine.inspect();
    assert_eq!(drained.active_offers, 0);
    assert_eq!(drained.withdrawing_offers, 0);
    assert_eq!(drained.active_remotes, 0);
    assert_eq!(drained.provided_subscriptions, 0);
}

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

#[test]
fn seeded_interleaved_sd_stateful_simulation() {
    let seeds = sim_seeds();
    let steps = sim_steps();
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();

    for seed_idx in 0..seeds {
        let seed = 0x5d5d_0000_0000_0000u64.wrapping_add(seed_idx as u64 * 0x1337);
        let mut rng = Prng::new(seed);
        let mut engine = DiscoveryEngine::simulated(local, multicast, 1024, seed).unwrap();
        let mut verifier = OutboundSessionVerifier::default();

        engine.configure_retry(150, 2).unwrap();
        engine.configure_find(Some((10, 40, 100, 2))).unwrap();
        engine.configure_subscription_response_delay(0, 20).unwrap();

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
        // Fast-forward two peers near `65535` so wraparound occurs naturally mid-simulation!
        active_peers[0].uni_cursor.next = 65532;
        active_peers[0].mcast_cursor.next = 65532;
        active_peers[1].uni_cursor.next = 65533;
        active_peers[1].mcast_cursor.next = 65533;

        let mut admitted_protected_peers: HashSet<SocketAddr> = HashSet::new();
        let mut offered_locally: HashSet<ServiceKey> = HashSet::new();
        let mut active_queries: HashSet<(u16, u16, u8, u32)> = HashSet::new();
        let mut remote_offer_deadlines: HashMap<ServiceKey, (SocketAddr, u64)> = HashMap::new();
        let mut wanted_groups: HashMap<(ServiceKey, u16), (SocketAddr, u8)> = HashMap::new();
        let mut assailant_cursor = 20_000u32;

        // Pre-admit our 12 active peers before random churn/assault waves.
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
            let _ = engine.inject_datagram(Datagram {
                bytes: find.encode(ses).unwrap().encode().unwrap(),
                source: peer.addr,
                destination: local.ip(),
                interface: 0,
            });
            assert!(engine.has_peer(peer.addr));
            admitted_protected_peers.insert(peer.addr);
        }
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}

        for step in 0..steps {
            match rng.range(100) {
                0..=11 => {
                    // Local provide or withdraw.
                    let svc = local_services[rng.range(local_services.len())];
                    if !offered_locally.contains(&svc) {
                        let initial_ms = [0u64, 25, 60][rng.range(3)];
                        let cyclic_ms = [400u64, 800, 1000][rng.range(3)];
                        if engine
                            .provide(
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
                    } else if rng.bool_pct(40) && engine.withdraw(svc).is_ok() {
                        offered_locally.remove(&svc);
                    }
                }
                12..=20 => {
                    // Local find or forget_query.
                    let svc = remote_services[rng.range(remote_services.len())];
                    let q = (svc.service, svc.instance, svc.major, 1u32);
                    if !active_queries.contains(&q) {
                        if engine.find(q.0, q.1, q.2, q.3).is_ok() {
                            active_queries.insert(q);
                        }
                    } else if rng.bool_pct(30) {
                        engine.forget_query(q);
                        active_queries.remove(&q);
                    }
                }
                21..=34 => {
                    // Remote peer sends Offer or StopOffer (multicast or unicast).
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
                    if engine
                        .inject_datagram(Datagram {
                            bytes: pkt.encode(ses).unwrap().encode().unwrap(),
                            source: peer_ip,
                            destination: dst,
                            interface: 0,
                        })
                        .is_ok()
                    {
                        if ttl == 0 {
                            remote_offer_deadlines.remove(&svc);
                        } else if engine.remote_service(svc).is_some() {
                            remote_offer_deadlines
                                .insert(svc, (peer_ip, engine.clock_ms() + u64::from(ttl) * 1000));
                        }
                    }
                }
                35..=48 => {
                    // Local consumer subscribe / unsubscribe / request_initial_value.
                    let svc = remote_services[rng.range(remote_services.len())];
                    let group = [1u16, 2][rng.range(2)];
                    if !engine.has_subscription(svc, group) {
                        if let Some(remote) = engine.remote_service(svc) {
                            let peer = remote.peer;
                            let counter = (rng.range(16)) as u8;
                            let ttl = (1 + rng.range(4)) as u32;
                            if engine
                                .subscribe(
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
                                )
                                .is_ok()
                            {
                                wanted_groups.insert((svc, group), (peer, counter));
                            }
                        }
                    } else if rng.bool_pct(45) {
                        let _ = engine.request_initial_value(svc, group);
                    } else {
                        let _ = engine.unsubscribe(svc, group);
                        wanted_groups.remove(&(svc, group));
                    }
                }
                49..=60 => {
                    // Remote provider sends SubscribeEventgroupAck or NACK (or drops ACK!).
                    if !wanted_groups.is_empty() && rng.bool_pct(75) {
                        let keys: Vec<_> = wanted_groups.keys().copied().collect();
                        let (svc, group) = keys[rng.range(keys.len())];
                        let (peer_ip, counter) = wanted_groups[&(svc, group)];
                        if let Some(p_idx) = active_peers.iter().position(|p| p.addr == peer_ip) {
                            let (ses, reb) = active_peers[p_idx].uni_cursor.step();
                            let ttl = if rng.bool_pct(80) {
                                (1 + rng.range(4)) as u32
                            } else {
                                0 // NACK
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
                            let _ = engine.inject_datagram(Datagram {
                                bytes: pkt.encode(ses).unwrap().encode().unwrap(),
                                source: peer_ip,
                                destination: local.ip(),
                                interface: 0,
                            });
                        }
                    }
                }
                61..=73 => {
                    // Remote subscriber sends SubscribeEventgroup or StopSubscribeEventgroup.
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
                    let _ = engine.inject_datagram(Datagram {
                        bytes: pkt.encode(ses).unwrap().encode().unwrap(),
                        source: peer_ip,
                        destination: local.ip(),
                        interface: 0,
                    });
                }
                74..=81 => {
                    // Remote peer sends Find (unicast or multicast, wildcard or exact).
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
                    let _ = engine.inject_datagram(Datagram {
                        bytes: find.encode(ses).unwrap().encode().unwrap(),
                        source: peer_ip,
                        destination: if mcast { multicast.ip() } else { local.ip() },
                        interface: 0,
                    });
                }
                82..=86 => {
                    // Remote peer reboots (`Reboot` flag reset to true with `session = 1`).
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
                    let _ = engine.inject_datagram(Datagram {
                        bytes: empty_reboot.encode(ses).unwrap().encode().unwrap(),
                        source: peer_ip,
                        destination: multicast.ip(),
                        interface: 0,
                    });
                    remote_offer_deadlines.retain(|_, (owner, _)| *owner != peer_ip);
                    wanted_groups.retain(|_, (owner, _)| *owner != peer_ip);
                }
                87..=90 => {
                    // Burst of unknown peers pushing toward / past the 1024 logical peer ceiling!
                    let burst = 24 + rng.range(64);
                    for _ in 0..burst {
                        let attacker = peer_addr(assailant_cursor);
                        assailant_cursor += 1;
                        let find = Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![Entry::service(
                                entry_type::FIND_SERVICE,
                                0x6100,
                                1,
                                1,
                                1,
                                1,
                            )],
                            options: vec![],
                        };
                        let _ = engine.inject_datagram(Datagram {
                            bytes: find.encode(1).unwrap().encode().unwrap(),
                            source: attacker,
                            destination: local.ip(),
                            interface: 0,
                        });
                    }
                }
                _ => {
                    // Advance virtual clock across fine-grained and multi-second steps.
                    let delta = [10u64, 45, 160, 520, 1250][rng.range(5)];
                    engine.advance_clock(delta).unwrap();
                }
            }

            // Flush/tick at current virtual instant, verify outbound Session ID monotonicity,
            // drain all emitted events, and check hard structural invariants at EVERY step!
            let _ = engine.advance_clock(0);
            let _ = verifier.drain_and_verify(&mut engine);
            while let Some(ev) = engine.next_event() {
                if let Event::Subscription {
                    key,
                    group,
                    state: SubscriptionState::Rejected(reason),
                } = ev
                {
                    assert!(matches!(
                        reason,
                        SubscriptionRejection::PeerNack
                            | SubscriptionRejection::InvalidAck
                            | SubscriptionRejection::LocalEventCapacity
                    ));
                    let _ = (key, group);
                }
            }
            let _ = engine.advance_clock(0);
            let _ = verifier.drain_and_verify(&mut engine);
            while engine.next_event().is_some() {}

            let snap = engine.inspect();
            assert!(
                snap.peers <= 1024,
                "seed={seed_idx} step={step}: peers {} exceeded 1024 cap",
                snap.peers
            );
            for &protected in &admitted_protected_peers {
                assert!(
                    engine.has_peer(protected),
                    "seed={seed_idx} step={step}: admitted active peer {protected} was evicted!"
                );
            }
            assert_eq!(
                snap.expired_unreported_remotes, 0,
                "seed={seed_idx} step={step}: expired remote Offer lingered after clock tick"
            );
            assert_eq!(
                snap.expired_provided_subscriptions, 0,
                "seed={seed_idx} step={step}: expired provider Subscription lingered after clock tick"
            );
            assert_eq!(
                snap.expired_active_wanted_subscriptions, 0,
                "seed={seed_idx} step={step}: expired consumer Subscription remained Active"
            );

            // Check tracked remote Offer exact TTL deadlines against `engine.clock_ms()`.
            remote_offer_deadlines.retain(|&svc, &mut (_, dl)| {
                if snap.now_ms >= dl {
                    assert!(
                        engine.remote_service(svc).is_none(),
                        "seed={seed_idx} step={step}: remote service {svc:?} still active at {} >= deadline {dl}",
                        snap.now_ms
                    );
                    false
                } else {
                    true
                }
            });
        }

        // Final TTL drain: withdraw all local offers, release all consumer subscriptions & queries,
        // advance virtual clock by +30_000 ms (past all finite TTLs), and verify complete cleanup!
        for svc in offered_locally {
            let _ = engine.withdraw(svc);
        }
        for q in active_queries {
            engine.forget_query(q);
        }
        for svc in &remote_services {
            let _ = engine.release_service(*svc);
        }
        engine.advance_clock(30_000).unwrap();
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}
        engine.advance_clock(1_000).unwrap();
        let _ = verifier.drain_and_verify(&mut engine);
        while engine.next_event().is_some() {}

        for &protected in &admitted_protected_peers {
            assert!(
                engine.has_peer(protected),
                "seed={seed_idx}: admitted peer {protected} lost after TTL drain"
            );
        }
        let final_snap = engine.inspect();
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
    }
}

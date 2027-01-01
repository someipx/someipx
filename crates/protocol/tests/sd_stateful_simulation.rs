//! Deterministic virtual-clock stateful simulation for the SOME/IP-SD state machine.
//!
//! Drives [`someipx_protocol::sd::SdMachine`] directly with [`someipx_sim`]
//! primitives — zero OS sockets, zero Tokio, zero wall-clock sleeps, and zero
//! OS randomness — verifying AUTOSAR Foundation R24-11 SOME/IP-SD invariants:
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
//!   `PRS_SOMEIPSD_00556`), preserving admitted active peers and exact TTL deadlines;
//! - Blocked sends (`WouldBlock`), hard failures (`Failed`), duplicate/stale
//!   `TransmitId` completion suppression, simultaneous-event tie-order
//!   permutations, and cross-process identical deterministic replay.

use someipx_protocol::id::{ProviderRegistration, ServiceKey, TransmitId};
use someipx_protocol::sd::{
    DelaySampler, FindTiming, OfferConfig, OfferTiming, RemoteLoss, SdDatagram, SdError, SdEvent,
    SdMachine, SubscriptionRejection, SubscriptionState, TransmitCommit, TransmitErrorKind,
    TransmitOutcome,
};
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_sim::{
    EventQueue, Prng, ReplayRecorder, SimConfig, TieOrder, TraceEntry, TraceLog, VirtualClock,
};
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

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

struct SimSampler(Prng);

impl DelaySampler for SimSampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, SdError> {
        let span = max_ms.saturating_sub(min_ms);
        if span == 0 {
            Ok(min_ms)
        } else {
            Ok(min_ms + (self.0.next_u64() % (span + 1)))
        }
    }
}

/// Pure offline harness pairing [`SdMachine`] with [`VirtualClock`] and seeded
/// [`SimSampler`] (no OS sockets, no real timers, no wall clock).
struct SimSdHost {
    machine: SdMachine,
    clock: VirtualClock,
    sampler: SimSampler,
    sent: Vec<(SocketAddr, Vec<u8>)>,
}

impl SimSdHost {
    fn new(local: SocketAddr, multicast: SocketAddr, max_objects: usize, seed: u64) -> Self {
        Self {
            machine: SdMachine::new(local, multicast, 0, max_objects).unwrap(),
            clock: VirtualClock::new(),
            sampler: SimSampler(Prng::new(seed)),
            sent: Vec::new(),
        }
    }

    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn clock_ms(&self) -> u64 {
        self.clock.now().as_micros() / 1000
    }

    fn flush_all(&mut self) -> Result<(), SdError> {
        let now = self.now();
        while let Some(attempt) = self.machine.prepare_transmit(now)? {
            let target = attempt.target;
            let bytes = attempt.bytes;
            let commit = self
                .machine
                .complete_transmit(attempt.id, TransmitOutcome::Sent, now)?;
            assert_eq!(commit, TransmitCommit::Sent);
            self.sent.push((target, bytes));
        }
        Ok(())
    }

    fn advance_ms(&mut self, delta_ms: u64) -> Result<(), SdError> {
        self.clock
            .advance(MonoDuration::from_millis(delta_ms).unwrap());
        let now = self.now();
        self.flush_all()?;
        self.machine.tick(now, &mut self.sampler)?;
        self.flush_all()?;
        Ok(())
    }

    fn inject_datagram(
        &mut self,
        bytes: Vec<u8>,
        source: SocketAddr,
        destination: IpAddr,
    ) -> Result<(), SdError> {
        let now = self.now();
        self.flush_all()?;
        let parsed = self.machine.parse_datagram(&SdDatagram {
            bytes,
            source,
            destination,
            interface: 0,
        });
        let mut first_err = None;
        for item in parsed {
            match item {
                Ok(msg) => {
                    if let Err(err) = self.machine.apply_message(now, msg, &mut self.sampler) {
                        first_err.get_or_insert(err);
                    }
                }
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }
        self.flush_all()?;
        first_err.map_or(Ok(()), Err)
    }

    fn pop_outbound(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        if self.sent.is_empty() {
            let _ = self.flush_all();
        }
        if self.sent.is_empty() {
            None
        } else {
            Some(self.sent.remove(0))
        }
    }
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
    expected: BTreeMap<SocketAddr, SessionCursor>,
}

impl OutboundSessionVerifier {
    fn verify_frame(&mut self, target: SocketAddr, raw: &[u8]) -> (SocketAddr, u16, Packet) {
        let (wire_session, pkt) = decode_sd_frame(raw);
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
        (target, wire_session, pkt)
    }

    fn verify_machine_sessions(&self, machine: &SdMachine) {
        for (&target, cursor) in &self.expected {
            assert_eq!(
                machine.outbound_session(target),
                Some((cursor.next, cursor.reboot)),
                "outbound Session ID state for {target} mutated or reset without transmission!"
            );
        }
    }

    fn drain_and_verify(&mut self, host: &mut SimSdHost) -> Vec<(SocketAddr, u16, Packet)> {
        let mut out = Vec::new();
        while let Some((target, raw)) = host.pop_outbound() {
            out.push(self.verify_frame(target, &raw));
        }
        self.verify_machine_sessions(&host.machine);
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
        let cyclic_ms = 800 + (rng.range(600) as u64) * 2;
        let response_delay = 15 + (rng.range(25) as u64);

        let mut host = SimSdHost::new(local, multicast, 128, seed);
        let mut verifier = OutboundSessionVerifier::default();
        let svc = ServiceKey {
            service: 0x2100 + seed as u16,
            instance: 1,
            major: 1,
        };

        let now = host.now();
        host.machine
            .provide(
                now,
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

        // 1. Initial Wait `[0, initial_ms)`: PRS_SOMEIPSD_00839 ignores unicast/multicast Find.
        host.advance_ms(initial_ms / 2).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());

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
            host.inject_datagram(find_pkt.encode(ses).unwrap().encode().unwrap(), peer, dst)
                .unwrap();
        }
        assert!(
            verifier.drain_and_verify(&mut host).is_empty(),
            "Initial Wait must ignore unicast Find immediately"
        );
        assert_eq!(
            host.machine.inspect(host.now()).delayed_actions,
            0,
            "Initial Wait must not queue delayed multicast Find responses"
        );

        let rem_before_initial = initial_ms - 1 - host.clock_ms();
        host.advance_ms(rem_before_initial).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());

        host.advance_ms(1).unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, multicast);
        assert_eq!(sent[0].2.entries[0].kind, entry_type::OFFER_SERVICE);

        // 2. Repetition Phase (`PRS_SOMEIPSD_00405..00411`)
        for r in 0..repetitions {
            let wait = rep_base_ms * (1u64 << r);
            host.advance_ms(wait - 1).unwrap();
            assert!(verifier.drain_and_verify(&mut host).is_empty());
            host.advance_ms(1).unwrap();
            let rep_sent = verifier.drain_and_verify(&mut host);
            assert_eq!(
                rep_sent.len(),
                1,
                "expected repetition {r} at exact deadline"
            );
            assert_eq!(rep_sent[0].0, multicast);
        }

        let main_entered_at = host.clock_ms();

        // 3. Main Phase half-cycle rule (`PRS_SOMEIPSD_00423`)
        host.advance_ms(cyclic_ms / 2 - 1).unwrap();
        host.inject_datagram(
            find_pkt.encode(2).unwrap().encode().unwrap(),
            finder_a,
            local.ip(),
        )
        .unwrap();
        let first_half_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(first_half_reply.len(), 1);
        assert_eq!(
            first_half_reply[0].0, finder_a,
            "Find strictly before half-cycle in Main Phase (entered at {main_entered_at}) must reply via unicast"
        );

        host.advance_ms(cyclic_ms / 2).unwrap();
        host.inject_datagram(
            find_pkt.encode(2).unwrap().encode().unwrap(),
            finder_b,
            local.ip(),
        )
        .unwrap();
        let second_half_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(second_half_reply.len(), 1);
        assert_eq!(
            second_half_reply[0].0, multicast,
            "Find at/after half-cycle in Main Phase must reply via multicast"
        );

        host.advance_ms(cyclic_ms / 2 - response_delay).unwrap();
        host.inject_datagram(
            find_pkt.encode(3).unwrap().encode().unwrap(),
            finder_b,
            multicast.ip(),
        )
        .unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());
        host.advance_ms(response_delay).unwrap();
        let delayed_reply = verifier.drain_and_verify(&mut host);
        assert_eq!(delayed_reply.len(), 1);
        assert_eq!(delayed_reply[0].0, multicast);
    }
}

#[test]
fn peer_and_local_session_id_65535_wraparound_and_reboot_flag_transitions() {
    let local = local_sd_addr();
    let multicast = multicast_sd_addr();
    let remote_peer = peer_addr(10);
    let mut host = SimSdHost::new(local, multicast, 64, 0x7777);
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

    let now = host.now();
    host.machine
        .provide(
            now,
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
    host.machine
        .find(
            now,
            remote_svc.service,
            remote_svc.instance,
            remote_svc.major,
            1,
            &mut host.sampler,
        )
        .unwrap();
    host.advance_ms(0).unwrap();
    let _ = verifier.drain_and_verify(&mut host);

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

    for ses in 1..=u16::MAX {
        let pkt = make_sub(true, 30);
        host.inject_datagram(
            pkt.encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            local.ip(),
        )
        .unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            sent[0].2.reboot,
            "first 65535 local unicast packets carry reboot=true"
        );
        while let Some(ev) = host.machine.next_event() {
            assert!(
                !matches!(ev, SdEvent::PeerRestarted(_)),
                "monotonic initial boot sessions 1..=65535 must never trigger PeerRestarted"
            );
        }
    }

    assert_eq!(host.machine.outbound_session(remote_peer), Some((1, false)));

    for ses in [65534u16, 65535] {
        host.inject_datagram(
            make_offer(true, 30).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            multicast.ip(),
        )
        .unwrap();
    }
    let mut saw_available = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::Available(ref r) if r.key == remote_svc) {
            saw_available = true;
        }
        assert!(!matches!(ev, SdEvent::PeerRestarted(_)));
    }
    assert!(saw_available);

    for ses in 1..=4u16 {
        host.inject_datagram(
            make_offer(false, 30).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            multicast.ip(),
        )
        .unwrap();
        host.inject_datagram(
            make_sub(false, 2).encode(ses).unwrap().encode().unwrap(),
            remote_peer,
            local.ip(),
        )
        .unwrap();
        let sent = verifier.drain_and_verify(&mut host);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1, ses);
        assert!(
            !sent[0].2.reboot,
            "local outbound Reboot flag must clear to false after wrapping 65535 -> 1"
        );
        while let Some(ev) = host.machine.next_event() {
            assert!(
                !matches!(ev, SdEvent::PeerRestarted(_) | SdEvent::Unavailable { .. }),
                "normal 65535 -> 1 wraparound with reboot=false must not disrupt Offer or Subscription: {ev:?}"
            );
        }
    }

    host.advance_ms(2000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    let mut saw_unsub = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::Unsubscribed { key, .. } if key == local_svc) {
            saw_unsub = true;
        }
    }
    assert!(saw_unsub);
    assert_eq!(
        host.machine.outbound_session(remote_peer),
        Some((5, false)),
        "subscription TTL expiry must never reset local outbound Session ID or Reboot flag"
    );

    host.inject_datagram(
        make_offer(true, 10).encode(1).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    let mut events = Vec::new();
    while let Some(ev) = host.machine.next_event() {
        events.push(ev);
    }
    assert!(events.iter().any(|e| matches!(
        e,
        SdEvent::Unavailable {
            key,
            cause: RemoteLoss::Rebooted,
            ..
        } if *key == remote_svc
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::PeerRestarted(p) if *p == remote_peer))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SdEvent::Available(r) if r.key == remote_svc))
    );

    host.inject_datagram(
        make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    while host.machine.next_event().is_some() {}
    host.inject_datagram(
        make_offer(true, 10).encode(5).unwrap().encode().unwrap(),
        remote_peer,
        multicast.ip(),
    )
    .unwrap();
    let mut reboot_again = false;
    while let Some(ev) = host.machine.next_event() {
        if matches!(ev, SdEvent::PeerRestarted(p) if p == remote_peer) {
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
    let mut host = SimSdHost::new(local, multicast, 64, 0x4630);
    let mut verifier = OutboundSessionVerifier::default();

    let svc = ServiceKey {
        service: 0x4100,
        instance: 1,
        major: 1,
    };
    host.machine.configure_retry(200, 3).unwrap();
    let now = host.now();
    host.machine
        .find(
            now,
            svc.service,
            svc.instance,
            svc.major,
            0,
            &mut host.sampler,
        )
        .unwrap();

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
    host.inject_datagram(
        offer_pkt(5).encode(1).unwrap().encode().unwrap(),
        provider_peer,
        multicast.ip(),
    )
    .unwrap();
    while host.machine.next_event().is_some() {}

    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            2,
            3,
            vec![OptionValue::ipv4(ipv4_octets(local), 30800, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let initial_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(initial_tx.len(), 1);
    assert_eq!(initial_tx[0].0, provider_peer);
    assert_eq!(initial_tx[0].2.entries.len(), 1);
    assert_eq!(
        initial_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(initial_tx[0].2.entries[0].ttl, 3);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Pending,
            ..
        }) if key == svc
    ));

    for retry_idx in 1..=3 {
        host.advance_ms(199).unwrap();
        assert!(verifier.drain_and_verify(&mut host).is_empty());
        host.advance_ms(1).unwrap();
        let retry_tx = verifier.drain_and_verify(&mut host);
        assert_eq!(
            retry_tx.len(),
            1,
            "expected retry #{retry_idx} at exact 200ms cadence"
        );
        assert_eq!(retry_tx[0].2.entries.len(), 2);
        assert_eq!(retry_tx[0].2.entries[0].ttl, 0);
        assert_eq!(retry_tx[0].2.entries[1].ttl, 3);
    }

    host.advance_ms(1000).unwrap();
    assert!(verifier.drain_and_verify(&mut host).is_empty());
    assert!(host.machine.next_event().is_none());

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
    host.inject_datagram(
        ack_pkt(2, 2).encode(1).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
            ..
        }) if key == svc
    ));

    let session_before_expiry = host.machine.outbound_session(provider_peer).unwrap();
    host.advance_ms(1999).unwrap();
    assert_eq!(host.clock_ms(), 3599);
    assert!(host.machine.next_event().is_none());
    assert_eq!(
        host.machine.inspect(host.now()).active_wanted_subscriptions,
        1
    );

    host.advance_ms(1).unwrap();
    assert_eq!(host.clock_ms(), 3600);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Expired,
            ..
        }) if key == svc
    ));
    assert_eq!(
        host.machine.outbound_session(provider_peer),
        Some(session_before_expiry),
        "consumer subscription TTL expiry must not reset outbound Session ID"
    );

    let now = host.now();
    host.machine.request_initial_value(now, svc, 1).unwrap();
    let rec_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(rec_tx.len(), 1);
    assert_eq!(rec_tx[0].2.entries.len(), 2);
    assert_eq!(rec_tx[0].2.entries[0].ttl, 0);
    assert_eq!(rec_tx[0].2.entries[1].ttl, 3);

    host.inject_datagram(
        offer_pkt(10).encode(2).unwrap().encode().unwrap(),
        provider_peer,
        multicast.ip(),
    )
    .unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    let now = host.now();
    host.machine.unsubscribe(now, svc, 1).unwrap();
    let stop_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(stop_tx.len(), 1);
    assert_eq!(stop_tx[0].2.entries.len(), 1);
    assert_eq!(
        stop_tx[0].2.entries[0].kind,
        entry_type::SUBSCRIBE_EVENTGROUP
    );
    assert_eq!(stop_tx[0].2.entries[0].ttl, 0);
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Closed,
            ..
        }) if key == svc
    ));

    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            3,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30801, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let resub_tx = verifier.drain_and_verify(&mut host);
    assert_eq!(resub_tx.len(), 1);
    assert_eq!(resub_tx[0].2.entries[0].counter(), 3);
    assert_eq!(resub_tx[0].2.entries[0].ttl, 4);
    let _ = host.machine.next_event();
    host.inject_datagram(
        ack_pkt(3, 4).encode(2).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(matches!(
        host.machine.next_event(),
        Some(SdEvent::Subscription {
            key,
            group: 1,
            state: SubscriptionState::Active,
            ..
        }) if key == svc
    ));

    let now = host.now();
    host.machine.unsubscribe(now, svc, 1).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    let now = host.now();
    host.machine
        .subscribe(
            now,
            svc,
            1,
            4,
            4,
            vec![OptionValue::ipv4(ipv4_octets(local), 30802, false, false)],
            true,
            &mut host.sampler,
        )
        .unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}

    host.advance_ms(10_000).unwrap();
    let _ = verifier.drain_and_verify(&mut host);
    while host.machine.next_event().is_some() {}
    assert!(host.machine.remote_service(host.now(), svc).is_none());

    host.inject_datagram(
        ack_pkt(4, 4).encode(3).unwrap().encode().unwrap(),
        provider_peer,
        local.ip(),
    )
    .unwrap();
    assert!(host.machine.next_event().is_none());
    assert_eq!(
        host.machine.inspect(host.now()).active_wanted_subscriptions,
        0
    );
}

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
        .arg("cross_process_identical_sd_replay_matches_packets_events_deadlines_and_resources")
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

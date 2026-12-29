#![no_main]
//! Stateful virtual-clock `cargo-fuzz` target for SOME/IP-SD (`someipx_protocol::sd::SdMachine`).
//!
//! Decodes arbitrary fuzzer bytes into bounded SOME/IP-SD schedules, peer frames
//! (both structured protocol transitions and raw mutated wire datagrams),
//! blocked/failed/duplicate transmit outcomes, association generation updates,
//! peer-capacity assaults, and virtual monotonic clock advances, asserting peer
//! non-eviction, outbound `Session ID` monotonicity, and exact TTL cleanup.

use libfuzzer_sys::fuzz_target;
use someipx_protocol::id::{
    AssociationGeneration, AssociationKey, ProviderTransport, ServiceKey, TransmitId,
};
use someipx_protocol::sd::{
    DelaySampler, FindTiming, OfferConfig, OfferTiming, SdDatagram, SdError, SdEvent, SdMachine,
    TransmitCommit, TransmitErrorKind, TransmitOutcome,
};
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_sim::{Prng, VirtualClock};
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};

struct FuzzSampler(Prng);

impl DelaySampler for FuzzSampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, SdError> {
        let span = max_ms.saturating_sub(min_ms);
        if span == 0 {
            Ok(min_ms)
        } else {
            Ok(min_ms + (self.0.next_u64() % (span + 1)))
        }
    }
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn next_u8(&mut self) -> u8 {
        if self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn next_u16(&mut self) -> u16 {
        u16::from_le_bytes([self.next_u8(), self.next_u8()])
    }

    fn take_slice(&mut self, max_len: usize) -> &'a [u8] {
        let avail = self.bytes.len().saturating_sub(self.pos);
        let len = avail.min(max_len);
        let out = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        out
    }
}

#[derive(Clone, Copy)]
struct SessionSeq {
    next: u16,
    reboot: bool,
}

impl Default for SessionSeq {
    fn default() -> Self {
        Self {
            next: 1,
            reboot: true,
        }
    }
}

impl SessionSeq {
    fn step(&mut self) -> (u16, bool) {
        let cur = (self.next, self.reboot);
        if self.next == u16::MAX {
            self.next = 1;
            self.reboot = false;
        } else {
            self.next += 1;
        }
        cur
    }
}

fn peer_addr(idx: u32) -> SocketAddr {
    let b2 = ((idx >> 8) & 0xff) as u8;
    let b3 = (idx & 0xff).max(1) as u8;
    let port = 30490 + ((idx >> 16) as u16 % 500);
    SocketAddr::from(([10, 44, b2, b3], port))
}

fn ipv4_bytes(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => unreachable!(),
    }
}

fn flush_and_verify_sessions(
    machine: &mut SdMachine,
    now: MonoTime,
    expected_sessions: &mut BTreeMap<SocketAddr, SessionSeq>,
    last_tx: &mut Option<TransmitId>,
) {
    while let Ok(Some(attempt)) = machine.prepare_transmit(now) {
        let target = attempt.target;
        let raw = attempt.bytes;
        let id = attempt.id;
        let commit = machine
            .complete_transmit(id, TransmitOutcome::Sent, now)
            .unwrap();
        assert_eq!(commit, TransmitCommit::Sent);
        *last_tx = Some(id);
        let msg = Message::decode(&raw, raw.len().max(1400), Default::default())
            .expect("outbound SD datagram must decode");
        let pkt = Packet::decode(&msg, 256, 256).expect("outbound SD packet must decode");
        let seq = expected_sessions.entry(target).or_default();
        let (exp_ses, exp_reb) = seq.step();
        assert_eq!(msg.session_id, exp_ses);
        assert_eq!(pkt.reboot, exp_reb);
    }
    for (&target, seq) in expected_sessions.iter() {
        assert_eq!(
            machine.outbound_session(target),
            Some((seq.next, seq.reboot)),
            "outbound Session ID for {target} reset or mutated without transmission"
        );
    }
}

fn deliver_datagram(
    machine: &mut SdMachine,
    now: MonoTime,
    sampler: &mut FuzzSampler,
    bytes: Vec<u8>,
    source: SocketAddr,
    destination: IpAddr,
) {
    let parsed = machine.parse_datagram(&SdDatagram {
        bytes,
        source,
        destination,
        interface: 0,
    });
    for item in parsed {
        if let Ok(msg) = item {
            let _ = machine.apply_message(now, msg, sampler);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let local: SocketAddr = "10.40.0.1:30490".parse().unwrap();
    let multicast: SocketAddr = "239.255.43.91:30490".parse().unwrap();
    let max_objects = match data[0] % 5 {
        0 => 8,
        1 => 16,
        2 => 32,
        3 => 64,
        _ => 1024,
    };
    let seed = u64::from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
    let mut clock = VirtualClock::new();
    let mut sampler = FuzzSampler(Prng::new(seed));
    let mut machine = SdMachine::new(local, multicast, 0, max_objects).unwrap();
    let _ = machine.configure_retry(100 + u64::from(data[1]) * 2, u32::from(data[2] % 4));
    let _ = machine.configure_find(
        Some(FindTiming {
            initial_min_ms: 10,
            initial_max_ms: 30,
            repetition_base_ms: 80,
            repetitions: u32::from(data[3] % 3),
        }),
        clock.now(),
        &mut sampler,
    );
    let _ = machine.configure_subscription_response_delay(0, u64::from(data[2] % 20));

    let local_services: [ServiceKey; 4] = std::array::from_fn(|i| ServiceKey {
        service: 0x7100 + i as u16,
        instance: 1,
        major: 1,
    });
    let remote_services: [ServiceKey; 4] = std::array::from_fn(|i| ServiceKey {
        service: 0x7200 + i as u16,
        instance: 1,
        major: 1,
    });

    let mut peers: [(SocketAddr, SessionSeq, SessionSeq); 4] = std::array::from_fn(|i| {
        let mut uni = SessionSeq::default();
        let mut mcast = SessionSeq::default();
        if i == 0 {
            uni.next = 65533;
            mcast.next = 65533;
        }
        (peer_addr(10 + i as u32), uni, mcast)
    });

    let mut expected_outbound: BTreeMap<SocketAddr, SessionSeq> = BTreeMap::new();
    let mut protected_peers: BTreeSet<SocketAddr> = BTreeSet::new();
    let mut tracked_queries: BTreeSet<(u16, u16, u8, u32)> = BTreeSet::new();
    let mut known_remotes: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut local_offered: BTreeSet<ServiceKey> = BTreeSet::new();
    let mut last_tx: Option<TransmitId> = None;
    let mut attacker_seq = 5_000u32;
    let mut assoc_gen_seq = 1u64;

    // Pre-admit our 4 active peers so we assert they are never evicted even at capacity.
    for (i, (addr, uni, _)) in peers.iter_mut().enumerate() {
        let (ses, reb) = uni.step();
        let find = Packet {
            reboot: reb,
            unicast: true,
            entries: vec![Entry::service(
                entry_type::FIND_SERVICE,
                0x7100 + i as u16,
                1,
                1,
                1,
                1,
            )],
            options: vec![],
        };
        deliver_datagram(
            &mut machine,
            clock.now(),
            &mut sampler,
            find.encode(ses).unwrap().encode().unwrap(),
            *addr,
            local.ip(),
        );
        assert!(machine.has_peer(*addr));
        protected_peers.insert(*addr);
    }
    flush_and_verify_sessions(&mut machine, clock.now(), &mut expected_outbound, &mut last_tx);
    while machine.next_event().is_some() {}

    let mut cursor = ByteCursor::new(&data[4..]);
    for _ in 0..96 {
        if cursor.is_empty() {
            break;
        }
        let now = clock.now();
        let tag = cursor.next_u8() % 14;
        match tag {
            0 => {
                let svc = local_services[usize::from(cursor.next_u8() % 4)];
                if !local_offered.contains(&svc) {
                    let initial_ms = u64::from(cursor.next_u8() % 80);
                    let cyclic_ms = 200 + u64::from(cursor.next_u8()) * 4;
                    let ttl = 1 + u32::from(cursor.next_u8() % 6);
                    if machine
                        .provide(
                            now,
                            svc,
                            1,
                            ttl,
                            vec![OptionValue::ipv4(ipv4_bytes(local), 30500, false, false)],
                            vec![1, 2],
                            OfferConfig {
                                schedule: OfferTiming {
                                    initial_ms,
                                    repetition_base_ms: 40,
                                    repetitions: cursor.next_u8() % 3,
                                    cyclic_ms,
                                },
                                response_min_ms: 0,
                                response_max_ms: u64::from(cursor.next_u8() % 20),
                            },
                        )
                        .is_ok()
                    {
                        local_offered.insert(svc);
                    }
                } else {
                    let _ = machine.withdraw(svc);
                    local_offered.remove(&svc);
                }
            }
            1 => {
                let svc = remote_services[usize::from(cursor.next_u8() % 4)];
                let q = (svc.service, svc.instance, svc.major, 1u32);
                if !tracked_queries.contains(&q) {
                    if machine
                        .find(now, q.0, q.1, q.2, q.3, &mut sampler)
                        .is_ok()
                    {
                        tracked_queries.insert(q);
                    }
                } else if cursor.next_u8() & 1 == 0 {
                    machine.forget_query(q);
                    tracked_queries.remove(&q);
                } else {
                    let _ = machine.release_service(now, svc, &mut sampler);
                }
            }
            2 => {
                let idx = usize::from(cursor.next_u8() % 4);
                let svc = remote_services[idx];
                let mcast = cursor.next_u8() & 1 == 0;
                let ttl = u32::from(cursor.next_u8() % 5);
                let (addr, ref mut uni, ref mut mc) = peers[idx];
                let (ses, reb) = if mcast { mc.step() } else { uni.step() };
                let mut e = Entry::service(
                    entry_type::OFFER_SERVICE,
                    svc.service,
                    svc.instance,
                    svc.major,
                    1,
                    ttl,
                );
                e.first_count = 1;
                let pkt = Packet {
                    reboot: reb,
                    unicast: true,
                    entries: vec![e],
                    options: vec![OptionValue::ipv4(
                        ipv4_bytes(addr),
                        31000 + idx as u16,
                        false,
                        false,
                    )],
                };
                deliver_datagram(
                    &mut machine,
                    now,
                    &mut sampler,
                    pkt.encode(ses).unwrap().encode().unwrap(),
                    addr,
                    if mcast { multicast.ip() } else { local.ip() },
                );
                known_remotes.insert(svc);
            }
            3 => {
                let svc = remote_services[usize::from(cursor.next_u8() % 4)];
                let group = 1 + u16::from(cursor.next_u8() & 1);
                if !machine.has_subscription(svc, group) {
                    let counter = cursor.next_u8() & 0x0f;
                    let ttl = 1 + u32::from(cursor.next_u8() % 4);
                    let allow_mcast = cursor.next_u8() & 1 == 0;
                    let _ = machine.subscribe(
                        now,
                        svc,
                        group,
                        counter,
                        ttl,
                        vec![OptionValue::ipv4(
                            ipv4_bytes(local),
                            32000 + group,
                            false,
                            false,
                        )],
                        allow_mcast,
                        &mut sampler,
                    );
                } else if cursor.next_u8() & 1 == 0 {
                    let _ = machine.request_initial_value(now, svc, group);
                } else {
                    let _ = machine.unsubscribe(now, svc, group);
                }
            }
            4 => {
                let idx = usize::from(cursor.next_u8() % 4);
                let svc = remote_services[idx];
                let group = 1 + u16::from(cursor.next_u8() & 1);
                let counter = cursor.next_u8() & 0x0f;
                let ttl = u32::from(cursor.next_u8() % 5);
                let (addr, ref mut uni, _) = peers[idx];
                let (ses, reb) = uni.step();
                if let Ok(ack) = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    svc.service,
                    svc.instance,
                    svc.major,
                    group,
                    counter,
                    ttl,
                ) {
                    let pkt = Packet {
                        reboot: reb,
                        unicast: true,
                        entries: vec![ack],
                        options: vec![],
                    };
                    deliver_datagram(
                        &mut machine,
                        now,
                        &mut sampler,
                        pkt.encode(ses).unwrap().encode().unwrap(),
                        addr,
                        local.ip(),
                    );
                }
            }
            5 => {
                let p_idx = usize::from(cursor.next_u8() % 4);
                let svc = local_services[usize::from(cursor.next_u8() % 4)];
                let group = 1 + u16::from(cursor.next_u8() % 3);
                let counter = cursor.next_u8() & 0x0f;
                let ttl = u32::from(cursor.next_u8() % 5);
                let (addr, ref mut uni, _) = peers[p_idx];
                let (ses, reb) = uni.step();
                if let Ok(mut sub) = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    svc.service,
                    svc.instance,
                    svc.major,
                    group,
                    counter,
                    ttl,
                ) {
                    sub.first_count = 1;
                    let pkt = Packet {
                        reboot: reb,
                        unicast: true,
                        entries: vec![sub],
                        options: vec![OptionValue::ipv4(
                            ipv4_bytes(addr),
                            33000 + group,
                            false,
                            false,
                        )],
                    };
                    deliver_datagram(
                        &mut machine,
                        now,
                        &mut sampler,
                        pkt.encode(ses).unwrap().encode().unwrap(),
                        addr,
                        local.ip(),
                    );
                }
            }
            6 => {
                let p_idx = usize::from(cursor.next_u8() % 4);
                let svc = local_services[usize::from(cursor.next_u8() % 4)];
                let mcast = cursor.next_u8() & 1 == 0;
                let u_flag = cursor.next_u8() & 3 != 0;
                let (addr, ref mut uni, ref mut mc) = peers[p_idx];
                let (ses, reb) = if mcast { mc.step() } else { uni.step() };
                let pkt = Packet {
                    reboot: reb,
                    unicast: u_flag,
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
                deliver_datagram(
                    &mut machine,
                    now,
                    &mut sampler,
                    pkt.encode(ses).unwrap().encode().unwrap(),
                    addr,
                    if mcast { multicast.ip() } else { local.ip() },
                );
            }
            7 => {
                let p_idx = usize::from(cursor.next_u8() % 4);
                if cursor.next_u8() & 1 == 0 {
                    peers[p_idx].1.next = 65534;
                    peers[p_idx].2.next = 65534;
                } else {
                    peers[p_idx].1 = SessionSeq::default();
                    peers[p_idx].2 = SessionSeq::default();
                    let (addr, _, ref mut mc) = peers[p_idx];
                    let (ses, reb) = mc.step();
                    let empty = Packet {
                        reboot: reb,
                        unicast: true,
                        entries: vec![],
                        options: vec![],
                    };
                    deliver_datagram(
                        &mut machine,
                        now,
                        &mut sampler,
                        empty.encode(ses).unwrap().encode().unwrap(),
                        addr,
                        multicast.ip(),
                    );
                }
            }
            8 => {
                let count = if max_objects == 1024 {
                    32 + usize::from(cursor.next_u8())
                } else {
                    max_objects + 8
                };
                for i in 0..count {
                    let attacker = peer_addr(attacker_seq);
                    attacker_seq += 1;
                    let bytes = if i & 1 == 0 {
                        Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![Entry::service(
                                entry_type::FIND_SERVICE,
                                0x7100,
                                1,
                                1,
                                1,
                                1,
                            )],
                            options: vec![],
                        }
                        .encode(1)
                        .unwrap()
                        .encode()
                        .unwrap()
                    } else {
                        let mut sd_opt =
                            OptionValue::ipv4(ipv4_bytes(attacker), attacker.port(), false, false);
                        sd_opt.kind = option_type::IPV4_SD_ENDPOINT;
                        Packet {
                            reboot: true,
                            unicast: true,
                            entries: vec![Entry::service(
                                entry_type::FIND_SERVICE,
                                0x7100,
                                1,
                                1,
                                1,
                                1,
                            )],
                            options: vec![sd_opt],
                        }
                        .encode(1)
                        .unwrap()
                        .encode()
                        .unwrap()
                    };
                    deliver_datagram(&mut machine, now, &mut sampler, bytes, attacker, local.ip());
                }
            }
            9 => {
                let len = 1 + usize::from(cursor.next_u8());
                let raw = cursor.take_slice(len).to_vec();
                let source = match cursor.next_u8() % 5 {
                    0..=3 => peers[usize::from(cursor.next_u8() % 4)].0,
                    _ => peer_addr(attacker_seq),
                };
                attacker_seq += 1;
                let dst = if cursor.next_u8() & 1 == 0 {
                    local.ip()
                } else {
                    multicast.ip()
                };
                deliver_datagram(&mut machine, now, &mut sampler, raw, source, dst);
            }
            10 => {
                // Exercise blocked/failed/duplicate transmit outcomes directly on SdMachine.
                if let Ok(Some(attempt)) = machine.prepare_transmit(now) {
                    let outcome = if cursor.next_u8() & 1 == 0 {
                        TransmitOutcome::WouldBlock
                    } else {
                        TransmitOutcome::Failed(TransmitErrorKind::NetworkUnreachable)
                    };
                    let _ = machine.complete_transmit(attempt.id, outcome, now);
                    assert_eq!(
                        machine
                            .complete_transmit(attempt.id, TransmitOutcome::Sent, now)
                            .unwrap(),
                        TransmitCommit::IgnoredStale
                    );
                } else if let Some(stale) = last_tx {
                    assert_eq!(
                        machine
                            .complete_transmit(stale, TransmitOutcome::Sent, now)
                            .unwrap(),
                        TransmitCommit::IgnoredStale
                    );
                }
            }
            11 => {
                // Exercise explicit association generation + consumer wanted readiness transitions.
                let svc = local_services[usize::from(cursor.next_u8() % 4)];
                let peer = peers[usize::from(cursor.next_u8() % 4)].0;
                let key = AssociationKey {
                    service: svc,
                    peer,
                    transport: ProviderTransport::Tcp,
                };
                if cursor.next_u8() & 1 == 0 {
                    assoc_gen_seq += 1;
                    machine.set_provider_association(key, Some(AssociationGeneration(assoc_gen_seq)));
                } else {
                    machine.set_provider_association(key, None);
                }
                let r_svc = remote_services[usize::from(cursor.next_u8() % 4)];
                let group = 1 + u16::from(cursor.next_u8() & 1);
                machine.set_wanted_readiness(r_svc, group, cursor.next_u8() & 1 == 0);
            }
            _ => {
                let delta = u64::from(cursor.next_u16() % 3000) + 1;
                clock.advance(MonoDuration::saturating_from_millis(delta));
                let _ = machine.tick(clock.now(), &mut sampler);
            }
        }

        // Drain events + outbound packets across bounded passes.
        for _ in 0..4 {
            while let Some(ev) = machine.next_event() {
                if let SdEvent::Available(remote) = ev {
                    known_remotes.insert(remote.key);
                }
            }
            let now = clock.now();
            let _ = machine.tick(now, &mut sampler);
            flush_and_verify_sessions(&mut machine, now, &mut expected_outbound, &mut last_tx);
            if machine.inspect(now).queued_events == 0 {
                break;
            }
        }

        let now = clock.now();
        let snap = machine.inspect(now);
        assert!(snap.peers <= max_objects);
        for &protected in &protected_peers {
            assert!(
                machine.has_peer(protected),
                "admitted active peer {protected} evicted under capacity pressure"
            );
        }
        assert_eq!(snap.expired_unreported_remotes, 0);
        assert_eq!(snap.expired_provided_subscriptions, 0);
        assert_eq!(snap.expired_active_wanted_subscriptions, 0);
    }

    // Final drain: withdraw local offers, forget queries, release all remote services,
    // and advance clock past maximum 24-bit finite TTL (`0xfffffe` seconds).
    for svc in local_offered {
        let _ = machine.withdraw(svc);
    }
    for svc in &local_services {
        let _ = machine.withdraw(*svc);
    }
    for q in tracked_queries {
        machine.forget_query(q);
    }
    for svc in remote_services.into_iter().chain(known_remotes) {
        let _ = machine.release_service(clock.now(), svc, &mut sampler);
    }
    for _ in 0..4 {
        clock.advance(MonoDuration::saturating_from_millis(20_000_000_000));
        let now = clock.now();
        let _ = machine.tick(now, &mut sampler);
        flush_and_verify_sessions(&mut machine, now, &mut expected_outbound, &mut last_tx);
        while machine.next_event().is_some() {}
    }

    for &protected in &protected_peers {
        assert!(machine.has_peer(protected));
    }
    let drained = machine.inspect(clock.now());
    assert_eq!(drained.active_offers, 0);
    assert_eq!(drained.withdrawing_offers, 0);
    assert_eq!(drained.active_remotes, 0);
    assert_eq!(drained.expired_unreported_remotes, 0);
    assert_eq!(drained.wanted_subscriptions, 0);
    assert_eq!(drained.active_wanted_subscriptions, 0);
    assert_eq!(drained.expired_active_wanted_subscriptions, 0);
    assert_eq!(drained.provided_subscriptions, 0);
    assert_eq!(drained.expired_provided_subscriptions, 0);
    assert_eq!(drained.delayed_actions, 0);
    assert_eq!(drained.scheduled_finds, 0);
    assert_eq!(drained.outbound_packets, 0);
});

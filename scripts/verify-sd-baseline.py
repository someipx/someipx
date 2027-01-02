#!/usr/bin/env python3
"""Repeatable Stage 0 SOME/IP-SD baseline-vs-candidate trace comparison.

Exports a clean temporary copy of a baseline git revision (default: 0a33f60)
with `git archive`, builds standalone off-tree harnesses against:
  1. the baseline `someipx-transport::discovery::DiscoveryEngine` simulated path, and
  2. the current workspace `someipx-protocol::sd::SdMachine`,
executes identical deterministic scenarios, and verifies byte-for-byte SHA-256
parity of wire bytes, session IDs, events, causal order, and resource snapshots.

No duplicate implementation is kept inside the repository tree.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

BASELINE_MAIN = r'''
use serde_json::{Value, json};
use someipx_transport::datagram::Datagram;
use someipx_transport::discovery::{DiscoveryEngine, Event, OfferConfig, ServiceKey};
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OfferTiming, OptionValue, Packet, entry_type, option_type};
use std::net::{IpAddr, SocketAddr};

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ipv4(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => unreachable!(),
    }
}

fn resources(engine: &DiscoveryEngine) -> Value {
    let snap = engine.inspect();
    let status = engine.status();
    json!({
        "peers": snap.peers,
        "peer_capacity_drops": snap.peer_capacity_drops,
        "pending_replies": status.pending_replies,
        "queued_packets": status.queued_packets,
        "active_offers": snap.active_offers,
        "withdrawing_offers": snap.withdrawing_offers,
        "active_remotes": snap.active_remotes,
        "wanted_subscriptions": snap.wanted_subscriptions,
        "active_wanted_subscriptions": snap.active_wanted_subscriptions,
        "provided_subscriptions": snap.provided_subscriptions,
        "delayed_actions": snap.delayed_actions,
        "scheduled_finds": snap.scheduled_finds,
        "mcast_next": snap.multicast_next_session,
        "mcast_reboot": snap.multicast_reboot,
    })
}

fn format_event(ev: &Event) -> Value {
    match ev {
        Event::Available(r) => json!({
            "kind": "Available",
            "svc": format!("{:04x}:{:04x}:{}", r.key.service, r.key.instance, r.key.major),
            "minor": r.minor,
            "peer": r.peer.to_string(),
            "multicast_offer": r.multicast_offer,
            "endpoints": r.endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        Event::Unavailable { key, peer, cause } => json!({
            "kind": "Unavailable",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "peer": peer.to_string(),
            "cause": format!("{cause:?}"),
        }),
        Event::PeerRestarted(peer) => json!({
            "kind": "PeerRestarted",
            "peer": peer.to_string(),
        }),
        Event::MulticastEndpoint { key, group, endpoint } => json!({
            "kind": "MulticastEndpoint",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "endpoint": endpoint.map(|e| e.to_string()),
        }),
        Event::Subscription { key, group, state } => json!({
            "kind": "Subscription",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "state": format!("{state:?}"),
        }),
        Event::Subscribed { registration, endpoints, initial } => json!({
            "kind": "Subscribed",
            "svc": format!("{:04x}:{:04x}:{}", registration.key.service, registration.key.instance, registration.key.major),
            "group": registration.group,
            "peer": registration.peer.to_string(),
            "counter": registration.counter,
            "initial": initial,
            "endpoints": endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        Event::InitialValueRetry { registration, endpoints } => json!({
            "kind": "InitialValueRetry",
            "svc": format!("{:04x}:{:04x}:{}", registration.key.service, registration.key.instance, registration.key.major),
            "group": registration.group,
            "peer": registration.peer.to_string(),
            "counter": registration.counter,
            "endpoints": endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        Event::Unsubscribed { key, group, peer } => json!({
            "kind": "Unsubscribed",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "peer": peer.to_string(),
        }),
    }
}

fn drain(scenario: &str, step: &mut usize, engine: &mut DiscoveryEngine, out: &mut Vec<String>) {
    while let Some((target, bytes)) = engine.pop_outbound() {
        let msg = Message::decode(&bytes, bytes.len().max(1400), Default::default()).unwrap();
        let _ = Packet::decode(&msg, 256, 256).unwrap();
        *step += 1;
        out.push(
            json!({
                "scenario": scenario,
                "step": *step,
                "t_ms": engine.clock_ms(),
                "type": "tx",
                "target": target.to_string(),
                "session": msg.session_id,
                "wire_hex": hex(&bytes),
                "resources": resources(engine),
            })
            .to_string(),
        );
    }
    while let Some(ev) = engine.next_event() {
        *step += 1;
        out.push(
            json!({
                "scenario": scenario,
                "step": *step,
                "t_ms": engine.clock_ms(),
                "type": "event",
                "event": format_event(&ev),
                "resources": resources(engine),
            })
            .to_string(),
        );
    }
}

fn main() {
    let mut lines = Vec::new();
    let local: SocketAddr = "10.20.0.1:30490".parse().unwrap();
    let multicast: SocketAddr = "239.255.43.91:30490".parse().unwrap();

    // Scenario 1: Offer phases (Initial Wait -> Repetition -> Main Phase half-cycle + cyclic_ms = 0).
    {
        let sc = "offer_phases_half_cycle_and_cyclic_zero";
        let mut step = 0;
        let finder_a: SocketAddr = "10.21.0.1:30490".parse().unwrap();
        let finder_b: SocketAddr = "10.21.0.2:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x2100, instance: 1, major: 1 };
        let mut engine = DiscoveryEngine::simulated(local, multicast, 128, 0x1001).unwrap();
        engine
            .provide(
                svc,
                4,
                10,
                vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 80,
                        repetition_base_ms: 60,
                        repetitions: 2,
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
            entries: vec![Entry::service(entry_type::FIND_SERVICE, svc.service, svc.instance, svc.major, 4, 1)],
            options: vec![],
        };
        engine.advance_clock(40).unwrap();
        engine.inject_datagram(Datagram {
            bytes: find.encode(1).unwrap().encode().unwrap(),
            source: finder_a,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.advance_clock(39).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(1).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(60).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(120).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.advance_clock(499).unwrap();
        engine.inject_datagram(Datagram {
            bytes: find.encode(2).unwrap().encode().unwrap(),
            source: finder_a,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.advance_clock(500).unwrap();
        engine.inject_datagram(Datagram {
            bytes: find.encode(1).unwrap().encode().unwrap(),
            source: finder_b,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.advance_clock(480).unwrap();
        engine.inject_datagram(Datagram {
            bytes: find.encode(2).unwrap().encode().unwrap(),
            source: finder_b,
            destination: multicast.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(20).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.withdraw(svc).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine
            .provide(
                svc,
                4,
                someipx_wire::sd::MAX_TTL,
                vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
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
        engine.advance_clock(10).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(20).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(500_000).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.inject_datagram(Datagram {
            bytes: find.encode(3).unwrap().encode().unwrap(),
            source: finder_b,
            destination: multicast.ip(),
            interface: 0,
        }).unwrap();
        engine.advance_clock(0).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
    }

    // Scenario 2: Subscribe retries, exhaustion, late ACK, expiry, StopSubscribe + resubscribe, reboot recovery.
    {
        let sc = "subscribe_retries_late_ack_unsubscribe_resubscribe_reboot";
        let mut step = 0;
        let provider: SocketAddr = "10.21.0.25:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x4100, instance: 1, major: 1 };
        let mut engine = DiscoveryEngine::simulated(local, multicast, 64, 0x4630).unwrap();
        engine.configure_retry(200, 3).unwrap();
        engine.find(svc.service, svc.instance, svc.major, 0).unwrap();
        let make_offer = |ttl: u32, reboot: bool| {
            let mut e = Entry::service(entry_type::OFFER_SERVICE, svc.service, svc.instance, svc.major, 0, ttl);
            e.first_count = 1;
            Packet {
                reboot,
                unicast: true,
                entries: vec![e],
                options: vec![OptionValue::ipv4(ipv4(provider), 30700, false, false)],
            }
        };
        engine.inject_datagram(Datagram {
            bytes: make_offer(5, true).encode(1).unwrap().encode().unwrap(),
            source: provider,
            destination: multicast.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.subscribe(svc, 1, 2, 3, vec![OptionValue::ipv4(ipv4(local), 30800, false, false)]).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        for _ in 0..3 {
            engine.advance_clock(200).unwrap();
            drain(sc, &mut step, &mut engine, &mut lines);
        }
        engine.advance_clock(1000).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        let make_ack = |counter: u8, ttl: u32| Packet {
            reboot: true,
            unicast: true,
            entries: vec![Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, svc.service, svc.instance, svc.major, 1, counter, ttl).unwrap()],
            options: vec![],
        };
        engine.inject_datagram(Datagram {
            bytes: make_ack(2, 2).encode(1).unwrap().encode().unwrap(),
            source: provider,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.advance_clock(2000).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.request_initial_value(svc, 1).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.inject_datagram(Datagram {
            bytes: make_offer(10, true).encode(2).unwrap().encode().unwrap(),
            source: provider,
            destination: multicast.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.unsubscribe(svc, 1).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.subscribe(svc, 1, 3, 4, vec![OptionValue::ipv4(ipv4(local), 30801, false, false)]).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.inject_datagram(Datagram {
            bytes: make_ack(3, 4).encode(2).unwrap().encode().unwrap(),
            source: provider,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
        engine.inject_datagram(Datagram {
            bytes: make_offer(10, true).encode(1).unwrap().encode().unwrap(),
            source: provider,
            destination: multicast.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
    }

    // Scenario 3: Provider subscriptions, static override, multicast threshold, SD Endpoint option & capacity drops.
    {
        let sc = "provider_static_override_multicast_and_capacity";
        let mut step = 0;
        let peer_a: SocketAddr = "10.21.1.1:30490".parse().unwrap();
        let peer_b: SocketAddr = "10.21.1.2:30490".parse().unwrap();
        let peer_c: SocketAddr = "10.21.1.3:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x5100, instance: 1, major: 1 };
        let mut engine = DiscoveryEngine::simulated(local, multicast, 2, 0x5100).unwrap();
        engine.provide(
            svc,
            1,
            10,
            vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming { initial_ms: 0, repetition_base_ms: 100, repetitions: 0, cyclic_ms: 5000 },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        ).unwrap();
        engine.set_multicast(svc, 1, "239.255.44.1:30600".parse().unwrap(), 2).unwrap();
        engine.configure_static_subscribers([(svc, 1, peer_a, 11)]);
        engine.advance_clock(0).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        let make_sub = |peer: SocketAddr, port: u16, ttl: u32| {
            let mut e = Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, svc.service, svc.instance, svc.major, 1, 3, ttl).unwrap();
            e.first_count = 1;
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![e],
                options: vec![OptionValue::ipv4(ipv4(peer), port, false, false)],
            }
        };
        engine.inject_datagram(Datagram {
            bytes: make_sub(peer_a, 31001, 3).encode(1).unwrap().encode().unwrap(),
            source: peer_a,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        assert!(!engine.static_subscriber_active(svc, 1, peer_a));
        drain(sc, &mut step, &mut engine, &mut lines);

        let mut sd_opt = OptionValue::ipv4(ipv4(peer_b), peer_b.port(), false, false);
        sd_opt.kind = option_type::IPV4_SD_ENDPOINT;
        let mut sub_b = make_sub(peer_b, 31002, 3);
        sub_b.entries[0].first_option = 1;
        sub_b.options.insert(0, sd_opt);
        engine.inject_datagram(Datagram {
            bytes: sub_b.encode(1).unwrap().encode().unwrap(),
            source: peer_b,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.inject_datagram(Datagram {
            bytes: make_sub(peer_c, 31003, 3).encode(1).unwrap().encode().unwrap(),
            source: peer_c,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.inject_datagram(Datagram {
            bytes: make_sub(peer_a, 31001, 0).encode(2).unwrap().encode().unwrap(),
            source: peer_a,
            destination: local.ip(),
            interface: 0,
        }).unwrap();
        assert!(!engine.static_subscriber_active(svc, 1, peer_a));
        drain(sc, &mut step, &mut engine, &mut lines);

        engine.advance_clock(3000).unwrap();
        drain(sc, &mut step, &mut engine, &mut lines);
    }

    for line in lines {
        println!("{line}");
    }
}
'''

CANDIDATE_MAIN = r'''
use serde_json::{Value, json};
use someipx_protocol::id::ServiceKey;
use someipx_protocol::sd::{
    DelaySampler, OfferConfig, OfferTiming, SdDatagram, SdError, SdEvent, SdMachine,
    TransmitCommit, TransmitOutcome,
};
use someipx_protocol::time::{MonoDuration, MonoTime};
use someipx_sim::{Prng, VirtualClock};
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::net::{IpAddr, SocketAddr};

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

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ipv4(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets(),
        IpAddr::V6(_) => unreachable!(),
    }
}

fn resources(machine: &SdMachine, now: MonoTime) -> Value {
    let snap = machine.inspect(now);
    let status = machine.status();
    json!({
        "peers": snap.peers,
        "peer_capacity_drops": snap.peer_capacity_drops,
        "pending_replies": status.pending_replies,
        "queued_packets": status.queued_packets,
        "active_offers": snap.active_offers,
        "withdrawing_offers": snap.withdrawing_offers,
        "active_remotes": snap.active_remotes,
        "wanted_subscriptions": snap.wanted_subscriptions,
        "active_wanted_subscriptions": snap.active_wanted_subscriptions,
        "provided_subscriptions": snap.provided_subscriptions,
        "delayed_actions": snap.delayed_actions,
        "scheduled_finds": snap.scheduled_finds,
        "mcast_next": snap.multicast_next_session,
        "mcast_reboot": snap.multicast_reboot,
    })
}

fn format_event(ev: &SdEvent) -> Value {
    match ev {
        SdEvent::Available(r) => json!({
            "kind": "Available",
            "svc": format!("{:04x}:{:04x}:{}", r.key.service, r.key.instance, r.key.major),
            "minor": r.minor,
            "peer": r.peer.to_string(),
            "multicast_offer": r.multicast_offer,
            "endpoints": r.endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        SdEvent::Unavailable { key, peer, cause } => json!({
            "kind": "Unavailable",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "peer": peer.to_string(),
            "cause": format!("{cause:?}"),
        }),
        SdEvent::PeerRestarted(peer) => json!({
            "kind": "PeerRestarted",
            "peer": peer.to_string(),
        }),
        SdEvent::MulticastEndpoint { key, group, endpoint, .. } => json!({
            "kind": "MulticastEndpoint",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "endpoint": endpoint.map(|e| e.to_string()),
        }),
        SdEvent::Subscription { key, group, state, .. } => json!({
            "kind": "Subscription",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "state": format!("{state:?}"),
        }),
        SdEvent::Subscribed { registration, endpoints, initial } => json!({
            "kind": "Subscribed",
            "svc": format!("{:04x}:{:04x}:{}", registration.key.service, registration.key.instance, registration.key.major),
            "group": registration.group,
            "peer": registration.peer.to_string(),
            "counter": registration.counter,
            "initial": initial,
            "endpoints": endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        SdEvent::InitialValueRetry { registration, endpoints } => json!({
            "kind": "InitialValueRetry",
            "svc": format!("{:04x}:{:04x}:{}", registration.key.service, registration.key.instance, registration.key.major),
            "group": registration.group,
            "peer": registration.peer.to_string(),
            "counter": registration.counter,
            "endpoints": endpoints.iter().map(|o| format!("{:02x}:{}", o.kind, hex(&o.data))).collect::<Vec<_>>(),
        }),
        SdEvent::Unsubscribed { key, group, peer } => json!({
            "kind": "Unsubscribed",
            "svc": format!("{:04x}:{:04x}:{}", key.service, key.instance, key.major),
            "group": group,
            "peer": peer.to_string(),
        }),
    }
}

struct SimNode {
    machine: SdMachine,
    clock: VirtualClock,
    sampler: SimSampler,
}

impl SimNode {
    fn new(local: SocketAddr, multicast: SocketAddr, max_objects: usize, seed: u64) -> Self {
        Self {
            machine: SdMachine::new(local, multicast, 0, max_objects).unwrap(),
            clock: VirtualClock::new(),
            sampler: SimSampler(Prng::new(seed)),
        }
    }

    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn clock_ms(&self) -> u64 {
        self.clock.now().as_micros() / 1000
    }

    fn flush_to(&mut self, out: &mut Vec<(SocketAddr, Vec<u8>, u64, Value)>) {
        let now = self.now();
        loop {
            let mut captured = None;
            let Some(commit) = self
                .machine
                .flush_next(now, |target, bytes| {
                    captured = Some((target, bytes.to_vec()));
                    TransmitOutcome::Sent
                })
                .unwrap()
            else {
                break;
            };
            assert_eq!(commit, TransmitCommit::Sent);
            let (target, bytes) = captured.unwrap();
            out.push((target, bytes, self.clock_ms(), resources(&self.machine, now)));
        }
    }

    fn advance_clock(&mut self, delta_ms: u64, out: &mut Vec<(SocketAddr, Vec<u8>, u64, Value)>) {
        self.clock
            .advance(MonoDuration::from_millis(delta_ms).unwrap());
        let now = self.now();
        self.machine.tick(now, &mut self.sampler).unwrap();
        self.flush_to(out);
    }

    fn inject_datagram(
        &mut self,
        bytes: Vec<u8>,
        source: SocketAddr,
        destination: IpAddr,
        out: &mut Vec<(SocketAddr, Vec<u8>, u64, Value)>,
    ) {
        let now = self.now();
        let parsed = self.machine.parse_datagram(&SdDatagram {
            bytes,
            source,
            destination,
            interface: 0,
        });
        for item in parsed {
            let msg = item.unwrap();
            self.machine
                .apply_message(now, msg, &mut self.sampler)
                .unwrap();
        }
        self.flush_to(out);
    }
}

fn drain(
    scenario: &str,
    step: &mut usize,
    node: &mut SimNode,
    sent: &mut Vec<(SocketAddr, Vec<u8>, u64, Value)>,
    out: &mut Vec<String>,
) {
    node.flush_to(sent);
    for (target, bytes, t_ms, res) in sent.drain(..) {
        let msg = Message::decode(&bytes, bytes.len().max(1400), Default::default()).unwrap();
        let _ = Packet::decode(&msg, 256, 256).unwrap();
        *step += 1;
        out.push(
            json!({
                "scenario": scenario,
                "step": *step,
                "t_ms": t_ms,
                "type": "tx",
                "target": target.to_string(),
                "session": msg.session_id,
                "wire_hex": hex(&bytes),
                "resources": res,
            })
            .to_string(),
        );
    }
    while let Some(ev) = node.machine.next_event() {
        *step += 1;
        out.push(
            json!({
                "scenario": scenario,
                "step": *step,
                "t_ms": node.clock_ms(),
                "type": "event",
                "event": format_event(&ev),
                "resources": resources(&node.machine, node.now()),
            })
            .to_string(),
        );
    }
}

fn main() {
    let mut lines = Vec::new();
    let local: SocketAddr = "10.20.0.1:30490".parse().unwrap();
    let multicast: SocketAddr = "239.255.43.91:30490".parse().unwrap();

    // Scenario 1: Offer phases (Initial Wait -> Repetition -> Main Phase half-cycle + cyclic_ms = 0).
    {
        let sc = "offer_phases_half_cycle_and_cyclic_zero";
        let mut step = 0;
        let mut sent = Vec::new();
        let finder_a: SocketAddr = "10.21.0.1:30490".parse().unwrap();
        let finder_b: SocketAddr = "10.21.0.2:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x2100, instance: 1, major: 1 };
        let mut node = SimNode::new(local, multicast, 128, 0x1001);
        let now = node.now();
        node.machine
            .provide(
                now,
                svc,
                4,
                10,
                vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 80,
                        repetition_base_ms: 60,
                        repetitions: 2,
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
            entries: vec![Entry::service(entry_type::FIND_SERVICE, svc.service, svc.instance, svc.major, 4, 1)],
            options: vec![],
        };
        node.advance_clock(40, &mut sent);
        node.inject_datagram(
            find.encode(1).unwrap().encode().unwrap(),
            finder_a,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.advance_clock(39, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(1, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(60, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(120, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.advance_clock(499, &mut sent);
        node.inject_datagram(
            find.encode(2).unwrap().encode().unwrap(),
            finder_a,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.advance_clock(500, &mut sent);
        node.inject_datagram(
            find.encode(1).unwrap().encode().unwrap(),
            finder_b,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.advance_clock(480, &mut sent);
        node.inject_datagram(
            find.encode(2).unwrap().encode().unwrap(),
            finder_b,
            multicast.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(20, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.machine.withdraw(svc).unwrap();
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let now = node.now();
        node.machine
            .provide(
                now,
                svc,
                4,
                someipx_wire::sd::MAX_TTL,
                vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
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
        node.advance_clock(10, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(20, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(500_000, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.inject_datagram(
            find.encode(3).unwrap().encode().unwrap(),
            finder_b,
            multicast.ip(),
            &mut sent,
        );
        node.advance_clock(0, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
    }

    // Scenario 2: Subscribe retries, exhaustion, late ACK, expiry, StopSubscribe + resubscribe, reboot recovery.
    {
        let sc = "subscribe_retries_late_ack_unsubscribe_resubscribe_reboot";
        let mut step = 0;
        let mut sent = Vec::new();
        let provider: SocketAddr = "10.21.0.25:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x4100, instance: 1, major: 1 };
        let mut node = SimNode::new(local, multicast, 64, 0x4630);
        node.machine.configure_retry(200, 3).unwrap();
        let now = node.now();
        node.machine
            .find(now, svc.service, svc.instance, svc.major, 0, &mut node.sampler)
            .unwrap();
        let make_offer = |ttl: u32, reboot: bool| {
            let mut e = Entry::service(entry_type::OFFER_SERVICE, svc.service, svc.instance, svc.major, 0, ttl);
            e.first_count = 1;
            Packet {
                reboot,
                unicast: true,
                entries: vec![e],
                options: vec![OptionValue::ipv4(ipv4(provider), 30700, false, false)],
            }
        };
        node.inject_datagram(
            make_offer(5, true).encode(1).unwrap().encode().unwrap(),
            provider,
            multicast.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let now = node.now();
        node.machine
            .subscribe(
                now,
                svc,
                1,
                2,
                3,
                vec![OptionValue::ipv4(ipv4(local), 30800, false, false)],
                true,
                &mut node.sampler,
            )
            .unwrap();
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        for _ in 0..3 {
            node.advance_clock(200, &mut sent);
            drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        }
        node.advance_clock(1000, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let make_ack = |counter: u8, ttl: u32| Packet {
            reboot: true,
            unicast: true,
            entries: vec![Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, svc.service, svc.instance, svc.major, 1, counter, ttl).unwrap()],
            options: vec![],
        };
        node.inject_datagram(
            make_ack(2, 2).encode(1).unwrap().encode().unwrap(),
            provider,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.advance_clock(2000, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let now = node.now();
        node.machine.request_initial_value(now, svc, 1).unwrap();
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.inject_datagram(
            make_offer(10, true).encode(2).unwrap().encode().unwrap(),
            provider,
            multicast.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let now = node.now();
        node.machine.unsubscribe(now, svc, 1).unwrap();
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        let now = node.now();
        node.machine
            .subscribe(
                now,
                svc,
                1,
                3,
                4,
                vec![OptionValue::ipv4(ipv4(local), 30801, false, false)],
                true,
                &mut node.sampler,
            )
            .unwrap();
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.inject_datagram(
            make_ack(3, 4).encode(2).unwrap().encode().unwrap(),
            provider,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
        node.inject_datagram(
            make_offer(10, true).encode(1).unwrap().encode().unwrap(),
            provider,
            multicast.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
    }

    // Scenario 3: Provider subscriptions, static override, multicast threshold, SD Endpoint option & capacity drops.
    {
        let sc = "provider_static_override_multicast_and_capacity";
        let mut step = 0;
        let mut sent = Vec::new();
        let peer_a: SocketAddr = "10.21.1.1:30490".parse().unwrap();
        let peer_b: SocketAddr = "10.21.1.2:30490".parse().unwrap();
        let peer_c: SocketAddr = "10.21.1.3:30490".parse().unwrap();
        let svc = ServiceKey { service: 0x5100, instance: 1, major: 1 };
        let mut node = SimNode::new(local, multicast, 2, 0x5100);
        let now = node.now();
        node.machine
            .provide(
                now,
                svc,
                1,
                10,
                vec![OptionValue::ipv4(ipv4(local), 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming { initial_ms: 0, repetition_base_ms: 100, repetitions: 0, cyclic_ms: 5000 },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
        node.machine
            .set_multicast(svc, 1, "239.255.44.1:30600".parse().unwrap(), 2)
            .unwrap();
        let now = node.now();
        node.machine
            .configure_static_subscribers(now, [(svc, 1, peer_a, 11)]);
        node.advance_clock(0, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        let make_sub = |peer: SocketAddr, port: u16, ttl: u32| {
            let mut e = Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, svc.service, svc.instance, svc.major, 1, 3, ttl).unwrap();
            e.first_count = 1;
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![e],
                options: vec![OptionValue::ipv4(ipv4(peer), port, false, false)],
            }
        };
        node.inject_datagram(
            make_sub(peer_a, 31001, 3).encode(1).unwrap().encode().unwrap(),
            peer_a,
            local.ip(),
            &mut sent,
        );
        assert!(!node.machine.static_subscriber_active(svc, 1, peer_a));
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        let mut sd_opt = OptionValue::ipv4(ipv4(peer_b), peer_b.port(), false, false);
        sd_opt.kind = option_type::IPV4_SD_ENDPOINT;
        let mut sub_b = make_sub(peer_b, 31002, 3);
        sub_b.entries[0].first_option = 1;
        sub_b.options.insert(0, sd_opt);
        node.inject_datagram(
            sub_b.encode(1).unwrap().encode().unwrap(),
            peer_b,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.inject_datagram(
            make_sub(peer_c, 31003, 3).encode(1).unwrap().encode().unwrap(),
            peer_c,
            local.ip(),
            &mut sent,
        );
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.inject_datagram(
            make_sub(peer_a, 31001, 0).encode(2).unwrap().encode().unwrap(),
            peer_a,
            local.ip(),
            &mut sent,
        );
        assert!(!node.machine.static_subscriber_active(svc, 1, peer_a));
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);

        node.advance_clock(3000, &mut sent);
        drain(sc, &mut step, &mut node, &mut sent, &mut lines);
    }

    for line in lines {
        println!("{line}");
    }
}
'''


def run_capture(crate_dir: Path, target_dir: Path, label: str) -> str:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    proc = subprocess.run(
        ["cargo", "run", "--quiet", "--offline", "--manifest-path", str(crate_dir / "Cargo.toml")],
        cwd=crate_dir,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        sys.stderr.write(f"FAIL: {label} harness failed (exit={proc.returncode})\n{proc.stderr}\n")
        raise SystemExit(proc.returncode)
    return proc.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--baseline",
        default="0a33f60",
        help="Git revision providing the pre-extraction DiscoveryEngine baseline (default: 0a33f60)",
    )
    parser.add_argument(
        "--keep-dir",
        action="store_true",
        help="Keep the temporary comparison workspace and trace files for inspection",
    )
    args = parser.parse_args()

    resolved_baseline = subprocess.check_output(
        ["git", "rev-parse", "--verify", args.baseline],
        cwd=ROOT,
        text=True,
    ).strip()

    tmp_path = Path(tempfile.mkdtemp(prefix="someipx-sd-baseline-"))
    try:
        baseline_tree = tmp_path / "baseline_src"
        baseline_tree.mkdir()
        archive = subprocess.Popen(
            ["git", "archive", resolved_baseline, "Cargo.lock", "crates/wire", "crates/config", "crates/platform", "crates/transport", "crates/observability"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
        )
        untar = subprocess.Popen(["tar", "-x", "-C", str(baseline_tree)], stdin=archive.stdout)
        assert archive.stdout is not None
        archive.stdout.close()
        if untar.wait() != 0 or archive.wait() != 0:
            sys.stderr.write("FAIL: could not export baseline revision with git archive\n")
            return 1

        baseline_harness = tmp_path / "baseline_harness"
        (baseline_harness / "src").mkdir(parents=True)
        (baseline_harness / "Cargo.toml").write_text(
            f"""[package]
name = "sd-baseline-capture"
version = "0.0.0"
edition = "2024"

[dependencies]
serde_json = "1"
someipx-transport = {{ path = "{baseline_tree / 'crates/transport'}" }}
someipx-wire = {{ path = "{baseline_tree / 'crates/wire'}" }}
"""
        )
        shutil.copy(baseline_tree / "Cargo.lock", baseline_harness / "Cargo.lock")
        (baseline_harness / "src/main.rs").write_text(BASELINE_MAIN.lstrip())

        candidate_harness = tmp_path / "candidate_harness"
        (candidate_harness / "src").mkdir(parents=True)
        (candidate_harness / "Cargo.toml").write_text(
            f"""[package]
name = "sd-candidate-capture"
version = "0.0.0"
edition = "2024"

[dependencies]
serde_json = "1"
someipx-protocol = {{ path = "{ROOT / 'crates/protocol'}" }}
someipx-sim = {{ path = "{ROOT / 'crates/sim'}" }}
someipx-wire = {{ path = "{ROOT / 'crates/wire'}" }}
"""
        )
        shutil.copy(ROOT / "Cargo.lock", candidate_harness / "Cargo.lock")
        (candidate_harness / "src/main.rs").write_text(CANDIDATE_MAIN.lstrip())

        target_dir = tmp_path / "target"
        baseline_trace = run_capture(baseline_harness, target_dir, f"baseline ({resolved_baseline[:7]})")
        candidate_trace = run_capture(candidate_harness, target_dir, "candidate (working tree)")

        (tmp_path / "baseline.jsonl").write_text(baseline_trace)
        (tmp_path / "candidate.jsonl").write_text(candidate_trace)

        base_sha = hashlib.sha256(baseline_trace.encode("utf-8")).hexdigest()
        cand_sha = hashlib.sha256(candidate_trace.encode("utf-8")).hexdigest()
        base_lines = baseline_trace.splitlines()
        cand_lines = candidate_trace.splitlines()

        print(f"baseline  ({resolved_baseline[:7]}): {len(base_lines)} records sha256={base_sha}")
        print(f"candidate (worktree): {len(cand_lines)} records sha256={cand_sha}")
        if args.keep_dir:
            print(f"artifacts kept at: {tmp_path}")

        if baseline_trace != candidate_trace:
            diff = difflib.unified_diff(
                base_lines,
                cand_lines,
                fromfile=f"baseline-{resolved_baseline[:7]}.jsonl",
                tofile="candidate-worktree.jsonl",
                lineterm="",
            )
            for line in list(diff)[:80]:
                print(line, file=sys.stderr)
            return 1

        print("PASS: Stage 0 SOME/IP-SD baseline and candidate traces are byte-for-byte identical")
        return 0
    finally:
        if not args.keep_dir:
            shutil.rmtree(tmp_path, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

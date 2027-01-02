//! Pure offline unit and interleaving tests for [`SdMachine`].
//!
//! Runs with zero real OS sockets, zero sleeps, zero Tokio drivers, and zero
//! system clock calls. Every transmission attempt, blockage, failure, and
//! completion is driven explicitly via `flush_next`.

mod lifecycle_and_isolation_tests;
mod session_and_ack_tests;

use super::*;
use crate::id::ServiceKey;
use crate::time::MonoTime;
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
use std::net::{IpAddr, SocketAddr};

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

#[derive(Debug, PartialEq, Eq)]
struct SentDatagram {
    target: SocketAddr,
    session_id: u16,
    reboot: bool,
    bytes: Vec<u8>,
}

fn flush_one(
    machine: &mut SdMachine,
    now: MonoTime,
    outcome: TransmitOutcome,
) -> Result<Option<(SentDatagram, TransmitCommit)>, SdError> {
    let mut captured: Option<(SocketAddr, Vec<u8>)> = None;
    let Some(commit) = machine.flush_next(now, |target, bytes| {
        captured = Some((target, bytes.to_vec()));
        outcome
    })?
    else {
        return Ok(None);
    };
    let (target, bytes) = captured.unwrap();
    let (msg, pkt) = decode_wire(&bytes);
    Ok(Some((
        SentDatagram {
            target,
            session_id: msg.session_id,
            reboot: pkt.reboot,
            bytes,
        },
        commit,
    )))
}

fn flush_all(machine: &mut SdMachine, now: MonoTime) -> Vec<(SentDatagram, Message, Packet)> {
    let mut out = Vec::new();
    while let Some((sent, commit)) = flush_one(machine, now, TransmitOutcome::Sent).unwrap() {
        assert_eq!(commit, TransmitCommit::Sent);
        let (msg, pkt) = decode_wire(&sent.bytes);
        out.push((sent, msg, pkt));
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
) -> Result<Vec<(SentDatagram, Message, Packet)>, SdError> {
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

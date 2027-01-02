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

mod capacity_assault_tests;
mod protocol_edge_tests;
mod seeded_simulation;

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

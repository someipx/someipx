//! Pure offline protocol conformance tests migrated from the transport layer.
//!
//! Exercises AUTOSAR Foundation R24-11 SOME/IP-SD edge cases directly on
//! [`SdMachine`] with explicit [`MonoTime`] and [`DelaySampler`] inputs — zero
//! OS sockets, zero sleeps, and zero wall-clock jitter.

mod capacity_and_validation_tests;
mod discovery_and_delay_tests;
mod multicast_and_scheduling_tests;
mod policy_and_withdrawal_tests;
mod reply_queue_and_pre_ack_tests;

use super::*;
use crate::id::ServiceKey;
use crate::time::{MonoDuration, MonoTime};
use someipx_sim::Prng;
use someipx_wire::Message;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type};
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};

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
            let outcome = self
                .outcomes
                .front()
                .copied()
                .unwrap_or(TransmitOutcome::Sent);
            let mut sent_packet = None;
            let Some(commit) = self.m.flush_next(self.now, |target, bytes| {
                let actual = self.outcomes.pop_front().unwrap_or(TransmitOutcome::Sent);
                if actual == TransmitOutcome::Sent {
                    sent_packet = Some((target, bytes.to_vec()));
                }
                actual
            })?
            else {
                break;
            };
            match outcome {
                TransmitOutcome::Sent => {
                    assert_eq!(commit, TransmitCommit::Sent);
                    self.sent.push_back(sent_packet.unwrap());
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

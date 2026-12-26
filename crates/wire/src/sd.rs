//! SOME/IP-SD R24-11 bounded entries/options codec and deterministic timing helpers.
use crate::protocol::{ip_protocol, message_type, return_code};
use crate::{Error, Message};

/// TTL zero changes Offer/Subscribe into their stop forms; these share type codes.
pub mod entry_type {
    pub const FIND_SERVICE: u8 = 0x00;
    pub const OFFER_SERVICE: u8 = 0x01;
    pub const SUBSCRIBE_EVENTGROUP: u8 = 0x06;
    pub const SUBSCRIBE_EVENTGROUP_ACK: u8 = 0x07;
}
pub mod option_type {
    pub const CONFIGURATION: u8 = 0x01;
    pub const IPV4_ENDPOINT: u8 = 0x04;
    pub const IPV6_ENDPOINT: u8 = 0x06;
    pub const IPV4_MULTICAST: u8 = 0x14;
    pub const IPV6_MULTICAST: u8 = 0x16;
    pub const IPV4_SD_ENDPOINT: u8 = 0x24;
    pub const IPV6_SD_ENDPOINT: u8 = 0x26;
}
pub const SERVICE_ID: u16 = 0xffff;
pub const METHOD_ID: u16 = 0x8100;
pub const INTERFACE_VERSION: u8 = 1;
pub const REBOOT_FLAG: u8 = 0x80;
pub const UNICAST_FLAG: u8 = 0x40;
pub const ENTRY_BYTES: usize = 16;
pub const MAX_TTL: u32 = 0xffffff;
/// Find TTL is ignored by receivers (R24-11 SD §5.1.2.5.1).
/// A positive placeholder lets Wireshark classify Find instead of its TTL=0 stop table.
/// This is not a lease and has no timer/configuration semantics.
pub const FIND_TTL_PLACEHOLDER: u32 = 1;
/// Outbound SD payload budget, excluding the SOME/IP header; split Entry arrays to fit.
pub const MAX_PAYLOAD_BYTES: usize = 1400;
const OPTION_INDEX_CAPACITY: usize = u8::MAX as usize + 1;
pub const OPTION_COUNT_MASK: u8 = 0x0f;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: u8,
    pub first_option: u8,
    pub second_option: u8,
    pub first_count: u8,
    pub second_count: u8,
    pub service: u16,
    pub instance: u16,
    pub major: u8,
    pub ttl: u32,
    pub tail: [u8; 4],
}
impl Entry {
    pub fn service(kind: u8, service: u16, instance: u16, major: u8, minor: u32, ttl: u32) -> Self {
        Self {
            kind,
            first_option: 0,
            second_option: 0,
            first_count: 0,
            second_count: 0,
            service,
            instance,
            major,
            ttl,
            tail: minor.to_be_bytes(),
        }
    }
    pub fn eventgroup(
        kind: u8,
        service: u16,
        instance: u16,
        major: u8,
        group: u16,
        counter: u8,
        ttl: u32,
    ) -> Result<Self, Error> {
        if counter > OPTION_COUNT_MASK {
            return Err(Error::InvalidOption);
        }
        let mut e = Self::service(kind, service, instance, major, 0, ttl);
        e.tail = [0, counter, (group >> 8) as u8, group as u8];
        Ok(e)
    }
    pub fn group(&self) -> u16 {
        u16::from_be_bytes([self.tail[2], self.tail[3]])
    }
    pub fn counter(&self) -> u8 {
        self.tail[1] & OPTION_COUNT_MASK
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionValue {
    pub kind: u8,
    pub data: Vec<u8>,
}
/// One DNS-TXT-style configuration item. A missing value and an empty value
/// have different meanings; repeated keys retain their original order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigurationItem<'a> {
    pub key: &'a str,
    pub value: Option<&'a [u8]>,
}
// PRS_SOMEIPSD_00275: these constructors emit required Endpoint/Multicast
// Options with discardable=0. No discardable extension Options are emitted.
impl OptionValue {
    /// PRS_SOMEIPSD_00276..00287: decode the length-prefixed configuration
    /// strings without merging duplicate keys or assuming values are text.
    pub fn configuration_items(&self) -> Result<Vec<ConfigurationItem<'_>>, Error> {
        if self.kind != option_type::CONFIGURATION || self.data.len() < 2 {
            return Err(Error::InvalidOption);
        }
        let mut items = Vec::new();
        let mut remaining = &self.data[1..];
        loop {
            let (&length, rest) = remaining.split_first().ok_or(Error::InvalidOption)?;
            if length == 0 {
                return if rest.is_empty() {
                    Ok(items)
                } else {
                    Err(Error::InvalidOption)
                };
            }
            let text = rest
                .get(..usize::from(length))
                .ok_or(Error::InvalidOption)?;
            remaining = &rest[usize::from(length)..];
            let separator = text.iter().position(|byte| *byte == b'=');
            let key = &text[..separator.unwrap_or(text.len())];
            if key.is_empty()
                || !key.iter().all(|byte| (0x20..=0x7e).contains(byte))
                || key.iter().all(u8::is_ascii_whitespace)
            {
                return Err(Error::InvalidOption);
            }
            items.push(ConfigurationItem {
                key: std::str::from_utf8(key).map_err(|_| Error::InvalidOption)?,
                value: separator.map(|at| &text[at + 1..]),
            });
        }
    }
    pub fn ipv4(address: [u8; 4], port: u16, tcp: bool, multicast: bool) -> Self {
        let mut data = vec![0];
        data.extend(address);
        data.extend([
            0,
            if tcp {
                ip_protocol::TCP
            } else {
                ip_protocol::UDP
            },
        ]);
        data.extend(port.to_be_bytes());
        Self {
            kind: if multicast {
                option_type::IPV4_MULTICAST
            } else {
                option_type::IPV4_ENDPOINT
            },
            data,
        }
    }
    pub fn ip(address: std::net::IpAddr, port: u16, tcp: bool, multicast: bool) -> Self {
        match address {
            std::net::IpAddr::V4(ip) => Self::ipv4(ip.octets(), port, tcp, multicast),
            std::net::IpAddr::V6(ip) => {
                let mut data = vec![0];
                data.extend(ip.octets());
                data.extend([
                    0,
                    if tcp {
                        ip_protocol::TCP
                    } else {
                        ip_protocol::UDP
                    },
                ]);
                data.extend(port.to_be_bytes());
                Self {
                    kind: if multicast {
                        option_type::IPV6_MULTICAST
                    } else {
                        option_type::IPV6_ENDPOINT
                    },
                    data,
                }
            }
        }
    }
    pub fn endpoint(&self) -> Result<(std::net::IpAddr, u16, u8), Error> {
        match self.kind {
            option_type::IPV4_ENDPOINT
            | option_type::IPV4_MULTICAST
            | option_type::IPV4_SD_ENDPOINT => self
                .ipv4_endpoint()
                .map(|(ip, p, t)| (std::net::Ipv4Addr::from(ip).into(), p, t)),
            option_type::IPV6_ENDPOINT
            | option_type::IPV6_MULTICAST
            | option_type::IPV6_SD_ENDPOINT
                if self.data.len() == 21 =>
            {
                Ok((
                    std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&self.data[1..17]).unwrap())
                        .into(),
                    u16::from_be_bytes([self.data[19], self.data[20]]),
                    self.data[18],
                ))
            }
            _ => Err(Error::InvalidOption),
        }
    }
    pub fn ipv4_endpoint(&self) -> Result<([u8; 4], u16, u8), Error> {
        if ![
            option_type::IPV4_ENDPOINT,
            option_type::IPV4_MULTICAST,
            option_type::IPV4_SD_ENDPOINT,
        ]
        .contains(&self.kind)
            || self.data.len() != 9
        {
            return Err(Error::InvalidOption);
        }
        Ok((
            self.data[1..5].try_into().unwrap(),
            u16::from_be_bytes([self.data[7], self.data[8]]),
            self.data[6],
        ))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub reboot: bool,
    pub unicast: bool,
    pub entries: Vec<Entry>,
    pub options: Vec<OptionValue>,
}
/// A malformed Options Array can still identify a subscription to reject.
/// Rejections must not update peer reboot history, routes, or subscriptions.
#[derive(Debug)]
pub enum DecodeError {
    Discard(Error),
    RejectSubscriptions(Vec<Entry>),
}

impl From<Error> for DecodeError {
    fn from(error: Error) -> Self {
        Self::Discard(error)
    }
}

impl Entry {
    fn missing_option(&self, count: usize) -> bool {
        [
            (self.first_option, self.first_count),
            (self.second_option, self.second_count),
        ]
        .into_iter()
        .any(|(i, n)| n != 0 && usize::from(i) + usize::from(n) > count)
    }
}

impl Packet {
    /// Transactionally append Entries, remapping both contiguous Option runs.
    /// Reuse an existing identical run where possible; preserve Entry order.
    /// False means the caller must start a new message; self remains unchanged.
    pub fn try_append(
        &mut self,
        entries: &[Entry],
        options: &[OptionValue],
        max_payload: usize,
    ) -> Result<bool, Error> {
        let source = Self {
            reboot: self.reboot,
            unicast: self.unicast,
            entries: entries.to_vec(),
            options: options.to_vec(),
        };
        for entry in entries {
            source.check(entry)?;
        }
        let mut candidate = self.clone();
        for entry in entries {
            let mut mapped = entry.clone();
            for (index, count) in [
                (&mut mapped.first_option, entry.first_count),
                (&mut mapped.second_option, entry.second_count),
            ] {
                if count == 0 {
                    // PRS_SOMEIPSD_00343: outbound empty runs use index zero.
                    *index = 0;
                    continue;
                }
                let run = &options[*index as usize..*index as usize + count as usize];
                let start = if let Some(start) = candidate
                    .options
                    .windows(run.len())
                    .take(OPTION_INDEX_CAPACITY)
                    .position(|existing| existing == run)
                {
                    start
                } else {
                    // Reuse a trailing prefix too: [UDP] followed by [UDP,TCP]
                    // extends the existing run instead of duplicating UDP.
                    let overlap = (1..=run.len().min(candidate.options.len()))
                        .rev()
                        .find(|&count| {
                            let start = candidate.options.len() - count;
                            start < OPTION_INDEX_CAPACITY
                                && candidate.options[start..] == run[..count]
                        })
                        .unwrap_or(0);
                    let start = candidate.options.len() - overlap;
                    // The eight-bit field limits the run START, not its end.
                    // Index 255 with Count 15 can reference Options 255..269.
                    if start >= OPTION_INDEX_CAPACITY {
                        return Ok(false);
                    }
                    candidate.options.extend_from_slice(&run[overlap..]);
                    start
                };
                *index = u8::try_from(start).map_err(|_| Error::InvalidOption)?;
            }
            candidate.entries.push(mapped);
        }
        if candidate.encode(1)?.payload.len() > max_payload {
            return Ok(false);
        }
        *self = candidate;
        Ok(true)
    }
    pub fn encode(&self, session: u16) -> Result<Message, Error> {
        if session == 0 {
            return Err(Error::InvalidOption);
        }
        let mut p = vec![
            (if self.reboot { REBOOT_FLAG } else { 0 })
                | (if self.unicast { UNICAST_FLAG } else { 0 }),
            0,
            0,
            0,
        ];
        let el = self
            .entries
            .len()
            .checked_mul(ENTRY_BYTES)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::TooLarge)?;
        p.extend(el.to_be_bytes());
        for e in &self.entries {
            self.check(e)?;
            p.extend([
                e.kind,
                if e.first_count == 0 {
                    0
                } else {
                    e.first_option
                },
                if e.second_count == 0 {
                    0
                } else {
                    e.second_option
                },
                (e.first_count << 4) | e.second_count,
            ]);
            p.extend(e.service.to_be_bytes());
            p.extend(e.instance.to_be_bytes());
            p.push(e.major);
            p.extend(&e.ttl.to_be_bytes()[1..]);
            p.extend(e.tail)
        }
        let mut opts = vec![];
        for o in &self.options {
            let n = u16::try_from(o.data.len()).map_err(|_| Error::TooLarge)?;
            opts.extend(n.to_be_bytes());
            opts.push(o.kind);
            opts.extend(&o.data)
        }
        p.extend(
            u32::try_from(opts.len())
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        p.extend(opts);
        Ok(Message {
            service_id: SERVICE_ID,
            method_id: METHOD_ID,
            client_id: 0,
            session_id: session,
            interface_version: INTERFACE_VERSION,
            message_type: message_type::NOTIFICATION,
            return_code: return_code::OK,
            payload: p.into(),
        })
    }
    fn check(&self, e: &Entry) -> Result<(), Error> {
        if e.ttl > MAX_TTL
            || e.first_count > OPTION_COUNT_MASK
            || e.second_count > OPTION_COUNT_MASK
        {
            return Err(Error::InvalidOption);
        }
        if e.missing_option(self.options.len()) {
            return Err(Error::InvalidOption);
        }
        Ok(())
    }
    pub fn decode(
        m: &Message,
        max_entries: usize,
        max_options: usize,
    ) -> Result<Self, DecodeError> {
        if m.service_id != SERVICE_ID
            || m.method_id != METHOD_ID
            || m.client_id != 0
            || m.session_id == 0
            || m.interface_version != INTERFACE_VERSION
            || m.message_type != message_type::NOTIFICATION
            || m.return_code != return_code::OK
        {
            return Err(Error::InvalidOption.into());
        }
        let b = &m.payload;
        // PRS_SOMEIPSD_00125: minimum empty SD payload is twelve bytes.
        if b.len() < 12 {
            return Err(Error::Truncated.into());
        }
        let n = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
        if !n.is_multiple_of(ENTRY_BYTES) || n / ENTRY_BYTES > max_entries {
            return Err(Error::Length.into());
        }
        let end = 8usize.checked_add(n).ok_or(Error::Length)?;
        // PRS_SOMEIPSD_00803: invalid array framing rejects the entire message.
        if end.checked_add(4).is_none_or(|v| v > b.len()) {
            return Err(Error::Truncated.into());
        }
        let o = u32::from_be_bytes(b[end..end + 4].try_into().unwrap()) as usize;
        let start = end + 4;
        let available = b.len() - start;
        let limit = start + o.min(available);
        let mut incomplete = o > available;
        let mut packet = Packet {
            reboot: b[0] & REBOOT_FLAG != 0,
            unicast: b[0] & UNICAST_FLAG != 0,
            entries: vec![],
            options: vec![],
        };
        let mut pos = start;
        while pos < limit {
            if limit - pos < 3 {
                incomplete = true;
                break;
            }
            let len = usize::from(u16::from_be_bytes([b[pos], b[pos + 1]]));
            if len > limit - pos - 3 {
                incomplete = true;
                break;
            }
            if packet.options.len() >= max_options {
                return Err(Error::ResourceExhausted.into());
            }
            let next = pos + 3 + len;
            packet.options.push(OptionValue {
                kind: b[pos + 2],
                data: b[pos + 3..next].to_vec(),
            });
            pos = next
        }
        // PRS_SOMEIPSD_00266: retain every Entry in the bounded array.
        for c in b[8..end].as_chunks::<ENTRY_BYTES>().0 {
            let e = Entry {
                kind: c[0],
                first_option: c[1],
                second_option: c[2],
                first_count: c[3] >> 4,
                second_count: c[3] & OPTION_COUNT_MASK,
                service: u16::from_be_bytes([c[4], c[5]]),
                instance: u16::from_be_bytes([c[6], c[7]]),
                major: c[8],
                ttl: u32::from_be_bytes([0, c[9], c[10], c[11]]),
                tail: c[12..16].try_into().unwrap(),
            };
            // PRS_SOMEIPSD_00130: reference validity is an Entry-level check.
            // Keep its raw indices so the receiver can NACK a bad Subscribe
            // without discarding independent valid Entries in the same message.
            packet.entries.push(e)
        }
        if !incomplete {
            return Ok(packet);
        }
        // PRS_SOMEIPSD_00130 / 00234: only a complete, declared Subscribe
        // with an unavailable option identifies a mandatory negative reply.
        // Never admit other entries or use an address from a partial packet.
        let mut replies = Vec::new();
        if packet.unicast {
            for e in &packet.entries {
                if e.kind == entry_type::SUBSCRIBE_EVENTGROUP
                    && e.ttl != 0
                    && e.missing_option(packet.options.len())
                {
                    replies.push(Entry::eventgroup(
                        entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                        e.service,
                        e.instance,
                        e.major,
                        e.group(),
                        e.counter(),
                        0,
                    )?);
                }
            }
        }
        if replies.is_empty() {
            Err(Error::Truncated.into())
        } else {
            Err(DecodeError::RejectSubscriptions(replies))
        }
    }
}
/// SD reboot history must be separate for each domain/address and unicast/multicast relationship.
#[derive(Default, Debug)]
pub struct RebootTracker {
    previous: Option<(bool, u16)>,
}
impl RebootTracker {
    pub fn observe(&mut self, reboot: bool, session: u16) -> Result<bool, Error> {
        if session == 0 {
            return Err(Error::InvalidOption);
        }
        let changed = self
            .previous
            .is_some_and(|(r, s)| (!r && reboot) || (r && reboot && session <= s));
        self.previous = Some((reboot, session));
        Ok(changed)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lease {
    Expired,
    Until(u64),
    Infinite,
}
impl Lease {
    pub fn from_ttl(now_ms: u64, ttl: u32) -> Result<Self, Error> {
        match ttl {
            0 => Ok(Self::Expired),
            0xffffff => Ok(Self::Infinite),
            1..=0xfffffe => Ok(Self::Until(
                now_ms.checked_add(ttl as u64 * 1000).ok_or(Error::Length)?,
            )),
            _ => Err(Error::Length),
        }
    }
    pub fn valid(self, now: u64) -> bool {
        match self {
            Self::Infinite => true,
            Self::Until(t) => now < t,
            Self::Expired => false,
        }
    }
}
#[derive(Debug, Clone)]
pub struct OfferTiming {
    pub initial_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
    pub cyclic_ms: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferTrigger {
    Scheduled,
    MulticastFindResponse,
    UnicastFindResponse,
}
/// Pure server timing. Queue admission reserves a due Offer; only an actual
/// send advances its phase or resets the response/cyclic timer.
pub struct OfferScheduler {
    timing: OfferTiming,
    active: bool,
    next: Option<u64>,
    sent: u8,
    main: bool,
    queued: bool,
    last_sent: Option<u64>,
}
impl OfferScheduler {
    pub fn new(timing: OfferTiming) -> Result<Self, Error> {
        // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: cyclic_ms == 0 is valid and
        // disables periodic multicast Offers once Main Phase is reached.
        if timing.repetition_base_ms == 0 || timing.repetitions > 31 {
            return Err(Error::Configuration);
        }
        Ok(Self {
            timing,
            active: false,
            next: None,
            sent: 0,
            main: false,
            queued: false,
            last_sent: None,
        })
    }
    pub fn start(&mut self, now: u64) {
        self.active = true;
        self.next = now.checked_add(self.timing.initial_ms);
        self.sent = 0;
        self.last_sent = None;
        self.main = false;
        self.queued = false;
    }
    pub fn stop(&mut self) {
        self.active = false;
        self.next = None;
        self.main = false;
        self.queued = false;
    }
    pub fn in_initial_wait(&self) -> bool {
        self.active && self.next.is_some() && self.sent == 0 && !self.main
    }
    /// PRS_SOMEIPSD_00423: choose multicast in Main Phase once the
    /// latest actual Offer is at least half a cyclic interval old.
    /// PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: when `cyclic_ms == 0`, there is
    /// no cyclic Offer timer in Main Phase so half-cycle multicast optimization
    /// does not apply.
    pub fn multicast_find_response(&self, now: u64) -> bool {
        self.active
            && self.timing.cyclic_ms > 0
            && self.next.is_some()
            && self.main
            && self.last_sent.is_some_and(|sent| {
                now.saturating_sub(sent).saturating_mul(2) >= self.timing.cyclic_ms
            })
    }
    pub fn deadline(&self) -> Option<u64> {
        if !self.active || self.queued {
            None
        } else {
            self.next
        }
    }
    pub fn due(&self, now: u64) -> bool {
        self.deadline().is_some_and(|at| now >= at)
    }
    pub fn queued(&mut self) {
        if self.active {
            self.queued = true;
        }
    }
    pub fn send_failed(&mut self, retry_at: u64) {
        self.queued = false;
        if self.active && self.next.is_some() {
            self.next = Some(retry_at);
        }
    }
    pub fn sent(&mut self, now: u64, trigger: OfferTrigger) {
        if !self.active {
            return;
        }
        // PRS_SOMEIPSD_00434: responding to Find via multicast resets the
        // current phase's timer without consuming a scheduled repetition. A
        // unicast Find reply (`PRS_SOMEIPSD_00423`) refreshes `last_sent` for
        // subsequent half-cycle checks without postponing or cancelling the
        // scheduled multicast Offer relied upon by other peers on the link.
        // Initial Wait never accepts Find, even when its first Offer is queued.
        if matches!(
            trigger,
            OfferTrigger::MulticastFindResponse | OfferTrigger::UnicastFindResponse
        ) && self.in_initial_wait()
        {
            return;
        }
        if trigger == OfferTrigger::UnicastFindResponse {
            self.last_sent = Some(now);
            return;
        }
        self.queued = false;
        self.last_sent = Some(now);
        let delay = if self.main {
            // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: when cyclic_ms == 0,
            // Main Phase schedules no periodic Offer (`next = None`).
            (self.timing.cyclic_ms > 0).then_some(self.timing.cyclic_ms)
        } else if trigger == OfferTrigger::MulticastFindResponse {
            self.timing
                .repetition_base_ms
                .checked_mul(1u64 << self.sent.saturating_sub(1))
        } else if self.sent < self.timing.repetitions {
            let delay = self
                .timing
                .repetition_base_ms
                .checked_mul(1u64 << self.sent);
            self.sent += 1;
            delay
        } else {
            self.main = true;
            // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: entering Main Phase with
            // cyclic_ms == 0 leaves `next = None` (passive Find responder only).
            (self.timing.cyclic_ms > 0).then_some(self.timing.cyclic_ms)
        };
        // PRS_SOMEIPSD_00404..00413: intervals run from the actual send,
        // not a failed queue admission or a blocked socket write.
        self.next = delay.and_then(|delay| now.checked_add(delay));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn find_half_cycle_boundary_tracks_actual_sends_and_restarts() {
        let mut scheduler = OfferScheduler::new(OfferTiming {
            initial_ms: 100,
            repetition_base_ms: 20,
            repetitions: 0,
            cyclic_ms: 1000,
        })
        .unwrap();
        scheduler.start(0);
        assert!(!scheduler.multicast_find_response(900)); // still Initial Wait
        scheduler.sent(100, OfferTrigger::Scheduled);
        assert!(!scheduler.multicast_find_response(599));
        assert!(scheduler.multicast_find_response(600));
        scheduler.queued();
        assert!(scheduler.multicast_find_response(700)); // queue is not a send
        scheduler.sent(710, OfferTrigger::MulticastFindResponse);
        assert!(!scheduler.multicast_find_response(1209));
        assert!(scheduler.multicast_find_response(1210));
        assert_eq!(scheduler.deadline(), Some(1710));
        scheduler.sent(1300, OfferTrigger::UnicastFindResponse);
        assert_eq!(
            scheduler.deadline(),
            Some(1710),
            "unicast Find reply must preserve scheduled multicast deadline"
        );
        assert!(!scheduler.multicast_find_response(1799));
        assert!(scheduler.multicast_find_response(1800));
        scheduler.stop();
        assert!(!scheduler.multicast_find_response(2000));
        scheduler.start(2000);
        assert!(!scheduler.multicast_find_response(3000));
    }
    #[test]
    fn configuration_strings_preserve_missing_empty_binary_and_repeated_values() {
        let option = OptionValue {
            kind: option_type::CONFIGURATION,
            data: b"\0\x03key\x04key=\x07key=a=b\x05bin=\xff\0".to_vec(),
        };
        let items = option.configuration_items().unwrap();
        assert_eq!(
            items,
            vec![
                ConfigurationItem {
                    key: "key",
                    value: None
                },
                ConfigurationItem {
                    key: "key",
                    value: Some(b"")
                },
                ConfigurationItem {
                    key: "key",
                    value: Some(b"a=b")
                },
                ConfigurationItem {
                    key: "bin",
                    value: Some(&[255])
                },
            ]
        );
        for data in [
            vec![],
            vec![0],
            vec![0, 2, b'a'],
            b"\0\x01a".to_vec(),
            b"\0\0x".to_vec(),
            b"\0\x02=x\0".to_vec(),
            b"\0\x02  \0".to_vec(),
            vec![0, 1, 0x1f, 0],
            vec![0, 1, 0xff, 0],
        ] {
            assert_eq!(
                OptionValue {
                    kind: option_type::CONFIGURATION,
                    data
                }
                .configuration_items(),
                Err(Error::InvalidOption)
            );
        }
        assert!(
            OptionValue {
                kind: option_type::CONFIGURATION,
                data: vec![0x80, 0]
            }
            .configuration_items()
            .unwrap()
            .is_empty()
        );
    }
    #[test]
    fn ipv6_endpoint_golden_layout() {
        let address = "::1".parse().unwrap();
        let option = OptionValue::ip(address, 30490, false, false);
        assert_eq!(option.kind, 6);
        let mut expected = vec![0; 18];
        expected[16] = 1;
        expected.extend([17, 0x77, 0x1a]);
        assert_eq!(option.data, expected);
        assert_eq!(option.endpoint().unwrap(), (address, 30490, 17));
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
        entry.first_count = 1;
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry],
            options: vec![option],
        };
        let message = packet.encode(1).unwrap();
        assert_eq!(&message.payload[28..31], &[0, 21, 6]);
        assert_eq!(message.payload.len(), 52);
    }
    #[test]
    fn roundtrip_and_option_reference() {
        let mut e = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
        e.first_count = 1;
        let p = Packet {
            reboot: true,
            unicast: true,
            entries: vec![e],
            options: vec![OptionValue::ipv4([127, 0, 0, 1], 30490, false, false)],
        };
        let m = p.encode(1).unwrap();
        assert_eq!(Packet::decode(&m, 10, 10).unwrap(), p);
        let mut bad = p.clone();
        bad.entries[0].first_count = 2;
        assert!(bad.encode(1).is_err());
    }
    #[test]
    fn no_allocation_from_invalid_length() {
        let mut m = Packet {
            reboot: false,
            unicast: true,
            entries: vec![],
            options: vec![],
        }
        .encode(1)
        .unwrap();
        let mut bytes = m.payload.to_vec();
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        m.payload = bytes.into();
        assert!(Packet::decode(&m, 10, 10).is_err());
    }
    #[test]
    fn reboot_and_ttl() {
        let mut r = RebootTracker::default();
        assert!(!r.observe(true, 1).unwrap());
        assert!(!r.observe(true, 2).unwrap());
        assert!(r.observe(true, 1).unwrap());
        assert!(!r.observe(false, 2).unwrap());
        assert!(r.observe(true, 3).unwrap());
        assert!(!Lease::from_ttl(10, 1).unwrap().valid(1010));
        assert!(Lease::from_ttl(0, 0xffffff).unwrap().valid(u64::MAX));
    }
    #[test]
    fn find_response_resets_current_interval_without_consuming_repetitions() {
        let mut scheduler = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 100,
        })
        .unwrap();
        scheduler.start(0);
        scheduler.queued();
        scheduler.sent(50, OfferTrigger::MulticastFindResponse);
        assert!(scheduler.in_initial_wait());
        assert_eq!(scheduler.deadline(), None);
        scheduler.send_failed(60);
        assert_eq!(scheduler.deadline(), Some(60));
        scheduler.queued();
        scheduler.sent(100, OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(120));
        scheduler.sent(110, OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(130));
        scheduler.sent(125, OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(145));
        scheduler.sent(145, OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(185));
        scheduler.sent(160, OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(200));
        scheduler.sent(200, OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), Some(300));
        scheduler.queued();
        assert_eq!(scheduler.deadline(), None);
        scheduler.sent(250, OfferTrigger::UnicastFindResponse);
        assert_eq!(scheduler.deadline(), None);
        scheduler.sent(350, OfferTrigger::MulticastFindResponse);
        assert_eq!(scheduler.deadline(), Some(450));
        scheduler.stop();
        scheduler.sent(500, OfferTrigger::Scheduled);
        assert_eq!(scheduler.deadline(), None);
    }
    #[test]
    fn deterministic_offer_schedule() {
        let mut s = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 100,
        })
        .unwrap();
        s.start(0);
        assert!(!s.due(9));
        assert!(s.due(10));
        s.queued();
        assert!(s.in_initial_wait());
        assert_eq!(s.deadline(), None);
        s.sent(10, OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(30));
        assert!(s.due(30));
        s.sent(30, OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(70));
        assert!(s.due(70));
        s.sent(70, OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(170));
        s.stop();
        assert!(!s.due(200));
    }
    #[test]
    fn cyclic_zero_enters_silent_main_phase_and_disables_half_cycle_multicast() {
        let mut s = OfferScheduler::new(OfferTiming {
            initial_ms: 10,
            repetition_base_ms: 20,
            repetitions: 2,
            cyclic_ms: 0,
        })
        .unwrap();
        s.start(0);
        assert!(s.in_initial_wait());
        assert_eq!(s.deadline(), Some(10));
        // Initial Wait -> Repetition 1
        s.sent(10, OfferTrigger::Scheduled);
        assert!(!s.in_initial_wait());
        assert_eq!(s.deadline(), Some(30));
        // Repetition 1 -> Repetition 2
        s.sent(30, OfferTrigger::Scheduled);
        assert_eq!(s.deadline(), Some(70));
        // Repetition 2 -> Main Phase (silent, next = None, never Some(now + 0))
        s.sent(70, OfferTrigger::Scheduled);
        assert!(!s.in_initial_wait());
        assert_eq!(s.deadline(), None);
        assert!(!s.due(70));
        assert!(!s.due(u64::MAX));
        assert!(!s.multicast_find_response(70));
        assert!(!s.multicast_find_response(1_000_000));
        // Passive Find replies in silent Main Phase keep deadline == None
        s.sent(500, OfferTrigger::UnicastFindResponse);
        assert_eq!(s.deadline(), None);
        assert!(!s.multicast_find_response(2_000_000));
        s.sent(600, OfferTrigger::MulticastFindResponse);
        assert_eq!(s.deadline(), None);
        assert!(!s.due(600));
        // Stop and restart re-enters Initial Wait cleanly
        s.stop();
        assert!(!s.in_initial_wait());
        assert_eq!(s.deadline(), None);
        s.start(1000);
        assert!(s.in_initial_wait());
        assert_eq!(s.deadline(), Some(1010));
    }
}

#[cfg(test)]
mod aggregation_tests {
    use super::*;
    fn packet() -> Packet {
        Packet {
            reboot: true,
            unicast: true,
            entries: vec![],
            options: vec![],
        }
    }
    #[test]
    fn append_reuses_and_remaps_both_option_runs_transactionally() {
        let x = OptionValue::ipv4([127, 0, 0, 1], 30000, false, false);
        let y = OptionValue::ipv4([127, 0, 0, 1], 30001, false, false);
        let mut first = Entry::service(entry_type::OFFER_SERVICE, 1, 1, 1, 0, 3);
        first.first_count = 1;
        first.second_count = 1;
        first.second_option = 1;
        let mut result = packet();
        assert!(
            result
                .try_append(&[first.clone()], &[x.clone(), y.clone()], MAX_PAYLOAD_BYTES)
                .unwrap()
        );
        assert!(
            result
                .try_append(&[first], &[y, x], MAX_PAYLOAD_BYTES)
                .unwrap()
        );
        assert_eq!(result.options.len(), 2);
        assert_eq!(
            (
                result.entries[1].first_option,
                result.entries[1].second_option
            ),
            (1, 0)
        );
        let before = result.clone();
        let budget = result.encode(1).unwrap().payload.len();
        let entry = Entry::service(entry_type::FIND_SERVICE, 3, 1, 1, 0, FIND_TTL_PLACEHOLDER);
        assert!(!result.try_append(&[entry], &[], budget).unwrap());
        assert_eq!(result, before);
        let mut invalid = before.entries[0].clone();
        invalid.first_option = 2;
        assert!(
            result
                .try_append(&[invalid], &before.options, budget)
                .is_err()
        );
        assert_eq!(result, before);
    }
    #[test]
    fn option_runs_extend_shared_suffix_without_duplicate_endpoints() {
        let x = OptionValue::ipv4([127, 0, 0, 1], 30000, false, false);
        let y = OptionValue::ipv4([127, 0, 0, 1], 30001, true, false);
        let z = OptionValue::ipv4([127, 0, 0, 1], 30002, true, false);
        let mut result = packet();
        for (service, options) in [
            (1, vec![x.clone()]),
            (2, vec![x.clone(), y.clone()]),
            (3, vec![y.clone(), z.clone()]),
        ] {
            let mut entry = Entry::service(entry_type::OFFER_SERVICE, service, 1, 1, 0, 3);
            entry.first_count = options.len() as u8;
            assert!(
                result
                    .try_append(&[entry], &options, MAX_PAYLOAD_BYTES)
                    .unwrap()
            );
        }
        assert_eq!(result.options, vec![x, y, z]);
        assert_eq!(
            result
                .entries
                .iter()
                .map(|e| (e.first_option, e.first_count))
                .collect::<Vec<_>>(),
            vec![(0, 1), (0, 2), (1, 2)]
        );
    }
    #[test]
    fn option_index_255_is_valid_but_index_256_requires_another_packet() {
        let mut result = packet();
        for index in 0..OPTION_INDEX_CAPACITY {
            let option = OptionValue::ipv4([127, 0, 0, 1], 30000 + index as u16, false, false);
            let mut entry = Entry::service(entry_type::OFFER_SERVICE, index as u16 + 1, 1, 1, 0, 3);
            entry.first_count = 1;
            assert!(result.try_append(&[entry], &[option], 100_000).unwrap());
        }
        assert_eq!(result.entries.last().unwrap().first_option, 255);
        let before = result.clone();
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 257, 1, 1, 0, 3);
        entry.first_count = 1;
        assert!(
            !result
                .try_append(
                    &[entry],
                    &[OptionValue::ipv4([127, 0, 0, 1], 31000, false, false)],
                    100_000
                )
                .unwrap()
        );
        assert_eq!(result, before);
        let mut tail_run = before.clone();
        tail_run.entries.pop();
        tail_run.options.pop();
        let options: Vec<_> = (0..15)
            .map(|index| OptionValue::ipv4([127, 0, 0, 1], 31000 + index, false, false))
            .collect();
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 258, 1, 1, 0, 3);
        entry.first_count = 15;
        assert!(tail_run.try_append(&[entry], &options, 100_000).unwrap());
        assert_eq!(tail_run.options.len(), 270);
        assert_eq!(tail_run.entries.last().unwrap().first_option, 255);
        assert_eq!(
            Packet::decode(&tail_run.encode(1).unwrap(), 300, 300).unwrap(),
            tail_run
        );
        let before_tail = tail_run.clone();
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 259, 1, 1, 0, 3);
        entry.first_count = 1;
        assert!(
            !tail_run
                .try_append(&[entry], &[options[5].clone()], 100_000)
                .unwrap()
        );
        assert_eq!(tail_run, before_tail);
        let decoded = Packet::decode(&result.encode(1).unwrap(), 300, 300).unwrap();
        assert_eq!(decoded, result);
    }
}

#[cfg(test)]
mod audit_closure_tests {
    use super::*;
    #[test]
    fn empty_runs_send_zero_indices_but_receive_nonzero_indices() {
        let mut entry = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1);
        entry.first_option = 255;
        entry.second_option = 254;
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry],
            options: vec![],
        };
        let encoded = packet.encode(1).unwrap();
        assert_eq!(
            &encoded.payload[9..11],
            &[0, 0],
            "PRS_SOMEIPSD_00343 outbound indices"
        );
        let mut raw = encoded.payload.to_vec();
        raw[9] = 255;
        raw[10] = 254;
        let decoded = Packet::decode(
            &Message {
                payload: raw.into(),
                ..encoded
            },
            8,
            8,
        )
        .unwrap();
        assert_eq!(decoded.entries[0].first_count, 0);
        assert_eq!(decoded.entries[0].first_option, 255);
    }
    #[test]
    fn all_short_sd_payloads_and_array_overruns_are_rejected() {
        let message = Packet {
            reboot: false,
            unicast: true,
            entries: vec![],
            options: vec![],
        }
        .encode(1)
        .unwrap();
        for length in 0..12 {
            assert!(
                Packet::decode(
                    &Message {
                        payload: vec![0; length].into(),
                        ..message.clone()
                    },
                    8,
                    8
                )
                .is_err()
            );
        }
        assert!(Packet::decode(&message, 8, 8).is_ok());
        for count in [1u32, 15, 16, 17, 32, u32::MAX] {
            let mut raw = message.payload.to_vec();
            raw[4..8].copy_from_slice(&count.to_be_bytes());
            assert!(
                Packet::decode(
                    &Message {
                        payload: raw.into(),
                        ..message.clone()
                    },
                    8,
                    8
                )
                .is_err()
            );
        }
    }
}

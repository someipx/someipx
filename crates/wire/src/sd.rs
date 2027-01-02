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

    fn validate_for_options(&self, option_count: usize) -> Result<(), Error> {
        if self.ttl > MAX_TTL
            || self.first_count > OPTION_COUNT_MASK
            || self.second_count > OPTION_COUNT_MASK
            || self.missing_option(option_count)
        {
            return Err(Error::InvalidOption);
        }
        Ok(())
    }
}

impl Packet {
    /// Exact encoded SD payload byte lengths: `(entries_bytes, options_bytes, total_payload_bytes)`.
    /// SD payload layout: flags+reserved (4) + entries_len (4) + entries (16 * N)
    /// + options_len (4) + sum_i(len_u16 (2) + type_u8 (1) + data_i.len()).
    fn wire_lengths(&self) -> Result<(u32, u32, usize), Error> {
        let entries_bytes = self
            .entries
            .len()
            .checked_mul(ENTRY_BYTES)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::TooLarge)?;
        let mut options_bytes = 0usize;
        for o in &self.options {
            let data_len = usize::from(u16::try_from(o.data.len()).map_err(|_| Error::TooLarge)?);
            options_bytes = options_bytes
                .checked_add(3 + data_len)
                .ok_or(Error::TooLarge)?;
        }
        let options_len = u32::try_from(options_bytes).map_err(|_| Error::TooLarge)?;
        let total = 12usize
            .checked_add(entries_bytes as usize)
            .and_then(|n| n.checked_add(options_bytes))
            .ok_or(Error::TooLarge)?;
        Ok((entries_bytes, options_len, total))
    }

    /// Exact byte length of this packet's encoded SOME/IP-SD payload.
    pub fn encoded_payload_len(&self) -> Result<usize, Error> {
        self.wire_lengths().map(|(_, _, total)| total)
    }

    /// Transactionally append Entries, remapping both contiguous Option runs.
    /// Reuse an existing identical run where possible; preserve Entry order.
    /// False means the caller must start a new message; self remains unchanged.
    pub fn try_append(
        &mut self,
        entries: &[Entry],
        options: &[OptionValue],
        max_payload: usize,
    ) -> Result<bool, Error> {
        for entry in entries {
            entry.validate_for_options(options.len())?;
        }
        for entry in &self.entries {
            entry.validate_for_options(self.options.len())?;
        }
        let orig_entries = self.entries.len();
        let orig_options = self.options.len();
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
                let start = if let Some(start) = self
                    .options
                    .windows(run.len())
                    .take(OPTION_INDEX_CAPACITY)
                    .position(|existing| existing == run)
                {
                    start
                } else {
                    // Reuse a trailing prefix too: [UDP] followed by [UDP,TCP]
                    // extends the existing run instead of duplicating UDP.
                    let overlap = (1..=run.len().min(self.options.len()))
                        .rev()
                        .find(|&count| {
                            let start = self.options.len() - count;
                            start < OPTION_INDEX_CAPACITY && self.options[start..] == run[..count]
                        })
                        .unwrap_or(0);
                    let start = self.options.len() - overlap;
                    // The eight-bit field limits the run START, not its end.
                    // Index 255 with Count 15 can reference Options 255..269.
                    if start >= OPTION_INDEX_CAPACITY {
                        self.entries.truncate(orig_entries);
                        self.options.truncate(orig_options);
                        return Ok(false);
                    }
                    self.options.extend_from_slice(&run[overlap..]);
                    start
                };
                *index = match u8::try_from(start) {
                    Ok(idx) => idx,
                    Err(_) => {
                        self.entries.truncate(orig_entries);
                        self.options.truncate(orig_options);
                        return Err(Error::InvalidOption);
                    }
                };
            }
            self.entries.push(mapped);
        }
        match self.encoded_payload_len() {
            Ok(len) if len <= max_payload => Ok(true),
            Ok(_) => {
                self.entries.truncate(orig_entries);
                self.options.truncate(orig_options);
                Ok(false)
            }
            Err(err) => {
                self.entries.truncate(orig_entries);
                self.options.truncate(orig_options);
                Err(err)
            }
        }
    }
    pub fn encode(&self, session: u16) -> Result<Message, Error> {
        if session == 0 {
            return Err(Error::InvalidOption);
        }
        let (el, ol, total) = self.wire_lengths()?;
        let mut p = Vec::with_capacity(total);
        p.extend_from_slice(&[
            (if self.reboot { REBOOT_FLAG } else { 0 })
                | (if self.unicast { UNICAST_FLAG } else { 0 }),
            0,
            0,
            0,
        ]);
        p.extend_from_slice(&el.to_be_bytes());
        for e in &self.entries {
            e.validate_for_options(self.options.len())?;
            p.extend_from_slice(&[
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
            p.extend_from_slice(&e.service.to_be_bytes());
            p.extend_from_slice(&e.instance.to_be_bytes());
            p.push(e.major);
            p.extend_from_slice(&e.ttl.to_be_bytes()[1..]);
            p.extend_from_slice(&e.tail);
        }
        p.extend_from_slice(&ol.to_be_bytes());
        for o in &self.options {
            let n = u16::try_from(o.data.len()).map_err(|_| Error::TooLarge)?;
            p.extend_from_slice(&n.to_be_bytes());
            p.push(o.kind);
            p.extend_from_slice(&o.data);
        }
        debug_assert_eq!(p.len(), total);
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
#[cfg(test)]
mod tests {
    use super::*;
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
    fn reboot_tracker_transitions() {
        let mut r = RebootTracker::default();
        assert!(!r.observe(true, 1).unwrap());
        assert!(!r.observe(true, 2).unwrap());
        assert!(r.observe(true, 1).unwrap());
        assert!(!r.observe(false, 2).unwrap());
        assert!(r.observe(true, 3).unwrap());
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

    #[test]
    fn encoded_payload_len_matches_encode_across_entries_and_options() {
        let mut p = packet();
        assert_eq!(
            p.encoded_payload_len().unwrap(),
            p.encode(1).unwrap().payload.len()
        );
        let v4 = OptionValue::ipv4([127, 0, 0, 1], 30490, false, false);
        let v6 = OptionValue::ip("::1".parse().unwrap(), 30491, true, false);
        let cfg = OptionValue {
            kind: option_type::CONFIGURATION,
            data: b"\0\x05k=val\0".to_vec(),
        };
        let mut e1 = Entry::service(entry_type::OFFER_SERVICE, 1, 1, 1, 0, 3);
        e1.first_count = 2;
        e1.second_option = 2;
        e1.second_count = 1;
        assert!(
            p.try_append(
                &[e1],
                &[v4.clone(), v6.clone(), cfg.clone()],
                MAX_PAYLOAD_BYTES
            )
            .unwrap()
        );
        assert_eq!(
            p.encoded_payload_len().unwrap(),
            p.encode(1).unwrap().payload.len()
        );
        let mut e2 = Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 2, 1, 1, 7, 0, 3).unwrap();
        e2.first_count = 1;
        assert!(p.try_append(&[e2], &[v6], MAX_PAYLOAD_BYTES).unwrap());
        let exact = p.encode(1).unwrap().payload.len();
        assert_eq!(p.encoded_payload_len().unwrap(), exact);
        // Exact budget boundary: fitting 0 extra entries succeeds, 1 more fails cleanly.
        assert!(p.try_append(&[], &[], exact).unwrap());
        let before = p.clone();
        let extra = Entry::service(entry_type::FIND_SERVICE, 9, 1, 1, 0, FIND_TTL_PLACEHOLDER);
        assert!(
            !p.try_append(std::slice::from_ref(&extra), &[], exact + ENTRY_BYTES - 1)
                .unwrap()
        );
        assert_eq!(p, before);
        assert!(p.try_append(&[extra], &[], exact + ENTRY_BYTES).unwrap());
        assert_eq!(
            p.encoded_payload_len().unwrap(),
            p.encode(1).unwrap().payload.len()
        );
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

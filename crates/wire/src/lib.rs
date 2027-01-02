//! Independent AUTOSAR Foundation R24-11 wire codecs. No OS or runtime dependencies.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
mod budget;
pub mod codec;
pub mod e2e;
pub mod protocol;
pub use budget::{ByteBudget, ByteBudgetRejection, Reservation};
pub mod sd;
pub mod tp;
pub use bytes::Bytes;
use bytes::BytesMut;
use protocol::{HEADER_BYTES, LENGTH_FIELD_OVERHEAD, PROTOCOL_VERSION, message_type, return_code};
use std::fmt;
pub use tp::{FastBuildHasher, Reassembler, Segment, TpConfig, segment_parts};
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Truncated,
    Length,
    TooLarge,
    Version,
    MessageType,
    ReturnCode,
    Configuration,
    ResourceExhausted,
    InvalidSegment,
    InvalidOption,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub session_id: u16,
    pub interface_version: u8,
    pub message_type: u8,
    pub return_code: u8,
    pub payload: Bytes,
}
// Both the complete-message codec and streaming header preflight use the same
// assignments. The stream caller passes its raw type, so TP remains forbidden.
fn validate_type_and_return_code(kind: u8, code: u8) -> Result<(), Error> {
    if ![
        message_type::REQUEST,
        message_type::REQUEST_NO_RETURN,
        message_type::NOTIFICATION,
        message_type::RESPONSE,
        message_type::ERROR,
    ]
    .contains(&kind)
    {
        return Err(Error::MessageType);
    }
    // PRS_SOMEIP_00757/00905: ERROR cannot carry E_OK, and non-responses
    // cannot carry an error. PRS_SOMEIP_00191 reserves 5/6 for internal use.
    if (kind == message_type::ERROR && code == return_code::OK)
        || (matches!(
            kind,
            message_type::REQUEST | message_type::REQUEST_NO_RETURN | message_type::NOTIFICATION
        ) && code != return_code::OK)
        || matches!(code, return_code::NOT_REACHABLE | return_code::TIMEOUT)
    {
        return Err(Error::ReturnCode);
    }
    Ok(())
}
/// Receive-side interpretation of SOME/IP Return Code. SD remains full-byte.
/// Low6Bits selects R4.1 Rev 3 TR_SOMEIP_00187; it never changes encoding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReceiveReturnCode {
    FullByte,
    #[default]
    Low6Bits,
}
impl ReceiveReturnCode {
    pub fn normalize(self, code: u8, service: u16, method: u16) -> u8 {
        if self == Self::Low6Bits && !(service == sd::SERVICE_ID && method == sd::METHOD_ID) {
            code & 0x3f
        } else {
            code
        }
    }
}
impl Message {
    pub fn protection_prefix(&self) -> [u8; 8] {
        let [a, b] = self.client_id.to_be_bytes();
        let [c, d] = self.session_id.to_be_bytes();
        [
            a,
            b,
            c,
            d,
            PROTOCOL_VERSION,
            self.interface_version,
            self.message_type,
            self.return_code,
        ]
    }
    pub fn validate(&self) -> Result<(), Error> {
        validate_type_and_return_code(self.message_type & !message_type::TP_FLAG, self.return_code)
    }
    /// PRS_SOMEIP_00030, 00042, 00368: header layout, length and network byte order.
    pub fn encode_header(&self) -> Result<[u8; HEADER_BYTES], Error> {
        self.validate()?;
        let len = u32::try_from(self.payload.len())
            .ok()
            .and_then(|v| v.checked_add(LENGTH_FIELD_OVERHEAD as u32))
            .ok_or(Error::TooLarge)?;
        let mut b = [0; HEADER_BYTES];
        b[..2].copy_from_slice(&self.service_id.to_be_bytes());
        b[2..4].copy_from_slice(&self.method_id.to_be_bytes());
        b[4..8].copy_from_slice(&len.to_be_bytes());
        b[8..10].copy_from_slice(&self.client_id.to_be_bytes());
        b[10..12].copy_from_slice(&self.session_id.to_be_bytes());
        b[12..].copy_from_slice(&[
            PROTOCOL_VERSION,
            self.interface_version,
            self.message_type,
            self.return_code,
        ]);
        Ok(b)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let h = self.encode_header()?;
        let mut b = Vec::with_capacity(HEADER_BYTES + self.payload.len());
        b.extend_from_slice(&h);
        b.extend_from_slice(&self.payload);
        Ok(b)
    }
    pub fn decode(b: &[u8], max_payload: usize, policy: ReceiveReturnCode) -> Result<Self, Error> {
        let (mut m, payload) = Self::decode_borrowed(b, max_payload, policy)?;
        if !payload.is_empty() {
            m.payload = Bytes::copy_from_slice(payload);
        }
        Ok(m)
    }
    /// Decode a SOME/IP header and validate framing without allocating an owned
    /// payload buffer. Callers feeding TP reassembly can append the borrowed
    /// slice directly into an in-order assembly buffer.
    pub fn decode_borrowed(
        b: &[u8],
        max_payload: usize,
        policy: ReceiveReturnCode,
    ) -> Result<(Self, &[u8]), Error> {
        if b.len() < HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let len = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
        if len < LENGTH_FIELD_OVERHEAD {
            return Err(Error::Length);
        }
        if len - LENGTH_FIELD_OVERHEAD > max_payload {
            return Err(Error::TooLarge);
        }
        if len.checked_add(LENGTH_FIELD_OVERHEAD) != Some(b.len()) {
            return Err(Error::Length);
        }
        if b[12] != PROTOCOL_VERSION {
            return Err(Error::Version);
        }
        let u = |i| u16::from_be_bytes([b[i], b[i + 1]]);
        let m = Self {
            service_id: u(0),
            method_id: u(2),
            client_id: u(8),
            session_id: u(10),
            interface_version: b[13],
            message_type: b[14],
            return_code: b[15],
            payload: Bytes::new(),
        };
        validate_type_and_return_code(
            m.message_type & !message_type::TP_FLAG,
            policy.normalize(m.return_code, m.service_id, m.method_id),
        )?;
        Ok((m, &b[HEADER_BYTES..]))
    }
    pub fn decode_owned(
        b: Bytes,
        max_payload: usize,
        policy: ReceiveReturnCode,
    ) -> Result<Self, Error> {
        if b.len() < HEADER_BYTES {
            return Err(Error::Truncated);
        }
        let len = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
        if len < LENGTH_FIELD_OVERHEAD {
            return Err(Error::Length);
        }
        if len - LENGTH_FIELD_OVERHEAD > max_payload {
            return Err(Error::TooLarge);
        }
        if len.checked_add(LENGTH_FIELD_OVERHEAD) != Some(b.len()) {
            return Err(Error::Length);
        }
        if b[12] != PROTOCOL_VERSION {
            return Err(Error::Version);
        }
        // An owned UDP receive buffer may have been truncated from 64 KiB.
        // Do not let a tiny retained fragment pin that unused capacity.
        let b = match b.try_into_mut() {
            Ok(buffer) if buffer.capacity() > buffer.len().saturating_add(64) => {
                Bytes::copy_from_slice(&buffer)
            }
            Ok(buffer) => buffer.freeze(),
            Err(shared) => shared,
        };
        let u = |i| u16::from_be_bytes([b[i], b[i + 1]]);
        let m = Self {
            service_id: u(0),
            method_id: u(2),
            client_id: u(8),
            session_id: u(10),
            interface_version: b[13],
            message_type: b[14],
            return_code: b[15],
            payload: b.slice(HEADER_BYTES..),
        };
        // Validate according to domain policy, but preserve the actual byte
        // through TP reassembly and E2E. Interpretation is for delivery only.
        validate_type_and_return_code(
            m.message_type & !message_type::TP_FLAG,
            policy.normalize(m.return_code, m.service_id, m.method_id),
        )?;
        Ok(m)
    }
}
/// Construct a decode error response for a complete Request header.
/// PRS_SOMEIP_00195 checks protocol/length before service/method lookup, so
/// unknown identities are eligible too. The caller excludes configured
/// Event/FF semantics (PRS_SOMEIP_00537), even when its type is forged.
/// No response is possible without a complete fixed header. TP fragments are
/// left to TP validation; this function must not amplify each failed fragment.
pub fn malformed_request_response(
    bytes: &[u8],
    error: &Error,
    reply_allowed: bool,
    policy: ReceiveReturnCode,
) -> Option<Message> {
    if !reply_allowed
        || bytes.len() < HEADER_BYTES
        || bytes[14] != message_type::REQUEST
        || policy.normalize(
            bytes[15],
            u16::from_be_bytes([bytes[0], bytes[1]]),
            u16::from_be_bytes([bytes[2], bytes[3]]),
        ) != return_code::OK
    {
        return None;
    }
    let return_code = match error {
        Error::Version => return_code::WRONG_PROTOCOL_VERSION,
        Error::Truncated | Error::Length | Error::TooLarge => return_code::MALFORMED_MESSAGE,
        Error::ResourceExhausted => return_code::NOT_READY,
        _ => return None,
    };
    let u = |i| u16::from_be_bytes([bytes[i], bytes[i + 1]]);
    Some(Message {
        service_id: u(0),
        method_id: u(2),
        client_id: u(8),
        session_id: u(10),
        interface_version: bytes[13],
        message_type: message_type::ERROR,
        return_code,
        payload: vec![].into(),
    })
}

/// Retains earlier valid messages if a subsequent datagram message is malformed.
pub fn decode_datagram(
    b: &[u8],
    max_payload: usize,
    policy: ReceiveReturnCode,
) -> Vec<Result<Message, Error>> {
    let mut out = Vec::new();
    let mut input = b;
    while !input.is_empty() {
        if input.len() < HEADER_BYTES {
            out.push(Err(Error::Truncated));
            break;
        }
        let len = u32::from_be_bytes(input[4..8].try_into().unwrap()) as usize;
        let Some(total) = len.checked_add(LENGTH_FIELD_OVERHEAD) else {
            out.push(Err(Error::Length));
            break;
        };
        if len < LENGTH_FIELD_OVERHEAD || total > input.len() {
            out.push(Err(Error::Length));
            break;
        }
        out.push(Message::decode(&input[..total], max_payload, policy));
        input = &input[total..];
    }
    out
}
pub fn decode_datagram_owned(
    mut b: Bytes,
    max_payload: usize,
    policy: ReceiveReturnCode,
) -> Vec<Result<Message, Error>> {
    // Aggregated datagrams isolate frame allocations so a retained tiny frame
    // cannot pin an unrelated large sibling payload. The usual one-frame case
    // remains a zero-copy slice.
    let isolate = b.len() >= HEADER_BYTES
        && (u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize).checked_add(8)
            != Some(b.len());
    if !isolate {
        return if b.is_empty() {
            vec![]
        } else {
            vec![Message::decode_owned(b, max_payload, policy)]
        };
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < HEADER_BYTES {
            out.push(Err(Error::Truncated));
            break;
        }
        let n = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
        let Some(total) = n.checked_add(LENGTH_FIELD_OVERHEAD) else {
            out.push(Err(Error::Length));
            break;
        };
        if n < LENGTH_FIELD_OVERHEAD || total > b.len() {
            out.push(Err(Error::Length));
            break;
        }
        out.push(if isolate {
            Message::decode(&b[..total], max_payload, policy)
        } else {
            Message::decode_owned(b.slice(..total), max_payload, policy)
        });
        b = b.slice(total..)
    }
    out
}
/// Bounded TCP framing. A framing error poisons this connection until reset.
pub struct TcpDecoder {
    buffer: BytesMut,
    budget: ByteBudget,
    reservation: Option<Reservation>,
    failed: bool,
    valid_prefix: Vec<Message>,
    policy: ReceiveReturnCode,
}
impl TcpDecoder {
    pub fn new(buffer_budget: usize, policy: ReceiveReturnCode) -> Self {
        Self::with_budget(ByteBudget::new(buffer_budget), policy)
    }
    pub fn with_budget(budget: ByteBudget, policy: ReceiveReturnCode) -> Self {
        Self {
            buffer: BytesMut::new(),
            budget,
            reservation: None,
            failed: false,
            valid_prefix: vec![],
            policy,
        }
    }
    fn parse_header(h: &[u8], policy: ReceiveReturnCode) -> Result<(Message, usize), Error> {
        let n = u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
        if n < LENGTH_FIELD_OVERHEAD {
            return Err(Error::Length);
        }
        if h[12] != PROTOCOL_VERSION {
            return Err(Error::Version);
        }
        let u = |i| u16::from_be_bytes([h[i], h[i + 1]]);
        let service_id = u(0);
        let method_id = u(2);
        let return_code = h[15];
        validate_type_and_return_code(h[14], policy.normalize(return_code, service_id, method_id))?;
        let total = n
            .checked_add(LENGTH_FIELD_OVERHEAD)
            .ok_or(Error::TooLarge)?;
        Ok((
            Message {
                service_id,
                method_id,
                client_id: u(8),
                session_id: u(10),
                interface_version: h[13],
                message_type: h[14],
                return_code,
                payload: Bytes::new(),
            },
            total,
        ))
    }
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<Vec<Message>, Error> {
        if self.failed {
            return Err(Error::Length);
        }
        let mut out = Vec::new();
        let result = (|| {
            while !bytes.is_empty() {
                if self.buffer.is_empty() && bytes.len() >= HEADER_BYTES {
                    let h = &bytes[..HEADER_BYTES];
                    let (header, total) = match Self::parse_header(h, self.policy) {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            self.buffer.extend_from_slice(h);
                            return Err(err);
                        }
                    };
                    // Reserve before allocating from a peer's advertised length.
                    let reservation = match self.budget.try_reserve(total) {
                        Ok(reservation) => reservation,
                        Err(_) => {
                            self.buffer.extend_from_slice(h);
                            return Err(Error::ResourceExhausted);
                        }
                    };
                    if total <= bytes.len() {
                        // Direct fast-path: complete frame sits contiguously in `bytes`;
                        // allocate only payload bytes and skip staging in `self.buffer`.
                        let payload = if total > HEADER_BYTES {
                            reservation.attach_vec(bytes[HEADER_BYTES..total].to_vec())
                        } else {
                            drop(reservation);
                            Bytes::new()
                        };
                        out.push(Message { payload, ..header });
                        bytes = &bytes[total..];
                        continue;
                    }
                    let mut frame = BytesMut::with_capacity(total);
                    frame.extend_from_slice(bytes);
                    self.buffer = frame;
                    self.reservation = Some(reservation);
                    break;
                }
                let target = if self.buffer.len() < HEADER_BYTES {
                    HEADER_BYTES
                } else {
                    (u32::from_be_bytes(self.buffer[4..8].try_into().unwrap()) as usize)
                        .checked_add(LENGTH_FIELD_OVERHEAD)
                        .ok_or(Error::TooLarge)?
                };
                let take = (target - self.buffer.len()).min(bytes.len());
                self.buffer.extend_from_slice(&bytes[..take]);
                bytes = &bytes[take..];
                if self.buffer.len() == HEADER_BYTES && self.reservation.is_none() {
                    let (_, total) = Self::parse_header(&self.buffer, self.policy)?;
                    // Reserve before allocating from a peer's advertised length.
                    let reservation = self
                        .budget
                        .try_reserve(total)
                        .map_err(|_| Error::ResourceExhausted)?;
                    let mut frame = BytesMut::with_capacity(total);
                    frame.extend_from_slice(&self.buffer);
                    self.buffer = frame;
                    self.reservation = Some(reservation);
                }
                if self.reservation.is_some() {
                    let total = (u32::from_be_bytes(self.buffer[4..8].try_into().unwrap())
                        as usize)
                        + LENGTH_FIELD_OVERHEAD;
                    if self.buffer.len() == total {
                        let bytes = self
                            .reservation
                            .take()
                            .unwrap()
                            .attach(self.buffer.split().freeze());
                        out.push(Message::decode_owned(bytes, usize::MAX, self.policy)?);
                    }
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => Ok(out),
            Err(error) => {
                self.failed = true;
                self.buffer = BytesMut::from(&self.buffer[..self.buffer.len().min(HEADER_BYTES)]);
                self.reservation = None;
                self.valid_prefix = out;
                Err(error)
            }
        }
    }
    /// Header of the first invalid frame, retained without its untrusted body.
    pub fn failure_header(&self) -> Option<&[u8]> {
        self.failed.then_some(&self.buffer[..])
    }
    /// Valid frames preceding a failure in the same push must still be processed.
    pub fn take_valid_prefix(&mut self) -> Vec<Message> {
        std::mem::take(&mut self.valid_prefix)
    }
    pub fn finish(&self) -> Result<(), Error> {
        if self.failed || !self.buffer.is_empty() {
            Err(Error::Truncated)
        } else {
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tcp_rejects_tp_before_application_delivery() {
        let mut packet = message(4);
        packet.message_type = message_type::TP_FLAG;
        assert_eq!(
            TcpDecoder::new(1400, Default::default()).push(&packet.encode().unwrap()),
            Err(Error::MessageType)
        );
    }
    pub fn message(n: usize) -> Message {
        Message {
            service_id: 0x1234,
            method_id: 1,
            client_id: 2,
            session_id: 3,
            interface_version: 1,
            message_type: message_type::REQUEST,
            return_code: return_code::OK,
            payload: vec![7; n].into(),
        }
    }
    #[test]
    fn receive_return_code_policy_is_shared_by_udp_tcp_and_tp_but_not_sd() {
        let mut raw = message(4).encode().unwrap();
        raw[15] = 0xc0;
        assert_eq!(
            Message::decode(&raw, 100, ReceiveReturnCode::FullByte),
            Err(Error::ReturnCode)
        );
        let decoded = Message::decode(&raw, 100, ReceiveReturnCode::Low6Bits).unwrap();
        assert_eq!(decoded.return_code, 0xc0);
        assert_eq!(
            ReceiveReturnCode::Low6Bits.normalize(
                decoded.return_code,
                decoded.service_id,
                decoded.method_id
            ),
            0
        );
        for cut in 1..raw.len() {
            let mut decoder = TcpDecoder::new(100, ReceiveReturnCode::Low6Bits);
            assert!(decoder.push(&raw[..cut]).unwrap().is_empty());
            assert_eq!(decoder.push(&raw[cut..]).unwrap(), vec![decoded.clone()]);
        }
        let mut bad = raw.clone();
        bad[15] = 0xc1;
        let batch = [raw.as_slice(), bad.as_slice()].concat();
        let result = decode_datagram(&batch, 100, ReceiveReturnCode::Low6Bits);
        assert_eq!(result[0], Ok(decoded.clone()));
        assert_eq!(result[1], Err(Error::ReturnCode));
        assert_eq!(
            decode_datagram_owned(batch.into(), 100, ReceiveReturnCode::Low6Bits),
            result
        );
        raw[14] |= message_type::TP_FLAG;
        assert_eq!(
            Message::decode(&raw, 100, ReceiveReturnCode::Low6Bits)
                .unwrap()
                .return_code,
            0xc0
        );
        raw[0..4].copy_from_slice(&[0xff, 0xff, 0x81, 0]);
        raw[14] = message_type::NOTIFICATION;
        assert_eq!(
            Message::decode(&raw, 100, ReceiveReturnCode::Low6Bits),
            Err(Error::ReturnCode)
        );
        // Full-byte responses preserve application codes, while six-bit
        // interpretation changes only the explicitly selected receive path.
        raw[0..4].copy_from_slice(&[0x12, 0x34, 0, 1]);
        raw[14] = message_type::RESPONSE;
        raw[15] = 0xc1;
        assert_eq!(
            Message::decode(&raw, 100, ReceiveReturnCode::FullByte)
                .unwrap()
                .return_code,
            0xc1
        );
        assert_eq!(
            Message::decode(&raw, 100, ReceiveReturnCode::Low6Bits)
                .unwrap()
                .return_code,
            0xc1
        );
        assert_eq!(ReceiveReturnCode::Low6Bits.normalize(raw[15], 0x1234, 1), 1);
    }
    #[test]
    fn tcp_failure_retains_header_and_preceding_frame() {
        let good = message(4);
        let mut bytes = good.encode().unwrap();
        let mut bad = message(0).encode().unwrap();
        bad[12] = 2;
        bytes.extend(&bad);
        let mut decoder = TcpDecoder::new(100, Default::default());
        assert_eq!(decoder.push(&bytes), Err(Error::Version));
        assert_eq!(decoder.failure_header(), Some(bad.as_slice()));
        assert_eq!(decoder.take_valid_prefix(), vec![good]);
        assert!(decoder.take_valid_prefix().is_empty());
    }
    #[test]
    fn golden_header() {
        let b = message(0).encode().unwrap();
        assert_eq!(b, [0x12, 0x34, 0, 1, 0, 0, 0, 8, 0, 2, 0, 3, 1, 1, 0, 0]);
        assert_eq!(
            Message::decode(&b, 0, Default::default()).unwrap(),
            message(0)
        );
    }
    #[test]
    fn tcp_every_byte_and_combined() {
        let mut b = message(40).encode().unwrap();
        b.extend(message(0).encode().unwrap());
        let mut d = TcpDecoder::new(80, Default::default());
        let mut out = vec![];
        for x in b {
            out.extend(d.push(&[x]).unwrap())
        }
        assert_eq!(out, vec![message(40), message(0)]);
        assert!(d.finish().is_ok());
    }
    #[test]
    fn tcp_read_boundary_splits_next_header_after_large_payload() {
        let chunk = 16 * 1024;
        let frames = [message(2 * chunk - 19), message(64), message(0)];
        let bytes: Vec<_> = frames.iter().flat_map(|m| m.encode().unwrap()).collect();
        let mut decoder = TcpDecoder::new(bytes.len(), Default::default());
        let mut received = Vec::new();
        for part in bytes.chunks(chunk) {
            received.extend(decoder.push(part).unwrap());
        }
        assert_eq!(received, frames);
        decoder.finish().unwrap();
    }
    #[test]
    fn malformed_length_and_limit() {
        let mut b = message(1).encode().unwrap();
        assert_eq!(
            Message::decode(&b, 0, Default::default()),
            Err(Error::TooLarge)
        );
        b[7] = 7;
        assert_eq!(
            Message::decode(&b, 99, Default::default()),
            Err(Error::Length)
        );
    }
    #[test]
    fn datagram_preserves_prefix() {
        let mut b = message(0).encode().unwrap();
        b.extend([0; 4]);
        let out = decode_datagram(&b, 10, Default::default());
        assert!(out[0].is_ok());
        assert_eq!(out[1], Err(Error::Truncated));
    }
}
#[cfg(test)]
mod adversarial_tests {
    use super::*;
    #[test]
    fn every_truncated_header_is_rejected() {
        for n in 0..16 {
            assert_eq!(
                Message::decode(&vec![0; n], 100, Default::default()),
                Err(Error::Truncated)
            )
        }
    }
    #[test]
    fn arbitrary_inputs_do_not_panic() {
        let mut x = 17u64;
        for n in 0..512 {
            let b: Vec<u8> = (0..n)
                .map(|_| {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (x >> 32) as u8
                })
                .collect();
            let _ = Message::decode(&b, 4096, Default::default());
            let _ = decode_datagram(&b, 4096, Default::default());
            let mut t = TcpDecoder::new(4096, Default::default());
            let _ = t.push(&b);
        }
    }
    #[test]
    fn tcp_rejects_exhausted_budget_before_body() {
        let mut b = [0u8; 16];
        b[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        b[12] = 1;
        let mut d = TcpDecoder::new(1024, Default::default());
        assert_eq!(d.push(&b), Err(Error::ResourceExhausted));
        assert!(d.push(&[]).is_err());
    }
}

#[cfg(test)]
mod error_response_tests {
    use super::*;
    #[test]
    fn invalid_error_return_codes_are_rejected_before_stream_allocation() {
        for (kind, code) in [
            (message_type::ERROR, return_code::OK),
            (message_type::ERROR, return_code::NOT_REACHABLE),
            (message_type::ERROR, return_code::TIMEOUT),
            (message_type::RESPONSE, return_code::NOT_REACHABLE),
            (message_type::RESPONSE, return_code::TIMEOUT),
        ] {
            let mut message = tests::message(0);
            message.message_type = kind;
            message.return_code = code;
            assert_eq!(message.encode(), Err(Error::ReturnCode));
            let mut raw = tests::message(0).encode().unwrap();
            raw[14] = kind;
            raw[15] = code;
            assert_eq!(
                Message::decode(&raw, 1400, Default::default()),
                Err(Error::ReturnCode)
            );
            assert_eq!(
                TcpDecoder::new(1400, Default::default()).push(&raw),
                Err(Error::ReturnCode)
            );
            // Reject only the invalid datagram message, not a following valid one.
            raw.extend(tests::message(0).encode().unwrap());
            let decoded = decode_datagram(&raw, 1400, Default::default());
            assert_eq!(decoded.len(), 2);
            assert_eq!(decoded[0], Err(Error::ReturnCode));
            assert!(decoded[1].is_ok());
        }
        for (kind, code) in [
            (message_type::RESPONSE, return_code::OK),
            (message_type::RESPONSE, 0x20),
            (message_type::ERROR, 0x20),
            (message_type::ERROR, return_code::NOT_OK),
        ] {
            let mut message = tests::message(0);
            message.message_type = kind;
            message.return_code = code;
            assert!(Message::decode(&message.encode().unwrap(), 1400, Default::default()).is_ok());
        }
    }
    #[test]
    fn prs_00190_00537_00539_error_header_and_suppression() {
        let mut b = [0x12, 0x34, 0, 1, 0, 0, 0, 8, 0, 9, 0, 8, 2, 3, 0, 0];
        let m = malformed_request_response(&b, &Error::Version, true, Default::default()).unwrap();
        assert_eq!(
            m.encode().unwrap(),
            [0x12, 0x34, 0, 1, 0, 0, 0, 8, 0, 9, 0, 8, 1, 3, 0x81, 7]
        );
        assert!(
            malformed_request_response(&b, &Error::Version, false, Default::default()).is_none()
        );
        for kind in [1, 2, 0x20, 0x80, 0x81] {
            b[14] = kind;
            assert!(
                malformed_request_response(&b, &Error::Length, true, Default::default()).is_none()
            );
        }
        assert!(
            malformed_request_response(&b[..15], &Error::Truncated, true, Default::default())
                .is_none()
        );
    }
}

#[cfg(test)]
mod shared_payload_tests {
    use super::*;
    fn message() -> Message {
        Message {
            service_id: 1,
            method_id: 2,
            client_id: 3,
            session_id: 4,
            interface_version: 1,
            message_type: message_type::REQUEST,
            return_code: return_code::OK,
            payload: vec![7; 65536].into(),
        }
    }
    #[test]
    fn owned_decode_and_tp_slices_retain_original_payload_addresses() {
        let original = message();
        let encoded: Bytes = original.encode().unwrap().into();
        let pointer = encoded[16..].as_ptr();
        let decoded = Message::decode_owned(encoded, 65536, Default::default()).unwrap();
        assert_eq!(decoded.payload.as_ptr(), pointer);
        let parts = segment_parts(
            &original,
            &TpConfig {
                datagram_budget: 1416,
            },
        )
        .unwrap();
        let mut offset = 0;
        let mut reassembler = Reassembler::new(256 * 1024, 2, 100);
        let mut result = None;
        for part in parts {
            assert_eq!(part.payload.as_ptr(), original.payload[offset..].as_ptr());
            offset += part.payload.len();
            let packet =
                Message::decode_owned(part.encode().into(), 65536, Default::default()).unwrap();
            result = reassembler.push(1, packet, 0).unwrap().or(result);
        }
        assert_eq!(offset, 65536);
        assert_eq!(result, Some(original));
    }
    #[test]
    fn truncated_receive_capacity_is_not_pinned_by_small_payload() {
        let mut original = message();
        original.payload = Bytes::from_static(b"small");
        let mut buffer = Vec::with_capacity(65536);
        buffer.extend_from_slice(&original.encode().unwrap());
        let pointer = buffer[16..].as_ptr();
        let result = Message::decode_owned(buffer.into(), 65536, Default::default()).unwrap();
        assert_ne!(result.payload.as_ptr(), pointer);
        let retained = result.payload.try_into_mut().unwrap();
        assert!(retained.capacity() <= retained.len() + 64);
    }
    #[test]
    fn tcp_decoder_freezes_accumulation_without_payload_copy() {
        let original = message();
        let encoded = original.encode().unwrap();
        let mut decoder = TcpDecoder::new(65536 + 16, Default::default());
        decoder.push(&encoded[..17]).unwrap();
        let pointer = decoder.buffer[16..].as_ptr();
        let messages = decoder.push(&encoded[17..]).unwrap();
        assert_eq!(messages[0].payload.as_ptr(), pointer);
        assert_eq!(messages[0], original);
    }
    #[test]
    fn message_decode_and_tcp_fast_path_allocate_payload_only() {
        let mut empty = message();
        empty.payload = Bytes::new();
        let empty_raw = empty.encode().unwrap();
        let decoded_empty = Message::decode(&empty_raw, 1024, Default::default()).unwrap();
        assert_eq!(decoded_empty, empty);
        assert!(decoded_empty.payload.is_empty());

        let mut small = message();
        small.payload = Bytes::from_static(b"payload-only");
        let small_raw = small.encode().unwrap();
        let decoded_small = Message::decode(&small_raw, 1024, Default::default()).unwrap();
        assert_eq!(decoded_small, small);
        assert_eq!(
            decoded_small.payload.try_into_mut().unwrap().capacity(),
            b"payload-only".len()
        );

        let batch = [
            empty_raw.as_slice(),
            small_raw.as_slice(),
            empty_raw.as_slice(),
        ]
        .concat();
        let budget = ByteBudget::new(256);
        let mut decoder = TcpDecoder::with_budget(budget.clone(), Default::default());
        let frames = decoder.push(&batch).unwrap();
        assert_eq!(frames, vec![empty.clone(), small, empty]);
        assert!(decoder.buffer.is_empty());
        assert_eq!(budget.used(), small_raw.len());
        drop(frames);
        assert_eq!(budget.used(), 0);
        decoder.finish().unwrap();
    }
}

#[cfg(test)]
mod receive_budget_tests {
    use super::*;
    #[test]
    fn large_tcp_payloads_share_budget_until_last_reference_is_released() {
        let budget = ByteBudget::new(8 * 1024 * 1024);
        let message = Message {
            service_id: 1,
            method_id: 1,
            client_id: 1,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::REQUEST,
            return_code: return_code::OK,
            payload: vec![9; 5 * 1024 * 1024].into(),
        };
        let encoded = message.encode().unwrap();
        let mut decoder = TcpDecoder::with_budget(budget.clone(), Default::default());
        let held = decoder.push(&encoded).unwrap().pop().unwrap();
        assert_eq!(held, message);
        let alias = held.payload.slice(..1);
        let mut next = message.clone();
        next.payload = vec![8; 4 * 1024 * 1024].into();
        assert_eq!(
            decoder.push(&next.encode_header().unwrap()),
            Err(Error::ResourceExhausted)
        );
        drop(held);
        assert!(budget.used() > 5 * 1024 * 1024);
        drop(alias);
        assert_eq!(budget.used(), 0);
        let mut replacement = TcpDecoder::with_budget(budget.clone(), Default::default());
        assert_eq!(
            replacement.push(&next.encode().unwrap()).unwrap(),
            vec![next]
        );
        assert_eq!(budget.used(), 0);
        // A partial frame also releases its reserved body on connection teardown.
        replacement.push(&message.encode_header().unwrap()).unwrap();
        assert!(budget.used() > 5 * 1024 * 1024);
        drop(replacement);
        assert_eq!(budget.used(), 0);
    }
}

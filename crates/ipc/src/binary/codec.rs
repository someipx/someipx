//! Low-level binary IPC frame head, encoder, decoder, and shared field codecs.

use crate::*;
use bytes::Bytes;

const INLINE_HEAD: usize = 96;
pub(super) const WIRE_PREFIX_FLAG: u8 = 0x80;

pub(super) enum FrameHead {
    Inline([u8; INLINE_HEAD], usize),
    Heap(Vec<u8>),
}

impl FrameHead {
    pub(super) fn new() -> Self {
        Self::Inline([0; INLINE_HEAD], 16)
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline(buf, len) => &buf[..*len],
            Self::Heap(buf) => buf,
        }
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Inline(buf, len) => &mut buf[..*len],
            Self::Heap(buf) => buf,
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Inline(_, len) => *len,
            Self::Heap(buf) => buf.len(),
        }
    }

    pub(super) fn extend_from_slice(&mut self, v: &[u8]) {
        match self {
            Self::Inline(buf, len) => {
                if *len + v.len() <= INLINE_HEAD {
                    buf[*len..*len + v.len()].copy_from_slice(v);
                    *len += v.len();
                } else {
                    let mut heap = Vec::with_capacity((*len + v.len()).max(256));
                    heap.extend_from_slice(&buf[..*len]);
                    heap.extend_from_slice(v);
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(buf) => buf.extend_from_slice(v),
        }
    }
}

pub struct EncodedFrame {
    pub(super) head: FrameHead,
    pub payload: Bytes,
}

impl EncodedFrame {
    /// Construct directly from header, metadata and payload slices (primarily for tests).
    pub fn from_parts(header: [u8; 16], metadata: &[u8], payload: Bytes) -> Self {
        let mut head = FrameHead::new();
        head.as_mut_slice()[..16].copy_from_slice(&header);
        head.extend_from_slice(metadata);
        Self { head, payload }
    }

    /// Contiguous 16-byte frame header followed by encoded metadata.
    pub fn head(&self) -> &[u8] {
        self.head.as_slice()
    }

    pub fn header(&self) -> [u8; 16] {
        self.head()[..16].try_into().unwrap()
    }

    pub fn metadata(&self) -> &[u8] {
        &self.head()[16..]
    }

    pub fn wire_len(&self) -> usize {
        self.head.len() + self.payload.len()
    }

    /// Assign the sequence number after the SDK has admitted this request.
    pub fn stamp_request_id(&mut self, id: u64) {
        self.head.as_mut_slice()[16..24].copy_from_slice(&id.to_be_bytes());
    }

    /// Called only for sampled replies (`Command::Reply` with `timing: Some(_)`).
    /// `Command::Reply` places optional `wire_prefix` before the `timing` block so
    /// `write_started` is always the final 8 bytes of the metadata head and can be
    /// stamped in place without encoding or copying the payload again.
    pub fn stamp_reply_write(&mut self, ns: u64) {
        let buf = self.head.as_mut_slice();
        debug_assert!(buf.len() >= 16 + 8);
        let tail = buf.len() - 8;
        buf[tail..].copy_from_slice(&ns.to_be_bytes());
    }
}

pub(super) fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid binary IPC")
}

pub(super) struct Encoder {
    pub(super) head: FrameHead,
    pub(super) payload: Bytes,
    pub(super) overflow: bool,
    pub(super) limit: usize,
}

impl Encoder {
    pub(super) fn extend(&mut self, v: &[u8]) {
        let meta_len = self.head.len() - 16;
        if v.len() > self.limit.saturating_sub(meta_len) {
            self.overflow = true
        } else {
            self.head.extend_from_slice(v)
        }
    }

    pub(super) fn finish(self) -> io::Result<(FrameHead, Bytes)> {
        if self.overflow {
            Err(bad())
        } else {
            Ok((self.head, self.payload))
        }
    }

    pub(super) fn u8(&mut self, v: &u8) {
        self.extend(&[*v])
    }

    pub(super) fn bool(&mut self, v: &bool) {
        self.u8(&u8::from(*v))
    }

    pub(super) fn u16(&mut self, v: &u16) {
        self.extend(&v.to_be_bytes())
    }

    pub(super) fn u32(&mut self, v: &u32) {
        self.extend(&v.to_be_bytes())
    }

    pub(super) fn u64(&mut self, v: &u64) {
        self.extend(&v.to_be_bytes())
    }

    pub(super) fn str(&mut self, v: &str) {
        self.u32(&(v.len() as u32));
        self.extend(v.as_bytes())
    }

    pub(super) fn key(&mut self, v: &ServiceKey) {
        self.str(&v.domain);
        self.u16(&v.service_id);
        self.u16(&v.instance_id);
        self.u8(&v.major)
    }

    pub(super) fn request_context(&mut self, context: &RequestContext) {
        self.u64(&context.daemon_boot);
        self.u64(&context.trace_id);
        self.u64(&context.deadline_unix_ms);
        match context.deadline_local {
            None => self.u8(&0),
            Some(deadline) => {
                self.u8(&1);
                self.u8(&(deadline.kind as u8));
                self.u64(&deadline.deadline_ns);
            }
        }
        match &context.origin {
            RequestOrigin::Unknown => self.u8(&0),
            RequestOrigin::Local {
                application,
                session_id,
            } => {
                self.u8(&1);
                self.str(application);
                self.u64(session_id);
            }
            RequestOrigin::Network {
                peer,
                transport,
                client_id,
                session_id,
            } => {
                match peer {
                    std::net::SocketAddr::V4(addr) => {
                        self.u8(&4);
                        self.extend(&addr.ip().octets());
                    }
                    std::net::SocketAddr::V6(addr) => {
                        self.u8(&6);
                        self.extend(&addr.ip().octets());
                        self.u32(&addr.flowinfo());
                        self.u32(&addr.scope_id());
                    }
                }
                self.u16(&peer.port());
                self.u8(&(*transport as u8));
                self.u16(client_id);
                self.u16(session_id);
            }
        }
    }

    pub(super) fn session(&mut self, v: &Session) {
        self.u64(&v.boot);
        self.u64(&v.id);
        self.u64(&v.generation)
    }

    pub(super) fn payload(&mut self, v: &Payload) {
        self.payload = v.bytes.clone()
    }

    pub(super) fn initial(&mut self, v: &Option<Payload>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.payload(v)
        }
    }

    pub(super) fn events(&mut self, v: &[u16]) {
        self.u32(&(v.len() as u32));
        for n in v {
            self.u16(n)
        }
    }

    pub(super) fn json(&mut self, v: &serde_json::Value) {
        struct Capped(Vec<u8>);
        impl io::Write for Capped {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes.len() > MAX_FRAME.saturating_sub(self.0.len()) {
                    return Err(bad());
                }
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut output = Capped(Vec::new());
        if serde_json::to_writer(&mut output, v).is_err() {
            self.overflow = true;
            return;
        }
        self.u32(&(output.0.len() as u32));
        self.extend(&output.0)
    }

    pub(super) fn error(&mut self, v: &Error) {
        self.u8(&(v.code.clone() as u8));
        self.str(&v.message);
        self.u8(&v.resource_cause.map_or(0, |cause| cause as u8));
    }

    pub(super) fn grant_key(&mut self, v: &GrantKey) {
        self.u64(&v.issuer_boot);
        self.u64(&v.grant_id);
    }

    pub(super) fn direct_role(&mut self, v: &DirectRole) {
        self.u8(&(*v as u8));
    }

    pub(super) fn direct_peer_ref(&mut self, v: &DirectPeerRef) {
        self.session(&v.session);
        self.str(&v.application);
    }

    pub(super) fn control_resource_ref(&mut self, v: &ControlResourceRef) {
        self.session(&v.session);
        self.u64(&v.handle);
    }

    pub(super) fn direct_grant(&mut self, v: &DirectGrant) {
        self.u64(&v.channel);
        self.grant_key(&v.key);
        self.u64(&v.generation);
        self.direct_role(&v.role);
        self.key(&v.service);
        self.u32(&v.minor);
        self.events(&v.methods);
        self.events(&v.fire_and_forget);
        self.u64(&v.subscription.unwrap_or(0));
        self.control_resource_ref(&v.provider_resource);
        self.control_resource_ref(&v.token_resource);
        self.direct_peer_ref(&v.peer);
    }

    pub(super) fn state(&mut self, v: &SubscriptionState) {
        self.u8(&(*v as u8))
    }

    pub(super) fn o8(&mut self, v: &Option<u8>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u8(v)
        }
    }

    pub(super) fn o16(&mut self, v: &Option<u16>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u16(v)
        }
    }

    pub(super) fn o32(&mut self, v: &Option<u32>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u32(v)
        }
    }
}

pub(super) struct Decoder<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
    pub(super) payload: Option<Bytes>,
}

impl<'a> Decoder<'a> {
    pub(super) fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(bad)?;
        if end > self.bytes.len() {
            return Err(bad());
        }
        let start = self.pos;
        self.pos = end;
        Ok(&self.bytes[start..end])
    }

    pub(super) fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad()),
        }
    }

    pub(super) fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub(super) fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(super) fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    pub(super) fn str(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| bad())
    }

    pub(super) fn key(&mut self) -> io::Result<ServiceKey> {
        Ok(ServiceKey {
            domain: self.str()?,
            service_id: self.u16()?,
            instance_id: self.u16()?,
            major: self.u8()?,
        })
    }

    pub(super) fn request_context(&mut self) -> io::Result<RequestContext> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
        let daemon_boot = self.u64()?;
        let trace_id = self.u64()?;
        let deadline_unix_ms = self.u64()?;
        let deadline_local = match self.u8()? {
            0 => None,
            1 => {
                let kind = LocalClockKind::from_wire(self.u8()?).ok_or_else(bad)?;
                let deadline_ns = self.u64()?;
                let deadline = LocalDeadline { kind, deadline_ns };
                if !deadline.is_valid() {
                    return Err(bad());
                }
                Some(deadline)
            }
            _ => return Err(bad()),
        };
        let origin = match self.u8()? {
            0 => RequestOrigin::Unknown,
            1 => RequestOrigin::Local {
                application: self.str()?,
                session_id: self.u64()?,
            },
            family @ (4 | 6) => {
                let peer = if family == 4 {
                    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(self.take(4)?).unwrap());
                    SocketAddr::new(ip.into(), self.u16()?)
                } else {
                    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(self.take(16)?).unwrap());
                    let flow = self.u32()?;
                    let scope = self.u32()?;
                    SocketAddrV6::new(ip, self.u16()?, flow, scope).into()
                };
                let transport = match self.u8()? {
                    0 => RequestTransport::Local,
                    1 => RequestTransport::Udp,
                    2 => RequestTransport::Tcp,
                    3 => RequestTransport::Tls,
                    4 => RequestTransport::Dtls,
                    _ => return Err(bad()),
                };
                RequestOrigin::Network {
                    peer,
                    transport,
                    client_id: self.u16()?,
                    session_id: self.u16()?,
                }
            }
            _ => return Err(bad()),
        };
        Ok(RequestContext {
            origin,
            daemon_boot,
            trace_id,
            deadline_unix_ms,
            deadline_local,
        })
    }

    pub(super) fn session(&mut self) -> io::Result<Session> {
        Ok(Session {
            boot: self.u64()?,
            id: self.u64()?,
            generation: self.u64()?,
        })
    }

    pub(super) fn payload(&mut self) -> io::Result<Payload> {
        self.payload.take().map(Payload::from_bytes).ok_or_else(bad)
    }

    pub(super) fn initial(&mut self) -> io::Result<Option<Payload>> {
        if self.bool()? {
            Ok(Some(self.payload()?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn events(&mut self) -> io::Result<Vec<u16>> {
        let n = self.u32()? as usize;
        if n > self.bytes.len().saturating_sub(self.pos) / 2 {
            return Err(bad());
        }
        (0..n).map(|_| self.u16()).collect()
    }

    pub(super) fn json(&mut self) -> io::Result<serde_json::Value> {
        serde_json::from_str(&self.str()?).map_err(|_| bad())
    }

    pub(super) fn error(&mut self) -> io::Result<Error> {
        let code = match self.u8()? {
            0 => ErrorCode::InvalidConfig,
            1 => ErrorCode::Conflict,
            2 => ErrorCode::NotOwner,
            3 => ErrorCode::StaleHandle,
            4 => ErrorCode::AlreadyReleased,
            5 => ErrorCode::Unavailable,
            6 => ErrorCode::Timeout,
            7 => ErrorCode::Cancelled,
            8 => ErrorCode::Disconnected,
            9 => ErrorCode::ResourceExhausted,
            10 => ErrorCode::InvalidMessage,
            11 => ErrorCode::Unsupported,
            12 => ErrorCode::Transport,
            13 => ErrorCode::Internal,
            _ => return Err(bad()),
        };
        let message = self.str()?;
        let resource_cause = match self.u8()? {
            0 => None,
            1 => Some(ResourceCause::ItemsExhausted),
            2 => Some(ResourceCause::BytesExhausted),
            3 => Some(ResourceCause::SingleItemTooLarge),
            4 => Some(ResourceCause::IdSpaceExhausted),
            5 => Some(ResourceCause::AllocFailed),
            _ => return Err(bad()),
        };
        Ok(Error {
            code,
            message,
            resource_cause,
        })
    }

    pub(super) fn grant_key(&mut self) -> io::Result<GrantKey> {
        Ok(GrantKey {
            issuer_boot: self.u64()?,
            grant_id: self.u64()?,
        })
    }

    pub(super) fn direct_role(&mut self) -> io::Result<DirectRole> {
        match self.u8()? {
            0 => Ok(DirectRole::Caller),
            1 => Ok(DirectRole::Provider),
            _ => Err(bad()),
        }
    }

    pub(super) fn direct_peer_ref(&mut self) -> io::Result<DirectPeerRef> {
        Ok(DirectPeerRef {
            session: self.session()?,
            application: self.str()?,
        })
    }

    pub(super) fn control_resource_ref(&mut self) -> io::Result<ControlResourceRef> {
        Ok(ControlResourceRef {
            session: self.session()?,
            handle: self.u64()?,
        })
    }

    pub(super) fn direct_grant(&mut self) -> io::Result<DirectGrant> {
        Ok(DirectGrant {
            channel: self.u64()?,
            key: self.grant_key()?,
            generation: self.u64()?,
            role: self.direct_role()?,
            service: self.key()?,
            minor: self.u32()?,
            methods: self.events()?,
            fire_and_forget: self.events()?,
            subscription: Some(self.u64()?).filter(|h| *h != 0),
            provider_resource: self.control_resource_ref()?,
            token_resource: self.control_resource_ref()?,
            peer: self.direct_peer_ref()?,
        })
    }

    pub(super) fn state(&mut self) -> io::Result<SubscriptionState> {
        Ok(match self.u8()? {
            0 => SubscriptionState::WaitingService,
            1 => SubscriptionState::WaitingTransport,
            2 => SubscriptionState::PendingAck,
            3 => SubscriptionState::Active,
            4 => SubscriptionState::Rejected,
            5 => SubscriptionState::Expired,
            6 => SubscriptionState::Recovering,
            7 => SubscriptionState::Closed,
            _ => return Err(bad()),
        })
    }

    pub(super) fn o8(&mut self) -> io::Result<Option<u8>> {
        if self.bool()? {
            Ok(Some(self.u8()?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn o16(&mut self) -> io::Result<Option<u16>> {
        if self.bool()? {
            Ok(Some(self.u16()?))
        } else {
            Ok(None)
        }
    }

    pub(super) fn o32(&mut self) -> io::Result<Option<u32>> {
        if self.bool()? {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }
}

pub(super) fn encode_tag(e: &mut Encoder, base: u8, prefix: &Option<[u8; 8]>) {
    e.u8(&(base
        | if prefix.is_some() {
            WIRE_PREFIX_FLAG
        } else {
            0
        }));
}

pub(super) fn encode_prefix_tail(e: &mut Encoder, prefix: &Option<[u8; 8]>) {
    if let Some(p) = prefix {
        e.extend(p);
    }
}

pub(super) fn decode_prefix_tail(
    d: &mut Decoder<'_>,
    has_prefix: bool,
) -> io::Result<Option<[u8; 8]>> {
    if has_prefix {
        Ok(Some(d.take(8)?.try_into().unwrap()))
    } else {
        Ok(None)
    }
}

pub(super) fn encode_client_id_map(e: &mut Encoder, map: &std::collections::BTreeMap<String, u16>) {
    e.u32(&(map.len() as u32));
    for (domain, id) in map {
        e.str(domain);
        e.u16(id);
    }
}

pub(super) fn decode_client_id_map(
    d: &mut Decoder<'_>,
) -> io::Result<std::collections::BTreeMap<String, u16>> {
    let n = d.u32()? as usize;
    if n > d.bytes.len().saturating_sub(d.pos) / 6 {
        return Err(bad());
    }
    let mut map = std::collections::BTreeMap::new();
    for _ in 0..n {
        let domain = d.str()?;
        let id = d.u16()?;
        if map.insert(domain, id).is_some() {
            return Err(bad());
        }
    }
    Ok(map)
}

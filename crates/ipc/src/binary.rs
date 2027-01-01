//! Binary IPC framing. All integers are big endian; strings use u32 byte lengths.
//! Business bytes occupy the frame tail and are shared on decode.
use super::*;
#[cfg(test)]
use crate::protocol::message_type;
#[cfg(test)]
use crate::protocol::return_code;
use bytes::Bytes;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Control,
    Data,
}
#[derive(Debug)]
pub struct Frame<T> {
    pub lane: Lane,
    pub value: T,
}
const INLINE_HEAD: usize = 96;

enum FrameHead {
    Inline([u8; INLINE_HEAD], usize),
    Heap(Vec<u8>),
}
impl FrameHead {
    fn new() -> Self {
        Self::Inline([0; INLINE_HEAD], 16)
    }
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline(buf, len) => &buf[..*len],
            Self::Heap(buf) => buf,
        }
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Inline(buf, len) => &mut buf[..*len],
            Self::Heap(buf) => buf,
        }
    }
    fn len(&self) -> usize {
        match self {
            Self::Inline(_, len) => *len,
            Self::Heap(buf) => buf.len(),
        }
    }
    fn extend_from_slice(&mut self, v: &[u8]) {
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
    head: FrameHead,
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
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid binary IPC")
}
struct Encoder {
    head: FrameHead,
    payload: Bytes,
    overflow: bool,
    limit: usize,
}
impl Encoder {
    fn extend(&mut self, v: &[u8]) {
        let meta_len = self.head.len() - 16;
        if v.len() > self.limit.saturating_sub(meta_len) {
            self.overflow = true
        } else {
            self.head.extend_from_slice(v)
        }
    }
    fn finish(self) -> io::Result<(FrameHead, Bytes)> {
        if self.overflow {
            Err(bad())
        } else {
            Ok((self.head, self.payload))
        }
    }
    fn u8(&mut self, v: &u8) {
        self.extend(&[*v])
    }
    fn bool(&mut self, v: &bool) {
        self.u8(&u8::from(*v))
    }
    fn u16(&mut self, v: &u16) {
        self.extend(&v.to_be_bytes())
    }
    fn u32(&mut self, v: &u32) {
        self.extend(&v.to_be_bytes())
    }
    fn u64(&mut self, v: &u64) {
        self.extend(&v.to_be_bytes())
    }
    fn str(&mut self, v: &str) {
        self.u32(&(v.len() as u32));
        self.extend(v.as_bytes())
    }
    fn key(&mut self, v: &ServiceKey) {
        self.str(&v.domain);
        self.u16(&v.service_id);
        self.u16(&v.instance_id);
        self.u8(&v.major)
    }
    fn request_context(&mut self, context: &RequestContext) {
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
    fn session(&mut self, v: &Session) {
        self.u64(&v.boot);
        self.u64(&v.id);
        self.u64(&v.generation)
    }
    fn payload(&mut self, v: &Payload) {
        self.payload = v.bytes.clone()
    }
    fn initial(&mut self, v: &Option<Payload>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.payload(v)
        }
    }
    fn events(&mut self, v: &[u16]) {
        self.u32(&(v.len() as u32));
        for n in v {
            self.u16(n)
        }
    }
    fn json(&mut self, v: &serde_json::Value) {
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
    fn error(&mut self, v: &Error) {
        self.u8(&(v.code.clone() as u8));
        self.str(&v.message);
        self.u8(&v.resource_cause.map_or(0, |cause| cause as u8));
    }
    fn grant_key(&mut self, v: &GrantKey) {
        self.u64(&v.issuer_boot);
        self.u64(&v.grant_id);
    }
    fn direct_role(&mut self, v: &DirectRole) {
        self.u8(&(*v as u8));
    }
    fn direct_peer_ref(&mut self, v: &DirectPeerRef) {
        self.session(&v.session);
        self.str(&v.application);
    }
    fn control_resource_ref(&mut self, v: &ControlResourceRef) {
        self.session(&v.session);
        self.u64(&v.handle);
    }
    fn direct_grant(&mut self, v: &DirectGrant) {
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
    fn state(&mut self, v: &SubscriptionState) {
        self.u8(&(*v as u8))
    }
    fn o8(&mut self, v: &Option<u8>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u8(v)
        }
    }
    fn o16(&mut self, v: &Option<u16>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u16(v)
        }
    }
    fn o32(&mut self, v: &Option<u32>) {
        self.bool(&v.is_some());
        if let Some(v) = v {
            self.u32(v)
        }
    }
}
struct Decoder<'a> {
    bytes: &'a [u8],
    pos: usize,
    payload: Option<Bytes>,
}
impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(bad)?;
        if end > self.bytes.len() {
            return Err(bad());
        }
        let start = self.pos;
        self.pos = end;
        Ok(&self.bytes[start..end])
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad()),
        }
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn str(&mut self) -> io::Result<String> {
        let n = self.u32()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| bad())
    }
    fn key(&mut self) -> io::Result<ServiceKey> {
        Ok(ServiceKey {
            domain: self.str()?,
            service_id: self.u16()?,
            instance_id: self.u16()?,
            major: self.u8()?,
        })
    }
    fn request_context(&mut self) -> io::Result<RequestContext> {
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
    fn session(&mut self) -> io::Result<Session> {
        Ok(Session {
            boot: self.u64()?,
            id: self.u64()?,
            generation: self.u64()?,
        })
    }
    fn payload(&mut self) -> io::Result<Payload> {
        self.payload.take().map(Payload::from_bytes).ok_or_else(bad)
    }
    fn initial(&mut self) -> io::Result<Option<Payload>> {
        if self.bool()? {
            Ok(Some(self.payload()?))
        } else {
            Ok(None)
        }
    }
    fn events(&mut self) -> io::Result<Vec<u16>> {
        let n = self.u32()? as usize;
        if n > self.bytes.len().saturating_sub(self.pos) / 2 {
            return Err(bad());
        }
        (0..n).map(|_| self.u16()).collect()
    }
    fn json(&mut self) -> io::Result<serde_json::Value> {
        serde_json::from_str(&self.str()?).map_err(|_| bad())
    }
    fn error(&mut self) -> io::Result<Error> {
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
    fn grant_key(&mut self) -> io::Result<GrantKey> {
        Ok(GrantKey {
            issuer_boot: self.u64()?,
            grant_id: self.u64()?,
        })
    }
    fn direct_role(&mut self) -> io::Result<DirectRole> {
        match self.u8()? {
            0 => Ok(DirectRole::Caller),
            1 => Ok(DirectRole::Provider),
            _ => Err(bad()),
        }
    }
    fn direct_peer_ref(&mut self) -> io::Result<DirectPeerRef> {
        Ok(DirectPeerRef {
            session: self.session()?,
            application: self.str()?,
        })
    }
    fn control_resource_ref(&mut self) -> io::Result<ControlResourceRef> {
        Ok(ControlResourceRef {
            session: self.session()?,
            handle: self.u64()?,
        })
    }
    fn direct_grant(&mut self) -> io::Result<DirectGrant> {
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
    fn state(&mut self) -> io::Result<SubscriptionState> {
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
    fn o8(&mut self) -> io::Result<Option<u8>> {
        if self.bool()? {
            Ok(Some(self.u8()?))
        } else {
            Ok(None)
        }
    }
    fn o16(&mut self) -> io::Result<Option<u16>> {
        if self.bool()? {
            Ok(Some(self.u16()?))
        } else {
            Ok(None)
        }
    }
    fn o32(&mut self) -> io::Result<Option<u32>> {
        if self.bool()? {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }
}
const WIRE_PREFIX_FLAG: u8 = 0x80;

fn encode_tag(e: &mut Encoder, base: u8, prefix: &Option<[u8; 8]>) {
    e.u8(&(base
        | if prefix.is_some() {
            WIRE_PREFIX_FLAG
        } else {
            0
        }));
}

fn encode_prefix_tail(e: &mut Encoder, prefix: &Option<[u8; 8]>) {
    if let Some(p) = prefix {
        e.extend(p);
    }
}

fn decode_prefix_tail(d: &mut Decoder<'_>, has_prefix: bool) -> io::Result<Option<[u8; 8]>> {
    if has_prefix {
        Ok(Some(d.take(8)?.try_into().unwrap()))
    } else {
        Ok(None)
    }
}

fn encode_client_id_map(e: &mut Encoder, map: &std::collections::BTreeMap<String, u16>) {
    e.u32(&(map.len() as u32));
    for (domain, id) in map {
        e.str(domain);
        e.u16(id);
    }
}

fn decode_client_id_map(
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

fn encode_command(v: &Command, e: &mut Encoder) {
    match v {
        Command::Attach { name, config } => {
            e.u8(&1);
            e.str(name);
            e.str(config);
        }
        Command::Close => {
            e.u8(&2);
        }
        Command::Find {
            domain,
            service_id,
            instance_id,
            major,
            minor,
        } => {
            e.u8(&3);
            e.str(domain);
            e.u16(service_id);
            e.o16(instance_id);
            e.o8(major);
            e.o32(minor);
        }
        Command::Provide { service } => {
            e.u8(&4);
            e.key(service);
        }
        Command::Use { service } => {
            e.u8(&5);
            e.key(service);
        }
        Command::Release { handle } => {
            e.u8(&6);
            e.u64(handle);
        }
        Command::RegisterMethod { service, method } => {
            e.u8(&7);
            e.key(service);
            e.u16(method);
        }
        Command::RegisterEvent { service, event } => {
            e.u8(&8);
            e.key(service);
            e.u16(event);
        }
        Command::RegisterField {
            service,
            field,
            getter,
            setter,
            notifier,
            initial,
            initial_wire_prefix,
        } => {
            encode_tag(e, 9, initial_wire_prefix);
            e.key(service);
            e.u16(field);
            e.o16(getter);
            e.o16(setter);
            e.o16(notifier);
            e.initial(initial);
            encode_prefix_tail(e, initial_wire_prefix);
        }
        Command::Subscribe { service, events } => {
            e.u8(&10);
            e.key(service);
            e.events(events);
        }
        Command::PublishRemaining {
            handle,
            delivered,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 28, wire_prefix);
            e.u64(handle);
            e.u32(&(delivered.len() as u32));
            for h in delivered {
                e.u64(h)
            }
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Publish {
            handle,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 11, wire_prefix);
            e.u64(handle);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::UpdateField {
            handle,
            payload,
            notify,
            wire_prefix,
        } => {
            encode_tag(e, 12, wire_prefix);
            e.u64(handle);
            e.payload(payload);
            e.bool(notify);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Call {
            service,
            method,
            payload,
            timeout_ms,
            fire_and_forget,
            wire_prefix,
        } => {
            encode_tag(e, 13, wire_prefix);
            e.key(service);
            e.u16(method);
            e.payload(payload);
            e.u64(timeout_ms);
            e.bool(fire_and_forget);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Reply {
            confirm,
            sdk_failure,
            timing,
            token,
            message_type,
            return_code,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 14, wire_prefix);
            e.bool(confirm);
            e.u64(token);
            e.u8(message_type);
            e.u8(return_code);
            e.payload(payload);
            e.u8(&sdk_failure.map_or(0, |cause| cause as u8));
            encode_prefix_tail(e, wire_prefix);
            // Keep `timing` (ending with `write_started`) as the final bytes of
            // the metadata head so `EncodedFrame::stamp_reply_write` stamps it
            // without overwriting `wire_prefix`.
            e.bool(&timing.is_some());
            if let Some(t) = timing {
                for n in [
                    t.sdk_received,
                    t.callback_started,
                    t.reply_submitted,
                    t.write_started,
                ] {
                    e.u64(&n);
                }
            }
        }
        Command::TraceRequests {
            service_id,
            method,
            seconds,
            include_direct,
        } => {
            e.u8(&23);
            e.u16(service_id);
            e.u16(method);
            e.u16(seconds);
            e.bool(include_direct);
        }
        Command::Cancel {
            operation,
            deadline_elapsed,
        } => {
            e.u8(&15);
            e.u64(operation);
            e.bool(deadline_elapsed);
        }
        Command::AcquireService { service, minor } => {
            e.u8(&19);
            e.key(service);
            e.u32(minor);
        }
        Command::CallWithToken {
            handle,
            method,
            payload,
            timeout_ms,
            wire_prefix,
        } => {
            encode_tag(e, 20, wire_prefix);
            e.u64(handle);
            e.u16(method);
            e.payload(payload);
            e.u64(timeout_ms);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::SubscribeWithToken { handle, events } => {
            e.u8(&21);
            e.u64(handle);
            e.events(events);
        }
        Command::CallbackObservation { token, state } => {
            e.u8(&24);
            e.u64(token);
            e.u8(&(*state as u8));
        }
        Command::RequireServiceTokens => {
            e.u8(&22);
        }
        Command::DirectAttachAck { key, generation } => {
            e.u8(&29);
            e.grant_key(key);
            e.u64(generation);
        }
        Command::DirectDetach {
            key,
            generation,
            reason,
        } => {
            e.u8(&27);
            e.grant_key(key);
            e.u64(generation);
            e.error(reason);
        }
        Command::Snapshot => {
            e.u8(&16);
        }
        Command::ReloadSecurity => {
            e.u8(&30);
        }
        Command::PauseDomain { domain } => {
            e.u8(&31);
            e.str(domain);
        }
        Command::ResumeDomain { domain } => {
            e.u8(&32);
            e.str(domain);
        }
        Command::SetLogFilter {
            spec,
            rate_limit,
            duration_secs,
        } => {
            e.u8(&33);
            if let Some(spec) = spec {
                e.bool(&true);
                e.str(spec);
            } else {
                e.bool(&false);
            }
            if let Some(rate_limit) = rate_limit {
                e.bool(&true);
                e.str(rate_limit);
            } else {
                e.bool(&false);
            }
            if let Some(secs) = duration_secs {
                e.bool(&true);
                e.u32(secs);
            } else {
                e.bool(&false);
            }
        }
        Command::FlightEvents {
            domain,
            category,
            limit,
        } => {
            e.u8(&34);
            if let Some(domain) = domain {
                e.bool(&true);
                e.str(domain);
            } else {
                e.bool(&false);
            }
            if let Some(category) = category {
                e.bool(&true);
                e.str(category);
            } else {
                e.bool(&false);
            }
            e.u16(limit);
        }
        Command::BindData {
            session,
            credential,
        } => {
            e.u8(&18);
            e.session(session);
            e.str(credential);
        }
    }
}
fn decode_command(d: &mut Decoder<'_>) -> io::Result<Command> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && !matches!(tag, 9 | 11 | 12 | 13 | 14 | 20 | 28) {
        return Err(bad());
    }
    Ok(match tag {
        1 => Command::Attach {
            name: d.str()?,
            config: d.str()?,
        },
        2 => Command::Close,
        3 => Command::Find {
            domain: d.str()?,
            service_id: d.u16()?,
            instance_id: d.o16()?,
            major: d.o8()?,
            minor: d.o32()?,
        },
        4 => Command::Provide { service: d.key()? },
        5 => Command::Use { service: d.key()? },
        6 => Command::Release { handle: d.u64()? },
        7 => Command::RegisterMethod {
            service: d.key()?,
            method: d.u16()?,
        },
        8 => Command::RegisterEvent {
            service: d.key()?,
            event: d.u16()?,
        },
        9 => Command::RegisterField {
            service: d.key()?,
            field: d.u16()?,
            getter: d.o16()?,
            setter: d.o16()?,
            notifier: d.o16()?,
            initial: d.initial()?,
            initial_wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        10 => Command::Subscribe {
            service: d.key()?,
            events: d.events()?,
        },
        28 => {
            let handle = d.u64()?;
            let count = d.u32()? as usize;
            if count == 0 || count > 1024 {
                return Err(bad());
            }
            let delivered = (0..count)
                .map(|_| d.u64())
                .collect::<io::Result<Vec<_>>>()?;
            let payload = d.payload()?;
            let wire_prefix = decode_prefix_tail(d, has_prefix)?;
            Command::PublishRemaining {
                handle,
                delivered,
                payload,
                wire_prefix,
            }
        }
        11 => Command::Publish {
            handle: d.u64()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        12 => Command::UpdateField {
            handle: d.u64()?,
            payload: d.payload()?,
            notify: d.bool()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        13 => Command::Call {
            service: d.key()?,
            method: d.u16()?,
            payload: d.payload()?,
            timeout_ms: d.u64()?,
            fire_and_forget: d.bool()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        14 => Command::Reply {
            confirm: d.bool()?,
            token: d.u64()?,
            message_type: d.u8()?,
            return_code: d.u8()?,
            payload: d.payload()?,
            sdk_failure: match d.u8()? {
                0 => None,
                1 => Some(SdkReplyFailure::HandlerMissing),
                2 => Some(SdkReplyFailure::CallbackCapacity),
                3 => Some(SdkReplyFailure::Unanswered),
                4 => Some(SdkReplyFailure::CallbackUnwinding),
                5 => Some(SdkReplyFailure::ReplyCapacity),
                6 => Some(SdkReplyFailure::InvalidCallbackReply),
                _ => return Err(bad()),
            },
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
            timing: if d.bool()? {
                Some(ReplyTiming {
                    sdk_received: d.u64()?,
                    callback_started: d.u64()?,
                    reply_submitted: d.u64()?,
                    write_started: d.u64()?,
                })
            } else {
                None
            },
        },
        23 => Command::TraceRequests {
            service_id: d.u16()?,
            method: d.u16()?,
            seconds: d.u16()?,
            include_direct: d.bool()?,
        },
        15 => Command::Cancel {
            operation: d.u64()?,
            deadline_elapsed: d.bool()?,
        },
        16 => Command::Snapshot,
        30 => Command::ReloadSecurity,
        31 => Command::PauseDomain { domain: d.str()? },
        32 => Command::ResumeDomain { domain: d.str()? },
        33 => {
            let spec = if d.bool()? { Some(d.str()?) } else { None };
            let rate_limit = if d.bool()? { Some(d.str()?) } else { None };
            let duration_secs = if d.bool()? { Some(d.u32()?) } else { None };
            Command::SetLogFilter {
                spec,
                rate_limit,
                duration_secs,
            }
        }
        34 => {
            let domain = if d.bool()? { Some(d.str()?) } else { None };
            let category = if d.bool()? { Some(d.str()?) } else { None };
            let limit = d.u16()?;
            Command::FlightEvents {
                domain,
                category,
                limit,
            }
        }
        18 => Command::BindData {
            session: d.session()?,
            credential: d.str()?,
        },
        19 => Command::AcquireService {
            service: d.key()?,
            minor: d.u32()?,
        },
        20 => Command::CallWithToken {
            handle: d.u64()?,
            method: d.u16()?,
            payload: d.payload()?,
            timeout_ms: d.u64()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        21 => Command::SubscribeWithToken {
            handle: d.u64()?,
            events: d.events()?,
        },
        24 => Command::CallbackObservation {
            token: d.u64()?,
            state: match d.u8()? {
                0 => CallbackState::NotTracked,
                1 => CallbackState::Queued,
                2 => CallbackState::Running,
                3 => CallbackState::Deferred,
                _ => return Err(bad()),
            },
        },
        22 => Command::RequireServiceTokens,
        29 => Command::DirectAttachAck {
            key: d.grant_key()?,
            generation: d.u64()?,
        },
        27 => Command::DirectDetach {
            key: d.grant_key()?,
            generation: d.u64()?,
            reason: d.error()?,
        },
        _ => return Err(bad()),
    })
}
fn encode_reply(v: &Reply, e: &mut Encoder) {
    match v {
        Reply::Attached {
            session,
            local_client_id,
            e2e_client_ids,
        } => {
            e.u8(&1);
            e.session(session);
            e.u16(local_client_id);
            encode_client_id_map(e, e2e_client_ids);
        }
        Reply::Handle { handle } => {
            e.u8(&2);
            e.u64(handle);
        }
        Reply::Accepted => {
            e.u8(&3);
        }
        Reply::Response {
            message_type,
            return_code,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 4, wire_prefix);
            e.u8(message_type);
            e.u8(return_code);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Reply::Snapshot { value } => {
            e.u8(&5);
            e.json(value);
        }
        Reply::BindRequired {
            session,
            credential,
        } => {
            e.u8(&6);
            e.session(session);
            e.str(credential);
        }
    }
}
fn decode_reply(d: &mut Decoder<'_>) -> io::Result<Reply> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && tag != 4 {
        return Err(bad());
    }
    Ok(match tag {
        1 => Reply::Attached {
            session: d.session()?,
            local_client_id: d.u16()?,
            e2e_client_ids: decode_client_id_map(d)?,
        },
        2 => Reply::Handle { handle: d.u64()? },
        3 => Reply::Accepted,
        4 => Reply::Response {
            message_type: d.u8()?,
            return_code: d.u8()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        5 => Reply::Snapshot { value: d.json()? },
        6 => Reply::BindRequired {
            session: d.session()?,
            credential: d.str()?,
        },
        _ => return Err(bad()),
    })
}
fn encode_event(v: &Event, e: &mut Encoder) {
    match v {
        Event::Discovered {
            service,
            minor,
            available,
        } => {
            e.u8(&1);
            e.key(service);
            e.u32(minor);
            e.bool(available);
        }
        Event::Service {
            service,
            minor,
            discovered,
            transport_ready,
        } => {
            e.u8(&2);
            e.key(service);
            e.o32(minor);
            e.bool(discovered);
            e.bool(transport_ready);
        }
        Event::Subscription { handle, state } => {
            e.u8(&3);
            e.u64(handle);
            e.state(state);
        }
        Event::Notification {
            subscription,
            service,
            event,
            payload,
            wire_prefix,
        } => {
            if let Some(handle) = subscription {
                encode_tag(e, 8, wire_prefix);
                e.u64(handle);
            } else {
                encode_tag(e, 4, wire_prefix);
            }
            e.key(service);
            e.u16(event);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Event::Invocation {
            timing_ns,
            context,
            token,
            service,
            method,
            payload,
            fire_and_forget,
            wire_prefix,
        } => {
            encode_tag(e, 9, wire_prefix);
            e.bool(&timing_ns.is_some());
            e.u64(token);
            e.key(service);
            e.u16(method);
            e.payload(payload);
            e.bool(fire_and_forget);
            e.request_context(context);
            encode_prefix_tail(e, wire_prefix);
        }
        Event::InspectCallback { token } => {
            e.u8(&10);
            e.u64(token);
        }
        Event::Gap { dropped } => {
            e.u8(&6);
            e.u64(dropped);
        }
        Event::Closed { reason } => {
            e.u8(&7);
            e.error(reason);
        }
        Event::DirectAttach { grant, .. } => {
            e.u8(&11);
            e.direct_grant(grant);
        }
        Event::DirectDetach {
            key,
            generation,
            reason,
            drain,
        } => {
            e.u8(&13);
            e.grant_key(key);
            e.u64(generation);
            e.error(reason);
            e.bool(drain);
        }
    }
}
fn decode_event(d: &mut Decoder<'_>) -> io::Result<Event> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && !matches!(tag, 4 | 8 | 9) {
        return Err(bad());
    }
    Ok(match tag {
        1 => Event::Discovered {
            service: d.key()?,
            minor: d.u32()?,
            available: d.bool()?,
        },
        2 => Event::Service {
            service: d.key()?,
            minor: d.o32()?,
            discovered: d.bool()?,
            transport_ready: d.bool()?,
        },
        3 => Event::Subscription {
            handle: d.u64()?,
            state: d.state()?,
        },
        4 => Event::Notification {
            subscription: None,
            service: d.key()?,
            event: d.u16()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        8 => Event::Notification {
            subscription: Some(d.u64()?),
            service: d.key()?,
            event: d.u16()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        9 => Event::Invocation {
            timing_ns: d.bool()?.then_some(0),
            token: d.u64()?,
            service: d.key()?,
            method: d.u16()?,
            payload: d.payload()?,
            fire_and_forget: d.bool()?,
            context: Box::new(d.request_context()?),
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        10 => Event::InspectCallback { token: d.u64()? },
        6 => Event::Gap { dropped: d.u64()? },
        7 => Event::Closed { reason: d.error()? },
        11 => Event::DirectAttach {
            grant: Box::new(d.direct_grant()?),
            endpoint: None,
        },
        13 => Event::DirectDetach {
            key: d.grant_key()?,
            generation: d.u64()?,
            reason: d.error()?,
            drain: d.bool()?,
        },
        _ => return Err(bad()),
    })
}
pub trait BinaryMessage: Sized {
    fn expected_lane(&self) -> Lane;
    fn accepts_lane(&self, lane: Lane) -> bool {
        lane == self.expected_lane()
    }
    fn accepts_rejected_lane(&self, lane: Lane, _original_payload_len: usize) -> bool {
        self.accepts_lane(lane)
    }
    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame>;
    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self>;
}
fn encoder(lane: Lane) -> Encoder {
    Encoder {
        head: FrameHead::new(),
        payload: Bytes::new(),
        overflow: false,
        limit: if lane == Lane::Data {
            64 * 1024
        } else {
            MAX_FRAME
        },
    }
}
fn decoder(metadata: &[u8], payload: Bytes) -> Decoder<'_> {
    Decoder {
        bytes: metadata,
        pos: 0,
        payload: Some(payload),
    }
}
fn finish(d: &Decoder<'_>) -> io::Result<()> {
    if d.pos != d.bytes.len() || d.payload.as_ref().is_some_and(|p| !p.is_empty()) {
        Err(bad())
    } else {
        Ok(())
    }
}
impl Request {
    pub fn expected_lane(&self) -> Lane {
        match &self.command {
            Command::Reply { payload, .. } if payload.is_empty() => Lane::Control,
            Command::Call { .. }
            | Command::CallWithToken { .. }
            | Command::Reply { .. }
            | Command::PublishRemaining { .. }
            | Command::Publish { .. }
            | Command::UpdateField { .. }
            | Command::RegisterField {
                initial: Some(_), ..
            }
            | Command::BindData { .. } => Lane::Data,
            _ => Lane::Control,
        }
    }
}
impl ServerMessage {
    pub fn expected_lane(&self) -> Lane {
        match self {
            Self::Result {
                result: Ok(Reply::Response { .. }),
                ..
            }
            | Self::Event(Event::Invocation { .. } | Event::Notification { .. }) => Lane::Data,
            _ => Lane::Control,
        }
    }
}
impl BinaryMessage for Request {
    fn expected_lane(&self) -> Lane {
        self.expected_lane()
    }
    fn accepts_rejected_lane(&self, lane: Lane, original_payload_len: usize) -> bool {
        if matches!(self.command, Command::Reply { .. }) && original_payload_len != 0 {
            lane == Lane::Data
        } else {
            self.accepts_lane(lane)
        }
    }
    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame> {
        let mut e = encoder(lane);
        e.u64(&self.id);
        e.bool(&self.session.is_some());
        if let Some(s) = &self.session {
            e.session(s)
        }
        encode_command(&self.command, &mut e);
        let (head, payload) = e.finish()?;
        Ok(EncodedFrame { head, payload })
    }
    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self> {
        let mut d = decoder(metadata, payload);
        let id = d.u64()?;
        let session = if d.bool()? { Some(d.session()?) } else { None };
        let command = decode_command(&mut d)?;
        finish(&d)?;
        Ok(Self {
            id,
            session,
            command,
        })
    }
}
impl BinaryMessage for ServerMessage {
    fn accepts_lane(&self, lane: Lane) -> bool {
        // The one-time BindData acknowledgement is carried on the data socket.
        matches!(
            self,
            Self::Result {
                result: Ok(Reply::Accepted),
                ..
            }
        ) || lane == self.expected_lane()
    }
    fn expected_lane(&self) -> Lane {
        self.expected_lane()
    }
    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame> {
        let mut e = encoder(lane);
        match self {
            Self::Result { id, result } => {
                e.u8(&1);
                e.u64(id);
                match result {
                    Ok(v) => {
                        e.bool(&true);
                        encode_reply(v, &mut e)
                    }
                    Err(v) => {
                        e.bool(&false);
                        e.error(v)
                    }
                }
            }
            Self::Event(v) => {
                e.u8(&2);
                encode_event(v, &mut e)
            }
        }
        let (head, payload) = e.finish()?;
        Ok(EncodedFrame { head, payload })
    }
    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self> {
        let mut d = decoder(metadata, payload);
        let result = match d.u8()? {
            1 => {
                let id = d.u64()?;
                let result = if d.bool()? {
                    Ok(decode_reply(&mut d)?)
                } else {
                    Err(d.error()?)
                };
                Self::Result { id, result }
            }
            2 => Self::Event(decode_event(&mut d)?),
            _ => return Err(bad()),
        };
        finish(&d)?;
        Ok(result)
    }
}
pub fn encode_frame<T: BinaryMessage>(
    value: &T,
    lane: Lane,
    max: usize,
) -> io::Result<EncodedFrame> {
    if !value.accepts_lane(lane) {
        return Err(bad());
    }
    let mut frame = value.encode_into(lane)?;
    let meta_len = frame.metadata().len();
    let n = meta_len.checked_add(frame.payload.len()).ok_or_else(bad)?;
    if n == 0
        || n > max
        || n > u32::MAX as usize
        || meta_len > MAX_FRAME
        || (lane == Lane::Data && meta_len > 64 * 1024)
    {
        return Err(bad());
    }
    let header = &mut frame.head.as_mut_slice()[..16];
    write_header(header, u16::from(lane == Lane::Data), n, meta_len);
    Ok(frame)
}
pub(crate) fn write_header(header: &mut [u8], tag: u16, n: usize, meta_len: usize) {
    header[..4].copy_from_slice(b"SXIP");
    header[4..6].copy_from_slice(&VERSION.to_be_bytes());
    header[6..8].copy_from_slice(&tag.to_be_bytes());
    header[8..12].copy_from_slice(&(n as u32).to_be_bytes());
    header[12..16].copy_from_slice(&(meta_len as u32).to_be_bytes());
}
pub(crate) fn parse_header(h: &[u8; 16], max: usize) -> io::Result<(u16, usize, usize)> {
    let version = u16::from_be_bytes(h[4..6].try_into().unwrap());
    let lane = u16::from_be_bytes(h[6..8].try_into().unwrap());
    let n = u32::from_be_bytes(h[8..12].try_into().unwrap()) as usize;
    let m = u32::from_be_bytes(h[12..].try_into().unwrap()) as usize;
    if &h[..4] != b"SXIP"
        || version != VERSION
        || n == 0
        || n > max
        || m == 0
        || m > n
        || m > MAX_FRAME
        || (lane == 1 && m > 64 * 1024)
    {
        return Err(bad());
    }
    Ok((lane, n, m))
}
fn header_info(h: &[u8; 16], max: usize) -> io::Result<(Lane, usize, usize)> {
    let (lane, n, m) = parse_header(h, max)?;
    if lane > 1 {
        return Err(bad());
    }
    Ok((if lane == 1 { Lane::Data } else { Lane::Control }, n, m))
}
pub fn decode_frame<T: BinaryMessage>(
    header: [u8; 16],
    body: Bytes,
    max: usize,
) -> io::Result<Frame<T>> {
    let (lane, n, m) = header_info(&header, max)?;
    if body.len() != n {
        return Err(bad());
    }
    let payload = if m == n {
        Bytes::new()
    } else {
        body.slice(m..)
    };
    let value = T::from_binary(&body[..m], payload)?;
    if !value.accepts_lane(lane) {
        return Err(bad());
    }
    Ok(Frame { lane, value })
}
/// Run an I/O future without touching the timer wheel unless it actually yields
/// `Pending`. Once a wait occurs, the deadline is absolute for the whole future.
pub(crate) async fn with_lazy_deadline<F, T>(
    duration: std::time::Duration,
    message: &'static str,
    future: F,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    let mut future = std::pin::pin!(future);
    let mut deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(result) = future.as_mut().poll(cx) {
            return std::task::Poll::Ready(result);
        }
        let sleep = deadline.get_or_insert_with(|| Box::pin(tokio::time::sleep(duration)));
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, message)));
        }
        std::task::Poll::Pending
    })
    .await
}
// Header and body of small IPC frames (and short bursts) usually arrive together.
// Keep read-ahead on the physical lane, never across connections. Large reads
// bypass BufReader's per-lane buffer and retain the normal byte budget.
pub fn buffered_lane<R: tokio::io::AsyncRead>(reader: R) -> tokio::io::BufReader<R> {
    tokio::io::BufReader::with_capacity(8192, reader)
}
pub async fn read_message_async<T: BinaryMessage>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    max: usize,
) -> io::Result<Frame<T>> {
    use tokio::io::AsyncReadExt;
    let mut h = [0; 16];
    reader.read_exact(&mut h[..1]).await?;
    with_lazy_deadline(
        std::time::Duration::from_secs(5),
        "IPC partial-frame deadline",
        async {
            reader.read_exact(&mut h[1..]).await?;
            let (_, n, _) = header_info(&h, max)?;
            let mut body = vec![0; n];
            reader.read_exact(&mut body).await?;
            decode_frame(h, body.into(), max)
        },
    )
    .await
}
/// A drained data frame may be rejected without losing framing or dispatching an
/// empty replacement payload. Callers must inspect `rejected` before dispatch.
pub struct BudgetedFrame<T> {
    /// Decoded frame storage charged to a cross-worker handoff (drained bytes excluded).
    pub retained_bytes: usize,
    pub frame: Frame<T>,
    pub rejected: bool,
}
pub async fn read_message_budgeted<T: BinaryMessage>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buffers: &ReceiveBuffers,
    physical_lane: Lane,
) -> io::Result<BudgetedFrame<T>> {
    use tokio::io::AsyncReadExt;
    let mut h = [0; 16];
    reader.read_exact(&mut h[..1]).await?;
    with_lazy_deadline(
        std::time::Duration::from_secs(5),
        "IPC partial-frame deadline",
        async {
            reader.read_exact(&mut h[1..]).await?;
            let (lane, n, metadata_len) = header_info(&h, usize::MAX)?;
            if physical_lane != lane {
                return Err(bad());
            }
            if let Ok(body) = buffers.read(reader, n).await? {
                let frame = decode_frame(h, body, usize::MAX)?;
                return Ok(BudgetedFrame {
                    frame,
                    retained_bytes: n,
                    rejected: false,
                });
            }
            if lane != Lane::Data {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "IPC receive byte budget",
                ));
            }
            // Metadata is bounded to 64 KiB. Never allocate the rejected business
            // payload: drain with a fixed scratch buffer and preserve stream alignment.
            let mut metadata = vec![0; metadata_len];
            reader.read_exact(&mut metadata).await?;
            let value = T::from_binary(&metadata, Bytes::new())?;
            if !value.accepts_rejected_lane(lane, n - metadata_len) {
                return Err(bad());
            }
            let remaining = n - metadata_len;
            drain_discard(reader, remaining).await?;
            Ok(BudgetedFrame {
                frame: Frame { lane, value },
                retained_bytes: metadata_len,
                rejected: true,
            })
        },
    )
    .await
}
#[cold]
async fn drain_discard(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    mut remaining: usize,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    // Keep the 8 KiB discard buffer off the inline async state machine so
    // happy-path IPC reads do not copy 8 KiB futures on every frame.
    let mut scratch = vec![0u8; remaining.min(8192)];
    while remaining != 0 {
        let take = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}
pub async fn write_message_async<T: BinaryMessage>(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
    lane: Lane,
    max: usize,
) -> io::Result<()> {
    let f = encode_frame(value, lane, max)?;
    use tokio::io::AsyncWriteExt;
    with_lazy_deadline(
        std::time::Duration::from_secs(2),
        "IPC write deadline",
        async {
            let mut slices = [io::IoSlice::new(f.head()), io::IoSlice::new(&f.payload)];
            let mut rest = if f.payload.is_empty() {
                &mut slices[..1]
            } else {
                &mut slices[..]
            };
            while rest.iter().any(|part| !part.is_empty()) {
                let n = writer.write_vectored(rest).await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                io::IoSlice::advance_slices(&mut rest, n);
            }
            Ok(())
        },
    )
    .await
}
pub(super) fn frame_body_len(header: &[u8; 16], max: usize) -> io::Result<usize> {
    Ok(header_info(header, max)?.1)
}

#[cfg(test)]
#[path = "internal_tests/binary_tests.rs"]
mod binary_tests;

#[cfg(test)]
#[path = "internal_tests/binary_receive_budget_tests.rs"]
mod receive_budget_tests;

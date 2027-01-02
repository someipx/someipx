//! Low-level binary IPC frame head, encoder, decoder, and shared field codecs.

use crate::*;
use bytes::Bytes;
use std::collections::BTreeMap;

const INLINE_HEAD: usize = 96;
pub(super) const WIRE_PREFIX_FLAG: u8 = 0x80;

pub(super) enum FrameHead {
    Inline([u8; INLINE_HEAD], usize),
    Heap(Vec<u8>),
}

impl FrameHead {
    #[inline]
    pub(super) fn new() -> Self {
        Self::Inline([0; INLINE_HEAD], 16)
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline(buf, len) => &buf[..*len],
            Self::Heap(buf) => buf,
        }
    }

    #[inline]
    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Inline(buf, len) => &mut buf[..*len],
            Self::Heap(buf) => buf,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Inline(_, len) => *len,
            Self::Heap(buf) => buf.len(),
        }
    }

    #[inline]
    pub(super) fn extend_from_slice(&mut self, v: &[u8]) {
        match self {
            Self::Inline(buf, len) if *len + v.len() <= INLINE_HEAD => {
                buf[*len..*len + v.len()].copy_from_slice(v);
                *len += v.len();
            }
            _ => self.extend_heap(v),
        }
    }

    #[cold]
    fn extend_heap(&mut self, v: &[u8]) {
        match self {
            Self::Inline(buf, len) => {
                let mut heap = Vec::with_capacity((*len + v.len()).max(256));
                heap.extend_from_slice(&buf[..*len]);
                heap.extend_from_slice(v);
                *self = Self::Heap(heap);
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

#[cold]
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
    #[inline]
    pub(super) fn extend(&mut self, v: &[u8]) {
        let meta_len = self.head.len() - 16;
        if v.len() > self.limit.saturating_sub(meta_len) {
            self.overflow = true;
        } else {
            self.head.extend_from_slice(v);
        }
    }

    pub(super) fn finish(self) -> io::Result<(FrameHead, Bytes)> {
        if self.overflow {
            Err(bad())
        } else {
            Ok((self.head, self.payload))
        }
    }

    #[cfg(test)]
    pub(super) fn request_context(&mut self, context: &RequestContext) {
        context.enc(self);
    }
}

pub(super) struct Decoder<'a> {
    pub(super) bytes: &'a [u8],
    pub(super) pos: usize,
    pub(super) payload: Option<Bytes>,
}

impl<'a> Decoder<'a> {
    #[inline]
    pub(super) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    #[inline]
    pub(super) fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(bad)?;
        if end > self.bytes.len() {
            return Err(bad());
        }
        let start = self.pos;
        self.pos = end;
        Ok(&self.bytes[start..end])
    }

    #[cfg(test)]
    pub(super) fn request_context(&mut self) -> io::Result<RequestContext> {
        RequestContext::dec(self)
    }
}

pub(super) trait BinCodec: Sized {
    fn enc(&self, e: &mut Encoder);
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self>;
}

pub(super) trait OptByteEnum: Copy {
    fn enc_opt(v: &Option<Self>, e: &mut Encoder);
    fn dec_opt(d: &mut Decoder<'_>) -> io::Result<Option<Self>>;
}

macro_rules! bin_be_int {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl BinCodec for $ty {
                #[inline]
                fn enc(&self, e: &mut Encoder) {
                    e.extend(&self.to_be_bytes());
                }
                #[inline]
                fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
                    Ok(Self::from_be_bytes(
                        d.take(std::mem::size_of::<Self>())?.try_into().unwrap(),
                    ))
                }
            }
        )+
    };
}

macro_rules! bin_enum {
    ($ty:ty { $($wire:literal => $var:ident),+ $(,)? }) => {
        impl BinCodec for $ty {
            #[inline]
            fn enc(&self, e: &mut Encoder) {
                match self { $(Self::$var => $wire as u8,)+ }.enc(e);
            }
            #[inline]
            fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
                match u8::dec(d)? {
                    $($wire => Ok(Self::$var),)+
                    _ => Err(bad()),
                }
            }
        }
    };
    (opt $ty:ty { $($wire:literal => $var:ident),+ $(,)? }) => {
        impl OptByteEnum for $ty {
            #[inline]
            fn enc_opt(v: &Option<Self>, e: &mut Encoder) {
                match v {
                    None => 0u8,
                    $(Some(Self::$var) => $wire as u8,)+
                }
                .enc(e);
            }
            #[inline]
            fn dec_opt(d: &mut Decoder<'_>) -> io::Result<Option<Self>> {
                match u8::dec(d)? {
                    0 => Ok(None),
                    $($wire => Ok(Some(Self::$var)),)+
                    _ => Err(bad()),
                }
            }
        }
    };
}

macro_rules! bin_struct {
    (@enc $val:expr, $e:ident,) => { BinCodec::enc($val, $e) };
    (@enc $val:expr, $e:ident, ($enc:path, $_dec:path)) => { $enc($val, $e) };
    (@dec $d:ident,) => { BinCodec::dec($d)? };
    (@dec $d:ident, ($_enc:path, $dec:path)) => { $dec($d)? };
    ($($ty:ty { $($field:ident $(: ($enc:path, $dec:path))?),+ $(,)? };)+) => {
        $(
            impl BinCodec for $ty {
                #[inline]
                fn enc(&self, e: &mut Encoder) {
                    $(bin_struct!(@enc &self.$field, e, $(($enc, $dec))?);)+
                }
                #[inline]
                fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
                    Ok(Self { $($field: bin_struct!(@dec d, $(($enc, $dec))?),)+ })
                }
            }
        )+
    };
}

bin_be_int!(u8, u16, u32, u64);

impl BinCodec for bool {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        u8::from(*self).enc(e);
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        match u8::dec(d)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(bad()),
        }
    }
}

impl BinCodec for String {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        (self.len() as u32).enc(e);
        e.extend(self.as_bytes());
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        let n = u32::dec(d)? as usize;
        String::from_utf8(d.take(n)?.to_vec()).map_err(|_| bad())
    }
}

impl<T: BinCodec> BinCodec for Option<T> {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        self.is_some().enc(e);
        if let Some(v) = self {
            v.enc(e);
        }
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        if bool::dec(d)? {
            Ok(Some(T::dec(d)?))
        } else {
            Ok(None)
        }
    }
}

impl<T: BinCodec> BinCodec for Box<T> {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        (**self).enc(e);
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        Ok(Box::new(T::dec(d)?))
    }
}

impl BinCodec for Payload {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        e.payload = self.bytes.clone();
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        d.payload.take().map(Payload::from_bytes).ok_or_else(bad)
    }
}

impl BinCodec for Vec<u16> {
    fn enc(&self, e: &mut Encoder) {
        (self.len() as u32).enc(e);
        for n in self {
            n.enc(e);
        }
    }
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        let n = u32::dec(d)? as usize;
        if n > d.remaining() / 2 {
            return Err(bad());
        }
        (0..n).map(|_| u16::dec(d)).collect()
    }
}

impl BinCodec for BTreeMap<String, u16> {
    fn enc(&self, e: &mut Encoder) {
        (self.len() as u32).enc(e);
        for (domain, id) in self {
            domain.enc(e);
            id.enc(e);
        }
    }
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        let n = u32::dec(d)? as usize;
        if n > d.remaining() / 6 {
            return Err(bad());
        }
        let mut map = BTreeMap::new();
        for _ in 0..n {
            let domain = String::dec(d)?;
            let id = u16::dec(d)?;
            if map.insert(domain, id).is_some() {
                return Err(bad());
            }
        }
        Ok(map)
    }
}

impl BinCodec for serde_json::Value {
    fn enc(&self, e: &mut Encoder) {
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
        if serde_json::to_writer(&mut output, self).is_err() {
            e.overflow = true;
            return;
        }
        (output.0.len() as u32).enc(e);
        e.extend(&output.0);
    }
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        serde_json::from_str(&String::dec(d)?).map_err(|_| bad())
    }
}

fn enc_opt_nonzero(v: &Option<u64>, e: &mut Encoder) {
    v.unwrap_or(0).enc(e);
}
fn dec_opt_nonzero(d: &mut Decoder<'_>) -> io::Result<Option<u64>> {
    Ok(Some(u64::dec(d)?).filter(|h| *h != 0))
}

bin_enum!(ErrorCode {
    0 => InvalidConfig, 1 => Conflict, 2 => NotOwner, 3 => StaleHandle,
    4 => AlreadyReleased, 5 => Unavailable, 6 => Timeout, 7 => Cancelled,
    8 => Disconnected, 9 => ResourceExhausted, 10 => InvalidMessage,
    11 => Unsupported, 12 => Transport, 13 => Internal,
});
bin_enum!(CallbackState { 0 => NotTracked, 1 => Queued, 2 => Running, 3 => Deferred });
bin_enum!(DirectRole { 0 => Caller, 1 => Provider });
bin_enum!(SubscriptionState {
    0 => WaitingService, 1 => WaitingTransport, 2 => PendingAck, 3 => Active,
    4 => Rejected, 5 => Expired, 6 => Recovering, 7 => Closed,
});
bin_enum!(RequestTransport { 0 => Local, 1 => Udp, 2 => Tcp, 3 => Tls, 4 => Dtls });

bin_enum!(opt ResourceCause {
    1 => ItemsExhausted, 2 => BytesExhausted, 3 => SingleItemTooLarge,
    4 => IdSpaceExhausted, 5 => AllocFailed,
});
bin_enum!(opt SdkReplyFailure {
    1 => HandlerMissing, 2 => CallbackCapacity, 3 => Unanswered,
    4 => CallbackUnwinding, 5 => ReplyCapacity, 6 => InvalidCallbackReply,
});

bin_struct! {
    ServiceKey { domain, service_id, instance_id, major };
    Session { boot, id, generation };
    GrantKey { issuer_boot, grant_id };
    DirectPeerRef { session, application };
    ControlResourceRef { session, handle };
    ReplyTiming { sdk_received, callback_started, reply_submitted, write_started };
    RequestContext { daemon_boot, trace_id, deadline_unix_ms, deadline_local, origin };
    Error { code, message, resource_cause: (ResourceCause::enc_opt, ResourceCause::dec_opt) };
    DirectGrant {
        key, role, service, minor, methods, fire_and_forget,
        subscription: (enc_opt_nonzero, dec_opt_nonzero),
        provider_resource, token_resource, peer,
    };
}

impl BinCodec for LocalDeadline {
    #[inline]
    fn enc(&self, e: &mut Encoder) {
        (self.kind as u8).enc(e);
        self.deadline_ns.enc(e);
    }
    #[inline]
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        let kind = LocalClockKind::from_wire(u8::dec(d)?).ok_or_else(bad)?;
        let deadline = Self {
            kind,
            deadline_ns: u64::dec(d)?,
        };
        if !deadline.is_valid() {
            return Err(bad());
        }
        Ok(deadline)
    }
}

impl BinCodec for RequestOrigin {
    fn enc(&self, e: &mut Encoder) {
        match self {
            Self::Unknown => 0u8.enc(e),
            Self::Local {
                application,
                session_id,
            } => {
                1u8.enc(e);
                application.enc(e);
                session_id.enc(e);
            }
            Self::Network {
                peer,
                transport,
                client_id,
                session_id,
            } => {
                match peer {
                    std::net::SocketAddr::V4(addr) => {
                        4u8.enc(e);
                        e.extend(&addr.ip().octets());
                    }
                    std::net::SocketAddr::V6(addr) => {
                        6u8.enc(e);
                        e.extend(&addr.ip().octets());
                        addr.flowinfo().enc(e);
                        addr.scope_id().enc(e);
                    }
                }
                peer.port().enc(e);
                transport.enc(e);
                client_id.enc(e);
                session_id.enc(e);
            }
        }
    }
    fn dec(d: &mut Decoder<'_>) -> io::Result<Self> {
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
        match u8::dec(d)? {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Local {
                application: BinCodec::dec(d)?,
                session_id: BinCodec::dec(d)?,
            }),
            family @ (4 | 6) => {
                let peer = if family == 4 {
                    let ip = Ipv4Addr::from(<[u8; 4]>::try_from(d.take(4)?).unwrap());
                    SocketAddr::new(ip.into(), u16::dec(d)?)
                } else {
                    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(d.take(16)?).unwrap());
                    let flow = u32::dec(d)?;
                    let scope = u32::dec(d)?;
                    SocketAddrV6::new(ip, u16::dec(d)?, flow, scope).into()
                };
                Ok(Self::Network {
                    peer,
                    transport: BinCodec::dec(d)?,
                    client_id: BinCodec::dec(d)?,
                    session_id: BinCodec::dec(d)?,
                })
            }
            _ => Err(bad()),
        }
    }
}

#[inline]
pub(super) fn encode_tag(e: &mut Encoder, base: u8, prefix: &Option<[u8; 8]>) {
    (base
        | if prefix.is_some() {
            WIRE_PREFIX_FLAG
        } else {
            0
        })
    .enc(e);
}

#[inline]
pub(super) fn encode_prefix_tail(e: &mut Encoder, prefix: &Option<[u8; 8]>) {
    if let Some(p) = prefix {
        e.extend(p);
    }
}

#[inline]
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

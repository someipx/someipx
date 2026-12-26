//! Bounded binary local IPC with isolated control/data lanes.
//! Framing does not change the opaque SOME/IP application payload.
use serde::{Deserialize, Serialize};
pub use someipx_wire::protocol;
#[cfg(unix)]
pub mod rights;
#[cfg(unix)]
mod socket;
mod timing;
#[cfg(unix)]
pub use socket::{
    NoSigpipeWriter, disable_sigpipe, try_write_vectored_nosigpipe, tune_data_socket,
};
use std::io::{self, Read, Write};
pub use timing::{LocalClockKind, LocalDeadline, ReplyTiming, monotonic_ns};
/// Maximum control metadata size; business payload admission uses shared budgets.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Aggregate byte budget for one SDK/daemon IPC lane, including in-flight buffers.
pub const IPC_QUEUE_BYTES: usize = 8 * 1024 * 1024;
pub use someipx_wire::ByteBudget;
pub const VERSION: u16 = 2;
pub const OPERATION_REORDER_WINDOW: u64 = 4096;
/// Bounded duplicate detection for nonzero operation IDs on one connection.
pub struct SeenWindow {
    highest_id: u64,
    bits: [u64; (OPERATION_REORDER_WINDOW as usize) / 64],
}
impl Default for SeenWindow {
    fn default() -> Self {
        const { assert!(OPERATION_REORDER_WINDOW == 4096) };
        Self {
            highest_id: 0,
            bits: [0; 64],
        }
    }
}
impl SeenWindow {
    pub fn highest_id(&self) -> u64 {
        self.highest_id
    }
    pub fn count(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }
    pub fn contains(&self, id: u64) -> bool {
        if id == 0
            || id > self.highest_id
            || id <= self.highest_id.saturating_sub(OPERATION_REORDER_WINDOW)
        {
            return false;
        }
        let idx = (id & (OPERATION_REORDER_WINDOW - 1)) as usize;
        (self.bits[idx >> 6] & (1u64 << (idx & 63))) != 0
    }
    pub fn accepts(&self, id: u64) -> bool {
        id != 0
            && id > self.highest_id.saturating_sub(OPERATION_REORDER_WINDOW)
            && !self.contains(id)
    }
    pub fn record(&mut self, id: u64) -> bool {
        if !self.accepts(id) {
            return false;
        }
        if id > self.highest_id {
            let delta = id - self.highest_id;
            if delta >= OPERATION_REORDER_WINDOW {
                self.bits = [0; 64];
            } else if delta > 1 {
                for step in (self.highest_id + 1)..id {
                    let idx = (step & (OPERATION_REORDER_WINDOW - 1)) as usize;
                    self.bits[idx >> 6] &= !(1u64 << (idx & 63));
                }
            }
            self.highest_id = id;
        }
        let idx = (id & (OPERATION_REORDER_WINDOW - 1)) as usize;
        self.bits[idx >> 6] |= 1u64 << (idx & 63);
        true
    }
}

/// Opaque business payload. The inner `bytes::Bytes` is an implementation detail
/// and is never part of the public SDK type surface. Stack-internal crates
/// enable the `bytes-interop` feature for zero-copy transfers.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Payload {
    bytes: bytes::Bytes,
}
impl Payload {
    fn from_bytes(bytes: bytes::Bytes) -> Self {
        Self { bytes }
    }
    pub fn new() -> Self {
        Self::default()
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Zero-copy sub-slice sharing the backing buffer via reference counting.
    ///
    /// # Panics
    ///
    /// Panics if `range` is out of bounds for `self.len()` or if its start is greater than its end.
    pub fn slice(&self, range: impl std::ops::RangeBounds<usize>) -> Self {
        Self::from_bytes(self.bytes.slice(range))
    }
    /// Zero-copy move into the internal byte container. Stack-internal only.
    #[cfg(feature = "bytes-interop")]
    pub fn into_bytes(self) -> bytes::Bytes {
        self.bytes
    }
}
impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Payload({} bytes)", self.bytes.len())
    }
}
#[cfg(any(test, feature = "bytes-interop"))]
impl From<bytes::Bytes> for Payload {
    fn from(bytes: bytes::Bytes) -> Self {
        Self::from_bytes(bytes)
    }
}
impl From<Vec<u8>> for Payload {
    fn from(bytes: Vec<u8>) -> Self {
        Self::from_bytes(bytes.into())
    }
}
impl From<&[u8]> for Payload {
    fn from(bytes: &[u8]) -> Self {
        Self::from_bytes(bytes::Bytes::copy_from_slice(bytes))
    }
}
impl<const N: usize> From<&[u8; N]> for Payload {
    fn from(bytes: &[u8; N]) -> Self {
        Self::from_bytes(bytes::Bytes::copy_from_slice(bytes))
    }
}
pub mod direct;
pub mod local_auth;
mod receive;
pub use receive::ReceiveBuffers;
mod binary;
pub use binary::*;
mod frame_burst;
pub use frame_burst::FrameBurst;
fn response_type() -> u8 {
    0x80
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Session {
    pub boot: u64,
    pub id: u64,
    pub generation: u64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
}
pub type Handle = u64;
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCode {
    InvalidConfig = 0,
    Conflict = 1,
    NotOwner = 2,
    StaleHandle = 3,
    AlreadyReleased = 4,
    Unavailable = 5,
    Timeout = 6,
    Cancelled = 7,
    Disconnected = 8,
    ResourceExhausted = 9,
    InvalidMessage = 10,
    Unsupported = 11,
    Transport = 12,
    Internal = 13,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum ResourceCause {
    ItemsExhausted = 1,
    BytesExhausted = 2,
    SingleItemTooLarge = 3,
    IdSpaceExhausted = 4,
    AllocFailed = 5,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_cause: Option<ResourceCause>,
}
impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            resource_cause: None,
        }
    }
    pub fn resource_exhausted(cause: ResourceCause, message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ResourceExhausted,
            message: message.into(),
            resource_cause: Some(cause),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}
impl std::error::Error for Error {}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub session: Option<Session>,
    pub command: Command,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DiscoveryQuery {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: Option<u16>,
    pub major: Option<u8>,
    pub minor: Option<u32>,
}
/// Provider's observation when the daemon asks about a timed-out invocation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CallbackState {
    NotTracked,
    Queued,
    Running,
    Deferred,
}

/// SDK-reported origin of a fallback response. Never sent in SOME/IP network headers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SdkReplyFailure {
    HandlerMissing = 1,
    CallbackCapacity = 2,
    Unanswered = 3,
    CallbackUnwinding = 4,
    ReplyCapacity = 5,
    InvalidCallbackReply = 6,
}

/// Role of an application participating in a direct peer-to-peer RR grant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DirectRole {
    Caller = 0,
    Provider = 1,
}

/// Stable identifier for a direct grant issued by one daemon boot.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantKey {
    pub issuer_boot: u64,
    pub grant_id: u64,
}

/// Identifies a daemon-issued control handle within one specific daemon boot and session.
/// Handles from an earlier boot or session must never be used to look up, deduplicate,
/// or release resources belonging to a newer session.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ControlResourceRef {
    pub session: Session,
    pub handle: Handle,
}

/// Explicit reason why a control link, direct grant, or application ended.
/// Separates transient control disconnect from graceful shutdown, explicit revoke,
/// data-link failure, service stop, ownership loss, and application exit.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TerminationReason {
    ControlDisconnect = 0,
    GracefulShutdown = 1,
}
/// Kernel-verified identity of the remote peer in a direct grant.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectPeerRef {
    pub session: Session,
    pub application: String,
}

/// Control-plane authorization grant for direct peer-to-peer methods or a scoped event subscription.
/// Contains no lease TTL or expiry; remains valid until revoked, released, or closed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectGrant {
    /// First grant generation that opened the shared `(caller, provider, service)` socket.
    pub channel: u64,
    pub key: GrantKey,
    pub generation: u64,
    pub role: DirectRole,
    pub service: ServiceKey,
    pub minor: u32,
    pub methods: Vec<u16>,
    pub fire_and_forget: Vec<u16>,
    pub subscription: Option<u64>,
    pub provider_resource: ControlResourceRef,
    pub token_resource: ControlResourceRef,
    pub peer: DirectPeerRef,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Command {
    Attach {
        name: String,
        config: String,
    },
    BindData {
        session: Session,
        credential: String,
    },
    Close,
    Find {
        domain: String,
        service_id: u16,
        instance_id: Option<u16>,
        major: Option<u8>,
        minor: Option<u32>,
    },
    Provide {
        service: ServiceKey,
    },
    Use {
        service: ServiceKey,
    },
    Release {
        handle: Handle,
    },
    RegisterMethod {
        service: ServiceKey,
        method: u16,
    },
    RegisterEvent {
        service: ServiceKey,
        event: u16,
    },
    RegisterField {
        service: ServiceKey,
        field: u16,
        getter: Option<u16>,
        setter: Option<u16>,
        notifier: Option<u16>,
        initial: Option<Payload>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_wire_prefix: Option<[u8; 8]>,
    },
    Subscribe {
        service: ServiceKey,
        events: Vec<u16>,
    },
    PublishRemaining {
        handle: Handle,
        delivered: Vec<Handle>,
        payload: Payload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Publish {
        handle: Handle,
        payload: Payload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    UpdateField {
        handle: Handle,
        payload: Payload,
        notify: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Call {
        service: ServiceKey,
        method: u16,
        payload: Payload,
        timeout_ms: u64,
        fire_and_forget: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Reply {
        /// Explicit ResponseSender operations await acceptance; implicit callbacks do not.
        confirm: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sdk_failure: Option<SdkReplyFailure>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timing: Option<ReplyTiming>,
        token: u64,
        #[serde(default = "response_type")]
        message_type: u8,
        return_code: u8,
        payload: Payload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Cancel {
        /// The SDK deadline, rather than an explicit application cancellation, ended the wait.
        deadline_elapsed: bool,
        operation: u64,
    },
    AcquireService {
        service: ServiceKey,
        minor: u32,
    },
    CallWithToken {
        handle: Handle,
        method: u16,
        payload: Payload,
        timeout_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    SubscribeWithToken {
        handle: Handle,
        events: Vec<u16>,
    },
    TraceRequests {
        service_id: u16,
        method: u16,
        seconds: u16,
        #[serde(default)]
        include_direct: bool,
    },
    CallbackObservation {
        token: u64,
        state: CallbackState,
    },
    RequireServiceTokens,
    DirectAttachAck {
        key: GrantKey,
        generation: u64,
    },
    DirectDetach {
        key: GrantKey,
        generation: u64,
        reason: Error,
    },
    ReloadSecurity,
    PauseDomain {
        domain: String,
    },
    ResumeDomain {
        domain: String,
    },
    SetLogFilter {
        spec: Option<String>,
        rate_limit: Option<String>,
        duration_secs: Option<u32>,
    },
    FlightEvents {
        domain: Option<String>,
        category: Option<String>,
        limit: u16,
    },
    Snapshot,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Reply {
    BindRequired {
        session: Session,
        credential: String,
    },
    Attached {
        session: Session,
        local_client_id: u16,
        e2e_client_ids: std::collections::BTreeMap<String, u16>,
    },
    Handle {
        handle: Handle,
    },
    Accepted,
    Response {
        #[serde(default = "response_type")]
        message_type: u8,
        return_code: u8,
        payload: Payload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Snapshot {
        value: serde_json::Value,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum RequestOrigin {
    #[default]
    Unknown,
    Local {
        application: String,
        session_id: u64,
    },
    Network {
        peer: std::net::SocketAddr,
        transport: RequestTransport,
        client_id: u16,
        session_id: u16,
    },
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum RequestTransport {
    Local = 0,
    Udp = 1,
    Tcp = 2,
    Tls = 3,
    Dtls = 4,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RequestContext {
    pub origin: RequestOrigin,
    pub daemon_boot: u64,
    pub trace_id: u64,
    /// Advisory Unix timestamp. Local IPC uses `deadline_local` when present.
    pub deadline_unix_ms: u64,
    /// Verified cross-process local monotonic deadline when supplied by the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_local: Option<LocalDeadline>,
}
impl RequestContext {
    pub fn remaining_budget(&self) -> std::time::Duration {
        if let Some(local) = self.deadline_local {
            // Do not fall back to wall-clock Unix time when an explicit local clock was supplied.
            return local.remaining().unwrap_or(std::time::Duration::ZERO);
        }
        if self.deadline_unix_ms == 0 {
            return std::time::Duration::ZERO;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        std::time::Duration::from_millis(self.deadline_unix_ms.saturating_sub(now))
    }
}
#[cfg(unix)]
pub type DirectEndpoint = std::sync::Arc<std::os::fd::OwnedFd>;
#[cfg(not(unix))]
pub type DirectEndpoint = ();
#[derive(Clone, Serialize, Deserialize)]
pub enum Event {
    InspectCallback {
        token: u64,
    },
    Discovered {
        service: ServiceKey,
        minor: u32,
        available: bool,
    },
    Service {
        service: ServiceKey,
        minor: Option<u32>,
        discovered: bool,
        transport_ready: bool,
    },
    Subscription {
        handle: Handle,
        state: SubscriptionState,
    },
    Notification {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subscription: Option<Handle>,
        service: ServiceKey,
        event: u16,
        payload: Payload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Invocation {
        /// Present only for a sampled invocation. The SDK stamps receipt after decoding.
        timing_ns: Option<u64>,
        #[serde(default)]
        context: Box<RequestContext>,
        token: u64,
        service: ServiceKey,
        method: u16,
        payload: Payload,
        fire_and_forget: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wire_prefix: Option<[u8; 8]>,
    },
    Gap {
        dropped: u64,
    },
    Closed {
        reason: Error,
    },
    DirectAttach {
        grant: Box<DirectGrant>,
        #[serde(skip)]
        endpoint: Option<DirectEndpoint>,
    },
    DirectDetach {
        key: GrantKey,
        generation: u64,
        reason: Error,
        #[serde(default)]
        drain: bool,
    },
}
impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InspectCallback { token } => f
                .debug_struct("InspectCallback")
                .field("token", token)
                .finish(),
            Self::Discovered {
                service,
                minor,
                available,
            } => f
                .debug_struct("Discovered")
                .field("service", service)
                .field("minor", minor)
                .field("available", available)
                .finish(),
            Self::Service {
                service,
                minor,
                discovered,
                transport_ready,
            } => f
                .debug_struct("Service")
                .field("service", service)
                .field("minor", minor)
                .field("discovered", discovered)
                .field("transport_ready", transport_ready)
                .finish(),
            Self::Subscription { handle, state } => f
                .debug_struct("Subscription")
                .field("handle", handle)
                .field("state", state)
                .finish(),
            Self::Notification {
                subscription,
                service,
                event,
                payload,
                wire_prefix,
            } => f
                .debug_struct("Notification")
                .field("subscription", subscription)
                .field("service", service)
                .field("event", event)
                .field("payload", payload)
                .field("wire_prefix", wire_prefix)
                .finish(),
            Self::Invocation {
                timing_ns,
                context,
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            } => f
                .debug_struct("Invocation")
                .field("timing_ns", timing_ns)
                .field("context", context)
                .field("token", token)
                .field("service", service)
                .field("method", method)
                .field("payload", payload)
                .field("fire_and_forget", fire_and_forget)
                .field("wire_prefix", wire_prefix)
                .finish(),
            Self::Gap { dropped } => f.debug_struct("Gap").field("dropped", dropped).finish(),
            Self::Closed { reason } => f.debug_struct("Closed").field("reason", reason).finish(),
            Self::DirectAttach { grant, .. } => f.debug_tuple("DirectAttach").field(grant).finish(),
            Self::DirectDetach {
                key,
                generation,
                reason,
                drain,
            } => f
                .debug_struct("DirectDetach")
                .field("key", key)
                .field("generation", generation)
                .field("reason", reason)
                .field("drain", drain)
                .finish(),
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[repr(u8)]
pub enum SubscriptionState {
    WaitingService = 0,
    WaitingTransport = 1,
    PendingAck = 2,
    Active = 3,
    Rejected = 4,
    Expired = 5,
    Recovering = 6,
    Closed = 7,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerMessage {
    Result {
        id: u64,
        result: Result<Reply, Error>,
    },
    Event(Event),
}
/// Idle connections do not expire; partial frames have an absolute deadline.
pub async fn read_frame_async<T: BinaryMessage>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    max: usize,
) -> io::Result<T> {
    Ok(read_message_async(reader, max).await?.value)
}
pub async fn write_frame_async<T: BinaryMessage>(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
    max: usize,
) -> io::Result<()> {
    write_message_async(writer, value, value.expected_lane(), max).await
}
pub fn read_frame<T: BinaryMessage>(reader: &mut impl Read, max: usize) -> io::Result<T> {
    let mut header = [0; 16];
    reader.read_exact(&mut header)?;
    // Validate the declared body before allocation, including metadata/lane bounds.
    let size = binary::frame_body_len(&header, max)?;
    let mut body = vec![0; size];
    reader.read_exact(&mut body)?;
    Ok(decode_frame(header, body.into(), max)?.value)
}
pub fn write_frame<T: BinaryMessage>(
    writer: &mut impl Write,
    value: &T,
    max: usize,
) -> io::Result<()> {
    let frame = encode_frame(value, value.expected_lane(), max)?;
    writer.write_all(frame.head())?;
    writer.write_all(&frame.payload)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits_before_allocation() {
        let mut h = [0; 16];
        h[..4].copy_from_slice(b"SXIP");
        h[4..6].copy_from_slice(&1u16.to_be_bytes());
        h[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_frame::<Request>(&mut &h[..], MAX_FRAME).is_err());
    }
    #[test]
    fn roundtrip_and_truncation() {
        let r = Request {
            id: 7,
            session: None,
            command: Command::Snapshot,
        };
        let mut b = vec![];
        write_frame(&mut b, &r, MAX_FRAME).unwrap();
        assert_eq!(read_frame::<Request>(&mut &b[..], MAX_FRAME).unwrap().id, 7);
        b.pop();
        assert!(read_frame::<Request>(&mut &b[..], MAX_FRAME).is_err());
    }
    #[test]
    fn request_context_remaining_budget_prefers_local_deadline_without_fallback() {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let unix_only = RequestContext {
            deadline_unix_ms: now_ms + 500,
            deadline_local: None,
            ..RequestContext::default()
        };
        assert!(unix_only.remaining_budget() > std::time::Duration::ZERO);
        assert_eq!(
            RequestContext::default().remaining_budget(),
            std::time::Duration::ZERO
        );

        let local_unavailable = RequestContext {
            deadline_unix_ms: u64::MAX,
            deadline_local: Some(LocalDeadline::UNAVAILABLE),
            ..RequestContext::default()
        };
        assert_eq!(
            local_unavailable.remaining_budget(),
            std::time::Duration::ZERO
        );

        let wrong_clock = match LocalDeadline::current_clock() {
            LocalClockKind::Monotonic => LocalClockKind::BootTime,
            LocalClockKind::BootTime => LocalClockKind::Monotonic,
            LocalClockKind::Unavailable => LocalClockKind::Monotonic,
        };
        let local_mismatch = RequestContext {
            deadline_unix_ms: u64::MAX,
            deadline_local: Some(LocalDeadline {
                kind: wrong_clock,
                deadline_ns: u64::MAX,
            }),
            ..RequestContext::default()
        };
        assert_eq!(local_mismatch.remaining_budget(), std::time::Duration::ZERO);

        if let Some(deadline) = LocalDeadline::from_timeout(std::time::Duration::from_millis(200)) {
            let local_live = RequestContext {
                deadline_unix_ms: 0,
                deadline_local: Some(deadline),
                ..RequestContext::default()
            };
            let rem = local_live.remaining_budget();
            assert!(
                rem > std::time::Duration::ZERO && rem <= std::time::Duration::from_millis(200)
            );
        }
    }

    #[test]
    fn output_bound() {
        let mut b = vec![];
        assert!(
            write_frame(
                &mut b,
                &Request {
                    id: 1,
                    session: None,
                    command: Command::Publish {
                        handle: 1,
                        payload: vec![0; 1000].into(),
                        wire_prefix: None,
                    }
                },
                32
            )
            .is_err()
        );
        assert!(b.is_empty());
    }
}

#[cfg(test)]
mod async_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    #[tokio::test(start_paused = true)]
    async fn first_byte_starts_absolute_frame_deadline() {
        let (mut send, mut receive) = tokio::io::duplex(64);
        send.write_all(b"S").await.unwrap();
        let before = tokio::time::Instant::now();
        assert_eq!(
            read_frame_async::<Request>(&mut receive, MAX_FRAME)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(before.elapsed(), std::time::Duration::from_secs(5));
        let (_idle, mut receive) = tokio::io::duplex(64);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(6),
                read_frame_async::<Request>(&mut receive, MAX_FRAME)
            )
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn async_and_sync_frames_share_the_canonical_binary_encoding() {
        let request = Request {
            id: 7,
            session: None,
            command: Command::Snapshot,
        };
        let (mut send, mut receive) = tokio::io::duplex(1024);
        let (write, read) = tokio::join!(
            write_frame_async(&mut send, &request, MAX_FRAME),
            read_frame_async::<Request>(&mut receive, MAX_FRAME)
        );
        write.unwrap();
        assert_eq!(read.unwrap().id, 7);
        let mut encoded = Vec::new();
        write_frame(&mut encoded, &request, MAX_FRAME).unwrap();
        send.write_all(&encoded).await.unwrap();
        assert_eq!(
            read_frame_async::<Request>(&mut receive, MAX_FRAME)
                .await
                .unwrap()
                .id,
            7
        );
    }
}

//! Public SDK data types, return codes, service identities and error helpers.

use super::{
    CallbackTracker, E2eStatus, Error, ErrorCode, Payload, ResourceCause, ServiceContract,
    ServiceKey, Session, SubscriptionState, message_type, return_code,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

static NEXT_TOKEN_LOCAL_ID: AtomicU64 = AtomicU64::new(1);
pub(super) fn next_token_local_id() -> u64 {
    NEXT_TOKEN_LOCAL_ID.fetch_add(1, Ordering::Relaxed)
}
pub type RequestId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ServiceId {
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    pub minor: u32,
}
/// Deployment domain selector. `None` in a `ServiceMatch` means the configuration
/// binds the identity in exactly one domain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainId(pub String);
impl From<&str> for DomainId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}
impl From<String> for DomainId {
    fn from(value: String) -> Self {
        Self(value)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instance {
    Exact(u16),
    Any,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinorMatch {
    Exact(u32),
    Any,
    AtLeast(u32),
}
/// Discovery matcher with wildcard instance/minor and optional domain selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceMatch {
    pub service_id: u16,
    pub instance: Instance,
    pub major: u8,
    pub minor: MinorMatch,
    pub domain: Option<DomainId>,
}
/// Method selector for request handlers. `Exact` registrations take precedence
/// over an `Any` catch-all on the same service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// A declared business Method ID in 1..=32766.
    Exact(u16),
    Any,
}
/// Enabled accessors use Method IDs 1..=32766; a notifier uses an Event ID
/// 32769..=65534. A Field enables at least one of these capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldAccessors {
    pub getter: Option<u16>,
    pub setter: Option<u16>,
    pub notifier: Option<u16>,
}
impl FieldAccessors {
    pub(super) fn validate(self) -> Result<(), Error> {
        if self.getter.is_none() && self.setter.is_none() && self.notifier.is_none() {
            return Err(err(ErrorCode::InvalidConfig, "field needs capability"));
        }
        for method in self.getter.into_iter().chain(self.setter) {
            validate_method_id(method)?;
        }
        if let Some(event) = self.notifier {
            validate_event_id(event)?;
        }
        Ok(())
    }
}
pub(super) fn validate_method_id(method: u16) -> Result<(), Error> {
    if someipx_config::valid_method_id(method) {
        Ok(())
    } else {
        Err(err(ErrorCode::InvalidConfig, "reserved Method identifier"))
    }
}
pub(super) fn validate_event_id(event: u16) -> Result<(), Error> {
    if someipx_config::valid_event_id(event) {
        Ok(())
    } else {
        Err(err(ErrorCode::InvalidConfig, "reserved Event identifier"))
    }
}

/// SOME/IP method return code. ResponseKind separately identifies a normal
/// response (including application errors) or an explicit error message.
/// `NotReachable` and `Timeout` describe internal failures and cannot be sent
/// as business replies, including through `Reserved(5)` or `Reserved(6)`.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnCode {
    Ok,
    NotOk,
    UnknownService,
    UnknownMethod,
    NotReady,
    NotReachable,
    Timeout,
    WrongProtocolVersion,
    WrongInterfaceVersion,
    MalformedMessage,
    WrongMessageType,
    E2eRepeated,
    E2eWrongSequence,
    E2e,
    E2eNotAvailable,
    E2eNoNewData,
    Reserved(u8),
}
impl From<ReturnCode> for u8 {
    fn from(code: ReturnCode) -> Self {
        match code {
            ReturnCode::Ok => return_code::OK,
            ReturnCode::NotOk => return_code::NOT_OK,
            ReturnCode::UnknownService => return_code::UNKNOWN_SERVICE,
            ReturnCode::UnknownMethod => return_code::UNKNOWN_METHOD,
            ReturnCode::NotReady => return_code::NOT_READY,
            ReturnCode::NotReachable => return_code::NOT_REACHABLE,
            ReturnCode::Timeout => return_code::TIMEOUT,
            ReturnCode::WrongProtocolVersion => return_code::WRONG_PROTOCOL_VERSION,
            ReturnCode::WrongInterfaceVersion => return_code::WRONG_INTERFACE_VERSION,
            ReturnCode::MalformedMessage => return_code::MALFORMED_MESSAGE,
            ReturnCode::WrongMessageType => return_code::WRONG_MESSAGE_TYPE,
            ReturnCode::E2eRepeated => return_code::E2E_REPEATED,
            ReturnCode::E2eWrongSequence => return_code::E2E_WRONG_SEQUENCE,
            ReturnCode::E2e => return_code::E2E,
            ReturnCode::E2eNotAvailable => return_code::E2E_NOT_AVAILABLE,
            ReturnCode::E2eNoNewData => return_code::E2E_NO_NEW_DATA,
            ReturnCode::Reserved(b) => b,
        }
    }
}
impl From<u8> for ReturnCode {
    fn from(byte: u8) -> Self {
        match byte {
            return_code::OK => ReturnCode::Ok,
            return_code::NOT_OK => ReturnCode::NotOk,
            return_code::UNKNOWN_SERVICE => ReturnCode::UnknownService,
            return_code::UNKNOWN_METHOD => ReturnCode::UnknownMethod,
            return_code::NOT_READY => ReturnCode::NotReady,
            return_code::NOT_REACHABLE => ReturnCode::NotReachable,
            return_code::TIMEOUT => ReturnCode::Timeout,
            return_code::WRONG_PROTOCOL_VERSION => ReturnCode::WrongProtocolVersion,
            return_code::WRONG_INTERFACE_VERSION => ReturnCode::WrongInterfaceVersion,
            return_code::MALFORMED_MESSAGE => ReturnCode::MalformedMessage,
            return_code::WRONG_MESSAGE_TYPE => ReturnCode::WrongMessageType,
            return_code::E2E_REPEATED => ReturnCode::E2eRepeated,
            return_code::E2E_WRONG_SEQUENCE => ReturnCode::E2eWrongSequence,
            return_code::E2E => ReturnCode::E2e,
            return_code::E2E_NOT_AVAILABLE => ReturnCode::E2eNotAvailable,
            return_code::E2E_NO_NEW_DATA => ReturnCode::E2eNoNewData,
            other => ReturnCode::Reserved(other),
        }
    }
}

/// Business distinction between an ordinary result and explicit error details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseKind {
    Response,
    Error,
}
#[derive(Debug, Clone)]
pub struct MethodResponse {
    pub kind: ResponseKind,
    pub return_code: ReturnCode,
    pub payload: Payload,
}
impl MethodResponse {
    /// A normal result, including a nonzero application return code.
    pub fn response(code: ReturnCode, payload: impl Into<Payload>) -> Self {
        Self {
            kind: ResponseKind::Response,
            return_code: code,
            payload: payload.into(),
        }
    }
    /// An explicit error with error-specific details or a generic stack error.
    /// ERROR with OK and internal-only codes are rejected at completion.
    pub fn error(code: ReturnCode, details: impl Into<Payload>) -> Self {
        Self {
            kind: ResponseKind::Error,
            return_code: code,
            payload: details.into(),
        }
    }
    pub(crate) fn message_type(&self) -> u8 {
        match self.kind {
            ResponseKind::Response => message_type::RESPONSE,
            ResponseKind::Error => message_type::ERROR,
        }
    }
    pub(crate) fn wire_return_code(&self) -> u8 {
        u8::from(self.return_code)
    }
    /// Validate the response without consuming its response sender.
    pub fn validate(&self) -> Result<(), Error> {
        if matches!(
            self.wire_return_code(),
            return_code::NOT_REACHABLE | return_code::TIMEOUT
        ) || self.kind == ResponseKind::Error && self.wire_return_code() == return_code::OK
        {
            return Err(err(
                ErrorCode::InvalidMessage,
                "invalid response kind/return code",
            ));
        }
        Ok(())
    }
}
/// Normal or error response as received by an awaiting application.
#[derive(Debug, Clone)]
pub struct ReceivedResponse {
    pub kind: ResponseKind,
    pub return_code: ReturnCode,
    pub payload: Payload,
    pub e2e: Option<E2eStatus>,
}
#[derive(Debug, Clone)]
pub enum RequestOutcome {
    Response(MethodResponse),
    Sent,
    Failed(Error),
}
#[derive(Debug, Clone)]
pub struct MethodResult {
    pub e2e: Option<E2eStatus>,
    pub request_id: RequestId,
    pub context: u64,
    pub outcome: RequestOutcome,
}
#[derive(Debug, Clone)]
pub struct EventNotification {
    pub e2e: Option<E2eStatus>,
    pub service: ServiceId,
    pub event: u16,
    pub payload: Payload,
}

pub(super) struct Token {
    pub(super) callbacks: Arc<CallbackTracker>,
    pub(super) watched: bool,
    pub(super) owner: u64,
    pub(super) local_id: u64,
    // Daemon session that issued `handle`. Never match or release `handle`
    // against a different session (e.g., after daemon restart).
    pub(super) session: Session,
    pub(super) handle: u64,
    pub(super) service: ServiceId,
    pub(super) interface: ServiceId,
    pub(super) alive: AtomicBool,
    pub(super) daemon_released: AtomicBool,
}
#[derive(Clone)]
pub struct ServiceToken(pub(super) Arc<Token>);
impl ServiceToken {
    pub fn service(&self) -> ServiceId {
        self.0.service
    }
}
#[derive(Clone)]
pub enum ServiceAvailability {
    Available(ServiceToken),
    Unavailable(ServiceId),
    Failed(Error),
}
#[derive(Debug, Clone)]
pub enum SubscriptionStatus {
    State(SubscriptionState),
    Failed(Error),
}
pub(super) type AvailabilityHandler = Arc<dyn Fn(ServiceAvailability) + Send + Sync>;
pub(super) type SubscriptionHandler = Arc<dyn Fn(SubscriptionStatus) + Send + Sync>;
pub(super) struct ServiceWatch {
    pub(super) serial: u64,
    pub(super) key: ServiceKey,
    pub(super) find: Option<u64>,
    pub(super) usage: Option<u64>,
    pub(super) reported: Option<bool>,
    pub(super) desired: Option<u32>,
    pub(super) revision: u64,
    pub(super) wake: u64,
    pub(super) token: Option<ServiceToken>,
}
// An IPC error message can originate outside this process. Only expose known SDK causes.
pub(super) fn local_cause(e: &Error) -> &'static str {
    if let Some(cause) = e.resource_cause {
        return match cause {
            ResourceCause::ItemsExhausted => "items_exhausted",
            ResourceCause::BytesExhausted => "bytes_exhausted",
            ResourceCause::SingleItemTooLarge => "single_item_too_large",
            ResourceCause::IdSpaceExhausted => "id_space_exhausted",
            ResourceCause::AllocFailed => "alloc_failed",
        };
    }
    match e.message.as_str() {
        "method handler already registered" => "already_registered",
        "method not declared" | "method/accessor not declared" => "method_not_declared",
        "service not declared by application" => "service_not_declared",
        "use call for RR and post for FF" => "wrong_call_mode",
        "field not registered" => "field_not_registered",
        "event not declared" => "event_not_declared",
        "event already registered or subscribed" => "already_subscribed",
        "reserved Event identifier" => "reserved_event",
        "service is not offered" => "not_offered",
        "no configured service matches discovery query" => "no_matching_interface",
        "a public service identity must bind to one domain per application" => "ambiguous_domain",
        "ambiguous service ID/instance in application configuration" => "ambiguous_interface",
        "connect deadline elapsed" => "connect_deadline",
        "service token was released" => "token_released",
        "service token belongs to another application" => "wrong_token_owner",
        "call needs a completion or an explicitly registered result handler" => {
            "missing_result_handler"
        }
        "application request deadline elapsed; execution may have occurred" => "sdk_deadline",
        "publication incarnation changed" => "registration_changed",
        "reserved Method identifier" => "reserved_method",
        _ => "unspecified",
    }
}
pub(super) fn err(code: ErrorCode, text: &str) -> Error {
    Error::new(code, text)
}
pub(super) fn key(id: ServiceId, interface: &ServiceContract) -> ServiceKey {
    ServiceKey {
        domain: interface.domain.clone(),
        service_id: id.service_id,
        instance_id: id.instance_id,
        major: interface.major,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ControlState {
    Offline = 0,
    Reconciling = 1,
    Online = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MethodRoute {
    Centralized = 0,
    DirectOnline = 1,
    Unavailable = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EventRoute {
    Centralized = 0,
    DirectOnline = 1,
    Unavailable = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UnavailableReason {
    None = 0,
    AppClosed = 1,
    WrongTokenOwner = 2,
    TokenReleased = 3,
    InvalidMethod = 4,
    ControlOffline = 5,
    ControlReconciling = 6,
    InvalidEvent = 7,
    NotSubscribed = 8,
    SubscriptionInactive = 9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodPathStatus {
    pub route: MethodRoute,
    pub reason: UnavailableReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventPathStatus {
    pub route: EventRoute,
    pub reason: UnavailableReason,
}

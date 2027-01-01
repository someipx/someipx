//! Application-side E2E protection for all 12 AUTOSAR R24-11 profiles
//! (4 Method Profiles: P04m/P07m/P08m/P44m and 8 Ordinary Profiles: P04/P05/P06/P07/P08/P11/P22/P44).
//!
//! Both centralized daemon IPC and local direct `socketpair` paths route through
//! this module so payloads are protected and verified end-to-end inside each
//! application process with no E2E state in `someipxd`.
//!
//! Hot-path concurrency and copy discipline:
//! - RX (`verify_request` / `verify_reply` / `verify_notification`): scatter-gather
//!   CRC verification and zero-copy header stripping (`Payload::slice`) run 100%
//!   outside `Mutex<E2eState>`. Only the O(1) `Sequence` / `E2E_SM` step acquires
//!   the lock.
//! - TX Reply (`ReplyProtection::protect` / `reject_code`): stateless, runs 100%
//!   outside `Mutex<E2eState>` using the request's already-verified `Stamp`.
//! - TX Request / Notification (`prepare_tx_stream` / `prepare_request` / `prepare_notification`):
//!   global `Mutex<E2eState>` is held only briefly to look up an `Arc<TxStream>`.
//!   Counter allocation, protection, and non-blocking FIFO enqueue on direct paths
//!   run under that single stream's lock so distinct streams execute in parallel
//!   across cores while same-stream frames always hit the wire in counter order.
//! - Immutable `Arc<E2eConfig>` avoids per-call deep clones of config and contracts.

use super::{FieldAccessors, MethodResponse, Payload, ResponseKind, ServiceId};
use parking_lot::Mutex;
use someipx_config::{E2eConfig, E2eErrorPolicy, ServiceContract};
use someipx_ipc::protocol::{message_type, return_code};
use someipx_ipc::{ErrorCode, RequestOrigin};
use someipx_observability::{self as app_log, KeyedRateLimiter, Level, Suppressed};
use someipx_wire::e2e::{
    E2eStatus, MethodHeader, MethodKind, ProfileCheckStatus, Sequence, SmState, Stamp, StateMachine,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

const MAX_SERVER_RX_STREAMS: usize = 4096;

static E2E_RATE: KeyedRateLimiter<5> = KeyedRateLimiter::protocol();
const RATE_SERVER_RX_CHECK: usize = 0;
const RATE_SERVER_RX_CAP: usize = 1;
const RATE_CLIENT_REPLY_CHECK: usize = 2;
const RATE_CLIENT_EVENT_CHECK: usize = 3;
const RATE_REPLY_PROTECT: usize = 4;

fn log_sm_transition(
    direction: &'static str,
    service: Option<ServiceId>,
    member: u16,
    profile: someipx_wire::e2e::Profile,
    from: SmState,
    to: SmState,
    check: ProfileCheckStatus,
) {
    static SM_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::protocol();
    let Some(suppressed) = SM_RATE.check() else {
        return;
    };
    let level = if to == SmState::Invalid {
        Level::Warn
    } else {
        Level::Info
    };
    if let Some(svc) = service {
        app_log::emit(
            level,
            "sdk.e2e",
            format_args!(
                "event=sm_transition direction={direction} svc=0x{:04x} inst=0x{:04x} major={} mem=0x{member:04x} profile={profile:?} from={from:?} to={to:?} check={check:?}{}",
                svc.service_id,
                svc.instance_id,
                svc.major,
                Suppressed(suppressed)
            ),
        );
    } else {
        app_log::emit(
            level,
            "sdk.e2e",
            format_args!(
                "event=sm_transition direction={direction} mem=0x{member:04x} profile={profile:?} from={from:?} to={to:?} check={check:?}{}",
                Suppressed(suppressed)
            ),
        );
    }
}

#[derive(Default)]
struct TxCounterState {
    counter: u32,
    session_id: u16,
}

impl TxCounterState {
    fn next_counter(&mut self, cfg: &someipx_wire::e2e::ProfileConfig) -> u32 {
        let current = self.counter;
        self.counter = cfg.profile.next_counter(current);
        current
    }

    fn next_session(&mut self) -> u16 {
        // PRS_SOMEIP_00521 / PRS_SOMEIP_00932: active Session IDs run 0x0001..=0xFFFF
        // and wrap from 0xFFFF back to 0x0001 (never 0). The daemon's outbound actor
        // rotates the transport epoch when it observes a wrapped Ordinary Profile E2E
        // session ID on a client stream.
        let current = if self.session_id == 0 {
            1
        } else {
            self.session_id
        };
        self.session_id = if current == u16::MAX { 1 } else { current + 1 };
        current
    }
}

/// Per-`(ServiceId, member_id)` TX stream lock so distinct streams compute CRCs
/// concurrently across cores while same-stream counters stay strictly ordered.
#[derive(Default)]
struct TxStream {
    state: Mutex<TxCounterState>,
}

/// Structured transport-origin key used to isolate corrupted-frame
/// `source_hint` updates to an already verified source on the same origin
/// without hash-collision risk.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(super) enum OriginKey {
    Unknown,
    Local(u64),
    Network {
        peer: std::net::SocketAddr,
        transport: u8,
        client_id: u16,
    },
}

#[derive(Hash, Clone, Copy, Eq, PartialEq)]
enum ServerSource {
    Method(u32),
    Ordinary(OriginKey),
}

struct RxStream {
    origin: OriginKey,
    sequence: Sequence,
    sm: Option<StateMachine>,
}

pub(super) fn origin_key(origin: &RequestOrigin) -> OriginKey {
    match origin {
        RequestOrigin::Unknown => OriginKey::Unknown,
        RequestOrigin::Local { session_id, .. } => OriginKey::Local(*session_id),
        RequestOrigin::Network {
            peer,
            transport,
            client_id,
            ..
        } => OriginKey::Network {
            peer: *peer,
            transport: *transport as u8,
            client_id: *client_id,
        },
    }
}

/// Build an immutable, lock-free map of shared `Arc<E2eConfig>` entries for every
/// E2E-protected member declared by this application.
pub(super) fn build_config_map(
    interfaces: &HashMap<ServiceId, ServiceContract>,
) -> HashMap<(ServiceId, u16), Arc<E2eConfig>> {
    let mut map = HashMap::new();
    for (&service, iface) in interfaces {
        for member_id in iface
            .methods
            .iter()
            .map(|m| m.id)
            .chain(iface.events.iter().map(|e| e.id))
            .chain(
                iface
                    .fields
                    .iter()
                    .flat_map(|f| [f.getter, f.setter, f.notifier].into_iter().flatten()),
            )
        {
            if !map.contains_key(&(service, member_id))
                && let Some(cfg) = iface.member_e2e(member_id)
            {
                map.insert((service, member_id), Arc::new(cfg.clone()));
            }
        }
    }
    map
}

#[inline]
fn make_prefix(
    client_id: u16,
    session_id: u16,
    major: u8,
    msg_type: u8,
    return_code: u8,
) -> [u8; 8] {
    let cid = client_id.to_be_bytes();
    let ses = session_id.to_be_bytes();
    [
        cid[0],
        cid[1],
        ses[0],
        ses[1],
        someipx_wire::protocol::PROTOCOL_VERSION,
        major,
        msg_type,
        return_code,
    ]
}

fn validate_ordinary_prefix(
    prefix: Option<[u8; 8]>,
    expected_major: u8,
    expected_msg_type: u8,
) -> Option<[u8; 8]> {
    let p = prefix?;
    if p[4] != someipx_wire::protocol::PROTOCOL_VERSION
        || p[5] != expected_major
        || p[6] != expected_msg_type
    {
        return None;
    }
    Some(p)
}

/// Zero-copy header strip when the E2E header starts at payload byte 0
/// (Method Profile `offset == 0` or Ordinary Profile `offset == 64` bits).
#[inline]
fn strip_header(payload: &Payload, at: usize, end: usize) -> Payload {
    if at == 0 {
        payload.slice(end..)
    } else {
        let data = payload.as_slice();
        let mut out = Vec::with_capacity(data.len() - (end - at));
        out.extend_from_slice(&data[..at]);
        out.extend_from_slice(&data[end..]);
        Payload::from(out)
    }
}

/// Strip the E2E header even after a failed integrity check when the buffer is
/// long enough to hold it, preserving the business bytes for `on_error = deliver`
/// and client response inspection.
fn strip_header_best_effort(cfg: &E2eConfig, payload: &Payload) -> Payload {
    let hdr_len = cfg.protection.profile.header_bytes();
    let at = if cfg.protection.profile.method() {
        (cfg.protection.offset / 8) as usize
    } else if cfg.protection.offset >= 64 {
        ((cfg.protection.offset - 64) / 8) as usize
    } else {
        return Payload::new();
    };
    let Some(end) = at.checked_add(hdr_len) else {
        return Payload::new();
    };
    if end > payload.len() {
        return Payload::new();
    }
    strip_header(payload, at, end)
}

/// Client-side correlation context retained for one in-flight protected RR call.
#[derive(Clone)]
pub(super) struct PendingReplyCheck {
    token_handle: u64,
    method: u16,
    cfg: Arc<E2eConfig>,
    request_stamp: Stamp,
}

pub(super) fn provider_field_key(
    service: ServiceId,
    accessors: FieldAccessors,
) -> someipx_protocol::field::ProviderFieldKey {
    someipx_protocol::field::ProviderFieldKey {
        service: someipx_protocol::id::ServiceKey {
            service: service.service_id,
            instance: service.instance_id,
            major: service.major,
        },
        getter: accessors.getter,
        setter: accessors.setter,
        notifier: accessors.notifier,
    }
}

/// Field metadata attached to a Setter request so `ResponseSender` knows
/// whether a committed OK reply must update the SDK cache and (for E2E fields)
/// send `UpdateField` to update the daemon cache and notify subscribers.
#[derive(Clone)]
pub(super) struct FieldReplyInfo {
    pub(super) service: ServiceId,
    pub(super) accessors: FieldAccessors,
    pub(super) registration_id: someipx_protocol::field::FieldRegistrationId,
    pub(super) binding_id: someipx_protocol::id::SessionBindingId,
    pub(super) handle: u64,
    pub(super) notifier: Option<u16>,
    pub(super) notifier_e2e: Option<Arc<E2eConfig>>,
    pub(super) is_e2e_field: bool,
}

/// Server-side reply protection context captured when a protected request arrives.
#[derive(Clone)]
pub(super) struct ReplyProtection {
    cfg: Arc<E2eConfig>,
    service: ServiceId,
    req_stamp: Option<Stamp>,
    req_prefix: Option<[u8; 8]>,
    commit_allowed: bool,
    pub(super) field: Option<FieldReplyInfo>,
}

/// Outcome of protecting a server reply before IPC/direct transmission.
pub(super) struct ProtectedReply {
    pub(super) message_type: u8,
    pub(super) return_code: u8,
    pub(super) wire_prefix: Option<[u8; 8]>,
    pub(super) payload: Payload,
    pub(super) commit_field: bool,
    /// Pure business value (only set when `commit_field` is true).
    pub(super) business_value: Option<Payload>,
}

pub(super) enum ServerRxOutcome {
    Drop,
    Reject {
        message_type: u8,
        return_code: u8,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    },
    Deliver {
        payload: Payload,
        e2e: Option<E2eStatus>,
        reply_ctx: Option<Box<ReplyProtection>>,
    },
}

pub(super) type PreparedRequest = (Option<[u8; 8]>, Payload, Option<PendingReplyCheck>);

fn protect_error_reply(
    cfg: &E2eConfig,
    service: ServiceId,
    req_stamp: Option<Stamp>,
    req_prefix: Option<[u8; 8]>,
    code: u8,
) -> (u8, u8, Option<[u8; 8]>, Payload) {
    let error_code = if req_stamp.is_some() {
        code
    } else {
        return_code::E2E
    };
    let is_method = cfg.protection.profile.method();
    if let Some(stamp) = req_stamp {
        let reply_prefix = (!is_method).then(|| {
            let p = req_prefix.unwrap_or([
                0,
                0,
                0,
                0,
                someipx_wire::protocol::PROTOCOL_VERSION,
                service.major,
                0,
                0,
            ]);
            [
                p[0],
                p[1],
                p[2],
                p[3],
                p[4],
                p[5],
                message_type::ERROR,
                error_code,
            ]
        });
        let reply_stamp = stamp.reply(true);
        if let Ok(out) = cfg
            .protection
            .protect_with_prefix(reply_prefix.as_ref(), &[], reply_stamp)
        {
            return (
                message_type::ERROR,
                error_code,
                reply_prefix,
                Payload::from(out),
            );
        }
        let final_code =
            if (return_code::E2E_REPEATED..=return_code::E2E_NO_NEW_DATA).contains(&error_code) {
                error_code
            } else {
                return_code::E2E_NOT_AVAILABLE
            };
        return (
            message_type::ERROR,
            final_code,
            reply_prefix,
            Payload::new(),
        );
    }
    let reply_prefix = (!is_method).then(|| {
        let p = req_prefix.unwrap_or([
            0,
            0,
            0,
            0,
            someipx_wire::protocol::PROTOCOL_VERSION,
            service.major,
            0,
            0,
        ]);
        [
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            message_type::ERROR,
            return_code::E2E,
        ]
    });
    (
        message_type::ERROR,
        return_code::E2E,
        reply_prefix,
        Payload::new(),
    )
}

impl ReplyProtection {
    /// Statelessly protect a server reply completely outside `Mutex<E2eState>`.
    pub(super) fn protect(&self, response: MethodResponse) -> ProtectedReply {
        let msg_type = response.message_type();
        let rc = response.wire_return_code();

        // Check BOTH Setter reply business length AND Field Notifier E2E business
        // length before protecting. Any violation converts OK into ERROR +
        // E2E_NOT_AVAILABLE and blocks both cache update and broadcast.
        let setter_len_invalid = response.kind == ResponseKind::Response
            && rc == return_code::OK
            && self
                .cfg
                .protection
                .validate_business_length(response.payload.len())
                .is_err();
        let notifier_len_invalid = response.kind == ResponseKind::Response
            && rc == return_code::OK
            && self.commit_allowed
            && self
                .field
                .as_ref()
                .and_then(|f| f.notifier_e2e.as_ref())
                .is_some_and(|n_cfg| {
                    n_cfg
                        .protection
                        .validate_business_length(response.payload.len())
                        .is_err()
                });
        if setter_len_invalid || notifier_len_invalid {
            if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=reply_protect_failed reason=invalid_length svc=0x{:04x} inst=0x{:04x} major={} len={} setter_invalid={setter_len_invalid} notifier_invalid={notifier_len_invalid} fallback_rc=0x{:02x}{}",
                        self.service.service_id,
                        self.service.instance_id,
                        self.service.major,
                        response.payload.len(),
                        return_code::E2E_NOT_AVAILABLE,
                        Suppressed(suppressed)
                    ),
                );
            }
            let (mt, code, wire_prefix, payload) = protect_error_reply(
                &self.cfg,
                self.service,
                self.req_stamp,
                self.req_prefix,
                return_code::E2E_NOT_AVAILABLE,
            );
            return ProtectedReply {
                message_type: mt,
                return_code: code,
                wire_prefix,
                payload,
                commit_field: false,
                business_value: None,
            };
        }

        let Some(req_stamp) = self.req_stamp else {
            if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=reply_protect_failed reason=missing_request_stamp svc=0x{:04x} inst=0x{:04x} major={} fallback_rc=0x{:02x}{}",
                        self.service.service_id,
                        self.service.instance_id,
                        self.service.major,
                        return_code::E2E,
                        Suppressed(suppressed)
                    ),
                );
            }
            let (mt, code, wire_prefix, payload) = protect_error_reply(
                &self.cfg,
                self.service,
                None,
                self.req_prefix,
                return_code::E2E,
            );
            return ProtectedReply {
                message_type: mt,
                return_code: code,
                wire_prefix,
                payload,
                commit_field: false,
                business_value: None,
            };
        };

        let business =
            (self.commit_allowed && msg_type == message_type::RESPONSE && rc == return_code::OK)
                .then(|| response.payload.clone());

        let is_method = self.cfg.protection.profile.method();
        let reply_prefix = (!is_method).then(|| {
            let p = self.req_prefix.unwrap_or([
                0,
                0,
                0,
                0,
                someipx_wire::protocol::PROTOCOL_VERSION,
                self.service.major,
                0,
                0,
            ]);
            [p[0], p[1], p[2], p[3], p[4], p[5], msg_type, rc]
        });
        let reply_stamp = req_stamp.reply(msg_type == message_type::ERROR);
        if let Ok(out) = self.cfg.protection.protect_with_prefix(
            reply_prefix.as_ref(),
            response.payload.as_slice(),
            reply_stamp,
        ) {
            ProtectedReply {
                message_type: msg_type,
                return_code: rc,
                wire_prefix: reply_prefix,
                payload: Payload::from(out),
                commit_field: business.is_some(),
                business_value: business,
            }
        } else {
            let fallback_code =
                if (return_code::E2E_REPEATED..=return_code::E2E_NO_NEW_DATA).contains(&rc) {
                    rc
                } else {
                    return_code::E2E_NOT_AVAILABLE
                };
            if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=reply_protect_failed reason=protect_error svc=0x{:04x} inst=0x{:04x} major={} len={} fallback_rc=0x{fallback_code:02x}{}",
                        self.service.service_id,
                        self.service.instance_id,
                        self.service.major,
                        response.payload.len(),
                        Suppressed(suppressed)
                    ),
                );
            }
            let (mt, code, wire_prefix, payload) = protect_error_reply(
                &self.cfg,
                self.service,
                Some(req_stamp),
                self.req_prefix,
                fallback_code,
            );
            ProtectedReply {
                message_type: mt,
                return_code: code,
                wire_prefix,
                payload,
                commit_field: false,
                business_value: None,
            }
        }
    }

    pub(super) fn reject_code(&self, code: u8) -> ProtectedReply {
        let (mt, final_code, wire_prefix, payload) = protect_error_reply(
            &self.cfg,
            self.service,
            self.req_stamp,
            self.req_prefix,
            code,
        );
        ProtectedReply {
            message_type: mt,
            return_code: final_code,
            wire_prefix,
            payload,
            commit_field: false,
            business_value: None,
        }
    }

    pub(super) fn check_explicit_length(
        &self,
        response: &MethodResponse,
    ) -> Result<(), super::Error> {
        if self
            .cfg
            .protection
            .validate_business_length(response.payload.len())
            .is_err()
        {
            return Err(super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            ));
        }
        Ok(())
    }
}

/// Process-local E2E state held by each `Application`.
#[derive(Default)]
pub(super) struct E2eState {
    local_client_id: u16,
    e2e_client_ids: BTreeMap<String, u16>,
    remote_services: HashSet<ServiceId>,
    tx: HashMap<(ServiceId, u16), Arc<TxStream>>,
    server_rx: HashMap<(ServiceId, u16, ServerSource), RxStream>,
    client_reply_sm: HashMap<(u64, u16), StateMachine>,
    client_event_rx: HashMap<(u64, u16), RxStream>,
    field_tracker: someipx_protocol::field::ProviderFieldTracker,
    field_payloads: BTreeMap<someipx_protocol::field::ProviderFieldKey, Payload>,
}

impl E2eState {
    pub(super) fn set_client_ids(
        &mut self,
        local_client_id: u16,
        e2e_client_ids: BTreeMap<String, u16>,
    ) {
        self.local_client_id = local_client_id;
        self.e2e_client_ids = e2e_client_ids;
    }

    pub(super) fn set_remote_services(&mut self, remote_services: HashSet<ServiceId>) {
        self.remote_services = remote_services;
    }

    pub(super) fn register_field(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        daemon_handle: u64,
        initial: Option<Payload>,
    ) -> (
        someipx_protocol::field::FieldRegistrationId,
        someipx_protocol::id::SessionBindingId,
    ) {
        let key = provider_field_key(service, accessors);
        let (reg_id, binding_id) = self.field_tracker.register(
            key,
            someipx_protocol::id::HandleId(daemon_handle),
            initial.is_some(),
        );
        if let Some(value) = initial {
            self.field_payloads.insert(key, value);
        } else {
            self.field_payloads.remove(&key);
        }
        (reg_id, binding_id)
    }

    pub(super) fn unregister_field(&mut self, service: ServiceId, accessors: FieldAccessors) {
        let key = provider_field_key(service, accessors);
        self.field_tracker.unregister(key);
        self.field_payloads.remove(&key);
    }

    pub(super) fn detach_field_handle(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
    ) -> Option<someipx_protocol::id::SessionBindingId> {
        let key = provider_field_key(service, accessors);
        self.field_tracker.detach_handle(key, registration_id)
    }

    pub(super) fn rebind_field_handle(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
        new_handle: u64,
    ) -> Option<someipx_protocol::id::SessionBindingId> {
        let key = provider_field_key(service, accessors);
        self.field_tracker.rebind_handle(
            key,
            registration_id,
            someipx_protocol::id::HandleId(new_handle),
        )
    }

    pub(super) fn begin_field_commit(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
        binding_id: someipx_protocol::id::SessionBindingId,
        daemon_handle: u64,
    ) -> Option<someipx_protocol::field::FieldCommitToken> {
        let key = provider_field_key(service, accessors);
        self.field_tracker.begin_commit(
            key,
            registration_id,
            binding_id,
            someipx_protocol::id::HandleId(daemon_handle),
        )
    }

    pub(super) fn record_field_submitted(
        &mut self,
        token: someipx_protocol::field::FieldCommitToken,
    ) -> bool {
        self.field_tracker.record_submitted(token)
    }

    pub(super) fn should_emit_setter_update(
        &self,
        token: someipx_protocol::field::FieldCommitToken,
    ) -> bool {
        self.field_tracker.should_emit_setter_update(token)
    }

    /// Update the local Field recovery cache only if `token` still matches the
    /// active registration incarnation, daemon handle, and monotonic confirmation order.
    pub(super) fn confirm_field_value(
        &mut self,
        token: someipx_protocol::field::FieldCommitToken,
        value: Payload,
    ) -> bool {
        if self.field_tracker.try_confirm(token) {
            self.field_payloads.insert(token.key, value);
            true
        } else {
            false
        }
    }

    pub(super) fn get_field_value(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Option<Payload> {
        let key = provider_field_key(service, accessors);
        self.field_tracker
            .has_confirmed_value(key)
            .then(|| self.field_payloads.get(&key).cloned())
            .flatten()
    }

    pub(super) fn release_server_service(&mut self, service: ServiceId) {
        self.server_rx.retain(|(s, _, _), _| *s != service);
    }

    pub(super) fn release_server_member(&mut self, service: ServiceId, method: u16) {
        self.server_rx
            .retain(|(s, m, _), _| *s != service || *m != method);
    }

    pub(super) fn release_local_server_rx(&mut self) {
        self.server_rx
            .retain(|_, rx| !matches!(rx.origin, OriginKey::Local(_)));
    }

    pub(super) fn release_token(&mut self, token_handle: u64) {
        self.client_reply_sm.retain(|(h, _), _| *h != token_handle);
    }

    pub(super) fn release_subscription(&mut self, subscription_handle: u64) {
        self.client_event_rx
            .retain(|(h, _), _| *h != subscription_handle);
    }

    fn tx_stream(&mut self, service: ServiceId, member: u16) -> Arc<TxStream> {
        self.tx
            .entry((service, member))
            .or_insert_with(|| Arc::new(TxStream::default()))
            .clone()
    }

    fn client_id_for(
        &self,
        service: ServiceId,
        domain: &str,
        is_direct: bool,
    ) -> Result<u16, super::Error> {
        if is_direct {
            Ok(self.local_client_id)
        } else if self.remote_services.contains(&service) {
            self.e2e_client_ids.get(domain).copied().ok_or_else(|| {
                super::err(
                    ErrorCode::InvalidConfig,
                    "missing E2E Client ID lease for remote domain",
                )
            })
        } else {
            // Match runtime/src/lib.rs: a local service in a domain where this app
            // also holds a remote Ordinary Profile lease uses that domain lease on
            // daemon IPC; otherwise it uses `local_client_id`.
            Ok(self
                .e2e_client_ids
                .get(domain)
                .copied()
                .unwrap_or(self.local_client_id))
        }
    }

    fn step_reply_sm(
        &mut self,
        service: Option<ServiceId>,
        token_handle: u64,
        method: u16,
        cfg: &E2eConfig,
        profile: ProfileCheckStatus,
    ) -> Option<SmState> {
        let sm_cfg = cfg.state_machine.as_ref()?;
        let sm = self
            .client_reply_sm
            .entry((token_handle, method))
            .or_insert_with(|| StateMachine::new(sm_cfg.clone()).expect("validated E2E config"));
        let prev = sm.state();
        let next = sm.step(profile);
        if prev != next {
            log_sm_transition(
                "reply",
                service,
                method,
                cfg.protection.profile,
                prev,
                next,
                profile,
            );
        }
        Some(next)
    }

    /// Feed `NoNewData` into the SDK reply state machine on local call timeout.
    pub(super) fn record_reply_timeout(&mut self, check: &PendingReplyCheck) -> E2eStatus {
        let profile = ProfileCheckStatus::NoNewData;
        let state = self.step_reply_sm(None, check.token_handle, check.method, &check.cfg, profile);
        E2eStatus { profile, state }
    }

    fn check_server_rx(
        &mut self,
        service: ServiceId,
        method: u16,
        origin: OriginKey,
        cfg: &E2eConfig,
        stamp: Option<Stamp>,
        source_hint: Option<u32>,
    ) -> (ProfileCheckStatus, Option<SmState>) {
        let key = if cfg.protection.profile.method() {
            // An unverified frame may touch an existing window only when its
            // source hint matches a previously verified source from the same origin.
            let candidate = stamp
                .and_then(Stamp::source_id)
                .or(source_hint)
                .map(|sid| (service, method, ServerSource::Method(sid)));
            match candidate {
                Some(k)
                    if stamp.is_some()
                        || self.server_rx.get(&k).is_some_and(|r| r.origin == origin) =>
                {
                    k
                }
                _ => return (ProfileCheckStatus::Error, None),
            }
        } else {
            (service, method, ServerSource::Ordinary(origin))
        };
        if !self.server_rx.contains_key(&key)
            && (stamp.is_none() || self.server_rx.len() >= MAX_SERVER_RX_STREAMS)
        {
            if self.server_rx.len() >= MAX_SERVER_RX_STREAMS
                && let Some(suppressed) = E2E_RATE.check(RATE_SERVER_RX_CAP)
            {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=server_rx_capacity svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} streams={} limit={MAX_SERVER_RX_STREAMS}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        self.server_rx.len(),
                        Suppressed(suppressed)
                    ),
                );
            }
            return (ProfileCheckStatus::Error, None);
        }
        let receiver = self.server_rx.entry(key).or_insert_with(|| RxStream {
            origin,
            sequence: Sequence::default(),
            sm: cfg
                .state_machine
                .clone()
                .map(|c| StateMachine::new(c).expect("validated E2E config")),
        });
        if stamp.is_some() {
            receiver.origin = origin;
        }
        let profile = receiver.sequence.check(
            &cfg.protection,
            Some(stamp.ok_or(ProfileCheckStatus::Error)),
        );
        let state = receiver.sm.as_mut().map(|sm| {
            let prev = sm.state();
            let next = sm.step(profile);
            if prev != next {
                log_sm_transition(
                    "server_rx",
                    Some(service),
                    method,
                    cfg.protection.profile,
                    prev,
                    next,
                    profile,
                );
            }
            next
        });
        (profile, state)
    }

    fn step_event_rx(
        &mut self,
        service: ServiceId,
        subscription_handle: u64,
        event: u16,
        cfg: &E2eConfig,
        stamp_res: Result<Stamp, ProfileCheckStatus>,
    ) -> E2eStatus {
        let rx = self
            .client_event_rx
            .entry((subscription_handle, event))
            .or_insert_with(|| RxStream {
                origin: OriginKey::Unknown,
                sequence: Sequence::default(),
                sm: cfg
                    .state_machine
                    .clone()
                    .map(|c| StateMachine::new(c).expect("validated E2E config")),
            });
        let profile = rx.sequence.check(&cfg.protection, Some(stamp_res));
        let state = rx.sm.as_mut().map(|sm| {
            let prev = sm.state();
            let next = sm.step(profile);
            if prev != next {
                log_sm_transition(
                    "event_rx",
                    Some(service),
                    event,
                    cfg.protection.profile,
                    prev,
                    next,
                    profile,
                );
            }
            next
        });
        E2eStatus { profile, state }
    }

    fn step_event_error(
        &mut self,
        service: ServiceId,
        subscription_handle: u64,
        event: u16,
        cfg: &E2eConfig,
    ) -> E2eStatus {
        let rx = self
            .client_event_rx
            .entry((subscription_handle, event))
            .or_insert_with(|| RxStream {
                origin: OriginKey::Unknown,
                sequence: Sequence::default(),
                sm: cfg
                    .state_machine
                    .clone()
                    .map(|c| StateMachine::new(c).expect("validated E2E config")),
            });
        let profile = ProfileCheckStatus::Error;
        let state = rx.sm.as_mut().map(|sm| {
            let prev = sm.state();
            let next = sm.step(profile);
            if prev != next {
                log_sm_transition(
                    "event_rx",
                    Some(service),
                    event,
                    cfg.protection.profile,
                    prev,
                    next,
                    profile,
                );
            }
            next
        });
        E2eStatus { profile, state }
    }
}

/// Resolved per-`(ServiceId, method)` TX stream handle and client identity.
/// Calling `lock()` acquires the per-stream mutex so callers can keep counter
/// allocation, CRC protection, and non-blocking FIFO enqueue ordered without
/// holding global `Mutex<E2eState>` or `conn.submit` during CRC computation.
pub(super) struct PreparedTx {
    stream: Arc<TxStream>,
    client_id: Option<u16>,
}

pub(super) struct TxStreamGuard<'a> {
    state: parking_lot::MutexGuard<'a, TxCounterState>,
    client_id: Option<u16>,
}

impl PreparedTx {
    pub(super) fn lock(&self) -> TxStreamGuard<'_> {
        TxStreamGuard {
            state: self.stream.state.lock(),
            client_id: self.client_id,
        }
    }
}

impl TxStreamGuard<'_> {
    /// Allocate the next counter (and session ID for ordinary profiles) and
    /// protect `payload` under this stream's lock. Keeps the guard locked until
    /// the caller drops it after enqueueing the protected frame.
    pub(super) fn prepare_request(
        &mut self,
        token_handle: u64,
        service: ServiceId,
        cfg: &Arc<E2eConfig>,
        method: u16,
        ff: bool,
        payload: Payload,
    ) -> Result<PreparedRequest, super::Error> {
        cfg.protection
            .validate_business_length(payload.len())
            .map_err(|_| {
                super::err(
                    ErrorCode::InvalidMessage,
                    "payload outside configured E2E length",
                )
            })?;
        let is_method = cfg.protection.profile.method();
        let msg_type = if ff {
            message_type::REQUEST_NO_RETURN
        } else {
            message_type::REQUEST
        };
        if is_method {
            let source_id = cfg.source_id.ok_or_else(|| {
                super::err(
                    ErrorCode::InvalidConfig,
                    "method E2E caller needs source_id",
                )
            })?;
            let counter = self.state.next_counter(&cfg.protection);
            let stamp = Stamp {
                counter,
                method: Some(MethodHeader {
                    kind: MethodKind::Request,
                    source_id,
                }),
            };
            let out = cfg
                .protection
                .protect_with_prefix(None, payload.as_slice(), stamp)
                .map_err(|_| {
                    super::err(
                        ErrorCode::InvalidMessage,
                        "payload outside configured E2E length",
                    )
                })?;
            let check = (!ff).then(|| PendingReplyCheck {
                token_handle,
                method,
                cfg: Arc::clone(cfg),
                request_stamp: stamp,
            });
            Ok((None, Payload::from(out), check))
        } else {
            let client_id = self.client_id.ok_or_else(|| {
                super::err(
                    ErrorCode::InvalidConfig,
                    "missing E2E Client ID lease for remote domain",
                )
            })?;
            let counter = self.state.next_counter(&cfg.protection);
            let session_id = self.state.next_session();
            let wire_prefix = make_prefix(
                client_id,
                session_id,
                service.major,
                msg_type,
                return_code::OK,
            );
            let stamp = Stamp::ordinary(counter);
            let out = cfg
                .protection
                .protect_with_prefix(Some(&wire_prefix), payload.as_slice(), stamp)
                .map_err(|_| {
                    super::err(
                        ErrorCode::InvalidMessage,
                        "payload outside configured E2E length",
                    )
                })?;
            let check = (!ff).then(|| PendingReplyCheck {
                token_handle,
                method,
                cfg: Arc::clone(cfg),
                request_stamp: stamp,
            });
            Ok((Some(wire_prefix), Payload::from(out), check))
        }
    }
}

/// Resolve the per-stream TX handle and client identity under a brief `E2eState`
/// lock without advancing any counter.
pub(super) fn prepare_tx_stream(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &E2eConfig,
    domain: &str,
    method: u16,
    is_direct: bool,
) -> Result<PreparedTx, super::Error> {
    if cfg.protection.profile.method() {
        if cfg.source_id.is_none() {
            return Err(super::err(
                ErrorCode::InvalidConfig,
                "method E2E caller needs source_id",
            ));
        }
        let stream = state.lock().tx_stream(service, method);
        Ok(PreparedTx {
            stream,
            client_id: None,
        })
    } else {
        let mut e2e = state.lock();
        let client_id = e2e.client_id_for(service, domain, is_direct)?;
        let stream = e2e.tx_stream(service, method);
        Ok(PreparedTx {
            stream,
            client_id: Some(client_id),
        })
    }
}

/// Protect an outbound client request (RR or FF) in a single call. Used by unit
/// tests that inspect protected payloads directly without an enqueue step.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_request(
    state: &Mutex<E2eState>,
    token_handle: u64,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    domain: &str,
    method: u16,
    ff: bool,
    is_direct: bool,
    payload: Payload,
) -> Result<PreparedRequest, super::Error> {
    cfg.protection
        .validate_business_length(payload.len())
        .map_err(|_| {
            super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            )
        })?;
    let tx = prepare_tx_stream(state, service, cfg, domain, method, is_direct)?;
    tx.lock()
        .prepare_request(token_handle, service, cfg, method, ff, payload)
}

/// Verify a received method reply: scatter-gather CRC and zero-copy header
/// stripping run 100% outside `Mutex<E2eState>`.
/// Pure, lock-free E2E reply header/CRC/sequence inspection. Does not acquire
/// `Mutex<E2eState>` or advance the reply state machine, so callers can verify
/// the payload outside locks and step the state machine via
/// [`finish_reply_check`] only at the atomic commit point.
pub(super) fn inspect_reply(
    check: &PendingReplyCheck,
    service: ServiceId,
    msg_type: u8,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, ProfileCheckStatus) {
    let is_method = check.cfg.protection.profile.method();
    let prefix = if is_method {
        None
    } else {
        let Some(p) = validate_ordinary_prefix(wire_prefix, service.major, msg_type) else {
            let profile = ProfileCheckStatus::Error;
            if let Some(suppressed) = E2E_RATE.check(RATE_CLIENT_REPLY_CHECK) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=reply_check_failed reason=invalid_prefix svc=0x{:04x} inst=0x{:04x} major={} method=0x{:04x} profile={:?}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        check.method,
                        check.cfg.protection.profile,
                        Suppressed(suppressed)
                    ),
                );
            }
            return (Payload::new(), profile);
        };
        Some(p)
    };
    let expected = if is_method {
        match msg_type {
            message_type::RESPONSE => Some(MethodKind::Response),
            message_type::ERROR => Some(MethodKind::ErrorResponse),
            _ => None,
        }
    } else {
        None
    };
    let (body, stamp) = match check.cfg.protection.inspect_with_prefix(
        prefix.as_ref(),
        payload.as_slice(),
        expected,
    ) {
        Ok((at, end, s)) => (strip_header(&payload, at, end), Ok(s)),
        Err(e) => (strip_header_best_effort(&check.cfg, &payload), Err(e)),
    };
    let profile = match stamp {
        Ok(s) if s.matches_request(check.request_stamp) => ProfileCheckStatus::Ok,
        Ok(s) if s.source_id() == check.request_stamp.source_id() => {
            ProfileCheckStatus::WrongSequence
        }
        _ => ProfileCheckStatus::Error,
    };
    if profile != ProfileCheckStatus::Ok
        && let Some(suppressed) = E2E_RATE.check(RATE_CLIENT_REPLY_CHECK)
    {
        app_log::emit(
            Level::Warn,
            "sdk.e2e",
            format_args!(
                "event=reply_check_failed svc=0x{:04x} inst=0x{:04x} major={} method=0x{:04x} profile={:?} check={profile:?}{}",
                service.service_id,
                service.instance_id,
                service.major,
                check.method,
                check.cfg.protection.profile,
                Suppressed(suppressed)
            ),
        );
    }
    (body, profile)
}

/// Step the E2E reply state machine once for a verified reply that has reached
/// its atomic commit point.
pub(super) fn finish_reply_check(
    state: &mut E2eState,
    check: &PendingReplyCheck,
    service: ServiceId,
    profile: ProfileCheckStatus,
) -> E2eStatus {
    let sm_state = state.step_reply_sm(
        Some(service),
        check.token_handle,
        check.method,
        &check.cfg,
        profile,
    );
    E2eStatus {
        profile,
        state: sm_state,
    }
}

pub(super) fn verify_reply(
    state: &Mutex<E2eState>,
    check: &PendingReplyCheck,
    service: ServiceId,
    msg_type: u8,
    _normalized_rc: u8,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, E2eStatus) {
    let (body, profile) = inspect_reply(check, service, msg_type, wire_prefix, payload);
    let status = finish_reply_check(&mut state.lock(), check, service, profile);
    (body, status)
}

/// Verify an incoming server request (RR or FF). CRC verification, `source_hint`,
/// zero-copy stripping, and any error-reply protection run 100% outside `Mutex<E2eState>`.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_request(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    method: u16,
    ff: bool,
    origin: OriginKey,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> ServerRxOutcome {
    let default_type = if ff {
        message_type::REQUEST_NO_RETURN
    } else {
        message_type::REQUEST
    };
    let is_method = cfg.protection.profile.method();
    let prefix = if is_method {
        None
    } else {
        let Some(p) = validate_ordinary_prefix(wire_prefix, service.major, default_type) else {
            if let Some(suppressed) = E2E_RATE.check(RATE_SERVER_RX_CHECK) {
                let action = if cfg.on_error == E2eErrorPolicy::Reply {
                    if ff { "drop" } else { "reject" }
                } else {
                    "deliver"
                };
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=request_check_failed reason=invalid_prefix svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} ff={ff} profile={:?} action={action}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        cfg.protection.profile,
                        Suppressed(suppressed)
                    ),
                );
            }
            if cfg.on_error == E2eErrorPolicy::Reply {
                if ff {
                    return ServerRxOutcome::Drop;
                }
                return ServerRxOutcome::Reject {
                    message_type: message_type::ERROR,
                    return_code: return_code::E2E,
                    wire_prefix: None,
                    payload: Payload::new(),
                };
            }
            return ServerRxOutcome::Deliver {
                payload: Payload::new(),
                e2e: Some(E2eStatus {
                    profile: ProfileCheckStatus::Error,
                    state: None,
                }),
                reply_ctx: Some(Box::new(ReplyProtection {
                    cfg: Arc::clone(cfg),
                    service,
                    req_stamp: None,
                    req_prefix: None,
                    commit_allowed: false,
                    field: None,
                })),
            };
        };
        Some(p)
    };
    let expected = is_method.then_some(MethodKind::Request);
    let (body, stamp) =
        match cfg
            .protection
            .inspect_with_prefix(prefix.as_ref(), payload.as_slice(), expected)
        {
            Ok((at, end, s)) => (strip_header(&payload, at, end), Some(s)),
            Err(_) => (strip_header_best_effort(cfg, &payload), None),
        };
    let source_hint = if stamp.is_none() {
        cfg.protection.source_hint(payload.as_slice())
    } else {
        None
    };
    let (profile, sm_state) =
        state
            .lock()
            .check_server_rx(service, method, origin, cfg, stamp, source_hint);
    if !profile.accepted()
        && let Some(suppressed) = E2E_RATE.check(RATE_SERVER_RX_CHECK)
    {
        let action = if cfg.on_error == E2eErrorPolicy::Reply {
            if ff { "drop" } else { "reject" }
        } else {
            "deliver"
        };
        app_log::emit(
            Level::Warn,
            "sdk.e2e",
            format_args!(
                "event=request_check_failed svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} ff={ff} profile={:?} check={profile:?} action={action}{}",
                service.service_id,
                service.instance_id,
                service.major,
                cfg.protection.profile,
                Suppressed(suppressed)
            ),
        );
    }
    if cfg.on_error == E2eErrorPolicy::Reply && !profile.accepted() {
        if ff {
            return ServerRxOutcome::Drop;
        }
        let code = match profile {
            ProfileCheckStatus::Repeated => return_code::E2E_REPEATED,
            ProfileCheckStatus::WrongSequence => return_code::E2E_WRONG_SEQUENCE,
            ProfileCheckStatus::NoNewData => return_code::E2E_NO_NEW_DATA,
            _ => return_code::E2E,
        };
        let (mt, rc, reply_prefix, reply_payload) =
            protect_error_reply(cfg, service, stamp, prefix, code);
        return ServerRxOutcome::Reject {
            message_type: mt,
            return_code: rc,
            wire_prefix: reply_prefix,
            payload: reply_payload,
        };
    }
    ServerRxOutcome::Deliver {
        payload: body,
        e2e: Some(E2eStatus {
            profile,
            state: sm_state,
        }),
        reply_ctx: Some(Box::new(ReplyProtection {
            cfg: Arc::clone(cfg),
            service,
            req_stamp: stamp,
            req_prefix: prefix,
            commit_allowed: stamp.is_some(),
            field: None,
        })),
    }
}

/// Protect an outbound Event or Field Notifier notification once for all subscribers.
/// CRC runs under the per-stream `TxStream` lock, not the global `Mutex<E2eState>`.
pub(super) fn prepare_notification(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    event: u16,
    payload: Payload,
) -> Result<(Option<[u8; 8]>, Payload), super::Error> {
    cfg.protection
        .validate_business_length(payload.len())
        .map_err(|_| {
            super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            )
        })?;
    let tx = state.lock().tx_stream(service, event);
    let mut guard = tx.state.lock();
    let counter = guard.next_counter(&cfg.protection);
    let session_id = guard.next_session();
    let wire_prefix = make_prefix(
        0,
        session_id,
        service.major,
        message_type::NOTIFICATION,
        return_code::OK,
    );
    let out = cfg
        .protection
        .protect_with_prefix(
            Some(&wire_prefix),
            payload.as_slice(),
            Stamp::ordinary(counter),
        )
        .map_err(|_| {
            super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            )
        })?;
    drop(guard);
    Ok((Some(wire_prefix), Payload::from(out)))
}

/// Verify an incoming Event or Field Notifier notification for one subscription:
/// scatter-gather CRC and zero-copy header stripping run 100% outside `Mutex<E2eState>`.
pub(super) fn verify_notification(
    state: &Mutex<E2eState>,
    subscription_handle: u64,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    event: u16,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, Option<E2eStatus>) {
    let is_method = cfg.protection.profile.method();
    let prefix = if is_method {
        None
    } else {
        let Some(p) =
            validate_ordinary_prefix(wire_prefix, service.major, message_type::NOTIFICATION)
        else {
            if let Some(suppressed) = E2E_RATE.check(RATE_CLIENT_EVENT_CHECK) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=notification_check_failed reason=invalid_prefix svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} sub={subscription_handle} profile={:?}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        cfg.protection.profile,
                        Suppressed(suppressed)
                    ),
                );
            }
            let status = state
                .lock()
                .step_event_error(service, subscription_handle, event, cfg);
            return (Payload::new(), Some(status));
        };
        Some(p)
    };
    let (body, stamp_res) =
        match cfg
            .protection
            .inspect_with_prefix(prefix.as_ref(), payload.as_slice(), None)
        {
            Ok((at, end, s)) => (strip_header(&payload, at, end), Ok(s)),
            Err(e) => (strip_header_best_effort(cfg, &payload), Err(e)),
        };
    let status = state
        .lock()
        .step_event_rx(service, subscription_handle, event, cfg, stamp_res);
    if !status.profile.accepted()
        && let Some(suppressed) = E2E_RATE.check(RATE_CLIENT_EVENT_CHECK)
    {
        app_log::emit(
            Level::Warn,
            "sdk.e2e",
            format_args!(
                "event=notification_check_failed svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{event:04x} sub={subscription_handle} profile={:?} check={:?}{}",
                service.service_id,
                service.instance_id,
                service.major,
                cfg.protection.profile,
                status.profile,
                Suppressed(suppressed)
            ),
        );
    }
    (body, Some(status))
}

#[cfg(test)]
#[path = "internal_tests/e2e_tests.rs"]
mod tests;

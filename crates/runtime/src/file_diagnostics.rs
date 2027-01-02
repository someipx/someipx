//! Metadata allowed in ordinary device logs. Never format a whole IPC command or event.
use crate::global::AppRole;
use crate::metrics::Metric;
use crate::routing::CallSite;
use someipx_ipc::*;
use std::borrow::Cow;
use std::fmt::{self, Display, Write as _};
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(crate) struct DispatchProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sdk_failure: Option<SdkReplyFailure>,
    pub(crate) handler_session: Option<u64>,
    pub(crate) handler_handle: Option<u64>,
    pub(crate) last_confirmed: &'static str,
}

impl Default for DispatchProgress {
    fn default() -> Self {
        Self {
            sdk_failure: None,
            handler_session: None,
            handler_handle: None,
            last_confirmed: "received",
        }
    }
}

impl DispatchProgress {
    pub(crate) fn selected(app: u64, handle: u64) -> Self {
        Self {
            sdk_failure: None,
            handler_session: Some(app),
            handler_handle: Some(handle),
            last_confirmed: "handler_selected",
        }
    }
}

/// Compact key=value formatter for `ServiceKey` using standard SOME/IP hex IDs.
pub(crate) struct FmtService<'a>(pub &'a ServiceKey);

impl Display for FmtService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "domain={} svc=0x{:04x} inst=0x{:04x} major={}",
            if self.0.domain.is_empty() {
                "-"
            } else {
                self.0.domain.as_str()
            },
            self.0.service_id,
            self.0.instance_id,
            self.0.major
        )
    }
}

pub(crate) fn subscription_state_str(state: SubscriptionState) -> &'static str {
    match state {
        SubscriptionState::WaitingService => "waiting_service",
        SubscriptionState::WaitingTransport => "waiting_transport",
        SubscriptionState::PendingAck => "pending_ack",
        SubscriptionState::Active => "active",
        SubscriptionState::Rejected => "rejected",
        SubscriptionState::Expired => "expired",
        SubscriptionState::Recovering => "recovering",
        SubscriptionState::Closed => "closed",
    }
}

pub(crate) fn app_role_str(role: AppRole) -> &'static str {
    match role {
        AppRole::Local => "local",
        AppRole::RemoteProxy => "remote_proxy",
        AppRole::NetworkIngress => "network_ingress",
    }
}

fn sdk_failure_str(failure: SdkReplyFailure) -> &'static str {
    match failure {
        SdkReplyFailure::HandlerMissing => "handler_missing",
        SdkReplyFailure::CallbackCapacity => "callback_capacity",
        SdkReplyFailure::Unanswered => "unanswered",
        SdkReplyFailure::CallbackUnwinding => "callback_unwinding",
        SdkReplyFailure::ReplyCapacity => "reply_capacity",
        SdkReplyFailure::InvalidCallbackReply => "invalid_callback_reply",
    }
}

/// Concise structured reason classification for runtime errors in diagnostic logs
/// and `recent_failures`. Avoids mirroring every error prose string.
pub(crate) fn error_reason(e: &Error) -> Option<&'static str> {
    match e.message.as_str() {
        "no method handler" => return Some("no_handler"),
        "invalid or owned method" => return Some("method_already_owned"),
        "SDK wait deadline elapsed" => return Some("caller_deadline"),
        "handler disconnected; execution may have occurred" => {
            return Some("handler_disconnected");
        }
        "deadline elapsed; execution may have occurred" => return Some("deadline_elapsed"),
        "network domain paused; remote execution may have occurred" => {
            return Some("domain_paused");
        }
        _ => {}
    }
    if e.message.contains("wire_prefix") || e.message.contains("E2E") {
        return Some("e2e_prefix_error");
    }
    if let Some(cause) = e.resource_cause {
        return Some(match cause {
            ResourceCause::ItemsExhausted => "items_exhausted",
            ResourceCause::BytesExhausted => "bytes_exhausted",
            ResourceCause::SingleItemTooLarge => "single_item_too_large",
            ResourceCause::IdSpaceExhausted => "id_space_exhausted",
            ResourceCause::AllocFailed => "alloc_failed",
        });
    }
    Some(match e.code {
        ErrorCode::Timeout => "timeout",
        ErrorCode::Cancelled => "cancelled",
        ErrorCode::Disconnected => "disconnected",
        ErrorCode::Unavailable => "service_unavailable",
        ErrorCode::Conflict => "conflict",
        ErrorCode::NotOwner => "not_owner",
        ErrorCode::StaleHandle => "stale_handle",
        ErrorCode::AlreadyReleased => "already_released",
        ErrorCode::InvalidConfig => "invalid_config",
        ErrorCode::InvalidMessage => "invalid_message",
        ErrorCode::ResourceExhausted => "resource_exhausted",
        ErrorCode::Unsupported => "unsupported",
        ErrorCode::Transport => "transport",
        ErrorCode::Internal => "internal",
    })
}

fn fmt_opt_u16_hex(f: &mut fmt::Formatter<'_>, name: &str, v: Option<u16>) -> fmt::Result {
    if let Some(id) = v {
        write!(f, " {name}=0x{id:04x}")
    } else {
        Ok(())
    }
}

pub(crate) fn log_registration_change(
    kind: &someipx_protocol::service::RegistrationKind,
    boot: u64,
    app: u64,
    handle: u64,
    change: &str,
) {
    struct FmtReg<'a>(&'a someipx_protocol::service::RegistrationKind);
    impl Display for FmtReg<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            use someipx_protocol::service::RegistrationKind;
            let fmt_svc = |f: &mut fmt::Formatter<'_>,
                           s: &someipx_protocol::id::DomainServiceKey|
             -> fmt::Result {
                write!(
                    f,
                    "domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                    if s.domain.is_empty() {
                        "-"
                    } else {
                        s.domain.as_str()
                    },
                    s.service.service,
                    s.service.instance,
                    s.service.major
                )
            };
            match self.0 {
                RegistrationKind::Find(q) => {
                    write!(
                        f,
                        "kind=find domain={} svc=0x{:04x}",
                        if q.domain.is_empty() {
                            "-"
                        } else {
                            q.domain.as_str()
                        },
                        q.service_id
                    )?;
                    if let Some(inst) = q.instance_id {
                        write!(f, " inst=0x{inst:04x}")?;
                    }
                    if let Some(major) = q.major {
                        write!(f, " major={major}")?;
                    }
                    if let Some(minor) = q.minor {
                        write!(f, " minor={minor}")?;
                    }
                    Ok(())
                }
                RegistrationKind::Provide(s) => {
                    f.write_str("kind=provide ")?;
                    fmt_svc(f, s)
                }
                RegistrationKind::Use(s) => {
                    f.write_str("kind=use ")?;
                    fmt_svc(f, s)
                }
                RegistrationKind::Method { service, method } => {
                    write!(f, "kind=method method=0x{method:04x} ")?;
                    fmt_svc(f, service)
                }
                RegistrationKind::Event { service, event } => {
                    write!(f, "kind=event event=0x{event:04x} ")?;
                    fmt_svc(f, service)
                }
                RegistrationKind::Subscribe {
                    service, events, ..
                } => {
                    f.write_str("kind=subscription ")?;
                    fmt_svc(f, service)?;
                    f.write_str(" events=")?;
                    for (idx, id) in events.iter().take(16).enumerate() {
                        if idx > 0 {
                            f.write_char(',')?;
                        }
                        write!(f, "0x{id:04x}")?;
                    }
                    write!(f, " event_count={}", events.len())
                }
                RegistrationKind::Field {
                    service,
                    field_id,
                    spec,
                    ..
                } => {
                    write!(f, "kind=field field=0x{field_id:04x} ")?;
                    fmt_svc(f, service)?;
                    fmt_opt_u16_hex(f, "getter", spec.getter)?;
                    fmt_opt_u16_hex(f, "setter", spec.setter)?;
                    fmt_opt_u16_hex(f, "notifier", spec.notifier)
                }
            }
        }
    }
    log::info!(
        target: "runtime.registration",
        "boot={boot} app={app} handle={handle} change={change} {}",
        FmtReg(kind)
    );
}

/// Keep only the identities needed if a non-call command fails, never its payload.
/// Preserve numeric fields even for a rejected oversized domain.
#[derive(Default)]
pub(crate) struct CommandIdentity {
    service: Option<ServiceKey>,
    domain: Option<String>,
    member: Option<u16>,
    handle: Option<u64>,
    token: Option<u64>,
    operation: Option<u64>,
    grant_id: Option<u64>,
}

impl CommandIdentity {
    pub(crate) fn of(c: &Command) -> Self {
        let mut m = Self::default();
        let key = match c {
            Command::RegisterMethod {
                service, method, ..
            }
            | Command::Call {
                service, method, ..
            } => {
                m.member = Some(*method);
                Some(service)
            }
            Command::RegisterEvent { service, event } => {
                m.member = Some(*event);
                Some(service)
            }
            Command::RegisterField { service, field, .. } => {
                m.member = Some(*field);
                Some(service)
            }
            Command::Find {
                domain,
                service_id,
                instance_id,
                major,
                ..
            } => {
                m.service = Some(ServiceKey {
                    domain: domain.chars().take(128).collect(),
                    service_id: *service_id,
                    instance_id: instance_id.unwrap_or(0xFFFF),
                    major: major.unwrap_or(0xFF),
                });
                None
            }
            Command::Use { service }
            | Command::Provide { service }
            | Command::AcquireService { service, .. }
            | Command::Subscribe { service, .. } => Some(service),
            Command::CallWithToken { handle, method, .. } => {
                m.handle = Some(*handle);
                m.member = Some(*method);
                None
            }
            Command::Release { handle }
            | Command::UpdateField { handle, .. }
            | Command::PublishRemaining { handle, .. }
            | Command::Publish { handle, .. }
            | Command::SubscribeWithToken { handle, .. } => {
                m.handle = Some(*handle);
                None
            }
            Command::Reply { token, .. } => {
                m.token = Some(*token);
                None
            }
            Command::Cancel { operation, .. } => {
                m.operation = Some(*operation);
                None
            }
            Command::DirectAttachAck { key, .. } | Command::DirectDetach { key, .. } => {
                m.grant_id = Some(key.grant_id);
                None
            }
            Command::PauseDomain { domain } | Command::ResumeDomain { domain } => {
                m.domain = Some(domain.chars().take(128).collect());
                None
            }
            _ => None,
        };
        if let Some(s) = key {
            m.service = Some(ServiceKey {
                domain: s.domain.chars().take(128).collect(),
                service_id: s.service_id,
                instance_id: s.instance_id,
                major: s.major,
            });
        }
        m
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.service.is_none()
            && self.domain.is_none()
            && self.member.is_none()
            && self.handle.is_none()
            && self.token.is_none()
            && self.operation.is_none()
            && self.grant_id.is_none()
    }
}

impl Display for CommandIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut sep = "";
        if let Some(s) = &self.service {
            write!(f, "{sep}{}", FmtService(s))?;
            sep = " ";
        } else if let Some(domain) = &self.domain {
            write!(
                f,
                "{sep}domain={}",
                if domain.is_empty() {
                    "-"
                } else {
                    domain.as_str()
                }
            )?;
            sep = " ";
        }
        if let Some(id) = self.member {
            write!(f, "{sep}member=0x{id:04x}")?;
            sep = " ";
        }
        if let Some(h) = self.handle {
            write!(f, "{sep}handle={h}")?;
            sep = " ";
        }
        if let Some(t) = self.token {
            write!(f, "{sep}trace_id={t}")?;
            sep = " ";
        }
        if let Some(op) = self.operation {
            write!(f, "{sep}target_op={op}")?;
            sep = " ";
        }
        if let Some(grant_id) = self.grant_id {
            write!(f, "{sep}grant={grant_id}")?;
        }
        Ok(())
    }
}

pub(crate) fn event_identity(e: &Event) -> String {
    match e {
        Event::Notification {
            service,
            event,
            subscription,
            ..
        } => {
            let mut out = format!(
                "kind=notification {} event=0x{event:04x}",
                FmtService(service)
            );
            if let Some(sub) = subscription {
                let _ = write!(out, " subscription={sub}");
            }
            out
        }
        Event::Service { service, .. } | Event::Discovered { service, .. } => {
            format!("kind=service_state {}", FmtService(service))
        }
        Event::Subscription { handle, state } => {
            format!(
                "kind=subscription handle={handle} state={}",
                subscription_state_str(*state)
            )
        }
        Event::InspectCallback { token } => format!("kind=callback_observation trace_id={token}"),
        Event::Gap { dropped } => format!("kind=gap dropped={dropped}"),
        Event::Closed { reason } => format!("kind=session_closed error={:?}", reason.code),
        Event::Invocation { token, .. } => format!("kind=invocation trace_id={token}"),
        Event::DirectAttach { grant, .. } => format!(
            "kind=direct_attach grant_boot={} grant_id={}",
            grant.key.issuer_boot, grant.key.grant_id
        ),
        Event::DirectDetach { key, .. } => format!(
            "kind=direct_revoke grant_boot={} grant_id={}",
            key.issuer_boot, key.grant_id
        ),
        Event::DirectEventFanout {
            service,
            event,
            has_non_direct,
        } => format!(
            "kind=direct_event_fanout {} event=0x{event:04x} has_non_direct={has_non_direct}",
            FmtService(service)
        ),
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct RegisteredHandlerInfo {
    pub(crate) handle: u64,
    pub(crate) session: u64,
    pub(crate) providing: bool,
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct CallFailureDetails {
    pub(crate) app: u64,
    pub(crate) operation: u64,
    pub(crate) stage: &'static str,
    pub(crate) error: Option<ErrorCode>,
    pub(crate) reason: Option<&'static str>,
    pub(crate) return_code: Option<u8>,
    pub(crate) call: CallSite,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) registered_handler: Option<RegisteredHandlerInfo>,
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct AbandonedCallDetails {
    pub(crate) app: u64,
    pub(crate) operation: u64,
    pub(crate) stage: &'static str,
    pub(crate) reason: &'static str,
    pub(crate) call: CallSite,
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct UndeliveredFailureDetails {
    pub(crate) app: u64,
    pub(crate) operation: u64,
    pub(crate) stage: &'static str,
    pub(crate) error: ErrorCode,
    pub(crate) attempted_stage: &'static str,
    pub(crate) result_error: Option<ErrorCode>,
    pub(crate) reason: Option<&'static str>,
    pub(crate) return_code: Option<u8>,
    pub(crate) call: Option<CallSite>,
}

/// Typed subscription-path failure recorded into `recent_failures` and device logs.
#[derive(Clone, Debug, serde::Serialize)]
pub struct SubscriptionFailure {
    pub service: ServiceKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<SocketAddr>,
    pub stage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Cow<'static, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Cow<'static, str>>,
}

#[derive(Clone, Debug, serde::Serialize)]
#[serde(untagged)]
pub(crate) enum FailureDetails {
    Call(CallFailureDetails),
    AbandonedCall(AbandonedCallDetails),
    Undelivered(UndeliveredFailureDetails),
    Subscription(SubscriptionFailure),
}

impl FailureDetails {
    #[inline]
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Call(_) => "call_failures",
            Self::AbandonedCall(_) => "abandoned_calls",
            Self::Undelivered(_) => "undelivered_failures",
            Self::Subscription(_) => "subscription_failures",
        }
    }

    #[inline]
    pub(crate) fn metric(&self) -> Metric {
        match self {
            Self::Call(_) => Metric::CallFailures,
            Self::AbandonedCall(_) => Metric::AbandonedCalls,
            Self::Undelivered(_) => Metric::UndeliveredFailures,
            Self::Subscription(_) => Metric::SubscriptionFailures,
        }
    }

    #[inline]
    pub(crate) fn rate_slot(&self) -> usize {
        match self {
            Self::Call(_) => 0,
            Self::Subscription(_) => 1,
            Self::Undelivered(_) => 2,
            Self::AbandonedCall(_) => 3,
        }
    }
}

/// Typed failure entry stored directly in `GlobalState.recent_failures`.
/// Implements both `Serialize` (for `Snapshot`) and `Display` (exact flat
/// `key=value` device log output) with zero intermediate `serde_json::Value`.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct FailureRecord {
    pub(crate) unix_millis: u128,
    pub(crate) boot: u64,
    pub(crate) kind: &'static str,
    pub(crate) details: FailureDetails,
}

fn fmt_kv_str(f: &mut fmt::Formatter<'_>, key: &str, val: &str) -> fmt::Result {
    if val.is_empty() {
        return Ok(());
    }
    write!(f, " {key}=")?;
    for ch in val.chars() {
        f.write_char(if ch.is_whitespace() { '_' } else { ch })?;
    }
    Ok(())
}

fn fmt_network_origin(
    f: &mut fmt::Formatter<'_>,
    prefix: &str,
    origin: &RequestOrigin,
) -> fmt::Result {
    let RequestOrigin::Network {
        peer,
        transport,
        client_id,
        session_id,
    } = origin
    else {
        return Ok(());
    };
    let peer_key = if prefix.is_empty() {
        "peer"
    } else {
        "origin_peer"
    };
    let transport_key = if prefix.is_empty() {
        "transport"
    } else {
        "origin_transport"
    };
    write!(
        f,
        " {peer_key}={peer} {transport_key}={transport:?} {prefix}cli=0x{client_id:04x} {prefix}ses=0x{session_id:04x}"
    )
}

fn fmt_call_site(f: &mut fmt::Formatter<'_>, call: &CallSite) -> fmt::Result {
    if let Some(svc) = &call.service {
        write!(f, " {}", FmtService(svc))?;
    }
    write!(f, " method=0x{:04x}", call.method)?;
    if let Some(handle) = call.handle {
        write!(f, " handle={handle}")?;
    }
    write!(f, " trace_id={}", call.trace_id)?;
    if let Some(s) = call.progress.handler_session {
        write!(f, " handler_session={s}")?;
    }
    if let Some(h) = call.progress.handler_handle {
        write!(f, " handler_handle={h}")?;
    }
    fmt_kv_str(f, "last_confirmed", call.progress.last_confirmed)?;
    if let Some(sf) = call.progress.sdk_failure {
        fmt_kv_str(f, "sdk_failure", sdk_failure_str(sf))?;
    }
    let has_outbound_net = matches!(call.outbound, Some(RequestOrigin::Network { .. }));
    if let Some(outbound) = &call.outbound
        && has_outbound_net
    {
        fmt_network_origin(f, "", outbound)?;
    }
    if matches!(call.origin, RequestOrigin::Network { .. }) {
        let pfx = if has_outbound_net { "origin_" } else { "" };
        fmt_network_origin(f, pfx, &call.origin)?;
    }
    Ok(())
}

impl Display for FailureRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "boot={} kind={}", self.boot, self.kind)?;
        match &self.details {
            FailureDetails::Call(d) => {
                write!(f, " app={} operation={}", d.app, d.operation)?;
                fmt_kv_str(f, "stage", d.stage)?;
                if let Some(err) = &d.error {
                    write!(f, " error={err:?}")?;
                }
                if let Some(reason) = d.reason {
                    fmt_kv_str(f, "reason", reason)?;
                }
                if let Some(rc) = d.return_code {
                    write!(f, " rc=0x{rc:02x}")?;
                }
                fmt_call_site(f, &d.call)?;
                if let Some(reg) = &d.registered_handler {
                    write!(
                        f,
                        " registered_handle={} registered_session={} registered_providing={}",
                        reg.handle, reg.session, reg.providing
                    )?;
                }
            }
            FailureDetails::AbandonedCall(d) => {
                write!(f, " app={} operation={}", d.app, d.operation)?;
                fmt_kv_str(f, "stage", d.stage)?;
                fmt_kv_str(f, "reason", d.reason)?;
                fmt_call_site(f, &d.call)?;
            }
            FailureDetails::Undelivered(d) => {
                write!(
                    f,
                    " app={} operation={} error={:?}",
                    d.app, d.operation, d.error
                )?;
                fmt_kv_str(f, "stage", d.stage)?;
                fmt_kv_str(f, "attempted_stage", d.attempted_stage)?;
                if let Some(err) = &d.result_error {
                    write!(f, " result_error={err:?}")?;
                }
                if let Some(reason) = d.reason {
                    fmt_kv_str(f, "reason", reason)?;
                }
                if let Some(rc) = d.return_code {
                    write!(f, " rc=0x{rc:02x}")?;
                }
                if let Some(call) = &d.call {
                    fmt_call_site(f, call)?;
                }
            }
            FailureDetails::Subscription(d) => {
                write!(f, " {}", FmtService(&d.service))?;
                if let Some(g) = d.group {
                    write!(f, " eg=0x{g:04x}")?;
                }
                if let Some(ev) = d.event {
                    write!(f, " event=0x{ev:04x}")?;
                }
                if let Some(peer) = d.peer {
                    write!(f, " peer={peer}")?;
                }
                if let Some(endpoint) = d.endpoint {
                    write!(f, " endpoint={endpoint}")?;
                }
                fmt_kv_str(f, "stage", d.stage)?;
                if let Some(err) = &d.error {
                    fmt_kv_str(f, "error", err)?;
                }
                if let Some(reason) = &d.reason {
                    fmt_kv_str(f, "reason", reason)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_record_display_extracts_network_origins_and_serializes_cleanly() {
        let outbound = RequestOrigin::Network {
            peer: "127.0.0.1:30509".parse::<SocketAddr>().unwrap(),
            transport: RequestTransport::Udp,
            client_id: 0x0102,
            session_id: 0x0045,
        };
        let inbound = RequestOrigin::Network {
            peer: "127.0.0.1:40001".parse::<SocketAddr>().unwrap(),
            transport: RequestTransport::Tcp,
            client_id: 0x0304,
            session_id: 0x0009,
        };
        let record = FailureRecord {
            unix_millis: 1_000,
            boot: 42,
            kind: "call_failures",
            details: FailureDetails::Call(CallFailureDetails {
                app: 7,
                operation: 99,
                stage: "await_reply",
                error: Some(ErrorCode::Timeout),
                reason: Some("deadline_elapsed"),
                return_code: None,
                call: CallSite {
                    progress: DispatchProgress::default(),
                    service: Some(ServiceKey {
                        domain: "veh".into(),
                        service_id: 0x1234,
                        instance_id: 1,
                        major: 1,
                    }),
                    method: 0x000a,
                    handle: None,
                    trace_id: 11,
                    origin: inbound,
                    outbound: Some(outbound),
                },
                registered_handler: None,
            }),
        };
        let formatted = record.to_string();
        assert!(formatted.contains("peer=127.0.0.1:30509"), "{formatted}");
        assert!(formatted.contains("cli=0x0102"), "{formatted}");
        assert!(formatted.contains("ses=0x0045"), "{formatted}");
        assert!(
            formatted.contains("origin_peer=127.0.0.1:40001"),
            "{formatted}"
        );
        assert!(formatted.contains("origin_cli=0x0304"), "{formatted}");
        assert!(formatted.contains("origin_ses=0x0009"), "{formatted}");
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["kind"], "call_failures");
        assert_eq!(
            json["details"]["call"]["outbound"]["Network"]["client_id"],
            0x0102
        );
    }

    #[test]
    fn command_identity_covers_extended_commands_without_trailing_spaces() {
        let svc = ServiceKey {
            domain: "d".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };
        let cancel = CommandIdentity::of(&Command::Cancel {
            deadline_elapsed: true,
            operation: 77,
        });
        assert_eq!(cancel.to_string(), "target_op=77");

        let pause = CommandIdentity::of(&Command::PauseDomain {
            domain: "chassis".into(),
        });
        assert_eq!(pause.to_string(), "domain=chassis");

        let call = CommandIdentity::of(&Command::Call {
            service: svc,
            method: 0x0007,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: None,
        });
        assert_eq!(
            call.to_string(),
            "domain=d svc=0x1234 inst=0x0001 major=1 member=0x0007"
        );
    }

    #[test]
    fn error_reason_classifies_diagnostic_errors_without_large_string_table() {
        for (err, expected) in [
            (
                Error::new(ErrorCode::Unavailable, "no method handler"),
                "no_handler",
            ),
            (
                Error::new(ErrorCode::Conflict, "invalid or owned method"),
                "method_already_owned",
            ),
            (
                Error::new(
                    ErrorCode::Timeout,
                    "deadline elapsed; execution may have occurred",
                ),
                "deadline_elapsed",
            ),
            (
                Error::new(
                    ErrorCode::Unavailable,
                    "network domain paused; remote execution may have occurred",
                ),
                "domain_paused",
            ),
            (
                Error::resource_exhausted(
                    ResourceCause::ItemsExhausted,
                    "per-session pending centralized call limit",
                ),
                "items_exhausted",
            ),
            (
                Error::new(ErrorCode::InvalidMessage, "E2E wire_prefix mismatch"),
                "e2e_prefix_error",
            ),
        ] {
            assert_eq!(error_reason(&err), Some(expected));
        }
    }
}

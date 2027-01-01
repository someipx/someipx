//! Metadata allowed in ordinary device logs. Never format a whole IPC command or event.
use super::*;
use std::fmt::{self, Display, Write as _};

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub(super) struct DispatchProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sdk_failure: Option<someipx_ipc::SdkReplyFailure>,
    pub(super) handler_session: Option<u64>,
    pub(super) handler_handle: Option<u64>,
    pub(super) last_confirmed: &'static str,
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
    pub(super) fn selected(app: u64, handle: u64) -> Self {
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
/// Keep only the identities needed if the command fails, never its payload.
/// Preserve numeric fields even for a rejected oversized domain.
#[derive(Default)]
pub(super) struct CommandIdentity {
    service: Option<ServiceKey>,
    domain: Option<String>,
    member: Option<u16>,
    handle: Option<u64>,
    token: Option<u64>,
    operation: Option<u64>,
    grant_id: Option<u64>,
}
impl CommandIdentity {
    pub(super) fn of(c: &Command) -> Self {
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

    pub(super) fn is_empty(&self) -> bool {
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
pub(super) fn event_identity(e: &Event) -> String {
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
            "kind=direct_attach grant_boot={} grant_id={} generation={}",
            grant.key.issuer_boot, grant.key.grant_id, grant.generation
        ),
        Event::DirectDetach {
            key,
            generation,
            drain,
            ..
        } => format!(
            "kind=direct_revoke grant_boot={} grant_id={} generation={generation} drain={drain}",
            key.issuer_boot, key.grant_id
        ),
    }
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    if val.is_empty() {
        return;
    }
    let _ = write!(out, " {key}=");
    for ch in val.chars() {
        out.push(if ch.is_whitespace() { '_' } else { ch });
    }
}

fn push_service_json(out: &mut String, v: &serde_json::Value) {
    let Some(obj) = v.as_object() else { return };
    if let Some(domain) = obj.get("domain").and_then(|x| x.as_str()) {
        push_kv_str(out, "domain", domain);
    }
    if let Some(svc) = obj.get("service_id").and_then(|x| x.as_u64()) {
        let _ = write!(out, " svc=0x{svc:04x}");
    }
    if let Some(inst) = obj.get("instance_id").and_then(|x| x.as_u64()) {
        let _ = write!(out, " inst=0x{inst:04x}");
    }
    if let Some(major) = obj.get("major").and_then(|x| x.as_u64()) {
        let _ = write!(out, " major={major}");
    }
}

fn push_network_origin(out: &mut String, prefix: &str, v: &serde_json::Value) {
    let Some(obj) = v
        .get("Network")
        .and_then(|x| x.as_object())
        .or_else(|| v.as_object())
    else {
        return;
    };
    if let Some(peer) = obj.get("peer").and_then(|x| x.as_str()) {
        let key = if prefix.is_empty() {
            "peer"
        } else {
            "origin_peer"
        };
        push_kv_str(out, key, peer);
    }
    if let Some(transport) = obj.get("transport").and_then(|x| x.as_str()) {
        let key = if prefix.is_empty() {
            "transport"
        } else {
            "origin_transport"
        };
        push_kv_str(out, key, transport);
    }
    if let Some(cli) = obj.get("client_id").and_then(|x| x.as_u64()) {
        let _ = write!(out, " {prefix}cli=0x{cli:04x}");
    }
    if let Some(ses) = obj.get("session_id").and_then(|x| x.as_u64()) {
        let _ = write!(out, " {prefix}ses=0x{ses:04x}");
    }
}

fn push_flat_fields(
    out: &mut String,
    prefix: Option<&str>,
    obj: &serde_json::Map<String, serde_json::Value>,
) {
    for (k, v) in obj {
        if v.is_null() {
            continue;
        }
        match (prefix, k.as_str()) {
            (None, "service") => push_service_json(out, v),
            (None, "call") => {
                if let Some(call) = v.as_object() {
                    if let Some(svc) = call.get("service") {
                        push_service_json(out, svc);
                    }
                    if let Some(method) = call.get("method").and_then(|x| x.as_u64()) {
                        let _ = write!(out, " method=0x{method:04x}");
                    }
                    if let Some(handle) = call.get("handle").and_then(|x| x.as_u64()) {
                        let _ = write!(out, " handle={handle}");
                    }
                    if let Some(trace_id) = call.get("trace_id").and_then(|x| x.as_u64()) {
                        let _ = write!(out, " trace_id={trace_id}");
                    }
                    if let Some(s) = call.get("handler_session").and_then(|x| x.as_u64()) {
                        let _ = write!(out, " handler_session={s}");
                    }
                    if let Some(h) = call.get("handler_handle").and_then(|x| x.as_u64()) {
                        let _ = write!(out, " handler_handle={h}");
                    }
                    if let Some(lc) = call.get("last_confirmed").and_then(|x| x.as_str()) {
                        push_kv_str(out, "last_confirmed", lc);
                    }
                    if let Some(sf) = call.get("sdk_failure").and_then(|x| x.as_str()) {
                        push_kv_str(out, "sdk_failure", sf);
                    }
                    let has_outbound_net = call
                        .get("outbound")
                        .and_then(|o| o.get("Network").or(Some(o)))
                        .and_then(|o| o.as_object())
                        .is_some_and(|o| {
                            o.contains_key("client_id")
                                || o.contains_key("session_id")
                                || o.contains_key("peer")
                        });
                    if let Some(outbound) = call.get("outbound")
                        && has_outbound_net
                    {
                        push_network_origin(out, "", outbound);
                    }
                    if let Some(origin) = call.get("origin")
                        && origin.get("Network").is_some()
                    {
                        let pfx = if has_outbound_net { "origin_" } else { "" };
                        push_network_origin(out, pfx, origin);
                    }
                }
            }
            (None, "registered_handler") => {
                if let Some(reg) = v.as_object() {
                    push_flat_fields(out, Some("registered"), reg);
                }
            }
            (None, "method") => {
                if let Some(id) = v.as_u64() {
                    let _ = write!(out, " method=0x{id:04x}");
                }
            }
            (None, "event") => {
                if let Some(id) = v.as_u64() {
                    let _ = write!(out, " event=0x{id:04x}");
                }
            }
            (None, "group") => {
                if let Some(id) = v.as_u64() {
                    let _ = write!(out, " eg=0x{id:04x}");
                }
            }
            (None, "return_code") => {
                if let Some(rc) = v.as_u64() {
                    let _ = write!(out, " rc=0x{rc:02x}");
                }
            }
            (None, "client_id") => {
                if let Some(id) = v.as_u64() {
                    let _ = write!(out, " cli=0x{id:04x}");
                }
            }
            (None, "session_id") => {
                if let Some(id) = v.as_u64() {
                    let _ = write!(out, " ses=0x{id:04x}");
                }
            }
            _ => {
                let full_key: std::borrow::Cow<'_, str> = match prefix {
                    Some(p) => std::borrow::Cow::Owned(format!("{p}_{k}")),
                    None => std::borrow::Cow::Borrowed(k),
                };
                match v {
                    serde_json::Value::String(s) => push_kv_str(out, &full_key, s),
                    serde_json::Value::Number(n) => {
                        let _ = write!(out, " {full_key}={n}");
                    }
                    serde_json::Value::Bool(b) => {
                        let _ = write!(out, " {full_key}={b}");
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Format a structured failure event as flat `key=value` text for device logs
/// while keeping the rich JSON copy in `recent_failures` for snapshots.
pub(crate) fn fmt_failure_kv(boot: u64, kind: &str, details: &serde_json::Value) -> String {
    let mut out = format!("boot={boot} kind={kind}");
    if let Some(obj) = details.as_object() {
        push_flat_fields(&mut out, None, obj);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn fmt_failure_kv_extracts_externally_tagged_network_origins() {
        let outbound = someipx_ipc::RequestOrigin::Network {
            peer: "127.0.0.1:30509".parse::<SocketAddr>().unwrap(),
            transport: someipx_ipc::RequestTransport::Udp,
            client_id: 0x0102,
            session_id: 0x0045,
        };
        let inbound = someipx_ipc::RequestOrigin::Network {
            peer: "127.0.0.1:40001".parse::<SocketAddr>().unwrap(),
            transport: someipx_ipc::RequestTransport::Tcp,
            client_id: 0x0304,
            session_id: 0x0009,
        };
        let details = serde_json::json!({
            "app": 7,
            "operation": 99,
            "call": {
                "service": { "domain": "veh", "service_id": 0x1234, "instance_id": 1, "major": 1 },
                "method": 0x000a,
                "origin": inbound,
                "outbound": outbound,
            }
        });
        let formatted = fmt_failure_kv(42, "call_failures", &details);
        assert!(formatted.contains("peer=127.0.0.1:30509"), "{formatted}");
        assert!(formatted.contains("cli=0x0102"), "{formatted}");
        assert!(formatted.contains("ses=0x0045"), "{formatted}");
        assert!(
            formatted.contains("origin_peer=127.0.0.1:40001"),
            "{formatted}"
        );
        assert!(formatted.contains("origin_cli=0x0304"), "{formatted}");
        assert!(formatted.contains("origin_ses=0x0009"), "{formatted}");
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
    fn call_reason_maps_active_error_messages() {
        for (msg, expected) in [
            (
                "deadline elapsed; execution may have occurred",
                "deadline_elapsed",
            ),
            (
                "network domain paused; remote execution may have occurred",
                "domain_paused",
            ),
            (
                "per-session pending centralized call limit",
                "session_pending_limit",
            ),
            (
                "service token required for this session",
                "service_token_required",
            ),
            (
                "local transport failed: outbound payload quota exceeded",
                "outbound_payload_quota",
            ),
            ("E2E wire_prefix mismatch", "e2e_prefix_error"),
        ] {
            let err = Error::new(ErrorCode::Timeout, msg);
            assert_eq!(
                Runtime::call_reason(&err),
                Some(expected),
                "unexpected call_reason for {msg:?}"
            );
        }
    }
}

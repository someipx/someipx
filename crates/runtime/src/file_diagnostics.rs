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

impl Resource {
    pub(super) fn log_change(&self, boot: u64, app: u64, handle: u64, change: &str) {
        log::info!(
            target: "runtime.registration",
            "boot={boot} app={app} handle={handle} change={change} {self}"
        );
    }
}
impl Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Find(q) => {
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
            Self::Provide(s) => write!(f, "kind=provide {}", FmtService(s)),
            Self::Use(s) => write!(f, "kind=use {}", FmtService(s)),
            Self::Method(s, id) => write!(f, "kind=method method=0x{id:04x} {}", FmtService(s)),
            Self::Event(s, id) => write!(f, "kind=event event=0x{id:04x} {}", FmtService(s)),
            Self::Subscribe(s, ids) => {
                write!(f, "kind=subscription {} events=", FmtService(s))?;
                for (idx, id) in ids.iter().take(16).enumerate() {
                    if idx > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "0x{id:04x}")?;
                }
                write!(f, " event_count={}", ids.len())
            }
            Self::Field {
                service,
                field_id,
                getter,
                setter,
                notifier,
                ..
            } => {
                write!(
                    f,
                    "kind=field field=0x{field_id:04x} {}",
                    FmtService(service)
                )?;
                fmt_opt_u16_hex(f, "getter", *getter)?;
                fmt_opt_u16_hex(f, "setter", *setter)?;
                fmt_opt_u16_hex(f, "notifier", *notifier)
            }
        }
    }
}
/// Keep only the identities needed if the command fails, never its payload.
/// Preserve numeric fields even for a rejected oversized domain.
#[derive(Default)]
pub(super) struct CommandIdentity {
    service: Option<ServiceKey>,
    member: Option<u16>,
    handle: Option<u64>,
    token: Option<u64>,
}
impl CommandIdentity {
    pub(super) fn of(c: &Command) -> Self {
        let mut m = Self::default();
        let key = match c {
            Command::RegisterMethod {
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
            Command::Use { service }
            | Command::Provide { service }
            | Command::AcquireService { service, .. }
            | Command::Subscribe { service, .. } => Some(service),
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
            _ => None,
        };
        m.service = key.map(|s| ServiceKey {
            domain: s.domain.chars().take(128).collect(),
            service_id: s.service_id,
            instance_id: s.instance_id,
            major: s.major,
        });
        m
    }
}
impl Display for CommandIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(s) = &self.service {
            write!(f, "{} ", FmtService(s))?;
        }
        if let Some(id) = self.member {
            write!(f, "member=0x{id:04x} ")?;
        }
        if let Some(h) = self.handle {
            write!(f, "handle={h} ")?;
        }
        if let Some(t) = self.token {
            write!(f, "trace_id={t} ")?;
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
                    if let Some(outbound) = call.get("outbound").and_then(|x| x.as_object()) {
                        if let Some(cli) = outbound.get("client_id").and_then(|x| x.as_u64()) {
                            let _ = write!(out, " cli=0x{cli:04x}");
                        }
                        if let Some(ses) = outbound.get("session_id").and_then(|x| x.as_u64()) {
                            let _ = write!(out, " ses=0x{ses:04x}");
                        }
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

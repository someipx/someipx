//! Metadata allowed in ordinary device logs. Never format a whole IPC command or event.
use super::*;
use std::fmt::{self, Display};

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

impl Resource {
    pub(super) fn log_change(&self, boot: u64, app: u64, handle: u64, change: &str) {
        log::info!(target:"runtime.registration","boot={boot} app={app} handle={handle} change={change} {self}");
    }
}
impl Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Find(q) => write!(f, "kind=find query={q:?}"),
            Self::Provide(s) => write!(f, "kind=provide service={s:?}"),
            Self::Use(s) => write!(f, "kind=use service={s:?}"),
            Self::Method(s, id) => write!(f, "kind=method method={id} service={s:?}"),
            Self::Event(s, id) => write!(f, "kind=event event={id} service={s:?}"),
            Self::Subscribe(s, ids) => write!(
                f,
                "kind=subscription service={s:?} events={:?} event_count={}",
                &ids[..ids.len().min(16)],
                ids.len()
            ),
            Self::Field {
                service,
                field_id,
                getter,
                setter,
                notifier,
                ..
            } => write!(
                f,
                "kind=field field={field_id} getter={getter:?} setter={setter:?} notifier={notifier:?} service={service:?}"
            ),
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
            write!(f, "service={s:?} ")?;
        }
        if let Some(id) = self.member {
            write!(f, "member={id} ")?;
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
        } => format!(
            "kind=notification service={service:?} event={event} subscription={subscription:?}"
        ),
        Event::Service { service, .. } | Event::Discovered { service, .. } => {
            format!("kind=service_state service={service:?}")
        }
        Event::Subscription { handle, state } => {
            format!("kind=subscription handle={handle} state={state:?}")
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
            key, generation, ..
        } => format!(
            "kind=direct_revoke grant_boot={} grant_id={} generation={generation}",
            key.issuer_boot, key.grant_id
        ),
    }
}

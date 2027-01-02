//! Public runtime policy traits, authorization/direct-grant contexts,
//! daemon worker thread-start hooks, and RAII trace window handles.

use crate::{Runtime, request_trace};
use parking_lot::Mutex;
use someipx_ipc::{Command, Error, ErrorCode, GrantKey, RequestContext, ServiceKey, Session};
use std::sync::Arc;

/// Role of a daemon-managed background thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonThreadRole {
    Reactor,
    Configuration,
}

/// Metadata passed to the daemon thread-start hook when a worker thread starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonThreadStartInfo<'a> {
    pub role: DaemonThreadRole,
    pub index: usize,
    pub name: &'a str,
}

/// Optional callback invoked once on each newly spawned daemon worker thread.
pub type DaemonThreadStartHook = Arc<dyn Fn(DaemonThreadStartInfo<'_>) + Send + Sync + 'static>;

static DAEMON_THREAD_START_HOOK: Mutex<Option<DaemonThreadStartHook>> = Mutex::new(None);

/// Install or clear the optional daemon thread-start hook.
pub fn set_thread_start_hook(hook: Option<DaemonThreadStartHook>) {
    *DAEMON_THREAD_START_HOOK.lock() = hook;
}

/// Invoke the installed daemon thread-start hook, isolating panics from worker startup.
pub fn invoke_thread_start_hook(role: DaemonThreadRole, index: usize, name: &str) {
    let hook = DAEMON_THREAD_START_HOOK.lock().clone();
    if let Some(hook) = hook
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook(DaemonThreadStartInfo { role, index, name });
        }))
        .is_err()
    {
        log::warn!(
            target: "runtime.lifecycle",
            "reason=thread_start_hook_panic role={role:?} index={index}"
        );
    }
}

/// Trusted operation details supplied by the daemon, never by an IPC payload.
pub struct AuthorizationContext<'a> {
    pub application: &'a str,
    pub session: Session,
    pub operation_id: u64,
    /// Kernel-verified local IPC peer identity, when available.
    pub peer_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    /// The exact context delivered to the method handler.
    pub request: &'a RequestContext,
}

/// Member eligible for local direct (`socketpair`) bypass authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectMember {
    Method { id: u16, fire_and_forget: bool },
    Event { id: u16, subscription: u64 },
}

/// Trusted peer and member context supplied when deciding whether to issue a
/// local direct (`socketpair`) grant.
pub struct DirectGrantContext<'a> {
    pub caller_application: &'a str,
    pub caller_session: Session,
    pub caller_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub provider_application: &'a str,
    pub provider_session: Session,
    pub provider_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub service: &'a ServiceKey,
    pub minor: u32,
    pub member: DirectMember,
}

/// Snapshot of an active direct grant passed to revocation predicates.
pub struct DirectGrantInfo<'a> {
    pub key: GrantKey,
    pub generation: u64,
    pub caller_session: Session,
    pub caller_application: &'a str,
    pub caller_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub provider_session: Session,
    pub provider_application: &'a str,
    pub provider_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub service: &'a ServiceKey,
    pub methods: &'a [u16],
    pub subscription: Option<u64>,
}

/// Synchronous embedding authorization policy.
pub trait Authorizer: Send + Sync {
    fn authorize(&self, command: &Command, context: &AuthorizationContext<'_>)
    -> Result<(), Error>;

    /// Authorize issuing a local direct (`socketpair`) grant for one member.
    /// Defaults to fail-closed so traffic remains on the centralized path.
    fn authorize_direct(&self, _context: &DirectGrantContext<'_>) -> Result<(), Error> {
        Err(Error::new(
            ErrorCode::NotOwner,
            "direct channel denied by default authorizer policy",
        ))
    }
}

/// RAII handle for an active request latency trace window. When `include_direct`
/// is enabled, finishing or dropping this window automatically lifts the direct
/// method pause for the target service and re-proposes direct channels.
pub struct RuntimeTraceWindow {
    pub(crate) window: Option<request_trace::TraceWindow>,
    pub(crate) direct_pause: Option<(Arc<Runtime>, u16, u16)>,
}

impl RuntimeTraceWindow {
    pub fn finish(mut self) -> serde_json::Value {
        if let Some((runtime, service_id, method)) = self.direct_pause.take() {
            runtime.resume_direct_after_trace(service_id, method);
        }
        self.window
            .take()
            .expect("trace window finished once")
            .finish()
    }
}

impl Drop for RuntimeTraceWindow {
    fn drop(&mut self) {
        if let Some((runtime, service_id, method)) = self.direct_pause.take() {
            runtime.resume_direct_after_trace(service_id, method);
        }
        let _ = self.window.take();
    }
}

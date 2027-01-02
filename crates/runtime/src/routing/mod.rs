//! Call tracking, deadline expiry, delivery, inbound adapter dispatch, and
//! per-shard IPC command execution with lock-free two-step `Call`/`Cancel`.

mod ipc_dispatch;
mod runtime_calls;
mod shard_call_exec;
mod shard_calls;
mod shard_exec;

use crate::file_diagnostics::DispatchProgress;
use crate::global::{GlobalState, PendingCallPermit, SessionRecord};
use crate::shard::decode_shard_id;

use someipx_ipc::*;
use someipx_protocol::call::{CentralizedCallRecord, validate_reply_header};
use someipx_protocol::time::MonoTime;
use std::sync::Arc;
use std::time::Instant;

/// Dynamic heap bytes cloned into `PendingCallResources.site.origin`.
/// `RequestOrigin::Local.application` is cloned via `String::clone()`, giving
/// exact `capacity() == len()`. Network and Unknown origins own zero heap bytes.
#[inline]
pub(crate) fn origin_dynamic_bytes(origin: &RequestOrigin) -> usize {
    match origin {
        RequestOrigin::Local { application, .. } => application.len(),
        RequestOrigin::Network { .. } | RequestOrigin::Unknown => 0,
    }
}

/// Checked in-flight metadata weight for one centralized call stored inline in
/// `DomainShard::calls` (`CentralizedCallTable<PendingCallResources>`):
/// - fixed structs: `size_of::<CentralizedCallRecord>() + size_of::<PendingCallResources>()`
/// - fixed map/heap overhead allowance: `128 B` (`calls`, `by_caller_op`,
///   `deadlines`, and `in_flight_ops`)
/// - two cloned domain strings (`CentralizedCallRecord.service.domain` and
///   `PendingCallResources.site.service.domain`, both guaranteed `capacity() == len()`
///   via `String::clone()`; the caller's original `service` with any spare capacity
///   moves into `Event::Invocation` and is accounted by the handler's IPC lane)
/// - one cloned local caller application name in `site.origin` (`0` for network/unknown).
pub(crate) fn checked_pending_call_metadata_bytes(
    service_domain_len: usize,
    origin_app_len: usize,
) -> Option<usize> {
    let base = std::mem::size_of::<CentralizedCallRecord>()
        .checked_add(std::mem::size_of::<PendingCallResources>())?
        .checked_add(128)?;
    let domains = service_domain_len.checked_mul(2)?;
    base.checked_add(domains)?.checked_add(origin_app_len)
}

pub(crate) fn checked_pending_call_total_bytes(
    service_domain_len: usize,
    origin_app_len: usize,
    payload_len: usize,
) -> Option<usize> {
    checked_pending_call_metadata_bytes(service_domain_len, origin_app_len)?
        .checked_add(payload_len)
}

/// Linear, non-`Copy` global `calls_lease` reservation consumed either when
/// committed into `PendingCallResources` or aborted on any pre-commit exit.
#[must_use]
pub(super) struct PreparedCallQuota {
    charged_bytes: usize,
    consumed: bool,
}

impl PreparedCallQuota {
    pub(super) fn new(charged_bytes: usize) -> Self {
        Self {
            charged_bytes,
            consumed: false,
        }
    }

    pub(super) fn consume(mut self) -> usize {
        self.consumed = true;
        self.charged_bytes
    }

    pub(super) fn abort(mut self, lease: &mut crate::global::QuotaLease, global: &GlobalState) {
        self.consumed = true;
        lease.release(&global.calls_quota, self.charged_bytes);
    }
}

impl Drop for PreparedCallQuota {
    fn drop(&mut self) {
        debug_assert!(
            self.consumed || std::thread::panicking(),
            "PreparedCallQuota ({}) dropped without commit or abort",
            self.charged_bytes
        );
    }
}

/// Metadata follows a call until its final result enters the caller's IPC queue.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct CallSite {
    #[serde(flatten)]
    pub(crate) progress: DispatchProgress,
    pub(crate) service: Option<ServiceKey>,
    pub(crate) method: u16,
    pub(crate) handle: Option<u64>,
    pub(crate) trace_id: u64,
    pub(crate) origin: RequestOrigin,
    pub(crate) outbound: Option<RequestOrigin>,
}

/// Execution-layer resources stored inline inside
/// [`someipx_protocol::call::CentralizedCallTable<PendingCallResources>`].
pub(crate) struct PendingCallResources {
    pub(crate) charged_bytes: usize,
    pub(crate) session_memory: Option<someipx_wire::Reservation>,
    pub(crate) session_call: Option<PendingCallPermit>,
    pub(crate) site: CallSite,
    pub(crate) caller: Arc<SessionRecord>,
    pub(crate) handler: Arc<SessionRecord>,
}

pub(crate) struct OperationContext {
    pub(crate) dispatch: std::cell::Cell<DispatchProgress>,
    pub(crate) sampled: bool,
    pub(crate) local_received: Option<u64>,
    pub(crate) request: RequestContext,
    pub(crate) deadline: Option<Instant>,
    pub(crate) deadline_mono: Option<MonoTime>,
    pub(crate) timeout_is_zero: bool,
    pub(crate) crossed_mailbox: bool,
    pub(crate) cancel_epoch0: u64,
    /// Populated only when a `Command::Call` fails or completes immediately
    /// without queuing, avoiding a `ServiceKey` clone on the success path.
    pub(crate) failed_call_service: Option<ServiceKey>,
}

pub(super) enum CommandTarget {
    Shard(usize),
    ForgedHandle,
    Cancel,
    Close,
    SessionOnly,
}

pub(super) fn classify_command(command: &Command, shard_count: usize) -> CommandTarget {
    match command {
        Command::Provide { service }
        | Command::Use { service }
        | Command::AcquireService { service, .. }
        | Command::RegisterMethod { service, .. }
        | Command::RegisterEvent { service, .. }
        | Command::RegisterField { service, .. }
        | Command::Subscribe { service, .. }
        | Command::Call { service, .. } => {
            CommandTarget::Shard(someipx_config::domain_worker(&service.domain, shard_count))
        }
        Command::Find { domain, .. } => {
            CommandTarget::Shard(someipx_config::domain_worker(domain, shard_count))
        }
        Command::CallWithToken { handle, .. }
        | Command::SubscribeWithToken { handle, .. }
        | Command::Release { handle }
        | Command::Publish { handle, .. }
        | Command::PublishRemaining { handle, .. }
        | Command::UpdateField { handle, .. } => match decode_shard_id(*handle, shard_count) {
            Some(s) => CommandTarget::Shard(s),
            None => CommandTarget::ForgedHandle,
        },
        Command::Reply { token, .. } => match decode_shard_id(*token, shard_count) {
            Some(s) => CommandTarget::Shard(s),
            None => CommandTarget::ForgedHandle,
        },
        Command::DirectAttachAck { key, .. } | Command::DirectDetach { key, .. } => {
            match decode_shard_id(key.grant_id, shard_count) {
                Some(s) => CommandTarget::Shard(s),
                None => CommandTarget::ForgedHandle,
            }
        }
        Command::Cancel { .. } => CommandTarget::Cancel,
        Command::Close => CommandTarget::Close,
        Command::RequireServiceTokens
        | Command::CallbackObservation { .. }
        | Command::Attach { .. }
        | Command::BindData { .. }
        | Command::TraceRequests { .. }
        | Command::FlightEvents { .. }
        | Command::ReloadSecurity
        | Command::PauseDomain { .. }
        | Command::ResumeDomain { .. }
        | Command::SetLogFilter { .. }
        | Command::Snapshot => CommandTarget::SessionOnly,
    }
}

pub(super) fn check_reply_header(
    msg_type: u8,
    rc: u8,
) -> Result<someipx_protocol::call::ReplyKind, Error> {
    // PRS_SOMEIP_00191 / PRS_SOMEIP_00901..00903 via shared protocol validator.
    validate_reply_header(msg_type, rc).map_err(|_| {
        GlobalState::err(
            ErrorCode::InvalidMessage,
            "invalid response type/return code",
        )
    })
}

//! Call tracking, deadline expiry, delivery, inbound adapter dispatch, and
//! per-shard IPC command execution with lock-free two-step `Call`/`Cancel`.

use crate::Runtime;
use crate::direct::{DirectAttachment, to_proto_resource_ref};
use crate::file_diagnostics::{self, CommandIdentity, DispatchProgress};
use crate::global::{AppRole, GlobalState, PendingCallPermit, SessionHandle, SessionRecord};
use crate::limits::*;
use crate::registry::{
    from_proto_service, map_service_error, session_field_has_e2e, session_member_e2e,
    to_proto_query, to_proto_service, validate_declared_interface,
};
use crate::shard::{DomainShard, RetainedFieldPayload, decode_shard_id};

use someipx_ipc::*;
use someipx_observability::resource::{ResourceKind, ResourceReason};
use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CancelRecordDecision, CentralizedCallRecord,
    CentralizedCleanupScope, CentralizedReplyCheck, SendGate, TerminalKind, validate_reply_header,
};
use someipx_protocol::direct::DirectRevokeScope;
use someipx_protocol::id::{HandleId, RemoteInterestPeriod, SessionId};
use someipx_protocol::service::{
    FieldGetterDecision, FieldSetterCommit, FieldSpec, MethodTargetDecision, RegistrationKind,
    ServiceError,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::BTreeSet;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};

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

/// Checked in-flight metadata weight for one centralized call stored in
/// `DomainShard::calls` + `DomainShard::call_resources`:
/// - fixed structs: `size_of::<CentralizedCallRecord>() + size_of::<PendingCallResources>()`
/// - fixed map/heap overhead allowance: `128 B` (`calls`, `by_caller_op`,
///   `deadlines`, `call_resources`, and `in_flight_ops`)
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
struct PreparedCallQuota {
    charged_bytes: usize,
    consumed: bool,
}

impl PreparedCallQuota {
    fn new(charged_bytes: usize) -> Self {
        Self {
            charged_bytes,
            consumed: false,
        }
    }

    fn consume(mut self) -> usize {
        self.consumed = true;
        self.charged_bytes
    }

    fn abort(mut self, lease: &mut crate::global::QuotaLease, global: &GlobalState) {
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

/// Execution-layer resources for one pending centralized call, keyed by the same
/// `token` owned by [`someipx_protocol::call::CentralizedCallTable`].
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
    pub(crate) cancel_epoch0: u64,
}

enum CommandTarget {
    Shard(usize),
    ForgedHandle,
    Cancel,
    Close,
    SessionOnly,
}

fn classify_command(command: &Command, shard_count: usize) -> CommandTarget {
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

fn check_reply_header(msg_type: u8, rc: u8) -> Result<someipx_protocol::call::ReplyKind, Error> {
    // PRS_SOMEIP_00191 / PRS_SOMEIP_00901..00903 via shared protocol validator.
    validate_reply_header(msg_type, rc).map_err(|_| {
        GlobalState::err(
            ErrorCode::InvalidMessage,
            "invalid response type/return code",
        )
    })
}

impl DomainShard {
    /// Insert a pre-charged centralized call (`resources.charged_bytes` already leased in `calls_lease`).
    pub(crate) fn insert_call_precharged(
        &mut self,
        record: CentralizedCallRecord,
        resources: PendingCallResources,
    ) {
        if !self.uncovered_remote_interests
            && record.handler_is_remote
            && let Some(reg) = self.registry.registration(record.handler_handle)
        {
            match &reg.kind {
                RegistrationKind::Method { service, .. }
                | RegistrationKind::Field { service, .. }
                    if self.registry.local_interest_count(service) == 0 =>
                {
                    self.uncovered_remote_interests = true;
                }
                _ => {}
            }
        }
        let token = record.token;
        self.calls.insert(record);
        self.call_resources.insert(token, resources);
    }

    #[cfg(test)]
    pub(crate) fn insert_call_for_test(
        &mut self,
        global: &GlobalState,
        record: CentralizedCallRecord,
        mut resources: PendingCallResources,
    ) {
        let site_domain = resources
            .site
            .service
            .as_ref()
            .map_or(0, |s| s.domain.capacity());
        let origin_app = match &resources.site.origin {
            RequestOrigin::Local { application, .. } => application.capacity(),
            RequestOrigin::Network { .. } | RequestOrigin::Unknown => 0,
        };
        let charged = std::mem::size_of::<CentralizedCallRecord>()
            + std::mem::size_of::<PendingCallResources>()
            + 128
            + record.service.domain.capacity()
            + site_domain
            + origin_app;
        assert!(
            self.calls_lease
                .try_acquire(&global.calls_quota, charged, format_args!("test"))
                .is_ok(),
            "test call quota exhausted"
        );
        resources.charged_bytes = charged;
        let _ = resources.caller.mark_shard_touched(self.shard_index());
        let _ = resources.handler.mark_shard_touched(self.shard_index());
        resources
            .caller
            .admission
            .lock()
            .record_in_flight_call(record.operation, self.shard_id);
        self.insert_call_precharged(record, resources);
    }

    /// Release execution-layer quota, session counters, and admission state for
    /// a call already removed from [`DomainShard::calls`].
    pub(crate) fn release_call_resources(
        &mut self,
        global: &GlobalState,
        record: &CentralizedCallRecord,
        abort_field_setter: bool,
    ) -> Option<PendingCallResources> {
        let mut res = self.call_resources.remove(&record.token)?;
        if abort_field_setter && let Some(field_handle) = record.field_handle {
            self.registry.abort_field_setter(field_handle, record.token);
        }
        self.calls_lease
            .release(&global.calls_quota, res.charged_bytes);
        // Release per-session pending call slot permit and memory reservation immediately on removal.
        let _ = res.session_call.take();
        let _ = res.session_memory.take();
        res.caller
            .admission
            .lock()
            .remove_in_flight(record.operation);
        Some(res)
    }

    /// Remove a call from both the protocol table and execution resources.
    pub(crate) fn remove_call(
        &mut self,
        global: &GlobalState,
        token: u64,
    ) -> Option<(CentralizedCallRecord, PendingCallResources)> {
        let rec = self.calls.remove_raw(token)?;
        let res = self.release_call_resources(global, &rec, true)?;
        Some((rec, res))
    }

    pub(crate) fn finish_call(
        &self,
        global: &GlobalState,
        record: &CentralizedCallRecord,
        resources: &PendingCallResources,
        result: Result<Reply, Error>,
        stage: &'static str,
    ) {
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Timeout)
            && !record.is_send_only()
            && resources.site.progress.last_confirmed != "handler_reply"
            && resources.handler.role == AppRole::Local
            && resources.handler.is_alive_relaxed()
            && resources
                .handler
                .require_service_tokens
                .load(Ordering::Acquire)
        {
            let token = resources.site.trace_id;
            let sent_probe = {
                let tx_guard = resources.handler.tx.read();
                tx_guard.as_ref().is_some_and(|tx| {
                    tx.try_send(ServerMessage::Event(Event::InspectCallback { token }))
                        .is_ok()
                })
            };
            if sent_probe {
                let mut probes = resources.handler.callback_probes.lock();
                if probes.len() == CALLBACK_PROBE_HISTORY {
                    probes.pop_front();
                }
                probes.push_back(token);
            } else {
                static PROBE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = PROBE_RATE.check() {
                    log::warn!(
                        target: "runtime.callback",
                        "boot={} trace_id={token} handler_session={} observation=probe_not_queued{}",
                        global.boot,
                        resources.handler.id(),
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            }
        }
        let non_ok = match &result {
            Err(_) => true,
            Ok(Reply::Response { return_code, .. }) => *return_code != return_code::OK,
            _ => false,
        };
        let mut updated_site;
        let site = if non_ok
            && resources.site.progress.last_confirmed == "handler_queue"
            && resources.handler.wrote_ipc(resources.site.trace_id)
        {
            updated_site = resources.site.clone();
            updated_site.progress.last_confirmed = "handler_ipc_write_complete";
            &updated_site
        } else {
            &resources.site
        };
        let registered = if result.as_ref().err().and_then(Runtime::call_reason)
            == Some("no_handler")
            && let Some(service) = &site.service
        {
            Some(self.registered_handler_json(service, site.method))
        } else {
            None
        };
        global.deliver_result_to_with_permit(
            self.shard_index(),
            &resources.caller,
            record.operation,
            result,
            Some(site),
            registered,
            stage,
            None,
        );
    }

    pub(crate) fn registered_handler_json(
        &self,
        service: &ServiceKey,
        method: u16,
    ) -> serde_json::Value {
        self.registered_handler(service, method).map_or(
            serde_json::Value::Null,
            |(handle, owner)| {
                serde_json::json!({
                    "handle": handle,
                    "session": owner.id(),
                    "providing": self.provider(&owner, service),
                })
            },
        )
    }

    pub(crate) fn complete_send(
        &mut self,
        global: &GlobalState,
        token: u64,
        outcome: Result<(), Error>,
    ) {
        let now = global.mono_now();
        let Some(term) = self.calls.complete_send(token, outcome.is_ok(), now) else {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_complete_send ok={}",
                global.boot,
                outcome.is_ok()
            );
            return;
        };
        let Some(res) = self.release_call_resources(global, &term.record, true) else {
            return;
        };
        let reply = if term.terminal == TerminalKind::Timeout {
            Err(GlobalState::err(
                ErrorCode::Timeout,
                "local send deadline expired; delivery may have occurred",
            ))
        } else {
            outcome.map(|()| Reply::Accepted)
        };
        self.finish_call(global, &term.record, &res, reply, "transport");
        self.refresh_service_interests(global);
    }

    pub(crate) fn fail_request(&mut self, global: &GlobalState, token: u64, error: Error) {
        let now = global.mono_now();
        if let Some(term) = self
            .calls
            .fail_call(token, TerminalKind::TransportFailed, now, true)
        {
            if let Some(res) = self.release_call_resources(global, &term.record, true) {
                let err = if term.terminal == TerminalKind::Timeout {
                    GlobalState::err(ErrorCode::Timeout, "request deadline expired")
                } else {
                    error
                };
                self.finish_call(global, &term.record, &res, Err(err), "transport");
            }
        } else {
            log::debug!(
                target: "runtime.operation",
                "boot={} trace_id={token} event=orphan_fail_request error={:?}",
                global.boot,
                error.code
            );
        }
        self.refresh_service_interests(global);
    }

    pub(crate) fn expire_at(&mut self, global: &GlobalState, now: Instant) {
        let now_mono = global.mono_from_instant(now);
        let expired = self.calls.expire_at(now_mono);
        let had_expired = !expired.is_empty();
        for term in expired {
            if let Some(res) = self.release_call_resources(global, &term.record, true) {
                self.finish_call(
                    global,
                    &term.record,
                    &res,
                    Err(GlobalState::err(
                        ErrorCode::Timeout,
                        "deadline elapsed; execution may have occurred",
                    )),
                    if term.record.is_send_only() {
                        "await_local_send"
                    } else {
                        "await_reply"
                    },
                );
            }
        }
        self.expire_direct_attach_fds(now_mono);
        if had_expired || self.uncovered_remote_interests {
            self.refresh_service_interests(global);
        }
    }

    pub(crate) fn execute_context(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Option<Reply>, Error> {
        self.refresh_service_interests_if_needed(global);
        let result = self.execute_scoped(global, caller, operation, c, None, context, attachments);
        self.refresh_service_interests_if_needed(global);
        result
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_scoped(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        access: Option<u64>,
        context: &OperationContext,
        attachments: &mut Vec<DirectAttachment>,
    ) -> Result<Option<Reply>, Error> {
        if global.is_stopping() && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Runtime::validate_command_identifiers(&c)?;
        let app = caller.id();
        if access.is_none()
            && caller.require_service_tokens.load(Ordering::Acquire)
            && matches!(c, Command::Call { .. } | Command::Subscribe { .. })
        {
            return Err(GlobalState::err(
                ErrorCode::NotOwner,
                "service token required for this session",
            ));
        }
        let service = match &c {
            Command::Provide { service }
            | Command::Use { service }
            | Command::AcquireService { service, .. }
            | Command::RegisterMethod { service, .. }
            | Command::RegisterEvent { service, .. }
            | Command::RegisterField { service, .. }
            | Command::Subscribe { service, .. }
            | Command::Call { service, .. } => Some(service),
            _ => None,
        };
        if service.is_some_and(|s| s.domain.is_empty() || s.domain.len() > 128) {
            return Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "service domain must contain 1..128 bytes",
            ));
        }
        self.authorize(global, caller, operation, &c, context)?;
        self.refresh_service_interests_if_needed(global);
        if !self.proxy_interest_current(caller)
            && !matches!(
                c,
                Command::Close
                    | Command::Release { .. }
                    | Command::Reply { .. }
                    | Command::Snapshot
            )
        {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        if context
            .deadline
            .is_some_and(|deadline| deadline <= global.now())
        {
            return Err(GlobalState::err(
                ErrorCode::Timeout,
                "deadline elapsed before dispatch",
            ));
        }
        let shard_idx = self.shard_index();
        let reply = match c {
            Command::AcquireService { service, minor } => {
                if self.service_minor(global, &service) != Some(minor)
                    || !self.available(&service)
                    || self.domain_effectively_offline(&service.domain)
                {
                    return Err(GlobalState::err(
                        ErrorCode::Unavailable,
                        "service unavailable",
                    ));
                }
                let proto_svc = to_proto_service(&service);
                let kind = RegistrationKind::Use(proto_svc.clone());
                let prepared = self.prepare_handle_allocation(global, caller, &kind, true)?;
                let handle = prepared.handle();
                let active_remote = self.active_remote_call_services(global.mono_now());
                let live_contracts = self.live_contract_services(global);
                let mut actions = Vec::new();
                if let Err(err) = self.registry.acquire_service_token(
                    HandleId(handle),
                    SessionId(app),
                    proto_svc,
                    &active_remote,
                    &live_contracts,
                    &mut actions,
                ) {
                    self.abort_handle_allocation(global, prepared);
                    return Err(map_service_error(err));
                }
                self.commit_handle_allocation(global, caller, prepared, None);
                self.apply_service_actions(global, actions);
                self.maybe_propose_direct_for_token(
                    global,
                    caller,
                    handle,
                    &service,
                    minor,
                    attachments,
                );
                Reply::Handle { handle }
            }
            Command::CallWithToken {
                handle,
                method,
                payload,
                timeout_ms,
                wire_prefix,
            } => {
                let service = self.access_service(app, handle)?;
                let fire_and_forget = self.method_mode(caller, &service, method)?;
                return self.execute_scoped(
                    global,
                    caller,
                    operation,
                    Command::Call {
                        service,
                        method,
                        payload,
                        timeout_ms,
                        fire_and_forget,
                        wire_prefix,
                    },
                    Some(handle),
                    context,
                    attachments,
                );
            }
            Command::SubscribeWithToken { handle, events } => {
                let service = self.access_service(app, handle)?;
                return self.execute_scoped(
                    global,
                    caller,
                    operation,
                    Command::Subscribe { service, events },
                    Some(handle),
                    context,
                    attachments,
                );
            }
            Command::Find {
                domain,
                service_id,
                instance_id,
                major,
                minor,
            } => {
                if domain.is_empty()
                    || domain.len() > 128
                    || service_id == 0
                    || service_id == 0xffff
                    || instance_id == Some(0xffff)
                    || major == Some(0xff)
                    || minor == Some(u32::MAX)
                {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidMessage,
                        "use null for wildcard versions and instance; service must be concrete",
                    ));
                }
                let query = DiscoveryQuery {
                    domain,
                    service_id,
                    instance_id,
                    major,
                    minor,
                };
                let proto_query = to_proto_query(&query);
                let kind = RegistrationKind::Find(proto_query.clone());
                let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
                let handle = prepared.handle();
                let active_remote = self.active_remote_call_services(global.mono_now());
                let live_contracts = self.live_contract_services(global);
                let mut actions = Vec::new();
                if let Err(err) = self.registry.register_find(
                    HandleId(handle),
                    SessionId(app),
                    proto_query,
                    &active_remote,
                    &live_contracts,
                    &mut actions,
                ) {
                    self.abort_handle_allocation(global, prepared);
                    return Err(map_service_error(err));
                }
                self.commit_handle_allocation(global, caller, prepared, None);
                self.apply_service_actions(global, actions);
                Reply::Handle { handle }
            }
            Command::Provide { service } => {
                let proto_svc = to_proto_service(&service);
                let kind = RegistrationKind::Provide(proto_svc.clone());
                let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
                let handle = prepared.handle();
                let active_remote = self.active_remote_call_services(global.mono_now());
                let live_contracts = self.live_contract_services(global);
                let mut removed = Vec::new();
                let mut actions = Vec::new();
                if let Err(err) = self.registry.register_provide(
                    HandleId(handle),
                    SessionId(app),
                    proto_svc,
                    &active_remote,
                    &live_contracts,
                    &mut removed,
                    &mut actions,
                ) {
                    self.abort_handle_allocation(global, prepared);
                    return Err(map_service_error(err));
                }
                self.commit_handle_allocation(global, caller, prepared, None);
                self.apply_service_actions(global, actions);
                self.finalize_removed_handles(global, removed);
                self.maybe_propose_direct_for_service(global, &service, attachments);
                Reply::Handle { handle }
            }
            Command::Use { service } => {
                let r = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Use(to_proto_service(&service)),
                    None,
                )?;
                global.event_to(
                    shard_idx,
                    caller,
                    Event::Service {
                        service: service.clone(),
                        minor: self.service_minor(global, &service),
                        discovered: self.available(&service)
                            && !self.domain_effectively_offline(&service.domain),
                        transport_ready: self.ready(global, &service),
                    },
                );
                r
            }
            Command::RegisterMethod { service, method } => {
                let reply = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Method {
                        service: to_proto_service(&service),
                        method,
                    },
                    None,
                )?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::RegisterEvent { service, event } => {
                let reply = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Event {
                        service: to_proto_service(&service),
                        event,
                    },
                    None,
                )?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::RegisterField {
                service,
                field,
                getter,
                setter,
                notifier,
                initial,
                initial_wire_prefix,
            } => {
                let proto_svc = to_proto_service(&service);
                let spec = FieldSpec {
                    getter,
                    setter,
                    notifier,
                };
                self.registry
                    .validate_field_registration(&proto_svc, field, spec)
                    .map_err(map_service_error)?;
                let initial = initial
                    .map(|value| global.retain_payload(caller, value))
                    .transpose()?;
                let value_wire_prefix = initial.as_ref().and(initial_wire_prefix);
                let has_e2e = session_field_has_e2e(caller, &service, getter, setter, notifier);
                let initialized = initial.is_some();
                let reply = self.alloc_registration(
                    global,
                    caller,
                    RegistrationKind::Field {
                        service: proto_svc,
                        field_id: field,
                        spec,
                        initialized,
                        has_e2e,
                        active_setter: None,
                    },
                    Some(RetainedFieldPayload {
                        value: initial,
                        wire_prefix: value_wire_prefix,
                    }),
                )?;
                self.maybe_propose_direct_for_service(global, &service, attachments);
                reply
            }
            Command::Subscribe {
                service,
                mut events,
            } => {
                if events.is_empty() || events.len() > 1024 {
                    return Err(GlobalState::err(
                        ErrorCode::InvalidConfig,
                        "event selection",
                    ));
                }
                events.sort_unstable();
                events.dedup();
                let event_set: BTreeSet<u16> = events.into_iter().collect();
                let proto_svc = to_proto_service(&service);
                let parent_token = access.map(HandleId);
                caller.mark_shard_touched(self.shard_index())?;
                self.sync_session(caller);
                let groups = self.registry.resolve_subscription_groups(
                    SessionId(app),
                    &proto_svc,
                    &event_set,
                );
                let kind = RegistrationKind::Subscribe {
                    service: proto_svc.clone(),
                    events: event_set.clone(),
                    groups: groups.clone(),
                    parent_token,
                };
                let prepared = self.prepare_handle_allocation(global, caller, &kind, false)?;
                let handle = prepared.handle();
                let active_remote = self.active_remote_call_services(global.mono_now());
                let live_contracts = self.live_contract_services(global);
                let mut actions = Vec::new();
                if let Err(err) = self.registry.register_subscription(
                    HandleId(handle),
                    SessionId(app),
                    proto_svc,
                    event_set,
                    groups,
                    parent_token,
                    &active_remote,
                    &live_contracts,
                    &mut actions,
                ) {
                    self.abort_handle_allocation(global, prepared);
                    return Err(map_service_error(err));
                }
                self.commit_handle_allocation(global, caller, prepared, None);
                self.apply_service_actions(global, actions);
                self.maybe_propose_direct_for_service(global, &service, attachments);
                Reply::Handle { handle }
            }
            Command::Release { handle } => {
                let app_session = caller.session;
                let active_remote = self.active_remote_call_services(global.mono_now());
                let live_contracts = self.live_contract_services(global);
                let mut actions = Vec::new();
                let outcome = self
                    .registry
                    .release(
                        SessionId(app),
                        HandleId(handle),
                        &active_remote,
                        &live_contracts,
                        &mut actions,
                    )
                    .map_err(|err| match err {
                        ServiceError::NotOwner
                            if self.registry.access_token(HandleId(handle)).is_some() =>
                        {
                            GlobalState::err(ErrorCode::NotOwner, "service token owner")
                        }
                        other => map_service_error(other),
                    })?;

                if !outcome.was_token {
                    match &outcome.released {
                        RegistrationKind::Provide(s) => {
                            let is_withdrawn = outcome.provider_withdrawn.is_some();
                            let provider_ref = to_proto_resource_ref(ControlResourceRef {
                                session: app_session,
                                handle,
                            });
                            self.revoke_direct_scope(
                                global,
                                DirectRevokeScope::ProviderService {
                                    provider: SessionId(app),
                                    service: s,
                                    only_provider_resource: (!is_withdrawn).then_some(provider_ref),
                                },
                                ErrorCode::Cancelled,
                                "provider released",
                                false,
                            );
                        }
                        RegistrationKind::Subscribe { .. } => {
                            self.revoke_direct_scope(
                                global,
                                DirectRevokeScope::Subscription(HandleId(handle)),
                                ErrorCode::Cancelled,
                                "subscription released",
                                false,
                            );
                        }
                        RegistrationKind::Event {
                            service: s,
                            event: m,
                        }
                        | RegistrationKind::Method {
                            service: s,
                            method: m,
                        } => {
                            self.revoke_direct_scope(
                                global,
                                DirectRevokeScope::ProviderMember {
                                    provider: SessionId(app),
                                    service: s,
                                    member: *m,
                                },
                                ErrorCode::Cancelled,
                                "method released",
                                false,
                            );
                        }
                        _ => {}
                    }
                    let now_mono = global.mono_now();
                    let withdrawn = outcome
                        .provider_withdrawn
                        .as_ref()
                        .map(|s| (SessionId(app), s));
                    let terminated = self.calls.drain_scope(
                        CentralizedCleanupScope::HandlerHandle {
                            handle: HandleId(handle),
                            withdrawn_provider_service: withdrawn,
                        },
                        TerminalKind::Unavailable,
                        now_mono,
                    );
                    for term in terminated {
                        if let Some(res) = self.release_call_resources(global, &term.record, true) {
                            self.finish_call(
                                global,
                                &term.record,
                                &res,
                                Err(GlobalState::err(ErrorCode::Unavailable, "handler released")),
                                "lifecycle",
                            );
                        }
                    }
                }

                self.apply_service_actions(global, actions);
                self.finalize_removed_handles(global, outcome.removed_handles);
                if let Some(s) = outcome.affected_service {
                    let svc = from_proto_service(&s);
                    if self.local_available(&svc) {
                        self.maybe_propose_direct_for_service(global, &svc, attachments);
                    }
                }
                Reply::Accepted
            }
            cmd @ (Command::Publish { .. } | Command::PublishRemaining { .. }) => {
                let is_remaining = matches!(cmd, Command::PublishRemaining { .. });
                let (handle, payload, wire_prefix, delivered) = match cmd {
                    Command::Publish {
                        handle,
                        payload,
                        wire_prefix,
                    } => (handle, payload, wire_prefix, Vec::new()),
                    Command::PublishRemaining {
                        handle,
                        payload,
                        wire_prefix,
                        delivered,
                    } => (handle, payload, wire_prefix, delivered),
                    _ => unreachable!(),
                };
                let reject = |err: Error| -> Result<Option<Reply>, Error> {
                    if is_remaining {
                        global.record_publish_remaining_rejected(shard_idx, app, handle, &err);
                    }
                    Err(err)
                };
                let (proto_svc, e, _origin) = match self
                    .registry
                    .check_publish_event(SessionId(app), HandleId(handle))
                {
                    Ok(ok) => ok,
                    Err(ServiceError::AlreadyReleased) => {
                        return reject(GlobalState::err(ErrorCode::StaleHandle, "publisher"));
                    }
                    Err(ServiceError::NotOwner) => {
                        return reject(GlobalState::err(ErrorCode::NotOwner, "publisher owner"));
                    }
                    Err(ServiceError::InvalidHandle) => {
                        return reject(GlobalState::err(
                            ErrorCode::InvalidMessage,
                            "not event handle",
                        ));
                    }
                    Err(other) => return reject(map_service_error(other)),
                };
                let s = from_proto_service(&proto_svc);
                let pub_bytes = crate::service_state::publication_weight(&payload);
                let pub_session_memory = if caller.role == AppRole::Local {
                    match caller.session_quota.try_reserve_memory(pub_bytes) {
                        Ok(reservation) => Some(reservation),
                        Err(rej) => {
                            let reason = if rej.requested > rej.limit {
                                ResourceReason::SingleItemTooLarge
                            } else {
                                ResourceReason::BytesExhausted
                            };
                            caller.rejections.record_rejection(
                                ResourceKind::DaemonCentralizedCalls,
                                reason,
                                format_args!(
                                    "boot={} session={app} operation={operation} app={} stage=publish_admission used={} limit={} requested={}",
                                    global.boot, caller.name, rej.used, rej.limit, rej.requested
                                ),
                            );
                            return reject(GlobalState::err_resource(
                                reason,
                                "per-session centralized memory limit",
                            ));
                        }
                    }
                } else {
                    None
                };
                if pub_session_memory.is_some() {
                    caller.record_memory_admission();
                }
                if let Err(reason) = self.calls_lease.try_acquire(
                    &global.calls_quota, pub_bytes,
                    format_args!(
                        "boot={} session={app} operation={operation} app={} stage=publish_global_budget",
                        global.boot, caller.name
                    ),
                ) {
                    return reject(GlobalState::err_resource(
                        reason,
                        "centralized memory byte budget",
                    ));
                }
                self.publish(
                    global,
                    handle,
                    &s,
                    e,
                    wire_prefix,
                    payload,
                    true,
                    &delivered,
                    pub_bytes,
                    pub_session_memory,
                );
                if is_remaining {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::UpdateField {
                handle,
                payload,
                notify,
                wire_prefix,
            } => {
                // Validate registration ownership and setter conflict before retaining payload.
                if let Err(err) = self
                    .registry
                    .check_field_update(SessionId(app), HandleId(handle))
                {
                    return Err(match err {
                        ServiceError::AlreadyReleased => {
                            GlobalState::err(ErrorCode::StaleHandle, "field")
                        }
                        ServiceError::NotOwner => {
                            GlobalState::err(ErrorCode::NotOwner, "field owner")
                        }
                        ServiceError::InvalidHandle => {
                            GlobalState::err(ErrorCode::InvalidMessage, "not field handle")
                        }
                        other => map_service_error(other),
                    });
                }
                let payload = global.retain_payload(caller, payload)?;
                let mut actions = Vec::new();
                let decision = self
                    .registry
                    .commit_field_update(SessionId(app), HandleId(handle), notify, &mut actions)
                    .map_err(|err| match err {
                        ServiceError::AlreadyReleased => {
                            GlobalState::err(ErrorCode::StaleHandle, "field")
                        }
                        ServiceError::NotOwner => {
                            GlobalState::err(ErrorCode::NotOwner, "field owner")
                        }
                        ServiceError::InvalidHandle => {
                            GlobalState::err(ErrorCode::InvalidMessage, "not field handle")
                        }
                        other => map_service_error(other),
                    })?;
                self.field_payloads.insert(
                    handle,
                    RetainedFieldPayload {
                        value: Some(payload.clone()),
                        wire_prefix,
                    },
                );
                self.apply_service_actions(global, actions);
                let s = from_proto_service(&decision.service);
                if decision.became_initialized && self.local_available(&s) {
                    self.maybe_propose_direct_for_service(global, &s, attachments);
                }
                if let Some(n) = decision.notify_event {
                    self.publish(
                        global,
                        handle,
                        &s,
                        n,
                        wire_prefix,
                        payload,
                        decision.deliver_local,
                        &[],
                        0,
                        None,
                    );
                }
                Reply::Accepted
            }
            Command::Call {
                service,
                method,
                payload,
                timeout_ms: _,
                fire_and_forget,
                wire_prefix,
            } => {
                // Include persistent call metadata (both cloned domain strings and
                // local origin name) plus request payload bytes in BOTH per-session
                // and global centralized memory quotas with checked arithmetic.
                let origin_app_len = origin_dynamic_bytes(&context.request.origin);
                let Some(charged_bytes) = checked_pending_call_total_bytes(
                    service.domain.len(),
                    origin_app_len,
                    payload.len(),
                ) else {
                    self.calls_lease.reject_overflow(
                        &global.calls_quota,
                        format_args!(
                            "boot={} session={app} operation={operation} app={} stage=call_admission_overflow",
                            global.boot, caller.name
                        ),
                    );
                    return Err(GlobalState::err_resource(
                        ResourceReason::SingleItemTooLarge,
                        "centralized pending call byte budget",
                    ));
                };
                let (session_call, session_memory) = if caller.role == AppRole::Local {
                    let call_permit = match caller.session_quota.try_acquire_pending_call() {
                        Ok(permit) => {
                            if caller.rejections.has_active() {
                                caller.rejections.record_recovered(
                                    ResourceKind::DaemonCentralizedCalls,
                                    ResourceReason::ItemsExhausted,
                                );
                            }
                            permit
                        }
                        Err((used, limit)) => {
                            caller.rejections.record_rejection(
                                ResourceKind::DaemonCentralizedCalls,
                                ResourceReason::ItemsExhausted,
                                format_args!(
                                    "boot={} session={app} operation={operation} app={} stage=session_call_count used={used} limit={limit} requested=1",
                                    global.boot, caller.name
                                ),
                            );
                            return Err(GlobalState::err_resource(
                                ResourceReason::ItemsExhausted,
                                "per-session pending centralized call limit",
                            ));
                        }
                    };
                    match caller.session_quota.try_reserve_memory(charged_bytes) {
                        Ok(reservation) => {
                            caller.record_memory_admission();
                            (Some(call_permit), Some(reservation))
                        }
                        Err(rej) => {
                            drop(call_permit);
                            let reason = if rej.requested > rej.limit {
                                ResourceReason::SingleItemTooLarge
                            } else {
                                ResourceReason::BytesExhausted
                            };
                            caller.rejections.record_rejection(
                                ResourceKind::DaemonCentralizedCalls,
                                reason,
                                format_args!(
                                    "boot={} session={app} operation={operation} app={} stage=session_call_memory used={} limit={} requested={}",
                                    global.boot, caller.name, rej.used, rej.limit, rej.requested
                                ),
                            );
                            return Err(GlobalState::err_resource(
                                reason,
                                "per-session centralized memory limit",
                            ));
                        }
                    }
                } else {
                    (None, None)
                };
                if let Err(reason) = self.calls_lease.try_acquire(
                    &global.calls_quota,
                    charged_bytes,
                    format_args!(
                        "boot={} session={app} operation={operation} app={} stage=call_admission",
                        global.boot, caller.name
                    ),
                ) {
                    drop(session_memory);
                    drop(session_call);
                    return Err(GlobalState::err_resource(
                        reason,
                        "centralized pending call byte budget",
                    ));
                }
                let mut call_quota = Some(PreparedCallQuota::new(charged_bytes));
                let res = self.execute_call_with_budget(
                    global,
                    caller,
                    operation,
                    access,
                    context,
                    &mut call_quota,
                    session_memory,
                    session_call,
                    service,
                    method,
                    payload,
                    fire_and_forget,
                    wire_prefix,
                );
                if let Some(uncommitted) = call_quota {
                    uncommitted.abort(&mut self.calls_lease, global);
                }
                return res;
            }
            Command::Reply {
                confirm,
                sdk_failure,
                timing,
                token,
                message_type: msg_type,
                return_code: rc,
                payload,
                wire_prefix,
            } => {
                let reply_kind = check_reply_header(msg_type, rc)?;
                let now_mono = global.mono_now();
                let (field_handle, field_e2e, timed_out) =
                    match self.calls.check_reply(token, SessionId(app), now_mono) {
                        CentralizedReplyCheck::NotFound => {
                            return Err(GlobalState::err(
                                ErrorCode::StaleHandle,
                                "completed/FF request",
                            ));
                        }
                        CentralizedReplyCheck::FireAndForgetHasNoReply => {
                            return Err(GlobalState::err(
                                ErrorCode::InvalidMessage,
                                "FF has no business reply",
                            ));
                        }
                        CentralizedReplyCheck::WrongHandler => {
                            return Err(GlobalState::err(ErrorCode::NotOwner, "request handler"));
                        }
                        CentralizedReplyCheck::Ready {
                            field_handle,
                            field_e2e,
                            timed_out,
                        } => (field_handle, field_e2e, timed_out),
                    };
                if let Some(s) = timing {
                    global.request_trace.sdk_reply(token, s);
                }
                let mut cached = None;
                let payload = if !timed_out && rc == 0 && field_handle.is_some() && !field_e2e {
                    match global.retain_payload(caller, payload) {
                        Ok(value) => {
                            cached = Some(value.clone());
                            value
                        }
                        Err(error) => {
                            if let Some((rec, mut res)) = self.remove_call(global, token) {
                                res.site.progress.last_confirmed = "handler_reply";
                                self.finish_call(
                                    global,
                                    &rec,
                                    &res,
                                    Err(error.clone()),
                                    "lifecycle",
                                );
                            }
                            return Err(error);
                        }
                    }
                } else {
                    payload
                };
                // Complete Field Setter eligibility BEFORE removing the call record so
                // Setter ownership/registration is verified while the slot is active.
                let commit_decision = field_handle.map(|h| {
                    self.registry
                        .complete_field_setter(h, token, SessionId(app), rc, timed_out)
                });
                let term = self
                    .calls
                    .complete_reply(token, SessionId(app), reply_kind, now_mono)
                    .expect("validated reply must complete call");
                let mut res = self
                    .release_call_resources(global, &term.record, false)
                    .expect("call resources must exist for active call");
                res.site.progress.last_confirmed = "handler_reply";
                if rc != return_code::OK {
                    res.site.progress.sdk_failure = sdk_failure;
                }
                if term.terminal == TerminalKind::Timeout {
                    self.finish_call(
                        global,
                        &term.record,
                        &res,
                        Err(GlobalState::err(ErrorCode::Timeout, "late reply")),
                        "reply",
                    );
                    return Err(GlobalState::err(ErrorCode::StaleHandle, "late reply"));
                }
                if let (Some(h), Some(decision)) = (term.record.field_handle, commit_decision) {
                    match decision {
                        FieldSetterCommit::CommitAndNotify {
                            service, notifier, ..
                        } => {
                            let value = cached.clone().unwrap();
                            self.field_payloads.insert(
                                h.raw(),
                                RetainedFieldPayload {
                                    value: Some(value.clone()),
                                    wire_prefix: None,
                                },
                            );
                            self.publish(
                                global,
                                h.raw(),
                                &from_proto_service(&service),
                                notifier,
                                None,
                                value,
                                true,
                                &[],
                                0,
                                None,
                            );
                        }
                        FieldSetterCommit::CommitSilent => {
                            self.field_payloads.insert(
                                h.raw(),
                                RetainedFieldPayload {
                                    value: cached.clone(),
                                    wire_prefix: None,
                                },
                            );
                        }
                        FieldSetterCommit::DoNotCommit => {}
                    }
                }
                self.finish_call(
                    global,
                    &term.record,
                    &res,
                    Ok(Reply::Response {
                        message_type: msg_type,
                        return_code: rc,
                        payload,
                        wire_prefix,
                    }),
                    "reply",
                );
                if !confirm {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::DirectAttachAck { key, generation } => {
                self.handle_direct_attach_ack(app, key, generation);
                return Ok(None);
            }
            Command::DirectDetach {
                key,
                generation,
                reason,
            } => {
                self.handle_direct_detach(global, app, key, generation, reason)?;
                Reply::Accepted
            }
            _ => unreachable!("non-shard command dispatched to DomainShard"),
        };
        Ok(Some(reply))
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_call_with_budget(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        access: Option<u64>,
        context: &OperationContext,
        call_quota: &mut Option<PreparedCallQuota>,
        session_memory: Option<someipx_wire::Reservation>,
        session_call: Option<PendingCallPermit>,
        service: ServiceKey,
        method: u16,
        payload: Payload,
        fire_and_forget: bool,
        wire_prefix: Option<[u8; 8]>,
    ) -> Result<Option<Reply>, Error> {
        let shard_idx = self.shard_index();
        caller.mark_shard_touched(shard_idx)?;
        let token = context.request.trace_id;
        let proto_svc = to_proto_service(&service);
        if !self.registry.local_available(&proto_svc) && !self.registry.remote_available(&proto_svc)
        {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "service unavailable",
            ));
        }
        let target_decision = self
            .registry
            .resolve_method_target(
                &proto_svc,
                method,
                fire_and_forget,
                payload.is_empty(),
                token,
            )
            .map_err(|err| match err {
                ServiceError::ServiceUnavailable => {
                    GlobalState::err(ErrorCode::Unavailable, "no method handler")
                }
                other => map_service_error(other),
            })?;
        let (handler, field, handler_handle, field_e2e) = match target_decision {
            MethodTargetDecision::Method { handle, .. } => {
                let handler = Arc::clone(
                    &self
                        .handle_meta
                        .get(&handle.raw())
                        .ok_or_else(|| {
                            GlobalState::err(ErrorCode::Unavailable, "no method handler")
                        })?
                        .owner,
                );
                (handler, None, handle.raw(), false)
            }
            MethodTargetDecision::FieldGetter(FieldGetterDecision::ReturnCached {
                field_handle,
            }) => {
                let value = self
                    .field_payloads
                    .get(&field_handle.raw())
                    .and_then(|p| p.value.clone())
                    .ok_or_else(|| {
                        GlobalState::err(ErrorCode::Unavailable, "field uninitialized")
                    })?;
                return Ok(Some(Reply::Response {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: value,
                    wire_prefix: None,
                }));
            }
            MethodTargetDecision::FieldGetter(FieldGetterDecision::RouteToE2eProvider {
                field_handle,
                ..
            }) => {
                let handler = Arc::clone(
                    &self
                        .handle_meta
                        .get(&field_handle.raw())
                        .ok_or_else(|| {
                            GlobalState::err(ErrorCode::Unavailable, "no method handler")
                        })?
                        .owner,
                );
                (handler, None, field_handle.raw(), true)
            }
            MethodTargetDecision::FieldSetter(start) => {
                let handler = Arc::clone(
                    &self
                        .handle_meta
                        .get(&start.field_handle.raw())
                        .ok_or_else(|| {
                            self.registry.abort_field_setter(start.field_handle, token);
                            GlobalState::err(ErrorCode::Unavailable, "no method handler")
                        })?
                        .owner,
                );
                (
                    handler,
                    Some(start.field_handle.raw()),
                    start.field_handle.raw(),
                    start.field_e2e,
                )
            }
        };
        let abort_setter = |shard: &mut Self| {
            if let Some(fh) = field {
                shard.registry.abort_field_setter(HandleId(fh), token);
            }
        };
        if let Err(err) = handler.mark_shard_touched(shard_idx) {
            abort_setter(self);
            return Err(err);
        }
        let is_remote = handler.role == AppRole::RemoteProxy;
        let is_network_inbound = matches!(
            context.request.origin,
            someipx_ipc::RequestOrigin::Network { .. }
        );
        let caller_e2e = session_member_e2e(caller, &service, method, true);
        let provider_e2e = (!is_remote)
            .then(|| session_member_e2e(&handler, &service, method, false))
            .flatten();
        let is_ordinary = caller_e2e
            .or(provider_e2e)
            .is_some_and(|c| !c.protection.profile.method());
        if !is_ordinary {
            if wire_prefix.is_some() {
                abort_setter(self);
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix is only allowed for Ordinary Profile E2E calls",
                ));
            }
        } else if !is_network_inbound {
            let Some(prefix) = wire_prefix else {
                abort_setter(self);
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "Ordinary Profile E2E call requires wire_prefix",
                ));
            };
            let got_client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
            let expected_client_id = {
                let leases = caller.e2e_client_ids.read();
                if is_remote {
                    match leases.get(&service.domain).map(|l| l.value) {
                        Some(v) => v,
                        None => {
                            abort_setter(self);
                            return Err(GlobalState::err(
                                ErrorCode::InvalidConfig,
                                "missing E2E Client ID lease for remote domain",
                            ));
                        }
                    }
                } else {
                    leases
                        .get(&service.domain)
                        .map(|l| l.value)
                        .unwrap_or(caller.local_client_id)
                }
            };
            if got_client_id != expected_client_id {
                abort_setter(self);
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix client_id does not match caller lease",
                ));
            }
        } else if wire_prefix.is_none() {
            abort_setter(self);
            return Err(GlobalState::err(
                ErrorCode::InvalidMessage,
                "Ordinary Profile E2E call requires wire_prefix",
            ));
        }
        context
            .dispatch
            .set(DispatchProgress::selected(handler.id(), handler_handle));
        if (self.domain_effectively_offline(&service.domain)
            || self.registry.discovery_flag(&proto_svc) == Some(false))
            && is_remote
        {
            abort_setter(self);
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "network domain or service unavailable",
            ));
        }

        // Two-step Call/Cancel check: after Authorizer and pre-dispatch checks,
        // verify whether a concurrent control-lane Cancel marked this operation.
        if caller.cancel_epoch.load(Ordering::Acquire) != context.cancel_epoch0 {
            let mut adm = caller.admission.lock();
            if let Some(deadline_elapsed) = adm.take_post_auth_cancel(operation) {
                drop(adm);
                abort_setter(self);
                return Err(if deadline_elapsed {
                    GlobalState::err(ErrorCode::Timeout, "SDK deadline elapsed before dispatch")
                } else {
                    GlobalState::err(ErrorCode::Cancelled, "cancelled before dispatch")
                });
            }
        }
        let sampled = context.sampled
            || (!fire_and_forget
                && context.local_received.is_some()
                && handler.role == AppRole::Local
                && global
                    .request_trace
                    .begin_local(service.service_id, method, token, context.local_received)
                    .is_some());
        let wait_send = fire_and_forget && is_remote;
        if !fire_and_forget || wait_send {
            let deadline = context.deadline.expect("call context owns its deadline");
            let deadline_mono = context
                .deadline_mono
                .expect("call context owns its monotonic deadline");
            if is_remote && let Some(lease) = caller.e2e_client_ids.read().get(&service.domain) {
                lease.observe_deadline(deadline);
            }
            let mode = if wait_send {
                CallMode::FireAndForgetSendWait
            } else {
                CallMode::RequestResponse
            };
            let charged_bytes = call_quota
                .take()
                .expect("call quota reservation must be unconsumed at commit")
                .consume();
            self.insert_call_precharged(
                CentralizedCallRecord {
                    token,
                    caller: SessionId(caller.id()),
                    operation,
                    handler: SessionId(handler.id()),
                    handler_handle: HandleId(handler_handle),
                    handler_is_remote: is_remote,
                    service: proto_svc,
                    method,
                    access_token: access.map(HandleId),
                    field_handle: field.map(HandleId),
                    field_e2e,
                    deadline: deadline_mono,
                    slot: CallSlotState::new(
                        mode,
                        SendGate::NotRequired,
                        FineMonoTime::from_mono_time(deadline_mono),
                        false,
                    ),
                },
                PendingCallResources {
                    charged_bytes,
                    session_memory,
                    session_call,
                    site: CallSite {
                        progress: DispatchProgress {
                            last_confirmed: "handler_queue",
                            ..context.dispatch.get()
                        },
                        service: Some(service.clone()),
                        method,
                        handle: access,
                        trace_id: token,
                        origin: context.request.origin.clone(),
                        outbound: None,
                    },
                    caller: Arc::clone(caller),
                    handler: Arc::clone(&handler),
                },
            );
        }
        let delivery = global.try_send_to(
            shard_idx,
            &handler,
            ServerMessage::Event(Event::Invocation {
                timing_ns: sampled.then_some(0),
                context: Box::new(context.request.clone()),
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            }),
        );
        if let Err(error) = delivery {
            if call_quota.is_none() {
                self.remove_call(global, token);
            }
            if error.code == ErrorCode::Disconnected {
                global.mark_session_failed(&handler);
            }
            return Err(error);
        }
        context.dispatch.set(DispatchProgress {
            last_confirmed: "handler_queue",
            ..context.dispatch.get()
        });
        self.centralized_calls_forwarded = self.centralized_calls_forwarded.saturating_add(1);
        if fire_and_forget && !wait_send {
            Ok(Some(Reply::Accepted))
        } else {
            Ok(None)
        }
    }
}

impl Runtime {
    pub fn reject(&self, session: &SessionHandle, id: u64, error: Error) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            Err(error),
            None,
            None,
            "operation",
            None,
        );
    }

    pub(crate) fn result(&self, session: &SessionHandle, id: u64, result: Result<Reply, Error>) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            result,
            None,
            None,
            "operation",
            None,
        );
    }

    /// Internal transport completion, never a remote business response.
    pub fn complete_send(&self, token: u64, outcome: Result<(), Error>) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            self.shards[s]
                .lock()
                .complete_send(&self.global, token, outcome);
        }
    }

    /// Terminal local transport failure; never manufactures a SOME/IP Error message.
    pub fn fail_request(&self, token: u64, error: Error) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            self.shards[s]
                .lock()
                .fail_request(&self.global, token, error);
        }
    }

    pub fn request_remaining(&self, token: u64) -> Option<Duration> {
        let s = decode_shard_id(token, self.shards.len())?;
        let now = self.global.mono_now();
        self.shards[s]
            .lock()
            .calls
            .get(token)
            .and_then(|rec| rec.deadline.duration_since(now))
            .filter(|d| !d.is_zero())
            .map(MonoDuration::to_std)
    }

    pub fn request_pending(&self, token: u64) -> bool {
        self.request_remaining(token).is_some()
    }

    pub fn record_failure(&self, kind: &'static str, details: serde_json::Value) {
        self.global
            .record_failure_on_shard(MAX_REACTORS, kind, details);
    }

    pub fn outbound_identity(&self, token: u64, origin: RequestOrigin) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(res) = self.shards[s].lock().call_resources.get_mut(&token)
        {
            res.site.outbound = Some(origin);
            res.site.progress.last_confirmed = "wire_id_assigned";
        }
    }

    pub fn outbound_dispatched(&self, token: u64, origin: RequestOrigin, written: bool) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(res) = self.shards[s].lock().call_resources.get_mut(&token)
        {
            res.site.outbound = Some(origin);
            res.site.progress.last_confirmed = if written {
                "transport_write_complete"
            } else {
                "wire_id_assigned"
            };
        }
    }

    pub fn outbound_written(&self, token: u64) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(res) = self.shards[s].lock().call_resources.get_mut(&token)
        {
            res.site.progress.last_confirmed = "transport_write_complete";
        }
    }

    /// Expire timed-out calls and unacked direct FDs on a single shard.
    pub fn expire_shard(&self, shard_index: usize) {
        self.expire_shard_at(shard_index, self.global.now());
    }

    pub(crate) fn expire_shard_at(&self, shard_index: usize, now: Instant) {
        if shard_index < self.shards.len() {
            self.shards[shard_index].lock().expire_at(&self.global, now);
        }
    }

    /// Drain sessions marked failed by queue overflow/closure outside all shard locks.
    pub fn drain_failed_sessions(&self) {
        for failed in self.global.take_failed_sessions() {
            self.disconnect_with_reason(&failed, TerminationReason::ControlDisconnect);
        }
    }

    pub fn expire(&self) {
        self.expire_at(self.global.now());
    }

    pub(crate) fn expire_at(&self, now: Instant) {
        self.drain_failed_sessions();
        for s in 0..self.shards.len() {
            self.expire_shard_at(s, now);
        }
        self.drain_failed_sessions();
    }

    #[cfg(test)]
    pub(crate) fn set_call_deadline(&self, token: u64, deadline: Instant) {
        if let Some(s) = decode_shard_id(token, self.shards.len()) {
            let deadline_mono = self.global.mono_from_instant(deadline);
            self.shards[s]
                .lock()
                .calls
                .update_deadline(token, deadline_mono);
        }
    }

    pub(crate) fn call_reason(e: &Error) -> Option<&'static str> {
        match e.message.as_str() {
            "no method handler" => Some("no_handler"),
            "service unavailable" | "service temporarily unavailable" => {
                Some("service_unavailable")
            }
            "service incarnation changed; find again" => Some("service_changed"),
            "application receive queue exhausted" => Some("handler_queue_full"),
            "response queue byte/item budget" => Some("response_queue_full"),
            "deadline elapsed before dispatch" => Some("deadline_before_dispatch"),
            "deadline elapsed; execution may have occurred" => Some("deadline_elapsed"),
            "local send deadline expired; delivery may have occurred" => {
                Some("local_send_deadline")
            }
            "request deadline expired" => Some("request_deadline"),
            "handler disconnected; execution may have occurred" => Some("handler_disconnected"),
            "invalid or owned method" => Some("method_already_owned"),
            "invalid or owned event" => Some("event_already_owned"),
            "service withdrawn; remote execution may have occurred" => Some("service_withdrawn"),
            "network domain offline; remote execution may have occurred" => Some("domain_offline"),
            "network domain paused; remote execution may have occurred" => Some("domain_paused"),
            "daemon stopping; execution may have occurred" => Some("daemon_stopping"),
            "SDK wait deadline elapsed" => Some("caller_deadline"),
            "SDK deadline elapsed before dispatch" => Some("caller_deadline_before_dispatch"),
            "cancelled before dispatch" => Some("cancelled_before_dispatch"),
            "cancelled wait; remote execution may continue" => Some("caller_cancelled"),
            "field uninitialized" => Some("field_uninitialized"),
            "getter payload must be empty" => Some("invalid_getter_payload"),
            "handler released" => Some("handler_released"),
            "per-session pending centralized call limit" => Some("session_pending_limit"),
            "per-session centralized memory limit" => Some("session_memory_limit"),
            "centralized pending call byte budget" => Some("centralized_call_budget"),
            "centralized memory byte budget" => Some("centralized_memory_budget"),
            "registry memory byte budget" => Some("registry_memory_budget"),
            "daemon IPC receive byte budget" => Some("ipc_receive_capacity"),
            "late reply" => Some("late_reply"),
            "completed/FF request" => Some("no_pending_request"),
            "network domain or service unavailable" => Some("network_unavailable"),
            "remote service concurrent request limit" => Some("remote_pending_limit"),
            "method requires an interface declaration" => Some("method_not_declared"),
            "publisher has no active provide" => Some("publisher_not_providing"),
            "retained Field byte budget" => Some("field_cache_capacity"),
            "remote route or invocation owner released" => Some("remote_route_released"),
            "operation is outside this application's declared interface" => {
                Some("outside_declared_interface")
            }
            "call mode differs from interface" => Some("wrong_call_mode"),
            "field setter busy" => Some("field_setter_busy"),
            "service token required for this session" => Some("service_token_required"),
            "status busy" => Some("status_busy"),
            "E2E Client ID prefix exhausted" => Some("e2e_client_id_exhausted"),
            "local Client ID space exhausted" => Some("local_client_id_exhausted"),
            "grant generation mismatch" => Some("grant_generation_mismatch"),
            "not grant participant" => Some("not_grant_participant"),
            "publisher" => Some("stale_publisher"),
            "field" => Some("stale_field"),
            "subscription" => Some("stale_subscription"),
            "token" => Some("stale_token"),
            "resource handle" => Some("stale_resource"),
            "service access token" => Some("stale_service_token"),
            "remote interest period ended" => Some("remote_interest_ended"),
            msg if msg.starts_with("local transport failed:") => {
                if msg.contains("outbound payload quota") {
                    Some("outbound_payload_quota")
                } else if msg.contains("outbound request queue full") {
                    Some("outbound_queue_full")
                } else if msg.contains("connection write queue full") {
                    Some("outbound_write_queue_full")
                } else if msg.contains("retired transport quota") {
                    Some("outbound_retired_quota")
                } else if msg.contains("client id pool exhausted") {
                    Some("outbound_client_id_exhausted")
                } else if msg.contains("client security context is no longer current") {
                    Some("security_context_rotated")
                } else if msg.contains("gateway sequence exhausted") {
                    Some("gateway_sequence_exhausted")
                } else if msg.contains("RR transport returned no response") {
                    Some("remote_no_response")
                } else if msg.contains("already pending") {
                    Some("outbound_session_conflict")
                } else {
                    Some("remote_transport_failed")
                }
            }
            msg if msg.contains("wire_prefix") || msg.contains("E2E") => Some("e2e_prefix_error"),
            _ => None,
        }
    }

    fn log_operation_failure(
        boot: u64,
        app: u64,
        id: u64,
        operation_kind: &str,
        action: &CommandIdentity,
        error: &Error,
    ) {
        static OP_ERR_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        let Some(suppressed) = OP_ERR_RATE.check() else {
            return;
        };
        let reason = Self::call_reason(error).unwrap_or("unspecified");
        if action.is_empty() {
            log::warn!(
                target: "runtime.operation",
                "boot={boot} app={app} operation={id} kind={operation_kind} error={:?} reason={reason}{}",
                error.code,
                someipx_observability::Suppressed(suppressed)
            );
        } else {
            log::warn!(
                target: "runtime.operation",
                "boot={boot} app={app} operation={id} kind={operation_kind} {action} error={:?} reason={reason}{}",
                error.code,
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    pub(crate) fn validate_command_identifiers(command: &Command) -> Result<(), Error> {
        use someipx_config::{valid_event_id, valid_method_id};
        let valid = match command {
            Command::RegisterMethod { method, .. }
            | Command::Call { method, .. }
            | Command::CallWithToken { method, .. } => valid_method_id(*method),
            Command::RegisterEvent { event, .. } => valid_event_id(*event),
            Command::RegisterField {
                getter,
                setter,
                notifier,
                ..
            } => {
                getter.iter().chain(setter).all(|id| valid_method_id(*id))
                    && notifier.is_none_or(valid_event_id)
            }
            Command::Subscribe { events, .. } | Command::SubscribeWithToken { events, .. } => {
                events.iter().all(|id| valid_event_id(*id))
            }
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(GlobalState::err(
                ErrorCode::InvalidConfig,
                "reserved Method/Event identifier",
            ))
        }
    }

    pub(crate) fn make_operation_context(
        &self,
        session: &SessionRecord,
        c: &Command,
        origin: Option<RequestOrigin>,
    ) -> OperationContext {
        let timeout_ms = match c {
            Command::Call { timeout_ms, .. } | Command::CallWithToken { timeout_ms, .. } => {
                Some((*timeout_ms).min(86_400_000))
            }
            _ => None,
        };
        let has_authorizer = self.global.authorizer_gen.load(Ordering::Acquire) != 0;
        let needs_origin = has_authorizer || timeout_ms.is_some();
        OperationContext {
            dispatch: Default::default(),
            sampled: false,
            local_received: None,
            request: RequestContext {
                origin: origin.unwrap_or_else(|| RequestOrigin::Local {
                    application: if needs_origin {
                        session.name.clone()
                    } else {
                        String::new()
                    },
                    session_id: session.id(),
                }),
                daemon_boot: self.global.boot,
                trace_id: 0,
                deadline_local: timeout_ms.and_then(|timeout| {
                    LocalDeadline::from_timeout(Duration::from_millis(timeout))
                }),
                deadline_unix_ms: timeout_ms.map_or(0, |timeout| {
                    (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .min(u64::MAX as u128) as u64)
                        .saturating_add(timeout)
                }),
            },
            deadline: timeout_ms.map(|timeout| {
                self.global
                    .now()
                    .checked_add(Duration::from_millis(timeout))
                    .unwrap()
            }),
            deadline_mono: timeout_ms.map(|timeout| {
                self.global
                    .mono_now()
                    .saturating_add(MonoDuration::saturating_from_millis(timeout))
            }),
            cancel_epoch0: 0,
        }
    }

    fn unsharded_call_site(
        &self,
        app: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Option<CallSite> {
        let (key, method, handle) = match command {
            Command::Call {
                service, method, ..
            } => (Some(service.clone()), *method, None),
            Command::CallWithToken { handle, method, .. } => {
                let service = decode_shard_id(*handle, self.shards.len())
                    .filter(|&s| self.remote_owner(s).is_none())
                    .and_then(|s| {
                        let shard = self.shards[s].lock();
                        shard
                            .registry
                            .registration(HandleId(*handle))
                            .filter(|r| r.owner == SessionId(app))
                            .and_then(|r| match &r.kind {
                                RegistrationKind::Use(svc) => Some(from_proto_service(svc)),
                                _ => None,
                            })
                    });
                (service, *method, Some(*handle))
            }
            _ => return None,
        };
        let service = key.map(|key| ServiceKey {
            domain: key.domain.chars().take(128).collect(),
            service_id: key.service_id,
            instance_id: key.instance_id,
            major: key.major,
        });
        Some(CallSite {
            progress: context.dispatch.get(),
            service,
            method,
            handle,
            trace_id: context.request.trace_id,
            origin: context.request.origin.clone(),
            outbound: None,
        })
    }

    fn remote_proxy_interest_current(&self, session: &SessionRecord, c: &Command) -> bool {
        if session.role != AppRole::RemoteProxy
            || matches!(
                c,
                Command::Close
                    | Command::Release { .. }
                    | Command::Reply { .. }
                    | Command::Snapshot
            )
        {
            return true;
        }
        let Some((ref svc, period)) = session.remote_interest else {
            return false;
        };
        let s = self.shard_for_domain(&svc.domain);
        let mut shard = self.shards[s].lock();
        shard.refresh_service_interests_if_needed(&self.global);
        shard
            .registry
            .service_interests()
            .get(&to_proto_service(svc))
            == Some(&RemoteInterestPeriod(period))
    }

    /// Trusted network adapter entry point. Origin is never accepted from IPC payloads.
    pub fn handle_inbound(
        &self,
        session: &SessionHandle,
        req: Request,
        origin: RequestOrigin,
        received: Option<u64>,
    ) -> Option<u64> {
        let context = self.make_operation_context(&session.0, &req.command, Some(origin));
        let (sample, attachments) =
            self.dispatch_admitted(session, req, None, context, Some(received));
        for plan in attachments {
            let pair = plan.socket_pair();
            self.finish_direct_attachment(plan, pair);
        }
        sample
    }

    /// Validate, authorize, acquire a shared snapshot permit, and capture
    /// snapshot data across shards so JSON building can run unlocked.
    pub fn prepare_session_snapshot(
        &self,
        session: &SessionHandle,
        req: Request,
    ) -> Option<(u64, tokio::sync::OwnedSemaphorePermit)> {
        let record = &session.0;
        let context = self.make_operation_context(record, &req.command, None);
        {
            let mut adm = record.admission.lock();
            match adm.admit_operation(
                req.id,
                record.is_alive_relaxed(),
                req.session == Some(record.session),
                false,
                None,
            ) {
                AdmitOpDecision::StaleOrDuplicate => {
                    drop(adm);
                    self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        req.id,
                        Err(GlobalState::err(
                            ErrorCode::StaleHandle,
                            "stale session or operation sequence",
                        )),
                        None,
                        None,
                        "admission",
                        None,
                    );
                    return None;
                }
                AdmitOpDecision::CancelledBeforeDispatch { .. } | AdmitOpDecision::Admitted => {}
            }
        }
        if record.rejections.has_active() {
            record.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }
        if let Err(error) =
            self.global
                .authorize_session_only(record, req.id, &req.command, &context)
        {
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(error),
                None,
                None,
                "dispatch",
                None,
            );
            return None;
        }
        let Some(permit) = self.try_acquire_app_snapshot_permit() else {
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(GlobalState::err_resource(
                    ResourceReason::ItemsExhausted,
                    "status busy",
                )),
                None,
                None,
                "dispatch",
                None,
            );
            return None;
        };
        Some((req.id, permit))
    }

    pub fn complete_session_snapshot(
        &self,
        session: &SessionHandle,
        id: u64,
        value: serde_json::Value,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.global.deliver_result_to_with_permit(
            MAX_REACTORS,
            &session.0,
            id,
            Ok(Reply::Snapshot { value }),
            None,
            None,
            "dispatch",
            Some(permit),
        );
    }

    pub fn handle(&self, session: &SessionHandle, req: Request) -> Vec<DirectAttachment> {
        if matches!(req.command, Command::Snapshot) {
            if let Some((id, permit)) = self.prepare_session_snapshot(session, req) {
                match self.capture_snapshot() {
                    Ok(data) => {
                        self.complete_session_snapshot(session, id, data.into_value(), permit)
                    }
                    Err(e) => self.result(session, id, Err(e)),
                }
            }
            return Vec::new();
        }
        let mut context = self.make_operation_context(&session.0, &req.command, None);
        context.local_received = self.global.request_trace.received();
        self.dispatch_admitted(session, req, None, context, None).1
    }

    pub fn reject_request(&self, session: &SessionHandle, req: Request, reason: Error) {
        let context = self.make_operation_context(&session.0, &req.command, None);
        let _ = self.dispatch_admitted(session, req, Some(reason), context, None);
    }

    /// The two IPC lanes of one session are polled by the same reactor. Record
    /// the operation and its deadline before yielding to mailbox backpressure.
    pub async fn dispatch_ipc(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        weight: usize,
    ) -> Result<(), Error> {
        let mut context = self.make_operation_context(&session.0, &req.command, None);
        context.local_received = self.global.request_trace.received();
        let Some(classification) = self.admit(session, &req, rejection.is_some(), &mut context)
        else {
            return Ok(());
        };
        let index = match (&classification, &req.command) {
            (CommandTarget::Shard(s), _) => Some(*s),
            (_, Command::Cancel { operation, .. }) => session
                .0
                .admission
                .lock()
                .in_flight_shard(*operation)
                .map(usize::from),
            _ => None,
        };
        let work = move |rt: &Runtime, session: &SessionHandle| {
            if !session.0.is_alive() {
                return;
            }
            let (_, plans) =
                rt.apply_admitted(session, req, rejection, context, None, classification);
            for plan in plans {
                let pair = plan.socket_pair();
                rt.finish_direct_attachment(plan, pair);
            }
        };
        if let Some(index) = index {
            let session = session.clone();
            self.on_owner(index, weight.max(64), move |rt| work(rt, &session))
                .await?;
        } else {
            work(self, session);
        }
        Ok(())
    }

    fn admit(
        &self,
        session: &SessionHandle,
        req: &Request,
        rejected: bool,
        context: &mut OperationContext,
    ) -> Option<CommandTarget> {
        let record = &session.0;
        let app = record.id();
        let is_call = matches!(
            req.command,
            Command::Call { .. } | Command::CallWithToken { .. }
        );
        let classification = classify_command(&req.command, self.shards.len());

        // Step 1: Per-session admission (Level 3) — released before touching any shard!
        {
            let mut adm = record.admission.lock();
            let in_flight_shard = match (is_call && !rejected, &classification) {
                (true, CommandTarget::Shard(s)) => {
                    context.cancel_epoch0 = record.cancel_epoch.load(Ordering::Acquire);
                    Some(*s as u8)
                }
                _ => None,
            };
            match adm.admit_operation(
                req.id,
                record.is_alive_relaxed(),
                req.session == Some(record.session),
                is_call,
                in_flight_shard,
            ) {
                AdmitOpDecision::StaleOrDuplicate => {
                    drop(adm);
                    let site = self.unsharded_call_site(app, &req.command, context);
                    self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        req.id,
                        Err(GlobalState::err(
                            ErrorCode::StaleHandle,
                            "stale session or operation sequence",
                        )),
                        site.as_ref(),
                        None,
                        "admission",
                        None,
                    );
                    return None;
                }
                AdmitOpDecision::CancelledBeforeDispatch { deadline_elapsed } => {
                    drop(adm);
                    let site = self.unsharded_call_site(app, &req.command, context);
                    self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        req.id,
                        Err(if deadline_elapsed {
                            GlobalState::err(
                                ErrorCode::Timeout,
                                "SDK deadline elapsed before dispatch",
                            )
                        } else {
                            GlobalState::err(ErrorCode::Cancelled, "cancelled before dispatch")
                        }),
                        site.as_ref(),
                        None,
                        "admission",
                        None,
                    );
                    return None;
                }
                AdmitOpDecision::Admitted => {}
            }
        }

        Some(classification)
    }

    fn dispatch_admitted(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        mut context: OperationContext,
        inbound_received: Option<Option<u64>>,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let Some(classification) = self.admit(session, &req, rejection.is_some(), &mut context)
        else {
            return (None, Vec::new());
        };
        self.apply_admitted(
            session,
            req,
            rejection,
            context,
            inbound_received,
            classification,
        )
    }

    fn apply_admitted(
        &self,
        session: &SessionHandle,
        req: Request,
        rejection: Option<Error>,
        mut context: OperationContext,
        inbound_received: Option<Option<u64>>,
        classification: CommandTarget,
    ) -> (Option<u64>, Vec<DirectAttachment>) {
        let record = &session.0;
        let app = record.id();
        let (target, operation_kind) = match &req.command {
            Command::Call { .. } | Command::CallWithToken { .. } => ("runtime.call", "call"),
            Command::Reply { .. } => ("runtime.call", "reply"),
            Command::Cancel { .. } => ("runtime.call", "cancel"),
            Command::Subscribe { .. } | Command::SubscribeWithToken { .. } => {
                ("runtime.subscribe", "subscribe")
            }
            Command::PublishRemaining { .. } | Command::Publish { .. } => {
                ("runtime.event", "publish")
            }
            Command::UpdateField { .. } => ("runtime.field", "update"),
            Command::Attach { .. } | Command::BindData { .. } => ("runtime.config", "attach"),
            Command::Close => ("runtime.config", "close"),
            Command::Provide { .. } => ("runtime.service", "provide"),
            Command::Use { .. } | Command::AcquireService { .. } => ("runtime.service", "use"),
            Command::CallbackObservation { .. } => ("runtime.callback", "observation"),
            Command::RequireServiceTokens => ("runtime.session", "require_tokens"),
            Command::Find { .. } => ("runtime.service", "find"),
            Command::Release { .. } => ("runtime.service", "release"),
            Command::RegisterMethod { .. } => ("runtime.config", "register_method"),
            Command::RegisterEvent { .. } => ("runtime.config", "register_event"),
            Command::RegisterField { .. } => ("runtime.config", "register_field"),
            Command::DirectAttachAck { .. } => ("runtime.direct", "direct_attach_ack"),
            Command::DirectDetach { .. } => ("runtime.direct", "direct_detach"),
            Command::Snapshot | Command::TraceRequests { .. } | Command::FlightEvents { .. } => {
                ("runtime.diagnostics", "observe")
            }
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. }
            | Command::SetLogFilter { .. } => ("runtime.admin", "admin"),
        };
        log::debug!(
            target: target,
            "app={app} operation={} kind={operation_kind} received",
            req.id
        );
        let is_call = matches!(
            req.command,
            Command::Call { .. } | Command::CallWithToken { .. }
        );
        let action = file_diagnostics::CommandIdentity::of(&req.command);
        if let Some(reason) = rejection {
            let site = self.unsharded_call_site(app, &req.command, &context);
            if reason.code == ErrorCode::ResourceExhausted {
                record.rejections.record_rejection(
                    ResourceKind::DaemonIpcReceive,
                    ResourceReason::BytesExhausted,
                    format_args!(
                        "boot={} session={app} operation={} app={} stage=ipc_receive limit={IPC_QUEUE_BYTES}",
                        self.global.boot, req.id, record.name
                    ),
                );
            }
            if let Command::Reply { token, .. } = &req.command
                && let Some(s) = decode_shard_id(*token, self.shards.len())
            {
                let mut shard = self.shards[s].lock();
                if shard
                    .calls
                    .get(*token)
                    .is_some_and(|pending| pending.handler == SessionId(app))
                {
                    shard.fail_request(&self.global, *token, reason.clone());
                }
            }
            self.global.deliver_result_to_with_permit(
                MAX_REACTORS,
                record,
                req.id,
                Err(reason),
                site.as_ref(),
                None,
                "ipc_admission",
                None,
            );
            return (None, Vec::new());
        }

        if record.rejections.has_active() {
            record.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }

        let id = req.id;
        match classification {
            CommandTarget::Close => {
                // Top-level Close: authorize and disconnect with ZERO shard locks held!
                let auth_res =
                    self.global
                        .authorize_session_only(record, id, &req.command, &context);
                match auth_res {
                    Ok(()) => {
                        self.result(session, id, Ok(Reply::Accepted));
                        self.disconnect(session);
                    }
                    Err(e) => {
                        Self::log_operation_failure(
                            self.global.boot,
                            app,
                            id,
                            operation_kind,
                            &action,
                            &e,
                        );
                        self.global.deliver_result_to_with_permit(
                            MAX_REACTORS,
                            record,
                            id,
                            Err(e),
                            None,
                            None,
                            "dispatch",
                            None,
                        );
                    }
                }
                (None, Vec::new())
            }
            CommandTarget::Cancel => {
                let outcome = self.execute_cancel_command(record, id, req.command, &context);
                if let Err(error) = &outcome {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::SessionOnly => {
                let outcome = self.execute_session_only_command(record, id, req.command, &context);
                if let Err(error) = &outcome {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        None,
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::ForgedHandle => {
                let call_meta = is_call.then(|| match &req.command {
                    Command::CallWithToken { handle, method, .. } => (*method, Some(*handle)),
                    _ => unreachable!(),
                });
                let outcome = self.execute_forged_handle_command(record, id, req.command, &context);
                let site = call_meta.map(|(method, handle)| CallSite {
                    progress: context.dispatch.get(),
                    service: None,
                    method,
                    handle,
                    trace_id: context.request.trace_id,
                    origin: context.request.origin.clone(),
                    outbound: None,
                });
                if let Err(error) = &outcome
                    && site.is_none()
                {
                    Self::log_operation_failure(
                        self.global.boot,
                        app,
                        id,
                        operation_kind,
                        &action,
                        error,
                    );
                }
                match outcome {
                    Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Ok(reply),
                        site.as_ref(),
                        None,
                        "dispatch",
                        None,
                    ),
                    Ok(None) => {}
                    Err(e) => self.global.deliver_result_to_with_permit(
                        MAX_REACTORS,
                        record,
                        id,
                        Err(e),
                        site.as_ref(),
                        None,
                        "dispatch",
                        None,
                    ),
                }
                (None, Vec::new())
            }
            CommandTarget::Shard(s) => {
                let mut attachments = Vec::new();
                let mut sample = None;
                {
                    let mut shard = self.shards[s].lock();
                    if !record.is_alive() {
                        return (None, Vec::new());
                    }
                    context.request.trace_id = shard.next_id();
                    if let Some(received) = inbound_received
                        && let Command::Call {
                            service,
                            method,
                            fire_and_forget: false,
                            ..
                        } = &req.command
                    {
                        sample = self.global.request_trace.begin(
                            service.service_id,
                            *method,
                            context.request.trace_id,
                            received,
                        );
                        context.sampled = sample.is_some();
                    }
                    let affected = match &req.command {
                        Command::RegisterMethod { service, .. }
                        | Command::RegisterField { service, .. }
                        | Command::RegisterEvent { service, .. } => Some(service.clone()),
                        Command::UpdateField { handle, .. } => shard
                            .registry
                            .registration(HandleId(*handle))
                            .and_then(|r| {
                                if let RegistrationKind::Field { service, .. } = &r.kind {
                                    Some(from_proto_service(service))
                                } else {
                                    None
                                }
                            }),
                        _ => None,
                    };
                    let previous = affected
                        .as_ref()
                        .map(|svc| (shard.available(svc), shard.local_available(svc)));
                    let mut call_meta = is_call.then(|| match &req.command {
                        Command::Call {
                            service, method, ..
                        } => (Some(service.clone()), *method, None),
                        Command::CallWithToken { handle, method, .. } => {
                            (None, *method, Some(*handle))
                        }
                        _ => unreachable!(),
                    });
                    let is_control = !matches!(
                        req.command,
                        Command::Call { .. }
                            | Command::CallWithToken { .. }
                            | Command::Reply { .. }
                            | Command::Cancel { .. }
                            | Command::PublishRemaining { .. }
                            | Command::Publish { .. }
                            | Command::Snapshot
                            | Command::TraceRequests { .. }
                            | Command::FlightEvents { .. }
                            | Command::CallbackObservation { .. }
                            | Command::DirectAttachAck { .. }
                    );
                    let outcome = shard.execute_context(
                        &self.global,
                        record,
                        id,
                        req.command,
                        &context,
                        &mut attachments,
                    );
                    if is_call && !matches!(outcome, Ok(None)) {
                        record.admission.lock().remove_in_flight(id);
                    }
                    if is_control && outcome.is_ok() {
                        shard.notify_control();
                    }
                    let (site, registered_handler) = if !matches!(outcome, Ok(None)) {
                        let site = call_meta.take().map(|(service, method, handle)| {
                            let key = service.or_else(|| {
                                handle
                                    .and_then(|h| shard.registry.registration(HandleId(h)))
                                    .filter(|r| r.owner == SessionId(app))
                                    .and_then(|r| match &r.kind {
                                        RegistrationKind::Use(svc) => Some(from_proto_service(svc)),
                                        _ => None,
                                    })
                            });
                            let service = key.map(|key| ServiceKey {
                                domain: key.domain.chars().take(128).collect(),
                                service_id: key.service_id,
                                instance_id: key.instance_id,
                                major: key.major,
                            });
                            CallSite {
                                progress: context.dispatch.get(),
                                service,
                                method,
                                handle,
                                trace_id: context.request.trace_id,
                                origin: context.request.origin.clone(),
                                outbound: None,
                            }
                        });
                        let reg = if outcome.as_ref().err().and_then(Self::call_reason)
                            == Some("no_handler")
                            && let Some(ref call_site) = site
                            && let Some(ref svc) = call_site.service
                        {
                            Some(shard.registered_handler_json(svc, call_site.method))
                        } else {
                            None
                        };
                        (site, reg)
                    } else {
                        (None, None)
                    };
                    let op_err_to_log = match &outcome {
                        Err(error) if site.is_none() => Some(error.clone()),
                        _ => None,
                    };
                    match outcome {
                        Ok(Some(reply)) => self.global.deliver_result_to_with_permit(
                            s,
                            record,
                            id,
                            Ok(reply),
                            site.as_ref(),
                            registered_handler,
                            "dispatch",
                            None,
                        ),
                        Ok(None) => {}
                        Err(e) => self.global.deliver_result_to_with_permit(
                            s,
                            record,
                            id,
                            Err(e),
                            site.as_ref(),
                            registered_handler,
                            "dispatch",
                            None,
                        ),
                    }
                    if let Some(service) = affected
                        && previous
                            != Some((shard.available(&service), shard.local_available(&service)))
                    {
                        shard.invalidate_changed_access(&self.global);
                        shard.notify_service(&self.global, &service);
                    }
                    drop(shard);
                    if let Some(error) = &op_err_to_log {
                        Self::log_operation_failure(
                            self.global.boot,
                            app,
                            id,
                            operation_kind,
                            &action,
                            error,
                        );
                    }
                }
                (sample, attachments)
            }
        }
    }

    fn execute_cancel_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        let Command::Cancel {
            operation: op,
            deadline_elapsed,
        } = c
        else {
            unreachable!()
        };
        let target_shard = {
            let mut adm = record.admission.lock();
            match adm.record_cancel(op, deadline_elapsed) {
                CancelRecordDecision::InFlight { shard } => {
                    record.cancel_epoch.fetch_add(1, Ordering::Release);
                    Some(shard as usize)
                }
                CancelRecordDecision::RecordedEarly => {
                    record.cancel_epoch.fetch_add(1, Ordering::Release);
                    None
                }
                CancelRecordDecision::OutsideWindow => {
                    log::debug!(
                        target: "runtime.operation",
                        "boot={} app={} target_op={op} event=cancel_outside_window highest_seen={} pending_cancels={}",
                        self.global.boot,
                        record.id(),
                        adm.highest_seen(),
                        adm.pending_cancel_count()
                    );
                    None
                }
            }
        };
        if let Some(s) = target_shard
            && s < self.shards.len()
        {
            let mut shard = self.shards[s].lock();
            let now_mono = self.global.mono_now();
            if let Some(term) = shard.calls.cancel_by_caller_op(
                SessionId(record.id()),
                op,
                deadline_elapsed,
                now_mono,
            ) && let Some(res) = shard.release_call_resources(&self.global, &term.record, true)
            {
                shard.finish_call(
                    &self.global,
                    &term.record,
                    &res,
                    Err(if deadline_elapsed {
                        GlobalState::err(ErrorCode::Timeout, "SDK wait deadline elapsed")
                    } else {
                        GlobalState::err(
                            ErrorCode::Cancelled,
                            "cancelled wait; remote execution may continue",
                        )
                    }),
                    "cancel",
                );
            }
        }
        Ok(Some(Reply::Accepted))
    }

    fn execute_session_only_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Self::validate_command_identifiers(&c)?;
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        let reply = match c {
            Command::RequireServiceTokens => {
                if !record.is_alive() {
                    return Err(GlobalState::err(
                        ErrorCode::Disconnected,
                        "application unavailable",
                    ));
                }
                record.require_service_tokens.store(true, Ordering::Release);
                Reply::Accepted
            }
            Command::CallbackObservation { token, state } => {
                let mut outstanding = record.callback_probes.lock();
                let i = outstanding
                    .iter()
                    .position(|&t| t == token)
                    .ok_or_else(|| {
                        GlobalState::err(
                            ErrorCode::StaleHandle,
                            "callback observation not requested",
                        )
                    })?;
                outstanding.remove(i);
                log::info!(
                    target: "runtime.callback",
                    "boot={} trace_id={token} handler_session={} observation={state:?}",
                    self.global.boot,
                    record.id()
                );
                Reply::Accepted
            }
            Command::Attach { .. } | Command::BindData { .. } => {
                return Err(GlobalState::err(ErrorCode::Conflict, "already attached"));
            }
            Command::TraceRequests { .. } | Command::FlightEvents { .. } => {
                return Err(GlobalState::err(
                    ErrorCode::NotOwner,
                    "diagnostic query requires observer connection",
                ));
            }
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. }
            | Command::SetLogFilter { .. } => {
                return Err(GlobalState::err(
                    ErrorCode::NotOwner,
                    "administrative command requires privileged control channel",
                ));
            }
            Command::Snapshot => {
                let Some(_permit) = self.try_acquire_app_snapshot_permit() else {
                    return Err(GlobalState::err_resource(
                        ResourceReason::ItemsExhausted,
                        "status busy",
                    ));
                };
                Reply::Snapshot {
                    value: self.capture_snapshot()?.into_value(),
                }
            }
            _ => unreachable!("non-session command dispatched to execute_session_only_command"),
        };
        Ok(Some(reply))
    }

    fn execute_forged_handle_command(
        &self,
        record: &Arc<SessionRecord>,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.global.is_stopping() {
            return Err(GlobalState::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Self::validate_command_identifiers(&c)?;
        self.global
            .authorize_session_only(record, operation, &c, context)?;
        validate_declared_interface(record, &c)?;
        if !self.remote_proxy_interest_current(record, &c) {
            return Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        if context
            .deadline
            .is_some_and(|deadline| deadline <= self.global.now())
        {
            return Err(GlobalState::err(
                ErrorCode::Timeout,
                "deadline elapsed before dispatch",
            ));
        }
        match c {
            Command::CallWithToken { .. } | Command::SubscribeWithToken { .. } => Err(
                GlobalState::err(ErrorCode::AlreadyReleased, "service token released"),
            ),
            Command::Release { .. } => Err(GlobalState::err(
                ErrorCode::AlreadyReleased,
                "resource released",
            )),
            Command::Publish { .. } => Err(GlobalState::err(ErrorCode::StaleHandle, "publisher")),
            Command::PublishRemaining { handle, .. } => {
                let err = GlobalState::err(ErrorCode::StaleHandle, "publisher");
                self.global.record_publish_remaining_rejected(
                    MAX_REACTORS,
                    record.id(),
                    handle,
                    &err,
                );
                Err(err)
            }
            Command::UpdateField { payload, .. } => {
                let _ = self.global.retain_payload(record, payload)?;
                Err(GlobalState::err(ErrorCode::StaleHandle, "field"))
            }
            Command::Reply {
                message_type: msg_type,
                return_code: rc,
                ..
            } => {
                let _ = check_reply_header(msg_type, rc)?;
                Err(GlobalState::err(
                    ErrorCode::StaleHandle,
                    "completed/FF request",
                ))
            }
            Command::DirectAttachAck { key, generation } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} gen={generation} event=forged_attach_ack_ignored",
                    self.global.boot,
                    record.id(),
                    key.grant_id
                );
                Ok(None)
            }
            Command::DirectDetach {
                key, generation, ..
            } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} gen={generation} event=forged_detach_ignored",
                    self.global.boot,
                    record.id(),
                    key.grant_id
                );
                Ok(Some(Reply::Accepted))
            }
            _ => unreachable!("non-handle command routed to forged handle handler"),
        }
    }

    #[cfg(test)]
    pub(crate) fn execute(
        &self,
        app: u64,
        operation: u64,
        c: Command,
    ) -> Result<Option<Reply>, Error> {
        let session = self
            .global
            .session_by_id(app)
            .ok_or_else(|| GlobalState::err(ErrorCode::Disconnected, "application unavailable"))?;
        let mut context = self.make_operation_context(&session.0, &c, None);
        let classification = classify_command(&c, self.shards.len());
        match classification {
            CommandTarget::Close => {
                self.global
                    .authorize_session_only(&session.0, operation, &c, &context)?;
                self.result(&session, operation, Ok(Reply::Accepted));
                self.disconnect(&session);
                Ok(None)
            }
            CommandTarget::Cancel => {
                self.execute_cancel_command(&session.0, operation, c, &context)
            }
            CommandTarget::SessionOnly => {
                self.execute_session_only_command(&session.0, operation, c, &context)
            }
            CommandTarget::ForgedHandle => {
                self.execute_forged_handle_command(&session.0, operation, c, &context)
            }
            CommandTarget::Shard(s) => {
                let is_call = matches!(c, Command::Call { .. } | Command::CallWithToken { .. });
                if is_call {
                    let mut adm = session.0.admission.lock();
                    context.cancel_epoch0 = session.0.cancel_epoch.load(Ordering::Acquire);
                    adm.record_in_flight_call(operation, s as u8);
                }
                let mut attachments = Vec::new();
                let res = {
                    let mut shard = self.shards[s].lock();
                    context.request.trace_id = shard.next_id();
                    let res = shard.execute_context(
                        &self.global,
                        &session.0,
                        operation,
                        c,
                        &context,
                        &mut attachments,
                    );
                    if is_call && !matches!(res, Ok(None)) {
                        session.0.admission.lock().remove_in_flight(operation);
                    }
                    res
                };
                for plan in attachments {
                    let pair = plan.socket_pair();
                    self.finish_direct_attachment(plan, pair);
                }
                res
            }
        }
    }
}

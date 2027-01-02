//! Per-shard centralized call admission, target resolution, E2E prefix validation,
//! and pending-call commit/forwarding.

use super::{
    CallSite, OperationContext, PendingCallResources, PreparedCallQuota, check_reply_header,
    checked_pending_call_total_bytes, origin_dynamic_bytes,
};
use crate::file_diagnostics::DispatchProgress;
use crate::global::{AppRole, GlobalState, PendingCallPermit, SessionRecord};
use crate::registry::{
    as_service_ref, from_proto_service, map_service_error, session_member_e2e, to_proto_service,
};
use crate::shard::{DomainShard, RetainedFieldPayload};

use someipx_ipc::*;
use someipx_observability::resource::{RESOURCE_TARGET, ResourceReason};
use someipx_protocol::call::{
    CallMode, CallSlotState, CentralizedCallRecord, CompleteReplyOutcome, SendGate, TerminalKind,
};
use someipx_protocol::id::{DomainServiceKey as ProtoServiceKey, HandleId, SessionId};
use someipx_protocol::service::{
    FieldGetterDecision, FieldSetterCommit, MethodTargetDecision, ServiceError, ServiceRef,
};
use someipx_protocol::time::FineMonoTime;
use someipx_wire::protocol::{message_type, return_code};
use std::sync::{Arc, atomic::Ordering};

enum ResolvedCallTarget {
    CachedField(Payload),
    Handler {
        handler: Arc<SessionRecord>,
        field: Option<u64>,
        handler_handle: u64,
        field_e2e: bool,
    },
}

impl DomainShard {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn exec_call(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        access: Option<u64>,
        context: &mut OperationContext,
        service: ServiceKey,
        method: u16,
        payload: Payload,
        fire_and_forget: bool,
        wire_prefix: Option<[u8; 8]>,
    ) -> Result<Option<Reply>, Error> {
        let app = caller.id();
        // Include persistent call metadata (both cloned domain strings and
        // local origin name) plus request payload bytes in BOTH per-session
        // and global centralized memory quotas with checked arithmetic.
        let origin_app_len = origin_dynamic_bytes(&context.request.origin);
        let Some(charged_bytes) =
            checked_pending_call_total_bytes(service.domain.len(), origin_app_len, payload.len())
        else {
            self.calls_lease.reject_overflow(
                &global.calls_quota,
                format_args!(
                    "boot={} session={app} operation={operation} app={} stage=call_admission_overflow",
                    global.boot, caller.name
                ),
            );
            context.failed_call_service = Some(service);
            return Err(GlobalState::err_resource(
                ResourceReason::SingleItemTooLarge,
                "centralized pending call byte budget",
            ));
        };
        let (session_call, session_memory) =
            match Self::reserve_session_call_quota(global, caller, operation, charged_bytes) {
                Ok(pair) => pair,
                Err(err) => {
                    context.failed_call_service = Some(service);
                    return Err(err);
                }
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
            context.failed_call_service = Some(service);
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
        res
    }

    fn reserve_session_call_quota(
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        charged_bytes: usize,
    ) -> Result<(Option<PendingCallPermit>, Option<someipx_wire::Reservation>), Error> {
        if caller.role != AppRole::Local {
            return Ok((None, None));
        }
        let app = caller.id();
        let call_permit = match caller.try_acquire_pending_call() {
            Ok(permit) => {
                if caller.call_rejections.has_active() {
                    caller.call_rejections.record_recovery(
                        ResourceReason::ItemsExhausted,
                        RESOURCE_TARGET,
                        format_args!(""),
                    );
                }
                permit
            }
            Err((used, limit)) => {
                caller.call_rejections.record_rejection(
                    ResourceReason::ItemsExhausted,
                    RESOURCE_TARGET,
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
                Ok((Some(call_permit), Some(reservation)))
            }
            Err(rej) => {
                drop(call_permit);
                let reason = if rej.requested > rej.limit {
                    ResourceReason::SingleItemTooLarge
                } else {
                    ResourceReason::BytesExhausted
                };
                caller.call_rejections.record_rejection(
                    reason,
                    RESOURCE_TARGET,
                    format_args!(
                        "boot={} session={app} operation={operation} app={} stage=session_call_memory used={} limit={} requested={}",
                        global.boot, caller.name, rej.used, rej.limit, rej.requested
                    ),
                );
                Err(GlobalState::err_resource(
                    reason,
                    "per-session centralized memory limit",
                ))
            }
        }
    }

    fn resolve_call_target(
        &mut self,
        sref: ServiceRef<'_>,
        method: u16,
        fire_and_forget: bool,
        payload_empty: bool,
        token: u64,
    ) -> Result<ResolvedCallTarget, Error> {
        if !self.registry.local_available(sref) && !self.registry.remote_available(sref) {
            return Err(GlobalState::err(
                ErrorCode::Unavailable,
                "service unavailable",
            ));
        }
        let target_decision = self
            .registry
            .resolve_method_target(sref, method, fire_and_forget, payload_empty, token)
            .map_err(|err| match err {
                ServiceError::ServiceUnavailable => {
                    GlobalState::err(ErrorCode::Unavailable, "no method handler")
                }
                other => map_service_error(other),
            })?;
        match target_decision {
            MethodTargetDecision::Method { handle, .. } => {
                let handler = Arc::clone(
                    &self
                        .registry
                        .meta(handle)
                        .ok_or_else(|| {
                            GlobalState::err(ErrorCode::Unavailable, "no method handler")
                        })?
                        .owner,
                );
                Ok(ResolvedCallTarget::Handler {
                    handler,
                    field: None,
                    handler_handle: handle.raw(),
                    field_e2e: false,
                })
            }
            MethodTargetDecision::FieldGetter(FieldGetterDecision::ReturnCached {
                field_handle,
            }) => {
                let value = self
                    .registry
                    .meta(field_handle)
                    .and_then(|m| m.field_payload.as_deref())
                    .and_then(|p| p.value.clone())
                    .ok_or_else(|| {
                        GlobalState::err(ErrorCode::Unavailable, "field uninitialized")
                    })?;
                Ok(ResolvedCallTarget::CachedField(value))
            }
            MethodTargetDecision::FieldGetter(FieldGetterDecision::RouteToE2eProvider {
                field_handle,
                ..
            }) => {
                let handler = Arc::clone(
                    &self
                        .registry
                        .meta(field_handle)
                        .ok_or_else(|| {
                            GlobalState::err(ErrorCode::Unavailable, "no method handler")
                        })?
                        .owner,
                );
                Ok(ResolvedCallTarget::Handler {
                    handler,
                    field: None,
                    handler_handle: field_handle.raw(),
                    field_e2e: true,
                })
            }
            MethodTargetDecision::FieldSetter(start) => {
                let Some(meta) = self.registry.meta(start.field_handle) else {
                    self.registry.abort_field_setter(start.field_handle, token);
                    return Err(GlobalState::err(
                        ErrorCode::Unavailable,
                        "no method handler",
                    ));
                };
                let handler = Arc::clone(&meta.owner);
                Ok(ResolvedCallTarget::Handler {
                    handler,
                    field: Some(start.field_handle.raw()),
                    handler_handle: start.field_handle.raw(),
                    field_e2e: start.field_e2e,
                })
            }
        }
    }

    fn validate_call_wire_prefix(
        caller: &SessionRecord,
        handler: &SessionRecord,
        service: &ServiceKey,
        method: u16,
        is_remote: bool,
        origin: &RequestOrigin,
        wire_prefix: Option<[u8; 8]>,
    ) -> Result<(), Error> {
        // Fast path: neither participant declares any E2E profile.
        if !caller.has_any_e2e && (is_remote || !handler.has_any_e2e) {
            if wire_prefix.is_some() {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix is only allowed for Ordinary Profile E2E calls",
                ));
            }
            return Ok(());
        }
        let is_network_inbound = matches!(origin, someipx_ipc::RequestOrigin::Network { .. });
        let caller_e2e = session_member_e2e(caller, service, method, true);
        let provider_e2e = (!is_remote)
            .then(|| session_member_e2e(handler, service, method, false))
            .flatten();
        let is_ordinary = caller_e2e
            .or(provider_e2e)
            .is_some_and(|c| !c.protection.profile.method());
        if !is_ordinary {
            if wire_prefix.is_some() {
                return Err(GlobalState::err(
                    ErrorCode::InvalidMessage,
                    "wire_prefix is only allowed for Ordinary Profile E2E calls",
                ));
            }
            return Ok(());
        }
        let Some(prefix) = wire_prefix else {
            return Err(GlobalState::err(
                ErrorCode::InvalidMessage,
                "Ordinary Profile E2E call requires wire_prefix",
            ));
        };
        if is_network_inbound {
            return Ok(());
        }
        let got_client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
        let expected_client_id = {
            let leases = caller.e2e_client_ids.read();
            if is_remote {
                leases
                    .get(&service.domain)
                    .map(|l| l.value)
                    .ok_or_else(|| {
                        GlobalState::err(
                            ErrorCode::InvalidConfig,
                            "missing E2E Client ID lease for remote domain",
                        )
                    })?
            } else {
                leases
                    .get(&service.domain)
                    .map(|l| l.value)
                    .unwrap_or(caller.local_client_id)
            }
        };
        if got_client_id != expected_client_id {
            return Err(GlobalState::err(
                ErrorCode::InvalidMessage,
                "wire_prefix client_id does not match caller lease",
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_pending_call(
        &mut self,
        caller: &Arc<SessionRecord>,
        handler: &Arc<SessionRecord>,
        operation: u64,
        access: Option<u64>,
        context: &OperationContext,
        call_quota: &mut Option<PreparedCallQuota>,
        session_memory: Option<someipx_wire::Reservation>,
        session_call: Option<PendingCallPermit>,
        proto_svc: ProtoServiceKey,
        service: &ServiceKey,
        method: u16,
        handler_handle: u64,
        field: Option<u64>,
        field_e2e: bool,
        is_remote: bool,
        wait_send: bool,
    ) {
        let token = context.request.trace_id;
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
                handler: Arc::clone(handler),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_call_with_budget(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        operation: u64,
        access: Option<u64>,
        context: &mut OperationContext,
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
        if let Err(err) = caller.mark_shard_touched(shard_idx) {
            context.failed_call_service = Some(service);
            return Err(err);
        }
        let token = context.request.trace_id;
        let (handler, field, handler_handle, field_e2e) = match self.resolve_call_target(
            as_service_ref(&service),
            method,
            fire_and_forget,
            payload.is_empty(),
            token,
        ) {
            Ok(ResolvedCallTarget::CachedField(value)) => {
                context.failed_call_service = Some(service);
                return Ok(Some(Reply::Response {
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: value,
                    wire_prefix: None,
                }));
            }
            Ok(ResolvedCallTarget::Handler {
                handler,
                field,
                handler_handle,
                field_e2e,
            }) => (handler, field, handler_handle, field_e2e),
            Err(err) => {
                context.failed_call_service = Some(service);
                return Err(err);
            }
        };
        let abort_setter = |shard: &mut Self| {
            if let Some(fh) = field {
                shard.registry.abort_field_setter(HandleId(fh), token);
            }
        };
        if let Err(err) = handler.mark_shard_touched(shard_idx) {
            abort_setter(self);
            context.failed_call_service = Some(service);
            return Err(err);
        }
        let is_remote = handler.role == AppRole::RemoteProxy;
        if let Err(err) = Self::validate_call_wire_prefix(
            caller,
            &handler,
            &service,
            method,
            is_remote,
            &context.request.origin,
            wire_prefix,
        ) {
            abort_setter(self);
            context.failed_call_service = Some(service);
            return Err(err);
        }
        context
            .dispatch
            .set(DispatchProgress::selected(handler.id(), handler_handle));
        if (self.domain_effectively_offline(&service.domain)
            || self.registry.discovery_flag(as_service_ref(&service)) == Some(false))
            && is_remote
        {
            abort_setter(self);
            context.failed_call_service = Some(service);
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
                context.failed_call_service = Some(service);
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
            let proto_svc = to_proto_service(&service);
            self.commit_pending_call(
                caller,
                &handler,
                operation,
                access,
                context,
                call_quota,
                session_memory,
                session_call,
                proto_svc,
                &service,
                method,
                handler_handle,
                field,
                field_e2e,
                is_remote,
                wait_send,
            );
        }
        // Move `context.request` into `Event::Invocation` without cloning; if
        // delivery fails, recover `request` and `service` from the returned message.
        let invocation_ctx = std::mem::take(&mut context.request);
        let delivery = global.try_send_to_recover(
            shard_idx,
            &handler,
            ServerMessage::Event(Event::Invocation {
                timing_ns: sampled.then_some(0),
                context: Box::new(invocation_ctx),
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            }),
        );
        if let Err((error, returned)) = delivery {
            if let Some(msg) = returned
                && let ServerMessage::Event(Event::Invocation {
                    context: req_ctx,
                    service,
                    ..
                }) = *msg
            {
                context.request = *req_ctx;
                context.failed_call_service = Some(service);
            }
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn exec_reply(
        &mut self,
        global: &GlobalState,
        caller: &Arc<SessionRecord>,
        confirm: bool,
        sdk_failure: Option<SdkReplyFailure>,
        timing: Option<ReplyTiming>,
        token: u64,
        msg_type: u8,
        rc: u8,
        payload: Payload,
        wire_prefix: Option<[u8; 8]>,
    ) -> Result<Option<Reply>, Error> {
        let app = caller.id();
        let reply_kind = check_reply_header(msg_type, rc)?;
        let now_mono = global.mono_now();
        match self
            .calls
            .complete_reply_or_check_field(token, SessionId(app), reply_kind, now_mono)
        {
            CompleteReplyOutcome::NotFound => Err(GlobalState::err(
                ErrorCode::StaleHandle,
                "completed/FF request",
            )),
            CompleteReplyOutcome::FireAndForgetHasNoReply => Err(GlobalState::err(
                ErrorCode::InvalidMessage,
                "FF has no business reply",
            )),
            CompleteReplyOutcome::WrongHandler => {
                Err(GlobalState::err(ErrorCode::NotOwner, "request handler"))
            }
            CompleteReplyOutcome::Completed(mut term) => {
                if let Some(s) = timing {
                    global.request_trace.sdk_reply(token, s);
                }
                self.release_call_resources(global, &term.record, &mut term.meta, false);
                term.meta.site.progress.last_confirmed = "handler_reply";
                if rc != return_code::OK {
                    term.meta.site.progress.sdk_failure = sdk_failure;
                }
                if term.terminal == TerminalKind::Timeout {
                    self.finish_call(
                        global,
                        &term.record,
                        &term.meta,
                        Err(GlobalState::err(ErrorCode::Timeout, "late reply")),
                        "reply",
                    );
                    return Err(GlobalState::err(ErrorCode::StaleHandle, "late reply"));
                }
                self.finish_call(
                    global,
                    &term.record,
                    &term.meta,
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
                Ok(Some(Reply::Accepted))
            }
            CompleteReplyOutcome::NeedsFieldCommit {
                field_handle,
                field_e2e,
                timed_out,
            } => {
                if let Some(s) = timing {
                    global.request_trace.sdk_reply(token, s);
                }
                let mut cached = None;
                let payload = if !timed_out && rc == 0 && !field_e2e {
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
                let commit_decision = self.registry.complete_field_setter(
                    field_handle,
                    token,
                    SessionId(app),
                    rc,
                    timed_out,
                );
                let mut term = self
                    .calls
                    .complete_reply(token, SessionId(app), reply_kind, now_mono)
                    .expect("validated reply must complete call");
                self.release_call_resources(global, &term.record, &mut term.meta, false);
                term.meta.site.progress.last_confirmed = "handler_reply";
                if rc != return_code::OK {
                    term.meta.site.progress.sdk_failure = sdk_failure;
                }
                if term.terminal == TerminalKind::Timeout {
                    self.finish_call(
                        global,
                        &term.record,
                        &term.meta,
                        Err(GlobalState::err(ErrorCode::Timeout, "late reply")),
                        "reply",
                    );
                    return Err(GlobalState::err(ErrorCode::StaleHandle, "late reply"));
                }
                match commit_decision {
                    FieldSetterCommit::CommitAndNotify {
                        service, notifier, ..
                    } => {
                        let value = cached.clone().unwrap();
                        if let Some(meta) = self.registry.meta_mut(field_handle) {
                            meta.field_payload = Some(Box::new(RetainedFieldPayload {
                                value: Some(value.clone()),
                                wire_prefix: None,
                            }));
                        }
                        self.publish(
                            global,
                            field_handle.raw(),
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
                        if let Some(meta) = self.registry.meta_mut(field_handle) {
                            meta.field_payload = Some(Box::new(RetainedFieldPayload {
                                value: cached.clone(),
                                wire_prefix: None,
                            }));
                        }
                    }
                    FieldSetterCommit::DoNotCommit => {}
                }
                self.finish_call(
                    global,
                    &term.record,
                    &term.meta,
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
                Ok(Some(Reply::Accepted))
            }
        }
    }
}

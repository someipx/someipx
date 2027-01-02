//! Runtime-level call callbacks, deadline expiry, and single-clock operation
//! context construction.

use super::{CallSite, OperationContext, check_reply_header};
#[cfg(test)]
use super::{CommandTarget, classify_command};
use crate::Runtime;
use crate::file_diagnostics::{self, CommandIdentity, FailureDetails, SubscriptionFailure};
use crate::global::{AppRole, GlobalState, SessionHandle, SessionRecord};
use crate::limits::MAX_REACTORS;
use crate::registry::{as_service_ref, from_proto_service, validate_declared_interface};
use crate::shard::decode_shard_id;

use someipx_ipc::*;
use someipx_observability::resource::ResourceReason;
use someipx_protocol::call::CancelRecordDecision;
use someipx_protocol::id::{HandleId, RemoteInterestPeriod, SessionId};
use someipx_protocol::service::RegistrationKind;
use someipx_protocol::time::MonoDuration;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};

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

    pub fn record_subscription_failure(&self, failure: SubscriptionFailure) {
        self.global
            .record_failure_on_shard(MAX_REACTORS, FailureDetails::Subscription(failure));
    }

    pub fn outbound_identity(&self, token: u64, origin: RequestOrigin) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(res) = self.shards[s].lock().calls.get_meta_mut(token)
        {
            res.site.outbound = Some(origin);
            res.site.progress.last_confirmed = "wire_id_assigned";
        }
    }

    pub fn outbound_dispatched(&self, token: u64, origin: RequestOrigin, written: bool) {
        if let Some(s) = decode_shard_id(token, self.shards.len())
            && let Some(res) = self.shards[s].lock().calls.get_meta_mut(token)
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
            && let Some(res) = self.shards[s].lock().calls.get_meta_mut(token)
        {
            res.site.progress.last_confirmed = "transport_write_complete";
        }
    }

    /// Expire timed-out calls and unacked direct FDs on a single shard.
    /// Skips locking the shard and sampling the clock when the shard has no
    /// pending deadlines or uncovered remote interests.
    pub fn expire_shard(&self, shard_index: usize) {
        if shard_index < self.shards.len()
            && self.shards[shard_index]
                .has_pending_deadlines
                .load(Ordering::Acquire)
        {
            self.expire_shard_at(shard_index, self.global.now());
        }
    }

    pub(crate) fn expire_shard_at(&self, shard_index: usize, now: Instant) {
        if shard_index < self.shards.len()
            && self.shards[shard_index]
                .has_pending_deadlines
                .load(Ordering::Acquire)
        {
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

    pub(super) fn log_operation_failure(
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
        let reason = file_diagnostics::error_reason(error).unwrap_or("unspecified");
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

    /// Construct operation context using at most ONE monotonic clock read and
    /// zero `SystemTime::now()` syscalls.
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
        let (deadline, deadline_mono, deadline_local, deadline_unix_ms) =
            if let Some(timeout) = timeout_ms {
                let dur = Duration::from_millis(timeout);
                let now = self.global.now();
                let mono = self.global.mono_from_instant(now);
                let local = LocalDeadline::from_timeout(dur);
                let unix_ms = local.map_or_else(
                    || {
                        (std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis()
                            .min(u64::MAX as u128) as u64)
                            .saturating_add(timeout)
                    },
                    |d| d.advisory_unix_ms_unchecked(),
                );
                (
                    now.checked_add(dur),
                    Some(mono.saturating_add(MonoDuration::saturating_from_millis(timeout))),
                    local,
                    unix_ms,
                )
            } else {
                (None, None, None, 0)
            };
        OperationContext {
            dispatch: Default::default(),
            sampled: false,
            local_received: None,
            request: RequestContext {
                origin: origin.unwrap_or_else(|| RequestOrigin::Local {
                    application: if needs_origin {
                        session.name.to_string()
                    } else {
                        String::new()
                    },
                    session_id: session.id(),
                }),
                daemon_boot: self.global.boot,
                trace_id: 0,
                deadline_local,
                deadline_unix_ms,
            },
            deadline,
            deadline_mono,
            timeout_is_zero: timeout_ms == Some(0),
            crossed_mailbox: false,
            cancel_epoch0: 0,
            failed_call_service: None,
        }
    }

    pub(super) fn unsharded_call_site(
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

    pub(super) fn remote_proxy_interest_current(
        &self,
        session: &SessionRecord,
        c: &Command,
    ) -> bool {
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
        shard.registry.service_interest(as_service_ref(svc)) == Some(RemoteInterestPeriod(period))
    }

    pub(super) fn execute_cancel_command(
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
            if let Some(mut term) = shard.calls.cancel_by_caller_op(
                SessionId(record.id()),
                op,
                deadline_elapsed,
                now_mono,
            ) {
                shard.release_call_resources(&self.global, &term.record, &mut term.meta, true);
                shard.finish_call(
                    &self.global,
                    &term.record,
                    &term.meta,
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

    pub(super) fn execute_session_only_command(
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

    pub(super) fn execute_forged_handle_command(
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
            Command::DirectAttachAck { key } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} event=forged_attach_ack_ignored",
                    self.global.boot,
                    record.id(),
                    key.grant_id
                );
                Ok(None)
            }
            Command::DirectDetach { key, .. } => {
                log::debug!(
                    target: "runtime.direct",
                    "boot={} app={} grant={} event=forged_detach_ignored",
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
                let mut shard = self.shards[s].lock();
                context.request.trace_id = shard.next_id();
                let res =
                    shard.execute_context(&self.global, &session.0, operation, c, &mut context);
                if is_call && !matches!(res, Ok(None)) {
                    session.0.admission.lock().remove_in_flight(operation);
                }
                res
            }
        }
    }
}

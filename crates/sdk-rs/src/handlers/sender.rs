//! Deferred/inline response delivery and Field setter commit coordination.
use super::super::{
    Client, Command, Error, ErrorCode, MethodResponse, Payload, RequestHandler, ReturnCode, err,
};
use super::CallbackObservation;
use someipx_ipc::protocol::{message_type, return_code};
use someipx_protocol::field::FieldCommitToken;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

pub(in crate::engine::application) enum ReplyTarget {
    Centralized {
        client: Arc<Client>,
        token: u64,
    },
    #[cfg(unix)]
    Direct(super::super::direct::DirectReplyTarget),
}

/// Move to a business worker for delayed completion. Dropping an unanswered RR
/// sends E_NOT_OK. The daemon rejects replies after timeout/cancel/withdrawal.
/// Not Clone: a request can be completed only once.
pub struct ResponseSender {
    pub(in crate::engine::application) reply_protection:
        Option<Box<super::super::e2e::ReplyProtection>>,
    pub(in crate::engine::application) field_commit: Option<Box<super::super::e2e::FieldReplyInfo>>,
    pub(in crate::engine::application) e2e_owner: Option<std::sync::Weak<super::super::Inner>>,
    pub(in crate::engine::application) observation: Option<CallbackObservation>,
    pub(in crate::engine::application) timing: Option<someipx_ipc::ReplyTiming>,
    pub(in crate::engine::application) control_timeout: Duration,
    pub(in crate::engine::application) target: Option<ReplyTarget>,
    pub(in crate::engine::application) _handler: Option<RequestHandler>,
    pub(in crate::engine::application) _budget: Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )>,
}

type ProtectedWireReply = (u8, u8, Option<[u8; 8]>, Payload, bool, Option<Payload>);

fn prepare_field_notification_payload(
    inner: &Arc<super::super::Inner>,
    info: &super::super::e2e::FieldReplyInfo,
    business_value: Payload,
) -> Option<(Option<[u8; 8]>, Payload, bool)> {
    let Some(notifier) = info.notifier else {
        return Some((None, business_value, false));
    };
    let Some(cfg) = info.notifier_e2e.as_ref() else {
        return Some((None, business_value, true));
    };
    match super::super::e2e::prepare_notification(
        &inner.e2e,
        info.service,
        cfg,
        notifier,
        business_value,
    ) {
        Ok((prefix, protected)) => Some((prefix, protected, true)),
        Err(err) => {
            static FIELD_E2E_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FIELD_E2E_RATE.check() {
                someipx_observability::emit(
                    someipx_observability::Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=field_notifier_protect_failed svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{notifier:04x} error={:?}{}",
                        info.service.service_id,
                        info.service.instance_id,
                        info.service.major,
                        err.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            None
        }
    }
}

/// Enqueue a Field update strictly non-blockingly under `field_serial` and
/// update the local pure-business cache only once `UpdateField` is acknowledged.
/// Bound strictly to the captured `FieldCommitToken` (registration incarnation,
/// daemon handle, and monotonic submission sequence): never rebinds an old
/// completion to a newer registration or daemon handle, and skips stale updates
/// superseded by a newer `publish_field` or setter submission.
pub(super) fn commit_field_update(
    inner: &Arc<super::super::Inner>,
    info: &super::super::e2e::FieldReplyInfo,
    token: FieldCommitToken,
    business_value: Payload,
    client: &Arc<Client>,
    control_timeout: Duration,
) -> bool {
    let Some(deadline) = Instant::now().checked_add(control_timeout) else {
        return false;
    };
    let weak = Arc::downgrade(inner);
    let service = info.service;
    let handle = token.daemon_handle.raw();
    let cached_value = business_value.clone();
    let _serial = inner.field_serial.lock();
    if !inner.e2e.lock().should_emit_setter_update(token) {
        return false;
    }
    let Some((notif_prefix, notif_payload, notify)) =
        prepare_field_notification_payload(inner, info, business_value)
    else {
        return false;
    };
    match client.submit_method(
        Command::UpdateField {
            handle,
            payload: notif_payload,
            notify,
            wire_prefix: notif_prefix,
        },
        deadline,
        None,
        Box::new(move |_id, res| match res {
            Ok(_) => {
                if let Some(inner) = weak.upgrade() {
                    inner.e2e.lock().confirm_field_value(token, cached_value);
                }
            }
            Err(error) => {
                static FIELD_COMMIT_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = FIELD_COMMIT_RATE.check() {
                    someipx_observability::warn(
                        "sdk.publish",
                        format_args!(
                            "stage=field_setter_commit svc=0x{:04x} inst=0x{:04x} major={} field={handle} error={:?}{}",
                            service.service_id,
                            service.instance_id,
                            service.major,
                            error.code,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
            }
        }),
    ) {
        Ok(_) => {
            inner.e2e.lock().record_field_submitted(token);
            true
        }
        Err(error) => {
            static FIELD_ENQ_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FIELD_ENQ_RATE.check() {
                someipx_observability::warn(
                    "sdk.publish",
                    format_args!(
                        "stage=field_setter_enqueue svc=0x{:04x} inst=0x{:04x} major={} field={handle} error={:?}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        error.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            false
        }
    }
}

pub(super) fn finalize_confirmed_field_commit(
    inner: &Arc<super::super::Inner>,
    info: &super::super::e2e::FieldReplyInfo,
    token: FieldCommitToken,
    business: Payload,
    reply_client: &Arc<Client>,
    control_timeout: Duration,
) {
    if info.is_e2e_field {
        commit_field_update(inner, info, token, business, reply_client, control_timeout);
    } else {
        inner.e2e.lock().confirm_field_value(token, business);
    }
}

impl ResponseSender {
    fn check_length(&self, response: &MethodResponse) -> Result<(), Error> {
        if let Some(rp) = &self.reply_protection {
            rp.check_explicit_length(response)?;
        }
        Ok(())
    }

    pub(super) fn protect_reply(&self, response: MethodResponse) -> ProtectedWireReply {
        if let Some(rp) = &self.reply_protection {
            let p = rp.protect(response);
            (
                p.message_type,
                p.return_code,
                p.wire_prefix,
                p.payload,
                p.commit_field,
                p.business_value,
            )
        } else {
            let mt = response.message_type();
            let rc = response.wire_return_code();
            let commit = mt == message_type::RESPONSE && rc == return_code::OK;
            // Non-E2E Setter paired with an E2E Notifier must still check Notifier bounds.
            if commit
                && let Some(field) = self.field_commit.as_ref()
                && let Some(n_cfg) = field.notifier_e2e.as_ref()
                && n_cfg
                    .protection
                    .validate_business_length(response.payload.len())
                    .is_err()
            {
                static SETTER_NOTIF_E2E_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = SETTER_NOTIF_E2E_RATE.check() {
                    someipx_observability::warn(
                        "sdk.e2e",
                        format_args!(
                            "event=setter_notifier_length_rejected svc=0x{:04x} inst=0x{:04x} major={} payload_len={} action=reply_e2e_not_available{}",
                            field.service.service_id,
                            field.service.instance_id,
                            field.service.major,
                            response.payload.len(),
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                return (
                    message_type::ERROR,
                    return_code::E2E_NOT_AVAILABLE,
                    None,
                    Payload::new(),
                    false,
                    None,
                );
            }
            let business = commit.then(|| response.payload.clone());
            (mt, rc, None, response.payload, commit, business)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn reply_command(
        &self,
        confirm: bool,
        sdk_failure: Option<someipx_ipc::SdkReplyFailure>,
        token: u64,
        message_type: u8,
        return_code: u8,
        payload: Payload,
        wire_prefix: Option<[u8; 8]>,
    ) -> Command {
        Command::Reply {
            confirm,
            sdk_failure,
            timing: self.timing,
            token,
            message_type,
            return_code,
            payload,
            wire_prefix,
        }
    }

    /// Submit a confirmed centralized `Command::Reply`, allocating a
    /// registration-bound `FieldCommitToken` under `field_serial` when this
    /// reply commits a Field setter update.
    #[allow(clippy::too_many_arguments)]
    fn submit_centralized_confirmed_reply(
        &self,
        client: &Arc<Client>,
        token: u64,
        msg_type: u8,
        rc: u8,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        info: Option<&super::super::e2e::FieldReplyInfo>,
        owner: Option<&Arc<super::super::Inner>>,
    ) -> Result<(Option<FieldCommitToken>, super::super::super::Operation), Error> {
        let command = self.reply_command(true, None, token, msg_type, rc, payload, wire_prefix);
        if let (Some(info), Some(inner)) = (info, owner) {
            let _serial = inner.field_serial.lock();
            let commit_token = inner.e2e.lock().begin_field_commit(
                info.service,
                info.accessors,
                info.registration_id,
                info.binding_id,
                info.handle,
            );
            let op = client.submit(command)?;
            if !info.is_e2e_field
                && let Some(ct) = commit_token
            {
                inner.e2e.lock().record_field_submitted(ct);
            }
            Ok((commit_token, op))
        } else {
            Ok((None, client.submit(command)?))
        }
    }

    /// Complete a reply and await local acknowledgement. The SDK reactor owns
    /// the timer; polling this future requires no caller Tokio runtime.
    /// Internal-only return codes are rejected locally with `InvalidMessage`.
    /// Validation or local admission failure leaves this sender available to retry.
    pub async fn respond(&mut self, response: MethodResponse) -> Result<(), Error> {
        response.validate()?;
        self.check_length(&response)?;
        let (msg_type, rc, wire_prefix, payload, commit, business_value) =
            self.protect_reply(response);
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "response already accepted"))?;
        let reactor = match target {
            ReplyTarget::Centralized { client, .. } => client.io_handle()?,
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => direct.io_handle()?,
        };
        let control_timeout = self.control_timeout;
        let task = match target {
            ReplyTarget::Centralized { client, token } => {
                let field_commit = if commit {
                    self.field_commit
                        .clone()
                        .zip(business_value)
                        .zip(self.e2e_owner.clone())
                } else {
                    None
                };
                let owner = field_commit.as_ref().and_then(|(_, weak)| weak.upgrade());
                let (field_token, operation) = self.submit_centralized_confirmed_reply(
                    client,
                    *token,
                    msg_type,
                    rc,
                    wire_prefix,
                    payload,
                    field_commit.as_ref().map(|((info, _), _)| info.as_ref()),
                    owner.as_ref(),
                )?;
                let reply_client = client.clone();
                // Hold the reply target alongside budget/handler until ack so
                // dropping the last external Arc<Client> cannot close IPC early.
                let target = self.target.take();
                self.observation.take();
                let budget = self._budget.take();
                let handler = self._handler.take();
                reactor.spawn(async move {
                    let result = tokio::time::timeout(control_timeout, operation)
                        .await
                        .map_err(|_| {
                            err(ErrorCode::Timeout, "reply acknowledgement deadline elapsed")
                        })?
                        .map(|_| ());
                    if result.is_ok()
                        && let Some(((info, business), weak)) = field_commit
                        && let Some(inner) = weak.upgrade()
                        && let Some(ct) = field_token
                    {
                        finalize_confirmed_field_commit(
                            &inner,
                            &info,
                            ct,
                            business,
                            &reply_client,
                            control_timeout,
                        );
                    }
                    drop((target, budget, handler));
                    result
                })
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => {
                let ack = direct.submit_reply_confirmed(msg_type, rc, wire_prefix, payload)?;
                let target = self.target.take();
                self.observation.take();
                let budget = self._budget.take();
                let handler = self._handler.take();
                reactor.spawn(async move {
                    let result =
                        tokio::time::timeout(control_timeout, ack)
                            .await
                            .map_err(|_| {
                                err(ErrorCode::Timeout, "reply acknowledgement deadline elapsed")
                            })?;
                    drop((target, budget, handler));
                    result
                })
            }
        };
        task.await
            .map_err(|_| err(ErrorCode::Disconnected, "reply task ended"))?
    }

    pub fn expects_response(&self) -> bool {
        self.target.is_some()
    }

    pub fn respond_blocking(&mut self, response: MethodResponse) -> Result<(), Error> {
        response.validate()?;
        self.check_length(&response)?;
        let (msg_type, rc, wire_prefix, payload, commit, business_value) =
            self.protect_reply(response);
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "response already accepted"))?;
        let (result, taken_target) = match target {
            ReplyTarget::Centralized { client, token } => {
                let owner = commit
                    .then(|| self.e2e_owner.as_ref().and_then(|w| w.upgrade()))
                    .flatten();
                let (field_token, operation) = self.submit_centralized_confirmed_reply(
                    client,
                    *token,
                    msg_type,
                    rc,
                    wire_prefix,
                    payload,
                    commit.then_some(self.field_commit.as_deref()).flatten(),
                    owner.as_ref(),
                )?;
                let reply_client = client.clone();
                let taken = self.target.take();
                self.observation.take();
                let result = operation.wait(self.control_timeout).map(|_| ());
                if result.is_ok()
                    && commit
                    && let Some(business) = business_value
                    && let Some(info) = &self.field_commit
                    && let Some(inner) = self.e2e_owner.as_ref().and_then(|w| w.upgrade())
                    && let Some(ct) = field_token
                {
                    finalize_confirmed_field_commit(
                        &inner,
                        info,
                        ct,
                        business,
                        &reply_client,
                        self.control_timeout,
                    );
                }
                (result, taken)
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => {
                let ack = direct.submit_reply_confirmed(msg_type, rc, wire_prefix, payload)?;
                let taken = self.target.take();
                self.observation.take();
                (ack.wait(self.control_timeout), taken)
            }
        };
        drop((taken_target, self._handler.take(), self._budget.take()));
        result
    }

    fn submit_centralized_reply(
        &self,
        client: Arc<Client>,
        token: u64,
        sdk_failure: Option<someipx_ipc::SdkReplyFailure>,
        wire: ProtectedWireReply,
    ) -> Result<(), Error> {
        let (msg_type, rc, wire_prefix, payload, commit, business_value) = wire;
        let field_commit = if commit {
            self.field_commit
                .clone()
                .zip(business_value)
                .zip(self.e2e_owner.clone())
        } else {
            None
        };
        let res = if let Some(((info, business), weak)) = field_commit {
            let deadline = Instant::now()
                .checked_add(self.control_timeout)
                .unwrap_or_else(Instant::now);
            let reply_client = client.clone();
            let control_timeout = self.control_timeout;
            let is_e2e_field = info.is_e2e_field;
            let field_owner = weak.upgrade();
            let _serial = field_owner.as_ref().map(|inner| inner.field_serial.lock());
            let field_token = field_owner.as_ref().and_then(|inner| {
                inner.e2e.lock().begin_field_commit(
                    info.service,
                    info.accessors,
                    info.registration_id,
                    info.binding_id,
                    info.handle,
                )
            });
            let submitted = client.submit_method(
                self.reply_command(true, sdk_failure, token, msg_type, rc, payload, wire_prefix),
                deadline,
                None,
                Box::new(move |_id, result| match result {
                    Ok(_) => {
                        if let Some(inner) = weak.upgrade()
                            && let Some(ct) = field_token
                        {
                            finalize_confirmed_field_commit(
                                &inner,
                                &info,
                                ct,
                                business,
                                &reply_client,
                                control_timeout,
                            );
                        }
                    }
                    Err(error) => {
                        static SETTER_REPLY_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = SETTER_REPLY_RATE.check() {
                            someipx_observability::warn(
                                "sdk.publish",
                                format_args!(
                                    "stage=field_setter_reply_failed svc=0x{:04x} inst=0x{:04x} major={} field={} error={:?}{}",
                                    info.service.service_id,
                                    info.service.instance_id,
                                    info.service.major,
                                    info.handle,
                                    error.code,
                                    someipx_observability::Suppressed(suppressed)
                                ),
                            );
                        }
                    }
                }),
            );
            if submitted.is_ok()
                && !is_e2e_field
                && let (Some(inner), Some(ct)) = (field_owner.as_ref(), field_token)
            {
                inner.e2e.lock().record_field_submitted(ct);
            }
            submitted.map(|_| ())
        } else {
            client
                .enqueue(
                    self.reply_command(
                        false,
                        sdk_failure,
                        token,
                        msg_type,
                        rc,
                        payload,
                        wire_prefix,
                    ),
                    None,
                )
                .map(|_| ())
        };
        res.inspect_err(|error| {
            if error.code == ErrorCode::ResourceExhausted
                && let Err(fallback_err) = client.enqueue(
                    self.reply_command(
                        false,
                        Some(someipx_ipc::SdkReplyFailure::ReplyCapacity),
                        token,
                        message_type::ERROR,
                        return_code::NOT_READY,
                        Payload::new(),
                        None,
                    ),
                    None,
                )
            {
                // A critical control reply cannot be silently discarded.
                client.inner.error(
                    "sdk.reply",
                    format_args!(
                        "stage=reply_capacity_fallback trace_id={token} error={:?} action=disconnect",
                        fallback_err.code
                    ),
                );
                client.inner.fail();
            }
        })
    }

    pub(super) fn submit_response(
        &self,
        target: ReplyTarget,
        sdk_failure: Option<someipx_ipc::SdkReplyFailure>,
        response: MethodResponse,
    ) -> Result<(), Error> {
        let len_invalid = self.check_length(&response).is_err();
        let wire = self.protect_reply(response);
        let sdk_failure = if len_invalid {
            Some(someipx_ipc::SdkReplyFailure::InvalidCallbackReply)
        } else {
            sdk_failure
        };
        match target {
            ReplyTarget::Centralized { client, token } => {
                self.submit_centralized_reply(client, token, sdk_failure, wire)
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => {
                let (msg_type, rc, wire_prefix, payload, _, _) = wire;
                direct
                    .send_reply_unconfirmed(
                        msg_type,
                        rc,
                        sdk_failure.map(|f| f as u8),
                        wire_prefix,
                        payload,
                    )
                    .inspect_err(|error| {
                        if error.code == ErrorCode::ResourceExhausted
                            && direct
                                .send_reply_unconfirmed(
                                    message_type::ERROR,
                                    return_code::NOT_READY,
                                    Some(someipx_ipc::SdkReplyFailure::ReplyCapacity as u8),
                                    None,
                                    Payload::new(),
                                )
                                .is_err()
                        {
                            // Fail only the owning direct peer connection, never the daemon session.
                            direct.fail_connection("direct_reply_capacity_fallback_failed");
                        }
                    })
            }
        }
    }

    pub(in crate::engine::application) fn submit(mut self, response: MethodResponse) {
        // Report the invalid result locally; send only the documented NOT_OK on the wire.
        if response.validate().is_err() {
            self.fallback(someipx_ipc::SdkReplyFailure::InvalidCallbackReply);
            return;
        }
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(target, None, response);
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn reserve_send_budget_for_test(
        &self,
        bytes: u32,
    ) -> tokio::sync::OwnedSemaphorePermit {
        let Some(ReplyTarget::Centralized { client, .. }) = &self.target else {
            panic!("expected centralized reply target");
        };
        client
            .inner
            .data_budget
            .clone()
            .try_acquire_many_owned(bytes)
            .unwrap()
    }

    fn fallback(&mut self, reason: someipx_ipc::SdkReplyFailure) {
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(
                target,
                Some(reason),
                MethodResponse::response(crate::ReturnCode::NotOk, Payload::new()),
            );
        }
    }

    /// Answer a request whose business entry closed while it was queued
    /// (StopOffer, re-Offer or handler change). User code never sees it.
    pub(in crate::engine::application) fn reject_not_ready(mut self) {
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(
                target,
                Some(someipx_ipc::SdkReplyFailure::HandlerMissing),
                MethodResponse::error(ReturnCode::NotReady, Payload::new()),
            );
        }
    }
}

impl Drop for ResponseSender {
    fn drop(&mut self) {
        self.fallback(if std::thread::panicking() {
            someipx_ipc::SdkReplyFailure::CallbackUnwinding
        } else {
            someipx_ipc::SdkReplyFailure::Unanswered
        });
    }
}

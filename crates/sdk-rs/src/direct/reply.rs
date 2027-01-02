//! Single-lock direct reply resolution, E2E verification, result-byte budgeting, and DirectReplyTarget.

use super::*;

impl DirectConnection {
    #[allow(clippy::too_many_arguments)]
    fn deliver_committed_reply(
        self: &Arc<Self>,
        op_id: u64,
        return_code: u8,
        failure_cause: Option<u8>,
        call: PendingDirectCall,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
        reserved_result: Option<Result<BudgetPermit, IncomingLimit>>,
    ) {
        match reserved_result {
            None => {
                call.deliver.commit_reserved(op_id, response, e2e, None);
            }
            Some(Ok(permit)) => {
                call.deliver
                    .commit_reserved(op_id, response, e2e, Some(permit));
                self.maybe_recover_flag(
                    REJ_RESULT_BYTES,
                    ResourceKind::CallbackResultBytes,
                    ResourceCause::BytesExhausted,
                );
                if return_code != 0 || failure_cause.is_some() {
                    static REPLY_CODE_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = REPLY_CODE_RATE.check() {
                        app_log::warn(
                            "sdk.direct",
                            format_args!(
                                "boot={} session={} app={} peer={} grant_id={} operation={} stage=reply_code rc=0x{:02x} fallback={failure_cause:?}{}",
                                self.owner_boot,
                                self.owner_session,
                                self.owner_app,
                                self.grant.peer.application,
                                call.key.grant_id,
                                op_id,
                                return_code,
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                }
            }
            Some(Err(limit)) => {
                call.deliver.commit_budget_exhausted(op_id, e2e, &limit);
                if limit.cause == ResourceCause::BytesExhausted {
                    self.rejected_flags
                        .fetch_or(REJ_RESULT_BYTES, Ordering::Release);
                }
                self.record_rejection(
                    limit.kind,
                    limit.cause,
                    "commit_result_bytes",
                    limit.used,
                    limit.limit,
                    limit.requested,
                );
            }
        }
    }

    /// Resolve one complete incoming direct Reply frame under a single `submit`
    /// lock (matching centralized `SdkWaitTable::complete`), then perform E2E
    /// verification, result-byte reservation, and callback delivery outside locks.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_reply(
        self: &Arc<Self>,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        failure_cause: Option<u8>,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        rejection: Option<ByteBudgetRejection>,
        payload_len: usize,
    ) {
        let resolved = {
            let mut submit = self.submit.lock();
            let now = submit.mono_now();
            match submit.core.resolve_reply(
                op_id,
                message_type,
                return_code,
                rejection.is_some(),
                now,
            ) {
                DirectReplyDecision::Early => {
                    drop(submit);
                    app_log::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} peer={} operation={op_id} stage=early_reply_ignored",
                            self.owner_boot, self.owner_session, self.grant.peer.application
                        ),
                    );
                    return;
                }
                DirectReplyDecision::Missing => return,
                decision => {
                    let Some(call) = submit.pending_deliveries.remove(&op_id) else {
                        return;
                    };
                    let client = submit.client.upgrade();
                    (decision, call, client)
                }
            }
        };
        let (decision, call, client) = resolved;
        if let Some(client) = client {
            client.remove_direct_deadline(call.deadline, op_id);
        }

        match decision {
            DirectReplyDecision::BodyRejected => {
                if let Some(rejection) = rejection {
                    let cause = if rejection.requested > rejection.limit {
                        ResourceCause::SingleItemTooLarge
                    } else {
                        ResourceCause::BytesExhausted
                    };
                    if cause == ResourceCause::BytesExhausted {
                        self.rejected_flags
                            .fetch_or(REJ_RECEIVE_BYTES, Ordering::Release);
                    }
                    self.record_rejection(
                        ResourceKind::DirectReceiveBytes,
                        cause,
                        "receive_reply_bytes",
                        rejection.used as u64,
                        rejection.limit as u64,
                        rejection.requested as u64,
                    );
                    call.deliver
                        .commit_error(op_id, resource_error(cause, "direct receive byte budget"));
                } else {
                    call.deliver.commit_error(
                        op_id,
                        resource_error(ResourceCause::BytesExhausted, "direct receive byte budget"),
                    );
                }
            }
            DirectReplyDecision::Expired { e2e_effect } => {
                if payload_len > 0 {
                    self.maybe_recover_flag(
                        REJ_RECEIVE_BYTES,
                        ResourceKind::DirectReceiveBytes,
                        ResourceCause::BytesExhausted,
                    );
                }
                let timeout = call.timeout_error_with_effect(
                    "application request deadline elapsed; execution may have occurred",
                    e2e_effect,
                );
                call.deliver.commit_error(op_id, timeout);
            }
            DirectReplyDecision::InvalidHeader => {
                if payload_len > 0 {
                    self.maybe_recover_flag(
                        REJ_RECEIVE_BYTES,
                        ResourceKind::DirectReceiveBytes,
                        ResourceCause::BytesExhausted,
                    );
                }
                static BAD_REPLY_TYPE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = BAD_REPLY_TYPE_RATE.check() {
                    app_log::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} grant_id={} operation={op_id} stage=invalid_reply_header message_type=0x{message_type:02x} rc=0x{return_code:02x}{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.grant.peer.application,
                            call.key.grant_id,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                call.deliver.commit_error(
                    op_id,
                    err(ErrorCode::InvalidMessage, "invalid direct reply header"),
                );
            }
            DirectReplyDecision::ReadyToCommit { reply_kind } => {
                if payload_len > 0 {
                    self.maybe_recover_flag(
                        REJ_RECEIVE_BYTES,
                        ResourceKind::DirectReceiveBytes,
                        ResourceCause::BytesExhausted,
                    );
                }
                let (stripped_payload, e2e) = if let Some(boxed) = &call.e2e_check {
                    let (inner, service, check) = boxed.as_ref();
                    let (body, profile) = super::super::e2e::inspect_reply(
                        check,
                        *service,
                        message_type,
                        wire_prefix,
                        payload,
                    );
                    let status = {
                        let mut guard = inner.e2e.lock();
                        super::super::e2e::finish_reply_check(&mut guard, check, *service, profile)
                    };
                    (body, Some(status))
                } else {
                    (payload, None)
                };
                let result_weight = stripped_payload
                    .len()
                    .saturating_add(CALLBACK_PAYLOAD_OVERHEAD);
                let reserved_result = call
                    .deliver
                    .result_pool()
                    .map(|pool| pool.reserve_result_bytes(result_weight));
                let response = MethodResponse {
                    kind: match reply_kind {
                        ReplyKind::Response => ResponseKind::Response,
                        ReplyKind::Error => ResponseKind::Error,
                    },
                    return_code: ReturnCode::from(return_code),
                    payload: stripped_payload,
                };
                self.deliver_committed_reply(
                    op_id,
                    return_code,
                    failure_cause,
                    call,
                    response,
                    e2e,
                    reserved_result,
                );
            }
            DirectReplyDecision::Early | DirectReplyDecision::Missing => unreachable!(),
        }
    }
}

/// Reply capability attached to `handlers::ResponseSender` for direct invocations.
pub(in crate::engine::application) struct DirectReplyTarget {
    pub(super) conn: Arc<DirectConnection>,
    pub(super) key: GrantKey,
    pub(super) operation_id: u64,
    pub(super) deadline: LocalDeadline,
}

impl DirectReplyTarget {
    pub(in crate::engine::application) fn send_reply_unconfirmed(
        &self,
        message_type: u8,
        return_code: u8,
        failure_cause: Option<u8>,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    ) -> Result<(), Error> {
        let mut head_buf = [0u8; 64];
        let head_len = encode_direct_reply_head(
            self.operation_id,
            message_type,
            return_code,
            0,
            failure_cause,
            wire_prefix,
            payload.len(),
            &mut head_buf,
        )
        .map_err(io_error)?;
        let mut submit = self.conn.submit.lock();
        let res = self.conn.send_with_submit_locked(
            &mut submit,
            DirectHead(head_buf, head_len),
            payload,
            QueuedOp::None,
            None,
            false,
            "reply_unconfirmed",
        );
        drop(submit);
        match res {
            Ok(_) => Ok(()),
            Err(e) if matches!(e.code, ErrorCode::Transport | ErrorCode::Disconnected) => {
                self.conn.fail_all("reply_write_error", e.clone());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    /// Deferred direct reply matching AUTOSAR SOME/IP / remote centralized
    /// semantics: validates local connection, session authority, deadline, and
    /// provider slot cancellation, then writes/enqueues the Reply frame once
    /// without a reverse wire ACK round-trip.
    pub(in crate::engine::application) fn send_deferred_reply(
        &self,
        message_type: u8,
        return_code: u8,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    ) -> Result<(), Error> {
        if self.conn.closed.load(Ordering::Acquire)
            || !self.conn.session_authority_gate.load(Ordering::Acquire)
        {
            return Err(DirectConnection::disconnected_err());
        }
        if self.deadline.is_expired() == Some(true) {
            return Err(err(
                ErrorCode::StaleHandle,
                "direct request deadline elapsed",
            ));
        }
        if let Some(provider) = &self.conn.provider
            && !provider
                .lock()
                .core
                .can_send_reply(to_proto_grant_key(self.key), self.operation_id)
        {
            return Err(err(
                ErrorCode::StaleHandle,
                "direct request cancelled or slot closed",
            ));
        }
        self.send_reply_unconfirmed(message_type, return_code, None, wire_prefix, payload)
    }

    pub(in crate::engine::application) fn fail_connection(&self, reason: &str) {
        self.conn.fail_all(
            reason,
            err(
                ErrorCode::Disconnected,
                "direct connection failed while sending critical reply",
            ),
        );
    }
}

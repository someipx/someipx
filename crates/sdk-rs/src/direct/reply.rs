//! Direct reply verification, reserve-before-ACK commit, reply ACK handling, and DirectReplyTarget.

use super::*;

type DirectE2ePrep = (Arc<Inner>, ServiceId, super::super::e2e::PendingReplyCheck);

enum ReplyPhase1 {
    Done(Option<ReplyAckStatus>),
    ImmediateFail {
        decision: DirectClaimedReplyDecision,
        call: PendingDirectCall,
    },
    Prepare {
        e2e_prep: Option<DirectE2ePrep>,
        result_pool: Option<Arc<Callbacks>>,
    },
}

enum ReplyPhase3 {
    AlreadyTerminated(DirectAckStatus),
    Expired {
        call: PendingDirectCall,
        timeout: Error,
        ack: DirectAckStatus,
    },
    Commit {
        call: PendingDirectCall,
        reply_kind: ReplyKind,
        e2e: Option<super::super::E2eStatus>,
    },
}

impl DirectConnection {
    fn send_reply_ack(self: &Arc<Self>, generation: u64, op_id: u64, status: ReplyAckStatus) {
        let _ = self.send_control(&DirectMessage::ReplyAck {
            generation,
            operation_id: op_id,
            status,
        });
    }

    fn handle_reply_phase1(
        &self,
        generation: u64,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        confirm: bool,
        body_rejected: bool,
    ) -> ReplyPhase1 {
        let mut submit = self.submit.lock();
        let now = submit.mono_now();
        match submit.core.inspect_claimed_reply(
            generation,
            op_id,
            message_type,
            return_code,
            body_rejected,
            now,
        ) {
            DirectClaimedReplyDecision::AlreadyTerminated { ack } => {
                ReplyPhase1::Done(confirm.then(|| from_proto_ack_status(ack)))
            }
            DirectClaimedReplyDecision::ReadyToCommit { .. } => {
                let Some(call_ref) = submit.pending_deliveries.get(&op_id) else {
                    let _ = submit.core.complete_claimed_reply(
                        generation,
                        op_id,
                        message_type,
                        return_code,
                        body_rejected,
                        now,
                    );
                    return ReplyPhase1::Done(None);
                };
                let e2e_prep = call_ref
                    .e2e_check
                    .as_ref()
                    .map(|b| (Arc::clone(&b.0), b.1, b.2.clone()));
                let result_pool = call_ref.deliver.result_pool();
                ReplyPhase1::Prepare {
                    e2e_prep,
                    result_pool,
                }
            }
            _ => {
                let decision = submit.core.complete_claimed_reply(
                    generation,
                    op_id,
                    message_type,
                    return_code,
                    body_rejected,
                    now,
                );
                if let DirectClaimedReplyDecision::AlreadyTerminated { ack } = decision {
                    ReplyPhase1::Done(confirm.then(|| from_proto_ack_status(ack)))
                } else if let Some(call) = submit.pending_deliveries.remove(&op_id) {
                    if let Some(client) = submit.client.upgrade() {
                        client.remove_direct_deadline(call.deadline, op_id);
                    }
                    ReplyPhase1::ImmediateFail { decision, call }
                } else {
                    ReplyPhase1::Done(confirm.then_some(ReplyAckStatus::StaleHandle))
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_immediate_reply_failure(
        self: &Arc<Self>,
        generation: u64,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        confirm: bool,
        rejection: Option<ByteBudgetRejection>,
        payload_len: usize,
        decision: DirectClaimedReplyDecision,
        call: PendingDirectCall,
    ) {
        match decision {
            DirectClaimedReplyDecision::BodyRejected { ack } => {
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
                if confirm {
                    self.send_reply_ack(generation, op_id, from_proto_ack_status(ack));
                }
            }
            DirectClaimedReplyDecision::Expired { e2e_effect, ack } => {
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
                if confirm {
                    self.send_reply_ack(generation, op_id, from_proto_ack_status(ack));
                }
            }
            DirectClaimedReplyDecision::InvalidHeader { ack } => {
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
                            "boot={} session={} app={} peer={} grant_id={} generation={generation} operation={op_id} stage=invalid_reply_header message_type=0x{message_type:02x} rc=0x{return_code:02x}{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
                            call.key.grant_id,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                call.deliver.commit_error(
                    op_id,
                    err(ErrorCode::InvalidMessage, "invalid direct reply header"),
                );
                if confirm {
                    self.send_reply_ack(generation, op_id, from_proto_ack_status(ack));
                }
            }
            DirectClaimedReplyDecision::AlreadyTerminated { .. }
            | DirectClaimedReplyDecision::ReadyToCommit { .. } => unreachable!(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_reply_phase3_commit(
        &self,
        generation: u64,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        e2e_prep: Option<&DirectE2ePrep>,
        e2e_profile: Option<someipx_wire::e2e::ProfileCheckStatus>,
    ) -> Option<ReplyPhase3> {
        let mut e2e_guard = e2e_prep.map(|(inner, _, _)| inner.e2e.lock());
        let mut submit = self.submit.lock();
        let now = submit.mono_now();
        match submit.core.complete_claimed_reply(
            generation,
            op_id,
            message_type,
            return_code,
            false,
            now,
        ) {
            DirectClaimedReplyDecision::AlreadyTerminated { ack } => {
                Some(ReplyPhase3::AlreadyTerminated(ack))
            }
            DirectClaimedReplyDecision::Expired { e2e_effect, ack } => {
                let call = submit.pending_deliveries.remove(&op_id)?;
                if let Some(client) = submit.client.upgrade() {
                    client.remove_direct_deadline(call.deadline, op_id);
                }
                let mut timeout = err(
                    ErrorCode::Timeout,
                    "application request deadline elapsed; execution may have occurred",
                );
                if e2e_effect == E2eTimeoutEffect::StepNoNewDataOnce
                    && let (Some(guard), Some((_, _, check))) = (e2e_guard.as_mut(), e2e_prep)
                {
                    timeout.e2e = Some(guard.record_reply_timeout(check));
                }
                Some(ReplyPhase3::Expired { call, timeout, ack })
            }
            DirectClaimedReplyDecision::ReadyToCommit { reply_kind } => {
                let call = submit.pending_deliveries.remove(&op_id)?;
                if let Some(client) = submit.client.upgrade() {
                    client.remove_direct_deadline(call.deadline, op_id);
                }
                let e2e = match (e2e_guard.as_mut(), e2e_prep, e2e_profile) {
                    (Some(guard), Some((_, service, check)), Some(profile)) => Some(
                        super::super::e2e::finish_reply_check(guard, check, *service, profile),
                    ),
                    _ => None,
                };
                Some(ReplyPhase3::Commit {
                    call,
                    reply_kind,
                    e2e,
                })
            }
            DirectClaimedReplyDecision::BodyRejected { ack }
            | DirectClaimedReplyDecision::InvalidHeader { ack } => {
                Some(ReplyPhase3::AlreadyTerminated(ack))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_committed_reply(
        self: &Arc<Self>,
        generation: u64,
        op_id: u64,
        return_code: u8,
        confirm: bool,
        failure_cause: Option<u8>,
        call: PendingDirectCall,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
        reserved_result: Option<Result<tokio::sync::OwnedSemaphorePermit, IncomingLimit>>,
    ) {
        // Commit the already-reserved immutable outcome BEFORE sending
        // `ReplyAckStatus::Accepted`. Never wait for user callback execution.
        match reserved_result {
            None => {
                call.deliver.commit_reserved(op_id, response, e2e, None);
                if confirm {
                    self.send_reply_ack(generation, op_id, ReplyAckStatus::Accepted);
                }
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
                                "boot={} session={} app={} peer={} grant_id={} generation={} operation={} stage=reply_code rc=0x{:02x} fallback={failure_cause:?}{}",
                                self.owner_boot,
                                self.owner_session,
                                self.owner_app,
                                self.peer_app,
                                call.key.grant_id,
                                generation,
                                op_id,
                                return_code,
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                }
                if confirm
                    && let Err(e) = self.send_control(&DirectMessage::ReplyAck {
                        generation,
                        operation_id: op_id,
                        status: ReplyAckStatus::Accepted,
                    })
                {
                    static REPLY_ACK_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = REPLY_ACK_RATE.check() {
                        app_log::warn(
                            "sdk.direct",
                            format_args!(
                                "boot={} session={} app={} peer={} grant_id={} generation={} operation={} stage=reply_ack_send_failed error={:?}{}",
                                self.owner_boot,
                                self.owner_session,
                                self.owner_app,
                                self.peer_app,
                                call.key.grant_id,
                                generation,
                                op_id,
                                e.code,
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
                if confirm {
                    self.send_reply_ack(generation, op_id, ReplyAckStatus::ResourceExhausted);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_reply(
        self: &Arc<Self>,
        generation: u64,
        op_id: u64,
        message_type: u8,
        return_code: u8,
        flags: u16,
        failure_cause: Option<u8>,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        rejection: Option<ByteBudgetRejection>,
        payload_len: usize,
        claimed: ClaimedReply,
    ) {
        let confirm = flags & FLAG_CONFIRM != 0;
        let _waiter_guard = match claimed {
            ClaimedReply::Early => {
                if confirm {
                    self.send_reply_ack(generation, op_id, ReplyAckStatus::Rejected);
                }
                app_log::warn(
                    "sdk.direct",
                    format_args!(
                        "boot={} session={} peer={} generation={generation} operation={op_id} stage=early_reply_ignored",
                        self.owner_boot, self.owner_session, self.peer_app
                    ),
                );
                return;
            }
            ClaimedReply::Missing => {
                if confirm {
                    self.send_reply_ack(generation, op_id, ReplyAckStatus::StaleHandle);
                }
                return;
            }
            // Keep `_waiter_guard` alive until `handle_reply` finishes so
            // `in_flight_replies` only decrements after delivery + ReplyAck.
            ClaimedReply::Waiter(waiter) => waiter,
        };

        // Phase 1: non-removing pre-check under `submit.lock()`.
        let (e2e_prep, result_pool) = match self.handle_reply_phase1(
            generation,
            op_id,
            message_type,
            return_code,
            confirm,
            rejection.is_some(),
        ) {
            ReplyPhase1::Done(ack) => {
                if let Some(status) = ack {
                    self.send_reply_ack(generation, op_id, status);
                }
                return;
            }
            ReplyPhase1::ImmediateFail { decision, call } => {
                self.deliver_immediate_reply_failure(
                    generation,
                    op_id,
                    message_type,
                    return_code,
                    confirm,
                    rejection,
                    payload_len,
                    decision,
                    call,
                );
                return;
            }
            ReplyPhase1::Prepare {
                e2e_prep,
                result_pool,
            } => (e2e_prep, result_pool),
        };

        if payload_len > 0 {
            self.maybe_recover_flag(
                REJ_RECEIVE_BYTES,
                ResourceKind::DirectReceiveBytes,
                ResourceCause::BytesExhausted,
            );
        }

        // Phase 2: pure lock-free E2E CRC/header inspection and result-byte
        // reservation OUTSIDE `submit.lock()`, so timeout, hard revocation,
        // cancellation, and disconnect retain full termination authority.
        let (stripped_payload, e2e_profile) = if let Some((_, service, check)) = &e2e_prep {
            let (body, profile) = super::super::e2e::inspect_reply(
                check,
                *service,
                message_type,
                wire_prefix,
                payload,
            );
            (body, Some(profile))
        } else {
            (payload, None)
        };
        let result_weight = stripped_payload
            .len()
            .saturating_add(CALLBACK_PAYLOAD_OVERHEAD);
        let reserved_result = result_pool
            .as_ref()
            .map(|pool| pool.reserve_result_bytes(result_weight));

        // Phase 3: atomic commit decision. Lock order is strictly
        // `inner.e2e -> conn.submit` (never reversed).
        let Some(phase3) = self.handle_reply_phase3_commit(
            generation,
            op_id,
            message_type,
            return_code,
            e2e_prep.as_ref(),
            e2e_profile,
        ) else {
            return;
        };
        let (call, reply_kind, e2e) = match phase3 {
            ReplyPhase3::AlreadyTerminated(ack) => {
                drop(reserved_result);
                if confirm {
                    self.send_reply_ack(generation, op_id, from_proto_ack_status(ack));
                }
                return;
            }
            ReplyPhase3::Expired { call, timeout, ack } => {
                drop(reserved_result);
                call.deliver.commit_error(op_id, timeout);
                if confirm {
                    self.send_reply_ack(generation, op_id, from_proto_ack_status(ack));
                }
                return;
            }
            ReplyPhase3::Commit {
                call,
                reply_kind,
                e2e,
            } => (call, reply_kind, e2e),
        };

        let response = MethodResponse {
            kind: match reply_kind {
                ReplyKind::Response => ResponseKind::Response,
                ReplyKind::Error => ResponseKind::Error,
            },
            return_code: ReturnCode::from(return_code),
            payload: stripped_payload,
        };
        self.deliver_committed_reply(
            generation,
            op_id,
            return_code,
            confirm,
            failure_cause,
            call,
            response,
            e2e,
            reserved_result,
        );
    }

    pub(super) fn handle_reply_ack(&self, generation: u64, op_id: u64, status: ReplyAckStatus) {
        let (decision, ack) = {
            let mut submit = self.submit.lock();
            let decision = submit
                .core
                .on_reply_ack(generation, op_id, to_proto_ack_status(status));
            let ack = if decision == DirectReplyAckDecision::Ignored {
                None
            } else {
                submit.pending_acks.remove(&op_id)
            };
            (decision, ack)
        };
        let Some(ack) = ack else { return };
        let result = match decision {
            DirectReplyAckDecision::Ignored => return,
            DirectReplyAckDecision::PrematureAck => {
                static EARLY_ACK_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = EARLY_ACK_RATE.check() {
                    app_log::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} generation={generation} operation={op_id} stage=premature_reply_ack status={status:?}{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                Err(err(
                    ErrorCode::InvalidMessage,
                    "direct reply acknowledgement arrived before reply write completed",
                ))
            }
            DirectReplyAckDecision::Accepted => Ok(()),
            DirectReplyAckDecision::StaleHandle => Err(err(
                ErrorCode::StaleHandle,
                "direct reply is stale or cancelled",
            )),
            DirectReplyAckDecision::ResourceExhausted => Err(resource_error(
                ResourceCause::BytesExhausted,
                "peer result storage exhausted; reply not accepted",
            )),
            DirectReplyAckDecision::Rejected => Err(err(
                ErrorCode::InvalidMessage,
                "direct reply rejected by peer",
            )),
        };
        ack.finish(result);
    }
}

/// Reply capability attached to `handlers::ResponseSender` for direct invocations.
pub(in crate::engine::application) struct DirectReplyTarget {
    pub(super) conn: Arc<DirectConnection>,
    pub(super) generation: u64,
    pub(super) operation_id: u64,
}

impl DirectReplyTarget {
    pub(in crate::engine::application) fn io_handle(
        &self,
    ) -> Result<tokio::runtime::Handle, Error> {
        self.conn
            .manager
            .upgrade()
            .ok_or_else(DirectConnection::disconnected_err)?
            .pools
            .io
            .handle()
    }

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
            self.generation,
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
            self.generation,
            None,
            false,
            "reply_unconfirmed",
        );
        drop(submit);
        match res {
            Ok(_) => Ok(()),
            Err(e) if e.code == ErrorCode::Transport => {
                self.conn.fail_all("reply_write_error", e.clone());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }

    pub(in crate::engine::application) fn submit_reply_confirmed(
        &self,
        message_type: u8,
        return_code: u8,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
    ) -> Result<DirectReplyAck, Error> {
        let mut head_buf = [0u8; 64];
        let head_len = encode_direct_reply_head(
            self.generation,
            self.operation_id,
            message_type,
            return_code,
            FLAG_CONFIRM,
            None,
            wire_prefix,
            payload.len(),
            &mut head_buf,
        )
        .map_err(io_error)?;
        let completion = Arc::new(AckCompletion::new());
        let mut submit = self.conn.submit.lock();
        if submit.core.is_closed() || self.conn.closed.load(Ordering::Acquire) {
            return Err(DirectConnection::disconnected_err());
        }
        if let Err((used, limit, requested)) = submit.can_admit(DIRECT_PENDING_ACK_WEIGHT) {
            self.conn
                .rejected_flags
                .fetch_or(REJ_PENDING_BYTES, Ordering::Release);
            self.conn.record_rejection(
                ResourceKind::DirectPendingRecords,
                ResourceCause::BytesExhausted,
                "reply_pending_records",
                used as u64,
                limit as u64,
                requested as u64,
            );
            return Err(resource_error(
                ResourceCause::BytesExhausted,
                "direct pending record byte budget exhausted",
            ));
        }
        submit
            .insert_ack(self.operation_id, self.generation, completion.clone())
            .map_err(|_| {
                resource_error(
                    ResourceCause::BytesExhausted,
                    "direct pending record byte budget exhausted",
                )
            })?;
        let send_res = self.conn.send_with_submit_locked(
            &mut submit,
            DirectHead(head_buf, head_len),
            payload,
            QueuedOp::ReplyAck(self.operation_id),
            self.generation,
            None,
            false,
            "reply_confirmed",
        );
        match send_res {
            Ok(completed_sync) => {
                if completed_sync {
                    submit
                        .core
                        .mark_ack_sent(self.operation_id, self.generation);
                }
                drop(submit);
                self.conn.maybe_recover_flag(
                    REJ_PENDING_BYTES,
                    ResourceKind::DirectPendingRecords,
                    ResourceCause::BytesExhausted,
                );
                Ok(DirectReplyAck::new(
                    self.operation_id,
                    completion,
                    Arc::downgrade(&self.conn),
                ))
            }
            Err(error) => {
                let _ = submit.remove_ack(self.operation_id);
                drop(submit);
                if error.code == ErrorCode::Transport {
                    self.conn.fail_all("reply_write_error", error.clone());
                }
                Err(error)
            }
        }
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

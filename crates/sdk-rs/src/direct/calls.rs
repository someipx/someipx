//! Caller RR submission, early-response receive-time check, reserve-before-ACK reply commit, and deferred reply ACK handling.

use super::*;

pub(super) struct DirectResultCommitter {
    pub(super) pool: Arc<Callbacks>,
    pub(super) reservation: CallbackReservation,
    pub(super) accepted_work: CallbackGuard,
    pub(super) context: u64,
    pub(super) completion: MethodCompletion,
}

pub(super) struct DirectSentCommitter {
    pub(super) op_id: u64,
    pub(super) pool: Arc<Callbacks>,
    pub(super) reservation: CallbackReservation,
    pub(super) accepted_work: CallbackGuard,
    pub(super) context: u64,
    pub(super) completion: MethodCompletion,
}

impl DirectSentCommitter {
    pub(super) fn commit_sent(self) {
        self.completion.deliver(
            MethodResult {
                e2e: None,
                request_id: self.op_id,
                context: self.context,
                outcome: RequestOutcome::Sent,
            },
            &self.pool,
            self.reservation,
            None,
            self.accepted_work,
        );
    }

    pub(super) fn commit_error(self, error: Error) {
        self.completion.deliver(
            MethodResult {
                e2e: None,
                request_id: self.op_id,
                context: self.context,
                outcome: RequestOutcome::Failed(error),
            },
            &self.pool,
            self.reservation,
            None,
            self.accepted_work,
        );
    }
}

impl DirectResultCommitter {
    /// Deliver an immutable failure without requiring additional result payload capacity.
    pub(super) fn commit_error(self, op_id: u64, error: Error) {
        static DIRECT_CALL_ERR_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::data_path();
        if let Some(suppressed) = DIRECT_CALL_ERR_RATE.check() {
            app_log::warn(
                "sdk.call",
                format_args!(
                    "operation={op_id} stage=direct_result error={:?} reason={}{}",
                    error.code,
                    error.message,
                    someipx_observability::Suppressed(suppressed)
                ),
            );
        }
        let e2e = if error.code == ErrorCode::Timeout {
            error.e2e
        } else {
            None
        };
        self.completion.deliver(
            MethodResult {
                e2e,
                request_id: op_id,
                context: self.context,
                outcome: RequestOutcome::Failed(error),
            },
            &self.pool,
            self.reservation,
            None,
            self.accepted_work,
        );
    }

    /// Reserve result payload capacity and commit the immutable response before
    /// returning `Ok(())`. Only after this succeeds may the caller send `Accepted` ACK.
    fn reserve_and_commit(
        self,
        op_id: u64,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
    ) -> Result<(), (Error, IncomingLimit)> {
        let weight = response
            .payload
            .len()
            .saturating_add(CALLBACK_PAYLOAD_OVERHEAD);
        match self.pool.reserve_result_bytes(weight) {
            Ok(permit) => {
                self.completion.deliver(
                    MethodResult {
                        e2e,
                        request_id: op_id,
                        context: self.context,
                        outcome: RequestOutcome::Response(response),
                    },
                    &self.pool,
                    self.reservation,
                    Some(permit),
                    self.accepted_work,
                );
                Ok(())
            }
            Err(limit) => {
                let error = resource_error(limit.cause, "result callback byte budget exhausted");
                self.completion.deliver(
                    MethodResult {
                        e2e,
                        request_id: op_id,
                        context: self.context,
                        outcome: RequestOutcome::Failed(error.clone()),
                    },
                    &self.pool,
                    self.reservation,
                    None,
                    self.accepted_work,
                );
                Err((error, limit))
            }
        }
    }
}

pub(super) enum DirectDeliver {
    Result(DirectResultCommitter),
    #[cfg(all(test, unix))]
    TestHook(Box<dyn FnOnce(u64, Result<MethodResponse, Error>) + Send>),
}

impl DirectDeliver {
    pub(super) fn commit_error(self, op_id: u64, error: Error) {
        match self {
            Self::Result(c) => c.commit_error(op_id, error),
            #[cfg(all(test, unix))]
            Self::TestHook(f) => f(op_id, Err(error)),
        }
    }

    fn reserve_and_commit(
        self,
        op_id: u64,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
    ) -> Result<(), (Error, IncomingLimit)> {
        match self {
            Self::Result(c) => c.reserve_and_commit(op_id, response, e2e),
            #[cfg(all(test, unix))]
            Self::TestHook(f) => {
                f(op_id, Ok(response));
                Ok(())
            }
        }
    }
}

pub(super) type DirectE2eCheck = Box<(Arc<Inner>, ServiceId, super::super::e2e::PendingReplyCheck)>;

pub(super) struct PendingDirectCall {
    pub(super) key: GrantKey,
    pub(super) generation: u64,
    pub(super) deadline: Instant,
    // Set to true only when the full Request frame has been accepted by the
    // kernel socket under `submit` lock. An early Reply arriving beforehand is
    // ignored without consuming the waiter.
    pub(super) sent: bool,
    pub(super) e2e_check: Option<DirectE2eCheck>,
    pub(super) deliver: DirectDeliver,
}

impl PendingDirectCall {
    pub(super) fn timeout_error(&self, message: &str) -> Error {
        let mut timeout = err(ErrorCode::Timeout, message);
        if let Some(boxed) = &self.e2e_check {
            let (inner, _, check) = boxed.as_ref();
            timeout.e2e = Some(inner.e2e.lock().record_reply_timeout(check));
        }
        timeout
    }
}

pub(super) struct ClaimedWaiter {
    conn: Arc<DirectConnection>,
    generation: u64,
    op_id: u64,
    call: Option<PendingDirectCall>,
}

impl ClaimedWaiter {
    pub(super) fn take(&mut self) -> Option<PendingDirectCall> {
        self.call.take()
    }
}

impl Drop for ClaimedWaiter {
    fn drop(&mut self) {
        if let Some(call) = self.call.take() {
            call.deliver
                .commit_error(self.op_id, DirectConnection::disconnected_err());
        }
        self.conn.finish_claimed_reply(self.generation);
    }
}

pub(super) enum ClaimedReply {
    Waiter(ClaimedWaiter),
    Early,
    Missing,
}

struct AckState {
    result: Option<Result<(), Error>>,
    waker: Option<Waker>,
}

pub(super) struct AckCompletion {
    state: Mutex<AckState>,
    changed: Condvar,
}

impl AckCompletion {
    fn new() -> Self {
        Self {
            state: Mutex::new(AckState {
                result: None,
                waker: None,
            }),
            changed: Condvar::new(),
        }
    }

    pub(super) fn finish(&self, result: Result<(), Error>) {
        let waker = {
            let mut s = self.state.lock();
            if s.result.is_some() {
                return;
            }
            s.result = Some(result);
            s.waker.take()
        };
        self.changed.notify_all();
        if let Some(w) = waker {
            w.wake();
        }
    }
}

pub(super) struct PendingDirectAck {
    pub(super) generation: u64,
    pub(super) sent: bool,
    pub(super) completion: Arc<AckCompletion>,
}

/// Completion handle for a deferred direct `ResponseSender::respond` / `respond_blocking`.
/// Dropping it before completion removes its pending acknowledgement entry.
pub(in crate::engine::application) struct DirectReplyAck {
    operation_id: u64,
    completion: Arc<AckCompletion>,
    conn: Weak<DirectConnection>,
    done: bool,
}

impl DirectReplyAck {
    pub(in crate::engine::application) fn wait(mut self, deadline: Duration) -> Result<(), Error> {
        let end = Instant::now().checked_add(deadline).ok_or_else(|| {
            err(
                ErrorCode::Timeout,
                "reply acknowledgement deadline elapsed; delivery may have occurred",
            )
        })?;
        let mut s = self.completion.state.lock();
        loop {
            if let Some(result) = s.result.take() {
                self.done = true;
                return result;
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(err(
                    ErrorCode::Timeout,
                    "reply acknowledgement deadline elapsed; delivery may have occurred",
                ));
            }
            self.completion.changed.wait_for(&mut s, remaining);
        }
    }
}

impl Future for DirectReplyAck {
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let ready = {
            let mut s = self.completion.state.lock();
            if let Some(result) = s.result.take() {
                Some(result)
            } else {
                s.waker = Some(cx.waker().clone());
                None
            }
        };
        if let Some(result) = ready {
            self.done = true;
            Poll::Ready(result)
        } else {
            Poll::Pending
        }
    }
}

impl Drop for DirectReplyAck {
    fn drop(&mut self) {
        if !self.done
            && let Some(conn) = self.conn.upgrade()
        {
            conn.remove_pending_ack(self.operation_id);
        }
    }
}

impl DirectConnection {
    fn remove_pending_ack(&self, op_id: u64) {
        self.submit.lock().remove_ack(op_id);
    }

    /// Single-lock receive-time check & pop of a sent waiter at `Reply` header
    /// decode time, before reading payload bytes. Early replies leave the waiter
    /// untouched; legitimate sent replies pop it once so `handle_reply` never
    /// acquires `self.submit` a second time.
    #[inline]
    pub(super) fn claim_reply_waiter(
        self: &Arc<Self>,
        generation: u64,
        op_id: u64,
    ) -> ClaimedReply {
        let mut submit = self.submit.lock();
        let Some(call) = submit.pending.get(&op_id) else {
            return ClaimedReply::Missing;
        };
        if call.generation != generation {
            return ClaimedReply::Missing;
        }
        if !call.sent {
            return ClaimedReply::Early;
        }
        match submit.remove_call(op_id) {
            Some(call) => {
                *submit.in_flight_replies.entry(generation).or_insert(0) += 1;
                ClaimedReply::Waiter(ClaimedWaiter {
                    conn: Arc::clone(self),
                    generation,
                    op_id,
                    call: Some(call),
                })
            }
            None => ClaimedReply::Missing,
        }
    }

    /// Submit one caller RR request on the O(1) direct fast path.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn submit_request(
        self: &Arc<Self>,
        mut submit: parking_lot::MutexGuard<'_, DirectSubmit>,
        key: GrantKey,
        generation: u64,
        method: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deadline: Instant,
        local_deadline: LocalDeadline,
        check_expired: bool,
        e2e_check: Option<DirectE2eCheck>,
        deliver: DirectDeliver,
    ) -> Result<u64, Error> {
        if let Err((used, limit, requested)) = submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT) {
            self.rejected_flags
                .fetch_or(REJ_PENDING_BYTES, Ordering::Release);
            self.record_rejection(
                ResourceKind::DirectPendingRecords,
                ResourceCause::BytesExhausted,
                "submit_pending_records",
                used as u64,
                limit as u64,
                requested as u64,
            );
            return Err(resource_error(
                ResourceCause::BytesExhausted,
                "direct pending record byte budget exhausted",
            ));
        }
        let op_id = next_direct_op_id().map_err(|used| {
            self.record_rejection(
                ResourceKind::DirectOperationId,
                ResourceCause::IdSpaceExhausted,
                "submit_operation_id",
                used,
                DIRECT_OP_BIT - 1,
                1,
            );
            resource_error(ResourceCause::IdSpaceExhausted, "direct operation ID space")
        })?;
        let mut head_buf = [0u8; 64];
        let head_len = encode_direct_request_head(
            generation,
            op_id,
            method,
            0,
            local_deadline,
            wire_prefix,
            payload.len(),
            &mut head_buf,
        )
        .map_err(io_error)?;
        let head = DirectHead(head_buf, head_len);
        submit.insert_call(
            op_id,
            PendingDirectCall {
                key,
                generation,
                deadline,
                sent: false,
                e2e_check,
                deliver,
            },
        );
        let send_res = self.send_with_submit_locked(
            &mut submit,
            head,
            payload,
            QueuedOp::Request(op_id),
            generation,
            Some(local_deadline),
            check_expired,
            "submit_request",
        );
        match send_res {
            Ok(completed_sync) => {
                if completed_sync && let Some(call) = submit.pending.get_mut(&op_id) {
                    call.sent = true;
                }
                if let Some(client) = submit.client.upgrade() {
                    client.add_direct_deadline(deadline, op_id, Arc::downgrade(self));
                }
                drop(submit);
                self.maybe_recover_flag(
                    REJ_PENDING_BYTES,
                    ResourceKind::DirectPendingRecords,
                    ResourceCause::BytesExhausted,
                );

                Ok(op_id)
            }
            Err(error) => {
                let _ = submit.remove_call(op_id);
                drop(submit);
                if error.code == ErrorCode::Transport {
                    self.fail_all("request_write_error", error.clone());
                }
                Err(error)
            }
        }
    }

    pub(super) fn cancel_call(self: &Arc<Self>, op_id: u64) -> Result<(), Error> {
        let removed = self.submit.lock().remove_call(op_id);
        let Some(call) = removed else {
            return Err(err(ErrorCode::StaleHandle, "request is not pending"));
        };
        let generation = call.generation;
        let _ = self.send_control(&DirectMessage::Cancel {
            generation,
            operation_id: op_id,
            deadline_elapsed: false,
        });
        call.deliver.commit_error(
            op_id,
            err(
                ErrorCode::Cancelled,
                "direct request cancelled locally; remote execution may have occurred",
            ),
        );
        self.try_complete_soft_drain(generation);
        Ok(())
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
        let (call, _waiter_guard) = match claimed {
            ClaimedReply::Early => {
                if confirm {
                    let _ = self.send_control(&DirectMessage::ReplyAck {
                        generation,
                        operation_id: op_id,
                        status: ReplyAckStatus::Rejected,
                    });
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
                    let _ = self.send_control(&DirectMessage::ReplyAck {
                        generation,
                        operation_id: op_id,
                        status: ReplyAckStatus::StaleHandle,
                    });
                }
                return;
            }
            ClaimedReply::Waiter(mut waiter) => {
                // Keep `_waiter_guard` alive until `handle_reply` finishes so
                // `in_flight_replies` only decrements after delivery + ReplyAck.
                let call = match waiter.take() {
                    Some(call) => call,
                    None => return,
                };
                (call, Some(waiter))
            }
        };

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
            if confirm {
                let _ = self.send_control(&DirectMessage::ReplyAck {
                    generation,
                    operation_id: op_id,
                    status: ReplyAckStatus::ResourceExhausted,
                });
            }
            return;
        }

        if payload_len > 0 {
            self.maybe_recover_flag(
                REJ_RECEIVE_BYTES,
                ResourceKind::DirectReceiveBytes,
                ResourceCause::BytesExhausted,
            );
        }

        if Instant::now() >= call.deadline {
            let timeout = call
                .timeout_error("application request deadline elapsed; execution may have occurred");
            call.deliver.commit_error(op_id, timeout);
            if confirm {
                let _ = self.send_control(&DirectMessage::ReplyAck {
                    generation,
                    operation_id: op_id,
                    status: ReplyAckStatus::StaleHandle,
                });
            }
            return;
        }

        let (response, e2e) = match message_type {
            message_type::RESPONSE | message_type::ERROR => {
                let (payload, e2e) = if let Some(boxed) = &call.e2e_check {
                    let (inner, service, check) = boxed.as_ref();
                    let (body, status) = super::super::e2e::verify_reply(
                        &inner.e2e,
                        check,
                        *service,
                        message_type,
                        return_code,
                        wire_prefix,
                        payload,
                    );
                    (body, Some(status))
                } else {
                    (payload, None)
                };
                (
                    MethodResponse {
                        kind: if message_type == message_type::RESPONSE {
                            ResponseKind::Response
                        } else {
                            ResponseKind::Error
                        },
                        return_code: ReturnCode::from(return_code),
                        payload,
                    },
                    e2e,
                )
            }
            bad_type => {
                static BAD_REPLY_TYPE_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = BAD_REPLY_TYPE_RATE.check() {
                    app_log::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} grant_id={} generation={generation} operation={op_id} stage=invalid_reply_type message_type=0x{bad_type:02x}{}",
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
                    err(ErrorCode::InvalidMessage, "invalid direct reply type"),
                );
                if confirm {
                    let _ = self.send_control(&DirectMessage::ReplyAck {
                        generation,
                        operation_id: op_id,
                        status: ReplyAckStatus::Rejected,
                    });
                }
                return;
            }
        };

        // Reserve result storage capacity and commit the immutable outcome BEFORE
        // sending `ReplyAckStatus::Accepted`. Never wait for user callback execution.
        match call.deliver.reserve_and_commit(op_id, response, e2e) {
            Ok(()) => {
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
            Err((_error, limit)) => {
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
                    let _ = self.send_control(&DirectMessage::ReplyAck {
                        generation,
                        operation_id: op_id,
                        status: ReplyAckStatus::ResourceExhausted,
                    });
                }
            }
        }
    }

    pub(super) fn handle_reply_ack(&self, generation: u64, op_id: u64, status: ReplyAckStatus) {
        let ack = {
            let mut submit = self.submit.lock();
            let matches = submit
                .pending_acks
                .get(&op_id)
                .is_some_and(|a| a.generation == generation);
            if matches {
                submit.remove_ack(op_id)
            } else {
                None
            }
        };
        let Some(ack) = ack else { return };
        if !ack.sent {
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
            ack.completion.finish(Err(err(
                ErrorCode::InvalidMessage,
                "direct reply acknowledgement arrived before reply write completed",
            )));
            return;
        }
        let result = match status {
            ReplyAckStatus::Accepted => Ok(()),
            ReplyAckStatus::StaleHandle => Err(err(
                ErrorCode::StaleHandle,
                "direct reply is stale or cancelled",
            )),
            ReplyAckStatus::ResourceExhausted => Err(resource_error(
                ResourceCause::BytesExhausted,
                "peer result storage exhausted; reply not accepted",
            )),
            ReplyAckStatus::Rejected => Err(err(
                ErrorCode::InvalidMessage,
                "direct reply rejected by peer",
            )),
        };
        ack.completion.finish(result);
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
        if submit.closed || self.conn.closed.load(Ordering::Acquire) {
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
        submit.insert_ack(
            self.operation_id,
            PendingDirectAck {
                generation: self.generation,
                sent: false,
                completion: completion.clone(),
            },
        );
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
                if completed_sync && let Some(ack) = submit.pending_acks.get_mut(&self.operation_id)
                {
                    ack.sent = true;
                }
                drop(submit);
                self.conn.maybe_recover_flag(
                    REJ_PENDING_BYTES,
                    ResourceKind::DirectPendingRecords,
                    ResourceCause::BytesExhausted,
                );
                Ok(DirectReplyAck {
                    operation_id: self.operation_id,
                    completion,
                    conn: Arc::downgrade(&self.conn),
                    done: false,
                })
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

impl DirectManager {
    /// O(1) caller fast path for authorized active direct RR methods.
    /// Returns `DirectMiss::NoRoute` with the uncloned `Payload` and `MethodCompletion`
    /// when no active direct route exists for `(token_handle, method)`.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::engine::application) fn try_submit_call(
        &self,
        inner: &Arc<Inner>,
        token_handle: u64,
        session: Session,
        callbacks: &Arc<CallbackTracker>,
        service: ServiceId,
        interface: &someipx_config::ServiceContract,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        completion: MethodCompletion,
    ) -> Result<u64, DirectMiss> {
        let Some(route) = self
            .routes
            .read()
            .get(&(token_handle, method))
            .filter(|r| r.conn.owner_boot == session.boot && r.conn.owner_session == session.id)
            .cloned()
        else {
            return Err(DirectMiss::NoRoute(payload, completion));
        };
        let pool = self.pools.results.clone();
        let reservation = match pool.reserve(256) {
            Ok(r) => r,
            Err(e) => return Err(DirectMiss::Err(e)),
        };
        if timeout.is_zero() {
            return Err(DirectMiss::Err(err(
                ErrorCode::Timeout,
                "application request deadline elapsed before send",
            )));
        }
        let deadline = match Instant::now().checked_add(timeout) {
            Some(d) => d,
            None => {
                return Err(DirectMiss::Err(err(
                    ErrorCode::InvalidMessage,
                    "deadline too large",
                )));
            }
        };
        let Some(local_deadline) = LocalDeadline::from_timeout(timeout) else {
            return Err(DirectMiss::Err(err(
                ErrorCode::Unsupported,
                "cross-process monotonic clock unavailable for direct call",
            )));
        };
        let e2e_cfg = inner.e2e_configs.get(&(service, method));
        let tx_stream = if let Some(cfg) = e2e_cfg {
            if route.conn.closed.load(Ordering::Acquire) {
                return Err(DirectMiss::NoRoute(payload, completion));
            }
            Some(
                super::super::e2e::prepare_tx_stream(
                    &inner.e2e,
                    service,
                    cfg,
                    &interface.domain,
                    method,
                    true,
                )
                .map_err(DirectMiss::Err)?,
            )
        } else {
            None
        };
        // Hold the per-(service, method) TX stream guard across counter
        // allocation, CRC protection, and FIFO enqueue under `conn.submit`
        // (lock order: `tx.state` -> `conn.submit`) so concurrent callers of
        // the same protected method (both RR and FF) always enter the wire in
        // counter order while CRC calculation still runs outside `conn.submit`.
        let mut tx_guard = tx_stream.as_ref().map(|tx| tx.lock());
        let (wire_prefix, protected_payload, reply_check) =
            if let (Some(cfg), Some(guard)) = (e2e_cfg, tx_guard.as_mut()) {
                // Check route availability before computing E2E CRC so closed
                // routes return without advancing TX state, and keep CRC outside
                // `conn.submit`.
                {
                    let submit = route.conn.submit.lock();
                    let slot = submit.slots.get(&route.generation);
                    if submit.closed
                        || route.conn.closed.load(Ordering::Acquire)
                        || slot.is_none_or(|s| s.draining)
                    {
                        drop(submit);
                        drop(tx_guard);
                        return Err(DirectMiss::NoRoute(payload, completion));
                    }
                    if !slot.is_some_and(|s| {
                        s.active && s.key == route.key && s.methods.contains(&method)
                    }) {
                        return Err(DirectMiss::Err(err(
                            ErrorCode::StaleHandle,
                            "inactive method authorization",
                        )));
                    }
                }
                let is_ff = interface
                    .methods
                    .iter()
                    .any(|m| m.id == method && m.fire_and_forget);
                guard
                    .prepare_request(token_handle, service, cfg, method, is_ff, payload)
                    .map_err(DirectMiss::Err)?
            } else {
                (None, payload, None)
            };
        let has_e2e = e2e_cfg.is_some();
        // Retain ownership until the route is validated under the same lock as
        // admission. After this point no write error or overload can be replayed.
        let submit = route.conn.submit.lock();
        let slot = submit.slots.get(&route.generation);
        if submit.closed
            || route.conn.closed.load(Ordering::Acquire)
            || slot.is_none()
            || (!has_e2e && slot.is_some_and(|s| s.draining))
        {
            drop(submit);
            drop(tx_guard);
            if has_e2e {
                return Err(DirectMiss::Err(err(
                    ErrorCode::Unavailable,
                    "direct route closed before send",
                )));
            }
            return Err(DirectMiss::NoRoute(protected_payload, completion));
        }
        if !slot.is_some_and(|s| s.active && s.key == route.key && s.methods.contains(&method)) {
            drop(submit);
            drop(tx_guard);
            return Err(DirectMiss::Err(err(
                ErrorCode::StaleHandle,
                "inactive method authorization",
            )));
        }
        let accepted_work = callbacks.acquire();
        let is_ff = submit
            .grants
            .get(&route.generation)
            .is_some_and(|g| g.fire_and_forget.contains(&method));
        if is_ff {
            let (id, sync_committer) = route
                .conn
                .send_one_way_with_committer(
                    submit,
                    route.generation,
                    method,
                    wire_prefix,
                    protected_payload,
                    local_deadline,
                    false,
                    Some((pool, reservation, accepted_work, context, completion)),
                )
                .map_err(DirectMiss::Err)?;
            drop(tx_guard);
            if let Some(committer) = sync_committer {
                committer.commit_sent();
            }
            return Ok(id);
        }
        let e2e_check = reply_check.map(|check| Box::new((inner.clone(), service, check)));
        let res = route
            .conn
            .submit_request(
                submit,
                route.key,
                route.generation,
                method,
                wire_prefix,
                protected_payload,
                deadline,
                local_deadline,
                false,
                e2e_check,
                DirectDeliver::Result(DirectResultCommitter {
                    pool,
                    reservation,
                    accepted_work,
                    context,
                    completion,
                }),
            )
            .map_err(DirectMiss::Err);
        drop(tx_guard);
        res
    }

    pub(in crate::engine::application) fn cancel(&self, request_id: u64) -> Result<(), Error> {
        let conns: Vec<Arc<DirectConnection>> = {
            let state = self.state.lock();
            state
                .grants
                .values()
                .filter(|g| g.role == DirectRole::Caller)
                .map(|g| g.conn.clone())
                .chain(
                    state
                        .soft_draining
                        .iter()
                        .filter(|c| c.role == DirectRole::Caller)
                        .cloned(),
                )
                .collect()
        };
        for conn in conns {
            match conn.cancel_call(request_id) {
                Ok(()) => return Ok(()),
                Err(e) if e.code == ErrorCode::StaleHandle => continue,
                Err(e) => return Err(e),
            }
        }
        Err(err(ErrorCode::StaleHandle, "request is not pending"))
    }
}

impl DirectConnection {
    #[allow(clippy::too_many_arguments)]
    fn send_one_way(
        self: &Arc<Self>,
        submit: parking_lot::MutexGuard<'_, DirectSubmit>,
        generation: u64,
        member: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deadline: LocalDeadline,
        check_expired: bool,
    ) -> Result<u64, Error> {
        let (id, _) = self.send_one_way_with_committer(
            submit,
            generation,
            member,
            wire_prefix,
            payload,
            deadline,
            check_expired,
            None,
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_one_way_with_committer(
        self: &Arc<Self>,
        mut submit: parking_lot::MutexGuard<'_, DirectSubmit>,
        generation: u64,
        member: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deadline: LocalDeadline,
        check_expired: bool,
        committer_parts: Option<(
            Arc<Callbacks>,
            CallbackReservation,
            CallbackGuard,
            u64,
            MethodCompletion,
        )>,
    ) -> Result<(u64, Option<DirectSentCommitter>), Error> {
        let Some(grant) = submit.grants.get(&generation).cloned() else {
            return Err(Self::disconnected_err());
        };
        let id = next_direct_op_id().map_err(|used| {
            self.record_rejection(
                ResourceKind::DirectOperationId,
                ResourceCause::IdSpaceExhausted,
                "send_one_way_operation_id",
                used,
                DIRECT_OP_BIT - 1,
                1,
            );
            resource_error(ResourceCause::IdSpaceExhausted, "direct operation ID space")
        })?;
        let mut head = [0; 64];
        let len = encode_direct_request_head(
            grant.generation,
            id,
            member,
            FLAG_ONE_WAY,
            deadline,
            wire_prefix,
            payload.len(),
            &mut head,
        )
        .map_err(io_error)?;
        let committer =
            committer_parts.map(|(pool, reservation, accepted_work, context, completion)| {
                DirectSentCommitter {
                    op_id: id,
                    pool,
                    reservation,
                    accepted_work,
                    context,
                    completion,
                }
            });
        let result = self.send_with_submit_locked_inner(
            &mut submit,
            DirectHead(head, len),
            payload,
            QueuedOp::None,
            committer,
            grant.generation,
            Some(deadline),
            check_expired,
            "send_one_way",
        );
        drop(submit);
        let disposition = result.inspect_err(|e| {
            if e.code == ErrorCode::Transport {
                self.fail_all("one_way_write", e.clone())
            }
        })?;
        let sync_committer = match disposition {
            SendDisposition::CompletedSync(c) => c,
            SendDisposition::Queued => None,
        };
        Ok((id, sync_committer))
    }
}

impl DirectManager {
    pub(in crate::engine::application) fn publish_local(
        &self,
        service: ServiceId,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        timeout: Duration,
    ) -> Result<(Vec<u64>, Option<Error>), Error> {
        let (routes, total_matching) = {
            let state = self.state.lock();
            if !state.daemon_online {
                return Err(DirectConnection::disconnected_err());
            }
            let matching = state
                .grants
                .iter()
                .filter(|(_, g)| {
                    g.role == DirectRole::Provider
                        && g.service == service
                        && g.methods.contains(&event)
                })
                .filter_map(|((_, generation), g)| {
                    Some((g.subscription?, *generation, g.conn.clone()))
                });
            let mut routes = Vec::new();
            let mut total = 0usize;
            for item in matching {
                total += 1;
                if routes.len() < 1024 {
                    routes.push(item);
                }
            }
            (routes, total)
        };
        if total_matching > routes.len() {
            static FANOUT_CAP_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FANOUT_CAP_RATE.check() {
                app_log::warn(
                    "sdk.direct",
                    format_args!(
                        "stage=publish_local_truncated svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} matched={total_matching} limit=1024{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
        if routes.is_empty() {
            return Ok((Vec::new(), None));
        }
        let deadline = LocalDeadline::from_timeout(timeout)
            .ok_or_else(|| err(ErrorCode::Unsupported, "local clock unavailable"))?;
        let mut delivered = Vec::with_capacity(routes.len());
        let mut failure = None;
        for (handle, generation, conn) in routes {
            match conn.send_one_way(
                conn.submit.lock(),
                generation,
                event,
                wire_prefix,
                payload.clone(),
                deadline,
                true,
            ) {
                Ok(_) => delivered.push(handle),
                // A departing or revoked direct subscriber may close its peer
                // socket (`EPIPE`/`ECONNRESET` -> `ErrorCode::Transport`, which
                // `send_one_way` already detached via `fail_all`) before the
                // local reader thread or daemon `DirectDetach` marks the grant
                // `Disconnected`. Leave `handle` out of `delivered` so remaining
                // subscribers (including centralized fallback) still receive the
                // publication without failing the provider's `publish_event`.
                Err(e)
                    if matches!(
                        e.code,
                        ErrorCode::Disconnected | ErrorCode::StaleHandle | ErrorCode::Transport
                    ) => {}
                Err(e) if e.code == ErrorCode::ResourceExhausted => {
                    delivered.push(handle);
                    failure.get_or_insert(e);
                }
                Err(e) => {
                    failure.get_or_insert(e);
                }
            }
        }
        Ok((delivered, failure))
    }
}

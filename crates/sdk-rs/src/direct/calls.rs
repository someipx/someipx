//! Caller RR/FF submission, one-way local event fan-out, and pending call/ACK types.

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

    /// Commit an immutable response using a result-byte permit that was ALREADY
    /// reserved before the atomic termination decision, so commit cannot fail.
    pub(super) fn commit_reserved(
        self,
        op_id: u64,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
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
    }

    /// Commit a result-budget exhaustion error without requiring result bytes.
    pub(super) fn commit_budget_exhausted(
        self,
        op_id: u64,
        e2e: Option<super::super::E2eStatus>,
        limit: &IncomingLimit,
    ) {
        let error = resource_error(limit.cause, "result callback byte budget exhausted");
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
}

pub(super) enum DirectDeliver {
    Result(DirectResultCommitter),
    #[cfg(all(test, unix))]
    TestHook(Box<dyn FnOnce(u64, Result<MethodResponse, Error>) + Send>),
}

impl DirectDeliver {
    pub(super) fn result_pool(&self) -> Option<Arc<Callbacks>> {
        match self {
            Self::Result(c) => Some(c.pool.clone()),
            #[cfg(all(test, unix))]
            Self::TestHook(_) => None,
        }
    }

    pub(super) fn commit_error(self, op_id: u64, error: Error) {
        match self {
            Self::Result(c) => c.commit_error(op_id, error),
            #[cfg(all(test, unix))]
            Self::TestHook(f) => f(op_id, Err(error)),
        }
    }

    pub(super) fn commit_reserved(
        self,
        op_id: u64,
        response: MethodResponse,
        e2e: Option<super::super::E2eStatus>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        match self {
            Self::Result(c) => c.commit_reserved(
                op_id,
                response,
                e2e,
                permit.expect("reserved result permit"),
            ),
            #[cfg(all(test, unix))]
            Self::TestHook(f) => f(op_id, Ok(response)),
        }
    }

    pub(super) fn commit_budget_exhausted(
        self,
        op_id: u64,
        e2e: Option<super::super::E2eStatus>,
        limit: &IncomingLimit,
    ) {
        match self {
            Self::Result(c) => c.commit_budget_exhausted(op_id, e2e, limit),
            #[cfg(all(test, unix))]
            Self::TestHook(f) => f(
                op_id,
                Err(resource_error(
                    limit.cause,
                    "result callback byte budget exhausted",
                )),
            ),
        }
    }
}

pub(super) type DirectE2eCheck = Box<(Arc<Inner>, ServiceId, super::super::e2e::PendingReplyCheck)>;

pub(super) struct PendingDirectCall {
    pub(super) key: GrantKey,
    pub(super) generation: u64,
    pub(super) deadline: Instant,
    pub(super) e2e_check: Option<DirectE2eCheck>,
    pub(super) deliver: DirectDeliver,
}

impl PendingDirectCall {
    pub(super) fn timeout_error_with_effect(
        &self,
        message: &str,
        effect: E2eTimeoutEffect,
    ) -> Error {
        let mut timeout = err(ErrorCode::Timeout, message);
        if effect == E2eTimeoutEffect::StepNoNewDataOnce
            && let Some(boxed) = &self.e2e_check
        {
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
}

impl Drop for ClaimedWaiter {
    fn drop(&mut self) {
        self.conn.abort_claimed_reply(self.generation, self.op_id);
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
    pub(super) fn new() -> Self {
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

/// Completion handle for a deferred direct `ResponseSender::respond` / `respond_blocking`.
/// Dropping it before completion removes its pending acknowledgement entry.
pub(in crate::engine::application) struct DirectReplyAck {
    operation_id: u64,
    completion: Arc<AckCompletion>,
    conn: Weak<DirectConnection>,
    done: bool,
}

impl DirectReplyAck {
    pub(super) fn new(
        operation_id: u64,
        completion: Arc<AckCompletion>,
        conn: Weak<DirectConnection>,
    ) -> Self {
        Self {
            operation_id,
            completion,
            conn,
            done: false,
        }
    }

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

    /// Receive-time check & transition of a sent waiter from `Waiting` to
    /// `Claimed` at `Reply` header decode time, before reading payload bytes.
    /// The call remains in `pending_calls` and `pending_deliveries` with its
    /// deadline timer intact so timeout, hard revocation, cancellation, and
    /// disconnect retain full termination authority until [`Self::handle_reply`]
    /// atomically commits an outcome.
    #[inline]
    pub(super) fn claim_reply_waiter(
        self: &Arc<Self>,
        generation: u64,
        op_id: u64,
    ) -> ClaimedReply {
        let mut submit = self.submit.lock();
        match submit.core.claim_reply_waiter(generation, op_id) {
            DirectClaimDecision::Early => ClaimedReply::Early,
            DirectClaimDecision::Missing => ClaimedReply::Missing,
            DirectClaimDecision::Claimed { .. } => ClaimedReply::Waiter(ClaimedWaiter {
                conn: Arc::clone(self),
                generation,
                op_id,
            }),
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
        submit
            .insert_call(
                op_id,
                PendingDirectCall {
                    key,
                    generation,
                    deadline,
                    e2e_check,
                    deliver,
                },
            )
            .map_err(|_| {
                resource_error(
                    ResourceCause::BytesExhausted,
                    "direct pending record byte budget exhausted",
                )
            })?;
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
                if completed_sync {
                    submit.core.mark_call_sent(op_id, generation);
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
        let removed = {
            let mut submit = self.submit.lock();
            let now = submit.mono_now();
            submit.core.cancel_call(op_id, now).and_then(|generation| {
                let call = submit.pending_deliveries.remove(&op_id)?;
                if let Some(client) = submit.client.upgrade() {
                    client.remove_direct_deadline(call.deadline, op_id);
                }
                Some((generation, call))
            })
        };
        let Some((generation, call)) = removed else {
            return Err(err(ErrorCode::StaleHandle, "request is not pending"));
        };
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

fn check_route_before_e2e(route: &CallerRoute, method: u16) -> Result<bool, Error> {
    let submit = route.conn.submit.lock();
    if route.conn.closed.load(Ordering::Acquire) {
        return Ok(false);
    }
    match submit.core.check_caller_route(
        route.generation,
        to_proto_grant_key(route.key),
        method,
        false,
    ) {
        DirectRouteDecision::Admit { .. } => Ok(true),
        DirectRouteDecision::FallbackCentralized => Ok(false),
        DirectRouteDecision::RejectClosedAfterE2e | DirectRouteDecision::RejectInactive => {
            Err(err(ErrorCode::StaleHandle, "inactive method authorization"))
        }
    }
}

fn validate_route_for_submit(
    route: &CallerRoute,
    submit: &DirectSubmit,
    method: u16,
    has_e2e: bool,
) -> Result<Option<bool>, Error> {
    if route.conn.closed.load(Ordering::Acquire) {
        if has_e2e {
            return Err(err(
                ErrorCode::Unavailable,
                "direct route closed before send",
            ));
        }
        return Ok(None);
    }
    match submit.core.check_caller_route(
        route.generation,
        to_proto_grant_key(route.key),
        method,
        has_e2e,
    ) {
        DirectRouteDecision::Admit { is_ff } => Ok(Some(is_ff)),
        DirectRouteDecision::FallbackCentralized => Ok(None),
        DirectRouteDecision::RejectClosedAfterE2e => Err(err(
            ErrorCode::Unavailable,
            "direct route closed before send",
        )),
        DirectRouteDecision::RejectInactive => {
            Err(err(ErrorCode::StaleHandle, "inactive method authorization"))
        }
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
        let reservation = pool.reserve(256).map_err(DirectMiss::Err)?;
        if timeout.is_zero() {
            return Err(DirectMiss::Err(err(
                ErrorCode::Timeout,
                "application request deadline elapsed before send",
            )));
        }
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| DirectMiss::Err(err(ErrorCode::InvalidMessage, "deadline too large")))?;
        let local_deadline = LocalDeadline::from_timeout(timeout).ok_or_else(|| {
            DirectMiss::Err(err(
                ErrorCode::Unsupported,
                "cross-process monotonic clock unavailable for direct call",
            ))
        })?;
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
                match check_route_before_e2e(&route, method) {
                    Ok(true) => {}
                    Ok(false) => {
                        drop(tx_guard);
                        return Err(DirectMiss::NoRoute(payload, completion));
                    }
                    Err(e) => return Err(DirectMiss::Err(e)),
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
        let is_ff = match validate_route_for_submit(&route, &submit, method, has_e2e) {
            Ok(Some(is_ff)) => is_ff,
            Ok(None) => {
                drop(submit);
                drop(tx_guard);
                return Err(DirectMiss::NoRoute(protected_payload, completion));
            }
            Err(e) => {
                drop(submit);
                drop(tx_guard);
                return Err(DirectMiss::Err(e));
            }
        };
        let accepted_work = callbacks.acquire();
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
            let mut seen = HashSet::new();
            state
                .grants
                .values()
                .chain(state.draining.values())
                .filter(|g| {
                    g.role == DirectRole::Caller && seen.insert(Arc::as_ptr(&g.conn) as usize)
                })
                .map(|g| g.conn.clone())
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

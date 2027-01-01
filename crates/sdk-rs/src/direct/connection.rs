//! Online direct socket framing, bounded writer and receive tasks.

use super::*;

pub(super) struct PendingOneWaySend(Option<DirectSentCommitter>);

impl PendingOneWaySend {
    pub(super) fn new(committer: DirectSentCommitter) -> Self {
        Self(Some(committer))
    }

    pub(super) fn commit_sent(&mut self) {
        if let Some(c) = self.0.take() {
            c.commit_sent();
        }
    }

    pub(super) fn commit_error(&mut self, error: Error) {
        if let Some(c) = self.0.take() {
            c.commit_error(error);
        }
    }
}

impl Drop for PendingOneWaySend {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            c.commit_error(DirectConnection::disconnected_err());
        }
    }
}

pub(super) enum SendDisposition {
    CompletedSync(Option<DirectSentCommitter>),
    Queued,
}

pub(super) enum QueuedOp {
    None,
    OneWay(Box<PendingOneWaySend>),
    Request(u64),
    ReplyAck(u64),
}

pub(super) struct DirectQueued {
    pub(super) op: QueuedOp,
    pub(super) generation: u64,
    pub(super) deadline: Option<LocalDeadline>,
    pub(super) written: usize,
    pub(super) head: DirectHead,
    pub(super) payload: Payload,
    pub(super) _permit: tokio::sync::OwnedSemaphorePermit,
}

impl DirectQueued {
    fn one_way(&self) -> bool {
        matches!(self.op, QueuedOp::None | QueuedOp::OneWay(_)) && self.deadline.is_some()
    }
    pub(super) fn total_len(&self) -> usize {
        self.head.as_slice().len() + self.payload.len()
    }
}

/// Execution-layer container around [`DirectSubmitCore`] holding only
/// non-protocol objects (IPC grant metadata, delivery closures, ACK condvars,
/// and weak control-session handle).
pub(super) struct DirectSubmit {
    origin: Instant,
    pub(super) core: DirectSubmitCore,
    pub(super) grants: HashMap<u64, Arc<DirectGrant>>,
    pub(super) soft_draining_reasons: HashMap<u64, (GrantKey, Error)>,
    pub(super) pending_deliveries: HashMap<u64, PendingDirectCall>,
    pub(super) pending_acks: HashMap<u64, Arc<AckCompletion>>,
    /// Grant generations whose caller-side data frames have finished writing
    /// and that still owe an in-band FIFO `DirectMessage::GrantDrained` frame
    /// to the peer. Drained by the writer task without competing for data
    /// `send_budget` or `send_queue`. Each item is `(generation, written)`.
    pub(super) pending_grant_drains: VecDeque<(u64, usize)>,
    /// Generations detached while queued frames of that generation were still
    /// in `send_queue`; promoted to `pending_grant_drains` once their final
    /// queued write completes (`outstanding_write_count == 0`).
    pub(super) deferred_grant_drains: HashSet<u64>,
    /// True iff the head frame in `send_queue` was partially written by a
    /// direct `try_write_vectored`, so the writer task must finish that frame
    /// before emitting any `pending_grant_drains` control frame.
    pub(super) partial_frame_in_queue: bool,
    /// True while the writer task has popped one entry from
    /// `pending_grant_drains` and is actively writing that `GrantDrained` frame.
    pub(super) in_flight_grant_drain: bool,
    /// Caller generations that suffered hard authority revocation while still
    /// having queued frames in `send_queue`; `written == 0` one-way frames for
    /// these generations fail with the revocation error instead of being sent.
    pub(super) hard_revoked_writes: HashMap<u64, Error>,
    /// Deferred socket teardown for a sole-grant normal `local_detach` while
    /// already-accepted one-way frames are still flushing from `send_queue`.
    pub(super) deferred_local_close: Option<Error>,
    pub(super) client: Weak<Client>,
}

pub(super) struct DetachedGrantOutcome {
    pub(super) is_empty: bool,
    pub(super) defer_close: bool,
    pub(super) drain_transport_err: Option<Error>,
    pub(super) calls: Vec<(u64, PendingDirectCall)>,
    pub(super) acks: Vec<Arc<AckCompletion>>,
    pub(super) retained_ff: Option<RetainedFfHandle>,
}

pub(super) struct DrainedDirectSubmit {
    pub(super) keys: Vec<(u64, GrantKey)>,
    pub(super) calls: Vec<(u64, PendingDirectCall)>,
    pub(super) acks: Vec<Arc<AckCompletion>>,
}

impl DirectSubmit {
    pub(super) fn new(origin: Instant) -> Self {
        Self {
            origin,
            core: DirectSubmitCore::new(
                DIRECT_PENDING_BYTES,
                DIRECT_PENDING_REQUEST_WEIGHT,
                DIRECT_PENDING_ACK_WEIGHT,
            ),
            grants: HashMap::new(),
            soft_draining_reasons: HashMap::new(),
            pending_deliveries: HashMap::new(),
            pending_acks: HashMap::new(),
            pending_grant_drains: VecDeque::new(),
            deferred_grant_drains: HashSet::new(),
            partial_frame_in_queue: false,
            in_flight_grant_drain: false,
            hard_revoked_writes: HashMap::new(),
            deferred_local_close: None,
            client: Weak::new(),
        }
    }

    /// Total caller-side drain obligations currently reserved on this
    /// connection: installed caller grants + deferred + queued + in-flight
    /// `GrantDrained` frames. Bounded at `DIRECT_MAX_PENDING_GRANT_DRAINS`.
    #[inline]
    pub(super) fn grant_drain_obligations(&self) -> usize {
        self.grants.len()
            + self.deferred_grant_drains.len()
            + self.pending_grant_drains.len()
            + usize::from(self.in_flight_grant_drain)
    }

    #[inline]
    pub(super) fn mono_from_instant(&self, at: Instant) -> MonoTime {
        MonoTime::from_micros(
            at.saturating_duration_since(self.origin)
                .as_micros()
                .min(u64::MAX as u128) as u64,
        )
    }

    #[inline]
    pub(super) fn mono_now(&self) -> MonoTime {
        self.mono_from_instant(Instant::now())
    }

    pub(super) fn can_admit(&self, weight: usize) -> Result<(), (usize, usize, usize)> {
        self.core.can_admit_weight(weight)
    }

    pub(super) fn insert_call(
        &mut self,
        op_id: u64,
        call: PendingDirectCall,
    ) -> Result<(), (usize, usize, usize)> {
        let dl = self.mono_from_instant(call.deadline);
        self.core.admit_call(
            op_id,
            to_proto_grant_key(call.key),
            call.generation,
            dl,
            call.e2e_check.is_some(),
        )?;
        self.pending_deliveries.insert(op_id, call);
        Ok(())
    }

    pub(super) fn remove_call(&mut self, op_id: u64) -> Option<PendingDirectCall> {
        let _ = self.core.remove_call(op_id)?;
        let call = self.pending_deliveries.remove(&op_id)?;
        if let Some(client) = self.client.upgrade() {
            client.remove_direct_deadline(call.deadline, op_id)
        }
        Some(call)
    }

    pub(super) fn insert_ack(
        &mut self,
        op_id: u64,
        generation: u64,
        completion: Arc<AckCompletion>,
    ) -> Result<(), (usize, usize, usize)> {
        self.core.admit_ack(op_id, generation)?;
        self.pending_acks.insert(op_id, completion);
        Ok(())
    }

    pub(super) fn remove_ack(&mut self, op_id: u64) -> Option<Arc<AckCompletion>> {
        let _ = self.core.remove_ack(op_id)?;
        self.pending_acks.remove(&op_id)
    }

    pub(super) fn drain_all(&mut self) -> DrainedDirectSubmit {
        if let Some(client) = self.client.upgrade() {
            for (&id, call) in &self.pending_deliveries {
                client.remove_direct_deadline(call.deadline, id)
            }
        }
        let (keys, call_ids, ack_ids) = self.core.fail_all();
        self.soft_draining_reasons.clear();
        self.grants.clear();
        self.pending_grant_drains.clear();
        self.deferred_grant_drains.clear();
        self.partial_frame_in_queue = false;
        self.in_flight_grant_drain = false;
        self.hard_revoked_writes.clear();
        self.deferred_local_close = None;
        let keys = keys
            .into_iter()
            .map(|(g, k)| (g, from_proto_grant_key(k)))
            .collect();
        let mut calls = Vec::with_capacity(call_ids.len());
        for id in call_ids {
            if let Some(call) = self.pending_deliveries.remove(&id) {
                calls.push((id, call));
            }
        }
        let mut acks = Vec::with_capacity(ack_ids.len());
        for id in ack_ids {
            if let Some(ack) = self.pending_acks.remove(&id) {
                acks.push(ack);
            }
        }
        DrainedDirectSubmit { keys, calls, acks }
    }
}

impl DirectConnection {
    pub(in crate::engine) fn expire_call(self: &Arc<Self>, op_id: u64) {
        let expired = {
            let mut submit = self.submit.lock();
            let now = submit.mono_now();
            submit
                .core
                .expire_call(op_id, now)
                .and_then(|(generation, e2e)| {
                    let call = submit.pending_deliveries.remove(&op_id)?;
                    if let Some(client) = submit.client.upgrade() {
                        client.remove_direct_deadline(call.deadline, op_id);
                    }
                    Some((generation, e2e, call))
                })
        };
        if let Some((generation, e2e_effect, call)) = expired {
            let _ = self.send_control(&DirectMessage::Cancel {
                generation,
                operation_id: op_id,
                deadline_elapsed: true,
            });
            let timeout = call.timeout_error_with_effect(
                "application request deadline elapsed; execution may have occurred",
                e2e_effect,
            );
            call.deliver.commit_error(op_id, timeout);
            self.try_complete_soft_drain(generation);
        }
    }

    /// Enter soft-drain for a caller grant (`trace --include-direct`): stop
    /// accepting new method submissions while letting already-submitted RR/FF
    /// calls finish cleanly on the existing `socketpair`.
    pub(super) fn begin_caller_soft_drain(
        self: &Arc<Self>,
        key: GrantKey,
        generation: u64,
        reason: Error,
    ) {
        {
            let mut submit = self.submit.lock();
            if self.closed.load(Ordering::Acquire) || !submit.core.begin_soft_drain(generation) {
                return;
            }
            submit
                .soft_draining_reasons
                .insert(generation, (key, reason));
        }
        self.try_complete_soft_drain(generation);
    }

    pub(super) fn finish_queued_write(self: &Arc<Self>, generation: u64) {
        let (should_check, transport_err, deferred_close) = {
            let mut submit = self.submit.lock();
            submit.core.record_write_finished(generation);
            let mut transport_err = None;
            let mut deferred_close = None;
            if submit.core.outstanding_write_count(generation) == 0 {
                submit.hard_revoked_writes.remove(&generation);
                if submit.deferred_grant_drains.remove(&generation)
                    && let Err(e) = self.enqueue_grant_drained_locked(&mut submit, generation)
                {
                    transport_err = Some(e);
                }
                if submit.core.is_empty() && !submit.core.has_any_outstanding_writes() {
                    deferred_close = submit.deferred_local_close.take();
                }
            }
            (
                submit.core.has_soft_draining(),
                transport_err,
                deferred_close,
            )
        };
        if let Some(err) = transport_err {
            self.fail_all("control_write_error", err);
            return;
        }
        if let Some(reason) = deferred_close {
            self.fail_all("local_detach", reason);
            return;
        }
        if should_check {
            self.try_complete_soft_drain(generation);
        }
    }

    fn enqueue_grant_drained_locked(
        &self,
        submit: &mut DirectSubmit,
        generation: u64,
    ) -> Result<(), Error> {
        if submit.core.is_closed() || self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        if submit
            .pending_grant_drains
            .iter()
            .any(|(g, _)| *g == generation)
        {
            return Ok(());
        }
        let (head, _) =
            encode_direct_frame(&DirectMessage::GrantDrained { generation }, IPC_QUEUE_BYTES)
                .map_err(io_error)?;
        let mut written = 0usize;
        if self.outstanding.load(Ordering::Acquire) == 0 {
            let bytes = head.as_slice();
            match self.output.try_write_vectored(&[io::IoSlice::new(bytes)]) {
                Ok(0) => {
                    return Err(err(
                        ErrorCode::Transport,
                        "direct socket write returned zero",
                    ));
                }
                Ok(n) if n == bytes.len() => {
                    self.maybe_recover_flag(
                        REJ_GRANT_DRAINS,
                        ResourceKind::DirectSendQueue,
                        ResourceCause::ItemsExhausted,
                    );
                    return Ok(());
                }
                Ok(n) => written = n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(Error::new(ErrorCode::Transport, e.to_string())),
            }
        }
        self.outstanding.fetch_add(1, Ordering::Release);
        submit.pending_grant_drains.push_back((generation, written));
        self.control_drain_notify.notify_one();
        Ok(())
    }

    fn pop_pending_grant_drain(&self) -> Option<(u64, usize)> {
        let mut submit = self.submit.lock();
        if submit.partial_frame_in_queue {
            return None;
        }
        let item = submit.pending_grant_drains.pop_front()?;
        submit.in_flight_grant_drain = true;
        Some(item)
    }

    fn finish_grant_drain_write(&self) {
        self.submit.lock().in_flight_grant_drain = false;
        self.outstanding.fetch_sub(1, Ordering::AcqRel);
        self.maybe_recover_flag(
            REJ_GRANT_DRAINS,
            ResourceKind::DirectSendQueue,
            ResourceCause::ItemsExhausted,
        );
    }

    fn has_ready_grant_drain(&self) -> bool {
        let submit = self.submit.lock();
        !submit.partial_frame_in_queue && !submit.pending_grant_drains.is_empty()
    }

    pub(super) fn abort_claimed_reply(self: &Arc<Self>, generation: u64, op_id: u64) {
        let terminal = {
            let mut submit = self.submit.lock();
            let now = submit.mono_now();
            submit
                .core
                .abort_claimed_reply(generation, op_id, now)
                .and_then(|(term, e2e_effect)| {
                    let call = submit.pending_deliveries.remove(&op_id)?;
                    if let Some(client) = submit.client.upgrade() {
                        client.remove_direct_deadline(call.deadline, op_id);
                    }
                    Some((term, e2e_effect, call))
                })
        };
        if let Some((term, e2e_effect, call)) = terminal {
            let error = match term {
                TerminalKind::Timeout => call.timeout_error_with_effect(
                    "application request deadline elapsed; execution may have occurred",
                    e2e_effect,
                ),
                _ => Self::disconnected_err(),
            };
            call.deliver.commit_error(op_id, error);
        }
        self.try_complete_soft_drain(generation);
    }

    pub(super) fn try_complete_soft_drain(self: &Arc<Self>, generation: u64) {
        let completed = {
            let mut submit = self.submit.lock();
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let Some((submit_empty, _still_draining)) =
                submit.core.try_complete_soft_drain(generation)
            else {
                return;
            };
            let Some((key, reason)) = submit.soft_draining_reasons.remove(&generation) else {
                return;
            };
            let had_grant = submit.grants.remove(&generation).is_some();
            // Schedule reliable in-band FIFO `GrantDrained` atomically under
            // the same `submit` lock so `grant_drain_obligations()` never dips
            // between removing `submit.grants` and queuing the drain frame.
            let drain_err = if !submit_empty && self.role == DirectRole::Caller && had_grant {
                self.enqueue_grant_drained_locked(&mut submit, generation)
                    .err()
            } else {
                None
            };
            (key, submit_empty, reason, drain_err)
        };
        let (key, submit_empty, reason, drain_err) = completed;
        if let Some(manager) = self.manager.upgrade() {
            manager.on_grant_drain_completed(key, generation);
        }
        if let Some(e) = drain_err {
            self.fail_all("control_write_error", e);
            return;
        }
        let close_socket = submit_empty && self.provider.lock().core.is_empty();
        if close_socket {
            self.fail_all("soft_drain_complete", reason);
        }
    }

    fn handle_peer_grant_drained(self: &Arc<Self>, generation: u64) {
        let out = self.detach_grant_preserving_ff(generation);
        if let Some(manager) = self.manager.upgrade() {
            if let Some((key, gen_id, active_ff)) = out.retained_ff {
                manager.register_ff_draining(key, gen_id, Arc::downgrade(self), active_ff);
            }
            manager.remove_grant_by_generation(self, generation);
        }
        let reason = Self::disconnected_err();
        if out.is_empty {
            self.fail_all("caller_detach_drain", reason.clone());
        }
        for (id, call) in out.calls {
            call.deliver.commit_error(id, reason.clone());
        }
        for ack in out.acks {
            ack.finish(Err(reason.clone()));
        }
    }
}

/// One daemon-authorized socket pair endpoint.
pub(in crate::engine) struct DirectConnection {
    pub(super) manager: Weak<DirectManager>,
    pub(super) channel: Option<u64>,
    pub(super) attached: tokio::sync::Notify,
    pub(super) control_drain_notify: tokio::sync::Notify,
    pub(super) owner_app: String,
    pub(super) owner_boot: u64,
    pub(super) owner_session: u64,
    pub(super) peer_session: Session,
    pub(super) peer_app: String,
    pub(super) role: DirectRole,
    pub(super) output: Arc<local_transport::Output>,
    pub(super) send_queue: tokio::sync::mpsc::Sender<DirectQueued>,
    pub(super) outstanding: AtomicUsize,
    pub(super) send_budget: Arc<tokio::sync::Semaphore>,
    pub(super) submit: Mutex<DirectSubmit>,
    pub(super) provider: Mutex<ProviderState>,
    pub(super) stop: tokio::sync::watch::Sender<bool>,
    pub(super) closed: AtomicBool,
    pub(super) session_authority_gate: Arc<AtomicBool>,
    // Track per-connection rejections so a healthy peer never clears another
    // peer's rate-limited active incident on the shared RejectionTracker.
    pub(super) rejected_flags: AtomicU8,
    pub(super) rejections: Arc<RejectionTracker>,
    #[cfg(test)]
    pub(super) io_thread: std::sync::OnceLock<std::thread::ThreadId>,
}

impl DirectConnection {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        manager: Weak<DirectManager>,
        owner_app: String,
        owner_boot: u64,
        owner_session: u64,
        peer_session: Session,
        peer_app: String,
        role: DirectRole,
        output: Arc<local_transport::Output>,
        rejections: Arc<RejectionTracker>,
        session_authority_gate: Arc<AtomicBool>,
        channel: Option<u64>,
    ) -> (Arc<Self>, tokio::sync::mpsc::Receiver<DirectQueued>) {
        let (send_queue, rx) = tokio::sync::mpsc::channel(DIRECT_SEND_QUEUE_ITEMS);
        let (stop, _) = tokio::sync::watch::channel(false);
        let origin = Instant::now();
        (
            Arc::new(Self {
                manager,
                channel,
                attached: tokio::sync::Notify::new(),
                control_drain_notify: tokio::sync::Notify::new(),
                owner_app,
                owner_boot,
                owner_session,
                peer_session,
                peer_app,
                role,
                output,
                send_queue,
                outstanding: AtomicUsize::new(0),
                send_budget: Arc::new(tokio::sync::Semaphore::new(DIRECT_LANE_BYTES)),
                submit: Mutex::new(DirectSubmit::new(origin)),
                provider: Mutex::new(ProviderState::new()),
                stop,
                closed: AtomicBool::new(false),
                session_authority_gate,
                rejected_flags: AtomicU8::new(0),
                rejections,
                #[cfg(test)]
                io_thread: std::sync::OnceLock::new(),
            }),
            rx,
        )
    }

    pub(super) fn disconnected_err() -> Error {
        err(
            ErrorCode::Disconnected,
            "direct connection ended; no automatic replay",
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_with_submit_locked(
        &self,
        submit: &mut DirectSubmit,
        head: DirectHead,
        payload: Payload,
        op: QueuedOp,
        generation: u64,
        deadline: Option<LocalDeadline>,
        check_expired: bool,
        stage: &'static str,
    ) -> Result<bool, Error> {
        self.send_with_submit_locked_inner(
            submit,
            head,
            payload,
            op,
            None,
            generation,
            deadline,
            check_expired,
            stage,
        )
        .map(|d| matches!(d, SendDisposition::CompletedSync(_)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn send_with_submit_locked_inner(
        &self,
        submit: &mut DirectSubmit,
        head: DirectHead,
        payload: Payload,
        op: QueuedOp,
        one_way_committer: Option<DirectSentCommitter>,
        generation: u64,
        deadline: Option<LocalDeadline>,
        check_expired: bool,
        stage: &'static str,
    ) -> Result<SendDisposition, Error> {
        if submit.core.is_closed() || self.closed.load(Ordering::Acquire) {
            return Err(Self::disconnected_err());
        }
        let weight = head
            .as_slice()
            .len()
            .checked_add(payload.len())
            .ok_or_else(|| {
                let used =
                    DIRECT_LANE_BYTES.saturating_sub(self.send_budget.available_permits()) as u64;
                self.record_rejection(
                    ResourceKind::DirectLaneBytes,
                    ResourceCause::SingleItemTooLarge,
                    stage,
                    used,
                    DIRECT_LANE_BYTES as u64,
                    u64::MAX,
                );
                resource_error(ResourceCause::SingleItemTooLarge, "direct lane byte budget")
            })?;
        let permit = self
            .send_budget
            .clone()
            .try_acquire_many_owned(u32::try_from(weight).map_err(|_| {
                let used =
                    DIRECT_LANE_BYTES.saturating_sub(self.send_budget.available_permits()) as u64;
                self.record_rejection(
                    ResourceKind::DirectLaneBytes,
                    ResourceCause::SingleItemTooLarge,
                    stage,
                    used,
                    DIRECT_LANE_BYTES as u64,
                    weight as u64,
                );
                resource_error(ResourceCause::SingleItemTooLarge, "direct lane byte budget")
            })?)
            .map_err(|_| {
                let cause = if weight > DIRECT_LANE_BYTES {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                let used =
                    DIRECT_LANE_BYTES.saturating_sub(self.send_budget.available_permits()) as u64;
                if cause == ResourceCause::BytesExhausted {
                    self.rejected_flags
                        .fetch_or(REJ_LANE_BYTES, Ordering::Release);
                }
                self.record_rejection(
                    ResourceKind::DirectLaneBytes,
                    cause,
                    stage,
                    used,
                    DIRECT_LANE_BYTES as u64,
                    weight as u64,
                );
                resource_error(cause, "direct lane byte budget")
            })?;

        let tx_slot = self.send_queue.try_reserve().map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                let used =
                    DIRECT_SEND_QUEUE_ITEMS.saturating_sub(self.send_queue.capacity()) as u64;
                self.rejected_flags
                    .fetch_or(REJ_SEND_QUEUE, Ordering::Release);
                self.record_rejection(
                    ResourceKind::DirectSendQueue,
                    ResourceCause::ItemsExhausted,
                    stage,
                    used,
                    DIRECT_SEND_QUEUE_ITEMS as u64,
                    1,
                );
                resource_error(ResourceCause::ItemsExhausted, "direct lane queue full")
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => Self::disconnected_err(),
        })?;

        // When `deadline` was computed prior to acquiring `submit`, verify it
        // once more immediately before writing; freshly-computed deadlines under
        // the lock skip the redundant clock syscall.
        if check_expired
            && let Some(deadline) = deadline
            && deadline.is_expired() != Some(false)
        {
            return Err(err(
                ErrorCode::Timeout,
                "application request deadline elapsed before send",
            ));
        }

        let mut written = 0usize;
        if self.outstanding.load(Ordering::Acquire) == 0 {
            let parts = [
                io::IoSlice::new(head.as_slice()),
                io::IoSlice::new(payload.as_slice()),
            ];
            let active = if payload.is_empty() {
                &parts[..1]
            } else {
                &parts[..]
            };
            match self.output.try_write_vectored(active) {
                Ok(0) => {
                    return Err(err(
                        ErrorCode::Transport,
                        "direct socket write returned zero",
                    ));
                }
                Ok(n) if n == weight => {
                    self.maybe_recover_flag(
                        REJ_LANE_BYTES,
                        ResourceKind::DirectLaneBytes,
                        ResourceCause::BytesExhausted,
                    );
                    self.maybe_recover_flag(
                        REJ_SEND_QUEUE,
                        ResourceKind::DirectSendQueue,
                        ResourceCause::ItemsExhausted,
                    );
                    return Ok(SendDisposition::CompletedSync(one_way_committer));
                }
                Ok(n) => written = n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(Error::new(ErrorCode::Transport, e.to_string())),
            }
        }

        let queued_op = match one_way_committer {
            Some(c) => QueuedOp::OneWay(Box::new(PendingOneWaySend::new(c))),
            None => op,
        };
        submit.core.record_write_queued(generation);
        if written > 0 {
            submit.partial_frame_in_queue = true;
        }
        self.outstanding.fetch_add(1, Ordering::Release);
        tx_slot.send(DirectQueued {
            op: queued_op,
            generation,
            deadline,
            written,
            head,
            payload,
            _permit: permit,
        });
        self.maybe_recover_flag(
            REJ_LANE_BYTES,
            ResourceKind::DirectLaneBytes,
            ResourceCause::BytesExhausted,
        );
        self.maybe_recover_flag(
            REJ_SEND_QUEUE,
            ResourceKind::DirectSendQueue,
            ResourceCause::ItemsExhausted,
        );
        Ok(SendDisposition::Queued)
    }

    pub(super) fn record_rejection(
        &self,
        kind: ResourceKind,
        cause: ResourceCause,
        stage: &'static str,
        used: u64,
        limit: u64,
        requested: u64,
    ) {
        self.rejections.record_rejection(
            kind,
            resource_reason(cause),
            format_args!(
                "boot={} session={} app={} peer={} path=direct stage={stage} used={used} limit={limit} requested={requested}",
                self.owner_boot, self.owner_session, self.owner_app, self.peer_app
            ),
        );
    }

    #[inline]
    pub(super) fn maybe_recover_flag(&self, bit: u8, kind: ResourceKind, cause: ResourceCause) {
        if self.rejected_flags.load(Ordering::Relaxed) & bit != 0
            && self.rejected_flags.fetch_and(!bit, Ordering::AcqRel) & bit != 0
        {
            maybe_recover_direct(&self.rejections, kind, cause);
        }
    }

    pub(super) fn send_control(self: &Arc<Self>, msg: &DirectMessage) -> Result<bool, Error> {
        let (head, _) = encode_direct_frame(msg, IPC_QUEUE_BYTES).map_err(io_error)?;
        let payload = match msg {
            DirectMessage::Request { payload, .. } | DirectMessage::Reply { payload, .. } => {
                payload.clone()
            }
            _ => Payload::new(),
        };
        let generation = match msg {
            DirectMessage::Cancel { generation, .. }
            | DirectMessage::ReplyAck { generation, .. }
            | DirectMessage::GrantDrained { generation }
            | DirectMessage::Request { generation, .. }
            | DirectMessage::Reply { generation, .. } => *generation,
        };
        let mut submit = self.submit.lock();
        let res = self.send_with_submit_locked(
            &mut submit,
            head,
            payload,
            QueuedOp::None,
            generation,
            None,
            false,
            "send_control",
        );
        drop(submit);
        match res {
            Ok(completed_sync) => Ok(completed_sync),
            Err(e) if e.code == ErrorCode::Transport => {
                self.fail_all("control_write_error", e.clone());
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
}

impl DirectConnection {
    pub(super) fn detach_grant_preserving_ff(&self, generation: u64) -> DetachedGrantOutcome {
        self.detach_grant_inner(generation, false, false, None, None)
    }

    pub(super) fn detach_grant_with_policy(
        &self,
        generation: u64,
        enqueue_drain_if_shared: bool,
        hard_revoke_reason: Option<Error>,
        defer_local_close_reason: Option<Error>,
    ) -> DetachedGrantOutcome {
        self.detach_grant_inner(
            generation,
            true,
            enqueue_drain_if_shared,
            hard_revoke_reason,
            defer_local_close_reason,
        )
    }

    fn detach_grant_inner(
        &self,
        generation: u64,
        revoke_authority: bool,
        enqueue_drain_if_shared: bool,
        hard_revoke_reason: Option<Error>,
        defer_local_close_reason: Option<Error>,
    ) -> DetachedGrantOutcome {
        let (submit_empty, defer_close, drain_transport_err, calls, acks) = {
            let mut submit = self.submit.lock();
            submit.soft_draining_reasons.remove(&generation);
            let had_grant = submit.grants.remove(&generation).is_some();
            let (submit_empty, call_ids, ack_ids) = submit.core.detach_grant(generation);
            let client = submit.client.upgrade();
            let mut calls = Vec::with_capacity(call_ids.len());
            for id in call_ids {
                if let Some(call) = submit.pending_deliveries.remove(&id) {
                    if let Some(ref c) = client {
                        c.remove_direct_deadline(call.deadline, id);
                    }
                    calls.push((id, call));
                }
            }
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.pending_acks.remove(&id) {
                    acks.push(ack);
                }
            }
            let gen_has_writes = submit.core.outstanding_write_count(generation) > 0;
            if let Some(revoke_err) = hard_revoke_reason
                && gen_has_writes
            {
                submit.hard_revoked_writes.insert(generation, revoke_err);
            }
            let mut defer_close = false;
            let mut drain_transport_err = None;
            if self.role == DirectRole::Caller {
                if !submit_empty {
                    // On a shared live socketpair, normal caller detach
                    // (`local_detach` or daemon-relayed normal close) schedules
                    // an in-band FIFO `GrantDrained` frame strictly after all
                    // queued write jobs of `generation` finish. Hard authority
                    // revocations are delivered to both peers by the daemon and
                    // do not emit a redundant `GrantDrained`.
                    if enqueue_drain_if_shared
                        && had_grant
                        && !submit.core.is_closed()
                        && !self.closed.load(Ordering::Acquire)
                    {
                        if gen_has_writes {
                            submit.deferred_grant_drains.insert(generation);
                        } else if let Err(e) =
                            self.enqueue_grant_drained_locked(&mut submit, generation)
                        {
                            drain_transport_err = Some(e);
                        }
                    }
                } else if let Some(close_reason) = defer_local_close_reason
                    && submit.core.has_any_outstanding_writes()
                {
                    submit.deferred_local_close = Some(close_reason);
                    defer_close = true;
                }
            }
            (submit_empty, defer_close, drain_transport_err, calls, acks)
        };
        let (provider_empty, retained_ff) = self
            .provider
            .lock()
            .detach_slot(generation, revoke_authority);
        self.attached.notify_waiters();
        DetachedGrantOutcome {
            is_empty: submit_empty && provider_empty,
            defer_close,
            drain_transport_err,
            calls,
            acks,
            retained_ff,
        }
    }

    pub(super) fn begin_caller_detach_drain(
        &self,
        generation: u64,
    ) -> Option<Vec<Arc<AckCompletion>>> {
        let acks = {
            let mut submit = self.submit.lock();
            if submit.core.is_closed()
                || self.closed.load(Ordering::Acquire)
                || !submit
                    .grants
                    .get(&generation)
                    .is_some_and(|g| !g.fire_and_forget.is_empty())
            {
                return None;
            }
            let ack_ids = submit.core.drain_acks_for_generation(generation);
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.pending_acks.remove(&id) {
                    acks.push(ack);
                }
            }
            acks
        };
        let mut provider = self.provider.lock();
        if !provider.close_peer_detached(generation) {
            return None;
        }
        Some(acks)
    }

    pub(super) fn fail_all(self: &Arc<Self>, stage: &str, reason: Error) {
        // Peer-side socket teardown or write EPIPE/ECONNRESET while the caller
        // departs is not an authority revocation; already-admitted Fire-and-Forget
        // work retains its authority gate until completion or an explicit local/
        // daemon hard revocation (`daemon_detach`, `control_disconnect`, etc.).
        let peer_closed = matches!(
            stage,
            "read_error"
                | "caller_detach_drain"
                | "one_way_write"
                | "writer_error"
                | "reply_write_error"
                | "provider_error_reply"
        );
        if self.closed.swap(true, Ordering::AcqRel) {
            if !peer_closed {
                self.provider.lock().close_all_gates();
            }
            return;
        }
        self.stop.send_replace(true);
        self.output.shutdown_both();
        let DrainedDirectSubmit {
            keys: caller_keys,
            calls,
            acks,
        } = self.submit.lock().drain_all();
        let (provider_keys, retained_ff) = self.provider.lock().fail_all(peer_closed);

        let expected_teardown = matches!(
            stage,
            "local_detach" | "daemon_detach" | "caller_detach_drain" | "soft_drain_complete"
        );
        if expected_teardown {
            app_log::debug(
                "sdk.direct",
                format_args!(
                    "boot={} session={} app={} peer={} stage={stage} error={:?} caller_grants={} provider_grants={} pending_calls={}",
                    self.owner_boot,
                    self.owner_session,
                    self.owner_app,
                    self.peer_app,
                    reason.code,
                    caller_keys.len(),
                    provider_keys.len(),
                    calls.len()
                ),
            );
        } else {
            static FAIL_ALL_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FAIL_ALL_RATE.check() {
                app_log::warn(
                    "sdk.direct",
                    format_args!(
                        "boot={} session={} app={} peer={} stage={stage} error={:?} detail={} caller_grants={} provider_grants={} pending_calls={}{}",
                        self.owner_boot,
                        self.owner_session,
                        self.owner_app,
                        self.peer_app,
                        reason.code,
                        reason.message,
                        caller_keys.len(),
                        provider_keys.len(),
                        calls.len(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }

        if let Some(manager) = self.manager.upgrade() {
            manager.on_connection_failed(
                self,
                caller_keys,
                provider_keys,
                retained_ff,
                (stage != "daemon_detach" && stage != "soft_drain_complete")
                    .then_some(reason.clone()),
            );
        }
        for (id, call) in calls {
            call.deliver.commit_error(id, reason.clone());
        }
        for ack in acks {
            ack.finish(Err(reason.clone()));
        }
    }

    pub(super) fn spawn_tasks(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        mut queue: tokio::sync::mpsc::Receiver<DirectQueued>,
        io: &tokio::runtime::Handle,
    ) -> Result<(), Error> {
        let weak_conn = Arc::downgrade(self);
        let mut stop = self.stop.subscribe();
        let writer_output = self.output.clone();
        io.spawn(async move {
            loop {
                if *stop.borrow() {
                    break;
                }
                let Some(conn) = weak_conn.upgrade() else {
                    break;
                };
                // Drain ready in-band `GrantDrained` frames whenever the wire
                // is at a clean frame boundary (not mid-partial-write).
                if let Some((generation, written)) = conn.pop_pending_grant_drain() {
                    let write_res = tokio::select! {
                        biased;
                        _ = stop.changed() => break,
                        res = drain_grant_drained(&writer_output, generation, written) => res,
                    };
                    if let Err(e) = write_res {
                        conn.fail_all(
                            "writer_error",
                            Error::new(ErrorCode::Transport, e.to_string()),
                        );
                        break;
                    }
                    conn.finish_grant_drain_write();
                    continue;
                }
                let notified = conn.control_drain_notify.notified();
                if conn.has_ready_grant_drain() {
                    continue;
                }
                enum WriterWork {
                    ControlDrain,
                    Frame(DirectQueued),
                }
                let work = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    _ = notified => WriterWork::ControlDrain,
                    job = queue.recv() => match job { Some(job) => WriterWork::Frame(job), None => break },
                };
                let WriterWork::Frame(frame) = work else {
                    continue;
                };
                if frame.written > 0 {
                    conn.submit.lock().partial_frame_in_queue = false;
                }
                let write_res = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    res = async {
                        if frame.one_way() && !queue.is_empty() {
                            drain_backlog(&conn, &writer_output, frame, &mut queue).await
                        } else {
                            let generation = frame.generation;
                            drain_direct_frame(&conn, &writer_output, frame).await?;
                            conn.finish_queued_write(generation);
                            Ok(())
                        }
                    } => res,
                };
                if let Err(e) = write_res {
                    conn.fail_all(
                        "writer_error",
                        Error::new(ErrorCode::Transport, e.to_string()),
                    );
                    break;
                }
                conn.outstanding.fetch_sub(1, Ordering::AcqRel);
            }
        });

        let weak_conn = Arc::downgrade(self);
        let weak_app = Arc::downgrade(app);
        let mut stop = self.stop.subscribe();
        let mut reader = someipx_ipc::buffered_lane(local_transport::Reader(self.output.clone()));
        let buffers = ReceiveBuffers::new(IPC_QUEUE_BYTES);
        let receive = async move {
            #[cfg(test)]
            if let Some(conn) = weak_conn.upgrade() {
                let _ = conn.io_thread.set(std::thread::current().id());
            }
            let mut burst = FrameBurst::default();
            loop {
                if *stop.borrow() {
                    break;
                }
                let Some(hook_conn) = weak_conn.upgrade() else {
                    break;
                };
                let received = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    result = burst.receive(read_direct_frame_budgeted(
                        &mut reader,
                        &buffers,
                        IPC_QUEUE_BYTES,
                        |generation, op_id| hook_conn.claim_reply_waiter(generation, op_id),
                    )) => result,
                };
                drop(hook_conn);
                let Some(conn) = weak_conn.upgrade() else {
                    break;
                };
                let frame = match received {
                    Ok(frame) => frame,
                    Err(e) => {
                        let reason = if e.kind() == io::ErrorKind::UnexpectedEof {
                            Self::disconnected_err()
                        } else {
                            Error::new(ErrorCode::Transport, e.to_string())
                        };
                        conn.fail_all("read_error", reason);
                        break;
                    }
                };
                match frame.message {
                    DirectMessage::Reply {
                        generation,
                        operation_id,
                        message_type,
                        return_code,
                        flags,
                        failure_cause,
                        wire_prefix,
                        payload,
                    } => {
                        conn.handle_reply(
                            generation,
                            operation_id,
                            message_type,
                            return_code,
                            flags,
                            failure_cause,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                            frame.reply_mark.unwrap_or(ClaimedReply::Missing),
                        );
                    }
                    DirectMessage::ReplyAck {
                        generation,
                        operation_id,
                        status,
                    } => conn.handle_reply_ack(generation, operation_id, status),
                    DirectMessage::Request {
                        generation,
                        operation_id,
                        method,
                        flags,
                        deadline,
                        wire_prefix,
                        payload,
                    } => {
                        let Some(app) = weak_app.upgrade() else {
                            break;
                        };
                        let one_way =
                            (flags & FLAG_ONE_WAY) != 0 || conn.role == DirectRole::Caller;
                        let mut ff = false;
                        if conn.channel.is_some() {
                            enum Lookup {
                                Grant(Arc<DirectGrant>),
                                Detached,
                                Missing { evicted: bool },
                            }
                            let lookup = || {
                                let submit = conn.submit.lock();
                                match submit.core.lookup_incoming(generation) {
                                    DirectIncomingLookup::Active => submit
                                        .grants
                                        .get(&generation)
                                        .cloned()
                                        .map_or(Lookup::Detached, Lookup::Grant),
                                    DirectIncomingLookup::Detached => Lookup::Detached,
                                    DirectIncomingLookup::Missing { evicted } => {
                                        Lookup::Missing { evicted }
                                    }
                                }
                            };
                            let resolved = match lookup() {
                                Lookup::Missing { evicted: true } if one_way => {
                                    Lookup::Missing { evicted: true }
                                }
                                Lookup::Missing { .. } => {
                                    // A shared socket can overtake DirectAttach on the other
                                    // control stream. Hold at most this one budgeted frame.
                                    let wait = async {
                                        loop {
                                            let notified = conn.attached.notified();
                                            match lookup() {
                                                Lookup::Missing { evicted: false } => {
                                                    notified.await
                                                }
                                                found => return found,
                                            }
                                        }
                                    };
                                    // Use a short grace window for unattached one-way frames so an
                                    // unknown/stale FF or Event cannot stall healthy RR traffic on
                                    // the shared socket for the full control timeout.
                                    let grace = if one_way {
                                        app.control_timeout.min(Duration::from_millis(75))
                                    } else {
                                        app.control_timeout
                                    };
                                    tokio::select! {
                                        biased;
                                        _ = stop.changed() => break,
                                        result = tokio::time::timeout(grace, wait) => {
                                            result.unwrap_or(Lookup::Missing { evicted: false })
                                        }
                                    }
                                }
                                found => found,
                            };
                            let grant = match resolved {
                                Lookup::Grant(g) => g,
                                Lookup::Detached => {
                                    if conn.role == DirectRole::Provider && !one_way {
                                        conn.send_provider_error(
                                            false,
                                            generation,
                                            operation_id,
                                            return_code::NOT_READY,
                                            SdkReplyFailure::HandlerMissing,
                                        );
                                    }
                                    continue;
                                }
                                Lookup::Missing { .. } if one_way => {
                                    static UNKNOWN_OW_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::data_path();
                                    if let Some(suppressed) = UNKNOWN_OW_RATE.check() {
                                        app_log::warn(
                                            "sdk.direct",
                                            format_args!(
                                                "boot={} session={} app={} peer={} generation={generation} member=0x{method:04x} stage=drop_unknown_one_way{}",
                                                conn.owner_boot,
                                                conn.owner_session,
                                                conn.owner_app,
                                                conn.peer_app,
                                                someipx_observability::Suppressed(suppressed)
                                            ),
                                        );
                                    }
                                    continue;
                                }
                                Lookup::Missing { .. } => {
                                    conn.fail_all(
                                        "unknown_generation",
                                        err(ErrorCode::NotOwner, "grant not attached on channel"),
                                    );
                                    break;
                                }
                            };
                            ff = grant.fire_and_forget.contains(&method);
                            if grant.generation != generation || !grant.methods.contains(&method) {
                                conn.fail_all(
                                    "invalid_member",
                                    err(ErrorCode::NotOwner, "member outside grant"),
                                );
                                break;
                            }
                            if let Some(handle) = grant.subscription {
                                let client = app.client();
                                if conn.role != DirectRole::Caller
                                    || client.inner.session != grant.token_resource.session
                                    || conn.closed.load(Ordering::Acquire)
                                {
                                    conn.fail_all("event_session", Self::disconnected_err());
                                    break;
                                }
                                if let Some(rej) = frame.rejection {
                                    conn.record_rejection(
                                        ResourceKind::DirectReceiveBytes,
                                        ResourceCause::BytesExhausted,
                                        "direct_event_receive",
                                        rej.used as u64,
                                        rej.limit as u64,
                                        rej.requested as u64,
                                    );
                                    app.report_loss(
                                        1,
                                        format_args!(
                                            "reason=direct_event_capacity subscription={handle}"
                                        ),
                                    );
                                } else {
                                    app.dispatch(
                                        &client.inner,
                                        someipx_ipc::Event::Notification {
                                            service: grant.service.clone(),
                                            event: method,
                                            payload,
                                            subscription: Some(handle),
                                            wire_prefix,
                                        },
                                    );
                                }
                                continue;
                            }
                            if conn.role != DirectRole::Provider {
                                conn.fail_all("request_direction", Self::disconnected_err());
                                break;
                            }
                        }
                        conn.handle_request(
                            ff,
                            &app,
                            generation,
                            operation_id,
                            method,
                            deadline,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                        );
                    }
                    DirectMessage::Cancel {
                        generation,
                        operation_id,
                        ..
                    } => conn.handle_cancel(generation, operation_id),
                    DirectMessage::GrantDrained { generation } => {
                        conn.handle_peer_grant_drained(generation)
                    }
                }
            }
        };
        io.spawn(receive);
        Ok(())
    }
}

/// Write one fixed-size in-band `DirectMessage::GrantDrained` control frame
/// completely to `output`, retrying on `WouldBlock` and partial writes.
async fn drain_grant_drained(
    output: &local_transport::Output,
    generation: u64,
    mut written: usize,
) -> io::Result<()> {
    let (head, _) =
        encode_direct_frame(&DirectMessage::GrantDrained { generation }, IPC_QUEUE_BYTES)?;
    let bytes = head.as_slice();
    let mut write_deadline: Option<tokio::time::Instant> = None;
    while written < bytes.len() {
        match output.try_write_vectored(&[io::IoSlice::new(&bytes[written..])]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let until = *write_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(2));
                tokio::time::timeout_at(until, output.writable())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct control write deadline")
                    })??;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Unified final send-eligibility check for a queued one-way (FF/Event) frame
/// whose first byte has not yet left the process (`written == 0`). Must run
/// under `conn.submit.lock()` atomically with the non-blocking write attempt so
/// hard revocation and deadline expiry share one serialization point with
/// first-byte transmission.
fn check_one_way_send_eligible(submit: &DirectSubmit, job: &DirectQueued) -> Result<(), Error> {
    if let Some(revoke_err) = submit.hard_revoked_writes.get(&job.generation) {
        return Err(revoke_err.clone());
    }
    if job.deadline.is_some_and(|d| d.is_expired() != Some(false)) {
        return Err(err(
            ErrorCode::Timeout,
            "application request deadline elapsed before send",
        ));
    }
    Ok(())
}

// Never wait to fill a batch. Stop at the first RR/control frame so its
// cancellation and sent transition still run under the submit lock.
async fn drain_backlog(
    conn: &Arc<DirectConnection>,
    output: &local_transport::Output,
    first: DirectQueued,
    queue: &mut tokio::sync::mpsc::Receiver<DirectQueued>,
) -> io::Result<()> {
    let mut jobs = Vec::with_capacity(8);
    jobs.push(first);
    while jobs.len() < 8 && jobs.last().is_some_and(DirectQueued::one_way) {
        let Ok(next) = queue.try_recv() else { break };
        jobs.push(next);
    }
    let extra = jobs.len() - 1;
    let one_way_prefix = jobs.iter().take_while(|j| j.one_way()).count();

    enum BatchEntry {
        Skipped { job: DirectQueued, error: Error },
        Eligible(DirectQueued),
        Trailing(DirectQueued),
    }

    let mut entries = Vec::with_capacity(jobs.len());
    let mut written = 0usize;
    let mut write_err: Option<io::Error> = None;
    {
        // Hold `conn.submit` across the per-job final eligibility check and
        // the single non-blocking `try_write_vectored`, matching
        // `drain_direct_frame`. Never hold the lock across `.await`,
        // `writable()`, or callback delivery.
        let submit = conn.submit.lock();
        let mut parts = Vec::with_capacity(one_way_prefix * 2);
        for (idx, job) in jobs.into_iter().enumerate() {
            if idx >= one_way_prefix {
                entries.push(BatchEntry::Trailing(job));
                continue;
            }
            if job.written == 0
                && let Err(reject_err) = check_one_way_send_eligible(&submit, &job)
            {
                entries.push(BatchEntry::Skipped {
                    job,
                    error: reject_err,
                });
                continue;
            }
            entries.push(BatchEntry::Eligible(job));
        }
        for entry in &entries {
            if let BatchEntry::Eligible(job) = entry {
                let head = job.head.as_slice();
                if job.written < head.len() {
                    parts.push(io::IoSlice::new(&head[job.written..]));
                }
                let body = &job.payload.as_slice()[job.written.saturating_sub(head.len())..];
                if !body.is_empty() {
                    parts.push(io::IoSlice::new(body));
                }
            }
        }
        if !parts.is_empty() {
            match output.try_write_vectored(&parts) {
                Ok(0) => write_err = Some(io::ErrorKind::WriteZero.into()),
                Ok(n) => written = n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => write_err = Some(e),
            }
        }
    }
    if let Some(err) = write_err {
        return Err(err);
    }

    for entry in entries {
        match entry {
            BatchEntry::Skipped { mut job, error } => {
                let generation = job.generation;
                if let QueuedOp::OneWay(committer) = &mut job.op {
                    committer.commit_error(error);
                }
                drop(job);
                conn.finish_queued_write(generation);
            }
            BatchEntry::Eligible(mut job) => {
                let generation = job.generation;
                let n = written.min(job.total_len() - job.written);
                written -= n;
                job.written += n;
                if job.written < job.total_len() {
                    drain_direct_frame(conn, output, job).await?;
                } else {
                    if let QueuedOp::OneWay(committer) = &mut job.op {
                        committer.commit_sent();
                    }
                    drop(job);
                }
                conn.finish_queued_write(generation);
            }
            BatchEntry::Trailing(job) => {
                let generation = job.generation;
                drain_direct_frame(conn, output, job).await?;
                conn.finish_queued_write(generation);
            }
        }
    }
    debug_assert_eq!(written, 0);
    conn.outstanding.fetch_sub(extra, Ordering::Release);
    Ok(())
}

/// Drain a queued direct frame while keeping `conn.submit` locked ONLY around
/// each non-blocking `try_write_vectored` + `sent = true` transition. Zero-byte
/// cancelled or expired requests are dropped before touching the socket; partial
/// writes complete to preserve framing or return an error closing the link.
pub(super) async fn drain_direct_frame(
    conn: &Arc<DirectConnection>,
    output: &local_transport::Output,
    mut job: DirectQueued,
) -> io::Result<()> {
    let total = job.total_len();
    let mut written = job.written;
    let mut write_deadline: Option<tokio::time::Instant> = None;
    loop {
        if written >= total {
            if let QueuedOp::OneWay(committer) = &mut job.op {
                committer.commit_sent();
            }
            return Ok(());
        }
        enum Attempt {
            Done,
            Wait,
        }
        let attempt = {
            let mut submit = conn.submit.lock();
            // Before the very first byte leaves this process, drop cancelled,
            // revoked, or already-expired requests immediately.
            if written == 0 {
                match &mut job.op {
                    QueuedOp::Request(op_id) => {
                        let op_id = *op_id;
                        let now = submit.mono_now();
                        let local_expired =
                            job.deadline.is_some_and(|d| d.is_expired() != Some(false));
                        match submit.core.check_queued_request_before_write(
                            op_id,
                            job.generation,
                            now,
                            local_expired,
                        ) {
                            DirectQueuedWriteCheck::DropNotPending => return Ok(()),
                            DirectQueuedWriteCheck::ExpireBeforeWrite {
                                generation,
                                e2e_effect,
                            } => {
                                if let Some(call) = submit.pending_deliveries.remove(&op_id) {
                                    if let Some(client) = submit.client.upgrade() {
                                        client.remove_direct_deadline(call.deadline, op_id);
                                    }
                                    drop(submit);
                                    let timeout = call.timeout_error_with_effect(
                                        "application request deadline elapsed before send",
                                        e2e_effect,
                                    );
                                    call.deliver.commit_error(op_id, timeout);
                                    conn.try_complete_soft_drain(generation);
                                }
                                return Ok(());
                            }
                            DirectQueuedWriteCheck::Proceed => {}
                        }
                    }
                    QueuedOp::OneWay(_) => {
                        if let Err(reject_err) = check_one_way_send_eligible(&submit, &job) {
                            drop(submit);
                            if let QueuedOp::OneWay(committer) = &mut job.op {
                                committer.commit_error(reject_err);
                            }
                            return Ok(());
                        }
                    }
                    QueuedOp::ReplyAck(op_id) => {
                        let op_id = *op_id;
                        if !submit.core.is_ack_pending(op_id, job.generation) {
                            return Ok(());
                        }
                    }
                    QueuedOp::None => {
                        if job.one_way() && check_one_way_send_eligible(&submit, &job).is_err() {
                            return Ok(());
                        }
                    }
                }
            }
            let mut parts = [
                io::IoSlice::new(job.head.as_slice()),
                io::IoSlice::new(job.payload.as_slice()),
            ];
            let mut left = if job.payload.is_empty() {
                &mut parts[..1]
            } else {
                &mut parts[..]
            };
            io::IoSlice::advance_slices(&mut left, written);
            match output.try_write_vectored(left) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(n) => {
                    written += n;
                    if written >= total {
                        match &job.op {
                            QueuedOp::Request(op_id) => {
                                submit.core.mark_call_sent(*op_id, job.generation);
                            }
                            QueuedOp::ReplyAck(op_id) => {
                                submit.core.mark_ack_sent(*op_id, job.generation);
                            }
                            QueuedOp::OneWay(_) | QueuedOp::None => {}
                        }
                        Attempt::Done
                    } else {
                        Attempt::Wait
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Attempt::Wait,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        match attempt {
            Attempt::Done => {
                if let QueuedOp::OneWay(committer) = &mut job.op {
                    committer.commit_sent();
                }
                return Ok(());
            }
            Attempt::Wait => {
                let until = *write_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(2));
                tokio::time::timeout_at(until, output.writable())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct write deadline")
                    })??;
            }
        }
    }
}

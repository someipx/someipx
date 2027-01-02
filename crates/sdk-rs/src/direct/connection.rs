//! Online direct socket framing, submit state, grant detach, and non-blocking send path.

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
    pub(super) fn one_way(&self) -> bool {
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

    pub(super) fn enqueue_grant_drained_locked(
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

    pub(super) fn pop_pending_grant_drain(&self) -> Option<(u64, usize)> {
        let mut submit = self.submit.lock();
        if submit.partial_frame_in_queue {
            return None;
        }
        let item = submit.pending_grant_drains.pop_front()?;
        submit.in_flight_grant_drain = true;
        Some(item)
    }

    pub(super) fn finish_grant_drain_write(&self) {
        self.submit.lock().in_flight_grant_drain = false;
        self.outstanding.fetch_sub(1, Ordering::AcqRel);
        self.maybe_recover_flag(
            REJ_GRANT_DRAINS,
            ResourceKind::DirectSendQueue,
            ResourceCause::ItemsExhausted,
        );
    }

    pub(super) fn has_ready_grant_drain(&self) -> bool {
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

    fn acquire_send_budget(
        &self,
        head: &DirectHead,
        payload: &Payload,
        stage: &'static str,
    ) -> Result<(usize, tokio::sync::OwnedSemaphorePermit), Error> {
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
        let weight_u32 = u32::try_from(weight).map_err(|_| {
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
        })?;
        let permit = self
            .send_budget
            .clone()
            .try_acquire_many_owned(weight_u32)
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
        Ok((weight, permit))
    }

    fn try_write_idle_frame(&self, head: &DirectHead, payload: &Payload) -> Result<usize, Error> {
        if self.outstanding.load(Ordering::Acquire) != 0 {
            return Ok(0);
        }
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
            Ok(0) => Err(err(
                ErrorCode::Transport,
                "direct socket write returned zero",
            )),
            Ok(n) => Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => Err(Error::new(ErrorCode::Transport, e.to_string())),
        }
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
        let (weight, permit) = self.acquire_send_budget(&head, &payload, stage)?;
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
        let written = self.try_write_idle_frame(&head, &payload)?;
        if written == weight {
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

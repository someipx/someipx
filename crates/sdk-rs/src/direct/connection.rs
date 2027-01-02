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
/// and weak control-session handle) for one 1:1 direct connection.
pub(super) struct DirectSubmit {
    origin: Instant,
    pub(super) core: DirectSubmitCore,
    pub(super) grant: Option<Arc<DirectGrant>>,
    pub(super) pending_deliveries: HashMap<u64, PendingDirectCall>,
    pub(super) pending_acks: HashMap<u64, Arc<AckCompletion>>,
    /// Deferred socket teardown for normal caller `local_detach` while
    /// already-accepted one-way frames are still flushing from `send_queue`.
    pub(super) deferred_local_close: Option<Error>,
    pub(super) client: Weak<Client>,
}

pub(super) struct DrainedDirectSubmit {
    pub(super) key: Option<(u64, GrantKey)>,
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
            grant: None,
            pending_deliveries: HashMap::new(),
            pending_acks: HashMap::new(),
            deferred_local_close: None,
            client: Weak::new(),
        }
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
        let (key, call_ids, ack_ids) = self.core.fail_all();
        self.grant = None;
        self.deferred_local_close = None;
        let key = key.map(|(g, k)| (g, from_proto_grant_key(k)));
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
        DrainedDirectSubmit { key, calls, acks }
    }
}

/// One daemon-authorized 1:1 socket pair endpoint.
pub(in crate::engine) struct DirectConnection {
    pub(super) manager: Weak<DirectManager>,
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
    ) -> (Arc<Self>, tokio::sync::mpsc::Receiver<DirectQueued>) {
        let (send_queue, rx) = tokio::sync::mpsc::channel(DIRECT_SEND_QUEUE_ITEMS);
        let (stop, _) = tokio::sync::watch::channel(false);
        let origin = Instant::now();
        (
            Arc::new(Self {
                manager,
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
        }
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
        submit.core.record_write_queued();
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

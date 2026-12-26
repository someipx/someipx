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

pub(super) struct CallerSlot {
    pub(super) key: GrantKey,
    pub(super) token_handle: u64,
    pub(super) methods: HashSet<u16>,
    pub(super) active: bool,
    pub(super) draining: bool,
}

pub(super) const DETACHED_GRANTS_CAPACITY: usize = 4096;

/// Connection-local bounded set of detached or rejected grant generations.
/// Unlike `SeenWindow`, a global `grant_id` jump from other connections cannot
/// evict entries recorded on this socketpair.
#[derive(Default)]
pub(super) struct DetachedGrants {
    order: std::collections::VecDeque<u64>,
    set: HashSet<u64>,
    evicted_max: Option<u64>,
}

impl DetachedGrants {
    pub(super) fn record(&mut self, generation: u64) {
        if !self.set.insert(generation) {
            return;
        }
        if self.order.len() >= DETACHED_GRANTS_CAPACITY
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
            self.evicted_max = Some(self.evicted_max.map_or(oldest, |m| m.max(oldest)));
        }
        self.order.push_back(generation);
    }

    pub(super) fn contains(&self, generation: u64) -> bool {
        self.set.contains(&generation)
    }

    pub(super) fn maybe_evicted(&self, generation: u64) -> bool {
        self.evicted_max.is_some_and(|max| generation <= max)
    }
}

pub(super) struct DirectSubmit {
    pub(super) grants: HashMap<u64, Arc<DirectGrant>>,
    pub(super) detached: DetachedGrants,
    pub(super) closed: bool,
    pub(super) slots: HashMap<u64, CallerSlot>,
    pub(super) soft_draining: HashMap<u64, Error>,
    pub(super) in_flight_replies: HashMap<u64, usize>,
    pub(super) pending: HashMap<u64, PendingDirectCall>,
    pub(super) pending_acks: HashMap<u64, PendingDirectAck>,
    pub(super) client: Weak<Client>,
    pub(super) pending_bytes: usize,
}

impl DirectSubmit {
    pub(super) fn new() -> Self {
        Self {
            grants: HashMap::new(),
            detached: DetachedGrants::default(),
            closed: false,
            slots: HashMap::new(),
            soft_draining: HashMap::new(),
            in_flight_replies: HashMap::new(),
            pending: HashMap::new(),
            pending_acks: HashMap::new(),
            client: Weak::new(),
            pending_bytes: 0,
        }
    }

    pub(super) fn can_admit(&self, weight: usize) -> Result<(), (usize, usize, usize)> {
        if self
            .pending_bytes
            .checked_add(weight)
            .is_some_and(|total| total <= DIRECT_PENDING_BYTES)
        {
            Ok(())
        } else {
            Err((self.pending_bytes, DIRECT_PENDING_BYTES, weight))
        }
    }

    pub(super) fn insert_call(&mut self, op_id: u64, call: PendingDirectCall) {
        if self.pending.insert(op_id, call).is_none() {
            self.pending_bytes = self
                .pending_bytes
                .saturating_add(DIRECT_PENDING_REQUEST_WEIGHT);
        }
    }

    pub(super) fn remove_call(&mut self, op_id: u64) -> Option<PendingDirectCall> {
        let call = self.pending.remove(&op_id)?;
        if let Some(client) = self.client.upgrade() {
            client.remove_direct_deadline(call.deadline, op_id)
        }
        self.pending_bytes = self
            .pending_bytes
            .saturating_sub(DIRECT_PENDING_REQUEST_WEIGHT);
        Some(call)
    }

    pub(super) fn insert_ack(&mut self, op_id: u64, ack: PendingDirectAck) {
        if self.pending_acks.insert(op_id, ack).is_none() {
            self.pending_bytes = self.pending_bytes.saturating_add(DIRECT_PENDING_ACK_WEIGHT);
        }
    }

    pub(super) fn remove_ack(&mut self, op_id: u64) -> Option<PendingDirectAck> {
        let ack = self.pending_acks.remove(&op_id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(DIRECT_PENDING_ACK_WEIGHT);
        Some(ack)
    }

    pub(super) fn drain_all(&mut self) -> (Vec<(u64, PendingDirectCall)>, Vec<PendingDirectAck>) {
        if let Some(client) = self.client.upgrade() {
            for (&id, call) in &self.pending {
                client.remove_direct_deadline(call.deadline, id)
            }
        }
        self.pending_bytes = 0;
        self.slots.clear();
        self.soft_draining.clear();
        self.grants.clear();
        let calls = self.pending.drain().collect();
        let acks = self.pending_acks.drain().map(|(_, ack)| ack).collect();
        (calls, acks)
    }
}

impl DirectConnection {
    pub(in crate::engine) fn expire_call(self: &Arc<Self>, op_id: u64) {
        let call = self.submit.lock().remove_call(op_id);
        if let Some(call) = call {
            let generation = call.generation;
            let _ = self.send_control(&DirectMessage::Cancel {
                generation,
                operation_id: op_id,
                deadline_elapsed: true,
            });
            let timeout = call
                .timeout_error("application request deadline elapsed; execution may have occurred");
            call.deliver.commit_error(op_id, timeout);
            self.try_complete_soft_drain(generation);
        }
    }

    /// Enter soft-drain for a caller grant (`trace --include-direct`): stop
    /// accepting new method submissions while letting already-submitted RR/FF
    /// calls finish cleanly on the existing `socketpair`.
    pub(super) fn begin_caller_soft_drain(self: &Arc<Self>, generation: u64, reason: Error) {
        {
            let mut submit = self.submit.lock();
            if submit.closed || self.closed.load(Ordering::Acquire) {
                return;
            }
            if let Some(slot) = submit.slots.get_mut(&generation) {
                slot.draining = true;
            }
            submit.soft_draining.insert(generation, reason);
        }
        self.try_complete_soft_drain(generation);
    }

    pub(super) fn finish_claimed_reply(self: &Arc<Self>, generation: u64) {
        {
            let mut submit = self.submit.lock();
            if let Some(count) = submit.in_flight_replies.get_mut(&generation) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    submit.in_flight_replies.remove(&generation);
                }
            }
        }
        self.try_complete_soft_drain(generation);
    }

    pub(super) fn try_complete_soft_drain(self: &Arc<Self>, generation: u64) {
        let close_reason = {
            let mut submit = self.submit.lock();
            if submit.closed
                || self.closed.load(Ordering::Acquire)
                || !submit.soft_draining.contains_key(&generation)
            {
                return;
            }
            if self.outstanding.load(Ordering::Acquire) > 0
                || submit
                    .in_flight_replies
                    .get(&generation)
                    .copied()
                    .unwrap_or(0)
                    > 0
                || submit.pending.values().any(|c| c.generation == generation)
                || submit
                    .pending_acks
                    .values()
                    .any(|a| a.generation == generation)
            {
                return;
            }
            let Some(reason) = submit.soft_draining.remove(&generation) else {
                return;
            };
            submit.detached.record(generation);
            submit.slots.remove(&generation);
            submit.grants.remove(&generation);
            let still_draining = !submit.soft_draining.is_empty();
            let submit_empty = submit.grants.is_empty() && submit.slots.is_empty();
            (submit_empty, still_draining, reason)
        };
        let (submit_empty, still_draining, reason) = close_reason;
        if submit_empty {
            let provider_empty = self.provider.lock().slots.is_empty();
            if provider_empty {
                self.fail_all("soft_drain_complete", reason);
                return;
            }
        }
        if !still_draining && let Some(manager) = self.manager.upgrade() {
            manager.release_soft_draining(self);
        }
    }

    pub(super) fn try_complete_all_soft_drains(self: &Arc<Self>) {
        let gens: Vec<u64> = {
            let submit = self.submit.lock();
            if submit.soft_draining.is_empty() {
                return;
            }
            submit.soft_draining.keys().copied().collect()
        };
        for generation in gens {
            self.try_complete_soft_drain(generation);
        }
    }

    pub(super) fn revoke_draining_caller_token(
        self: &Arc<Self>,
        token_handle: u64,
        reason: &Error,
    ) {
        let gens: Vec<u64> = {
            let submit = self.submit.lock();
            submit
                .slots
                .iter()
                .filter(|(_, s)| s.token_handle == token_handle)
                .map(|(&generation, _)| generation)
                .collect()
        };
        for generation in gens {
            let (is_empty, calls, acks) = self.detach_grant(generation);
            if is_empty {
                self.fail_all("local_detach", reason.clone());
            }
            for (id, call) in calls {
                call.deliver.commit_error(id, reason.clone());
            }
            for ack in acks {
                ack.completion.finish(Err(reason.clone()));
            }
        }
    }
}

/// One daemon-authorized socket pair endpoint.
pub(in crate::engine) struct DirectConnection {
    pub(super) manager: Weak<DirectManager>,
    pub(super) channel: Option<u64>,
    pub(super) attached: tokio::sync::Notify,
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
        channel: Option<u64>,
    ) -> (Arc<Self>, tokio::sync::mpsc::Receiver<DirectQueued>) {
        let (send_queue, rx) = tokio::sync::mpsc::channel(DIRECT_SEND_QUEUE_ITEMS);
        let (stop, _) = tokio::sync::watch::channel(false);
        (
            Arc::new(Self {
                manager,
                channel,
                attached: tokio::sync::Notify::new(),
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
                submit: Mutex::new(DirectSubmit::new()),
                provider: Mutex::new(ProviderState::new()),
                stop,
                closed: AtomicBool::new(false),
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
        if submit.closed || self.closed.load(Ordering::Acquire) {
            return Err(Self::disconnected_err());
        }
        let weight = head.as_slice().len().saturating_add(payload.len());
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

impl DirectConnection {
    pub(super) fn detach_grant(
        &self,
        generation: u64,
    ) -> (bool, Vec<(u64, PendingDirectCall)>, Vec<PendingDirectAck>) {
        self.detach_grant_inner(generation, true)
    }

    pub(super) fn detach_grant_preserving_ff(
        &self,
        generation: u64,
    ) -> (bool, Vec<(u64, PendingDirectCall)>, Vec<PendingDirectAck>) {
        self.detach_grant_inner(generation, false)
    }

    fn detach_grant_inner(
        &self,
        generation: u64,
        revoke_authority: bool,
    ) -> (bool, Vec<(u64, PendingDirectCall)>, Vec<PendingDirectAck>) {
        let (submit_empty, calls, acks) = {
            let mut submit = self.submit.lock();
            submit.soft_draining.remove(&generation);
            submit.grants.remove(&generation);
            submit.slots.remove(&generation);
            submit.detached.record(generation);
            let call_ids: Vec<u64> = submit
                .pending
                .iter()
                .filter_map(|(&id, c)| (c.generation == generation).then_some(id))
                .collect();
            let mut calls = Vec::with_capacity(call_ids.len());
            for id in call_ids {
                if let Some(call) = submit.remove_call(id) {
                    calls.push((id, call));
                }
            }
            let ack_ids: Vec<u64> = submit
                .pending_acks
                .iter()
                .filter_map(|(&id, a)| (a.generation == generation).then_some(id))
                .collect();
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.remove_ack(id) {
                    acks.push(ack);
                }
            }
            (
                submit.grants.is_empty() && submit.slots.is_empty(),
                calls,
                acks,
            )
        };
        let provider_empty = {
            let mut provider = self.provider.lock();
            if let Some(mut s) = provider.slots.remove(&generation) {
                if revoke_authority {
                    s.close_all();
                } else {
                    s.close_peer_detached();
                }
            }
            provider.slots.is_empty()
        };
        self.attached.notify_waiters();
        (submit_empty && provider_empty, calls, acks)
    }

    pub(super) fn begin_caller_detach_drain(
        &self,
        generation: u64,
    ) -> Option<Vec<PendingDirectAck>> {
        let acks = {
            let mut submit = self.submit.lock();
            if submit.closed
                || self.closed.load(Ordering::Acquire)
                || !submit
                    .grants
                    .get(&generation)
                    .is_some_and(|g| !g.fire_and_forget.is_empty())
            {
                return None;
            }
            let ack_ids: Vec<u64> = submit
                .pending_acks
                .iter()
                .filter_map(|(&id, a)| (a.generation == generation).then_some(id))
                .collect();
            let mut acks = Vec::with_capacity(ack_ids.len());
            for id in ack_ids {
                if let Some(ack) = submit.remove_ack(id) {
                    acks.push(ack);
                }
            }
            acks
        };
        let mut provider = self.provider.lock();
        let slot = provider.slots.get_mut(&generation)?;
        slot.close_peer_detached();
        Some(acks)
    }

    pub(super) fn revoke_draining_provider(
        self: &Arc<Self>,
        service: ServiceId,
        methods: Option<&[u16]>,
        reason: &Error,
    ) {
        let gens: Vec<u64> = {
            let provider = self.provider.lock();
            provider
                .slots
                .iter()
                .filter(|(_, s)| {
                    s.service == service
                        && methods.is_none_or(|ms| ms.iter().any(|m| s.methods.contains_key(m)))
                })
                .map(|(&generation, _)| generation)
                .collect()
        };
        for generation in gens {
            let (is_empty, calls, acks) = self.detach_grant(generation);
            if is_empty {
                self.fail_all("local_detach", reason.clone());
            }
            for (id, call) in calls {
                call.deliver.commit_error(id, reason.clone());
            }
            for ack in acks {
                ack.completion.finish(Err(reason.clone()));
            }
        }
    }

    pub(super) fn fail_all(self: &Arc<Self>, stage: &str, reason: Error) {
        let peer_closed = stage == "read_error" || stage == "caller_detach_drain";
        if self.closed.swap(true, Ordering::AcqRel) {
            if !peer_closed {
                let mut provider = self.provider.lock();
                for s in provider.slots.values_mut() {
                    s.close_all();
                }
            }
            return;
        }
        self.stop.send_replace(true);
        self.output.shutdown_both();
        let (calls, acks, caller_keys) = {
            let mut submit = self.submit.lock();
            submit.closed = true;
            let keys: Vec<(u64, GrantKey)> = submit
                .slots
                .iter()
                .map(|(&generation, s)| (generation, s.key))
                .collect();
            let (calls, acks) = submit.drain_all();
            (calls, acks, keys)
        };
        let provider_keys: Vec<(u64, GrantKey)> = {
            let mut provider = self.provider.lock();
            provider.closed = true;
            let keys: Vec<(u64, GrantKey)> = provider
                .slots
                .iter_mut()
                .map(|(&generation, s)| {
                    if peer_closed {
                        s.close_peer_detached();
                    } else {
                        s.close_all();
                    }
                    (generation, s.key)
                })
                .collect();
            provider.slots.clear();
            keys
        };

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
                (stage != "daemon_detach" && stage != "soft_drain_complete")
                    .then_some(reason.clone()),
            );
        }
        for (id, call) in calls {
            call.deliver.commit_error(id, reason.clone());
        }
        for ack in acks {
            ack.completion.finish(Err(reason.clone()));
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
                let frame = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    job = queue.recv() => match job { Some(job) => job, None => break },
                };
                let Some(conn) = weak_conn.upgrade() else {
                    break;
                };
                let write_res = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    res = async {
                        if frame.one_way() && !queue.is_empty() {
                            drain_backlog(&conn, &writer_output, frame, &mut queue).await
                        } else {
                            drain_direct_frame(&conn, &writer_output, frame).await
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
                if conn.outstanding.fetch_sub(1, Ordering::AcqRel) == 1 {
                    conn.try_complete_all_soft_drains();
                }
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
                                if let Some(grant) = submit.grants.get(&generation) {
                                    Lookup::Grant(grant.clone())
                                } else if submit.detached.contains(generation) {
                                    Lookup::Detached
                                } else {
                                    Lookup::Missing {
                                        evicted: submit.detached.maybe_evicted(generation),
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
                }
            }
        };
        io.spawn(receive);
        Ok(())
    }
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
    let mut written = 0;
    {
        let mut parts = Vec::with_capacity(16);
        for job in jobs.iter().take_while(|j| j.one_way()) {
            let head = job.head.as_slice();
            if job.written < head.len() {
                parts.push(io::IoSlice::new(&head[job.written..]));
            }
            let body = &job.payload.as_slice()[job.written.saturating_sub(head.len())..];
            if !body.is_empty() {
                parts.push(io::IoSlice::new(body));
            }
        }
        match output.try_write_vectored(&parts) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => written = n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    let extra = jobs.len() - 1;
    for mut job in jobs {
        let n = written.min(job.total_len() - job.written);
        written -= n;
        job.written += n;
        if job.written < job.total_len() {
            drain_direct_frame(conn, output, job).await?
        } else if let QueuedOp::OneWay(committer) = &mut job.op {
            committer.commit_sent();
        }
    }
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
                        let valid = submit
                            .pending
                            .get(&op_id)
                            .is_some_and(|call| call.generation == job.generation);
                        if !valid {
                            return Ok(());
                        }
                        let expired = submit.pending.get(&op_id).is_some_and(|call| {
                            Instant::now() >= call.deadline
                                || job.deadline.is_some_and(|d| d.is_expired() != Some(false))
                        });
                        if expired {
                            if let Some(call) = submit.remove_call(op_id) {
                                let generation = call.generation;
                                drop(submit);
                                let timeout = call.timeout_error(
                                    "application request deadline elapsed before send",
                                );
                                call.deliver.commit_error(op_id, timeout);
                                conn.try_complete_soft_drain(generation);
                            }
                            return Ok(());
                        }
                    }
                    QueuedOp::OneWay(committer) => {
                        if job.deadline.is_some_and(|d| d.is_expired() != Some(false)) {
                            drop(submit);
                            committer.commit_error(err(
                                ErrorCode::Timeout,
                                "application request deadline elapsed before send",
                            ));
                            return Ok(());
                        }
                    }
                    QueuedOp::ReplyAck(op_id) => {
                        let op_id = *op_id;
                        let valid = submit
                            .pending_acks
                            .get(&op_id)
                            .is_some_and(|ack| ack.generation == job.generation);
                        if !valid {
                            return Ok(());
                        }
                    }
                    QueuedOp::None => {}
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
                                if let Some(call) = submit.pending.get_mut(op_id)
                                    && call.generation == job.generation
                                {
                                    call.sent = true;
                                }
                            }
                            QueuedOp::ReplyAck(op_id) => {
                                if let Some(ack) = submit.pending_acks.get_mut(op_id)
                                    && ack.generation == job.generation
                                {
                                    ack.sent = true;
                                }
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

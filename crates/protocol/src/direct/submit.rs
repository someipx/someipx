use super::types::DirectGrantKey;
use crate::call::{
    CallEventReject, CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SendGate, SendProgress,
    TerminalKind, TerminationState, validate_reply_header,
};
use crate::id::HandleId;
use crate::time::{FineMonoTime, MonoTime};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Bounded connection-local detached-grant history (immune to global grant_id jumps).
pub const DETACHED_GRANTS_CAPACITY: usize = 4096;

#[derive(Default, Clone, Debug)]
pub struct DetachedGrants {
    order: VecDeque<u64>,
    set: HashSet<u64>,
    evicted_max: Option<u64>,
}

impl DetachedGrants {
    pub fn record(&mut self, generation: u64) {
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

    #[inline]
    pub fn contains(&self, generation: u64) -> bool {
        self.set.contains(&generation)
    }

    #[inline]
    pub fn maybe_evicted(&self, generation: u64) -> bool {
        self.evicted_max.is_some_and(|max| generation <= max)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.set.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Caller-side direct grant slot metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectCallerSlot {
    pub key: DirectGrantKey,
    pub token_handle: HandleId,
    pub methods: BTreeSet<u16>,
    pub fire_and_forget: BTreeSet<u16>,
    pub active: bool,
    pub draining: bool,
}

/// Uncommitted route-selection decision (`try_submit_call`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectRouteDecision {
    /// Route admitted; proceed to submit on this direct connection (no replay after this).
    Admit { is_ff: bool },
    /// Route closed/draining before any write or E2E TX state advance: legal centralized fallback.
    FallbackCentralized,
    /// Route closed after E2E TX state already advanced: fail without replay.
    RejectClosedAfterE2e,
    /// Grant inactive or member unauthorized.
    RejectInactive,
}

/// Pending direct RR call protocol record using the shared [`CallSlotState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectPendingCallCore {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub deadline: MonoTime,
    pub slot: CallSlotState,
}

/// Result of [`DirectSubmitCore::claim_reply_waiter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectClaimDecision {
    /// Request was fully written; waiter moved from `Waiting` -> `Claimed` while
    /// remaining in `pending_calls` so timeout, hard revocation, cancellation,
    /// and disconnect still retain termination authority until actual commit.
    Claimed { key: DirectGrantKey },
    /// Reply arrived before full request write completed; waiter left intact.
    Early,
    /// No eligible waiting call for `(generation, op_id)` (missing or already claimed).
    Missing,
}

/// Direct ReplyAck wire status (protocol-level mirror of IPC `ReplyAckStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectAckStatus {
    Accepted,
    StaleHandle,
    ResourceExhausted,
    Rejected,
}

/// Decision produced when finalizing a claimed reply body under `submit` lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectClaimedReplyDecision {
    /// Call was already terminated while reading the reply body (timeout, hard
    /// revoke, cancel, or disconnect). Never deliver again; reply `StaleHandle`.
    AlreadyTerminated { ack: DirectAckStatus },
    /// Receive budget rejected body bytes before full read.
    BodyRejected { ack: DirectAckStatus },
    /// Reply arrived at or after call deadline -> Timeout (steps E2E once).
    Expired {
        e2e_effect: E2eTimeoutEffect,
        ack: DirectAckStatus,
    },
    /// Invalid reply message_type or forbidden return code (`validate_reply_header`).
    InvalidHeader { ack: DirectAckStatus },
    /// Ready for caller to reserve result bytes and commit; send `Accepted` ACK ONLY after commit succeeds.
    ReadyToCommit { reply_kind: ReplyKind },
}

/// Pending provider-side deferred ReplyAck record (opposite direction from RR wait).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectPendingAckCore {
    pub generation: u64,
    pub sent: bool,
}

/// Result of [`DirectSubmitCore::on_reply_ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectReplyAckDecision {
    Ignored,
    PrematureAck,
    Accepted,
    StaleHandle,
    ResourceExhausted,
    Rejected,
}

/// Pre-write check for a queued zero-byte direct request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectQueuedWriteCheck {
    Proceed,
    DropNotPending,
    ExpireBeforeWrite {
        generation: u64,
        e2e_effect: E2eTimeoutEffect,
    },
}

/// Lookup result for an incoming direct Request frame on a shared channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectIncomingLookup {
    Active,
    Detached,
    Missing { evicted: bool },
}

/// Pure-data state machine for one SDK `DirectConnection`'s submit/reply/ack side.
#[derive(Debug)]
pub struct DirectSubmitCore {
    max_pending_bytes: usize,
    request_weight: usize,
    ack_weight: usize,
    pending_bytes: usize,
    closed: bool,
    pub(super) attached_grants: BTreeSet<u64>,
    detached: DetachedGrants,
    pub(super) caller_slots: BTreeMap<u64, DirectCallerSlot>,
    pub(super) soft_draining: BTreeSet<u64>,
    pub(super) outstanding_writes: BTreeMap<u64, usize>,
    in_flight_replies: BTreeMap<u64, usize>,
    pub(super) pending_calls: HashMap<u64, DirectPendingCallCore>,
    pub(super) pending_acks: HashMap<u64, DirectPendingAckCore>,
}

impl DirectSubmitCore {
    pub fn new(max_pending_bytes: usize, request_weight: usize, ack_weight: usize) -> Self {
        Self {
            max_pending_bytes,
            request_weight,
            ack_weight,
            pending_bytes: 0,
            closed: false,
            attached_grants: BTreeSet::new(),
            detached: DetachedGrants::default(),
            caller_slots: BTreeMap::new(),
            soft_draining: BTreeSet::new(),
            outstanding_writes: BTreeMap::new(),
            in_flight_replies: BTreeMap::new(),
            pending_calls: HashMap::new(),
            pending_acks: HashMap::new(),
        }
    }

    pub fn record_write_queued(&mut self, generation: u64) {
        *self.outstanding_writes.entry(generation).or_insert(0) += 1;
    }

    pub fn record_write_finished(&mut self, generation: u64) {
        if let Some(count) = self.outstanding_writes.get_mut(&generation) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.outstanding_writes.remove(&generation);
            }
        }
    }

    #[inline]
    pub fn outstanding_write_count(&self, generation: u64) -> usize {
        self.outstanding_writes
            .get(&generation)
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn has_any_outstanding_writes(&self) -> bool {
        !self.outstanding_writes.is_empty()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    #[inline]
    pub fn in_flight_reply_count(&self, generation: u64) -> usize {
        self.in_flight_replies
            .get(&generation)
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn has_soft_draining(&self) -> bool {
        !self.soft_draining.is_empty()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.attached_grants.is_empty()
            && self.caller_slots.is_empty()
            && self.pending_calls.is_empty()
            && self.pending_acks.is_empty()
    }

    pub fn record_detached(&mut self, generation: u64) {
        self.detached.record(generation);
    }

    pub fn install_grant(
        &mut self,
        generation: u64,
        caller_slot: Option<DirectCallerSlot>,
    ) -> bool {
        if self.closed {
            return false;
        }
        self.attached_grants.insert(generation);
        if let Some(slot) = caller_slot {
            self.caller_slots.insert(generation, slot);
        }
        true
    }

    pub fn lookup_incoming(&self, generation: u64) -> DirectIncomingLookup {
        if self.attached_grants.contains(&generation) {
            DirectIncomingLookup::Active
        } else if self.detached.contains(generation) {
            DirectIncomingLookup::Detached
        } else {
            DirectIncomingLookup::Missing {
                evicted: self.detached.maybe_evicted(generation),
            }
        }
    }

    /// Evaluate uncommitted caller route selection (`try_submit_call`).
    pub fn check_caller_route(
        &self,
        generation: u64,
        key: DirectGrantKey,
        method: u16,
        e2e_already_prepared: bool,
    ) -> DirectRouteDecision {
        let slot = self.caller_slots.get(&generation);
        if self.closed
            || slot.is_none()
            || (!e2e_already_prepared && slot.is_some_and(|s| s.draining))
        {
            return if e2e_already_prepared {
                DirectRouteDecision::RejectClosedAfterE2e
            } else {
                DirectRouteDecision::FallbackCentralized
            };
        }
        let slot = slot.unwrap();
        if !slot.active || slot.key != key || !slot.methods.contains(&method) {
            return DirectRouteDecision::RejectInactive;
        }
        DirectRouteDecision::Admit {
            is_ff: slot.fire_and_forget.contains(&method),
        }
    }

    pub fn can_admit_weight(&self, weight: usize) -> Result<(), (usize, usize, usize)> {
        if self
            .pending_bytes
            .checked_add(weight)
            .is_some_and(|total| total <= self.max_pending_bytes)
        {
            Ok(())
        } else {
            Err((self.pending_bytes, self.max_pending_bytes, weight))
        }
    }

    pub fn admit_call(
        &mut self,
        op_id: u64,
        key: DirectGrantKey,
        generation: u64,
        deadline: MonoTime,
        has_e2e: bool,
    ) -> Result<(), (usize, usize, usize)> {
        self.can_admit_weight(self.request_weight)?;
        let slot = CallSlotState::new(
            CallMode::RequestResponse,
            SendGate::RequireComplete,
            FineMonoTime::from_mono_time(deadline),
            has_e2e,
        );
        if self
            .pending_calls
            .insert(
                op_id,
                DirectPendingCallCore {
                    key,
                    generation,
                    deadline,
                    slot,
                },
            )
            .is_none()
        {
            self.pending_bytes = self.pending_bytes.saturating_add(self.request_weight);
        }
        Ok(())
    }

    pub fn mark_call_sent(&mut self, op_id: u64, generation: u64) -> bool {
        if let Some(call) = self.pending_calls.get_mut(&op_id)
            && call.generation == generation
        {
            call.slot.record_send_progress(SendProgress::Complete(None));
            return true;
        }
        false
    }

    pub fn remove_call(&mut self, op_id: u64) -> Option<DirectPendingCallCore> {
        let call = self.pending_calls.remove(&op_id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(self.request_weight);
        Some(call)
    }

    pub fn check_queued_request_before_write(
        &mut self,
        op_id: u64,
        generation: u64,
        now: MonoTime,
        local_deadline_expired: bool,
    ) -> DirectQueuedWriteCheck {
        let fine_now = FineMonoTime::from_mono_time(now);
        let Some(call) = self.pending_calls.get(&op_id) else {
            return DirectQueuedWriteCheck::DropNotPending;
        };
        if call.generation != generation {
            return DirectQueuedWriteCheck::DropNotPending;
        }
        if call.slot.is_expired_at(fine_now) || local_deadline_expired {
            let mut removed = self.remove_call(op_id).unwrap();
            let (_, e2e_effect) = removed
                .slot
                .decide_terminal(TerminalKind::Timeout, fine_now, false)
                .expect("waiting direct call must expire");
            return DirectQueuedWriteCheck::ExpireBeforeWrite {
                generation: removed.generation,
                e2e_effect,
            };
        }
        DirectQueuedWriteCheck::Proceed
    }

    /// Atomically check `sent == true` and transition a waiting RR call to
    /// `TerminationState::Claimed` at Reply header decode time.
    ///
    /// Keeps the call inside `pending_calls` so timeout, hard revocation,
    /// cancellation, and disconnect retain full termination authority until
    /// [`Self::complete_claimed_reply`] commits an outcome.
    pub fn claim_reply_waiter(&mut self, generation: u64, op_id: u64) -> DirectClaimDecision {
        let Some(call) = self.pending_calls.get_mut(&op_id) else {
            return DirectClaimDecision::Missing;
        };
        if call.generation != generation {
            return DirectClaimDecision::Missing;
        }
        let key = call.key;
        match call.slot.claim_for_reply(None) {
            Ok(()) => {
                *self.in_flight_replies.entry(generation).or_insert(0) += 1;
                DirectClaimDecision::Claimed { key }
            }
            Err(CallEventReject::BeforeSendCompleted) => DirectClaimDecision::Early,
            Err(_) => DirectClaimDecision::Missing,
        }
    }

    /// Non-mutating pre-check for a claimed reply after its body finishes
    /// reading, BEFORE releasing the submit lock to run E2E inspection and
    /// result-capacity reservation. Keeps the call in `pending_calls` so
    /// timeout, hard revocation, cancellation, and disconnect retain full
    /// termination authority until [`Self::complete_claimed_reply`] commits.
    pub fn inspect_claimed_reply(
        &self,
        generation: u64,
        op_id: u64,
        msg_type: u8,
        return_code: u8,
        has_body_rejection: bool,
        now: MonoTime,
    ) -> DirectClaimedReplyDecision {
        let Some(call) = self.pending_calls.get(&op_id) else {
            return DirectClaimedReplyDecision::AlreadyTerminated {
                ack: DirectAckStatus::StaleHandle,
            };
        };
        if call.generation != generation || call.slot.termination != TerminationState::Claimed {
            return DirectClaimedReplyDecision::AlreadyTerminated {
                ack: DirectAckStatus::StaleHandle,
            };
        }
        if has_body_rejection {
            return DirectClaimedReplyDecision::BodyRejected {
                ack: DirectAckStatus::ResourceExhausted,
            };
        }
        let fine_now = FineMonoTime::from_mono_time(now);
        if call.slot.is_expired_at(fine_now) {
            return DirectClaimedReplyDecision::Expired {
                e2e_effect: if call.slot.has_e2e && !call.slot.e2e_timeout_stepped {
                    E2eTimeoutEffect::StepNoNewDataOnce
                } else {
                    E2eTimeoutEffect::None
                },
                ack: DirectAckStatus::StaleHandle,
            };
        }
        match validate_reply_header(msg_type, return_code) {
            Ok(reply_kind) => DirectClaimedReplyDecision::ReadyToCommit { reply_kind },
            Err(_) => DirectClaimedReplyDecision::InvalidHeader {
                ack: DirectAckStatus::Rejected,
            },
        }
    }

    /// Finalize a claimed reply after the body bytes finish arriving (or fail
    /// receive budget) and any E2E / result-budget preparation completes.
    /// Atomically checks whether the call is still `Claimed` (not already
    /// terminated by timeout, hard revocation, cancel, or disconnect),
    /// removes it on commit/failure, and enforces deadline + [`validate_reply_header`].
    pub fn complete_claimed_reply(
        &mut self,
        generation: u64,
        op_id: u64,
        msg_type: u8,
        return_code: u8,
        has_body_rejection: bool,
        now: MonoTime,
    ) -> DirectClaimedReplyDecision {
        let is_claimed = self.pending_calls.get(&op_id).is_some_and(|c| {
            c.generation == generation && c.slot.termination == TerminationState::Claimed
        });
        if !is_claimed {
            return DirectClaimedReplyDecision::AlreadyTerminated {
                ack: DirectAckStatus::StaleHandle,
            };
        }
        let mut call = self.remove_call(op_id).unwrap();
        let fine_now = FineMonoTime::from_mono_time(now);
        if has_body_rejection {
            let _ = call
                .slot
                .finish_claimed_reply(Err(TerminalKind::ResourceExhausted), fine_now);
            return DirectClaimedReplyDecision::BodyRejected {
                ack: DirectAckStatus::ResourceExhausted,
            };
        }
        if call.slot.is_expired_at(fine_now) {
            let (_, e2e_effect) = call
                .slot
                .finish_claimed_reply(Err(TerminalKind::Timeout), fine_now)
                .unwrap_or((TerminalKind::Timeout, E2eTimeoutEffect::None));
            return DirectClaimedReplyDecision::Expired {
                e2e_effect,
                ack: DirectAckStatus::StaleHandle,
            };
        }
        match validate_reply_header(msg_type, return_code) {
            Ok(reply_kind) => {
                let _ = call.slot.finish_claimed_reply(Ok(reply_kind), fine_now);
                DirectClaimedReplyDecision::ReadyToCommit { reply_kind }
            }
            Err(_) => {
                let _ = call
                    .slot
                    .finish_claimed_reply(Err(TerminalKind::InvalidReply), fine_now);
                DirectClaimedReplyDecision::InvalidHeader {
                    ack: DirectAckStatus::Rejected,
                }
            }
        }
    }

    /// Release one claimed-reply guard when the reader finishes or drops early
    /// (e.g. peer EOF mid-body). If the call is still `Claimed` (not already
    /// terminated by `complete_claimed_reply`, timeout, cancel, or revoke),
    /// removes it and returns the single terminal decision (normalizing to
    /// `Timeout` if `now >= deadline`, otherwise `Disconnected`).
    pub fn abort_claimed_reply(
        &mut self,
        generation: u64,
        op_id: u64,
        now: MonoTime,
    ) -> Option<(TerminalKind, E2eTimeoutEffect)> {
        if let Some(count) = self.in_flight_replies.get_mut(&generation) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.in_flight_replies.remove(&generation);
            }
        }
        let still_claimed = self.pending_calls.get(&op_id).is_some_and(|c| {
            c.generation == generation && c.slot.termination == TerminationState::Claimed
        });
        if !still_claimed {
            return None;
        }
        let mut call = self.remove_call(op_id)?;
        call.slot
            .decide_terminal(
                TerminalKind::Disconnected,
                FineMonoTime::from_mono_time(now),
                true,
            )
            .ok()
    }

    pub fn expire_call(&mut self, op_id: u64, now: MonoTime) -> Option<(u64, E2eTimeoutEffect)> {
        let mut call = self.remove_call(op_id)?;
        let (_, e2e_effect) = call
            .slot
            .decide_terminal(
                TerminalKind::Timeout,
                FineMonoTime::from_mono_time(now),
                false,
            )
            .ok()?;
        Some((call.generation, e2e_effect))
    }

    pub fn cancel_call(&mut self, op_id: u64, now: MonoTime) -> Option<u64> {
        let mut call = self.remove_call(op_id)?;
        let _ = call.slot.decide_terminal(
            TerminalKind::Cancelled,
            FineMonoTime::from_mono_time(now),
            false,
        );
        Some(call.generation)
    }

    pub fn admit_ack(&mut self, op_id: u64, generation: u64) -> Result<(), (usize, usize, usize)> {
        if self.closed {
            return Err((self.pending_bytes, self.max_pending_bytes, self.ack_weight));
        }
        self.can_admit_weight(self.ack_weight)?;
        if self
            .pending_acks
            .insert(
                op_id,
                DirectPendingAckCore {
                    generation,
                    sent: false,
                },
            )
            .is_none()
        {
            self.pending_bytes = self.pending_bytes.saturating_add(self.ack_weight);
        }
        Ok(())
    }

    pub fn mark_ack_sent(&mut self, op_id: u64, generation: u64) -> bool {
        if let Some(ack) = self.pending_acks.get_mut(&op_id)
            && ack.generation == generation
        {
            ack.sent = true;
            return true;
        }
        false
    }

    pub fn is_ack_pending(&self, op_id: u64, generation: u64) -> bool {
        self.pending_acks
            .get(&op_id)
            .is_some_and(|a| a.generation == generation)
    }

    pub fn remove_ack(&mut self, op_id: u64) -> Option<DirectPendingAckCore> {
        let ack = self.pending_acks.remove(&op_id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(self.ack_weight);
        Some(ack)
    }

    pub fn on_reply_ack(
        &mut self,
        generation: u64,
        op_id: u64,
        status: DirectAckStatus,
    ) -> DirectReplyAckDecision {
        let matches = self
            .pending_acks
            .get(&op_id)
            .is_some_and(|a| a.generation == generation);
        if !matches {
            return DirectReplyAckDecision::Ignored;
        }
        let ack = self.remove_ack(op_id).unwrap();
        if !ack.sent {
            return DirectReplyAckDecision::PrematureAck;
        }
        match status {
            DirectAckStatus::Accepted => DirectReplyAckDecision::Accepted,
            DirectAckStatus::StaleHandle => DirectReplyAckDecision::StaleHandle,
            DirectAckStatus::ResourceExhausted => DirectReplyAckDecision::ResourceExhausted,
            DirectAckStatus::Rejected => DirectReplyAckDecision::Rejected,
        }
    }

    pub fn begin_soft_drain(&mut self, generation: u64) -> bool {
        if self.closed {
            return false;
        }
        if let Some(slot) = self.caller_slots.get_mut(&generation) {
            slot.draining = true;
        }
        self.soft_draining.insert(generation);
        true
    }

    /// Check whether a soft-draining generation has zero per-generation
    /// outstanding writes, zero claimed replies in flight, zero pending calls,
    /// and zero pending acks. Returns `Some((submit_now_empty, still_other_soft_draining))`
    /// when complete.
    pub fn try_complete_soft_drain(&mut self, generation: u64) -> Option<(bool, bool)> {
        if self.closed || !self.soft_draining.contains(&generation) {
            return None;
        }
        if self.outstanding_write_count(generation) > 0
            || self.in_flight_reply_count(generation) > 0
            || self
                .pending_calls
                .values()
                .any(|c| c.generation == generation)
            || self
                .pending_acks
                .values()
                .any(|a| a.generation == generation)
        {
            return None;
        }
        self.soft_draining.remove(&generation);
        self.detached.record(generation);
        self.caller_slots.remove(&generation);
        self.attached_grants.remove(&generation);
        Some((self.is_empty(), !self.soft_draining.is_empty()))
    }

    pub fn caller_grant_keys(&self) -> Vec<(u64, DirectGrantKey)> {
        self.caller_slots.iter().map(|(&g, s)| (g, s.key)).collect()
    }

    /// Hard-detach one grant generation, returning sorted `(submit_empty, call_ids, ack_ids)`.
    ///
    /// Intentionally preserves `outstanding_writes[generation]` because queued
    /// write tasks in the socket writer own that counter until each queued job
    /// finishes (`record_write_finished`) or the whole link tears down
    /// (`fail_all`). Removing it here would let in-band `GrantDrained` overtake
    /// still-queued frames of the same generation.
    pub fn detach_grant(&mut self, generation: u64) -> (bool, Vec<u64>, Vec<u64>) {
        self.soft_draining.remove(&generation);
        self.attached_grants.remove(&generation);
        self.caller_slots.remove(&generation);
        self.detached.record(generation);
        let mut call_ids: Vec<u64> = self
            .pending_calls
            .iter()
            .filter_map(|(&id, c)| (c.generation == generation).then_some(id))
            .collect();
        call_ids.sort_unstable();
        for &id in &call_ids {
            let _ = self.remove_call(id);
        }
        let mut ack_ids: Vec<u64> = self
            .pending_acks
            .iter()
            .filter_map(|(&id, a)| (a.generation == generation).then_some(id))
            .collect();
        ack_ids.sort_unstable();
        for &id in &ack_ids {
            let _ = self.remove_ack(id);
        }
        (self.is_empty(), call_ids, ack_ids)
    }

    /// Drain only pending acks for `generation` (caller-detach FF drain window).
    pub fn drain_acks_for_generation(&mut self, generation: u64) -> Vec<u64> {
        let mut ack_ids: Vec<u64> = self
            .pending_acks
            .iter()
            .filter_map(|(&id, a)| (a.generation == generation).then_some(id))
            .collect();
        ack_ids.sort_unstable();
        for &id in &ack_ids {
            let _ = self.remove_ack(id);
        }
        ack_ids
    }

    /// Close the connection and drain all pending calls and acks in deterministic order.
    pub fn fail_all(&mut self) -> (Vec<(u64, DirectGrantKey)>, Vec<u64>, Vec<u64>) {
        self.closed = true;
        let keys = self.caller_grant_keys();
        self.pending_bytes = 0;
        self.caller_slots.clear();
        self.soft_draining.clear();
        self.outstanding_writes.clear();
        self.attached_grants.clear();
        let mut call_ids: Vec<u64> = self.pending_calls.drain().map(|(id, _)| id).collect();
        call_ids.sort_unstable();
        let mut ack_ids: Vec<u64> = self.pending_acks.drain().map(|(id, _)| id).collect();
        ack_ids.sort_unstable();
        (keys, call_ids, ack_ids)
    }
}

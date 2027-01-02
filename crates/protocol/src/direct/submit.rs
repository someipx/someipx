use super::types::DirectGrantKey;
use crate::call::{
    CallEventReject, CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SendGate, SendProgress,
    TerminalKind, validate_reply_header,
};
use crate::id::HandleId;
use crate::time::{FineMonoTime, MonoTime};
use std::collections::{BTreeSet, HashMap};

/// Caller-side direct grant slot metadata on a 1:1 connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectCallerSlot {
    pub key: DirectGrantKey,
    pub token_handle: HandleId,
    pub methods: BTreeSet<u16>,
    pub fire_and_forget: BTreeSet<u16>,
    pub active: bool,
}

/// Uncommitted route-selection decision (`try_submit_call`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectRouteDecision {
    /// Route admitted; proceed to submit on this direct connection (no replay after this).
    Admit { is_ff: bool },
    /// Route closed before any write or E2E TX state advance: legal centralized fallback.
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
    pub deadline: MonoTime,
    pub slot: CallSlotState,
}

/// Single-lock decision produced when resolving an incoming direct Reply frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectReplyDecision {
    /// Reply arrived before full request write completed (`PR-029`); waiter left intact.
    Early,
    /// No pending call for `op_id` (already timed out, cancelled, or unknown).
    Missing,
    /// Receive budget rejected body bytes before full read (`PR-046`).
    BodyRejected,
    /// Reply arrived at or after call deadline -> Timeout (steps E2E once; `PR-030`).
    Expired { e2e_effect: E2eTimeoutEffect },
    /// Invalid reply message_type or forbidden return code (`validate_reply_header`).
    InvalidHeader,
    /// Ready for caller to verify E2E, reserve result bytes, and commit.
    ReadyToCommit { reply_kind: ReplyKind },
}

/// Pre-write check for a queued zero-byte direct request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectQueuedWriteCheck {
    Proceed,
    DropNotPending,
    ExpireBeforeWrite { e2e_effect: E2eTimeoutEffect },
}

/// Pure-data state machine for one 1:1 SDK `DirectConnection`'s submit/reply side.
#[derive(Debug)]
pub struct DirectSubmitCore {
    max_pending_bytes: usize,
    request_weight: usize,
    pending_bytes: usize,
    closed: bool,
    grant_key: Option<DirectGrantKey>,
    caller_slot: Option<DirectCallerSlot>,
    outstanding_writes: usize,
    pub(super) pending_calls: HashMap<u64, DirectPendingCallCore>,
}

impl DirectSubmitCore {
    pub fn new(max_pending_bytes: usize, request_weight: usize) -> Self {
        Self {
            max_pending_bytes,
            request_weight,
            pending_bytes: 0,
            closed: false,
            grant_key: None,
            caller_slot: None,
            outstanding_writes: 0,
            pending_calls: HashMap::new(),
        }
    }

    pub fn record_write_queued(&mut self) {
        self.outstanding_writes = self.outstanding_writes.saturating_add(1);
    }

    pub fn record_write_finished(&mut self) {
        self.outstanding_writes = self.outstanding_writes.saturating_sub(1);
    }

    #[inline]
    pub fn outstanding_writes(&self) -> usize {
        self.outstanding_writes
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
    pub fn grant_key(&self) -> Option<DirectGrantKey> {
        self.grant_key
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.grant_key.is_none() && self.caller_slot.is_none() && self.pending_calls.is_empty()
    }

    /// Install the single grant owned by this 1:1 connection.
    pub fn install_grant(
        &mut self,
        key: DirectGrantKey,
        caller_slot: Option<DirectCallerSlot>,
    ) -> bool {
        if self.closed || self.grant_key.is_some() {
            return false;
        }
        self.grant_key = Some(key);
        self.caller_slot = caller_slot;
        true
    }

    /// Evaluate uncommitted caller route selection (`try_submit_call`).
    pub fn check_caller_route(
        &self,
        key: DirectGrantKey,
        method: u16,
        e2e_already_prepared: bool,
    ) -> DirectRouteDecision {
        let slot = self
            .caller_slot
            .as_ref()
            .filter(|_| self.grant_key == Some(key));
        if self.closed || slot.is_none() {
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

    pub fn mark_call_sent(&mut self, op_id: u64) -> bool {
        if let Some(call) = self.pending_calls.get_mut(&op_id) {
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
        now: MonoTime,
        local_deadline_expired: bool,
    ) -> DirectQueuedWriteCheck {
        let fine_now = FineMonoTime::from_mono_time(now);
        let Some(call) = self.pending_calls.get(&op_id) else {
            return DirectQueuedWriteCheck::DropNotPending;
        };
        if call.slot.is_expired_at(fine_now) || local_deadline_expired {
            let mut removed = self.remove_call(op_id).unwrap();
            let (_, e2e_effect) = removed
                .slot
                .decide_terminal(TerminalKind::Timeout, fine_now, false)
                .expect("waiting direct call must expire");
            return DirectQueuedWriteCheck::ExpireBeforeWrite { e2e_effect };
        }
        DirectQueuedWriteCheck::Proceed
    }

    /// Single-lock reply arbitration matching centralized `SdkWaitTable::complete`:
    /// verifies `sent == true` (`PR-029`), enforces `now >= deadline` -> `Timeout`
    /// (`PR-030`), validates header, and atomically removes the pending call.
    pub fn resolve_reply(
        &mut self,
        op_id: u64,
        msg_type: u8,
        return_code: u8,
        has_body_rejection: bool,
        now: MonoTime,
    ) -> DirectReplyDecision {
        let Some(call) = self.pending_calls.get(&op_id) else {
            return DirectReplyDecision::Missing;
        };
        match call.slot.check_reply_gate(None) {
            Ok(()) => {}
            Err(CallEventReject::BeforeSendCompleted) => return DirectReplyDecision::Early,
            Err(_) => return DirectReplyDecision::Missing,
        }
        let mut call = self.remove_call(op_id).unwrap();
        let fine_now = FineMonoTime::from_mono_time(now);
        if has_body_rejection {
            let _ = call
                .slot
                .decide_terminal(TerminalKind::ResourceExhausted, fine_now, false);
            return DirectReplyDecision::BodyRejected;
        }
        if call.slot.is_expired_at(fine_now) {
            let (_, e2e_effect) = call
                .slot
                .decide_terminal(TerminalKind::Timeout, fine_now, false)
                .unwrap_or((TerminalKind::Timeout, E2eTimeoutEffect::None));
            return DirectReplyDecision::Expired { e2e_effect };
        }
        match validate_reply_header(msg_type, return_code) {
            Ok(reply_kind) => {
                let _ = call.slot.decide_reply(reply_kind, None, fine_now);
                DirectReplyDecision::ReadyToCommit { reply_kind }
            }
            Err(_) => {
                let _ = call
                    .slot
                    .decide_terminal(TerminalKind::InvalidReply, fine_now, false);
                DirectReplyDecision::InvalidHeader
            }
        }
    }

    pub fn expire_call(&mut self, op_id: u64, now: MonoTime) -> Option<E2eTimeoutEffect> {
        let mut call = self.remove_call(op_id)?;
        let (_, e2e_effect) = call
            .slot
            .decide_terminal(
                TerminalKind::Timeout,
                FineMonoTime::from_mono_time(now),
                false,
            )
            .ok()?;
        Some(e2e_effect)
    }

    pub fn cancel_call(&mut self, op_id: u64, now: MonoTime) -> bool {
        let Some(mut call) = self.remove_call(op_id) else {
            return false;
        };
        let _ = call.slot.decide_terminal(
            TerminalKind::Cancelled,
            FineMonoTime::from_mono_time(now),
            false,
        );
        true
    }

    pub fn caller_grant_key(&self) -> Option<DirectGrantKey> {
        self.caller_slot.as_ref().map(|slot| slot.key)
    }

    /// Close caller submission on a 1:1 connection (e.g. normal `local_detach`
    /// while accepted one-way frames finish flushing before closing the socket).
    pub fn deactivate_caller_slot(&mut self) -> Vec<u64> {
        self.caller_slot = None;
        let mut call_ids: Vec<u64> = self.pending_calls.keys().copied().collect();
        call_ids.sort_unstable();
        for &id in &call_ids {
            let _ = self.remove_call(id);
        }
        call_ids
    }

    /// Close the 1:1 connection and drain all pending calls in deterministic order.
    pub fn fail_all(&mut self) -> (Option<DirectGrantKey>, Vec<u64>) {
        self.closed = true;
        let key = self.grant_key.take();
        self.pending_bytes = 0;
        self.caller_slot = None;
        self.outstanding_writes = 0;
        let mut call_ids: Vec<u64> = self.pending_calls.drain().map(|(id, _)| id).collect();
        call_ids.sort_unstable();
        (key, call_ids)
    }
}

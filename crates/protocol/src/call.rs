//! Unified Method call termination rules, reply header validation, centralized
//! call tracking, per-session call admission, and SDK wait tracking.
//!
//! Pure protocol state machines: zero OS sockets, clocks, locks, atomics,
//! randomness, logging, or external-state closures.

use crate::id::{DomainServiceKey, HandleId, SessionId};
use crate::time::{FineMonoTime, MonoTime};
use someipx_wire::protocol::{message_type, return_code};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap};

/// Bounded sliding window for deduplicating out-of-order operation identifiers
/// and bounding early-arrival cancel records per session or direct provider slot.
pub const OPERATION_REORDER_WINDOW: u64 = 4096;

/// Compact 4096-bit sliding window tracking seen non-zero operation IDs.
#[derive(Clone, Debug)]
pub struct SeenWindow {
    highest_id: u64,
    bits: [u64; (OPERATION_REORDER_WINDOW as usize) / 64],
}

impl Default for SeenWindow {
    fn default() -> Self {
        const { assert!(OPERATION_REORDER_WINDOW == 4096) };
        Self {
            highest_id: 0,
            bits: [0; 64],
        }
    }
}

impl SeenWindow {
    #[inline]
    pub fn highest_id(&self) -> u64 {
        self.highest_id
    }

    pub fn count(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn contains(&self, id: u64) -> bool {
        if id == 0
            || id > self.highest_id
            || id <= self.highest_id.saturating_sub(OPERATION_REORDER_WINDOW)
        {
            return false;
        }
        let idx = (id & (OPERATION_REORDER_WINDOW - 1)) as usize;
        (self.bits[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    pub fn accepts(&self, id: u64) -> bool {
        id != 0
            && id > self.highest_id.saturating_sub(OPERATION_REORDER_WINDOW)
            && !self.contains(id)
    }

    pub fn record(&mut self, id: u64) -> bool {
        if !self.accepts(id) {
            return false;
        }
        if id > self.highest_id {
            let delta = id - self.highest_id;
            if delta >= OPERATION_REORDER_WINDOW {
                self.bits = [0; 64];
            } else if delta > 1 {
                for step in (self.highest_id + 1)..id {
                    let idx = (step & (OPERATION_REORDER_WINDOW - 1)) as usize;
                    self.bits[idx >> 6] &= !(1u64 << (idx & 63));
                }
            }
            self.highest_id = id;
        }
        let idx = (id & (OPERATION_REORDER_WINDOW - 1)) as usize;
        self.bits[idx >> 6] |= 1u64 << (idx & 63);
        true
    }
}

// ============================================================================
// Shared Reply Validation (PRS_SOMEIP_00191 / PRS_SOMEIP_00901..00903)
// ============================================================================

/// Explicit SOME/IP business reply category, never inferred from `return_code == 0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReplyKind {
    Response,
    Error,
}

/// Typed validation failure for a SOME/IP reply header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReplyHeaderError {
    InvalidMessageType,
    ErrorWithOkCode,
    InternalOnlyReturnCode,
}

/// Validate a SOME/IP reply header (`message_type`, `return_code`).
///
/// - `PRS_SOMEIP_00901..00903`: `RESPONSE` may carry any non-internal return code
///   (including non-zero application codes); `ERROR` must carry a non-zero code.
/// - `PRS_SOMEIP_00191`: `E_NOT_REACHABLE` and `E_TIMEOUT` are internal results,
///   never valid application reply codes on the wire.
#[inline]
pub fn validate_reply_header(msg_type: u8, rc: u8) -> Result<ReplyKind, ReplyHeaderError> {
    let kind = match msg_type {
        message_type::RESPONSE => ReplyKind::Response,
        message_type::ERROR => {
            if rc == return_code::OK {
                return Err(ReplyHeaderError::ErrorWithOkCode);
            }
            ReplyKind::Error
        }
        _ => return Err(ReplyHeaderError::InvalidMessageType),
    };
    if matches!(rc, return_code::NOT_REACHABLE | return_code::TIMEOUT) {
        return Err(ReplyHeaderError::InternalOnlyReturnCode);
    }
    Ok(kind)
}

// ============================================================================
// Unified Single-Winner Call Slot State Machine
// ============================================================================

/// Transmission progress of one request or send job.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SendProgress {
    NotWritten,
    Queued,
    /// Write completed with an optional fine-grained nanosecond mark.
    Complete(Option<FineMonoTime>),
}

impl SendProgress {
    #[inline]
    pub const fn is_complete(self) -> bool {
        matches!(self, Self::Complete(_))
    }

    #[inline]
    pub const fn completed_at(self) -> Option<FineMonoTime> {
        match self {
            Self::Complete(stamp) => stamp,
            _ => None,
        }
    }
}

/// Send-completion gate required before a response can be considered valid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SendGate {
    /// Centralized runtime / SDK centralized wait: reply matching is gated by
    /// token/session identity rather than local socket write completion.
    NotRequired,
    /// Direct IPC: full request frame must be written (`SendProgress::Complete`)
    /// before a reply header is decoded.
    RequireComplete,
    /// Remote network outbound: full request (including final TP segment) must
    /// have `written_at <= received_at` on the shared fine monotonic clock.
    RequireTimestampOrder,
}

/// Call communication mode at a given waiting boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallMode {
    /// Request-Response: expects one business Response or Error.
    RequestResponse,
    /// Local Fire-and-Forget: completes immediately upon local queue admission.
    FireAndForgetLocal,
    /// Fire-and-Forget awaiting local transport/socket write completion (remote
    /// proxy FF or queued direct FF); never expects a business reply.
    FireAndForgetSendWait,
}

/// Single-winner termination eligibility for one pending call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminationState {
    Waiting,
    /// Reply header matched and claimed by the reader; the reader owns reading
    /// and finalizing the reply body, while the call remains eligible for
    /// timeout, hard revocation, cancellation, and disconnect until an outcome
    /// is actually committed.
    Claimed,
    /// Final outcome has been decided; all late events are ignored.
    Decided(TerminalKind),
}

/// Typed terminal outcome category produced by the single winner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TerminalKind {
    Response(ReplyKind),
    AcceptedSend,
    Timeout,
    Cancelled,
    Disconnected,
    Unavailable,
    InvalidReply,
    ResourceExhausted,
    TransportFailed,
}

/// E2E client state-machine side effect determined solely by termination winner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum E2eTimeoutEffect {
    /// Do not step the E2E state machine (e.g., Cancel, Disconnect, non-E2E, or already stepped).
    None,
    /// Step the E2E state machine exactly once with `NoNewData`.
    StepNoNewDataOnce,
}

/// Non-consuming rejection reason when an input is ineligible to claim/terminate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallEventReject {
    AlreadyDecided,
    AlreadyClaimed,
    NotClaimed,
    BeforeSendCompleted,
    UnexpectedReplyForFireAndForget,
    SendCompleteOnRequestResponse,
}

/// Shared pure-data state for one pending call at any waiting boundary.
///
/// Centralized Runtime, Outbound Remote Association, SDK Centralized Wait, and
/// SDK Direct Call all embed this exact struct and execute its canonical
/// transitions so single-winner termination, deadline boundaries (`now >= deadline`),
/// send-completion gating, and E2E timeout-once rules never diverge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallSlotState {
    pub mode: CallMode,
    pub send_gate: SendGate,
    pub send_progress: SendProgress,
    pub termination: TerminationState,
    pub deadline: FineMonoTime,
    pub has_e2e: bool,
    pub e2e_timeout_stepped: bool,
}

impl CallSlotState {
    #[inline]
    pub const fn new(
        mode: CallMode,
        send_gate: SendGate,
        deadline: FineMonoTime,
        has_e2e: bool,
    ) -> Self {
        Self {
            mode,
            send_gate,
            send_progress: SendProgress::NotWritten,
            termination: TerminationState::Waiting,
            deadline,
            has_e2e,
            e2e_timeout_stepped: false,
        }
    }

    #[inline]
    pub const fn is_waiting(&self) -> bool {
        matches!(self.termination, TerminationState::Waiting)
    }

    #[inline]
    pub const fn is_expired_at(&self, now: FineMonoTime) -> bool {
        now.as_nanos() >= self.deadline.as_nanos()
    }

    /// Record write progress. Never terminates an RR call; for FF send-wait
    /// callers call [`Self::decide_send_complete`].
    pub fn record_send_progress(&mut self, progress: SendProgress) {
        if !matches!(self.send_progress, SendProgress::Complete(_)) {
            self.send_progress = progress;
        }
    }

    /// Check whether a reply received at `received_at` satisfies this slot's
    /// send-completion gate and mode without mutating state.
    pub fn check_reply_gate(
        &self,
        received_at: Option<FineMonoTime>,
    ) -> Result<(), CallEventReject> {
        match self.termination {
            TerminationState::Waiting => {}
            TerminationState::Claimed => return Err(CallEventReject::AlreadyClaimed),
            TerminationState::Decided(_) => return Err(CallEventReject::AlreadyDecided),
        }
        if !matches!(self.mode, CallMode::RequestResponse) {
            return Err(CallEventReject::UnexpectedReplyForFireAndForget);
        }
        match self.send_gate {
            SendGate::NotRequired => Ok(()),
            SendGate::RequireComplete => {
                if self.send_progress.is_complete() {
                    Ok(())
                } else {
                    Err(CallEventReject::BeforeSendCompleted)
                }
            }
            SendGate::RequireTimestampOrder => {
                let Some(written_at) = self.send_progress.completed_at() else {
                    return Err(CallEventReject::BeforeSendCompleted);
                };
                let Some(received_at) = received_at else {
                    return Err(CallEventReject::BeforeSendCompleted);
                };
                if written_at <= received_at {
                    Ok(())
                } else {
                    Err(CallEventReject::BeforeSendCompleted)
                }
            }
        }
    }

    /// Claim a waiting RR slot at reply header decode time (Direct IPC).
    /// Leaves the slot untouched on `BeforeSendCompleted` or FF mismatch.
    pub fn claim_for_reply(
        &mut self,
        received_at: Option<FineMonoTime>,
    ) -> Result<(), CallEventReject> {
        self.check_reply_gate(received_at)?;
        self.termination = TerminationState::Claimed;
        Ok(())
    }

    /// Complete a previously claimed RR slot (Direct IPC), enforcing the
    /// deadline rule (`now >= deadline` -> Timeout, never Success).
    pub fn finish_claimed_reply(
        &mut self,
        reply: Result<ReplyKind, TerminalKind>,
        now: FineMonoTime,
    ) -> Result<(TerminalKind, E2eTimeoutEffect), CallEventReject> {
        if self.termination != TerminationState::Claimed {
            return Err(
                if matches!(self.termination, TerminationState::Decided(_)) {
                    CallEventReject::AlreadyDecided
                } else {
                    CallEventReject::NotClaimed
                },
            );
        }
        let kind = match reply {
            Ok(_) if self.is_expired_at(now) => TerminalKind::Timeout,
            Ok(reply_kind) => TerminalKind::Response(reply_kind),
            Err(err_kind) => err_kind,
        };
        Ok(self.commit_terminal(kind))
    }

    /// Atomically decide an RR reply directly from `Waiting` (Centralized,
    /// Outbound, SDK Centralized Wait).
    pub fn decide_reply(
        &mut self,
        reply_kind: ReplyKind,
        received_at: Option<FineMonoTime>,
        decision_now: FineMonoTime,
    ) -> Result<(TerminalKind, E2eTimeoutEffect), CallEventReject> {
        self.check_reply_gate(received_at)?;
        let kind = if self.is_expired_at(decision_now) {
            TerminalKind::Timeout
        } else {
            TerminalKind::Response(reply_kind)
        };
        Ok(self.commit_terminal(kind))
    }

    /// Atomically decide an FF send-wait call upon transport write completion.
    /// If `now >= deadline`, finishes as `Timeout` rather than `AcceptedSend`.
    pub fn decide_send_complete(
        &mut self,
        succeeded: bool,
        now: FineMonoTime,
    ) -> Result<(TerminalKind, E2eTimeoutEffect), CallEventReject> {
        if !self.is_waiting() {
            return Err(if self.termination == TerminationState::Claimed {
                CallEventReject::AlreadyClaimed
            } else {
                CallEventReject::AlreadyDecided
            });
        }
        if !matches!(self.mode, CallMode::FireAndForgetSendWait) {
            return Err(CallEventReject::SendCompleteOnRequestResponse);
        }
        let kind = if self.is_expired_at(now) {
            TerminalKind::Timeout
        } else if succeeded {
            TerminalKind::AcceptedSend
        } else {
            TerminalKind::TransportFailed
        };
        Ok(self.commit_terminal(kind))
    }

    /// Atomically decide a non-reply terminal event (Timeout, Cancel, Disconnect,
    /// Unavailable, ResourceExhausted, TransportFailed).
    ///
    /// Valid from both `Waiting` and `Claimed` because claiming a reply header
    /// does not commit an outcome: timeout, hard revocation, cancellation, and
    /// disconnect must still terminate a claimed call before body commit.
    ///
    /// When `apply_deadline_override` is true and `now >= deadline`, a late
    /// transport/local failure is normalized to `Timeout` (matching Runtime
    /// `fail_request` and direct claimed-EOF semantics). Cancel and Disconnect
    /// preserve their own terminal kind unless explicitly passed as `Timeout`.
    pub fn decide_terminal(
        &mut self,
        kind: TerminalKind,
        now: FineMonoTime,
        apply_deadline_override: bool,
    ) -> Result<(TerminalKind, E2eTimeoutEffect), CallEventReject> {
        if matches!(self.termination, TerminationState::Decided(_)) {
            return Err(CallEventReject::AlreadyDecided);
        }
        let final_kind = if apply_deadline_override && self.is_expired_at(now) {
            TerminalKind::Timeout
        } else {
            kind
        };
        Ok(self.commit_terminal(final_kind))
    }

    fn commit_terminal(&mut self, kind: TerminalKind) -> (TerminalKind, E2eTimeoutEffect) {
        self.termination = TerminationState::Decided(kind);
        let e2e = if kind == TerminalKind::Timeout && self.has_e2e && !self.e2e_timeout_stepped {
            self.e2e_timeout_stepped = true;
            E2eTimeoutEffect::StepNoNewDataOnce
        } else {
            E2eTimeoutEffect::None
        };
        (kind, e2e)
    }
}

// ============================================================================
// Per-Session Call Admission & Early-Cancel Window (Runtime)
// ============================================================================

/// In-flight call entry tracked in per-session admission for lock-free two-step
/// `Call`/`Cancel` coordination across shards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InFlightCallOp {
    pub shard: u8,
    pub cancelled: Option<bool>,
}

/// Decision returned by [`SessionCallAdmission::admit_operation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitOpDecision {
    /// Session is closed, mismatched, or operation ID is outside/duplicated in window.
    StaleOrDuplicate,
    /// An early Cancel arrived before this Call entered dispatch.
    CancelledBeforeDispatch { deadline_elapsed: bool },
    /// Operation admitted; for calls, caller recorded in-flight op on `target_shard`.
    Admitted,
}

/// Decision returned by [`SessionCallAdmission::record_cancel`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelRecordDecision {
    /// Target operation is already in flight on `shard`; caller should cancel it there.
    InFlight { shard: u8 },
    /// Target operation has not arrived yet and was stored in the bounded early-cancel map.
    RecordedEarly,
    /// Target operation is outside the reorder window, already seen, or cancel map is full.
    OutsideWindow,
}

/// Pure-data per-session operation dedup window, bounded early-cancel table,
/// and in-flight call tracker.
#[derive(Default, Clone, Debug)]
pub struct SessionCallAdmission {
    seen: SeenWindow,
    cancelled: BTreeMap<u64, bool>,
    in_flight_ops: HashMap<u64, InFlightCallOp>,
}

impl SessionCallAdmission {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn highest_seen(&self) -> u64 {
        self.seen.highest_id()
    }

    #[inline]
    pub fn pending_cancel_count(&self) -> usize {
        self.cancelled.len()
    }

    #[inline]
    pub fn in_flight_count(&self) -> usize {
        self.in_flight_ops.len()
    }

    pub fn in_flight_shard(&self, operation: u64) -> Option<u8> {
        self.in_flight_ops.get(&operation).map(|op| op.shard)
    }

    pub fn in_flight_ops_iter(&self) -> impl Iterator<Item = (u64, InFlightCallOp)> + '_ {
        self.in_flight_ops.iter().map(|(&op, &info)| (op, info))
    }

    pub fn admit_operation(
        &mut self,
        op_id: u64,
        session_alive: bool,
        session_matches: bool,
        is_call: bool,
        in_flight_shard: Option<u8>,
    ) -> AdmitOpDecision {
        if !session_alive || !session_matches || !self.seen.accepts(op_id) {
            return AdmitOpDecision::StaleOrDuplicate;
        }
        self.seen.record(op_id);
        self.prune_expired_cancels();
        if is_call && let Some(deadline_elapsed) = self.cancelled.remove(&op_id) {
            return AdmitOpDecision::CancelledBeforeDispatch { deadline_elapsed };
        }
        if is_call && let Some(shard) = in_flight_shard {
            self.in_flight_ops.insert(
                op_id,
                InFlightCallOp {
                    shard,
                    cancelled: None,
                },
            );
        }
        AdmitOpDecision::Admitted
    }

    pub fn record_in_flight_call(&mut self, op_id: u64, shard: u8) {
        self.in_flight_ops.insert(
            op_id,
            InFlightCallOp {
                shard,
                cancelled: None,
            },
        );
    }

    pub fn record_cancel(
        &mut self,
        target_op: u64,
        deadline_elapsed: bool,
    ) -> CancelRecordDecision {
        if let Some(inflight) = self.in_flight_ops.get_mut(&target_op) {
            inflight.cancelled.get_or_insert(deadline_elapsed);
            return CancelRecordDecision::InFlight {
                shard: inflight.shard,
            };
        }
        if !self.seen.contains(target_op)
            && target_op
                > self
                    .seen
                    .highest_id()
                    .saturating_sub(OPERATION_REORDER_WINDOW)
            && target_op
                <= self
                    .seen
                    .highest_id()
                    .saturating_add(OPERATION_REORDER_WINDOW)
            && self.cancelled.len() < OPERATION_REORDER_WINDOW as usize
        {
            self.cancelled.entry(target_op).or_insert(deadline_elapsed);
            CancelRecordDecision::RecordedEarly
        } else {
            CancelRecordDecision::OutsideWindow
        }
    }

    /// Second step of two-step Call/Cancel: if a Cancel raced in while the Call
    /// was waiting for shard admission/authorization, consume the in-flight
    /// entry and return `Some(deadline_elapsed)`.
    pub fn take_post_auth_cancel(&mut self, op_id: u64) -> Option<bool> {
        let deadline_elapsed = self.in_flight_ops.get(&op_id)?.cancelled?;
        self.in_flight_ops.remove(&op_id);
        Some(deadline_elapsed)
    }

    pub fn remove_in_flight(&mut self, op_id: u64) {
        self.in_flight_ops.remove(&op_id);
    }

    fn prune_expired_cancels(&mut self) {
        if self.cancelled.is_empty() {
            return;
        }
        let floor = self
            .seen
            .highest_id()
            .saturating_sub(OPERATION_REORDER_WINDOW);
        while self
            .cancelled
            .first_key_value()
            .is_some_and(|(id, _)| *id <= floor)
        {
            self.cancelled.pop_first();
        }
    }
}

// ============================================================================
// Centralized Call Table (DomainShard)
// ============================================================================

/// Pure protocol record for one in-flight centralized call in a `DomainShard`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentralizedCallRecord {
    pub token: u64,
    pub caller: SessionId,
    pub operation: u64,
    pub handler: SessionId,
    pub handler_handle: HandleId,
    pub handler_is_remote: bool,
    pub service: DomainServiceKey,
    pub method: u16,
    pub access_token: Option<HandleId>,
    pub field_handle: Option<HandleId>,
    pub field_e2e: bool,
    pub deadline: MonoTime,
    pub slot: CallSlotState,
}

impl CentralizedCallRecord {
    #[inline]
    pub fn is_send_only(&self) -> bool {
        matches!(self.slot.mode, CallMode::FireAndForgetSendWait)
    }
}

/// Inspection result when validating an incoming centralized `Command::Reply`
/// before committing payload retention or Field Setter state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CentralizedReplyCheck {
    NotFound,
    FireAndForgetHasNoReply,
    WrongHandler,
    Ready {
        field_handle: Option<HandleId>,
        field_e2e: bool,
        timed_out: bool,
    },
}

/// Outcome of terminating a centralized call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentralizedTermination {
    pub record: CentralizedCallRecord,
    pub terminal: TerminalKind,
}

/// Pure-data centralized call table owned by each `DomainShard`.
///
/// Maintains O(1) lookup by `token`, an atomic derived `(caller, operation) -> token`
/// index for O(1) cancellation, and a min-heap ordered by `(deadline, token)` for
/// deterministic expiry without scanning the whole table.
#[derive(Default, Debug)]
pub struct CentralizedCallTable {
    calls: HashMap<u64, CentralizedCallRecord>,
    /// Derived index updated atomically with `calls`; rebuildable and never authoritative.
    by_caller_op: HashMap<(SessionId, u64), u64>,
    deadlines: BinaryHeap<Reverse<(MonoTime, u64)>>,
}

impl CentralizedCallTable {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    #[inline]
    pub fn deadline_heap_len(&self) -> usize {
        self.deadlines.len()
    }

    #[inline]
    pub fn get(&self, token: u64) -> Option<&CentralizedCallRecord> {
        self.calls.get(&token)
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&u64, &CentralizedCallRecord)> {
        self.calls.iter()
    }

    pub fn insert(&mut self, record: CentralizedCallRecord) {
        let token = record.token;
        let deadline = record.deadline;
        let caller_op = (record.caller, record.operation);
        if let Some(prev) = self.calls.insert(token, record) {
            self.by_caller_op.remove(&(prev.caller, prev.operation));
        }
        self.by_caller_op.insert(caller_op, token);
        self.deadlines.push(Reverse((deadline, token)));
    }

    /// Update deadline for an active call (used by deterministic tests).
    pub fn update_deadline(&mut self, token: u64, deadline: MonoTime) -> bool {
        let Some(rec) = self.calls.get_mut(&token) else {
            return false;
        };
        rec.deadline = deadline;
        rec.slot.deadline = FineMonoTime::from_mono_time(deadline);
        self.deadlines.push(Reverse((deadline, token)));
        true
    }

    pub fn next_deadline(&self) -> Option<MonoTime> {
        self.deadlines.peek().map(|Reverse((d, _))| *d)
    }

    /// Remove a call without deciding a business reply (e.g., rollback after
    /// handler queue send failure).
    pub fn remove_raw(&mut self, token: u64) -> Option<CentralizedCallRecord> {
        let rec = self.calls.remove(&token)?;
        if self.by_caller_op.get(&(rec.caller, rec.operation)) == Some(&token) {
            self.by_caller_op.remove(&(rec.caller, rec.operation));
        }
        self.maybe_compact_deadlines();
        Some(rec)
    }

    /// Validate a centralized `Command::Reply` without consuming the call slot,
    /// so payload retention and Field Setter checks run before removal.
    pub fn check_reply(
        &self,
        token: u64,
        handler: SessionId,
        now: MonoTime,
    ) -> CentralizedReplyCheck {
        let Some(rec) = self.calls.get(&token) else {
            return CentralizedReplyCheck::NotFound;
        };
        if rec.is_send_only() {
            return CentralizedReplyCheck::FireAndForgetHasNoReply;
        }
        if rec.handler != handler {
            return CentralizedReplyCheck::WrongHandler;
        }
        CentralizedReplyCheck::Ready {
            field_handle: rec.field_handle,
            field_e2e: rec.field_e2e,
            timed_out: rec.slot.is_expired_at(FineMonoTime::from_mono_time(now)),
        }
    }

    /// Atomically commit a validated centralized reply using the shared
    /// [`CallSlotState::decide_reply`] rule.
    pub fn complete_reply(
        &mut self,
        token: u64,
        handler: SessionId,
        reply_kind: ReplyKind,
        now: MonoTime,
    ) -> Option<CentralizedTermination> {
        {
            let rec = self.calls.get(&token)?;
            if rec.is_send_only() || rec.handler != handler {
                return None;
            }
        }
        let mut rec = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_reply(reply_kind, None, FineMonoTime::from_mono_time(now))
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            terminal,
        })
    }

    /// Complete a send-only (remote proxy FF) call via [`CallSlotState::decide_send_complete`].
    pub fn complete_send(
        &mut self,
        token: u64,
        succeeded: bool,
        now: MonoTime,
    ) -> Option<CentralizedTermination> {
        if !self.calls.get(&token)?.is_send_only() {
            return None;
        }
        let mut rec = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_send_complete(succeeded, FineMonoTime::from_mono_time(now))
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            terminal,
        })
    }

    /// Terminate a call by token with an explicit terminal kind (e.g., transport failure).
    pub fn fail_call(
        &mut self,
        token: u64,
        kind: TerminalKind,
        now: MonoTime,
        apply_deadline_override: bool,
    ) -> Option<CentralizedTermination> {
        let mut rec = self.remove_raw(token)?;
        let (terminal, _) = rec
            .slot
            .decide_terminal(
                kind,
                FineMonoTime::from_mono_time(now),
                apply_deadline_override,
            )
            .ok()?;
        Some(CentralizedTermination {
            record: rec,
            terminal,
        })
    }

    /// Cancel an active call owned by `(caller, operation)` in O(1) via the derived index.
    pub fn cancel_by_caller_op(
        &mut self,
        caller: SessionId,
        operation: u64,
        deadline_elapsed: bool,
        now: MonoTime,
    ) -> Option<CentralizedTermination> {
        let token = *self.by_caller_op.get(&(caller, operation))?;
        // Verify against authoritative record (derived index never authorizes alone).
        if !self
            .calls
            .get(&token)
            .is_some_and(|r| r.caller == caller && r.operation == operation)
        {
            return None;
        }
        let kind = if deadline_elapsed {
            TerminalKind::Timeout
        } else {
            TerminalKind::Cancelled
        };
        self.fail_call(token, kind, now, false)
    }

    /// Pop all calls with `deadline <= now` in deterministic `(deadline, token)` order.
    pub fn expire_at(&mut self, now: MonoTime) -> Vec<CentralizedTermination> {
        let mut expired = Vec::new();
        let fine_now = FineMonoTime::from_mono_time(now);
        while let Some(&Reverse((deadline, token))) = self.deadlines.peek() {
            if deadline > now {
                break;
            }
            self.deadlines.pop();
            if !self
                .calls
                .get(&token)
                .is_some_and(|r| r.slot.is_expired_at(fine_now))
            {
                continue;
            }
            if let Some(term) = self.fail_call(token, TerminalKind::Timeout, now, false) {
                expired.push(term);
            }
        }
        expired
    }

    /// Deterministically terminate all calls matching an explicit cleanup scope,
    /// ordered by ascending `token`.
    pub fn drain_scope(
        &mut self,
        scope: CentralizedCleanupScope<'_>,
        kind: TerminalKind,
        now: MonoTime,
    ) -> Vec<CentralizedTermination> {
        let mut tokens: Vec<u64> = self
            .calls
            .iter()
            .filter_map(|(&tok, rec)| {
                let matched = match &scope {
                    CentralizedCleanupScope::All => true,
                    CentralizedCleanupScope::AccessToken(h) => rec.access_token == Some(*h),
                    CentralizedCleanupScope::HandlerHandle {
                        handle,
                        withdrawn_provider_service,
                    } => {
                        rec.handler_handle == *handle
                            || withdrawn_provider_service.is_some_and(|(owner, svc)| {
                                rec.handler == owner && &rec.service == svc
                            })
                    }
                    CentralizedCleanupScope::RemoteService(svc) => {
                        rec.handler_is_remote && &rec.service == *svc
                    }
                    CentralizedCleanupScope::RemoteDomain(dom) => {
                        rec.handler_is_remote && rec.service.domain == *dom
                    }
                    CentralizedCleanupScope::SessionDisconnect(sess) => {
                        rec.caller == *sess || rec.handler == *sess
                    }
                };
                matched.then_some(tok)
            })
            .collect();
        tokens.sort_unstable();
        let mut out = Vec::with_capacity(tokens.len());
        for tok in tokens {
            if let Some(term) = self.fail_call(tok, kind, now, false) {
                out.push(term);
            }
        }
        out
    }

    /// Verify derived index matches authoritative table (useful in simulation/fuzz invariants).
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.by_caller_op.len() != self.calls.len() {
            return Err("by_caller_op length diverges from calls");
        }
        for (&tok, rec) in &self.calls {
            if rec.token != tok {
                return Err("record token mismatch");
            }
            if !rec.slot.is_waiting() {
                return Err("non-waiting call remained in active table");
            }
            if self.by_caller_op.get(&(rec.caller, rec.operation)) != Some(&tok) {
                return Err("by_caller_op missing or wrong mapping");
            }
        }
        Ok(())
    }

    fn maybe_compact_deadlines(&mut self) {
        if self.calls.is_empty() {
            self.deadlines.clear();
        } else if self.deadlines.len() > 256
            && self.deadlines.len() > self.calls.len().saturating_mul(4)
        {
            self.deadlines = self
                .calls
                .iter()
                .map(|(&id, rec)| Reverse((rec.deadline, id)))
                .collect();
        }
    }
}

/// Explicit typed cleanup scope for [`CentralizedCallTable::drain_scope`] (no closures).
#[derive(Clone, Debug)]
pub enum CentralizedCleanupScope<'a> {
    All,
    AccessToken(HandleId),
    HandlerHandle {
        handle: HandleId,
        withdrawn_provider_service: Option<(SessionId, &'a DomainServiceKey)>,
    },
    RemoteService(&'a DomainServiceKey),
    RemoteDomain(&'a str),
    SessionDisconnect(SessionId),
}

// ============================================================================
// SDK Centralized Wait & Shared Deadline Table (`crates/sdk-rs/src/methods.rs`)
// ============================================================================

/// Kind of entry in [`SdkWaitTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkWaitKind {
    /// Control-plane waiter (no method deadline or E2E timeout side effect).
    Waiter,
    /// Centralized method call tracked by [`CallSlotState`].
    Method { slot: CallSlotState },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SdkDeadlineTarget {
    Centralized,
    Direct,
}

/// Next action returned by [`SdkWaitTable::poll_deadline`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkDeadlinePoll {
    Wait(Option<MonoTime>),
    DirectExpired {
        op_id: u64,
    },
    CentralizedExpired {
        op_id: u64,
        e2e_effect: E2eTimeoutEffect,
    },
}

/// Result of completing a centralized entry in [`SdkWaitTable::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkCompletionDecision {
    Waiter,
    Method {
        terminal: TerminalKind,
        e2e_effect: E2eTimeoutEffect,
    },
}

/// Incoming outcome classification fed into [`SdkWaitTable::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdkReplyInput {
    /// Control/FF accepted or RR response reply arrived.
    Success(ReplyKind),
    /// FF local acceptance reply arrived.
    AcceptedSend,
    /// Error reply arrived from daemon or local disconnect.
    Error(TerminalKind),
}

#[derive(Clone, Copy, Debug)]
struct SdkWaitEntry {
    weight: usize,
    deadline: Option<MonoTime>,
    kind: SdkWaitKind,
}

/// Pure-data pending-operation and shared deadline table for one SDK control session.
///
/// Enforces byte bounds, earlier-deadline timer wakeups, unified single-winner
/// completion via [`CallSlotState`], and deterministic disconnect draining.
#[derive(Debug)]
pub struct SdkWaitTable {
    max_bytes: usize,
    pending_bytes: usize,
    entries: HashMap<u64, SdkWaitEntry>,
    deadlines: BTreeMap<(MonoTime, u64), SdkDeadlineTarget>,
    armed: Option<MonoTime>,
}

impl SdkWaitTable {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            pending_bytes: 0,
            entries: HashMap::new(),
            deadlines: BTreeMap::new(),
            armed: None,
        }
    }

    #[inline]
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn can_admit(&self, requested: usize) -> Result<(), (usize, usize, usize)> {
        if self
            .pending_bytes
            .checked_add(requested)
            .is_some_and(|total| total <= self.max_bytes)
        {
            Ok(())
        } else {
            Err((self.pending_bytes, self.max_bytes, requested))
        }
    }

    pub fn is_method_pending(&self, op_id: u64) -> bool {
        matches!(
            self.entries.get(&op_id).map(|e| e.kind),
            Some(SdkWaitKind::Method { .. })
        )
    }

    pub fn insert_waiter(&mut self, op_id: u64, weight: usize) -> bool {
        self.insert_entry(
            op_id,
            SdkWaitEntry {
                weight,
                deadline: None,
                kind: SdkWaitKind::Waiter,
            },
        )
    }

    pub fn insert_method(
        &mut self,
        op_id: u64,
        weight: usize,
        deadline: MonoTime,
        has_e2e: bool,
    ) -> bool {
        let slot = CallSlotState::new(
            CallMode::RequestResponse,
            SendGate::NotRequired,
            FineMonoTime::from_mono_time(deadline),
            has_e2e,
        );
        self.insert_entry(
            op_id,
            SdkWaitEntry {
                weight,
                deadline: Some(deadline),
                kind: SdkWaitKind::Method { slot },
            },
        )
    }

    fn insert_entry(&mut self, op_id: u64, entry: SdkWaitEntry) -> bool {
        let mut wake = false;
        if let Some(deadline) = entry.deadline {
            self.deadlines
                .insert((deadline, op_id), SdkDeadlineTarget::Centralized);
            wake = self.armed.is_none_or(|armed| deadline < armed);
        }
        if let Some(prev) = self.entries.insert(op_id, entry) {
            self.pending_bytes = self.pending_bytes.saturating_sub(prev.weight);
            if let Some(old_deadline) = prev.deadline {
                self.deadlines.remove(&(old_deadline, op_id));
            }
        }
        self.pending_bytes = self.pending_bytes.saturating_add(entry.weight);
        wake
    }

    /// Register a direct-connection call deadline in the shared session timer.
    /// Returns `true` if the timer task must be woken for an earlier deadline.
    pub fn add_direct_deadline(&mut self, deadline: MonoTime, op_id: u64) -> bool {
        self.deadlines
            .insert((deadline, op_id), SdkDeadlineTarget::Direct);
        self.armed.is_none_or(|armed| deadline < armed)
    }

    pub fn remove_direct_deadline(&mut self, deadline: MonoTime, op_id: u64) -> bool {
        self.deadlines.remove(&(deadline, op_id)).is_some()
    }

    pub fn remove(&mut self, op_id: u64) -> bool {
        self.take_entry(op_id).is_some()
    }

    fn take_entry(&mut self, op_id: u64) -> Option<SdkWaitEntry> {
        let entry = self.entries.remove(&op_id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(entry.weight);
        if let Some(deadline) = entry.deadline {
            self.deadlines.remove(&(deadline, op_id));
        }
        Some(entry)
    }

    /// Complete a pending entry with a reply or error, applying the unified
    /// deadline (`now >= deadline` -> Timeout) and E2E timeout-once rules.
    pub fn complete(
        &mut self,
        op_id: u64,
        input: SdkReplyInput,
        now: MonoTime,
    ) -> Option<SdkCompletionDecision> {
        let entry = self.take_entry(op_id)?;
        let fine_now = FineMonoTime::from_mono_time(now);
        match entry.kind {
            SdkWaitKind::Waiter => Some(SdkCompletionDecision::Waiter),
            SdkWaitKind::Method { mut slot } => {
                let (terminal, e2e_effect) = match input {
                    SdkReplyInput::Success(reply_kind) => {
                        slot.decide_reply(reply_kind, None, fine_now).ok()?
                    }
                    SdkReplyInput::AcceptedSend => {
                        // Centralized FF returns Accepted; still cannot succeed at/after deadline.
                        if slot.is_expired_at(fine_now) {
                            slot.decide_terminal(TerminalKind::Timeout, fine_now, false)
                                .ok()?
                        } else {
                            slot.decide_terminal(TerminalKind::AcceptedSend, fine_now, false)
                                .ok()?
                        }
                    }
                    SdkReplyInput::Error(err_kind) => {
                        // Preserve daemon-reported error kind (e.g., Timeout steps E2E once;
                        // Cancelled/Disconnected/Unavailable do NOT step E2E).
                        slot.decide_terminal(err_kind, fine_now, false).ok()?
                    }
                };
                Some(SdkCompletionDecision::Method {
                    terminal,
                    e2e_effect,
                })
            }
        }
    }

    /// Poll the shared deadline table at `now`.
    pub fn poll_deadline(&mut self, now: MonoTime) -> SdkDeadlinePoll {
        self.armed = self.deadlines.keys().next().map(|(d, _)| *d);
        let Some((&(deadline, op_id), &target)) = self.deadlines.iter().next() else {
            return SdkDeadlinePoll::Wait(None);
        };
        if deadline > now {
            return SdkDeadlinePoll::Wait(Some(deadline));
        }
        match target {
            SdkDeadlineTarget::Direct => {
                self.deadlines.remove(&(deadline, op_id));
                SdkDeadlinePoll::DirectExpired { op_id }
            }
            SdkDeadlineTarget::Centralized => {
                let Some(entry) = self.take_entry(op_id) else {
                    self.deadlines.remove(&(deadline, op_id));
                    return self.poll_deadline(now);
                };
                let e2e_effect = match entry.kind {
                    SdkWaitKind::Method { mut slot } => {
                        let (_, effect) = slot
                            .decide_terminal(
                                TerminalKind::Timeout,
                                FineMonoTime::from_mono_time(now),
                                false,
                            )
                            .expect("pending method slot must be waiting");
                        effect
                    }
                    SdkWaitKind::Waiter => E2eTimeoutEffect::None,
                };
                SdkDeadlinePoll::CentralizedExpired { op_id, e2e_effect }
            }
        }
    }

    /// Drain all entries on control disconnect in deterministic ascending `op_id` order.
    pub fn disconnect(&mut self) -> Vec<u64> {
        self.deadlines.clear();
        self.pending_bytes = 0;
        self.armed = None;
        let mut ids: Vec<u64> = self.entries.drain().map(|(id, _)| id).collect();
        ids.sort_unstable();
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_reply_header_enforces_rfc_and_autosar_rules() {
        assert_eq!(
            validate_reply_header(message_type::RESPONSE, return_code::OK),
            Ok(ReplyKind::Response)
        );
        assert_eq!(
            validate_reply_header(message_type::RESPONSE, return_code::NOT_OK),
            Ok(ReplyKind::Response)
        );
        assert_eq!(
            validate_reply_header(message_type::ERROR, return_code::NOT_OK),
            Ok(ReplyKind::Error)
        );
        assert_eq!(
            validate_reply_header(message_type::ERROR, return_code::OK),
            Err(ReplyHeaderError::ErrorWithOkCode)
        );
        assert_eq!(
            validate_reply_header(message_type::RESPONSE, return_code::TIMEOUT),
            Err(ReplyHeaderError::InternalOnlyReturnCode)
        );
        assert_eq!(
            validate_reply_header(message_type::ERROR, return_code::NOT_REACHABLE),
            Err(ReplyHeaderError::InternalOnlyReturnCode)
        );
        assert_eq!(
            validate_reply_header(message_type::REQUEST, return_code::OK),
            Err(ReplyHeaderError::InvalidMessageType)
        );
    }

    #[test]
    fn call_slot_state_same_microsecond_fine_ordering_and_deadline_boundaries() {
        let deadline = FineMonoTime::from_nanos(2_000_000);
        let mut slot = CallSlotState::new(
            CallMode::RequestResponse,
            SendGate::RequireTimestampOrder,
            deadline,
            true,
        );
        // Reply before send completes -> rejected without consuming slot.
        assert_eq!(
            slot.decide_reply(
                ReplyKind::Response,
                Some(FineMonoTime::from_nanos(1_000_001)),
                FineMonoTime::from_nanos(1_000_001),
            ),
            Err(CallEventReject::BeforeSendCompleted)
        );
        assert!(slot.is_waiting());

        // Write completes at 1_000_002ns (same microsecond as 1_000_001ns).
        slot.record_send_progress(SendProgress::Complete(Some(FineMonoTime::from_nanos(
            1_000_002,
        ))));
        // Early reply captured at 1_000_001ns but processed late still rejected!
        assert_eq!(
            slot.decide_reply(
                ReplyKind::Response,
                Some(FineMonoTime::from_nanos(1_000_001)),
                FineMonoTime::from_nanos(1_500_000),
            ),
            Err(CallEventReject::BeforeSendCompleted)
        );
        assert!(slot.is_waiting());

        // Exact equal timestamp (written_at == received_at) strictly before deadline succeeds.
        assert_eq!(
            slot.decide_reply(
                ReplyKind::Response,
                Some(FineMonoTime::from_nanos(1_000_002)),
                FineMonoTime::from_nanos(1_999_999),
            ),
            Ok((
                TerminalKind::Response(ReplyKind::Response),
                E2eTimeoutEffect::None
            ))
        );
        // Subsequent timeout cannot overwrite decided slot.
        assert_eq!(
            slot.decide_terminal(TerminalKind::Timeout, deadline, false),
            Err(CallEventReject::AlreadyDecided)
        );

        // Reply arriving AT exact deadline turns into Timeout and steps E2E once.
        let mut at_deadline = CallSlotState::new(
            CallMode::RequestResponse,
            SendGate::NotRequired,
            deadline,
            true,
        );
        assert_eq!(
            at_deadline.decide_reply(ReplyKind::Response, None, deadline),
            Ok((TerminalKind::Timeout, E2eTimeoutEffect::StepNoNewDataOnce))
        );
        assert_eq!(
            at_deadline.decide_terminal(TerminalKind::Timeout, deadline, false),
            Err(CallEventReject::AlreadyDecided)
        );
    }

    #[test]
    fn session_admission_early_cancel_window_bounds_and_cleanup() {
        let mut adm = SessionCallAdmission::new();
        assert_eq!(
            adm.record_cancel(5, true),
            CancelRecordDecision::RecordedEarly
        );
        assert_eq!(
            adm.admit_operation(5, true, true, true, Some(0)),
            AdmitOpDecision::CancelledBeforeDispatch {
                deadline_elapsed: true
            }
        );
        // Duplicate of op 5 is rejected.
        assert_eq!(
            adm.admit_operation(5, true, true, true, Some(0)),
            AdmitOpDecision::StaleOrDuplicate
        );
        // Cancel outside forward window is rejected cleanly.
        assert_eq!(
            adm.record_cancel(5 + OPERATION_REORDER_WINDOW + 1, false),
            CancelRecordDecision::OutsideWindow
        );
    }
}

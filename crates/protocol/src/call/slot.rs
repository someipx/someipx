use crate::time::FineMonoTime;
use someipx_wire::protocol::{message_type, return_code};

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

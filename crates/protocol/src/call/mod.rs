//! Unified Method call termination rules, reply header validation, centralized
//! call tracking, per-session call admission, and SDK wait tracking.
//!
//! Pure protocol state machines: zero OS sockets, clocks, locks, atomics,
//! randomness, logging, or external-state closures.

mod admission;
mod centralized;
mod sdk_wait;
mod slot;

pub use admission::{AdmitOpDecision, CancelRecordDecision, InFlightCallOp, SessionCallAdmission};
pub use centralized::{
    CentralizedCallRecord, CentralizedCallTable, CentralizedCleanupScope, CentralizedReplyCheck,
    CentralizedTermination, CompleteReplyOutcome,
};
pub use sdk_wait::{
    SdkCompletionDecision, SdkDeadlinePoll, SdkReplyInput, SdkWaitKind, SdkWaitTable,
};
pub use slot::{
    CallEventReject, CallMode, CallSlotState, E2eTimeoutEffect, OPERATION_REORDER_WINDOW,
    ReplyHeaderError, ReplyKind, SeenWindow, SendGate, SendProgress, TerminalKind,
    TerminationState, validate_reply_header,
};

#[cfg(test)]
#[path = "../internal_tests/call_tests.rs"]
mod tests;

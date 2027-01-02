//! Pure-data state machines for 1:1 local direct-IPC:
//! 1. [`DirectGrantCoordinator`]: domain-shard direct grant eligibility
//!    (1 dedicated `socketpair` per `ServiceToken` for methods; 1 dedicated
//!    `socketpair` per `Subscribe` handle for events), in-flight endpoint plans,
//!    post-socketpair revalidation, delivery ordering, unacked FD expiry, and
//!    direct revocation without closures or OS descriptors.
//! 2. [`DirectSubmitCore`] & [`DirectProviderCore`]: SDK-side 1:1 direct
//!    connection state machines for RR/FF waiter tracking, single-claim reply
//!    evaluation, deferred ReplyAck tracking, and provider execution gates.

mod coordinator;
mod provider;
mod submit;
mod types;

pub use coordinator::DirectGrantCoordinator;
pub use provider::{
    DirectProviderAdmit, DirectProviderCore, DirectProviderFinalAdmit, DirectProviderSlotCore,
};
pub use submit::{
    DirectAckStatus, DirectCallerSlot, DirectClaimDecision, DirectClaimedReplyDecision,
    DirectPendingAckCore, DirectPendingCallCore, DirectQueuedWriteCheck, DirectReplyAckDecision,
    DirectRouteDecision, DirectSubmitCore,
};
pub use types::{
    DEFAULT_MAX_DIRECT_GRANTS, DIRECT_ATTACH_FD_HOLD_MICROS, DirectAckRelease, DirectCandidate,
    DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd,
    DirectFinishDecision, DirectGrantKey, DirectGrantMember, DirectGrantPhase, DirectGrantPlan,
    DirectGrantRecord, DirectGrantScope, DirectPairOutcome, DirectPeerRole, DirectProposalInput,
    DirectProposalOutcome, DirectRecheckFacts, DirectResourceRef, DirectRevokeScope,
};

#[cfg(test)]
#[path = "../internal_tests/direct_tests.rs"]
mod tests;

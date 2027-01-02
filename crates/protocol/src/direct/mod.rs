//! Pure-data state machines for local direct-IPC:
//! 1. [`DirectGrantCoordinator`]: domain-shard direct grant eligibility,
//!    in-flight endpoint plans, post-socketpair revalidation, delivery ordering,
//!    unacked FD expiry, soft draining (`trace --include-direct`), and hard
//!    revocation without closures or OS descriptors.
//! 2. [`DirectSubmitCore`] & [`DirectProviderCore`]: SDK-side direct RR/FF
//!    waiter tracking, single-claim reply evaluation, deferred ReplyAck tracking,
//!    provider execution gates, and bounded detached-grant history.

mod coordinator;
mod provider;
mod submit;
mod types;

pub use coordinator::DirectGrantCoordinator;
pub use provider::{
    DirectProviderAdmit, DirectProviderCore, DirectProviderFinalAdmit, DirectProviderSlotCore,
};
pub use submit::{
    DETACHED_GRANTS_CAPACITY, DetachedGrants, DirectAckStatus, DirectCallerSlot,
    DirectClaimDecision, DirectClaimedReplyDecision, DirectIncomingLookup, DirectPendingAckCore,
    DirectPendingCallCore, DirectQueuedWriteCheck, DirectReplyAckDecision, DirectRouteDecision,
    DirectSubmitCore,
};
pub use types::{
    DEFAULT_MAX_DIRECT_GRANTS, DIRECT_ATTACH_FD_HOLD_MICROS, DirectAckRelease, DirectCandidate,
    DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd,
    DirectFinishDecision, DirectGrantKey, DirectGrantMember, DirectGrantPhase, DirectGrantPlan,
    DirectGrantRecord, DirectPairOutcome, DirectPeerRole, DirectProposalInput, DirectRecheckFacts,
    DirectResourceRef, DirectRevokeScope,
};

#[cfg(test)]
#[path = "../internal_tests/direct_tests.rs"]
mod tests;

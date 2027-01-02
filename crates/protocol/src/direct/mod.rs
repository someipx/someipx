//! Pure-data state machines for 1:1 local direct-IPC:
//! 1. [`DirectGrantCoordinator`]: domain-shard direct grant eligibility
//!    (1 dedicated `socketpair` per `ServiceToken` for methods; 1 dedicated
//!    `socketpair` per `Subscribe` handle for events), delivery ordering,
//!    unacked FD expiry, and direct revocation without closures or OS descriptors.
//! 2. [`DirectSubmitCore`] & [`DirectProviderCore`]: SDK-side 1:1 direct
//!    connection state machines for RR/FF waiter tracking, single-lock reply
//!    resolution, and provider execution gates.

mod coordinator;
mod provider;
mod submit;
mod types;

pub use coordinator::DirectGrantCoordinator;
pub use provider::{
    DirectProviderAdmit, DirectProviderCore, DirectProviderFinalAdmit, DirectProviderSlotCore,
};
pub use submit::{
    DirectCallerSlot, DirectPendingCallCore, DirectQueuedWriteCheck, DirectReplyDecision,
    DirectRouteDecision, DirectSubmitCore,
};
pub use types::{
    DEFAULT_MAX_DIRECT_GRANTS, DIRECT_ATTACH_FD_HOLD_MICROS, DirectAckRelease, DirectCandidate,
    DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd, DirectGrantKey,
    DirectGrantMember, DirectGrantRecord, DirectGrantScope, DirectIssuedGrant, DirectPeerRole,
    DirectProposalInput, DirectProposalOutcome, DirectResourceRef, DirectRevokeScope,
};

#[cfg(test)]
#[path = "../internal_tests/direct_tests.rs"]
mod tests;

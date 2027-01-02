use crate::id::{DomainServiceKey, HandleId, SessionId};
use std::collections::BTreeSet;

/// Default per-shard ceiling on concurrent planned + active direct grants.
pub const DEFAULT_MAX_DIRECT_GRANTS: usize = 4096;

/// Default retention limit for unacknowledged SCM_RIGHTS endpoint copies (5 s).
pub const DIRECT_ATTACH_FD_HOLD_MICROS: u64 = 5_000_000;

/// Globally unique grant key across daemon restarts and shards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirectGrantKey {
    pub issuer_boot: u64,
    pub grant_id: u64,
}

/// Control-plane resource reference identifying a token or Provide handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirectResourceRef {
    pub session_boot: u64,
    pub session_id: SessionId,
    pub session_generation: u64,
    pub handle: HandleId,
}

/// Peer role on a direct grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectPeerRole {
    Caller,
    Provider,
}

/// One candidate member evaluated externally against `Authorizer::authorize_direct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectGrantMember {
    Method { id: u16, fire_and_forget: bool },
    Event { id: u16, subscription: HandleId },
}

impl DirectGrantMember {
    #[inline]
    pub const fn member_id(self) -> u16 {
        match self {
            Self::Method { id, .. } | Self::Event { id, .. } => id,
        }
    }

    #[inline]
    pub const fn subscription(self) -> Option<HandleId> {
        match self {
            Self::Method { .. } => None,
            Self::Event { subscription, .. } => Some(subscription),
        }
    }
}

/// Authorized scope of one 1:1 direct grant (1 dedicated `socketpair`).
///
/// Method grants cover all authorized RR and FF methods of one `ServiceToken`.
/// Event grants cover all authorized events of one `Subscribe` handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectGrantScope {
    Methods {
        methods: BTreeSet<u16>,
        fire_and_forget: BTreeSet<u16>,
    },
    Events {
        subscription: HandleId,
        events: BTreeSet<u16>,
    },
}

impl DirectGrantScope {
    #[inline]
    pub const fn is_method(&self) -> bool {
        matches!(self, Self::Methods { .. })
    }

    #[inline]
    pub const fn subscription(&self) -> Option<HandleId> {
        match self {
            Self::Methods { .. } => None,
            Self::Events { subscription, .. } => Some(*subscription),
        }
    }

    #[inline]
    pub fn members(&self) -> &BTreeSet<u16> {
        match self {
            Self::Methods { methods, .. } => methods,
            Self::Events { events, .. } => events,
        }
    }

    #[inline]
    pub fn fire_and_forget(&self) -> Option<&BTreeSet<u16>> {
        match self {
            Self::Methods {
                fire_and_forget, ..
            } => Some(fire_and_forget),
            Self::Events { .. } => None,
        }
    }

    #[inline]
    pub fn contains_member(&self, id: u16) -> bool {
        self.members().contains(&id)
    }
}

/// Lifecycle phase of one 1:1 grant entry inside [`super::DirectGrantCoordinator`].
///
/// ```text
/// Planned -> Active -> Revoked (removed)
///    \-------------------^
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectGrantPhase {
    /// Proposed under shard lock; dedicated `socketpair` creation is in flight unlocked.
    Planned,
    /// Re-verified and committed with its dedicated `socketpair`.
    Active,
}

/// Authoritative protocol record for one 1:1 direct grant in a domain shard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectGrantRecord {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub auth_gen: u64,
    pub phase: DirectGrantPhase,
    pub caller: SessionId,
    pub provider: SessionId,
    pub service: DomainServiceKey,
    pub minor: u32,
    pub scope: DirectGrantScope,
    pub provider_resource: DirectResourceRef,
    pub token_resource: DirectResourceRef,
}

impl DirectGrantRecord {
    #[inline]
    pub const fn is_active(&self) -> bool {
        matches!(self.phase, DirectGrantPhase::Active)
    }
}

/// One candidate member evaluated externally against `Authorizer::authorize_direct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectCandidate {
    pub member: DirectGrantMember,
    /// Explicit policy evaluation result supplied by the execution layer.
    pub policy_allowed: bool,
}

/// Pure-data input for [`super::DirectGrantCoordinator::propose_for_token`].
#[derive(Clone, Debug)]
pub struct DirectProposalInput {
    pub issuer_boot: u64,
    pub auth_gen: u64,
    pub platform_supports_direct: bool,
    pub stopping: bool,
    pub domain_offline: bool,
    pub local_available: bool,
    pub method_paused: bool,
    pub caller: SessionId,
    pub provider: SessionId,
    pub caller_is_local_alive: bool,
    pub provider_is_sole_local_alive: bool,
    pub both_have_peer_identity: bool,
    pub service: DomainServiceKey,
    pub minor: u32,
    pub token_resource: DirectResourceRef,
    pub provider_resource: DirectResourceRef,
    pub candidates: Vec<DirectCandidate>,
}

/// One planned 1:1 grant emitted by [`super::DirectGrantCoordinator::propose_for_token`].
/// Every plan allocates its own dedicated `socketpair`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectGrantPlan {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub auth_gen: u64,
    pub scope: DirectGrantScope,
}

/// Result of [`super::DirectGrantCoordinator::propose_for_token`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectProposalOutcome {
    pub plans: Vec<DirectGrantPlan>,
    /// Superseded grants revoked because the token's authorized method set or a
    /// subscription's authorized event set changed.
    pub revocations: Vec<DirectCoordAction>,
}

/// Re-verification snapshot collected under shard lock after unlocked socketpair creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRecheckFacts {
    pub stopping: bool,
    pub current_auth_gen: u64,
    pub method_paused: bool,
    pub domain_offline: bool,
    pub caller_alive: bool,
    pub provider_alive: bool,
    pub local_available: bool,
    pub sole_provider_valid: bool,
    pub token_valid: bool,
    pub scope_valid: bool,
}

/// Outcome of the unlocked dedicated `socketpair` creation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectPairOutcome {
    Created,
    Failed,
}

/// Result of [`super::DirectGrantCoordinator::finish_attachment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectFinishDecision {
    /// Plan was revoked, superseded, failed revalidation, or `socketpair` creation failed.
    Aborted,
    /// Grant committed to `Active`; deliver `DirectAttach` with its dedicated FD
    /// in exact `[first_role, second_role]` order.
    Deliver {
        key: DirectGrantKey,
        generation: u64,
        first_role: DirectPeerRole,
        second_role: DirectPeerRole,
    },
}

/// Result of [`super::DirectGrantCoordinator::handle_attach_ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectAckRelease {
    pub release_provider_fd: bool,
    pub release_caller_fd: bool,
}

/// One expired unacknowledged FD record returned by [`super::DirectGrantCoordinator::expire_unacked_fds`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectExpiredFd {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub provider_unacked: bool,
    pub caller_unacked: bool,
}

/// Detach error code mapped by Runtime into `someipx_ipc::ErrorCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectDetachCode {
    Cancelled,
    StaleHandle,
    Disconnected,
}

/// Error returned when a peer attempts to close a grant it does not own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectDetachAuthError {
    GenerationMismatch,
    NotParticipant,
}

/// Typed revocation scope for [`super::DirectGrantCoordinator::revoke_scope`] (zero closures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectRevokeScope<'a> {
    All,
    Grant {
        key: DirectGrantKey,
        generation: u64,
    },
    Domain(&'a str),
    /// Revoke method grants for one service ID (`trace --include-direct`), preserving events.
    ServiceMethodsOnly {
        service_id: u16,
    },
    TokenResource(DirectResourceRef),
    Subscription(HandleId),
    ProviderService {
        provider: SessionId,
        service: &'a DomainServiceKey,
        /// When `Some`, revoke only grants bound to that specific Provide handle;
        /// when `None`, provider fully withdrew the service so revoke all its grants.
        only_provider_resource: Option<DirectResourceRef>,
    },
    ProviderMember {
        provider: SessionId,
        service: &'a DomainServiceKey,
        member: u16,
    },
    /// Another local provider joined the same service; revoke grants owned by other providers.
    OtherProviderForService {
        service: &'a DomainServiceKey,
        new_provider: SessionId,
    },
    SessionDisconnect(SessionId),
    /// Explicit pre-evaluated grant list (used for external `Authorizer` / caller predicate).
    ExplicitKeys(Vec<(DirectGrantKey, u64)>),
}

/// Deterministic action emitted by [`super::DirectGrantCoordinator`] for execution by Runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectCoordAction {
    /// Remove endpoint metadata and drop any held daemon FD copies for `key`.
    DropEndpoints { key: DirectGrantKey },
    /// Deliver `Event::DirectDetach` to `target` (only for `Active` grants).
    NotifyDetach {
        target: SessionId,
        key: DirectGrantKey,
        generation: u64,
        code: DirectDetachCode,
    },
}

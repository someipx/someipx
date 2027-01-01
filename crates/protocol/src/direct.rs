//! Pure-data state machines for local direct-IPC:
//! 1. [`DirectGrantCoordinator`]: domain-shard direct grant eligibility,
//!    in-flight endpoint plans, post-socketpair revalidation, delivery ordering,
//!    unacked FD expiry, soft draining (`trace --include-direct`), and hard
//!    revocation without closures or OS descriptors.
//! 2. [`DirectSubmitCore`] & [`DirectProviderCore`]: SDK-side direct RR/FF
//!    waiter tracking, single-claim reply evaluation, deferred ReplyAck tracking,
//!    provider execution gates, and bounded detached-grant history.

use crate::call::{
    CallEventReject, CallMode, CallSlotState, E2eTimeoutEffect, ReplyKind, SeenWindow, SendGate,
    SendProgress, TerminalKind, TerminationState, validate_reply_header,
};
use crate::id::{DomainServiceKey, HandleId, SessionId};
use crate::time::{FineMonoTime, MonoDuration, MonoTime};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

// ============================================================================
// Part 1: Domain-Shard Direct Grant Coordinator (Stage 4 §4)
// ============================================================================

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

/// Member authorized by one direct grant.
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

    #[inline]
    pub const fn is_fire_and_forget(self) -> bool {
        matches!(
            self,
            Self::Method {
                fire_and_forget: true,
                ..
            }
        )
    }
}

/// Lifecycle phase of one grant entry inside [`DirectGrantCoordinator`].
///
/// ```text
/// Planned -> Active -> Draining -> Retired (removed)
///    \          \         |
///     \----------\---> Revoked (removed)
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectGrantPhase {
    /// Proposed under shard lock; endpoint pair creation is in flight unlocked.
    Planned { planned_channel: u64 },
    /// Re-verified and committed with an authoritative shared channel ID.
    Active { channel: u64 },
    /// Soft-draining (`trace --include-direct`): excluded from new routing and
    /// active grant counts, while remaining revocable by any hard revocation
    /// until retired by caller drain completion or session teardown.
    Draining { channel: u64 },
}

/// Authoritative protocol record for one direct grant in a domain shard.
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
    pub member: DirectGrantMember,
    pub provider_resource: DirectResourceRef,
    pub token_resource: DirectResourceRef,
}

impl DirectGrantRecord {
    #[inline]
    pub const fn active_channel(&self) -> Option<u64> {
        match self.phase {
            DirectGrantPhase::Active { channel } => Some(channel),
            DirectGrantPhase::Planned { .. } | DirectGrantPhase::Draining { .. } => None,
        }
    }

    #[inline]
    pub const fn is_active(&self) -> bool {
        matches!(self.phase, DirectGrantPhase::Active { .. })
    }

    #[inline]
    pub const fn is_draining(&self) -> bool {
        matches!(self.phase, DirectGrantPhase::Draining { .. })
    }
}

/// One candidate member evaluated externally against `Authorizer::authorize_direct`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectCandidate {
    pub member: DirectGrantMember,
    /// Explicit policy evaluation result supplied by the execution layer.
    pub policy_allowed: bool,
}

/// Pure-data input for [`DirectGrantCoordinator::propose_for_token`].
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

/// One planned grant emitted by [`DirectGrantCoordinator::propose_for_token`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectGrantPlan {
    pub key: DirectGrantKey,
    pub generation: u64,
    pub auth_gen: u64,
    pub planned_channel: u64,
    /// True iff this plan owns creating a new physical socketpair (`planned_channel == generation`).
    pub needs_socket_pair: bool,
    pub member: DirectGrantMember,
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
    pub member_valid: bool,
}

/// Outcome of the unlocked endpoint pair creation step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectPairOutcome {
    Created,
    NotNeeded,
    Failed,
}

/// Result of [`DirectGrantCoordinator::finish_attachment`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectFinishDecision {
    /// Plan was revoked, superseded, failed revalidation, or lacked a socketpair.
    Aborted,
    /// Grant committed to `Active`; deliver `DirectAttach` in exact `[first_peer, second_peer]` order.
    Deliver {
        key: DirectGrantKey,
        generation: u64,
        channel: u64,
        send_fds: bool,
        first_role: DirectPeerRole,
        second_role: DirectPeerRole,
    },
}

/// Result of [`DirectGrantCoordinator::handle_attach_ack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectAckRelease {
    pub release_provider_fd: bool,
    pub release_caller_fd: bool,
}

/// One expired unacknowledged FD record returned by [`DirectGrantCoordinator::expire_unacked_fds`].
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

/// Typed revocation/drain scope for [`DirectGrantCoordinator::revoke_scope`] (zero closures).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectRevokeScope<'a> {
    All,
    Grant {
        key: DirectGrantKey,
        generation: u64,
    },
    Domain(&'a str),
    /// Soft-drain method grants for one service ID (`trace --include-direct`), preserving events.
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

/// Deterministic action emitted by [`DirectGrantCoordinator`] for execution by Runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectCoordAction {
    /// Release held daemon FD copies when transitioning `Active -> Draining`
    /// while preserving endpoint metadata so subsequent hard revocations still
    /// know both peers.
    ReleaseHeldFds { key: DirectGrantKey },
    /// Remove endpoint metadata and drop any held daemon FD copies for `key`.
    DropEndpoints { key: DirectGrantKey },
    /// Deliver `Event::DirectDetach` to `target` (only for `Active` or `Draining` grants).
    NotifyDetach {
        target: SessionId,
        key: DirectGrantKey,
        generation: u64,
        code: DirectDetachCode,
        drain: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnackedFdRecord {
    generation: u64,
    deadline: MonoTime,
    provider_unacked: bool,
    caller_unacked: bool,
}

/// Pure-data direct grant coordinator owned by each `DomainShard`.
///
/// Sole authoritative owner of direct grant eligibility, `Planned` vs `Active`
/// lifecycle, shared channel resolution, unacked FD retention timers, soft drain,
/// and deterministic revocation. Holds zero sockets, FDs, or session `Arc`s.
#[derive(Debug)]
pub struct DirectGrantCoordinator {
    shard_id: u8,
    shard_bits: u32,
    next_seq: u64,
    max_grants: usize,
    grants: BTreeMap<DirectGrantKey, DirectGrantRecord>,
    unacked_fds: BTreeMap<DirectGrantKey, UnackedFdRecord>,
    unacked_order: BTreeSet<(MonoTime, DirectGrantKey, u64)>,
}

impl DirectGrantCoordinator {
    pub fn new(shard_id: u8, shard_bits: u32, max_grants: usize) -> Self {
        Self {
            shard_id,
            shard_bits,
            next_seq: 1,
            max_grants: max_grants.max(1),
            grants: BTreeMap::new(),
            unacked_fds: BTreeMap::new(),
            unacked_order: BTreeSet::new(),
        }
    }

    fn insert_unacked_fd(&mut self, key: DirectGrantKey, record: UnackedFdRecord) {
        self.remove_unacked_fd(&key);
        self.unacked_order
            .insert((record.deadline, key, record.generation));
        self.unacked_fds.insert(key, record);
    }

    fn remove_unacked_fd(&mut self, key: &DirectGrantKey) -> Option<UnackedFdRecord> {
        let rec = self.unacked_fds.remove(key)?;
        self.unacked_order
            .remove(&(rec.deadline, *key, rec.generation));
        Some(rec)
    }

    /// Count of non-draining (`Planned` + `Active`) grants.
    #[inline]
    pub fn grant_count(&self) -> usize {
        self.grants.values().filter(|g| !g.is_draining()).count()
    }

    #[inline]
    pub fn unacked_fd_count(&self) -> usize {
        self.unacked_fds
            .values()
            .filter(|u| u.provider_unacked || u.caller_unacked)
            .count()
    }

    #[inline]
    pub fn get(&self, key: &DirectGrantKey) -> Option<&DirectGrantRecord> {
        self.grants.get(key)
    }

    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = (&DirectGrantKey, &DirectGrantRecord)> {
        self.grants.iter()
    }

    fn alloc_key(&mut self, issuer_boot: u64) -> Option<DirectGrantKey> {
        let max_seq = u64::MAX >> self.shard_bits;
        if self.next_seq > max_seq {
            return None;
        }
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        let grant_id = (seq << self.shard_bits) | u64::from(self.shard_id);
        Some(DirectGrantKey {
            issuer_boot,
            grant_id,
        })
    }

    /// Evaluate candidate members for one consumer service token and record
    /// `Planned` grant entries. External `Authorizer::authorize_direct` results
    /// arrive explicitly in `input.candidates` (zero closures in kernel).
    pub fn propose_for_token(&mut self, input: DirectProposalInput) -> Vec<DirectGrantPlan> {
        if !input.platform_supports_direct
            || input.stopping
            || input.domain_offline
            || !input.local_available
            || input.caller == input.provider
            || !input.caller_is_local_alive
            || !input.provider_is_sole_local_alive
            || !input.both_have_peer_identity
        {
            return Vec::new();
        }
        let mut planned_channel = self.grants.values().find_map(|g| {
            (g.provider == input.provider && g.caller == input.caller && g.service == input.service)
                .then(|| g.active_channel())
                .flatten()
        });
        let mut plans = Vec::new();
        // Sort candidates deterministically by (subscription, member_id).
        let mut candidates = input.candidates;
        candidates.sort_by_key(|c| (c.member.subscription(), c.member.member_id()));
        candidates.dedup_by_key(|c| (c.member.subscription(), c.member.member_id()));

        for candidate in candidates {
            if !candidate.policy_allowed {
                continue;
            }
            if candidate.member.subscription().is_none() && input.method_paused {
                continue;
            }
            if self.grants.len() >= self.max_grants {
                break;
            }
            let already_present = self.grants.values().any(|g| {
                !g.is_draining()
                    && g.token_resource == input.token_resource
                    && g.member.subscription() == candidate.member.subscription()
                    && g.member.member_id() == candidate.member.member_id()
            });
            if already_present {
                continue;
            }
            let Some(key) = self.alloc_key(input.issuer_boot) else {
                break;
            };
            let generation = key.grant_id;
            let channel = *planned_channel.get_or_insert(generation);
            let needs_socket_pair = channel == generation;
            self.grants.insert(
                key,
                DirectGrantRecord {
                    key,
                    generation,
                    auth_gen: input.auth_gen,
                    phase: DirectGrantPhase::Planned {
                        planned_channel: channel,
                    },
                    caller: input.caller,
                    provider: input.provider,
                    service: input.service.clone(),
                    minor: input.minor,
                    member: candidate.member,
                    provider_resource: input.provider_resource,
                    token_resource: input.token_resource,
                },
            );
            plans.push(DirectGrantPlan {
                key,
                generation,
                auth_gen: input.auth_gen,
                planned_channel: channel,
                needs_socket_pair,
                member: candidate.member,
            });
        }
        plans
    }

    /// Re-verify a `Planned` grant after unlocked `socketpair` creation and
    /// either commit it to `Active` or abort cleanly without touching newer grants.
    #[allow(clippy::too_many_arguments)]
    pub fn finish_attachment(
        &mut self,
        key: DirectGrantKey,
        generation: u64,
        auth_gen: u64,
        recheck: DirectRecheckFacts,
        pair: DirectPairOutcome,
        now: MonoTime,
        fd_hold: MonoDuration,
    ) -> DirectFinishDecision {
        let Some(rec) = self.grants.get(&key) else {
            return DirectFinishDecision::Aborted;
        };
        let is_planned_match = matches!(rec.phase, DirectGrantPhase::Planned { .. })
            && rec.generation == generation
            && rec.auth_gen == auth_gen;
        if !is_planned_match {
            return DirectFinishDecision::Aborted;
        }
        let is_method = rec.member.subscription().is_none();
        if recheck.stopping
            || recheck.current_auth_gen != auth_gen
            || (is_method && recheck.method_paused)
            || recheck.domain_offline
            || !recheck.caller_alive
            || !recheck.provider_alive
            || !recheck.local_available
            || !recheck.sole_provider_valid
            || !recheck.token_valid
            || !recheck.member_valid
        {
            self.grants.remove(&key);
            return DirectFinishDecision::Aborted;
        }

        let provider = rec.provider;
        let caller = rec.caller;
        let service = rec.service.clone();
        let is_event = !is_method;

        let existing_channel = self.grants.values().find_map(|g| {
            (g.provider == provider && g.caller == caller && g.service == service)
                .then(|| g.active_channel())
                .flatten()
        });

        let (channel, send_fds) = match existing_channel {
            Some(ch) => (ch, false),
            None => match pair {
                DirectPairOutcome::Created => (generation, true),
                DirectPairOutcome::NotNeeded | DirectPairOutcome::Failed => {
                    self.grants.remove(&key);
                    return DirectFinishDecision::Aborted;
                }
            },
        };

        let entry = self.grants.get_mut(&key).unwrap();
        entry.phase = DirectGrantPhase::Active { channel };

        if send_fds {
            let deadline = now.saturating_add(fd_hold);
            self.insert_unacked_fd(
                key,
                UnackedFdRecord {
                    generation,
                    deadline,
                    provider_unacked: true,
                    caller_unacked: true,
                },
            );
        }

        // Preserve established send order: Method -> Provider first, Event -> Caller first.
        let (first_role, second_role) = if is_event {
            (DirectPeerRole::Caller, DirectPeerRole::Provider)
        } else {
            (DirectPeerRole::Provider, DirectPeerRole::Caller)
        };
        DirectFinishDecision::Deliver {
            key,
            generation,
            channel,
            send_fds,
            first_role,
            second_role,
        }
    }

    /// Roll back a grant whose `DirectAttach` delivery failed on either peer.
    /// Emits `NotifyDetach` ONLY to `already_delivered_peer` (if the second peer failed).
    pub fn on_attach_delivery_failed(
        &mut self,
        key: DirectGrantKey,
        generation: u64,
        already_delivered_peer: Option<SessionId>,
    ) -> Vec<DirectCoordAction> {
        let Some(rec) = self.grants.get(&key) else {
            return Vec::new();
        };
        if rec.generation != generation {
            return Vec::new();
        }
        self.grants.remove(&key);
        self.remove_unacked_fd(&key);
        let mut actions = vec![DirectCoordAction::DropEndpoints { key }];
        if let Some(target) = already_delivered_peer {
            actions.push(DirectCoordAction::NotifyDetach {
                target,
                key,
                generation,
                code: DirectDetachCode::Cancelled,
                drain: false,
            });
        }
        actions
    }

    /// Process a peer's `DirectAttachAck`, releasing ONLY that peer's FD copy.
    pub fn handle_attach_ack(
        &mut self,
        app: SessionId,
        key: DirectGrantKey,
        generation: u64,
    ) -> DirectAckRelease {
        let Some(rec) = self.grants.get(&key) else {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        };
        if rec.generation != generation {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        }
        let is_provider = rec.provider == app;
        let is_caller = rec.caller == app;
        if !is_provider && !is_caller {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        }
        let Some(unacked) = self.unacked_fds.get_mut(&key) else {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        };
        if unacked.generation != generation {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        }
        let mut release_provider_fd = false;
        let mut release_caller_fd = false;
        if is_provider && unacked.provider_unacked {
            unacked.provider_unacked = false;
            release_provider_fd = true;
        }
        if is_caller && unacked.caller_unacked {
            unacked.caller_unacked = false;
            release_caller_fd = true;
        }
        if !unacked.provider_unacked && !unacked.caller_unacked {
            self.remove_unacked_fd(&key);
        }
        DirectAckRelease {
            release_provider_fd,
            release_caller_fd,
        }
    }

    /// Expire unacknowledged FD holds with `deadline <= now`. Does NOT revoke
    /// any active grant (FD retention window != grant lifetime).
    pub fn expire_unacked_fds(&mut self, now: MonoTime) -> Vec<DirectExpiredFd> {
        let mut expired = Vec::new();
        while self
            .unacked_order
            .first()
            .is_some_and(|(deadline, _, _)| *deadline <= now)
        {
            let Some((deadline, key, generation)) = self.unacked_order.pop_first() else {
                break;
            };
            if let Some(unacked) = self.unacked_fds.get(&key)
                && unacked.generation == generation
                && unacked.deadline == deadline
                && unacked.deadline <= now
            {
                let u = self.unacked_fds.remove(&key).unwrap();
                if u.provider_unacked || u.caller_unacked {
                    expired.push(DirectExpiredFd {
                        key,
                        generation: u.generation,
                        provider_unacked: u.provider_unacked,
                        caller_unacked: u.caller_unacked,
                    });
                }
            }
        }
        expired
    }

    /// Handle a peer-initiated `Command::DirectDetach`.
    pub fn handle_peer_detach(
        &mut self,
        app: SessionId,
        key: DirectGrantKey,
        generation: u64,
        peer_reason_code: DirectDetachCode,
    ) -> Result<Vec<DirectCoordAction>, DirectDetachAuthError> {
        let Some(rec) = self.grants.get(&key) else {
            return Ok(Vec::new());
        };
        if rec.generation != generation {
            return Err(DirectDetachAuthError::GenerationMismatch);
        }
        if rec.caller != app && rec.provider != app {
            return Err(DirectDetachAuthError::NotParticipant);
        }
        let code = if rec.caller == app
            && rec.provider != app
            && matches!(
                peer_reason_code,
                DirectDetachCode::StaleHandle | DirectDetachCode::Disconnected
            ) {
            peer_reason_code
        } else {
            DirectDetachCode::Cancelled
        };
        let rec = self.grants.remove(&key).unwrap();
        self.remove_unacked_fd(&key);
        let mut actions = vec![DirectCoordAction::DropEndpoints { key }];
        if rec.is_draining() {
            // Normal caller soft-drain completion: caller already sent in-band
            // `GrantDrained` on the direct socketpair in FIFO order after any
            // in-flight FF frames, so retire silently without emitting a racing
            // hard detach to the provider.
            if rec.caller == app
                && rec.provider != app
                && peer_reason_code == DirectDetachCode::StaleHandle
            {
                return Ok(actions);
            }
            if rec.caller != app {
                actions.push(DirectCoordAction::NotifyDetach {
                    target: rec.caller,
                    key,
                    generation,
                    code,
                    drain: false,
                });
            }
            if rec.provider != app {
                actions.push(DirectCoordAction::NotifyDetach {
                    target: rec.provider,
                    key,
                    generation,
                    code,
                    drain: false,
                });
            }
        } else if rec.is_active() {
            if rec.caller != app {
                actions.push(DirectCoordAction::NotifyDetach {
                    target: rec.caller,
                    key,
                    generation,
                    code,
                    drain: false,
                });
            }
            if rec.provider != app {
                actions.push(DirectCoordAction::NotifyDetach {
                    target: rec.provider,
                    key,
                    generation,
                    code,
                    drain: false,
                });
            }
        }
        Ok(actions)
    }

    /// Revoke or soft-drain all grants matching `scope` in deterministic
    /// `(key.issuer_boot, key.grant_id, generation)` order.
    ///
    /// Returns `(revoked_count, actions)`. Both `Planned` and `Active` grants
    /// are removed; `NotifyDetach` is emitted only for `Active` grants (so
    /// aborted `Planned` grants never spam peers with unknown detaches).
    pub fn revoke_scope(
        &mut self,
        scope: DirectRevokeScope<'_>,
        code: DirectDetachCode,
        drain: bool,
    ) -> (usize, Vec<DirectCoordAction>) {
        let mut targets: Vec<(DirectGrantKey, u64, Option<SessionId>, DirectDetachCode)> =
            match scope {
                DirectRevokeScope::ExplicitKeys(keys) => keys
                    .into_iter()
                    .filter_map(|(k, g)| {
                        self.grants
                            .get(&k)
                            .filter(|rec| rec.generation == g)
                            .map(|_| (k, g, None, code))
                    })
                    .collect(),
                DirectRevokeScope::SessionDisconnect(app) => self
                    .grants
                    .values()
                    .filter_map(|rec| {
                        if rec.caller == app && rec.provider != app {
                            Some((
                                rec.key,
                                rec.generation,
                                Some(app),
                                DirectDetachCode::Disconnected,
                            ))
                        } else if rec.caller == app || rec.provider == app {
                            Some((
                                rec.key,
                                rec.generation,
                                Some(app),
                                DirectDetachCode::Cancelled,
                            ))
                        } else {
                            None
                        }
                    })
                    .collect(),
                other => self
                    .grants
                    .values()
                    .filter(|rec| match &other {
                        DirectRevokeScope::All => true,
                        DirectRevokeScope::Grant { key, generation } => {
                            rec.key == *key && rec.generation == *generation
                        }
                        DirectRevokeScope::Domain(dom) => rec.service.domain == *dom,
                        DirectRevokeScope::ServiceMethodsOnly { service_id } => {
                            rec.service.service.service == *service_id
                                && rec.member.subscription().is_none()
                        }
                        DirectRevokeScope::TokenResource(tr) => rec.token_resource == *tr,
                        DirectRevokeScope::Subscription(sub) => {
                            rec.member.subscription() == Some(*sub)
                        }
                        DirectRevokeScope::ProviderService {
                            provider,
                            service,
                            only_provider_resource,
                        } => {
                            rec.provider == *provider
                                && &rec.service == *service
                                && only_provider_resource
                                    .is_none_or(|pr| rec.provider_resource == pr)
                        }
                        DirectRevokeScope::ProviderMember {
                            provider,
                            service,
                            member,
                        } => {
                            rec.provider == *provider
                                && &rec.service == *service
                                && rec.member.member_id() == *member
                        }
                        DirectRevokeScope::OtherProviderForService {
                            service,
                            new_provider,
                        } => &rec.service == *service && rec.provider != *new_provider,
                        DirectRevokeScope::SessionDisconnect(_)
                        | DirectRevokeScope::ExplicitKeys(_) => unreachable!(),
                    })
                    .map(|rec| (rec.key, rec.generation, None, code))
                    .collect(),
            };
        targets.sort_by_key(|(k, g, _, _)| (k.issuer_boot, k.grant_id, *g));
        targets.dedup_by_key(|(k, g, _, _)| (*k, *g));

        let mut actions = Vec::with_capacity(targets.len() * 3);
        let mut count = 0;
        for (key, generation, exclude_app, detach_code) in targets {
            let Some(phase) = self
                .grants
                .get(&key)
                .filter(|rec| rec.generation == generation)
                .map(|rec| rec.phase)
            else {
                continue;
            };
            if drain {
                match phase {
                    DirectGrantPhase::Planned { .. } => {
                        self.grants.remove(&key);
                        self.remove_unacked_fd(&key);
                        actions.push(DirectCoordAction::DropEndpoints { key });
                        count += 1;
                    }
                    DirectGrantPhase::Active { channel } => {
                        let rec = self.grants.get_mut(&key).unwrap();
                        rec.phase = DirectGrantPhase::Draining { channel };
                        let caller = rec.caller;
                        let provider = rec.provider;
                        self.remove_unacked_fd(&key);
                        count += 1;
                        actions.push(DirectCoordAction::ReleaseHeldFds { key });
                        if exclude_app != Some(caller) {
                            actions.push(DirectCoordAction::NotifyDetach {
                                target: caller,
                                key,
                                generation,
                                code: detach_code,
                                drain: true,
                            });
                        }
                        if exclude_app != Some(provider) {
                            actions.push(DirectCoordAction::NotifyDetach {
                                target: provider,
                                key,
                                generation,
                                code: detach_code,
                                drain: true,
                            });
                        }
                    }
                    DirectGrantPhase::Draining { .. } => {}
                }
                continue;
            }
            let Some(rec) = self.grants.remove(&key) else {
                continue;
            };
            count += 1;
            self.remove_unacked_fd(&key);
            actions.push(DirectCoordAction::DropEndpoints { key });
            if rec.is_active() || rec.is_draining() {
                if exclude_app != Some(rec.caller) {
                    actions.push(DirectCoordAction::NotifyDetach {
                        target: rec.caller,
                        key,
                        generation,
                        code: detach_code,
                        drain: false,
                    });
                }
                if exclude_app != Some(rec.provider) {
                    actions.push(DirectCoordAction::NotifyDetach {
                        target: rec.provider,
                        key,
                        generation,
                        code: detach_code,
                        drain: false,
                    });
                }
            }
        }
        (count, actions)
    }

    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.grants.len() > self.max_grants {
            return Err("direct grants exceeded max_grants");
        }
        if self.unacked_order.len() != self.unacked_fds.len() {
            return Err("unacked_order diverged from unacked_fds");
        }
        for (key, unacked) in &self.unacked_fds {
            let Some(rec) = self.grants.get(key) else {
                return Err("dangling unacked_fd entry without grant");
            };
            if rec.generation != unacked.generation {
                return Err("unacked_fd generation mismatch");
            }
            if !rec.is_active() {
                return Err("unacked_fd attached to non-active grant");
            }
            if !self
                .unacked_order
                .contains(&(unacked.deadline, *key, unacked.generation))
            {
                return Err("unacked_fd missing from unacked_order");
            }
        }
        Ok(())
    }
}

// ============================================================================
// Part 2: SDK Direct Connection, Caller Wait, ReplyAck & Provider Gate Cores
// ============================================================================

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
    attached_grants: BTreeSet<u64>,
    detached: DetachedGrants,
    caller_slots: BTreeMap<u64, DirectCallerSlot>,
    soft_draining: BTreeSet<u64>,
    outstanding_writes: BTreeMap<u64, usize>,
    in_flight_replies: BTreeMap<u64, usize>,
    pending_calls: HashMap<u64, DirectPendingCallCore>,
    pending_acks: HashMap<u64, DirectPendingAckCore>,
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

// ============================================================================
// SDK Direct Provider Slot & Execution Gate Core
// ============================================================================

/// Admission result when a direct Request arrives at the provider I/O reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectProviderAdmit {
    Admit {
        key: DirectGrantKey,
    },
    /// Duplicate, already cancelled, or already expired before execution -> silent drop.
    DropSilent,
    /// Reject with SOME/IP error code (for RR; FF drops silently).
    Reject {
        return_code: u8,
    },
}

/// Pre-execution final admission result right before invoking user handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectProviderFinalAdmit {
    Execute,
    DropSilent,
    Reject { return_code: u8 },
}

/// Pure-data state of one provider-side direct grant slot.
#[derive(Clone, Debug)]
pub struct DirectProviderSlotCore {
    pub key: DirectGrantKey,
    pub methods: BTreeSet<u16>,
    pub open: bool,
    pub caller_detached: bool,
    pub authority_revoked: bool,
    pub cancelled: SeenWindow,
    pub seen_requests: SeenWindow,
}

impl DirectProviderSlotCore {
    pub fn new(key: DirectGrantKey, methods: BTreeSet<u16>, open: bool) -> Self {
        Self {
            key,
            methods,
            open,
            caller_detached: false,
            authority_revoked: false,
            cancelled: SeenWindow::default(),
            seen_requests: SeenWindow::default(),
        }
    }

    /// Soft peer detach (caller closed token/socket): closes RR (`open = false`),
    /// preserves already-transmitted FF draining unless hard-revoked.
    pub fn close_peer_detached(&mut self) {
        self.open = false;
        if !self.authority_revoked {
            self.caller_detached = true;
        }
    }

    /// Hard authority revocation: ALWAYS overrides prior soft peer-detach drain!
    pub fn close_authority_revoked(&mut self) {
        self.open = false;
        self.caller_detached = false;
        self.authority_revoked = true;
    }

    #[inline]
    pub fn is_admitted(&self, ff: bool) -> bool {
        if self.authority_revoked {
            return false;
        }
        self.open || (ff && self.caller_detached)
    }
}

/// Pure-data state machine for one SDK `DirectConnection`'s provider side.
#[derive(Default, Debug)]
pub struct DirectProviderCore {
    closed: bool,
    slots: BTreeMap<u64, DirectProviderSlotCore>,
}

impl DirectProviderCore {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    pub fn install_slot(&mut self, generation: u64, key: DirectGrantKey, methods: BTreeSet<u16>) {
        self.slots
            .insert(generation, DirectProviderSlotCore::new(key, methods, true));
    }

    pub fn record_cancel(&mut self, generation: u64, op_id: u64) {
        if let Some(slot) = self.slots.get_mut(&generation) {
            slot.cancelled.record(op_id);
        }
    }

    pub fn close_peer_detached(&mut self, generation: u64) -> bool {
        if let Some(slot) = self.slots.get_mut(&generation) {
            slot.close_peer_detached();
            true
        } else {
            false
        }
    }

    pub fn detach_slot(&mut self, generation: u64, revoke_authority: bool) -> bool {
        if let Some(mut slot) = self.slots.remove(&generation) {
            if revoke_authority {
                slot.close_authority_revoked();
            } else {
                slot.close_peer_detached();
            }
        }
        self.slots.is_empty()
    }

    pub fn fail_all(&mut self, peer_closed: bool) -> Vec<(u64, DirectGrantKey)> {
        self.closed = true;
        let keys: Vec<(u64, DirectGrantKey)> = self
            .slots
            .iter_mut()
            .map(|(&g, slot)| {
                if peer_closed {
                    slot.close_peer_detached();
                } else {
                    slot.close_authority_revoked();
                }
                (g, slot.key)
            })
            .collect();
        self.slots.clear();
        keys
    }

    /// Initial admission check on receiving a direct Request frame.
    /// `expired_check`: `None` = clock domain mismatch, `Some(true)` = expired, `Some(false)` = valid.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_request(
        &mut self,
        generation: u64,
        op_id: u64,
        method: u16,
        ff: bool,
        expired_check: Option<bool>,
        has_receive_rejection: bool,
        handler_available: bool,
    ) -> DirectProviderAdmit {
        use someipx_wire::protocol::return_code;
        let Some(slot) = self.slots.get_mut(&generation) else {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        };
        if !slot.is_admitted(ff) {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        if !slot.methods.contains(&method) {
            return DirectProviderAdmit::Reject {
                return_code: return_code::UNKNOWN_METHOD,
            };
        }
        if !slot.seen_requests.record(op_id) || slot.cancelled.contains(op_id) {
            return DirectProviderAdmit::DropSilent;
        }
        match expired_check {
            Some(true) => return DirectProviderAdmit::DropSilent,
            None => {
                return DirectProviderAdmit::Reject {
                    return_code: return_code::MALFORMED_MESSAGE,
                };
            }
            Some(false) => {}
        }
        if has_receive_rejection || !handler_available {
            return DirectProviderAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        DirectProviderAdmit::Admit { key: slot.key }
    }

    /// Final pre-execution check right before invoking the user callback.
    #[allow(clippy::too_many_arguments)]
    pub fn final_admit(
        &self,
        generation: u64,
        expected_key: DirectGrantKey,
        op_id: u64,
        method: u16,
        ff: bool,
        expired: bool,
        authority_gate_open: bool,
        handler_still_admitted: bool,
    ) -> DirectProviderFinalAdmit {
        use someipx_wire::protocol::return_code;
        if ff {
            if !authority_gate_open || expired || !handler_still_admitted {
                return DirectProviderFinalAdmit::DropSilent;
            }
            if let Some(slot) = self.slots.get(&generation)
                && (slot.authority_revoked
                    || slot.key != expected_key
                    || !slot.methods.contains(&method)
                    || slot.cancelled.contains(op_id))
            {
                return DirectProviderFinalAdmit::DropSilent;
            }
            return DirectProviderFinalAdmit::Execute;
        }
        if self.closed {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        let Some(slot) = self.slots.get(&generation) else {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        };
        if slot.key != expected_key || !slot.open || slot.authority_revoked {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        if !slot.methods.contains(&method) {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::UNKNOWN_METHOD,
            };
        }
        if slot.cancelled.contains(op_id) || expired {
            return DirectProviderFinalAdmit::DropSilent;
        }
        if !handler_still_admitted {
            return DirectProviderFinalAdmit::Reject {
                return_code: return_code::NOT_READY,
            };
        }
        DirectProviderFinalAdmit::Execute
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service() -> DomainServiceKey {
        DomainServiceKey::new("local", 0x1000, 1, 1)
    }

    fn res(session_id: u64, handle: u64) -> DirectResourceRef {
        DirectResourceRef {
            session_boot: 1,
            session_id: SessionId(session_id),
            session_generation: 1,
            handle: HandleId(handle),
        }
    }

    #[test]
    fn coordinator_shared_channel_incremental_grant_and_partial_delivery_rollback() {
        let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
        let svc = sample_service();
        let plans = coord.propose_for_token(DirectProposalInput {
            issuer_boot: 1,
            auth_gen: 1,
            platform_supports_direct: true,
            stopping: false,
            domain_offline: false,
            local_available: true,
            method_paused: false,
            caller: SessionId(2),
            provider: SessionId(1),
            caller_is_local_alive: true,
            provider_is_sole_local_alive: true,
            both_have_peer_identity: true,
            service: svc.clone(),
            minor: 0,
            token_resource: res(2, 10),
            provider_resource: res(1, 20),
            candidates: vec![
                DirectCandidate {
                    member: DirectGrantMember::Method {
                        id: 1,
                        fire_and_forget: false,
                    },
                    policy_allowed: true,
                },
                DirectCandidate {
                    member: DirectGrantMember::Method {
                        id: 2,
                        fire_and_forget: true,
                    },
                    policy_allowed: true,
                },
            ],
        });
        assert_eq!(plans.len(), 2);
        assert!(plans[0].needs_socket_pair);
        assert!(!plans[1].needs_socket_pair);
        assert_eq!(plans[1].planned_channel, plans[0].generation);

        let ok_recheck = DirectRecheckFacts {
            stopping: false,
            current_auth_gen: 1,
            method_paused: false,
            domain_offline: false,
            caller_alive: true,
            provider_alive: true,
            local_available: true,
            sole_provider_valid: true,
            token_valid: true,
            member_valid: true,
        };
        let t0 = MonoTime::from_micros(1_000);
        let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);

        // First grant commits with FDs, Provider delivered first.
        let d0 = coord.finish_attachment(
            plans[0].key,
            plans[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Created,
            t0,
            hold,
        );
        assert_eq!(
            d0,
            DirectFinishDecision::Deliver {
                key: plans[0].key,
                generation: plans[0].generation,
                channel: plans[0].generation,
                send_fds: true,
                first_role: DirectPeerRole::Provider,
                second_role: DirectPeerRole::Caller,
            }
        );
        assert_eq!(coord.unacked_fd_count(), 1);

        // Second grant reuses channel with send_fds == false.
        let d1 = coord.finish_attachment(
            plans[1].key,
            plans[1].generation,
            1,
            ok_recheck,
            DirectPairOutcome::NotNeeded,
            t0,
            hold,
        );
        assert_eq!(
            d1,
            DirectFinishDecision::Deliver {
                key: plans[1].key,
                generation: plans[1].generation,
                channel: plans[0].generation,
                send_fds: false,
                first_role: DirectPeerRole::Provider,
                second_role: DirectPeerRole::Caller,
            }
        );

        // Partial delivery failure on second peer rolls back grant 2 and notifies ONLY first peer,
        // leaving grant 1 completely untouched.
        let rollback =
            coord.on_attach_delivery_failed(plans[1].key, plans[1].generation, Some(SessionId(1)));
        assert_eq!(
            rollback,
            vec![
                DirectCoordAction::DropEndpoints { key: plans[1].key },
                DirectCoordAction::NotifyDetach {
                    target: SessionId(1),
                    key: plans[1].key,
                    generation: plans[1].generation,
                    code: DirectDetachCode::Cancelled,
                    drain: false,
                },
            ]
        );
        assert_eq!(coord.grant_count(), 1);
        assert!(coord.get(&plans[0].key).is_some());

        // Wrong-peer ACK does nothing; provider & caller ACKs release independently.
        assert_eq!(
            coord.handle_attach_ack(SessionId(99), plans[0].key, plans[0].generation),
            DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            }
        );
        assert_eq!(
            coord.handle_attach_ack(SessionId(1), plans[0].key, plans[0].generation),
            DirectAckRelease {
                release_provider_fd: true,
                release_caller_fd: false,
            }
        );
        assert_eq!(coord.unacked_fd_count(), 1);
        assert_eq!(
            coord.handle_attach_ack(SessionId(2), plans[0].key, plans[0].generation),
            DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: true,
            }
        );
        assert_eq!(coord.unacked_fd_count(), 0);
        // Grant itself stays active after FD ACKs and after hold expiry!
        assert!(coord.expire_unacked_fds(t0.saturating_add(hold)).is_empty());
        assert_eq!(coord.grant_count(), 1);
        coord.check_invariants().unwrap();
    }

    #[test]
    fn provider_hard_revoke_always_overrides_soft_peer_detach() {
        let mut prov = DirectProviderCore::new();
        let key = DirectGrantKey {
            issuer_boot: 1,
            grant_id: 16,
        };
        prov.install_slot(16, key, BTreeSet::from([1, 2]));
        assert!(prov.close_peer_detached(16));
        // Soft detach allows FF drain, rejects RR.
        assert_eq!(
            prov.admit_request(16, 1, 2, true, Some(false), false, true),
            DirectProviderAdmit::Admit { key }
        );
        assert_eq!(
            prov.admit_request(16, 2, 1, false, Some(false), false, true),
            DirectProviderAdmit::Reject {
                return_code: someipx_wire::protocol::return_code::NOT_READY,
            }
        );
        // Hard authority revoke immediately closes even FF drain.
        prov.detach_slot(16, true);
        assert_eq!(
            prov.admit_request(16, 3, 2, true, Some(false), false, true),
            DirectProviderAdmit::Reject {
                return_code: someipx_wire::protocol::return_code::NOT_READY,
            }
        );
    }

    #[test]
    fn direct_submit_detach_preserves_outstanding_writes_and_fail_all_drains_calls_and_acks() {
        let mut submit = DirectSubmitCore::new(4096, 128, 64);
        let key = DirectGrantKey {
            issuer_boot: 1,
            grant_id: 42,
        };
        assert!(submit.install_grant(
            7,
            Some(DirectCallerSlot {
                key,
                token_handle: HandleId(10),
                methods: BTreeSet::from([1, 2]),
                fire_and_forget: BTreeSet::from([2]),
                active: true,
                draining: false,
            }),
        ));
        submit.record_write_queued(7);
        submit.record_write_queued(7);
        assert!(
            submit
                .admit_call(101, key, 7, MonoTime::from_micros(500), false)
                .is_ok()
        );
        assert!(submit.admit_ack(201, 7).is_ok());
        assert!(!submit.is_empty());

        // Detaching the grant drains its calls and ACKs but MUST preserve
        // `outstanding_writes[7]` so queued writer jobs still own the counter.
        let (empty, calls, acks) = submit.detach_grant(7);
        assert!(empty);
        assert_eq!(calls, vec![101]);
        assert_eq!(acks, vec![201]);
        assert_eq!(submit.outstanding_write_count(7), 2);
        assert!(submit.has_any_outstanding_writes());
        assert!(submit.pending_calls.is_empty());
        assert!(submit.pending_acks.is_empty());
        assert_eq!(submit.pending_bytes(), 0);
        submit.record_write_finished(7);
        assert_eq!(submit.outstanding_write_count(7), 1);
        submit.record_write_finished(7);
        assert_eq!(submit.outstanding_write_count(7), 0);
        assert!(!submit.has_any_outstanding_writes());

        // Re-install and populate BOTH pending_calls and pending_acks, then verify
        // `fail_all` drains every internal table and is idempotent on repeat call.
        assert!(submit.install_grant(
            8,
            Some(DirectCallerSlot {
                key,
                token_handle: HandleId(10),
                methods: BTreeSet::from([1]),
                fire_and_forget: BTreeSet::new(),
                active: true,
                draining: false,
            }),
        ));
        submit.record_write_queued(8);
        assert!(
            submit
                .admit_call(102, key, 8, MonoTime::from_micros(500), false)
                .is_ok()
        );
        assert!(submit.admit_ack(202, 8).is_ok());
        assert!(!submit.is_empty());

        let (keys, call_ids, ack_ids) = submit.fail_all();
        assert_eq!(keys, vec![(8, key)]);
        assert_eq!(call_ids, vec![102]);
        assert_eq!(ack_ids, vec![202]);
        assert!(submit.is_empty());
        assert_eq!(submit.pending_bytes(), 0);
        assert!(submit.pending_calls.is_empty());
        assert!(submit.pending_acks.is_empty());
        assert!(submit.attached_grants.is_empty());
        assert!(submit.caller_slots.is_empty());
        assert!(submit.soft_draining.is_empty());
        assert!(submit.outstanding_writes.is_empty());

        // Second `fail_all()` must observe zero remaining keys, calls, or ACKs.
        let (rem_keys, rem_calls, rem_acks) = submit.fail_all();
        assert!(rem_keys.is_empty());
        assert!(rem_calls.is_empty());
        assert!(rem_acks.is_empty());
    }

    #[test]
    fn unacked_order_stays_bounded_with_zero_stale_entries_across_two_8192_churn_rounds() {
        let max_grants = 4usize;
        let mut coord = DirectGrantCoordinator::new(0, 4, max_grants);
        let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);
        let mut now = MonoTime::from_micros(1_000);
        let svc = DomainServiceKey::new("ecu", 0x1234, 1, 1);
        let ok_recheck = DirectRecheckFacts {
            stopping: false,
            current_auth_gen: 1,
            method_paused: false,
            domain_offline: false,
            caller_alive: true,
            provider_alive: true,
            local_available: true,
            sole_provider_valid: true,
            token_valid: true,
            member_valid: true,
        };

        let mut peak_active = 0usize;
        let mut peak_unacked = 0usize;
        let mut peak_order = 0usize;
        let mut total_expired = 0usize;

        for round in 0..2u64 {
            for i in 0..8192u64 {
                if i % 512 == 511 {
                    now = now
                        .saturating_add(hold)
                        .saturating_add(MonoDuration::from_micros(1));
                    let expired = coord.expire_unacked_fds(now);
                    total_expired += expired.len();
                    assert_eq!(coord.unacked_order.len(), coord.unacked_fds.len());
                } else {
                    now = now.saturating_add(MonoDuration::from_micros(10));
                }

                // Use a fresh caller session per active slot so each grant creates
                // a fresh pair (send_fds = true) and inserts into unacked_fds/unacked_order.
                let caller = SessionId(100 + round * 10_000 + i);
                let provider = SessionId(20);
                let plan = coord
                    .propose_for_token(DirectProposalInput {
                        issuer_boot: 1,
                        auth_gen: 1,
                        platform_supports_direct: true,
                        stopping: false,
                        domain_offline: false,
                        local_available: true,
                        method_paused: false,
                        caller,
                        provider,
                        caller_is_local_alive: true,
                        provider_is_sole_local_alive: true,
                        both_have_peer_identity: true,
                        service: svc.clone(),
                        minor: 0,
                        token_resource: res(caller.raw(), 100 + i),
                        provider_resource: res(provider.raw(), 1),
                        candidates: vec![DirectCandidate {
                            member: DirectGrantMember::Method {
                                id: 1,
                                fire_and_forget: false,
                            },
                            policy_allowed: true,
                        }],
                    })
                    .into_iter()
                    .next()
                    .expect("slot available under max_grants=4");
                assert!(plan.needs_socket_pair);

                let key = plan.key;
                let generation = plan.generation;
                let decision = coord.finish_attachment(
                    key,
                    generation,
                    1,
                    ok_recheck,
                    DirectPairOutcome::Created,
                    now,
                    hold,
                );
                assert!(matches!(
                    decision,
                    DirectFinishDecision::Deliver { send_fds: true, .. }
                ));

                match i % 4 {
                    0 => {
                        let r1 = coord.handle_attach_ack(provider, key, generation);
                        assert!(r1.release_provider_fd && !r1.release_caller_fd);
                        let r2 = coord.handle_attach_ack(caller, key, generation);
                        assert!(!r2.release_provider_fd && r2.release_caller_fd);
                        assert!(
                            coord
                                .handle_peer_detach(
                                    caller,
                                    key,
                                    generation,
                                    DirectDetachCode::StaleHandle,
                                )
                                .is_ok()
                        );
                    }
                    1 => {
                        let r1 = coord.handle_attach_ack(provider, key, generation);
                        assert!(r1.release_provider_fd && !r1.release_caller_fd);
                        assert!(
                            coord
                                .handle_peer_detach(
                                    provider,
                                    key,
                                    generation,
                                    DirectDetachCode::Cancelled,
                                )
                                .is_ok()
                        );
                    }
                    2 => {
                        let actions =
                            coord.on_attach_delivery_failed(key, generation, Some(provider));
                        assert_eq!(actions.len(), 2);
                    }
                    _ => {
                        if coord.grant_count() >= max_grants {
                            let oldest_key = *coord.grants.keys().next().unwrap();
                            let oldest_caller = coord.grants[&oldest_key].caller;
                            let oldest_gen = coord.grants[&oldest_key].generation;
                            assert!(
                                coord
                                    .handle_peer_detach(
                                        oldest_caller,
                                        oldest_key,
                                        oldest_gen,
                                        DirectDetachCode::StaleHandle,
                                    )
                                    .is_ok()
                            );
                        }
                    }
                }

                peak_active = peak_active.max(coord.grant_count());
                peak_unacked = peak_unacked.max(coord.unacked_fd_count());
                peak_order = peak_order.max(coord.unacked_order.len());
                assert_eq!(
                    coord.unacked_order.len(),
                    coord.unacked_fds.len(),
                    "zero stale entries allowed in unacked_order at round={round} iter={i}"
                );
                assert!(coord.unacked_order.len() <= max_grants);
                coord.check_invariants().unwrap();
            }

            now = now
                .saturating_add(hold)
                .saturating_add(MonoDuration::from_micros(1));
            total_expired += coord.expire_unacked_fds(now).len();
            assert_eq!(coord.unacked_fd_count(), 0);
            assert_eq!(coord.unacked_order.len(), 0);
            let _ = coord.revoke_scope(DirectRevokeScope::All, DirectDetachCode::Cancelled, false);
            assert_eq!(coord.grant_count(), 0);
            assert_eq!(coord.unacked_order.len(), 0);
            coord.check_invariants().unwrap();
        }

        assert!(peak_active <= max_grants);
        assert!(peak_unacked <= max_grants);
        assert!(peak_order <= max_grants);
        assert!(total_expired > 0, "must exercise real >5s FD hold expiry");
    }
}

use super::types::{
    DirectAckRelease, DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd,
    DirectFinishDecision, DirectGrantKey, DirectGrantPhase, DirectGrantPlan, DirectGrantRecord,
    DirectPairOutcome, DirectPeerRole, DirectProposalInput, DirectRecheckFacts, DirectRevokeScope,
};
use crate::id::SessionId;
use crate::time::{MonoDuration, MonoTime};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UnackedFdRecord {
    pub(super) generation: u64,
    pub(super) deadline: MonoTime,
    pub(super) provider_unacked: bool,
    pub(super) caller_unacked: bool,
}

type RevokeTarget = (DirectGrantKey, u64, Option<SessionId>, DirectDetachCode);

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
    pub(super) grants: BTreeMap<DirectGrantKey, DirectGrantRecord>,
    pub(super) unacked_fds: BTreeMap<DirectGrantKey, UnackedFdRecord>,
    pub(super) unacked_order: BTreeSet<(MonoTime, DirectGrantKey, u64)>,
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
            emit_detach_notifications(
                &mut actions,
                rec.caller,
                rec.provider,
                Some(app),
                key,
                generation,
                code,
                false,
            );
        } else if rec.is_active() {
            emit_detach_notifications(
                &mut actions,
                rec.caller,
                rec.provider,
                Some(app),
                key,
                generation,
                code,
                false,
            );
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
        let targets = self.collect_revoke_targets(scope, code);
        let mut actions = Vec::with_capacity(targets.len() * 3);
        let mut count = 0;
        for target in targets {
            let changed = if drain {
                self.apply_soft_drain(target, &mut actions)
            } else {
                self.apply_hard_revoke(target, &mut actions)
            };
            if changed {
                count += 1;
            }
        }
        (count, actions)
    }

    fn collect_revoke_targets(
        &self,
        scope: DirectRevokeScope<'_>,
        code: DirectDetachCode,
    ) -> Vec<RevokeTarget> {
        let mut targets: Vec<RevokeTarget> = match scope {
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
                .filter(|rec| matches_revoke_scope(rec, &other))
                .map(|rec| (rec.key, rec.generation, None, code))
                .collect(),
        };
        targets.sort_by_key(|(k, g, _, _)| (k.issuer_boot, k.grant_id, *g));
        targets.dedup_by_key(|(k, g, _, _)| (*k, *g));
        targets
    }

    fn apply_soft_drain(
        &mut self,
        (key, generation, exclude_app, detach_code): RevokeTarget,
        actions: &mut Vec<DirectCoordAction>,
    ) -> bool {
        let Some(phase) = self
            .grants
            .get(&key)
            .filter(|rec| rec.generation == generation)
            .map(|rec| rec.phase)
        else {
            return false;
        };
        match phase {
            DirectGrantPhase::Planned { .. } => {
                self.grants.remove(&key);
                self.remove_unacked_fd(&key);
                actions.push(DirectCoordAction::DropEndpoints { key });
                true
            }
            DirectGrantPhase::Active { channel } => {
                let rec = self.grants.get_mut(&key).unwrap();
                rec.phase = DirectGrantPhase::Draining { channel };
                let caller = rec.caller;
                let provider = rec.provider;
                self.remove_unacked_fd(&key);
                actions.push(DirectCoordAction::ReleaseHeldFds { key });
                emit_detach_notifications(
                    actions,
                    caller,
                    provider,
                    exclude_app,
                    key,
                    generation,
                    detach_code,
                    true,
                );
                true
            }
            DirectGrantPhase::Draining { .. } => false,
        }
    }

    fn apply_hard_revoke(
        &mut self,
        (key, generation, exclude_app, detach_code): RevokeTarget,
        actions: &mut Vec<DirectCoordAction>,
    ) -> bool {
        if !self
            .grants
            .get(&key)
            .is_some_and(|rec| rec.generation == generation)
        {
            return false;
        }
        let Some(rec) = self.grants.remove(&key) else {
            return false;
        };
        self.remove_unacked_fd(&key);
        actions.push(DirectCoordAction::DropEndpoints { key });
        if rec.is_active() || rec.is_draining() {
            emit_detach_notifications(
                actions,
                rec.caller,
                rec.provider,
                exclude_app,
                key,
                generation,
                detach_code,
                false,
            );
        }
        true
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

fn matches_revoke_scope(rec: &DirectGrantRecord, scope: &DirectRevokeScope<'_>) -> bool {
    match scope {
        DirectRevokeScope::All => true,
        DirectRevokeScope::Grant { key, generation } => {
            rec.key == *key && rec.generation == *generation
        }
        DirectRevokeScope::Domain(dom) => rec.service.domain == *dom,
        DirectRevokeScope::ServiceMethodsOnly { service_id } => {
            rec.service.service.service == *service_id && rec.member.subscription().is_none()
        }
        DirectRevokeScope::TokenResource(tr) => rec.token_resource == *tr,
        DirectRevokeScope::Subscription(sub) => rec.member.subscription() == Some(*sub),
        DirectRevokeScope::ProviderService {
            provider,
            service,
            only_provider_resource,
        } => {
            rec.provider == *provider
                && &rec.service == *service
                && only_provider_resource.is_none_or(|pr| rec.provider_resource == pr)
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
        DirectRevokeScope::SessionDisconnect(_) | DirectRevokeScope::ExplicitKeys(_) => {
            unreachable!()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_detach_notifications(
    actions: &mut Vec<DirectCoordAction>,
    caller: SessionId,
    provider: SessionId,
    exclude_app: Option<SessionId>,
    key: DirectGrantKey,
    generation: u64,
    code: DirectDetachCode,
    drain: bool,
) {
    if exclude_app != Some(caller) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: caller,
            key,
            generation,
            code,
            drain,
        });
    }
    if exclude_app != Some(provider) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: provider,
            key,
            generation,
            code,
            drain,
        });
    }
}

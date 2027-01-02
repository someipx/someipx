use super::types::{
    DirectAckRelease, DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd,
    DirectFinishDecision, DirectGrantKey, DirectGrantMember, DirectGrantPhase, DirectGrantPlan,
    DirectGrantRecord, DirectGrantScope, DirectPairOutcome, DirectPeerRole, DirectProposalInput,
    DirectProposalOutcome, DirectRecheckFacts, DirectRevokeScope,
};
use crate::id::{HandleId, SessionId};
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

/// Pure-data 1:1 direct grant coordinator owned by each `DomainShard`.
///
/// Sole authoritative owner of direct grant eligibility (`1 ServiceToken -> 1 method socketpair`,
/// `1 Subscribe -> 1 event socketpair`), `Planned -> Active -> Revoked` lifecycle,
/// unacked FD retention timers, and deterministic revocation. Holds zero sockets,
/// FDs, or session `Arc`s.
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

    /// Count of live (`Planned` + `Active`) grants.
    #[inline]
    pub fn grant_count(&self) -> usize {
        self.grants.len()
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

    /// Evaluate candidate members for one consumer service token, grouping
    /// policy-allowed members into at most 1 `Methods` grant per `ServiceToken`
    /// and 1 `Events` grant per `Subscribe` handle.
    ///
    /// If an existing grant for the same `(token_resource, subscription)` has a
    /// different authorized member set (for example, after dynamic registration
    /// of another optional member), it is revoked and replaced by one fresh 1:1
    /// grant covering the updated set.
    pub fn propose_for_token(&mut self, input: DirectProposalInput) -> DirectProposalOutcome {
        if !input.platform_supports_direct
            || input.stopping
            || input.domain_offline
            || !input.local_available
            || input.caller == input.provider
            || !input.caller_is_local_alive
            || !input.provider_is_sole_local_alive
            || !input.both_have_peer_identity
        {
            return DirectProposalOutcome::default();
        }

        let mut methods = BTreeSet::new();
        let mut fire_and_forget = BTreeSet::new();
        let mut event_groups: BTreeMap<HandleId, BTreeSet<u16>> = BTreeMap::new();
        for candidate in input.candidates {
            if !candidate.policy_allowed {
                continue;
            }
            match candidate.member {
                DirectGrantMember::Method {
                    id,
                    fire_and_forget: ff,
                } => {
                    if !input.method_paused {
                        methods.insert(id);
                        if ff {
                            fire_and_forget.insert(id);
                        }
                    }
                }
                DirectGrantMember::Event { id, subscription } => {
                    event_groups.entry(subscription).or_default().insert(id);
                }
            }
        }

        let mut desired_scopes = Vec::new();
        if !methods.is_empty() {
            desired_scopes.push(DirectGrantScope::Methods {
                methods,
                fire_and_forget,
            });
        }
        for (subscription, events) in event_groups {
            if !events.is_empty() {
                desired_scopes.push(DirectGrantScope::Events {
                    subscription,
                    events,
                });
            }
        }

        let mut outcome = DirectProposalOutcome::default();
        for scope in desired_scopes {
            let existing: Vec<(DirectGrantKey, u64, bool)> = self
                .grants
                .values()
                .filter(|g| {
                    g.token_resource == input.token_resource
                        && g.scope.subscription() == scope.subscription()
                })
                .map(|g| (g.key, g.generation, g.scope == scope))
                .collect();

            if existing.len() == 1 && existing[0].2 {
                continue;
            }
            for (old_key, old_gen, _) in existing {
                self.apply_revoke(
                    (old_key, old_gen, None, DirectDetachCode::Cancelled),
                    &mut outcome.revocations,
                );
            }
            if self.grants.len() >= self.max_grants {
                break;
            }
            let Some(key) = self.alloc_key(input.issuer_boot) else {
                break;
            };
            let generation = key.grant_id;
            self.grants.insert(
                key,
                DirectGrantRecord {
                    key,
                    generation,
                    auth_gen: input.auth_gen,
                    phase: DirectGrantPhase::Planned,
                    caller: input.caller,
                    provider: input.provider,
                    service: input.service.clone(),
                    minor: input.minor,
                    scope: scope.clone(),
                    provider_resource: input.provider_resource,
                    token_resource: input.token_resource,
                },
            );
            outcome.plans.push(DirectGrantPlan {
                key,
                generation,
                auth_gen: input.auth_gen,
                scope,
            });
        }
        outcome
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
        let is_planned_match = matches!(rec.phase, DirectGrantPhase::Planned)
            && rec.generation == generation
            && rec.auth_gen == auth_gen;
        if !is_planned_match {
            return DirectFinishDecision::Aborted;
        }
        let is_method = rec.scope.is_method();
        if pair != DirectPairOutcome::Created
            || recheck.stopping
            || recheck.current_auth_gen != auth_gen
            || (is_method && recheck.method_paused)
            || recheck.domain_offline
            || !recheck.caller_alive
            || !recheck.provider_alive
            || !recheck.local_available
            || !recheck.sole_provider_valid
            || !recheck.token_valid
            || !recheck.scope_valid
        {
            self.grants.remove(&key);
            return DirectFinishDecision::Aborted;
        }

        let entry = self.grants.get_mut(&key).unwrap();
        entry.phase = DirectGrantPhase::Active;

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

        // Preserve established send order: Method -> Provider first, Event -> Caller first.
        let (first_role, second_role) = if is_method {
            (DirectPeerRole::Provider, DirectPeerRole::Caller)
        } else {
            (DirectPeerRole::Caller, DirectPeerRole::Provider)
        };
        DirectFinishDecision::Deliver {
            key,
            generation,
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
        if rec.is_active() {
            emit_detach_notifications(
                &mut actions,
                rec.caller,
                rec.provider,
                Some(app),
                key,
                generation,
                code,
            );
        }
        Ok(actions)
    }

    /// Revoke all grants matching `scope` in deterministic
    /// `(key.issuer_boot, key.grant_id, generation)` order.
    ///
    /// Returns `(revoked_count, actions)`. Both `Planned` and `Active` grants
    /// are removed; `NotifyDetach` is emitted only for `Active` grants (so
    /// aborted `Planned` grants never spam peers with unknown detaches).
    pub fn revoke_scope(
        &mut self,
        scope: DirectRevokeScope<'_>,
        code: DirectDetachCode,
    ) -> (usize, Vec<DirectCoordAction>) {
        let targets = self.collect_revoke_targets(scope, code);
        let mut actions = Vec::with_capacity(targets.len() * 3);
        let mut count = 0;
        for target in targets {
            if self.apply_revoke(target, &mut actions) {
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

    fn apply_revoke(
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
        if rec.is_active() {
            emit_detach_notifications(
                actions,
                rec.caller,
                rec.provider,
                exclude_app,
                key,
                generation,
                detach_code,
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
            rec.service.service.service == *service_id && rec.scope.is_method()
        }
        DirectRevokeScope::TokenResource(tr) => rec.token_resource == *tr,
        DirectRevokeScope::Subscription(sub) => rec.scope.subscription() == Some(*sub),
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
                && rec.scope.contains_member(*member)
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

fn emit_detach_notifications(
    actions: &mut Vec<DirectCoordAction>,
    caller: SessionId,
    provider: SessionId,
    exclude_app: Option<SessionId>,
    key: DirectGrantKey,
    generation: u64,
    code: DirectDetachCode,
) {
    if exclude_app != Some(caller) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: caller,
            key,
            generation,
            code,
        });
    }
    if exclude_app != Some(provider) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: provider,
            key,
            generation,
            code,
        });
    }
}

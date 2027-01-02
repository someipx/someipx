use super::types::{
    DirectAckRelease, DirectCoordAction, DirectDetachAuthError, DirectDetachCode, DirectExpiredFd,
    DirectGrantKey, DirectGrantMember, DirectGrantRecord, DirectGrantScope, DirectIssuedGrant,
    DirectPeerRole, DirectProposalInput, DirectProposalOutcome, DirectRevokeScope,
};
use crate::id::{HandleId, SessionId};
use crate::time::{MonoDuration, MonoTime};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct UnackedFdRecord {
    pub(super) deadline: MonoTime,
    pub(super) provider_unacked: bool,
    pub(super) caller_unacked: bool,
}

type RevokeTarget = (DirectGrantKey, Option<SessionId>, DirectDetachCode);

/// Pure-data 1:1 direct grant coordinator owned by each `DomainShard`.
///
/// Sole authoritative owner of direct grant eligibility (`1 ServiceToken -> 1 method socketpair`,
/// `1 Subscribe -> 1 event socketpair`), immediate activation with unacked FD retention
/// timers, and deterministic revocation. Holds zero sockets, FDs, or session `Arc`s.
#[derive(Debug)]
pub struct DirectGrantCoordinator {
    shard_id: u8,
    shard_bits: u32,
    next_seq: u64,
    max_grants: usize,
    pub(super) grants: BTreeMap<DirectGrantKey, DirectGrantRecord>,
    pub(super) unacked_fds: BTreeMap<DirectGrantKey, UnackedFdRecord>,
    pub(super) unacked_order: BTreeSet<(MonoTime, DirectGrantKey)>,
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
        self.unacked_order.insert((record.deadline, key));
        self.unacked_fds.insert(key, record);
    }

    fn remove_unacked_fd(&mut self, key: &DirectGrantKey) -> Option<UnackedFdRecord> {
        let rec = self.unacked_fds.remove(key)?;
        self.unacked_order.remove(&(rec.deadline, *key));
        Some(rec)
    }

    /// Count of active grants.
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
    /// Newly issued grants are immediately active with their unacked-FD hold
    /// timer armed (`now + fd_hold`). If an existing grant for the same
    /// `(token_resource, subscription)` has a different authorized member set,
    /// it is revoked and replaced by one fresh 1:1 grant covering the updated set.
    pub fn propose_for_token(
        &mut self,
        input: DirectProposalInput,
        now: MonoTime,
        fd_hold: MonoDuration,
    ) -> DirectProposalOutcome {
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

        let deadline = now.saturating_add(fd_hold);
        let mut outcome = DirectProposalOutcome::default();
        for scope in desired_scopes {
            let existing: Vec<(DirectGrantKey, bool)> = self
                .grants
                .values()
                .filter(|g| {
                    g.token_resource == input.token_resource
                        && g.scope.subscription() == scope.subscription()
                })
                .map(|g| (g.key, g.scope == scope))
                .collect();

            if existing.len() == 1 && existing[0].1 {
                continue;
            }
            for (old_key, _) in existing {
                self.apply_revoke(
                    (old_key, None, DirectDetachCode::Cancelled),
                    &mut outcome.revocations,
                );
            }
            if self.grants.len() >= self.max_grants {
                break;
            }
            let Some(key) = self.alloc_key(input.issuer_boot) else {
                break;
            };
            let is_method = scope.is_method();
            self.grants.insert(
                key,
                DirectGrantRecord {
                    key,
                    caller: input.caller,
                    provider: input.provider,
                    service: input.service.clone(),
                    minor: input.minor,
                    scope: scope.clone(),
                    provider_resource: input.provider_resource,
                    token_resource: input.token_resource,
                    provider_acked: false,
                },
            );
            self.insert_unacked_fd(
                key,
                UnackedFdRecord {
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
            outcome.issued.push(DirectIssuedGrant {
                key,
                scope,
                first_role,
                second_role,
            });
        }
        outcome
    }

    /// Roll back a grant whose `socketpair` creation or `DirectAttach` delivery failed.
    /// Emits `NotifyDetach` ONLY to `already_delivered_peer` (if the second peer failed).
    pub fn on_attach_delivery_failed(
        &mut self,
        key: DirectGrantKey,
        already_delivered_peer: Option<SessionId>,
    ) -> Vec<DirectCoordAction> {
        if self.grants.remove(&key).is_none() {
            return Vec::new();
        }
        self.remove_unacked_fd(&key);
        let mut actions = vec![DirectCoordAction::DropEndpoints { key }];
        if let Some(target) = already_delivered_peer {
            actions.push(DirectCoordAction::NotifyDetach {
                target,
                key,
                code: DirectDetachCode::Cancelled,
            });
        }
        actions
    }

    /// Process a peer's `DirectAttachAck`, releasing ONLY that peer's FD copy
    /// and marking `provider_acked` once the provider acknowledges attachment.
    pub fn handle_attach_ack(&mut self, app: SessionId, key: DirectGrantKey) -> DirectAckRelease {
        let Some(rec) = self.grants.get_mut(&key) else {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        };
        let is_provider = rec.provider == app;
        let is_caller = rec.caller == app;
        if !is_provider && !is_caller {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        }
        if is_provider {
            rec.provider_acked = true;
        }
        let Some(unacked) = self.unacked_fds.get_mut(&key) else {
            return DirectAckRelease {
                release_provider_fd: false,
                release_caller_fd: false,
            };
        };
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
            .is_some_and(|(deadline, _)| *deadline <= now)
        {
            let Some((deadline, key)) = self.unacked_order.pop_first() else {
                break;
            };
            if let Some(unacked) = self.unacked_fds.get(&key)
                && unacked.deadline == deadline
                && unacked.deadline <= now
            {
                let u = self.unacked_fds.remove(&key).unwrap();
                if u.provider_unacked || u.caller_unacked {
                    expired.push(DirectExpiredFd {
                        key,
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
        peer_reason_code: DirectDetachCode,
    ) -> Result<Vec<DirectCoordAction>, DirectDetachAuthError> {
        let Some(rec) = self.grants.get(&key) else {
            return Ok(Vec::new());
        };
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
        emit_detach_notifications(&mut actions, rec.caller, rec.provider, Some(app), key, code);
        Ok(actions)
    }

    /// Revoke all grants matching `scope` in deterministic `(issuer_boot, grant_id)` order.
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
                .filter(|k| self.grants.contains_key(k))
                .map(|k| (k, None, code))
                .collect(),
            DirectRevokeScope::SessionDisconnect(app) => self
                .grants
                .values()
                .filter_map(|rec| {
                    if rec.caller == app && rec.provider != app {
                        Some((rec.key, Some(app), DirectDetachCode::Disconnected))
                    } else if rec.caller == app || rec.provider == app {
                        Some((rec.key, Some(app), DirectDetachCode::Cancelled))
                    } else {
                        None
                    }
                })
                .collect(),
            other => self
                .grants
                .values()
                .filter(|rec| matches_revoke_scope(rec, &other))
                .map(|rec| (rec.key, None, code))
                .collect(),
        };
        targets.sort_by_key(|(k, _, _)| *k);
        targets.dedup_by_key(|(k, _, _)| *k);
        targets
    }

    fn apply_revoke(
        &mut self,
        (key, exclude_app, detach_code): RevokeTarget,
        actions: &mut Vec<DirectCoordAction>,
    ) -> bool {
        let Some(rec) = self.grants.remove(&key) else {
            return false;
        };
        self.remove_unacked_fd(&key);
        actions.push(DirectCoordAction::DropEndpoints { key });
        emit_detach_notifications(
            actions,
            rec.caller,
            rec.provider,
            exclude_app,
            key,
            detach_code,
        );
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
            if !self.grants.contains_key(key) {
                return Err("dangling unacked_fd entry without grant");
            }
            if !self.unacked_order.contains(&(unacked.deadline, *key)) {
                return Err("unacked_fd missing from unacked_order");
            }
        }
        Ok(())
    }
}

fn matches_revoke_scope(rec: &DirectGrantRecord, scope: &DirectRevokeScope<'_>) -> bool {
    match scope {
        DirectRevokeScope::All => true,
        DirectRevokeScope::Grant(key) => rec.key == *key,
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
    code: DirectDetachCode,
) {
    if exclude_app != Some(caller) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: caller,
            key,
            code,
        });
    }
    if exclude_app != Some(provider) {
        actions.push(DirectCoordAction::NotifyDetach {
            target: provider,
            key,
            code,
        });
    }
}

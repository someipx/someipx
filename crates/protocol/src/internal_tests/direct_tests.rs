use super::*;
use crate::id::{DomainServiceKey, HandleId, SessionId};
use crate::time::{MonoDuration, MonoTime};
use std::collections::BTreeSet;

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
fn coordinator_one_to_one_token_and_subscription_grants_and_partial_delivery_rollback() {
    let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
    let svc = sample_service();
    let outcome = coord.propose_for_token(DirectProposalInput {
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
            DirectCandidate {
                member: DirectGrantMember::Event {
                    id: 0x8001,
                    subscription: HandleId(50),
                },
                policy_allowed: true,
            },
        ],
    });
    // Methods of one ServiceToken collapse into 1 dedicated grant; event subscription gets its own 1:1 grant.
    assert!(outcome.revocations.is_empty());
    assert_eq!(outcome.plans.len(), 2);
    assert_eq!(
        outcome.plans[0].scope,
        DirectGrantScope::Methods {
            methods: BTreeSet::from([1, 2]),
            fire_and_forget: BTreeSet::from([2]),
        }
    );
    assert_eq!(
        outcome.plans[1].scope,
        DirectGrantScope::Events {
            subscription: HandleId(50),
            events: BTreeSet::from([0x8001]),
        }
    );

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
        scope_valid: true,
    };
    let t0 = MonoTime::from_micros(1_000);
    let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);

    // Method grant commits with dedicated FDs, Provider delivered first.
    let d0 = coord.finish_attachment(
        outcome.plans[0].key,
        outcome.plans[0].generation,
        1,
        ok_recheck,
        DirectPairOutcome::Created,
        t0,
        hold,
    );
    assert_eq!(
        d0,
        DirectFinishDecision::Deliver {
            key: outcome.plans[0].key,
            generation: outcome.plans[0].generation,
            first_role: DirectPeerRole::Provider,
            second_role: DirectPeerRole::Caller,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 1);

    // Event grant commits with its own dedicated FDs, Caller (subscriber) delivered first.
    let d1 = coord.finish_attachment(
        outcome.plans[1].key,
        outcome.plans[1].generation,
        1,
        ok_recheck,
        DirectPairOutcome::Created,
        t0,
        hold,
    );
    assert_eq!(
        d1,
        DirectFinishDecision::Deliver {
            key: outcome.plans[1].key,
            generation: outcome.plans[1].generation,
            first_role: DirectPeerRole::Caller,
            second_role: DirectPeerRole::Provider,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 2);

    // Partial delivery failure on second peer rolls back event grant and notifies ONLY first peer,
    // leaving the method grant completely untouched.
    let rollback = coord.on_attach_delivery_failed(
        outcome.plans[1].key,
        outcome.plans[1].generation,
        Some(SessionId(2)),
    );
    assert_eq!(
        rollback,
        vec![
            DirectCoordAction::DropEndpoints {
                key: outcome.plans[1].key
            },
            DirectCoordAction::NotifyDetach {
                target: SessionId(2),
                key: outcome.plans[1].key,
                generation: outcome.plans[1].generation,
                code: DirectDetachCode::Cancelled,
            },
        ]
    );
    assert_eq!(coord.grant_count(), 1);
    assert!(coord.get(&outcome.plans[0].key).is_some());

    // Wrong-peer ACK does nothing; provider & caller ACKs release independently.
    assert_eq!(
        coord.handle_attach_ack(
            SessionId(99),
            outcome.plans[0].key,
            outcome.plans[0].generation
        ),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(
        coord.handle_attach_ack(
            SessionId(1),
            outcome.plans[0].key,
            outcome.plans[0].generation
        ),
        DirectAckRelease {
            release_provider_fd: true,
            release_caller_fd: false,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 1);
    assert_eq!(
        coord.handle_attach_ack(
            SessionId(2),
            outcome.plans[0].key,
            outcome.plans[0].generation
        ),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: true,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 0);
    assert!(coord.expire_unacked_fds(t0.saturating_add(hold)).is_empty());
    assert_eq!(coord.grant_count(), 1);
    coord.check_invariants().unwrap();
}

#[test]
fn provider_hard_revoke_always_overrides_peer_detach() {
    let mut prov = DirectProviderCore::new();
    let key = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 16,
    };
    prov.install_slot(16, key, BTreeSet::from([1, 2]));
    assert!(prov.close_peer_detached(16));
    // Peer detach allows FF drain until EOF, rejects RR.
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
    let _ = prov.fail_all(false);
    assert_eq!(
        prov.admit_request(16, 3, 2, true, Some(false), false, true),
        DirectProviderAdmit::Reject {
            return_code: someipx_wire::protocol::return_code::NOT_READY,
        }
    );
}

#[test]
fn direct_submit_local_close_preserves_outstanding_writes_and_fail_all_drains_all() {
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
        }),
    ));
    // Second install on the same 1:1 DirectSubmitCore is rejected.
    assert!(!submit.install_grant(8, None));
    submit.record_write_queued();
    submit.record_write_queued();
    assert!(
        submit
            .admit_call(101, key, 7, MonoTime::from_micros(500), false)
            .is_ok()
    );
    assert!(submit.admit_ack(201, 7).is_ok());
    assert!(!submit.is_empty());

    // Local close deactivates caller slot and drains pending RR calls while
    // preserving outstanding_writes so queued FF frames flush before socket close.
    let calls = submit.deactivate_caller_slot();
    assert_eq!(calls, vec![101]);
    assert_eq!(submit.outstanding_writes(), 2);
    assert!(submit.pending_calls.is_empty());
    submit.record_write_finished();
    assert_eq!(submit.outstanding_writes(), 1);
    submit.record_write_finished();
    assert_eq!(submit.outstanding_writes(), 0);

    let (drained_key, call_ids, ack_ids) = submit.fail_all();
    assert_eq!(drained_key, None);
    assert!(call_ids.is_empty());
    assert_eq!(ack_ids, vec![201]);
    assert!(submit.is_empty());
    assert_eq!(submit.pending_bytes(), 0);

    // Second `fail_all()` must observe zero remaining keys, calls, or ACKs.
    let (rem_key, rem_calls, rem_acks) = submit.fail_all();
    assert!(rem_key.is_none());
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
        scope_valid: true,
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
                .plans
                .into_iter()
                .next()
                .expect("slot available under max_grants=4");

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
            assert!(matches!(decision, DirectFinishDecision::Deliver { .. }));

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
                    let actions = coord.on_attach_delivery_failed(key, generation, Some(provider));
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
        let _ = coord.revoke_scope(DirectRevokeScope::All, DirectDetachCode::Cancelled);
        assert_eq!(coord.grant_count(), 0);
        assert_eq!(coord.unacked_order.len(), 0);
        coord.check_invariants().unwrap();
    }

    assert!(peak_active <= max_grants);
    assert!(peak_unacked <= max_grants);
    assert!(peak_order <= max_grants);
    assert!(total_expired > 0, "must exercise real >5s FD hold expiry");
}

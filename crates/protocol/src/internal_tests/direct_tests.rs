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

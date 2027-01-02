use super::*;

// ============================================================================
// 6. Direct Coordinator, Budget Boundaries, Soft-Drain, Hard Revoke & Field Setter
// ============================================================================

#[test]
fn direct_coordinator_lifecycle_budget_boundaries_soft_drain_and_field_setter_boundary() {
    let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
    let s = svc("ecu", 0x4000, 1);
    let make_input = |m_id: u16, ff: bool| DirectProposalInput {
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
        service: s.clone(),
        minor: 0,
        token_resource: res_ref(2, 10),
        provider_resource: res_ref(1, 20),
        candidates: vec![DirectCandidate {
            member: DirectGrantMember::Method {
                id: m_id,
                fire_and_forget: ff,
            },
            policy_allowed: true,
        }],
    };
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

    // 1. Propose then revoke while Planned -> zero NotifyDetach emitted!
    let p_rev = coord.propose_for_token(make_input(1, false));
    assert_eq!(p_rev.len(), 1);
    let (cnt, acts) = coord.revoke_scope(
        DirectRevokeScope::Grant {
            key: p_rev[0].key,
            generation: p_rev[0].generation,
        },
        DirectDetachCode::Cancelled,
        false,
    );
    assert_eq!(cnt, 1);
    assert!(
        !acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::NotifyDetach { .. }))
    );
    assert_eq!(
        coord.finish_attachment(
            p_rev[0].key,
            p_rev[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Created,
            t0,
            hold,
        ),
        DirectFinishDecision::Aborted
    );

    // 2. Socketpair creation failure -> Aborted without NotifyDetach.
    let p_fail = coord.propose_for_token(make_input(1, false));
    assert_eq!(
        coord.finish_attachment(
            p_fail[0].key,
            p_fail[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Failed,
            t0,
            hold,
        ),
        DirectFinishDecision::Aborted
    );
    assert_eq!(coord.grant_count(), 0);

    // 3. Active grant + duplicate/wrong-direction ACK + 5s FD hold expiry keeps grant active!
    let p_ok = coord.propose_for_token(make_input(1, false));
    let dec = coord.finish_attachment(
        p_ok[0].key,
        p_ok[0].generation,
        1,
        ok_recheck,
        DirectPairOutcome::Created,
        t0,
        hold,
    );
    assert!(matches!(
        dec,
        DirectFinishDecision::Deliver {
            send_fds: true,
            first_role: DirectPeerRole::Provider,
            second_role: DirectPeerRole::Caller,
            ..
        }
    ));
    assert_eq!(
        coord.handle_attach_ack(SessionId(99), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: true,
            release_caller_fd: false,
        }
    );
    // Duplicate provider ACK is a no-op; caller FD still held until 5s expiry!
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), p_ok[0].key, p_ok[0].generation),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(coord.unacked_fd_count(), 1);
    assert!(
        coord
            .expire_unacked_fds(MonoTime::from_micros(
                1_000 + DIRECT_ATTACH_FD_HOLD_MICROS - 1
            ))
            .is_empty()
    );
    let dropped =
        coord.expire_unacked_fds(MonoTime::from_micros(1_000 + DIRECT_ATTACH_FD_HOLD_MICROS));
    assert_eq!(
        dropped,
        vec![DirectExpiredFd {
            key: p_ok[0].key,
            generation: p_ok[0].generation,
            provider_unacked: false,
            caller_unacked: true,
        }]
    );
    assert_eq!(coord.unacked_fd_count(), 0);
    assert_eq!(
        coord.grant_count(),
        1,
        "FD hold expiry must NOT revoke active grant"
    );

    // 4. Trace soft-drain (`drain = true`) transitions Active -> Draining
    //    (preserving grant identity for subsequent hard revocation), emits
    //    ReleaseHeldFds + NotifyDetach { drain: true }, and can be overridden
    //    by a subsequent hard revocation (`drain = false`) emitting
    //    DropEndpoints + NotifyDetach { drain: false } to both peers!
    let (drained_cnt, drain_acts) = coord.revoke_scope(
        DirectRevokeScope::ServiceMethodsOnly { service_id: 0x4000 },
        DirectDetachCode::Cancelled,
        true,
    );
    assert_eq!(drained_cnt, 1);
    assert_eq!(coord.grant_count(), 0);
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 1);
    assert!(
        drain_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::ReleaseHeldFds { .. }))
    );
    assert!(
        drain_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::NotifyDetach { drain: true, .. }))
    );
    let (hard_cnt, hard_acts) = coord.revoke_scope(
        DirectRevokeScope::Grant {
            key: p_ok[0].key,
            generation: p_ok[0].generation,
        },
        DirectDetachCode::Cancelled,
        false,
    );
    assert_eq!(hard_cnt, 1);
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 0);
    assert!(
        hard_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::DropEndpoints { .. }))
    );
    assert_eq!(
        hard_acts
            .iter()
            .filter(|a| matches!(a, DirectCoordAction::NotifyDetach { drain: false, .. }))
            .count(),
        2
    );
    coord.check_invariants().unwrap();

    // 5. Soft-drain clean caller completion (`StaleHandle`) retires silently
    //    without emitting a racing hard detach to the provider.
    let p_clean = coord.propose_for_token(make_input(1, false));
    assert!(matches!(
        coord.finish_attachment(
            p_clean[0].key,
            p_clean[0].generation,
            1,
            ok_recheck,
            DirectPairOutcome::Created,
            t0,
            hold,
        ),
        DirectFinishDecision::Deliver { .. }
    ));
    let _ = coord.revoke_scope(
        DirectRevokeScope::ServiceMethodsOnly { service_id: 0x4000 },
        DirectDetachCode::Cancelled,
        true,
    );
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 1);
    let retire_acts = coord
        .handle_peer_detach(
            SessionId(2),
            p_clean[0].key,
            p_clean[0].generation,
            DirectDetachCode::StaleHandle,
        )
        .unwrap();
    assert_eq!(
        retire_acts,
        vec![DirectCoordAction::DropEndpoints {
            key: p_clean[0].key
        }]
    );
    assert_eq!(coord.iter().filter(|(_, g)| g.is_draining()).count(), 0);
    coord.check_invariants().unwrap();

    // Part B: DirectSubmitCore exact budget (-1 / == / +1), soft-drain vs new calls,
    //         per-generation queued writes, claimed-call termination authority
    //         (timeout, hard revoke, EOF-after-deadline), reserve-before-ACK,
    //         premature/lost ReplyAck, DetachedGrants capacity, and
    //         DirectProviderCore hard revoke overriding soft peer-detach drain!
    let mut sub = DirectSubmitCore::new(200, 100, 50);
    let gkey = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let gkey2 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 2,
    };
    assert!(sub.install_grant(
        1,
        Some(DirectCallerSlot {
            key: gkey,
            token_handle: HandleId(10),
            methods: BTreeSet::from([1, 2]),
            fire_and_forget: BTreeSet::from([2]),
            active: true,
            draining: false,
        }),
    ));
    assert!(sub.install_grant(
        2,
        Some(DirectCallerSlot {
            key: gkey2,
            token_handle: HandleId(10),
            methods: BTreeSet::from([3]),
            fire_and_forget: BTreeSet::new(),
            active: true,
            draining: false,
        }),
    ));
    // Exact budget contrast: 100 (<=200 OK), 200 (==200 OK), 300 (>200 Err)!
    assert!(
        sub.admit_call(1, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert!(
        sub.admit_call(2, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert_eq!(sub.pending_bytes(), 200);
    assert!(
        sub.admit_call(3, gkey, 1, MonoTime::from_micros(5_000), false)
            .is_err()
    );
    assert!(sub.mark_call_sent(1, 1));
    assert!(sub.mark_call_sent(2, 1));

    // Begin soft-drain: new uncommitted calls fall back to centralized; an in-progress
    // E2E call whose counter already advanced may still drain on the open socketpair,
    // while once the grant is detached/closed, E2E-prepared calls reject without replay.
    assert!(sub.begin_soft_drain(1));
    assert_eq!(
        sub.check_caller_route(1, gkey, 1, false),
        DirectRouteDecision::FallbackCentralized
    );
    assert_eq!(
        sub.check_caller_route(1, gkey, 1, true),
        DirectRouteDecision::Admit { is_ff: false }
    );
    assert_eq!(
        sub.check_caller_route(999, gkey, 1, true),
        DirectRouteDecision::RejectClosedAfterE2e
    );
    assert_eq!(sub.try_complete_soft_drain(1), None);

    // Sibling generation 2 queued write does NOT block generation 1 soft-drain once gen 1 finishes.
    sub.record_write_queued(2);

    assert_eq!(
        sub.claim_reply_waiter(1, 1),
        DirectClaimDecision::Claimed { key: gkey }
    );
    assert_eq!(
        sub.complete_claimed_reply(
            1,
            1,
            message_type::RESPONSE,
            return_code::OK,
            true,
            MonoTime::from_micros(1_000),
        ),
        DirectClaimedReplyDecision::BodyRejected {
            ack: DirectAckStatus::ResourceExhausted,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(1, 1, MonoTime::from_micros(1_000)),
        None
    );

    assert_eq!(
        sub.claim_reply_waiter(1, 2),
        DirectClaimDecision::Claimed { key: gkey }
    );
    assert_eq!(
        sub.complete_claimed_reply(
            1,
            2,
            message_type::ERROR,
            return_code::OK,
            false,
            MonoTime::from_micros(1_000),
        ),
        DirectClaimedReplyDecision::InvalidHeader {
            ack: DirectAckStatus::Rejected,
        }
    );
    assert_eq!(
        sub.try_complete_soft_drain(1),
        None,
        "in-flight reply guard still active"
    );
    assert_eq!(
        sub.abort_claimed_reply(1, 2, MonoTime::from_micros(1_000)),
        None
    );
    assert_eq!(sub.try_complete_soft_drain(1), Some((false, false)));
    sub.record_write_finished(2);
    assert_eq!(sub.pending_bytes(), 0);

    // Claimed-call termination authority:
    // (a) Timeout while claimed terminates immediately and subsequent body gets AlreadyTerminated.
    assert!(
        sub.admit_call(10, gkey2, 2, MonoTime::from_micros(5_000), true)
            .is_ok()
    );
    assert!(sub.mark_call_sent(10, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 10),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    assert_eq!(
        sub.expire_call(10, MonoTime::from_micros(5_000)),
        Some((2, E2eTimeoutEffect::StepNoNewDataOnce))
    );
    assert_eq!(
        sub.complete_claimed_reply(
            2,
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(5_500),
        ),
        DirectClaimedReplyDecision::AlreadyTerminated {
            ack: DirectAckStatus::StaleHandle,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 10, MonoTime::from_micros(5_500)),
        None
    );

    // (b) Mid-body EOF after deadline normalizes to Timeout (stepping E2E once).
    assert!(
        sub.admit_call(11, gkey2, 2, MonoTime::from_micros(6_000), true)
            .is_ok()
    );
    assert!(sub.mark_call_sent(11, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 11),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 11, MonoTime::from_micros(6_100)),
        Some((TerminalKind::Timeout, E2eTimeoutEffect::StepNoNewDataOnce))
    );

    // (c) Hard revocation while claimed terminates immediately and subsequent body gets StaleHandle.
    assert!(
        sub.admit_call(12, gkey2, 2, MonoTime::from_micros(9_000), false)
            .is_ok()
    );
    assert!(sub.mark_call_sent(12, 2));
    assert_eq!(
        sub.claim_reply_waiter(2, 12),
        DirectClaimDecision::Claimed { key: gkey2 }
    );
    let (empty_after_detach, detached_calls, _) = sub.detach_grant(2);
    assert!(empty_after_detach);
    assert_eq!(detached_calls, vec![12]);
    assert_eq!(
        sub.complete_claimed_reply(
            2,
            12,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(6_200),
        ),
        DirectClaimedReplyDecision::AlreadyTerminated {
            ack: DirectAckStatus::StaleHandle,
        }
    );
    assert_eq!(
        sub.abort_claimed_reply(2, 12, MonoTime::from_micros(6_200)),
        None
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Premature ReplyAck before mark_ack_sent -> PrematureAck, bytes released to 0.
    assert!(sub.admit_ack(50, 9).is_ok());
    assert_eq!(
        sub.on_reply_ack(9, 50, DirectAckStatus::Accepted),
        DirectReplyAckDecision::PrematureAck
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Provider soft peer-detach vs hard authority revoke overriding soft drain.
    let mut prov = DirectProviderCore::new();
    prov.install_slot(1, gkey, BTreeSet::from([1, 2]));
    assert!(prov.close_peer_detached(1));
    assert_eq!(
        prov.admit_request(1, 10, 2, true, Some(false), false, true),
        DirectProviderAdmit::Admit { key: gkey }
    );
    assert_eq!(
        prov.final_admit(1, gkey, 10, 2, true, false, true, true),
        DirectProviderFinalAdmit::Execute
    );
    // Hard authority revoke immediately blocks even queued FF execution!
    prov.detach_slot(1, true);
    assert_eq!(
        prov.final_admit(1, gkey, 10, 2, true, false, false, true),
        DirectProviderFinalAdmit::DropSilent
    );

    // DetachedGrants bounded capacity (4096).
    let mut dg = DetachedGrants::default();
    for g in 1..=(DETACHED_GRANTS_CAPACITY as u64 + 10) {
        dg.record(g);
    }
    assert_eq!(dg.len(), DETACHED_GRANTS_CAPACITY);
    assert!(dg.maybe_evicted(1));
    assert!(!dg.maybe_evicted(DETACHED_GRANTS_CAPACITY as u64 + 10));

    // Part C: Stage 3 Field Setter commit boundary (delayed success, unregister, temp offer loss, old session).
    let mut reg = ServiceRegistry::new(16);
    let mut actions = Vec::new();
    let mut removed = Vec::new();
    let empty_calls = BTreeSet::new();
    let empty_contracts = BTreeSet::new();
    let fs = svc("ecu", 0x5000, 1);
    let p1 = SessionId(1);
    let p2 = SessionId(2);
    let contract = DeclaredServiceContract {
        minor: 1,
        required_methods: BTreeSet::from([1]),
        required_fields: BTreeSet::from([FieldSpec {
            getter: Some(0x10),
            setter: Some(0x11),
            notifier: Some(0x8001),
        }]),
        has_ordinary_events: false,
        has_any_events: true,
    };
    let mut contract_p2 = contract.clone();
    contract_p2.required_methods.insert(2);
    reg.ensure_session(
        p1,
        SessionRole::Local,
        BTreeMap::from([(fs.clone(), contract)]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        p2,
        SessionRole::Local,
        BTreeMap::from([(fs.clone(), contract_p2)]),
        BTreeMap::new(),
    );
    reg.register_provide(
        HandleId(1),
        p1,
        fs.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(2),
        p1,
        RegistrationKind::Method {
            service: fs.clone(),
            method: 1,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(3),
        p1,
        RegistrationKind::Field {
            service: fs.clone(),
            field_id: 1,
            spec: FieldSpec {
                getter: Some(0x10),
                setter: Some(0x11),
                notifier: Some(0x8001),
            },
            initialized: true,
            has_e2e: false,
            active_setter: None,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    assert!(reg.local_available(&fs));

    // 1. Delayed Field Setter reply while offered -> CommitAndNotify.
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 101)
            .is_ok()
    );
    assert!(matches!(
        reg.complete_field_setter(HandleId(3), 101, p1, return_code::OK, false),
        FieldSetterCommit::CommitAndNotify {
            notifier: 0x8001,
            ..
        }
    ));

    // 2. Wrong responder session or timed-out setter reply -> DoNotCommit.
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 102)
            .is_ok()
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 102, p2, return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 103)
            .is_ok()
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 103, p1, return_code::OK, true),
        FieldSetterCommit::DoNotCommit
    );

    // 3. Temporary collaborative Offer loss (p2 joins Provide without registering method) -> CommitSilent!
    assert!(
        reg.resolve_method_target(&fs, 0x11, false, false, 104)
            .is_ok()
    );
    reg.register_provide(
        HandleId(4),
        p2,
        fs.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&fs));
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 104, p1, return_code::OK, false),
        FieldSetterCommit::CommitSilent
    );

    // 4. Late reply after Field unregister -> DoNotCommit!
    let _ = reg.release(
        p1,
        HandleId(3),
        &empty_calls,
        &empty_contracts,
        &mut actions,
    );
    assert_eq!(
        reg.complete_field_setter(HandleId(3), 104, p1, return_code::OK, false),
        FieldSetterCommit::DoNotCommit
    );

    // 5. SDK-side SessionBindingId isolation across disconnect/reconnect with identical numeric HandleId.
    let mut tracker = ProviderFieldTracker::new();
    let fkey = ProviderFieldKey {
        service: fs.service,
        getter: Some(0x10),
        setter: Some(0x11),
        notifier: Some(0x8001),
    };
    let (reg_id, bind1) = tracker.register(fkey, HandleId(3), true);
    let old_tok = tracker
        .begin_commit(fkey, reg_id, bind1, HandleId(3))
        .unwrap();
    let _ = tracker.detach_handle(fkey, reg_id).unwrap();
    let bind2 = tracker.rebind_handle(fkey, reg_id, HandleId(3)).unwrap();
    assert_ne!(bind1, bind2);
    assert!(
        !tracker.should_emit_setter_update(old_tok),
        "old SDK session setter reply must never commit after reconnect"
    );
}

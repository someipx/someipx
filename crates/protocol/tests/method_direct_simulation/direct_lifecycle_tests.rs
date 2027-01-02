use super::*;

// ============================================================================
// 6. Direct Coordinator, Budget Boundaries, Revocation & Field Setter
// ============================================================================

#[test]
fn direct_coordinator_lifecycle_budget_boundaries_revocation_and_field_setter_boundary() {
    let mut coord = DirectGrantCoordinator::new(0, 4, DEFAULT_MAX_DIRECT_GRANTS);
    let s = svc("ecu", 0x4000, 1);
    let make_input = |m_id: u16, ff: bool| DirectProposalInput {
        issuer_boot: 1,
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
    let t0 = MonoTime::from_micros(1_000);
    let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);

    // 1. Socketpair creation failure -> on_attach_delivery_failed(key, None) rolls back
    //    without emitting NotifyDetach.
    let fail_issued = coord
        .propose_for_token(make_input(1, false), t0, hold)
        .issued;
    assert_eq!(fail_issued.len(), 1);
    let fail_acts = coord.on_attach_delivery_failed(fail_issued[0].key, None);
    assert_eq!(
        fail_acts,
        vec![DirectCoordAction::DropEndpoints {
            key: fail_issued[0].key
        }]
    );
    assert_eq!(coord.grant_count(), 0);
    assert_eq!(coord.unacked_fd_count(), 0);

    // 2. Active grant + duplicate/wrong-direction ACK + 5s FD hold expiry keeps grant active!
    let ok_issued = coord
        .propose_for_token(make_input(1, false), t0, hold)
        .issued;
    assert_eq!(ok_issued.len(), 1);
    assert_eq!(ok_issued[0].first_role, DirectPeerRole::Provider);
    assert_eq!(ok_issued[0].second_role, DirectPeerRole::Caller);
    assert_eq!(
        coord.handle_attach_ack(SessionId(99), ok_issued[0].key),
        DirectAckRelease {
            release_provider_fd: false,
            release_caller_fd: false,
        }
    );
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), ok_issued[0].key),
        DirectAckRelease {
            release_provider_fd: true,
            release_caller_fd: false,
        }
    );
    // Duplicate provider ACK is a no-op; caller FD still held until 5s expiry!
    assert_eq!(
        coord.handle_attach_ack(SessionId(1), ok_issued[0].key),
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
            key: ok_issued[0].key,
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

    // 3. Trace revocation (`ServiceMethodsOnly`) directly revokes Active -> removed,
    //    emitting DropEndpoints + NotifyDetach to both peers!
    let (revoked_cnt, revoke_acts) = coord.revoke_scope(
        DirectRevokeScope::ServiceMethodsOnly { service_id: 0x4000 },
        DirectDetachCode::Cancelled,
    );
    assert_eq!(revoked_cnt, 1);
    assert_eq!(coord.grant_count(), 0);
    assert!(
        revoke_acts
            .iter()
            .any(|a| matches!(a, DirectCoordAction::DropEndpoints { .. }))
    );
    assert_eq!(
        revoke_acts
            .iter()
            .filter(|a| matches!(a, DirectCoordAction::NotifyDetach { .. }))
            .count(),
        2
    );
    coord.check_invariants().unwrap();

    // Part B: DirectSubmitCore exact budget (-1 / == / +1), early reply before send (`PR-029`),
    //         single-lock reply resolution (`PR-030` deadline, body rejection, invalid header),
    //         and DirectProviderCore hard revoke overriding peer detach!
    let mut sub = DirectSubmitCore::new(200, 100);
    let gkey = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let wrong_key = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 999,
    };
    assert!(sub.install_grant(
        gkey,
        Some(DirectCallerSlot {
            key: gkey,
            token_handle: HandleId(10),
            methods: BTreeSet::from([1, 2]),
            fire_and_forget: BTreeSet::from([2]),
            active: true,
        }),
    ));
    // Exact budget contrast: 100 (<=200 OK), 200 (==200 OK), 300 (>200 Err)!
    assert!(
        sub.admit_call(1, gkey, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert!(
        sub.admit_call(2, gkey, MonoTime::from_micros(5_000), false)
            .is_ok()
    );
    assert_eq!(sub.pending_bytes(), 200);
    assert!(
        sub.admit_call(3, gkey, MonoTime::from_micros(5_000), false)
            .is_err()
    );

    // Early reply before mark_call_sent leaves waiter intact (`PR-029`).
    assert_eq!(
        sub.resolve_reply(
            1,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(1_000),
        ),
        DirectReplyDecision::Early
    );
    assert_eq!(sub.pending_bytes(), 200);

    assert!(sub.mark_call_sent(1));
    assert!(sub.mark_call_sent(2));

    // Wrong grant key rejects after E2E prepare, falls back before E2E prepare.
    assert_eq!(
        sub.check_caller_route(wrong_key, 1, false),
        DirectRouteDecision::FallbackCentralized
    );
    assert_eq!(
        sub.check_caller_route(wrong_key, 1, true),
        DirectRouteDecision::RejectClosedAfterE2e
    );

    assert_eq!(
        sub.resolve_reply(
            1,
            message_type::RESPONSE,
            return_code::OK,
            true,
            MonoTime::from_micros(1_000),
        ),
        DirectReplyDecision::BodyRejected
    );
    assert_eq!(
        sub.resolve_reply(
            2,
            message_type::ERROR,
            return_code::OK,
            false,
            MonoTime::from_micros(1_000),
        ),
        DirectReplyDecision::InvalidHeader
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Deadline expiry (`now >= deadline`) wins over late reply and steps E2E once.
    assert!(
        sub.admit_call(10, gkey, MonoTime::from_micros(5_000), true)
            .is_ok()
    );
    assert!(sub.mark_call_sent(10));
    assert_eq!(
        sub.resolve_reply(
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(5_000),
        ),
        DirectReplyDecision::Expired {
            e2e_effect: E2eTimeoutEffect::StepNoNewDataOnce,
        }
    );
    assert_eq!(
        sub.resolve_reply(
            10,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(5_500),
        ),
        DirectReplyDecision::Missing
    );

    // Hard revocation (`fail_all`) terminates pending calls and subsequent reply gets Missing.
    assert!(
        sub.admit_call(12, gkey, MonoTime::from_micros(9_000), false)
            .is_ok()
    );
    assert!(sub.mark_call_sent(12));
    let (drained_key, detached_calls) = sub.fail_all();
    assert_eq!(drained_key, Some(gkey));
    assert_eq!(detached_calls, vec![12]);
    assert_eq!(
        sub.resolve_reply(
            12,
            message_type::RESPONSE,
            return_code::OK,
            false,
            MonoTime::from_micros(6_200),
        ),
        DirectReplyDecision::Missing
    );
    assert_eq!(sub.pending_bytes(), 0);

    // Provider peer-detach vs hard authority revoke overriding FF drain.
    let mut prov = DirectProviderCore::new();
    prov.install_slot(gkey, BTreeSet::from([1, 2]));
    assert!(prov.close_peer_detached());
    assert_eq!(
        prov.admit_request(10, 2, true, Some(false), false, true),
        DirectProviderAdmit::Admit { key: gkey }
    );
    assert_eq!(
        prov.final_admit(gkey, 10, 2, true, false, true, true),
        DirectProviderFinalAdmit::Execute
    );
    // Hard authority revoke immediately blocks even queued FF execution!
    let _ = prov.fail_all(false);
    assert_eq!(
        prov.final_admit(gkey, 10, 2, true, false, false, true),
        DirectProviderFinalAdmit::DropSilent
    );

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

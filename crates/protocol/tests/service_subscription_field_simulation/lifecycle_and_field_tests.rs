use super::*;

#[test]
fn cooperative_offer_lifecycle_scene_a_vs_scene_b_and_cross_domain_isolation() {
    let mut reg = ServiceRegistry::new(64);
    let empty_calls = BTreeSet::new();
    let empty_contracts = BTreeSet::new();
    let mut removed_handles = Vec::new();
    let mut actions = Vec::new();

    let s_a = svc("dom-a", 0x1000, 1);
    let s_b = svc("dom-b", 0x1000, 1);
    let contract_a = DeclaredServiceContract {
        minor: 2,
        required_methods: BTreeSet::from([1, 2]),
        required_fields: BTreeSet::from([FieldSpec {
            getter: Some(0x10),
            setter: Some(0x11),
            notifier: Some(0x8001),
        }]),
        has_ordinary_events: false,
        has_any_events: true,
    };
    let contract_b = DeclaredServiceContract {
        minor: 1,
        required_methods: BTreeSet::from([1]),
        required_fields: BTreeSet::new(),
        has_ordinary_events: false,
        has_any_events: false,
    };

    let p1 = SessionId(1);
    let p2 = SessionId(2);
    let p3 = SessionId(3);
    let proxy = SessionId(4);
    let consumer = SessionId(5);
    let dom_b_provider = SessionId(6);

    reg.ensure_session(
        p1,
        SessionRole::Local,
        BTreeMap::from([(s_a.clone(), contract_a.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        p2,
        SessionRole::Local,
        BTreeMap::from([(s_a.clone(), contract_a.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        p3,
        SessionRole::Local,
        BTreeMap::from([(s_a.clone(), contract_a.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        dom_b_provider,
        SessionRole::Local,
        BTreeMap::from([(s_b.clone(), contract_b.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        consumer,
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );

    // Provide may precede capability registration, but offer stays incomplete until
    // all declared methods and field initial values are ready.
    reg.register_provide(
        HandleId(10),
        p1,
        s_a.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&s_a));
    assert_eq!(reg.local_offer_period(&s_a), None);

    // Register method 1 on p1; duplicate method 1 on p2 must fail cleanly without polluting state.
    reg.register(
        HandleId(11),
        p1,
        RegistrationKind::Method {
            service: s_a.clone(),
            method: 1,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    assert_eq!(
        reg.register(
            HandleId(12),
            p2,
            RegistrationKind::Method {
                service: s_a.clone(),
                method: 1,
            },
            &empty_calls,
            &empty_contracts,
            &mut actions,
        ),
        Err(ServiceError::MethodConflict)
    );
    assert!(reg.registration(HandleId(12)).is_none());

    // Remote proxy cannot complete a local cooperative offer.
    reg.register(
        HandleId(13),
        consumer,
        RegistrationKind::Use(s_a.clone()),
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    let interest = reg.used_service_period(&s_a, false).unwrap();
    reg.ensure_session(
        proxy,
        SessionRole::RemoteProxy {
            service: s_a.clone(),
            period: interest,
        },
        BTreeMap::from([(s_a.clone(), contract_a.clone())]),
        BTreeMap::new(),
    );
    reg.register_provide(
        HandleId(14),
        proxy,
        s_a.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&s_a));

    // p2 provides method 2 and field (initially uninitialized -> still incomplete).
    reg.register_provide(
        HandleId(20),
        p2,
        s_a.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(21),
        p2,
        RegistrationKind::Method {
            service: s_a.clone(),
            method: 2,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(22),
        p2,
        RegistrationKind::Field {
            service: s_a.clone(),
            field_id: 1,
            spec: FieldSpec {
                getter: Some(0x10),
                setter: Some(0x11),
                notifier: Some(0x8001),
            },
            initialized: false,
            has_e2e: false,
            active_setter: None,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&s_a));

    // Initializing the field completes the cooperative offer!
    let update = reg
        .commit_field_update(p2, HandleId(22), true, &mut actions)
        .unwrap();
    assert!(update.became_initialized);
    assert!(reg.local_available(&s_a));
    let offer_p1 = reg.local_offer_period(&s_a).unwrap();
    let inc_1 = reg.service_incarnation(&s_a).unwrap();

    // Also provide an unrelated service on dom-b to verify cross-domain isolation.
    reg.register(
        HandleId(30),
        dom_b_provider,
        RegistrationKind::Method {
            service: s_b.clone(),
            method: 1,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    reg.register_provide(
        HandleId(31),
        dom_b_provider,
        s_b.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    let dom_b_offer = reg.local_offer_period(&s_b).unwrap();

    // Extra cooperative member p3 joins and exits -> offer period and incarnation stay unchanged.
    reg.register_provide(
        HandleId(25),
        p3,
        s_a.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    let _ = reg
        .release(
            p3,
            HandleId(25),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
    assert_eq!(reg.local_offer_period(&s_a), Some(offer_p1));
    assert_eq!(reg.service_incarnation(&s_a), Some(inc_1));

    // Scene B: Start a deferred Setter on p2 (HandleId(22)), then p1 withdraws Provide (HandleId(10)).
    // Cooperative offer temporarily disappears, but p2's Field registration is STILL valid!
    let setter_start = reg
        .resolve_method_target(&s_a, 0x11, false, false, 777)
        .unwrap();
    assert!(matches!(
        setter_start,
        someipx_protocol::service::MethodTargetDecision::FieldSetter(s) if s.field_handle == HandleId(22)
    ));
    let _ = reg
        .release(
            p1,
            HandleId(10),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
    assert!(!reg.local_available(&s_a));
    assert_eq!(reg.local_offer_period(&s_a), None);
    // Setter completion during incomplete cooperative offer MUST return CommitSilent (NOT DoNotCommit!).
    let commit_scene_b = reg.complete_field_setter(HandleId(22), 777, p2, 0, false);
    assert_eq!(commit_scene_b, FieldSetterCommit::CommitSilent);

    // p1 re-provides -> new LocalOfferPeriod, same ServiceIncarnation (p2 stayed alive!).
    reg.register_provide(
        HandleId(15),
        p1,
        s_a.clone(),
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    )
    .unwrap();
    let offer_p2 = reg.local_offer_period(&s_a).unwrap();
    assert_ne!(offer_p2, offer_p1);
    assert_eq!(reg.service_incarnation(&s_a), Some(inc_1));

    // Scene A: Start a Setter on HandleId(22), then p2 unregisters & re-registers Field on HandleId(29).
    // Stale completion for HandleId(22) MUST return DoNotCommit and NEVER touch HandleId(29).
    let _ = reg
        .resolve_method_target(&s_a, 0x11, false, false, 888)
        .unwrap();
    let _ = reg
        .release(
            p2,
            HandleId(22),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
    reg.register(
        HandleId(29),
        p2,
        RegistrationKind::Field {
            service: s_a.clone(),
            field_id: 1,
            spec: FieldSpec {
                getter: Some(0x10),
                setter: Some(0x11),
                notifier: Some(0x8001),
            },
            initialized: false,
            has_e2e: false,
            active_setter: None,
        },
        &empty_calls,
        &empty_contracts,
        &mut actions,
    )
    .unwrap();
    let commit_scene_a = reg.complete_field_setter(HandleId(22), 888, p2, 0, false);
    assert_eq!(commit_scene_a, FieldSetterCommit::DoNotCommit);
    assert!(
        !reg.local_available(&s_a),
        "new uninitialized field must not be polluted by stale setter"
    );

    // Forgetting dom-a must leave dom-b completely unaffected.
    removed_handles.clear();
    actions.clear();
    reg.forget_domain(
        "dom-a",
        &empty_calls,
        &empty_contracts,
        &mut removed_handles,
        &mut actions,
    );
    assert_eq!(reg.local_offer_period(&s_b), Some(dom_b_offer));
    assert!(reg.local_available(&s_b));
}

#[test]
fn deterministic_batch_token_revocation_order_across_all_paths() {
    let empty_calls = BTreeSet::new();
    let empty_contracts = BTreeSet::new();
    let s = svc("local", 0x1234, 1);

    // Run all 4 revocation triggers: explicit release, last provider withdrawal,
    // provider disconnect, and domain forget — verifying exact ascending HandleId
    // Closed order and zero cross-token contamination.
    for mode in 0..4u8 {
        let mut reg = ServiceRegistry::new(64);
        let mut removed_handles = Vec::new();
        let mut actions = Vec::new();
        let provider = SessionId(1);
        let consumer = SessionId(2);
        let bystander = SessionId(3);
        for sid in [provider, consumer, bystander] {
            reg.ensure_session(sid, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        }
        reg.register(
            HandleId(10),
            provider,
            RegistrationKind::Event {
                service: s.clone(),
                event: 0x8001,
            },
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(11),
            provider,
            RegistrationKind::Event {
                service: s.clone(),
                event: 0x8002,
            },
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.register(
            HandleId(12),
            provider,
            RegistrationKind::Event {
                service: s.clone(),
                event: 0x8003,
            },
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.register_provide(
            HandleId(13),
            provider,
            s.clone(),
            &empty_calls,
            &empty_contracts,
            &mut removed_handles,
            &mut actions,
        )
        .unwrap();

        // Acquire tokens and child subscriptions in non-trivial handle order.
        let t1 = HandleId(100);
        let t2 = HandleId(101);
        let t_other = HandleId(102);
        reg.acquire_service_token(
            t1,
            consumer,
            s.clone(),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.acquire_service_token(
            t2,
            consumer,
            s.clone(),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.acquire_service_token(
            t_other,
            bystander,
            s.clone(),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();

        // Deliberately assign child handles in descending insertion order to verify
        // canonical ascending output order regardless of insertion order.
        for (h, ev) in [
            (HandleId(230), 0x8003),
            (HandleId(210), 0x8001),
            (HandleId(220), 0x8002),
        ] {
            reg.register_subscription(
                h,
                consumer,
                s.clone(),
                BTreeSet::from([ev]),
                BTreeSet::new(),
                Some(t1),
                &empty_calls,
                &empty_contracts,
                &mut actions,
            )
            .unwrap();
        }
        reg.register_subscription(
            HandleId(240),
            consumer,
            s.clone(),
            BTreeSet::from([0x8001]),
            BTreeSet::new(),
            Some(t2),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();
        reg.register_subscription(
            HandleId(250),
            bystander,
            s.clone(),
            BTreeSet::from([0x8002]),
            BTreeSet::new(),
            Some(t_other),
            &empty_calls,
            &empty_contracts,
            &mut actions,
        )
        .unwrap();

        actions.clear();
        match mode {
            0 => {
                // Explicit release of t1 only -> closes [210, 220, 230] in exact ascending order;
                // t2 (240) and t_other (250) stay alive!
                reg.release(consumer, t1, &empty_calls, &empty_contracts, &mut actions)
                    .unwrap();
                let closed: Vec<u64> = actions
                    .iter()
                    .filter_map(|a| match a {
                        ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(closed, vec![210, 220, 230]);
                assert!(reg.validate_access_token(consumer, t2).is_ok());
                assert!(reg.validate_access_token(bystander, t_other).is_ok());
            }
            1 => {
                // Last provider withdraws -> invalidates t1, t2, t_other in ascending token order
                // and closes children [210, 220, 230, 240, 250] in exact deterministic order!
                reg.release(
                    provider,
                    HandleId(13),
                    &empty_calls,
                    &empty_contracts,
                    &mut actions,
                )
                .unwrap();
                let closed: Vec<u64> = actions
                    .iter()
                    .filter_map(|a| match a {
                        ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(closed, vec![210, 220, 230, 240, 250]);
                // Re-providing MUST NOT resurrect invalidated tokens!
                reg.register_provide(
                    HandleId(14),
                    provider,
                    s.clone(),
                    &empty_calls,
                    &empty_contracts,
                    &mut removed_handles,
                    &mut actions,
                )
                .unwrap();
                assert!(reg.validate_access_token(consumer, t1).is_err());
                assert!(reg.validate_access_token(consumer, t2).is_err());
                assert!(reg.validate_access_token(bystander, t_other).is_err());
            }
            2 => {
                // Provider disconnects -> deterministic [210, 220, 230, 240, 250].
                let _ =
                    reg.disconnect_session(provider, &empty_calls, &empty_contracts, &mut actions);
                let closed: Vec<u64> = actions
                    .iter()
                    .filter_map(|a| match a {
                        ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(closed, vec![210, 220, 230, 240, 250]);
            }
            3 => {
                // Domain forgotten -> deterministic [210, 220, 230, 240, 250].
                removed_handles.clear();
                reg.forget_domain(
                    "local",
                    &empty_calls,
                    &empty_contracts,
                    &mut removed_handles,
                    &mut actions,
                );
                let closed: Vec<u64> = actions
                    .iter()
                    .filter_map(|a| match a {
                        ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(closed, vec![210, 220, 230, 240, 250]);
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn shared_subscription_ledger_and_provider_initial_invariants() {
    let members = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Tcp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8003,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([2]),
            is_field_notifier: true,
        },
    ];

    // Selecting 0x8001 must NOT recursively pull in group 2 via 0x8002, yet keeps TCP for group 1.
    let plan = selected_groups_and_transports(&members, &BTreeSet::from([0x8001]));
    assert_eq!(plan.len(), 1);
    assert_eq!(
        plan[&1],
        BTreeSet::from([ProviderTransport::Udp, ProviderTransport::Tcp])
    );
    let (tcp_ev, tcp_grps) =
        select_transport_events(&members, &BTreeSet::from([0x8001]), ProviderTransport::Tcp);
    assert_eq!(tcp_grps, BTreeSet::from([1]));
    assert_eq!(tcp_ev, BTreeSet::from([0x8002]));

    // Static cache capacity overflow & recovery.
    let mut static_ledger = ConsumerGroupLedger::new(
        RemoteInterestPeriod(1),
        SubscriptionPeriod(1),
        true,
        8 * 1024 * 1024,
    );
    let c1 = HandleId(1);
    let c2 = HandleId(2);
    let mut actions = Vec::new();
    static_ledger.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001, 0x8002, 0x8003]),
        &BTreeSet::from([1, 2]),
        &BTreeMap::new(),
        &BTreeSet::from([c1]),
        &mut actions,
    );
    static_ledger.reconcile_static(
        &members,
        BTreeSet::from([1, 2]),
        &BTreeMap::from([(c1, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    // Fill static cache with 0x8002, then overflow with oversized 0x8003.
    actions.clear();
    static_ledger.on_notification(
        MonoTime::ZERO,
        &members[1],
        STATIC_FIELD_CACHE_BYTES - STATIC_FIELD_CACHE_ENTRY_BYTES,
        &BTreeMap::from([(c1, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    assert!(static_ledger.cached_field_ids().contains(&0x8002));
    actions.clear();
    static_ledger.on_notification(
        MonoTime::ZERO,
        &members[2],
        1024,
        &BTreeMap::from([(c1, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    assert!(static_ledger.uncached_fields().contains(&0x8003));
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, ConsumerAction::FieldCacheExhausted { event_id: 0x8003 }))
    );

    // New consumer c2 asking for uncached 0x8003 must be Rejected and tracked in missing_initials.
    actions.clear();
    static_ledger.project_consumers(
        &members,
        &BTreeMap::from([(c1, vec![0x8002, 0x8003]), (c2, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    assert!(static_ledger.missing_initials().contains_key(&c2));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Rejected,
            recipients: Some(r),
            ..
        } if r.contains(&c2)
    )));

    // Replacing 0x8002 with a smaller sample frees space, then fresh 0x8003 restores c2!
    actions.clear();
    static_ledger.on_notification(
        MonoTime::from_micros(10_000),
        &members[1],
        16,
        &BTreeMap::from([(c1, vec![0x8002, 0x8003]), (c2, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    actions.clear();
    static_ledger.on_notification(
        MonoTime::from_micros(20_000),
        &members[2],
        16,
        &BTreeMap::from([(c1, vec![0x8002, 0x8003]), (c2, vec![0x8002, 0x8003])]),
        &mut actions,
    );
    assert!(!static_ledger.missing_initials().contains_key(&c2));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            recipients: Some(r),
            ..
        } if r.contains(&c2)
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::DeliverCachedField {
            event_id: 0x8002,
            recipients,
        } if recipients.contains(&c2)
    )));

    // ProviderInitialTracker: cancel_peer_group cleans pending retries immediately.
    let mut provider_tracker = ProviderInitialTracker::new();
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30500);
    let reg = ProviderRegistration::with_generation(wire_key(0x1000, 1), 1, peer, 0, 1);
    assert_eq!(
        provider_tracker.take_dynamic_plan(wire_key(0x1000, 1), reg, &[0x8002, 0x8003], false),
        vec![0x8002, 0x8003]
    );
    assert!(provider_tracker.record_dynamic_failures(
        wire_key(0x1000, 1),
        reg,
        BTreeSet::from([0x8003]),
    ));
    provider_tracker.cancel_peer_group(wire_key(0x1000, 1), 1, peer);
    assert_eq!(provider_tracker.pending_dynamic_count(), 0);
}

#[test]
fn provider_field_tracker_isolates_reregistration_reconnect_and_out_of_order_acks() {
    let mut tracker = ProviderFieldTracker::new();
    let key = ProviderFieldKey {
        service: wire_key(0x2000, 1),
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
    };
    let (r1, b1) = tracker.register(key, HandleId(10), true);
    let t_old = tracker.begin_commit(key, r1, b1, HandleId(10)).unwrap();
    let t_new = tracker.begin_commit(key, r1, b1, HandleId(10)).unwrap();
    assert!(tracker.record_submitted(t_new));
    // Superseded setter must not emit UpdateField.
    assert!(!tracker.should_emit_setter_update(t_old));
    assert!(tracker.should_emit_setter_update(t_new));
    // Out-of-order and duplicate acks must not regress confirmed seq.
    assert!(tracker.try_confirm(t_new));
    assert!(!tracker.try_confirm(t_new));
    assert!(!tracker.try_confirm(t_old));

    // Disconnect + reconnect with the EXACT SAME numeric HandleId(10):
    // SessionBindingId advances so pre_reconnect is rejected despite handle reuse!
    let pre_reconnect = tracker.begin_commit(key, r1, b1, HandleId(10)).unwrap();
    assert!(tracker.record_submitted(pre_reconnect));
    let _detached = tracker.detach_handle(key, r1).unwrap();
    let b2 = tracker.rebind_handle(key, r1, HandleId(10)).unwrap();
    assert_ne!(b1, b2);
    assert!(!tracker.should_emit_setter_update(pre_reconnect));
    assert!(!tracker.try_confirm(pre_reconnect));
    assert!(tracker.begin_commit(key, r1, b1, HandleId(10)).is_none());

    // Unregister + re-register allocates r2 != r1 and rejects all r1 tokens even on forged handles.
    assert!(tracker.unregister(key));
    let (r2, b3) = tracker.register(key, HandleId(30), false);
    assert_ne!(r1, r2);
    assert_ne!(b2, b3);
    assert!(!tracker.has_confirmed_value(key));
    let forged = FieldCommitToken {
        key,
        registration_id: r1,
        binding_id: b3,
        daemon_handle: HandleId(30),
        seq: tracker.next_seq(),
    };
    assert!(!tracker.should_emit_setter_update(forged));
    assert!(!tracker.try_confirm(forged));
}

#[test]
fn network_offer_tracker_separates_local_completeness_from_endpoint_readiness() {
    let mut reg = ServiceRegistry::new(32);
    let mut tracker = NetworkOfferTracker::new();
    let s = svc("dom-a", 0x4000, 1);
    let p = SessionId(1);
    let c = DeclaredServiceContract {
        minor: 1,
        required_methods: BTreeSet::from([1]),
        required_fields: BTreeSet::new(),
        has_ordinary_events: true,
        has_any_events: true,
    };
    reg.ensure_session(
        p,
        SessionRole::Local,
        BTreeMap::from([(s.clone(), c)]),
        BTreeMap::new(),
    );
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut removed = Vec::new();
    reg.register(
        HandleId(1),
        p,
        RegistrationKind::Method {
            service: s.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_provide(
        HandleId(2),
        p,
        s.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    let local_p1 = reg.local_offer_period(&s).unwrap();
    let offer_spec = NetworkOfferSpec {
        minor: 1,
        ttl_seconds: 10,
        udp_port: Some(30500),
        tcp_port: None,
        groups: BTreeSet::from([1]),
        event_transports: BTreeMap::from([(0x8001, (ProviderTransport::Udp, BTreeSet::from([1])))]),
        field_notifiers: BTreeSet::new(),
        multicast_groups: Vec::new(),
        offer_timing: NetworkOfferTimingSpec {
            initial_delay_min_ms: 0,
            initial_delay_max_ms: 0,
            repetition_base_ms: 0,
            repetitions: 0,
            cyclic_offer_ms: 100,
            request_response_min_ms: 0,
            request_response_max_ms: 0,
        },
    };
    let wk = s.service;
    let mut desired = BTreeMap::from([(
        wk,
        DesiredNetworkOffer {
            local_offer_period: local_p1,
            spec: offer_spec.clone(),
            udp_ready: false,
        },
    )]);
    // Local capability complete, but UDP endpoint not ready -> no network Offer yet,
    // while LocalOfferPeriod remains intact.
    assert!(tracker.plan(true, &desired).is_empty());
    assert_eq!(reg.local_offer_period(&s), Some(local_p1));

    // Endpoint becomes ready -> Offer emitted and committed.
    desired.get_mut(&wk).unwrap().udp_ready = true;
    assert_eq!(
        tracker.plan(true, &desired),
        vec![NetworkOfferAction::Offer {
            key: wk,
            local_offer_period: local_p1,
        }]
    );
    tracker.commit_offer_accepted(wk, local_p1, offer_spec.clone());

    // Transient endpoint drop -> Withdraw network Offer without cutting LocalOfferPeriod.
    desired.get_mut(&wk).unwrap().udp_ready = false;
    assert_eq!(
        tracker.plan(true, &desired),
        vec![NetworkOfferAction::Withdraw(wk)]
    );
    assert!(tracker.commit_withdraw_accepted(wk));
    assert_eq!(reg.local_offer_period(&s), Some(local_p1));
}

use super::*;

/// Deterministic seeded simulation exercising ServiceRegistry, ConsumerGroupLedger,
/// ProviderInitialTracker, and ProviderFieldTracker together under randomized churn.
/// Returns a deterministic digest of every emitted action and state invariant.
fn run_stage3_seeded_simulation(seed: u64, steps: usize) -> Vec<String> {
    let mut prng = Prng::new(seed);
    let mut clock = VirtualClock::new();
    let mut reg = ServiceRegistry::new(16);
    let mut field_tracker = ProviderFieldTracker::new();
    let mut initial_tracker = ProviderInitialTracker::new();
    let mut consumer_ledger: Option<ConsumerGroupLedger> = None;

    let domains = ["dom-0", "dom-1"];
    let services = [svc("dom-0", 0x3000, 1), svc("dom-1", 0x3001, 1)];
    let sessions = [SessionId(1), SessionId(2), SessionId(3), SessionId(4)];
    let event_groups = BTreeMap::from([
        (
            services[0].clone(),
            BTreeMap::from([
                (0x8001, BTreeSet::from([1])),
                (0x8002, BTreeSet::from([1, 2])),
            ]),
        ),
        (
            services[1].clone(),
            BTreeMap::from([
                (0x8001, BTreeSet::from([1])),
                (0x8002, BTreeSet::from([1, 2])),
            ]),
        ),
    ]);
    for &sid in &sessions {
        reg.ensure_session(
            sid,
            SessionRole::Local,
            BTreeMap::new(),
            event_groups.clone(),
        );
    }

    let members = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Tcp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
    ];
    let field_key = ProviderFieldKey {
        service: wire_key(0x3000, 1),
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
    };

    let empty_calls = BTreeSet::new();
    let empty_contracts = BTreeSet::new();
    let mut next_handle: u64 = 1;
    let mut live_handles: BTreeMap<HandleId, SessionId> = BTreeMap::new();
    let mut live_tokens: BTreeMap<HandleId, SessionId> = BTreeMap::new();
    let mut field_reg_tokens: Vec<FieldCommitToken> = Vec::new();
    let mut trace = Vec::new();

    for step in 0..steps {
        clock.advance(MonoDuration::from_micros(5_000));
        let now = clock.now();
        let op = prng.next_u64() % 14;
        let sid = sessions[(prng.next_u64() as usize) % sessions.len()];
        let service = services[(prng.next_u64() as usize) % services.len()].clone();
        let mut removed_handles = Vec::new();
        let mut actions = Vec::new();

        match op {
            0 => {
                // Provide
                let h = HandleId(next_handle);
                next_handle += 1;
                if reg
                    .register_provide(
                        h,
                        sid,
                        service.clone(),
                        &empty_calls,
                        &empty_contracts,
                        &mut removed_handles,
                        &mut actions,
                    )
                    .is_ok()
                {
                    live_handles.insert(h, sid);
                }
            }
            1 => {
                // Register method/event/field
                let h = HandleId(next_handle);
                next_handle += 1;
                let kind = match prng.next_u64() % 3 {
                    0 => RegistrationKind::Method {
                        service: service.clone(),
                        method: 1 + (prng.next_u64() % 2) as u16,
                    },
                    1 => RegistrationKind::Event {
                        service: service.clone(),
                        event: 0x8001 + (prng.next_u64() % 2) as u16,
                    },
                    _ => RegistrationKind::Field {
                        service: service.clone(),
                        field_id: 1,
                        spec: FieldSpec {
                            getter: Some(0x10),
                            setter: Some(0x11),
                            notifier: Some(0x8003),
                        },
                        initialized: prng.next_u64().is_multiple_of(2),
                        has_e2e: false,
                        active_setter: None,
                    },
                };
                if reg
                    .register(h, sid, kind, &empty_calls, &empty_contracts, &mut actions)
                    .is_ok()
                {
                    live_handles.insert(h, sid);
                }
            }
            2 => {
                // Use
                let h = HandleId(next_handle);
                next_handle += 1;
                if reg
                    .register(
                        h,
                        sid,
                        RegistrationKind::Use(service.clone()),
                        &empty_calls,
                        &empty_contracts,
                        &mut actions,
                    )
                    .is_ok()
                {
                    live_handles.insert(h, sid);
                }
            }
            3 => {
                // AcquireService token
                let h = HandleId(next_handle);
                next_handle += 1;
                if reg
                    .acquire_service_token(
                        h,
                        sid,
                        service.clone(),
                        &empty_calls,
                        &empty_contracts,
                        &mut actions,
                    )
                    .is_ok()
                {
                    live_handles.insert(h, sid);
                    live_tokens.insert(h, sid);
                }
            }
            4 => {
                // Subscribe (raw or token-bound)
                let h = HandleId(next_handle);
                next_handle += 1;
                let parent = if !live_tokens.is_empty() && prng.next_u64().is_multiple_of(2) {
                    let idx = (prng.next_u64() as usize) % live_tokens.len();
                    live_tokens.keys().nth(idx).copied()
                } else {
                    None
                };
                let owner = parent
                    .and_then(|t| live_tokens.get(&t).copied())
                    .unwrap_or(sid);
                let ev = 0x8001 + (prng.next_u64() % 2) as u16;
                let events = BTreeSet::from([ev]);
                let groups = reg.resolve_subscription_groups(owner, &service, &events);
                if reg
                    .register_subscription(
                        h,
                        owner,
                        service.clone(),
                        events,
                        groups,
                        parent,
                        &empty_calls,
                        &empty_contracts,
                        &mut actions,
                    )
                    .is_ok()
                {
                    live_handles.insert(h, owner);
                }
            }
            5 => {
                // Release a live handle (or duplicate release of an already-released handle).
                if !live_handles.is_empty() {
                    let idx = (prng.next_u64() as usize) % live_handles.len();
                    let (&h, &owner) = live_handles.iter().nth(idx).unwrap();
                    let res = reg.release(owner, h, &empty_calls, &empty_contracts, &mut actions);
                    if res.is_ok() {
                        live_handles.remove(&h);
                        live_tokens.remove(&h);
                        // Duplicate release must fail cleanly.
                        assert!(
                            reg.release(owner, h, &empty_calls, &empty_contracts, &mut actions)
                                .is_err()
                        );
                    }
                }
            }
            6 => {
                // Toggle domain online/offline
                let dom = domains[(prng.next_u64() as usize) % domains.len()];
                let online = prng.next_u64().is_multiple_of(2);
                reg.set_domain_online(dom, online, &empty_calls, &empty_contracts, &mut actions);
            }
            7 => {
                // Toggle discovery_status
                let disc = prng.next_u64().is_multiple_of(2);
                reg.discovery_status(
                    service.clone(),
                    disc,
                    &empty_calls,
                    &empty_contracts,
                    &mut removed_handles,
                    &mut actions,
                );
            }
            8 => {
                // Disconnect and re-attach a session
                let _ = reg.disconnect_session(sid, &empty_calls, &empty_contracts, &mut actions);
                live_handles.retain(|_, o| *o != sid);
                live_tokens.retain(|_, o| *o != sid);
                reg.ensure_session(
                    sid,
                    SessionRole::Local,
                    BTreeMap::new(),
                    event_groups.clone(),
                );
            }
            9 => {
                // Step consumer subscription ledger against current ServiceRegistry periods for dom-0!
                let s0 = &services[0];
                let ip = reg.used_service_period(s0, false);
                let sp = reg.service_subscription_period(s0);
                let mut c_actions = Vec::new();
                match (ip, sp) {
                    (Some(ip), Some(sp)) => {
                        let need_new = consumer_ledger
                            .as_ref()
                            .is_none_or(|l| !l.periods_match(Some(ip), Some(sp)));
                        if need_new {
                            consumer_ledger = Some(ConsumerGroupLedger::new(ip, sp, false, 65536));
                        }
                        if let Some(ledger) = consumer_ledger.as_mut() {
                            let consumers: BTreeMap<HandleId, Vec<u16>> = reg
                                .subscription_intents()
                                .into_iter()
                                .filter(|i| &i.service == s0)
                                .map(|i| (i.handle, i.events))
                                .collect();
                            let live_set: BTreeSet<HandleId> = consumers.keys().copied().collect();
                            let demand_periods = reg.service_group_demand_periods(s0);
                            ledger.sync_groups_and_events(
                                &members,
                                BTreeSet::from([0x8001, 0x8002]),
                                &BTreeSet::from([1, 2]),
                                &demand_periods,
                                &live_set,
                                &mut c_actions,
                            );
                            if let Some(&dp1) = demand_periods.get(&1) {
                                let gen1 = SdSubscriptionGeneration(dp1.raw());
                                let att1 = someipx_protocol::id::SdSubscriptionAttempt(1);
                                ledger.bind_dynamic_group(
                                    1,
                                    dp1,
                                    gen1,
                                    Some(someipx_protocol::sd::SdSubscriptionAttemptState {
                                        attempt: att1,
                                        pre_ack_eligible: true,
                                    }),
                                    &mut c_actions,
                                );
                                let sd_state = match prng.next_u64() % 3 {
                                    0 => SdSubState::Active,
                                    1 => SdSubState::Pending,
                                    _ => SdSubState::Rejected(SubscriptionRejection::PeerNack),
                                };
                                ledger.on_sd_subscription_state(
                                    &members,
                                    1,
                                    gen1,
                                    att1,
                                    sd_state,
                                    &live_set,
                                    &mut c_actions,
                                );
                            }
                            ledger.on_notification(
                                now,
                                &members[0],
                                32,
                                &consumers,
                                &mut c_actions,
                            );
                            assert!(ledger.pending_sample_count() <= MAX_PENDING_SAMPLES);
                        }
                    }
                    _ => {
                        consumer_ledger = None;
                    }
                }
                if !c_actions.is_empty() {
                    trace.push(format!("s{step}:consumer:{c_actions:?}"));
                }
            }
            10 => {
                // Step ProviderFieldTracker register/commit/rebind/unregister
                match prng.next_u64() % 4 {
                    0 => {
                        let h = HandleId(next_handle);
                        next_handle += 1;
                        let (r, b) = field_tracker.register(field_key, h, true);
                        if let Some(ct) = field_tracker.begin_commit(field_key, r, b, h) {
                            field_reg_tokens.push(ct);
                        }
                    }
                    1 => {
                        if let Some((r, b, h)) = field_tracker.current_binding(field_key)
                            && let Some(ct) = field_tracker.begin_commit(field_key, r, b, h)
                        {
                            field_tracker.record_submitted(ct);
                            field_reg_tokens.push(ct);
                        }
                    }
                    2 => {
                        if let Some(ct) = field_reg_tokens.pop() {
                            let ok = field_tracker.try_confirm(ct);
                            trace.push(format!("s{step}:field_confirm:{ok}"));
                        }
                    }
                    _ => {
                        field_tracker.unregister(field_key);
                    }
                }
            }
            11 => {
                // Step ProviderInitialTracker bounded retry + cleanup
                let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30500);
                let preg = ProviderRegistration::with_generation(
                    wire_key(0x3000, 1),
                    1,
                    peer,
                    0,
                    step as u64,
                );
                let _ =
                    initial_tracker.take_dynamic_plan(wire_key(0x3000, 1), preg, &[0x8001], false);
                let _ = initial_tracker.record_dynamic_failures(
                    wire_key(0x3000, 1),
                    preg,
                    BTreeSet::from([0x8001]),
                );
                initial_tracker.cancel_peer_group(wire_key(0x3000, 1), 1, peer);
                assert_eq!(initial_tracker.pending_dynamic_count(), 0);
            }
            12 => {
                // Sync live_handles & live_tokens against invalidated registrations
                live_handles.retain(|h, _| reg.registration(*h).is_some());
                live_tokens.retain(|h, _| reg.access_token(*h).is_some_and(|t| !t.invalidated));
            }
            _ => {
                // Verify static initial deduplication bound
                let origin = PublicationOrigin {
                    registration: HandleId(1),
                    provide_period: ProvidePeriod(1),
                    local_offer_period: LocalOfferPeriod(1),
                };
                initial_tracker.mark_static_initial_sent(wire_key(0x3000, 1), 0x8001, 1, 1, origin);
                assert!(!initial_tracker.needs_static_initial(
                    wire_key(0x3000, 1),
                    0x8001,
                    1,
                    1,
                    origin
                ));
                initial_tracker.retain_static(&BTreeMap::new(), &BTreeSet::new());
                assert_eq!(initial_tracker.static_delivered_count(), 0);
            }
        }

        // Verify strict ServiceRegistry invariants after every single step:
        // 1. Every access_child points to a live registration and live access_token.
        for (&child, &parent) in reg.access_children() {
            assert!(reg.registration(child).is_some());
            assert!(reg.access_token(parent).is_some());
        }
        // 2. Every subscription closed in `actions` is emitted without duplicates.
        let closed: Vec<u64> = actions
            .iter()
            .filter_map(|a| match a {
                ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
                _ => None,
            })
            .collect();
        let unique_closed: BTreeSet<u64> = closed.iter().copied().collect();
        assert_eq!(
            closed.len(),
            unique_closed.len(),
            "duplicate SubscriptionClosed at step {step}"
        );

        if !actions.is_empty() {
            trace.push(format!("s{step}:service:{actions:?}"));
        }
    }

    // Drain all sessions and domains -> verify zero leaked history!
    let mut final_actions = Vec::new();
    for &sid in &sessions {
        let _ = reg.disconnect_session(sid, &empty_calls, &empty_contracts, &mut final_actions);
    }
    let mut removed = Vec::new();
    for dom in domains {
        reg.forget_domain(
            dom,
            &empty_calls,
            &empty_contracts,
            &mut removed,
            &mut final_actions,
        );
    }
    assert!(reg.registrations().is_empty());
    assert!(reg.access_tokens().is_empty());
    assert!(reg.access_children().is_empty());
    assert!(reg.local_offers().is_empty());
    assert!(reg.provider_periods().is_empty());
    assert!(reg.service_interests().is_empty());
    assert!(reg.service_incarnations().is_empty());
    assert!(reg.local_subscription_periods().is_empty());
    assert!(reg.found().is_empty());
    assert!(reg.discovery_map().is_empty());
    assert!(reg.transport_ready_map().is_empty());
    assert!(reg.offline_domains().is_empty());
    assert!(reg.paused_domains().is_empty());

    trace
}

#[test]
fn seeded_stage3_protocol_simulation_is_deterministic_and_replayable() {
    let cfg = SimConfig::from_env(16, 250);
    for seed in cfg.seeds(37, 1) {
        let first = run_stage3_seeded_simulation(seed, cfg.steps);
        let second = run_stage3_seeded_simulation(seed, cfg.steps);
        assert_eq!(
            first, second,
            "identical seed {seed} must produce byte-identical action trace"
        );
    }
}

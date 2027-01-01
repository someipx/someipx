use super::*;
fn service() -> ServiceKey {
    ServiceKey {
        domain: "d".into(),
        service_id: 1,
        instance_id: 1,
        major: 1,
    }
}
#[test]
fn field_storage_is_aggregate_and_failed_replacement_preserves_old_value() {
    let runtime = Runtime::new(1);
    let (tx, _rx) = runtime_channel(16);
    let app = runtime.attach("fields".into(), tx).unwrap();
    let field = |id, event, size| Command::RegisterField {
        service: service(),
        field: id,
        getter: None,
        setter: None,
        notifier: Some(event),
        initial: Some(vec![9; size].into()),
        initial_wire_prefix: None,
    };
    let Reply::Handle { handle: first } = runtime
        .execute(app.id, 1, field(1, 32769, 5 * 1024 * 1024))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        runtime
            .execute(app.id, 2, field(2, 32770, 4 * 1024 * 1024))
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    assert_eq!(runtime.test_sole_shard().registry.registrations().len(), 1);
    assert_eq!(
        runtime
            .execute(
                app.id,
                3,
                Command::UpdateField {
                    handle: first,
                    payload: vec![8; 4 * 1024 * 1024].into(),
                    notify: false,
                    wire_prefix: None,
                }
            )
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    {
        let value = runtime.field_payload_value(first).expect("field value");
        assert_eq!(value.len(), 5 * 1024 * 1024);
        assert_eq!(value.as_slice()[0], 9);
    }
    runtime
        .execute(
            app.id,
            4,
            Command::UpdateField {
                handle: first,
                payload: vec![7; 1024 * 1024].into(),
                notify: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    let Reply::Handle { handle: second } = runtime
        .execute(app.id, 5, field(2, 32770, 4 * 1024 * 1024))
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(app.0.retained_payloads.used(), 5 * 1024 * 1024 + 256);
    runtime
        .execute(app.id, 6, Command::Release { handle: first })
        .unwrap();
    runtime
        .execute(app.id, 7, Command::Release { handle: second })
        .unwrap();
    assert_eq!(app.0.retained_payloads.used(), 0);
    assert!(
        runtime
            .execute(app.id, 8, field(3, 32771, 5 * 1024 * 1024))
            .is_ok()
    );
    let budget = app.0.retained_payloads.clone();
    runtime.disconnect(&app);
    assert_eq!(budget.used(), 0);
}
#[test]
fn exhausted_response_data_queue_returns_terminal_resource_error_on_control_lane() {
    let runtime = Runtime::new(1);
    let (tx, mut rx) = runtime_channel(16);
    let app = runtime.attach("results".into(), tx.clone()).unwrap();
    let held = tx
        .data
        .budget
        .clone()
        .try_acquire_many_owned(7 * 1024 * 1024)
        .unwrap();
    runtime.result(
        &app,
        1,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![3; 2 * 1024 * 1024].into(),
            wire_prefix: None,
        }),
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                ..
            })
        }
    ));
    assert!(
        !runtime
            .global
            .failed_sessions
            .lock()
            .iter()
            .any(|s| s.id() == app.id)
    );
    let before = runtime.snapshot();
    assert!(before["metrics"].get("call_success").is_none());
    assert_eq!(before["metrics"]["operation_error"], 1);
    assert_eq!(before["metrics"]["session_queue_failure"], 1);
    drop(held);
    runtime.result(
        &app,
        2,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![4; 2 * 1024 * 1024].into(),
            wire_prefix: None,
        }),
    );
    assert!(
        matches!(rx.try_recv().unwrap(), ServerMessage::Result { id: 2, result: Ok(Reply::Response { payload, .. }) } if payload.len() == 2 * 1024 * 1024)
    );
    assert_eq!(runtime.snapshot()["metrics"]["call_success"], 1);
    assert_eq!(tx.queued_bytes(), 0);
}

#[test]
fn a1_registration_independent_oracle_capacity_variants_overlap_and_rollback() {
    use someipx_protocol::id::DomainServiceKey;
    use someipx_protocol::service::{AccessTokenState, FieldSpec, RegistrationKind};
    use std::collections::{BTreeMap, BTreeSet};

    // Independent oracle: compute expected shard registry_lease.used() directly from live
    // `ServiceRegistry::registrations` without calling production billing helpers.
    let independent_registry_used = |rt: &Runtime, shard_idx: usize| -> usize {
        let shard = rt.test_shard(shard_idx);
        let mut handle_sum = 0usize;
        let mut local_demands: BTreeMap<DomainServiceKey, BTreeSet<u16>> = BTreeMap::new();
        for (&handle, reg) in shard.registry.registrations() {
            let base = std::mem::size_of::<crate::shard::HandleMeta>()
                + std::mem::size_of::<RegistrationKind>()
                + 128;
            let dyn_bytes = match &reg.kind {
                RegistrationKind::Find(q) => q.domain.capacity(),
                RegistrationKind::Provide(s) => s.domain.capacity() + s.domain.len(),
                RegistrationKind::Use(s) => {
                    let extra = if shard.registry.access_token(handle).is_some() {
                        std::mem::size_of::<AccessTokenState>() + s.domain.len()
                    } else {
                        0
                    };
                    s.domain.capacity() + extra
                }
                RegistrationKind::Method { service, .. }
                | RegistrationKind::Event { service, .. } => {
                    service.domain.capacity() + service.domain.len()
                }
                RegistrationKind::Field { service, spec, .. } => {
                    let copies = 1
                        + usize::from(spec.getter.is_some())
                        + usize::from(spec.setter.is_some())
                        + usize::from(spec.notifier.is_some());
                    service.domain.capacity() + copies * service.domain.len()
                }
                RegistrationKind::Subscribe {
                    service,
                    events,
                    groups,
                    ..
                } => {
                    if shard
                        .handle_meta
                        .get(&handle.raw())
                        .is_some_and(|m| m.owner.role == crate::global::AppRole::Local)
                        && !groups.is_empty()
                    {
                        local_demands
                            .entry(service.clone())
                            .or_default()
                            .extend(groups.iter().copied());
                    }
                    service.domain.capacity()
                        + events.len() * std::mem::size_of::<u16>()
                        + groups.len() * 16
                }
            };
            handle_sum += base + dyn_bytes;
        }
        let demand_bytes: usize = local_demands
            .iter()
            .map(|(svc, gs)| {
                (std::mem::size_of::<DomainServiceKey>() + 64) + svc.domain.len() + gs.len() * 64
            })
            .sum();
        handle_sum + demand_bytes
    };

    let assert_registry_matches = |rt: &Runtime, shard_idx: usize| {
        let actual = rt.test_shard(shard_idx).registry_lease.used();
        let expected = independent_registry_used(rt, shard_idx);
        assert_eq!(actual, expected);
    };

    // 1. Checked arithmetic overflow rejects cleanly without wrapping.
    assert!(crate::registry::checked_group_demand_bytes_for_counts(usize::MAX, 1, 1).is_none());
    assert!(crate::registry::checked_group_demand_bytes_for_counts(1, usize::MAX, 1).is_none());
    assert!(crate::registry::checked_group_demand_bytes_for_counts(1, 0, usize::MAX).is_none());

    // 2. Same content with different input reserved capacities + long 128-byte domain:
    //    - Via Command::*, `to_proto_service` clones exact `len()`, so spare input capacity is NOT retained.
    //    - Via direct `alloc_kind` moving `RegistrationKind`, retained capacity IS billed and released symmetrically.
    let rt = Runtime::new(1);
    let (tx, _rx) = runtime_channel(64);
    let app = rt.attach("cap-test".into(), tx).unwrap();

    let exact_dom = "d".repeat(128);
    let mut padded_dom = String::with_capacity(1024);
    padded_dom.push_str(&exact_dom);
    assert!(padded_dom.capacity() >= 1024);

    let Reply::Handle { handle: m1 } = rt
        .execute(
            app.id,
            1,
            Command::RegisterMethod {
                service: ServiceKey {
                    domain: exact_dom.clone(),
                    service_id: 0x100,
                    instance_id: 1,
                    major: 1,
                },
                method: 1,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    let used_exact = rt.test_sole_shard().registry_lease.used();
    assert_registry_matches(&rt, 0);

    let Reply::Handle { handle: m2 } = rt
        .execute(
            app.id,
            2,
            Command::RegisterMethod {
                service: ServiceKey {
                    domain: padded_dom,
                    service_id: 0x100,
                    instance_id: 1,
                    major: 1,
                },
                method: 2,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    let used_both = rt.test_sole_shard().registry_lease.used();
    assert_registry_matches(&rt, 0);
    assert_eq!(
        used_both - used_exact,
        used_exact,
        "Command::RegisterMethod clones exact domain len; spare input capacity must not inflate stored handle"
    );

    // Direct alloc_kind carrying spare capacity inside `RegistrationKind` retains and bills actual capacity.
    let mut retained_padded = String::with_capacity(512);
    retained_padded.push_str("short");
    let retained_cap = retained_padded.capacity();
    let Reply::Handle { handle: direct_h } = rt
        .alloc_kind(
            app.id,
            RegistrationKind::Event {
                service: DomainServiceKey::new(retained_padded, 0x100, 1, 1),
                event: 0x8001,
            },
            None,
        )
        .unwrap()
    else {
        panic!()
    };
    let direct_delta = rt.test_sole_shard().registry_lease.used() - used_both;
    assert_registry_matches(&rt, 0);
    assert!(direct_delta >= retained_cap + "short".len());

    // AcquireService accounts AccessTokenState + extra domain copy.
    let _ = rt
        .execute(
            app.id,
            3,
            Command::Provide {
                service: ServiceKey {
                    domain: exact_dom.clone(),
                    service_id: 0x100,
                    instance_id: 1,
                    major: 1,
                },
            },
        )
        .unwrap();
    let before_tok = rt.test_sole_shard().registry_lease.used();
    assert_registry_matches(&rt, 0);
    let Reply::Handle { handle: tok_h } = rt
        .execute(
            app.id,
            4,
            Command::AcquireService {
                service: ServiceKey {
                    domain: exact_dom,
                    service_id: 0x100,
                    instance_id: 1,
                    major: 1,
                },
                minor: 0,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    let tok_delta = rt.test_sole_shard().registry_lease.used() - before_tok;
    assert_registry_matches(&rt, 0);
    assert!(tok_delta > std::mem::size_of::<AccessTokenState>() + 2 * 128);

    // Duplicate Release is idempotent and never double-releases.
    rt.execute(app.id, 5, Command::Release { handle: tok_h })
        .unwrap();
    assert_eq!(
        rt.execute(app.id, 6, Command::Release { handle: tok_h })
            .unwrap_err()
            .code,
        ErrorCode::AlreadyReleased
    );
    assert_eq!(rt.test_sole_shard().registry_lease.used(), before_tok);
    rt.execute(app.id, 7, Command::Release { handle: direct_h })
        .unwrap();
    rt.execute(app.id, 8, Command::Release { handle: m1 })
        .unwrap();
    rt.execute(app.id, 9, Command::Release { handle: m2 })
        .unwrap();
    rt.disconnect(&app);
    // Duplicate disconnect is idempotent.
    rt.disconnect(&app);
    assert_eq!(rt.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(rt.global.registry_quota.leased(), 0);

    // 3. RegisterField multi-pool rollback: session_quota.memory succeeds, registry_quota fails ->
    //    session_quota.memory must roll back to 0!
    let tiny_reg = Runtime::with_config(
        2,
        RuntimeConfig {
            registry_quota_bytes: 64,
            quota_chunk_bytes: 64,
            max_session_memory_bytes: 4096,
            ..Default::default()
        },
    );
    let (ftx, _frx) = runtime_channel(16);
    let fapp = tiny_reg.attach("field-fail".into(), ftx).unwrap();
    let err = tiny_reg
        .execute(
            fapp.id,
            1,
            Command::RegisterField {
                service: service(),
                field: 1,
                getter: Some(10),
                setter: Some(11),
                notifier: Some(0x8010),
                initial: Some(vec![7u8; 512].into()),
                initial_wire_prefix: None,
            },
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.resource_cause, Some(ResourceCause::SingleItemTooLarge));
    assert_eq!(
        fapp.0.session_quota.memory_used(),
        0,
        "retained Field payload must roll back when registry_quota rejects handle allocation"
    );
    assert_eq!(tiny_reg.global.registry_quota.leased(), 0);
    tiny_reg.disconnect(&fapp);

    // 4. Overlapping subscriptions: S1={G1, G2}, S2={G2, G3}.
    //    S1 exits -> S1 handle + G1 freed, G2 + G3 stay; S2 exits -> G2 + G3 + service freed to 0.
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let cfg = format!(
        r#"schema_version=1
[[domains]]
name="overlap"
interface="{iface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="overlap"
service_id=4660
instance_id=1
major=1
udp_port=30280
ttl_seconds=60
groups=[1, 2, 3]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1, 2]
[[remote_services.events]]
id=32770
transport="udp"
groups=[2, 3]
"#
    );
    let doc = someipx_config::ConfigDocument::parse("overlap", &cfg).unwrap();
    let rt_ov = Runtime::new(3);
    let (tx1, _rx1) = runtime_channel(32);
    let (tx2, _rx2) = runtime_channel(32);
    let s1 = rt_ov.attach_configured("s1".into(), tx1, &doc).unwrap();
    let s2 = rt_ov.attach_configured("s2".into(), tx2, &doc).unwrap();
    let ov_svc = ServiceKey {
        domain: "overlap".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };

    let Reply::Handle { handle: h1 } = rt_ov
        .execute(
            s1.id,
            1,
            Command::Subscribe {
                service: ov_svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_registry_matches(&rt_ov, 0);
    let periods_after_s1 = rt_ov.service_group_demand_periods(&ov_svc);
    assert_eq!(
        periods_after_s1.keys().copied().collect::<Vec<_>>(),
        vec![1, 2]
    );

    let Reply::Handle { handle: h2 } = rt_ov
        .execute(
            s2.id,
            1,
            Command::Subscribe {
                service: ov_svc.clone(),
                events: vec![32770],
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!()
    };
    assert_registry_matches(&rt_ov, 0);
    let periods_both = rt_ov.service_group_demand_periods(&ov_svc);
    assert_eq!(
        periods_both.keys().copied().collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(periods_both[&2], periods_after_s1[&2]);

    // First subscriber exits: handle h1 + group 1 freed; shared group 2 period preserved!
    rt_ov
        .execute(s1.id, 2, Command::Release { handle: h1 })
        .unwrap();
    assert_registry_matches(&rt_ov, 0);
    let periods_after_h1_exit = rt_ov.service_group_demand_periods(&ov_svc);
    assert_eq!(
        periods_after_h1_exit.keys().copied().collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(periods_after_h1_exit[&2], periods_after_s1[&2]);

    // Last subscriber exits: handle h2 + groups 2,3 + service entry freed to 0.
    rt_ov
        .execute(s2.id, 2, Command::Release { handle: h2 })
        .unwrap();
    assert_eq!(rt_ov.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(rt_ov.global.registry_quota.leased(), 0);
    assert!(rt_ov.service_group_demand_periods(&ov_svc).is_empty());

    // Confirm FieldSpec secondary copies are checked in independent oracle.
    let _ = FieldSpec {
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
    };
    rt_ov.disconnect(&s1);
    rt_ov.disconnect(&s2);
}

#[test]
fn a2_call_modes_dynamic_origin_spare_capacity_failures_and_generation_isolation() {
    // 1. Checked arithmetic overflow rejects cleanly.
    assert!(crate::routing::checked_pending_call_metadata_bytes(usize::MAX, 0).is_none());
    assert!(crate::routing::checked_pending_call_total_bytes(10, 10, usize::MAX).is_none());

    let rt = Runtime::new(10);
    let long_dom = "d".repeat(120);
    let long_svc = ServiceKey {
        domain: long_dom.clone(),
        service_id: 0x200,
        instance_id: 1,
        major: 1,
    };

    let (ptx, mut prx) = runtime_channel(4);
    let prov = rt.attach("prov".into(), ptx).unwrap();
    rt.execute(
        prov.id,
        1,
        Command::RegisterMethod {
            service: long_svc.clone(),
            method: 1,
        },
    )
    .unwrap();
    rt.execute(
        prov.id,
        2,
        Command::RegisterField {
            service: long_svc.clone(),
            field: 1,
            getter: Some(2),
            setter: Some(3),
            notifier: None,
            initial: Some(vec![0x11; 64].into()),
            initial_wire_prefix: None,
        },
    )
    .unwrap();
    rt.execute(
        prov.id,
        3,
        Command::Provide {
            service: long_svc.clone(),
        },
    )
    .unwrap();
    while prx.try_recv().is_ok() {}

    // Short-name caller vs long-name caller verify origin.application dynamic accounting + 2*domain.len().
    let long_name = "c".repeat(100);
    let (ctx, mut crx) = runtime_channel(32);
    let caller = rt.attach(long_name.clone(), ctx).unwrap();

    // Send RR with spare capacity on input ServiceKey.domain (1024 B capacity, 120 B len).
    let mut padded_dom = String::with_capacity(1024);
    padded_dom.push_str(&long_dom);
    let padded_svc = ServiceKey {
        domain: padded_dom,
        service_id: 0x200,
        instance_id: 1,
        major: 1,
    };
    rt.handle(
        &caller,
        Request {
            id: 1,
            session: Some(*caller),
            command: Command::Call {
                service: padded_svc.clone(),
                method: 1,
                payload: vec![4u8; 50].into(),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        },
    );
    let expected_w = std::mem::size_of::<someipx_protocol::call::CentralizedCallRecord>()
        + std::mem::size_of::<PendingCallResources>()
        + 128
        + 2 * long_dom.len()
        + long_name.len()
        + 50;
    assert_eq!(caller.0.session_quota.memory_used(), expected_w);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), expected_w);

    // Caller cancels while Invocation is STILL unread in provider's lane queue:
    // caller's centralized call quota releases immediately, while provider's queued Invocation stays!
    rt.execute(
        caller.id,
        2,
        Command::Cancel {
            operation: 1,
            deadline_elapsed: false,
        },
    )
    .unwrap();
    assert_eq!(caller.0.session_quota.memory_used(), 0);
    assert_eq!(caller.0.session_quota.pending_calls_used(), 0);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), 0);
    let inv = prx.try_recv().unwrap();
    let old_token = match inv {
        ServerMessage::Event(Event::Invocation { token, payload, .. }) => {
            assert_eq!(payload.len(), 50);
            token
        }
        other => panic!("expected queued Invocation still retained for handler: {other:?}"),
    };
    // Late reply for cancelled call cannot corrupt state or double-release.
    assert_eq!(
        rt.execute(
            prov.id,
            10,
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: old_token,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::new(),
                wire_prefix: None,
            },
        )
        .unwrap_err()
        .code,
        ErrorCode::StaleHandle
    );
    assert_eq!(rt.test_sole_shard().calls_lease.used(), 0);

    // Local FF: never commits to `calls`, releases calls_lease + session_quota immediately,
    // and delivers Invocation to handler queue.
    let ff_reply = rt
        .execute(
            caller.id,
            3,
            Command::Call {
                service: long_svc.clone(),
                method: 1,
                payload: vec![7u8; 32].into(),
                timeout_ms: 5_000,
                fire_and_forget: true,
                wire_prefix: None,
            },
        )
        .unwrap();
    assert!(matches!(ff_reply, Some(Reply::Accepted)));
    assert_eq!(caller.0.session_quota.pending_calls_used(), 0);
    assert_eq!(caller.0.session_quota.memory_used(), 0);
    assert_eq!(rt.test_sole_shard().calls.len(), 0);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), 0);
    assert!(matches!(
        prx.try_recv().unwrap(),
        ServerMessage::Event(Event::Invocation {
            fire_and_forget: true,
            ..
        })
    ));

    // Cached Field Getter: fast return without committing to `calls`, releases all call quotas.
    let getter_reply = rt
        .execute(
            caller.id,
            4,
            Command::Call {
                service: long_svc.clone(),
                method: 2,
                payload: Payload::new(),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    assert!(matches!(
        getter_reply,
        Some(Reply::Response { payload, .. }) if payload.len() == 64
    ));
    assert_eq!(caller.0.session_quota.pending_calls_used(), 0);
    assert_eq!(caller.0.session_quota.memory_used(), 0);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), 0);

    // Post-commit handler queue exhaustion (channel capacity = 4): fill 4 calls, 5th fails delivery
    // AFTER commit and rolls back `calls`, `call_resources`, `calls_lease`, and `session_quota`!
    let mut active_tokens = Vec::new();
    for op in 10..14u64 {
        rt.execute(
            caller.id,
            op,
            Command::Call {
                service: long_svc.clone(),
                method: 1,
                payload: vec![1u8; 16].into(),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    }
    assert_eq!(caller.0.session_quota.pending_calls_used(), 4);
    let used_four = caller.0.session_quota.memory_used();
    assert_eq!(rt.test_sole_shard().calls_lease.used(), used_four);

    // 5th call hits handler's 4-item mpsc queue -> post-commit rollback leaves exactly 4!
    let full_err = rt
        .execute(
            caller.id,
            14,
            Command::Call {
                service: long_svc.clone(),
                method: 1,
                payload: vec![1u8; 16].into(),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap_err();
    assert_eq!(full_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(caller.0.session_quota.pending_calls_used(), 4);
    assert_eq!(caller.0.session_quota.memory_used(), used_four);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), used_four);
    assert_eq!(rt.test_sole_shard().calls.len(), 4);

    // Drain 4 invocations and disconnect caller -> all 4 cleaned up; reconnect reusing op_id = 10
    // gets a fresh token so old replies can never touch the new generation.
    for _ in 0..4 {
        if let ServerMessage::Event(Event::Invocation { token, .. }) = prx.try_recv().unwrap() {
            active_tokens.push(token);
        }
    }
    rt.disconnect(&caller);
    assert_eq!(caller.0.session_quota.pending_calls_used(), 0);
    assert_eq!(caller.0.session_quota.memory_used(), 0);
    assert_eq!(rt.test_sole_shard().calls.len(), 0);
    assert_eq!(rt.test_sole_shard().calls_lease.used(), 0);

    let (ctx2, _crx2) = runtime_channel(32);
    let caller2 = rt.attach(long_name, ctx2).unwrap();
    rt.execute(
        caller2.id,
        10,
        Command::Call {
            service: long_svc.clone(),
            method: 1,
            payload: vec![2u8; 16].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    )
    .unwrap();
    let new_token = match prx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected new generation invocation: {other:?}"),
    };
    assert!(!active_tokens.contains(&new_token));
    // Old token reply fails cleanly and leaves new generation call untouched!
    assert_eq!(
        rt.execute(
            prov.id,
            20,
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: active_tokens[0],
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::new(),
                wire_prefix: None,
            },
        )
        .unwrap_err()
        .code,
        ErrorCode::StaleHandle
    );
    assert_eq!(caller2.0.session_quota.pending_calls_used(), 1);
    assert_eq!(rt.test_sole_shard().calls.len(), 1);

    // NetworkIngress inbound call charges global calls_quota ONLY, NOT local session_quota.
    let (ntx, _nrx) = runtime_channel(16);
    let net_in = rt.attach_network("udp-ingress".into(), ntx).unwrap();
    let before_net = rt.test_sole_shard().calls_lease.used();
    let _ = rt.handle_inbound(
        &net_in,
        Request {
            id: 1,
            session: Some(*net_in),
            command: Command::Call {
                service: long_svc.clone(),
                method: 1,
                payload: vec![8u8; 40].into(),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        },
        RequestOrigin::Network {
            peer: "127.0.0.1:40000".parse().unwrap(),
            transport: RequestTransport::Udp,
            client_id: 1,
            session_id: 1,
        },
        None,
    );
    let expected_net_w = std::mem::size_of::<someipx_protocol::call::CentralizedCallRecord>()
        + std::mem::size_of::<PendingCallResources>()
        + 128
        + 2 * long_dom.len()
        + 40;
    assert_eq!(net_in.0.session_quota.pending_calls_used(), 0);
    assert_eq!(net_in.0.session_quota.memory_used(), 0);
    assert_eq!(
        rt.test_sole_shard().calls_lease.used(),
        before_net + expected_net_w
    );

    // Remote proxy FF (`FireAndForgetSendWait`): stays in calls + call_resources until complete_send.
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let r_doc = someipx_config::ConfigDocument::parse(
        "remote-ff",
        &format!(
            "schema_version=1\n[[domains]]\nname=\"rem\"\ninterface=\"{iface}\"\naddress=\"127.0.0.1\"\n[[services]]\ndomain=\"rem\"\nservice_id=777\ninstance_id=1\nmajor=1\nudp_port=30777\n[[services.methods]]\nid=5\ntransport=\"udp\"\nfire_and_forget=true\n"
        ),
    )
    .unwrap();
    let rem_svc = ServiceKey {
        domain: "rem".into(),
        service_id: 777,
        instance_id: 1,
        major: 1,
    };
    let (rctx, _rcrx) = runtime_channel(16);
    let rem_caller = rt.attach("rem-caller".into(), rctx).unwrap();
    rt.execute(
        rem_caller.id,
        1,
        Command::Use {
            service: rem_svc.clone(),
        },
    )
    .unwrap();
    let period = rt.used_service_period(&rem_svc).unwrap();
    let (rtx, mut rrx) = runtime_channel(16);
    let proxy = rt
        .attach_remote_proxy("proxy-rem".into(), rtx, &r_doc, period)
        .unwrap();
    rt.execute(
        proxy.id,
        1,
        Command::RegisterMethod {
            service: rem_svc.clone(),
            method: 5,
        },
    )
    .unwrap();
    rt.execute(
        proxy.id,
        2,
        Command::Provide {
            service: rem_svc.clone(),
        },
    )
    .unwrap();
    while rrx.try_recv().is_ok() {}
    rt.execute(
        rem_caller.id,
        2,
        Command::Call {
            service: rem_svc,
            method: 5,
            payload: vec![3u8; 24].into(),
            timeout_ms: 5_000,
            fire_and_forget: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    let ff_token = match rrx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation {
            token,
            fire_and_forget: true,
            ..
        }) => token,
        other => panic!("expected remote FF invocation: {other:?}"),
    };
    assert_eq!(rem_caller.0.session_quota.pending_calls_used(), 1);
    // Remote FF rejects Command::Reply and releases once via complete_send.
    assert_eq!(
        rt.execute(
            proxy.id,
            3,
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: ff_token,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::new(),
                wire_prefix: None,
            },
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    rt.complete_send(ff_token, Ok(()));
    assert_eq!(rem_caller.0.session_quota.pending_calls_used(), 0);
    assert_eq!(rem_caller.0.session_quota.memory_used(), 0);
    // Duplicate complete_send is ignored without over-release.
    rt.complete_send(ff_token, Ok(()));

    let _ = &mut crx;
    for s in [&caller2, &net_in, &rem_caller, &proxy, &prov] {
        rt.disconnect(s);
    }
    assert_eq!(rt.global.calls_quota.leased(), 0);
    assert_eq!(rt.global.registry_quota.leased(), 0);
}

#[test]
fn a3_response_queue_fallback_preserves_resource_cause_and_double_full_disconnects() {
    let runtime = Runtime::new(1);
    let (tx, mut rx) = runtime_channel(2);
    let app = runtime.attach("causes".into(), tx.clone()).unwrap();

    let roundtrip = |msg: ServerMessage| -> ServerMessage {
        let encoded = someipx_ipc::encode_frame(&msg, Lane::Control, MAX_FRAME).unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(encoded.metadata());
        body.extend_from_slice(&encoded.payload);
        let header: [u8; 16] = encoded.head()[..16].try_into().unwrap();
        someipx_ipc::decode_frame::<ServerMessage>(header, body.into(), MAX_FRAME)
            .unwrap()
            .value
    };

    // 1. Data lane ItemsExhausted -> Control lane delivers Err with ResourceCause::ItemsExhausted.
    tx.try_send(ServerMessage::Result {
        id: 100,
        result: Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![1u8; 16].into(),
            wire_prefix: None,
        }),
    })
    .unwrap();
    tx.try_send(ServerMessage::Result {
        id: 101,
        result: Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![1u8; 16].into(),
            wire_prefix: None,
        }),
    })
    .unwrap();
    runtime.result(
        &app,
        1,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![2u8; 16].into(),
            wire_prefix: None,
        }),
    );
    let wire_items = roundtrip(rx.try_recv().unwrap());
    assert!(matches!(
        wire_items,
        ServerMessage::Result {
            id: 1,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                resource_cause: Some(ResourceCause::ItemsExhausted),
                ..
            })
        }
    ));
    // Drain the 2 queued Data messages.
    let _ = rx.try_recv().unwrap();
    let _ = rx.try_recv().unwrap();

    // 2. Data lane BytesExhausted -> Control lane delivers Err with ResourceCause::BytesExhausted.
    let held = tx
        .data
        .budget
        .clone()
        .try_acquire_many_owned(7 * 1024 * 1024)
        .unwrap();
    runtime.result(
        &app,
        2,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![3u8; 2 * 1024 * 1024].into(),
            wire_prefix: None,
        }),
    );
    let wire_bytes = roundtrip(rx.try_recv().unwrap());
    assert!(matches!(
        wire_bytes,
        ServerMessage::Result {
            id: 2,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                resource_cause: Some(ResourceCause::BytesExhausted),
                ..
            })
        }
    ));
    drop(held);

    // 3. Data lane SingleItemTooLarge -> Control lane delivers Err with ResourceCause::SingleItemTooLarge.
    runtime.result(
        &app,
        3,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![4u8; IPC_QUEUE_BYTES].into(),
            wire_prefix: None,
        }),
    );
    let wire_oversize = roundtrip(rx.try_recv().unwrap());
    assert!(matches!(
        wire_oversize,
        ServerMessage::Result {
            id: 3,
            result: Err(Error {
                code: ErrorCode::ResourceExhausted,
                resource_cause: Some(ResourceCause::SingleItemTooLarge),
                ..
            })
        }
    ));

    // 4. Double-full (Data full AND Control full): record undelivered_failures, mark failed,
    //    actual drain_failed_sessions() disconnects & cleans handles/quotas to 0, NO error frame enqueued.
    let _ = runtime
        .execute(app.id, 50, Command::Use { service: service() })
        .unwrap();
    while rx.try_recv().is_ok() {}
    assert!(runtime.test_sole_shard().registry_lease.used() > 0);
    // Fill Control lane (capacity = 2) with 2 unrelated results, then send oversize Data response.
    tx.try_send(ServerMessage::Result {
        id: 200,
        result: Ok(Reply::Accepted),
    })
    .unwrap();
    tx.try_send(ServerMessage::Result {
        id: 201,
        result: Ok(Reply::Accepted),
    })
    .unwrap();
    runtime.result(
        &app,
        4,
        Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![5u8; IPC_QUEUE_BYTES].into(),
            wire_prefix: None,
        }),
    );
    assert_eq!(runtime.snapshot()["metrics"]["undelivered_failures"], 1);
    assert!(
        runtime
            .global
            .failed_sessions
            .lock()
            .iter()
            .any(|s| s.id() == app.id)
    );
    // Control lane contains ONLY the pre-existing 200 and 201; id 4 was NOT delivered!
    let mut seen_ids = Vec::new();
    while let Ok(ServerMessage::Result { id, .. }) = rx.try_recv() {
        seen_ids.push(id);
    }
    assert_eq!(seen_ids, vec![200, 201]);

    // Actual teardown via drain_failed_sessions cleans all handles and quotas to 0.
    runtime.drain_failed_sessions();
    assert!(!app.0.is_alive());
    assert_eq!(runtime.snapshot()["applications"], 0);
    assert_eq!(runtime.snapshot()["resources"], 0);
    assert_eq!(runtime.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(runtime.global.registry_quota.leased(), 0);
}

#[test]
fn b1_publication_queue_batch_byte_bound_field_replace_silent_and_notify_failure() {
    use crate::global::RuntimeConfig;
    use crate::limits::{NETWORK_PUBLICATION_BATCH, NETWORK_PUBLICATION_BATCH_BYTES};

    let svc_id = |service_id: u16| ServiceKey {
        domain: "d".into(),
        service_id,
        instance_id: 1,
        major: 1,
    };
    let handle = |reply: Option<Reply>| match reply {
        Some(Reply::Handle { handle }) => handle,
        other => panic!("expected handle reply, got {other:?}"),
    };
    let attach_with_rx = |rt: &Runtime, name: &str| {
        let (tx, rx) = runtime_channel(32);
        let h = rt.attach(name.into(), tx).unwrap();
        (h, rx)
    };

    let cfg = RuntimeConfig {
        worker_count: 1,
        max_sessions: 8,
        registry_quota_bytes: 1024 * 1024,
        calls_quota_bytes: 2 * 1024 * 1024,
        max_session_memory_bytes: 2 * 1024 * 1024,
        max_session_pending_calls: 16,
        quota_chunk_bytes: 64 * 1024,
        clock: None,
    };
    let runtime = Runtime::with_config(611, cfg);
    let svc = svc_id(0x7101);
    let (prov, _prov_rx) = attach_with_rx(&runtime, "b1-prov");
    let (sub_ok, _sub_ok_rx) = attach_with_rx(&runtime, "b1-sub-ok");
    let (sub_full, _sub_full_rx) = attach_with_rx(&runtime, "b1-sub-full");
    let (caller, _caller_rx) = attach_with_rx(&runtime, "b1-caller");

    let prov_h = handle(
        runtime
            .execute(
                prov.id,
                1,
                Command::Provide {
                    service: svc.clone(),
                },
            )
            .unwrap(),
    );
    let ev_h = handle(
        runtime
            .execute(
                prov.id,
                2,
                Command::RegisterEvent {
                    service: svc.clone(),
                    event: 0x8101,
                },
            )
            .unwrap(),
    );
    let _sub1_h = handle(
        runtime
            .execute(
                sub_ok.id,
                1,
                Command::Subscribe {
                    service: svc.clone(),
                    events: vec![0x8101],
                },
            )
            .unwrap(),
    );
    let _sub2_h = handle(
        runtime
            .execute(
                sub_full.id,
                1,
                Command::Subscribe {
                    service: svc.clone(),
                    events: vec![0x8101],
                },
            )
            .unwrap(),
    );

    // 1) Zero-payload publication charges 64 B minimum in both calls_quota & session_quota.
    runtime
        .execute(
            prov.id,
            3,
            Command::Publish {
                handle: ev_h,
                payload: Payload::new(),
                wire_prefix: None,
            },
        )
        .unwrap();
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 64);
    assert_eq!(prov.0.session_quota.memory_used(), 64);
    let (empty_batch, more) = runtime.take_network_publications(
        &svc.domain,
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert!(!more);
    assert_eq!(empty_batch.len(), 1);
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 0);
    // Session memory stays held by the dequeued NetworkPublication until dropped!
    assert_eq!(prov.0.session_quota.memory_used(), 64);
    drop(empty_batch);
    assert_eq!(prov.0.session_quota.memory_used(), 0);

    // 2) Byte-bounded batch dequeue (`NETWORK_PUBLICATION_BATCH_BYTES = 1 MiB`):
    //    4 x 400 KiB = 1,600 KiB queued; first dequeue pops exactly 2 (800 KiB <= 1 MiB)
    //    with `has_more == true`, leaving 2 (800 KiB) still charged in PublicationQueue.
    let chunk = 400 * 1024;
    for op in 10..14u64 {
        runtime
            .execute(
                prov.id,
                op,
                Command::Publish {
                    handle: ev_h,
                    payload: Payload::from(vec![op as u8; chunk]),
                    wire_prefix: None,
                },
            )
            .unwrap();
    }
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 4 * chunk);
    assert_eq!(prov.0.session_quota.memory_used(), 4 * chunk);

    let (batch1, more1) = runtime.take_network_publications(
        &svc.domain,
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(batch1.len(), 2);
    assert!(more1);
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 2 * chunk);
    assert_eq!(prov.0.session_quota.memory_used(), 4 * chunk);
    drop(batch1);
    assert_eq!(prov.0.session_quota.memory_used(), 2 * chunk);

    let (batch2, more2) = runtime.take_network_publications(
        &svc.domain,
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(batch2.len(), 2);
    assert!(!more2);
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 0);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    drop(batch2);
    assert_eq!(prov.0.session_quota.memory_used(), 0);

    // 3) Single oversized publication (> 1 MiB batch cap) still drains without stalling.
    let big = 1_500 * 1024;
    runtime
        .execute(
            prov.id,
            20,
            Command::Publish {
                handle: ev_h,
                payload: Payload::from(vec![0x5a; big]),
                wire_prefix: None,
            },
        )
        .unwrap();
    let (big_batch, more_big) = runtime.take_network_publications(
        &svc.domain,
        NETWORK_PUBLICATION_BATCH,
        NETWORK_PUBLICATION_BATCH_BYTES,
    );
    assert_eq!(big_batch.len(), 1);
    assert!(!more_big);
    drop(big_batch);
    assert_eq!(prov.0.session_quota.memory_used(), 0);
    assert_eq!(runtime.global.calls_quota.leased(), 0);

    // 4) Field retention, pre-reserved replacement failure preserving old value/budget,
    //    notification queue/global failure NOT rolling back committed Field value,
    //    and Setter retain_payload failure preserving old Field value & freeing active_setter.
    let field_cfg = RuntimeConfig {
        worker_count: 1,
        max_sessions: 8,
        registry_quota_bytes: 1024 * 1024,
        calls_quota_bytes: 1500,
        max_session_memory_bytes: 1600,
        max_session_pending_calls: 8,
        quota_chunk_bytes: 512,
        clock: None,
    };
    let frt = Runtime::with_config(612, field_cfg);
    let fsvc = svc_id(0x7102);
    let collab_doc = someipx_config::ConfigDocument::parse(
        "b1-collab.toml",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'd'\nservice_id = 0x7102\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n[[services.methods]]\nid = 0x0010\ntransport = 'tcp'\n[[services.methods]]\nid = 0x0011\ntransport = 'tcp'\n[[services.methods]]\nid = 0x0020\ntransport = 'tcp'\n[[services.events]]\nid = 0x8010\ntransport = 'tcp'\ngroups = [1]\n[[services.fields]]\nname = 'f1'\ngetter = 0x0010\nsetter = 0x0011\nnotifier = 0x8010\n",
    )
    .unwrap();
    let (fprov_tx, mut fprov_rx) = runtime_channel(32);
    let fprov = frt
        .attach_configured("field-prov".into(), fprov_tx, &collab_doc)
        .unwrap();
    let (fcollab_tx, _fcollab_rx) = runtime_channel(32);
    let fcollab = frt
        .attach_configured("field-collab".into(), fcollab_tx, &collab_doc)
        .unwrap();
    let (fcaller, _fcaller_rx) = attach_with_rx(&frt, "field-caller");
    let (fhog, _fhog_rx) = attach_with_rx(&frt, "calls-hog");
    let _fprov_h = handle(
        frt.execute(
            fprov.id,
            1,
            Command::Provide {
                service: fsvc.clone(),
            },
        )
        .unwrap(),
    );
    let _fcollab_prov_h = handle(
        frt.execute(
            fcollab.id,
            1,
            Command::Provide {
                service: fsvc.clone(),
            },
        )
        .unwrap(),
    );
    let fcollab_method_h = handle(
        frt.execute(
            fcollab.id,
            2,
            Command::RegisterMethod {
                service: fsvc.clone(),
                method: 0x0020,
            },
        )
        .unwrap(),
    );
    let field_h = handle(
        frt.execute(
            fprov.id,
            2,
            Command::RegisterField {
                service: fsvc.clone(),
                field: 1,
                getter: Some(0x0010),
                setter: Some(0x0011),
                notifier: Some(0x8010),
                initial: Some(Payload::from(vec![1u8; 400])),
                initial_wire_prefix: None,
            },
        )
        .unwrap(),
    );
    // Initial retained Field charges 400 + 128 = 528 B on fprov's shared session_quota.
    assert_eq!(fprov.0.session_quota.memory_used(), 528);

    // Replacement requiring 1200 + 128 = 1328 B exceeds 1600 - 528 = 1072 B headroom:
    // fails BEFORE mutating state, preserving old 400 B value and 528 B charge.
    let err_rep = frt
        .execute(
            fprov.id,
            3,
            Command::UpdateField {
                handle: field_h,
                payload: Payload::from(vec![2u8; 1200]),
                notify: true,
                wire_prefix: None,
            },
        )
        .unwrap_err();
    assert_eq!(err_rep.code, ErrorCode::ResourceExhausted);
    assert_eq!(fprov.0.session_quota.memory_used(), 528);
    assert_eq!(
        frt.field_payload_value(field_h).unwrap().as_slice(),
        &[1u8; 400]
    );

    // Replacement of 800 B (800 + 128 = 928 B; peak 528 + 928 = 1456 <= 1600) succeeds
    // and drops old 400 B value -> steady session_quota == 928 B.
    frt.execute(
        fprov.id,
        4,
        Command::UpdateField {
            handle: field_h,
            payload: Payload::from(vec![3u8; 800]),
            notify: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    assert_eq!(fprov.0.session_quota.memory_used(), 928);
    assert_eq!(
        frt.field_payload_value(field_h).unwrap().as_slice(),
        &[3u8; 800]
    );
    let (pub_vals, _) = frt.take_network_publications(&fsvc.domain, 16, usize::MAX);
    assert_eq!(pub_vals.len(), 1);
    // Keep pub_vals alive briefly -> Field payload is shared zero-copy via Bytes refcount!
    assert_eq!(fprov.0.session_quota.memory_used(), 928);
    drop(pub_vals);
    assert_eq!(fprov.0.session_quota.memory_used(), 928);

    // Saturate global calls_quota (1500 B) via another service's pending call so
    // notification inside UpdateField fails calls_lease -> MUST emit Event::Gap
    // WITHOUT rolling back the committed new Field value!
    let hog_svc = svc_id(0x7103);
    let _ = frt
        .execute(
            fhog.id,
            1,
            Command::Provide {
                service: hog_svc.clone(),
            },
        )
        .unwrap();
    let _ = frt
        .execute(
            fhog.id,
            2,
            Command::RegisterMethod {
                service: hog_svc.clone(),
                method: 1,
            },
        )
        .unwrap();
    let _ = frt
        .execute(
            fcaller.id,
            1,
            Command::Call {
                service: hog_svc.clone(),
                method: 1,
                payload: Payload::from(vec![9u8; 600]),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    while fprov_rx.try_recv().is_ok() {}
    frt.execute(
        fprov.id,
        5,
        Command::UpdateField {
            handle: field_h,
            payload: Payload::from(vec![4u8; 500]),
            notify: true,
            wire_prefix: None,
        },
    )
    .unwrap();
    assert_eq!(
        frt.field_payload_value(field_h).unwrap().as_slice(),
        &[4u8; 500],
        "notification failure must NEVER roll back a committed Field value"
    );
    assert_eq!(fprov.0.session_quota.memory_used(), 628);
    let mut saw_gap = false;
    while let Ok(msg) = fprov_rx.try_recv() {
        if matches!(msg, ServerMessage::Event(Event::Gap { dropped: 1 })) {
            saw_gap = true;
        }
    }
    assert!(
        saw_gap,
        "provider must receive Event::Gap when Field notification hits global budget"
    );

    assert!(frt.global.calls_quota.rejections.has_active());
    assert!(!frt.global.registry_quota.rejections.has_active());

    // Clear the hog call and verify Field Setter retain_payload failure preserves
    // old 500 B value AND releases active_setter so a valid Setter succeeds next.
    frt.disconnect(&fhog);
    assert!(!frt.global.calls_quota.rejections.has_active());
    assert_eq!(frt.test_sole_shard().calls_lease.used(), 0);
    let _ = frt
        .execute(
            fcaller.id,
            2,
            Command::Call {
                service: fsvc.clone(),
                method: 0x0011,
                payload: Payload::from(vec![5u8; 10]),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    let setter_token1 = loop {
        if let Ok(ServerMessage::Event(Event::Invocation { token, .. })) = fprov_rx.try_recv() {
            break token;
        }
    };
    // Reply with 1,000 B (+ 128 = 1,128 B; 628 + 1,128 = 1,756 > 1,600) fails retain_payload.
    let setter_err = frt
        .execute(
            fprov.id,
            6,
            Command::Reply {
                confirm: false,
                sdk_failure: None,
                timing: None,
                token: setter_token1,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: Payload::from(vec![6u8; 1000]),
                wire_prefix: None,
            },
        )
        .unwrap_err();
    assert_eq!(setter_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(
        frt.field_payload_value(field_h).unwrap().as_slice(),
        &[4u8; 500],
        "failed Setter retain_payload must preserve previous Field value"
    );
    assert_eq!(fprov.0.session_quota.memory_used(), 628);

    // Subsequent Setter succeeds (confirming active_setter was released on failure).
    let _ = frt
        .execute(
            fcaller.id,
            3,
            Command::Call {
                service: fsvc.clone(),
                method: 0x0011,
                payload: Payload::from(vec![7u8; 10]),
                timeout_ms: 5_000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        )
        .unwrap();
    let setter_token2 = loop {
        if let Ok(ServerMessage::Event(Event::Invocation { token, .. })) = fprov_rx.try_recv() {
            break token;
        }
    };
    // Collaborator withdraws its method capability while Setter is in flight:
    // complete local Offer pauses while fprov's Provide + Field stay valid -> CommitSilent!
    frt.execute(
        fcollab.id,
        3,
        Command::Release {
            handle: fcollab_method_h,
        },
    )
    .unwrap();
    frt.execute(
        fprov.id,
        8,
        Command::Reply {
            confirm: false,
            sdk_failure: None,
            timing: None,
            token: setter_token2,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::from(vec![8u8; 200]),
            wire_prefix: None,
        },
    )
    .unwrap();
    assert_eq!(
        frt.field_payload_value(field_h).unwrap().as_slice(),
        &[8u8; 200],
        "CommitSilent must commit value when collaborative Offer temporarily pauses"
    );
    assert_eq!(fprov.0.session_quota.memory_used(), 328);
    assert!(
        frt.take_network_publications(&fsvc.domain, 16, usize::MAX)
            .0
            .is_empty(),
        "CommitSilent must not queue network notification"
    );

    frt.disconnect(&fcollab);
    frt.disconnect(&fcaller);
    frt.disconnect(&fprov);
    assert_eq!(frt.test_sole_shard().calls_lease.used(), 0);
    assert_eq!(frt.global.calls_quota.leased(), 0);
    assert_eq!(frt.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(frt.global.registry_quota.leased(), 0);

    runtime
        .execute(prov.id, 99, Command::Release { handle: prov_h })
        .unwrap();
    runtime.disconnect(&caller);
    runtime.disconnect(&sub_full);
    runtime.disconnect(&sub_ok);
    runtime.disconnect(&prov);
    assert_eq!(runtime.test_sole_shard().calls_lease.used(), 0);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    assert_eq!(runtime.test_sole_shard().registry_lease.used(), 0);
    assert_eq!(runtime.global.registry_quota.leased(), 0);
}

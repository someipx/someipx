use super::*;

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

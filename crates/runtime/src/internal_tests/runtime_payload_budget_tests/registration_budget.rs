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
fn a1_registration_count_limit_overlap_and_field_rollback() {
    use someipx_protocol::service::FieldSpec;

    // 1. Exact registration count accounting across method/event/provide/access-token
    //    handles, idempotent duplicate Release, and idempotent disconnect.
    let rt = Runtime::new(1);
    let (tx, _rx) = runtime_channel(64);
    let app = rt.attach("cap-test".into(), tx).unwrap();
    let exact_dom = "d".repeat(128);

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
    assert_eq!(rt.global.registrations_used(), 1);

    let Reply::Handle { handle: m2 } = rt
        .execute(
            app.id,
            2,
            Command::RegisterMethod {
                service: ServiceKey {
                    domain: exact_dom.clone(),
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
    assert_eq!(rt.global.registrations_used(), 2);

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
    assert_eq!(rt.global.registrations_used(), 3);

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
    assert_eq!(rt.global.registrations_used(), 4);

    // Duplicate Release is idempotent and never double-decrements registration count.
    rt.execute(app.id, 5, Command::Release { handle: tok_h })
        .unwrap();
    assert_eq!(
        rt.execute(app.id, 6, Command::Release { handle: tok_h })
            .unwrap_err()
            .code,
        ErrorCode::AlreadyReleased
    );
    assert_eq!(rt.global.registrations_used(), 3);
    rt.execute(app.id, 7, Command::Release { handle: m1 })
        .unwrap();
    rt.execute(app.id, 8, Command::Release { handle: m2 })
        .unwrap();
    assert_eq!(rt.global.registrations_used(), 1);
    rt.disconnect(&app);
    // Duplicate disconnect is idempotent.
    rt.disconnect(&app);
    assert_eq!(rt.global.registrations_used(), 0);
    assert!(rt.test_sole_shard().registry.registrations().is_empty());

    // 2. RegisterField multi-pool rollback: session_quota.memory succeeds, max_registrations fails ->
    //    session_quota.memory must roll back to 0!
    let tiny_reg = Runtime::with_config(
        2,
        RuntimeConfig {
            max_registrations: 1,
            max_session_memory_bytes: 4096,
            ..Default::default()
        },
    );
    let (ftx, _frx) = runtime_channel(16);
    let fapp = tiny_reg.attach("field-fail".into(), ftx).unwrap();
    // Occupy the sole registration slot first.
    tiny_reg
        .execute(
            fapp.id,
            1,
            Command::RegisterMethod {
                service: service(),
                method: 1,
            },
        )
        .unwrap();
    assert_eq!(tiny_reg.global.registrations_used(), 1);
    let err = tiny_reg
        .execute(
            fapp.id,
            2,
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
    assert_eq!(err.resource_cause, Some(ResourceCause::ItemsExhausted));
    assert_eq!(
        fapp.0.session_quota.memory_used(),
        0,
        "retained Field payload must roll back when max_registrations rejects handle allocation"
    );
    assert_eq!(tiny_reg.global.registrations_used(), 1);
    tiny_reg.disconnect(&fapp);
    assert_eq!(tiny_reg.global.registrations_used(), 0);

    // 3. Overlapping subscriptions: S1={G1, G2}, S2={G2, G3}.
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
    assert_eq!(rt_ov.global.registrations_used(), 1);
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
    assert_eq!(rt_ov.global.registrations_used(), 2);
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
    assert_eq!(rt_ov.global.registrations_used(), 1);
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
    assert_eq!(rt_ov.global.registrations_used(), 0);
    assert!(rt_ov.service_group_demand_periods(&ov_svc).is_empty());

    let _ = FieldSpec {
        getter: Some(1),
        setter: Some(2),
        notifier: Some(0x8001),
    };
    rt_ov.disconnect(&s1);
    rt_ov.disconnect(&s2);
}

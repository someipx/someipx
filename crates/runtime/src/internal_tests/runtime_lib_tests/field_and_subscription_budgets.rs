use super::*;

#[test]
fn field_registration_single_authoritative_validation_and_budget_preservation() {
    let cfg = RuntimeConfig {
        max_session_memory_bytes: 320,
        ..Default::default()
    };
    let runtime = Runtime::with_config(1, cfg);
    let (tx, mut rx) = runtime_channel(64);
    let app = runtime.attach("field-validator".into(), tx).unwrap();
    let s1 = ServiceKey {
        domain: "dom-a".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    let s2 = ServiceKey {
        domain: "dom-b".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    // Empty capability -> InvalidConfig (even with oversized payload, validation wins before budget).
    invoke(
        &runtime,
        &app,
        1,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: None,
            setter: None,
            notifier: None,
            initial: Some(vec![0u8; 512].into()),
            initial_wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 1,
        result: Err(e),
    } = rx.try_recv().unwrap()
    else {
        panic!("expected InvalidConfig");
    };
    assert_eq!(e.code, ErrorCode::InvalidConfig);

    // Getter == Setter -> Conflict.
    invoke(
        &runtime,
        &app,
        2,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(5),
            setter: Some(5),
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 2,
        result: Err(e),
    } = rx.try_recv().unwrap()
    else {
        panic!("expected Conflict");
    };
    assert_eq!(e.code, ErrorCode::Conflict);

    // Register ordinary method 10 and event 0x8010 -> Field colliding with either fails with Conflict.
    invoke(
        &runtime,
        &app,
        3,
        Command::RegisterMethod {
            service: s1.clone(),
            method: 10,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 3,
            result: Ok(Reply::Handle { .. })
        }
    ));
    invoke(
        &runtime,
        &app,
        4,
        Command::RegisterEvent {
            service: s1.clone(),
            event: 0x8010,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 4,
            result: Ok(Reply::Handle { .. })
        }
    ));
    invoke(
        &runtime,
        &app,
        5,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(10),
            setter: None,
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 5, result: Err(e) } if e.code == ErrorCode::Conflict
    ));
    invoke(
        &runtime,
        &app,
        6,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: None,
            setter: None,
            notifier: Some(0x8010),
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 6, result: Err(e) } if e.code == ErrorCode::Conflict
    ));

    // Valid Field exceeding retained_field_bytes fails cleanly with ResourceExhausted and leaks nothing.
    invoke(
        &runtime,
        &app,
        7,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![9u8; 512].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 7, result: Err(e) } if e.code == ErrorCode::ResourceExhausted
    ));

    // Same Field with fitting payload now succeeds (proving prior failure left zero stale ownership).
    invoke(
        &runtime,
        &app,
        8,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![42u8; 16].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 8,
            result: Ok(Reply::Handle { .. })
        }
    ));

    // Duplicate Field ID on s1 -> Conflict; identical identifiers on s2 -> Ok!
    invoke(
        &runtime,
        &app,
        9,
        Command::RegisterField {
            service: s1.clone(),
            field: 1,
            getter: Some(30),
            setter: None,
            notifier: None,
            initial: Some(vec![1u8; 8].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result { id: 9, result: Err(e) } if e.code == ErrorCode::Conflict
    ));
    invoke(
        &runtime,
        &app,
        10,
        Command::RegisterField {
            service: s2,
            field: 1,
            getter: Some(20),
            setter: Some(21),
            notifier: Some(0x8020),
            initial: Some(vec![7u8; 16].into()),
            initial_wire_prefix: None,
        },
    );
    assert!(matches!(
        rx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 10,
            result: Ok(Reply::Handle { .. })
        }
    ));

    runtime.disconnect(&app);
    assert_eq!(app.0.session_quota.memory_used(), 0);
}

#[test]
fn subscription_group_set_is_budgeted_before_admission_and_reclaimed_on_release_and_disconnect() {
    let groups_1024: Vec<u16> = (1..=1024).collect();
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let make_doc = |groups: &[u16]| {
        let cfg = format!(
            "schema_version=1\n[[domains]]\nname=\"secure\"\ninterface=\"{iface}\"\naddress=\"127.0.0.1\"\n[[remote_services]]\naddress=\"127.0.0.1\"\ndomain=\"secure\"\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30280\nttl_seconds=60\ngroups={groups:?}\n[[remote_services.events]]\nid=32769\ntransport=\"udp\"\ngroups={groups:?}\n"
        );
        someipx_config::ConfigDocument::parse("test", &cfg).unwrap()
    };
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };

    // 1. Tight registration ceiling (`max_registrations = 1`) admits 1 subscription and rejects
    // a second subscription without mutating demand periods or leaking registration count.
    let doc_many = make_doc(&groups_1024);
    let tight = Runtime::with_config(
        1,
        RuntimeConfig {
            max_registrations: 1,
            ..RuntimeConfig::default()
        },
    );
    let (tx, mut rx) = crate::runtime_channel(32);
    let s = tight
        .attach_configured("tight".into(), tx, &doc_many)
        .unwrap();
    tight.handle(
        &s,
        Request {
            id: 1,
            session: Some(s.session()),
            command: Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        },
    );
    let mut got_handle = false;
    while let Ok(msg) = rx.try_recv() {
        if matches!(
            msg,
            ServerMessage::Result {
                id: 1,
                result: Ok(Reply::Handle { .. }),
            }
        ) {
            got_handle = true;
        }
    }
    assert!(got_handle, "first subscription must succeed under cap=1");
    assert_eq!(tight.service_group_demand_periods(&svc).len(), 1024);
    tight.handle(
        &s,
        Request {
            id: 2,
            session: Some(s.session()),
            command: Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        },
    );
    let mut got_exhausted = false;
    while let Ok(msg) = rx.try_recv() {
        if matches!(
            msg,
            ServerMessage::Result {
                id: 2,
                result: Err(Error {
                    code: ErrorCode::ResourceExhausted,
                    resource_cause: Some(ResourceCause::ItemsExhausted),
                    ..
                }),
            }
        ) {
            got_exhausted = true;
        }
    }
    assert!(
        got_exhausted,
        "second subscription must fail with ItemsExhausted"
    );
    let Reply::Snapshot { value } = tight.observer_snapshot(1).unwrap() else {
        panic!()
    };
    assert_eq!(value["capacity"]["registrations_used"].as_u64(), Some(1));
    assert_eq!(value["capacity"]["registrations_limit"].as_u64(), Some(1));
    tight.disconnect(&s);
    assert!(tight.service_group_demand_periods(&svc).is_empty());
    let Reply::Snapshot { value } = tight.observer_snapshot(2).unwrap() else {
        panic!()
    };
    assert_eq!(value["capacity"]["registrations_used"].as_u64(), Some(0));

    // 2. Verify exact registration count tracking and symmetric group demand reclamation
    // across 1-group and 1024-group subscriptions.
    for groups in [&[1u16][..], &groups_1024[..]] {
        let doc = make_doc(groups);
        let rt = Runtime::new(1);
        let (tx, mut rx) = crate::runtime_channel(64);
        let s = rt.attach_configured("budget".into(), tx, &doc).unwrap();
        let used = || {
            let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
                panic!()
            };
            value["capacity"]["registrations_used"].as_u64().unwrap()
        };
        let before = used();
        let mut handles = Vec::new();
        for seq in 1..=4u64 {
            rt.handle(
                &s,
                Request {
                    id: seq,
                    session: Some(s.session()),
                    command: Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                },
            );
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result {
                    id,
                    result: Ok(Reply::Handle { handle }),
                } = msg
                    && id == seq
                {
                    handles.push(handle);
                }
            }
        }
        assert_eq!(handles.len(), 4);
        assert_eq!(used() - before, 4);
        assert_eq!(rt.service_group_demand_periods(&svc).len(), groups.len());
        // Release 3 handles explicitly, disconnect the 4th.
        for (idx, h) in handles.iter().take(3).enumerate() {
            rt.handle(
                &s,
                Request {
                    id: 100 + idx as u64,
                    session: Some(s.session()),
                    command: Command::Release { handle: *h },
                },
            );
        }
        assert_eq!(used() - before, 1);
        assert_eq!(rt.service_group_demand_periods(&svc).len(), groups.len());
        rt.disconnect(&s);
        assert_eq!(used(), before);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
    }
}

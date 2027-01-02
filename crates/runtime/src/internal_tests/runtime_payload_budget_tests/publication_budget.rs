use super::*;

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

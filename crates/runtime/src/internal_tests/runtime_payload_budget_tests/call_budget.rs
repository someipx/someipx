use super::*;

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

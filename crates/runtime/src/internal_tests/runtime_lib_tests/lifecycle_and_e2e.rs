use super::*;

#[test]
fn exclusive_owner_and_disconnect_isolation() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    let (b, rb) = app(&r, "b");
    invoke(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(
        &r,
        &b,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Conflict,
                ..
            }),
            ..
        }
    ));
    r.disconnect(&a);
    invoke(
        &r,
        &b,
        2,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Handle { .. }),
            ..
        }
    ));
}
#[test]
fn shutdown_finishes_pending_before_closed_and_rejects_new_work() {
    let runtime = Runtime::new(1);
    let (provider, provider_rx) = app(&runtime, "provider");
    let (caller, caller_rx) = app(&runtime, "caller");
    invoke(
        &runtime,
        &provider,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(
        &runtime,
        &provider,
        2,
        Command::Provide { service: service() },
    );
    while provider_rx.try_recv().is_ok() {}
    while caller_rx.try_recv().is_ok() {}
    invoke(
        &runtime,
        &caller,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: b"private".as_slice().into(),
            timeout_ms: 60000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert_eq!(runtime.test_sole_shard().calls.len(), 1);
    runtime.shutdown();
    let mut terminals = 0;
    let mut closed = false;
    while let Ok(message) = caller_rx.try_recv() {
        match message {
            ServerMessage::Result {
                id: 1,
                result: Err(error),
            } => {
                assert!(!closed);
                assert_eq!(error.code, ErrorCode::Disconnected);
                terminals += 1;
            }
            ServerMessage::Event(Event::Closed { .. }) => closed = true,
            _ => {}
        }
    }
    assert_eq!(terminals, 1);
    assert!(closed);
    runtime.shutdown();
    assert!(caller_rx.try_recv().is_err());
    assert!(
        runtime.global.sessions.read().apps.is_empty()
            && runtime
                .test_sole_shard()
                .registry
                .registrations()
                .is_empty()
            && runtime.test_sole_shard().calls.is_empty()
    );
    assert_eq!(runtime.snapshot()["core_ready"], false);
    let (tx, _) = runtime_channel(8);
    assert_eq!(
        runtime.attach("late".into(), tx).unwrap_err().code,
        ErrorCode::Disconnected
    );
}
#[test]
fn internal_return_codes_cannot_complete_a_business_reply() {
    let r = Runtime::new(1);
    let (provider, events) = app(&r, "provider");
    let (caller, results) = app(&r, "caller");
    r.execute(
        provider.id,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    )
    .unwrap();
    r.execute(provider.id, 2, Command::Provide { service: service() })
        .unwrap();
    r.execute(
        caller.id,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    )
    .unwrap();
    let token = loop {
        if let ServerMessage::Event(Event::Invocation { token, .. }) = events.recv().unwrap() {
            break token;
        }
    };
    for message_type in [message_type::RESPONSE, message_type::ERROR] {
        for return_code in [return_code::NOT_REACHABLE, return_code::TIMEOUT] {
            let error = r
                .execute(
                    provider.id,
                    3,
                    Command::Reply {
                        confirm: true,
                        sdk_failure: None,
                        timing: None,
                        token,
                        message_type,
                        return_code,
                        payload: vec![].into(),
                        wire_prefix: None,
                    },
                )
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidMessage);
            assert!(r.test_sole_shard().calls.get(token).is_some());
        }
    }
    r.execute(
        provider.id,
        4,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::ERROR,
            return_code: return_code::NOT_READY,
            payload: vec![].into(),
            wire_prefix: None,
        },
    )
    .unwrap();
    let mut completions = 0;
    while let Ok(message) = results.try_recv() {
        if let ServerMessage::Result {
            result: Ok(Reply::Response { return_code, .. }),
            ..
        } = message
        {
            assert_eq!(return_code, return_code::NOT_READY);
            completions += 1;
        }
    }
    assert_eq!(completions, 1);
    assert!(r.test_sole_shard().calls.get(token).is_none());
}
#[test]
fn implicit_reply_only_omits_its_own_success_acknowledgement() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "provider");
    let (b, rb) = app(&r, "client");
    public_reply(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
        &ra,
    );
    public_reply(&r, &a, 2, Command::Provide { service: service() }, &ra);
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    invoke(
        &r,
        &b,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![1].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation { token, .. }) = ra.try_recv().unwrap() else {
        panic!("missing invocation")
    };
    let reply = || Command::Reply {
        confirm: false,
        sdk_failure: None,
        timing: None,
        token,
        message_type: message_type::RESPONSE,
        return_code: 0,
        payload: vec![1].into(),
        wire_prefix: None,
    };
    invoke(&r, &a, 3, reply());
    assert!(
        matches!(rb.try_recv(),Ok(ServerMessage::Result{id:1,result:Ok(Reply::Response{payload,..})}) if payload.as_slice()==[1])
    );
    assert!(ra.try_recv().is_err());
    invoke(&r, &a, 4, reply());
    assert!(matches!(
        ra.try_recv(),
        Ok(ServerMessage::Result {
            id: 4,
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            })
        })
    ));
    assert!(rb.try_recv().is_err());
}
#[test]
fn timeout_is_unique_and_old_reply_rejected() {
    let r = Runtime::new(1);
    let (a, ra) = app(&r, "a");
    let (b, rb) = app(&r, "b");
    invoke(
        &r,
        &a,
        1,
        Command::RegisterMethod {
            service: service(),
            method: 1,
        },
    );
    invoke(&r, &a, 2, Command::Provide { service: service() });
    while ra.try_recv().is_ok() {}
    while rb.try_recv().is_ok() {}
    invoke(
        &r,
        &b,
        1,
        Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let token = match ra.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        _ => panic!(),
    };
    r.set_call_deadline(token, Instant::now());
    r.expire();
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::Timeout,
                ..
            }),
            ..
        }
    ));
    invoke(
        &r,
        &a,
        3,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![].into(),
            wire_prefix: None,
        },
    );
    assert!(rb.try_recv().is_err());
    assert!(matches!(
        ra.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn slow_receiver_is_evicted() {
    let r = Runtime::new(1);
    let (tx, _rx) = sync_channel(1);
    let a = r.attach("slow".into(), tx).unwrap();
    invoke(&r, &a, 1, Command::Snapshot);
    invoke(&r, &a, 2, Command::Snapshot);
    r.expire();
    assert!(!r.global.sessions.read().apps.contains_key(&a.id));
}
#[test]
fn new_session_rejects_old_generation() {
    let r = Runtime::new(1);
    let (a, _) = app(&r, "a");
    r.disconnect(&a);
    let (b, rb) = app(&r, "a");
    r.handle(
        &b,
        Request {
            id: 1,
            session: Some(*a),
            command: Command::Snapshot,
        },
    );
    assert!(matches!(
        rb.recv().unwrap(),
        ServerMessage::Result {
            result: Err(Error {
                code: ErrorCode::StaleHandle,
                ..
            }),
            ..
        }
    ));
}
#[test]
fn client_id_prefix_ranges_exhaust_without_reuse_across_overlapping_changes() {
    let mut ids = someipx_protocol::outbound::ClientIdLedger::new();
    let now = someipx_protocol::time::MonoTime::from_micros(1_000);
    let alloc = |ids: &mut someipx_protocol::outbound::ClientIdLedger,
                 p: someipx_config::ClientIdPrefix| {
        let (first, last) = p.bounds().unwrap();
        ids.allocate_at(first, last, now)
    };
    let prefix = someipx_config::ClientIdPrefix {
        value: 0x1234,
        bits: 15,
    };
    assert_eq!(alloc(&mut ids, prefix).unwrap(), 0x2468);
    assert_eq!(alloc(&mut ids, prefix).unwrap(), 0x2469);
    assert_eq!(
        alloc(&mut ids, prefix),
        Err(someipx_protocol::outbound::ClientIdError::Exhausted)
    );
    let broader = someipx_config::ClientIdPrefix {
        value: 0x91a,
        bits: 14,
    };
    assert_eq!(alloc(&mut ids, broader).unwrap(), 0x246a);
    assert_eq!(alloc(&mut ids, broader).unwrap(), 0x246b);
    assert!(
        alloc(&mut ids, prefix).is_err(),
        "restoring a prefix cannot restore consumed identifiers"
    );
    assert_eq!(
        alloc(&mut ids, someipx_config::ClientIdPrefix::default()).unwrap(),
        1
    );
    assert!(
        alloc(
            &mut ids,
            someipx_config::ClientIdPrefix { value: 0, bits: 15 }
        )
        .is_err(),
        "CID zero is not allocated"
    );
    let byte = someipx_config::ClientIdPrefix {
        value: 0x56,
        bits: 8,
    };
    for expected in 0x5600..=0x56ff {
        assert_eq!(alloc(&mut ids, byte).unwrap(), expected);
    }
    assert!(alloc(&mut ids, byte).is_err());
}

#[test]
fn call_validates_wire_prefix_scope_and_client_id_ownership() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let prov_doc = someipx_config::ConfigDocument::parse(
        "prov.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
            [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[services.methods]]\nid = 2\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04m', data_id = 2, min_data_length = 128, max_data_length = 256, max_delta_counter = 2, {sm} }}\n\
            [[services.methods]]\nid = 3\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let cons_doc = someipx_config::ConfigDocument::parse(
        "cons.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[remote_services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
            [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[remote_services.methods]]\nid = 2\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04m', data_id = 2, min_data_length = 128, max_data_length = 256, max_delta_counter = 2, source_id = 7, {sm} }}\n\
            [[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n\
            e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let r = Runtime::new(90);
    let (ptx, _prx) = sync_channel(32);
    let (ctx, _crx) = sync_channel(32);
    let prov = r.attach_configured("prov".into(), ptx, &prov_doc).unwrap();
    let cons = r.attach_configured("cons".into(), ctx, &cons_doc).unwrap();
    let svc = service();
    for m in [1, 2, 3] {
        r.execute(
            prov.id,
            u64::from(m),
            Command::RegisterMethod {
                service: svc.clone(),
                method: m,
            },
        )
        .unwrap();
    }
    r.execute(
        prov.id,
        4,
        Command::Provide {
            service: svc.clone(),
        },
    )
    .unwrap();
    let (_, e2e_ids) = (cons.local_client_id(), cons.e2e_client_ids());
    let lease = e2e_ids["local"];
    let forged = lease.wrapping_add(1).max(1);
    let make_prefix = |cid: u16| {
        let b = cid.to_be_bytes();
        [b[0], b[1], 0, 1, 1, 1, 0, 0]
    };

    // 1) Non-E2E method rejects wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            10,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(lease)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 2) Method Profile rejects wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            11,
            Command::Call {
                service: svc.clone(),
                method: 2,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(lease)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 3) Ordinary Profile rejects missing wire_prefix.
    assert_eq!(
        r.execute(
            cons.id,
            12,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: None,
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 4) Ordinary Profile rejects forged client_id.
    assert_eq!(
        r.execute(
            cons.id,
            13,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(forged)),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    // 5) Pure-local caller without domain e2e lease must use its local_client_id.
    let (ltx, _lrx) = sync_channel(32);
    let pure_local = r.attach("pure-local".into(), ltx).unwrap();
    let (local_cid, local_e2e) = (pure_local.local_client_id(), pure_local.e2e_client_ids());
    assert!(local_e2e.is_empty());
    assert_eq!(
        r.execute(
            pure_local.id,
            14,
            Command::Call {
                service: svc.clone(),
                method: 3,
                payload: Payload::new(),
                timeout_ms: 100,
                fire_and_forget: false,
                wire_prefix: Some(make_prefix(local_cid.wrapping_add(1).max(1))),
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::InvalidMessage
    );
    r.execute(
        pure_local.id,
        15,
        Command::Call {
            service: svc.clone(),
            method: 3,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: Some(make_prefix(local_cid)),
        },
    )
    .unwrap();
    // 6) TCP Ordinary Profile lease is recycled on disconnect; UDP lease stays reserved.
    let tcp_narrow = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'tcp-d'\ninterface = 'lo'\naddress = '127.0.0.1'\nclient_id_prefix = {{ value = 0x6a31, bits = 15 }}\n\
        [[remote_services]]\ndomain = 'tcp-d'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\n\
        [[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04', data_id = 3, min_data_length = 160, max_data_length = 256, max_delta_counter = 2, {sm} }}\n"
    );
    let tcp_doc = someipx_config::ConfigDocument::parse("tcp-d.toml", &tcp_narrow).unwrap();
    let (ttx, _trx) = sync_channel(32);
    let t1 = r
        .attach_configured("t1".into(), ttx.clone(), &tcp_doc)
        .unwrap();
    let t1_cid = (t1.local_client_id(), t1.e2e_client_ids()).1["tcp-d"];
    r.disconnect(&t1);
    let t2 = r.attach_configured("t2".into(), ttx, &tcp_doc).unwrap();
    assert_eq!(
        (t2.local_client_id(), t2.e2e_client_ids()).1["tcp-d"],
        t1_cid
    );
    r.disconnect(&t2);

    let udp_narrow = tcp_narrow.replace("'tcp'", "'udp'");
    let udp_doc = someipx_config::ConfigDocument::parse("udp-d.toml", &udp_narrow).unwrap();
    let (utx, _urx) = sync_channel(32);
    let u1 = r
        .attach_configured("u1".into(), utx.clone(), &udp_doc)
        .unwrap();
    let u1_cid = (u1.local_client_id(), u1.e2e_client_ids()).1["tcp-d"];
    r.disconnect(&u1);
    let u2 = r.attach_configured("u2".into(), utx, &udp_doc).unwrap();
    assert_ne!(
        (u2.local_client_id(), u2.e2e_client_ids()).1["tcp-d"],
        u1_cid
    );
    r.disconnect(&u2);
}

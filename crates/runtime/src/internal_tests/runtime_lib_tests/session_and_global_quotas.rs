use super::*;

#[test]
fn per_session_pending_calls_and_memory_quotas_isolate_noisy_neighbor_and_zero_on_release() {
    let runtime = Runtime::with_config(
        901,
        crate::RuntimeConfig {
            worker_count: 1,
            max_sessions: 4,
            calls_quota_bytes: 64 * 1024,
            max_session_memory_bytes: 4096,
            max_session_pending_calls: 2,
            ..crate::RuntimeConfig::default()
        },
    );
    let (ptx, prx) = sync_channel(64);
    let (atx, arx) = sync_channel(64);
    let (btx, brx) = sync_channel(64);
    let (xtx, _xrx) = sync_channel(16);
    let (ytx, _yrx) = sync_channel(16);

    let prov = runtime.attach("provider".into(), ptx).unwrap();
    let app_a = runtime.attach("app-a".into(), atx).unwrap();
    let app_b = runtime.attach("app-b".into(), btx).unwrap();
    let extra = runtime.attach("extra".into(), xtx).unwrap();
    // 5th local session exceeds configured max_sessions = 4.
    assert_eq!(
        runtime.attach("overflow".into(), ytx).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    runtime.disconnect(&extra);

    // Provider registers method 1 and event 0x8001 and provides service on domain "local".
    let svc = service();
    invoke(
        &runtime,
        &prov,
        1,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    let _ = prx.try_recv().unwrap();
    invoke(
        &runtime,
        &prov,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
    );
    let ServerMessage::Result {
        result: Ok(Reply::Handle { handle: ev_a_pub }),
        ..
    } = prx.try_recv().unwrap()
    else {
        panic!("expected event handle");
    };
    invoke(
        &runtime,
        &prov,
        3,
        Command::Provide {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while arx.try_recv().is_ok() {}
    while brx.try_recv().is_ok() {}

    // App A fills its max_session_pending_calls = 2.
    for op in 1..=2u64 {
        invoke(
            &runtime,
            &app_a,
            op,
            Command::Call {
                service: svc.clone(),
                method: 1,
                payload: vec![1u8; 64].into(),
                timeout_ms: 5000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
    }
    let mut tokens_a = Vec::new();
    for _ in 0..2 {
        let ServerMessage::Event(Event::Invocation { token, .. }) = prx.try_recv().unwrap() else {
            panic!("expected invocation from app-a");
        };
        tokens_a.push(token);
    }
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 2);

    // 3rd call from App A is rejected with ResourceExhausted.
    invoke(
        &runtime,
        &app_a,
        3,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![1u8; 64].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 3,
        result: Err(err),
    } = arx.try_recv().unwrap()
    else {
        panic!("expected ResourceExhausted for app-a 3rd call");
    };
    assert_eq!(err.code, ErrorCode::ResourceExhausted);

    // Sibling App B on the SAME shard succeeds cleanly!
    invoke(
        &runtime,
        &app_b,
        1,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![2u8; 64].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation { token: token_b, .. }) = prx.try_recv().unwrap()
    else {
        panic!("expected invocation from app-b");
    };
    invoke(
        &runtime,
        &prov,
        10,
        Command::Reply {
            token: token_b,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: b"ok-b".to_vec().into(),
            confirm: false,
            sdk_failure: None,
            timing: None,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 1,
        result: Ok(Reply::Response { payload, .. }),
    } = brx.try_recv().unwrap()
    else {
        panic!("expected response for app-b");
    };
    assert_eq!(payload.as_slice(), b"ok-b");
    assert_eq!(app_b.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_b.0.session_quota.memory_used(), 0);

    // Complete App A's 2 calls -> quota returns to exact 0.
    for (idx, token) in tokens_a.into_iter().enumerate() {
        invoke(
            &runtime,
            &prov,
            20 + idx as u64,
            Command::Reply {
                token,
                message_type: message_type::RESPONSE,
                return_code: 0,
                payload: vec![].into(),
                confirm: false,
                sdk_failure: None,
                timing: None,
                wire_prefix: None,
            },
        );
        let _ = arx.try_recv().unwrap();
    }
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), 0);

    // App A fills max_session_memory_bytes = 4096 with one 3000-byte pending call,
    // so a second 2000-byte call from App A is rejected while App B still succeeds.
    invoke(
        &runtime,
        &app_a,
        30,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xaa; 3000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _ = prx.try_recv().unwrap();
    invoke(
        &runtime,
        &app_a,
        31,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xbb; 2000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 31,
        result: Err(err),
    } = arx.try_recv().unwrap()
    else {
        panic!("expected memory ResourceExhausted for app-a");
    };
    assert_eq!(err.code, ErrorCode::ResourceExhausted);

    // App B can still issue a 3000-byte call on the same shard!
    invoke(
        &runtime,
        &app_b,
        32,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xcc; 3000].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Event(Event::Invocation {
        token: token_b2, ..
    }) = prx.try_recv().unwrap()
    else {
        panic!("expected invocation from app-b under app-a memory pressure");
    };
    invoke(
        &runtime,
        &prov,
        33,
        Command::Reply {
            token: token_b2,
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: vec![].into(),
            confirm: false,
            sdk_failure: None,
            timing: None,
            wire_prefix: None,
        },
    );
    let _ = brx.try_recv().unwrap();

    // Provider publishing oversized event (> 4096) or exhausting its session memory is rejected cleanly,
    // and draining publications releases the session's byte quota to 0.
    invoke(
        &runtime,
        &prov,
        40,
        Command::Publish {
            handle: ev_a_pub,
            payload: vec![0xdd; 3000].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 40,
        result: Ok(Reply::Accepted),
    } = prx.try_recv().unwrap()
    else {
        panic!("first publish should succeed");
    };
    assert_eq!(prov.0.session_quota.memory_used(), 3000);
    invoke(
        &runtime,
        &prov,
        41,
        Command::Publish {
            handle: ev_a_pub,
            payload: vec![0xee; 2000].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 41,
        result: Err(pub_err),
    } = prx.try_recv().unwrap()
    else {
        panic!("second publish should hit per-session memory limit");
    };
    assert_eq!(pub_err.code, ErrorCode::ResourceExhausted);
    let drained = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(drained.len(), 1);
    drop(drained);
    assert_eq!(prov.0.session_quota.memory_used(), 0);

    // Disconnecting App A with an in-flight pending call zeroes its quota cleanly.
    runtime.disconnect(&app_a);
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), 0);
    runtime.disconnect(&app_b);
    runtime.disconnect(&prov);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
}

#[test]
fn global_centralized_memory_bounds_multi_session_calls_and_publications_and_cross_shard_field_plus_call()
 {
    // Part 1: Multi-session sum of centralized call payloads + queued network
    // publications must strictly obey global `centralized_memory_bytes` (`calls_quota_bytes`).
    let runtime = Arc::new(Runtime::with_config(
        902,
        RuntimeConfig {
            worker_count: 2,
            max_sessions: 16,
            registry_quota_bytes: 64 * 1024,
            calls_quota_bytes: 8 * 1024, // 8 KiB global centralized ceiling
            max_session_memory_bytes: 6 * 1024, // 6 KiB per-session ceiling
            max_session_pending_calls: 32,
            quota_chunk_bytes: 1024,
            clock: None,
        },
    ));
    let (prov, prx) = app(&runtime, "prov");
    let (app_a, rx_a) = app(&runtime, "app-a");
    let (app_b, rx_b) = app(&runtime, "app-b");

    let accept_handle =
        |rt: &Runtime, session: &SessionHandle, rx: &Receiver, id: u64, cmd: Command| -> u64 {
            invoke(rt, session, id, cmd);
            loop {
                match rx.try_recv().unwrap() {
                    ServerMessage::Result {
                        id: got,
                        result: Ok(Reply::Handle { handle }),
                    } if got == id => return handle,
                    ServerMessage::Event(_) => continue,
                    other => panic!("expected Handle for id={id}, got {other:?}"),
                }
            }
        };

    let svc = service();
    let _mh = accept_handle(
        &runtime,
        &prov,
        &prx,
        1,
        Command::RegisterMethod {
            service: svc.clone(),
            method: 1,
        },
    );
    let ev_pub = accept_handle(
        &runtime,
        &prov,
        &prx,
        2,
        Command::RegisterEvent {
            service: svc.clone(),
            event: 0x8001,
        },
    );
    let _ph = accept_handle(
        &runtime,
        &prov,
        &prx,
        3,
        Command::Provide {
            service: svc.clone(),
        },
    );
    let _ua = accept_handle(
        &runtime,
        &app_a,
        &rx_a,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    let _ub = accept_handle(
        &runtime,
        &app_b,
        &rx_b,
        1,
        Command::Use {
            service: svc.clone(),
        },
    );
    while prx.try_recv().is_ok() {}
    while rx_a.try_recv().is_ok() {}
    while rx_b.try_recv().is_ok() {}

    // App A holds 3.5 KiB call payload (well within its 6 KiB per-session limit).
    invoke(
        &runtime,
        &app_a,
        10,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xaa; 3500].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _inv_a = match prx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected invocation from app_a, got {other:?}"),
    };

    // App B holds another 3.5 KiB call payload (total ~7.5 KiB including metadata, still <= 8 KiB).
    invoke(
        &runtime,
        &app_b,
        11,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xbb; 3500].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _inv_b = match prx.try_recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected invocation from app_b, got {other:?}"),
    };

    // Provider publishing a 2 KiB event now MUST exceed global 8 KiB ceiling
    // even though provider's own per-session usage is 0!
    invoke(
        &runtime,
        &prov,
        20,
        Command::Publish {
            handle: ev_pub,
            payload: vec![0xcc; 2048].into(),
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 20,
        result: Err(pub_err),
    } = prx.try_recv().unwrap()
    else {
        panic!("expected global centralized_memory_bytes rejection for publish");
    };
    assert_eq!(pub_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(
        prov.0.session_quota.memory_used(),
        0,
        "rejected publish must roll back per-session reservation immediately"
    );

    // Another 2 KiB call from App B must also hit the global 8 KiB ceiling.
    invoke(
        &runtime,
        &app_b,
        12,
        Command::Call {
            service: svc.clone(),
            method: 1,
            payload: vec![0xdd; 2048].into(),
            timeout_ms: 5000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let ServerMessage::Result {
        id: 12,
        result: Err(call_err),
    } = rx_b.try_recv().unwrap()
    else {
        panic!("expected global centralized_memory_bytes rejection for second call");
    };
    assert_eq!(call_err.code, ErrorCode::ResourceExhausted);

    // Verify RuntimeInspection invariants hold with active calls + zero leaks on cleanup.
    let mid = runtime.inspect();
    assert_eq!(
        mid.calls_quota.total_shard_used_bytes,
        mid.calls_quota.exact_live_charged_bytes
    );
    assert_eq!(
        mid.calls_quota.global_leased_bytes,
        mid.calls_quota.total_shard_reserved_bytes
    );
    assert!(mid.calls_quota.global_leased_bytes <= mid.calls_quota.limit_bytes);

    // Disconnect App A -> frees its 3.5 KiB -> now provider's 2 KiB publish succeeds!
    runtime.disconnect(&app_a);
    invoke(
        &runtime,
        &prov,
        21,
        Command::Publish {
            handle: ev_pub,
            payload: vec![0xcc; 2048].into(),
            wire_prefix: None,
        },
    );
    assert!(matches!(
        prx.try_recv().unwrap(),
        ServerMessage::Result {
            id: 21,
            result: Ok(Reply::Accepted)
        }
    ));
    let mid_pub = runtime.inspect();
    assert_eq!(
        mid_pub.calls_quota.total_shard_used_bytes,
        mid_pub.calls_quota.exact_live_charged_bytes
    );
    let drained = runtime
        .take_network_publications("local", usize::MAX, usize::MAX)
        .0;
    assert_eq!(drained.len(), 1);
    drop(drained);
    runtime.disconnect(&app_b);
    runtime.disconnect(&prov);
    let clean = runtime.inspect();
    assert_eq!(clean.calls_quota.global_leased_bytes, 0);
    assert_eq!(clean.calls_quota.total_shard_used_bytes, 0);
    assert_eq!(clean.calls_quota.exact_live_charged_bytes, 0);

    // Part 2: Cross-shard concurrent Field retain + Centralized Call on ONE local
    // session must NEVER exceed `max_session_memory_bytes` (single atomic ByteBudget, zero TOCTOU).
    let rt_cross = Arc::new(Runtime::with_config(
        903,
        RuntimeConfig {
            worker_count: 4,
            max_sessions: 16,
            registry_quota_bytes: 256 * 1024,
            calls_quota_bytes: 256 * 1024,
            max_session_memory_bytes: 4096, // 4 KiB strict per-session ceiling
            max_session_pending_calls: 64,
            quota_chunk_bytes: 4096,
            clock: None,
        },
    ));
    // Find two domains that deterministically map to distinct shards.
    let dom_a = "dom_a";
    let shard_a = rt_cross.shard_for_domain(dom_a);
    let dom_b = (0..64)
        .map(|i| format!("dom_b_{i}"))
        .find(|d| rt_cross.shard_for_domain(d) != shard_a)
        .expect("distinct shard domain");
    let svc_a = ServiceKey {
        domain: dom_a.into(),
        service_id: 0x3100,
        instance_id: 1,
        major: 1,
    };
    let svc_b = ServiceKey {
        domain: dom_b.clone(),
        service_id: 0x3200,
        instance_id: 1,
        major: 1,
    };
    let (dual, dual_rx) = app(&rt_cross, "dual-shard-app");
    let (peer_prov, peer_rx) = app(&rt_cross, "peer-prov");
    let field_h = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        1,
        Command::RegisterField {
            service: svc_a.clone(),
            field: 1,
            getter: Some(1),
            setter: None,
            notifier: None,
            initial: Some(vec![].into()),
            initial_wire_prefix: None,
        },
    );
    let _p_a = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        2,
        Command::Provide { service: svc_a },
    );
    let _m_b = accept_handle(
        &rt_cross,
        &peer_prov,
        &peer_rx,
        1,
        Command::RegisterMethod {
            service: svc_b.clone(),
            method: 1,
        },
    );
    let _p_b = accept_handle(
        &rt_cross,
        &peer_prov,
        &peer_rx,
        2,
        Command::Provide {
            service: svc_b.clone(),
        },
    );
    let _u_b = accept_handle(
        &rt_cross,
        &dual,
        &dual_rx,
        3,
        Command::Use {
            service: svc_b.clone(),
        },
    );
    while dual_rx.try_recv().is_ok() {}
    while peer_rx.try_recv().is_ok() {}

    // Hammer concurrent Field updates (on shard A) and Centralized Calls (on shard B)
    // for the SAME session `dual`, each requesting 2500 bytes (> 4096 / 2), so at most
    // ONE can ever be admitted simultaneously and `memory_used()` must NEVER exceed 4096.
    let rt1 = Arc::clone(&rt_cross);
    let dual1 = dual.clone();
    let rt2 = Arc::clone(&rt_cross);
    let dual2 = dual.clone();
    let svc_b2 = svc_b.clone();
    let max_seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let max1 = Arc::clone(&max_seen);
    let max2 = Arc::clone(&max_seen);

    let t_field = std::thread::spawn(move || {
        for i in 100u64..180 {
            invoke(
                &rt1,
                &dual1,
                i,
                Command::UpdateField {
                    handle: field_h,
                    payload: vec![0x11; 2500].into(),
                    notify: false,
                    wire_prefix: None,
                },
            );
            max1.fetch_max(
                dual1.0.session_quota.memory_used(),
                std::sync::atomic::Ordering::Relaxed,
            );
            // Reset to empty to churn the budget against concurrent Calls.
            invoke(
                &rt1,
                &dual1,
                i + 1000,
                Command::UpdateField {
                    handle: field_h,
                    payload: vec![].into(),
                    notify: false,
                    wire_prefix: None,
                },
            );
        }
    });
    let t_call = std::thread::spawn(move || {
        for i in 2000u64..2080 {
            invoke(
                &rt2,
                &dual2,
                i,
                Command::Call {
                    service: svc_b2.clone(),
                    method: 1,
                    payload: vec![0x22; 2500].into(),
                    timeout_ms: 5000,
                    fire_and_forget: false,
                    wire_prefix: None,
                },
            );
            max2.fetch_max(
                dual2.0.session_quota.memory_used(),
                std::sync::atomic::Ordering::Relaxed,
            );
            while let Ok(ServerMessage::Event(Event::Invocation { token, .. })) = peer_rx.try_recv()
            {
                let _ = rt2.handle(
                    &peer_prov,
                    Request {
                        id: token,
                        session: Some(peer_prov.session()),
                        command: Command::Reply {
                            confirm: false,
                            sdk_failure: None,
                            timing: None,
                            token,
                            message_type: message_type::RESPONSE,
                            return_code: return_code::OK,
                            payload: vec![].into(),
                            wire_prefix: None,
                        },
                    },
                );
            }
        }
    });
    t_field.join().unwrap();
    t_call.join().unwrap();

    assert!(
        max_seen.load(std::sync::atomic::Ordering::Relaxed) <= 4096,
        "unified atomic per-session ByteBudget must never exceed 4096 across concurrent shards, saw {}",
        max_seen.load(std::sync::atomic::Ordering::Relaxed)
    );
    rt_cross.disconnect(&dual);
    assert_eq!(dual.0.session_quota.memory_used(), 0);
    assert_eq!(dual.0.session_quota.pending_calls_used(), 0);
}

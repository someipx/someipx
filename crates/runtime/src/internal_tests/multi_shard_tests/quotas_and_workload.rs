use super::*;

#[test]
fn sharded_quota_exact_fallback_and_publication_queue_domain_flood_isolation() {
    // Part A: ShardedQuota falls back to exact `needed` bytes when < QUOTA_CHUNK_BYTES remains globally.
    let quota = crate::global::ShardedQuota::new(
        someipx_observability::resource::ResourceKind::DaemonCentralizedCalls,
        200 * 1024,
        QUOTA_CHUNK_BYTES,
    );
    let mut lease0 = crate::global::QuotaLease::default();
    let mut lease1 = crate::global::QuotaLease::default();
    let mut lease2 = crate::global::QuotaLease::default();
    let mut lease3 = crate::global::QuotaLease::default();

    // Shards 0, 1, 2 each lease one 64 KiB chunk (192 KiB total leased, leaving 8 KiB < 64 KiB chunk!).
    assert!(
        lease0
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert!(
        lease1
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert!(
        lease2
            .try_acquire(&quota, 1024, format_args!("test"))
            .is_ok()
    );
    assert_eq!(quota.leased(), 3 * QUOTA_CHUNK_BYTES); // 192 KiB leased, 8 KiB remaining

    // Shard 3 needs 6 KiB (< 8 KiB remaining, < 64 KiB chunk) — must succeed via exact `needed` fallback!
    assert!(
        lease3
            .try_acquire(&quota, 6 * 1024, format_args!("test"))
            .is_ok(),
        "near-ceiling request within remaining global quota must not false-OOM"
    );
    assert_eq!(lease3.reserved(), 6 * 1024);
    assert_eq!(quota.leased(), 198 * 1024);

    // Requesting 3 KiB more on Shard 3 exceeds the remaining 2 KiB and must accurately fail.
    assert!(
        lease3
            .try_acquire(&quota, 3 * 1024, format_args!("test"))
            .is_err()
    );

    lease0.release(&quota, 1024);
    lease1.release(&quota, 1024);
    lease2.release(&quota, 1024);
    lease3.release(&quota, 6 * 1024);
    assert_eq!(quota.leased(), 0);

    // Part B: Two domains sharing a single shard (`W = 1`) — flooding Domain A cannot starve Domain B
    // AND `Event::Gap` is delivered strictly to Domain A's overflowing publisher, never to Domain B!
    let runtime = Runtime::new(123);
    let (pub_a, arx, ev_a) = publisher(&runtime, "dom_a", 0x9001);
    let (pub_b, brx, ev_b) = publisher(&runtime, "dom_b", 0x9002);

    // Domain A floods 2,500 network publications without draining.
    for i in 0..2500u64 {
        send_cmd(
            &runtime,
            &pub_a,
            10 + i,
            Command::Publish {
                handle: ev_a,
                payload: Payload::from(vec![1u8; 8]),
                wire_prefix: None,
            },
        );
        while let Ok(msg) = arx.try_recv() {
            if matches!(msg, ServerMessage::Result { .. }) {
                break;
            }
        }
    }

    // Domain B publishes 100 events on the exact same shard and must have 100% admission and ZERO Event::Gap!
    for i in 0..100u64 {
        let _ = cmd_ok(
            &runtime,
            &pub_b,
            &brx,
            10 + i,
            Command::Publish {
                handle: ev_b,
                payload: Payload::from(vec![2u8; 8]),
                wire_prefix: None,
            },
        );
    }
    while let Ok(msg) = brx.try_recv() {
        assert!(
            !matches!(msg, ServerMessage::Event(Event::Gap { .. })),
            "healthy sibling domain publisher must never receive Event::Gap from flooding domain: {msg:?}"
        );
    }

    let (taken_b, more_b) = runtime.take_network_publications("dom_b", usize::MAX, usize::MAX);
    assert!(!more_b);
    assert_eq!(
        taken_b.len(),
        100,
        "sibling domain B must retain guaranteed queue headroom despite domain A flood"
    );
    let (taken_a, more_a) = runtime.take_network_publications("dom_a", usize::MAX, usize::MAX);
    assert!(!more_a);
    assert_eq!(taken_a.len(), 2048);

    runtime.disconnect(&pub_a);
    runtime.disconnect(&pub_b);
}

#[test]
fn sharded_quota_exact_borrow_800b_512b_boundary_and_over_release_protection() {
    use crate::global::{QuotaLease, ShardedQuota};

    // Exact Codex boundary test: limit = 800 B, chunk = 512 B.
    let quota = ShardedQuota::new(
        someipx_observability::resource::ResourceKind::DaemonCentralizedCalls,
        800,
        512,
    );
    let mut shard1 = QuotaLease::default();
    let mut shard2 = QuotaLease::default();

    // Shard 1 acquires 400 B -> borrows full 512 B chunk; global remaining = 288 B.
    assert!(
        shard1
            .try_acquire(&quota, 400, format_args!("test"))
            .is_ok()
    );
    assert_eq!(shard1.used(), 400);
    assert_eq!(shard1.reserved(), 512);
    assert_eq!(quota.leased(), 512);

    // Shard 2 acquires 256 B -> global remaining (288 B) < chunk (512 B) -> exact borrow 256 B.
    assert!(
        shard2
            .try_acquire(&quota, 256, format_args!("test"))
            .is_ok()
    );
    assert_eq!(shard2.used(), 256);
    assert_eq!(shard2.reserved(), 256);
    assert_eq!(quota.leased(), 768);

    // Shard 2 requests 33 B (> 32 B remaining) -> must fail without mutating state.
    assert!(
        shard2
            .try_acquire(&quota, 33, format_args!("test"))
            .is_err()
    );
    assert_eq!(shard2.used(), 256);
    assert_eq!(shard2.reserved(), 256);
    assert_eq!(quota.leased(), 768);

    // Shard 2 requests 32 B (== 32 B remaining) -> must succeed via exact borrow.
    assert!(shard2.try_acquire(&quota, 32, format_args!("test")).is_ok());
    assert_eq!(shard2.used(), 288);
    assert_eq!(shard2.reserved(), 288);
    assert_eq!(quota.leased(), 800);

    // Illegal over-release on Shard 1 (401 > 400) must be rejected and preserve active usage.
    assert_eq!(shard1.try_release(&quota, 401), Err((400, 401)));
    assert_eq!(shard1.used(), 400);
    assert_eq!(shard1.reserved(), 512);
    assert_eq!(quota.leased(), 800);

    // Arithmetic overflow on try_acquire fails cleanly without mutating state.
    assert!(
        shard1
            .try_acquire(&quota, usize::MAX, format_args!("test"))
            .is_err()
    );
    assert_eq!(shard1.used(), 400);
    assert_eq!(quota.leased(), 800);

    // Release all active objects -> exact return to 0 across both shards and global pool.
    assert_eq!(shard1.try_release(&quota, 400), Ok(()));
    assert_eq!(shard1.used(), 0);
    assert_eq!(shard1.reserved(), 0);
    assert_eq!(quota.leased(), 288);

    assert_eq!(shard2.try_release(&quota, 256), Ok(()));
    assert_eq!(shard2.used(), 32);
    assert_eq!(shard2.reserved(), 288);
    assert_eq!(shard2.try_release(&quota, 32), Ok(()));
    assert_eq!(shard2.used(), 0);
    assert_eq!(shard2.reserved(), 0);
    assert_eq!(quota.leased(), 0);

    // SessionQuota atomic underflow protection & linear permit concurrency check.
    let rt_sq = Runtime::with_config(
        1,
        crate::RuntimeConfig {
            max_session_pending_calls: 4,
            ..Default::default()
        },
    );
    let (tx_sq, _rx_sq) = crate::runtime_channel(8);
    let sess_sq = rt_sq.attach("sq-test".into(), tx_sq).unwrap();
    let rec = Arc::clone(&sess_sq.0);
    let sq = &rec.session_quota;
    assert_eq!(sq.pending_calls_used(), 0);
    assert_eq!(sq.try_release_pending_call_for_test(), Err(()));
    assert_eq!(sq.pending_calls_used(), 0);

    let p1 = rec.try_acquire_pending_call().unwrap();
    let p2 = rec.try_acquire_pending_call().unwrap();
    assert_eq!(sq.pending_calls_used(), 2);
    drop(p1);
    assert_eq!(sq.pending_calls_used(), 1);
    drop(p2);
    assert_eq!(sq.pending_calls_used(), 0);
    assert_eq!(sq.try_release_pending_call_for_test(), Err(()));
    assert_eq!(sq.pending_calls_used(), 0);

    let max_seen = Arc::new(AtomicUsize::new(0));
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let rec = Arc::clone(&rec);
            let max_seen = Arc::clone(&max_seen);
            scope.spawn(move || {
                for _ in 0..500 {
                    if let Ok(permit) = rec.try_acquire_pending_call() {
                        let used = rec.session_quota.pending_calls_used();
                        max_seen.fetch_max(used, Ordering::Relaxed);
                        assert!(used <= 4);
                        std::thread::yield_now();
                        drop(permit);
                    }
                }
            });
        }
    });
    assert!(max_seen.load(Ordering::Relaxed) <= 4);
    assert_eq!(sq.pending_calls_used(), 0);
    rt_sq.disconnect(&sess_sq);
}

#[test]
fn stage6a_runtime_mixed_workload_two_shards_background_and_recovery() {
    let domains = distinct_shard_domains(2);
    let dom0 = domains[0].clone();
    let dom1 = domains[1].clone();
    assert_eq!(someipx_config::domain_worker(&dom0, 2), 0);
    assert_eq!(someipx_config::domain_worker(&dom1, 2), 1);

    // Independently derive full in-flight weight `W` for a 500 B centralized request
    // on `dom0` from a 5-byte local application name ("app-a" / "app-c" / "app-d").
    let meta_w = std::mem::size_of::<someipx_protocol::call::CentralizedCallRecord>()
        + std::mem::size_of::<PendingCallResources>()
        + 128
        + 2 * dom0.len()
        + "app-a".len();
    let w = meta_w + 500;
    assert!(w >= 512, "W ({w}) must be >= chunk (512)");
    assert!(
        meta_w > 100,
        "zero-payload metadata weight must exceed 100 B"
    );

    let field_bg = 1_000 + 128; // 1,128 B
    let pub_bg = 600usize;
    let runtime = Runtime::with_config(
        61,
        RuntimeConfig {
            worker_count: 2,
            quota_chunk_bytes: 512,
            max_session_memory_bytes: field_bg + w + 100,
            max_session_pending_calls: 2,
            calls_quota_bytes: pub_bg + 2 * w + 100,
            ..RuntimeConfig::default()
        },
    );

    let key0 = svc(&dom0, 0x5100);
    let key1 = svc(&dom1, 0x5200);

    // Provider P0 on shard 0 handles method 1.
    let (p0tx, p0rx) = channel(64);
    let prov0 = runtime.attach("prov0".into(), p0tx).unwrap();
    let _ = cmd_ok(
        &runtime,
        &prov0,
        &p0rx,
        1,
        Command::RegisterMethod {
            service: key0.clone(),
            method: 1,
        },
    );
    let _ = cmd_ok(
        &runtime,
        &prov0,
        &p0rx,
        2,
        Command::Provide {
            service: key0.clone(),
        },
    );

    // Background 1: Session A holds real Field F1 (1,000 B + 128 B = 1,128 B) on shard 0.
    let (atx, arx) = channel(64);
    let app_a = runtime.attach("app-a".into(), atx).unwrap();
    let Reply::Handle { handle: field_h } = cmd_ok(
        &runtime,
        &app_a,
        &arx,
        1,
        Command::RegisterField {
            service: svc(&dom0, 0x5101),
            field: 1,
            getter: Some(2),
            setter: None,
            notifier: None,
            initial: Some(vec![0xaa; 1_000].into()),
            initial_wire_prefix: None,
        },
    ) else {
        panic!("expected field handle");
    };
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);

    // Background 2: Session B publishes real 600 B event P1 queued on shard 1.
    let (btx, brx) = channel(64);
    let app_b = runtime.attach("app-b".into(), btx).unwrap();
    let Reply::Handle { handle: ev_h } = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        1,
        Command::RegisterEvent {
            service: key1.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("expected event handle");
    };
    let _ = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        2,
        Command::Provide {
            service: key1.clone(),
        },
    );
    let _ = cmd_ok(
        &runtime,
        &app_b,
        &brx,
        3,
        Command::Publish {
            handle: ev_h,
            payload: vec![0xbb; pub_bg].into(),
            wire_prefix: None,
        },
    );
    {
        let s0 = runtime.test_shard(0);
        let s1 = runtime.test_shard(1);
        assert_eq!(s0.calls_lease.used(), 0);
        assert_eq!(s0.calls_lease.reserved(), 0);
        assert_eq!(s1.calls_lease.used(), pub_bg);
        assert_eq!(s1.calls_lease.reserved(), pub_bg);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg);
    }

    // Sibling callers C and D (same 5-byte name length -> identical weight W on dom0).
    let (ctx, crx) = channel(64);
    let app_c = runtime.attach("app-c".into(), ctx).unwrap();
    let (dtx, drx) = channel(64);
    let app_d = runtime.attach("app-d".into(), dtx).unwrap();
    while p0rx.try_recv().is_ok() {}
    while arx.try_recv().is_ok() {}
    while crx.try_recv().is_ok() {}
    while drx.try_recv().is_ok() {}

    // Step 1: A sends RR1 (500 B, weight W) on shard 0 -> admitted.
    send_cmd(
        &runtime,
        &app_a,
        10,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![1u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr1_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR1, got {other:?}"),
    };
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg + w);
    assert_eq!(runtime.inspect().retained_field_bytes_total, field_bg);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 1);
        assert_eq!(s0.calls_lease.used(), w);
        assert_eq!(s0.calls_lease.reserved(), w);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg + w);
    }

    // Step 2: While RR1 is in-flight, A submits RR2 (weight meta_w > 100 and < session limit).
    // Session call slot is acquired (1 -> 2), session memory fails, call slot rolls back to 1.
    send_cmd(
        &runtime,
        &app_a,
        11,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr2_err = match arx.recv().unwrap() {
        ServerMessage::Result { id: 11, result } => result.unwrap_err(),
        other => panic!("expected RR2 rejection, got {other:?}"),
    };
    assert_eq!(rr2_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(rr2_err.resource_cause, Some(ResourceCause::BytesExhausted));
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg + w);
    assert_eq!(runtime.test_shard(0).calls_lease.used(), w);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg + w);
    assert!(p0rx.try_recv().is_err());

    // Step 3: Keeping RR1 in-flight, same-shard sibling C sends RR3 (500 B, weight W) -> admitted.
    // Global remaining becomes exactly 100 B.
    send_cmd(
        &runtime,
        &app_c,
        20,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![3u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let _rr3_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR3, got {other:?}"),
    };
    assert_eq!(app_c.0.session_quota.pending_calls_used(), 1);
    assert_eq!(app_c.0.session_quota.memory_used(), w);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 2);
        assert_eq!(s0.calls_lease.used(), 2 * w);
        assert_eq!(s0.calls_lease.reserved(), 2 * w);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg + 2 * w);
    }

    // Step 4: Independent caller D (full session headroom) hits global calls_quota -> both session
    // layers (pending_calls AND session_memory) roll back to 0.
    send_cmd(
        &runtime,
        &app_d,
        30,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: Payload::new(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr4_err = match drx.recv().unwrap() {
        ServerMessage::Result { id: 30, result } => result.unwrap_err(),
        other => panic!("expected RR4 global rejection, got {other:?}"),
    };
    assert_eq!(rr4_err.code, ErrorCode::ResourceExhausted);
    assert_eq!(rr4_err.resource_cause, Some(ResourceCause::BytesExhausted));
    assert_eq!(app_d.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_d.0.session_quota.memory_used(), 0);
    assert_eq!(runtime.test_shard(0).calls_lease.used(), 2 * w);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg + 2 * w);

    // Step 5: Provider replies to RR1. Quota releases immediately upon call removal WITHOUT waiting
    // for caller A to consume the result from `arx`!
    send_cmd(
        &runtime,
        &prov0,
        100,
        Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token: rr1_token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![9u8; 64].into(),
            wire_prefix: None,
        },
    );
    assert_eq!(app_a.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls_lease.used(), w);
        // Chunk return rule: slack = 2W - W = W; if slack >= 2*512 returns slack - 512, else keeps 2W.
        let expected_reserved = if w >= 1024 { w + 512 } else { 2 * w };
        assert_eq!(s0.calls_lease.reserved(), expected_reserved);
        assert_eq!(
            runtime.global.calls_quota.leased(),
            pub_bg + expected_reserved
        );
    }
    // Now consume RR1's result from `arx` (proving it was sitting unread while quota was already freed).
    assert!(matches!(
        arx.recv().unwrap(),
        ServerMessage::Result { id: 10, result: Ok(Reply::Response { payload, .. }) } if payload.len() == 64
    ));

    // Consume provider's confirm ack for Reply 100 before Step 7.
    assert!(matches!(
        p0rx.recv().unwrap(),
        ServerMessage::Result {
            id: 100,
            result: Ok(Reply::Accepted)
        }
    ));

    // Step 6: Cancel RR3 (plus duplicate cancel) -> shard 0 used drops to 0 and returns FULL lease.
    let _ = cmd_ok(
        &runtime,
        &app_c,
        &crx,
        21,
        Command::Cancel {
            operation: 20,
            deadline_elapsed: false,
        },
    );
    let _ = cmd_ok(
        &runtime,
        &app_c,
        &crx,
        22,
        Command::Cancel {
            operation: 20,
            deadline_elapsed: false,
        },
    );
    assert_eq!(app_c.0.session_quota.pending_calls_used(), 0);
    assert_eq!(app_c.0.session_quota.memory_used(), 0);
    {
        let s0 = runtime.test_shard(0);
        assert_eq!(s0.calls.len(), 0);
        assert_eq!(s0.calls_lease.used(), 0);
        assert_eq!(s0.calls_lease.reserved(), 0);
        assert_eq!(runtime.global.calls_quota.leased(), pub_bg);
        assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    }

    // Step 7: With background F1 and P1 STILL alive, A retries RR5 (500 B) and succeeds.
    send_cmd(
        &runtime,
        &app_a,
        12,
        Command::Call {
            service: key0.clone(),
            method: 1,
            payload: vec![5u8; 500].into(),
            timeout_ms: 5_000,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    let rr5_token = match p0rx.recv().unwrap() {
        ServerMessage::Event(Event::Invocation { token, .. }) => token,
        other => panic!("expected Invocation for RR5, got {other:?}"),
    };
    send_cmd(
        &runtime,
        &prov0,
        101,
        Command::Reply {
            confirm: false,
            sdk_failure: None,
            timing: None,
            token: rr5_token,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: Payload::new(),
            wire_prefix: None,
        },
    );
    assert!(matches!(
        arx.recv().unwrap(),
        ServerMessage::Result {
            id: 12,
            result: Ok(Reply::Response { .. })
        }
    ));
    assert_eq!(app_a.0.session_quota.memory_used(), field_bg);
    assert_eq!(runtime.global.calls_quota.leased(), pub_bg);

    // Step 8: Unload background F1 and P1 and disconnect all -> every pool returns strictly to 0.
    let _ = cmd_ok(
        &runtime,
        &app_a,
        &arx,
        13,
        Command::Release { handle: field_h },
    );
    assert_eq!(app_a.0.session_quota.memory_used(), 0);
    let (taken_p1, more_p1) = runtime.take_network_publications(&dom1, 16, usize::MAX);
    assert!(!more_p1);
    assert_eq!(taken_p1.len(), 1);
    drop(taken_p1);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    assert_eq!(runtime.test_shard(1).calls_lease.used(), 0);
    assert_eq!(runtime.test_shard(1).calls_lease.reserved(), 0);

    for sess in [&app_a, &app_b, &app_c, &app_d, &prov0] {
        runtime.disconnect(sess);
    }
    assert_eq!(runtime.global.registrations_used(), 0);
    assert_eq!(runtime.global.calls_quota.leased(), 0);
    for s in 0..2 {
        let shard = runtime.test_shard(s);
        assert_eq!(shard.registry.registrations().len(), 0);
        assert_eq!(shard.calls_lease.used(), 0);
        assert_eq!(shard.calls_lease.reserved(), 0);
    }
}

#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn direct_pending_records_allow_over_1024_and_enforce_byte_bound() {
    let mut submit = DirectSubmit::new(Instant::now());
    let deadline = Instant::now() + Duration::from_secs(60);
    let max_calls = DIRECT_PENDING_BYTES / DIRECT_PENDING_REQUEST_WEIGHT;
    assert!(max_calls > 1024);
    for id in 1..=2048u64 {
        assert!(submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT).is_ok());
        let op = DIRECT_OP_BIT | id;
        submit
            .insert_call(
                op,
                PendingDirectCall {
                    key: test_grant_key(1),
                    generation: 1,
                    deadline,
                    deliver: DirectDeliver::TestHook(Box::new(|_, _| {})),
                    e2e_check: None,
                },
            )
            .unwrap();
        assert!(submit.core.mark_call_sent(op, 1));
    }
    assert_eq!(submit.pending_deliveries.len(), 2048);
    assert_eq!(
        submit.core.pending_bytes(),
        2048 * DIRECT_PENDING_REQUEST_WEIGHT
    );
    for id in 2049..=(max_calls as u64) {
        assert!(submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT).is_ok());
        let op = DIRECT_OP_BIT | id;
        submit
            .insert_call(
                op,
                PendingDirectCall {
                    key: test_grant_key(1),
                    generation: 1,
                    deadline,
                    deliver: DirectDeliver::TestHook(Box::new(|_, _| {})),
                    e2e_check: None,
                },
            )
            .unwrap();
        assert!(submit.core.mark_call_sent(op, 1));
    }
    assert_eq!(
        submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT),
        Err((
            max_calls * DIRECT_PENDING_REQUEST_WEIGHT,
            DIRECT_PENDING_BYTES,
            DIRECT_PENDING_REQUEST_WEIGHT
        ))
    );
    assert!(submit.remove_call(DIRECT_OP_BIT | 1).is_some());
    assert!(submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT).is_ok());
    let drained = submit.drain_all();
    assert_eq!(drained.calls.len(), max_calls - 1);
    assert!(drained.acks.is_empty());
    assert_eq!(submit.core.pending_bytes(), 0);
}

#[test]
fn early_reply_is_ignored_without_consuming_waiter_even_when_delayed() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, mut peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    let op_id = DIRECT_OP_BIT | 77;
    let (tx, rx) = mpsc::channel();
    conn.submit
        .lock()
        .insert_call(
            op_id,
            PendingDirectCall {
                key: test_grant_key(10),
                generation: 5,
                deadline: Instant::now() + Duration::from_secs(5),
                deliver: DirectDeliver::TestHook(Box::new(move |id, result| {
                    tx.send((id, result)).unwrap();
                })),
                e2e_check: None,
            },
        )
        .unwrap();
    // Capture `sent` at header receive time while write has not finished yet.
    let early_mark = conn.claim_reply_waiter(5, op_id);
    assert!(matches!(early_mark, ClaimedReply::Early));
    // Even if full write finishes before the early reply is processed, the
    // receive-time mark ensures the early reply is ignored without consuming waiter.
    assert!(conn.submit.lock().core.mark_call_sent(op_id, 5));
    conn.handle_reply(
        5,
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        FLAG_CONFIRM,
        None,
        None,
        Payload::from(vec![42]),
        None,
        1,
        early_mark,
    );
    assert!(rx.try_recv().is_err(), "early reply must not complete call");
    assert!(conn.submit.lock().pending_deliveries.contains_key(&op_id));

    let (ack_tx, ack_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let msg = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        ack_tx.send(msg).unwrap();
    });
    match ack_rx.recv_timeout(Duration::from_secs(2)).unwrap() {
        DirectMessage::ReplyAck {
            generation,
            operation_id,
            status,
        } => {
            assert_eq!((generation, operation_id), (5, op_id));
            assert_eq!(status, ReplyAckStatus::Rejected);
        }
        other => panic!("expected ReplyAck::Rejected, got {other:?}"),
    }

    // Legitimate reply received after `sent == true` completes the original waiter.
    let normal_mark = conn.claim_reply_waiter(5, op_id);
    assert!(matches!(normal_mark, ClaimedReply::Waiter(_)));
    conn.handle_reply(
        5,
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        0,
        None,
        None,
        Payload::from(b"real-pong".to_vec()),
        None,
        9,
        normal_mark,
    );
    let (actual_id, res) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(actual_id, op_id);
    assert_eq!(res.unwrap().payload.as_slice(), b"real-pong");
}

#[test]
fn idle_write_completes_sync_and_fast_normal_reply_succeeds() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, mut peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    manager.install_test_caller_grant(
        test_grant_key(11),
        1,
        test_service(),
        vec![1],
        10,
        conn.clone(),
    );
    let (tx, rx) = mpsc::channel();
    let op_id = conn
        .submit_request(
            conn.submit.lock(),
            test_grant_key(11),
            1,
            1,
            None,
            Payload::from(b"ping".to_vec()),
            Instant::now() + Duration::from_secs(2),
            local_deadline(Duration::from_secs(2)),
            true,
            None,
            DirectDeliver::TestHook(Box::new(move |id, res| tx.send((id, res)).unwrap())),
        )
        .unwrap();
    assert!(conn.submit.lock().pending_deliveries.contains_key(&op_id));
    let (req_tx, req_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let req = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        req_tx.send(req).unwrap();
    });
    match req_rx.recv_timeout(Duration::from_secs(2)).unwrap() {
        DirectMessage::Request {
            operation_id,
            method,
            deadline,
            payload,
            ..
        } => {
            assert_eq!(operation_id, op_id);
            assert_eq!(method, 1);
            assert_eq!(deadline.kind, LocalDeadline::current_clock());
            assert_eq!(deadline.is_expired(), Some(false));
            assert_eq!(payload.as_slice(), b"ping");
        }
        other => panic!("expected Request, got {other:?}"),
    }
    let mark = conn.claim_reply_waiter(1, op_id);
    assert!(matches!(mark, ClaimedReply::Waiter(_)));
    conn.handle_reply(
        1,
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        0,
        None,
        None,
        Payload::from(b"pong".to_vec()),
        None,
        4,
        mark,
    );
    let (id, res) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(id, op_id);
    assert_eq!(res.unwrap().payload.as_slice(), b"pong");
}

#[test]
fn partial_write_preserves_frame_order_and_marks_sent_on_completion() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, mut peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    manager.install_test_caller_grant(
        test_grant_key(12),
        1,
        test_service(),
        vec![1],
        20,
        conn.clone(),
    );
    let large_len = 2 * 1024 * 1024;
    let large_payload = vec![0xab; large_len];
    let (done_tx, done_rx) = mpsc::channel();
    let (tx1, rx1) = mpsc::channel();
    let op1 = conn
        .submit_request(
            conn.submit.lock(),
            test_grant_key(12),
            1,
            1,
            None,
            Payload::from(large_payload),
            Instant::now() + Duration::from_secs(5),
            local_deadline(Duration::from_secs(5)),
            true,
            None,
            DirectDeliver::TestHook(Box::new(move |id, res| tx1.send((id, res)).unwrap())),
        )
        .unwrap();
    let (tx2, rx2) = mpsc::channel();
    let op2 = conn
        .submit_request(
            conn.submit.lock(),
            test_grant_key(12),
            1,
            1,
            None,
            Payload::from(b"after".to_vec()),
            Instant::now() + Duration::from_secs(5),
            local_deadline(Duration::from_secs(5)),
            true,
            None,
            DirectDeliver::TestHook(Box::new(move |id, res| tx2.send((id, res)).unwrap())),
        )
        .unwrap();
    manager.pools.io.handle().unwrap().spawn(async move {
        let first = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        let second = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        done_tx.send((first, second)).unwrap();
    });
    let (first, second) = done_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    match (first, second) {
        (
            DirectMessage::Request {
                operation_id: id1,
                payload: p1,
                ..
            },
            DirectMessage::Request {
                operation_id: id2,
                payload: p2,
                ..
            },
        ) => {
            assert_eq!(id1, op1);
            assert_eq!(p1.len(), large_len);
            assert!(p1.as_slice().iter().all(|b| *b == 0xab));
            assert_eq!(id2, op2);
            assert_eq!(p2.as_slice(), b"after");
        }
        other => panic!("unexpected frames: {other:?}"),
    }
    let end = Instant::now() + Duration::from_secs(2);
    while conn.outstanding.load(Ordering::Acquire) != 0 {
        assert!(Instant::now() < end, "writer did not finish draining");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(conn.submit.lock().pending_deliveries.contains_key(&op1));
    assert!(conn.submit.lock().pending_deliveries.contains_key(&op2));
    let c1 = conn.claim_reply_waiter(1, op1);
    assert!(matches!(c1, ClaimedReply::Waiter(_)));
    conn.handle_reply(
        1,
        op1,
        message_type::RESPONSE,
        0,
        0,
        None,
        None,
        Payload::new(),
        None,
        0,
        c1,
    );
    let c2 = conn.claim_reply_waiter(1, op2);
    assert!(matches!(c2, ClaimedReply::Waiter(_)));
    conn.handle_reply(
        1,
        op2,
        message_type::RESPONSE,
        0,
        0,
        None,
        None,
        Payload::new(),
        None,
        0,
        c2,
    );
    assert!(rx1.recv_timeout(Duration::from_secs(1)).unwrap().1.is_ok());
    assert!(rx2.recv_timeout(Duration::from_secs(1)).unwrap().1.is_ok());
}

#[test]
fn zero_byte_queued_expired_request_is_dropped_without_writing() {
    let io = super::super::super::IoPool::new(1, None).unwrap();
    let _enter = io.handle().unwrap().enter();
    let (a, peer) = tokio::net::UnixStream::pair().unwrap();
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn, mut rx) = DirectConnection::new(
        Arc::downgrade(&manager),
        "caller".into(),
        1,
        1,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider".into(),
        DirectRole::Caller,
        Arc::new(a.into()),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
    );
    let op_id = DIRECT_OP_BIT | 991;
    let (tx, res_rx) = mpsc::channel();
    let expired_ld = LocalDeadline {
        kind: LocalDeadline::current_clock(),
        deadline_ns: LocalDeadline::now_ns(LocalDeadline::current_clock())
            .unwrap()
            .saturating_sub(1_000_000),
    };
    let mut head_buf = [0u8; 64];
    let head_len =
        encode_direct_request_head(1, op_id, 1, 0, expired_ld, None, 0, &mut head_buf).unwrap();
    let permit = conn
        .send_budget
        .clone()
        .try_acquire_many_owned(head_len as u32)
        .unwrap();
    conn.submit
        .lock()
        .insert_call(
            op_id,
            PendingDirectCall {
                key: test_grant_key(19),
                generation: 1,
                deadline: Instant::now() - Duration::from_millis(10),
                deliver: DirectDeliver::TestHook(Box::new(move |id, res| {
                    tx.send((id, res)).unwrap();
                })),
                e2e_check: None,
            },
        )
        .unwrap();
    conn.send_queue
        .try_send(DirectQueued {
            op: QueuedOp::Request(op_id),
            generation: 1,
            deadline: Some(expired_ld),
            written: 0,
            head: DirectHead(head_buf, head_len),
            payload: Payload::new(),
            _permit: permit,
        })
        .unwrap();
    let job = rx.try_recv().unwrap();
    let out = conn.output.clone();
    let c = conn.clone();
    let (done_tx, done_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        drain_direct_frame(&c, &out, job).await.unwrap();
        done_tx.send(()).unwrap();
    });
    done_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let (actual_id, res) = res_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(actual_id, op_id);
    assert_eq!(res.unwrap_err().code, ErrorCode::Timeout);
    let mut buf = [0u8; 1];
    assert_eq!(
        peer.try_read(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "expired zero-byte queued request must not write any bytes"
    );
}

#[test]
fn cancel_before_request_duplicate_and_expired_requests_prevent_execution() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn, _peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller",
    );
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let seen_deadlines = Arc::new(Mutex::new(Vec::new()));
    let sd_clone = seen_deadlines.clone();
    let handler: RequestHandler = Arc::new(move |req, resp| {
        hits_clone.fetch_add(1, Ordering::Relaxed);
        sd_clone
            .lock()
            .push((req.context.deadline_unix_ms, req.context.deadline_local));
        resp.submit(MethodResponse::response(ReturnCode::Ok, req.payload));
    });
    {
        let mut book = app.book.lock();
        book.open_local_offer(test_service());
        book.requests.insert((test_service(), 1), (1, handler));
    }
    conn.provider.lock().install_slot(
        2,
        test_grant_key(20),
        test_service(),
        &[1].into_iter().collect(),
    );
    let cancelled_op = DIRECT_OP_BIT | 1;
    let valid_ld = local_deadline(Duration::from_secs(5));
    let expired_ld = LocalDeadline {
        kind: LocalDeadline::current_clock(),
        deadline_ns: LocalDeadline::now_ns(LocalDeadline::current_clock())
            .unwrap()
            .saturating_sub(1_000_000),
    };
    conn.handle_cancel(2, cancelled_op);
    conn.handle_request(
        false,
        &app,
        2,
        cancelled_op,
        1,
        valid_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    conn.handle_request(
        false,
        &app,
        2,
        DIRECT_OP_BIT | 99,
        1,
        expired_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    let normal_op = DIRECT_OP_BIT | 2;
    conn.handle_request(
        false,
        &app,
        2,
        normal_op,
        1,
        valid_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    conn.handle_request(
        false,
        &app,
        2,
        normal_op,
        1,
        valid_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    let end = Instant::now() + Duration::from_secs(2);
    while hits.load(Ordering::Acquire) == 0 {
        assert!(Instant::now() < end, "handler never ran");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(30));
    assert_eq!(hits.load(Ordering::Acquire), 1);
    let recorded = seen_deadlines.lock();
    assert!(recorded[0].0 > 0, "deadline_unix_ms must be populated");
    assert_eq!(recorded[0].1, Some(valid_ld));
}

#[test]
fn single_outcome_race_delivers_once_and_disconnect_revokes_all() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn, _peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    let (conn2, _peer2, _app2) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    manager.install_test_caller_grant(
        test_grant_key(30),
        1,
        test_service(),
        vec![1],
        100,
        conn.clone(),
    );
    manager.install_test_caller_grant(
        test_grant_key(31),
        2,
        test_service(),
        vec![2],
        101,
        conn2.clone(),
    );
    assert_eq!(manager.grant_count(), 2);

    let op_id = DIRECT_OP_BIT | 500;
    let (tx, rx) = mpsc::channel();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op_id,
                PendingDirectCall {
                    key: test_grant_key(30),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |id, res| {
                        tx.send((id, res)).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(op_id, 1);
    }
    let c1 = conn.clone();
    let c2 = conn.clone();
    let t1 = std::thread::spawn(move || {
        let claimed = c1.claim_reply_waiter(1, op_id);
        c1.handle_reply(
            1,
            op_id,
            message_type::RESPONSE,
            0,
            0,
            None,
            None,
            Payload::from(b"win".to_vec()),
            None,
            3,
            claimed,
        );
    });
    let t2 = std::thread::spawn(move || {
        let _ = c2.cancel_call(op_id);
    });
    t1.join().unwrap();
    t2.join().unwrap();
    assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap().0, op_id);
    assert!(rx.try_recv().is_err());

    manager.on_control_disconnect(&err(ErrorCode::Disconnected, "daemon killed"));
    assert_eq!(manager.grant_count(), 0);
    assert!(conn.is_closed_for_test());
    assert!(conn2.is_closed_for_test());
}

#[test]
fn deferred_reply_reserves_result_bytes_before_ack_accepted() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, mut peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    let pool = manager.pools.results.clone();
    // Hold result budget so the 1 MiB reply fails capacity reservation.
    let total = super::super::super::CALLBACK_RESULT_BYTES;
    let held = pool
        .bytes
        .clone()
        .try_acquire_many_owned((total - 256) as u32)
        .unwrap();
    let res1 = pool.reserve(256).unwrap();
    let tracker = Arc::new(CallbackTracker::default());
    let (tx1, rx1) = tokio::sync::oneshot::channel();
    let op1 = DIRECT_OP_BIT | 601;
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op1,
                PendingDirectCall {
                    key: test_grant_key(61),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::Result(DirectResultCommitter {
                        pool: pool.clone(),
                        reservation: res1,
                        accepted_work: tracker.acquire(),
                        context: 1,
                        completion: MethodCompletion::Awaited(tx1),
                    }),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(op1, 1);
    }
    let claimed1 = conn.claim_reply_waiter(1, op1);
    conn.handle_reply(
        1,
        op1,
        message_type::RESPONSE,
        return_code::OK,
        FLAG_CONFIRM,
        None,
        None,
        Payload::from(vec![1u8; 1024 * 1024]),
        None,
        1024 * 1024,
        claimed1,
    );
    let outcome1 = rx1.blocking_recv().unwrap().result.outcome;
    assert!(matches!(
        outcome1,
        RequestOutcome::Failed(e) if e.code == ErrorCode::ResourceExhausted
    ));
    assert!(manager.rejections().has_active());
    let (ack_tx, ack_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let a1 = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        ack_tx.send((a1, peer)).unwrap();
    });
    let (a1, mut peer) = ack_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(matches!(
        a1,
        DirectMessage::ReplyAck {
            operation_id,
            status: ReplyAckStatus::ResourceExhausted,
            ..
        } if operation_id == op1
    ));

    // Release held bytes; next reply commits Ok, sends Accepted, and clears rejection.
    drop(held);
    let res2 = pool.reserve(256).unwrap();
    let (tx2, rx2) = tokio::sync::oneshot::channel();
    let op2 = DIRECT_OP_BIT | 602;
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op2,
                PendingDirectCall {
                    key: test_grant_key(61),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::Result(DirectResultCommitter {
                        pool,
                        reservation: res2,
                        accepted_work: tracker.acquire(),
                        context: 2,
                        completion: MethodCompletion::Awaited(tx2),
                    }),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(op2, 1);
    }
    let claimed2 = conn.claim_reply_waiter(1, op2);
    conn.handle_reply(
        1,
        op2,
        message_type::RESPONSE,
        return_code::OK,
        FLAG_CONFIRM,
        None,
        None,
        Payload::from(vec![2u8; 1024]),
        None,
        1024,
        claimed2,
    );
    assert!(matches!(
        rx2.blocking_recv().unwrap().result.outcome,
        RequestOutcome::Response(r) if r.payload.len() == 1024
    ));
    let (ack2_tx, ack2_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let a2 = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        ack2_tx.send(a2).unwrap();
    });
    assert!(matches!(
        ack2_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        DirectMessage::ReplyAck {
            operation_id,
            status: ReplyAckStatus::Accepted,
            ..
        } if operation_id == op2
    ));
    assert!(!manager.rejections().has_active());
}

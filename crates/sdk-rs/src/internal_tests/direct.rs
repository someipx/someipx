static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);
use super::super::{Application, CallbackTracker, Config, ControlState, RequestHandler};
use super::*;
use crate::engine::test_support::Peer;
use someipx_ipc::direct::read_direct_frame_async;
use someipx_ipc::{GrantKey, MAX_FRAME, Reply, ServerMessage};
use std::sync::mpsc;

fn test_service() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn test_service_2() -> ServiceId {
    ServiceId {
        service_id: 0x5678,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn test_grant_key(grant_id: u64) -> GrantKey {
    GrantKey {
        issuer_boot: 1,
        grant_id,
    }
}

fn local_deadline(d: Duration) -> LocalDeadline {
    LocalDeadline::from_timeout(d).expect("cross-process clock available on macOS/Linux")
}

fn test_pools() -> Arc<super::super::SdkPools> {
    super::super::SdkPools::new(
        super::super::WorkerCounts::validate(1, 1, 1, 1).unwrap(),
        None,
    )
    .unwrap()
}

fn make_pair_on_reactor(
    manager: &Arc<DirectManager>,
    role: DirectRole,
    peer_session: Session,
    peer_app: &str,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let (conn, rx) = DirectConnection::new(
        Arc::downgrade(manager),
        "test-app".into(),
        1,
        1,
        peer_session,
        peer_app.into(),
        role,
        Arc::new(a.into()),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
        None,
    );
    let path = std::env::temp_dir().join(format!(
        "sx-direct-dummy-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 99,
                generation: 1,
            },
        );
        while peer.read().is_ok() {}
    });
    let client = Arc::new(Client::connect(&path, "test-app", "").unwrap());
    let _ = std::fs::remove_file(&path);
    drop(server);
    let app = Inner::for_test(client, HashMap::new(), Duration::from_secs(1));
    let writer_conn = conn.clone();
    let writer_out = conn.output.clone();
    let mut stop = conn.stop.subscribe();
    let mut queue = rx;
    manager.pools.io.handle().unwrap().spawn(async move {
        loop {
            let job = tokio::select! {
                biased;
                _ = stop.changed() => break,
                item = queue.recv() => match item { Some(j) => j, None => break },
            };
            let generation = job.generation;
            if drain_direct_frame(&writer_conn, &writer_out, job)
                .await
                .is_err()
            {
                break;
            }
            writer_conn.finish_queued_write(generation);
            writer_conn.outstanding.fetch_sub(1, Ordering::Release);
        }
    });
    (conn, b, app)
}

/// Run the production reader and writer to observe peer replies and EOF.
fn make_live_pair_on_reactor(
    manager: &Arc<DirectManager>,
    role: DirectRole,
    peer_session: Session,
    peer_app: &str,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    let (dummy, b, app) = make_pair_on_reactor(manager, role, peer_session, peer_app);
    drop(b);
    dummy.fail_all("test_replaced", DirectConnection::disconnected_err());
    let io = manager.pools.io.handle().unwrap();
    let _enter = io.enter();
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let output = local_transport::Output::from(a);
    let (conn, rx) = DirectConnection::new(
        Arc::downgrade(manager),
        "test-app".into(),
        1,
        1,
        peer_session,
        peer_app.into(),
        role,
        Arc::new(output),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
        None,
    );
    conn.spawn_tasks(&app, rx, &io).unwrap();
    (conn, b, app)
}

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
    let io = super::super::IoPool::new(1, None).unwrap();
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
        None,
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
        conn.clone(),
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
    let total = super::super::CALLBACK_RESULT_BYTES;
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

#[test]
fn provider_receive_rejection_sets_flag_and_service_revoke_isolates_independent_services() {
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
        "caller-1",
    );
    let key1 = test_grant_key(71);
    let key2 = test_grant_key(72);
    conn.provider
        .lock()
        .install_slot(1, key1, test_service(), &[1].into_iter().collect());
    let (other, _other_peer, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        conn.peer_session,
        "caller-2",
    );
    other
        .provider
        .lock()
        .install_slot(1, key2, test_service_2(), &[1].into_iter().collect());
    for (k, s, endpoint) in [
        (key1, test_service(), &conn),
        (key2, test_service_2(), &other),
    ] {
        manager.state.lock().grants.insert(
            (k, 1),
            GrantRecord {
                subscription: None,
                role: DirectRole::Provider,
                service: s,
                methods: [1].into_iter().collect(),
                token_handle: 0,
                conn: endpoint.clone(),
            },
        );
    }
    let ld = local_deadline(Duration::from_secs(5));
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 1,
        1,
        ld,
        None,
        Payload::new(),
        Some(ByteBudgetRejection {
            used: IPC_QUEUE_BYTES,
            limit: IPC_QUEUE_BYTES,
            requested: 1024,
        }),
        1024,
    );
    assert_ne!(
        conn.rejected_flags.load(Ordering::Acquire) & REJ_RECEIVE_BYTES,
        0
    );
    assert!(manager.rejections().has_active());

    manager.revoke_provider_service(test_service());
    assert!(conn.is_closed_for_test());
    assert!(!other.is_closed_for_test());
    assert_eq!(manager.grant_count(), 1);
    assert!(manager.state.lock().grants.contains_key(&(key2, 1)));
}

#[test]
fn callback_slot_and_byte_rejections() {
    let ready =
        super::super::ThreadCallbacks::new("test", super::super::SdkThreadRole::Business, 1, None)
            .unwrap();
    let pool = super::super::Callbacks::new(ready);
    let held = pool
        .incoming_slots
        .clone()
        .try_acquire_many_owned(super::super::CALLBACK_SLOTS as u32)
        .unwrap();
    let Err(slot_err) = pool.reserve_invocation(0) else {
        panic!("expected incoming slot exhaustion");
    };
    assert_eq!(slot_err.kind, ResourceKind::CallbackIncomingSlots);
    assert_eq!(slot_err.cause, ResourceCause::ItemsExhausted);
    assert_eq!(slot_err.used, super::super::CALLBACK_SLOTS as u64);
    assert_eq!(slot_err.limit, super::super::CALLBACK_SLOTS as u64);
    assert_eq!(slot_err.requested, 2);
    drop(held);

    let oversize = super::super::CALLBACK_INCOMING_BYTES;
    let Err(bytes_err) = pool.reserve_invocation(oversize) else {
        panic!("expected incoming byte oversize rejection");
    };
    assert_eq!(bytes_err.kind, ResourceKind::CallbackIncomingBytes);
    assert_eq!(bytes_err.cause, ResourceCause::SingleItemTooLarge);
    assert_eq!(
        bytes_err.limit,
        super::super::CALLBACK_INCOMING_BYTES as u64
    );
    assert_eq!(
        bytes_err.requested,
        ((oversize + super::super::CALLBACK_PAYLOAD_OVERHEAD) * 2) as u64
    );
    // Verify UnavailableReason export compiles cleanly.
}

#[test]
fn expired_request_in_serial_queue_never_invokes_handler() {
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
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let handler: RequestHandler = Arc::new(move |req, resp| {
        if hits_clone.fetch_add(1, Ordering::Relaxed) == 0 {
            entered_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(2));
        }
        resp.submit(MethodResponse::response(ReturnCode::Ok, req.payload));
    });
    {
        let mut book = app.book.lock();
        book.open_local_offer(test_service());
        book.requests.insert((test_service(), 1), (1, handler));
    }
    conn.provider.lock().install_slot(
        1,
        test_grant_key(88),
        test_service(),
        &[1].into_iter().collect(),
    );
    let long_ld = local_deadline(Duration::from_secs(5));
    let short_ld = local_deadline(Duration::from_millis(40));
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 1,
        1,
        long_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    // Queue second request while first holds serial worker, then wait past deadline.
    conn.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 2,
        1,
        short_ld,
        None,
        Payload::new(),
        None,
        0,
    );
    std::thread::sleep(Duration::from_millis(70));
    release_tx.send(()).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    assert_eq!(hits.load(Ordering::Acquire), 1);
}

#[test]
fn revoke_token_grants_closes_all_caller_routes() {
    let manager = Arc::new(DirectManager::new(
        "caller".into(),
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        test_pools(),
    ));
    let svc = test_service();

    let (conn1, peer1, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 10,
            generation: 1,
        },
        "provider-1",
    );
    let (conn2, peer2, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 11,
            generation: 1,
        },
        "provider-2",
    );
    manager.install_test_caller_grant(test_grant_key(101), 1, svc, vec![1], 55, conn1.clone());
    manager.install_test_caller_grant(test_grant_key(102), 1, svc, vec![2], 55, conn2.clone());
    assert!(manager.route_status(55, 1));
    assert!(manager.route_status(55, 2));
    manager.revoke_token_grants(55);
    assert!(!manager.route_status(55, 1));
    assert!(!manager.route_status(55, 2));
    assert!(conn1.is_closed_for_test() && conn2.is_closed_for_test());
    drop((peer1, peer2));
}

#[test]
fn direct_request_expired_before_write_sends_zero_bytes() {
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
    let (conn, mut peer, _app) = make_live_pair_on_reactor(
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
        test_grant_key(921),
        1,
        test_service(),
        vec![1],
        11,
        conn.clone(),
    );
    let now = LocalDeadline::from_timeout(Duration::from_secs(1)).unwrap();
    let expired = LocalDeadline {
        kind: now.kind,
        deadline_ns: now.deadline_ns.saturating_sub(5_000_000_000),
    };
    assert_eq!(expired.is_expired(), Some(true));
    let deliver = DirectDeliver::TestHook(Box::new(|_, _| panic!("must not deliver")));
    let result = conn.submit_request(
        conn.submit.lock(),
        test_grant_key(921),
        1,
        1,
        None,
        Payload::from(b"stale".to_vec()),
        Instant::now() - Duration::from_secs(1),
        expired,
        true,
        None,
        deliver,
    );
    assert_eq!(result.unwrap_err().code, ErrorCode::Timeout);
    assert_eq!(conn.submit.lock().pending_deliveries.len(), 0);
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);

    let (rx_tx, rx_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(
            Duration::from_millis(60),
            tokio::io::AsyncReadExt::read(&mut peer, &mut buf),
        )
        .await;
        rx_tx.send(res).unwrap();
    });
    assert!(
        rx_rx.recv_timeout(Duration::from_secs(1)).unwrap().is_err(),
        "expired request wrote bytes to socket"
    );
}

#[test]
fn second_control_loss_during_reconnect_drops_grants() {
    let listener_path = std::env::temp_dir().join(format!(
        "sx-reconcile-race-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    drop(server);

    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let current = app.inner.client();
    app.inner
        .direct
        .on_control_disconnect(&DirectConnection::disconnected_err());
    app.inner.begin_reconnect(current.clone());
    let session = current.session();
    let caller = Session { id: 2, ..session };
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(DirectGrant {
                channel: 1,
                key: test_grant_key(931),
                generation: 1,
                role: DirectRole::Provider,
                service: ServiceKey {
                    domain: "local".into(),
                    service_id: 0x1234,
                    instance_id: 1,
                    major: 1,
                },
                minor: 0,
                methods: vec![1],
                fire_and_forget: vec![],
                subscription: None,
                provider_resource: ControlResourceRef {
                    session,
                    handle: 11,
                },
                token_resource: ControlResourceRef {
                    session: caller,
                    handle: 12,
                },
                peer: DirectPeerRef {
                    session: caller,
                    application: "caller".into(),
                },
            }),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 1);
    assert_eq!(app.control_state(), ControlState::Reconciling);
    app.inner
        .connection_closed(&current, err(ErrorCode::Disconnected, "second disconnect"));
    assert_eq!(app.control_state(), ControlState::Offline);
    assert_eq!(app.inner.direct.grant_count(), 0);
}

#[test]
fn closed_route_returns_unsent_work_and_removes_route_before_reentry() {
    let session = Session {
        boot: 1,
        id: 1,
        generation: 1,
    };
    let manager = Arc::new(DirectManager::new("caller".into(), session, test_pools()));
    let (conn, peer, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session { id: 2, ..session },
        "provider",
    );
    let key = test_grant_key(103);
    manager.install_test_caller_grant(key, 1, test_service(), vec![1], 100, conn.clone());
    let attempt = || {
        let (tx, _rx) = tokio::sync::oneshot::channel();
        let iface: someipx_config::ServiceContract = serde_json::from_value(serde_json::json!({
            "domain": "local",
            "service_id": test_service().service_id,
            "instance_id": test_service().instance_id,
            "major": test_service().major,
            "methods": [{ "id": 1, "transport": "tcp" }]
        }))
        .unwrap();
        manager.try_submit_call(
            &app,
            100,
            session,
            &Arc::new(CallbackTracker::default()),
            test_service(),
            &iface,
            1,
            Payload::from(b"unsent"),
            Duration::from_secs(1),
            0,
            MethodCompletion::Awaited(tx),
        )
    };
    // Mismatched route key -> RejectInactive (StaleHandle).
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = test_grant_key(999);
    assert!(matches!(attempt(), Err(DirectMiss::Err(e)) if e.code == ErrorCode::StaleHandle));
    manager.routes.write().get_mut(&(100, 1)).unwrap().key = key;
    // Detached slot -> FallbackCentralized (NoRoute with unsent payload).
    conn.submit.lock().core.detach_grant(1);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    conn.submit.lock().core.install_grant(
        1,
        Some(DirectCallerSlot {
            key: to_proto_grant_key(key),
            token_handle: HandleId(100),
            methods: [1].into_iter().collect(),
            fire_and_forget: Default::default(),
            active: true,
            draining: false,
        }),
    );
    conn.closed.store(true, Ordering::Release);
    assert!(matches!(attempt(), Err(DirectMiss::NoRoute(p, _)) if p.as_slice() == b"unsent"));
    conn.closed.store(false, Ordering::Release);
    let (tx, rx) = mpsc::channel();
    let reentry = manager.clone();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                DIRECT_OP_BIT | 122,
                PendingDirectCall {
                    key,
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(1),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, result| {
                        assert!(result.is_err());
                        assert!(!reentry.route_status(100, 1));
                        assert_eq!(reentry.grant_count(), 0);
                        tx.send(()).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 122, 1);
    }
    conn.fail_all("test", DirectConnection::disconnected_err());
    conn.fail_all("test_again", DirectConnection::disconnected_err());
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(rx.try_recv().is_err());
    match peer.try_read(&mut [0; 1]) {
        Ok(n) => assert_eq!(n, 0),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
    }
}

#[test]
fn shared_socket_reuses_connection_and_single_grant_detach_keeps_peer_grants_alive() {
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let listener_path = std::env::temp_dir().join(format!(
        "sx-shared-sock-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    let current = app.inner.client();
    let session = current.session();
    let provider = Session {
        id: session.id + 1,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let make_grant = |id: u64, method: u16| DirectGrant {
        channel: 1,
        key: test_grant_key(id),
        generation: id,
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![method],
        fire_and_forget: vec![],
        subscription: None,
        provider_resource: ControlResourceRef {
            session: provider,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider,
            application: "provider".into(),
        },
    };
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(1, 1)),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(2, 2)),
            endpoint: None,
        },
    );
    assert_eq!(app.inner.direct.grant_count(), 2);
    assert!(app.inner.direct.route_status(42, 1));
    assert!(app.inner.direct.route_status(42, 2));
    let (conn1, conn2) = {
        let routes = app.inner.direct.routes.read();
        (routes[&(42, 1)].conn.clone(), routes[&(42, 2)].conn.clone())
    };
    assert!(Arc::ptr_eq(&conn1, &conn2));

    // Attach a pending call on grant 1 and a pending call on grant 2.
    let (tx1, rx1) = mpsc::channel();
    let (tx2, rx2) = mpsc::channel();
    {
        let mut submit = conn1.submit.lock();
        submit
            .insert_call(
                DIRECT_OP_BIT | 10,
                PendingDirectCall {
                    key: test_grant_key(1),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                        tx1.send(r).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 10, 1);
        submit
            .insert_call(
                DIRECT_OP_BIT | 20,
                PendingDirectCall {
                    key: test_grant_key(2),
                    generation: 2,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                        tx2.send(r).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(DIRECT_OP_BIT | 20, 2);
    }

    // Revoking grant 1 removes only grant 1 and keeps the shared socket and grant 2 alive.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(1),
        1,
        err(ErrorCode::Cancelled, "method 1 released"),
        false,
    );
    assert!(rx1.recv_timeout(Duration::from_secs(1)).unwrap().is_err());
    assert!(rx2.try_recv().is_err());
    assert!(!conn1.is_closed_for_test());
    assert!(!app.inner.direct.route_status(42, 1));
    assert!(app.inner.direct.route_status(42, 2));
    assert_eq!(app.inner.direct.grant_count(), 1);

    // Revoking grant 2 (last grant) closes the shared socket and fails grant 2's call.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(2),
        2,
        err(ErrorCode::Cancelled, "method 2 released"),
        false,
    );
    assert!(rx2.recv_timeout(Duration::from_secs(1)).unwrap().is_err());
    assert!(conn1.is_closed_for_test());
    assert!(!app.inner.direct.route_status(42, 2));
    assert_eq!(app.inner.direct.grant_count(), 0);
    drop(peer);
    drop(app);
    let _ = server.join();
}

#[test]
fn detached_grants_survive_global_id_jumps_and_record_eviction() {
    use someipx_protocol::direct::{DETACHED_GRANTS_CAPACITY, DetachedGrants};
    let mut detached = DetachedGrants::default();
    detached.record(10);
    detached.record(10 + 10_000);
    assert!(detached.contains(10));
    assert!(detached.contains(10_010));
    assert!(!detached.maybe_evicted(10));

    for i in 1..=DETACHED_GRANTS_CAPACITY as u64 {
        detached.record(20_000 + i);
    }
    assert!(!detached.contains(10));
    assert!(detached.maybe_evicted(10));
    assert!(detached.contains(20_000 + DETACHED_GRANTS_CAPACITY as u64));
    assert!(!detached.maybe_evicted(20_000 + DETACHED_GRANTS_CAPACITY as u64));
}

#[test]
fn rejected_incremental_grant_records_generation_on_shared_socket() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    let listener_path = std::env::temp_dir().join(format!(
        "someipx-reject-inc-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_file(&listener_path);
    let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
        );
        let req = peer.read().unwrap();
        peer.write(&ServerMessage::Result {
            id: req.id,
            result: Ok(Reply::Accepted),
        });
        while peer.read().is_ok() {}
    });
    let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
        .unwrap()
        .with_control_timeout(Duration::from_millis(200))
        .unwrap();
    let app = Application::connect_blocking(&listener_path, "app", cfg).unwrap();
    let _ = std::fs::remove_file(&listener_path);
    let current = app.inner.client();
    let session = current.session();
    let provider = Session {
        id: session.id + 1,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let make_grant = |id: u64, method: u16, token_session: Session| DirectGrant {
        channel: 77,
        key: test_grant_key(id),
        generation: id,
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![method],
        fire_and_forget: vec![],
        subscription: None,
        provider_resource: ControlResourceRef {
            session: provider,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session: token_session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider,
            application: "provider".into(),
        },
    };
    let _enter = app.inner.pools.io.handle().unwrap().enter();
    app.inner.dispatch(
        &current.inner,
        Event::DirectAttach {
            grant: Box::new(make_grant(1, 1, session)),
            endpoint: Some(Arc::new(socket.into())),
        },
    );
    let conn = app.inner.direct.routes.read()[&(42, 1)].conn.clone();
    let stale_session = Session {
        boot: 9,
        id: 9,
        generation: 9,
    };
    app.inner
        .direct
        .attach(&app.inner, make_grant(99, 2, stale_session), None);
    assert_eq!(
        conn.submit.lock().core.lookup_incoming(99),
        DirectIncomingLookup::Detached
    );
    assert!(!conn.is_closed_for_test());
    drop(peer);
    drop(app);
    let _ = server.join();
}

#[test]
fn event_path_reports_all_unavailable_reasons_and_direct_centralized_transitions() {
    use super::super::{ServiceToken, Token};
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{
        Application, Config, ControlState, EventPathStatus, EventRoute, UnavailableReason,
    };
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey, SubscriptionState};

    let spawn_mock_app = |tag: &str, session_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "someipx-evpath-{tag}-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: session_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                let reply = match req.command {
                    Command::RequireServiceTokens | Command::Release { .. } => Ok(Reply::Accepted),
                    Command::SubscribeWithToken { .. } => Ok(Reply::Handle { handle: 500 }),
                    _ => Ok(Reply::Accepted),
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: reply,
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(Duration::from_millis(300))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (app, server) = spawn_mock_app("evpath-a", 1);
    let (other_app, other_server) = spawn_mock_app("evpath-b", 2);
    let current = app.inner.client();
    let session = current.session();
    let svc = test_service();
    let make_token = |owner: u64, local_id: u64, handle: u64| {
        ServiceToken(Arc::new(Token {
            callbacks: Arc::new(super::super::CallbackTracker::default()),
            watched: false,
            owner,
            local_id,
            session,
            handle,
            service: svc,
            interface: svc,
            alive: std::sync::atomic::AtomicBool::new(true),
            daemon_released: std::sync::atomic::AtomicBool::new(false),
        }))
    };

    let tok = make_token(app.inner.identity, 77, 42);
    app.inner.book.lock().tokens.insert(77, tok.clone());
    let foreign_tok = make_token(other_app.inner.identity, 88, 43);

    // 1. Foreign token owner.
    assert_eq!(
        app.event_path(&foreign_tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::WrongTokenOwner,
        }
    );

    // 2. Invalid/reserved event IDs.
    for invalid in [0u16, 1, 32766, 32767, 32768, 65535] {
        assert_eq!(
            app.event_path(&tok, invalid),
            EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::InvalidEvent,
            },
            "invalid event {invalid}"
        );
    }

    // 3. Valid event ID before subscribe -> NotSubscribed.
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::NotSubscribed,
        }
    );

    // 4. Subscribe -> handle created (500), initially PendingAck -> SubscriptionInactive.
    let _sub = app.subscribe(&tok, 32769, |_| {}, |_| {}).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while app.inner.book.lock().event_subscriptions.get(&(77, 32769)) != Some(&500) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::SubscriptionInactive,
        }
    );

    // 5. Transition subscription to Active -> Centralized.
    app.inner.dispatch(
        &current.inner,
        Event::Subscription {
            handle: 500,
            state: SubscriptionState::Active,
        },
    );
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 6. Attach caller direct event grant -> DirectOnline.
    let provider_session = Session {
        id: session.id + 10,
        ..session
    };
    let (socket, peer) = std::os::unix::net::UnixStream::pair().unwrap();
    socket.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    let event_grant = DirectGrant {
        channel: 91,
        key: test_grant_key(91),
        generation: 91,
        role: DirectRole::Caller,
        service: ServiceKey {
            domain: "local".into(),
            service_id: svc.service_id,
            instance_id: svc.instance_id,
            major: svc.major,
        },
        minor: 0,
        methods: vec![32769],
        fire_and_forget: vec![],
        subscription: Some(500),
        provider_resource: ControlResourceRef {
            session: provider_session,
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session,
            handle: 42,
        },
        peer: DirectPeerRef {
            session: provider_session,
            application: "provider".into(),
        },
    };
    {
        let _enter = app.inner.pools.io.handle().unwrap().enter();
        app.inner.dispatch(
            &current.inner,
            Event::DirectAttach {
                grant: Box::new(event_grant),
                endpoint: Some(Arc::new(socket.into())),
            },
        );
    }
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::DirectOnline,
            reason: UnavailableReason::None,
        }
    );

    // 7. Control reconciling / offline states report distinct unavailable reasons.
    app.inner
        .control
        .store(ControlState::Reconciling as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::ControlReconciling,
        }
    );
    app.inner
        .control
        .store(ControlState::Offline as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::ControlOffline,
        }
    );
    app.inner
        .control
        .store(ControlState::Online as u8, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::DirectOnline,
            reason: UnavailableReason::None,
        }
    );

    // 8. Revoking direct event grant falls back cleanly to Centralized while Active.
    app.inner.direct.handle_direct_revoke(
        test_grant_key(91),
        91,
        err(ErrorCode::Cancelled, "direct policy revoked"),
        false,
    );
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Centralized,
            reason: UnavailableReason::None,
        }
    );

    // 9. Unsubscribe immediately transitions back to NotSubscribed.
    app.unsubscribe(&tok, 32769).unwrap();
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::NotSubscribed,
        }
    );

    // 10. Released token -> TokenReleased; closed app -> AppClosed.
    tok.0.alive.store(false, Ordering::Release);
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::TokenReleased,
        }
    );
    app.shutdown_blocking().unwrap();
    assert_eq!(
        app.event_path(&tok, 32769),
        EventPathStatus {
            route: EventRoute::Unavailable,
            reason: UnavailableReason::AppClosed,
        }
    );

    other_app.shutdown_blocking().unwrap();
    drop(peer);
    let _ = server.join();
    let _ = other_server.join();
}

#[test]
fn queued_fire_and_forget_survives_peer_eof_but_aborts_on_authority_revocation() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let (conn_eof, _peer_eof, app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller-eof",
    );
    let (conn_revoked, _peer_revoked, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 3,
            generation: 1,
        },
        "caller-revoked",
    );

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let rr_hits = Arc::new(AtomicUsize::new(0));
    let rr_hits_clone = rr_hits.clone();
    let rr_handler: RequestHandler = Arc::new(move |req, resp| {
        if rr_hits_clone.fetch_add(1, Ordering::AcqRel) == 0 {
            entered_tx.send(()).unwrap();
            let _ = release_rx.lock().recv_timeout(Duration::from_secs(2));
        }
        resp.submit(MethodResponse::response(ReturnCode::Ok, req.payload));
    });

    let (ff_tx, ff_rx) = mpsc::channel();
    let ff_handler: RequestHandler = Arc::new(move |req, _resp| {
        let _ = ff_tx.send(req.payload.as_slice().to_vec());
    });

    {
        let mut book = app.book.lock();
        book.open_local_offer(test_service());
        book.requests.insert((test_service(), 1), (1, rr_handler));
        book.requests.insert((test_service(), 4), (1, ff_handler));
    }
    conn_eof.provider.lock().install_slot(
        1,
        test_grant_key(301),
        test_service(),
        &[1, 4].into_iter().collect(),
    );
    conn_revoked.provider.lock().install_slot(
        2,
        test_grant_key(302),
        test_service(),
        &[4].into_iter().collect(),
    );

    let ld = local_deadline(Duration::from_secs(5));
    // Hold the single business worker inside the first RR invocation.
    conn_eof.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 1,
        1,
        ld,
        None,
        Payload::new(),
        None,
        0,
    );
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Queue an FF and an RR on conn_eof, then simulate peer socket EOF before worker runs them.
    conn_eof.handle_request(
        true,
        &app,
        1,
        DIRECT_OP_BIT | 2,
        4,
        ld,
        None,
        Payload::from(b"ff-before-eof".to_vec()),
        None,
        13,
    );
    conn_eof.handle_request(
        false,
        &app,
        1,
        DIRECT_OP_BIT | 3,
        1,
        ld,
        None,
        Payload::new(),
        None,
        0,
    );
    conn_eof.fail_all("read_error", DirectConnection::disconnected_err());

    // Queue an FF on conn_revoked, then simulate hard policy revocation before worker runs it.
    conn_revoked.handle_request(
        true,
        &app,
        2,
        DIRECT_OP_BIT | 4,
        4,
        ld,
        None,
        Payload::from(b"ff-revoked".to_vec()),
        None,
        10,
    );
    conn_revoked.fail_all(
        "daemon_detach",
        err(ErrorCode::Cancelled, "policy tightened"),
    );

    release_tx.send(()).unwrap();
    assert_eq!(
        ff_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        b"ff-before-eof"
    );
    assert!(
        ff_rx.recv_timeout(Duration::from_millis(80)).is_err(),
        "hard-revoked FF must not execute"
    );
    assert_eq!(
        rr_hits.load(Ordering::Acquire),
        1,
        "queued RR after peer EOF must not execute"
    );
}

#[test]
fn caller_detach_drains_in_flight_fire_and_forget_while_policy_revoke_aborts() {
    use someipx_ipc::direct::{DirectMessage, FLAG_ONE_WAY, encode_direct_frame};
    use someipx_ipc::{ControlResourceRef, DirectGrant, DirectPeerRef, ServiceKey};
    use std::io::Write;

    let run_case = |reason: Error| -> Option<Vec<u8>> {
        let manager = Arc::new(DirectManager::new(
            "provider".into(),
            Session {
                boot: 1,
                id: 2,
                generation: 1,
            },
            test_pools(),
        ));
        let (dummy, b, app) = make_pair_on_reactor(
            &manager,
            DirectRole::Provider,
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
            "caller",
        );
        drop(b);
        dummy.fail_all("test_replaced", DirectConnection::disconnected_err());

        let (ff_tx, ff_rx) = mpsc::channel();
        let ff_handler: RequestHandler = Arc::new(move |req, _resp| {
            let _ = ff_tx.send(req.payload.as_slice().to_vec());
        });
        {
            let mut book = app.book.lock();
            book.open_local_offer(test_service());
            book.requests.insert((test_service(), 4), (1, ff_handler));
        }

        let (provider_sock, mut caller_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let key = test_grant_key(401);
        let grant = DirectGrant {
            channel: 1,
            key,
            generation: 1,
            role: DirectRole::Provider,
            service: ServiceKey {
                domain: "local".into(),
                service_id: 0x1234,
                instance_id: 1,
                major: 1,
            },
            minor: 0,
            methods: vec![4],
            fire_and_forget: vec![4],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: app.client().session(),
                handle: 11,
            },
            token_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
                handle: 22,
            },
            peer: DirectPeerRef {
                session: Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
                application: "caller".into(),
            },
        };
        let mut manager_state = manager.state.lock();
        manager_state.owner_boot = app.client().session().boot;
        manager_state.owner_session = app.client().session().id;
        manager_state.owner_generation = app.client().session().generation;
        drop(manager_state);

        manager.attach(&app, grant, Some(Arc::new(provider_sock.into())));
        assert_eq!(manager.grant_count(), 1);

        // Deliver DirectDetach on control plane BEFORE the reader sees the FF frame + EOF.
        manager.handle_direct_revoke(key, 1, reason, false);
        assert_eq!(manager.grant_count(), 0);

        let frame_msg = DirectMessage::Request {
            generation: 1,
            operation_id: DIRECT_OP_BIT | 9,
            method: 4,
            flags: FLAG_ONE_WAY,
            deadline: local_deadline(Duration::from_secs(5)),
            wire_prefix: None,
            payload: Payload::from(b"overtaken-ff".to_vec()),
        };
        let (head, _) = encode_direct_frame(&frame_msg, MAX_FRAME).unwrap();
        let _ = caller_sock.write_all(head.as_slice());
        let _ = caller_sock.write_all(b"overtaken-ff");
        drop(caller_sock);

        ff_rx.recv_timeout(Duration::from_millis(250)).ok()
    };

    assert_eq!(
        run_case(err(ErrorCode::StaleHandle, "service released")).as_deref(),
        Some(b"overtaken-ff".as_slice())
    );
    assert_eq!(run_case(err(ErrorCode::Cancelled, "policy revoked")), None);
}

#[test]
fn publish_local_ignores_broken_pipe_on_departing_subscriber_and_detaches() {
    use someipx_ipc::{ControlResourceRef, DirectGrant, DirectPeerRef, ServiceKey};

    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    // `make_pair_on_reactor` spawns only the writer task (no reader task), so
    // dropping `dead_peer` guarantees the very next synchronous write inside
    // `publish_local` observes `EPIPE` (`ErrorCode::Transport`) before any
    // reader EOF handler can transition the connection to `Disconnected`.
    let (conn_dead, dead_peer, _app_dead) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 10,
            generation: 1,
        },
        "sub-departing",
    );
    let (conn_live, mut live_peer, _app_live) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 11,
            generation: 1,
        },
        "sub-live",
    );

    let make_grant = |grant_id: u64, generation: u64, peer_id: u64, sub_handle: u64| DirectGrant {
        channel: grant_id,
        key: test_grant_key(grant_id),
        generation,
        role: DirectRole::Provider,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![0x8001],
        fire_and_forget: vec![0x8001],
        subscription: Some(sub_handle),
        provider_resource: ControlResourceRef {
            session: Session {
                boot: 1,
                id: 2,
                generation: 1,
            },
            handle: 11,
        },
        token_resource: ControlResourceRef {
            session: Session {
                boot: 1,
                id: peer_id,
                generation: 1,
            },
            handle: 22,
        },
        peer: DirectPeerRef {
            session: Session {
                boot: 1,
                id: peer_id,
                generation: 1,
            },
            application: format!("sub-{peer_id}"),
        },
    };

    let grant_dead = Arc::new(make_grant(501, 1, 10, 701));
    let grant_live = Arc::new(make_grant(502, 2, 11, 702));
    conn_dead.submit.lock().grants.insert(1, grant_dead.clone());
    conn_live.submit.lock().grants.insert(2, grant_live.clone());
    {
        let mut st = manager.state.lock();
        st.daemon_online = true;
        st.grants.insert(
            (grant_dead.key, 1),
            GrantRecord {
                subscription: Some(701),
                role: DirectRole::Provider,
                service: test_service(),
                methods: [0x8001].into_iter().collect(),
                token_handle: 22,
                conn: conn_dead.clone(),
            },
        );
        st.grants.insert(
            (grant_live.key, 2),
            GrantRecord {
                subscription: Some(702),
                role: DirectRole::Provider,
                service: test_service(),
                methods: [0x8001].into_iter().collect(),
                token_handle: 22,
                conn: conn_live.clone(),
            },
        );
    }

    // Close the departing subscriber peer socket; `publish_local` must detach
    // `conn_dead`, omit `701` from `delivered` (so centralized fallback can
    // deliver if still subscribed), deliver to `702`, and return `failure = None`.
    drop(dead_peer);
    let (delivered, failure) = manager
        .publish_local(
            test_service(),
            0x8001,
            None,
            &Payload::from(b"fanout-payload".as_slice()),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(delivered, vec![702]);
    assert!(
        failure.is_none(),
        "unexpected publish_local failure: {failure:?}"
    );
    assert!(conn_dead.closed.load(Ordering::Acquire));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let msg = rt
        .block_on(read_direct_frame_async(&mut live_peer, MAX_FRAME))
        .unwrap();
    match msg {
        someipx_ipc::direct::DirectMessage::Request {
            method, payload, ..
        } => {
            assert_eq!(method, 0x8001);
            assert_eq!(payload.as_slice(), b"fanout-payload");
        }
        other => panic!("expected direct event frame, got {other:?}"),
    }

    // Also verify when ONLY a departing subscriber was registered: `delivered`
    // is empty and `failure` is `None` so `publish_direct` returns `Ok(false)`
    // and falls through to full centralized `Command::Publish`.
    drop(live_peer);
    let (delivered_after, failure_after) = manager
        .publish_local(
            test_service(),
            0x8001,
            None,
            &Payload::from(b"central-fallback".as_slice()),
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(delivered_after.is_empty());
    assert!(failure_after.is_none());
}

#[test]
fn claimed_reply_body_rejection_delivers_once_acks_exhausted_and_completes_soft_drain() {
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
        test_grant_key(701),
        1,
        test_service(),
        vec![1],
        70,
        conn.clone(),
    );
    let op_id = DIRECT_OP_BIT | 701;
    let (tx, rx) = mpsc::channel();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op_id,
                PendingDirectCall {
                    key: test_grant_key(701),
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

    // Claim waiter at header decode time, then begin soft-drain BEFORE body finishes.
    let claimed = conn.claim_reply_waiter(1, op_id);
    assert!(matches!(claimed, ClaimedReply::Waiter(_)));
    conn.begin_caller_soft_drain(
        test_grant_key(701),
        1,
        err(ErrorCode::Cancelled, "trace drain"),
    );
    assert!(
        !conn.is_closed_for_test(),
        "soft drain must wait while claimed reply is in flight"
    );

    // Body fails receive byte budget -> delivers single ResourceExhausted error,
    // sends ResourceExhausted ACK, and dropping ClaimedWaiter finishes soft drain.
    conn.handle_reply(
        1,
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        FLAG_CONFIRM,
        None,
        None,
        Payload::new(),
        Some(ByteBudgetRejection {
            used: IPC_QUEUE_BYTES,
            limit: IPC_QUEUE_BYTES,
            requested: 2048,
        }),
        2048,
        claimed,
    );
    let (id, res) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(id, op_id);
    assert_eq!(res.unwrap_err().code, ErrorCode::ResourceExhausted);
    assert!(rx.try_recv().is_err());
    assert!(
        conn.is_closed_for_test(),
        "soft drain must complete once claimed reply drops"
    );

    let (ack_tx, ack_rx) = mpsc::channel();
    manager.pools.io.handle().unwrap().spawn(async move {
        let msg = read_direct_frame_async(&mut peer, MAX_FRAME).await.unwrap();
        ack_tx.send(msg).unwrap();
    });
    assert!(matches!(
        ack_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        DirectMessage::ReplyAck {
            generation: 1,
            operation_id,
            status: ReplyAckStatus::ResourceExhausted,
        } if operation_id == op_id
    ));
}

#[test]
fn disconnect_while_reply_claimed_delivers_disconnected_once_and_releases_in_flight() {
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
    manager.install_test_caller_grant(
        test_grant_key(702),
        1,
        test_service(),
        vec![1],
        71,
        conn.clone(),
    );
    let op_id = DIRECT_OP_BIT | 702;
    let (tx, rx) = mpsc::channel();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op_id,
                PendingDirectCall {
                    key: test_grant_key(702),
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

    // Claim waiter, then connection fails before body completes -> reader drops ClaimedWaiter.
    let claimed = conn.claim_reply_waiter(1, op_id);
    assert_eq!(conn.submit.lock().core.in_flight_reply_count(1), 1);
    conn.fail_all("read_error", DirectConnection::disconnected_err());
    drop(claimed);

    let (id, res) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(id, op_id);
    assert_eq!(res.unwrap_err().code, ErrorCode::Disconnected);
    assert!(rx.try_recv().is_err());
    assert_eq!(conn.submit.lock().core.in_flight_reply_count(1), 0);
}

#[test]
fn committed_reply_is_not_rolled_back_when_reply_ack_write_fails() {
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
    let (conn, peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Caller,
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        "provider",
    );
    let op_id = DIRECT_OP_BIT | 703;
    let pool = manager.pools.results.clone();
    let res = pool.reserve(256).unwrap();
    let tracker = Arc::new(CallbackTracker::default());
    let (tx, rx) = tokio::sync::oneshot::channel();
    {
        let mut submit = conn.submit.lock();
        submit
            .insert_call(
                op_id,
                PendingDirectCall {
                    key: test_grant_key(703),
                    generation: 1,
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::Result(DirectResultCommitter {
                        pool,
                        reservation: res,
                        accepted_work: tracker.acquire(),
                        context: 703,
                        completion: MethodCompletion::Awaited(tx),
                    }),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(op_id, 1);
    }

    let claimed = conn.claim_reply_waiter(1, op_id);
    // Close peer socket BEFORE handle_reply tries to send ReplyAck::Accepted.
    drop(peer);
    conn.handle_reply(
        1,
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        FLAG_CONFIRM,
        None,
        None,
        Payload::from(b"committed-ok".to_vec()),
        None,
        12,
        claimed,
    );

    // Caller MUST still receive the committed response; ACK write failure never rolls back.
    let outcome = rx.blocking_recv().unwrap().result.outcome;
    assert!(matches!(
        outcome,
        RequestOutcome::Response(r) if r.payload.as_slice() == b"committed-ok"
    ));
}

#[test]
fn deferred_reply_ack_drop_and_ack_race_leaves_zero_leaked_pending_records() {
    let manager = Arc::new(DirectManager::new(
        "provider".into(),
        Session {
            boot: 1,
            id: 2,
            generation: 1,
        },
        test_pools(),
    ));
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (conn, _peer, _app) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        Session {
            boot: 1,
            id: 1,
            generation: 1,
        },
        "caller",
    );
    let target = DirectReplyTarget {
        conn: conn.clone(),
        generation: 1,
        operation_id: DIRECT_OP_BIT | 704,
    };
    let ack_handle = target
        .submit_reply_confirmed(
            message_type::RESPONSE,
            return_code::OK,
            None,
            Payload::from(b"ok".to_vec()),
        )
        .unwrap();
    assert_eq!(conn.submit.lock().pending_acks.len(), 1);
    // Dropping the handle before ACK arrives removes the pending ACK record cleanly.
    drop(ack_handle);
    assert_eq!(conn.submit.lock().pending_acks.len(), 0);
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);

    // Late ACK for dropped handle is ignored without panic or underflow.
    conn.handle_reply_ack(1, DIRECT_OP_BIT | 704, ReplyAckStatus::Accepted);
    assert_eq!(conn.submit.lock().pending_acks.len(), 0);
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);

    // Premature ACK (before reply write completes) fails the handle with InvalidMessage.
    let op2 = DIRECT_OP_BIT | 705;
    let completion = Arc::new(AckCompletion::new());
    conn.submit
        .lock()
        .insert_ack(op2, 1, completion.clone())
        .unwrap();
    conn.handle_reply_ack(1, op2, ReplyAckStatus::Accepted);
    let handle2 = DirectReplyAck::new(op2, completion, Arc::downgrade(&conn));
    assert_eq!(
        handle2.wait(Duration::from_secs(1)).unwrap_err().code,
        ErrorCode::InvalidMessage
    );
    assert_eq!(conn.submit.lock().pending_acks.len(), 0);
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);
}

#[test]
fn claimed_reply_retains_termination_authority_for_hard_revoke_timeout_and_eof() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    for mode in [
        "control_then_revoke",
        "claimed_hard_revoke",
        "pending_soft_then_hard",
        "claimed_soft_then_hard",
        "claimed_timeout_blocked_body",
        "claimed_eof_after_timeout",
    ] {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-claimed-{mode}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(Duration::from_millis(500))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, "claimed-test", cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        let current = app.inner.client();
        let session = current.session();

        let (local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let make_grant = |generation: u64, method: u16| DirectGrant {
            key: test_grant_key(generation),
            generation,
            channel: 7,
            role: DirectRole::Caller,
            service: ServiceKey {
                domain: "local".into(),
                service_id: 0x1234,
                instance_id: 1,
                major: 1,
            },
            minor: 0,
            methods: vec![method],
            fire_and_forget: vec![],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 2,
                    generation: 1,
                },
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session,
                handle: 42,
            },
            peer: DirectPeerRef {
                application: "provider".into(),
                session: Session {
                    boot: 1,
                    id: 2,
                    generation: 1,
                },
            },
        };
        app.inner
            .direct
            .attach(&app.inner, make_grant(1, 1), Some(Arc::new(local.into())));
        app.inner.direct.attach(&app.inner, make_grant(2, 2), None);
        let conn = app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();

        let (tx, rx) = mpsc::channel();
        let started = Instant::now();
        let ttl = if mode.contains("timeout") {
            Duration::from_millis(120)
        } else {
            Duration::from_secs(2)
        };
        let iface = app.inner.interfaces.values().next().unwrap();
        let op = app
            .inner
            .direct
            .try_submit_call(
                &app.inner,
                42,
                session,
                &Arc::new(CallbackTracker::default()),
                test_service(),
                iface,
                1,
                Payload::from(b"ping".to_vec()),
                ttl,
                0,
                MethodCompletion::Callback(Arc::new(move |r| {
                    let res = match r.outcome {
                        RequestOutcome::Response(m) => Ok(m.payload.as_slice().to_vec()),
                        RequestOutcome::Failed(e) => Err(e.code),
                        RequestOutcome::Sent => panic!("unexpected FF"),
                    };
                    tx.send((r.request_id, res, started.elapsed())).unwrap();
                })),
            )
            .ok()
            .unwrap();

        let mut req_buf = Vec::new();
        while !req_buf.ends_with(b"ping") {
            let mut b = [0u8; 64];
            let n = peer.read(&mut b).unwrap();
            assert!(n > 0);
            req_buf.extend_from_slice(&b[..n]);
        }

        let (head, body) = someipx_ipc::direct::encode_direct_frame(
            &DirectMessage::Reply {
                generation: 1,
                operation_id: op,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                flags: FLAG_CONFIRM,
                failure_cause: None,
                wire_prefix: None,
                payload: Payload::from(vec![42]),
            },
            IPC_QUEUE_BYTES,
        )
        .unwrap();

        if !mode.starts_with("pending") {
            peer.write_all(head.as_slice()).unwrap();
            while conn.submit.lock().core.in_flight_reply_count(1) != 1 {
                assert!(started.elapsed() < Duration::from_secs(1));
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        if mode == "control_then_revoke" {
            peer.write_all(&body).unwrap();
            let (id, res, _) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Ok(vec![42]));
            // Hard revoke AFTER commit must NOT overwrite or double-deliver.
            app.inner.dispatch(
                &current.inner,
                Event::DirectDetach {
                    key: test_grant_key(1),
                    generation: 1,
                    reason: err(ErrorCode::Cancelled, "post-commit revoke").to_ipc(),
                    drain: false,
                },
            );
            let mut h = [0u8; 16];
            peer.read_exact(&mut h).unwrap();
            let hdr = someipx_ipc::direct::decode_direct_header(&h, IPC_QUEUE_BYTES).unwrap();
            let mut bytes = vec![0u8; hdr.body_len];
            peer.read_exact(&mut bytes).unwrap();
            let ack =
                someipx_ipc::direct::decode_direct_frame(hdr, &bytes, Default::default()).unwrap();
            assert!(matches!(
                ack,
                DirectMessage::ReplyAck {
                    generation: 1,
                    operation_id,
                    status: ReplyAckStatus::Accepted,
                } if operation_id == op
            ));
        } else if mode.contains("hard") {
            if mode.contains("soft") {
                app.inner.dispatch(
                    &current.inner,
                    Event::DirectDetach {
                        key: test_grant_key(1),
                        generation: 1,
                        reason: err(ErrorCode::Cancelled, "soft drain").to_ipc(),
                        drain: true,
                    },
                );
            }
            app.inner.dispatch(
                &current.inner,
                Event::DirectDetach {
                    key: test_grant_key(1),
                    generation: 1,
                    reason: err(ErrorCode::Cancelled, "hard revoke").to_ipc(),
                    drain: false,
                },
            );
            assert!(!app.inner.direct.route_status(42, 1));
            assert!(
                app.inner.direct.route_status(42, 2),
                "sibling grant on shared channel must remain active"
            );
            if mode.starts_with("pending") {
                peer.write_all(head.as_slice()).unwrap();
            }
            peer.write_all(&body).unwrap();
            let (id, res, _) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Err(ErrorCode::Cancelled));
            let mut h = [0u8; 16];
            peer.read_exact(&mut h).unwrap();
            let hdr = someipx_ipc::direct::decode_direct_header(&h, IPC_QUEUE_BYTES).unwrap();
            let mut bytes = vec![0u8; hdr.body_len];
            peer.read_exact(&mut bytes).unwrap();
            let ack =
                someipx_ipc::direct::decode_direct_frame(hdr, &bytes, Default::default()).unwrap();
            assert!(
                matches!(
                    ack,
                    DirectMessage::ReplyAck {
                        generation: 1,
                        operation_id,
                        status: ReplyAckStatus::StaleHandle,
                    } if operation_id == op
                ),
                "mode={mode} expected StaleHandle ACK, got {ack:?}"
            );
        } else {
            // Timeout while body is stalled: caller receives Timeout at original deadline
            // BEFORE body or EOF ever arrives!
            let (id, res, elapsed) = rx.recv_timeout(Duration::from_millis(450)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Err(ErrorCode::Timeout), "mode={mode}");
            assert!(
                elapsed < Duration::from_millis(400),
                "mode={mode} timed out late at {elapsed:?}"
            );
            if mode == "claimed_eof_after_timeout" {
                peer.shutdown(std::net::Shutdown::Write).unwrap();
            } else {
                peer.write_all(&body).unwrap();
            }
        }

        std::thread::sleep(Duration::from_millis(25));
        assert!(
            rx.try_recv().is_err(),
            "mode={mode} must never deliver a duplicate terminal outcome"
        );
        assert_eq!(conn.submit.lock().pending_deliveries.len(), 0);
        assert_eq!(conn.submit.lock().core.pending_bytes(), 0);
        assert_eq!(conn.submit.lock().core.in_flight_reply_count(1), 0);
        drop(peer);
        drop(app);
        let _ = server.join();
    }
}

#[test]
fn shared_channel_100_round_soft_drain_retires_provider_slots_and_preserves_siblings() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-drain100-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(Duration::from_millis(500))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-100", 1);
    let (prov_app, prov_srv) = spawn_app("prov-100", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    // Register RR (method 1) and FF (method 2) handlers + offer on provider.
    let rr_count = Arc::new(AtomicUsize::new(0));
    let rr_count_c = rr_count.clone();
    let ff_count = Arc::new(AtomicUsize::new(0));
    let ff_count_c = ff_count.clone();
    {
        let mut book = prov_app.inner.book.lock();
        book.open_local_offer(svc);
        book.requests.insert(
            (svc, 1),
            (
                10,
                Arc::new(move |req, mut resp| {
                    rr_count_c.fetch_add(1, Ordering::AcqRel);
                    let _ = resp
                        .respond_blocking(MethodResponse::response(ReturnCode::Ok, req.payload));
                }),
            ),
        );
        book.requests.insert(
            (svc, 2),
            (
                11,
                Arc::new(move |_req, _resp| {
                    ff_count_c.fetch_add(1, Ordering::AcqRel);
                }),
            ),
        );
    }

    let (caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    let make_grant =
        |generation: u64, role: DirectRole, methods: Vec<u16>, ff: Vec<u16>, sub: Option<u64>| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: 42,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov-100".into()
                    } else {
                        "caller-100".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

    // Register active sibling Event subscription handler on caller so all 100
    // direct event publications are delivered end-to-end across soft-drain rounds.
    let evt_count = Arc::new(AtomicUsize::new(0));
    let evt_count_c = evt_count.clone();
    {
        use super::super::{ServiceToken, Token};
        let tok = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: caller_app.inner.identity,
            local_id: 77,
            session: caller_sess,
            handle: 42,
            service: svc,
            interface: svc,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        let mut book = caller_app.inner.book.lock();
        book.tokens.insert(77, tok);
        book.event_subscriptions.insert((77, 0x8001), 500);
        book.subscriptions
            .insert(500, (77, someipx_ipc::SubscriptionState::Active));
        book.events.insert(
            (77, 0x8001),
            Arc::new(move |_ev| {
                evt_count_c.fetch_add(1, Ordering::AcqRel);
            }),
        );
    }

    // Establish persistent sibling Event grant (gen 1) on the shared socketpair.
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500)),
        Some(Arc::new(caller_fd.into())),
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500)),
        Some(Arc::new(prov_fd.into())),
    );

    let prov_conn = prov_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();
    let caller_conn = caller_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();
    let iface = caller_app.inner.interfaces.values().next().unwrap();

    for round in 0..100u64 {
        let generation = 2 + round;
        let is_ff_round = round % 3 == 1;
        let is_rr_round = round % 3 == 2;
        let methods = if is_ff_round { vec![2] } else { vec![1] };
        let ff = if is_ff_round { vec![2] } else { vec![] };

        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(
                generation,
                DirectRole::Provider,
                methods.clone(),
                ff.clone(),
                None,
            ),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(generation, DirectRole::Caller, methods, ff, None),
            None,
        );

        let mut rr_rx = None;
        if is_rr_round {
            let (tx, rx) = tokio::sync::oneshot::channel();
            caller_app
                .inner
                .direct
                .try_submit_call(
                    &caller_app.inner,
                    42,
                    caller_sess,
                    &Arc::new(CallbackTracker::default()),
                    svc,
                    iface,
                    1,
                    Payload::from(b"rr-drain".to_vec()),
                    Duration::from_secs(2),
                    round,
                    MethodCompletion::Awaited(tx),
                )
                .ok()
                .unwrap();
            rr_rx = Some(rx);
        } else if is_ff_round {
            let (tx, rx) = tokio::sync::oneshot::channel();
            caller_app
                .inner
                .direct
                .try_submit_call(
                    &caller_app.inner,
                    42,
                    caller_sess,
                    &Arc::new(CallbackTracker::default()),
                    svc,
                    iface,
                    2,
                    Payload::from(b"ff-drain".to_vec()),
                    Duration::from_secs(2),
                    round,
                    MethodCompletion::Awaited(tx),
                )
                .ok()
                .unwrap();
            let _ = rx.blocking_recv().unwrap();
        }

        // Publish an Event on the sibling grant during every round.
        let (delivered, failure) = prov_app
            .inner
            .direct
            .publish_local(
                svc,
                0x8001,
                None,
                &Payload::from(b"evt".to_vec()),
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(delivered, vec![500]);
        assert!(failure.is_none());

        // Trigger diagnostic soft-drain on BOTH provider and caller.
        let detach = Event::DirectDetach {
            key: test_grant_key(generation),
            generation,
            reason: err(ErrorCode::Cancelled, "trace drain").to_ipc(),
            drain: true,
        };
        prov_app
            .inner
            .dispatch(&prov_app.inner.client().inner, detach.clone());
        caller_app
            .inner
            .dispatch(&caller_app.inner.client().inner, detach);

        if let Some(rx) = rr_rx {
            let outcome = rx.blocking_recv().unwrap().result.outcome;
            assert!(matches!(
                outcome,
                RequestOutcome::Response(r) if r.payload.as_slice() == b"rr-drain"
            ));
        }

        // Wait for in-band GrantDrained to retire provider slot and return to exact baseline.
        let wait_end = Instant::now() + Duration::from_secs(2);
        loop {
            let p_state = prov_app.inner.direct.state.lock();
            let p_grants = p_state.grants.len();
            let p_draining = p_state.draining.len();
            drop(p_state);
            let p_held = prov_conn.submit.lock().grants.len();
            let p_prov = prov_conn.provider.lock();
            let p_slots = p_prov.slot_resources.len();
            let p_gates = p_prov.retained_authority_gates.len();
            drop(p_prov);
            let c_state = caller_app.inner.direct.state.lock();
            let c_grants = c_state.grants.len();
            let c_draining = c_state.draining.len();
            drop(c_state);
            if (
                p_grants, p_draining, p_held, p_slots, p_gates, c_grants, c_draining,
            ) == (1, 0, 1, 1, 0, 1, 0)
            {
                break;
            }
            assert!(
                Instant::now() < wait_end,
                "round {round} leaked state: prov=({p_grants},{p_draining},{p_held},{p_slots},{p_gates}) caller=({c_grants},{c_draining})"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!prov_conn.is_closed_for_test());
        assert!(!caller_conn.is_closed_for_test());
    }

    assert!(rr_count.load(Ordering::Acquire) >= 33);
    assert!(ff_count.load(Ordering::Acquire) >= 33);
    let wait_evt = Instant::now() + Duration::from_secs(2);
    while evt_count.load(Ordering::Acquire) < 100 {
        assert!(
            Instant::now() < wait_evt,
            "expected 100 sibling events, got {}",
            evt_count.load(Ordering::Acquire)
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}

#[test]
fn shared_channel_1000_round_token_churn_and_ff_gate_reclamation() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-churn1k-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(Duration::from_millis(500))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-1k", 1);
    let (prov_app, prov_srv) = spawn_app("prov-1k", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    let (ff_entered_tx, ff_entered_rx) = mpsc::channel();
    let (ff_release_tx, ff_release_rx) = mpsc::channel();
    let ff_release_rx = Arc::new(Mutex::new(ff_release_rx));
    let ff_mode = Arc::new(AtomicUsize::new(0)); // 0=fast, 1=block-on-channel
    let ff_hits = Arc::new(AtomicUsize::new(0));
    let ff_mode_c = ff_mode.clone();
    let ff_hits_c = ff_hits.clone();
    {
        let mut book = prov_app.inner.book.lock();
        book.open_local_offer(svc);
        book.requests.insert(
            (svc, 2),
            (
                11,
                Arc::new(move |_req, _resp| {
                    ff_hits_c.fetch_add(1, Ordering::AcqRel);
                    if ff_mode_c.load(Ordering::Acquire) == 1 {
                        let _ = ff_entered_tx.send(());
                        let _ = ff_release_rx.lock().recv_timeout(Duration::from_secs(2));
                    }
                }),
            ),
        );
    }

    let (caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    let make_grant =
        |generation: u64, role: DirectRole, token: u64, sub: Option<u64>| DirectGrant {
            key: test_grant_key(generation),
            generation,
            channel: 1,
            role,
            service: svc_key.clone(),
            minor: 0,
            methods: if sub.is_some() { vec![0x8001] } else { vec![2] },
            fire_and_forget: if sub.is_some() { vec![] } else { vec![2] },
            subscription: sub,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: caller_sess,
                handle: token,
            },
            peer: DirectPeerRef {
                application: if role == DirectRole::Caller {
                    "prov-1k".into()
                } else {
                    "caller-1k".into()
                },
                session: if role == DirectRole::Caller {
                    prov_sess
                } else {
                    caller_sess
                },
            },
        };

    // Keep sibling Event grant (gen 1, token 42) alive across all 1,000 token churn rounds.
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, 42, Some(500)),
        Some(Arc::new(caller_fd.into())),
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, 42, Some(500)),
        Some(Arc::new(prov_fd.into())),
    );
    let prov_conn = prov_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();

    // 1) 1,000 idle token acquire/release rounds on the shared socketpair -> zero accumulation.
    for round in 0..1000u64 {
        let generation = 2 + round;
        let tok = 100 + round;
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(generation, DirectRole::Provider, tok, None),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(generation, DirectRole::Caller, tok, None),
            None,
        );
        let admitted = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .contains_key(&(test_grant_key(generation), generation));
        if admitted {
            // Caller releases its ServiceToken (sends in-band GrantDrained + daemon detach).
            caller_app.inner.direct.revoke_token_grants(tok);
            // Simulate daemon forwarding ordinary StaleHandle detach to provider as well.
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(generation),
                    generation,
                    reason: err(ErrorCode::StaleHandle, "token released").to_ipc(),
                    drain: false,
                },
            );
        } else {
            // If tight-loop burst hit the bounded pre-admission drain cap under load,
            // mirror daemon rollback (`DirectDetach(ResourceExhausted) -> Cancelled`).
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(generation),
                    generation,
                    reason: err(ErrorCode::Cancelled, "direct grant drain queue full").to_ipc(),
                    drain: false,
                },
            );
        }
    }

    let wait_baseline = |tag: &str| {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let p_state = prov_app.inner.direct.state.lock();
            let p_grants = p_state.grants.len();
            let p_draining = p_state.draining.len();
            drop(p_state);
            let p_held = prov_conn.submit.lock().grants.len();
            let p_prov = prov_conn.provider.lock();
            let p_slots = p_prov.slot_resources.len();
            let p_gates = p_prov.retained_authority_gates.len();
            drop(p_prov);
            if (p_grants, p_draining, p_held, p_slots, p_gates) == (1, 0, 1, 1, 0) {
                break;
            }
            assert!(
                Instant::now() < end,
                "{tag}: leaked provider state ({p_grants},{p_draining},{p_held},{p_slots},{p_gates})"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    wait_baseline("after_1000_idle_rounds");

    // 2) Running FF + queued FF on caller token release: gate is retained ONLY while
    //    active_ff > 0, and reaped immediately to 0 when work finishes; a hard
    //    revocation flips the retained gate false and aborts a still-queued FF task!
    let iface = caller_app.inner.interfaces.values().next().unwrap();
    ff_mode.store(1, Ordering::Release);
    let gen_run = 2001;
    let tok_run = 2001;
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(gen_run, DirectRole::Provider, tok_run, None),
        None,
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(gen_run, DirectRole::Caller, tok_run, None),
        None,
    );
    let (tx1, rx1) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_run,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-running".to_vec()),
            Duration::from_secs(2),
            1,
            MethodCompletion::Awaited(tx1),
        )
        .ok()
        .unwrap();
    let _ = rx1.blocking_recv().unwrap();
    ff_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first FF task must enter handler");

    // Queue a second FF task behind the running one on the same serialized handler lane.
    let (tx2, rx2) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_run,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-queued".to_vec()),
            Duration::from_secs(2),
            2,
            MethodCompletion::Awaited(tx2),
        )
        .ok()
        .unwrap();
    let _ = rx2.blocking_recv().unwrap();
    // Wait until the provider reader has admitted the second FF task before detaching.
    let wait_two = Instant::now() + Duration::from_secs(2);
    while prov_conn
        .provider
        .lock()
        .slot_resources
        .get(&gen_run)
        .is_some_and(|s| s.active_ff.load(Ordering::Acquire) < 2)
    {
        assert!(Instant::now() < wait_two);
        std::thread::sleep(Duration::from_millis(1));
    }

    // Ordinary caller token release detaches slot while preserving retained gate for active_ff.
    caller_app.inner.direct.revoke_token_grants(tok_run);
    let wait_retained = Instant::now() + Duration::from_secs(2);
    while prov_conn.provider.lock().retained_authority_gates.len() != 1 {
        assert!(Instant::now() < wait_retained);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);

    // Hard authority revocation while FF #2 is still queued MUST flip the retained gate
    // false so FF #2 is dropped before executing, and clear retained_authority_gates to 0!
    prov_app.inner.direct.handle_direct_revoke(
        test_grant_key(gen_run),
        gen_run,
        err(ErrorCode::Cancelled, "hard policy revoke"),
        false,
    );
    assert_eq!(prov_conn.provider.lock().retained_authority_gates.len(), 0);

    // Unblock FF #1; FF #2 must NOT execute.
    let _ = ff_release_tx.send(());
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(
        ff_hits.load(Ordering::Acquire),
        1,
        "hard revoke must abort queued FF #2 before invoking handler"
    );
    wait_baseline("after_ff_hard_revoke");

    // 3) Ordinary caller token release WITHOUT hard revoke lets queued FF run AND reaps
    //    retained_authority_gates back to 0 immediately after completion!
    ff_mode.store(1, Ordering::Release);
    let gen_ok = 2002;
    let tok_ok = 2002;
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(gen_ok, DirectRole::Provider, tok_ok, None),
        None,
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(gen_ok, DirectRole::Caller, tok_ok, None),
        None,
    );
    let (tx3, rx3) = tokio::sync::oneshot::channel();
    caller_app
        .inner
        .direct
        .try_submit_call(
            &caller_app.inner,
            tok_ok,
            caller_sess,
            &Arc::new(CallbackTracker::default()),
            svc,
            iface,
            2,
            Payload::from(b"ff-survives".to_vec()),
            Duration::from_secs(2),
            3,
            MethodCompletion::Awaited(tx3),
        )
        .ok()
        .unwrap();
    let _ = rx3.blocking_recv().unwrap();
    ff_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("FF #3 must enter handler");
    caller_app.inner.direct.revoke_token_grants(tok_ok);
    let wait_ret2 = Instant::now() + Duration::from_secs(2);
    while prov_conn.provider.lock().retained_authority_gates.len() != 1 {
        assert!(Instant::now() < wait_ret2);
        std::thread::sleep(Duration::from_millis(1));
    }
    let _ = ff_release_tx.send(());
    wait_baseline("after_ff_normal_finish");
    assert_eq!(ff_hits.load(Ordering::Acquire), 2);

    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}

#[test]
fn claimed_e2e_reply_retains_termination_authority_until_commit() {
    use super::super::e2e::{E2eState, OriginKey, ServerRxOutcome, verify_request};
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::direct::{decode_direct_frame, decode_direct_header, encode_direct_frame};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    let toml_cfg = r#"schema_version = 1
[[domains]]
name = 'local'
interface = 'lo0'
address = '127.0.0.1'
[[remote_services]]
domain = 'local'
address = '127.0.0.1'
service_id = 0x1234
instance_id = 1
major = 1
minor = 0
tcp_port = 31245
[[remote_services.methods]]
id = 1
transport = 'tcp'
e2e = { profile = 'p04m', data_id = 81, source_id = 7, min_data_length = 128, max_data_length = 512, max_delta_counter = 2 }
[[remote_services.methods]]
id = 2
transport = 'tcp'
"#;

    for mode in ["baseline", "hard", "timeout"] {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-e2e-gap-{mode}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(toml_cfg)
            .unwrap()
            .with_control_timeout(Duration::from_millis(500))
            .unwrap();
        let app = Application::connect_blocking(&listener_path, "e2e-gap-test", cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        let current = app.inner.client();
        let session = current.session();

        let (local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let make_grant = |generation: u64, method: u16| DirectGrant {
            key: test_grant_key(generation),
            generation,
            channel: 7,
            role: DirectRole::Caller,
            service: ServiceKey {
                domain: "local".into(),
                service_id: 0x1234,
                instance_id: 1,
                major: 1,
            },
            minor: 0,
            methods: vec![method],
            fire_and_forget: vec![],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 2,
                    generation: 1,
                },
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session,
                handle: 42,
            },
            peer: DirectPeerRef {
                application: "provider".into(),
                session: Session {
                    boot: 1,
                    id: 2,
                    generation: 1,
                },
            },
        };
        app.inner
            .direct
            .attach(&app.inner, make_grant(1, 1), Some(Arc::new(local.into())));
        app.inner.direct.attach(&app.inner, make_grant(2, 2), None);
        let conn = app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();

        let (tx, rx) = mpsc::channel();
        let ttl = if mode == "timeout" {
            Duration::from_millis(120)
        } else {
            Duration::from_secs(2)
        };
        let iface = app.inner.interfaces.values().next().unwrap();
        let op = app
            .inner
            .direct
            .try_submit_call(
                &app.inner,
                42,
                session,
                &Arc::new(CallbackTracker::default()),
                test_service(),
                iface,
                1,
                Payload::from(b"ping".to_vec()),
                ttl,
                0,
                MethodCompletion::Callback(Arc::new(move |r| {
                    let res = match r.outcome {
                        RequestOutcome::Response(m) => Ok(m.payload.as_slice().to_vec()),
                        RequestOutcome::Failed(e) => Err(e.code),
                        RequestOutcome::Sent => panic!("unexpected FF"),
                    };
                    tx.send((r.request_id, res)).unwrap();
                })),
            )
            .ok()
            .unwrap();

        let mut h = [0u8; 16];
        peer.read_exact(&mut h).unwrap();
        let header = decode_direct_header(&h, IPC_QUEUE_BYTES).unwrap();
        let mut metadata = vec![0u8; header.body_len];
        let mut payload = vec![0u8; header.payload_len];
        peer.read_exact(&mut metadata).unwrap();
        peer.read_exact(&mut payload).unwrap();
        let DirectMessage::Request {
            operation_id,
            wire_prefix,
            payload,
            ..
        } = decode_direct_frame(header, &metadata, payload.into()).unwrap()
        else {
            panic!("expected request");
        };
        assert_eq!(operation_id, op);
        let ServerRxOutcome::Deliver {
            payload,
            reply_ctx: Some(ctx),
            ..
        } = verify_request(
            &Mutex::new(E2eState::default()),
            test_service(),
            &app.inner.e2e_configs[&(test_service(), 1)],
            1,
            false,
            OriginKey::Local(1),
            wire_prefix,
            payload,
        )
        else {
            panic!("valid P04m request required");
        };
        let sealed = ctx.protect(MethodResponse::response(ReturnCode::Ok, payload));
        let (head, body) = encode_direct_frame(
            &DirectMessage::Reply {
                generation: 1,
                operation_id: op,
                message_type: sealed.message_type,
                return_code: sealed.return_code,
                flags: FLAG_CONFIRM,
                failure_cause: None,
                wire_prefix: sealed.wire_prefix,
                payload: sealed.payload,
            },
            IPC_QUEUE_BYTES,
        )
        .unwrap();

        let hold = app.inner.e2e.lock();
        peer.write_all(head.as_slice()).unwrap();
        peer.write_all(&body).unwrap();
        std::thread::sleep(Duration::from_millis(45));
        assert!(
            conn.submit.lock().pending_deliveries.contains_key(&op),
            "mode={mode}: call must remain pending while E2E verification has not committed"
        );
        assert!(rx.try_recv().is_err());

        if mode == "timeout" {
            std::thread::sleep(Duration::from_millis(160));
        } else if mode == "hard" {
            app.inner.dispatch(
                &current.inner,
                Event::DirectDetach {
                    key: test_grant_key(1),
                    generation: 1,
                    reason: err(ErrorCode::Cancelled, "withdrawn").to_ipc(),
                    drain: false,
                },
            );
        }
        drop(hold);

        let (id, result) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(id, op);
        peer.read_exact(&mut h).unwrap();
        let hdr = decode_direct_header(&h, IPC_QUEUE_BYTES).unwrap();
        let mut m = vec![0u8; hdr.body_len];
        peer.read_exact(&mut m).unwrap();
        let ack = decode_direct_frame(hdr, &m, Default::default()).unwrap();
        match mode {
            "baseline" => {
                assert_eq!(result, Ok(b"ping".to_vec()));
                assert!(matches!(
                    ack,
                    DirectMessage::ReplyAck {
                        generation: 1,
                        operation_id,
                        status: ReplyAckStatus::Accepted,
                    } if operation_id == op
                ));
            }
            "hard" => {
                assert_eq!(result, Err(ErrorCode::Cancelled));
                assert!(matches!(
                    ack,
                    DirectMessage::ReplyAck {
                        generation: 1,
                        operation_id,
                        status: ReplyAckStatus::StaleHandle,
                    } if operation_id == op
                ));
            }
            "timeout" => {
                assert_eq!(result, Err(ErrorCode::Timeout));
                assert!(matches!(
                    ack,
                    DirectMessage::ReplyAck {
                        generation: 1,
                        operation_id,
                        status: ReplyAckStatus::StaleHandle,
                    } if operation_id == op
                ));
            }
            _ => unreachable!(),
        }
        std::thread::sleep(Duration::from_millis(20));
        assert!(rx.try_recv().is_err());
        assert_eq!(conn.submit.lock().pending_deliveries.len(), 0);
        assert_eq!(conn.submit.lock().core.pending_bytes(), 0);
        drop(peer);
        drop(app);
        let _ = server.join();
    }
}

#[test]
fn closed_connection_queued_ff_respects_post_eof_hard_revoke_and_provider_withdraw() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    for mode in ["soft_only", "hard_detach", "provider_withdraw"] {
        let spawn_app = |tag: &str, sess_id: u64| {
            let listener_path = std::env::temp_dir().join(format!(
                "sx-post-eof-{mode}-{tag}-{}-{}.sock",
                std::process::id(),
                NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&listener_path);
            let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
            let server = std::thread::spawn(move || {
                let mut peer = Peer::accept(
                    &listener,
                    Session {
                        boot: 1,
                        id: sess_id,
                        generation: 1,
                    },
                );
                loop {
                    let req = match peer.read() {
                        Ok(req) => req,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                        Err(_) => break,
                    };
                    if peer
                        .try_write(&ServerMessage::Result {
                            id: req.id,
                            result: Ok(Reply::Accepted),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
                .unwrap()
                .with_control_timeout(Duration::from_millis(500))
                .unwrap();
            let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
            let _ = std::fs::remove_file(&listener_path);
            (app, server)
        };

        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let (ff_entered_tx, ff_entered_rx) = mpsc::channel();
        let (ff_release_tx, ff_release_rx) = mpsc::channel();
        let ff_release_rx = Arc::new(Mutex::new(ff_release_rx));
        let ff_mode = Arc::new(AtomicUsize::new(1));
        let ff_hits = Arc::new(AtomicUsize::new(0));
        let ff_mode_c = ff_mode.clone();
        let ff_hits_c = ff_hits.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff_hits_c.fetch_add(1, Ordering::AcqRel);
                        if ff_mode_c.load(Ordering::Acquire) == 1 {
                            let _ = ff_entered_tx.send(());
                            let _ = ff_release_rx.lock().recv_timeout(Duration::from_secs(2));
                        }
                    }),
                ),
            );
        }

        let (caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |role: DirectRole| DirectGrant {
            key: test_grant_key(99),
            generation: 99,
            channel: 1,
            role,
            service: svc_key.clone(),
            minor: 0,
            methods: vec![2],
            fire_and_forget: vec![2],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: caller_sess,
                handle: 99,
            },
            peer: DirectPeerRef {
                application: if role == DirectRole::Caller {
                    "prov".into()
                } else {
                    "caller".into()
                },
                session: if role == DirectRole::Caller {
                    prov_sess
                } else {
                    caller_sess
                },
            },
        };

        // Sole grant on the connection (NO sibling Event grant!).
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(DirectRole::Provider),
            Some(Arc::new(prov_fd.into())),
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(DirectRole::Caller),
            Some(Arc::new(caller_fd.into())),
        );
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(99), 99))
            .unwrap()
            .conn
            .clone();
        let iface = caller_app.inner.interfaces.values().next().unwrap();

        for i in 0..2u64 {
            let (tx, rx) = tokio::sync::oneshot::channel();
            caller_app
                .inner
                .direct
                .try_submit_call(
                    &caller_app.inner,
                    99,
                    caller_sess,
                    &Arc::new(CallbackTracker::default()),
                    svc,
                    iface,
                    2,
                    Payload::from(b"ff".to_vec()),
                    Duration::from_secs(2),
                    i,
                    MethodCompletion::Awaited(tx),
                )
                .ok()
                .unwrap();
            let _ = rx.blocking_recv().unwrap();
            if i == 0 {
                ff_entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            }
        }
        let wait_two = Instant::now() + Duration::from_secs(2);
        while prov_conn
            .provider
            .lock()
            .slot_resources
            .get(&99)
            .is_some_and(|s| s.active_ff.load(Ordering::Acquire) < 2)
        {
            assert!(Instant::now() < wait_two);
            std::thread::sleep(Duration::from_millis(1));
        }

        // Soft-drain sole grant -> caller closes socketpair -> provider closes connection
        // and moves retained FF authority into `ff_draining_conns`.
        let soft = Event::DirectDetach {
            key: test_grant_key(99),
            generation: 99,
            reason: err(ErrorCode::Cancelled, "trace drain").to_ipc(),
            drain: true,
        };
        prov_app
            .inner
            .dispatch(&prov_app.inner.client().inner, soft.clone());
        caller_app
            .inner
            .dispatch(&caller_app.inner.client().inner, soft);

        let wait_closed = Instant::now() + Duration::from_secs(2);
        loop {
            let st = prov_app.inner.direct.state.lock();
            let gone = st.grants.is_empty() && st.draining.is_empty();
            let tracked = st.ff_draining_conns.contains_key(&(test_grant_key(99), 99));
            drop(st);
            if gone && tracked && prov_conn.closed.load(Ordering::Acquire) {
                break;
            }
            assert!(Instant::now() < wait_closed);
            std::thread::sleep(Duration::from_millis(1));
        }

        match mode {
            "hard_detach" => {
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(99),
                        generation: 99,
                        reason: err(ErrorCode::Cancelled, "policy tightened").to_ipc(),
                        drain: false,
                    },
                );
            }
            "provider_withdraw" => {
                prov_app.inner.direct.revoke_provider_methods(svc, &[2]);
            }
            "soft_only" => {}
            _ => unreachable!(),
        }

        ff_mode.store(0, Ordering::Release);
        let _ = ff_release_tx.send(());
        let expected_hits = if mode == "soft_only" { 2 } else { 1 };
        let wait_done = Instant::now() + Duration::from_secs(2);
        loop {
            let gates = prov_conn.provider.lock().retained_authority_gates.len();
            let ff_map = prov_app.inner.direct.state.lock().ff_draining_conns.len();
            if gates == 0 && ff_map == 0 && ff_hits.load(Ordering::Acquire) == expected_hits {
                break;
            }
            assert!(
                Instant::now() < wait_done,
                "mode={mode}: gates={gates} ff_map={ff_map} hits={}",
                ff_hits.load(Ordering::Acquire)
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(ff_hits.load(Ordering::Acquire), expected_hits);

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}

#[test]
fn grant_drained_survives_zero_send_budget_one_byte_short_and_full_send_queue() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    // Cover exact 0 bytes spare, 1 byte short of 24-byte GrantDrained (23 spare),
    // and full DIRECT_SEND_QUEUE_ITEMS (128 queued frames).
    for mode in ["zero_bytes", "one_byte_short", "full_queue"] {
        let spawn_app = |tag: &str, sess_id: u64| {
            let listener_path = std::env::temp_dir().join(format!(
                "sx-press-{mode}-{tag}-{}-{}.sock",
                std::process::id(),
                NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_file(&listener_path);
            let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
            let server = std::thread::spawn(move || {
                let mut peer = Peer::accept(
                    &listener,
                    Session {
                        boot: 1,
                        id: sess_id,
                        generation: 1,
                    },
                );
                loop {
                    let req = match peer.read() {
                        Ok(req) => req,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                        Err(_) => break,
                    };
                    if peer
                        .try_write(&ServerMessage::Result {
                            id: req.id,
                            result: Ok(Reply::Accepted),
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
            let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
                .unwrap()
                .with_control_timeout(Duration::from_millis(500))
                .unwrap();
            let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
            let _ = std::fs::remove_file(&listener_path);
            (app, server)
        };

        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let ff_count = Arc::new(AtomicUsize::new(0));
        let ff_count_c = ff_count.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff_count_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |generation: u64,
                          role: DirectRole,
                          methods: Vec<u16>,
                          ff: Vec<u16>,
                          sub: Option<u64>| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: 42,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov".into()
                    } else {
                        "caller".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500)),
            Some(Arc::new(caller_fd.into())),
        );
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500)),
            Some(Arc::new(prov_fd.into())),
        );
        for (g, m, ff) in [(2, 1, vec![]), (3, 2, vec![2])] {
            prov_app.inner.direct.attach(
                &prov_app.inner,
                make_grant(g, DirectRole::Provider, vec![m], ff.clone(), None),
                None,
            );
            caller_app.inner.direct.attach(
                &caller_app.inner,
                make_grant(g, DirectRole::Caller, vec![m], ff, None),
                None,
            );
        }
        let caller_conn = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let iface = caller_app.inner.interfaces.values().next().unwrap();

        let header = someipx_ipc::direct::HEADER_LEN + someipx_ipc::direct::REQUEST_BODY_LEN;
        let mut work = Vec::new();
        let mut expected_data_bytes = 0usize;
        if mode == "full_queue" {
            // Each incoming invocation reserves 2 slots from `CALLBACK_SLOTS` (128 -> 64
            // concurrent invocations). Give the provider test pool enough slots so a
            // full 128-item caller send-queue burst cannot be shed by provider callback
            // admission while verifying caller-side full-queue GrantDrained delivery.
            prov_app
                .inner
                .direct
                .pools
                .business
                .incoming_slots
                .add_permits(DIRECT_SEND_QUEUE_ITEMS);
            // First large frame fills kernel socket buffer so subsequent frames queue in send_queue.
            for i in 0..DIRECT_SEND_QUEUE_ITEMS {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let payload_len = if i == 0 { 1024 * 1024 } else { 64 };
                let payload = Payload::from(vec![0xCD; payload_len]);
                expected_data_bytes += header + payload_len;
                caller_app
                    .inner
                    .direct
                    .try_submit_call(
                        &caller_app.inner,
                        42,
                        caller_sess,
                        &Arc::new(CallbackTracker::default()),
                        svc,
                        iface,
                        2,
                        payload,
                        Duration::from_secs(5),
                        i as u64,
                        MethodCompletion::Awaited(tx),
                    )
                    .ok()
                    .unwrap();
                work.push(rx);
            }
        } else {
            let spare = if mode == "zero_bytes" { 0 } else { 23 };
            for i in 0..8usize {
                let (tx, rx) = tokio::sync::oneshot::channel();
                let payload_len = DIRECT_LANE_BYTES / 8 - header - if i == 7 { spare } else { 0 };
                let payload = Payload::from(vec![0xAB; payload_len]);
                expected_data_bytes += header + payload_len;
                caller_app
                    .inner
                    .direct
                    .try_submit_call(
                        &caller_app.inner,
                        42,
                        caller_sess,
                        &Arc::new(CallbackTracker::default()),
                        svc,
                        iface,
                        2,
                        payload,
                        Duration::from_secs(5),
                        i as u64,
                        MethodCompletion::Awaited(tx),
                    )
                    .ok()
                    .unwrap();
                work.push(rx);
            }
            assert_eq!(caller_conn.send_budget.available_permits(), spare);
        }

        // Soft-drain BOTH idle RR grant (gen 2) and backlogged FF grant (gen 3) simultaneously!
        for generation in [2u64, 3] {
            let detach = Event::DirectDetach {
                key: test_grant_key(generation),
                generation,
                reason: err(ErrorCode::Cancelled, "trace drain").to_ipc(),
                drain: true,
            };
            prov_app
                .inner
                .dispatch(&prov_app.inner.client().inner, detach.clone());
            caller_app
                .inner
                .dispatch(&caller_app.inner.client().inner, detach);
        }

        // Release the data path and forward every byte in strict FIFO order.
        let expected_total = expected_data_bytes + 48; // two 24-byte GrantDrained frames
        let relay = std::thread::spawn(move || {
            from_caller
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut sent = 0usize;
            let mut buf = vec![0u8; 65536];
            while sent < expected_total {
                match from_caller.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        to_provider.write_all(&buf[..n]).unwrap();
                        sent += n;
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            (sent, from_caller, to_provider)
        });

        let expected_ff = work.len();
        for rx in work {
            assert!(matches!(
                rx.blocking_recv().unwrap().result.outcome,
                RequestOutcome::Sent
            ));
        }
        let (sent, _a, _b) = relay.join().unwrap();
        assert_eq!(
            sent, expected_total,
            "mode={mode}: both 24-byte GrantDrained frames must be delivered"
        );

        let wait_end = Instant::now() + Duration::from_secs(2);
        loop {
            let st = prov_app.inner.direct.state.lock();
            let active = st.grants.len();
            let draining = st.draining.len();
            drop(st);
            let slots = prov_conn.provider.lock().slot_resources.len();
            let held = prov_conn.submit.lock().grants.len();
            if ff_count.load(Ordering::Acquire) == expected_ff
                && (active, draining, held, slots) == (1, 0, 1, 1)
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
            {
                break;
            }
            assert!(
                Instant::now() < wait_end,
                "mode={mode}: ff={}/{expected_ff} prov=({active},{draining},{held},{slots}) budget={}",
                ff_count.load(Ordering::Acquire),
                caller_conn.send_budget.available_permits()
            );
            std::thread::sleep(Duration::from_millis(1));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}

#[test]
fn normal_token_release_preserves_ff_before_grant_drained_and_survives_slow_relay_and_reverse_order()
 {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-relord-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(
            r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31784
groups=[1]
[[services.methods]]
id=2
transport='tcp'
fire_and_forget=true
[[services.events]]
id=0x8001
groups=[1]
transport='tcp'
"#,
        )
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    #[derive(Clone, Copy)]
    enum Mode {
        BusyTwoFf,
        SlowControlBeforeData,
        ReverseDataBeforeControl,
        HardRevokeDropsUnwrittenFf,
        HardRevokeOverridesWaitingProviderDrain,
    }

    for mode in [
        Mode::BusyTwoFf,
        Mode::SlowControlBeforeData,
        Mode::ReverseDataBeforeControl,
        Mode::HardRevokeDropsUnwrittenFf,
        Mode::HardRevokeOverridesWaitingProviderDrain,
    ] {
        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let ff_count = Arc::new(AtomicUsize::new(0));
        let ff_count_c = ff_count.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff_count_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |generation: u64,
                          role: DirectRole,
                          methods: Vec<u16>,
                          ff: Vec<u16>,
                          sub: Option<u64>,
                          tok_h: u64| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: tok_h,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov".into()
                    } else {
                        "caller".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

        // Persistent sibling Event grant (gen 1) on shared socketpair.
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(caller_fd.into())),
        );
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(prov_fd.into())),
        );
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let caller_conn = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();

        use super::super::{ServiceToken, Token};
        let token = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: caller_app.inner.identity,
            local_id: 78,
            session: caller_sess,
            handle: 43,
            service: svc,
            interface: svc,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        caller_app
            .inner
            .book
            .lock()
            .tokens
            .insert(78, token.clone());
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(2, DirectRole::Provider, vec![2], vec![2], None, 43),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(2, DirectRole::Caller, vec![2], vec![2], None, 43),
            None,
        );

        let (tx, rx) = std::sync::mpsc::channel();
        let submit_n = match mode {
            Mode::BusyTwoFf | Mode::HardRevokeDropsUnwrittenFf => 2u64,
            Mode::SlowControlBeforeData
            | Mode::ReverseDataBeforeControl
            | Mode::HardRevokeOverridesWaitingProviderDrain => 1u64,
        };
        for j in 0..submit_n {
            let t = tx.clone();
            caller_app
                .call_with(
                    &token,
                    2,
                    Payload::from(vec![0xab; 1024 * 1024 - 44]),
                    Duration::from_secs(5),
                    j,
                    Some(move |r: crate::MethodResult| {
                        let _ = t.send((j, r.outcome));
                    }),
                )
                .unwrap();
            if j == 0 {
                let end = Instant::now() + Duration::from_secs(1);
                while caller_conn.submit.lock().partial_frame_in_queue {
                    assert!(Instant::now() < end);
                    std::thread::yield_now();
                }
            }
        }

        let read_one_frame = |from: &mut std::os::unix::net::UnixStream| -> (u8, Vec<u8>) {
            let mut buf = vec![0; 16];
            from.read_exact(&mut buf).unwrap();
            assert_eq!(&buf[0..4], b"SXIP");
            let len = u32::from_be_bytes(buf[8..12].try_into().unwrap()) as usize;
            buf.resize(16 + len, 0);
            from.read_exact(&mut buf[16..]).unwrap();
            assert_eq!(u64::from_be_bytes(buf[16..24].try_into().unwrap()), 2);
            (buf[6], buf)
        };
        from_caller
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        match mode {
            Mode::BusyTwoFf => {
                // Release while frame 1 is mid-write and frame 2 is queued.
                caller_app.release_service(&token).unwrap();
                {
                    let sub = caller_conn.submit.lock();
                    assert!(sub.core.outstanding_write_count(2) >= 1);
                    assert!(sub.deferred_grant_drains.contains(&2));
                    assert!(sub.pending_grant_drains.is_empty());
                }
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                let mut kinds = Vec::new();
                for _ in 0..3 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 3, 7]);
                for _ in 0..2 {
                    assert!(matches!(
                        rx.recv_timeout(Duration::from_secs(1)).unwrap().1,
                        RequestOutcome::Sent
                    ));
                }
                let end = Instant::now() + Duration::from_secs(1);
                while ff_count.load(Ordering::Acquire) < 2 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 2);
            }
            Mode::SlowControlBeforeData => {
                // Control DirectDetach arrives at provider 200ms BEFORE data/GrantDrained;
                // without any 100ms timer, provider MUST keep FF draining until GrantDrained.
                caller_app.release_service(&token).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                std::thread::sleep(Duration::from_millis(200));
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 1);
                let mut kinds = Vec::new();
                for _ in 0..2 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 7]);
                assert!(matches!(
                    rx.recv_timeout(Duration::from_secs(1)).unwrap().1,
                    RequestOutcome::Sent
                ));
                let end = Instant::now() + Duration::from_secs(1);
                while ff_count.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 1);
            }
            Mode::ReverseDataBeforeControl => {
                // FF + GrantDrained arrive on UDS BEFORE control DirectDetach(StaleHandle).
                caller_app.release_service(&token).unwrap();
                let mut kinds = Vec::new();
                for _ in 0..2 {
                    let (k, buf) = read_one_frame(&mut from_caller);
                    kinds.push(k);
                    to_provider.write_all(&buf).unwrap();
                }
                assert_eq!(kinds, vec![3, 7]);
                let end = Instant::now() + Duration::from_secs(1);
                while (ff_count.load(Ordering::Acquire) < 1
                    || prov_conn.provider.lock().slot_resources.len() != 1)
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff_count.load(Ordering::Acquire), 1);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
                // Late DirectDetach(StaleHandle) is an idempotent no-op.
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
            }
            Mode::HardRevokeDropsUnwrittenFf => {
                // Hard authority revocation while frame 1 is mid-write and frame 2 is unwritten:
                // frame 1 completes its wire bytes (preserving sibling framing), frame 2 is
                // dropped with Cancelled without being written, and provider executes 0 FFs.
                caller_app.inner.dispatch(
                    &caller_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                let (k, buf) = read_one_frame(&mut from_caller);
                to_provider.write_all(&buf).unwrap();
                assert_eq!(
                    k, 3,
                    "partial frame 1 completes wire framing while unwritten frame 2 is dropped and hard revoke emits no redundant GrantDrained"
                );
                let mut outcomes = std::collections::BTreeMap::new();
                for _ in 0..2 {
                    let (idx, outcome) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
                    outcomes.insert(idx, outcome);
                }
                assert!(matches!(outcomes.get(&0), Some(RequestOutcome::Sent)));
                assert!(matches!(
                    outcomes.get(&1),
                    Some(RequestOutcome::Failed(e)) if e.code == ErrorCode::Cancelled
                ));
                // Confirm no extra frame (neither frame 2 nor GrantDrained) was written.
                from_caller
                    .set_read_timeout(Some(Duration::from_millis(40)))
                    .unwrap();
                let mut probe = [0u8; 1];
                assert!(
                    from_caller.read(&mut probe).is_err(),
                    "unexpected extra bytes on wire after hard-revoked FF drop"
                );
                assert_eq!(ff_count.load(Ordering::Acquire), 0);
            }
            Mode::HardRevokeOverridesWaitingProviderDrain => {
                // Provider enters normal caller-detach drain, then receives hard revoke BEFORE
                // FF/GrantDrained arrive: hard revoke must close the slot immediately so FF is rejected.
                caller_app.release_service(&token).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 1);
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy tightened").to_ipc(),
                        drain: false,
                    },
                );
                assert_eq!(prov_app.inner.direct.state.lock().draining.len(), 0);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
                for _ in 0..2 {
                    let (_k, buf) = read_one_frame(&mut from_caller);
                    to_provider.write_all(&buf).unwrap();
                }
                std::thread::sleep(Duration::from_millis(40));
                assert_eq!(ff_count.load(Ordering::Acquire), 0);
            }
        }

        // Wait for provider baseline (only sibling Event grant 1 remains; shared channel alive).
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let st = prov_app.inner.direct.state.lock();
            let active = st.grants.len();
            let draining = st.draining.len();
            drop(st);
            let slots = prov_conn.provider.lock().slot_resources.len();
            let held = prov_conn.submit.lock().grants.len();
            if (active, draining, held, slots) == (1, 0, 1, 1)
                && !prov_conn.is_closed_for_test()
                && !caller_conn.is_closed_for_test()
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
            {
                break;
            }
            assert!(
                Instant::now() < end,
                "baseline not reached: prov=({active},{draining},{held},{slots}) closed=({},{})",
                prov_conn.is_closed_for_test(),
                caller_conn.is_closed_for_test()
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}

#[test]
fn bounded_grant_drain_rejects_before_admission_preserves_all_admitted_drains_and_recovers() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-cap-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(
            r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31785
groups=[1]
[[services.methods]]
id=1
transport='tcp'
[[services.methods]]
id=2
transport='tcp'
fire_and_forget=true
[[services.events]]
id=0x8001
groups=[1]
transport='tcp'
"#,
        )
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    let (caller_app, caller_srv) = spawn_app("caller-cap", 1);
    let (prov_app, prov_srv) = spawn_app("prov-cap", 2);
    let caller_sess = caller_app.inner.client().session();
    let prov_sess = prov_app.inner.client().session();
    let svc = test_service();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };

    let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
    let sz: i32 = 2048;
    for (fd, opt) in [
        (caller_fd.as_raw_fd(), libc::SO_SNDBUF),
        (from_caller.as_raw_fd(), libc::SO_RCVBUF),
    ] {
        assert_eq!(
            unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&sz as *const i32).cast(), 4) },
            0
        );
    }
    #[cfg(target_os = "macos")]
    {
        // Darwin defaults `SO_SNDLOWAT` to 2048 bytes, so draining 24-byte frames
        // every 5 iterations would leave kqueue `EVFILT_WRITE` silent until all
        // 2048 bytes are read and trip the 2 s writer deadline on loaded hosts.
        let lowat: i32 = 24;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    caller_fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDLOWAT,
                    (&lowat as *const i32).cast(),
                    4,
                )
            },
            0
        );
    }
    let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    let make_grant = |generation: u64,
                      role: DirectRole,
                      methods: Vec<u16>,
                      ff: Vec<u16>,
                      sub: Option<u64>,
                      tok_h: u64| {
        DirectGrant {
            key: test_grant_key(generation),
            generation,
            channel: 1,
            role,
            service: svc_key.clone(),
            minor: 0,
            methods,
            fire_and_forget: ff,
            subscription: sub,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: caller_sess,
                handle: tok_h,
            },
            peer: DirectPeerRef {
                application: if role == DirectRole::Caller {
                    "prov-cap".into()
                } else {
                    "caller-cap".into()
                },
                session: if role == DirectRole::Caller {
                    prov_sess
                } else {
                    caller_sess
                },
            },
        }
    };

    // Two long-lived sibling grants (gen 1 Event, gen 2 FF).
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500), 42),
        Some(Arc::new(caller_fd.into())),
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500), 42),
        Some(Arc::new(prov_fd.into())),
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(2, DirectRole::Caller, vec![2], vec![2], None, 43),
        None,
    );
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(2, DirectRole::Provider, vec![2], vec![2], None, 43),
        None,
    );
    let caller_conn = caller_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();
    let prov_conn = prov_app
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();

    from_caller
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let mut admitted_gens: VecDeque<u64> = VecDeque::new();
    let mut rejected_before_admission = 0usize;
    let mut peak_pending = 0usize;
    let mut forward_one = |expected_gen: u64| {
        let mut buf = [0u8; 24];
        from_caller.read_exact(&mut buf).unwrap();
        assert_eq!(buf[6], 7);
        assert_eq!(
            u64::from_be_bytes(buf[16..24].try_into().unwrap()),
            expected_gen
        );
        to_provider.write_all(&buf).unwrap();
    };

    use super::super::{ServiceToken, Token};
    for i in 3..=1502u64 {
        let tok = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: caller_app.inner.identity,
            local_id: 1000 + i,
            session: caller_sess,
            handle: 1000 + i,
            service: svc,
            interface: svc,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        caller_app
            .inner
            .book
            .lock()
            .tokens
            .insert(1000 + i, tok.clone());
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(i, DirectRole::Provider, vec![1], vec![], None, 1000 + i),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(i, DirectRole::Caller, vec![1], vec![], None, 1000 + i),
            None,
        );
        let admitted = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .contains_key(&(test_grant_key(i), i));
        if admitted {
            admitted_gens.push_back(i);
            caller_app.release_service(&tok).unwrap();
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(i),
                    generation: i,
                    reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                    drain: false,
                },
            );
        } else {
            // Rejection happened BEFORE admission: caller never installed the grant,
            // sibling grants remain intact, and daemon rolls back provider with Cancelled.
            rejected_before_admission += 1;
            assert_eq!(caller_app.inner.direct.state.lock().grants.len(), 2);
            assert!(!caller_conn.is_closed_for_test());
            prov_app.inner.dispatch(
                &prov_app.inner.client().inner,
                Event::DirectDetach {
                    key: test_grant_key(i),
                    generation: i,
                    reason: err(ErrorCode::Cancelled, "direct grant drain queue full").to_ipc(),
                    drain: false,
                },
            );
        }
        let sub = caller_conn.submit.lock();
        let oblig = sub.grant_drain_obligations();
        let pend = sub.pending_grant_drains.len();
        drop(sub);
        assert!(
            oblig <= DIRECT_MAX_PENDING_GRANT_DRAINS,
            "grant_drain_obligations={oblig} exceeded cap {DIRECT_MAX_PENDING_GRANT_DRAINS}"
        );
        peak_pending = peak_pending.max(pend);
        if (i - 2) % 5 == 0
            && let Some(next_gen) = admitted_gens.pop_front()
        {
            forward_one(next_gen);
        }
    }

    assert!(
        rejected_before_admission > 0,
        "sustained slow peer must trigger bounded pre-admission rejection"
    );
    assert!(peak_pending <= DIRECT_MAX_PENDING_GRANT_DRAINS);
    assert!(caller_app.is_connected() && prov_app.is_connected());
    assert!(!caller_conn.is_closed_for_test() && !prov_conn.is_closed_for_test());
    assert_eq!(caller_app.inner.direct.state.lock().grants.len(), 2);
    assert_eq!(prov_app.inner.direct.state.lock().grants.len(), 2);

    // Every single admitted grant MUST still deliver its exact FIFO GrantDrained frame.
    while let Some(next_gen) = admitted_gens.pop_front() {
        forward_one(next_gen);
    }
    let end = Instant::now() + Duration::from_secs(2);
    while {
        let sub = caller_conn.submit.lock();
        !sub.pending_grant_drains.is_empty() || sub.in_flight_grant_drain
    } {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(2));
    }

    // Recovery: after backlog clears, new incremental grants are admitted again.
    prov_app.inner.direct.attach(
        &prov_app.inner,
        make_grant(9999, DirectRole::Provider, vec![1], vec![], None, 9999),
        None,
    );
    caller_app.inner.direct.attach(
        &caller_app.inner,
        make_grant(9999, DirectRole::Caller, vec![1], vec![], None, 9999),
        None,
    );
    assert!(
        caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .contains_key(&(test_grant_key(9999), 9999))
    );

    // Verify control-plane detach retry state is empty before disconnect and clean after.
    assert_eq!(
        caller_app
            .inner
            .direct
            .detach_retries
            .lock()
            .distinct_obligations(),
        0
    );
    caller_app
        .inner
        .direct
        .on_control_disconnect(&err(ErrorCode::Disconnected, "test disconnect"));
    assert_eq!(
        caller_app
            .inner
            .direct
            .detach_retries
            .lock()
            .distinct_obligations(),
        0
    );

    drop(caller_app);
    drop(prov_app);
    let _ = caller_srv.join();
    let _ = prov_srv.join();
}

#[test]
fn direct_detach_control_retry_preserves_admitted_obligations_across_batch_and_disconnect() {
    use crate::engine::application::direct::{
        DIRECT_MAX_PENDING_DETACH_RETRIES, DetachBatchFinish, DetachEnqueueOutcome,
        DetachRetryState,
    };
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use std::sync::mpsc;

    // -------------------------------------------------------------------------
    // Part 1: Deterministic controllable-submit verification of DetachRetryState
    // covering ResourceExhausted, duplicate same key (pending & in-flight),
    // new enqueue while batch is drained, full-queue (1024) re-enqueue without
    // silent loss, control disconnect + rebind + stale batch completion, and
    // recovery when writable.
    // -------------------------------------------------------------------------
    let path1 = std::env::temp_dir().join(format!(
        "sx-detach-retry-ctrl-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path1);
    let listener1 = std::os::unix::net::UnixListener::bind(&path1).unwrap();
    let pause_reads = Arc::new(AtomicBool::new(false));
    let pause_reads_srv = Arc::clone(&pause_reads);
    let (detached_tx, detached_rx) = mpsc::channel::<(GrantKey, u64)>();
    let srv1 = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener1,
            Session {
                boot: 1,
                id: 501,
                generation: 1,
            },
        );
        loop {
            if pause_reads_srv.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            if let Command::DirectDetach {
                key, generation, ..
            } = req.command
            {
                let _ = detached_tx.send((key, generation));
            }
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: Ok(Reply::Accepted),
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(
        r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31786
groups=[1]
[[services.methods]]
id=1
transport='tcp'
"#,
    )
    .unwrap()
    .with_control_timeout(Duration::from_millis(500))
    .unwrap();
    let app = Application::connect_blocking(&path1, "detach-retry-test", cfg).unwrap();
    let client = app.inner.client();

    let mut state = DetachRetryState::default();
    // Fill to exact 1024-item session retry ceiling.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let out = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "r"),
        );
        if i == 1 {
            assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: true });
        } else {
            assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: false });
        }
    }
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Duplicate key while full deduplicates cleanly without consuming capacity.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(42),
            42,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, "updated"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    // 1025th distinct key is explicitly rejected before admission.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(9999),
            9999,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "overflow"),
        ),
        DetachEnqueueOutcome::QueueFull
    );

    // Drain batch: pending becomes 0, in_flight holds all 1024 reserved slots!
    let (batch_gen, batch) = state.take_batch().expect("batch present");
    assert_eq!(batch.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.pending.len(), 0);
    assert_eq!(state.in_flight.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // While all 1024 are in-flight:
    // - A new distinct key MUST be rejected (cannot exceed 1024 total obligations).
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(8888),
            8888,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-while-full"),
        ),
        DetachEnqueueOutcome::QueueFull
    );
    // - A duplicate of an in-flight key is accepted without growing distinct_obligations.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(1),
            1,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, "dup-inflight"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Simulate half of the batch succeeding and half returning ResourceExhausted:
    // EVERY failed admitted item MUST re-enqueue without silent loss!
    let attempted_keys: Vec<_> = batch.iter().map(|&(kg, _)| kg).collect();
    let requeue: Vec<_> = batch
        .into_iter()
        .filter(|&((_, g), _)| g % 2 == 0)
        .collect();
    let expected_requeued = requeue.len();
    assert_eq!(
        state.finish_batch(batch_gen, &attempted_keys, requeue),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    assert_eq!(state.in_flight.len(), 0);
    // Odd key 1 was re-submitted while in-flight, plus all 512 even requeued keys = 513.
    assert_eq!(state.pending.len(), expected_requeued + 1);
    assert_eq!(state.distinct_obligations(), expected_requeued + 1);

    // Now simulate taking a batch, then control disconnect + rebind BEFORE batch finishes.
    let (old_gen, old_batch) = state.take_batch().unwrap();
    let old_keys: Vec<_> = old_batch.iter().map(|&(kg, _)| kg).collect();
    state.clear_for_session_change();
    assert_eq!(state.distinct_obligations(), 0);
    // New session enqueues a fresh key while old batch is still winding down.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(50_000),
            50_000,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-session"),
        ),
        DetachEnqueueOutcome::Enqueued { spawn_task: false }
    );
    // Old batch finishes with requeue items -> MUST be ignored for new session_gen
    // and trigger immediate backoff reset for new session's pending item!
    assert_eq!(
        state.finish_batch(old_gen, &old_keys, old_batch),
        DetachBatchFinish::Continue {
            reset_backoff: true
        }
    );
    assert_eq!(state.pending.len(), 1);
    assert!(
        state
            .pending
            .contains_key(&(test_grant_key(50_000), 50_000))
    );
    assert_eq!(state.in_flight.len(), 0);

    // Writable recovery: drain final item -> task goes idle, zero obligations left.
    let (final_gen, final_batch) = state.take_batch().unwrap();
    let final_keys: Vec<_> = final_batch.iter().map(|&(kg, _)| kg).collect();
    assert_eq!(
        state.finish_batch(final_gen, &final_keys, Vec::new()),
        DetachBatchFinish::Idle
    );
    assert_eq!(state.distinct_obligations(), 0);
    assert!(!state.task_running);

    // -------------------------------------------------------------------------
    // Part 2: Real-driver backpressure test driving `notify_daemon_detach_reliable`
    // through the real `Client::submit` when the control lane is saturated,
    // verifying deduplicated queuing, single background task, and real delivery
    // once the server resumes reading.
    // -------------------------------------------------------------------------
    // Pause server reads so the real control lane saturates and triggers
    // `ResourceExhausted` from `Client::submit`. Wait until both the kernel
    // socket buffer and the SDK mpsc send queue remain full after yielding so
    // the I/O writer cannot free a slot before `notify_daemon_detach_reliable`.
    pause_reads.store(true, Ordering::Release);
    let mut seq = 0u64;
    let mut saturated = false;
    for _pass in 0..200 {
        let mut admitted_in_pass = 0usize;
        let mut hit_exhausted = false;
        while seq < 20_000 {
            seq += 1;
            let probe_key = test_grant_key(70_000 + seq);
            match client.submit(Command::DirectDetach {
                key: probe_key,
                generation: 70_000 + seq,
                reason: err(ErrorCode::StaleHandle, "fill-ctrl").to_ipc(),
            }) {
                Ok(_) => admitted_in_pass += 1,
                Err(e) if e.code == ErrorCode::ResourceExhausted => {
                    hit_exhausted = true;
                    break;
                }
                Err(other) => {
                    panic!("unexpected submit error while saturating control lane: {other:?}")
                }
            }
        }
        if hit_exhausted && admitted_in_pass == 0 {
            saturated = true;
            break;
        }
        assert!(
            hit_exhausted,
            "real control lane must hit ResourceExhausted while server pauses reads"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saturated,
        "real control lane must stay saturated once kernel socket buffer and mpsc queue fill"
    );

    // Submit duplicate target key via real `notify_daemon_detach_reliable` while saturated.
    let target_key = test_grant_key(90_001);
    app.inner.direct.notify_daemon_detach_reliable(
        Arc::clone(&client),
        target_key,
        90_001,
        err(ErrorCode::StaleHandle, "first"),
    );
    app.inner.direct.notify_daemon_detach_reliable(
        Arc::clone(&client),
        target_key,
        90_001,
        err(ErrorCode::StaleHandle, "dup"),
    );
    {
        let guard = app.inner.direct.detach_retries.lock();
        assert_eq!(
            guard.distinct_obligations(),
            1,
            "duplicate saturated DirectDetach must deduplicate to 1 obligation"
        );
        assert!(
            guard.task_running,
            "single background retry task must be active"
        );
    }

    // Resume server reading and verify the real retry task delivers target_key and goes idle.
    pause_reads.store(false, Ordering::Release);
    let mut saw_target = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok((k, g)) = detached_rx.recv_timeout(Duration::from_millis(20))
            && k == target_key
            && g == 90_001
        {
            saw_target = true;
            break;
        }
    }
    assert!(
        saw_target,
        "real retry task must deliver queued DirectDetach once control lane drains"
    );
    let idle_deadline = Instant::now() + Duration::from_secs(2);
    while {
        let g = app.inner.direct.detach_retries.lock();
        g.distinct_obligations() > 0 || g.task_running
    } {
        assert!(Instant::now() < idle_deadline);
        std::thread::sleep(Duration::from_millis(5));
    }

    drop(app);
    let _ = srv1.join();
    let _ = std::fs::remove_file(&path1);
}

#[test]
fn batch_ff_send_eligibility_enforces_expiry_mixed_deadlines_partial_write_and_cross_gen_revoke() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    let spawn_app = |tag: &str, sess_id: u64| {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-batch-elig-{tag}-{}-{}.sock",
            std::process::id(),
            NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&listener_path);
        let listener = std::os::unix::net::UnixListener::bind(&listener_path).unwrap();
        let server = std::thread::spawn(move || {
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: sess_id,
                    generation: 1,
                },
            );
            loop {
                let req = match peer.read() {
                    Ok(req) => req,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                    Err(_) => break,
                };
                if peer
                    .try_write(&ServerMessage::Result {
                        id: req.id,
                        result: Ok(Reply::Accepted),
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        let cfg = Config::from_toml(
            r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31786
groups=[1]
[[services.methods]]
id=2
transport='tcp'
fire_and_forget=true
[[services.methods]]
id=3
transport='tcp'
fire_and_forget=true
[[services.events]]
id=0x8001
groups=[1]
transport='tcp'
"#,
        )
        .unwrap()
        .with_control_timeout(Duration::from_millis(500))
        .unwrap();
        let app = Application::connect_blocking(&listener_path, tag, cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        (app, server)
    };

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum BatchCase {
        AllExpired,
        MixedWithTokenRelease,
        PartialAndWouldBlockRetry,
        SameAndCrossGenHardRevoke,
    }

    for case in [
        BatchCase::AllExpired,
        BatchCase::MixedWithTokenRelease,
        BatchCase::PartialAndWouldBlockRetry,
        BatchCase::SameAndCrossGenHardRevoke,
    ] {
        let (caller_app, caller_srv) = spawn_app("caller", 1);
        let (prov_app, prov_srv) = spawn_app("prov", 2);
        let caller_sess = caller_app.inner.client().session();
        let prov_sess = prov_app.inner.client().session();
        let svc = test_service();
        let svc_key = ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        };

        let ff2_hits = Arc::new(AtomicUsize::new(0));
        let ff2_hits_c = ff2_hits.clone();
        let ff3_hits = Arc::new(AtomicUsize::new(0));
        let ff3_hits_c = ff3_hits.clone();
        {
            let mut book = prov_app.inner.book.lock();
            book.open_local_offer(svc);
            book.requests.insert(
                (svc, 2),
                (
                    11,
                    Arc::new(move |_req, _resp| {
                        ff2_hits_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
            book.requests.insert(
                (svc, 3),
                (
                    12,
                    Arc::new(move |_req, _resp| {
                        ff3_hits_c.fetch_add(1, Ordering::AcqRel);
                    }),
                ),
            );
        }

        let (caller_fd, mut from_caller) = std::os::unix::net::UnixStream::pair().unwrap();
        if case == BatchCase::PartialAndWouldBlockRetry {
            let sz: i32 = 4096;
            for (fd, opt) in [
                (caller_fd.as_raw_fd(), libc::SO_SNDBUF),
                (from_caller.as_raw_fd(), libc::SO_RCVBUF),
            ] {
                assert_eq!(
                    unsafe {
                        libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&sz as *const i32).cast(), 4)
                    },
                    0
                );
            }
        }
        let (mut to_provider, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
        let make_grant = |generation: u64,
                          role: DirectRole,
                          methods: Vec<u16>,
                          ff: Vec<u16>,
                          sub: Option<u64>,
                          tok_h: u64| {
            DirectGrant {
                key: test_grant_key(generation),
                generation,
                channel: 1,
                role,
                service: svc_key.clone(),
                minor: 0,
                methods,
                fire_and_forget: ff,
                subscription: sub,
                provider_resource: ControlResourceRef {
                    session: prov_sess,
                    handle: 10,
                },
                token_resource: ControlResourceRef {
                    session: caller_sess,
                    handle: tok_h,
                },
                peer: DirectPeerRef {
                    application: if role == DirectRole::Caller {
                        "prov".into()
                    } else {
                        "caller".into()
                    },
                    session: if role == DirectRole::Caller {
                        prov_sess
                    } else {
                        caller_sess
                    },
                },
            }
        };

        // Persistent sibling Event grant (gen 1) on shared socketpair.
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(1, DirectRole::Caller, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(caller_fd.into())),
        );
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(1, DirectRole::Provider, vec![0x8001], vec![], Some(500), 42),
            Some(Arc::new(prov_fd.into())),
        );
        let caller_conn = caller_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();
        let prov_conn = prov_app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&(test_grant_key(1), 1))
            .unwrap()
            .conn
            .clone();

        use super::super::{ServiceToken, Token};
        let make_token = |local_id: u64, handle: u64| {
            let tok = ServiceToken(Arc::new(Token {
                callbacks: Arc::new(CallbackTracker::default()),
                watched: false,
                owner: caller_app.inner.identity,
                local_id,
                session: caller_sess,
                handle,
                service: svc,
                interface: svc,
                alive: AtomicBool::new(true),
                daemon_released: AtomicBool::new(false),
            }));
            caller_app
                .inner
                .book
                .lock()
                .tokens
                .insert(local_id, tok.clone());
            tok
        };

        let tok2 = make_token(78, 43);
        prov_app.inner.direct.attach(
            &prov_app.inner,
            make_grant(2, DirectRole::Provider, vec![2], vec![2], None, 43),
            None,
        );
        caller_app.inner.direct.attach(
            &caller_app.inner,
            make_grant(2, DirectRole::Caller, vec![2], vec![2], None, 43),
            None,
        );

        let tok3 = (case == BatchCase::SameAndCrossGenHardRevoke).then(|| {
            let tok = make_token(79, 44);
            prov_app.inner.direct.attach(
                &prov_app.inner,
                make_grant(3, DirectRole::Provider, vec![3], vec![3], None, 44),
                None,
            );
            caller_app.inner.direct.attach(
                &caller_app.inner,
                make_grant(3, DirectRole::Caller, vec![3], vec![3], None, 44),
                None,
            );
            tok
        });

        let (tx, rx) = std::sync::mpsc::channel();
        let submit_ff = |tok: &ServiceToken, method: u16, len: usize, ttl: Duration, ctx: u64| {
            let t = tx.clone();
            caller_app
                .call_with(
                    tok,
                    method,
                    Payload::from(vec![0xab; len]),
                    ttl,
                    ctx,
                    Some(move |r: crate::MethodResult| {
                        t.send((r.context, r.outcome)).unwrap();
                    }),
                )
                .unwrap();
        };

        let read_all_frames = |from: &mut std::os::unix::net::UnixStream,
                               to: &mut std::os::unix::net::UnixStream,
                               first_timeout: Duration,
                               idle_timeout: Duration|
         -> Vec<(u8, u64, usize)> {
            let mut frames = Vec::new();
            loop {
                from.set_read_timeout(Some(if frames.is_empty() {
                    first_timeout
                } else {
                    idle_timeout
                }))
                .unwrap();
                let mut hdr = [0u8; 16];
                match from.read_exact(&mut hdr) {
                    Ok(()) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("unexpected read error: {e}"),
                }
                assert_eq!(&hdr[0..4], b"SXIP");
                let body_len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let mut buf = vec![0u8; 16 + body_len];
                buf[..16].copy_from_slice(&hdr);
                from.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                from.read_exact(&mut buf[16..]).unwrap();
                let gen_id = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                frames.push((buf[6], gen_id, 16 + body_len));
                to.write_all(&buf).unwrap();
            }
            frames
        };

        let wait_head_started = |from: &std::os::unix::net::UnixStream| {
            let end = Instant::now() + Duration::from_secs(2);
            let mut byte = [0u8; 1];
            loop {
                // SAFETY: `from` owns a live Unix stream fd and `byte` is a 1-byte buffer.
                let n = unsafe {
                    libc::recv(
                        from.as_raw_fd(),
                        byte.as_mut_ptr().cast(),
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if n > 0 {
                    return;
                }
                assert!(
                    Instant::now() < end,
                    "head frame did not begin writing to direct socket"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        match case {
            BatchCase::AllExpired => {
                // Head 1 MiB FF occupies writer; two 60 ms FFs queue behind it and expire before batch write.
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(60), 1);
                submit_ff(&tok2, 2, 18, Duration::from_millis(60), 2);
                std::thread::sleep(Duration::from_millis(160));
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(frames, vec![(3, 2, 1024 * 1024 + 5000)]);
                let mut outcomes: Vec<_> = (0..3)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(
                    matches!(outcomes[2].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff2_hits.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 1);
            }
            BatchCase::MixedWithTokenRelease => {
                // Head 1 MiB + [Expired, Valid, Expired] + normal token release while queued:
                // only head and valid mid frame hit the wire, followed strictly by GrantDrained(2).
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(60), 1);
                submit_ff(&tok2, 2, 18, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 19, Duration::from_millis(60), 3);
                caller_app.release_service(&tok2).unwrap();
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
                        drain: false,
                    },
                );
                std::thread::sleep(Duration::from_millis(160));
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(
                    frames,
                    vec![(3, 2, 1024 * 1024 + 5000), (3, 2, 44 + 18), (7, 2, 24)]
                );
                let mut outcomes: Vec<_> = (0..4)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while (ff2_hits.load(Ordering::Acquire) < 2
                    || prov_conn.provider.lock().slot_resources.len() != 1)
                    && Instant::now() < end
                {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 2);
                assert_eq!(prov_conn.provider.lock().slot_resources.len(), 1);
            }
            BatchCase::PartialAndWouldBlockRetry => {
                // Small 4 KiB socket buffers force partial writes + WouldBlock inside batch:
                // head 16 KiB (5s) + frame 1 (40 ms, expired before batch) +
                // frame 2 (16 KiB, 5s, partially written in batch) +
                // frame 3 (120 ms, hits WouldBlock in batch and expires during writable().await) +
                // frame 4 (5s, valid tail).
                let big = 16 * 1024 - 44;
                submit_ff(&tok2, 2, big, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_millis(40), 1);
                submit_ff(&tok2, 2, big, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 23, Duration::from_millis(120), 3);
                submit_ff(&tok2, 2, 29, Duration::from_secs(5), 4);
                // Let frame 1 expire while head blocks in kernel socket buffer.
                std::thread::sleep(Duration::from_millis(70));
                // Read ONLY head frame so batch starts: skips expired frame 1, starts writing frame 2,
                // fills 4 KiB buffer (WouldBlock) before frame 3's first byte can leave.
                from_caller
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut head_buf = vec![0u8; 16 * 1024];
                from_caller.read_exact(&mut head_buf).unwrap();
                assert_eq!(&head_buf[0..4], b"SXIP");
                to_provider.write_all(&head_buf).unwrap();
                // Wait past frame 3's 120 ms deadline while frame 2 is partially blocked.
                std::thread::sleep(Duration::from_millis(140));
                let rest = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(rest, vec![(3, 2, 16 * 1024), (3, 2, 44 + 29)]);
                let mut outcomes: Vec<_> = (0..5)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Timeout)
                );
                assert!(matches!(outcomes[4].1, RequestOutcome::Sent));
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff2_hits.load(Ordering::Acquire) < 3 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff2_hits.load(Ordering::Acquire), 3);
            }
            BatchCase::SameAndCrossGenHardRevoke => {
                // Head 1 MiB on gen 2 occupies writer; queue [gen 2, gen 3, gen 2] behind it,
                // then hard-revoke ONLY gen 2 before draining: zero-byte gen 2 frames fail with
                // Cancelled and emit 0 bytes while sibling gen 3 in the same batch sends & executes.
                let tok3 = tok3.as_ref().unwrap();
                submit_ff(&tok2, 2, 1024 * 1024 + 5000 - 44, Duration::from_secs(5), 0);
                wait_head_started(&from_caller);
                submit_ff(&tok2, 2, 17, Duration::from_secs(5), 1);
                submit_ff(tok3, 3, 25, Duration::from_secs(5), 2);
                submit_ff(&tok2, 2, 19, Duration::from_secs(5), 3);
                caller_app.inner.dispatch(
                    &caller_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                prov_app.inner.dispatch(
                    &prov_app.inner.client().inner,
                    Event::DirectDetach {
                        key: test_grant_key(2),
                        generation: 2,
                        reason: err(ErrorCode::Cancelled, "policy denied").to_ipc(),
                        drain: false,
                    },
                );
                let frames = read_all_frames(
                    &mut from_caller,
                    &mut to_provider,
                    Duration::from_secs(2),
                    Duration::from_millis(80),
                );
                assert_eq!(frames, vec![(3, 2, 1024 * 1024 + 5000), (3, 3, 44 + 25)]);
                let mut outcomes: Vec<_> = (0..4)
                    .map(|_| rx.recv_timeout(Duration::from_secs(1)).unwrap())
                    .collect();
                outcomes.sort_by_key(|(c, _)| *c);
                assert!(matches!(outcomes[0].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[1].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Cancelled)
                );
                assert!(matches!(outcomes[2].1, RequestOutcome::Sent));
                assert!(
                    matches!(outcomes[3].1, RequestOutcome::Failed(ref e) if e.code == ErrorCode::Cancelled)
                );
                assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
                let end = Instant::now() + Duration::from_secs(1);
                while ff3_hits.load(Ordering::Acquire) < 1 && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(2));
                }
                assert_eq!(ff3_hits.load(Ordering::Acquire), 1);
                assert_eq!(ff2_hits.load(Ordering::Acquire), 0);
            }
        }

        // Verify complete resource reclamation and sibling health after every case.
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let sub = caller_conn.submit.lock();
            let w2 = sub.core.outstanding_write_count(2);
            let w3 = sub.core.outstanding_write_count(3);
            let hr = sub.hard_revoked_writes.len();
            drop(sub);
            if w2 == 0
                && w3 == 0
                && hr == 0
                && caller_conn.send_budget.available_permits() == DIRECT_LANE_BYTES
                && !caller_conn.is_closed_for_test()
                && !prov_conn.is_closed_for_test()
            {
                break;
            }
            assert!(
                Instant::now() < end,
                "case={case:?}: w2={w2} w3={w3} hr={hr} budget={}",
                caller_conn.send_budget.available_permits()
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        drop(caller_app);
        drop(prov_app);
        let _ = caller_srv.join();
        let _ = prov_srv.join();
    }
}

#[test]
fn b3_detach_retry_state_accounting_1024_bound_re_enqueue_refcount_shrink_and_isolation() {
    use crate::engine::application::direct::{
        DIRECT_DETACH_RETRY_REASON_MAX_BYTES, DIRECT_MAX_PENDING_DETACH_RETRIES, DetachBatchFinish,
        DetachEnqueueOutcome, DetachRetryState,
    };
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};

    let path = std::env::temp_dir().join(format!(
        "sx-b3-detach-acct-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 701,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: Ok(Reply::Accepted),
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(
        r#"schema_version=1
[[domains]]
name='local'
interface='lo0'
address='127.0.0.1'
[[services]]
domain='local'
service_id=0x1234
instance_id=1
major=1
minor=0
tcp_port=31799
groups=[1]
[[services.methods]]
id=1
transport='tcp'
"#,
    )
    .unwrap();
    let app = Application::connect_blocking(&path, "b3-detach-acct", cfg).unwrap();
    let client = app.inner.client();
    let base_refs = Arc::strong_count(&client);

    let mut state = DetachRetryState::default();
    for text in ["short".to_owned(), "测".repeat(100)] {
        let mut reason = err(ErrorCode::Cancelled, &text);
        reason.message.reserve(8192);
        assert_eq!(
            state.enqueue_retry(test_grant_key(1), 1, Arc::clone(&client), reason),
            DetachEnqueueOutcome::Enqueued { spawn_task: true }
        );
        let (generation, batch) = state.take_batch().unwrap();
        let (key, (_, reason)) = &batch[0];
        assert_eq!(reason.message, &text[..text.len().min(255)]);
        assert!(reason.message.capacity() <= DIRECT_DETACH_RETRY_REASON_MAX_BYTES);
        assert_eq!(
            state.finish_batch(generation, &[*key], Vec::new()),
            DetachBatchFinish::Idle
        );
    }
    state.clear_for_session_change();
    eprintln!(
        "idle detach capacity pending={} in_flight={}",
        state.pending.capacity(),
        state.in_flight.capacity()
    );
    assert!(state.pending.capacity() <= 64 && state.in_flight.capacity() <= 64);
    assert_eq!(Arc::strong_count(&client), base_refs);
    let oversized_msg = "x".repeat(1024);

    // 1) Fill to exact 1,024 distinct obligations with oversized 1 KiB error strings:
    //    every stored Error.message is capped at <= 256 B, refcount increases by exactly 1,024.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let out = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::Cancelled, &oversized_msg),
        );
        assert_eq!(out, DetachEnqueueOutcome::Enqueued { spawn_task: i == 1 });
    }
    assert_eq!(state.pending.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.in_flight.len(), 0);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert!(
        state
            .pending
            .values()
            .all(|(_, e)| e.message.len() <= DIRECT_DETACH_RETRY_REASON_MAX_BYTES)
    );

    // 1,025th distinct key rejected without changing refcount or containers.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(99_999),
            1,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "full"),
        ),
        DetachEnqueueOutcome::QueueFull
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // 2) Extract batch: entries move from pending -> batch (zero extra Arc clones),
    //    in_flight tracks all 1,024 keys, distinct_obligations stays 1,024.
    let (batch_gen, batch) = state.take_batch().unwrap();
    assert_eq!(batch.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.pending.len(), 0);
    assert_eq!(state.in_flight.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );

    // Re-enqueue key #7 while in-flight: allowed (Deduplicated), distinct stays 1,024,
    // one extra Arc clone sits in pending alongside the in-flight batch entry.
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(7),
            7,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "newer-reason"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    assert_eq!(
        state.distinct_obligations(),
        DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(state.pending.len(), 1);
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES + 1
    );

    // Case A: entire batch fails -> finish_batch merges requeue cleanly without
    // losing any of the 1,024 obligations and keeps key #7's newer reason.
    let attempted: Vec<_> = batch.iter().map(|(k, _)| *k).collect();
    let reason_bytes: usize = batch
        .iter()
        .map(|(_, (_, error))| error.message.capacity())
        .sum();
    assert_eq!(reason_bytes, 1024 * 256);
    eprintln!(
        "detach pending={} in_flight={} batch={} entry={} attempted={} key={} reasons={reason_bytes}",
        state.pending.capacity(),
        state.in_flight.capacity(),
        batch.capacity(),
        std::mem::size_of_val(&batch[0]),
        attempted.capacity(),
        std::mem::size_of_val(&attempted[0])
    );
    assert_eq!(
        state.finish_batch(batch_gen, &attempted, batch),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    assert_eq!(state.pending.len(), DIRECT_MAX_PENDING_DETACH_RETRIES);
    assert_eq!(state.in_flight.len(), 0);
    assert_eq!(
        Arc::strong_count(&client),
        base_refs + DIRECT_MAX_PENDING_DETACH_RETRIES
    );
    assert_eq!(
        state.pending[&(test_grant_key(7), 7)].1.message,
        "newer-reason"
    );

    // Case B: batch succeeds while key #7 re-enqueues mid-batch -> exact idempotent
    // batch membership: two appearances of key #7, one for the other 1,023 keys,
    // then Idle shrinks pending and in_flight capacities back to 0 and returns refcount.
    let mut batch_counts: HashMap<(GrantKey, u64), usize> = HashMap::new();
    let (bg1, b1) = state.take_batch().unwrap();
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(7),
            7,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "overlap"),
        ),
        DetachEnqueueOutcome::Deduplicated
    );
    let attempted1: Vec<_> = b1.iter().map(|(k, _)| *k).collect();
    for (kg, _) in b1 {
        *batch_counts.entry(kg).or_insert(0) += 1;
    }
    assert_eq!(
        state.finish_batch(bg1, &attempted1, Vec::new()),
        DetachBatchFinish::Continue {
            reset_backoff: false
        }
    );
    let (bg2, b2) = state.take_batch().unwrap();
    assert_eq!(b2.len(), 1);
    let attempted2: Vec<_> = b2.iter().map(|(k, _)| *k).collect();
    for (kg, _) in b2 {
        *batch_counts.entry(kg).or_insert(0) += 1;
    }
    assert_eq!(
        state.finish_batch(bg2, &attempted2, Vec::new()),
        DetachBatchFinish::Idle
    );
    assert_eq!(batch_counts[&(test_grant_key(7), 7)], 2);
    assert!(
        batch_counts
            .iter()
            .filter(|(k, _)| **k != (test_grant_key(7), 7))
            .all(|(_, &c)| c == 1)
    );
    assert_eq!(state.distinct_obligations(), 0);
    assert_eq!(state.pending.capacity(), 0);
    assert_eq!(state.in_flight.capacity(), 0);
    assert_eq!(Arc::strong_count(&client), base_refs);

    // Case C: Disconnect / rebind while a full 1,024-item batch is in-flight isolates
    // the stale batch, shrinks capacity immediately, and preserves new-session work.
    for i in 1..=(DIRECT_MAX_PENDING_DETACH_RETRIES as u64) {
        let _ = state.enqueue_retry(
            test_grant_key(i),
            i,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "pre-disconnect"),
        );
    }
    let (stale_gen, stale_batch) = state.take_batch().unwrap();
    let stale_keys: Vec<_> = stale_batch.iter().map(|(k, _)| *k).collect();
    state.clear_for_session_change();
    assert_eq!(state.pending.capacity(), 0);
    assert_eq!(state.in_flight.capacity(), 0);
    assert_eq!(
        state.enqueue_retry(
            test_grant_key(50_000),
            1,
            Arc::clone(&client),
            err(ErrorCode::StaleHandle, "new-session"),
        ),
        DetachEnqueueOutcome::Enqueued { spawn_task: false }
    );
    assert_eq!(
        state.finish_batch(stale_gen, &stale_keys, stale_batch),
        DetachBatchFinish::Continue {
            reset_backoff: true
        }
    );
    assert_eq!(state.pending.len(), 1);
    assert!(state.pending.contains_key(&(test_grant_key(50_000), 1)));
    assert_eq!(Arc::strong_count(&client), base_refs + 1);
    state.clear_for_session_change();
    assert_eq!(Arc::strong_count(&client), base_refs);

    drop(client);
    app.shutdown_blocking().unwrap();
    let _ = srv.join();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn provider_write_epipe_preserves_retained_ff_authority_gate_until_hard_revoke() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, ServiceKey};

    let path = std::env::temp_dir().join(format!(
        "sx-ff-epipe-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 801,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: Ok(Reply::Accepted),
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(include_str!("../../../../examples/sdk-example.toml")).unwrap();
    let prov = Application::connect_blocking(&path, "prov-epipe", cfg).unwrap();
    let _ = std::fs::remove_file(&path);

    let prov_sess = prov.inner.client().session();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    let (_caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    prov.inner.direct.attach(
        &prov.inner,
        DirectGrant {
            key: test_grant_key(1),
            generation: 1,
            channel: 1,
            role: DirectRole::Provider,
            service: svc_key,
            minor: 0,
            methods: vec![4],
            fire_and_forget: vec![4],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
                handle: 42,
            },
            peer: DirectPeerRef {
                application: "caller-epipe".into(),
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
            },
        },
        Some(Arc::new(prov_fd.into())),
    );
    let conn = prov
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&(test_grant_key(1), 1))
        .unwrap()
        .conn
        .clone();

    // Simulate one admitted FF callback queued on the provider business pool.
    let (auth_gate, active_ff) = {
        let provider = conn.provider.lock();
        let slot = provider.slot_resources.get(&1).unwrap();
        slot.active_ff.fetch_add(1, Ordering::AcqRel);
        (slot.authority_gate.clone(), slot.active_ff.clone())
    };

    // First peer EOF retains the FF authority gate, and a concurrent EPIPE from
    // `publish_event` (`one_way_write`) or writer/reply errors must NOT revoke it.
    conn.fail_all("read_error", err(ErrorCode::Disconnected, "peer eof"));
    assert!(
        auth_gate.load(Ordering::Acquire),
        "read_error must preserve active FF authority gate"
    );
    for peer_write_stage in [
        "one_way_write",
        "writer_error",
        "reply_write_error",
        "provider_error_reply",
    ] {
        conn.fail_all(peer_write_stage, err(ErrorCode::Transport, "Broken pipe"));
        assert!(
            auth_gate.load(Ordering::Acquire),
            "{peer_write_stage} must not revoke retained FF authority gate"
        );
    }

    // Explicit hard authority revocation MUST still flip the retained FF gate false.
    conn.fail_all("daemon_detach", err(ErrorCode::Cancelled, "policy denied"));
    assert!(
        !auth_gate.load(Ordering::Acquire),
        "hard daemon_detach must revoke retained FF authority gate"
    );

    active_ff.fetch_sub(1, Ordering::AcqRel);
    drop(prov);
    let _ = srv.join();
}

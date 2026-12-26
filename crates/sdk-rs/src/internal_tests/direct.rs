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
            if drain_direct_frame(&writer_conn, &writer_out, job)
                .await
                .is_err()
            {
                break;
            }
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
        None,
    );
    conn.spawn_tasks(&app, rx, &io).unwrap();
    (conn, b, app)
}

#[test]
fn direct_pending_records_allow_over_1024_and_enforce_byte_bound() {
    let mut submit = DirectSubmit::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let max_calls = DIRECT_PENDING_BYTES / DIRECT_PENDING_REQUEST_WEIGHT;
    assert!(max_calls > 1024);
    for id in 1..=2048u64 {
        assert!(submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT).is_ok());
        submit.insert_call(
            DIRECT_OP_BIT | id,
            PendingDirectCall {
                key: test_grant_key(1),
                generation: 1,
                deadline,
                sent: true,
                deliver: DirectDeliver::TestHook(Box::new(|_, _| {})),
                e2e_check: None,
            },
        );
    }
    assert_eq!(submit.pending.len(), 2048);
    assert_eq!(submit.pending_bytes, 2048 * DIRECT_PENDING_REQUEST_WEIGHT);
    for id in 2049..=(max_calls as u64) {
        assert!(submit.can_admit(DIRECT_PENDING_REQUEST_WEIGHT).is_ok());
        submit.insert_call(
            DIRECT_OP_BIT | id,
            PendingDirectCall {
                key: test_grant_key(1),
                generation: 1,
                deadline,
                sent: true,
                deliver: DirectDeliver::TestHook(Box::new(|_, _| {})),
                e2e_check: None,
            },
        );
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
    let (calls, acks) = submit.drain_all();
    assert_eq!(calls.len(), max_calls - 1);
    assert!(acks.is_empty());
    assert_eq!(submit.pending_bytes, 0);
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
    conn.submit.lock().insert_call(
        op_id,
        PendingDirectCall {
            key: test_grant_key(10),
            generation: 5,
            deadline: Instant::now() + Duration::from_secs(5),
            sent: false,
            deliver: DirectDeliver::TestHook(Box::new(move |id, result| {
                tx.send((id, result)).unwrap();
            })),
            e2e_check: None,
        },
    );
    // Capture `sent` at header receive time while write has not finished yet.
    let early_mark = conn.claim_reply_waiter(5, op_id);
    assert!(matches!(early_mark, ClaimedReply::Early));
    // Even if full write finishes before the early reply is processed, the
    // receive-time mark ensures the early reply is ignored without consuming waiter.
    conn.submit.lock().pending.get_mut(&op_id).unwrap().sent = true;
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
    assert!(conn.submit.lock().pending.contains_key(&op_id));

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
    assert!(conn.submit.lock().pending[&op_id].sent);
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
    assert!(conn.submit.lock().pending[&op1].sent);
    assert!(conn.submit.lock().pending[&op2].sent);
    let c1 = conn.claim_reply_waiter(1, op1);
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
    conn.submit.lock().insert_call(
        op_id,
        PendingDirectCall {
            key: test_grant_key(19),
            generation: 1,
            deadline: Instant::now() - Duration::from_millis(10),
            sent: false,
            deliver: DirectDeliver::TestHook(Box::new(move |id, res| {
                tx.send((id, res)).unwrap();
            })),
            e2e_check: None,
        },
    );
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
    conn.provider.lock().slots.insert(
        2,
        ProviderSlot::new(
            test_grant_key(20),
            test_service(),
            &[1].into_iter().collect(),
            true,
        ),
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
    conn.submit.lock().insert_call(
        op_id,
        PendingDirectCall {
            key: test_grant_key(30),
            generation: 1,
            deadline: Instant::now() + Duration::from_secs(5),
            sent: true,
            deliver: DirectDeliver::TestHook(Box::new(move |id, res| {
                tx.send((id, res)).unwrap();
            })),
            e2e_check: None,
        },
    );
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
    conn.submit.lock().insert_call(
        op1,
        PendingDirectCall {
            key: test_grant_key(61),
            generation: 1,
            deadline: Instant::now() + Duration::from_secs(5),
            sent: true,
            deliver: DirectDeliver::Result(DirectResultCommitter {
                pool: pool.clone(),
                reservation: res1,
                accepted_work: tracker.acquire(),
                context: 1,
                completion: MethodCompletion::Awaited(tx1),
            }),
            e2e_check: None,
        },
    );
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
    conn.submit.lock().insert_call(
        op2,
        PendingDirectCall {
            key: test_grant_key(61),
            generation: 1,
            deadline: Instant::now() + Duration::from_secs(5),
            sent: true,
            deliver: DirectDeliver::Result(DirectResultCommitter {
                pool,
                reservation: res2,
                accepted_work: tracker.acquire(),
                context: 2,
                completion: MethodCompletion::Awaited(tx2),
            }),
            e2e_check: None,
        },
    );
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
    conn.provider.lock().slots.insert(
        1,
        ProviderSlot::new(key1, test_service(), &[1].into_iter().collect(), true),
    );
    let (other, _other_peer, _) = make_pair_on_reactor(
        &manager,
        DirectRole::Provider,
        conn.peer_session,
        "caller-2",
    );
    other.provider.lock().slots.insert(
        1,
        ProviderSlot::new(key2, test_service_2(), &[1].into_iter().collect(), true),
    );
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
    conn.provider.lock().slots.insert(
        1,
        ProviderSlot::new(
            test_grant_key(88),
            test_service(),
            &[1].into_iter().collect(),
            true,
        ),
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
    assert!(conn.submit.lock().pending.is_empty());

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
    conn.submit.lock().slots.get_mut(&1).unwrap().active = false;
    assert!(matches!(attempt(),Err(DirectMiss::Err(e)) if e.code==ErrorCode::StaleHandle));
    let slot = conn.submit.lock().slots.remove(&1).unwrap();
    assert!(matches!(attempt(),Err(DirectMiss::NoRoute(p,_)) if p.as_slice()==b"unsent"));
    conn.submit.lock().slots.insert(1, slot);
    conn.closed.store(true, Ordering::Release);
    assert!(matches!(attempt(),Err(DirectMiss::NoRoute(p,_)) if p.as_slice()==b"unsent"));
    conn.closed.store(false, Ordering::Release);
    let (tx, rx) = mpsc::channel();
    let reentry = manager.clone();
    conn.submit.lock().insert_call(
        DIRECT_OP_BIT | 122,
        PendingDirectCall {
            key,
            generation: 1,
            deadline: Instant::now() + Duration::from_secs(1),
            sent: true,
            deliver: DirectDeliver::TestHook(Box::new(move |_, result| {
                assert!(result.is_err());
                assert!(!reentry.route_status(100, 1));
                assert_eq!(reentry.grant_count(), 0);
                tx.send(()).unwrap();
            })),
            e2e_check: None,
        },
    );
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
        submit.insert_call(
            DIRECT_OP_BIT | 10,
            PendingDirectCall {
                key: test_grant_key(1),
                generation: 1,
                deadline: Instant::now() + Duration::from_secs(5),
                sent: true,
                deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                    tx1.send(r).unwrap();
                })),
                e2e_check: None,
            },
        );
        submit.insert_call(
            DIRECT_OP_BIT | 20,
            PendingDirectCall {
                key: test_grant_key(2),
                generation: 2,
                deadline: Instant::now() + Duration::from_secs(5),
                sent: true,
                deliver: DirectDeliver::TestHook(Box::new(move |_, r| {
                    tx2.send(r).unwrap();
                })),
                e2e_check: None,
            },
        );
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
    assert!(conn.submit.lock().detached.contains(99));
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
            while let Ok(req) = peer.read() {
                let reply = match req.command {
                    Command::RequireServiceTokens | Command::Release { .. } => Ok(Reply::Accepted),
                    Command::SubscribeWithToken { .. } => Ok(Reply::Handle { handle: 500 }),
                    _ => Ok(Reply::Accepted),
                };
                peer.write(&ServerMessage::Result {
                    id: req.id,
                    result: reply,
                });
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
    conn_eof.provider.lock().slots.insert(
        1,
        ProviderSlot::new(
            test_grant_key(301),
            test_service(),
            &[1, 4].into_iter().collect(),
            true,
        ),
    );
    conn_revoked.provider.lock().slots.insert(
        2,
        ProviderSlot::new(
            test_grant_key(302),
            test_service(),
            &[4].into_iter().collect(),
            true,
        ),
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

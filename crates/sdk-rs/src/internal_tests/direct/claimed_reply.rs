#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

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
        let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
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

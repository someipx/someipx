#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn reply_body_rejection_delivers_resource_exhausted_once() {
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
        test_grant_key(701),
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
                    deadline: Instant::now() + Duration::from_secs(5),
                    deliver: DirectDeliver::TestHook(Box::new(move |id, res| {
                        tx.send((id, res)).unwrap();
                    })),
                    e2e_check: None,
                },
            )
            .unwrap();
        submit.core.mark_call_sent(op_id);
    }

    conn.handle_reply(
        op_id,
        message_type::RESPONSE,
        return_code::OK,
        None,
        None,
        Payload::new(),
        Some(ByteBudgetRejection {
            used: IPC_QUEUE_BYTES,
            limit: IPC_QUEUE_BYTES,
            requested: 2048,
        }),
        2048,
    );
    let (id, res) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(id, op_id);
    assert_eq!(res.unwrap_err().code, ErrorCode::ResourceExhausted);
    assert!(rx.try_recv().is_err());
    assert_eq!(conn.submit.lock().core.pending_bytes(), 0);
}

#[test]
fn single_lock_reply_retains_termination_authority_for_hard_revoke_timeout_and_eof() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};
    use std::io::{Read, Write};

    for mode in [
        "reply_then_revoke",
        "hard_revoke_before_reply",
        "timeout_before_body",
        "eof_after_timeout",
    ] {
        let listener_path = std::env::temp_dir().join(format!(
            "sx-reply-term-{mode}-{}-{}.sock",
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
        let app = Application::connect_blocking(&listener_path, "reply-term-test", cfg).unwrap();
        let _ = std::fs::remove_file(&listener_path);
        let current = app.inner.client();
        let session = current.session();

        let (local, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let grant = DirectGrant {
            key: test_grant_key(1),
            role: DirectRole::Caller,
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
            .attach(&app.inner, grant, Some(Arc::new(local.into())));
        let conn = app
            .inner
            .direct
            .state
            .lock()
            .grants
            .get(&test_grant_key(1))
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
                operation_id: op,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                flags: 0,
                failure_cause: None,
                wire_prefix: None,
                payload: Payload::from(vec![42]),
            },
            IPC_QUEUE_BYTES,
        )
        .unwrap();

        if mode == "reply_then_revoke" {
            peer.write_all(head.as_slice()).unwrap();
            peer.write_all(&body).unwrap();
            let (id, res, _) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Ok(vec![42]));
            // Revoke AFTER commit closes the 1:1 socket and must NOT overwrite or double-deliver.
            app.inner.dispatch(
                &current.inner,
                Event::DirectDetach {
                    key: test_grant_key(1),
                    reason: err(ErrorCode::Cancelled, "post-commit revoke").to_ipc(),
                },
            );
            assert!(conn.is_closed_for_test());
        } else if mode == "hard_revoke_before_reply" {
            peer.write_all(head.as_slice()).unwrap();
            app.inner.dispatch(
                &current.inner,
                Event::DirectDetach {
                    key: test_grant_key(1),
                    reason: err(ErrorCode::Cancelled, "hard revoke").to_ipc(),
                },
            );
            assert!(!app.inner.direct.route_status(42, 1));
            assert!(conn.is_closed_for_test());
            let _ = peer.write_all(&body);
            let (id, res, _) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Err(ErrorCode::Cancelled));
        } else {
            // Timeout while body is stalled: caller receives Timeout at original deadline
            // BEFORE body or EOF ever arrives!
            peer.write_all(head.as_slice()).unwrap();
            let (id, res, elapsed) = rx.recv_timeout(Duration::from_millis(450)).unwrap();
            assert_eq!(id, op);
            assert_eq!(res, Err(ErrorCode::Timeout), "mode={mode}");
            assert!(
                elapsed < Duration::from_millis(400),
                "mode={mode} timed out late at {elapsed:?}"
            );
            if mode == "eof_after_timeout" {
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
        drop(peer);
        drop(app);
        let _ = server.join();
    }
}

#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn direct_e2e_reply_verifies_payload_and_respects_hard_revoke_and_timeout() {
    use super::super::super::e2e::{E2eState, OriginKey, ServerRxOutcome, verify_request};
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
            "sx-e2e-direct-{mode}-{}-{}.sock",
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
        let app = Application::connect_blocking(&listener_path, "e2e-direct-test", cfg).unwrap();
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
                        RequestOutcome::Response(m) => Ok((m.payload.as_slice().to_vec(), r.e2e)),
                        RequestOutcome::Failed(e) => Err((e.code, r.e2e)),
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
                operation_id: op,
                message_type: sealed.message_type,
                return_code: sealed.return_code,
                flags: 0,
                failure_cause: None,
                wire_prefix: sealed.wire_prefix,
                payload: sealed.payload,
            },
            IPC_QUEUE_BYTES,
        )
        .unwrap();

        match mode {
            "baseline" => {
                peer.write_all(head.as_slice()).unwrap();
                peer.write_all(&body).unwrap();
                let (id, result) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_eq!(id, op);
                let (bytes, e2e) = result.unwrap();
                assert_eq!(bytes, b"ping");
                assert_eq!(
                    e2e.unwrap().profile,
                    someipx_wire::e2e::ProfileCheckStatus::Ok
                );
            }
            "hard" => {
                app.inner.dispatch(
                    &current.inner,
                    Event::DirectDetach {
                        key: test_grant_key(1),
                        reason: err(ErrorCode::Cancelled, "withdrawn").to_ipc(),
                    },
                );
                let _ = peer.write_all(head.as_slice());
                let _ = peer.write_all(&body);
                let (id, result) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_eq!(id, op);
                assert_eq!(result.unwrap_err().0, ErrorCode::Cancelled);
                assert!(conn.is_closed_for_test());
            }
            "timeout" => {
                std::thread::sleep(Duration::from_millis(160));
                let _ = peer.write_all(head.as_slice());
                let _ = peer.write_all(&body);
                let (id, result) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
                assert_eq!(id, op);
                let (code, e2e) = result.unwrap_err();
                assert_eq!(code, ErrorCode::Timeout);
                assert_eq!(
                    e2e.unwrap().profile,
                    someipx_wire::e2e::ProfileCheckStatus::NoNewData
                );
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
fn closed_connection_queued_ff_respects_post_eof_withdraw_and_control_disconnect() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, Event, ServiceKey};

    for mode in ["eof_only", "provider_withdraw", "control_disconnect"] {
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
            let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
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
            .get(&test_grant_key(99))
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
        // Let the second FF frame arrive on the provider reader and queue on the serial business lane.
        std::thread::sleep(Duration::from_millis(30));

        // Normal caller release closes the 1:1 socketpair after flushing -> provider
        // receives EOF and closes the connection while keeping authority_gate open for FF.
        prov_app.inner.dispatch(
            &prov_app.inner.client().inner,
            Event::DirectDetach {
                key: test_grant_key(99),
                reason: err(ErrorCode::StaleHandle, "released").to_ipc(),
            },
        );
        caller_app.inner.direct.revoke_token_grants(99);

        let wait_closed = Instant::now() + Duration::from_secs(2);
        loop {
            let gone = prov_app.inner.direct.state.lock().grants.is_empty();
            if gone && prov_conn.closed.load(Ordering::Acquire) {
                break;
            }
            assert!(Instant::now() < wait_closed);
            std::thread::sleep(Duration::from_millis(1));
        }

        match mode {
            "provider_withdraw" => {
                prov_app.inner.book.lock().requests.remove(&(svc, 2));
                prov_app.inner.direct.revoke_provider_methods(svc, &[2]);
            }
            "control_disconnect" => {
                prov_app
                    .inner
                    .direct
                    .on_control_disconnect(&DirectConnection::disconnected_err());
            }
            "eof_only" => {}
            _ => unreachable!(),
        }

        ff_mode.store(0, Ordering::Release);
        let _ = ff_release_tx.send(());
        let expected_hits = if mode == "eof_only" { 2 } else { 1 };
        let wait_done = Instant::now() + Duration::from_secs(2);
        while ff_hits.load(Ordering::Acquire) < expected_hits {
            assert!(
                Instant::now() < wait_done,
                "mode={mode}: hits={}",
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

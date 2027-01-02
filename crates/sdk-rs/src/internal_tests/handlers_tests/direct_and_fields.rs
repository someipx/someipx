use super::super::*;
use super::{block_on, direct_sender, peer_commands, read_direct_reply, request};
use crate::engine::Client;
use someipx_ipc::{Reply, Request, ServerMessage, Session};
use std::{os::unix::net::UnixListener, sync::mpsc};

#[test]
fn direct_inline_reply_sends_once() {
    let (sender, mut peer, conn, _manager) = direct_sender(11, Duration::from_millis(200));
    invoke(
        &|request: ApplicationRequest| {
            MethodResponse::response(ReturnCode::from(0x22), request.payload)
        },
        request(),
        sender,
    );
    match read_direct_reply(&conn, &mut peer) {
        someipx_ipc::direct::DirectMessage::Reply {
            operation_id,
            message_type: mt,
            return_code: rc,
            failure_cause,
            payload,
            ..
        } => {
            assert_eq!(operation_id, 11);
            assert_eq!(mt, message_type::RESPONSE);
            assert_eq!(rc, 0x22);
            assert_eq!(failure_cause, None);
            assert_eq!(payload.as_slice(), &[42]);
        }
        other => panic!("unexpected direct frame: {other:?}"),
    }
    let mut extra = [0u8; 1];
    match peer.try_read(&mut extra) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("expected no bytes or clean EOF, got {other:?}"),
    }
}

#[test]
fn direct_deferred_reply_checks_local_state_and_sends_without_ack() {
    for asynchronous in [false, true] {
        // 1) Normal deferred reply sends immediately with zero reverse ACK round-trip.
        let (mut sender, mut peer, conn, _manager) = direct_sender(19, Duration::from_secs(2));
        let response = MethodResponse::error(ReturnCode::NotReady, vec![9]);
        let res = if asynchronous {
            block_on(sender.respond(response))
        } else {
            sender.respond_blocking(response)
        };
        res.unwrap();
        assert!(!sender.expects_response());
        match read_direct_reply(&conn, &mut peer) {
            someipx_ipc::direct::DirectMessage::Reply {
                operation_id,
                message_type: mt,
                return_code: rc,
                payload,
                ..
            } => {
                assert_eq!(operation_id, 19);
                assert_eq!(mt, message_type::ERROR);
                assert_eq!(rc, return_code::NOT_READY);
                assert_eq!(payload.as_slice(), &[9]);
            }
            other => panic!("unexpected direct frame: {other:?}"),
        }
        drop(sender);
        let mut extra = [0u8; 1];
        assert_eq!(
            peer.try_read(&mut extra).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // 2) Locally cancelled request -> StaleHandle without writing bytes.
        let (mut sender, peer, conn, _manager) = direct_sender(20, Duration::from_secs(2));
        conn.cancel_for_test(20);
        let response = MethodResponse::response(ReturnCode::Ok, vec![1]);
        let err_res = if asynchronous {
            block_on(sender.respond(response))
        } else {
            sender.respond_blocking(response)
        };
        assert_eq!(err_res.unwrap_err().code, ErrorCode::StaleHandle);
        assert!(!sender.expects_response());
        drop(sender);
        assert_eq!(
            peer.try_read(&mut extra).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // 3) Locally expired deadline -> StaleHandle without writing bytes.
        let (mut sender, peer, _conn, _manager) = direct_sender(21, Duration::from_secs(2));
        if let Some(ReplyTarget::Direct(target)) = sender.target.as_mut() {
            let now = someipx_ipc::LocalDeadline::from_timeout(Duration::from_secs(1)).unwrap();
            target.set_deadline_for_test(someipx_ipc::LocalDeadline {
                kind: now.kind,
                deadline_ns: now.deadline_ns.saturating_sub(5_000_000_000),
            });
        }
        let response = MethodResponse::response(ReturnCode::Ok, vec![2]);
        let err_res = if asynchronous {
            block_on(sender.respond(response))
        } else {
            sender.respond_blocking(response)
        };
        assert_eq!(err_res.unwrap_err().code, ErrorCode::StaleHandle);
        assert!(!sender.expects_response());
        drop(sender);
        assert_eq!(
            peer.try_read(&mut extra).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );

        // 4) Send-lane ResourceExhausted leaves sender retryable, then retry succeeds.
        let (mut sender, mut peer, conn, _manager) = direct_sender(22, Duration::from_secs(2));
        let held = match sender.target.as_ref() {
            Some(ReplyTarget::Direct(t)) => {
                t.reserve_send_budget_for_test(someipx_ipc::IPC_QUEUE_BYTES as u32)
            }
            _ => unreachable!(),
        };
        let response = MethodResponse::response(ReturnCode::Ok, vec![3]);
        let err_res = if asynchronous {
            block_on(sender.respond(response))
        } else {
            sender.respond_blocking(response)
        };
        assert_eq!(err_res.unwrap_err().code, ErrorCode::ResourceExhausted);
        assert!(
            sender.expects_response(),
            "ResourceExhausted must leave ResponseSender retryable"
        );
        drop(held);
        let retry = MethodResponse::response(ReturnCode::Ok, vec![4]);
        let ok_res = if asynchronous {
            block_on(sender.respond(retry))
        } else {
            sender.respond_blocking(retry)
        };
        ok_res.unwrap();
        assert!(!sender.expects_response());
        assert!(matches!(
            read_direct_reply(&conn, &mut peer),
            someipx_ipc::direct::DirectMessage::Reply {
                operation_id: 22,
                payload,
                ..
            } if payload.as_slice() == [4]
        ));
    }
}

#[test]
fn direct_unanswered_and_panicking_callbacks_send_not_ok_with_cause() {
    for panic in [false, true] {
        let (sender, mut peer, conn, _manager) = direct_sender(23, Duration::from_millis(100));
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            invoke(
                &|_: ApplicationRequest| {
                    if panic {
                        panic!("direct callback panic");
                    }
                },
                request(),
                sender,
            );
        }));
        assert_eq!(outcome.is_err(), panic);
        match read_direct_reply(&conn, &mut peer) {
            someipx_ipc::direct::DirectMessage::Reply {
                message_type: mt,
                return_code: rc,
                failure_cause,
                payload,
                ..
            } => {
                assert_eq!(mt, message_type::RESPONSE);
                assert_eq!(rc, return_code::NOT_OK);
                assert!(payload.is_empty());
                assert_eq!(
                    failure_cause,
                    Some(if panic {
                        someipx_ipc::SdkReplyFailure::CallbackUnwinding as u8
                    } else {
                        someipx_ipc::SdkReplyFailure::Unanswered as u8
                    })
                );
            }
            other => panic!("unexpected direct frame: {other:?}"),
        }
    }
}

#[test]
fn direct_reply_capacity_falls_back_to_not_ready_and_fails_only_direct_conn() {
    // Large reply exceeds remaining send budget while small NOT_READY fits.
    let (sender, mut peer, conn, _manager) = direct_sender(31, Duration::from_millis(100));
    let Some(ReplyTarget::Direct(target)) = &sender.target else {
        panic!("expected direct reply target");
    };
    let total = someipx_ipc::IPC_QUEUE_BYTES as u32;
    let held = target.reserve_send_budget_for_test(total - 64);
    sender.submit(MethodResponse::response(ReturnCode::Ok, vec![7; 256]));
    match read_direct_reply(&conn, &mut peer) {
        someipx_ipc::direct::DirectMessage::Reply {
            message_type: mt,
            return_code: rc,
            failure_cause,
            payload,
            ..
        } => {
            assert_eq!(mt, message_type::ERROR);
            assert_eq!(rc, return_code::NOT_READY);
            assert_eq!(
                failure_cause,
                Some(someipx_ipc::SdkReplyFailure::ReplyCapacity as u8)
            );
            assert!(payload.is_empty());
        }
        other => panic!("unexpected direct frame: {other:?}"),
    }
    assert!(!conn.is_closed_for_test());
    drop(held);

    // When even NOT_READY cannot fit, only the direct connection fails;
    // the daemon control session remains connected.
    let (client, _commands, server) = peer_commands(true, 0);
    let (sender, peer, conn, _manager) = direct_sender(32, Duration::from_millis(100));
    let Some(ReplyTarget::Direct(target)) = &sender.target else {
        panic!("expected direct reply target");
    };
    let held = target.reserve_send_budget_for_test(total);
    sender.submit(MethodResponse::response(ReturnCode::Ok, vec![7; 64]));
    assert!(conn.is_closed_for_test());
    assert!(
        !client
            .inner
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
    );
    let mut extra = [0u8; 1];
    match peer.try_read(&mut extra) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("expected no bytes or clean EOF after fail_all, got {other:?}"),
    }
    drop(held);
    server.join().unwrap();
}

#[test]
fn non_e2e_setter_with_e2e_notifier_overflow_converts_to_e2e_not_available() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let doc = someipx_config::ConfigDocument::parse(
        "field.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
            [[services.methods]]\nid = 3\ntransport = 'udp'\n\
            [[services.methods]]\nid = 4\ntransport = 'udp'\n\
            [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
            e2e = {{ profile = 'p04', data_id = 5, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n\
            [[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n"
        ),
    )
    .unwrap();
    let svc = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let s = ResponseSender {
        reply_protection: None,
        field_commit: Some(Box::new(super::super::super::e2e::FieldReplyInfo {
            service: svc,
            accessors: crate::FieldAccessors {
                getter: Some(3),
                setter: Some(4),
                notifier: Some(0x8001),
            },
            registration_id: someipx_protocol::field::FieldRegistrationId(1),
            binding_id: someipx_protocol::id::SessionBindingId(1),
            handle: 1,
            notifier: Some(0x8001),
            notifier_e2e: doc.services[0]
                .contract
                .member_e2e(0x8001)
                .map(|c| Arc::new(c.clone())),
            is_e2e_field: true,
        })),
        e2e_owner: None,
        observation: None,
        timing: None,
        control_timeout: Duration::from_secs(1),
        target: None,
        _handler: None,
        _budget: None,
    };
    let (mt, rc, prefix, payload, commit, business) =
        s.protect_reply(MethodResponse::response(ReturnCode::Ok, vec![1u8, 2u8]));
    assert_eq!(mt, message_type::ERROR);
    assert_eq!(rc, return_code::E2E_NOT_AVAILABLE);
    assert!(prefix.is_none());
    assert!(payload.is_empty());
    assert!(!commit);
    assert!(business.is_none());
}

#[test]
fn field_serial_prevents_concurrent_counter_and_cache_regression() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let doc = someipx_config::ConfigDocument::parse(
        "field-race.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
            [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
            e2e = {{ profile = 'p04', data_id = 5, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let svc = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let accessors = crate::FieldAccessors {
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    };
    let iface = doc.services[0].contract.clone();
    static NEXT_RACE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT_RACE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("sx-field-race-{}-{id}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let (tx, rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut stream = crate::engine::test_support::Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 2,
                generation: 3,
            },
        );
        while let Ok(request) = stream.read() {
            if matches!(request.command, Command::Close) {
                stream.write(&ServerMessage::Result {
                    id: request.id,
                    result: Ok(Reply::Accepted),
                });
                break;
            }
            tx.send(request.command).unwrap();
            stream.write(&ServerMessage::Result {
                id: request.id,
                result: Ok(Reply::Accepted),
            });
        }
    });
    let client = Arc::new(Client::connect(&path, "field-race", "").unwrap());
    std::fs::remove_file(path).unwrap();
    let inner = super::super::super::Inner::for_test(
        client.clone(),
        std::collections::HashMap::from([(svc, iface.clone())]),
        Duration::from_secs(2),
    );
    let (reg_id, bind_id) = inner
        .book
        .lock()
        .fields
        .register(svc, accessors, 7, None, None);
    let info = super::super::super::e2e::FieldReplyInfo {
        service: svc,
        accessors,
        registration_id: reg_id,
        binding_id: bind_id,
        handle: 7,
        notifier: Some(0x8001),
        notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
        is_e2e_field: true,
    };
    // Drive the real `commit_field_update` helper concurrently across 4 threads.
    let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut threads = Vec::new();
    for t in 0u8..4 {
        let inner = inner.clone();
        let info = info.clone();
        let client = client.clone();
        let emitted = emitted.clone();
        threads.push(std::thread::spawn(move || {
            for i in 0u8..25 {
                let ct = inner
                    .book
                    .lock()
                    .fields
                    .begin_commit(svc, accessors, reg_id, bind_id, 7)
                    .unwrap();
                if commit_field_update(
                    &inner,
                    &info,
                    ct,
                    Payload::from([t * 25 + i].as_slice()),
                    &client,
                    Duration::from_secs(2),
                ) {
                    emitted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }));
    }
    for th in threads {
        th.join().unwrap();
    }
    let emitted_count = emitted.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        emitted_count >= 25,
        "expected >=25 emitted updates, got {emitted_count}"
    );
    // Every non-superseded UpdateField arrived on IPC in strictly monotonic session_id order.
    let mut last_ses = 0u16;
    for _ in 0..emitted_count {
        let Command::UpdateField { wire_prefix, .. } =
            rx.recv_timeout(Duration::from_secs(2)).unwrap()
        else {
            panic!("expected UpdateField");
        };
        let ses = u16::from_be_bytes([wire_prefix.unwrap()[2], wire_prefix.unwrap()[3]]);
        assert_eq!(ses, last_ses + 1);
        last_ses = ses;
    }
    // Out-of-order cache updates never regress the cached value.
    {
        let mut book = inner.book.lock();
        let older = book
            .fields
            .begin_commit(svc, accessors, reg_id, bind_id, 7)
            .unwrap();
        let newer = book
            .fields
            .begin_commit(svc, accessors, reg_id, bind_id, 7)
            .unwrap();
        assert!(
            book.fields
                .confirm_value(newer, Payload::from([20u8].as_slice()))
        );
        assert!(
            !book
                .fields
                .confirm_value(older, Payload::from([19u8].as_slice()))
        );
        assert_eq!(
            book.fields.get_value(svc, accessors).unwrap().as_slice(),
            &[20]
        );
    }
    let _ = client
        .submit(Command::Close)
        .unwrap()
        .wait(Duration::from_secs(2));
    server.join().unwrap();
}

#[test]
fn late_setter_reply_stale_handle_does_not_pollute_cache_or_emit_update_field() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let doc = someipx_config::ConfigDocument::parse(
        "late-setter.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
            [[services.methods]]\nid = 3\ntransport = 'udp'\n\
            [[services.methods]]\nid = 4\ntransport = 'udp'\n\
            [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
            [[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n\
            e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let svc = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let accessors = crate::FieldAccessors {
        getter: Some(3),
        setter: Some(4),
        notifier: Some(0x8001),
    };
    let iface = doc.services[0].contract.clone();

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("sx-late-setter-{}-{id}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    let (tx, rx) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut stream = crate::engine::test_support::Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 2,
                generation: 3,
            },
        );
        // 1) respond_blocking Reply -> StaleHandle (late reply after timeout)
        // 2) submit_response Reply -> StaleHandle (late inline reply after timeout)
        // 3) submit_response Reply -> Accepted (triggers UpdateField)
        // 4) UpdateField -> Accepted (updates field_cache to [88])
        for step in 0..4 {
            let request: Request = stream.read().unwrap();
            tx.send(request.command).unwrap();
            let result = if step < 2 {
                Err(someipx_ipc::Error::new(
                    ErrorCode::StaleHandle,
                    "late reply",
                ))
            } else {
                Ok(Reply::Accepted)
            };
            stream.write(&ServerMessage::Result {
                id: request.id,
                result,
            });
        }
        let _ = wait.recv();
    });
    let client = Arc::new(Client::connect(&path, "late-setter", "").unwrap());
    std::fs::remove_file(path).unwrap();
    let inner = super::super::super::Inner::for_test(
        client.clone(),
        std::collections::HashMap::from([(svc, iface.clone())]),
        Duration::from_secs(2),
    );
    let (reg_id, bind_id) = inner.book.lock().fields.register(
        svc,
        accessors,
        9,
        Some(Payload::from([19u8].as_slice())),
        None,
    );

    let make_sender = |token: u64| ResponseSender {
        reply_protection: None,
        field_commit: Some(Box::new(super::super::super::e2e::FieldReplyInfo {
            service: svc,
            accessors,
            registration_id: reg_id,
            binding_id: bind_id,
            handle: 9,
            notifier: Some(0x8001),
            notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
            is_e2e_field: true,
        })),
        e2e_owner: Some(Arc::downgrade(&inner)),
        observation: None,
        timing: None,
        control_timeout: Duration::from_secs(2),
        target: Some(ReplyTarget::Centralized {
            client: client.clone(),
            token,
        }),
        _handler: None,
        _budget: None,
    };

    // 1) respond_blocking gets StaleHandle -> no UpdateField, cache stays [19].
    let mut s1 = make_sender(1);
    assert_eq!(
        s1.respond_blocking(MethodResponse::response(ReturnCode::Ok, vec![77u8]))
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Command::Reply { token: 1, .. }
    ));
    assert_eq!(
        inner
            .book
            .lock()
            .fields
            .get_value(svc, accessors)
            .unwrap()
            .as_slice(),
        &[19]
    );

    // 2) submit_response (inline) gets StaleHandle -> no UpdateField, cache stays [19].
    let mut s2 = make_sender(2);
    let t2 = s2.target.take().unwrap();
    s2.submit_response(
        t2,
        None,
        MethodResponse::response(ReturnCode::Ok, vec![78u8]),
    )
    .unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Command::Reply { token: 2, .. }
    ));
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(
        inner
            .book
            .lock()
            .fields
            .get_value(svc, accessors)
            .unwrap()
            .as_slice(),
        &[19]
    );

    // 3) submit_response (inline) gets Accepted -> emits UpdateField and updates cache to [88].
    let mut s3 = make_sender(3);
    let t3 = s3.target.take().unwrap();
    s3.submit_response(
        t3,
        None,
        MethodResponse::response(ReturnCode::Ok, vec![88u8]),
    )
    .unwrap();
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Command::Reply { token: 3, .. }
    ));
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Command::UpdateField {
            handle: 9,
            notify: true,
            wire_prefix: Some(_),
            ..
        }
    ));
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if inner
            .book
            .lock()
            .fields
            .get_value(svc, accessors)
            .unwrap()
            .as_slice()
            == [88]
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        inner
            .book
            .lock()
            .fields
            .get_value(svc, accessors)
            .unwrap()
            .as_slice(),
        &[88]
    );
    let _ = release.send(());
    server.join().unwrap();
}

#[test]
fn superseded_e2e_setter_commit_skips_stale_update_field() {
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let doc = someipx_config::ConfigDocument::parse(
        "field-superseded.toml",
        &format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
            [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30502\ngroups = [1]\n\
            [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
            e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
        ),
    )
    .unwrap();
    let svc = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let accessors = crate::FieldAccessors {
        getter: None,
        setter: None,
        notifier: Some(0x8001),
    };
    let iface = doc.services[0].contract.clone();
    let (client, rx, server) = peer_commands(true, 1);
    let inner = super::super::super::Inner::for_test(
        client.clone(),
        std::collections::HashMap::from([(svc, iface.clone())]),
        Duration::from_secs(2),
    );
    let (reg_id, bind_id) = inner
        .book
        .lock()
        .fields
        .register(svc, accessors, 11, None, None);
    let info = super::super::super::e2e::FieldReplyInfo {
        service: svc,
        accessors,
        registration_id: reg_id,
        binding_id: bind_id,
        handle: 11,
        notifier: Some(0x8001),
        notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
        is_e2e_field: true,
    };
    let older_setter_token = inner
        .book
        .lock()
        .fields
        .begin_commit(svc, accessors, reg_id, bind_id, 11)
        .unwrap();
    // A subsequent publish_field commits a newer value before the setter ack runs.
    let newer_token = inner
        .book
        .lock()
        .fields
        .begin_commit(svc, accessors, reg_id, bind_id, 11)
        .unwrap();
    inner.book.lock().fields.record_submitted(newer_token);
    inner
        .book
        .lock()
        .fields
        .confirm_value(newer_token, Payload::from([99u8].as_slice()));

    // The delayed setter commit must skip UpdateField and leave the newer cache intact.
    commit_field_update(
        &inner,
        &info,
        older_setter_token,
        Payload::from([11u8].as_slice()),
        &client,
        Duration::from_secs(2),
    );
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(
        inner
            .book
            .lock()
            .fields
            .get_value(svc, accessors)
            .unwrap()
            .as_slice(),
        &[99]
    );
    // Unregistering and re-registering the Field with a new daemon handle (initial: None)
    // must prevent an old completion from rebinding to the new handle or polluting its cache!
    inner.book.lock().fields.unregister(svc, accessors);
    let (reg_id_2, bind_id_2) = inner
        .book
        .lock()
        .fields
        .register(svc, accessors, 22, None, None);
    assert_ne!(reg_id_2, reg_id);
    let stale_from_reg1 = someipx_protocol::field::FieldCommitToken {
        key: older_setter_token.key,
        registration_id: reg_id,
        binding_id: bind_id,
        daemon_handle: someipx_protocol::id::HandleId(11),
        seq: someipx_protocol::field::FieldSeq(999),
    };
    commit_field_update(
        &inner,
        &info,
        stale_from_reg1,
        Payload::from([55u8].as_slice()),
        &client,
        Duration::from_secs(2),
    );
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert!(inner.book.lock().fields.get_value(svc, accessors).is_none());

    // Reconnect handle rebinding keeps reg_id_2 and advances binding_id even if
    // the restarted daemon reuses the EXACT SAME numeric handle 22!
    let pre_reconnect = inner
        .book
        .lock()
        .fields
        .begin_commit(svc, accessors, reg_id_2, bind_id_2, 22)
        .unwrap();
    let _detached = inner
        .book
        .lock()
        .fields
        .detach_handle(svc, accessors, reg_id_2)
        .unwrap();
    let bind_id_same_handle = inner
        .book
        .lock()
        .fields
        .rebind_handle(svc, accessors, reg_id_2, 22)
        .unwrap();
    assert_ne!(bind_id_same_handle, bind_id_2);
    commit_field_update(
        &inner,
        &info,
        pre_reconnect,
        Payload::from([66u8].as_slice()),
        &client,
        Duration::from_secs(2),
    );
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert!(inner.book.lock().fields.get_value(svc, accessors).is_none());

    // Reconnect with a different numeric handle 33 also advances binding_id and accepts fresh token.
    let bind_id_3 = inner
        .book
        .lock()
        .fields
        .rebind_handle(svc, accessors, reg_id_2, 33)
        .unwrap();
    let fresh_token = inner
        .book
        .lock()
        .fields
        .begin_commit(svc, accessors, reg_id_2, bind_id_3, 33)
        .unwrap();
    commit_field_update(
        &inner,
        &info,
        fresh_token,
        Payload::from([77u8].as_slice()),
        &client,
        Duration::from_secs(2),
    );
    assert!(matches!(
        rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        Command::UpdateField { handle: 33, .. }
    ));
    server.join().unwrap();
}

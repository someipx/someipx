#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn unsubscribe_then_withdraw_drains_active_and_queued_callbacks() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for block_state in [true, false] {
        let (_d, p, c, s) = fixture(&[]);
        p.offer_service(s).unwrap();
        let token = c.resolve_service_blocking(s.into(), WAIT).unwrap();
        let gate = Gate::new();
        let (tx, rx) = mpsc::channel();
        let event_gate = gate.0.clone();
        let state_gate = gate.0.clone();
        let state_tx = tx.clone();
        let subscription = c
            .subscribe(
                &token,
                32769,
                move |_| {
                    if !block_state {
                        tx.send(()).unwrap();
                        block(&event_gate);
                    }
                },
                move |state| {
                    if block_state
                        && matches!(state, SubscriptionStatus::State(SubscriptionState::Active))
                    {
                        state_tx.send(()).unwrap();
                        block(&state_gate);
                    }
                },
            )
            .unwrap();
        if !block_state {
            subscription.wait_active_blocking(WAIT).unwrap();
            p.publish_event(s, 32769, vec![1].into())
                .and_then(|publication| publication.wait_blocking(WAIT))
                .unwrap();
        }
        rx.recv_timeout(WAIT).unwrap();
        c.unsubscribe(&token, 32769).unwrap();
        p.stop_offer_service(s).unwrap();
        let end = Instant::now() + WAIT;
        let result = loop {
            let result = c.drain_service_callbacks(&token, Duration::from_millis(20));
            if result
                .as_ref()
                .is_err_and(|e| e.code == ErrorCode::Conflict)
                && Instant::now() < end
            {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            break result;
        };
        gate.release();
        assert_eq!(
            result.unwrap_err().code,
            ErrorCode::Timeout,
            "drain must include unregistered active callbacks"
        );
        c.drain_service_callbacks(&token, WAIT).unwrap();
        c.shutdown_blocking().unwrap();
        p.shutdown_blocking().unwrap();
    }
}

#[test]
fn failed_subscription_callback_is_included_in_drain() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let path =
        std::env::temp_dir().join(format!("sx-boundary-sub-fail-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = crate::engine::test_support::Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 7,
                generation: 1,
            },
        );
        while let Ok(request) = peer.read() {
            let result = match request.command {
                Command::RequireServiceTokens | Command::Release { .. } | Command::Close => {
                    Ok(Reply::Accepted)
                }
                Command::Find { .. } | Command::AcquireService { .. } => {
                    Ok(Reply::Handle { handle: request.id })
                }
                Command::Use { service } => {
                    peer.write(&ServerMessage::Result {
                        id: request.id,
                        result: Ok(Reply::Handle { handle: request.id }),
                    });
                    peer.write(&ServerMessage::Event(Event::Service {
                        service,
                        discovered: true,
                        minor: Some(0),
                        transport_ready: true,
                    }));
                    continue;
                }
                Command::SubscribeWithToken { .. } => Err(Error::resource_exhausted(
                    someipx_ipc::ResourceCause::ItemsExhausted,
                    "controlled subscription rejection",
                )),
                _ => Ok(Reply::Accepted),
            };
            let close = matches!(request.command, Command::Close);
            peer.write(&ServerMessage::Result {
                id: request.id,
                result: result.map_err(|e| e.to_ipc()),
            });
            if close {
                break;
            }
        }
    });
    let config =
        Config::from_toml(include_str!("../../../../../examples/sdk-example.toml")).unwrap();
    let c = Application::connect_blocking(&path, "boundary-consumer", config).unwrap();
    let s = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let token = c.resolve_service_blocking(s.into(), WAIT).unwrap();
    let gate = Gate::new();
    let worker = gate.0.clone();
    let (tx, rx) = mpsc::channel();
    c.subscribe(
        &token,
        32769,
        |_| {},
        move |status| {
            if matches!(status, SubscriptionStatus::Failed(_)) {
                tx.send(()).unwrap();
                block(&worker);
            }
        },
    )
    .unwrap();
    rx.recv_timeout(WAIT).unwrap();
    c.release_service(&token).unwrap();
    let result = c.drain_service_callbacks(&token, Duration::from_millis(20));
    gate.release();
    assert_eq!(result.unwrap_err().code, ErrorCode::Timeout);
    c.drain_service_callbacks(&token, WAIT).unwrap();
    c.shutdown_blocking().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn queued_publication_cannot_cross_offer_incarnation() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for workers in [2, 4] {
        let methods = &[1, 2, 3, 4][..workers];
        let (_d, p, c, s) = fixture_workers(methods, &[32769], Some(workers));
        let gate = Gate::new();
        let (started, rx) = mpsc::channel();
        for &method in methods {
            let worker = gate.0.clone();
            let started = started.clone();
            p.register_request_handler(s, method, move |_| {
                started.send(()).unwrap();
                block(&worker);
                MethodResponse::response(crate::ReturnCode::Ok, Vec::new())
            })
            .unwrap();
        }
        p.offer_service(s).unwrap();
        let old = c.resolve_service_blocking(s.into(), WAIT).unwrap();
        for &method in methods {
            c.register_method_result_handler(&old, method, |_| {})
                .unwrap();
            c.call_with(
                &old,
                method,
                Payload::new(),
                WAIT,
                0,
                None::<fn(MethodResult)>,
            )
            .unwrap();
        }
        for _ in 0..workers {
            rx.recv_timeout(WAIT).unwrap();
        }
        let pub_hold = p.hold_publications_for_test();
        let (done, completion) = mpsc::channel();
        p.publish_event(s, 32769, b"old-epoch".to_vec().into())
            .map(|publication| publication.on_complete(move |r| done.send(r).unwrap()))
            .unwrap();
        p.stop_offer_service(s).unwrap();
        p.offer_service(s).unwrap();
        let token = c.resolve_service_blocking(s.into(), WAIT).unwrap();
        let (tx, events) = mpsc::channel();
        c.subscribe(
            &token,
            32769,
            move |event| tx.send(event.payload).unwrap(),
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

        drop(pub_hold);
        gate.release();
        assert_eq!(
            completion.recv_timeout(WAIT).unwrap().unwrap_err().code,
            ErrorCode::StaleHandle
        );
        assert!(events.recv_timeout(Duration::from_millis(50)).is_err());
        p.publish_event(s, 32769, b"fresh".to_vec().into())
            .and_then(|publication| publication.wait_blocking(WAIT))
            .unwrap();
        assert_eq!(events.recv_timeout(WAIT).unwrap().as_slice(), b"fresh");
        c.shutdown_blocking().unwrap();
        p.shutdown_blocking().unwrap();
    }
}

#[test]
fn deferred_field_setter_preserves_value_on_timeout_and_exposes_request_context() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let d = daemon_mode(false);
    let reserve = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = include_str!("../../../../../examples/sdk-example.toml")
        .replace("30401", &reserve.local_addr().unwrap().port().to_string())
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    drop(reserve);
    let p = Application::connect_blocking(
        &d.path,
        "field-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let c = Application::connect_blocking(
        &d.path,
        "field-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let s = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    p.offer_service(s).unwrap();
    assert_eq!(
        c.resolve_service_blocking(s.into(), Duration::from_millis(20))
            .err()
            .unwrap()
            .code,
        ErrorCode::Timeout
    );
    for method in [1, 4] {
        p.register_request_handler(s, method, |r| {
            MethodResponse::response(crate::ReturnCode::Ok, r.payload)
        })
        .unwrap();
    }
    let accessors = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    };
    let (tx, rx) = mpsc::channel();
    p.register_field(
        s,
        accessors,
        Some(vec![42].into()),
        Some(Setter::new(move |request| {
            let response = request.defer().unwrap();
            tx.send((request, response)).unwrap();
        })),
    )
    .unwrap();
    let token = c.resolve_service_blocking(s.into(), WAIT).unwrap();
    let (tx, results) = mpsc::channel();
    for method in [2, 3] {
        let tx = tx.clone();
        c.register_method_result_handler(&token, method, move |r| tx.send(r).unwrap())
            .unwrap();
    }
    c.call_with(
        &token,
        3,
        vec![61].into(),
        WAIT,
        1,
        None::<fn(MethodResult)>,
    )
    .unwrap();
    let (request, mut response) = rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(&request.context.origin,someipx_ipc::RequestOrigin::Local{application,session_id} if application=="field-consumer"&&*session_id!=0)
    );
    assert_ne!(request.context.trace_id, 0);
    assert_ne!(request.context.daemon_boot, 0);
    assert!(request.context.remaining_budget() > Duration::from_millis(10));
    assert_eq!(
        p.unregister_field(s, accessors).unwrap_err().code,
        ErrorCode::Conflict
    );
    assert_eq!(
        p.publish_field(s, accessors, vec![99].into())
            .and_then(|publication| publication.wait_blocking(WAIT))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    c.call_with(
        &token,
        3,
        vec![88].into(),
        WAIT,
        2,
        None::<fn(MethodResult)>,
    )
    .unwrap();
    assert!(matches!(
        results.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::ResourceExhausted,
            ..
        })
    ));
    response
        .respond_blocking(MethodResponse::response(
            crate::ReturnCode::Ok,
            request.payload,
        ))
        .unwrap();
    assert!(
        matches!(results.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(MethodResponse{payload,..}) if payload.as_slice()==[61])
    );
    c.call_with(
        &token,
        3,
        vec![77].into(),
        Duration::from_millis(20),
        3,
        None::<fn(MethodResult)>,
    )
    .unwrap();
    let (_, mut late) = rx.recv_timeout(WAIT).unwrap();
    assert!(matches!(
        results.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::Timeout,
            ..
        })
    ));
    assert_eq!(
        late.respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![77]))
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    c.call_with(&token, 2, Payload::new(), WAIT, 4, None::<fn(MethodResult)>)
        .unwrap();
    assert!(
        matches!(results.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(MethodResponse{payload,..}) if payload.as_slice()==[61])
    );
    p.unregister_field(s, accessors).unwrap();
    assert_eq!(
        c.resolve_service_blocking(s.into(), Duration::from_millis(20))
            .err()
            .unwrap()
            .code,
        ErrorCode::Timeout
    );
    c.shutdown_blocking().unwrap();
    p.shutdown_blocking().unwrap();
}

#[test]
fn method_only_offer_intent_precedes_registration_and_recovers_after_unregister() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (_d, p, c, s) = fixture_selection(&[1], &[]);
    p.offer_service(s).unwrap();
    assert_eq!(
        c.resolve_service_blocking(s.into(), Duration::from_millis(20))
            .err()
            .unwrap()
            .code,
        ErrorCode::Timeout
    );
    p.register_request_handler(s, 1, |r| {
        MethodResponse::response(crate::ReturnCode::Ok, r.payload)
    })
    .unwrap();
    let old = c.resolve_service_blocking(s.into(), WAIT).unwrap();
    p.unregister_request_handler(s, 1).unwrap();
    assert_eq!(
        c.resolve_service_blocking(s.into(), Duration::from_millis(20))
            .err()
            .unwrap()
            .code,
        ErrorCode::Timeout
    );
    p.register_request_handler(s, 1, |r| {
        MethodResponse::response(crate::ReturnCode::Ok, r.payload)
    })
    .unwrap();
    let fresh = c.resolve_service_blocking(s.into(), WAIT).unwrap();
    let (tx, rx) = mpsc::channel();
    c.register_method_result_handler(&fresh, 1, move |r| tx.send(r).unwrap())
        .unwrap();
    assert_eq!(
        c.register_method_result_handler(&old, 1, |_| {})
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    c.call_with(&fresh, 1, vec![7].into(), WAIT, 1, None::<fn(MethodResult)>)
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(_)
    ));
    c.shutdown_blocking().unwrap();
    p.shutdown_blocking().unwrap();
}

#[test]
fn queued_field_update_rejects_reoffer_and_reregistration() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (workers, reoffer) in [(2, true), (2, false), (4, true), (4, false)] {
        let block_methods = &[1, 4, 5, 6][..workers];
        let d = daemon_mode(false);
        let reserve = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut config = include_str!("../../../../../examples/sdk-example.toml")
            .replace("30401", &reserve.local_addr().unwrap().port().to_string())
            .replace(
                "lo0",
                if cfg!(target_os = "macos") {
                    "lo0"
                } else {
                    "lo"
                },
            );
        drop(reserve);
        for method in [5, 6] {
            config += &format!("\n[[services.methods]]\nid={method}\ntransport='udp'\n");
        }
        let p = Application::connect_blocking(
            &d.path,
            "field-publisher",
            Config::from_toml(config.clone())
                .unwrap()
                .with_worker_counts(1, 2, workers, 2)
                .unwrap(),
        )
        .unwrap();
        let c = Application::connect_blocking(
            &d.path,
            "field-reader",
            Config::from_toml(config)
                .unwrap()
                .with_worker_counts(1, 2, workers, 2)
                .unwrap(),
        )
        .unwrap();
        let s = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let gate = Gate::new();
        let (tx, rx) = mpsc::channel();
        for &method in &[1, 4, 5, 6] {
            if !block_methods.contains(&method) {
                p.register_request_handler(s, method, |_| {
                    MethodResponse::response(crate::ReturnCode::Ok, Vec::new())
                })
                .unwrap();
            }
        }
        for &method in block_methods {
            let gate = gate.0.clone();
            let tx = tx.clone();
            p.register_request_handler(s, method, move |_| {
                tx.send(()).unwrap();
                block(&gate);
                MethodResponse::response(crate::ReturnCode::Ok, Vec::new())
            })
            .unwrap();
        }
        let field = FieldAccessors {
            getter: Some(2),
            setter: Some(3),
            notifier: Some(32770),
        };
        let setter = || {
            Setter::new(|request| MethodResponse::response(crate::ReturnCode::Ok, request.payload))
        };
        p.register_field(s, field, Some(vec![42].into()), Some(setter()))
            .unwrap();
        p.offer_service(s).unwrap();
        let old = c.resolve_service_blocking(s.into(), WAIT).unwrap();
        for &method in block_methods {
            c.register_method_result_handler(&old, method, |_| {})
                .unwrap();
            c.call_with(
                &old,
                method,
                Payload::new(),
                WAIT,
                0,
                None::<fn(MethodResult)>,
            )
            .unwrap();
        }
        for _ in 0..workers {
            rx.recv_timeout(WAIT).unwrap();
        }
        let pub_hold = p.hold_publications_for_test();
        let (tx, done) = mpsc::channel();
        p.publish_field(s, field, vec![99].into())
            .map(|publication| publication.on_complete(move |r| tx.send(r).unwrap()))
            .unwrap();
        if reoffer {
            p.stop_offer_service(s).unwrap();
            p.offer_service(s).unwrap();
        } else {
            p.unregister_field(s, field).unwrap();
            p.register_field(s, field, Some(vec![61].into()), Some(setter()))
                .unwrap();
        }
        let token = c.resolve_service_blocking(s.into(), WAIT).unwrap();
        let (tx, result) = mpsc::channel();
        c.register_method_result_handler(&token, 2, move |r| tx.send(r).unwrap())
            .unwrap();
        drop(pub_hold);
        gate.release();
        assert_eq!(
            done.recv_timeout(WAIT).unwrap().unwrap_err().code,
            ErrorCode::StaleHandle
        );
        c.call_with(&token, 2, Payload::new(), WAIT, 2, None::<fn(MethodResult)>)
            .unwrap();
        let expected = if reoffer { 42 } else { 61 };
        assert!(
            matches!(result.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(MethodResponse{payload,..}) if payload.as_slice()==[expected])
        );
        c.shutdown_blocking().unwrap();
        p.shutdown_blocking().unwrap();
    }
}

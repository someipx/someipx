use super::*;
use std::sync::{Condvar, Mutex, mpsc};

fn fixture(methods: &[u16]) -> (Daemon, Application, Application, ServiceId) {
    fixture_selection(methods, &[32769])
}
fn fixture_selection(
    methods: &[u16],
    events: &[u16],
) -> (Daemon, Application, Application, ServiceId) {
    fixture_workers(methods, events, None)
}
fn fixture_workers(
    methods: &[u16],
    events: &[u16],
    business_workers: Option<usize>,
) -> (Daemon, Application, Application, ServiceId) {
    let daemon = daemon_mode(false);
    let reserve = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = subset_config(
        include_str!("../../../../examples/sdk-example.toml"),
        methods,
        events,
    )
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
    let build_cfg = || {
        let cfg = Config::from_toml(config.clone()).unwrap();
        match business_workers {
            Some(workers) => cfg.with_worker_counts(1, 2, workers, 2).unwrap(),
            None => cfg,
        }
    };
    let provider =
        Application::connect_blocking(&daemon.path, "boundary-provider", build_cfg()).unwrap();
    let consumer =
        Application::connect_blocking(&daemon.path, "boundary-consumer", build_cfg()).unwrap();
    (
        daemon,
        provider,
        consumer,
        ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
    )
}
struct Gate(Arc<(Mutex<bool>, Condvar)>);
impl Gate {
    fn new() -> Self {
        Self(Arc::new((Mutex::new(false), Condvar::new())))
    }
    fn release(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}
impl Drop for Gate {
    fn drop(&mut self) {
        self.release();
    }
}
// Callbacks capture the Arc directly; only the owning test's Gate releases it.
fn block(gate: &Arc<(Mutex<bool>, Condvar)>) {
    let mut open = gate.0.lock().unwrap();
    while !*open {
        open = gate.1.wait(open).unwrap();
    }
}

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
    let config = Config::from_toml(include_str!("../../../../examples/sdk-example.toml")).unwrap();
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
    let config = include_str!("../../../../examples/sdk-example.toml")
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
        let mut config = include_str!("../../../../examples/sdk-example.toml")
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

#[test]
fn local_deinit_succeeds_when_daemon_disconnect_wins_close_ack() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (mut d, p, c, _) = fixture(&[]);
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    p.shutdown_blocking().unwrap();
    c.shutdown_blocking().unwrap();
    p.shutdown_blocking().unwrap();
    c.shutdown_blocking().unwrap();
    assert!(!p.is_connected() && !c.is_connected());
}

#[test]
fn response_and_error_kinds_with_application_codes_survive_immediate_deferred_and_raw_udp_paths() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let daemon = daemon_mode(false);
    let reserve = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let config = subset_config(
        include_str!("../../../../examples/sdk-example.toml"),
        &[1, 2, 3],
        &[32770],
    )
    .replace("30401", &port.to_string());
    let mut document = someipx_config::ConfigDocument::parse("response-kinds", &config).unwrap();
    #[cfg(target_os = "linux")]
    {
        document.domains[0].interface = "lo".into();
    }
    document.services[0].fields.push(someipx_config::Field {
        e2e: None,
        name: Some("value".into()),
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    });
    let config = toml::to_string(&document).unwrap();
    let provider = Application::connect_blocking(
        &daemon.path,
        "kind-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &daemon.path,
        "kind-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let caller = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    provider
        .register_request_handler(service, 1, |request| -> HandlerResult {
            let mode = request.payload.as_slice()[0];
            let response = if mode & 1 == 0 {
                MethodResponse::response(ReturnCode::Reserved(0x22), request.payload.clone())
            } else {
                MethodResponse::error(ReturnCode::Reserved(0x22), request.payload.clone())
            };
            if mode & 2 != 0 {
                let mut sender = request.defer().unwrap();
                std::thread::spawn(move || {
                    assert_eq!(
                        sender
                            .respond_blocking(MethodResponse::error(ReturnCode::Ok, Payload::new()))
                            .unwrap_err()
                            .code,
                        ErrorCode::InvalidMessage
                    );
                    assert!(sender.expects_response());
                    sender.respond_blocking(response).unwrap();
                });
                ().into()
            } else {
                response.into()
            }
        })
        .unwrap();
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    };
    provider
        .register_field(
            service,
            field,
            Some(vec![42].into()),
            Some(Setter::new(|request| {
                if request.payload.as_slice()[0] == 0 {
                    MethodResponse::response(ReturnCode::NotOk, vec![99])
                } else {
                    MethodResponse::error(ReturnCode::NotOk, b"rejected")
                }
            })),
        )
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let raw = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(WAIT)).unwrap();
    for mode in 0..4u8 {
        let expected = if mode & 1 == 0 {
            ResponseKind::Response
        } else {
            ResponseKind::Error
        };
        let response = caller
            .block_on(consumer.call(&token, 1, vec![mode].into(), WAIT))
            .unwrap();
        assert_eq!(response.kind, expected);
        assert_eq!(response.return_code, ReturnCode::Reserved(0x22));
        assert_eq!(response.payload.as_slice(), &[mode]);
        let mut request = [0u8; 17];
        request[..2].copy_from_slice(&4660u16.to_be_bytes());
        request[2..4].copy_from_slice(&1u16.to_be_bytes());
        request[4..8].copy_from_slice(&9u32.to_be_bytes());
        request[8..10].copy_from_slice(&0x3456u16.to_be_bytes());
        request[11] = mode + 1;
        request[12] = 1;
        request[13] = 1;
        request[16] = mode;
        raw.send_to(&request, ("127.0.0.1", port)).unwrap();
        let mut bytes = [0u8; 256];
        let (n, source) = raw.recv_from(&mut bytes).unwrap();
        assert_eq!(source.port(), port);
        assert_eq!(n, 17);
        assert_eq!(&bytes[8..12], &request[8..12]);
        assert_eq!(
            bytes[14],
            if expected == ResponseKind::Response {
                0x80
            } else {
                0x81
            }
        );
        assert_eq!(bytes[15], 0x22);
        assert_eq!(bytes[16], mode);
    }
    for mode in 0..2 {
        let refused = caller
            .block_on(consumer.call(&token, 3, vec![mode].into(), WAIT))
            .unwrap();
        assert_eq!(
            refused.kind,
            if mode == 0 {
                ResponseKind::Response
            } else {
                ResponseKind::Error
            }
        );
        assert_eq!(refused.return_code, ReturnCode::NotOk);
        let current = caller
            .block_on(consumer.call(&token, 2, Payload::new(), WAIT))
            .unwrap();
        assert_eq!(current.kind, ResponseKind::Response);
        assert_eq!(
            current.payload.as_slice(),
            &[42],
            "neither application failure kind can commit a Setter value"
        );
    }
    consumer.release_service(&token).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn new_operations_complete_without_result_handlers_and_dropped_publish_still_delivers() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (_daemon, provider, consumer, service) = fixture(&[1, 4]);
    provider
        .register_request_handler(service, 1, |request| {
            if request.payload.as_slice() == b"reject" {
                MethodResponse::error(ReturnCode::NotOk, b"rejected")
            } else {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            }
        })
        .unwrap();
    let (posted_tx, posted_rx) = mpsc::channel();
    provider
        .register_request_handler(service, 4, move |request| {
            posted_tx.send(request.payload).unwrap();
            MethodResponse::response(crate::ReturnCode::Ok, Payload::new())
        })
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // No register_method_result_handler: each operation owns its completion.
    runtime.block_on(async {
        tokio::time::timeout(WAIT, async {
            let response = consumer
                .call(&token, 1, Payload::from(b"echo"), WAIT)
                .await
                .unwrap();
            assert_eq!(response.return_code, ReturnCode::Ok);
            assert_eq!(response.payload.as_slice(), b"echo");
            let response = consumer
                .call(&token, 1, Payload::from(b"reject"), WAIT)
                .await
                .unwrap();
            assert_eq!(response.return_code, ReturnCode::NotOk);
            assert_eq!(response.payload.as_slice(), b"rejected");
            consumer
                .post(&token, 4, Payload::from(b"posted"), WAIT)
                .await
                .unwrap();
            // RR/FF misuse fails locally rather than invoking the other kind.
            assert_eq!(
                consumer
                    .call(&token, 4, Payload::new(), WAIT)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidMessage
            );
            assert_eq!(
                consumer
                    .post(&token, 1, Payload::new(), WAIT)
                    .await
                    .unwrap_err()
                    .code,
                ErrorCode::InvalidMessage
            );
            let (event_tx, event_rx) = mpsc::channel();
            let subscription = consumer
                .subscribe(
                    &token,
                    32769,
                    move |event| event_tx.send(event.payload).unwrap(),
                    |_| {},
                )
                .unwrap();
            subscription.wait_active(WAIT).await.unwrap();
            provider
                .publish_event(service, 32769, Payload::from(b"awaited"))
                .unwrap()
                .await
                .unwrap();
            assert_eq!(event_rx.recv_timeout(WAIT).unwrap().as_slice(), b"awaited");
            // Admission survives dropping the observer; receipt proves execution.
            drop(
                provider
                    .publish_event(service, 32769, Payload::from(b"dropped"))
                    .unwrap(),
            );
            assert_eq!(event_rx.recv_timeout(WAIT).unwrap().as_slice(), b"dropped");
            consumer.unsubscribe(&token, 32769).unwrap();
        })
        .await
        .expect("new operations must reach terminal completion");
    });
    assert_eq!(posted_rx.recv_timeout(WAIT).unwrap().as_slice(), b"posted");
    assert!(posted_rx.try_recv().is_err());
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

fn discovery_query(service: ServiceId) -> ServiceMatch {
    ServiceMatch {
        service_id: service.service_id,
        instance: Instance::Exact(service.instance_id),
        major: service.major,
        minor: MinorMatch::Exact(service.minor),
        domain: Some(DomainId::from("local")),
    }
}

fn next_available(notices: &mpsc::Receiver<ServiceAvailability>) -> ServiceToken {
    let end = Instant::now() + WAIT;
    loop {
        match notices
            .recv_timeout(end.saturating_duration_since(Instant::now()))
            .unwrap()
        {
            ServiceAvailability::Available(token) => return token,
            ServiceAvailability::Unavailable(_) => {}
            ServiceAvailability::Failed(error) => panic!("discovery failed: {error}"),
        }
    }
}

#[test]
fn discovery_observers_have_independent_tokens_and_stop() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (_daemon, provider, consumer, service) = fixture(&[1]);
    provider
        .register_request_handler(service, 1, |request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })
        .unwrap();
    provider.offer_service(service).unwrap();
    let (first_tx, first_rx) = mpsc::channel();
    let first_watch = consumer
        .watch_service(discovery_query(service), move |notice| {
            first_tx.send(notice).unwrap();
        })
        .unwrap();
    // Overlapping wildcard and exact observers share discovery, not their grants.
    let mut wildcard = discovery_query(service);
    wildcard.instance = Instance::Any;
    wildcard.minor = MinorMatch::AtLeast(0);
    let (second_tx, second_rx) = mpsc::channel();
    let second_watch = consumer
        .watch_service(wildcard, move |notice| {
            second_tx.send(notice).unwrap();
        })
        .unwrap();
    let first = next_available(&first_rx);
    let second = next_available(&second_rx);
    assert_eq!(first.service(), service);
    assert_eq!(second.service(), service);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Stopping one observer must also leave the other observer's subscriptions alive.
    let (event_tx, event_rx) = mpsc::channel();
    let subscription = consumer
        .subscribe(
            &second,
            32769,
            move |event| {
                event_tx.send(event.payload).unwrap();
            },
            |_| {},
        )
        .unwrap();
    runtime.block_on(subscription.wait_active(WAIT)).unwrap();
    consumer.stop_watch_service(&first_watch).unwrap();
    consumer.stop_watch_service(&first_watch).unwrap();
    runtime.block_on(async {
        assert_eq!(
            consumer
                .call(&first, 1, Payload::new(), WAIT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StaleHandle
        );
        let response = consumer
            .call(&second, 1, Payload::from(b"still-watched"), WAIT)
            .await
            .unwrap();
        assert_eq!(response.payload.as_slice(), b"still-watched");
    });
    provider
        .publish_event(service, 32769, Payload::from(b"independent"))
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(
        event_rx.recv_timeout(WAIT).unwrap().as_slice(),
        b"independent"
    );
    provider.stop_offer_service(service).unwrap();
    assert!(
        matches!(second_rx.recv_timeout(WAIT).unwrap(), ServiceAvailability::Unavailable(id) if id == service)
    );
    provider.offer_service(service).unwrap();
    let fresh = next_available(&second_rx);
    runtime.block_on(async {
        assert_eq!(
            consumer
                .call(&second, 1, Payload::new(), WAIT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StaleHandle
        );
        assert_eq!(
            consumer
                .call(&fresh, 1, Payload::from(b"fresh"), WAIT)
                .await
                .unwrap()
                .payload
                .as_slice(),
            b"fresh"
        );
    });
    assert!(
        first_rx.recv_timeout(Duration::from_millis(50)).is_err(),
        "stopped observer received another notice"
    );
    consumer.stop_watch_service(&second_watch).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn resolve_timeout_and_grants_are_independent_of_other_observers() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (_daemon, provider, consumer, service) = fixture(&[1]);
    provider
        .register_request_handler(service, 1, |request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })
        .unwrap();
    let query = discovery_query(service);
    let (tx, rx) = mpsc::channel();
    let watch = consumer
        .watch_service(query.clone(), move |notice| {
            tx.send(notice).unwrap();
        })
        .unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let timeout = runtime
        .block_on(consumer.resolve_service(query.clone(), Duration::from_millis(30)))
        .err()
        .expect("unoffered service must time out");
    assert_eq!(timeout.code, ErrorCode::Timeout);
    provider.offer_service(service).unwrap();
    // A timed-out resolver must not stop an overlapping long-lived observer.
    let watched = next_available(&rx);
    let (first, second) = runtime.block_on(async {
        tokio::join!(
            consumer.resolve_service(query.clone(), WAIT),
            consumer.resolve_service(query, WAIT)
        )
    });
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(first.service(), service);
    assert_eq!(second.service(), service);
    consumer.stop_watch_service(&watch).unwrap();
    runtime.block_on(async {
        assert_eq!(
            consumer
                .call(&watched, 1, Payload::new(), WAIT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StaleHandle
        );
        assert_eq!(
            consumer
                .call(&first, 1, Payload::from(b"first-grant"), WAIT)
                .await
                .unwrap()
                .payload
                .as_slice(),
            b"first-grant"
        );
    });
    consumer.release_service(&first).unwrap();
    runtime.block_on(async {
        assert_eq!(
            consumer
                .call(&first, 1, Payload::new(), WAIT)
                .await
                .unwrap_err()
                .code,
            ErrorCode::StaleHandle
        );
        assert_eq!(
            consumer
                .call(&second, 1, Payload::from(b"second-grant"), WAIT)
                .await
                .unwrap()
                .payload
                .as_slice(),
            b"second-grant"
        );
    });
    consumer.release_service(&second).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn saturated_request_callbacks_return_not_ready_and_recover() {
    let _serial = APPLICATION_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (_daemon, provider, consumer, service) = fixture(&[1]);
    let gate = Gate::new();
    let callback_gate = gate.0.clone();
    provider
        .register_request_handler(service, 1, move |request| {
            block(&callback_gate);
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    // Each admitted invocation retains both a callback and a reply reservation.
    // Seventy calls exceed the 128 incoming slots without filling the caller's
    // 128 result slots or the daemon's 128 per-application pending-call limit.
    for index in 0..70 {
        let tx = tx.clone();
        consumer
            .call_with(
                &token,
                1,
                vec![index as u8].into(),
                WAIT,
                index,
                Some(move |result| {
                    tx.send(result).unwrap();
                }),
            )
            .unwrap();
    }
    let first = rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(
            first.outcome,
            RequestOutcome::Response(MethodResponse {
                return_code: ReturnCode::NotReady,
                ..
            })
        ),
        "callback overload must not be reported as an internal timeout: {first:?}"
    );
    gate.release();
    let mut contexts = std::collections::BTreeSet::from([first.context]);
    for _ in 1..70 {
        let result = rx.recv_timeout(WAIT).unwrap();
        assert!(contexts.insert(result.context));
        assert!(
            matches!(
                result.outcome,
                RequestOutcome::Response(MethodResponse {
                    return_code: ReturnCode::Ok | ReturnCode::NotReady,
                    ..
                })
            ),
            "unexpected completion: {result:?}"
        );
    }
    assert_eq!(contexts.len(), 70);
    consumer
        .call_with(
            &token,
            1,
            vec![99].into(),
            WAIT,
            99,
            Some(move |result| {
                tx.send(result).unwrap();
            }),
        )
        .unwrap();
    let result = rx.recv_timeout(WAIT).unwrap();
    assert!(
        matches!(result.outcome, RequestOutcome::Response(MethodResponse {
        kind:crate::ResponseKind::Response, return_code: ReturnCode::Ok, payload,
    }) if payload.as_slice() == [99])
    );
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

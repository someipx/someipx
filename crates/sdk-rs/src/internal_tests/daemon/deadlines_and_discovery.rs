#[allow(unused_imports)]
use super::*;

#[test]
fn application_deadline_survives_nonresponsive_daemon_and_ignores_late_response() {
    check_pending_call(FakeCall::CallbackTimeout);
}

#[test]
fn async_deadline_can_drain_before_waiter_is_polled_again() {
    check_pending_call(FakeCall::AsyncTimeout);
}

#[test]
fn async_inflight_call_reports_peer_disconnect() {
    check_pending_call(FakeCall::AsyncDisconnect);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FakeCall {
    CallbackTimeout,
    AsyncTimeout,
    AsyncDisconnect,
}

fn check_pending_call(scenario: FakeCall) {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let path = unique_path("sx-app-deadline", "sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (late_sent, late_written) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::UnixListener::from_std(listener).unwrap();
                let (mut control, _) = listener.accept().await.unwrap();
                let first: Frame<Request> =
                    read_message_async(&mut control, MAX_FRAME).await.unwrap();
                let session = Session {
                    boot: 1,
                    id: 1,
                    generation: 1,
                };
                write_message_async(
                    &mut control,
                    &ServerMessage::Result {
                        id: first.value.id,
                        result: Ok(Reply::BindRequired {
                            session,
                            credential: "test-only".into(),
                        }),
                    },
                    Lane::Control,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                let (mut data, _) = listener.accept().await.unwrap();
                let bind: Frame<Request> = read_message_async(&mut data, MAX_FRAME).await.unwrap();
                write_message_async(
                    &mut data,
                    &ServerMessage::Result {
                        id: bind.value.id,
                        result: Ok(Reply::Accepted),
                    },
                    Lane::Data,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                write_message_async(
                    &mut control,
                    &ServerMessage::Result {
                        id: first.value.id,
                        result: Ok(Reply::Attached {
                            session,
                            e2e_client_ids: Default::default(),
                            local_client_id: 0,
                        }),
                    },
                    Lane::Control,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                let data_task = tokio::spawn(async move {
                    let call: Frame<Request> =
                        read_message_async(&mut data, MAX_FRAME).await.unwrap();
                    assert!(matches!(call.value.command, Command::CallWithToken { .. }));
                    if scenario == FakeCall::AsyncDisconnect {
                        // Drop the data stream only after seeing the call on the wire.
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    write_message_async(
                        &mut data,
                        &ServerMessage::Result {
                            id: call.value.id,
                            result: Ok(Reply::Response {
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: b"late".to_vec().into(),
                                wire_prefix: None,
                            }),
                        },
                        Lane::Data,
                        MAX_FRAME,
                    )
                    .await
                    .unwrap();
                    let _ = late_sent.send(());
                    let _ = read_message_async::<Request>(&mut data, MAX_FRAME).await;
                });
                // Dropping the data lane can close the peer's control lane during either
                // a read or a reply. Only accept that race after the call reached the peer.
                let peer_closed = |error: &std::io::Error| {
                    use std::io::ErrorKind;
                    scenario == FakeCall::AsyncDisconnect
                        && data_task.is_finished()
                        && matches!(
                            error.kind(),
                            ErrorKind::UnexpectedEof
                                | ErrorKind::BrokenPipe
                                | ErrorKind::ConnectionReset
                        )
                };
                let mut cancelled = false;
                loop {
                    let request: Frame<Request> =
                        match read_message_async(&mut control, MAX_FRAME).await {
                            Err(error) if peer_closed(&error) => break,
                            result => result.unwrap(),
                        };
                    let close = matches!(request.value.command, Command::Close);
                    let available = match &request.value.command {
                        Command::Use { service } => Some(service.clone()),
                        _ => None,
                    };
                    let reply = match request.value.command {
                        Command::Find { .. }
                        | Command::Use { .. }
                        | Command::AcquireService { .. } => Reply::Handle {
                            handle: request.value.id,
                        },
                        Command::Cancel { .. } => {
                            cancelled = true;
                            Reply::Accepted
                        }
                        _ => Reply::Accepted,
                    };
                    match write_message_async(
                        &mut control,
                        &ServerMessage::Result {
                            id: request.value.id,
                            result: Ok(reply),
                        },
                        Lane::Control,
                        MAX_FRAME,
                    )
                    .await
                    {
                        Err(error) if peer_closed(&error) => break,
                        result => result.unwrap(),
                    }
                    if let Some(service) = available {
                        write_message_async(
                            &mut control,
                            &ServerMessage::Event(Event::Service {
                                service,
                                minor: Some(0),
                                discovered: true,
                                transport_ready: true,
                            }),
                            Lane::Control,
                            MAX_FRAME,
                        )
                        .await
                        .unwrap();
                    }
                    if close {
                        assert!(cancelled);
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        break;
                    }
                }
                if scenario == FakeCall::AsyncDisconnect {
                    data_task.await.unwrap();
                } else {
                    data_task.abort();
                }
            });
    });
    let config = include_str!("../../../../../examples/sdk-example.toml").replace(
        "lo0",
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        },
    );
    let app =
        Application::connect_blocking(&path, "deadline-app", Config::from_toml(config).unwrap())
            .unwrap();
    let token = app
        .resolve_service_blocking(
            ServiceId {
                service_id: 4660,
                instance_id: 1,
                major: 1,
                minor: 0,
            }
            .into(),
            WAIT,
        )
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    app.register_method_result_handler(&token, 1, move |result| tx.send(result).unwrap())
        .unwrap();
    if scenario == FakeCall::AsyncDisconnect {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let error = runtime.block_on(async {
            tokio::time::timeout(WAIT, app.call(&token, 1, Payload::new(), WAIT * 2))
                .await
                .expect("connection loss must wake an in-flight caller before its deadline")
                .unwrap_err()
        });
        assert_eq!(error.code, ErrorCode::Disconnected);
        assert!(rx.try_recv().is_err());
    } else if scenario == FakeCall::AsyncTimeout {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let mut call =
            std::pin::pin!(app.call(&token, 1, Payload::new(), Duration::from_millis(20),));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(call.as_mut().poll(&mut cx).is_pending());
        // Release and drain while the receiver is alive but not being polled.
        app.release_service(&token).unwrap();
        app.drain_service_callbacks(&token, WAIT).unwrap();
        // The deliberately late data-lane reply must not replace the timeout.
        // Releasing the token also removes the registered callback.
        late_written.recv_timeout(WAIT).unwrap();
        assert!(rx.try_recv().is_err());
        let Poll::Ready(Err(error)) = call.as_mut().poll(&mut cx) else {
            panic!("expired call must have completed while the caller was idle");
        };
        assert_eq!(error.code, ErrorCode::Timeout);
    } else {
        let start = Instant::now();
        let request = app
            .call_with(
                &token,
                1,
                Payload::new(),
                Duration::from_millis(20),
                99,
                None::<fn(MethodResult)>,
            )
            .unwrap();
        assert!(start.elapsed() < Duration::from_millis(100));
        let result = rx.recv_timeout(Duration::from_millis(100)).unwrap();
        assert_eq!((result.request_id, result.context), (request, 99));
        assert!(matches!(
            result.outcome,
            RequestOutcome::Failed(Error {
                code: ErrorCode::Timeout,
                ..
            })
        ));
        assert!(rx.recv_timeout(Duration::from_millis(220)).is_err());
    }
    app.shutdown_blocking().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(path);
}

#[test]
fn application_discovery_is_nonwaiting_and_recovers_with_fresh_tokens() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let mut d = daemon_mode(false);
    let sockets: Vec<_> = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = sockets
        .iter()
        .map(|s| s.local_addr().unwrap().port())
        .collect();
    drop(sockets);
    let base = include_str!("../../../../../examples/sdk-example.toml").replace(
        "lo0",
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        },
    );
    let second = base
        .split_once("[[services]]")
        .unwrap()
        .1
        .replace("4660", "4661")
        .replace("30401", &ports[1].to_string());
    let config = format!(
        "{}\n[[services]]{}",
        base.replace("30401", &ports[0].to_string()),
        second
    );
    let config = subset_config(&config, &[], &[32769]);
    let consumer = Application::connect_blocking(
        &d.path,
        "watch-consumer",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let provider = Application::connect_blocking(
        &d.path,
        "watch-provider",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (stx, srx) = std::sync::mpsc::channel();
    let (etx, erx) = std::sync::mpsc::channel();
    let services = [
        ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
        ServiceId {
            service_id: 4661,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
    ];
    let start = Instant::now();
    let mut watches = Vec::new();
    for service in services {
        let app = consumer.clone();
        let tx = tx.clone();
        let stx = stx.clone();
        let etx = etx.clone();
        let watch = consumer
            .watch_service(service.into(), move |state| {
                if let ServiceAvailability::Available(token) = &state {
                    let stx = stx.clone();
                    let etx = etx.clone();
                    app.subscribe(
                        token,
                        32769,
                        move |event| etx.send(event.payload).unwrap(),
                        move |status| stx.send(status).unwrap(),
                    )
                    .unwrap();
                }
                tx.send(state).unwrap();
            })
            .unwrap();
        watches.push(watch);
    }
    assert!(start.elapsed() < Duration::from_millis(100));
    for _ in 0..2 {
        assert!(matches!(
            rx.recv_timeout(WAIT).unwrap(),
            ServiceAvailability::Unavailable(_)
        ));
    }
    provider.offer_service(services[0]).unwrap();
    let ServiceAvailability::Available(old) = rx.recv_timeout(WAIT).unwrap() else {
        panic!("expected available")
    };
    loop {
        match srx.recv_timeout(WAIT).unwrap() {
            SubscriptionStatus::State(SubscriptionState::Active) => break,
            SubscriptionStatus::Failed(e) => panic!("{e}"),
            _ => {}
        }
    }
    provider.offer_service(services[1]).unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap(),
        ServiceAvailability::Available(_)
    ));
    loop {
        match srx.recv_timeout(WAIT).unwrap() {
            SubscriptionStatus::State(SubscriptionState::Active) => break,
            SubscriptionStatus::Failed(e) => panic!("{e}"),
            _ => {}
        }
    }
    assert!(consumer.release_service(&old).is_err());
    provider
        .publish_event(services[0], 32769, vec![1].into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(erx.recv_timeout(WAIT).unwrap().as_slice(), [1]);
    provider.stop_offer_service(services[0]).unwrap();
    assert!(
        matches!(rx.recv_timeout(WAIT).unwrap(),ServiceAvailability::Unavailable(s)if s==services[0])
    );
    assert!(consumer.subscribe(&old, 32770, |_| {}, |_| {}).is_err());
    provider.offer_service(services[0]).unwrap();
    let ServiceAvailability::Available(fresh) = rx.recv_timeout(WAIT).unwrap() else {
        panic!("expected fresh token")
    };
    loop {
        if matches!(
            srx.recv_timeout(WAIT).unwrap(),
            SubscriptionStatus::State(SubscriptionState::Active)
        ) {
            break;
        }
    }
    provider
        .publish_event(services[0], 32769, vec![2].into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(erx.recv_timeout(WAIT).unwrap().as_slice(), [2]);
    consumer.stop_watch_service(&watches[0]).unwrap();
    assert!(consumer.subscribe(&fresh, 32770, |_| {}, |_| {}).is_err());
    provider.stop_offer_service(services[0]).unwrap();
    provider.offer_service(services[0]).unwrap();
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    consumer.stop_watch_service(&watches[1]).unwrap();
    let (fail_tx, fail_rx) = std::sync::mpsc::channel();
    consumer
        .watch_service(services[0].into(), move |state| {
            fail_tx.send(state).unwrap()
        })
        .unwrap();
    let ServiceAvailability::Available(disconnected_token) = fail_rx.recv_timeout(WAIT).unwrap()
    else {
        panic!("expected available")
    };
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    assert!(matches!(
        fail_rx.recv_timeout(WAIT).unwrap(),
        ServiceAvailability::Failed(Error {
            code: ErrorCode::Disconnected,
            ..
        })
    ));
    assert!(
        consumer
            .subscribe(&disconnected_token, 32770, |_| {}, |_| {})
            .is_err()
    );
    consumer.shutdown_blocking().unwrap();
    let _ = provider.shutdown_blocking();
}

#[test]
fn application_pending_subscriptions_do_not_block_discovery_and_late_handles_are_released() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let path = unique_path("sx-watch-fake", "sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (released_tx, released_rx) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::UnixListener::from_std(listener).unwrap();
                let (mut control, _) = listener.accept().await.unwrap();
                let first: Frame<Request> =
                    read_message_async(&mut control, MAX_FRAME).await.unwrap();
                let session = Session {
                    boot: 2,
                    id: 1,
                    generation: 1,
                };
                write_message_async(
                    &mut control,
                    &ServerMessage::Result {
                        id: first.value.id,
                        result: Ok(Reply::BindRequired {
                            session,
                            credential: "fake".into(),
                        }),
                    },
                    Lane::Control,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                let (mut data, _) = listener.accept().await.unwrap();
                let bind: Frame<Request> = read_message_async(&mut data, MAX_FRAME).await.unwrap();
                write_message_async(
                    &mut data,
                    &ServerMessage::Result {
                        id: bind.value.id,
                        result: Ok(Reply::Accepted),
                    },
                    Lane::Data,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                write_message_async(
                    &mut control,
                    &ServerMessage::Result {
                        id: first.value.id,
                        result: Ok(Reply::Attached {
                            session,
                            e2e_client_ids: Default::default(),
                            local_client_id: 0,
                        }),
                    },
                    Lane::Control,
                    MAX_FRAME,
                )
                .await
                .unwrap();
                let (mut read, write) = control.into_split();
                let writer = Arc::new(tokio::sync::Mutex::new(write));
                let mut tasks = tokio::task::JoinSet::new();
                let mut next = 100u64;
                let mut expected_late = Vec::new();
                let mut released = std::collections::HashSet::new();
                loop {
                    let request: Frame<Request> =
                        read_message_async(&mut read, MAX_FRAME).await.unwrap();
                    let request = request.value;
                    let mut events = Vec::new();
                    let mut delay = false;
                    let close = matches!(request.command, Command::Close);
                    let result = match request.command {
                        Command::Find { service_id, .. } => {
                            next += 1;
                            delay = service_id == 4665;
                            if delay {
                                expected_late.push(next);
                            }
                            Reply::Handle { handle: next }
                        }
                        Command::Use { service } => {
                            next += 1;
                            delay = service.service_id == 4665;
                            if delay {
                                expected_late.push(next);
                            }
                            events.push(Event::Service {
                                service,
                                minor: Some(0),
                                discovered: true,
                                transport_ready: false,
                            });
                            Reply::Handle { handle: next }
                        }
                        Command::AcquireService { .. } => {
                            next += 1;
                            Reply::Handle { handle: next }
                        }
                        Command::SubscribeWithToken { .. } => {
                            next += 1;
                            events.push(Event::Subscription {
                                handle: next,
                                state: SubscriptionState::PendingAck,
                            });
                            Reply::Handle { handle: next }
                        }
                        Command::Release { handle } => {
                            released.insert(handle);
                            Reply::Accepted
                        }
                        _ => Reply::Accepted,
                    };
                    let writer = writer.clone();
                    tasks.spawn(async move {
                        if delay {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                        }
                        let mut writer = writer.lock().await;
                        let _ = write_message_async(
                            &mut *writer,
                            &ServerMessage::Result {
                                id: request.id,
                                result: Ok(result),
                            },
                            Lane::Control,
                            MAX_FRAME,
                        )
                        .await;
                        for event in events {
                            let _ = write_message_async(
                                &mut *writer,
                                &ServerMessage::Event(event),
                                Lane::Control,
                                MAX_FRAME,
                            )
                            .await;
                        }
                    });
                    if close {
                        while tasks.join_next().await.is_some() {}
                        released_tx.send((expected_late, released)).unwrap();
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        drop(data);
                        break;
                    }
                }
            })
    });
    let base = include_str!("../../../../../examples/sdk-example.toml").replace(
        "lo0",
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        },
    );
    let (domain, service) = base.split_once("[[services]]").unwrap();
    let mut config = domain.to_string();
    for n in 0..6 {
        config.push_str("[[services]]");
        config.push_str(
            &service
                .replace("4660", &(4660 + n).to_string())
                .replace("30401", &(35000 + n).to_string()),
        );
    }
    let app = Application::connect_blocking(
        &path,
        "watch-nonblocking",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let (stx, srx) = std::sync::mpsc::channel();
    let (atx, arx) = std::sync::mpsc::channel();
    let mut watches = Vec::new();
    for n in 0..4 {
        let service = ServiceId {
            service_id: 4660 + n,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let callback_app = app.clone();
        let stx = stx.clone();
        let atx = atx.clone();
        let watch = app
            .watch_service(service.into(), move |state| {
                if let ServiceAvailability::Available(token) = state {
                    let stx = stx.clone();
                    callback_app
                        .subscribe(
                            &token,
                            32769,
                            |_| {},
                            move |state| {
                                if matches!(
                                    state,
                                    SubscriptionStatus::State(SubscriptionState::PendingAck)
                                ) {
                                    stx.send(()).unwrap();
                                }
                            },
                        )
                        .unwrap();
                    atx.send(()).unwrap();
                }
            })
            .unwrap();
        watches.push(watch);
    }
    for _ in 0..4 {
        arx.recv_timeout(WAIT).unwrap();
        srx.recv_timeout(WAIT).unwrap();
    }
    let fifth = ServiceId {
        service_id: 4664,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let (atx, arx) = std::sync::mpsc::channel();
    let fifth_watch = app
        .watch_service(fifth.into(), move |state| {
            if let ServiceAvailability::Available(_) = state {
                atx.send(()).unwrap();
            }
        })
        .unwrap();
    arx.recv_timeout(Duration::from_millis(500)).unwrap();
    let stopped = ServiceId {
        service_id: 4665,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let stopped_watch = app
        .watch_service(stopped.into(), |_| panic!("stopped listener must not run"))
        .unwrap();
    app.stop_watch_service(&stopped_watch).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    watches.push(fifth_watch);
    for watch in watches {
        app.stop_watch_service(&watch).unwrap();
    }
    app.shutdown_blocking().unwrap();
    server.join().unwrap();
    let (expected, released) = released_rx.recv().unwrap();
    assert_eq!(expected.len(), 2);
    assert!(expected.into_iter().all(|h| released.contains(&h)));
    let _ = std::fs::remove_file(path);
}

#[test]
fn application_deferred_replies_versions_and_retired_callback_drain() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let sockets: Vec<_> = (0..2)
        .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let base = subset_config(
        include_str!("../../../../../examples/sdk-example.toml"),
        &[1],
        &[32769],
    );
    let mut doc = someipx_config::ConfigDocument::parse("versions", &base).unwrap();
    doc.domains[0].interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
    .into();
    doc.services[0].udp_port = Some(sockets[0].local_addr().unwrap().port());
    let mut second = doc.services[0].clone();
    second.major = 2;
    second.udp_port = Some(sockets[1].local_addr().unwrap().port());
    doc.services.push(second);
    drop(sockets);
    let config = toml::to_string(&doc).unwrap();
    let provider = Application::connect_blocking(
        &d.path,
        "delayed-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &d.path,
        "delayed-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let services = [
        ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
        ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 2,
            minor: 0,
        },
    ];
    for service in services {
        let tx = tx.clone();
        provider
            .register_request_handler(service, 1, move |request| {
                let response = request.defer().unwrap();
                tx.send((request.service.major, response)).unwrap();
            })
            .unwrap();
        provider.offer_service(service).unwrap();
    }
    let first = consumer
        .resolve_service_blocking(services[0].into(), WAIT)
        .unwrap();
    let second = consumer
        .resolve_service_blocking(services[1].into(), WAIT)
        .unwrap();
    let (rtx, rrx) = std::sync::mpsc::channel();
    let completion_gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    for token in [&first, &second] {
        let tx = rtx.clone();
        let completion_gate = completion_gate.clone();
        consumer
            .register_method_result_handler(token, 1, move |r| {
                let block_completion = r.context == 2;
                tx.send(r).unwrap();
                if block_completion {
                    let mut open = completion_gate.0.lock().unwrap();
                    while !*open {
                        open = completion_gate.1.wait(open).unwrap();
                    }
                }
            })
            .unwrap();
    }
    consumer
        .call_with(
            &first,
            1,
            vec![1].into(),
            Duration::from_millis(50),
            1,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    let (major, mut expired) = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(major, 1);
    assert_eq!(
        provider
            .unregister_request_handler(services[0], 1)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    assert!(matches!(
        rrx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::Timeout,
            ..
        })
    ));
    assert_eq!(
        expired
            .respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![1]))
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    consumer
        .call_with(
            &second,
            1,
            vec![2].into(),
            WAIT,
            2,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    let (major, mut response) = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(major, 2);
    // An ordinary business worker owns completion, not a callback thread.
    std::thread::spawn(move || {
        response.respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![22]))
    })
    .join()
    .unwrap()
    .unwrap();
    let result = rrx.recv_timeout(WAIT).unwrap();
    assert_eq!(result.context, 2);
    assert!(
        matches!(result.outcome, RequestOutcome::Response(MethodResponse { payload, .. }) if payload.as_slice()==[22])
    );
    // Receiving the result only observes the callback's send, not its return.
    // Keep it blocked to verify the public nonblocking busy contract first.
    assert_eq!(
        consumer
            .unregister_method_result_handler(&second, 1)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    *completion_gate.0.lock().unwrap() = true;
    completion_gate.1.notify_all();
    let completion_deadline = std::time::Instant::now() + WAIT;
    loop {
        match consumer.unregister_method_result_handler(&second, 1) {
            Ok(()) => break,
            Err(error) if error.code == ErrorCode::Conflict => {
                assert!(
                    std::time::Instant::now() < completion_deadline,
                    "result callback did not finish before the unregister deadline"
                );
                std::thread::yield_now();
            }
            Err(error) => panic!("unexpected result handler unregister error: {error:?}"),
        }
    }
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let worker_gate = gate.clone();
    let (started, ready) = std::sync::mpsc::channel();
    consumer
        .register_method_result_handler(&second, 1, move |_| {
            started.send(()).unwrap();
            let mut open = worker_gate.0.lock().unwrap();
            while !*open {
                open = worker_gate.1.wait(open).unwrap();
            }
        })
        .unwrap();
    consumer
        .call_with(
            &second,
            1,
            vec![3].into(),
            WAIT,
            3,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    let (_, unanswered) = rx.recv_timeout(WAIT).unwrap();
    drop(unanswered);
    ready.recv_timeout(WAIT).unwrap();
    consumer.release_service(&second).unwrap();
    let timed_out = consumer.drain_service_callbacks(&second, Duration::from_millis(10));
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert_eq!(timed_out.unwrap_err().code, ErrorCode::Timeout);
    consumer.drain_service_callbacks(&second, WAIT).unwrap();
    // Draining a dead epoch does not close the application or version 1.
    consumer
        .call_with(&first, 1, vec![4].into(), WAIT, 4, None::<fn(MethodResult)>)
        .unwrap();
    drop(rx.recv_timeout(WAIT).unwrap().1);
    assert!(matches!(
        rrx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(MethodResponse {
            return_code: ReturnCode::NotOk,
            ..
        })
    ));
    provider.shutdown_blocking().unwrap();
    consumer.shutdown_blocking().unwrap();
}

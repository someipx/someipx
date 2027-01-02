#[allow(unused_imports)]
use super::*;

#[test]
fn application_business_api_callbacks_tokens_events_fields_and_cancellation() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let config = include_str!("../../../../../examples/sdk-example.toml")
        .replace("30401", &port.to_string())
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    let provider = Application::connect_blocking(
        &d.path,
        "app-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &d.path,
        "app-consumer",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    provider
        .register_request_handler(service, 1, |request| {
            if request.payload.as_slice() == b"slow" {
                std::thread::sleep(Duration::from_millis(100));
            }
            if request.payload.as_slice() == b"error" {
                MethodResponse::error(crate::ReturnCode::NotOk, request.payload)
            } else if request.payload.as_slice() == b"not-ready" {
                MethodResponse::response(crate::ReturnCode::NotReady, request.payload)
            } else {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            }
        })
        .unwrap();
    let (ff_tx, ff_rx) = std::sync::mpsc::channel();
    provider
        .register_request_handler(service, 4, move |request| {
            ff_tx.send(request.payload).unwrap();
            MethodResponse::response(crate::ReturnCode::Ok, Payload::new())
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
            Some(vec![7].into()),
            Some(Setter::new(|request| {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            })),
        )
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let second = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    assert!(
        consumer
            .call_with(&token, 1, Payload::new(), WAIT, 1, None::<fn(MethodResult)>)
            .is_err()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    for method in [1, 2, 3, 4] {
        let tx = tx.clone();
        consumer
            .register_method_result_handler(&token, method, move |result| {
                assert!(
                    std::thread::current()
                        .name()
                        .unwrap()
                        .starts_with("someipx-cb-ctl-")
                );
                tx.send(result).unwrap();
            })
            .unwrap();
    }
    let tx2 = tx.clone();
    consumer
        .register_method_result_handler(&second, 1, move |r| tx2.send(r).unwrap())
        .unwrap();
    let request = consumer
        .call_with(
            &token,
            1,
            b"hello".to_vec().into(),
            WAIT,
            42,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    let result = rx.recv_timeout(WAIT).unwrap();
    assert_eq!((result.request_id, result.context), (request, 42));
    assert!(
        matches!(result.outcome,RequestOutcome::Response(MethodResponse{payload,..}) if payload.as_slice()==b"hello")
    );
    consumer
        .call_with(
            &token,
            4,
            b"ff".to_vec().into(),
            WAIT,
            43,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Sent
    ));
    assert_eq!(ff_rx.recv_timeout(WAIT).unwrap().as_slice(), b"ff");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for (payload, kind, code) in [
            (
                b"await".as_slice(),
                ResponseKind::Response,
                crate::ReturnCode::Ok,
            ),
            (
                b"not-ready".as_slice(),
                ResponseKind::Response,
                crate::ReturnCode::NotReady,
            ),
            (
                b"error".as_slice(),
                ResponseKind::Error,
                crate::ReturnCode::NotOk,
            ),
        ] {
            let response = consumer
                .call(&token, 1, payload.into(), WAIT)
                .await
                .unwrap();
            assert_eq!(response.kind, kind);
            assert_eq!(response.return_code, code);
            assert_eq!(response.payload.as_slice(), payload);
        }
        consumer
            .post(&token, 4, b"await-ff".as_slice().into(), WAIT)
            .await
            .unwrap();
    });
    assert_eq!(ff_rx.recv_timeout(WAIT).unwrap().as_slice(), b"await-ff");
    {
        use std::future::Future;
        use std::task::{Context, Waker};

        let mut post = Box::pin(consumer.post(&token, 4, b"dropped-ff".as_slice().into(), WAIT));
        if let std::task::Poll::Ready(result) =
            post.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        {
            result.unwrap();
        }
        drop(post);
    }
    assert_eq!(ff_rx.recv_timeout(WAIT).unwrap().as_slice(), b"dropped-ff");
    assert!(
        rx.try_recv().is_err(),
        "awaited calls must not run the registered handler"
    );

    let (etx, erx) = std::sync::mpsc::channel();
    for event in [32769, 32770] {
        let etx = etx.clone();
        consumer
            .subscribe(&token, event, move |event| etx.send(event).unwrap(), |_| {})
            .and_then(|subscription| subscription.wait_active_blocking(WAIT))
            .unwrap();
    }

    assert_eq!(erx.recv_timeout(WAIT).unwrap().payload.as_slice(), &[7]);
    let (second_event_tx, second_event_rx) = std::sync::mpsc::channel();
    consumer
        .subscribe(
            &second,
            32769,
            move |e| second_event_tx.send(e).unwrap(),
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

    provider
        .publish_event(service, 32769, b"event".to_vec().into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(erx.recv_timeout(WAIT).unwrap().payload.as_slice(), b"event");
    assert_eq!(
        second_event_rx
            .recv_timeout(WAIT)
            .unwrap()
            .payload
            .as_slice(),
        b"event"
    );
    assert!(second_event_rx.try_recv().is_err());
    assert!(erx.try_recv().is_err());
    consumer
        .call_with(
            &token,
            3,
            vec![9].into(),
            WAIT,
            44,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Response(_)
    ));
    assert_eq!(erx.recv_timeout(WAIT).unwrap().payload.as_slice(), &[9]);
    consumer
        .call_with(
            &token,
            2,
            Payload::new(),
            WAIT,
            45,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert!(
        matches!(rx.recv_timeout(WAIT).unwrap().outcome,RequestOutcome::Response(MethodResponse{payload,..}) if payload.as_slice()==[9])
    );
    provider
        .publish_field(service, field, vec![11].into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(erx.recv_timeout(WAIT).unwrap().payload.as_slice(), &[11]);
    let before = Instant::now();
    let request = consumer
        .call_with(
            &token,
            1,
            b"slow".to_vec().into(),
            WAIT,
            46,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert!(before.elapsed() < Duration::from_millis(50));
    assert_eq!(
        consumer
            .unregister_method_result_handler(&token, 1)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    consumer.cancel(request).unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Failed(Error {
            code: ErrorCode::Cancelled,
            ..
        })
    ));
    consumer.unsubscribe(&token, 32769).unwrap();
    consumer.unsubscribe(&token, 32770).unwrap();
    consumer.release_service(&token).unwrap();
    assert!(
        consumer
            .call_with(&token, 1, Payload::new(), WAIT, 0, None::<fn(MethodResult)>)
            .is_err()
    );
    provider
        .publish_event(service, 32769, b"survivor".to_vec().into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(
        second_event_rx
            .recv_timeout(WAIT)
            .unwrap()
            .payload
            .as_slice(),
        b"survivor"
    );
    assert!(erx.try_recv().is_err());
    consumer
        .call_with(
            &second,
            1,
            b"other-token".to_vec().into(),
            WAIT,
            47,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap().context, 47);
    consumer
        .call_with(
            &second,
            1,
            b"slow".to_vec().into(),
            WAIT,
            48,
            None::<fn(MethodResult)>,
        )
        .unwrap();
    consumer.shutdown_blocking().unwrap();
    assert!(matches!(
        rx.recv_timeout(WAIT).unwrap().outcome,
        RequestOutcome::Failed(_)
    ));
    provider.stop_offer_service(service).unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn application_slow_callback_has_bounded_admission_and_preserves_every_terminal() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let config = include_str!("../../../../../examples/sdk-example.toml")
        .replace("30401", &port.to_string())
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    let config = subset_config(&config, &[1], &[]);
    let provider = Application::connect_blocking(
        &d.path,
        "budget-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &d.path,
        "budget-consumer",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    provider
        .register_request_handler(service, 1, |request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })
        .unwrap();
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let worker_gate = gate.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    consumer
        .register_method_result_handler(&token, 1, move |result| {
            let (mut guard, ready) = (worker_gate.0.lock().unwrap(), &worker_gate.1);
            while !*guard {
                guard = ready.wait(guard).unwrap();
            }
            drop(guard);
            tx.send(result).unwrap();
        })
        .unwrap();
    let start = Instant::now();
    let mut accepted = std::collections::HashSet::new();
    for context in 0..200 {
        match consumer.call_with(
            &token,
            1,
            Payload::new(),
            WAIT,
            context,
            None::<fn(MethodResult)>,
        ) {
            Ok(request) => {
                accepted.insert(request);
            }
            Err(e) => {
                assert_eq!(e.code, ErrorCode::ResourceExhausted);
                break;
            }
        }
    }
    assert!(!accepted.is_empty() && accepted.len() < 200);
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(
        consumer
            .unregister_method_result_handler(&token, 1)
            .is_err()
    );
    consumer.shutdown_blocking().unwrap();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    let count = accepted.len();
    for _ in 0..count {
        let result = rx.recv_timeout(WAIT).unwrap();
        assert!(accepted.remove(&result.request_id));
    }
    assert!(accepted.is_empty());
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
    provider.shutdown_blocking().unwrap();
}

#[test]
fn application_event_only_offer_and_deadlines() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let config = include_str!("../../../../../examples/sdk-example.toml")
        .replace("30401", &port.to_string())
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    let config = subset_config(&config, &[], &[32769]);
    let provider = Application::connect_blocking(
        &d.path,
        "events-only",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &d.path,
        "events-consumer",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let collaborator = Application::connect_blocking(
        &d.path,
        "event-collaborator",
        Config::from_toml(config).unwrap(),
    )
    .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let start = Instant::now();
    assert!(matches!(
        consumer.resolve_service_blocking(service.into(), Duration::ZERO),
        Err(Error {
            code: ErrorCode::Timeout,
            ..
        })
    ));
    assert!(start.elapsed() < Duration::from_millis(100));
    provider.offer_service(service).unwrap();
    collaborator.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    consumer
        .subscribe(
            &token,
            32769,
            move |event| tx.send(event.payload).unwrap(),
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

    provider
        .publish_event(service, 32769, vec![1].into())
        .and_then(|publication| publication.wait_blocking(WAIT))
        .unwrap();
    assert_eq!(rx.recv_timeout(WAIT).unwrap().as_slice(), [1]);
    assert_eq!(
        collaborator
            .publish_event(service, 32769, vec![2].into())
            .and_then(|publication| publication.wait_blocking(WAIT))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    consumer.unsubscribe(&token, 32769).unwrap();
    consumer.release_service(&token).unwrap();
    provider.stop_offer_service(service).unwrap();
    collaborator.stop_offer_service(service).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    collaborator.shutdown_blocking().unwrap();
}

#[test]
fn application_reports_callback_event_overload_on_reserved_control_capacity() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let config = include_str!("../../../../../examples/sdk-example.toml")
        .replace("30401", &port.to_string())
        .replace(
            "lo0",
            if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            },
        );
    let config = subset_config(&config, &[], &[32769]);
    let provider = Application::connect_blocking(
        &d.path,
        "loss-provider",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    let consumer = Application::connect_blocking(
        &d.path,
        "loss-consumer",
        Config::from_toml(config.clone()).unwrap(),
    )
    .unwrap();
    // Inject at the transport boundary so consumer callback saturation cannot
    // backpressure the publisher's Application business lane first.
    let publisher = Client::connect(&d.path, "loss-injector", config).unwrap();
    let key = ServiceKey {
        domain: "local".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let handle = publisher
        .handle(Command::RegisterEvent {
            service: key.clone(),
            event: 32769,
        })
        .unwrap();
    publisher
        .execute(Command::Provide { service: key }, WAIT)
        .unwrap();
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    provider.offer_service(service).unwrap();
    let token = consumer
        .resolve_service_blocking(service.into(), WAIT)
        .unwrap();
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let worker_gate = gate.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    consumer
        .set_data_loss_handler(move |n| tx.send(n).unwrap())
        .unwrap();
    consumer
        .subscribe(
            &token,
            32769,
            move |_| {
                let mut guard = worker_gate.0.lock().unwrap();
                while !*guard {
                    guard = worker_gate.1.wait(guard).unwrap();
                }
            },
            |_| {},
        )
        .and_then(|subscription| subscription.wait_active_blocking(WAIT))
        .unwrap();

    for _ in 0..160 {
        publisher
            .execute(
                Command::Publish {
                    handle,
                    payload: vec![1].into(),
                    wire_prefix: None,
                },
                WAIT,
            )
            .unwrap();
    }
    assert!(rx.recv_timeout(WAIT).unwrap() > 0);
    assert!(!consumer.is_connected());
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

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
        include_str!("../../../../../examples/sdk-example.toml"),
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

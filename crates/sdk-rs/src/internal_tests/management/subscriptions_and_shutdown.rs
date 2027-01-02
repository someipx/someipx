#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn subscription_wait_and_callbacks_agree_for_both_handle_ack_orders() {
    for ack_first in [true, false] {
        let (gate, proceed) = std::sync::mpsc::channel();
        let registry = Arc::new(Mutex::new(Registry::default()));
        let mock = Mock::start(TEST_WAIT, move |peer, request| {
            let reply = registry.lock().execute(&request.command);
            if matches!(request.command, Command::SubscribeWithToken { .. }) {
                let Ok(Reply::Handle { handle }) = reply else {
                    panic!("missing handle")
                };
                let active = ServerMessage::Event(Event::Subscription {
                    handle,
                    state: SubscriptionState::Active,
                });
                if ack_first {
                    peer.write(&active);
                    proceed.recv_timeout(TEST_WAIT).unwrap();
                    respond(peer, request.id, reply);
                } else {
                    respond(peer, request.id, reply);
                    proceed.recv_timeout(TEST_WAIT).unwrap();
                    peer.write(&active);
                }
            } else {
                respond(peer, request.id, reply);
            }
        });
        let token = manual_token(&mock.app);
        let (tx, rx) = std::sync::mpsc::channel();
        let subscription = mock
            .app
            .subscribe(
                &token,
                32769,
                |_| {},
                move |state| {
                    if let SubscriptionStatus::State(state) = state {
                        tx.send(state).unwrap();
                    }
                },
            )
            .unwrap();
        if ack_first {
            eventually(|| {
                mock.app
                    .inner
                    .book
                    .lock()
                    .subscriptions
                    .values()
                    .any(|(owner, state)| *owner == 0 && *state == SubscriptionState::Active)
            });
        } else {
            assert_eq!(
                rx.recv_timeout(TEST_WAIT).unwrap(),
                SubscriptionState::PendingAck
            );
        }
        gate.send(()).unwrap();
        assert_eq!(
            rx.recv_timeout(TEST_WAIT).unwrap(),
            SubscriptionState::Active
        );
        subscription.wait_active_blocking(TEST_WAIT).unwrap();
        assert!(rx.try_recv().is_err());
    }
}

#[test]
fn subscription_workers_start_on_first_valid_subscription() {
    let mut registry = Registry::default();
    let mock = Mock::start(TEST_WAIT, move |peer, request| {
        respond(peer, request.id, registry.execute(&request.command));
    });
    let token = manual_token(&mock.app);
    let before = mock.app.inner.pools.total_threads();
    assert_eq!(mock.app.inner.pools.subscription_threads.worker_count(), 0);
    // An undeclared event must be rejected before starting subscription workers.
    assert_eq!(
        mock.app
            .subscribe(&token, 0x8fff, |_| {}, |_| {})
            .err()
            .unwrap()
            .code,
        ErrorCode::InvalidConfig
    );
    assert_eq!(mock.app.inner.pools.subscription_threads.worker_count(), 0);
    let _first = mock.app.subscribe(&token, 32769, |_| {}, |_| {}).unwrap();
    assert_eq!(
        mock.app.inner.pools.subscription_threads.worker_count(),
        DEFAULT_SUBSCRIPTION_WORKERS
    );
    assert_eq!(
        mock.app.inner.pools.total_threads(),
        before + DEFAULT_SUBSCRIPTION_WORKERS
    );
    let _second = mock.app.subscribe(&token, 32770, |_| {}, |_| {}).unwrap();
    assert_eq!(
        mock.app.inner.pools.total_threads(),
        before + DEFAULT_SUBSCRIPTION_WORKERS
    );
}

#[test]
fn full_control_event_queue_cannot_hide_disconnect_or_repeat_subscription_failure() {
    let state = Arc::new(Mutex::new(Registry::default()));
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        respond(peer, request.id, state.lock().execute(&request.command));
    });
    let token = manual_token(&mock.app);
    let (tx, rx) = std::sync::mpsc::channel();
    let _subscription = mock
        .app
        .subscribe(
            &token,
            32769,
            |_| {},
            move |status| {
                tx.send(status).unwrap();
            },
        )
        .unwrap();
    eventually(|| {
        mock.app
            .inner
            .book
            .lock()
            .event_subscriptions
            .get(&(token.0.local_id, 32769))
            .is_some_and(|handle| *handle != 0)
    });
    let book = mock.app.inner.book.lock();
    let client = mock.app.inner.client();
    let queue = &client.inner.control_events;
    let capacity = queue.tx.max_capacity();
    queue
        .try_send(Event::Subscription {
            handle: u64::MAX,
            state: SubscriptionState::PendingAck,
        })
        .unwrap();
    // The dispatcher has consumed this event and is waiting for Book. Other
    // SDK reactor threads remain available to complete the actual IPC teardown.
    eventually(|| queue.tx.capacity() == capacity);
    for handle in 0..capacity {
        queue
            .try_send(Event::Subscription {
                handle: 10000 + handle as u64,
                state: SubscriptionState::PendingAck,
            })
            .unwrap();
    }
    assert_eq!(queue.tx.capacity(), 0);
    client.inner.fail();
    drop(book);
    loop {
        if matches!(
            rx.recv_timeout(TEST_WAIT).unwrap(),
            SubscriptionStatus::Failed(Error {
                code: ErrorCode::Disconnected,
                ..
            })
        ) {
            break;
        }
    }
    eventually(|| !token.0.alive.load(Ordering::Acquire));
    assert!(
        rx.recv_timeout(Duration::from_millis(40)).is_err(),
        "disconnect notified twice"
    );
    assert!(!mock.app.is_connected());
}

#[test]
fn missing_creation_result_has_a_bounded_recovery_lifetime() {
    let state = Arc::new(Mutex::new(Registry::default()));
    let mock = Mock::start(Duration::from_millis(50), move |peer, request| {
        let result = state.lock().execute(&request.command);
        if !matches!(request.command, Command::RegisterField { .. }) {
            respond(peer, request.id, result);
        }
    });
    assert_eq!(
        register_field(&mock.app).unwrap_err().code,
        ErrorCode::Timeout
    );
    assert!(
        !mock
            .app
            .inner
            .client()
            .inner
            .submit
            .lock()
            .pending
            .is_empty()
    );
    let start = Instant::now();
    let end = start + WAIT + Duration::from_secs(2);
    // Keep the IPC peer responsive: the missing result, not a closed socket,
    // must cause recovery to end this application's uncertain ownership.
    while mock.app.is_connected() {
        assert!(Instant::now() < end, "late creation recovery never stopped");
        // Only RegisterField is intentionally timed out at 50 ms. The liveness
        // probe checks a different property; use the normal test I/O deadline.
        match mock
            .app
            .inner
            .client()
            .execute(Command::Snapshot, TEST_WAIT)
        {
            Ok(_) => {}
            Err(error) => assert_eq!(error.code, ErrorCode::Disconnected),
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(start.elapsed() >= WAIT.saturating_sub(Duration::from_millis(200)));
    eventually(|| mock.app.inner.control_offline());
    assert!(
        mock.app
            .inner
            .client()
            .inner
            .submit
            .lock()
            .pending
            .is_empty()
    );
    let book = mock.app.inner.book.lock();
    assert!(book.subscription_creations.is_empty());
    assert!(book.tokens.is_empty());
}

#[test]
fn rejected_offer_release_keeps_the_original_offer_without_recreating_it() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let mut rejected = false;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let result = if matches!(request.command, Command::Release { .. }) && !rejected {
            rejected = true;
            Err(err(ErrorCode::ResourceExhausted, "offer release rejected"))
        } else {
            state.lock().execute(&request.command)
        };
        respond(peer, request.id, result);
    });
    mock.app.offer_service(service()).unwrap();
    let offer = mock.app.inner.book.lock().offers[&service()];
    assert_eq!(
        mock.app.stop_offer_service(service()).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    mock.app.offer_service(service()).unwrap();
    assert_eq!(mock.app.inner.book.lock().offers[&service()], offer);
    assert_eq!(registry.lock().live.len(), 1);
    mock.app.stop_offer_service(service()).unwrap();
    assert!(registry.lock().live.is_empty());
}

#[test]
fn callback_entering_while_release_waits_keeps_its_context_until_retry() {
    struct CallbackGate(Arc<(Mutex<bool>, Condvar)>);
    impl Drop for CallbackGate {
        fn drop(&mut self) {
            *self.0.0.lock() = true;
            self.0.1.notify_all();
        }
    }
    for is_field in [false, true] {
        let registry = Arc::new(Mutex::new(Registry::default()));
        let state = registry.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let gate = CallbackGate(Arc::new((Mutex::new(false), Condvar::new())));
        let callback_gate = gate.0.clone();
        let method = if is_field { 3 } else { 1 };
        let mut injected = false;
        let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
            if matches!(request.command, Command::Release { .. }) && !injected {
                injected = true;
                peer.write(&ServerMessage::Event(Event::Invocation {
                    timing_ns: None,
                    context: Box::default(),
                    token: 99,
                    service: ServiceKey {
                        domain: "local".into(),
                        service_id: 4660,
                        instance_id: 1,
                        major: 1,
                    },
                    method,
                    payload: vec![7].into(),
                    fire_and_forget: false,
                    wire_prefix: None,
                }));
                entered_rx.recv_timeout(TEST_WAIT).unwrap();
            }
            respond(peer, request.id, state.lock().execute(&request.command));
        });
        let callback = move |request: ApplicationRequest| {
            entered_tx.send(()).unwrap();
            let mut ready = callback_gate.0.lock();
            while !*ready {
                callback_gate.1.wait(&mut ready);
            }
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        };
        if is_field {
            mock.app
                .register_field(
                    service(),
                    field(),
                    Some(vec![42].into()),
                    Some(Setter::new(callback)),
                )
                .unwrap();
        } else {
            mock.app
                .register_request_handler(service(), 1, callback)
                .unwrap();
        }
        // The daemon routes requests only to an offered service.
        mock.app.offer_service(service()).unwrap();
        let result = if is_field {
            mock.app.unregister_field(service(), field())
        } else {
            mock.app.unregister_request_handler(service(), 1)
        };
        assert_eq!(result.unwrap_err().code, ErrorCode::Conflict);
        drop(gate);
        eventually(|| {
            let book = mock.app.inner.book.lock();
            if is_field {
                Arc::strong_count(&book.requests[&(service(), method)].1) == 1
            } else {
                Arc::strong_count(&book.request_handlers[&(service(), Method::Exact(method))]) == 1
            }
        });
        if is_field {
            mock.app.unregister_field(service(), field()).unwrap();
        } else {
            mock.app.unregister_request_handler(service(), 1).unwrap();
        }
        mock.app.stop_offer_service(service()).unwrap();
        assert!(registry.lock().live.is_empty());
    }
}
#[test]
fn public_provider_operations_reject_reserved_ids_before_submitting_commands() {
    let mock = Mock::start(TEST_WAIT, |_, request| {
        panic!("reserved ID reached daemon: {:?}", request.command)
    });
    for method in [0, 0x7fff, 0x8000, 0xffff] {
        assert_eq!(
            mock.app
                .register_request_handler(service(), Method::Exact(method), |_| {
                    MethodResponse::response(crate::ReturnCode::Ok, Payload::new())
                })
                .unwrap_err()
                .code,
            ErrorCode::InvalidConfig
        );
        let accessors = FieldAccessors {
            getter: Some(method),
            setter: None,
            notifier: None,
        };
        assert_eq!(
            mock.app
                .register_field(service(), accessors, Some(vec![42].into()), None)
                .unwrap_err()
                .code,
            ErrorCode::InvalidConfig
        );
        assert_eq!(
            mock.app
                .publish_field(service(), accessors, vec![43].into())
                .err()
                .unwrap()
                .code,
            ErrorCode::InvalidConfig
        );
    }
    for event in [0, 0x7fff, 0x8000, 0xffff] {
        assert_eq!(
            mock.app
                .publish_event(service(), event, Payload::new())
                .err()
                .unwrap()
                .code,
            ErrorCode::InvalidConfig
        );
        assert_eq!(
            mock.app
                .register_field(
                    service(),
                    FieldAccessors {
                        getter: None,
                        setter: None,
                        notifier: Some(event)
                    },
                    Some(vec![42].into()),
                    None
                )
                .unwrap_err()
                .code,
            ErrorCode::InvalidConfig
        );
    }
    assert!(validate_method_id(1).is_ok());
    assert!(validate_method_id(0x7ffe).is_ok());
    assert!(validate_event_id(0x8001).is_ok());
    assert!(validate_event_id(0xfffe).is_ok());
}

#[test]
fn earlier_method_deadlines_wake_the_timer_and_late_results_never_replay() {
    use std::sync::mpsc;
    let (received, calls) = mpsc::channel();
    let mut first = None;
    let mock = Mock::start(Duration::from_millis(100), move |peer, request| {
        match request.command {
            Command::CallWithToken { .. } => {
                first.get_or_insert(request.id);
                received.send(request.id).unwrap();
            }
            Command::Cancel {
                operation,
                deadline_elapsed: true,
            } => {
                // The timeout wins. Both a late success and the cancellation
                // acknowledgement must leave the older operation alone.
                respond(peer, operation, Ok(Reply::Accepted));
                respond(peer, request.id, Ok(Reply::Accepted));
                respond(peer, first.unwrap(), Ok(Reply::Accepted));
            }
            _ => panic!("unexpected request"),
        }
    });
    let (send, results) = mpsc::channel();
    let submit = |wait| {
        let send = send.clone();
        mock.app
            .inner
            .client()
            .submit_method(
                Command::CallWithToken {
                    handle: 1,
                    method: 1,
                    payload: Payload::new(),
                    timeout_ms: 5000,
                    wire_prefix: None,
                },
                Instant::now() + wait,
                None,
                Box::new(move |id, result| send.send((id, result)).unwrap()),
            )
            .unwrap()
    };
    let long = submit(Duration::from_secs(5));
    assert_eq!(calls.recv_timeout(TEST_WAIT).unwrap(), long);
    let short = submit(Duration::from_millis(80));
    assert_eq!(calls.recv_timeout(TEST_WAIT).unwrap(), short);
    let (id, result) = results.recv_timeout(TEST_WAIT).unwrap();
    assert_eq!(id, short);
    assert_eq!(result.unwrap_err().code, ErrorCode::Timeout);
    let (id, result) = results.recv_timeout(TEST_WAIT).unwrap();
    assert_eq!(id, long);
    assert!(matches!(result, Ok(Reply::Accepted)));
    assert_eq!(
        mock.app.cancel(short).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    drop(mock);
    assert!(results.try_recv().is_err());
}

#[test]
fn shutdown_is_idempotent_and_does_not_wait_for_active_callback() {
    let mock = Mock::start(TEST_WAIT, |_, _| {});
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let business = &mock.app.inner.pools.business;
    business.enqueue(1, business.reserve(1).unwrap(), move || {
        let _ = started_tx.send(());
        let _ = release_rx.recv();
    });
    started_rx.recv_timeout(TEST_WAIT).unwrap();

    let begin = Instant::now();
    mock.app.shutdown_blocking().unwrap();
    assert!(begin.elapsed() < Duration::from_millis(500));
    // Repeated blocking and async shutdown calls are strictly idempotent.
    mock.app.shutdown_blocking().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(mock.app.shutdown()).unwrap();

    let _ = release_tx.send(());
    drop(mock);
}

#[test]
fn concurrent_async_and_blocking_shutdown_are_idempotent() {
    let mock = Mock::start(TEST_WAIT, |_, _| {});
    let barrier = std::sync::Barrier::new(6);
    std::thread::scope(|scope| {
        for i in 0..6 {
            let app = mock.app.clone();
            let start = &barrier;
            scope.spawn(move || {
                if i % 2 == 0 {
                    start.wait();
                    app.shutdown_blocking().unwrap();
                } else {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    start.wait();
                    rt.block_on(app.shutdown()).unwrap();
                }
            });
        }
    });
    assert!(mock.app.inner.pools.io.handle().is_err());
}

#[test]
fn shutdown_timeout_after_closed_still_signals_workers_on_completion() {
    let mock = Mock::start(Duration::from_millis(500), |_, _| {});
    // Hold shutdown between claiming the close and sending the Close command.
    let config = mock.app.inner.config.lock();
    let app = mock.app.clone();
    let waiter = std::thread::spawn(move || app.shutdown_blocking());
    eventually(|| mock.app.inner.closed.load(Ordering::Acquire));
    assert_eq!(waiter.join().unwrap().unwrap_err().code, ErrorCode::Timeout);
    drop(config);
    mock.app.shutdown_blocking().unwrap();
    eventually(|| mock.app.inner.pools.io.handle().is_err());
    assert!(*mock.app.inner.shutdown_tx.borrow());
}

#[test]
fn pending_offer_admits_requests_before_provide_reply_and_rolls_back_on_error() {
    let mut book = Book::default();
    let handler: RequestHandler = Arc::new(|_, _| {});
    book.requests.insert((service(), 25), (1, handler.clone()));

    let pending = book.begin_pending_offer(service());
    assert_eq!(book.admitted_offer_generation(service()), Some(pending));
    assert!(book.request_still_admitted(service(), 25, pending, &handler));
    assert!(!book.local_offers.contains_key(&service()));

    let committed = book.open_local_offer(service());
    assert_eq!(committed, pending);
    assert!(book.pending_offers.is_empty());
    assert!(book.request_still_admitted(service(), 25, pending, &handler));

    book.local_offers.remove(&service());
    assert!(!book.request_still_admitted(service(), 25, pending, &handler));

    let failed = book.begin_pending_offer(service());
    assert_ne!(failed, pending);
    assert!(book.request_still_admitted(service(), 25, failed, &handler));
    book.cancel_pending_offer(service(), failed);
    assert_eq!(book.admitted_offer_generation(service()), None);
    assert!(!book.request_still_admitted(service(), 25, failed, &handler));
}

#[test]
fn retired_subscription_handles_clear_on_disconnect_so_restarted_daemon_delivers() {
    let reused_handle = 5u64;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let reply = match request.command {
            Command::AcquireService { .. } => Ok(Reply::Handle { handle: 4 }),
            Command::SubscribeWithToken { .. } => Ok(Reply::Handle {
                handle: reused_handle,
            }),
            Command::Release { .. } => Ok(Reply::Accepted),
            _ => Ok(Reply::Accepted),
        };
        respond(peer, request.id, reply);
    });
    // Simulate a subscription handle retired during a previous daemon boot,
    // followed by finish_disconnect clearing boot-scoped tombstones.
    let old_client = mock.app.inner.client();
    mock.app
        .inner
        .book
        .lock()
        .retired_subscriptions
        .push_back(reused_handle);
    assert!(
        mock.app
            .inner
            .book
            .lock()
            .retired_subscriptions
            .contains(&reused_handle)
    );
    // Verify `finish_disconnect` clears `retired_subscriptions` on another short-lived mock.
    let disconnect_mock = Mock::start(Duration::from_millis(500), |peer, request| {
        respond(peer, request.id, Ok(Reply::Handle { handle: 5 }));
    });
    disconnect_mock
        .app
        .inner
        .book
        .lock()
        .retired_subscriptions
        .push_back(reused_handle);
    let dc_client = disconnect_mock.app.inner.client();
    disconnect_mock
        .app
        .inner
        .finish_disconnect(&dc_client, err(ErrorCode::Disconnected, "daemon restart"));
    assert!(
        disconnect_mock
            .app
            .inner
            .book
            .lock()
            .retired_subscriptions
            .is_empty()
    );

    // Also verify live subscription assignment scrubs any matching retired entry
    // and delivers centralized notifications on `reused_handle`.
    let token = manual_token(&mock.app);
    let (tx, rx) = std::sync::mpsc::channel();
    let _sub = mock
        .app
        .subscribe(
            &token,
            32769,
            move |note| {
                let _ = tx.send(note.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    eventually(|| {
        mock.app
            .inner
            .book
            .lock()
            .subscriptions
            .contains_key(&reused_handle)
    });
    mock.app.inner.dispatch(
        &old_client.inner,
        Event::Notification {
            service: key(service(), &mock.app.inner.interfaces[&service()]),
            event: 32769,
            payload: b"after-restart".as_slice().into(),
            subscription: Some(reused_handle),
            wire_prefix: None,
        },
    );
    assert_eq!(rx.recv_timeout(TEST_WAIT).unwrap(), b"after-restart");
}

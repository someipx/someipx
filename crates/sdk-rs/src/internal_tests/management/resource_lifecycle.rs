#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn rejected_field_release_keeps_registration_and_setter_for_retry() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let mut rejected = false;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let result = if matches!(request.command, Command::Release { .. }) && !rejected {
            rejected = true;
            Err(err(
                ErrorCode::ResourceExhausted,
                "controlled release rejection",
            ))
        } else {
            state.lock().execute(&request.command)
        };
        respond(peer, request.id, result);
    });
    register_field(&mock.app).unwrap();
    assert_eq!(
        mock.app
            .unregister_field(service(), field())
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    let book = mock.app.inner.book.lock();
    assert!(book.fields.contains(service(), field()));
    assert!(book.fields.setter_handler(service(), 3).is_some());
    assert!(!book.requests.contains_key(&(service(), 3)));
    drop(book);
    assert_eq!(
        register_field(&mock.app).unwrap_err().code,
        ErrorCode::Conflict
    );
    mock.app.unregister_field(service(), field()).unwrap();
    register_field(&mock.app).unwrap();
    mock.app.unregister_field(service(), field()).unwrap();
    assert!(registry.lock().live.is_empty());
}

#[test]
fn rejected_stop_offer_keeps_offer_and_failed_publication_for_retry() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let mut rejected = false;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let mut state = state.lock();
        let reject = matches!(&request.command, Command::Release {handle} if state.live.get(handle).is_some_and(|kind| kind.starts_with("event-")))
            && !rejected;
        let result = if reject {
            rejected = true;
            Err(err(
                ErrorCode::ResourceExhausted,
                "publication release rejected",
            ))
        } else {
            state.execute(&request.command)
        };
        respond(peer, request.id, result);
    });
    mock.app.offer_service(service()).unwrap();
    mock.app
        .publish_event(service(), 32769, vec![7].into())
        .unwrap()
        .wait_blocking(TEST_WAIT)
        .unwrap();
    assert_eq!(
        mock.app.stop_offer_service(service()).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    assert!(mock.app.inner.book.lock().offers.contains_key(&service()));
    assert!(
        mock.app
            .inner
            .book
            .lock()
            .publications
            .contains_key(&(service(), 32769))
    );
    mock.app.stop_offer_service(service()).unwrap();
    assert!(registry.lock().live.is_empty());
    mock.app.offer_service(service()).unwrap();
    mock.app.stop_offer_service(service()).unwrap();
}

#[test]
fn partial_any_handler_release_retries_only_remaining_methods() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let mut rejected = false;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let mut state = state.lock();
        let reject = matches!(&request.command, Command::Release {handle} if state.live.get(handle).is_some_and(|kind| kind == "method-4"))
            && !rejected;
        let result = if reject {
            rejected = true;
            Err(err(
                ErrorCode::ResourceExhausted,
                "one method release rejected",
            ))
        } else {
            state.execute(&request.command)
        };
        respond(peer, request.id, result);
    });
    mock.app
        .register_request_handler(service(), Method::Any, |request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })
        .unwrap();
    assert_eq!(
        mock.app
            .unregister_request_handler(service(), Method::Any)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    let book = mock.app.inner.book.lock();
    assert!(
        book.request_handlers
            .contains_key(&(service(), Method::Any))
    );
    assert!(!book.requests.contains_key(&(service(), 1)));
    assert!(book.requests.contains_key(&(service(), 4)));
    drop(book);
    mock.app
        .unregister_request_handler(service(), Method::Any)
        .unwrap();
    let state = registry.lock();
    assert!(state.live.is_empty());
    assert_eq!(
        state.releases.len(),
        2,
        "successful method is not released again"
    );
}

#[derive(Clone, Copy)]
enum Creation {
    Field,
    Method,
    Offer,
    Event,
}
fn create(app: &Application, creation: Creation) -> Result<(), Error> {
    match creation {
        Creation::Field => register_field(app),
        Creation::Method => app.register_request_handler(service(), 1, |request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        }),
        Creation::Offer => app.offer_service(service()),
        Creation::Event => app
            .publish_event(service(), 32769, vec![7].into())?
            .wait_blocking(TEST_WAIT),
    }
}
fn matches_creation(command: &Command, creation: Creation) -> bool {
    matches!(
        (command, creation),
        (Command::RegisterField { .. }, Creation::Field)
            | (Command::RegisterMethod { .. }, Creation::Method)
            | (Command::Provide { .. }, Creation::Offer)
            | (Command::RegisterEvent { .. }, Creation::Event)
    )
}
#[test]
fn late_management_handles_are_reclaimed_after_all_creation_deadlines() {
    for creation in [
        Creation::Field,
        Creation::Method,
        Creation::Offer,
        Creation::Event,
    ] {
        let registry = Arc::new(Mutex::new(Registry::default()));
        let state = registry.clone();
        let mut delayed = false;
        let mut rejected_cleanup = false;
        let (resume, after_timeout) = std::sync::mpsc::channel();
        let mock = Mock::start(Duration::from_millis(80), move |peer, request| {
            let result = if matches!(request.command, Command::Release { .. }) && !rejected_cleanup
            {
                rejected_cleanup = true;
                Err(err(
                    ErrorCode::ResourceExhausted,
                    "temporary cleanup pressure",
                ))
            } else {
                state.lock().execute(&request.command)
            };
            if matches_creation(&request.command, creation) && !delayed {
                delayed = true;
                // Return the handle only after the caller has observed its timeout;
                // a fixed sleep can race with a busy SDK event loop.
                after_timeout.recv_timeout(TEST_WAIT).unwrap();
            }
            respond(peer, request.id, result);
        });
        if matches!(creation, Creation::Event) {
            mock.app.offer_service(service()).unwrap();
        }
        assert_eq!(
            create(&mock.app, creation).unwrap_err().code,
            ErrorCode::Timeout
        );
        resume.send(()).unwrap();
        let retained_offer = usize::from(matches!(creation, Creation::Event));
        eventually(|| registry.lock().next > retained_offer as u64);
        eventually(|| registry.lock().live.len() == retained_offer);
        assert!(mock.app.is_connected());
        create(&mock.app, creation).unwrap();
        assert_eq!(registry.lock().live.len(), retained_offer + 1);
        match creation {
            Creation::Field => mock.app.unregister_field(service(), field()).unwrap(),
            Creation::Method => mock.app.unregister_request_handler(service(), 1).unwrap(),
            Creation::Offer | Creation::Event => mock.app.stop_offer_service(service()).unwrap(),
        }
        assert!(registry.lock().live.is_empty());
    }
}

#[test]
fn late_old_offer_result_cannot_release_a_new_offer() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let mut old = None;
    let mock = Mock::start(Duration::from_millis(80), move |peer, request| {
        let result = state.lock().execute(&request.command);
        if matches!(request.command, Command::Provide { .. }) {
            if old.is_none() {
                old = Some((request.id, result));
                return;
            }
            respond(peer, request.id, result);
            let (id, result) = old.take().unwrap();
            respond(peer, id, result);
        } else {
            respond(peer, request.id, result);
        }
    });
    assert_eq!(
        mock.app.offer_service(service()).unwrap_err().code,
        ErrorCode::Timeout
    );
    mock.app.offer_service(service()).unwrap();
    eventually(|| registry.lock().live.len() == 1);
    let handle = mock.app.inner.book.lock().offers[&service()].handle;
    assert!(registry.lock().live.contains_key(&handle));
    mock.app.stop_offer_service(service()).unwrap();
    assert!(registry.lock().live.is_empty());
}

#[test]
fn timed_out_release_can_finish_then_retry_confirms_already_released() {
    let registry = Arc::new(Mutex::new(Registry::default()));
    let state = registry.clone();
    let (allow_reply_tx, allow_reply_rx) = std::sync::mpsc::channel::<()>();
    let (reply_sent_tx, reply_sent_rx) = std::sync::mpsc::channel::<()>();
    let mut delayed = false;
    let mock = Mock::start(Duration::from_millis(200), move |peer, request| {
        let result = state.lock().execute(&request.command);
        let was_delayed = if matches!(request.command, Command::Release { .. }) && !delayed {
            delayed = true;
            let _ = allow_reply_rx.recv_timeout(Duration::from_secs(5));
            true
        } else {
            false
        };
        respond(peer, request.id, result);
        if was_delayed {
            let _ = reply_sent_tx.send(());
        }
    });
    register_field(&mock.app).unwrap();
    assert_eq!(
        mock.app
            .unregister_field(service(), field())
            .unwrap_err()
            .code,
        ErrorCode::Timeout
    );
    assert!(
        mock.app
            .inner
            .book
            .lock()
            .fields
            .contains(service(), field())
    );
    let _ = allow_reply_tx.send(());
    reply_sent_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("delayed release reply must complete");
    mock.app.unregister_field(service(), field()).unwrap();
    register_field(&mock.app).unwrap();
    mock.app.unregister_field(service(), field()).unwrap();
}

#[test]
fn rejected_service_release_closes_local_access_first_and_retries_daemon_handle() {
    let state = Arc::new(Mutex::new(Registry::default()));
    let registry = state.clone();
    let mut rejected = false;
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        let result = if matches!(request.command, Command::Release { .. }) && !rejected {
            rejected = true;
            Err(err(ErrorCode::ResourceExhausted, "token release rejected"))
        } else {
            state.lock().execute(&request.command)
        };
        respond(peer, request.id, result);
    });
    let token = manual_token(&mock.app);
    mock.app
        .register_method_result_handler(&token, 1, |_| {})
        .unwrap();
    assert_eq!(
        mock.app.release_service(&token).unwrap_err().code,
        ErrorCode::ResourceExhausted
    );
    // Local use stops immediately even if the daemon release is rejected; retrying
    // finishes releasing the daemon handle.
    assert!(!token.0.alive.load(Ordering::Acquire));
    assert!(mock.app.inner.book.lock().results.is_empty());
    assert!(!registry.lock().live.is_empty());
    mock.app.release_service(&token).unwrap();
    assert!(!token.0.alive.load(Ordering::Acquire));
    assert!(mock.app.inner.book.lock().results.is_empty());
    assert!(registry.lock().live.is_empty());
    // Duplicate release after confirmation is a harmless no-op.
    mock.app.release_service(&token).unwrap();
}

#[test]
fn unrecoverable_orphan_cleanup_disconnects_only_its_application_and_notifies_subscriptions() {
    let state = Arc::new(Mutex::new(Registry::default()));
    let mock = Mock::start(Duration::from_millis(80), move |peer, request| {
        let result = if matches!(request.command, Command::Release { .. }) {
            Err(err(ErrorCode::Internal, "cleanup cannot complete"))
        } else {
            state.lock().execute(&request.command)
        };
        if matches!(request.command, Command::RegisterField { .. }) {
            std::thread::sleep(Duration::from_millis(180));
        }
        respond(peer, request.id, result);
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
    let other_state = Arc::new(Mutex::new(Registry::default()));
    let other = Mock::start(Duration::from_millis(500), move |peer, request| {
        respond(
            peer,
            request.id,
            other_state.lock().execute(&request.command),
        )
    });
    assert_eq!(
        register_field(&mock.app).unwrap_err().code,
        ErrorCode::Timeout
    );
    eventually(|| !mock.app.is_connected());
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
    assert!(!token.0.alive.load(Ordering::Acquire));
    register_field(&other.app).unwrap();
    other.app.unregister_field(service(), field()).unwrap();
    assert!(other.app.is_connected());
}

#[test]
fn late_failure_cannot_remove_a_replacement_watch() {
    let mock = Mock::start(TEST_WAIT, |peer, request| {
        let reply = match request.command {
            Command::Find { .. } | Command::Use { .. } => Reply::Handle { handle: request.id },
            _ => Reply::Accepted,
        };
        respond(peer, request.id, Ok(reply));
    });
    let inner = &mock.app.inner;
    let serial = || inner.discovery.lock().lanes[&service()].serial;
    let first = mock.app.watch_service(service().into(), |_| {}).unwrap();
    let retired = serial();
    mock.app.stop_watch_service(&first).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let replacement = mock
        .app
        .watch_service(service().into(), move |notice| {
            let _ = tx.send(notice);
        })
        .unwrap();
    {
        let mut discovery = inner.discovery.lock();
        inner.discovery_changed_locked(
            &mut discovery,
            service(),
            retired,
            discovery::DiscoveryNotice::Failed(err(ErrorCode::Unavailable, "retired watch")),
        );
    }
    {
        let current_serial = serial();
        let mut discovery = inner.discovery.lock();
        inner.discovery_changed_locked(
            &mut discovery,
            service(),
            current_serial,
            discovery::DiscoveryNotice::Unavailable(service()),
        );
    }
    assert!(
        matches!(rx.recv_timeout(TEST_WAIT).unwrap(), ServiceAvailability::Unavailable(id) if id == service())
    );
    mock.app.stop_watch_service(&replacement).unwrap();
}

#[test]
fn overloaded_discovery_callback_releases_registry_before_disconnect() {
    // The callback pools are shared by all apps; saturate only a child process.
    const CHILD: &str = "SX_TEST_DISCOVERY_LOG_OVERLOAD";
    if std::env::var_os(CHILD).is_none() {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine::application::management_tests::overloaded_discovery_callback_releases_registry_before_disconnect"])
            .env(CHILD, "1").status().unwrap().success());
        return;
    }
    let mock = Mock::start(TEST_WAIT, |_, _| {});
    let permits = mock
        .app
        .inner
        .pools
        .discovery
        .incoming_slots
        .clone()
        .try_acquire_many_owned(CALLBACK_SLOTS as u32)
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    mock.app
        .set_data_loss_handler(move |n| tx.send(n).unwrap())
        .unwrap();
    let inner = mock.app.inner.clone();
    std::thread::spawn(move || {
        let _registry = inner.discovery.lock();
        inner.deliver_availability(
            Arc::new(|_| panic!("queue should reject this notice")),
            Arc::new(AtomicBool::new(true)),
            ServiceAvailability::Unavailable(service()),
        );
    });
    if rx.recv_timeout(TEST_WAIT) != Ok(1) {
        // The defective path deadlocks under the registry lock, including in Mock::drop.
        eprintln!("discovery overflow did not finish disconnecting");
        std::process::exit(1);
    }
    assert!(!mock.app.is_connected());
    drop(permits);
}

#[test]
fn gap_failure_uses_the_same_disconnect_path_and_retires_subscription_identity_once() {
    let state = Arc::new(Mutex::new(Registry::default()));
    let mock = Mock::start(Duration::from_millis(500), move |peer, request| {
        respond(peer, request.id, state.lock().execute(&request.command))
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
    let (loss_tx, loss_rx) = std::sync::mpsc::channel();
    let observed_app = mock.app.clone();
    let observed_token = token.clone();
    mock.app
        .set_data_loss_handler(move |dropped| {
            loss_tx
                .send((
                    dropped,
                    observed_app.is_connected(),
                    observed_token.0.alive.load(Ordering::Acquire),
                ))
                .unwrap();
        })
        .unwrap();
    mock.app
        .inner
        .dispatch(&mock.app.inner.client().inner, Event::Gap { dropped: 7 });
    assert!(!mock.app.is_connected());
    assert!(
        !token.0.alive.load(Ordering::Acquire),
        "Gap must retire cached tokens, not only set Application.closed"
    );
    assert_eq!(loss_rx.recv_timeout(TEST_WAIT).unwrap(), (7, false, false));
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
    assert!(mock.app.inner.book.lock().tokens.is_empty());
    assert!(mock.app.inner.book.lock().subscription_creations.is_empty());
    mock.app
        .inner
        .dispatch(&mock.app.inner.client().inner, Event::Gap { dropped: 8 });
    assert!(loss_rx.try_recv().is_err());
    assert!(
        !rx.try_iter()
            .any(|status| matches!(status, SubscriptionStatus::Failed(_)))
    );
}

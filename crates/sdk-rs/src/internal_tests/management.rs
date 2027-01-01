use super::*;
use crate::engine::test_support::Peer;
use someipx_ipc::{Request, ServerMessage, Session};
use std::{collections::HashMap, os::unix::net::UnixListener};

const TEST_WAIT: Duration = Duration::from_secs(3);

fn service() -> ServiceId {
    ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}
fn field() -> FieldAccessors {
    FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    }
}
fn register_field(app: &Application) -> Result<(), Error> {
    app.register_field(
        service(),
        field(),
        Some(vec![42].into()),
        Some(Setter::new(|request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })),
    )
}
fn respond(peer: &mut Peer, id: u64, result: Result<Reply, Error>) {
    peer.write(&ServerMessage::Result {
        id,
        result: result.map_err(|e| e.to_ipc()),
    });
}
struct Mock {
    app: Application,
    path: PathBuf,
    join: Option<std::thread::JoinHandle<()>>,
}
impl Mock {
    fn start(
        timeout: Duration,
        mut action: impl FnMut(&mut Peer, Request) + Send + 'static,
    ) -> Self {
        static IDS: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "sx-management-{}-{}.sock",
            std::process::id(),
            IDS.fetch_add(1, Ordering::Relaxed)
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
        let join = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 2,
                    generation: 3,
                },
            );
            while let Ok(request) = peer.read() {
                if matches!(
                    request.command,
                    Command::Close | Command::RequireServiceTokens
                ) {
                    let close = matches!(request.command, Command::Close);
                    respond(&mut peer, request.id, Ok(Reply::Accepted));
                    if close {
                        break;
                    }
                } else {
                    action(&mut peer, request);
                }
            }
        });
        ready_rx.recv_timeout(TEST_WAIT).unwrap();
        let config = Config::from_toml(include_str!("../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(timeout)
            .unwrap();
        let app = Application::connect_blocking(&path, "management-test", config).unwrap();
        Self {
            app,
            path,
            join: Some(join),
        }
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.app.shutdown_blocking();
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
        std::fs::remove_file(&self.path).unwrap();
    }
}
#[derive(Default)]
struct Registry {
    next: u64,
    live: HashMap<u64, String>,
    releases: Vec<u64>,
}
impl Registry {
    fn execute(&mut self, command: &Command) -> Result<Reply, Error> {
        let kind = match command {
            Command::RegisterField { .. } => Some("field".to_owned()),
            Command::RegisterMethod { method, .. } => Some(format!("method-{method}")),
            Command::RegisterEvent { event, .. } => Some(format!("event-{event}")),
            Command::Provide { .. } => Some("offer".to_owned()),
            Command::AcquireService { .. } => Some("token".to_owned()),
            Command::SubscribeWithToken { .. } => Some("subscription".to_owned()),
            _ => None,
        };
        if let Some(kind) = kind {
            if kind != "offer" && self.live.values().any(|existing| *existing == kind) {
                return Err(err(ErrorCode::Conflict, "resource still owned"));
            }
            self.next += 1;
            self.live.insert(self.next, kind);
            return Ok(Reply::Handle { handle: self.next });
        }
        if let Command::Release { handle } = command {
            self.releases.push(*handle);
            if self.live.remove(handle).is_none() {
                return Err(err(ErrorCode::AlreadyReleased, "resource already removed"));
            }
        }
        Ok(Reply::Accepted)
    }
}
fn eventually(mut condition: impl FnMut() -> bool) {
    let end = Instant::now() + TEST_WAIT;
    while !condition() {
        assert!(Instant::now() < end, "condition did not become true");
        std::thread::sleep(Duration::from_millis(5));
    }
}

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
    assert!(book.fields.contains_key(&(service(), field())));
    assert!(book.requests.contains_key(&(service(), 3)));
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
    let mut delayed = false;
    let mock = Mock::start(Duration::from_millis(80), move |peer, request| {
        let result = state.lock().execute(&request.command);
        if matches!(request.command, Command::Release { .. }) && !delayed {
            delayed = true;
            std::thread::sleep(Duration::from_millis(180));
        }
        respond(peer, request.id, result);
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
            .contains_key(&(service(), field()))
    );
    std::thread::sleep(Duration::from_millis(200));
    mock.app.unregister_field(service(), field()).unwrap();
    register_field(&mock.app).unwrap();
    mock.app.unregister_field(service(), field()).unwrap();
}

fn manual_token(app: &Application) -> ServiceToken {
    let interface = app.interface(service()).unwrap().1;
    let handle = app
        .handle(Command::AcquireService {
            service: key(service(), interface),
            minor: 0,
        })
        .unwrap();
    let local_id = next_token_local_id();
    let token = ServiceToken(Arc::new(Token {
        callbacks: Arc::new(CallbackTracker::default()),
        watched: false,
        owner: app.inner.identity,
        local_id,
        session: app.inner.client().session(),
        handle,
        service: service(),
        interface: service(),
        alive: AtomicBool::new(true),
        daemon_released: AtomicBool::new(false),
    }));
    app.inner.book.lock().tokens.insert(local_id, token.clone());
    token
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
    let serial = || inner.book.lock().watches[&service()].serial;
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
    inner.discovery_changed(
        service(),
        retired,
        discovery::DiscoveryNotice::Failed(err(ErrorCode::Unavailable, "retired watch")),
    );
    inner.discovery_changed(
        service(),
        serial(),
        discovery::DiscoveryNotice::Unavailable(service()),
    );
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

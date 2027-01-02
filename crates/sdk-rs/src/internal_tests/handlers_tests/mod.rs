use super::*;
use crate::engine::Client;
use someipx_ipc::{Reply, Request, RequestContext, RequestOrigin, ServerMessage, Session};
use std::{
    future::Future,
    os::unix::net::UnixListener,
    pin::pin,
    sync::mpsc,
    task::{Context, Poll, Wake, Waker},
};

// A blocking mock IPC peer deliberately avoids running a caller Tokio runtime.
fn peer(acknowledge: bool) -> (Arc<Client>, mpsc::Receiver<Command>, TestServer) {
    peer_commands(acknowledge, 1)
}
struct TestServer {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl TestServer {
    fn join(mut self) -> std::thread::Result<()> {
        let _ = self.stop.take().unwrap().send(());
        self.thread.take().unwrap().join()
    }
}
impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
fn peer_commands(
    acknowledge: bool,
    count: usize,
) -> (Arc<Client>, mpsc::Receiver<Command>, TestServer) {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("sx-handlers-{}-{id}.sock", std::process::id()));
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
        for _ in 0..count {
            let request: Request = stream.read().unwrap();
            let reply = if matches!(request.command, Command::RegisterMethod { .. }) {
                Reply::Handle { handle: request.id }
            } else {
                Reply::Accepted
            };
            tx.send(request.command).unwrap();
            if acknowledge {
                stream.write(&ServerMessage::Result {
                    id: request.id,
                    result: Ok(reply),
                });
            } else {
                // Keep IPC alive past the configured local deadline.
                std::thread::sleep(Duration::from_millis(150));
            }
        }
        let _ = wait.recv();
    });
    let client = Arc::new(Client::connect(&path, "handler-test", "").unwrap());
    std::fs::remove_file(path).unwrap();
    (
        client,
        rx,
        TestServer {
            stop: Some(release),
            thread: Some(server),
        },
    )
}

fn sender(client: Arc<Client>, token: Option<u64>) -> ResponseSender {
    ResponseSender {
        observation: None,
        timing: None,
        target: token.map(|token| ReplyTarget::Centralized { client, token }),
        control_timeout: Duration::from_secs(1),
        _handler: Some(Arc::new(|_, _| {})),
        _budget: None,
        e2e_owner: None,
        field_commit: None,
        reply_protection: None,
    }
}
fn request() -> ApplicationRequest {
    ApplicationRequest {
        e2e: None,
        service: ServiceId {
            service_id: 1,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
        method: 7,
        payload: vec![42].into(),
        context: RequestContext {
            origin: RequestOrigin::Unknown,
            daemon_boot: 1,
            trace_id: 2,
            deadline_unix_ms: 0,
            deadline_local: None,
        },
        response: None,
    }
}
fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWake(std::thread::Thread);
    impl Wake for ThreadWake {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    let end = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Poll::Ready(result) = future.as_mut().poll(&mut context) {
            return result;
        }
        assert!(std::time::Instant::now() < end, "future did not finish");
        std::thread::park_timeout(Duration::from_millis(10));
    }
}
fn assert_reply(
    rx: mpsc::Receiver<Command>,
    code: u8,
    payload: &[u8],
) -> Option<someipx_ipc::SdkReplyFailure> {
    match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
        Command::Reply {
            token,
            message_type,
            return_code,
            payload: actual,
            sdk_failure,
            ..
        } => {
            assert_eq!(token, 9);
            assert_eq!(message_type, 0x80);
            assert_eq!(return_code, code);
            assert_eq!(actual.as_slice(), payload);
            sdk_failure
        }
        command => panic!("unexpected command: {command:?}"),
    }
}

#[test]
fn immediate_and_deferred_callbacks_share_one_reply_capability() {
    let (client, rx, server) = peer(true);
    invoke(
        &|request: ApplicationRequest| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        },
        request(),
        sender(client.clone(), Some(9)),
    );
    assert_reply(rx, 0, &[42]);
    server.join().unwrap();

    let (client, rx, server) = peer(true);
    let (tx, pending) = mpsc::channel();
    invoke(
        &|request: ApplicationRequest| {
            let copy = request.clone();
            tx.send(request.defer().unwrap()).unwrap();
            assert!(copy.defer().is_err());
            // Even a returned immediate result cannot complete a deferred token twice.
            MethodResponse::response(crate::ReturnCode::Ok, vec![99])
        },
        request(),
        sender(client.clone(), Some(9)),
    );
    pending
        .recv()
        .unwrap()
        .respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![61]))
        .unwrap();
    assert_reply(rx, 0, &[61]);
    server.join().unwrap();
}

#[test]
fn unanswered_and_panicking_callbacks_send_not_ok_even_with_escaped_clone() {
    for panic in [false, true] {
        let (client, rx, server) = peer(true);
        let (tx, escaped) = mpsc::channel();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            invoke(
                &|request: ApplicationRequest| {
                    tx.send(request.clone()).unwrap();
                    if panic {
                        panic!("business callback panic");
                    }
                },
                request(),
                sender(client.clone(), Some(9)),
            );
        }));
        assert_eq!(outcome.is_err(), panic);
        let copy = escaped.recv().unwrap();
        assert!(copy.defer().is_err());
        assert_eq!(
            assert_reply(rx, 1, &[]),
            Some(if panic {
                someipx_ipc::SdkReplyFailure::CallbackUnwinding
            } else {
                someipx_ipc::SdkReplyFailure::Unanswered
            })
        );
        server.join().unwrap();
    }
}

#[test]
fn invalid_response_kind_and_codes_preserve_delayed_sender_until_valid_completion() {
    use crate::{ResponseKind, ReturnCode};
    for invalid in [
        MethodResponse::error(ReturnCode::Ok, vec![]),
        MethodResponse::error(ReturnCode::Reserved(0), vec![]),
        MethodResponse::response(ReturnCode::NotReachable, vec![]),
        MethodResponse::error(ReturnCode::Timeout, vec![]),
        MethodResponse::error(ReturnCode::Reserved(5), vec![]),
        MethodResponse::response(ReturnCode::Reserved(6), vec![]),
    ] {
        for asynchronous in [false, true] {
            let (client, rx, server) = peer(true);
            let mut sender = sender(client, Some(9));
            let error = if asynchronous {
                block_on(sender.respond(invalid.clone()))
            } else {
                sender.respond_blocking(invalid.clone())
            }
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidMessage);
            assert!(sender.expects_response());
            assert!(rx.try_recv().is_err());
            let valid = MethodResponse::response(ReturnCode::NotOk, vec![42]);
            assert_eq!(valid.kind, ResponseKind::Response);
            if asynchronous {
                block_on(sender.respond(valid)).unwrap();
            } else {
                sender.respond_blocking(valid).unwrap();
            }
            assert!(!sender.expects_response());
            assert_reply(rx, return_code::NOT_OK, &[42]);
            server.join().unwrap();
        }
        let (client, rx, server) = peer(true);
        sender(client.clone(), Some(9)).submit(invalid);
        assert_reply(rx, return_code::NOT_OK, &[]);
        server.join().unwrap();
    }
}
#[test]
fn rejected_incoming_rr_fails_the_session_if_its_not_ready_reply_cannot_be_queued() {
    use super::super::Inner;
    let (client, commands, server) = peer_commands(true, 0);
    let budget = client.inner.control_budget.clone();
    let reservation = budget
        .clone()
        .try_acquire_many_owned(budget.available_permits() as u32)
        .unwrap();
    let inner = Inner::for_test(client.clone(), Default::default(), Duration::from_secs(1));
    let request = request();
    inner.dispatch(
        &client.inner,
        someipx_ipc::Event::Invocation {
            timing_ns: None,
            context: Box::new(request.context),
            token: 9,
            service: someipx_ipc::ServiceKey {
                domain: "d".into(),
                service_id: 1,
                instance_id: 1,
                major: 1,
            },
            method: 7,
            payload: vec![42].into(),
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(
        client
            .inner
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
    );
    assert!(commands.try_recv().is_err());
    drop(reservation);
    server.join().unwrap();
}
#[test]
fn unanswered_rr_default_reply_uses_control_capacity_when_business_data_is_full() {
    let (client, commands, server) = peer(true);
    let response = sender(client.clone(), Some(9));
    let reservation =
        response.reserve_send_budget_for_test(client.inner.data_budget.available_permits() as u32);
    drop(response);
    assert_reply(commands, return_code::NOT_OK, &[]);
    assert!(
        !client
            .inner
            .closed
            .load(std::sync::atomic::Ordering::Acquire)
    );
    drop(reservation);
    server.join().unwrap();
}
#[test]
fn unanswered_rr_cannot_silently_lose_its_default_reply_when_control_bytes_are_exhausted() {
    let (client, commands, server) = peer_commands(true, 0);
    let response = sender(client.clone(), Some(9));
    let budget = client.inner.control_budget.clone();
    let reservation = budget
        .clone()
        .try_acquire_many_owned(budget.available_permits() as u32)
        .unwrap();
    drop(response);
    assert!(
        client
            .inner
            .closed
            .load(std::sync::atomic::Ordering::Acquire),
        "if neither NOT_OK nor overload reply fits, the owning session must fail explicitly"
    );
    assert!(commands.try_recv().is_err());
    drop(reservation);
    server.join().unwrap();
}
#[test]
fn ff_cannot_defer_or_send_a_reply() {
    let (client, rx, server) = peer(true);
    invoke(
        &|request: ApplicationRequest| {
            assert!(request.defer().is_err());
            MethodResponse::response(crate::ReturnCode::Ok, vec![42])
        },
        request(),
        sender(client.clone(), None),
    );
    client
        .submit(Command::Snapshot)
        .unwrap()
        .wait(Duration::from_secs(1))
        .unwrap();
    assert!(matches!(rx.recv().unwrap(), Command::Snapshot));
    server.join().unwrap();
}

#[test]
fn async_reply_runs_without_caller_runtime_and_honors_control_timeout() {
    let (client, rx, server) = peer(true);
    block_on(
        sender(client.clone(), Some(9))
            .respond(MethodResponse::response(crate::ReturnCode::Ok, vec![42])),
    )
    .unwrap();
    assert_reply(rx, 0, &[42]);
    server.join().unwrap();
    for asynchronous in [false, true] {
        let (client, rx, server) = peer(false);
        let mut response = sender(client.clone(), Some(9));
        response.control_timeout = Duration::from_millis(20);
        let error = if asynchronous {
            block_on(response.respond(MethodResponse::response(crate::ReturnCode::Ok, vec![42])))
        } else {
            response.respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![42]))
        }
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Timeout);
        assert_reply(rx, 0, &[42]);
        server.join().unwrap();
    }
}
#[test]
fn exact_overrides_any_and_unregister_restores_the_same_daemon_route() {
    use super::super::{Application, Inner};
    let (client, commands, server) = peer_commands(true, 2);
    let mut document = someipx_config::ConfigDocument::parse(
        "handler-test",
        include_str!("../../../../../examples/sdk-example.toml"),
    )
    .unwrap();
    let mut interface = document.services.remove(0);
    // Keep the Field declarations: Any must not acquire its getter/setter.
    interface.methods.retain(|m| m.id != 4);
    let service = ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let app = Application {
        inner: Inner::for_test(
            client,
            [(service, interface.contract)].into_iter().collect(),
            Duration::from_secs(1),
        ),
    };
    app.register_request_handler(service, Method::Any, |r| {
        MethodResponse::response(crate::ReturnCode::Ok, r.payload)
    })
    .unwrap();
    assert!(matches!(
        commands.recv().unwrap(),
        Command::RegisterMethod { method: 1, .. }
    ));
    assert_eq!(app.inner.book.lock().requests.len(), 1);
    assert_eq!(
        app.register_request_handler(service, Method::Any, |_| ())
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    app.register_request_handler(service, Method::Exact(1), |r| {
        MethodResponse::response(crate::ReturnCode::Ok, r.payload)
    })
    .unwrap();
    {
        let book = app.inner.book.lock();
        assert!(Arc::ptr_eq(
            &book.requests[&(service, 1)].1,
            &book.request_handlers[&(service, Method::Exact(1))]
        ));
    }
    app.unregister_request_handler(service, 1).unwrap();
    let in_flight = {
        let book = app.inner.book.lock();
        assert!(Arc::ptr_eq(
            &book.requests[&(service, 1)].1,
            &book.request_handlers[&(service, Method::Any)]
        ));
        book.requests[&(service, 1)].1.clone()
    };
    assert_eq!(
        app.unregister_request_handler(service, Method::Any)
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    drop(in_flight);
    app.unregister_request_handler(service, Method::Any)
        .unwrap();
    assert!(matches!(commands.recv().unwrap(), Command::Release { .. }));
    assert!(app.inner.book.lock().requests.is_empty());
    server.join().unwrap();
}

#[test]
fn cloned_request_shares_one_shot_response_capability() {
    let (sender, mut peer, conn, _manager) = direct_sender(7, Duration::from_secs(1));
    let req = request();
    let (clone_tx, clone_rx) = std::sync::mpsc::channel();
    invoke(
        &move |r: ApplicationRequest| {
            let r2 = r.clone();
            let taken = r2.defer().unwrap();
            clone_tx.send(r.defer().is_err()).unwrap();
            taken.submit(MethodResponse::response(ReturnCode::Ok, vec![7]));
        },
        req,
        sender,
    );
    assert!(clone_rx.recv().unwrap());
    assert!(matches!(
        read_direct_reply(&conn, &mut peer),
        someipx_ipc::direct::DirectMessage::Reply {
            operation_id: 7,
            return_code: 0,
            payload,
            ..
        } if payload.as_slice() == [7]
    ));
}

fn read_direct_reply(
    conn: &Arc<super::super::direct::DirectConnection>,
    peer: &mut tokio::net::UnixStream,
) -> someipx_ipc::direct::DirectMessage {
    let handle = conn.io_handle_for_test();
    let _enter = handle.enter();
    block_on(async {
        let buffers = someipx_ipc::ReceiveBuffers::new(someipx_ipc::IPC_QUEUE_BYTES);
        tokio::time::timeout(
            Duration::from_secs(2),
            someipx_ipc::direct::read_direct_frame_budgeted(
                peer,
                &buffers,
                someipx_ipc::IPC_QUEUE_BYTES,
            ),
        )
        .await
        .unwrap()
        .unwrap()
        .message
    })
}

fn direct_sender(
    op_id: u64,
    control_timeout: Duration,
) -> (
    ResponseSender,
    tokio::net::UnixStream,
    Arc<super::super::direct::DirectConnection>,
    Arc<super::super::direct::DirectManager>,
) {
    let (target, peer, conn, manager) = super::super::direct::DirectReplyTarget::for_test(op_id);
    let sender = ResponseSender {
        observation: None,
        timing: None,
        control_timeout,
        target: Some(ReplyTarget::Direct(target)),
        _handler: Some(Arc::new(|_, _| {})),
        _budget: None,
        e2e_owner: None,
        field_commit: None,
        reply_protection: None,
    };
    (sender, peer, conn, manager)
}

mod direct_and_fields;

use super::*;
use someipx_ipc::{Command, Error, ErrorCode, Request, ServerMessage};
use someipx_runtime::{AuthorizationContext, Authorizer};
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

struct DenyProvideAuthorizer {
    calls: Arc<AtomicUsize>,
}
impl Authorizer for DenyProvideAuthorizer {
    fn authorize(
        &self,
        command: &Command,
        _context: &AuthorizationContext<'_>,
    ) -> Result<(), Error> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        if matches!(command, Command::Provide { .. }) {
            return Err(Error::new(
                ErrorCode::NotOwner,
                "provide denied by embedded IAM policy",
            ));
        }
        Ok(())
    }
}

#[test]
fn accept_backoff_error_classifies_resource_exhaustion() {
    for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
        let err = io::Error::from_raw_os_error(code);
        assert!(is_accept_backoff_error(&err), "code={code}");
    }
    for code in [libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR] {
        let err = io::Error::from_raw_os_error(code);
        assert!(!is_accept_backoff_error(&err), "code={code}");
    }
}

#[test]
fn embedded_daemon_builder_notifies_readiness_enforces_authorizer_and_stops_cleanly() {
    let dir = PathBuf::from(format!(
        "/tmp/sx-emb-{}-{}",
        std::process::id(),
        generate_boot_id().unwrap() & 0xffff_ffff
    ));
    std::fs::create_dir(&dir).unwrap();
    let sock_path = dir.join("d.sock");
    let notify_path = dir.join("n.sock");
    let notify_rx = UnixDatagram::bind(&notify_path).unwrap();
    notify_rx
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();

    let auth_calls = Arc::new(AtomicUsize::new(0));
    let ready_boot = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let ready_boot_cb = Arc::clone(&ready_boot);

    let handle = DaemonBuilder::new()
        .socket_path(&sock_path)
        .workers(1)
        .allow_unconfigured(true)
        .notify_socket(&notify_path)
        .authorizer(Box::new(DenyProvideAuthorizer {
            calls: Arc::clone(&auth_calls),
        }))
        .on_ready(move |info| {
            ready_boot_cb.store(info.boot, Ordering::SeqCst);
        })
        .spawn()
        .unwrap();

    assert_ne!(handle.info().boot, 0);
    assert_eq!(ready_boot.load(Ordering::SeqCst), handle.info().boot);
    assert_eq!(handle.info().workers, 1);

    let mut buf = [0u8; 256];
    let n = notify_rx.recv(&mut buf).unwrap();
    let msg = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(msg.contains("READY=1"), "expected READY=1, got {msg:?}");

    // Exercise embedded Authorizer over the live IPC socket.
    let mut control = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
    someipx_ipc::write_frame(
        &mut control,
        &Request {
            id: 1,
            session: None,
            command: Command::Attach {
                name: "embed-test".into(),
                config: String::new(),
            },
        },
        someipx_ipc::MAX_FRAME,
    )
    .unwrap();
    let reply: ServerMessage =
        someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
    let (session, credential) = match reply {
        ServerMessage::Result {
            result:
                Ok(someipx_ipc::Reply::BindRequired {
                    session,
                    credential,
                }),
            ..
        } => (session, credential),
        other => panic!("unexpected attach reply: {other:?}"),
    };
    let mut data = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
    someipx_ipc::write_frame(
        &mut data,
        &Request {
            id: 2,
            session: Some(session),
            command: Command::BindData {
                session,
                credential,
            },
        },
        someipx_ipc::MAX_FRAME,
    )
    .unwrap();
    let _: ServerMessage = someipx_ipc::read_frame(&mut data, someipx_ipc::MAX_FRAME).unwrap();
    let _: ServerMessage = someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
    someipx_ipc::write_frame(
        &mut control,
        &Request {
            id: 3,
            session: Some(session),
            command: Command::Provide {
                service: someipx_ipc::ServiceKey {
                    domain: "local".into(),
                    service_id: 0x1234,
                    instance_id: 1,
                    major: 1,
                },
            },
        },
        someipx_ipc::MAX_FRAME,
    )
    .unwrap();
    let provide_reply: ServerMessage =
        someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
    match provide_reply {
        ServerMessage::Result {
            id: 3,
            result: Err(err),
        } => assert_eq!(err.code, ErrorCode::NotOwner),
        other => panic!("expected authorizer rejection, got {other:?}"),
    }
    assert!(auth_calls.load(Ordering::Relaxed) >= 1);
    drop((control, data));

    handle.shutdown().unwrap();
    let n = notify_rx.recv(&mut buf).unwrap();
    let stopping = std::str::from_utf8(&buf[..n]).unwrap();
    assert!(
        stopping.contains("STOPPING=1"),
        "expected STOPPING=1, got {stopping:?}"
    );
    assert!(!sock_path.exists(), "socket path should be cleaned up");
    std::fs::remove_file(&notify_path).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

#[test]
fn watchdog_emits_only_while_core_ready_and_stops_on_stale_or_failed_task() {
    use someipx_runtime::health::TaskState;
    use someipx_runtime::limits::HEALTH_STALE_AFTER;
    use std::time::{Duration, Instant};

    assert_eq!(
        resolve_watchdog_interval(Some(Duration::from_millis(1)), true),
        Some(MIN_WATCHDOG_INTERVAL)
    );
    assert_eq!(
        resolve_watchdog_interval(Some(Duration::from_millis(40)), false),
        None
    );

    let dir = PathBuf::from(format!(
        "/tmp/sx-wd-{}-{}",
        std::process::id(),
        generate_boot_id().unwrap() & 0xffff_ffff
    ));
    std::fs::create_dir(&dir).unwrap();
    let sock_path = dir.join("d.sock");
    let notify_path = dir.join("n.sock");
    let notify_rx = UnixDatagram::bind(&notify_path).unwrap();
    notify_rx
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    let handle = DaemonBuilder::new()
        .socket_path(&sock_path)
        .workers(1)
        .allow_unconfigured(true)
        .notify_socket(&notify_path)
        .watchdog_interval(Duration::from_millis(25))
        .spawn()
        .unwrap();

    let mut buf = [0u8; 256];
    // First datagram is READY=1.
    let n = notify_rx.recv(&mut buf).unwrap();
    assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("READY=1"));

    // Wait briefly until workers report Running and WATCHDOG=1 fires.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut watchdog_count = 0usize;
    while Instant::now() < deadline && watchdog_count < 2 {
        if let Ok(n) = notify_rx.recv(&mut buf)
            && std::str::from_utf8(&buf[..n])
                .unwrap()
                .contains("WATCHDOG=1")
        {
            watchdog_count += 1;
        }
    }
    assert!(handle.core_ready(), "healthy daemon must report core_ready");
    assert!(
        watchdog_count >= 2,
        "expected at least 2 WATCHDOG=1 datagrams while core_ready"
    );

    // Register a synthetic timed reactor task and let its heartbeat go stale.
    handle.runtime().expect_task(1, "synthetic_reactor", true);
    handle
        .runtime()
        .task_state(1, "synthetic_reactor", TaskState::Running);
    assert!(handle.core_ready());

    std::thread::sleep(HEALTH_STALE_AFTER + Duration::from_millis(80));
    assert!(
        !handle.core_ready(),
        "stale timed reactor must make core_ready() false"
    );
    // Drain any datagrams emitted before staleness took effect.
    notify_rx.set_nonblocking(true).unwrap();
    while notify_rx.recv(&mut buf).is_ok() {}
    notify_rx.set_nonblocking(false).unwrap();
    notify_rx
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(
        notify_rx.recv(&mut buf).is_err(),
        "WATCHDOG=1 must stop immediately when a timed reactor heartbeat is stale"
    );

    // Refreshing the stale reactor heartbeat restores core_ready() and WATCHDOG=1.
    handle
        .runtime()
        .task_state(1, "synthetic_reactor", TaskState::Running);
    assert!(handle.core_ready());
    notify_rx
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let n = notify_rx.recv(&mut buf).unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap()
            .contains("WATCHDOG=1"),
        "WATCHDOG=1 should resume once stale heartbeat recovers"
    );

    // Permanent task failure stops WATCHDOG=1 immediately.
    handle
        .runtime()
        .task_state(1, "synthetic_reactor", TaskState::Failed);
    assert!(!handle.core_ready());
    notify_rx.set_nonblocking(true).unwrap();
    while notify_rx.recv(&mut buf).is_ok() {}
    notify_rx.set_nonblocking(false).unwrap();
    notify_rx
        .set_read_timeout(Some(Duration::from_millis(120)))
        .unwrap();
    assert!(
        notify_rx.recv(&mut buf).is_err(),
        "WATCHDOG=1 must stop immediately when any critical task fails"
    );

    handle.shutdown().unwrap();
    notify_rx
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let n = notify_rx.recv(&mut buf).unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap()
            .contains("STOPPING=1")
    );
    let _ = std::fs::remove_file(&notify_path);
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn trace_include_direct_enforces_admin_policy_captures_local_direct_calls_and_recovers_on_disconnect()
 {
    use std::time::{Duration, Instant};

    let dir = PathBuf::from(format!(
        "/tmp/sx-trd-{}-{}",
        std::process::id(),
        generate_boot_id().unwrap() & 0xffff_ffff
    ));
    std::fs::create_dir(&dir).unwrap();
    let sock_path = dir.join("d.sock");
    let admin_path = dir.join("a.sock");
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let cfg_text = format!(
        "schema_version = 1\n\
         [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
         [[services]]\ndomain = 'local'\nservice_id = 0x2200\ninstance_id = 1\nmajor = 1\nudp_port = 33200\n\
         [[services.methods]]\nid = 1\ntransport = 'udp'\n\
         [[remote_services]]\ndomain = 'local'\nservice_id = 0x2200\ninstance_id = 1\nmajor = 1\naddress = '127.0.0.1'\nudp_port = 33200\n\
         [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
    );
    let handle = DaemonBuilder::new()
        .socket_path(&sock_path)
        .admin_socket_path(&admin_path)
        .workers(1)
        .config_document(someipx_config::AttachedDocument::parse("trd.toml", &cfg_text).unwrap())
        .spawn()
        .unwrap();

    let service = someipx_sdk::ServiceId {
        service_id: 0x2200,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let provider = someipx_sdk::Application::connect_blocking(
        &sock_path,
        "trd-provider",
        someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
    )
    .unwrap();
    provider
        .register_request_handler(service, 1, |req| {
            someipx_sdk::MethodResponse::response(someipx_sdk::ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(service).unwrap();

    let consumer = someipx_sdk::Application::connect_blocking(
        &sock_path,
        "trd-consumer",
        someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
    )
    .unwrap();
    let (tok_tx, tok_rx) = std::sync::mpsc::channel();
    let _watch = consumer
        .watch_service(
            someipx_sdk::ServiceMatch {
                service_id: 0x2200,
                instance: someipx_sdk::Instance::Exact(1),
                major: 1,
                minor: someipx_sdk::MinorMatch::Exact(0),
                domain: Some("local".into()),
            },
            move |avail| {
                if let someipx_sdk::ServiceAvailability::Available(token) = avail {
                    let _ = tok_tx.send(token);
                }
            },
        )
        .unwrap();
    let token = tok_rx.recv_timeout(Duration::from_secs(3)).unwrap();

    let active_grants = || {
        handle
            .runtime()
            .capture_observer_snapshot(0, None)
            .unwrap()
            .into_value()["direct"]["active_grants"]
            .as_u64()
            .unwrap_or(0)
    };
    let wait_grants = |want: u64| {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if active_grants() == want {
                return true;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        false
    };
    assert!(
        wait_grants(1),
        "expected local direct grant to come online before trace"
    );

    // 1) Unauthorized path: --include-direct on regular socket must be rejected (NotOwner)
    //    when --admin-socket is configured, leaving direct grant untouched.
    {
        let mut reg = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        reg.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        someipx_ipc::write_frame(
            &mut reg,
            &Request {
                id: 1,
                session: None,
                command: Command::TraceRequests {
                    service_id: 0x2200,
                    method: 1,
                    seconds: 1,
                    include_direct: true,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        let reply: ServerMessage =
            someipx_ipc::read_frame(&mut reg, someipx_ipc::MAX_FRAME).unwrap();
        match reply {
            ServerMessage::Result {
                id: 1,
                result: Err(err),
            } => assert_eq!(err.code, ErrorCode::NotOwner),
            other => panic!("expected NotOwner on non-admin socket, got {other:?}"),
        }
        assert_eq!(active_grants(), 1);
    }

    // 2) Authorized path on --admin-socket: DirectOnline -> Centralized -> DirectOnline
    //    captures previously-direct local RR calls in `local` stage stats.
    {
        let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
        admin
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        someipx_ipc::write_frame(
            &mut admin,
            &Request {
                id: 2,
                session: None,
                command: Command::TraceRequests {
                    service_id: 0x2200,
                    method: 1,
                    seconds: 1,
                    include_direct: true,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        assert!(
            wait_grants(0),
            "expected direct grant to pause during trace --include-direct"
        );
        // Allow SDK control reader to process DirectDetach and switch to centralized path.
        std::thread::sleep(Duration::from_millis(50));
        for i in 0u8..5 {
            let (res_tx, res_rx) = std::sync::mpsc::channel();
            consumer
                .call_with(
                    &token,
                    1,
                    vec![i; 16].into(),
                    Duration::from_secs(2),
                    u64::from(i),
                    Some(move |result: someipx_sdk::MethodResult| {
                        let _ = res_tx.send(result);
                    }),
                )
                .unwrap();
            let res = res_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            match res.outcome {
                someipx_sdk::RequestOutcome::Response(resp) => {
                    assert_eq!(resp.payload.as_slice(), vec![i; 16].as_slice());
                }
                other => panic!("unexpected call outcome during --include-direct: {other:?}"),
            }
        }
        let reply: ServerMessage =
            someipx_ipc::read_frame(&mut admin, someipx_ipc::MAX_FRAME).unwrap();
        let snapshot = match reply {
            ServerMessage::Result {
                id: 2,
                result: Ok(someipx_ipc::Reply::Snapshot { value }),
            } => value,
            other => panic!("expected trace snapshot, got {other:?}"),
        };
        let local_complete = snapshot["local"]["complete"].as_u64().unwrap_or(0);
        assert!(
            local_complete >= 1,
            "expected local calls captured during --include-direct, got {snapshot}"
        );
        assert!(
            wait_grants(1),
            "expected direct grant to automatically recover after trace finished"
        );
    }

    // 3) Early client disconnect (simulating SIGKILL of someipxctl):
    //    RAII Drop must immediately restore direct grants without waiting 30s.
    {
        let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
        someipx_ipc::write_frame(
            &mut admin,
            &Request {
                id: 3,
                session: None,
                command: Command::TraceRequests {
                    service_id: 0x2200,
                    method: 1,
                    seconds: 30,
                    include_direct: true,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        assert!(
            wait_grants(0),
            "expected direct grant to pause during 30s trace"
        );
        drop(admin);
        assert!(
            wait_grants(1),
            "expected direct grant to automatically recover immediately after client disconnect"
        );
    }

    drop(token);
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    handle.shutdown().unwrap();
    let _ = std::fs::remove_dir(&dir);
}

#[test]
fn trace_include_direct_revokes_captures_and_recovers_under_concurrent_direct_rr() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    let dir = std::env::temp_dir().join(format!(
        "sx-trd-stress-{}-{}",
        std::process::id(),
        generate_boot_id().unwrap() & 0xffff_ffff
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("d.sock");
    let admin_path = dir.join("a.sock");
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let cfg_text = format!(
        "schema_version = 1\n\
         [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
         [[services]]\ndomain = 'local'\nservice_id = 0x2201\ninstance_id = 1\nmajor = 1\nudp_port = 33201\n\
         [[services.methods]]\nid = 1\ntransport = 'udp'\n\
         [[remote_services]]\ndomain = 'local'\nservice_id = 0x2201\ninstance_id = 1\nmajor = 1\naddress = '127.0.0.1'\nudp_port = 33201\n\
         [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
    );
    let handle = DaemonBuilder::new()
        .socket_path(&sock_path)
        .admin_socket_path(&admin_path)
        .workers(2)
        .config_document(
            someipx_config::AttachedDocument::parse("trd-stress.toml", &cfg_text).unwrap(),
        )
        .spawn()
        .unwrap();

    let service = someipx_sdk::ServiceId {
        service_id: 0x2201,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let provider = someipx_sdk::Application::connect_blocking(
        &sock_path,
        "trd-stress-provider",
        someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
    )
    .unwrap();
    provider
        .register_request_handler(service, 1, |req| {
            // Brief handler work guarantees multiple RR calls are genuinely
            // in flight on the direct socketpair when trace --include-direct starts.
            std::thread::sleep(Duration::from_millis(2));
            someipx_sdk::MethodResponse::response(someipx_sdk::ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(service).unwrap();

    let consumer = Arc::new(
        someipx_sdk::Application::connect_blocking(
            &sock_path,
            "trd-stress-consumer",
            someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
        )
        .unwrap(),
    );
    let (tok_tx, tok_rx) = std::sync::mpsc::channel();
    let _watch = consumer
        .watch_service(
            someipx_sdk::ServiceMatch {
                service_id: 0x2201,
                instance: someipx_sdk::Instance::Exact(1),
                major: 1,
                minor: someipx_sdk::MinorMatch::Exact(0),
                domain: Some("local".into()),
            },
            move |avail| {
                if let someipx_sdk::ServiceAvailability::Available(token) = avail {
                    let _ = tok_tx.send(token);
                }
            },
        )
        .unwrap();
    let token = Arc::new(tok_rx.recv_timeout(Duration::from_secs(3)).unwrap());

    let wait_path = |want_direct: bool| {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            let status = consumer.method_path(&token, 1);
            let ok = if want_direct {
                matches!(status.route, someipx_sdk::MethodRoute::DirectOnline)
            } else {
                matches!(status.route, someipx_sdk::MethodRoute::Centralized)
            };
            if ok {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    };
    assert!(wait_path(true), "expected initial DirectOnline path");

    // Launch 4 concurrent caller threads hammering RR continuously with zero idle sleeps.
    let stop = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let first_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
    let mut workers = Vec::new();
    for worker_id in 0..4u8 {
        let consumer = Arc::clone(&consumer);
        let token = Arc::clone(&token);
        let stop = Arc::clone(&stop);
        let ok_count = Arc::clone(&ok_count);
        let err_count = Arc::clone(&err_count);
        let first_err = Arc::clone(&first_err);
        workers.push(std::thread::spawn(move || {
            let mut seq = 0u64;
            while !stop.load(Ordering::Relaxed) {
                seq += 1;
                let mut payload = [0u8; 16];
                payload[0] = worker_id;
                payload[8..16].copy_from_slice(&seq.to_le_bytes());
                let expected = payload;
                let (res_tx, res_rx) = std::sync::mpsc::channel();
                if let Err(e) = consumer.call_with(
                    &token,
                    1,
                    payload.to_vec().into(),
                    Duration::from_secs(4),
                    seq,
                    Some(move |result: someipx_sdk::MethodResult| {
                        let _ = res_tx.send(result);
                    }),
                ) {
                    err_count.fetch_add(1, Ordering::Relaxed);
                    let mut slot = first_err.lock().unwrap();
                    if slot.is_none() {
                        *slot = Some(format!("submit error: {e:?}"));
                    }
                    continue;
                }
                match res_rx.recv_timeout(Duration::from_secs(4)) {
                    Ok(res) => match res.outcome {
                        someipx_sdk::RequestOutcome::Response(resp)
                            if resp.payload.as_slice() == expected =>
                        {
                            ok_count.fetch_add(1, Ordering::Relaxed);
                        }
                        someipx_sdk::RequestOutcome::Failed(e)
                            if matches!(
                                e.code,
                                someipx_sdk::ErrorCode::Cancelled
                                    | someipx_sdk::ErrorCode::Disconnected
                            ) =>
                        {
                            // Direct revocation closes the 1:1 socketpair; in-flight direct calls
                            // terminate cleanly with Cancelled/Disconnected while new calls fall
                            // back to the centralized lane.
                        }
                        other => {
                            err_count.fetch_add(1, Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(format!("unexpected outcome: {other:?}"));
                            }
                        }
                    },
                    Err(e) => {
                        err_count.fetch_add(1, Ordering::Relaxed);
                        let mut slot = first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("recv timeout: {e:?}"));
                        }
                    }
                }
            }
        }));
    }

    // Wait until direct RR traffic is actively flowing.
    let warm_deadline = Instant::now() + Duration::from_secs(3);
    while ok_count.load(Ordering::Relaxed) < 40 && Instant::now() < warm_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ok_count.load(Ordering::Relaxed) >= 40);

    // Phase 1: Full 1-second trace --include-direct under live concurrent RR load.
    {
        let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
        admin
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        someipx_ipc::write_frame(
            &mut admin,
            &Request {
                id: 10,
                session: None,
                command: Command::TraceRequests {
                    service_id: 0x2201,
                    method: 1,
                    seconds: 1,
                    include_direct: true,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        let reply: ServerMessage =
            someipx_ipc::read_frame(&mut admin, someipx_ipc::MAX_FRAME).unwrap();
        let snapshot = match reply {
            ServerMessage::Result {
                id: 10,
                result: Ok(someipx_ipc::Reply::Snapshot { value }),
            } => value,
            other => panic!("expected trace snapshot, got {other:?}"),
        };
        let local_complete = snapshot["local"]["complete"].as_u64().unwrap_or(0);
        assert!(
            local_complete > 0,
            "expected local.complete > 0 during live --include-direct trace, got {snapshot}"
        );
        assert!(
            wait_path(true),
            "expected DirectOnline recovery after live trace finished"
        );
    }

    // Phase 2: Mid-flight abrupt disconnect of diagnostic client while traffic keeps flowing.
    {
        let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
        someipx_ipc::write_frame(
            &mut admin,
            &Request {
                id: 11,
                session: None,
                command: Command::TraceRequests {
                    service_id: 0x2201,
                    method: 1,
                    seconds: 30,
                    include_direct: true,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        assert!(
            wait_path(false),
            "expected Centralized path while second --include-direct trace is active"
        );
        // Keep hammering centralized path briefly, then abruptly drop admin connection.
        std::thread::sleep(Duration::from_millis(120));
        drop(admin);
        assert!(
            wait_path(true),
            "expected DirectOnline recovery immediately after abrupt diagnostic disconnect"
        );
        // Keep hammering restored DirectOnline path briefly.
        std::thread::sleep(Duration::from_millis(100));
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(
        err_count.load(Ordering::Relaxed),
        0,
        "trace --include-direct must cause zero unexpected errors on concurrent live RR calls (ok={}, first_err={:?})",
        ok_count.load(Ordering::Relaxed),
        *first_err.lock().unwrap()
    );
    assert!(
        ok_count.load(Ordering::Relaxed) > 100,
        "expected substantial concurrent RR throughput, got {}",
        ok_count.load(Ordering::Relaxed)
    );

    drop(token);
    Arc::try_unwrap(consumer)
        .ok()
        .expect("unique consumer")
        .shutdown_blocking()
        .unwrap();
    provider.shutdown_blocking().unwrap();
    handle.shutdown().unwrap();
    let _ = std::fs::remove_dir(&dir);
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_abstract_notify_socket_delivers_sd_notify_state() {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::SocketAddr;
    let abstract_name = format!(
        "someipx-sd-notify-test-{}-{}",
        std::process::id(),
        generate_boot_id().unwrap() & 0xffff_ffff
    );
    let addr = SocketAddr::from_abstract_name(&abstract_name).unwrap();
    let rx = UnixDatagram::bind_addr(&addr).unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let notify_target = format!("@{abstract_name}");
    assert!(
        send_sd_notify(
            std::ffi::OsStr::new(&notify_target),
            "READY=1\nSTATUS=abstract"
        )
        .unwrap()
    );
    let mut buf = [0u8; 128];
    let n = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1\nSTATUS=abstract");
}

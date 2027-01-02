#[allow(unused_imports)]
use super::*;

#[test]
fn independent_apps_lifecycle_methods_fields_and_events() {
    let d = daemon();
    let provider = Client::connect(&d.path, "provider", "").unwrap();
    let consumer = Client::connect(&d.path, "consumer", "").unwrap();
    let method = provider.register_method(service(), 1).unwrap();
    assert_eq!(
        consumer.register_method(service(), 1).unwrap_err().code,
        ErrorCode::Conflict
    );
    let ev = provider.register_event(service(), 0x8001).unwrap();
    let field = handle(
        provider
            .execute(
                Command::RegisterField {
                    service: service(),
                    field: 1,
                    getter: Some(2),
                    setter: Some(3),
                    notifier: Some(0x8002),
                    initial: Some(vec![9].into()),
                    initial_wire_prefix: None,
                },
                WAIT,
            )
            .unwrap(),
    );
    provider.provide(service()).unwrap();
    consumer.use_service(service()).unwrap();
    let subscription = consumer.subscribe(service(), vec![0x8001, 0x8002]).unwrap();
    assert_eq!(notification(&consumer, 0x8002).as_slice(), vec![9]);
    provider
        .execute(
            Command::Publish {
                handle: ev,
                payload: vec![1, 2, 3].into(),
                wire_prefix: None,
            },
            WAIT,
        )
        .unwrap();
    assert_eq!(notification(&consumer, 0x8001).as_slice(), vec![1, 2, 3]);
    let call = consumer
        .submit(Command::Call {
            service: service(),
            method: 1,
            payload: vec![4].into(),
            timeout_ms: 3000,
            fire_and_forget: false,
            wire_prefix: None,
        })
        .unwrap();
    let request = token(&provider);
    provider
        .execute(
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: request,
                message_type: message_type::ERROR,
                return_code: 1,
                payload: vec![5].into(),
                wire_prefix: None,
            },
            WAIT,
        )
        .unwrap();
    assert!(
        matches!(call.wait(WAIT).unwrap(),Reply::Response{message_type: message_type::ERROR,return_code:1,payload, .. } if payload.as_slice()==vec![5])
    );
    consumer
        .execute(
            Command::Call {
                service: service(),
                method: 1,
                payload: vec![].into(),
                timeout_ms: 100,
                fire_and_forget: true,
                wire_prefix: None,
            },
            WAIT,
        )
        .unwrap();
    let request = token(&provider);
    assert_eq!(
        provider
            .execute(
                Command::Reply {
                    confirm: true,
                    sdk_failure: None,
                    timing: None,
                    token: request,
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: vec![].into(),
                    wire_prefix: None,
                },
                WAIT
            )
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    let call = consumer
        .submit(Command::Call {
            service: service(),
            method: 1,
            payload: vec![].into(),
            timeout_ms: 3000,
            fire_and_forget: false,
            wire_prefix: None,
        })
        .unwrap();
    let id = call.id;
    let request = token(&provider);
    consumer.cancel(id).unwrap();
    assert_eq!(call.wait(WAIT).unwrap_err().code, ErrorCode::Cancelled);
    assert!(
        provider
            .execute(
                Command::Reply {
                    confirm: true,
                    sdk_failure: None,
                    timing: None,
                    token: request,
                    message_type: message_type::RESPONSE,
                    return_code: return_code::OK,
                    payload: vec![].into(),
                    wire_prefix: None,
                },
                WAIT
            )
            .is_err()
    );
    let set = consumer
        .submit(Command::Call {
            service: service(),
            method: 3,
            payload: vec![255].into(),
            timeout_ms: 3000,
            fire_and_forget: false,
            wire_prefix: None,
        })
        .unwrap();
    let request = token(&provider);
    provider
        .execute(
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: request,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![100].into(),
                wire_prefix: None,
            },
            WAIT,
        )
        .unwrap();
    set.wait(WAIT).unwrap();
    assert_eq!(notification(&consumer, 0x8002).as_slice(), vec![100]);
    assert!(
        matches!(consumer.call(service(),2,vec![],WAIT).unwrap(),Reply::Response{payload,..} if payload.as_slice()==vec![100])
    );
    assert_eq!(
        consumer
            .execute(
                Command::UpdateField {
                    handle: field,
                    payload: vec![].into(),
                    notify: false,
                    wire_prefix: None,
                },
                WAIT
            )
            .unwrap_err()
            .code,
        ErrorCode::NotOwner
    );
    consumer
        .execute(
            Command::Release {
                handle: subscription,
            },
            WAIT,
        )
        .unwrap();
    provider
        .execute(Command::Release { handle: method }, WAIT)
        .unwrap();
    provider.close().unwrap();
    let again = Client::connect(&d.path, "provider", "").unwrap();
    assert_ne!(again.session(), provider.session());
    assert!(consumer.call(service(), 2, vec![], WAIT).is_err());
}
#[test]
fn concurrent_operations_remain_ordered() {
    let d = daemon();
    let c = Arc::new(Client::connect(&d.path, "concurrent", "").unwrap());
    let threads: Vec<_> = (0..20)
        .map(|i| {
            let c = c.clone();
            std::thread::spawn(move || {
                for j in 0..20 {
                    let Reply::Handle { handle } = c
                        .execute(
                            Command::Find {
                                domain: "local".into(),
                                service_id: 0x2000 + (i as u16) * 20 + (j as u16),
                                instance_id: None,
                                major: None,
                                minor: None,
                            },
                            WAIT,
                        )
                        .unwrap()
                    else {
                        panic!("expected Handle reply for Find");
                    };
                    assert!(matches!(
                        c.execute(Command::Release { handle }, WAIT).unwrap(),
                        Reply::Accepted
                    ));
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}
#[test]
fn configured_permissions_and_duplicate_attach_preserve_owner() {
    let d = daemon_mode(false);
    let observer = Client::connect(&d.path, "observer", "").unwrap();
    assert!(matches!(
        observer.execute(Command::Snapshot, WAIT).unwrap(),
        Reply::Snapshot { .. }
    ));
    assert!(observer.register_method(service(), 1).is_err());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let config = format!(
        "schema_version=1\n[[domains]]\nname='local'\ninterface='{interface}'\naddress='127.0.0.1'\n[[services]]\nudp_port={port}\ndomain='local'\nservice_id=4660\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='udp'\n"
    );
    let provider = Client::connect(&d.path, "configured-provider", config.clone()).unwrap();
    provider.register_method(service(), 1).unwrap();
    provider.provide(service()).unwrap();
    assert!(Client::connect(&d.path, "configured-provider", config.clone()).is_err());
    assert!(matches!(
        provider.execute(Command::Snapshot, WAIT).unwrap(),
        Reply::Snapshot { .. }
    ));
    assert_eq!(
        provider.register_method(service(), 2).unwrap_err().code,
        ErrorCode::NotOwner
    );
    let consumer = Client::connect(&d.path, "configured-consumer", config).unwrap();
    consumer.use_service(service()).unwrap();
    assert_eq!(
        consumer
            .call(service(), 1, vec![0; someipx_ipc::IPC_QUEUE_BYTES], WAIT)
            .unwrap_err()
            .code,
        ErrorCode::ResourceExhausted
    );
    assert_eq!(
        consumer
            .execute(
                Command::Call {
                    service: service(),
                    method: 1,
                    payload: vec![].into(),
                    timeout_ms: 100,
                    fire_and_forget: true,
                    wire_prefix: None,
                },
                WAIT
            )
            .unwrap_err()
            .code,
        ErrorCode::InvalidMessage
    );
    let pending = consumer
        .submit(Command::Call {
            service: service(),
            method: 1,
            payload: vec![7; 5 * 1024 * 1024].into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        })
        .unwrap();
    let token = token(&provider);
    provider
        .execute(
            Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![8; 5 * 1024 * 1024].into(),
                wire_prefix: None,
            },
            WAIT,
        )
        .unwrap();
    assert!(
        matches!(pending.wait(WAIT).unwrap(),Reply::Response{payload,..} if payload.as_slice()==vec![8; 5 * 1024 * 1024])
    );
}

fn logging_daemon(file: Option<&std::path::Path>) -> Daemon {
    let exe = std::env::var_os("SOMEIPXD")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/someipxd")
        });
    let path = unique_path("sx-log", "sock");
    let mut process = Process::new(exe);
    process.args(["--socket", path.to_str().unwrap(), "--allow-unconfigured"]);
    if let Some(file) = file {
        let cfg_path = unique_path("sx-log-cfg", "toml");
        std::fs::write(
            &cfg_path,
            format!(
                "schema_version = 1\n[logging]\nfile = {:?}\nlevel = \"error\"\n[logging.filters]\n\"runtime.call\" = \"debug\"\n",
                file.to_str().unwrap()
            ),
        )
        .unwrap();
        process.args(["--config", cfg_path.to_str().unwrap()]);
    } else {
        process
            .env("SOMEIPX_LOG", "debug")
            .stderr(std::process::Stdio::piped());
    }
    let child = process.spawn().unwrap();
    let mut daemon = Daemon { child, path };
    let start = Instant::now();
    while !daemon.path.exists() {
        assert!(
            daemon.child.try_wait().unwrap().is_none(),
            "daemon exited before socket ready"
        );
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        daemon.child.try_wait().unwrap().is_none(),
        "daemon exited after socket creation"
    );
    daemon
}
#[test]
fn blocked_daemon_log_pipe_keeps_ipc_responsive() {
    let d = logging_daemon(None); // Deliberately retain and never read stderr pipe.
    let client = Client::connect(&d.path, "log-stress", "").unwrap();
    let mut observed_drop = false;
    for _ in 0..10000 {
        let Reply::Snapshot { value } = client.execute(Command::Snapshot, WAIT).unwrap() else {
            panic!()
        };
        if value["logging"]["dropped"].as_u64().unwrap() > 0 {
            observed_drop = true;
            break;
        }
    }
    assert!(
        observed_drop,
        "must fill both OS pipe and bounded log queue"
    );
    let start = Instant::now();
    client.execute(Command::Snapshot, WAIT).unwrap();
    assert!(start.elapsed() < WAIT);
}
#[test]
fn daemon_file_log_filter_excludes_business_payload() {
    let file = unique_path("sx-file-log", "log");
    let d = logging_daemon(Some(&file));
    let client = Client::connect(&d.path, "log-filter", "").unwrap();
    let secret = "BUSINESS_SECRET_MUST_NOT_APPEAR";
    let _ = client.execute(
        Command::Call {
            service: service(),
            method: 1,
            payload: secret.as_bytes().to_vec().into(),
            timeout_ms: 1000,
            fire_and_forget: false,
            wire_prefix: None,
        },
        WAIT,
    );
    let start = Instant::now();
    let contents = loop {
        let text = std::fs::read_to_string(&file).unwrap();
        if !text.is_empty() {
            break text;
        }
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!contents.contains(secret));
    for line in contents.lines() {
        let (header, event) = line.split_once(" - ").unwrap();
        assert!(header.contains(" runtime.call mono_ms="));
        assert!(event.contains("kind=call"));
    }
    drop(client);
    drop(d);
    std::fs::remove_file(file).unwrap();
}

#[test]
fn remote_transport_failure_and_caller_deadline_are_not_wire_errors() {
    let d = daemon_mode(false);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = listener.local_addr().unwrap().port();
    drop(listener);
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = silent.local_addr().unwrap().port();
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let config = format!(
        "schema_version=1\n[[domains]]\nname='local'\ninterface='{interface}'\naddress='127.0.0.1'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='local'\nservice_id=4660\ninstance_id=1\nmajor=1\ntcp_port={tcp}\nudp_port={udp}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n[[remote_services.methods]]\nid=2\ntransport='tcp'\nfire_and_forget=true\n[[remote_services.methods]]\nid=3\ntransport='udp'\n[[remote_services.methods]]\nid=4\ntransport='udp'\nfire_and_forget=true\n"
    );
    let client = Client::connect(&d.path, "transport-errors", config.clone()).unwrap();
    client.use_service(service()).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let call = |method, timeout_ms, fire_and_forget| Command::Call {
        service: service(),
        method,
        payload: vec![].into(),
        timeout_ms,
        fire_and_forget,
        wire_prefix: None,
    };
    assert_eq!(
        client.execute(call(1, 1000, false), WAIT).unwrap_err().code,
        ErrorCode::Transport
    );
    assert_eq!(
        client.execute(call(2, 1000, true), WAIT).unwrap_err().code,
        ErrorCode::Transport
    );
    let start = Instant::now();
    assert_eq!(
        client.execute(call(3, 30, false), WAIT).unwrap_err().code,
        ErrorCode::Timeout
    );
    // A short UDP deadline must not leave the one service worker blocked for 5 seconds.
    assert_eq!(
        client.execute(call(1, 1000, false), WAIT).unwrap_err().code,
        ErrorCode::Transport
    );
    assert!(start.elapsed() < Duration::from_secs(1));
    // Inspect raw IPC as well: SDK correlation would hide an accidental duplicate result.
    let mut raw = std::os::unix::net::UnixStream::connect(&d.path).unwrap();
    raw.set_read_timeout(Some(WAIT)).unwrap();
    write_frame(
        &mut raw,
        &Request {
            id: 1,
            session: None,
            command: Command::Attach {
                name: "raw-ff".into(),
                config,
            },
        },
        MAX_FRAME,
    )
    .unwrap();
    let ServerMessage::Result {
        result: Ok(Reply::BindRequired {
            session,
            credential,
        }),
        ..
    } = read_frame::<ServerMessage>(&mut raw, MAX_FRAME).unwrap()
    else {
        panic!("expected binding");
    };
    let mut raw_data = std::os::unix::net::UnixStream::connect(&d.path).unwrap();
    write_frame(
        &mut raw_data,
        &Request {
            id: 1,
            session: Some(session),
            command: Command::BindData {
                session,
                credential,
            },
        },
        MAX_FRAME,
    )
    .unwrap();
    assert!(matches!(
        read_frame::<ServerMessage>(&mut raw_data, MAX_FRAME).unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Accepted),
            ..
        }
    ));
    assert!(matches!(
        read_frame::<ServerMessage>(&mut raw, MAX_FRAME).unwrap(),
        ServerMessage::Result {
            result: Ok(Reply::Attached { .. }),
            ..
        }
    ));
    write_frame(
        &mut raw_data,
        &Request {
            id: 2,
            session: Some(session),
            command: call(4, 1000, true),
        },
        MAX_FRAME,
    )
    .unwrap();
    loop {
        match read_frame::<ServerMessage>(&mut raw, MAX_FRAME).unwrap() {
            ServerMessage::Result { id: 2, result } => {
                assert!(matches!(result, Ok(Reply::Accepted)));
                break;
            }
            ServerMessage::Event(_) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    silent.set_read_timeout(Some(WAIT)).unwrap();
    let mut bytes = [0u8; 2048];
    loop {
        let (n, _) = silent.recv_from(&mut bytes).unwrap();
        assert!(n >= 16);
        if bytes[3] == 4 {
            assert_eq!(bytes[14], 1);
            break;
        }
    }
    raw.set_read_timeout(Some(Duration::from_millis(1200)))
        .unwrap();
    loop {
        match read_frame::<ServerMessage>(&mut raw, MAX_FRAME) {
            Ok(ServerMessage::Result { id: 2, .. }) => panic!("duplicate FF terminal"),
            Ok(ServerMessage::Event(_)) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                break;
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn remote_service_multiplexes_32_requests_and_correlates_reverse_replies() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        let mut messages = Vec::new();
        let mut ids = std::collections::HashSet::new();
        for _ in 0..32 {
            let mut header = [0u8; 16];
            stream.read_exact(&mut header).unwrap();
            let len = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
            assert_eq!(len, 9);
            assert_eq!(header[14], 0);
            assert!(ids.insert(header[8..12].to_vec()));
            let mut payload = [0u8; 1];
            stream.read_exact(&mut payload).unwrap();
            header[14] = 0x80;
            messages.push((header, payload));
        }
        for (header, payload) in messages.into_iter().rev() {
            stream.write_all(&header).unwrap();
            stream.write_all(&payload).unwrap();
        }
    });
    let d = daemon_mode(false);
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let config = format!(
        "schema_version=1\n[[domains]]\nname='local'\ninterface='{interface}'\naddress='127.0.0.1'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='local'\nservice_id=4660\ninstance_id=1\nmajor=1\ntcp_port={port}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n"
    );
    let client = Client::connect(&d.path, "multiplex", config).unwrap();
    client.use_service(service()).unwrap();
    // Use acknowledges intent before the remote proxy has offered its methods.
    // Wait for availability; transport readiness follows the first successful I/O.
    let ready_deadline = Instant::now() + WAIT;
    loop {
        if let Event::Service {
            service: found,
            minor: Some(0),
            discovered: true,
            ..
        } = client
            .next_event(ready_deadline.saturating_duration_since(Instant::now()))
            .unwrap()
            && found == service()
        {
            break;
        }
    }
    let mut operations = Vec::new();
    for n in 0..32 {
        operations.push(
            client
                .submit(Command::Call {
                    service: service(),
                    method: 1,
                    payload: vec![n].into(),
                    timeout_ms: 3000,
                    fire_and_forget: false,
                    wire_prefix: None,
                })
                .unwrap(),
        );
    }
    for (n, operation) in operations.into_iter().enumerate() {
        assert!(
            matches!(operation.wait(Duration::from_secs(4)).unwrap(),Reply::Response{payload,..} if payload.as_slice()==vec![n as u8])
        );
    }
    server.join().unwrap();
}

#[test]
fn dual_lane_partial_data_does_not_block_control_and_disconnect_cleans_session() {
    let d = daemon();
    let provider = Client::connect(&d.path, "hol-provider", "").unwrap();
    provider.register_method(service(), 1).unwrap();
    provider.provide(service()).unwrap();
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        use tokio::{net::UnixStream, io::AsyncWriteExt};
        let mut control = UnixStream::connect(&d.path).await.unwrap();
        let attach = Request { id: 1, session: None, command: Command::Attach { name: "dual-hol".into(), config: "".into() } };
        write_message_async(&mut control, &attach, Lane::Control, MAX_FRAME).await.unwrap();
        let binding: Frame<ServerMessage> = read_message_async(&mut control, MAX_FRAME).await.unwrap();
        let ServerMessage::Result { result: Ok(Reply::BindRequired {session, credential}), .. } = binding.value else { panic!("missing binding") };
        let mut data = UnixStream::connect(&d.path).await.unwrap();
        write_message_async(&mut data, &Request {id: 1,session:Some(session),command:Command::BindData {session,credential}}, Lane::Data, MAX_FRAME).await.unwrap();
        let _: Frame<ServerMessage> = read_message_async(&mut data,MAX_FRAME).await.unwrap();
        let _: Frame<ServerMessage> = read_message_async(&mut control,MAX_FRAME).await.unwrap();
        // Stop consuming data responses. Four 512 KiB responses exceed the Unix
        // socket buffer while staying within the independent lane budget.
        let responder = std::thread::spawn(move || {
            for _ in 0..4 {
                let invocation = token(&provider);
                provider.execute(Command::Reply { confirm: true, sdk_failure: None, timing: None,token:invocation,message_type: message_type::RESPONSE,return_code: return_code::OK,payload:vec![7;512*1024].into(), wire_prefix: None},WAIT).unwrap();
            }
            provider
        });
        for id in 10..14 {
            write_message_async(&mut data, &Request {id,session:Some(session),command:Command::Call {service:service(),method:1,payload:Payload::new(),timeout_ms:3000,fire_and_forget:false, wire_prefix: None}}, Lane::Data, MAX_FRAME).await.unwrap();
        }
        // The responder completing confirms all four results reached the output queue.
        let provider = tokio::task::spawn_blocking(move || responder.join().unwrap()).await.unwrap();
        // A stalled physical data lane cannot occupy the control decoder either.
        data.write_all(b"S").await.unwrap();
        for (id,command) in [(3,Command::Snapshot),(4,Command::Cancel { operation: 2, deadline_elapsed:false })] {
            write_message_async(&mut control, &Request {id,session:Some(session),command}, Lane::Control, MAX_FRAME).await.unwrap();
            let response: Frame<ServerMessage> = tokio::time::timeout(Duration::from_millis(500),read_message_async(&mut control,MAX_FRAME)).await.unwrap().unwrap();
            assert!(matches!(response.value, ServerMessage::Result {id: result_id,..} if result_id == id));
        }
        drop(provider);
        drop(data);
        // Provider withdrawal may already have queued a control event. Consume
        // those events while still requiring the data-lane loss to close control.
        tokio::time::timeout(Duration::from_millis(500), async {
            while let Ok(frame) = read_message_async::<ServerMessage>(&mut control, MAX_FRAME).await {
                assert!(matches!(frame.value, ServerMessage::Event(_)), "unexpected control result after data-lane loss");
            }
        }).await.expect("loss of data lane must close control");
    });
    let reattached = Client::connect(&d.path, "dual-hol", "").unwrap();
    reattached.execute(Command::Snapshot, WAIT).unwrap();
}

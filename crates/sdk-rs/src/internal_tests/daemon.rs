#![cfg(unix)]
use crate::engine::application::*;
use crate::engine::*;
use someipx_ipc::protocol::{message_type, return_code};
use std::{
    process::{Child, Command as Process},
    sync::Arc,
    time::{Duration, Instant},
};
const WAIT: Duration = Duration::from_secs(3);
static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn unique_path(prefix: &str, extension: &str) -> std::path::PathBuf {
    loop {
        let nonce = NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::path::PathBuf::from(format!(
            "/tmp/{prefix}-{}-{stamp}-{nonce}.{extension}",
            std::process::id()
        ));
        if !path.exists() {
            return path;
        }
    }
}
struct Daemon {
    child: Child,
    path: std::path::PathBuf,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}
fn daemon() -> Daemon {
    daemon_mode(true)
}
fn daemon_mode(dev: bool) -> Daemon {
    let exe = std::env::var_os("SOMEIPXD")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/someipxd")
        });
    assert!(exe.exists(), "build first: cargo build -p someipx-daemon");
    let path = unique_path("sx-e2e", "sock");
    let mut process = Process::new(exe);
    process.args(["--socket", path.to_str().unwrap()]);
    if dev {
        process.arg("--allow-unconfigured");
    }
    let child = process.spawn().unwrap();
    let mut d = Daemon { child, path };
    let start = Instant::now();
    while !d.path.exists() {
        assert!(
            d.child.try_wait().unwrap().is_none(),
            "daemon exited before socket ready"
        );
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        d.child.try_wait().unwrap().is_none(),
        "daemon exited after socket creation"
    );
    d
}
fn service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}
fn token(c: &Client) -> u64 {
    loop {
        if let Event::Invocation { token, .. } = c.next_event(WAIT).unwrap() {
            return token;
        }
    }
}
fn notification(c: &Client, event: u16) -> Payload {
    loop {
        if let Event::Notification {
            event: id, payload, ..
        } = c.next_event(WAIT).unwrap()
            && id == event
        {
            return payload;
        }
    }
}
fn handle(r: Reply) -> u64 {
    if let Reply::Handle { handle } = r {
        handle
    } else {
        panic!("expected handle")
    }
}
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

fn subset_config(text: &str, methods: &[u16], events: &[u16]) -> String {
    let mut doc = someipx_config::ConfigDocument::parse("test subset", text).unwrap();
    for service in &mut doc.services {
        service.methods.retain(|m| methods.contains(&m.id));
        service.events.retain(|e| events.contains(&e.id));
        service.groups = None;
        service.fields.clear();
    }
    toml::to_string(&doc).unwrap()
}
static APPLICATION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn application_business_api_callbacks_tokens_events_fields_and_cancellation() {
    let _test_guard = APPLICATION_TEST_LOCK.lock().unwrap();
    let d = daemon_mode(false);
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let config = include_str!("../../../../examples/sdk-example.toml")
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
    let config = include_str!("../../../../examples/sdk-example.toml")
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
    let config = include_str!("../../../../examples/sdk-example.toml")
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
    let config = include_str!("../../../../examples/sdk-example.toml")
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
    let config = include_str!("../../../../examples/sdk-example.toml").replace(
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
    let base = include_str!("../../../../examples/sdk-example.toml").replace(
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
    let base = include_str!("../../../../examples/sdk-example.toml").replace(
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
        include_str!("../../../../examples/sdk-example.toml"),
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

fn daemon_spawn(path: &std::path::Path) -> Daemon {
    let exe = std::env::var_os("SOMEIPXD")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/someipxd")
        });
    assert!(exe.exists(), "build first: cargo build -p someipx-daemon");
    let mut process = Process::new(exe);
    process.args(["--socket", path.to_str().unwrap()]);
    let child = process.spawn().unwrap();
    let mut d = Daemon {
        child,
        path: path.to_path_buf(),
    };
    let start = Instant::now();
    while !d.path.exists() {
        assert!(
            d.child.try_wait().unwrap().is_none(),
            "daemon exited before socket ready"
        );
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    d
}

#[test]
fn direct_ff_and_event_without_rr_auto_direct_and_granular_unsubscribe() {
    let sock = unique_path("sx-direct-ff-ev", "sock");
    let mut daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    // Interface has ONLY FF method 2 and event 0x8001 (no RR method at all).
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31234\ngroups = [1]\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31234\ngroups = [1]\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "provider", prov_cfg).unwrap();
    let (ff_tx, ff_rx) = std::sync::mpsc::channel();
    provider
        .register_request_handler(svc, 2, move |req| {
            let _ = ff_tx.send(req.payload.as_slice().to_vec());
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let caller_direct =
        Application::connect_blocking(&sock, "caller-direct", cons_cfg.clone()).unwrap();
    let caller_central = Application::connect_blocking(&sock, "caller-central", cons_cfg).unwrap();
    let tok_direct = caller_direct
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();
    let tok_central = caller_central
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();

    let (ev_dir_tx, ev_dir_rx) = std::sync::mpsc::channel();
    let (ev_cen_tx, ev_cen_rx) = std::sync::mpsc::channel();
    let sub_direct = caller_direct
        .subscribe(
            &tok_direct,
            0x8001,
            move |n| {
                let _ = ev_dir_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    let sub_central = caller_central
        .subscribe(
            &tok_central,
            0x8001,
            move |n| {
                let _ = ev_cen_tx.send(n.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();

    // Both subscriptions must be active before expecting the first publication on each.
    sub_direct.wait_active_blocking(WAIT).unwrap();
    sub_central.wait_active_blocking(WAIT).unwrap();

    let (incoming, results) = provider.publication_slots_for_test();
    let block_incoming = || {
        incoming
            .clone()
            .try_acquire_many_owned(incoming.available_permits() as u32)
            .unwrap()
    };
    let full = block_incoming();
    let rejected = provider.publish_event(svc, 0x8001, b"rejected".as_slice().into());
    assert!(matches!(rejected, Err(e) if e.code == ErrorCode::ResourceExhausted));
    drop(full);

    // First publication registers event 0x8001 on the daemon so the event grant installs.
    provider
        .publish_event(svc, 0x8001, b"warmup".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), b"warmup");
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"warmup");

    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() < 4
        || caller_direct.direct_grant_count_for_test() < 2
        || caller_central.direct_grant_count_for_test() < 2
    {
        assert!(
            Instant::now() < deadline,
            "direct grants did not attach: provider={} caller_a={} caller_b={}",
            provider.direct_grant_count_for_test(),
            caller_direct.direct_grant_count_for_test(),
            caller_central.direct_grant_count_for_test()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 2);
    assert_eq!(caller_direct.direct_connection_count_for_test(), 1);
    assert_eq!(caller_central.direct_connection_count_for_test(), 1);
    assert_eq!(
        caller_direct.method_path(&tok_direct, 2).route,
        MethodRoute::DirectOnline
    );
    assert_eq!(
        caller_central.method_path(&tok_central, 2).route,
        MethodRoute::DirectOnline
    );

    // Result admission precedes delivery to either subscriber. Business
    // capacity, in contrast, is not needed after the grant is installed.
    let full = results
        .clone()
        .try_acquire_many_owned(results.available_permits() as u32)
        .unwrap();
    let rejected = provider.publish_event(svc, 0x8001, b"no-result-slot".as_slice().into());
    assert!(matches!(rejected, Err(e) if e.code == ErrorCode::ResourceExhausted));
    drop(full);
    let full = block_incoming();
    provider
        .publish_event(svc, 0x8001, b"inline".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), b"inline");
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"inline");
    drop(full);

    // Pause daemon with SIGSTOP while keeping control sockets connected:
    // direct FF and direct Event must complete in FIFO order with zero daemon hop.
    let pid = daemon.child.id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let mut publications = Vec::new();
    for i in 0u8..12 {
        let payload = vec![0xA0 + i; 64];
        caller_direct
            .call_with(
                &tok_direct,
                2,
                payload.into(),
                WAIT,
                i as u64,
                Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
            )
            .unwrap();
        let ev_payload = vec![0xB0 + i; 64];
        publications.push(
            provider
                .publish_event(svc, 0x8001, ev_payload.into())
                .unwrap(),
        );
    }
    for publication in publications {
        publication.wait_blocking(WAIT).unwrap();
    }
    for i in 0u8..12 {
        assert_eq!(ff_rx.recv_timeout(WAIT).unwrap(), vec![0xA0 + i; 64]);
        assert_eq!(ev_dir_rx.recv_timeout(WAIT).unwrap(), vec![0xB0 + i; 64]);
        assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), vec![0xB0 + i; 64]);
    }

    // Resume daemon: neither direct subscriber gets duplicates.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        ev_dir_rx.try_recv().is_err(),
        "duplicate direct event delivered"
    );
    assert!(
        ev_cen_rx.try_recv().is_err(),
        "duplicate direct event delivered"
    );

    // Unsubscribe first event: revokes only its event grant; FF method 2 and peer subscriber stay direct.
    drop(sub_direct);
    caller_direct.unsubscribe(&tok_direct, 0x8001).unwrap();
    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() != 3
        || caller_direct.direct_grant_count_for_test() != 1
    {
        assert!(Instant::now() < deadline, "event grant did not detach");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 2);
    assert_eq!(caller_direct.direct_connection_count_for_test(), 1);
    assert_eq!(
        caller_direct.method_path(&tok_direct, 2).route,
        MethodRoute::DirectOnline
    );
    provider
        .publish_event(svc, 0x8001, b"after-unsub".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_cen_rx.recv_timeout(WAIT).unwrap(), b"after-unsub");
    std::thread::sleep(Duration::from_millis(40));
    assert!(ev_dir_rx.try_recv().is_err());

    caller_direct
        .call_with(
            &tok_direct,
            2,
            b"ff-still-direct".as_slice().into(),
            WAIT,
            99,
            Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
        )
        .unwrap();
    assert_eq!(ff_rx.recv_timeout(WAIT).unwrap(), b"ff-still-direct");

    caller_direct.shutdown_blocking().unwrap();
    caller_central.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
}

#[test]
fn direct_four_clients_shared_socket_concurrency_and_reconnect_fallback() {
    let sock = unique_path("sx-direct-4c", "sock");
    let mut daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'local'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31235\ngroups = [1]\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[services.methods]]\nid = 3\ntransport = 'tcp'\n[[services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = 31235\ngroups = [1]\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n[[remote_services.methods]]\nid = 3\ntransport = 'tcp'\n[[remote_services.events]]\nid = 0x8001\ngroups = [1]\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "provider", prov_cfg).unwrap();
    let ff_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_counter = ff_hits.clone();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_request_handler(svc, 2, move |_| {
            ff_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        })
        .unwrap();
    provider
        .register_request_handler(svc, 3, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let mut clients = Vec::new();
    let mut tokens = Vec::new();
    let mut subs = Vec::new();
    let mut ev_counts = Vec::new();
    for i in 0..4 {
        let c = Arc::new(
            Application::connect_blocking(&sock, format!("client-{i}"), cons_cfg.clone()).unwrap(),
        );
        let tok = Arc::new(c.resolve_service_blocking(svc.into(), WAIT).unwrap());
        let cnt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let cnt_cb = cnt.clone();
        let sub = c
            .subscribe(
                &tok,
                0x8001,
                move |_| {
                    cnt_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                },
                |_| {},
            )
            .unwrap();
        clients.push(c);
        tokens.push(tok);
        subs.push(sub);
        ev_counts.push(cnt);
    }
    // Each client must receive the initial event as well as the 16 concurrent publications.
    for sub in &subs {
        sub.wait_active_blocking(WAIT).unwrap();
    }
    provider
        .publish_event(svc, 0x8001, b"init".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();

    // All 4 clients attach all 4 members (16 grants on provider, 4 per client)
    // while sharing exactly 1 socketpair per (caller, provider, service)!
    let deadline = Instant::now() + WAIT;
    while provider.direct_grant_count_for_test() < 16
        || clients.iter().any(|c| c.direct_grant_count_for_test() < 4)
    {
        assert!(
            Instant::now() < deadline,
            "provider grants={}",
            provider.direct_grant_count_for_test()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_connection_count_for_test(), 4);
    for c in &clients {
        assert_eq!(c.direct_connection_count_for_test(), 1);
    }
    // 4 concurrent clients submit 40 unpaced serialized FF calls each (160 total)
    // alongside RR calls; expand provider test slots beyond the 64-invocation
    // default (`CALLBACK_SLOTS / 2`) so loaded CI hosts never shed RR calls.
    provider.add_business_incoming_slots_for_test(4 * 40 * 2);

    // 4 concurrent clients hammering RR (1 & 3) + FF (2) while provider publishes events.
    let mut handles = Vec::new();
    for idx in 0..4usize {
        let c = clients[idx].clone();
        let tok = tokens[idx].clone();
        handles.push(std::thread::spawn(move || {
            for iter in 0u32..40 {
                let tag = format!("c{idx}-{iter}");
                let (tx1, rx1) = std::sync::mpsc::channel();
                c.call_with(
                    &tok,
                    1,
                    tag.as_bytes().into(),
                    WAIT,
                    iter as u64,
                    Some(move |r: MethodResult| {
                        let _ = tx1.send(r);
                    }),
                )
                .unwrap();
                c.call_with(
                    &tok,
                    2,
                    tag.as_bytes().into(),
                    WAIT,
                    1000 + iter as u64,
                    Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
                )
                .unwrap();
                let (tx3, rx3) = std::sync::mpsc::channel();
                c.call_with(
                    &tok,
                    3,
                    tag.as_bytes().into(),
                    WAIT,
                    2000 + iter as u64,
                    Some(move |r: MethodResult| {
                        let _ = tx3.send(r);
                    }),
                )
                .unwrap();
                for rx in [rx1, rx3] {
                    match rx.recv_timeout(WAIT).unwrap().outcome {
                        RequestOutcome::Response(resp) => {
                            assert_eq!(
                                resp.return_code,
                                ReturnCode::Ok,
                                "client {idx} iter {iter} non-Ok response: {resp:?}"
                            );
                            assert_eq!(resp.payload.as_slice(), tag.as_bytes());
                        }
                        other => panic!("client {idx} iter {iter} failed: {other:?}"),
                    }
                }
            }
        }));
    }
    for iter in 0u8..16 {
        provider
            .publish_event(svc, 0x8001, vec![iter; 32].into())
            .unwrap()
            .wait_blocking(WAIT)
            .unwrap();
    }
    for h in handles {
        h.join().unwrap();
    }
    let deadline = Instant::now() + WAIT;
    while ff_hits.load(std::sync::atomic::Ordering::Relaxed) < 160
        || ev_counts
            .iter()
            .any(|c| c.load(std::sync::atomic::Ordering::Relaxed) < 17)
    {
        assert!(
            Instant::now() < deadline,
            "received {} of 160 FF calls, event counts per client (expected 17 each): {:?}",
            ff_hits.load(std::sync::atomic::Ordering::Relaxed),
            ev_counts
                .iter()
                .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Drop client-0's subscription and verify RR methods 1 & 3 stay direct on same connection.
    drop(subs.remove(0));
    clients[0].unsubscribe(&tokens[0], 0x8001).unwrap();
    let deadline = Instant::now() + WAIT;
    while clients[0].direct_grant_count_for_test() != 3 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(clients[0].direct_connection_count_for_test(), 1);
    assert_eq!(
        clients[0].method_path(&tokens[0], 1).route,
        MethodRoute::DirectOnline
    );
    assert_eq!(
        clients[0].method_path(&tokens[0], 3).route,
        MethodRoute::DirectOnline
    );

    // Control disconnect + daemon restart -> provider reconnects & caller automatically re-establishes direct grant!
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let _ = std::fs::remove_file(&sock);
    let deadline = Instant::now() + WAIT;
    while provider.control_state() == ControlState::Online
        || provider.direct_grant_count_for_test() != 0
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(provider.direct_grant_count_for_test(), 0);
    drop(subs);
    drop(tokens);
    for c in clients {
        let _ = c.shutdown_blocking();
    }

    let _restarted = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(5);
    while provider.control_state() != ControlState::Online {
        assert!(Instant::now() < deadline, "provider failed to reconnect");
        std::thread::sleep(Duration::from_millis(20));
    }
    let reconnect_client =
        Application::connect_blocking(&sock, "client-reconnect", cons_cfg).unwrap();
    let reconnect_tok = reconnect_client
        .resolve_service_blocking(svc.into(), WAIT)
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while reconnect_client.method_path(&reconnect_tok, 1).route != MethodRoute::DirectOnline {
        assert!(
            Instant::now() < deadline,
            "fresh direct grant not established after daemon restart"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    reconnect_client
        .call_with(
            &reconnect_tok,
            1,
            b"reconnected-ok".as_slice().into(),
            WAIT,
            1,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
    match rx.recv_timeout(WAIT).unwrap().outcome {
        RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), b"reconnected-ok"),
        other => panic!("reconnect call failed: {other:?}"),
    }
    reconnect_client.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn reconnect_restores_fields_getter_setter_notifier_and_latest_value() {
    let sock = unique_path("sx-field-reconn", "sock");
    let mut daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let plain_field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    let e2e_field = FieldAccessors {
        getter: Some(4),
        setter: Some(5),
        notifier: Some(0x8003),
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let e2e_spec = format!(
        "e2e = {{ profile = 'p04', data_id = 71, min_data_length = 160, max_data_length = 512, max_delta_counter = 2, {sm} }}"
    );
    let make_cfg = |role: &str| {
        let addr = if role == "remote_services" {
            "address = '127.0.0.1'\n"
        } else {
            ""
        };
        Config::from_toml(format!(
            "schema_version = 1\n\
            [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
            [[{role}]]\ndomain = 'local'\n{addr}service_id = 0x2234\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\ngroups = [1]\n\
            [[{role}.methods]]\nid = 1\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 2\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 3\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 4\ntransport = 'tcp'\n\
            [[{role}.methods]]\nid = 5\ntransport = 'tcp'\n\
            [[{role}.events]]\nid = 0x8002\ngroups = [1]\ntransport = 'tcp'\n\
            [[{role}.events]]\nid = 0x8003\ngroups = [1]\ntransport = 'tcp'\n\
            [[{role}.fields]]\ngetter = 2\nsetter = 3\nnotifier = 0x8002\n\
            [[{role}.fields]]\ngetter = 4\nsetter = 5\nnotifier = 0x8003\n{e2e_spec}\n"
        ))
        .unwrap()
    };
    let prov_cfg = make_cfg("services");
    let cons_cfg = make_cfg("remote_services");

    let provider = Application::connect_blocking(&sock, "field-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_field(
            svc,
            plain_field,
            Some(b"init-plain".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    provider
        .register_field(
            svc,
            e2e_field,
            Some(b"init-e2e".as_slice().into()),
            Some(Setter::new(|req| {
                MethodResponse::response(ReturnCode::Ok, req.payload)
            })),
        )
        .unwrap();
    provider.offer_service(svc).unwrap();

    let call_sync = |app: &Application, tok: &ServiceToken, method: u16, body: &[u8]| {
        let (tx, rx) = std::sync::mpsc::channel();
        app.call_with(
            tok,
            method,
            body.into(),
            WAIT,
            method as u64,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        rx.recv_timeout(WAIT).unwrap()
    };

    // Update plain field via Setter (proves non-E2E setter updates the unified cache)
    // and E2E field via Setter + publish_field before daemon restart.
    let c1 = Application::connect_blocking(&sock, "field-c1", cons_cfg.clone()).unwrap();
    let tok1 = c1.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let r = call_sync(&c1, &tok1, 3, b"setter-plain");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-plain"
    ));
    let r = call_sync(&c1, &tok1, 5, b"setter-e2e");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
    provider
        .publish_field(svc, e2e_field, b"published-e2e".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    c1.shutdown_blocking().unwrap();

    // Restart the daemon on the same socket and wait for provider reconnect.
    let _ = daemon.child.kill();
    let _ = daemon.child.wait();
    let _ = std::fs::remove_file(&sock);
    let deadline = Instant::now() + WAIT;
    while provider.control_state() == ControlState::Online {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }

    let _restarted = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(5);
    while provider.control_state() != ControlState::Online {
        assert!(Instant::now() < deadline, "provider failed to reconnect");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Fresh consumer on the restarted daemon verifies restored field values,
    // initial notifications, getters, setters, and post-reconnect publish_field.
    let c2 = Application::connect_blocking(&sock, "field-c2", cons_cfg).unwrap();
    let tok2 = c2.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let (plain_tx, plain_rx) = std::sync::mpsc::channel();
    let _sub_plain = c2
        .subscribe(
            &tok2,
            0x8002,
            move |ev| {
                let _ = plain_tx.send(ev);
            },
            |_| {},
        )
        .unwrap();
    let (e2e_tx, e2e_rx) = std::sync::mpsc::channel();
    let _sub_e2e = c2
        .subscribe(
            &tok2,
            0x8003,
            move |ev| {
                let _ = e2e_tx.send(ev);
            },
            |_| {},
        )
        .unwrap();

    let init_plain = plain_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(init_plain.payload.as_slice(), b"setter-plain");
    let init_e2e = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(init_e2e.payload.as_slice(), b"published-e2e");
    // A brand-new subscriber starts its E2E RX sequence at counter max; receiving
    // the provider's ongoing counter (> max_delta_counter) synchronizes it with
    // WrongSequence, and subsequent notifications must check as Ok.
    assert!(matches!(
        init_e2e.e2e.unwrap().profile,
        ProfileCheckStatus::Ok | ProfileCheckStatus::WrongSequence
    ));

    // Getters return the latest cached values from before reconnect.
    let r = call_sync(&c2, &tok2, 2, &[]);
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"setter-plain"
    ));
    let r = call_sync(&c2, &tok2, 4, &[]);
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"published-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // Setters work after reconnect (handles in book.field_setters refreshed) and notify.
    let r = call_sync(&c2, &tok2, 3, b"after-setter-plain");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"after-setter-plain"
    ));
    assert_eq!(
        plain_rx.recv_timeout(WAIT).unwrap().payload.as_slice(),
        b"after-setter-plain"
    );
    let r = call_sync(&c2, &tok2, 5, b"after-setter-e2e");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"after-setter-e2e"
    ));
    assert_eq!(r.e2e.unwrap().profile, ProfileCheckStatus::Ok);
    let ev = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(ev.payload.as_slice(), b"after-setter-e2e");
    assert_eq!(ev.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // publish_field works after reconnect (handles in book.fields refreshed).
    provider
        .publish_field(svc, plain_field, b"after-pub-plain".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(
        plain_rx.recv_timeout(WAIT).unwrap().payload.as_slice(),
        b"after-pub-plain"
    );
    provider
        .publish_field(svc, e2e_field, b"after-pub-e2e".as_slice().into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    let ev = e2e_rx.recv_timeout(WAIT).unwrap();
    assert_eq!(ev.payload.as_slice(), b"after-pub-e2e");
    assert_eq!(ev.e2e.unwrap().profile, ProfileCheckStatus::Ok);

    // Plain method also works after reconnect.
    let r = call_sync(&c2, &tok2, 1, b"plain-method");
    assert!(matches!(
        &r.outcome,
        RequestOutcome::Response(resp) if resp.payload.as_slice() == b"plain-method"
    ));

    c2.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn direct_e2e_timeout_delivers_e2e_status_in_method_result() {
    let sock = unique_path("sx-direct-e2e-to", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2235,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2235\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 81, min_data_length = 128, max_data_length = 512, max_delta_counter = 2, {sm} }}\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2235\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 81, source_id = 7, min_data_length = 128, max_data_length = 512, max_delta_counter = 2, {sm} }}\n"
    ))
    .unwrap();

    let held = Arc::new(std::sync::Mutex::new(Vec::new()));
    let held_cb = held.clone();
    let provider = Application::connect_blocking(&sock, "e2e-to-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, move |req| {
            let sender = req.defer().unwrap();
            held_cb.lock().unwrap().push(sender);
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let consumer = Application::connect_blocking(&sock, "e2e-to-consumer", cons_cfg).unwrap();
    let tok = consumer.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok, 1).route != MethodRoute::DirectOnline {
        assert!(Instant::now() < deadline, "direct route not established");
        std::thread::sleep(Duration::from_millis(10));
    }

    let (tx, rx) = std::sync::mpsc::channel();
    consumer
        .call_with(
            &tok,
            1,
            b"ping".as_slice().into(),
            Duration::from_millis(80),
            99,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
    let res = rx.recv_timeout(WAIT).unwrap();
    match &res.outcome {
        RequestOutcome::Failed(error) => {
            assert_eq!(error.code, ErrorCode::Timeout);
            let expected = error.e2e.expect("timeout Error must carry E2E status");
            assert_eq!(expected.profile, ProfileCheckStatus::NoNewData);
            assert!(expected.state.is_some());
            assert_eq!(
                res.e2e,
                Some(expected),
                "direct MethodResult.e2e must match Error.e2e on timeout"
            );
        }
        other => panic!("expected Timeout failure, got {other:?}"),
    }

    held.lock().unwrap().clear();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn direct_concurrent_e2e_rr_and_ff_preserve_counter_order() {
    let sock = unique_path("sx-direct-e2e-conc", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2236,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    // max_delta_counter = 1 rejects any out-of-order counter n+1 arriving before n.
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2236\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 91, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n\
        [[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n\
        e2e = {{ profile = 'p04m', data_id = 92, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n"
    ))
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2236\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n\
        e2e = {{ profile = 'p04m', data_id = 91, source_id = 11, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n\
        [[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n\
        e2e = {{ profile = 'p04m', data_id = 92, source_id = 12, min_data_length = 128, max_data_length = 32768, max_delta_counter = 1, on_error = 'deliver' }}\n"
    ))
    .unwrap();

    let rr_bad = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ff_bad = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rr_bad_cb = rr_bad.clone();
    let ff_ok_cb = ff_ok.clone();
    let ff_bad_cb = ff_bad.clone();

    let provider = Application::connect_blocking(&sock, "e2e-conc-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, move |req| {
            let status = req.e2e.expect("RR request must have E2E status").profile;
            if status != ProfileCheckStatus::Ok {
                rr_bad_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider
        .register_request_handler(svc, 2, move |req| {
            let status = req.e2e.expect("FF request must have E2E status").profile;
            if status == ProfileCheckStatus::Ok {
                ff_ok_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else {
                ff_bad_cb.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    let consumer =
        Arc::new(Application::connect_blocking(&sock, "e2e-conc-consumer", cons_cfg).unwrap());
    let tok = Arc::new(consumer.resolve_service_blocking(svc.into(), WAIT).unwrap());
    let deadline = Instant::now() + WAIT;
    while consumer.method_path(&tok, 1).route != MethodRoute::DirectOnline
        || consumer.method_path(&tok, 2).route != MethodRoute::DirectOnline
    {
        assert!(Instant::now() < deadline, "direct routes not established");
        std::thread::sleep(Duration::from_millis(10));
    }

    const THREADS: usize = 8;
    const ITERS: usize = 40;
    let barrier = Arc::new(std::sync::Barrier::new(THREADS));
    let mut joins = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let consumer = consumer.clone();
        let tok = tok.clone();
        let barrier = barrier.clone();
        joins.push(std::thread::spawn(move || {
            let body = vec![(t as u8).wrapping_add(1); 2048];
            barrier.wait();
            for iter in 0..ITERS {
                let (tx, rx) = std::sync::mpsc::channel();
                consumer
                    .call_with(
                        &tok,
                        1,
                        body.as_slice().into(),
                        WAIT,
                        iter as u64,
                        Some(move |r: MethodResult| {
                            let _ = tx.send(r);
                        }),
                    )
                    .unwrap();
                consumer
                    .call_with(
                        &tok,
                        2,
                        body.as_slice().into(),
                        WAIT,
                        10_000 + iter as u64,
                        Some(|r: MethodResult| assert!(matches!(r.outcome, RequestOutcome::Sent))),
                    )
                    .unwrap();
                let res = rx.recv_timeout(WAIT).unwrap();
                assert_eq!(res.e2e.unwrap().profile, ProfileCheckStatus::Ok);
                match res.outcome {
                    RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), body),
                    other => panic!("concurrent E2E RR failed: {other:?}"),
                }
            }
        }));
    }
    for j in joins {
        j.join().unwrap();
    }
    let expected_ff = THREADS * ITERS;
    let deadline = Instant::now() + WAIT;
    while ff_ok.load(std::sync::atomic::Ordering::Relaxed)
        + ff_bad.load(std::sync::atomic::Ordering::Relaxed)
        < expected_ff
    {
        assert!(Instant::now() < deadline, "missing FF deliveries");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        rr_bad.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "concurrent direct E2E RR had out-of-order counters"
    );
    assert_eq!(
        ff_bad.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "concurrent direct E2E FF had out-of-order counters"
    );
    assert_eq!(
        ff_ok.load(std::sync::atomic::Ordering::Relaxed),
        expected_ff
    );

    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn io_workers_gt_one_distributes_lanes_and_direct_connections() {
    let sock = unique_path("sx-io-workers", "sock");
    let _daemon = daemon_spawn(&sock);
    let svc = ServiceId {
        service_id: 0x2237,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let reserve = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = reserve.local_addr().unwrap().port();
    drop(reserve);
    let prov_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[services]]\ndomain = 'local'\nservice_id = 0x2237\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[services.methods]]\nid = 1\ntransport = 'tcp'\n"
    ))
    .unwrap()
    .with_worker_counts(4, 2, 2, 2)
    .unwrap();
    let cons_cfg = Config::from_toml(format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
        [[remote_services]]\ndomain = 'local'\naddress = '127.0.0.1'\nservice_id = 0x2237\ninstance_id = 1\nmajor = 1\nminor = 0\ntcp_port = {port}\n\
        [[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n"
    ))
    .unwrap();

    let provider = Application::connect_blocking(&sock, "io4-provider", prov_cfg).unwrap();
    provider
        .register_request_handler(svc, 1, |req| {
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    provider.offer_service(svc).unwrap();

    // Control and data lanes must land on distinct I/O threads when io_workers > 1.
    let deadline = Instant::now() + WAIT;
    let (control_tid, data_tid) = loop {
        if let (Some(c), Some(d)) = provider.lane_io_threads_for_test() {
            break (c, d);
        }
        assert!(Instant::now() < deadline, "lane threads did not start");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_ne!(
        control_tid, data_tid,
        "control and data lanes should run on distinct I/O workers when io_workers = 4"
    );

    // 4 distinct clients establish 4 direct connections to the provider.
    let mut clients = Vec::new();
    let mut tokens = Vec::new();
    for i in 0..4 {
        let c =
            Application::connect_blocking(&sock, format!("io4-c{i}"), cons_cfg.clone()).unwrap();
        let tok = c.resolve_service_blocking(svc.into(), WAIT).unwrap();
        clients.push(c);
        tokens.push(tok);
    }
    let deadline = Instant::now() + WAIT;
    while provider.direct_connection_count_for_test() < 4
        || clients
            .iter()
            .zip(&tokens)
            .any(|(c, t)| c.method_path(t, 1).route != MethodRoute::DirectOnline)
    {
        assert!(Instant::now() < deadline, "direct connections not ready");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Verify all 4 direct connections actually serve traffic on their target reactors.
    for (i, (c, tok)) in clients.iter().zip(&tokens).enumerate() {
        let tag = format!("io4-ping-{i}");
        let (tx, rx) = std::sync::mpsc::channel();
        c.call_with(
            tok,
            1,
            tag.as_bytes().into(),
            WAIT,
            i as u64,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        match rx.recv_timeout(WAIT).unwrap().outcome {
            RequestOutcome::Response(resp) => assert_eq!(resp.payload.as_slice(), tag.as_bytes()),
            other => panic!("direct call on worker {i} failed: {other:?}"),
        }
    }

    let deadline = Instant::now() + WAIT;
    let direct_tids: std::collections::HashSet<_> = loop {
        let tids = provider.direct_connection_io_threads_for_test();
        if tids.len() == 4 && tids.iter().all(Option::is_some) {
            break tids.into_iter().flatten().collect();
        }
        assert!(Instant::now() < deadline, "direct I/O threads not recorded");
        std::thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(
        direct_tids.len(),
        4,
        "4 direct connections with io_workers=4 should distribute across all 4 I/O threads"
    );

    for c in clients {
        c.shutdown_blocking().unwrap();
    }
    provider.shutdown_blocking().unwrap();
}

#[test]
fn queued_field_and_event_publications_cannot_cross_daemon_restart_or_stop_offer() {
    let sock = unique_path("sx-queued-restart", "sock");
    let svc = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let udp_port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let base_toml = format!(
        r#"schema_version = 1
[[domains]]
name = "local"
interface = "{iface}"
address = "127.0.0.1"
[[services]]
domain = "local"
service_id = 4660
instance_id = 1
major = 1
udp_port = {udp_port}
groups = [1]
[[services.methods]]
id = 1
transport = "udp"
fire_and_forget = true
[[services.methods]]
id = 2
transport = "udp"
[[services.events]]
id = 32769
transport = "udp"
groups = [1]
[[services.events]]
id = 32770
transport = "udp"
groups = [1]
[[services.fields]]
name = "value"
getter = 2
notifier = 32769
"#
    );
    let provider_cfg =
        Config::from_toml(format!("{base_toml}\n[sdk]\nbusiness_workers = 1\n")).unwrap();
    let consumer_cfg = Config::from_toml(base_toml).unwrap();
    let call_getter = |app: &Application, tok: &ServiceToken| -> Vec<u8> {
        let (tx, rx) = std::sync::mpsc::channel();
        app.call_with(
            tok,
            2,
            Payload::new(),
            WAIT,
            0,
            Some(move |r: MethodResult| {
                let _ = tx.send(r);
            }),
        )
        .unwrap();
        match rx.recv_timeout(WAIT).unwrap().outcome {
            RequestOutcome::Response(resp) => resp.payload.as_slice().to_vec(),
            other => panic!("getter failed: {other:?}"),
        }
    };

    let daemon1 = daemon_spawn(&sock);
    let provider = Application::connect_blocking(&sock, "provider", provider_cfg).unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let release_gate = Arc::new(std::sync::Barrier::new(2));
    let worker_gate = release_gate.clone();
    provider
        .register_request_handler(svc, 1, move |req| {
            let _ = entered_tx.send(());
            worker_gate.wait();
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .unwrap();
    let field = FieldAccessors {
        getter: Some(2),
        setter: None,
        notifier: Some(32769),
    };
    provider
        .register_field(svc, field, Some(vec![41u8].into()), None)
        .unwrap();
    provider.offer_service(svc).unwrap();

    // Occupy the single business worker with a blocked FF request so subsequent
    // publish_field / publish_event stay queued in the old session.
    let c1 = Application::connect_blocking(&sock, "consumer-1", consumer_cfg.clone()).unwrap();
    let tok1 = c1.resolve_service_blocking(svc.into(), WAIT).unwrap();
    c1.call_with(&tok1, 1, vec![7u8].into(), WAIT, 0, Some(|_| {}))
        .unwrap();
    entered_rx.recv_timeout(WAIT).unwrap();

    let old_field_pub = provider
        .publish_field(svc, field, vec![99u8].into())
        .unwrap();
    let old_event_pub = provider
        .publish_event(svc, 32770, vec![87u8].into())
        .unwrap();
    c1.shutdown_blocking().unwrap();

    // Restart daemon (new daemon allocates identical numeric handles 32/64/96).
    drop(daemon1);
    let deadline = Instant::now() + WAIT;
    while provider.is_connected() {
        assert!(Instant::now() < deadline, "provider never saw disconnect");
        std::thread::sleep(Duration::from_millis(5));
    }
    let _daemon2 = daemon_spawn(&sock);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !provider.is_connected() {
        assert!(Instant::now() < deadline, "provider never reconnected");
        std::thread::sleep(Duration::from_millis(5));
    }

    let c2 = Application::connect_blocking(&sock, "consumer-2", consumer_cfg).unwrap();
    let tok2 = c2.resolve_service_blocking(svc.into(), WAIT).unwrap();
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let sub2 = c2
        .subscribe(
            &tok2,
            32770,
            move |ev| {
                let _ = ev_tx.send(ev.payload.as_slice().to_vec());
            },
            |_| {},
        )
        .unwrap();
    sub2.wait_active_blocking(WAIT).unwrap();

    // Confirmed recovery value [41] is restored before releasing the blocked worker.
    assert_eq!(call_getter(&c2, &tok2), vec![41u8]);

    // Unblock worker -> queued old-session publications must fail with StaleHandle
    // and never mutate the new daemon or deliver [87] to consumer-2!
    release_gate.wait();
    assert_eq!(
        old_field_pub.wait_blocking(WAIT).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    assert_eq!(
        old_event_pub.wait_blocking(WAIT).unwrap_err().code,
        ErrorCode::StaleHandle
    );
    assert!(
        ev_rx.recv_timeout(Duration::from_millis(120)).is_err(),
        "stale pre-restart event must never reach new consumer"
    );
    assert_eq!(call_getter(&c2, &tok2), vec![41u8]);

    // Fresh publications in the new session work cleanly.
    provider
        .publish_field(svc, field, vec![55u8].into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    provider
        .publish_event(svc, 32770, vec![66u8].into())
        .unwrap()
        .wait_blocking(WAIT)
        .unwrap();
    assert_eq!(ev_rx.recv_timeout(WAIT).unwrap(), vec![66u8]);
    assert_eq!(call_getter(&c2, &tok2), vec![55u8]);

    c2.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[path = "review_boundaries.rs"]
mod review_boundaries;

#[path = "payload_budgets.rs"]
mod payload_budgets;

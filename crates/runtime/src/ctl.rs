#[cfg(unix)]
fn run(path: &str, command: someipx_ipc::Command) -> Result<(), Box<dyn std::error::Error>> {
    use someipx_ipc::*;
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(path)?;
    let seconds = match command {
        Command::TraceRequests { seconds, .. } => u64::from(seconds),
        _ => 0,
    };
    let action = if seconds == 0 { "status" } else { "trace" };
    stream.set_read_timeout(Some(std::time::Duration::from_secs(seconds + 5)))?;
    write_frame(
        &mut stream,
        &Request {
            id: 1,
            session: None,
            command,
        },
        MAX_FRAME,
    )?;
    match read_frame::<ServerMessage>(&mut stream, MAX_FRAME)? {
        ServerMessage::Result {
            id: 1,
            result: result @ Ok(Reply::Snapshot { .. }),
        } => println!("{}", serde_json::to_string_pretty(&result)?),
        ServerMessage::Result {
            id: 1,
            result: Err(error),
        } => return Err(format!("{action} rejected: {:?}", error.code).into()),
        _ => return Err(format!("invalid {action} response").into()),
    }
    Ok(())
}
#[cfg(not(unix))]
fn run(_path: &str, _command: someipx_ipc::Command) -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "native IPC adapter unavailable",
    )
    .into())
}

fn arguments(args: &[String]) -> Result<Option<(String, someipx_ipc::Command)>, String> {
    if args == ["--help"] {
        return Ok(None);
    }
    let mut path = None;
    use someipx_ipc::Command;
    let mut command = None;
    let mut cursor = 0;
    while cursor < args.len() {
        match args[cursor].as_str() {
            "--socket" if path.is_none() => {
                cursor += 1;
                let value = args
                    .get(cursor)
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))
                    .ok_or("--socket requires a path")?;
                path = Some(value.clone());
            }
            "status" if command.is_none() => command = Some(Command::Snapshot),
            "trace" if command.is_none() => {
                let get = |i| {
                    args.get(cursor + i)
                        .map(String::as_str)
                        .ok_or("trace requires SERVICE METHOD SECONDS")
                };
                let id = |s: &str| {
                    if let Some(hex) = s.strip_prefix("0x") {
                        u16::from_str_radix(hex, 16)
                    } else {
                        s.parse()
                    }
                };
                let service_id = id(get(1)?).map_err(|_| "invalid service ID")?;
                let method = id(get(2)?).map_err(|_| "invalid method ID")?;
                let seconds = get(3)?.parse().map_err(|_| "invalid duration")?;
                if !someipx_config::valid_service_id(service_id)
                    || !someipx_config::valid_method_id(method)
                    || !(1..=60).contains(&seconds)
                {
                    return Err("invalid service, method or duration (1..60 seconds)".into());
                }
                command = Some(Command::TraceRequests {
                    service_id,
                    method,
                    seconds,
                });
                cursor += 3;
            }
            other => return Err(format!("unexpected argument: {other}; use --help")),
        }
        cursor += 1;
    }
    Ok(Some((
        path.unwrap_or_else(|| "/tmp/someipxd.sock".into()),
        command.unwrap_or(Command::Snapshot),
    )))
}
fn check_config(paths: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    use someipx_config::{AttachedDocument, ConfigStore, MAX_OWNER_DOCUMENTS, read_config_file};
    if paths.is_empty() || paths.len() > MAX_OWNER_DOCUMENTS {
        return Err(
            format!("config check requires 1..={MAX_OWNER_DOCUMENTS} configuration files").into(),
        );
    }
    let mut documents = Vec::with_capacity(paths.len());
    for path in paths {
        let text = read_config_file(path)?;
        documents.push(AttachedDocument::parse(path, &text).map_err(|e| e.to_string())?);
    }
    let mut store = ConfigStore::new();
    store
        .attach("config check", documents)
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&config_report(store.effective()))?
    );
    Ok(())
}

fn config_report(config: &someipx_config::EffectiveConfig) -> serde_json::Value {
    use serde_json::json;
    let mut warnings = Vec::new();
    let domains: Vec<_> = config
        .domains
        .values()
        .map(|domain| {
            warnings.extend(domain.sd_port_warning());
            json!({"name": domain.name, "interface": domain.interface, "address": domain.address,
            "socket_buffers": domain.socket_buffers,
            "discovery": domain.discovery.as_ref().map(|sd| json!({
                "local_port": sd.bind_port(), "target": sd.target,
                "find": sd.find, "subscription": sd.subscription
            }))})
        })
        .collect();
    let row = |s: &someipx_config::ServiceContract| {
        let key = s.key();
        let protection: Vec<_> = s
            .methods
            .iter()
            .map(|m| m.id)
            .chain(s.events.iter().map(|e| e.id))
            .filter_map(|id| {
                let declaration = s.member_e2e(id)?;
                let clients: Vec<_> = config
                    .e2e_clients
                    .range((key.clone(), id, 0)..=(key.clone(), id, u32::MAX))
                    .map(|((_, _, source), file)| json!({"source_id":source,"configuration":file}))
                    .collect();
                let region = if declaration.protection.profile.method() {"payload"} else {"message[8..]"};
                Some(json!({"member":id,"protected_region":region,"protection":declaration,"client_sources":clients}))
            })
            .collect();
        json!({
            "domain": s.domain, "service_id": s.service_id, "instance_id": s.instance_id,
            "e2e": protection,
            "major": s.major, "minor": s.minor, "groups": s.groups, "ttl_seconds": s.ttl_seconds
        })
    };
    let ports = |s: &someipx_config::ServiceContract| json!({"udp_port": s.udp_port, "tcp_port": s.tcp_port});
    let providers: Vec<_> = config
        .services
        .values()
        .map(|service| {
            let sd = config.domains[&service.domain].discovery.is_some();
            let mut value = row(service);
            value["mode"] = json!(if sd { "offer" } else { "static_listen" });
            value["ports"] = ports(service);
            value["offer_timing"] = json!(sd.then_some(&service.offer_timing));
            value
        })
        .collect();
    let consumers: Vec<_> = config.remote_services.values().map(|service| {
        let sd = config.domains[&service.domain].discovery.is_some();
        let mut value = row(service);
        value["mode"] = json!(if sd { "wait_for_offer" } else { "static_direct" });
        if sd {
            value["ports"] = serde_json::Value::Null;
            value["configured_ports"] = ports(service);
            if let Some(addr) = service.address
                && service.static_subscription.is_none()
            {
                warnings.push(format!(
                    "remote_service {}:{}:{} (major {}) specifies static address {} in an SD-enabled domain without static_subscription; dynamic Offer endpoints will be used instead",
                    service.domain, service.service_id, service.instance_id, service.major, addr
                ));
            }
        } else {
            value["address"] = json!(service.address);
            value["ports"] = ports(service);
        }
        if let Some(sub) = &service.static_subscription {
            value["static_subscription"] = json!({"local_endpoint": sub.local_endpoint,
                "groups": sub.groups, "provider_address": service.address, "provider_udp_port": service.udp_port});
        }
        value
    }).collect();
    json!({"domains": domains, "services": providers, "remote_services": consumers, "warnings": warnings})
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os()
        .skip(1)
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| "arguments must be UTF-8")
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let [group, command, paths @ ..] = args.as_slice()
        && group == "config"
        && command == "check"
    {
        return check_config(paths);
    }
    match arguments(&args)? {
        Some((path, command)) => run(&path, command),
        None => {
            println!(
                "someipxctl [--socket PATH] [status | trace SERVICE METHOD SECONDS]\nsomeipxctl config check FILE..."
            );
            Ok(())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn invalid_status_role_or_id_never_dumps_received_payload_or_credential() {
        use someipx_ipc::*;
        use std::os::unix::net::UnixListener;
        let private = "PRIVATE_UNEXPECTED_HANDSHAKE_DATA";
        for message in [
            ServerMessage::Result {
                id: 1,
                result: Ok(Reply::Response {
                    message_type: 0x80,
                    return_code: 0,
                    payload: private.as_bytes().to_vec().into(),
                    wire_prefix: None,
                }),
            },
            ServerMessage::Result {
                id: 2,
                result: Ok(Reply::BindRequired {
                    session: Session {
                        boot: 1,
                        id: 1,
                        generation: 1,
                    },
                    credential: private.into(),
                }),
            },
        ] {
            let path = std::env::temp_dir().join(format!(
                "sx-ctl-handshake-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let listener = UnixListener::bind(&path).unwrap();
            let peer = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let _: Request = read_frame(&mut stream, MAX_FRAME).unwrap();
                write_frame(&mut stream, &message, MAX_FRAME).unwrap();
            });
            let error = run(path.to_str().unwrap(), Command::Snapshot)
                .unwrap_err()
                .to_string();
            peer.join().unwrap();
            std::fs::remove_file(&path).unwrap();
            assert_eq!(error, "invalid status response");
            assert!(!error.contains(private));
        }
    }
    fn parse(args: &[&str]) -> Result<Option<String>, String> {
        arguments(&args.iter().map(|arg| (*arg).into()).collect::<Vec<_>>())
            .map(|v| v.map(|(p, _)| p))
    }
    #[test]
    fn arguments_reject_unknown_commands_and_ambiguous_options() {
        assert_eq!(parse(&[]).unwrap().unwrap(), "/tmp/someipxd.sock");
        assert_eq!(
            parse(&["status", "--socket", "/tmp/test"])
                .unwrap()
                .unwrap(),
            "/tmp/test"
        );
        assert!(parse(&["--help"]).unwrap().is_none());
        for args in [
            vec!["reload"],
            vec!["--socket"],
            vec!["--socket", "--help"],
            vec!["status", "status"],
            vec!["--socket", "a", "--socket", "b"],
            vec!["--json"],
            vec!["--help", "status"],
        ] {
            assert!(parse(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn config_report_warns_when_sd_remote_service_has_unused_static_address() {
        use someipx_config::{ConfigDocument, ConfigStore};
        let base = "schema_version=1\n[[domains]]\nname='sd'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.discovery]\ntarget='239.255.43.78:30490'\n";
        let with_unused_addr = format!(
            "{base}[[remote_services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\naddress='127.0.0.2'\n[[remote_services.methods]]\nid=1\ntransport='udp'\n"
        );
        let mut store = ConfigStore::new();
        store
            .attach(
                "check",
                vec![ConfigDocument::parse("unused", &with_unused_addr).unwrap()],
            )
            .unwrap();
        let report = config_report(store.effective());
        let warnings = report["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].as_str().unwrap().contains("127.0.0.2"));

        let without_addr = format!(
            "{base}[[remote_services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\n[[remote_services.methods]]\nid=1\ntransport='udp'\n"
        );
        let mut clean_store = ConfigStore::new();
        clean_store
            .attach(
                "check",
                vec![ConfigDocument::parse("clean", &without_addr).unwrap()],
            )
            .unwrap();
        let clean_report = config_report(clean_store.effective());
        assert!(clean_report["warnings"].as_array().unwrap().is_empty());
    }
}

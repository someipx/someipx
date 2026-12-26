#[cfg(unix)]
fn run(path: &str, command: someipx_ipc::Command) -> Result<(), Box<dyn std::error::Error>> {
    use someipx_ipc::*;
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(path)?;
    let (action, seconds) = match &command {
        Command::TraceRequests { seconds, .. } => ("trace", u64::from(*seconds)),
        Command::FlightEvents { .. } => ("events", 0),
        Command::ReloadSecurity => ("security reload", 0),
        Command::PauseDomain { .. } => ("domain pause", 0),
        Command::ResumeDomain { .. } => ("domain resume", 0),
        Command::SetLogFilter { spec: Some(_), .. } => ("log level", 0),
        Command::SetLogFilter {
            spec: None,
            rate_limit: Some(_),
            ..
        } => ("log rate-limit", 0),
        Command::SetLogFilter {
            spec: None,
            rate_limit: None,
            ..
        } => ("log reset", 0),
        _ => ("status", 0),
    };
    let read_timeout = match &command {
        Command::PauseDomain { .. } => std::time::Duration::from_secs(10),
        _ => std::time::Duration::from_secs(seconds + 5),
    };
    stream.set_read_timeout(Some(read_timeout))?;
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
            result: Ok(Reply::Accepted),
        } => println!("{}", serde_json::json!({"status": "ok"})),
        ServerMessage::Result {
            id: 1,
            result: Err(error),
        } => {
            if error.message.is_empty() {
                return Err(format!("{action} rejected: {:?}", error.code).into());
            }
            return Err(format!("{action} rejected: {:?}: {}", error.code, error.message).into());
        }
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
            "events" if command.is_none() => {
                let mut domain = None;
                let mut category = None;
                let mut limit: u16 = 64;
                while let Some(next) = args.get(cursor + 1).map(String::as_str) {
                    match next {
                        "--domain" => {
                            if domain.is_some() {
                                return Err("duplicate --domain".into());
                            }
                            let value = args
                                .get(cursor + 2)
                                .filter(|v| !v.is_empty() && v.len() <= 128 && !v.starts_with("--"))
                                .ok_or("--domain requires a valid DOMAIN name")?;
                            domain = Some(value.clone());
                            cursor += 2;
                        }
                        "--category" => {
                            if category.is_some() {
                                return Err("duplicate --category".into());
                            }
                            let value = args
                                .get(cursor + 2)
                                .filter(|v| !v.is_empty() && !v.starts_with("--"))
                                .ok_or("--category requires domain|sd|subscription|direct|tp|security|session")?;
                            if !someipx_runtime::flight_recorder::valid_category(value) {
                                return Err(format!(
                                    "invalid --category {value:?} (expected domain|sd|subscription|direct|tp|security|session)"
                                ));
                            }
                            category = Some(value.clone());
                            cursor += 2;
                        }
                        "--limit" => {
                            let raw = args.get(cursor + 2).ok_or("--limit requires 1..=1024")?;
                            let n = raw
                                .parse::<u16>()
                                .map_err(|_| "invalid --limit (expected 1..=1024)")?;
                            if !(1..=1024).contains(&n) {
                                return Err("invalid --limit (expected 1..=1024)".into());
                            }
                            limit = n;
                            cursor += 2;
                        }
                        _ => break,
                    }
                }
                command = Some(Command::FlightEvents {
                    domain,
                    category,
                    limit,
                });
            }
            "security" if command.is_none() => {
                if args.get(cursor + 1).map(String::as_str) != Some("reload") {
                    return Err("security requires subcommand: reload".into());
                }
                command = Some(Command::ReloadSecurity);
                cursor += 1;
            }
            "domain" if command.is_none() => {
                let sub = args
                    .get(cursor + 1)
                    .map(String::as_str)
                    .ok_or("domain requires subcommand: pause | resume")?;
                let domain = args
                    .get(cursor + 2)
                    .filter(|d| !d.is_empty() && d.len() <= 128 && !d.starts_with("--"))
                    .ok_or("domain command requires a valid DOMAIN name")?
                    .clone();
                command = Some(match sub {
                    "pause" => Command::PauseDomain { domain },
                    "resume" => Command::ResumeDomain { domain },
                    _ => return Err("domain requires subcommand: pause | resume".into()),
                });
                cursor += 2;
            }
            "log" if command.is_none() => {
                let sub = args
                    .get(cursor + 1)
                    .map(String::as_str)
                    .ok_or("log requires subcommand: level | rate-limit | reset")?;
                match sub {
                    "reset" => {
                        command = Some(Command::SetLogFilter {
                            spec: None,
                            rate_limit: None,
                            duration_secs: None,
                        });
                        cursor += 1;
                    }
                    "level" => {
                        let base = args
                            .get(cursor + 2)
                            .filter(|v| !v.is_empty() && !v.starts_with("--"))
                            .ok_or("log level requires LEVEL or SPEC (e.g. debug or warn,network.sd=debug)")?;
                        let mut parts = vec![base.clone()];
                        let mut duration_secs = None;
                        cursor += 2;
                        while let Some(next) = args.get(cursor + 1).map(String::as_str) {
                            match next {
                                "--filter" => {
                                    let rule = args
                                        .get(cursor + 2)
                                        .filter(|v| v.contains('=') && !v.starts_with("--"))
                                        .ok_or("--filter requires TARGET=LEVEL")?;
                                    parts.push(rule.clone());
                                    cursor += 2;
                                }
                                "--duration" => {
                                    if duration_secs.is_some() {
                                        return Err("duplicate --duration".into());
                                    }
                                    let raw = args
                                        .get(cursor + 2)
                                        .ok_or("--duration requires 1..3600 seconds")?;
                                    let secs = raw
                                        .parse::<u32>()
                                        .map_err(|_| "invalid --duration (expected 1..3600)")?;
                                    if !(1..=3600).contains(&secs) {
                                        return Err("invalid --duration (expected 1..3600)".into());
                                    }
                                    duration_secs = Some(secs);
                                    cursor += 2;
                                }
                                _ => break,
                            }
                        }
                        let spec = parts.join(",");
                        someipx_observability::FilterConfig::parse_spec(&spec)
                            .map_err(|e| e.to_string())?;
                        command = Some(Command::SetLogFilter {
                            spec: Some(spec),
                            rate_limit: None,
                            duration_secs,
                        });
                    }
                    "rate-limit" => {
                        let spec = args
                            .get(cursor + 2)
                            .filter(|v| !v.is_empty() && !v.starts_with("--"))
                            .ok_or("log rate-limit requires SPEC (e.g. off, default, 20/500ms, protocol=30/250ms,data=10/1s)")?
                            .clone();
                        let mut duration_secs = None;
                        cursor += 2;
                        while let Some(next) = args.get(cursor + 1).map(String::as_str) {
                            if next == "--duration" {
                                if duration_secs.is_some() {
                                    return Err("duplicate --duration".into());
                                }
                                let raw = args
                                    .get(cursor + 2)
                                    .ok_or("--duration requires 1..3600 seconds")?;
                                let secs = raw
                                    .parse::<u32>()
                                    .map_err(|_| "invalid --duration (expected 1..3600)")?;
                                if !(1..=3600).contains(&secs) {
                                    return Err("invalid --duration (expected 1..3600)".into());
                                }
                                duration_secs = Some(secs);
                                cursor += 2;
                            } else {
                                break;
                            }
                        }
                        someipx_observability::RateLimitConfig::parse_spec(&spec)
                            .map_err(|e| e.to_string())?;
                        command = Some(Command::SetLogFilter {
                            spec: None,
                            rate_limit: Some(spec),
                            duration_secs,
                        });
                    }
                    _ => return Err("log requires subcommand: level | rate-limit | reset".into()),
                }
            }
            "trace" if command.is_none() => {
                let get = |i| {
                    args.get(cursor + i)
                        .map(String::as_str)
                        .ok_or("trace requires SERVICE METHOD SECONDS [--include-direct]")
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
                cursor += 3;
                let mut include_direct = false;
                if args.get(cursor + 1).map(String::as_str) == Some("--include-direct") {
                    include_direct = true;
                    cursor += 1;
                }
                command = Some(Command::TraceRequests {
                    service_id,
                    method,
                    seconds,
                    include_direct,
                });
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
    use someipx_config::{
        AttachedDocument, ConfigOwner, ConfigStore, MAX_OWNER_DOCUMENTS, read_config_file,
    };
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
        .attach(ConfigOwner::Deployment, documents)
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
            "tcp_keepalive": domain.tcp_keepalive,
            "multicast_ttl": domain.multicast_ttl,
            "tp_reassembly_timeout_ms": domain.tp_reassembly_timeout_ms,
            "tp_separation_time_us": domain.tp_separation_time_us,
            "qos": {
                "discovery": domain.qos.discovery(),
                "udp": domain.qos.udp(),
                "tcp": domain.qos.tcp(),
            },
            "discovery": domain.discovery.as_ref().map(|sd| json!({
                "local_port": sd.bind_port(), "target": sd.target,
                "offer": sd.offer,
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
                    .chain(
                        config
                            .deployment_e2e_clients
                            .range((key.clone(), id, 0)..=(key.clone(), id, u32::MAX)),
                    )
                    .map(|((_, _, source), file)| json!({"source_id":source,"configuration":file}))
                    .collect();
                let region = if declaration.protection.profile.method() {"payload"} else {"message[8..]"};
                Some(json!({"member":id,"protected_region":region,"protection":declaration,"client_sources":clients}))
            })
            .collect();
        let domain = &config.domains[&s.domain];
        let domain_qos = &domain.qos;
        let domain_tp = domain.tp_separation_time_us;
        let member_tp: Vec<_> = s
            .methods
            .iter()
            .filter(|m| matches!(m.transport, someipx_config::Transport::Udp | someipx_config::Transport::Dtls))
            .map(|m| json!({
                "member": m.id,
                "kind": "method",
                "tp_separation_time_us": s.effective_tp_separation_time_us(m.id, domain_tp),
            }))
            .chain(
                s.events
                    .iter()
                    .filter(|e| matches!(e.transport, someipx_config::Transport::Udp | someipx_config::Transport::Dtls))
                    .map(|e| json!({
                        "member": e.id,
                        "kind": "event",
                        "tp_separation_time_us": s.effective_tp_separation_time_us(e.id, domain_tp),
                    })),
            )
            .collect();
        json!({
            "domain": s.domain, "service_id": s.service_id, "instance_id": s.instance_id,
            "e2e": protection,
            "qos": {
                "udp": domain_qos.udp().merge_override(s.qos),
                "tcp": domain_qos.tcp().merge_override(s.qos),
            },
            "tp_separation_time_us": s.tp_separation_time_us.unwrap_or(domain_tp),
            "member_tp_separation_time_us": member_tp,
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
    let security_profiles: Vec<_> = config
        .security_profiles
        .values()
        .map(|p| {
            let key_source = if p.private_key_file.is_some() {
                "file"
            } else if p.private_key_uri.is_some() {
                "uri"
            } else {
                "none"
            };
            json!({
                "name": p.name,
                "require_client_auth": p.require_client_auth,
                "allowed_client_names_count": p.allowed_client_names.len(),
                "has_certificate": p.certificate_file.is_some(),
                "private_key_source": key_source,
                "openssl_providers": p.openssl_providers,
                "handshake_timeout_ms": p.handshake_timeout_ms,
            })
        })
        .collect();
    let mut report = json!({
        "runtime": config.runtime,
        "domains": domains,
        "services": providers,
        "remote_services": consumers,
        "security_profiles": security_profiles,
        "warnings": warnings,
    });
    if let Some(logging) = &config.logging {
        report["logging"] = json!(logging);
    }
    report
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
                "someipxctl [--socket PATH] [status | events [--domain DOMAIN] [--category CAT] [--limit 1..1024] | trace SERVICE METHOD SECONDS [--include-direct] | security reload | domain pause DOMAIN | domain resume DOMAIN | log level SPEC [--filter TARGET=LEVEL ...] [--duration 1..3600] | log rate-limit SPEC [--duration 1..3600] | log reset]\nsomeipxctl config check FILE..."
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
        assert!(matches!(
            arguments(&["trace".into(), "0x1234".into(), "1".into(), "5".into(),])
                .unwrap()
                .unwrap()
                .1,
            someipx_ipc::Command::TraceRequests {
                service_id: 0x1234,
                method: 1,
                seconds: 5,
                include_direct: false,
            }
        ));
        assert!(matches!(
            arguments(&[
                "trace".into(),
                "0x1234".into(),
                "1".into(),
                "5".into(),
                "--include-direct".into(),
            ])
            .unwrap()
            .unwrap()
            .1,
            someipx_ipc::Command::TraceRequests {
                service_id: 0x1234,
                method: 1,
                seconds: 5,
                include_direct: true,
            }
        ));
        assert!(matches!(
            arguments(&["security".into(), "reload".into()])
                .unwrap()
                .unwrap()
                .1,
            someipx_ipc::Command::ReloadSecurity
        ));
        assert!(matches!(
            arguments(&["domain".into(), "pause".into(), "dom_a".into()])
                .unwrap()
                .unwrap()
                .1,
            someipx_ipc::Command::PauseDomain { domain } if domain == "dom_a"
        ));
        assert!(matches!(
            arguments(&["domain".into(), "resume".into(), "dom_a".into()])
                .unwrap()
                .unwrap()
                .1,
            someipx_ipc::Command::ResumeDomain { domain } if domain == "dom_a"
        ));
        assert!(matches!(
            arguments(&[
                "events".into(),
                "--domain".into(),
                "dom_a".into(),
                "--category".into(),
                "sd".into(),
                "--limit".into(),
                "128".into(),
            ])
            .unwrap()
            .unwrap()
            .1,
            someipx_ipc::Command::FlightEvents {
                domain: Some(d),
                category: Some(c),
                limit: 128,
            } if d == "dom_a" && c == "sd"
        ));
        assert!(arguments(&["events".into(), "--category".into(), "bogus".into()]).is_err());
        assert!(arguments(&["events".into(), "--limit".into(), "0".into()]).is_err());
        assert!(matches!(
            arguments(&[
                "log".into(),
                "level".into(),
                "warn".into(),
                "--filter".into(),
                "network.sd=debug".into(),
                "--duration".into(),
                "30".into()
            ])
            .unwrap()
            .unwrap()
            .1,
            someipx_ipc::Command::SetLogFilter {
                spec: Some(spec),
                rate_limit: None,
                duration_secs: Some(30),
            } if spec == "warn,network.sd=debug"
        ));
        assert!(matches!(
            arguments(&[
                "log".into(),
                "rate-limit".into(),
                "off".into(),
                "--duration".into(),
                "60".into()
            ])
            .unwrap()
            .unwrap()
            .1,
            someipx_ipc::Command::SetLogFilter {
                spec: None,
                rate_limit: Some(rl),
                duration_secs: Some(60),
            } if rl == "off"
        ));
        assert!(matches!(
            arguments(&["log".into(), "reset".into()])
                .unwrap()
                .unwrap()
                .1,
            someipx_ipc::Command::SetLogFilter {
                spec: None,
                rate_limit: None,
                duration_secs: None,
            }
        ));
        for bad in [
            vec!["security"],
            vec!["security", "other"],
            vec!["domain"],
            vec!["domain", "pause"],
            vec!["domain", "stop", "dom_a"],
            vec!["domain", "pause", "--socket"],
            vec!["log"],
            vec!["log", "other"],
            vec!["log", "level"],
            vec!["log", "level", "bogus"],
            vec!["log", "level", "debug", "--duration", "0"],
            vec!["log", "level", "debug", "--duration", "3601"],
            vec!["log", "level", "debug", "--filter", "missing_eq"],
            vec!["log", "reset", "--duration", "10"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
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

    #[test]
    fn config_report_includes_effective_qos() {
        use someipx_config::{ConfigDocument, ConfigStore};
        let text = "schema_version=1\n[[domains]]\nname='qos'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.qos.discovery]\ndscp=48\n[domains.qos.transport]\ndscp=26\nso_priority=3\n[[services]]\ndomain='qos'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=31100\n[services.qos]\ndscp=46\n[[services.methods]]\nid=1\ntransport='udp'\n";
        let mut store = ConfigStore::new();
        store
            .attach(
                "check",
                vec![ConfigDocument::parse("qos.toml", text).unwrap()],
            )
            .unwrap();
        let report = config_report(store.effective());
        assert_eq!(report["domains"][0]["qos"]["discovery"]["dscp"], 48);
        assert_eq!(report["domains"][0]["qos"]["udp"]["dscp"], 26);
        assert_eq!(report["domains"][0]["qos"]["udp"]["so_priority"], 3);
        assert_eq!(report["services"][0]["qos"]["udp"]["dscp"], 46);
        assert_eq!(report["services"][0]["qos"]["udp"]["so_priority"], 3);
    }

    #[test]
    fn config_report_includes_cyclic_offer_zero_and_member_tp_separation() {
        use someipx_config::{ConfigDocument, ConfigStore};
        let text = "schema_version=1\n\
            [[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\ntp_separation_time_us=400\n\
            [domains.discovery]\ntarget='239.255.1.1:30490'\n\
            [domains.discovery.offer]\ncyclic_offer_ms=0\n\
            [[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=31100\nttl_seconds=16777215\ntp_separation_time_us=150\n\
            [[services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us=0\n\
            [[services.methods]]\nid=2\ntransport='udp'\n\
            [[services.events]]\nid=0x8001\ngroups=[1]\ntransport='udp'\ntp_separation_time_us=900\n";
        let mut store = ConfigStore::new();
        store
            .attach(
                "check",
                vec![ConfigDocument::parse("tp.toml", text).unwrap()],
            )
            .unwrap();
        let report = config_report(store.effective());
        assert_eq!(report["domains"][0]["tp_separation_time_us"], 400);
        assert_eq!(
            report["domains"][0]["discovery"]["offer"]["cyclic_offer_ms"],
            0
        );
        assert_eq!(report["services"][0]["offer_timing"]["cyclic_offer_ms"], 0);
        assert_eq!(report["services"][0]["tp_separation_time_us"], 150);
        let members = report["services"][0]["member_tp_separation_time_us"]
            .as_array()
            .unwrap();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0]["member"], 1);
        assert_eq!(members[0]["tp_separation_time_us"], 0);
        assert_eq!(members[1]["member"], 2);
        assert_eq!(members[1]["tp_separation_time_us"], 150);
        assert_eq!(members[2]["member"], 0x8001);
        assert_eq!(members[2]["tp_separation_time_us"], 900);
    }
}

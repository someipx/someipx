//! Standalone Rust SDK application helper for IPv6 + TLS/DTLS + E2E interop (PR-063).
//! Compiled directly by `tests/integration/ipv6_secure_e2e_interop.py` via `rustc`.
use someipx_sdk::{
    Application, Config, E2eStatus, ErrorCode, EventNotification, Instance, MethodResponse,
    MethodResult, MinorMatch, ProfileCheckStatus, RequestOutcome, ResponseKind, ReturnCode,
    ServiceAvailability, ServiceId, ServiceMatch, ServiceToken, SmState, SubscriptionState,
    SubscriptionStatus,
};
use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

const SERVICE: ServiceId = ServiceId {
    service_id: 0x6301,
    instance_id: 1,
    major: 1,
    minor: 0,
};
const EVENT_ID: u16 = 0x8001;

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn from_hex(text: &str) -> Vec<u8> {
    if text == "-" || text.is_empty() {
        return Vec::new();
    }
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
        .collect()
}

fn fmt_profile(e2e: Option<E2eStatus>) -> &'static str {
    match e2e.map(|s| s.profile) {
        None => "None",
        Some(ProfileCheckStatus::Ok) => "Ok",
        Some(ProfileCheckStatus::OkSomeLost) => "OkSomeLost",
        Some(ProfileCheckStatus::Repeated) => "Repeated",
        Some(ProfileCheckStatus::WrongSequence) => "WrongSequence",
        Some(ProfileCheckStatus::NoNewData) => "NoNewData",
        Some(ProfileCheckStatus::Error) => "Error",
    }
}

fn fmt_state(e2e: Option<E2eStatus>) -> &'static str {
    match e2e.and_then(|s| s.state) {
        None => "None",
        Some(SmState::NoData) => "NoData",
        Some(SmState::Init) => "Init",
        Some(SmState::Valid) => "Valid",
        Some(SmState::Invalid) => "Invalid",
    }
}

fn fmt_err(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Transport => "Transport",
        ErrorCode::Timeout => "Timeout",
        ErrorCode::Unavailable => "Unavailable",
        ErrorCode::Cancelled => "Cancelled",
        ErrorCode::Disconnected => "Disconnected",
        ErrorCode::InvalidMessage => "InvalidMessage",
        ErrorCode::InvalidConfig => "InvalidConfig",
        _ => "Other",
    }
}

fn emit_line(out_lock: &Mutex<()>, line: &str) {
    let _guard = out_lock.lock().unwrap();
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{line}").unwrap();
    stdout.flush().unwrap();
}

fn run_provider(app: &Application) {
    let out_lock = Arc::new(Mutex::new(()));
    for method in [1u16, 2u16, 3u16] {
        let lock_clone = Arc::clone(&out_lock);
        app.register_request_handler(SERVICE, method, move |req| {
            let line = format!(
                "REQ method={} profile={} state={} len={} hex={}",
                method,
                fmt_profile(req.e2e),
                fmt_state(req.e2e),
                req.payload.len(),
                to_hex(req.payload.as_slice()),
            );
            emit_line(&lock_clone, &line);
            MethodResponse::response(ReturnCode::Ok, req.payload)
        })
        .expect("register_request_handler");
    }
    app.offer_service(SERVICE).expect("offer_service");
    emit_line(&out_lock, "READY");

    let stdin = std::io::stdin();
    for raw_line in stdin.lock().lines() {
        let Ok(line) = raw_line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "QUIT" {
            break;
        }
        if let Some(hex_arg) = trimmed.strip_prefix("PUB ") {
            let data = from_hex(hex_arg.trim());
            app.publish_event(SERVICE, EVENT_ID, data.into())
                .expect("publish_event submit")
                .wait_blocking(Duration::from_secs(5))
                .expect("publish_event wait");
            emit_line(&out_lock, "PUB_OK");
        } else {
            panic!("unknown provider command: {trimmed}");
        }
    }
    let _ = app.stop_offer_service(SERVICE);
    app.shutdown_blocking().expect("shutdown_blocking");
    emit_line(&out_lock, "BYE");
}

fn run_consumer(app: &Application) {
    let out_lock = Arc::new(Mutex::new(()));
    let (avail_tx, avail_rx) = mpsc::channel::<ServiceToken>();
    let watch = app
        .watch_service(
            ServiceMatch {
                service_id: SERVICE.service_id,
                instance: Instance::Exact(SERVICE.instance_id),
                major: SERVICE.major,
                minor: MinorMatch::Exact(SERVICE.minor),
                domain: None,
            },
            move |availability| {
                if let ServiceAvailability::Available(tok) = availability {
                    let _ = avail_tx.send(tok);
                }
            },
        )
        .expect("watch_service");

    emit_line(&out_lock, "CONNECTED");

    let mut held_token: Option<ServiceToken> = None;
    let mut held_sub = None;
    let (ev_tx, ev_rx) = mpsc::channel::<EventNotification>();

    let stdin = std::io::stdin();
    for raw_line in stdin.lock().lines() {
        let Ok(line) = raw_line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts[0] {
            "RESOLVE" => {
                let timeout_ms: u64 = parts[1].parse().unwrap();
                match avail_rx.recv_timeout(Duration::from_millis(timeout_ms)) {
                    Ok(tok) => {
                        held_token = Some(tok);
                        emit_line(&out_lock, "RESOLVED");
                    }
                    Err(_) => emit_line(&out_lock, "RESOLVE_ERR Timeout"),
                }
            }
            "SUB" => {
                let timeout_ms: u64 = parts[1].parse().unwrap();
                let tok = held_token.as_ref().expect("token before SUB");
                let tx_clone = ev_tx.clone();
                let (st_tx, st_rx) = mpsc::channel::<SubscriptionState>();
                let sub = app
                    .subscribe(
                        tok,
                        EVENT_ID,
                        move |note| {
                            let _ = tx_clone.send(note);
                        },
                        move |status| {
                            if let SubscriptionStatus::State(s) = status {
                                let _ = st_tx.send(s);
                            }
                        },
                    )
                    .expect("subscribe");
                let deadline = Instant::now() + Duration::from_millis(timeout_ms);
                let mut active = false;
                while Instant::now() < deadline {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    match st_rx.recv_timeout(rem) {
                        Ok(SubscriptionState::Active) => {
                            active = true;
                            break;
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                assert!(active, "subscription did not reach Active within deadline");
                held_sub = Some(sub);
                emit_line(&out_lock, "SUB_ACTIVE");
            }
            "NEXT_EVENT" => {
                let timeout_ms: u64 = parts[1].parse().unwrap();
                match ev_rx.recv_timeout(Duration::from_millis(timeout_ms)) {
                    Ok(note) => {
                        let msg = format!(
                            "EVENT profile={} state={} len={} hex={}",
                            fmt_profile(note.e2e),
                            fmt_state(note.e2e),
                            note.payload.len(),
                            to_hex(note.payload.as_slice()),
                        );
                        emit_line(&out_lock, &msg);
                    }
                    Err(_) => emit_line(&out_lock, "EVENT_TIMEOUT"),
                }
            }
            "CALL_HEX" => {
                let method: u16 = parts[1].parse().unwrap();
                let timeout_ms: u64 = parts[2].parse().unwrap();
                let payload = from_hex(parts[3]);
                let tok = held_token.as_ref().expect("token before CALL_HEX");
                let (res_tx, res_rx) = mpsc::channel::<MethodResult>();
                app.call_with(
                    tok,
                    method,
                    payload.into(),
                    Duration::from_millis(timeout_ms),
                    0,
                    Some(move |res| {
                        let _ = res_tx.send(res);
                    }),
                )
                .expect("call_with");
                let res = res_rx
                    .recv_timeout(Duration::from_millis(timeout_ms + 3000))
                    .expect("call_with callback completion");
                match res.outcome {
                    RequestOutcome::Response(resp) => {
                        let kind_str = match resp.kind {
                            ResponseKind::Response => "Response",
                            ResponseKind::Error => "Error",
                        };
                        let rc_u8 = u8::from(resp.return_code);
                        let msg = format!(
                            "CALL_RESP method={} kind={} rc={} profile={} state={} len={} hex={}",
                            method,
                            kind_str,
                            rc_u8,
                            fmt_profile(res.e2e),
                            fmt_state(res.e2e),
                            resp.payload.len(),
                            to_hex(resp.payload.as_slice()),
                        );
                        emit_line(&out_lock, &msg);
                    }
                    RequestOutcome::Failed(err) => {
                        let msg = format!(
                            "CALL_ERR method={} err={} profile={} state={}",
                            method,
                            fmt_err(err.code),
                            fmt_profile(res.e2e),
                            fmt_state(res.e2e),
                        );
                        emit_line(&out_lock, &msg);
                    }
                    RequestOutcome::Sent => panic!("unexpected Sent for RR call"),
                }
            }
            "QUIT" => break,
            other => panic!("unknown consumer command: {other}"),
        }
    }
    drop(held_sub);
    drop(held_token);
    let _ = app.stop_watch_service(&watch);
    app.shutdown_blocking().expect("shutdown_blocking");
    emit_line(&out_lock, "BYE");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 4, "usage: ipv6_e2e_app <provider|consumer> <sock> <cfg>");
    let role = &args[1];
    let sock = &args[2];
    let cfg = Config::from_file(&args[3]).expect("load config");
    let app = Application::connect_blocking(sock, format!("rs-{role}"), cfg)
        .expect("connect_blocking");
    match role.as_str() {
        "provider" => run_provider(&app),
        "consumer" => run_consumer(&app),
        other => panic!("unknown role {other}"),
    }
}

//! Benchmarks the current public Application API; no preserved SDK or private IPC client.
use serde_json::json;
use someipx_sdk::{
    Application, Config, MethodResponse, MethodResult, Payload, RequestOutcome, ServiceId,
    ServiceToken,
};
use std::{
    io::{Read, Write},
    net::{TcpListener, UdpSocket},
    sync::{
        Arc, Barrier, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
const WAIT: Duration = Duration::from_secs(15);
const IPC_WAIT: Duration = Duration::from_secs(3);
const MULTI_DOMAINS: usize = 4;
fn service(i: usize) -> ServiceId {
    ServiceId {
        service_id: 0x5000 + i as u16,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}
fn interface() -> &'static str {
    if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
}
fn domain_service_config(domain_index: usize) -> String {
    let reservation = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    format!(
        "schema_version=1\n[[domains]]\nname='perf-{domain_index}'\ninterface='{}'\naddress='127.0.0.1'\n[[services]]\ndomain='perf-{domain_index}'\nservice_id={}\ninstance_id=1\nmajor=1\nudp_port={port}\ngroups=[1]\n[[services.methods]]\nid=1\ntransport='udp'\n[[services.events]]\nid=32769\ngroups=[1]\ntransport='udp'\n",
        interface(),
        service(domain_index).service_id,
    )
}
fn local_config() -> String {
    domain_service_config(0)
}
fn connect(path: &str, name: &str, config: &str) -> Application {
    Application::connect_blocking(path, name, Config::from_toml(config).unwrap()).unwrap()
}
fn submit(
    app: &Application,
    token: &ServiceToken,
    payload: Payload,
) -> mpsc::Receiver<MethodResult> {
    let (tx, rx) = mpsc::channel();
    app.call_with(
        token,
        1,
        payload,
        WAIT,
        0,
        Some(move |r: MethodResult| {
            let _ = tx.send(r);
        }),
    )
    .unwrap();
    rx
}
fn verify(rx: mpsc::Receiver<MethodResult>, expected: &Payload) {
    verify_result(rx.recv_timeout(WAIT).unwrap(), expected);
}
fn verify_result(result: MethodResult, expected: &Payload) {
    match result.outcome {
        RequestOutcome::Response(response) => {
            assert_eq!(response.kind, someipx_sdk::ResponseKind::Response);
            assert_eq!(response.return_code, someipx_sdk::ReturnCode::Ok);
            assert_eq!(response.payload.as_slice(), expected.as_slice());
        }
        other => panic!("unexpected result: {other:?}"),
    }
}
// Optional, single-client pacing for shared or production-like hosts. Never
// catch up after a delayed start, and keep the sleep outside latency samples.
struct IpcPacer {
    interval: Duration,
    last_start: Option<Instant>,
}
impl IpcPacer {
    fn new(rate: u32) -> Self {
        Self {
            interval: Duration::from_nanos(1_000_000_000_u64.div_ceil(u64::from(rate))),
            last_start: None,
        }
    }
    fn before_call(&mut self) {
        if let Some(start) = self.last_start {
            let next = start + self.interval;
            while let Some(left) = next.checked_duration_since(Instant::now()) {
                if left.is_zero() {
                    break;
                }
                thread::sleep(left);
            }
        }
        self.last_start = Some(Instant::now());
    }
}

enum IpcCompletion {
    Async,
    Registered(Arc<(Mutex<Option<MethodResult>>, Condvar)>),
    Once,
}
impl IpcCompletion {
    fn new(app: &Application, token: &ServiceToken, name: &str) -> Self {
        match name {
            "async" => Self::Async,
            "registered" => {
                let result = Arc::new((Mutex::new(None), Condvar::new()));
                let handler = result.clone();
                app.register_method_result_handler(token, 1, move |value| {
                    assert!(handler.0.lock().unwrap().replace(value).is_none());
                    handler.1.notify_one();
                })
                .unwrap();
                Self::Registered(result)
            }
            "once" => Self::Once,
            _ => panic!("unknown completion: {name}"),
        }
    }

    async fn call(&self, app: &Application, token: &ServiceToken, payload: &Payload) {
        match self {
            Self::Async => {
                let response = app.call(token, 1, payload.clone(), IPC_WAIT).await.unwrap();
                assert_eq!(response.kind, someipx_sdk::ResponseKind::Response);
                assert_eq!(response.return_code, someipx_sdk::ReturnCode::Ok);
                assert_eq!(response.payload.as_slice(), payload.as_slice());
            }
            Self::Registered(result) => {
                app.call_with(
                    token,
                    1,
                    payload.clone(),
                    IPC_WAIT,
                    0,
                    None::<fn(MethodResult)>,
                )
                .unwrap();
                let (mut value, _) = result
                    .1
                    .wait_timeout_while(result.0.lock().unwrap(), IPC_WAIT, |v| v.is_none())
                    .unwrap();
                verify_result(value.take().expect("no method result"), payload);
            }
            Self::Once => {
                let (tx, rx) = mpsc::channel();
                app.call_with(
                    token,
                    1,
                    payload.clone(),
                    IPC_WAIT,
                    0,
                    Some(move |value| {
                        tx.send(value).unwrap();
                    }),
                )
                .unwrap();
                verify_result(rx.recv_timeout(IPC_WAIT).unwrap(), payload);
            }
        }
    }
}
fn distribution(mut values: Vec<f64>) -> serde_json::Value {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    json!({"samples":n,"p50_us":values[n/2],"p95_us":values[n*95/100],"p99_us":values[n*99/100],"max_us":values[n-1]})
}
// Sample the same processes before and after the timed loop. The client
// and provider can share a process (local) or use independent SDKs (ipc).
fn cpu_seconds() -> (f64, f64) {
    let daemon = std::env::var("SX_DAEMON_PID").unwrap();
    let mut pids = format!("{daemon},{}", std::process::id());
    if let Ok(provider) = std::env::var("SX_PROVIDER_PID") {
        pids.push(',');
        pids.push_str(&provider);
    }
    read_cpu(&daemon, &pids)
}

#[cfg(target_os = "linux")]
fn read_cpu(daemon: &str, pids: &str) -> (f64, f64) {
    // ps rounds CPU time to whole seconds on Linux.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    assert!(hz > 0);
    let mut cpu = (0., 0.);
    for pid in pids.split(',') {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let mut fields = stat.rsplit_once(')').unwrap().1.split_whitespace().skip(11);
        let ticks = fields.next().unwrap().parse::<u64>().unwrap()
            + fields.next().unwrap().parse::<u64>().unwrap();
        let seconds = ticks as f64 / hz as f64;
        if pid == daemon {
            cpu.0 = seconds;
        } else {
            cpu.1 += seconds;
        }
    }
    cpu
}

#[cfg(not(target_os = "linux"))]
fn read_cpu(daemon: &str, pids: &str) -> (f64, f64) {
    let output = std::process::Command::new("ps")
        .args(["-o", "pid=,time=", "-p", pids])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert_eq!(text.lines().count(), pids.split(',').count());
    let mut cpu = (0., 0.);
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let pid = fields.next().unwrap();
        let seconds = fields
            .next()
            .unwrap()
            .split(':')
            .fold(0.0, |v, n| v * 60.0 + n.parse::<f64>().unwrap());
        if pid == daemon {
            cpu.0 = seconds;
        } else {
            cpu.1 += seconds;
        }
    }
    cpu
}
fn snapshot(path: &str) -> serde_json::Value {
    let ctl = std::env::var_os("SOMEIPX_CTL")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("someipxctl")
        });
    let output = std::process::Command::new(ctl)
        .args(["--socket", path, "status"])
        .output()
        .unwrap();
    assert!(output.status.success());
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["Ok"]["Snapshot"]["value"]
        .clone()
}
fn runtime_lock_delta(before: &serde_json::Value, after: &serde_json::Value) -> serde_json::Value {
    let before_lock = &before["diagnostics"]["runtime_lock"];
    let after_lock = &after["diagnostics"]["runtime_lock"];
    let diff = |left: &serde_json::Value, right: &serde_json::Value, field: &str| {
        right[field]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(left[field].as_u64().unwrap_or(0))
    };
    let lock_calls = diff(before_lock, after_lock, "lock_calls");
    let lock_contended = diff(before_lock, after_lock, "lock_contended");
    let lock_wait_ns = diff(before_lock, after_lock, "lock_wait_ns");
    let lock_hold_ns = diff(before_lock, after_lock, "lock_hold_ns");
    let contention_ratio = if lock_calls > 0 {
        lock_contended as f64 / lock_calls as f64
    } else {
        0.0
    };
    let shards = after_lock
        .get("shards")
        .and_then(|v| v.as_array())
        .map(|after_shards| {
            let before_shards = before_lock.get("shards").and_then(|v| v.as_array());
            after_shards
                .iter()
                .enumerate()
                .map(|(index, after_shard)| {
                    let shard_id = after_shard["shard"].as_u64().unwrap_or(index as u64);
                    let before_shard = before_shards
                        .and_then(|arr| {
                            arr.iter()
                                .find(|item| item["shard"].as_u64() == Some(shard_id))
                                .or_else(|| arr.get(index))
                        })
                        .unwrap_or(&serde_json::Value::Null);
                    let calls = diff(before_shard, after_shard, "lock_calls");
                    let contended = diff(before_shard, after_shard, "lock_contended");
                    let wait_ns = diff(before_shard, after_shard, "lock_wait_ns");
                    let hold_ns = diff(before_shard, after_shard, "lock_hold_ns");
                    let ratio = if calls > 0 {
                        contended as f64 / calls as f64
                    } else {
                        0.0
                    };
                    json!({
                        "shard": shard_id,
                        "lock_calls": calls,
                        "lock_contended": contended,
                        "contention_ratio": ratio,
                        "lock_wait_ns": wait_ns,
                        "lock_hold_ns": hold_ns,
                    })
                })
                .collect::<Vec<_>>()
        });
    json!({
        "lock_calls": lock_calls,
        "lock_contended": lock_contended,
        "contention_ratio": contention_ratio,
        "lock_wait_ns": lock_wait_ns,
        "lock_hold_ns": lock_hold_ns,
        "shards": shards,
    })
}
fn echo_peer() -> (u16, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let done = stop.clone();
    let thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !done.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // Accepted sockets can inherit O_NONBLOCK on macOS.
                    stream.set_nonblocking(false).unwrap();
                    stream.set_nodelay(true).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(100)))
                        .unwrap();
                    let worker_done = done.clone();
                    workers.push(thread::spawn(move || {
                        while !worker_done.load(Ordering::Relaxed) {
                            let mut header = [0; 16];
                            match stream.read_exact(&mut header) {
                                Ok(()) => {}
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::WouldBlock
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let n =
                                u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize - 8;
                            assert!(n <= 8 * 1024 * 1024);
                            let mut body = vec![0; n];
                            if stream.read_exact(&mut body).is_err() {
                                break;
                            }
                            header[14] = 128;
                            if stream
                                .write_all(&header)
                                .and_then(|_| stream.write_all(&body))
                                .is_err()
                            {
                                break;
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(1))
                }
                Err(_) => break,
            }
        }
        for worker in workers {
            let _ = worker.join();
        }
    });
    (port, stop, thread)
}
fn offer(path: &str, config: &str) -> Application {
    let p = connect(path, "perf-provider", config);
    p.register_request_handler(service(0), 1, |r| {
        MethodResponse::response(someipx_sdk::ReturnCode::Ok, r.payload)
    })
    .unwrap();
    p.offer_service(service(0)).unwrap();
    p
}
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let path = &args[1];
    let mode = args[2].as_str();
    if mode == "provider" {
        let config = local_config();
        let app = offer(path, &config);
        println!("{}", json!({"config":config}));
        std::io::stdout().flush().unwrap();
        let mut stop = String::new();
        std::io::stdin().read_line(&mut stop).unwrap();
        app.shutdown_blocking().unwrap();
        return;
    }
    let size: usize = args[3].parse().unwrap();
    let count: usize = args[4].parse().unwrap();
    let samples: usize = args[5].parse().unwrap();
    assert!(count > 0 && samples > 0);
    let payload: Payload = (0..size)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>()
        .into();
    if matches!(mode, "ipc" | "multi-domain-rr" | "multi-domain-events") {
        // An assertion failure in a worker thread must abort immediately instead
        // of leaving sibling threads blocked at a measurement barrier.
        let report_panic = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |panic| {
            report_panic(panic);
            std::process::abort();
        }));
    }
    if mode == "multi-domain-events" {
        assert!(
            count >= MULTI_DOMAINS && count.is_multiple_of(MULTI_DOMAINS),
            "multi-domain-events requires subscriber count to be a positive multiple of {MULTI_DOMAINS}"
        );
        let subs_per_domain = count / MULTI_DOMAINS;
        let mut collaborators = Vec::with_capacity(MULTI_DOMAINS);
        let mut publishers = Vec::with_capacity(MULTI_DOMAINS);
        let mut subscribers = Vec::with_capacity(count);
        let mut domain_receivers = Vec::with_capacity(MULTI_DOMAINS);
        for d in 0..MULTI_DOMAINS {
            let cfg = domain_service_config(d);
            let svc = service(d);
            // A second provider owning method 1 makes the service collaborative so
            // local direct grants are never proposed and every publish exercises
            // centralized delivery + network_publications + event_bridge draining.
            let collab = connect(path, &format!("perf-collab-{d}"), &cfg);
            collab
                .register_request_handler(svc, 1, |r| {
                    MethodResponse::response(someipx_sdk::ReturnCode::Ok, r.payload)
                })
                .unwrap();
            collab.offer_service(svc).unwrap();
            let publisher = connect(path, &format!("perf-pub-{d}"), &cfg);
            publisher.offer_service(svc).unwrap();
            let mut rxs = Vec::with_capacity(subs_per_domain);
            for j in 0..subs_per_domain {
                let sub = connect(path, &format!("perf-sub-{d}-{j}"), &cfg);
                let token = sub.resolve_service_blocking(svc.into(), WAIT).unwrap();
                let (tx, rx) = mpsc::channel();
                sub.subscribe(
                    &token,
                    32769,
                    move |event| {
                        let _ = tx.send(event.payload);
                    },
                    |_| {},
                )
                .unwrap()
                .wait_active_blocking(WAIT)
                .unwrap();
                rxs.push(rx);
                subscribers.push(sub);
            }
            collaborators.push(collab);
            publishers.push((svc, publisher));
            domain_receivers.push(rxs);
        }
        assert_eq!(
            snapshot(path)["direct"]["active_grants"].as_u64(),
            Some(0),
            "multi-domain-events must not install direct grants"
        );
        let barrier = Arc::new(Barrier::new(MULTI_DOMAINS + 1));
        let mut tasks = Vec::with_capacity(MULTI_DOMAINS);
        for ((svc, publisher), rxs) in publishers.iter().zip(domain_receivers) {
            let svc = *svc;
            let publisher = publisher.clone();
            let payload = payload.clone();
            let barrier = barrier.clone();
            tasks.push(thread::spawn(move || {
                let round = || {
                    publisher
                        .publish_event(svc, 32769, payload.clone())
                        .unwrap()
                        .wait_blocking(WAIT)
                        .unwrap();
                    for rx in &rxs {
                        assert_eq!(
                            rx.recv_timeout(WAIT).unwrap().as_slice(),
                            payload.as_slice()
                        );
                    }
                };
                for _ in 0..50 {
                    round();
                }
                barrier.wait();
                barrier.wait();
                let mut values = Vec::with_capacity(samples);
                for _ in 0..samples {
                    let t = Instant::now();
                    round();
                    values.push(t.elapsed().as_secs_f64() * 1e6);
                }
                barrier.wait();
                barrier.wait();
                values
            }));
        }
        barrier.wait();
        let before_snapshot = snapshot(path);
        let cpu_start = cpu_seconds();
        let start = Instant::now();
        barrier.wait();
        barrier.wait();
        let elapsed = start.elapsed().as_secs_f64();
        let end_cpu = cpu_seconds();
        barrier.wait();
        let after_snapshot = snapshot(path);
        let mut latencies = Vec::with_capacity(MULTI_DOMAINS);
        let mut all_values = Vec::with_capacity(samples * MULTI_DOMAINS);
        for task in tasks {
            let values = task.join().unwrap();
            all_values.extend_from_slice(&values);
            latencies.push(distribution(values));
        }
        let pooled_latency = distribution(all_values);
        let before_grants = before_snapshot["direct"]["active_grants"].as_u64();
        let after_grants = after_snapshot["direct"]["active_grants"].as_u64();
        assert_eq!(
            before_grants,
            Some(0),
            "multi-domain-events direct.active_grants before window must be 0"
        );
        assert_eq!(
            after_grants,
            Some(0),
            "multi-domain-events direct.active_grants after window must be 0"
        );
        let cpu = end_cpu.0 - cpu_start.0;
        let apps_cpu = end_cpu.1 - cpu_start.1;
        let operations = samples * MULTI_DOMAINS;
        let lock_delta = runtime_lock_delta(&before_snapshot, &after_snapshot);
        println!(
            "{}",
            json!({
                "mode": mode,
                "domains": MULTI_DOMAINS,
                "ipc_max_rps": null,
                "ipc_completion": null,
                "payload_bytes": size,
                "clients": count,
                "samples_per_client": samples,
                "warmup_per_client": 50,
                "elapsed_seconds": elapsed,
                "daemon_cpu_seconds_measured": cpu,
                "app_cpu_seconds_measured": apps_cpu,
                "daemon_cpu_us_per_op": cpu * 1e6 / operations as f64,
                "app_cpu_us_per_op": apps_cpu * 1e6 / operations as f64,
                "daemon_cpu_percent_measured": cpu / elapsed * 100.0,
                "operations_per_second": operations as f64 / elapsed,
                "business_calls_per_second": (samples * count) as f64 / elapsed,
                "latencies": latencies,
                "pooled_latency": pooled_latency,
                "runtime_lock_delta": lock_delta,
                "direct_bypass_check": {
                    "before_active_grants": before_grants,
                    "after_active_grants": after_grants,
                    "verified_zero_direct_grants": before_grants == Some(0) && after_grants == Some(0),
                },
                "snapshot": after_snapshot,
                "errors": 0,
                "driver": "public Application API; multi-domain-events measures collaborative publish plus all subscriber deliveries across 4 domains with direct.active_grants == 0"
            })
        );
        for sub in subscribers {
            sub.shutdown_blocking().unwrap();
        }
        for (_, publisher) in publishers {
            publisher.shutdown_blocking().unwrap();
        }
        for collab in collaborators {
            collab.shutdown_blocking().unwrap();
        }
        return;
    }
    let config = if mode == "ipc" {
        args[6].clone()
    } else {
        local_config()
    };
    let provider =
        (!matches!(mode, "network" | "multi-domain-rr" | "ipc")).then(|| offer(path, &config));
    let mut peers = Vec::new();
    let mut clients = Vec::new();
    if mode == "multi-domain-rr" {
        assert!(
            count >= MULTI_DOMAINS && count.is_multiple_of(MULTI_DOMAINS),
            "multi-domain-rr requires client count to be a positive multiple of {MULTI_DOMAINS}"
        );
        let mut domain_ports = Vec::with_capacity(MULTI_DOMAINS);
        for _ in 0..MULTI_DOMAINS {
            let (port, stop, task) = echo_peer();
            peers.push((stop, task));
            domain_ports.push(port);
        }
        for i in 0..count {
            let d = i % MULTI_DOMAINS;
            let port = domain_ports[d];
            let text = format!(
                "schema_version=1\n[[domains]]\nname='perf-{d}'\ninterface='{}'\naddress='127.0.0.1'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='perf-{d}'\nservice_id={}\ninstance_id=1\nmajor=1\ntcp_port={port}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n",
                interface(),
                service(d).service_id
            );
            let app = connect(path, &format!("perf-client-{i}"), &text);
            let token = app
                .resolve_service_blocking(service(d).into(), WAIT)
                .unwrap();
            clients.push((app, token));
        }
    } else {
        for i in 0..count {
            let text = if mode == "network" {
                let (port, stop, task) = echo_peer();
                peers.push((stop, task));
                format!(
                    "schema_version=1\n[[domains]]\nname='perf-{i}'\ninterface='{}'\naddress='127.0.0.1'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='perf-{i}'\nservice_id={}\ninstance_id=1\nmajor=1\ntcp_port={port}\n[[remote_services.methods]]\nid=1\ntransport='tcp'\n",
                    interface(),
                    service(i).service_id
                )
            } else {
                config.clone()
            };
            let app = connect(path, &format!("perf-client-{i}"), &text);
            let token = app
                .resolve_service_blocking(
                    service(if mode == "network" { i } else { 0 }).into(),
                    WAIT,
                )
                .unwrap();
            clients.push((app, token));
        }
    }
    // Setup is outside the measured section. With an explicit direct policy,
    // don't let the first warm-up calls race the asynchronous grant installation.
    if std::env::var_os("SX_REQUIRE_DIRECT").is_some() {
        assert_eq!(mode, "ipc");
        let deadline = Instant::now() + WAIT;
        loop {
            let direct = &snapshot(path)["direct"];
            if direct["active_grants"].as_u64() == Some(count as u64)
                && direct["centralized_calls_forwarded"].as_u64() == Some(0)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected {count} installed direct grants before warm-up, got {direct}"
            );
            thread::sleep(Duration::from_millis(3));
        }
    }
    let completion = args.get(7).map_or("once", String::as_str);
    let ipc_rate = std::env::var("SX_IPC_MAX_RPS").ok().map(|value| {
        let rate = value
            .parse::<u32>()
            .expect("SX_IPC_MAX_RPS must be an integer");
        assert!(
            mode == "ipc" && count == 1 && rate > 0,
            "pacing requires one IPC client and a positive rate"
        );
        rate
    });
    let mut latencies = Vec::new();
    let mut pooled_latency = None;
    let before_snapshot;
    let cpu_start;
    let start;
    let end;
    let measured_cpu;
    if mode == "fanout" {
        let mut receivers = Vec::new();
        for (app, token) in &clients {
            let (tx, rx) = mpsc::channel();
            app.subscribe(
                token,
                32769,
                move |event| {
                    let _ = tx.send(event.payload);
                },
                |_| {},
            )
            .unwrap()
            .wait_active_blocking(WAIT)
            .unwrap();
            receivers.push(rx);
        }
        let round = || {
            provider
                .as_ref()
                .unwrap()
                .publish_event(service(0), 32769, payload.clone())
                .unwrap()
                .wait_blocking(WAIT)
                .unwrap();
            for rx in &receivers {
                assert_eq!(
                    rx.recv_timeout(WAIT).unwrap().as_slice(),
                    payload.as_slice()
                );
            }
        };
        for _ in 0..50 {
            round();
        }
        before_snapshot = snapshot(path);
        cpu_start = cpu_seconds();
        start = Instant::now();
        let mut values = Vec::new();
        for _ in 0..samples {
            let t = Instant::now();
            round();
            values.push(t.elapsed().as_secs_f64() * 1e6);
        }
        end = Instant::now();
        measured_cpu = cpu_seconds();
        latencies.push(distribution(values));
    } else if mode == "hol" {
        let (app, token) = &clients[0];
        for _ in 0..10 {
            verify(submit(app, token, payload.clone()), &payload);
        }
        before_snapshot = snapshot(path);
        cpu_start = cpu_seconds();
        start = Instant::now();
        let mut values = Vec::new();
        for _ in 0..samples {
            let calls: Vec<_> = (0..4)
                .map(|_| submit(app, token, payload.clone()))
                .collect();
            let t = Instant::now();
            let grant = app
                .resolve_service_blocking(service(0).into(), WAIT)
                .unwrap();
            app.release_service(&grant).unwrap();
            values.push(t.elapsed().as_secs_f64() * 1e6);
            for call in calls {
                verify(call, &payload);
            }
        }
        end = Instant::now();
        measured_cpu = cpu_seconds();
        latencies.push(distribution(values));
    } else if mode == "ipc" {
        let barrier = Arc::new(Barrier::new(count + 1));
        let mut tasks = Vec::new();
        for (app, token) in &clients {
            let completion = IpcCompletion::new(app, token, completion);
            let (app, token, payload, barrier) =
                (app.clone(), token.clone(), payload.clone(), barrier.clone());
            tasks.push(thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap();
                let mut values = Vec::with_capacity(samples);
                let mut pacer = ipc_rate.map(IpcPacer::new);
                runtime.block_on(async {
                    for _ in 0..50 {
                        if let Some(pacer) = &mut pacer {
                            pacer.before_call();
                        }
                        completion.call(&app, &token, &payload).await;
                    }
                    barrier.wait();
                    barrier.wait();
                    for _ in 0..samples {
                        if let Some(pacer) = &mut pacer {
                            pacer.before_call();
                        }
                        let t = Instant::now();
                        completion.call(&app, &token, &payload).await;
                        values.push(t.elapsed().as_secs_f64() * 1e6);
                    }
                    barrier.wait();
                    barrier.wait();
                });
                values
            }));
        }
        barrier.wait();
        before_snapshot = snapshot(path);
        cpu_start = cpu_seconds();
        start = Instant::now();
        barrier.wait();
        barrier.wait();
        end = Instant::now();
        measured_cpu = cpu_seconds();
        barrier.wait();
        let mut all_values = Vec::with_capacity(samples * count);
        for task in tasks {
            let values = task.join().unwrap();
            all_values.extend_from_slice(&values);
            latencies.push(distribution(values));
        }
        pooled_latency = Some(distribution(all_values));
    } else {
        let barrier = Arc::new(Barrier::new(count + 1));
        let mut tasks = Vec::new();
        for (app, token) in &clients {
            let app = app.clone();
            let token = token.clone();
            let barrier = barrier.clone();
            let payload = payload.clone();
            tasks.push(thread::spawn(move || {
                for _ in 0..50 {
                    verify(submit(&app, &token, payload.clone()), &payload);
                }
                barrier.wait();
                barrier.wait();
                let mut values = Vec::with_capacity(samples);
                for _ in 0..samples {
                    let t = Instant::now();
                    verify(submit(&app, &token, payload.clone()), &payload);
                    values.push(t.elapsed().as_secs_f64() * 1e6);
                }
                barrier.wait();
                barrier.wait();
                values
            }));
        }
        barrier.wait();
        before_snapshot = snapshot(path);
        cpu_start = cpu_seconds();
        start = Instant::now();
        barrier.wait();
        barrier.wait();
        end = Instant::now();
        measured_cpu = cpu_seconds();
        barrier.wait();
        let mut all_values = Vec::with_capacity(samples * count);
        for task in tasks {
            let values = task.join().unwrap();
            all_values.extend_from_slice(&values);
            latencies.push(distribution(values));
        }
        pooled_latency = Some(distribution(all_values));
    }
    let elapsed = end.duration_since(start).as_secs_f64();
    let end_cpu = measured_cpu;
    let after_snapshot = snapshot(path);
    let cpu = end_cpu.0 - cpu_start.0;
    let apps_cpu = end_cpu.1 - cpu_start.1;
    let operations = if matches!(mode, "local" | "network" | "multi-domain-rr" | "ipc") {
        samples * count
    } else {
        samples
    };
    let centralized_calls_delta = after_snapshot["direct"]["centralized_calls_forwarded"]
        .as_u64()
        .unwrap_or(0)
        .saturating_sub(
            before_snapshot["direct"]["centralized_calls_forwarded"]
                .as_u64()
                .unwrap_or(0),
        );
    if mode == "multi-domain-rr" {
        assert_eq!(
            after_snapshot["direct"]["active_grants"].as_u64(),
            Some(0),
            "multi-domain-rr must not install direct grants"
        );
        assert_eq!(
            centralized_calls_delta, operations as u64,
            "multi-domain-rr must forward every timed call centrally"
        );
    }
    let lock_delta = runtime_lock_delta(&before_snapshot, &after_snapshot);
    println!(
        "{}",
        json!({"mode":mode,"ipc_max_rps":ipc_rate,"ipc_completion":if mode=="ipc"{Some(completion)}else{None},"payload_bytes":size,"clients":count,"samples_per_client":samples,"warmup_per_client":if mode=="hol"{10}else{50},"elapsed_seconds":elapsed,"daemon_cpu_seconds_measured":cpu,"app_cpu_seconds_measured":apps_cpu,"daemon_cpu_us_per_op":cpu*1e6/operations as f64,"app_cpu_us_per_op":apps_cpu*1e6/operations as f64,"daemon_cpu_percent_measured":cpu/elapsed*100.0,"operations_per_second":operations as f64/elapsed,"business_calls_per_second":(if mode=="fanout"{samples*count}else{operations}) as f64/elapsed,"latencies":latencies,"pooled_latency":pooled_latency,"centralized_calls_forwarded_delta":centralized_calls_delta,"runtime_lock_delta":lock_delta,"snapshot":after_snapshot,"errors":0,"driver":"public Application API; HOL measures control grant/release; fanout measures publish plus all deliveries"})
    );
    for (app, _) in clients {
        app.shutdown_blocking().unwrap();
    }
    if let Some(provider) = provider {
        provider.shutdown_blocking().unwrap();
    }
    for (stop, task) in peers {
        stop.store(true, Ordering::Relaxed);
        task.join().unwrap();
    }
}

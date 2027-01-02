#![cfg(unix)]

mod cross_lang;
mod schema_tests;
mod vector_tests;

use someipx_sdk::{
    Application, Config, FieldAccessors, Instance, MethodResponse, MethodResult, MinorMatch,
    ReturnCode, ServiceAvailability, ServiceId, ServiceMatch, Setter,
};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

pub(crate) mod generated_vehicle {
    include!("../../../../examples/idl/generated/vehicle.rs");
}

// Each fixture uses only the types it registers.
#[allow(dead_code)]
pub(crate) mod extra {
    include!("../../../../examples/idl/generated/ets.rs");
}

use generated_vehicle::{DiagnosticMeta, GearPosition, VehicleStatus};

static NONCE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

pub(crate) fn target_debug_dir(root: &Path) -> PathBuf {
    root.join("target/debug")
}

pub(crate) fn unique_tmp_path(prefix: &str, ext: &str) -> PathBuf {
    loop {
        let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = PathBuf::from(format!(
            "/tmp/{prefix}-{}-{stamp}-{nonce}.{ext}",
            std::process::id()
        ));
        if !path.exists() {
            return path;
        }
    }
}

pub(crate) fn free_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

pub(crate) fn fixture_template(root: &Path) -> String {
    let raw = std::fs::read_to_string(root.join("examples/sdk-example.toml"))
        .expect("read examples/sdk-example.toml");
    let iface = if cfg!(target_os = "linux") {
        "lo"
    } else {
        "lo0"
    };
    raw.replace("\"lo0\"", &format!("\"{iface}\""))
        .replace("\"lo\"", &format!("\"{iface}\""))
}

// An ephemeral port is only a candidate until the daemon binds it. Keep the
// first attachment alive so every subsequent Rust or C peer uses that endpoint.
pub(crate) fn attach_fixture(
    daemon: &DaemonGuard,
    name: &str,
    template: &str,
    mut candidate: impl FnMut() -> u16,
) -> (Application, String) {
    for attempt in 1..=4 {
        let port = candidate();
        let text = template.replace("udp_port = 30401", &format!("udp_port = {port}"));
        let config = Config::from_toml(text.clone()).unwrap();
        match Application::connect_blocking(&daemon.socket, name, config) {
            Ok(app) => return (app, text),
            Err(error)
                if attempt < 4
                    && error.code == someipx_sdk::ErrorCode::InvalidConfig
                    && error.message.contains(&format!(
                        "endpoint 127.0.0.1:{port}: Address already in use"
                    )) =>
            {
                eprintln!("UDP fixture port {port} taken before attach, retrying");
            }
            Err(error) => panic!("failed to attach {name}: {error:?}"),
        }
    }
    unreachable!()
}

pub(crate) fn temp_config_file(
    root: &Path,
    daemon: &DaemonGuard,
    name: &str,
) -> (Application, TempFile) {
    let (app, text) = attach_fixture(daemon, name, &fixture_template(root), free_udp_port);
    let path = unique_tmp_path("sx-codegen-cfg", "toml");
    std::fs::write(&path, text).expect("write temp config");
    (app, TempFile(path))
}

#[test]
fn occupied_fixture_port_is_replaced_before_starting_peers() {
    let root = repo_root();
    let daemon = spawn_daemon(&root);
    let occupied = UdpSocket::bind("127.0.0.1:0").unwrap();
    let busy = occupied.local_addr().unwrap().port();
    let mut first = Some(busy);
    let (owner, text) = attach_fixture(&daemon, "fixture-owner", &fixture_template(&root), || {
        first.take().unwrap_or_else(free_udp_port)
    });
    assert!(
        !text
            .lines()
            .any(|line| line == format!("udp_port = {busy}"))
    );
    owner.shutdown_blocking().unwrap();
}

pub(crate) struct TempFile(pub(crate) PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) struct TempDir(pub(crate) PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) struct DaemonGuard {
    child: Child,
    pub(crate) socket: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

pub(crate) fn spawn_daemon(root: &Path) -> DaemonGuard {
    let exe = std::env::var_os("SOMEIPXD")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_debug_dir(root).join("someipxd"));
    assert!(
        exe.exists(),
        "someipxd binary missing at {}; run `cargo build -p someipx-daemon` first",
        exe.display()
    );
    let socket = unique_tmp_path("sx-codegen-roundtrip", "sock");
    let child = Command::new(exe)
        .args(["--socket", socket.to_str().unwrap(), "--allow-unconfigured"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn someipxd");
    let mut guard = DaemonGuard { child, socket };
    let start = Instant::now();
    while !guard.socket.exists() {
        assert!(
            guard.child.try_wait().unwrap().is_none(),
            "someipxd exited before creating socket"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timed out waiting for someipxd socket"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    guard
}

pub(crate) fn service_id() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

pub(crate) fn field_accessors() -> FieldAccessors {
    FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    }
}

pub(crate) fn sample_request_status() -> VehicleStatus {
    VehicleStatus {
        speed_kph: 88.5,
        gear: GearPosition::Drive,
        vin: *b"1HGCM82633A004352",
        dtcs: vec![0x0102_0304, 0xAABB_CCDD],
        label: "chassis-ok".to_string(),
    }
}

pub(crate) fn sample_response_status() -> VehicleStatus {
    VehicleStatus {
        speed_kph: 100.5,
        gear: GearPosition::Neutral,
        vin: *b"1HGCM82633A004352",
        dtcs: vec![0x0102_0304, 0xAABB_CCDD, 0xDEAD_BEEF],
        label: "ack-from-provider".to_string(),
    }
}

pub(crate) fn sample_diag_meta() -> DiagnosticMeta {
    DiagnosticMeta {
        error_code: 0x4242,
        ecu_name: Some("ECU-中控-01".to_string()),
    }
}

pub(crate) fn spawn_rust_provider(
    app: &Application,
    ff_tx: mpsc::Sender<DiagnosticMeta>,
    rr_seen: Arc<AtomicBool>,
    setter_seen: Arc<AtomicBool>,
) -> ServiceId {
    let service = service_id();
    app.register_request_handler(service, 1, move |request| {
        let decoded = match VehicleStatus::decode(request.payload.as_slice()) {
            Ok(v) => v,
            Err(_) => return MethodResponse::error(ReturnCode::MalformedMessage, Vec::new()),
        };
        assert_eq!(decoded, sample_request_status());
        rr_seen.store(true, Ordering::SeqCst);
        let reply = VehicleStatus {
            speed_kph: decoded.speed_kph + 12.0,
            gear: GearPosition::Neutral,
            vin: decoded.vin,
            dtcs: vec![decoded.dtcs[0], decoded.dtcs[1], 0xDEAD_BEEF],
            label: "ack-from-provider".to_string(),
        };
        MethodResponse::response(ReturnCode::Ok, reply.encode().unwrap())
    })
    .unwrap();

    app.register_request_handler(service, 4, move |request| {
        let decoded = DiagnosticMeta::decode(request.payload.as_slice()).unwrap();
        let _ = ff_tx.send(decoded);
        MethodResponse::response(ReturnCode::Ok, Vec::new())
    })
    .unwrap();

    let init_gear = GearPosition::Park.encode().unwrap();
    app.register_field(
        service,
        field_accessors(),
        Some(init_gear.into()),
        Some(Setter::new(move |request| {
            let gear = GearPosition::decode(request.payload.as_slice()).unwrap();
            assert_eq!(gear, GearPosition::Reverse);
            setter_seen.store(true, Ordering::SeqCst);
            MethodResponse::response(ReturnCode::Ok, gear.encode().unwrap())
        })),
    )
    .unwrap();
    app.offer_service(service).unwrap();
    service
}

pub(crate) fn resolve_service_blocking(
    app: &Application,
    service_id: u16,
    timeout: Duration,
) -> (someipx_sdk::Watch, someipx_sdk::ServiceToken) {
    let (tx, rx) = mpsc::channel();
    let query = ServiceMatch {
        service_id,
        instance: Instance::Exact(1),
        major: 1,
        minor: MinorMatch::Exact(0),
        domain: None,
    };
    let watch = app
        .watch_service(query, move |availability| {
            if let ServiceAvailability::Available(token) = availability {
                let _ = tx.send(token);
            }
        })
        .unwrap();
    let token = rx.recv_timeout(timeout).expect("service became available");
    (watch, token)
}

pub(crate) fn call_blocking(
    app: &Application,
    token: &someipx_sdk::ServiceToken,
    method: u16,
    payload: Vec<u8>,
    timeout: Duration,
) -> MethodResult {
    let (tx, rx) = mpsc::channel();
    app.call_with(
        token,
        method,
        payload.into(),
        timeout,
        method as u64,
        Some(move |result| {
            let _ = tx.send(result);
        }),
    )
    .unwrap();
    rx.recv_timeout(timeout + Duration::from_secs(1))
        .expect("method call completed")
}

pub(crate) fn hex(raw: &str) -> Vec<u8> {
    if raw == "-" {
        return Vec::new();
    }
    let (pairs, rest) = raw.as_bytes().as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

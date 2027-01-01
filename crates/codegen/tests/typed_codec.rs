#![cfg(unix)]

use someipx_codegen::{
    CodegenError, generate_c_code, generate_cpp_code, generate_rust_code, load_schema_from_str,
    parse_profiles_str,
};
use someipx_sdk::{
    Application, Config, FieldAccessors, Instance, MethodResponse, MethodResult, MinorMatch,
    RequestOutcome, ReturnCode, ServiceAvailability, ServiceId, ServiceMatch, Setter,
};
use someipx_wire::codec::{ByteOrder, CodecError, CodecWriter, LengthWidth, TlvTag, TlvWireType};
use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

mod generated_vehicle {
    include!("../../../examples/idl/generated/vehicle.rs");
}

// Each fixture uses only the types it registers.
#[allow(dead_code)]
mod extra {
    include!("../../../examples/idl/generated/ets.rs");
}
use generated_vehicle::{DiagnosticMeta, GearPosition, SensorPayload, VehicleStatus};

#[test]
fn packed_flags_ignore_only_unused_bits() {
    for raw in 0..=u8::MAX {
        let flags = extra::Flags8Big::decode(&[raw]).unwrap();
        assert_eq!((flags.active, flags.high), (raw & 1 != 0, raw >> 5));
        assert_eq!(flags.encode().unwrap(), [raw & 0xe1]);
    }
    assert!(extra::Flags8Big::decode(&[]).is_err());
    assert!(extra::Flags8Big::decode(&[0, 0]).is_err());
    assert_eq!(
        extra::Flags8Big {
            active: true,
            high: 8
        }
        .encode(),
        Err(CodecError::BoundsExceeded)
    );
}

static NONCE: AtomicU64 = AtomicU64::new(1);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize repo root")
}

fn target_debug_dir(root: &Path) -> PathBuf {
    root.join("target/debug")
}

fn unique_tmp_path(prefix: &str, ext: &str) -> PathBuf {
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

fn free_udp_port() -> u16 {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    sock.local_addr().unwrap().port()
}

fn fixture_template(root: &Path) -> String {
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
fn attach_fixture(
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

fn temp_config_file(root: &Path, daemon: &DaemonGuard, name: &str) -> (Application, TempFile) {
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

struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct DaemonGuard {
    child: Child,
    socket: PathBuf,
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn spawn_daemon(root: &Path) -> DaemonGuard {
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

fn service_id() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn field_accessors() -> FieldAccessors {
    FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    }
}

fn sample_request_status() -> VehicleStatus {
    VehicleStatus {
        speed_kph: 88.5,
        gear: GearPosition::Drive,
        vin: *b"1HGCM82633A004352",
        dtcs: vec![0x0102_0304, 0xAABB_CCDD],
        label: "chassis-ok".to_string(),
    }
}

fn sample_response_status() -> VehicleStatus {
    VehicleStatus {
        speed_kph: 100.5,
        gear: GearPosition::Neutral,
        vin: *b"1HGCM82633A004352",
        dtcs: vec![0x0102_0304, 0xAABB_CCDD, 0xDEAD_BEEF],
        label: "ack-from-provider".to_string(),
    }
}

fn sample_diag_meta() -> DiagnosticMeta {
    DiagnosticMeta {
        error_code: 0x4242,
        ecu_name: Some("ECU-中控-01".to_string()),
    }
}

fn spawn_rust_provider(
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

fn resolve_service_blocking(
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

fn call_blocking(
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

#[test]
fn generated_files_match_schema() {
    let root = repo_root();
    let base = root.join("examples/idl");
    for name in ["vehicle", "ets"] {
        let schema = someipx_codegen::load_schema_from_files(
            &base.join(format!("{name}.sidl")),
            Some(&base.join("profiles.toml")),
            Some("config2"),
            Some(&base.join(format!("{name}.override.toml"))),
        )
        .unwrap();
        let (h, c) = generate_c_code(
            &schema,
            &format!("{name}.h"),
            &format!("SOMEIPX_GEN_{}_H", name.to_uppercase()),
            "",
        );
        let hpp = generate_cpp_code(
            &schema,
            &format!(
                "SOMEIPX_GEN_{}_{}_HPP",
                name.to_uppercase(),
                name.to_uppercase()
            ),
            name,
        );
        for (ext, content) in [
            ("rs", generate_rust_code(&schema)),
            ("h", h),
            ("c", c),
            ("hpp", hpp),
        ] {
            assert_eq!(
                content,
                std::fs::read_to_string(base.join(format!("generated/{name}.{ext}"))).unwrap(),
                "{name}.{ext}"
            );
        }
    }
}

#[test]
fn codegen_validation_and_codec_errors() {
    let root = repo_root();
    let schema_src = std::fs::read_to_string(root.join("examples/idl/vehicle.sidl")).unwrap();

    let toml_err = load_schema_from_str(
        &schema_src,
        None,
        Some("[types.UnknownType]\nlength_field = 4\n"),
    )
    .unwrap_err();
    assert!(matches!(toml_err, CodegenError::TomlParse(_)));

    let err = load_schema_from_str(
        &schema_src,
        None,
        Some("[types.UnknownType]\nlength_field_bytes = 4\n"),
    )
    .unwrap_err();
    assert!(matches!(err, CodegenError::Validation(_)));

    let mut bad_enum = GearPosition::Drive.encode().unwrap();
    bad_enum[0] = 99;
    assert_eq!(
        GearPosition::decode(&bad_enum),
        Err(CodecError::InvalidEnumValue)
    );

    let mut trailing = GearPosition::Park.encode().unwrap();
    trailing.push(0);
    assert_eq!(
        GearPosition::decode(&trailing),
        Err(CodecError::TrailingBytes)
    );

    let mut truncated = sample_request_status().encode().unwrap();
    truncated.pop();
    assert_eq!(
        VehicleStatus::decode(&truncated),
        Err(CodecError::Truncated)
    );

    let too_many_dtcs = VehicleStatus {
        dtcs: vec![1; 65],
        ..sample_request_status()
    };
    assert_eq!(too_many_dtcs.encode(), Err(CodecError::BoundsExceeded));

    let raw_bytes = SensorPayload::RawBytes(vec![1, 2, 3, 4]).encode().unwrap();
    assert_eq!(
        SensorPayload::decode(&raw_bytes),
        Ok(SensorPayload::RawBytes(vec![1, 2, 3, 4]))
    );
    let mut bad_union = raw_bytes.clone();
    // Union header is 4-byte length prefix (`[0..4]`) followed by 2-byte selector (`[4..6]`).
    bad_union[5] = 77;
    assert_eq!(
        SensorPayload::decode(&bad_union),
        Err(CodecError::InvalidUnionSelector)
    );

    // TLV unknown tag skipping and missing required tag rejection.
    let mut tlv_writer = CodecWriter::new();
    tlv_writer
        .with_length_prefix(LengthWidth::Four, |w| {
            w.write_tlv_tag(TlvTag::new(TlvWireType::Bits16, 1)?);
            w.write_u16(0x5566, ByteOrder::Big);
            w.write_tlv_tag(TlvTag::new(TlvWireType::Bits32, 99)?);
            w.write_u32(0x1122_3344, ByteOrder::Big);
            Ok(())
        })
        .unwrap();
    let with_unknown = tlv_writer.into_vec();
    assert_eq!(
        DiagnosticMeta::decode(&with_unknown),
        Ok(DiagnosticMeta {
            error_code: 0x5566,
            ecu_name: None,
        })
    );

    let mut missing_req = CodecWriter::new();
    missing_req
        .with_length_prefix(LengthWidth::Four, |w| {
            w.write_tlv_tag(TlvTag::new(TlvWireType::Bits32, 99)?);
            w.write_u32(0, ByteOrder::Big);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        DiagnosticMeta::decode(&missing_req.into_vec()),
        Err(CodecError::MissingRequiredTlvField(1))
    );
}

#[test]
fn rust_roundtrip_via_someipxd() {
    let root = repo_root();
    let daemon = spawn_daemon(&root);
    let (provider, cfg_file) = temp_config_file(&root, &daemon, "rust-typed-provider");
    let consumer = Application::connect_blocking(
        &daemon.socket,
        "rust-typed-consumer",
        Config::from_file(&cfg_file.0).unwrap(),
    )
    .unwrap();

    let (ff_tx, ff_rx) = mpsc::channel();
    let rr_seen = Arc::new(AtomicBool::new(false));
    let setter_seen = Arc::new(AtomicBool::new(false));
    let service = spawn_rust_provider(&provider, ff_tx, rr_seen.clone(), setter_seen.clone());

    let (watch, token) =
        resolve_service_blocking(&consumer, service_id().service_id, Duration::from_secs(3));
    let (ev_tx, ev_rx) = mpsc::channel();
    let sub_ev = consumer
        .subscribe(
            &token,
            0x8001,
            move |event| {
                let decoded = SensorPayload::decode(event.payload.as_slice()).unwrap();
                let _ = ev_tx.send(decoded);
            },
            |_| {},
        )
        .unwrap();
    sub_ev.wait_active_blocking(Duration::from_secs(2)).unwrap();

    let (fld_tx, fld_rx) = mpsc::channel();
    let sub_fld = consumer
        .subscribe(
            &token,
            0x8002,
            move |event| {
                let decoded = GearPosition::decode(event.payload.as_slice()).unwrap();
                let _ = fld_tx.send(decoded);
            },
            |_| {},
        )
        .unwrap();
    sub_fld
        .wait_active_blocking(Duration::from_secs(2))
        .unwrap();

    // 1. Events with both union variants (receive each before sending the next so
    // an asynchronous daemon-to-direct cutover cannot reorder the two publications).
    provider
        .publish_event(
            service,
            0x8001,
            SensorPayload::Temperature(36.5).encode().unwrap().into(),
        )
        .unwrap()
        .wait_blocking(Duration::from_secs(2))
        .unwrap();
    assert_eq!(
        ev_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        SensorPayload::Temperature(36.5)
    );
    provider
        .publish_event(
            service,
            0x8001,
            SensorPayload::RawBytes(vec![0xCA, 0xFE, 0xBA, 0xBE])
                .encode()
                .unwrap()
                .into(),
        )
        .unwrap()
        .wait_blocking(Duration::from_secs(2))
        .unwrap();
    assert_eq!(
        ev_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        SensorPayload::RawBytes(vec![0xCA, 0xFE, 0xBA, 0xBE])
    );

    // 2. Method 1 RR roundtrip.
    let rr = call_blocking(
        &consumer,
        &token,
        1,
        sample_request_status().encode().unwrap(),
        Duration::from_secs(2),
    );
    match rr.outcome {
        RequestOutcome::Response(resp) => {
            assert_eq!(resp.return_code, ReturnCode::Ok);
            assert_eq!(
                VehicleStatus::decode(resp.payload.as_slice()).unwrap(),
                sample_response_status()
            );
        }
        other => panic!("unexpected RR outcome: {other:?}"),
    }

    // 3. Method 4 FF with optional TLV present and omitted.
    let meta_none = DiagnosticMeta {
        error_code: 0x1001,
        ecu_name: None,
    };
    for meta in [sample_diag_meta(), meta_none.clone()] {
        let ff = call_blocking(
            &consumer,
            &token,
            4,
            meta.encode().unwrap(),
            Duration::from_secs(2),
        );
        assert!(matches!(ff.outcome, RequestOutcome::Sent));
    }
    assert_eq!(
        ff_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        sample_diag_meta()
    );
    assert_eq!(
        ff_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        meta_none
    );

    // 4. Field Setter -> Notifier + Getter.
    let setter_res = call_blocking(
        &consumer,
        &token,
        3,
        GearPosition::Reverse.encode().unwrap(),
        Duration::from_secs(2),
    );
    match setter_res.outcome {
        RequestOutcome::Response(resp) => {
            assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            );
        }
        other => panic!("unexpected setter outcome: {other:?}"),
    }

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut got_reverse_notify = false;
    while Instant::now() < deadline {
        if let Ok(GearPosition::Reverse) = fld_rx.recv_timeout(Duration::from_millis(200)) {
            got_reverse_notify = true;
            break;
        }
    }
    assert!(got_reverse_notify, "expected Reverse field notification");

    let getter_res = call_blocking(&consumer, &token, 2, Vec::new(), Duration::from_secs(2));
    match getter_res.outcome {
        RequestOutcome::Response(resp) => {
            assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            );
        }
        other => panic!("unexpected getter outcome: {other:?}"),
    }

    assert!(rr_seen.load(Ordering::SeqCst));
    assert!(setter_seen.load(Ordering::SeqCst));

    consumer.stop_watch_service(&watch).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn c_and_cross_language_via_someipxd() {
    let root = repo_root();
    let debug_dir = std::env::var_os("SOMEIPX_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_debug_dir(&root));
    let include_dir = std::env::var_os("SOMEIPX_INCLUDE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("crates/sdk-c/include"));
    let lib_c_dylib = debug_dir.join("libsomeipx_sdk_c.dylib");
    let lib_c_so = debug_dir.join("libsomeipx_sdk_c.so");
    assert!(
        lib_c_dylib.exists() || lib_c_so.exists(),
        "libsomeipx_sdk_c missing in {}; run `cargo build -p someipx-sdk-c` first",
        debug_dir.display()
    );

    let bin_path = unique_tmp_path("c_typed_codec_probe", "bin");
    let _bin_guard = TempFile(bin_path.clone());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let rpath_arg = format!("-Wl,-rpath,{}", debug_dir.display());
    let compile = Command::new(&cc)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            include_dir.to_str().unwrap(),
            "-I",
            root.join("examples").to_str().unwrap(),
            root.join("examples/c_typed_codec_probe.c")
                .to_str()
                .unwrap(),
            root.join("examples/idl/generated/vehicle.c")
                .to_str()
                .unwrap(),
            "-L",
            debug_dir.to_str().unwrap(),
            "-lsomeipx_sdk_c",
            &rpath_arg,
            "-o",
            bin_path.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C compiler");
    assert!(
        compile.status.success(),
        "C compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );

    // 1. Pure C <-> someipx <-> C
    {
        let daemon = spawn_daemon(&root);
        let (_owner, cfg) = temp_config_file(&root, &daemon, "fixture-owner");
        let out = Command::new(&bin_path)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "both",
            ])
            .output()
            .expect("run C both probe");
        assert!(
            out.status.success(),
            "C both probe failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Rust Provider <-> someipx <-> C Consumer
    {
        let daemon = spawn_daemon(&root);
        let (provider, cfg) = temp_config_file(&root, &daemon, "rust-cross-provider");
        let (ff_tx, ff_rx) = mpsc::channel();
        let rr_seen = Arc::new(AtomicBool::new(false));
        let setter_seen = Arc::new(AtomicBool::new(false));
        let service = spawn_rust_provider(&provider, ff_tx, rr_seen.clone(), setter_seen.clone());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_pub = stop.clone();
        let pub_provider = provider.clone();
        let pub_thread = std::thread::spawn(move || {
            let payload = SensorPayload::Temperature(36.5).encode().unwrap();
            while !stop_pub.load(Ordering::Relaxed) {
                let _ = pub_provider
                    .publish_event(service, 0x8001, payload.clone().into())
                    .and_then(|op| op.wait_blocking(Duration::from_secs(1)));
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        let out = Command::new(&bin_path)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "consumer",
            ])
            .output()
            .expect("run C consumer probe");
        stop.store(true, Ordering::Relaxed);
        pub_thread.join().unwrap();
        assert!(
            out.status.success(),
            "Rust->C failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(rr_seen.load(Ordering::SeqCst));
        assert!(setter_seen.load(Ordering::SeqCst));
        assert_eq!(
            ff_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            sample_diag_meta()
        );
        provider.shutdown_blocking().unwrap();
    }

    // 3. C Provider <-> someipx <-> Rust Consumer
    {
        let daemon = spawn_daemon(&root);
        let (_owner, cfg) = temp_config_file(&root, &daemon, "fixture-owner");
        let mut c_provider = Command::new(&bin_path)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "provider",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn C provider");
        let stdout = c_provider.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line).unwrap();
        assert_eq!(ready_line.trim(), "READY", "C provider did not emit READY");

        let consumer = Application::connect_blocking(
            &daemon.socket,
            "rust-cross-consumer",
            Config::from_file(&cfg.0).unwrap(),
        )
        .unwrap();
        let (watch, token) =
            resolve_service_blocking(&consumer, service_id().service_id, Duration::from_secs(3));
        let (ev_tx, ev_rx) = mpsc::channel();
        let sub_ev = consumer
            .subscribe(
                &token,
                0x8001,
                move |event| {
                    let _ = ev_tx.send(SensorPayload::decode(event.payload.as_slice()).unwrap());
                },
                |_| {},
            )
            .unwrap();
        sub_ev.wait_active_blocking(Duration::from_secs(2)).unwrap();

        let (fld_tx, fld_rx) = mpsc::channel();
        let sub_fld = consumer
            .subscribe(
                &token,
                0x8002,
                move |event| {
                    let _ = fld_tx.send(GearPosition::decode(event.payload.as_slice()).unwrap());
                },
                |_| {},
            )
            .unwrap();
        sub_fld
            .wait_active_blocking(Duration::from_secs(2))
            .unwrap();

        assert_eq!(
            ev_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            SensorPayload::Temperature(36.5)
        );

        let rr = call_blocking(
            &consumer,
            &token,
            1,
            sample_request_status().encode().unwrap(),
            Duration::from_secs(2),
        );
        match rr.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                VehicleStatus::decode(resp.payload.as_slice()).unwrap(),
                sample_response_status()
            ),
            other => panic!("unexpected C->Rust RR outcome: {other:?}"),
        }

        let setter_res = call_blocking(
            &consumer,
            &token,
            3,
            GearPosition::Reverse.encode().unwrap(),
            Duration::from_secs(2),
        );
        match setter_res.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            ),
            other => panic!("unexpected C->Rust setter outcome: {other:?}"),
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_reverse_notify = false;
        while Instant::now() < deadline {
            if let Ok(GearPosition::Reverse) = fld_rx.recv_timeout(Duration::from_millis(200)) {
                got_reverse_notify = true;
                break;
            }
        }
        assert!(
            got_reverse_notify,
            "expected Reverse field notification from C provider"
        );

        let getter_res = call_blocking(&consumer, &token, 2, Vec::new(), Duration::from_secs(2));
        match getter_res.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            ),
            other => panic!("unexpected C->Rust getter outcome: {other:?}"),
        }

        // Send FF last so C provider receives g_ff_done after all other calls succeed.
        let ff = call_blocking(
            &consumer,
            &token,
            4,
            sample_diag_meta().encode().unwrap(),
            Duration::from_secs(2),
        );
        assert!(matches!(ff.outcome, RequestOutcome::Sent));

        consumer.stop_watch_service(&watch).unwrap();
        consumer.shutdown_blocking().unwrap();

        let out = c_provider.wait_with_output().expect("wait C provider");
        assert!(
            out.status.success(),
            "C provider failed with status {}:\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn hex(raw: &str) -> Vec<u8> {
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

#[test]
fn independent_payload_vectors() {
    use generated_vehicle::*;

    let root = repo_root();
    let output = Command::new("python3")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/reference_vectors.py"))
        .arg(root.join("examples/idl/generated"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for row in String::from_utf8(output.stdout).unwrap().lines() {
        let columns: Vec<_> = row.split_whitespace().collect();
        let raw = hex(columns[1]);
        let encoded = match columns[0] {
            "DiagnosticMask" => DiagnosticMask::decode(&raw).and_then(|v| v.encode()),
            "GearPosition" => GearPosition::decode(&raw).and_then(|v| v.encode()),
            "VehicleStatus" => VehicleStatus::decode(&raw).and_then(|v| v.encode()),
            "DriveFlags" => DriveFlags::decode(&raw).and_then(|v| v.encode()),
            "SensorBatch" => SensorBatch::decode(&raw).and_then(|v| v.encode()),
            "DiagnosticMeta" => DiagnosticMeta::decode(&raw).and_then(|v| v.encode()),
            "TaggedReading" => TaggedReading::decode(&raw).and_then(|v| v.encode()),
            "SensorPayload" => SensorPayload::decode(&raw).and_then(|v| v.encode()),
            "FixedText" => FixedText::decode(&raw).and_then(|v| v.encode()),
            "ByteArray" => extra::ByteArray::decode(&raw).and_then(|v| v.encode()),
            "Choice" => extra::Choice::decode(&raw).and_then(|v| v.encode()),
            "CommonDatatypes" => extra::CommonDatatypes::decode(&raw).and_then(|v| v.encode()),
            "FixedEight" => extra::FixedEight::decode(&raw).and_then(|v| v.encode()),
            "FixedSixteen" => extra::FixedSixteen::decode(&raw).and_then(|v| v.encode()),
            "LimitedArray" => extra::LimitedArray::decode(&raw).and_then(|v| v.encode()),
            "Matrix" => extra::Matrix::decode(&raw).and_then(|v| v.encode()),
            "MediumArray" => extra::MediumArray::decode(&raw).and_then(|v| v.encode()),
            "Mode" => extra::Mode::decode(&raw).and_then(|v| v.encode()),
            "Nested" => extra::Nested::decode(&raw).and_then(|v| v.encode()),
            "ShortArray" => extra::ShortArray::decode(&raw).and_then(|v| v.encode()),
            "Tagged" => extra::Tagged::decode(&raw).and_then(|v| v.encode()),
            "UtfEight" => extra::UtfEight::decode(&raw).and_then(|v| v.encode()),
            "UtfSixteen" => extra::UtfSixteen::decode(&raw).and_then(|v| v.encode()),
            "WideSigned" => extra::WideSigned::decode(&raw).and_then(|v| v.encode()),
            other => panic!("unknown reference type: {other}"),
        };
        if columns[2] == "-" {
            assert!(encoded.is_err(), "{row}");
        } else {
            assert_eq!(encoded.unwrap(), hex(columns[2]), "{row}");
        }
    }
    let flags = DriveFlags {
        enabled: true,
        mode: 5,
        counter: 0xa5,
    };
    assert_eq!(flags.encode().unwrap(), [0x29, 0xa5]);
    assert_eq!(
        DriveFlags { mode: 8, ..flags }.encode(),
        Err(CodecError::BoundsExceeded)
    );
    assert_eq!(
        FixedText {
            text: "A🚘X".into()
        }
        .encode()
        .unwrap(),
        [0xfe, 0xff, 0, 65, 0xd8, 0x3d, 0xde, 0x98, 0, 0]
    );
}

#[test]
fn rejects_ambiguous_deployments() {
    let source = "struct Flags { bool active; uint16 count; }";
    assert!(load_schema_from_str(source, None, None).is_ok());
    for (carrier, offset, width) in [
        ("uint16", 0, 4),
        ("uint16", 12, 5),
        ("uint16", 1, 0),
        ("int16", 1, 4),
    ] {
        let overlay = format!(
            "[types.Flags.bitfield]\ncarrier='{carrier}'\nfields={{active={{offset=0,width=1}},count={{offset={offset},width={width}}}}}"
        );
        assert!(
            load_schema_from_str(source, None, Some(&overlay)).is_err(),
            "{overlay}"
        );
    }
    let source = "struct Outer { 1: Inner inner; } struct Inner { bytes[] list; }";
    let rules = "[types.Outer]\nlength_field_bytes=2";
    assert!(load_schema_from_str(source, None, Some(rules)).is_ok());
    for conflict in [
        "[types.Inner]\nlength_field_bytes=1",
        "[types.Inner.fields.list]\nlength_field_bytes=4",
    ] {
        assert!(load_schema_from_str(source, None, Some(&format!("{rules}\n{conflict}"))).is_err());
    }
    let union = "[types.Choice]\nlength_field_bytes=0";
    assert!(
        load_schema_from_str(
            "union Choice { 1: uint8 A; 2: uint16 B; }",
            None,
            Some(union)
        )
        .is_err()
    );
    assert!(
        load_schema_from_str(
            "union Choice { 1: uint16 A; 2: uint8[2] B; }",
            None,
            Some(union)
        )
        .is_ok()
    );
}

#[test]
fn sidl_syntax_and_zero_toml_rules() {
    // Zero-TOML schema with comments, 64-bit enum, fixed string<10>, TLV optional, and nested arrays.
    let valid = r#"
        // line comment
        /* block comment */
        enum Mask : uint64 {
            Zero = 0,
            High = 0xFFFF_FFFF_FFFF_FFFF,
        };
        struct Packet {
            1: Mask mask;
            2: optional string<10> label;
            3: uint16[2][] pairs;
        }
    "#;
    assert!(load_schema_from_str(valid, None, None).is_ok());

    // Exact line:col on parse errors and strict non-alias enforcement.
    let bad_alias = "struct S {\n    u8 x;\n}";
    assert!(load_schema_from_str(bad_alias, None, None).is_err());

    let bad_comment = "struct S {\n /* unclosed\n";
    let err = load_schema_from_str(bad_comment, None, None).unwrap_err();
    match err {
        CodegenError::SchemaParse {
            line,
            column,
            message,
        } => {
            assert_eq!(line, 2);
            assert_eq!(column, 2);
            assert!(message.contains("unterminated block comment"), "{message}");
        }
        other => panic!("expected SchemaParse, got {other:?}"),
    }

    let missing_semi = "struct MissingSemi {\n    uint8 x\n}\n";
    let err = load_schema_from_str(missing_semi, None, None).unwrap_err();
    match &err {
        CodegenError::SchemaParse { line, message, .. } => {
            assert_eq!(*line, 3);
            assert!(
                message.contains("`;`"),
                "expected semicolon hint, got: {message}"
            );
        }
        other => panic!("expected SchemaParse, got {other:?}"),
    }

    for invalid in [
        "struct Mixed { 1: uint8 a; uint8 b; }",
        "struct OptNoId { optional string name; }",
        "struct BadId { 4096: uint8 a; }",
        "struct DupId { 1: uint8 a; 1: uint8 b; }",
        "struct ZeroArr { uint8[0] a; }",
        "struct ZeroStr { string<0> a; }",
        "enum Empty {}",
        "enum BadRepr : bool { A = 0 }",
        "union ZeroSel { 0: uint8 A; }",
        "struct KwField { uint8 struct; }",
    ] {
        assert!(
            load_schema_from_str(invalid, None, None).is_err(),
            "expected failure for `{invalid}`"
        );
    }
}

#[test]
fn sidl_arbitrary_inputs_never_panic() {
    // Truncations of the full valid vehicle and ets schemas must either parse or fail cleanly.
    let root = repo_root();
    for file in ["examples/idl/vehicle.sidl", "examples/idl/ets.sidl"] {
        let full = std::fs::read_to_string(root.join(file)).unwrap();
        for (idx, _) in full.char_indices() {
            let _ = load_schema_from_str(&full[..idx], None, None);
        }
    }

    // Stress edge cases: deeply repeated brackets, huge literals, comments, Unicode, pseudo-random tokens.
    let deep_arrays = format!("struct Deep {{ uint8{} payload; }}", "[]".repeat(256));
    assert!(load_schema_from_str(&deep_arrays, None, None).is_ok());

    let mut state: u64 = 0x517cc1b7_27220a95;
    let alphabet = [
        "struct ",
        "enum ",
        "union ",
        "optional ",
        "string<",
        "bytes",
        "uint8",
        "uint64",
        "1:",
        "{",
        "}",
        "[",
        "]",
        "<",
        ">",
        ";",
        ",",
        "=",
        "-",
        "0x",
        "/* ",
        "*/",
        "// ",
        "\n",
        " ",
        "foo",
        "中控",
        "99999999999999999999999999999",
        "\0",
    ];
    for _ in 0..500 {
        let mut s = String::new();
        for _ in 0..24 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            s.push_str(alphabet[(state as usize) % alphabet.len()]);
        }
        let _ = load_schema_from_str(&s, None, None);
    }
}

#[test]
fn multi_profile_same_sidl_compile_and_link_c() {
    let shared_sidl = r#"
        enum Mode {
            Fast = 1,
            Safe = 2,
        }
        struct Frame {
            uint16 seq;
            Mode mode;
            uint8[4] tag;
            string label;
        }
        struct Meta {
            1: uint16 code;
            2: optional string note;
        }
    "#;
    let profiles_toml = r#"
        schema_version = 1
        [profiles.cfg1]
        alignment_bytes = 1
        byte_order = "big"
        string_encoding = "utf8"
        string_null_terminated = true
        string_bom = true
        string_length_field_bytes = 4
        struct_length_field_bytes = 4
        fixed_array_length_field_bytes = 2
        dynamic_array_length_field_bytes = 4
        union_length_field_bytes = 4
        union_selector_bytes = 4

        [profiles.cfg2]
        alignment_bytes = 1
        byte_order = "little"
        string_encoding = "utf8"
        string_null_terminated = false
        string_bom = false
        string_length_field_bytes = 2
        struct_length_field_bytes = 0
        fixed_array_length_field_bytes = 0
        dynamic_array_length_field_bytes = 2
        union_length_field_bytes = 2
        union_selector_bytes = 2
    "#;
    let profiles = parse_profiles_str(profiles_toml).unwrap();
    let s1 = load_schema_from_str(
        shared_sidl,
        Some(profiles.select(Some("cfg1")).unwrap()),
        None,
    )
    .unwrap();
    let s2 = load_schema_from_str(
        shared_sidl,
        Some(profiles.select(Some("cfg2")).unwrap()),
        None,
    )
    .unwrap();

    let (h1, c1) = generate_c_code(&s1, "svc_a.h", "GEN_SVC_A_H", "");
    let (h2, c2) = generate_c_code(&s2, "svc_b.h", "GEN_SVC_B_H", "cfg2");

    let dir = unique_tmp_path("sx-multiprofile", "dir");
    std::fs::create_dir_all(&dir).unwrap();
    let cleanup = TempDir(dir.clone());
    let _ = &cleanup;

    std::fs::write(dir.join("svc_a.h"), h1).unwrap();
    std::fs::write(dir.join("svc_a.c"), c1).unwrap();
    std::fs::write(dir.join("svc_b.h"), h2).unwrap();
    std::fs::write(dir.join("svc_b.c"), c2).unwrap();
    std::fs::write(
        dir.join("main.c"),
        r#"
#include <assert.h>
#include <string.h>
#include "svc_a.h"
#include "svc_b.h"

int main(void) {
    Frame f1 = { .seq = 0x1234, .mode = MODE_SAFE, .tag = {10, 20, 30, 40}, .label = "ok" };
    cfg2_Frame f2 = { .seq = 0x1234, .mode = CFG2_MODE_SAFE, .tag = {10, 20, 30, 40}, .label = "ok" };

    uint8_t b1[128], b2[128];
    size_t n1 = 0, n2 = 0;
    assert(frame_encode(&f1, b1, sizeof(b1), &n1) == SX_CODEC_OK);
    assert(cfg2_frame_encode(&f2, b2, sizeof(b2), &n2) == SX_CODEC_OK);

    /* cfg1: 4B struct len (4 + 2+1+(2+4)+(4+6) = 23), big-endian seq 0x12 0x34 */
    assert(n1 == 23);
    assert(b1[4] == 0x12 && b1[5] == 0x34);
    assert(b1[7] == 0x00 && b1[8] == 0x04);

    /* cfg2: 0B struct len, little-endian seq 0x34 0x12, 0B fixed array len, 2B str len (no BOM/null) */
    assert(n2 == 2 + 1 + 4 + 2 + 2);
    assert(b2[0] == 0x34 && b2[1] == 0x12);

    Frame d1;
    cfg2_Frame d2;
    assert(frame_decode(b1, n1, &d1) == SX_CODEC_OK);
    assert(cfg2_frame_decode(b2, n2, &d2) == SX_CODEC_OK);
    assert(d1.seq == 0x1234 && d1.mode == MODE_SAFE && memcmp(d1.tag, f1.tag, 4) == 0 && strcmp(d1.label, "ok") == 0);
    assert(d2.seq == 0x1234 && d2.mode == CFG2_MODE_SAFE && memcmp(d2.tag, f2.tag, 4) == 0 && strcmp(d2.label, "ok") == 0);
    frame_free(&d1);
    cfg2_frame_free(&d2);

    Meta m1 = { .code = 0x55, .has_note = true, .note = "tlv" };
    cfg2_Meta m2 = { .code = 0x55, .has_note = false, .note = NULL };
    assert(meta_encode(&m1, b1, sizeof(b1), &n1) == SX_CODEC_OK);
    assert(cfg2_meta_encode(&m2, b2, sizeof(b2), &n2) == SX_CODEC_OK);
    Meta dm1;
    cfg2_Meta dm2;
    assert(meta_decode(b1, n1, &dm1) == SX_CODEC_OK && dm1.has_note && strcmp(dm1.note, "tlv") == 0);
    assert(cfg2_meta_decode(b2, n2, &dm2) == SX_CODEC_OK && !dm2.has_note && dm2.code == 0x55);
    meta_free(&dm1);
    cfg2_meta_free(&dm2);
    return 0;
}
"#,
    )
    .unwrap();

    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let exe = dir.join("multi_profile_test");
    let compile = Command::new(&cc)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            dir.join("main.c").to_str().unwrap(),
            dir.join("svc_a.c").to_str().unwrap(),
            dir.join("svc_b.c").to_str().unwrap(),
            "-I",
            dir.to_str().unwrap(),
            "-o",
            exe.to_str().unwrap(),
        ])
        .output()
        .expect("compile multi-profile C test");
    assert!(
        compile.status.success(),
        "C multi-profile compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let run = Command::new(&exe)
        .output()
        .expect("run multi-profile C test");
    assert!(
        run.status.success(),
        "C multi-profile run failed:\n{}",
        String::from_utf8_lossy(&run.stderr)
    );

    // Also verify two distinct C++17 headers generated from the same .sidl with different
    // profiles/namespaces coexist cleanly in one -fno-exceptions -fno-rtti translation unit.
    let hpp1 = generate_cpp_code(&s1, "GEN_SVC_A_HPP", "cfg1");
    let hpp2 = generate_cpp_code(&s2, "GEN_SVC_B_HPP", "cfg2");
    std::fs::write(dir.join("svc_a.hpp"), hpp1).unwrap();
    std::fs::write(dir.join("svc_b.hpp"), hpp2).unwrap();
    std::fs::write(
        dir.join("main.cpp"),
        r#"
#include <cassert>
#include "svc_a.hpp"
#include "svc_b.hpp"

int main() {
    cfg1::Frame f1{0x1234U, cfg1::Mode::Safe, {10U, 20U, 30U, 40U}, "ok"};
    cfg2::Frame f2{0x1234U, cfg2::Mode::Safe, {10U, 20U, 30U, 40U}, "ok"};

    auto e1 = f1.encode();
    auto e2 = f2.encode();
    assert(e1.ok() && e1.size() == 23U);
    assert(e2.ok() && e2.size() == 11U);
    assert(e1.bytes()[4] == 0x12U && e1.bytes()[5] == 0x34U);
    assert(e2.bytes()[0] == 0x34U && e2.bytes()[1] == 0x12U);

    auto d1 = cfg1::Frame::decode(e1.bytes());
    auto d2 = cfg2::Frame::decode(e2.bytes());
    assert(d1.ok() && *d1 == f1);
    assert(d2.ok() && *d2 == f2);

    cfg1::Meta m1{0x55U, std::string("tlv")};
    cfg2::Meta m2{0x55U, std::nullopt};
    auto me1 = m1.encode();
    auto me2 = m2.encode();
    assert(me1.ok() && me2.ok());
    auto md1 = cfg1::Meta::decode(me1.bytes());
    auto md2 = cfg2::Meta::decode(me2.bytes());
    assert(md1.ok() && *md1 == m1);
    assert(md2.ok() && *md2 == m2);
    return 0;
}
"#,
    )
    .unwrap();
    let cxx = std::env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    let cpp_exe = dir.join("multi_profile_cpp_test");
    let cpp_compile = Command::new(&cxx)
        .args([
            "-std=c++17",
            "-fno-exceptions",
            "-fno-rtti",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            dir.join("main.cpp").to_str().unwrap(),
            "-I",
            dir.to_str().unwrap(),
            "-o",
            cpp_exe.to_str().unwrap(),
        ])
        .output()
        .expect("compile multi-profile C++17 test");
    assert!(
        cpp_compile.status.success(),
        "C++17 multi-profile compile failed:\n{}",
        String::from_utf8_lossy(&cpp_compile.stderr)
    );
    let cpp_run = Command::new(&cpp_exe)
        .output()
        .expect("run multi-profile C++17 test");
    assert!(
        cpp_run.status.success(),
        "C++17 multi-profile run failed:\n{}",
        String::from_utf8_lossy(&cpp_run.stderr)
    );
}

#[test]
fn cpp_and_cross_language_via_someipxd() {
    let root = repo_root();
    let debug_dir = std::env::var_os("SOMEIPX_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_debug_dir(&root));
    let include_dir = std::env::var_os("SOMEIPX_INCLUDE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("crates/sdk-c/include"));
    let lib_c_dylib = debug_dir.join("libsomeipx_sdk_c.dylib");
    let lib_c_so = debug_dir.join("libsomeipx_sdk_c.so");
    assert!(
        lib_c_dylib.exists() || lib_c_so.exists(),
        "libsomeipx_sdk_c missing in {}; run `cargo build -p someipx-sdk-c` first",
        debug_dir.display()
    );

    let cpp_bin = unique_tmp_path("cpp_typed_codec_probe", "bin");
    let _cpp_guard = TempFile(cpp_bin.clone());
    let cxx = std::env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    let rpath_arg = format!("-Wl,-rpath,{}", debug_dir.display());
    let cpp_compile = Command::new(&cxx)
        .args([
            "-std=c++17",
            "-fno-exceptions",
            "-fno-rtti",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-pthread",
            "-I",
            include_dir.to_str().unwrap(),
            "-I",
            root.join("examples").to_str().unwrap(),
            root.join("examples/cpp_typed_codec_probe.cpp")
                .to_str()
                .unwrap(),
            "-L",
            debug_dir.to_str().unwrap(),
            "-lsomeipx_sdk_c",
            &rpath_arg,
            "-o",
            cpp_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C++17 compiler");
    assert!(
        cpp_compile.status.success(),
        "C++17 compile failed:\n{}",
        String::from_utf8_lossy(&cpp_compile.stderr)
    );

    let c_bin = unique_tmp_path("c_typed_codec_for_cpp", "bin");
    let _c_guard = TempFile(c_bin.clone());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let c_compile = Command::new(&cc)
        .args([
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-pthread",
            "-I",
            include_dir.to_str().unwrap(),
            "-I",
            root.join("examples").to_str().unwrap(),
            root.join("examples/c_typed_codec_probe.c")
                .to_str()
                .unwrap(),
            root.join("examples/idl/generated/vehicle.c")
                .to_str()
                .unwrap(),
            "-L",
            debug_dir.to_str().unwrap(),
            "-lsomeipx_sdk_c",
            &rpath_arg,
            "-o",
            c_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C compiler");
    assert!(
        c_compile.status.success(),
        "C compile failed:\n{}",
        String::from_utf8_lossy(&c_compile.stderr)
    );

    // 1. Pure C++17 <-> someipxd <-> C++17 (including live malformed RR wire rejection)
    {
        let daemon = spawn_daemon(&root);
        let (_owner, cfg) = temp_config_file(&root, &daemon, "fixture-owner");
        let out = Command::new(&cpp_bin)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "both",
            ])
            .output()
            .expect("run C++17 both probe");
        assert!(
            out.status.success(),
            "C++17 both probe failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Rust Provider <-> someipxd <-> C++17 Consumer
    {
        let daemon = spawn_daemon(&root);
        let (provider, cfg) = temp_config_file(&root, &daemon, "rust-to-cpp-provider");
        let (ff_tx, ff_rx) = mpsc::channel();
        let rr_seen = Arc::new(AtomicBool::new(false));
        let setter_seen = Arc::new(AtomicBool::new(false));
        let service = spawn_rust_provider(&provider, ff_tx, rr_seen.clone(), setter_seen.clone());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_pub = stop.clone();
        let pub_provider = provider.clone();
        let pub_thread = std::thread::spawn(move || {
            let payload = SensorPayload::Temperature(36.5).encode().unwrap();
            while !stop_pub.load(Ordering::Relaxed) {
                let _ = pub_provider
                    .publish_event(service, 0x8001, payload.clone().into())
                    .and_then(|op| op.wait_blocking(Duration::from_secs(1)));
                std::thread::sleep(Duration::from_millis(50));
            }
        });

        let out = Command::new(&cpp_bin)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "consumer",
            ])
            .output()
            .expect("run C++17 consumer probe");
        stop.store(true, Ordering::Relaxed);
        pub_thread.join().unwrap();
        assert!(
            out.status.success(),
            "Rust->C++17 failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(rr_seen.load(Ordering::SeqCst));
        assert!(setter_seen.load(Ordering::SeqCst));
        assert_eq!(
            ff_rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            sample_diag_meta()
        );
        provider.shutdown_blocking().unwrap();
    }

    // 3. C++17 Provider <-> someipxd <-> Rust Consumer
    {
        let daemon = spawn_daemon(&root);
        let (_owner, cfg) = temp_config_file(&root, &daemon, "fixture-owner");
        let mut cpp_provider = Command::new(&cpp_bin)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "provider",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn C++17 provider");
        let stdout = cpp_provider.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line).unwrap();
        assert_eq!(
            ready_line.trim(),
            "READY",
            "C++17 provider did not emit READY"
        );

        let consumer = Application::connect_blocking(
            &daemon.socket,
            "rust-from-cpp-consumer",
            Config::from_file(&cfg.0).unwrap(),
        )
        .unwrap();
        let (watch, token) =
            resolve_service_blocking(&consumer, service_id().service_id, Duration::from_secs(3));
        let (ev_tx, ev_rx) = mpsc::channel();
        let sub_ev = consumer
            .subscribe(
                &token,
                0x8001,
                move |event| {
                    let _ = ev_tx.send(SensorPayload::decode(event.payload.as_slice()).unwrap());
                },
                |_| {},
            )
            .unwrap();
        sub_ev.wait_active_blocking(Duration::from_secs(2)).unwrap();

        let (fld_tx, fld_rx) = mpsc::channel();
        let sub_fld = consumer
            .subscribe(
                &token,
                0x8002,
                move |event| {
                    let _ = fld_tx.send(GearPosition::decode(event.payload.as_slice()).unwrap());
                },
                |_| {},
            )
            .unwrap();
        sub_fld
            .wait_active_blocking(Duration::from_secs(2))
            .unwrap();

        assert_eq!(
            ev_rx.recv_timeout(Duration::from_secs(3)).unwrap(),
            SensorPayload::Temperature(36.5)
        );

        let rr = call_blocking(
            &consumer,
            &token,
            1,
            sample_request_status().encode().unwrap(),
            Duration::from_secs(2),
        );
        match rr.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                VehicleStatus::decode(resp.payload.as_slice()).unwrap(),
                sample_response_status()
            ),
            other => panic!("unexpected C++17->Rust RR outcome: {other:?}"),
        }

        let setter_res = call_blocking(
            &consumer,
            &token,
            3,
            GearPosition::Reverse.encode().unwrap(),
            Duration::from_secs(2),
        );
        match setter_res.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            ),
            other => panic!("unexpected C++17->Rust setter outcome: {other:?}"),
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_reverse_notify = false;
        while Instant::now() < deadline {
            if let Ok(GearPosition::Reverse) = fld_rx.recv_timeout(Duration::from_millis(200)) {
                got_reverse_notify = true;
                break;
            }
        }
        assert!(
            got_reverse_notify,
            "expected Reverse field notification from C++17 provider"
        );

        let getter_res = call_blocking(&consumer, &token, 2, Vec::new(), Duration::from_secs(2));
        match getter_res.outcome {
            RequestOutcome::Response(resp) => assert_eq!(
                GearPosition::decode(resp.payload.as_slice()).unwrap(),
                GearPosition::Reverse
            ),
            other => panic!("unexpected C++17->Rust getter outcome: {other:?}"),
        }

        let ff = call_blocking(
            &consumer,
            &token,
            4,
            sample_diag_meta().encode().unwrap(),
            Duration::from_secs(2),
        );
        assert!(matches!(ff.outcome, RequestOutcome::Sent));

        consumer.stop_watch_service(&watch).unwrap();
        consumer.shutdown_blocking().unwrap();

        let out = cpp_provider
            .wait_with_output()
            .expect("wait C++17 provider");
        assert!(
            out.status.success(),
            "C++17 provider failed with status {}:\nstderr: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. C++17 Provider <-> someipxd <-> C99 Consumer
    {
        let daemon = spawn_daemon(&root);
        let (_owner, cfg) = temp_config_file(&root, &daemon, "fixture-owner");
        let mut cpp_provider = Command::new(&cpp_bin)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "provider",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn C++17 provider for C99 consumer");
        let stdout = cpp_provider.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line).unwrap();
        assert_eq!(ready_line.trim(), "READY");

        let c_out = Command::new(&c_bin)
            .args([
                daemon.socket.to_str().unwrap(),
                cfg.0.to_str().unwrap(),
                "consumer",
            ])
            .output()
            .expect("run C99 consumer against C++17 provider");
        assert!(
            c_out.status.success(),
            "C++17->C99 failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&c_out.stdout),
            String::from_utf8_lossy(&c_out.stderr)
        );
        let status = cpp_provider.wait().expect("wait C++17 provider");
        assert!(status.success(), "C++17 provider failed after C99 consumer");
    }
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn compound_methods_over_daemon() {
    #[derive(serde::Deserialize)]
    struct Probe {
        method: u16,
        input: String,
        expected: Option<String>,
    }
    let probes: Vec<Probe> = serde_json::from_str(include_str!("codec_vectors.json")).unwrap();
    let root = repo_root();
    let libs = std::env::var_os("SOMEIPX_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_debug_dir(&root));
    let includes = std::env::var_os("SOMEIPX_INCLUDE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("crates/sdk-c/include"));
    let generated = root.join("examples/idl/generated");
    let binary = TempFile(unique_tmp_path("sx-composite", "bin"));
    assert!(
        Command::new(std::env::var("CC").unwrap_or_else(|_| "cc".into()))
            .args(["-std=c99", "-pedantic", "-Wall", "-Wextra", "-Werror", "-I"])
            .arg(includes)
            .arg("-I")
            .arg(&generated)
            .arg(generated.join("ets.c"))
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/composite_provider.c"))
            .arg("-L")
            .arg(&libs)
            .arg(format!("-Wl,-rpath,{}", libs.display()))
            .arg("-lsomeipx_sdk_c")
            .arg("-o")
            .arg(&binary.0)
            .status()
            .unwrap()
            .success()
    );
    for c_provider in [false, true] {
        let daemon = spawn_daemon(&root);
        let base = fixture_template(&root);
        let cfg = base
            .split_once("[[services.methods]]")
            .unwrap()
            .0
            .to_owned()
            + "\n[[services.methods]]\nid=112\ntransport='udp'\n[[services.methods]]\nid=113\ntransport='udp'\n";
        let (consumer, cfg) = attach_fixture(&daemon, "composite-consumer", &cfg, free_udp_port);
        let mut process = None;
        let mut application = None;
        if c_provider {
            let mut child = Command::new(&binary.0)
                .arg(&daemon.socket)
                .arg(&cfg)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut ready = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut ready)
                .unwrap();
            assert_eq!(ready.trim(), "READY");
            process = Some(child);
        } else {
            let app = Application::connect_blocking(
                &daemon.socket,
                "composite-rust",
                Config::from_toml(cfg).unwrap(),
            )
            .unwrap();
            for method in [0x70, 0x71] {
                app.register_request_handler(service_id(), method, move |request| {
                    let raw = request.payload.as_slice();
                    let encoded = if method == 0x70 {
                        extra::Nested::decode(raw).and_then(|v| v.encode())
                    } else {
                        extra::Tagged::decode(raw).and_then(|v| v.encode())
                    };
                    match encoded {
                        Ok(raw) => MethodResponse::response(ReturnCode::Ok, raw),
                        Err(_) => MethodResponse::error(ReturnCode::MalformedMessage, vec![]),
                    }
                })
                .unwrap();
            }
            app.offer_service(service_id()).unwrap();
            application = Some(app);
        }
        let timeout = Duration::from_secs(3);
        let (watch, token) = resolve_service_blocking(&consumer, 0x1234, timeout);
        for method in [0x70, 0x71] {
            let mut count = 0;
            for probe in probes.iter().filter(|p| p.method == method) {
                let result = call_blocking(&consumer, &token, method, hex(&probe.input), timeout);
                let RequestOutcome::Response(reply) = result.outcome else {
                    panic!("unexpected outcome: {:?}", result.outcome)
                };
                assert_eq!(
                    reply.return_code,
                    if probe.expected.is_some() {
                        ReturnCode::Ok
                    } else {
                        ReturnCode::MalformedMessage
                    }
                );
                assert_eq!(
                    reply.payload.as_slice(),
                    hex(probe.expected.as_deref().unwrap_or(""))
                );
                count += 1;
            }
            assert!(count > 0);
        }
        consumer.stop_watch_service(&watch).unwrap();
        consumer.shutdown_blocking().unwrap();
        if let Some(app) = application {
            app.shutdown_blocking().unwrap();
        }
        if let Some(mut child) = process {
            drop(child.stdin.take());
            assert!(child.wait().unwrap().success());
        }
    }
}

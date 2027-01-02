//! End-to-end Rust, C99, and C++17 typed codec roundtrips through `someipxd`.

use crate::generated_vehicle::{DiagnosticMeta, GearPosition, SensorPayload, VehicleStatus};
use crate::{
    TempFile, call_blocking, repo_root, resolve_service_blocking, sample_diag_meta,
    sample_request_status, sample_response_status, service_id, spawn_daemon, spawn_rust_provider,
    target_debug_dir, temp_config_file, unique_tmp_path,
};
use someipx_sdk::{Application, Config, RequestOutcome, ReturnCode};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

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
    verify_field_setter_and_getter(&consumer, &token, &fld_rx, "Rust");

    assert!(rr_seen.load(Ordering::SeqCst));
    assert!(setter_seen.load(Ordering::SeqCst));

    consumer.stop_watch_service(&watch).unwrap();
    consumer.shutdown_blocking().unwrap();
    provider.shutdown_blocking().unwrap();
}

#[test]
fn c_and_cross_language_via_someipxd() {
    let root = repo_root();
    let (debug_dir, include_dir) = sdk_c_paths(&root);
    let bin_path = unique_tmp_path("c_typed_codec", "bin");
    let _bin_guard = TempFile(bin_path.clone());
    compile_c_typed_codec(&root, &debug_dir, &include_dir, &bin_path);

    // 1. Pure C <-> someipx <-> C
    verify_external_both(&root, &bin_path, "C");

    // 2. Rust Provider <-> someipx <-> C Consumer
    verify_rust_provider_to_external_consumer(&root, &bin_path, "rust-cross-provider", "C");

    // 3. C Provider <-> someipx <-> Rust Consumer
    verify_external_provider_to_rust_consumer(&root, &bin_path, "rust-cross-consumer", "C");
}

#[test]
fn cpp_and_cross_language_via_someipxd() {
    let root = repo_root();
    let (debug_dir, include_dir) = sdk_c_paths(&root);

    let cpp_bin = unique_tmp_path("cpp_typed_codec", "bin");
    let _cpp_guard = TempFile(cpp_bin.clone());
    compile_cpp_typed_codec(&root, &debug_dir, &include_dir, &cpp_bin);

    let c_bin = unique_tmp_path("c_typed_codec_for_cpp", "bin");
    let _c_guard = TempFile(c_bin.clone());
    compile_c_typed_codec(&root, &debug_dir, &include_dir, &c_bin);

    // 1. Pure C++17 <-> someipxd <-> C++17 (including live malformed RR wire rejection)
    verify_external_both(&root, &cpp_bin, "C++17");

    // 2. Rust Provider <-> someipxd <-> C++17 Consumer
    verify_rust_provider_to_external_consumer(&root, &cpp_bin, "rust-to-cpp-provider", "C++17");

    // 3. C++17 Provider <-> someipxd <-> Rust Consumer
    verify_external_provider_to_rust_consumer(&root, &cpp_bin, "rust-from-cpp-consumer", "C++17");

    // 4. C++17 Provider <-> someipxd <-> C99 Consumer
    verify_cpp_provider_to_c_consumer(&root, &cpp_bin, &c_bin);
}

fn sdk_c_paths(root: &Path) -> (PathBuf, PathBuf) {
    let debug_dir = std::env::var_os("SOMEIPX_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_debug_dir(root));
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
    (debug_dir, include_dir)
}

fn compile_c_typed_codec(root: &Path, debug_dir: &Path, include_dir: &Path, out_bin: &Path) {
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
            root.join("examples/c_typed_codec.c").to_str().unwrap(),
            root.join("examples/idl/generated/vehicle.c")
                .to_str()
                .unwrap(),
            "-L",
            debug_dir.to_str().unwrap(),
            "-lsomeipx_sdk_c",
            &rpath_arg,
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C compiler");
    assert!(
        compile.status.success(),
        "C compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn compile_cpp_typed_codec(root: &Path, debug_dir: &Path, include_dir: &Path, out_bin: &Path) {
    let cxx = std::env::var("CXX").unwrap_or_else(|_| "c++".to_string());
    let rpath_arg = format!("-Wl,-rpath,{}", debug_dir.display());
    let compile = Command::new(&cxx)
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
            root.join("examples/cpp_typed_codec.cpp").to_str().unwrap(),
            "-L",
            debug_dir.to_str().unwrap(),
            "-lsomeipx_sdk_c",
            &rpath_arg,
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .expect("invoke C++17 compiler");
    assert!(
        compile.status.success(),
        "C++17 compile failed:\n{}",
        String::from_utf8_lossy(&compile.stderr)
    );
}

fn verify_external_both(root: &Path, bin_path: &Path, lang: &str) {
    let daemon = spawn_daemon(root);
    let (_owner, cfg) = temp_config_file(root, &daemon, "fixture-owner");
    let out = Command::new(bin_path)
        .args([
            daemon.socket.to_str().unwrap(),
            cfg.0.to_str().unwrap(),
            "both",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run {lang} both probe: {e}"));
    assert!(
        out.status.success(),
        "{lang} both probe failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn verify_rust_provider_to_external_consumer(
    root: &Path,
    bin_path: &Path,
    provider_name: &str,
    lang: &str,
) {
    let daemon = spawn_daemon(root);
    let (provider, cfg) = temp_config_file(root, &daemon, provider_name);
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

    let out = Command::new(bin_path)
        .args([
            daemon.socket.to_str().unwrap(),
            cfg.0.to_str().unwrap(),
            "consumer",
        ])
        .output()
        .unwrap_or_else(|e| panic!("run {lang} consumer probe: {e}"));
    stop.store(true, Ordering::Relaxed);
    pub_thread.join().unwrap();
    assert!(
        out.status.success(),
        "Rust->{lang} failed:\nstdout: {}\nstderr: {}",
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

fn verify_external_provider_to_rust_consumer(
    root: &Path,
    bin_path: &Path,
    consumer_name: &str,
    lang: &str,
) {
    let daemon = spawn_daemon(root);
    let (_owner, cfg) = temp_config_file(root, &daemon, "fixture-owner");
    let mut ext_provider = Command::new(bin_path)
        .args([
            daemon.socket.to_str().unwrap(),
            cfg.0.to_str().unwrap(),
            "provider",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {lang} provider: {e}"));
    let stdout = ext_provider.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    assert_eq!(
        ready_line.trim(),
        "READY",
        "{lang} provider did not emit READY"
    );

    let consumer = Application::connect_blocking(
        &daemon.socket,
        consumer_name,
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
        other => panic!("unexpected {lang}->Rust RR outcome: {other:?}"),
    }

    verify_field_setter_and_getter(&consumer, &token, &fld_rx, lang);

    // Send FF last so provider receives g_ff_done after all other calls succeed.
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

    let out = ext_provider
        .wait_with_output()
        .unwrap_or_else(|e| panic!("wait {lang} provider: {e}"));
    assert!(
        out.status.success(),
        "{lang} provider failed with status {}:\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn verify_field_setter_and_getter(
    consumer: &Application,
    token: &someipx_sdk::ServiceToken,
    fld_rx: &mpsc::Receiver<GearPosition>,
    lang: &str,
) {
    let setter_res = call_blocking(
        consumer,
        token,
        3,
        GearPosition::Reverse.encode().unwrap(),
        Duration::from_secs(2),
    );
    match setter_res.outcome {
        RequestOutcome::Response(resp) => assert_eq!(
            GearPosition::decode(resp.payload.as_slice()).unwrap(),
            GearPosition::Reverse
        ),
        other => panic!("unexpected {lang}->Rust setter outcome: {other:?}"),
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
        "expected Reverse field notification from {lang} provider"
    );

    let getter_res = call_blocking(consumer, token, 2, Vec::new(), Duration::from_secs(2));
    match getter_res.outcome {
        RequestOutcome::Response(resp) => assert_eq!(
            GearPosition::decode(resp.payload.as_slice()).unwrap(),
            GearPosition::Reverse
        ),
        other => panic!("unexpected {lang}->Rust getter outcome: {other:?}"),
    }
}

fn verify_cpp_provider_to_c_consumer(root: &Path, cpp_bin: &Path, c_bin: &Path) {
    let daemon = spawn_daemon(root);
    let (_owner, cfg) = temp_config_file(root, &daemon, "fixture-owner");
    let mut cpp_provider = Command::new(cpp_bin)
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

    let c_out = Command::new(c_bin)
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

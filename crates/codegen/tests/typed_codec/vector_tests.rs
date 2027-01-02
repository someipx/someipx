//! Reference vector verification, packed bitfield checks, and compound methods over someipxd.

use crate::{
    TempFile, attach_fixture, call_blocking, extra, fixture_template, free_udp_port,
    generated_vehicle, hex, repo_root, resolve_service_blocking, service_id, spawn_daemon,
    target_debug_dir, unique_tmp_path,
};
use someipx_sdk::{Application, Config, MethodResponse, RequestOutcome, ReturnCode};
use someipx_wire::codec::CodecError;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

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
fn compound_methods_over_daemon() {
    #[derive(serde::Deserialize)]
    struct Probe {
        method: u16,
        input: String,
        expected: Option<String>,
    }
    let probes: Vec<Probe> = serde_json::from_str(include_str!("../codec_vectors.json")).unwrap();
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

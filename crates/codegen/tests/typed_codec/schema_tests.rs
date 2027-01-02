//! Schema parsing, validation, multi-profile C/C++ generation, and generated artifact checks.

use crate::generated_vehicle::{DiagnosticMeta, GearPosition, SensorPayload, VehicleStatus};
use crate::{TempDir, repo_root, sample_request_status, unique_tmp_path};
use someipx_codegen::{
    CodegenError, Schema, generate_c_code, generate_cpp_code, generate_rust_code,
    load_schema_from_str, parse_profiles_str,
};
use someipx_wire::codec::{ByteOrder, CodecError, CodecWriter, LengthWidth, TlvTag, TlvWireType};
use std::path::Path;
use std::process::Command;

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

    let dir = unique_tmp_path("sx-multiprofile", "dir");
    std::fs::create_dir_all(&dir).unwrap();
    let cleanup = TempDir(dir.clone());
    let _ = &cleanup;

    verify_multi_profile_c(&dir, &s1, &s2);
    verify_multi_profile_cpp(&dir, &s1, &s2);
}

fn verify_multi_profile_c(dir: &Path, s1: &Schema, s2: &Schema) {
    let (h1, c1) = generate_c_code(s1, "svc_a.h", "GEN_SVC_A_H", "");
    let (h2, c2) = generate_c_code(s2, "svc_b.h", "GEN_SVC_B_H", "cfg2");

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
}

fn verify_multi_profile_cpp(dir: &Path, s1: &Schema, s2: &Schema) {
    // Verify two distinct C++17 headers generated from the same .sidl with different
    // profiles/namespaces coexist cleanly in one -fno-exceptions -fno-rtti translation unit.
    let hpp1 = generate_cpp_code(s1, "GEN_SVC_A_HPP", "cfg1");
    let hpp2 = generate_cpp_code(s2, "GEN_SVC_B_HPP", "cfg2");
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

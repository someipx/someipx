//! Rust, C11 (ASAN+UBSAN), and C++17 (ASAN+UBSAN) differential harness generation & execution.

use crate::emit::{emit_c_assign, emit_cpp_value, emit_rust_value};
use crate::synth::SynthesizedBundle;
use crate::values::{TypeIndex, gen_struct_value};
use crate::{ROOT_TYPES, Rng};
use someipx_codegen::c_gen::to_snake_case;
use someipx_codegen::{generate_c_code, generate_cpp_code, generate_rust_code};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) struct ValidCase {
    pub(crate) case_id: usize,
    pub(crate) schema_local_idx: usize,
    pub(crate) root_kind: usize,
    pub(crate) tlv_lw: usize,
    pub(crate) rust_expr: String,
    pub(crate) cpp_expr: String,
    pub(crate) c_stmts: String,
}

pub(crate) struct BatchArtifacts {
    pub(crate) rust_mods: String,
    pub(crate) c_includes: String,
    pub(crate) cpp_includes: String,
    pub(crate) c_wrap_files: Vec<PathBuf>,
    pub(crate) valid_cases: Vec<ValidCase>,
}

pub(crate) struct HarnessBins {
    pub(crate) rust: PathBuf,
    pub(crate) c: PathBuf,
    pub(crate) cpp: PathBuf,
}

pub(crate) fn prepare_batch_artifacts(
    work: &Path,
    bundles: &[(u64, SynthesizedBundle)],
    cases_per_root: usize,
) -> BatchArtifacts {
    write_c_leak_tracker(work);

    let mut rust_mods = String::new();
    let mut c_includes = String::new();
    let mut cpp_includes = String::new();
    let mut c_wrap_files = Vec::with_capacity(bundles.len());
    let mut valid_cases = Vec::new();
    let mut next_case_id = 0usize;

    for (s_idx, &(seed, ref bundle)) in bundles.iter().enumerate() {
        let mod_name = format!("seed_{s_idx}");
        let c_prefix = format!("s{s_idx}");
        let h_name = format!("s{s_idx}_schema.h");
        let c_name = format!("s{s_idx}_schema.c");
        let hpp_name = format!("s{s_idx}_schema.hpp");
        let wrap_name = format!("wrap_s{s_idx}.c");

        let rs_code = generate_rust_code(&bundle.schema);
        let (h_code, c_code) = generate_c_code(
            &bundle.schema,
            &h_name,
            &format!("DIFF_S{s_idx}_H"),
            &c_prefix,
        );
        let hpp_code = generate_cpp_code(&bundle.schema, &format!("DIFF_S{s_idx}_HPP"), &mod_name);

        std::fs::write(work.join(format!("s{s_idx}_schema.rs")), &rs_code).unwrap();
        std::fs::write(work.join(&h_name), &h_code).unwrap();
        std::fs::write(work.join(&c_name), &c_code).unwrap();
        std::fs::write(work.join(&hpp_name), &hpp_code).unwrap();
        std::fs::write(
            work.join(&wrap_name),
            format!(
                "#include \"{h_name}\"\n\
                 #include \"leak_tracker.h\"\n\
                 #define malloc sx_track_malloc\n\
                 #define realloc sx_track_realloc\n\
                 #define free sx_track_free\n\
                 #include \"{c_name}\"\n"
            ),
        )
        .unwrap();
        c_wrap_files.push(work.join(&wrap_name));

        writeln!(
            rust_mods,
            "#[allow(dead_code, non_camel_case_types, clippy::all)]\nmod {mod_name} {{ use crate::someipx_wire; include!(\"s{s_idx}_schema.rs\"); }}"
        )
        .unwrap();
        writeln!(c_includes, "#include \"{h_name}\"").unwrap();
        writeln!(cpp_includes, "#include \"{hpp_name}\"").unwrap();

        let type_idx = TypeIndex::build(&bundle.schema);
        let tlv_lw = type_idx.structs["RootTlv"].length_width.byte_len();
        let mut val_rng = Rng::new(seed ^ 0xA5A5_5A5A_F0F0_0F0F);

        for (root_kind, &root_name) in ROOT_TYPES.iter().enumerate() {
            let root_def = type_idx.structs[root_name];
            let c_struct_ty = format!("{c_prefix}_{root_name}");
            let c_fn_base = to_snake_case(&c_struct_ty);

            for _ in 0..cases_per_root {
                let val = gen_struct_value(&mut val_rng, root_def, &type_idx);
                let rust_expr = emit_rust_value(&val, &mod_name);
                let cpp_expr = emit_cpp_value(&val, &mod_name);
                let c_stmts = build_c_valid_case_stmts(
                    &c_struct_ty,
                    &c_fn_base,
                    &c_prefix,
                    &val,
                    next_case_id,
                );
                valid_cases.push(ValidCase {
                    case_id: next_case_id,
                    schema_local_idx: s_idx,
                    root_kind,
                    tlv_lw,
                    rust_expr,
                    cpp_expr,
                    c_stmts,
                });
                next_case_id += 1;
            }
        }
    }

    BatchArtifacts {
        rust_mods,
        c_includes,
        cpp_includes,
        c_wrap_files,
        valid_cases,
    }
}

fn write_c_leak_tracker(work: &Path) {
    std::fs::write(
        work.join("leak_tracker.h"),
        r#"#ifndef SX_DIFF_LEAK_TRACKER_H
#define SX_DIFF_LEAK_TRACKER_H
#include <stdlib.h>
#include <string.h>
extern size_t g_live_c_allocations;
static inline void *sx_track_malloc(size_t n) {
    void *p = malloc(n);
    if (p != NULL) ++g_live_c_allocations;
    return p;
}
static inline void *sx_track_realloc(void *p, size_t n) {
    int fresh = (p == NULL);
    void *q = realloc(p, n);
    if (fresh && q != NULL) ++g_live_c_allocations;
    return q;
}
static inline void sx_track_free(void *p) {
    if (p != NULL) --g_live_c_allocations;
    free(p);
}
#endif
"#,
    )
    .unwrap();
}

fn build_c_valid_case_stmts(
    c_struct_ty: &str,
    c_fn_base: &str,
    c_prefix: &str,
    val: &crate::values::Value,
    case_id: usize,
) -> String {
    let mut c_stmts = String::new();
    let mut uid = 0usize;
    writeln!(
        c_stmts,
        "    {{\n      {c_struct_ty} val;\n      memset(&val, 0, sizeof(val));"
    )
    .unwrap();
    emit_c_assign(&mut c_stmts, "val", val, c_prefix, &mut uid, "      ");
    writeln!(
        c_stmts,
        "      size_t needed = 0U;\n\
         \x20     assert({c_fn_base}_encode(&val, NULL, 0U, &needed) == SX_CODEC_OK);\n\
         \x20     if (needed > 0U) {{\n\
         \x20       uint8_t small[1] = {{0U}};\n\
         \x20       size_t dummy = 0U;\n\
         \x20       if (needed > 1U) assert({c_fn_base}_encode(&val, small, 1U, &dummy) == SX_CODEC_BUFFER_TOO_SMALL);\n\
         \x20       else assert({c_fn_base}_encode(&val, small, 0U, &dummy) == SX_CODEC_BUFFER_TOO_SMALL);\n\
         \x20     }}\n\
         \x20     uint8_t *buf = (uint8_t *)malloc(needed > 0U ? needed : 1U);\n\
         \x20     assert(buf != NULL);\n\
         \x20     size_t written = 0U;\n\
         \x20     assert({c_fn_base}_encode(&val, buf, needed, &written) == SX_CODEC_OK && written == needed);\n\
         \x20     {c_struct_ty} round;\n\
         \x20     assert({c_fn_base}_decode(buf, written, &round) == SX_CODEC_OK);\n\
         \x20     uint8_t *re = (uint8_t *)malloc(written > 0U ? written : 1U);\n\
         \x20     assert(re != NULL);\n\
         \x20     size_t re_len = 0U;\n\
         \x20     assert({c_fn_base}_encode(&round, re, written, &re_len) == SX_CODEC_OK);\n\
         \x20     assert(re_len == written && (written == 0U || memcmp(buf, re, written) == 0));\n\
         \x20     {c_fn_base}_free(&round);\n\
         \x20     assert(g_live_c_allocations == 0U);\n\
         \x20     print_enc({case_id}U, buf, written);\n\
         \x20     free(re);\n\
         \x20     free(buf);\n\
         \x20   }}"
    )
    .unwrap();
    c_stmts
}

pub(crate) fn build_harnesses(
    work: &Path,
    bundles: &[(u64, SynthesizedBundle)],
    artifacts: &BatchArtifacts,
    wire_codec_rs: &Path,
) -> HarnessBins {
    let rust_main = write_rust_harness(work, bundles.len(), artifacts, wire_codec_rs);
    let c_main = write_c_harness(work, bundles.len(), artifacts);
    let cpp_main = write_cpp_harness(work, bundles.len(), artifacts);

    let bins = HarnessBins {
        rust: work.join("rust_harness"),
        c: work.join("c_harness"),
        cpp: work.join("cpp_harness"),
    };

    // Compile all 3 harnesses in parallel threads to minimize wall-clock build time.
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let cxx = std::env::var("CXX").unwrap_or_else(|_| "c++".to_string());

    std::thread::scope(|scope| {
        let h_rust = scope.spawn(|| {
            let out = Command::new(&rustc)
                .args([
                    "--edition",
                    "2024",
                    "-O",
                    rust_main.to_str().unwrap(),
                    "-o",
                    bins.rust.to_str().unwrap(),
                ])
                .output()
                .expect("invoke rustc");
            assert!(
                out.status.success(),
                "rustc differential harness compile failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        });

        let h_c = scope.spawn(|| {
            let mut cmd = Command::new(&cc);
            cmd.args([
                "-std=c11",
                "-O0",
                "-g",
                "-fno-omit-frame-pointer",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wpedantic",
                "-I",
                work.to_str().unwrap(),
                c_main.to_str().unwrap(),
            ]);
            for w in &artifacts.c_wrap_files {
                cmd.arg(w);
            }
            cmd.arg("-o").arg(&bins.c);
            let out = cmd.output().expect("invoke C11 compiler");
            assert!(
                out.status.success(),
                "C11 ASAN+UBSAN differential harness compile failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        });

        let h_cpp = scope.spawn(|| {
            let out = Command::new(&cxx)
                .args([
                    "-std=c++17",
                    "-fno-exceptions",
                    "-fno-rtti",
                    "-O0",
                    "-g",
                    "-fno-omit-frame-pointer",
                    "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wpedantic",
                    "-I",
                    work.to_str().unwrap(),
                    cpp_main.to_str().unwrap(),
                    "-o",
                    bins.cpp.to_str().unwrap(),
                ])
                .output()
                .expect("invoke C++17 compiler");
            assert!(
                out.status.success(),
                "C++17 ASAN+UBSAN differential harness compile failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        });

        h_rust.join().unwrap();
        h_c.join().unwrap();
        h_cpp.join().unwrap();
    });

    bins
}

fn write_rust_harness(
    work: &Path,
    schema_count: usize,
    artifacts: &BatchArtifacts,
    wire_codec_rs: &Path,
) -> PathBuf {
    let mut rust_src = String::new();
    writeln!(
        rust_src,
        "#[allow(dead_code)]\nmod someipx_wire {{\n    #[path = {:?}]\n    pub mod codec;\n}}\n\
         use std::io::{{BufRead, Write}};\n\
         {}\n\
         fn hex_out(bytes: &[u8]) -> String {{\n\
             if bytes.is_empty() {{ return \"-\".to_string(); }}\n\
             let mut s = String::with_capacity(bytes.len() * 2);\n\
             for &b in bytes {{ use std::fmt::Write; write!(s, \"{{b:02x}}\").unwrap(); }}\n\
             s\n\
         }}\n\
         fn hex_in(raw: &str) -> Vec<u8> {{\n\
             if raw == \"-\" {{ return Vec::new(); }}\n\
             raw.as_bytes().chunks_exact(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect()\n\
         }}\n\
         fn run_valid() {{",
        wire_codec_rs.to_str().unwrap(),
        artifacts.rust_mods
    )
    .unwrap();
    for vc in &artifacts.valid_cases {
        let mod_name = format!("seed_{}", vc.schema_local_idx);
        let root_name = ROOT_TYPES[vc.root_kind];
        let cid = vc.case_id;
        let expr = &vc.rust_expr;
        writeln!(
            rust_src,
            "    {{\n\
             \x20       let v = {expr};\n\
             \x20       let enc = v.encode().expect(\"Rust valid encode\");\n\
             \x20       let dec = {mod_name}::{root_name}::decode(&enc).expect(\"Rust valid decode\");\n\
             \x20       let re = dec.encode().expect(\"Rust valid re-encode\");\n\
             \x20       assert_eq!(enc, re);\n\
             \x20       println!(\"ENC {cid} {{}}\", hex_out(&enc));\n\
             \x20   }}"
        )
        .unwrap();
    }
    rust_src.push_str(
        "}\n\
         fn run_decode_stream() {\n\
             let stdin = std::io::stdin();\n\
             let stdout = std::io::stdout();\n\
             let mut out = std::io::BufWriter::new(stdout.lock());\n\
             for line in stdin.lock().lines() {\n\
                 let line = line.unwrap();\n\
                 let mut parts = line.split_whitespace();\n\
                 let Some(s_str) = parts.next() else { continue; };\n\
                 let s_idx: usize = s_str.parse().unwrap();\n\
                 let r_kind: usize = parts.next().unwrap().parse().unwrap();\n\
                 let raw = hex_in(parts.next().unwrap());\n\
                 let res: Result<Vec<u8>, _> = match (s_idx, r_kind) {\n",
    );
    for s_idx in 0..schema_count {
        for (r_kind, &r_name) in ROOT_TYPES.iter().enumerate() {
            writeln!(
                rust_src,
                "                    ({s_idx}, {r_kind}) => seed_{s_idx}::{r_name}::decode(&raw).and_then(|v| v.encode()),"
            )
            .unwrap();
        }
    }
    rust_src.push_str(
        "                    _ => panic!(\"unknown schema/root\"),\n\
                 };\n\
                 match res {\n\
                     Ok(re) => writeln!(out, \"OK {}\", hex_out(&re)).unwrap(),\n\
                     Err(_) => writeln!(out, \"ERR\").unwrap(),\n\
                 }\n\
             }\n\
             out.flush().unwrap();\n\
         }\n\
         fn main() {\n\
             let mode = std::env::args().nth(1).unwrap_or_default();\n\
             if mode == \"valid\" { run_valid(); } else { run_decode_stream(); }\n\
         }\n",
    );
    let rust_main = work.join("harness.rs");
    std::fs::write(&rust_main, rust_src).unwrap();
    rust_main
}

fn write_c_harness(work: &Path, schema_count: usize, artifacts: &BatchArtifacts) -> PathBuf {
    let mut c_src = String::new();
    write!(
        c_src,
        "#include <assert.h>\n\
         #include <stdbool.h>\n\
         #include <stddef.h>\n\
         #include <stdint.h>\n\
         #include <stdio.h>\n\
         #include <stdlib.h>\n\
         #include <string.h>\n\
         {}\n\
         size_t g_live_c_allocations = 0U;\n\
         static float bits_to_f32(uint32_t b) {{ float f = 0.0f; memcpy(&f, &b, 4U); return f; }}\n\
         static double bits_to_f64(uint64_t b) {{ double d = 0.0; memcpy(&d, &b, 8U); return d; }}\n\
         static void print_hex(const uint8_t *buf, size_t len) {{\n\
             if (len == 0U) {{ fputc('-', stdout); return; }}\n\
             for (size_t i = 0U; i < len; ++i) fprintf(stdout, \"%02x\", buf[i]);\n\
         }}\n\
         static void print_enc(size_t cid, const uint8_t *buf, size_t len) {{\n\
             fprintf(stdout, \"ENC %zu \", cid);\n\
             print_hex(buf, len);\n\
             fputc('\\n', stdout);\n\
         }}\n\
         static uint8_t hex_nibble(char c) {{\n\
             if (c >= '0' && c <= '9') return (uint8_t)(c - '0');\n\
             if (c >= 'a' && c <= 'f') return (uint8_t)(10 + (c - 'a'));\n\
             if (c >= 'A' && c <= 'F') return (uint8_t)(10 + (c - 'A'));\n\
             abort();\n\
         }}\n\
         static void run_valid(void) {{\n",
        artifacts.c_includes
    )
    .unwrap();
    for vc in &artifacts.valid_cases {
        c_src.push_str(&vc.c_stmts);
    }
    c_src.push_str(
        "}\n\
         static void dispatch_decode(size_t s_idx, size_t r_kind, const uint8_t *raw, size_t len) {\n",
    );
    for s_idx in 0..schema_count {
        for (r_kind, &r_name) in ROOT_TYPES.iter().enumerate() {
            let c_ty = format!("s{s_idx}_{r_name}");
            let fn_base = to_snake_case(&c_ty);
            writeln!(
                c_src,
                "    if (s_idx == {s_idx}U && r_kind == {r_kind}U) {{\n\
                 \x20       {c_ty} val;\n\
                 \x20       sx_codec_result rc = {fn_base}_decode(raw, len, &val);\n\
                 \x20       if (rc != SX_CODEC_OK) {{\n\
                 \x20           assert(g_live_c_allocations == 0U);\n\
                 \x20           fputs(\"ERR\\n\", stdout);\n\
                 \x20           return;\n\
                 \x20       }}\n\
                 \x20       size_t needed = 0U;\n\
                 \x20       assert({fn_base}_encode(&val, NULL, 0U, &needed) == SX_CODEC_OK);\n\
                 \x20       uint8_t *re = (uint8_t *)malloc(needed > 0U ? needed : 1U);\n\
                 \x20       assert(re != NULL);\n\
                 \x20       size_t written = 0U;\n\
                 \x20       assert({fn_base}_encode(&val, re, needed, &written) == SX_CODEC_OK && written == needed);\n\
                 \x20       {fn_base}_free(&val);\n\
                 \x20       assert(g_live_c_allocations == 0U);\n\
                 \x20       fputs(\"OK \", stdout);\n\
                 \x20       print_hex(re, written);\n\
                 \x20       fputc('\\n', stdout);\n\
                 \x20       free(re);\n\
                 \x20       return;\n\
                 \x20   }}"
            )
            .unwrap();
        }
    }
    c_src.push_str(
        "    abort();\n\
         }\n\
         static void run_decode_stream(void) {\n\
             size_t s_idx = 0U, r_kind = 0U;\n\
             char hex_buf[65536];\n\
             uint8_t raw_buf[32768];\n\
             while (fscanf(stdin, \"%zu %zu %65535s\", &s_idx, &r_kind, hex_buf) == 3) {\n\
                 size_t raw_len = 0U;\n\
                 if (strcmp(hex_buf, \"-\") != 0) {\n\
                     size_t hlen = strlen(hex_buf);\n\
                     assert(hlen % 2U == 0U && hlen / 2U <= sizeof(raw_buf));\n\
                     raw_len = hlen / 2U;\n\
                     for (size_t i = 0U; i < raw_len; ++i) {\n\
                         raw_buf[i] = (uint8_t)((hex_nibble(hex_buf[i * 2U]) << 4U) | hex_nibble(hex_buf[i * 2U + 1U]));\n\
                     }\n\
                 }\n\
                 dispatch_decode(s_idx, r_kind, raw_buf, raw_len);\n\
             }\n\
         }\n\
         int main(int argc, char **argv) {\n\
             if (argc > 1 && strcmp(argv[1], \"valid\") == 0) run_valid();\n\
             else run_decode_stream();\n\
             return 0;\n\
         }\n",
    );
    let c_main = work.join("main.c");
    std::fs::write(&c_main, c_src).unwrap();
    c_main
}

fn write_cpp_harness(work: &Path, schema_count: usize, artifacts: &BatchArtifacts) -> PathBuf {
    let mut cpp_src = String::new();
    write!(
        cpp_src,
        "#include <cassert>\n\
         #include <cstddef>\n\
         #include <cstdint>\n\
         #include <cstdio>\n\
         #include <cstdlib>\n\
         #include <cstring>\n\
         #include <new>\n\
         static size_t g_live_cpp_allocations = 0U;\n\
         void* operator new(std::size_t n) {{\n\
           if (n == 0U) n = 1U;\n\
           void* p = std::malloc(n);\n\
           if (!p) std::abort();\n\
           ++g_live_cpp_allocations;\n\
           return p;\n\
         }}\n\
         void* operator new[](std::size_t n) {{ return ::operator new(n); }}\n\
         void operator delete(void* p) noexcept {{\n\
           if (p) {{ --g_live_cpp_allocations; std::free(p); }}\n\
         }}\n\
         void operator delete(void* p, std::size_t) noexcept {{ ::operator delete(p); }}\n\
         void operator delete[](void* p) noexcept {{ ::operator delete(p); }}\n\
         void operator delete[](void* p, std::size_t) noexcept {{ ::operator delete(p); }}\n\
         {}\n\
         static float bits_to_f32(uint32_t b) noexcept {{ float f = 0.0f; std::memcpy(&f, &b, 4U); return f; }}\n\
         static double bits_to_f64(uint64_t b) noexcept {{ double d = 0.0; std::memcpy(&d, &b, 8U); return d; }}\n\
         static void print_hex(const uint8_t* buf, size_t len) {{\n\
           if (len == 0U) {{ std::fputc('-', stdout); return; }}\n\
           for (size_t i = 0U; i < len; ++i) std::fprintf(stdout, \"%02x\", buf[i]);\n\
         }}\n\
         static uint8_t hex_nibble(char c) {{\n\
           if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');\n\
           if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + (c - 'a'));\n\
           if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + (c - 'A'));\n\
           std::abort();\n\
         }}\n\
         template <typename T>\n\
         static void check_cpp_valid(size_t cid, T&& val) {{\n\
           auto enc = val.encode();\n\
           assert(enc.ok());\n\
           auto dry = val.encode_into(nullptr, 0U);\n\
           assert(dry.ok() && dry.bytes_written == enc.size());\n\
           if (enc.size() > 0U) {{\n\
             uint8_t small[1] = {{0U}};\n\
             auto fail = val.encode_into(small, enc.size() > 1U ? 1U : 0U);\n\
             assert(!fail.ok() && fail.status() == ::someipx::codec::CodecError::BufferTooSmall);\n\
           }}\n\
           auto dec = T::decode(enc.data(), enc.size());\n\
           assert(dec.ok() && dec.bytes_consumed() == enc.size());\n\
           auto re = dec->encode();\n\
           assert(re.ok() && re.bytes() == enc.bytes());\n\
           std::fprintf(stdout, \"ENC %zu \", cid);\n\
           print_hex(enc.data(), enc.size());\n\
           std::fputc('\\n', stdout);\n\
         }}\n\
         static void run_valid() {{\n",
        artifacts.cpp_includes
    )
    .unwrap();
    for vc in &artifacts.valid_cases {
        let cid = vc.case_id;
        let expr = &vc.cpp_expr;
        writeln!(
            cpp_src,
            "  {{ check_cpp_valid({cid}U, {expr}); }} assert(g_live_cpp_allocations == 0U);"
        )
        .unwrap();
    }
    cpp_src.push_str(
        "}\n\
         template <typename T>\n\
         static void check_cpp_decode(const uint8_t* raw, size_t len) {\n\
           {\n\
             auto dec = T::decode(raw, len);\n\
             if (!dec.ok()) {\n\
               std::fputs(\"ERR\\n\", stdout);\n\
             } else {\n\
               assert(dec.bytes_consumed() == len);\n\
               auto re = dec->encode();\n\
               assert(re.ok());\n\
               std::fputs(\"OK \", stdout);\n\
               print_hex(re.data(), re.size());\n\
               std::fputc('\\n', stdout);\n\
             }\n\
           }\n\
           assert(g_live_cpp_allocations == 0U);\n\
         }\n\
         static void dispatch_decode(size_t s_idx, size_t r_kind, const uint8_t* raw, size_t len) {\n",
    );
    for s_idx in 0..schema_count {
        for (r_kind, &r_name) in ROOT_TYPES.iter().enumerate() {
            writeln!(
                cpp_src,
                "  if (s_idx == {s_idx}U && r_kind == {r_kind}U) {{ check_cpp_decode<::seed_{s_idx}::{r_name}>(raw, len); return; }}"
            )
            .unwrap();
        }
    }
    cpp_src.push_str(
        "  std::abort();\n\
         }\n\
         static void run_decode_stream() {\n\
           size_t s_idx = 0U, r_kind = 0U;\n\
           char hex_buf[65536];\n\
           uint8_t raw_buf[32768];\n\
           while (std::fscanf(stdin, \"%zu %zu %65535s\", &s_idx, &r_kind, hex_buf) == 3) {\n\
             size_t raw_len = 0U;\n\
             if (std::strcmp(hex_buf, \"-\") != 0) {\n\
               const size_t hlen = std::strlen(hex_buf);\n\
               assert(hlen % 2U == 0U && hlen / 2U <= sizeof(raw_buf));\n\
               raw_len = hlen / 2U;\n\
               for (size_t i = 0U; i < raw_len; ++i) {\n\
                 raw_buf[i] = static_cast<uint8_t>((hex_nibble(hex_buf[i * 2U]) << 4U) |\n\
                                                   hex_nibble(hex_buf[i * 2U + 1U]));\n\
               }\n\
             }\n\
             dispatch_decode(s_idx, r_kind, raw_buf, raw_len);\n\
           }\n\
         }\n\
         int main(int argc, char** argv) {\n\
           if (argc > 1 && std::strcmp(argv[1], \"valid\") == 0) run_valid();\n\
           else run_decode_stream();\n\
           assert(g_live_cpp_allocations == 0U);\n\
           return 0;\n\
         }\n",
    );
    let cpp_main = work.join("main.cpp");
    std::fs::write(&cpp_main, cpp_src).unwrap();
    cpp_main
}

pub(crate) fn run_valid_cmd(
    bin: &Path,
    lang: &str,
    asan_opts: &str,
    ubsan_opts: &str,
) -> Vec<String> {
    let out = Command::new(bin)
        .arg("valid")
        .env("ASAN_OPTIONS", asan_opts)
        .env("UBSAN_OPTIONS", ubsan_opts)
        .output()
        .unwrap_or_else(|e| panic!("failed to run {lang} valid harness: {e}"));
    assert!(
        out.status.success(),
        "{lang} valid harness failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

pub(crate) fn run_decode_cmd(
    bin: &Path,
    inputs_file: &Path,
    lang: &str,
    asan_opts: &str,
    ubsan_opts: &str,
) -> Vec<String> {
    let fin = std::fs::File::open(inputs_file).unwrap();
    let out = Command::new(bin)
        .arg("decode")
        .env("ASAN_OPTIONS", asan_opts)
        .env("UBSAN_OPTIONS", ubsan_opts)
        .stdin(Stdio::from(fin))
        .output()
        .unwrap_or_else(|e| panic!("run {lang} decode harness: {e}"));
    assert!(
        out.status.success(),
        "{lang} ASAN+UBSAN decode harness crashed or leaked!\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

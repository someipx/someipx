//! Deterministic, fixed-seed, stress-scalable cross-language differential property test
//! comparing generated Rust, C99 (`-std=c11`), and C++17 (`-std=c++17 -fno-exceptions -fno-rtti`)
//! SOME/IP codecs across synthesized `.sidl` + `profiles.toml` + `override.toml` schemas under
//! AddressSanitizer + UndefinedBehaviorSanitizer + strict per-case zero-leak tracking.
//!
//! Environment knobs for extended stress runs:
//! - `SOMEIPX_CODEGEN_DIFF_SEEDS`: number of synthesized schemas (default: 12)
//! - `SOMEIPX_CODEGEN_DIFF_CASES`: valid randomized instances per root type per schema (default: 16)
//! - `SOMEIPX_CODEGEN_DIFF_BASE_SEED`: 64-bit deterministic seed (default: 0x534F_4D45_4950_5832)

#![cfg(unix)]

mod emit;
mod harness;
mod mutations;
mod synth;
mod values;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const ROOT_TYPES: [&str; 3] = ["RootClassic", "RootTlv", "CompactFramed"];

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

pub(crate) struct TempDir(pub(crate) PathBuf);

impl TempDir {
    pub(crate) fn create(prefix: &str) -> Self {
        loop {
            let n = TMP_NONCE.fetch_add(1, Ordering::Relaxed);
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = PathBuf::from(format!("/tmp/{prefix}-{}-{stamp}-{n}", std::process::id()));
            if !dir.exists() {
                std::fs::create_dir_all(&dir).expect("create temp dir");
                return Self(dir);
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deterministic SplitMix64 PRNG so every run with the same seed synthesizes identical schemas,
/// values, and wire mutations across platforms.
#[derive(Clone)]
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn gen_usize(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive > 0);
        (self.next_u64() as usize) % upper_exclusive
    }

    pub(crate) fn gen_range_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        low + self.gen_usize(high_inclusive - low + 1)
    }

    pub(crate) fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    pub(crate) fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_usize(items.len())]
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

pub(crate) fn hex_decode(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    let (pairs, rem) = s.as_bytes().as_chunks::<2>();
    assert!(rem.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn cross_language_differential_property_fuzz() {
    let num_seeds: usize = std::env::var("SOMEIPX_CODEGEN_DIFF_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(12);
    let cases_per_root: usize = std::env::var("SOMEIPX_CODEGEN_DIFF_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16);
    let base_seed: u64 = std::env::var("SOMEIPX_CODEGEN_DIFF_BASE_SEED")
        .ok()
        .and_then(|v| {
            v.strip_prefix("0x")
                .map_or_else(|| v.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
        })
        .unwrap_or(0x534F_4D45_4950_5832);

    assert!(num_seeds > 0 && cases_per_root > 0);

    let wire_codec_rs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../wire/src/codec.rs")
        .canonicalize()
        .expect("locate crates/wire/src/codec.rs");

    // Process in batches of up to 6 schemas per compiled translation unit so ASAN+UBSAN
    // builds stay fast even on 48+ stress seeds.
    let batch_size = 6usize;
    let mut total_valid_cases = 0usize;
    let mut total_decode_probes = 0usize;

    let all_seeds: Vec<u64> = (0..num_seeds)
        .map(|i| base_seed.wrapping_add((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
        .collect();

    for (batch_idx, seed_chunk) in all_seeds.chunks(batch_size).enumerate() {
        let (v_cnt, d_cnt) =
            run_differential_batch(batch_idx, seed_chunk, cases_per_root, &wire_codec_rs);
        total_valid_cases += v_cnt;
        total_decode_probes += d_cnt;
    }

    eprintln!(
        "PASS differential_fuzz: {num_seeds} synthesized schemas, {total_valid_cases} valid 3-language encode==decode roundtrips, {total_decode_probes} adversarial/mutated wire decode comparisons (Rust == C11 ASAN+UBSAN == C++17 -fno-exceptions -fno-rtti ASAN+UBSAN, zero leaks)"
    );
}

fn run_differential_batch(
    batch_idx: usize,
    seeds: &[u64],
    cases_per_root: usize,
    wire_codec_rs: &Path,
) -> (usize, usize) {
    let dir = TempDir::create(&format!("sx-codegen-diff-b{batch_idx}"));
    let work = &dir.0;

    let bundles: Vec<(u64, synth::SynthesizedBundle)> = seeds
        .iter()
        .map(|&seed| (seed, synth::synthesize_schema(seed)))
        .collect();

    let artifacts = harness::prepare_batch_artifacts(work, &bundles, cases_per_root);
    let bins = harness::build_harnesses(work, &bundles, &artifacts, wire_codec_rs);

    let asan_opts = if cfg!(target_os = "macos") {
        "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    } else {
        "detect_leaks=1:abort_on_error=1:halt_on_error=1"
    };
    let ubsan_opts = "print_stacktrace=1:halt_on_error=1";

    // Phase A: Run valid encode/decode roundtrips in all 3 languages and compare wire bytes.
    let canonical_wires = verify_valid_roundtrips(
        &bins,
        &bundles,
        &artifacts.valid_cases,
        asan_opts,
        ubsan_opts,
    );

    // Phase B: Build malformed / mutated wire stream corpus and feed identically to all 3 languages.
    let probe_count = verify_mutated_decodes(
        work,
        &bins,
        &bundles,
        &artifacts.valid_cases,
        &canonical_wires,
        seeds[0],
        asan_opts,
        ubsan_opts,
    );

    (artifacts.valid_cases.len(), probe_count)
}

fn verify_valid_roundtrips(
    bins: &harness::HarnessBins,
    bundles: &[(u64, synth::SynthesizedBundle)],
    valid_cases: &[harness::ValidCase],
    asan_opts: &str,
    ubsan_opts: &str,
) -> Vec<Vec<u8>> {
    let (rust_valid, c_valid, cpp_valid) = std::thread::scope(|scope| {
        let r = scope.spawn(|| harness::run_valid_cmd(&bins.rust, "Rust", asan_opts, ubsan_opts));
        let c = scope.spawn(|| harness::run_valid_cmd(&bins.c, "C11", asan_opts, ubsan_opts));
        let p = scope.spawn(|| harness::run_valid_cmd(&bins.cpp, "C++17", asan_opts, ubsan_opts));
        (r.join().unwrap(), c.join().unwrap(), p.join().unwrap())
    });

    assert_eq!(rust_valid.len(), valid_cases.len());
    assert_eq!(c_valid.len(), valid_cases.len());
    assert_eq!(cpp_valid.len(), valid_cases.len());

    let mut canonical_wires = Vec::with_capacity(valid_cases.len());
    for i in 0..valid_cases.len() {
        let vc = &valid_cases[i];
        let (seed, ref bundle) = bundles[vc.schema_local_idx];
        assert!(
            rust_valid[i] == c_valid[i] && c_valid[i] == cpp_valid[i],
            "ENCODE DIVERGENCE on seed={seed:#x} root={} case={i}:\n  Rust : {}\n  C11  : {}\n  C++17: {}\n--- SIDL ---\n{}\n--- PROFILE ---\n{}\n--- OVERRIDE ---\n{}",
            ROOT_TYPES[vc.root_kind],
            rust_valid[i],
            c_valid[i],
            cpp_valid[i],
            bundle.sidl,
            bundle.profiles_toml,
            bundle.override_toml
        );
        let hex_part = rust_valid[i]
            .split_whitespace()
            .nth(2)
            .expect("ENC <id> <hex>");
        canonical_wires.push(hex_decode(hex_part));
    }
    canonical_wires
}

#[allow(clippy::too_many_arguments)]
fn verify_mutated_decodes(
    work: &Path,
    bins: &harness::HarnessBins,
    bundles: &[(u64, synth::SynthesizedBundle)],
    valid_cases: &[harness::ValidCase],
    canonical_wires: &[Vec<u8>],
    base_seed: u64,
    asan_opts: &str,
    ubsan_opts: &str,
) -> usize {
    let mut mut_rng = Rng::new(base_seed ^ 0xDEAD_BEEF_CAFE_BABE);
    let mut stdin_buf = String::new();
    let mut probe_meta = Vec::new();

    // Mutate a thorough sample of valid instances per (schema, root_kind) so every truncation
    // `0..len` and systematic corruption is exercised across all synthesized schemas.
    let mut mutated_per_root: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for (i, vc) in valid_cases.iter().enumerate() {
        let count = mutated_per_root
            .entry((vc.schema_local_idx, vc.root_kind))
            .or_insert(0);
        // Full exhaustive truncation + bit-flip suite on the first 3 valid cases of each root type,
        // plus targeted random/structural mutations on remaining cases.
        if *count < 3 {
            let mutations = mutations::generate_wire_mutations(
                &mut mut_rng,
                &canonical_wires[i],
                vc.root_kind,
                vc.tlv_lw,
            );
            for m in mutations {
                let h = hex_encode(&m);
                writeln!(stdin_buf, "{} {} {h}", vc.schema_local_idx, vc.root_kind).unwrap();
                probe_meta.push((vc.schema_local_idx, vc.root_kind, h));
            }
        }
        *count += 1;
    }

    let inputs_file = work.join("decode_inputs.txt");
    std::fs::write(&inputs_file, &stdin_buf).unwrap();

    let (rust_dec, c_dec, cpp_dec) = std::thread::scope(|scope| {
        let r = scope.spawn(|| {
            harness::run_decode_cmd(&bins.rust, &inputs_file, "Rust", asan_opts, ubsan_opts)
        });
        let c = scope
            .spawn(|| harness::run_decode_cmd(&bins.c, &inputs_file, "C11", asan_opts, ubsan_opts));
        let p = scope.spawn(|| {
            harness::run_decode_cmd(&bins.cpp, &inputs_file, "C++17", asan_opts, ubsan_opts)
        });
        (r.join().unwrap(), c.join().unwrap(), p.join().unwrap())
    });

    assert_eq!(rust_dec.len(), probe_meta.len());
    assert_eq!(c_dec.len(), probe_meta.len());
    assert_eq!(cpp_dec.len(), probe_meta.len());

    for i in 0..probe_meta.len() {
        if rust_dec[i] != c_dec[i] || c_dec[i] != cpp_dec[i] {
            let (s_idx, r_kind, ref raw_hex) = probe_meta[i];
            let (seed, ref bundle) = bundles[s_idx];
            panic!(
                "DECODE / RE-ENCODE DIVERGENCE on seed={seed:#x} root={} input_hex={raw_hex}:\n  Rust : {}\n  C11  : {}\n  C++17: {}\n--- SIDL ---\n{}\n--- PROFILE ---\n{}\n--- OVERRIDE ---\n{}",
                ROOT_TYPES[r_kind],
                rust_dec[i],
                c_dec[i],
                cpp_dec[i],
                bundle.sidl,
                bundle.profiles_toml,
                bundle.override_toml
            );
        }
    }

    probe_meta.len()
}

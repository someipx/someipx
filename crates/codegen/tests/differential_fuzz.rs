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

use someipx_codegen::c_gen::{c_ident, to_snake_case, to_upper_snake_case};
use someipx_codegen::schema::{
    EnumDef, FieldType, NamedKind, Primitive, Schema, StructDef, TypeDef, UnionDef,
};
use someipx_codegen::{
    generate_c_code, generate_cpp_code, generate_rust_code, load_schema_from_str,
    parse_profiles_str,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_NONCE: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn create(prefix: &str) -> Self {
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
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_usize(&mut self, upper_exclusive: usize) -> usize {
        assert!(upper_exclusive > 0);
        (self.next_u64() as usize) % upper_exclusive
    }

    fn gen_range_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        low + self.gen_usize(high_inclusive - low + 1)
    }

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_usize(items.len())]
    }
}

struct SynthesizedBundle {
    sidl: String,
    profiles_toml: String,
    override_toml: String,
    schema: Schema,
}

fn synthesize_schema(seed: u64) -> SynthesizedBundle {
    let mut rng = Rng::new(seed);

    let align = *rng.choose(&[1u8, 2, 4, 8]);
    let bo = *rng.choose(&["big", "little"]);
    let str_enc = *rng.choose(&["utf8", "utf16be", "utf16le"]);
    let str_nul = rng.gen_bool();
    let str_bom = rng.gen_bool();
    let str_lw = *rng.choose(&[1u8, 2, 4]);
    let struct_lw = *rng.choose(&[0u8, 2, 4]);
    let fixed_arr_lw = *rng.choose(&[0u8, 1, 2, 4]);
    let dyn_arr_lw = *rng.choose(&[1u8, 2, 4]);
    let union_lw = *rng.choose(&[1u8, 2, 4]);
    let union_sel = *rng.choose(&[1u8, 2, 4]);

    let profiles_toml = format!(
        "schema_version = 1\n\
         [profiles.synth]\n\
         alignment_bytes = {align}\n\
         byte_order = \"{bo}\"\n\
         string_encoding = \"{str_enc}\"\n\
         string_null_terminated = {str_nul}\n\
         string_bom = {str_bom}\n\
         string_length_field_bytes = {str_lw}\n\
         struct_length_field_bytes = {struct_lw}\n\
         fixed_array_length_field_bytes = {fixed_arr_lw}\n\
         dynamic_array_length_field_bytes = {dyn_arr_lw}\n\
         union_length_field_bytes = {union_lw}\n\
         union_selector_bytes = {union_sel}\n"
    );

    // Randomized enum discriminants (avoiding 0 on Status8 so uninitialized 0 is invalid).
    let s8_a = rng.gen_range_usize(1, 30);
    let s8_b = s8_a + rng.gen_range_usize(2, 60);
    let s8_c = (s8_b + rng.gen_range_usize(2, 90)).min(254);

    // Randomized integer bitfield carrier & layout with deliberate unused gap bits.
    let (bf_carrier, bf_fields_sidl, bf_layout_toml) = match rng.gen_usize(4) {
        0 => (
            "uint8",
            "    bool flag;\n    uint8 low;\n    uint8 high;\n",
            "fields = { flag = { offset = 0, width = 1 }, low = { offset = 2, width = 2 }, high = { offset = 5, width = 3 } }",
        ),
        1 => (
            "uint16",
            "    bool flag;\n    uint8 low;\n    uint16 high;\n",
            "fields = { flag = { offset = 1, width = 1 }, low = { offset = 4, width = 3 }, high = { offset = 9, width = 6 } }",
        ),
        2 => (
            "uint32",
            "    bool flag;\n    uint16 low;\n    uint32 high;\n",
            "fields = { flag = { offset = 0, width = 1 }, low = { offset = 3, width = 10 }, high = { offset = 16, width = 14 } }",
        ),
        _ => (
            "uint64",
            "    bool flag;\n    uint16 low;\n    uint64 high;\n",
            "fields = { flag = { offset = 2, width = 1 }, low = { offset = 8, width = 12 }, high = { offset = 24, width = 37 } }",
        ),
    };
    let bf_bo = *rng.choose(&["big", "little"]);
    let code64_bo = *rng.choose(&["big", "little"]);
    let fixed_u_sel = *rng.choose(&[1u8, 2, 4]);
    let fixed_u_bo = *rng.choose(&["big", "little"]);
    let dyn_u_lw = *rng.choose(&[1u8, 2, 4]);
    let dyn_u_sel = *rng.choose(&[1u8, 2, 4]);
    let dyn_u_bo = *rng.choose(&["big", "little"]);
    let tlv_root_lw = *rng.choose(&[1u8, 2, 4]);
    let inner_note_enc = *rng.choose(&["utf8", "utf16le", "utf16be"]);
    let inner_note_bom = rng.gen_bool();
    let inner_note_nul = rng.gen_bool();
    let tlv_fix_enc = *rng.choose(&["utf16le", "utf16be"]);
    let tlv_fix_bom = rng.gen_bool();
    let tlv_fix_nul = rng.gen_bool();

    let dyn_utf8_bom = rng.gen_bool();
    let dyn_utf8_nul = rng.gen_bool();
    let dyn_utf8_lw = *rng.choose(&[1u8, 2, 4]);
    let dyn_utf8_align = *rng.choose(&[1u8, 2, 4, 8]);

    let dyn_u16_enc = *rng.choose(&["utf16le", "utf16be"]);
    let dyn_u16_bom = rng.gen_bool();
    let dyn_u16_nul = rng.gen_bool();
    let dyn_u16_lw = *rng.choose(&[1u8, 2, 4]);
    let dyn_u16_align = *rng.choose(&[1u8, 2, 4]);

    let fix_str_enc = *rng.choose(&["utf8", "utf16le", "utf16be"]);
    let fix_str_bom = rng.gen_bool();
    let fix_str_nul = rng.gen_bool();
    let fix_str_len = *rng.choose(&[8usize, 10, 12, 16]);

    let mat_min = rng.gen_range_usize(0, 2);
    let mat_max = mat_min + rng.gen_range_usize(1, 2);
    let mat_lw = *rng.choose(&[1u8, 2, 4]);
    let mat_align = *rng.choose(&[1u8, 2, 4]);
    let mat_bo = *rng.choose(&["big", "little"]);
    let root_classic_lw = *rng.choose(&[0u8, 2, 4]);

    let sidl = format!(
        r#"
enum Status8 {{
    Alpha = {s8_a},
    Beta = {s8_b},
    Gamma = {s8_c},
}}

enum Code64 : uint64 {{
    Zero = 0,
    Mid = 0x0102_0304_0506_0708,
    High = 0xFFFF_FFFF_FFFF_FFFE,
}}

struct EmptyUnit {{}}

struct BitsCarrier {{
{bf_fields_sidl}}}

union FixedChoice {{
    1: uint32 Word;
    2: int32 Signed;
    3: float32 Real;
}}

union DynChoice {{
    2: bool Flag;
    5: uint32 FirstId;
    9: uint32 SecondId;
    14: string Text;
    21: bytes Blob;
}}

struct CompactFramed {{
    BitsCarrier bits;
    Status8 status;
    bool[] flags;
    string<8> tag;
}}

struct TlvSub {{
    int16 x;
    uint32 y;
    BitsCarrier bf;
}}

union TlvChoice {{
    1: int32 Num;
    3: string Label;
    7: uint16[2] Pair;
}}

struct InnerTlv {{
    10: uint16 tag_id;
    20: optional string utf16_note;
    30: optional TlvSub sub;
}}

struct RootTlv {{
    1: Code64 code;
    7: optional BitsCarrier bits;
    42: TlvChoice choice;
    199: optional uint16[] nums;
    512: optional string<10> fixed_u16;
    4095: optional InnerTlv nested;
}}

struct RootClassic {{
    bool p_bool;
    uint8 p_u8;
    int8 p_i8;
    uint16 p_u16;
    int16 p_i16;
    uint32 p_u32;
    int32 p_i32;
    uint64 p_u64;
    int64 p_i64;
    float32 p_f32;
    float64 p_f64;
    Status8 st8;
    Code64 c64;
    BitsCarrier bf;
    string dyn_utf8;
    string dyn_utf16;
    string<{fix_str_len}> fix_str;
    bool[] bool_vec;
    uint16[2][] matrix_2d;
    bytes[] jagged_bytes;
    FixedChoice fixed_u;
    DynChoice dyn_u;
    CompactFramed compact;
    EmptyUnit empty_u;
    RootTlv tlv;
}}
"#
    );

    let p_u16_bo = *rng.choose(&["big", "little"]);
    let p_i32_bo = *rng.choose(&["big", "little"]);
    let p_f64_bo = *rng.choose(&["big", "little"]);

    let override_toml = format!(
        r#"schema_version = 1

[types.Status8]
repr = "uint8"

[types.EmptyUnit]
length_field_bytes = 0

[types.Code64]
byte_order = "{code64_bo}"

[types.BitsCarrier]
byte_order = "{bf_bo}"
length_field_bytes = 0

[types.BitsCarrier.bitfield]
carrier = "{bf_carrier}"
{bf_layout_toml}

[types.FixedChoice]
byte_order = "{fixed_u_bo}"
selector_bytes = {fixed_u_sel}
length_field_bytes = 0

[types.DynChoice]
byte_order = "{dyn_u_bo}"
selector_bytes = {dyn_u_sel}
length_field_bytes = {dyn_u_lw}

[types.CompactFramed]
length_field_bytes = 1

[types.CompactFramed.fields.flags]
length_field_bytes = 1
max_elements = 4
alignment_bytes = 1

[types.CompactFramed.fields.tag]
encoding = "utf8"
bom = true
null_terminated = true

[types.TlvChoice]
selector_bytes = 2

[types.InnerTlv.fields.utf16_note]
encoding = "{inner_note_enc}"
bom = {inner_note_bom}
null_terminated = {inner_note_nul}

[types.RootTlv]
length_field_bytes = {tlv_root_lw}

[types.RootTlv.fields.nums]
min_elements = 1
max_elements = 3

[types.RootTlv.fields.fixed_u16]
encoding = "{tlv_fix_enc}"
bom = {tlv_fix_bom}
null_terminated = {tlv_fix_nul}

[types.RootClassic]
length_field_bytes = {root_classic_lw}

[types.RootClassic.fields.p_u16]
byte_order = "{p_u16_bo}"

[types.RootClassic.fields.p_i32]
byte_order = "{p_i32_bo}"

[types.RootClassic.fields.p_f64]
byte_order = "{p_f64_bo}"

[types.RootClassic.fields.dyn_utf8]
encoding = "utf8"
bom = {dyn_utf8_bom}
null_terminated = {dyn_utf8_nul}
length_field_bytes = {dyn_utf8_lw}
alignment_bytes = {dyn_utf8_align}

[types.RootClassic.fields.dyn_utf16]
encoding = "{dyn_u16_enc}"
bom = {dyn_u16_bom}
null_terminated = {dyn_u16_nul}
length_field_bytes = {dyn_u16_lw}
alignment_bytes = {dyn_u16_align}

[types.RootClassic.fields.fix_str]
encoding = "{fix_str_enc}"
bom = {fix_str_bom}
null_terminated = {fix_str_nul}

[types.RootClassic.fields.bool_vec]
max_elements = 4

[types.RootClassic.fields.matrix_2d]
byte_order = "{mat_bo}"
length_field_bytes = {mat_lw}
min_elements = {mat_min}
max_elements = {mat_max}
alignment_bytes = {mat_align}

[types.RootClassic.fields.jagged_bytes]
max_elements = 3
"#
    );

    let profiles = parse_profiles_str(&profiles_toml).expect("valid synthesized profiles.toml");
    let profile = profiles.select(Some("synth")).unwrap();
    let schema = load_schema_from_str(&sidl, Some(profile), Some(&override_toml))
        .unwrap_or_else(|e| panic!("synthesized schema failed for seed {seed:#x}: {e}"));

    SynthesizedBundle {
        sidl,
        profiles_toml,
        override_toml,
        schema,
    }
}

// --- Language-neutral value AST for randomized valid instance generation ---

#[derive(Clone, Debug)]
enum Value {
    Bool(bool),
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    U64(u64),
    I64(i64),
    F32Bits(u32),
    F64Bits(u64),
    Str(String),
    Vec {
        elem_ty: FieldType,
        items: Vec<Value>,
    },
    Array {
        elem_ty: FieldType,
        items: Vec<Value>,
    },
    Enum {
        type_name: String,
        variant_name: String,
    },
    Struct {
        type_name: String,
        fields: Vec<(String, bool, Option<Value>, FieldType)>,
    },
    Union {
        type_name: String,
        variant_name: String,
        inner: Box<Value>,
    },
}

struct TypeIndex<'a> {
    enums: BTreeMap<&'a str, &'a EnumDef>,
    structs: BTreeMap<&'a str, &'a StructDef>,
    unions: BTreeMap<&'a str, &'a UnionDef>,
}

impl<'a> TypeIndex<'a> {
    fn build(schema: &'a Schema) -> Self {
        let mut enums = BTreeMap::new();
        let mut structs = BTreeMap::new();
        let mut unions = BTreeMap::new();
        for ty in &schema.types {
            match ty {
                TypeDef::Enum(e) => {
                    enums.insert(e.name.as_str(), e);
                }
                TypeDef::Struct(s) => {
                    structs.insert(s.name.as_str(), s);
                }
                TypeDef::Union(u) => {
                    unions.insert(u.name.as_str(), u);
                }
            }
        }
        Self {
            enums,
            structs,
            unions,
        }
    }
}

fn gen_sample_string(rng: &mut Rng, max_chars: usize) -> String {
    const ALPHABET: &[char] = &[
        'A', 'z', '0', '9', '-', '_', '/', 'é', 'Ω', 'ß', '中', '控', '测', '🚘', '🦀', '🔧',
    ];
    let n = rng.gen_range_usize(0, max_chars);
    let mut s = String::new();
    for _ in 0..n {
        s.push(*rng.choose(ALPHABET));
    }
    s
}

fn gen_f32_bits(rng: &mut Rng) -> u32 {
    const SPECIALS: &[u32] = &[
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1.0f32.to_bits(),
        (-1.0f32).to_bits(),
        88.5f32.to_bits(),
        f32::MIN_POSITIVE.to_bits(),
        f32::MAX.to_bits(),
        f32::MIN.to_bits(),
        f32::INFINITY.to_bits(),
        f32::NEG_INFINITY.to_bits(),
        0x0000_0001, // smallest subnormal
    ];
    if rng.gen_usize(3) == 0 {
        *rng.choose(SPECIALS)
    } else {
        let raw = rng.next_u64() as u32;
        if (raw & 0x7F80_0000) == 0x7F80_0000 {
            0x42B1_0000
        } else {
            raw
        }
    }
}

fn gen_f64_bits(rng: &mut Rng) -> u64 {
    const SPECIALS: &[u64] = &[
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.0f64.to_bits(),
        (-3.25f64).to_bits(),
        f64::MIN_POSITIVE.to_bits(),
        f64::MAX.to_bits(),
        f64::MIN.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x0000_0000_0000_0001,
    ];
    if rng.gen_usize(3) == 0 {
        *rng.choose(SPECIALS)
    } else {
        let raw = rng.next_u64();
        if (raw & 0x7FF0_0000_0000_0000) == 0x7FF0_0000_0000_0000 {
            (-42.125f64).to_bits()
        } else {
            raw
        }
    }
}

fn gen_value(rng: &mut Rng, ty: &FieldType, idx: &TypeIndex<'_>, compact: bool) -> Value {
    match ty {
        FieldType::Primitive(p) => {
            let rnd = rng.next_u64();
            match p {
                Primitive::Bool => Value::Bool(rng.gen_bool()),
                Primitive::U8 => Value::U8(*rng.choose(&[0, 1, 0x7F, 0x80, 0xFF, rnd as u8])),
                Primitive::I8 => Value::I8(*rng.choose(&[0, 1, -1, i8::MIN, i8::MAX, rnd as i8])),
                Primitive::U16 => {
                    Value::U16(*rng.choose(&[0, 1, 0x00FF, 0x0100, 0x7FFF, 0xFFFF, rnd as u16]))
                }
                Primitive::I16 => Value::I16(*rng.choose(&[0, -1, i16::MIN, i16::MAX, rnd as i16])),
                Primitive::U32 => {
                    Value::U32(*rng.choose(&[0, 1, 0x0102_0304, 0x7FFF_FFFF, u32::MAX, rnd as u32]))
                }
                Primitive::I32 => Value::I32(*rng.choose(&[0, -1, i32::MIN, i32::MAX, rnd as i32])),
                Primitive::U64 => Value::U64(*rng.choose(&[
                    0,
                    1,
                    0x0102_0304_0506_0708,
                    u64::from(u32::MAX) + 1,
                    u64::MAX,
                    rnd,
                ])),
                Primitive::I64 => Value::I64(*rng.choose(&[0, -1, i64::MIN, i64::MAX, rnd as i64])),
                Primitive::F32 => Value::F32Bits(gen_f32_bits(rng)),
                Primitive::F64 => Value::F64Bits(gen_f64_bits(rng)),
            }
        }
        FieldType::String(cfg) => {
            // Deliberately exercise over-length strings on FixedString so codepoint-safe truncation
            // (including UTF-8 multi-byte and UTF-16 surrogate pairs) is differentially verified.
            let max_chars = if cfg.fixed_bytes.is_some() {
                12
            } else if compact {
                4
            } else {
                8
            };
            Value::Str(gen_sample_string(rng, max_chars))
        }
        FieldType::Vec {
            elem,
            min_elements,
            max_elements,
            ..
        } => {
            let cap = if compact { 2 } else { 3 };
            let hi = max_elements
                .unwrap_or((*min_elements + cap).max(2))
                .min(*min_elements + cap);
            let count = rng.gen_range_usize(*min_elements, hi.max(*min_elements));
            let items = (0..count)
                .map(|_| gen_value(rng, elem, idx, compact))
                .collect();
            Value::Vec {
                elem_ty: (**elem).clone(),
                items,
            }
        }
        FieldType::Array { elem, count, .. } => {
            let items = (0..*count)
                .map(|_| gen_value(rng, elem, idx, compact))
                .collect();
            Value::Array {
                elem_ty: (**elem).clone(),
                items,
            }
        }
        FieldType::Named { name, kind } => match kind {
            NamedKind::Enum { .. } => {
                let edef = idx.enums[name.as_str()];
                let v = rng.choose(&edef.variants);
                Value::Enum {
                    type_name: name.clone(),
                    variant_name: v.name.clone(),
                }
            }
            NamedKind::Bitfield { .. } | NamedKind::Struct => {
                gen_struct_value(rng, idx.structs[name.as_str()], idx)
            }
            NamedKind::Union => {
                let udef = idx.unions[name.as_str()];
                let v_idx = rng.gen_usize(udef.variants.len());
                let v = &udef.variants[v_idx];
                Value::Union {
                    type_name: name.clone(),
                    variant_name: v.name.clone(),
                    inner: Box::new(gen_value(rng, &v.ty, idx, compact)),
                }
            }
        },
    }
}

fn gen_struct_value(rng: &mut Rng, sdef: &StructDef, idx: &TypeIndex<'_>) -> Value {
    let compact =
        sdef.length_width == someipx_wire::codec::LengthWidth::One || sdef.name == "InnerTlv";
    if let Some((_, ranges)) = &sdef.packed {
        let mut fields = Vec::with_capacity(sdef.fields.len());
        for (f, range) in sdef.fields.iter().zip(ranges) {
            let FieldType::Primitive(p) = f.ty else {
                unreachable!()
            };
            let val = if p == Primitive::Bool {
                Value::Bool(rng.gen_bool())
            } else {
                let max_v = range.mask();
                let raw = if rng.gen_usize(3) == 0 {
                    *rng.choose(&[0, max_v, max_v / 2])
                } else {
                    rng.next_u64() & max_v
                };
                match p {
                    Primitive::U8 => Value::U8(raw as u8),
                    Primitive::U16 => Value::U16(raw as u16),
                    Primitive::U32 => Value::U32(raw as u32),
                    Primitive::U64 => Value::U64(raw),
                    _ => unreachable!(),
                }
            };
            fields.push((f.name.clone(), false, Some(val), f.ty.clone()));
        }
        return Value::Struct {
            type_name: sdef.name.clone(),
            fields,
        };
    }

    let mut fields = Vec::with_capacity(sdef.fields.len());
    for f in &sdef.fields {
        if f.optional {
            let present = rng.gen_bool();
            let v = if present {
                Some(gen_value(rng, &f.ty, idx, compact))
            } else {
                None
            };
            fields.push((f.name.clone(), true, v, f.ty.clone()));
        } else {
            let v = gen_value(rng, &f.ty, idx, compact);
            fields.push((f.name.clone(), false, Some(v), f.ty.clone()));
        }
    }
    Value::Struct {
        type_name: sdef.name.clone(),
        fields,
    }
}

// --- Code emitters for Rust, C99, and C++17 value literals ---

fn octal_escaped_bytes(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for &b in s.as_bytes() {
        write!(out, "\\{b:03o}").unwrap();
    }
    out
}

fn emit_rust_value(v: &Value, mod_name: &str) -> String {
    match v {
        Value::Bool(b) => b.to_string(),
        Value::U8(x) => format!("{x}u8"),
        Value::I8(x) => format!("{x}i8"),
        Value::U16(x) => format!("{x}u16"),
        Value::I16(x) => format!("{x}i16"),
        Value::U32(x) => format!("{x}u32"),
        Value::I32(x) => format!("{x}i32"),
        Value::U64(x) => format!("{x}u64"),
        Value::I64(x) => format!("{x}i64"),
        Value::F32Bits(b) => format!("f32::from_bits({b:#010x}u32)"),
        Value::F64Bits(b) => format!("f64::from_bits({b:#018x}u64)"),
        Value::Str(s) => {
            let bytes = s
                .as_bytes()
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            format!("String::from_utf8(vec![{bytes}]).unwrap()")
        }
        Value::Vec { items, .. } => {
            let elems = items
                .iter()
                .map(|i| emit_rust_value(i, mod_name))
                .collect::<Vec<_>>()
                .join(", ");
            format!("vec![{elems}]")
        }
        Value::Array { items, .. } => {
            let elems = items
                .iter()
                .map(|i| emit_rust_value(i, mod_name))
                .collect::<Vec<_>>()
                .join(", ");
            format!("[{elems}]")
        }
        Value::Enum {
            type_name,
            variant_name,
        } => format!("{mod_name}::{type_name}::{variant_name}"),
        Value::Struct { type_name, fields } => {
            let mut body = format!("{mod_name}::{type_name} {{ ");
            for (fname, optional, val, _) in fields {
                if *optional {
                    match val {
                        Some(inner) => {
                            write!(
                                body,
                                "{fname}: Some({}), ",
                                emit_rust_value(inner, mod_name)
                            )
                            .unwrap();
                        }
                        None => write!(body, "{fname}: None, ").unwrap(),
                    }
                } else {
                    write!(
                        body,
                        "{fname}: {}, ",
                        emit_rust_value(val.as_ref().unwrap(), mod_name)
                    )
                    .unwrap();
                }
            }
            body.push('}');
            body
        }
        Value::Union {
            type_name,
            variant_name,
            inner,
            ..
        } => format!(
            "{mod_name}::{type_name}::{variant_name}({})",
            emit_rust_value(inner, mod_name)
        ),
    }
}

fn emit_cpp_value(v: &Value, ns: &str) -> String {
    match v {
        Value::Bool(b) => b.to_string(),
        Value::U8(x) => format!("static_cast<uint8_t>({x}U)"),
        Value::I8(x) => {
            if *x == i8::MIN {
                "static_cast<int8_t>(-127 - 1)".to_string()
            } else {
                format!("static_cast<int8_t>({x})")
            }
        }
        Value::U16(x) => format!("static_cast<uint16_t>({x}U)"),
        Value::I16(x) => {
            if *x == i16::MIN {
                "static_cast<int16_t>(-32767 - 1)".to_string()
            } else {
                format!("static_cast<int16_t>({x})")
            }
        }
        Value::U32(x) => format!("{x}U"),
        Value::I32(x) => {
            if *x == i32::MIN {
                "(-2147483647 - 1)".to_string()
            } else {
                format!("{x}")
            }
        }
        Value::U64(x) => format!("{x}ULL"),
        Value::I64(x) => {
            if *x == i64::MIN {
                "(-9223372036854775807LL - 1LL)".to_string()
            } else {
                format!("{x}LL")
            }
        }
        Value::F32Bits(b) => format!("bits_to_f32({b:#010x}U)"),
        Value::F64Bits(b) => format!("bits_to_f64({b:#018x}ULL)"),
        Value::Str(s) => format!("std::string(\"{}\", {}U)", octal_escaped_bytes(s), s.len()),
        Value::Vec { elem_ty, items } => {
            let cpp_elem = cpp_field_type(elem_ty, ns);
            let elems = items
                .iter()
                .map(|i| emit_cpp_value(i, ns))
                .collect::<Vec<_>>()
                .join(", ");
            format!("std::vector<{cpp_elem}>{{{elems}}}")
        }
        Value::Array { elem_ty, items } => {
            let cpp_elem = cpp_field_type(elem_ty, ns);
            let count = items.len();
            let elems = items
                .iter()
                .map(|i| emit_cpp_value(i, ns))
                .collect::<Vec<_>>()
                .join(", ");
            format!("std::array<{cpp_elem}, {count}>{{{elems}}}")
        }
        Value::Enum {
            type_name,
            variant_name,
        } => format!("::{ns}::{type_name}::{variant_name}"),
        Value::Struct { type_name, fields } => {
            let mut args = Vec::with_capacity(fields.len());
            for (_, optional, val, fty) in fields {
                if *optional {
                    match val {
                        Some(inner) => args.push(format!(
                            "std::optional<{}>({})",
                            cpp_field_type(fty, ns),
                            emit_cpp_value(inner, ns)
                        )),
                        None => args.push("std::nullopt".to_string()),
                    }
                } else {
                    args.push(emit_cpp_value(val.as_ref().unwrap(), ns));
                }
            }
            format!("::{ns}::{type_name}{{{}}}", args.join(", "))
        }
        Value::Union {
            type_name,
            variant_name,
            inner,
            ..
        } => {
            let snake = to_snake_case(variant_name);
            format!(
                "::{ns}::{type_name}::make_{snake}({})",
                emit_cpp_value(inner, ns)
            )
        }
    }
}

fn cpp_field_type(ty: &FieldType, ns: &str) -> String {
    match ty {
        FieldType::Primitive(p) => p.c_name().to_string(),
        FieldType::String(_) => "std::string".to_string(),
        FieldType::Vec { elem, .. } => format!("std::vector<{}>", cpp_field_type(elem, ns)),
        FieldType::Array { elem, count, .. } => {
            format!("std::array<{}, {count}>", cpp_field_type(elem, ns))
        }
        FieldType::Named { name, .. } => format!("::{ns}::{name}"),
    }
}

fn c_mangle(ty: &FieldType, c_prefix: &str) -> String {
    match ty {
        FieldType::Primitive(p) => p.rust_name().to_string(),
        FieldType::String(_) => "str".to_string(),
        FieldType::Vec { elem, .. } => format!("vec_{}", c_mangle(elem, c_prefix)),
        FieldType::Array { elem, count, .. } => {
            format!("arr{count}_{}", c_mangle(elem, c_prefix))
        }
        FieldType::Named { name, .. } => to_snake_case(&format!("{c_prefix}_{name}")),
    }
}

fn c_field_type(ty: &FieldType, c_prefix: &str) -> String {
    match ty {
        FieldType::Primitive(p) => p.c_name().to_string(),
        FieldType::String(_) => "char *".to_string(),
        FieldType::Vec { elem, .. } => format!("sx_vec_{}", c_mangle(elem, c_prefix)),
        FieldType::Array { .. } => format!("sx_{}", c_mangle(ty, c_prefix)),
        FieldType::Named { name, .. } => format!("{c_prefix}_{name}"),
    }
}

/// Emit C11 statements initializing `target_lval` without relying on non-constant aggregate quirks.
fn emit_c_assign(
    out: &mut String,
    target: &str,
    v: &Value,
    c_prefix: &str,
    uid: &mut usize,
    indent: &str,
) {
    match v {
        Value::Bool(b) => writeln!(
            out,
            "{indent}{target} = {};",
            if *b { "true" } else { "false" }
        )
        .unwrap(),
        Value::U8(x) => writeln!(out, "{indent}{target} = (uint8_t){x}U;").unwrap(),
        Value::I8(x) => {
            if *x == i8::MIN {
                writeln!(out, "{indent}{target} = (int8_t)(-127 - 1);").unwrap();
            } else {
                writeln!(out, "{indent}{target} = (int8_t)({x});").unwrap();
            }
        }
        Value::U16(x) => writeln!(out, "{indent}{target} = (uint16_t){x}U;").unwrap(),
        Value::I16(x) => {
            if *x == i16::MIN {
                writeln!(out, "{indent}{target} = (int16_t)(-32767 - 1);").unwrap();
            } else {
                writeln!(out, "{indent}{target} = (int16_t)({x});").unwrap();
            }
        }
        Value::U32(x) => writeln!(out, "{indent}{target} = UINT32_C({x});").unwrap(),
        Value::I32(x) => {
            if *x == i32::MIN {
                writeln!(out, "{indent}{target} = (-2147483647 - 1);").unwrap();
            } else {
                writeln!(out, "{indent}{target} = {x};").unwrap();
            }
        }
        Value::U64(x) => writeln!(out, "{indent}{target} = UINT64_C({x});").unwrap(),
        Value::I64(x) => {
            if *x == i64::MIN {
                writeln!(
                    out,
                    "{indent}{target} = (-INT64_C(9223372036854775807) - 1);"
                )
                .unwrap();
            } else {
                writeln!(out, "{indent}{target} = INT64_C({x});").unwrap();
            }
        }
        Value::F32Bits(b) => {
            writeln!(out, "{indent}{target} = bits_to_f32(UINT32_C({b}));").unwrap()
        }
        Value::F64Bits(b) => {
            writeln!(out, "{indent}{target} = bits_to_f64(UINT64_C({b}));").unwrap()
        }
        Value::Str(s) => {
            writeln!(
                out,
                "{indent}{target} = (char *)\"{}\";",
                octal_escaped_bytes(s)
            )
            .unwrap();
        }
        Value::Vec { elem_ty, items } => {
            if items.is_empty() {
                writeln!(out, "{indent}{target}.items = NULL; {target}.len = 0U;").unwrap();
            } else {
                let id = *uid;
                *uid += 1;
                let ety = c_field_type(elem_ty, c_prefix);
                let n = items.len();
                writeln!(out, "{indent}{ety} vec_buf_{id}[{n}];").unwrap();
                writeln!(
                    out,
                    "{indent}memset(vec_buf_{id}, 0, sizeof(vec_buf_{id}));"
                )
                .unwrap();
                for (i, item) in items.iter().enumerate() {
                    emit_c_assign(
                        out,
                        &format!("vec_buf_{id}[{i}]"),
                        item,
                        c_prefix,
                        uid,
                        indent,
                    );
                }
                writeln!(
                    out,
                    "{indent}{target}.items = vec_buf_{id}; {target}.len = {n}U;"
                )
                .unwrap();
            }
        }
        Value::Array { items, .. } => {
            for (i, item) in items.iter().enumerate() {
                emit_c_assign(
                    out,
                    &format!("({target})[{i}]"),
                    item,
                    c_prefix,
                    uid,
                    indent,
                );
            }
        }
        Value::Enum {
            type_name,
            variant_name,
        } => {
            let full_enum = to_upper_snake_case(&format!("{c_prefix}_{type_name}"));
            let var_upper = to_upper_snake_case(variant_name);
            writeln!(out, "{indent}{target} = {full_enum}_{var_upper};").unwrap();
        }
        Value::Struct { fields, .. } => {
            for (fname, optional, val, _) in fields {
                let c_fname = c_ident(fname);
                if *optional {
                    match val {
                        Some(inner) => {
                            writeln!(out, "{indent}({target}).has_{fname} = true;").unwrap();
                            emit_c_assign(
                                out,
                                &format!("({target}).{c_fname}"),
                                inner,
                                c_prefix,
                                uid,
                                indent,
                            );
                        }
                        None => {
                            writeln!(out, "{indent}({target}).has_{fname} = false;").unwrap();
                        }
                    }
                } else {
                    emit_c_assign(
                        out,
                        &format!("({target}).{c_fname}"),
                        val.as_ref().unwrap(),
                        c_prefix,
                        uid,
                        indent,
                    );
                }
            }
        }
        Value::Union {
            type_name,
            variant_name,
            inner,
            ..
        } => {
            let full_union = to_upper_snake_case(&format!("{c_prefix}_{type_name}"));
            let var_upper = to_upper_snake_case(variant_name);
            let var_snake = c_ident(&to_snake_case(variant_name));
            writeln!(out, "{indent}({target}).tag = {full_union}_{var_upper};").unwrap();
            emit_c_assign(
                out,
                &format!("({target}).data.{var_snake}"),
                inner,
                c_prefix,
                uid,
                indent,
            );
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

fn hex_decode(s: &str) -> Vec<u8> {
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

/// Generate systematic & adversarial wire byte mutations from valid canonical wire bytes:
/// - Every single prefix truncation `0..len` (testing partial-decode cleanup at every byte boundary)
/// - Trailing extra bytes (`0x00`, `0xFF`, partial TLV tag `[0x70]`)
/// - Systematic single-byte bit-flips & boundary replacements (`0x00`, `0x02`, `0x7F`, `0x80`, `0xFE`, `0xFF`)
/// - Multi-byte length-field / UTF-8 / UTF-16 surrogate / TLV tag corruptions
/// - Unknown TLV tag injections (wire types `0..=7`) and duplicate TLV tag injections on `RootTlv`
/// - Extension byte injections inside length-prefixed `CompactFramed` / `RootClassic`
fn generate_wire_mutations(
    rng: &mut Rng,
    valid_wire: &[u8],
    root_kind: usize,
    tlv_lw: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. Every prefix truncation `0..valid_wire.len()`.
    for cut in 0..valid_wire.len() {
        out.push(valid_wire[..cut].to_vec());
    }

    // 2. Trailing bytes after valid frame.
    for extra in [&[0x00u8][..], &[0xFF], &[0x70], &[0x00, 0x00]] {
        let mut m = valid_wire.to_vec();
        m.extend_from_slice(extra);
        out.push(m);
    }

    // 3. Systematic single-byte bit-flips and adversarial byte substitutions across the message.
    if !valid_wire.is_empty() {
        let step = (valid_wire.len() / 24).max(1);
        let mut pos = 0;
        while pos < valid_wire.len() {
            for &bit in &[0x01u8, 0x02, 0x10, 0x80, 0xFF] {
                let mut m = valid_wire.to_vec();
                m[pos] ^= bit;
                out.push(m);
            }
            for &rep in &[0x00u8, 0x02, 0xFE, 0xFF] {
                let mut m = valid_wire.to_vec();
                m[pos] = rep;
                out.push(m);
            }
            pos += step;
        }
    }

    // 4. Multi-byte corruptions (surrogates, overlong UTF-8, NaN/sNaN bit patterns, length inflation).
    if valid_wire.len() >= 4 {
        for _ in 0..10 {
            let mut m = valid_wire.to_vec();
            let off = rng.gen_usize(m.len() - 3);
            let pattern: [u8; 4] = *rng.choose(&[
                [0xED, 0xA0, 0x80, 0x00], // UTF-8 encoded high surrogate U+D800
                [0xC0, 0x80, 0x41, 0x00], // Overlong UTF-8 NUL
                [0xF4, 0x90, 0x80, 0x80], // Out-of-range codepoint > U+10FFFF
                [0xD8, 0x00, 0x00, 0x41], // UTF-16BE unpaired high surrogate
                [0x00, 0xD8, 0x41, 0x00], // UTF-16LE unpaired high surrogate
                [0xDC, 0x00, 0x00, 0x00], // UTF-16BE unpaired low surrogate
                [0x00, 0xDC, 0x00, 0x00], // UTF-16LE unpaired low surrogate
                [0x7F, 0x80, 0x00, 0x01], // IEEE-754 f32 signaling NaN
                [0xFF, 0xFF, 0xFF, 0xFF], // Max 32-bit length / tag
                [0x00, 0x00, 0x00, 0x00], // Zeroed 4-byte slice
            ]);
            m[off..off + 4].copy_from_slice(&pattern);
            out.push(m);
        }
    }

    // 5. TLV-specific structural mutations when root_kind == 1 (`RootTlv`).
    if root_kind == 1 && valid_wire.len() >= tlv_lw {
        let body = &valid_wire[tlv_lw..];
        // (a) Prepend unknown TLV tag (data_id = 3333) for every wire type 0..=7 (must be skipped & accepted!).
        for wt in 0u8..=7 {
            let tag_u16: u16 = ((wt as u16) << 12) | 3333;
            let mut new_body = Vec::new();
            new_body.extend_from_slice(&tag_u16.to_be_bytes());
            match wt {
                0 => new_body.push(0xAA),
                1 => new_body.extend_from_slice(&[0xAA, 0xBB]),
                2 => new_body.extend_from_slice(&[1, 2, 3, 4]),
                3 => new_body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]),
                4 => {
                    new_body.extend_from_slice(&write_be_len(3, tlv_lw));
                    new_body.extend_from_slice(&[9, 8, 7]);
                }
                5 => new_body.extend_from_slice(&[3, 9, 8, 7]),
                6 => new_body.extend_from_slice(&[0, 3, 9, 8, 7]),
                7 => new_body.extend_from_slice(&[0, 0, 0, 3, 9, 8, 7]),
                _ => unreachable!(),
            }
            new_body.extend_from_slice(body);
            if let Some(framed) = frame_be(&new_body, tlv_lw) {
                out.push(framed);
            }
        }
        // (b) Duplicate the entire TLV body (must be rejected as DuplicateTlvTag with zero leaks!).
        if !body.is_empty() {
            let mut dup_body = Vec::with_capacity(body.len() * 2);
            dup_body.extend_from_slice(body);
            dup_body.extend_from_slice(body);
            if let Some(framed) = frame_be(&dup_body, tlv_lw) {
                out.push(framed);
            }
        }
        // (c) Empty TLV body (missing required fields 1 & 42 -> must be rejected!).
        if let Some(framed) = frame_be(&[], tlv_lw) {
            out.push(framed);
        }
        // (d) Inflate required TLV union field 42 (`TlvChoice`) with 2 trailing padding bytes
        // (`PRS_SOMEIP_00371 / 00915 / 00229`), and re-tag with WireType 4 (`StaticLength`).
        if let Some(padded_body) = pad_tlv_field(body, 42, tlv_lw, &[0xAA, 0xBB])
            && let Some(framed) = frame_be(&padded_body, tlv_lw)
        {
            out.push(framed);
        }
    }

    // 6. Extension bytes inside 1-byte framed `CompactFramed` (`root_kind == 2`, PRS_SOMEIP_00371 / 00915).
    if root_kind == 2 && !valid_wire.is_empty() {
        let declared = usize::from(valid_wire[0]);
        if declared + 3 <= 255 && 1 + declared == valid_wire.len() {
            let mut ext = valid_wire.to_vec();
            ext[0] = (declared + 3) as u8;
            ext.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
            out.push(ext);
        }
    }

    // 7. Pure pseudo-random byte streams.
    for _ in 0..4 {
        let len = rng.gen_range_usize(0, 48);
        let blob: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        out.push(blob);
    }

    out
}

fn write_be_len(len: usize, width: usize) -> Vec<u8> {
    match width {
        1 => vec![len as u8],
        2 => (len as u16).to_be_bytes().to_vec(),
        4 => (len as u32).to_be_bytes().to_vec(),
        _ => unreachable!(),
    }
}

fn frame_be(body: &[u8], width: usize) -> Option<Vec<u8>> {
    let fits = match width {
        1 => u8::try_from(body.len()).is_ok(),
        2 => u16::try_from(body.len()).is_ok(),
        4 => u32::try_from(body.len()).is_ok(),
        _ => false,
    };
    if !fits {
        return None;
    }
    let mut out = write_be_len(body.len(), width);
    out.extend_from_slice(body);
    Some(out)
}

fn read_be_len(bytes: &[u8], width: usize) -> Option<usize> {
    if bytes.len() < width {
        return None;
    }
    match width {
        1 => Some(usize::from(bytes[0])),
        2 => Some(usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
        4 => usize::try_from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])).ok(),
        _ => None,
    }
}

fn pad_tlv_field(body: &[u8], target_id: u16, configured_lw: usize, pad: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(body.len() + pad.len());
    let mut found = false;
    while pos + 2 <= body.len() {
        let tag = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let wt = ((tag >> 12) & 0x07) as u8;
        let did = tag & 0x0FFF;
        pos += 2;
        if wt < 4 {
            let vlen = 1usize << wt;
            if pos + vlen > body.len() {
                return None;
            }
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&body[pos..pos + vlen]);
            pos += vlen;
        } else {
            let lw = if wt == 4 {
                configured_lw
            } else {
                1usize << (wt - 5)
            };
            let vlen = read_be_len(&body[pos..], lw)?;
            pos += lw;
            if pos + vlen > body.len() {
                return None;
            }
            if did == target_id && !found {
                let new_tag: u16 = (4u16 << 12) | did;
                let mut new_val = Vec::with_capacity(vlen + pad.len());
                new_val.extend_from_slice(&body[pos..pos + vlen]);
                new_val.extend_from_slice(pad);
                let framed_val = frame_be(&new_val, configured_lw)?;
                out.extend_from_slice(&new_tag.to_be_bytes());
                out.extend_from_slice(&framed_val);
                found = true;
            } else {
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&write_be_len(vlen, lw));
                out.extend_from_slice(&body[pos..pos + vlen]);
            }
            pos += vlen;
        }
    }
    (found && pos == body.len()).then_some(out)
}

const ROOT_TYPES: [&str; 3] = ["RootClassic", "RootTlv", "CompactFramed"];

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

    let mut bundles = Vec::with_capacity(seeds.len());
    for &seed in seeds {
        bundles.push((seed, synthesize_schema(seed)));
    }

    // Write shared C99 leak-tracking header.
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

    let mut rust_mods = String::new();
    let mut c_includes = String::new();
    let mut cpp_includes = String::new();
    let mut c_wrap_files = Vec::with_capacity(bundles.len());

    // Generate codecs and valid test instances for every schema in this batch.
    struct ValidCase {
        case_id: usize,
        schema_local_idx: usize,
        root_kind: usize,
        tlv_lw: usize,
        rust_expr: String,
        cpp_expr: String,
        c_stmts: String,
    }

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

                let mut c_stmts = String::new();
                let mut uid = 0usize;
                writeln!(
                    c_stmts,
                    "    {{\n      {c_struct_ty} val;\n      memset(&val, 0, sizeof(val));"
                )
                .unwrap();
                emit_c_assign(&mut c_stmts, "val", &val, &c_prefix, &mut uid, "      ");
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
                     \x20     print_enc({next_case_id}U, buf, written);\n\
                     \x20     free(re);\n\
                     \x20     free(buf);\n\
                     \x20   }}"
                )
                .unwrap();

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

    // 1. Write & compile Rust harness (`rustc --edition 2024`).
    let mut rust_src = String::new();
    writeln!(
        rust_src,
        "#[allow(dead_code)]\nmod someipx_wire {{\n    #[path = {:?}]\n    pub mod codec;\n}}\n\
         use std::io::{{BufRead, Write}};\n\
         {rust_mods}\n\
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
        wire_codec_rs.to_str().unwrap()
    )
    .unwrap();
    for vc in &valid_cases {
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
    for s_idx in 0..bundles.len() {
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
    let rust_bin = work.join("rust_harness");
    std::fs::write(&rust_main, rust_src).unwrap();

    // 2. Write C11 harness (`-std=c11 -fsanitize=address,undefined`).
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
         {c_includes}\n\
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
         static void run_valid(void) {{\n"
    )
    .unwrap();
    for vc in &valid_cases {
        c_src.push_str(&vc.c_stmts);
    }
    c_src.push_str(
        "}\n\
         static void dispatch_decode(size_t s_idx, size_t r_kind, const uint8_t *raw, size_t len) {\n",
    );
    for s_idx in 0..bundles.len() {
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
    let c_bin = work.join("c_harness");
    std::fs::write(&c_main, c_src).unwrap();

    // 3. Write C++17 harness (`-std=c++17 -fno-exceptions -fno-rtti -fsanitize=address,undefined`).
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
         {cpp_includes}\n\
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
         static void run_valid() {{\n"
    )
    .unwrap();
    for vc in &valid_cases {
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
    for s_idx in 0..bundles.len() {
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
    let cpp_bin = work.join("cpp_harness");
    std::fs::write(&cpp_main, cpp_src).unwrap();

    // Compile all 3 harnesses in parallel threads to minimize wall-clock build time!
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
                    rust_bin.to_str().unwrap(),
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
            for w in &c_wrap_files {
                cmd.arg(w);
            }
            cmd.arg("-o").arg(&c_bin);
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
                    cpp_bin.to_str().unwrap(),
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

    let asan_opts = if cfg!(target_os = "macos") {
        "detect_leaks=0:abort_on_error=1:halt_on_error=1"
    } else {
        "detect_leaks=1:abort_on_error=1:halt_on_error=1"
    };
    let ubsan_opts = "print_stacktrace=1:halt_on_error=1";

    // Phase A: Run valid encode/decode roundtrips in all 3 languages and compare wire bytes!
    let run_valid_cmd = |bin: &Path, lang: &str| -> Vec<String> {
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
    };

    let (rust_valid, c_valid, cpp_valid) = std::thread::scope(|scope| {
        let r = scope.spawn(|| run_valid_cmd(&rust_bin, "Rust"));
        let c = scope.spawn(|| run_valid_cmd(&c_bin, "C11"));
        let p = scope.spawn(|| run_valid_cmd(&cpp_bin, "C++17"));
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

    // Phase B: Build malformed / mutated wire stream corpus and feed identically to all 3 languages!
    let mut mut_rng = Rng::new(seeds[0] ^ 0xDEAD_BEEF_CAFE_BABE);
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
            let mutations =
                generate_wire_mutations(&mut mut_rng, &canonical_wires[i], vc.root_kind, vc.tlv_lw);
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

    let run_decode_cmd = |bin: &Path, lang: &str| -> Vec<String> {
        let fin = std::fs::File::open(&inputs_file).unwrap();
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
    };

    let (rust_dec, c_dec, cpp_dec) = std::thread::scope(|scope| {
        let r = scope.spawn(|| run_decode_cmd(&rust_bin, "Rust"));
        let c = scope.spawn(|| run_decode_cmd(&c_bin, "C11"));
        let p = scope.spawn(|| run_decode_cmd(&cpp_bin, "C++17"));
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

    (valid_cases.len(), probe_meta.len())
}

//! Deterministic schema, profile, and override synthesis for differential fuzzing.

use crate::Rng;
use someipx_codegen::schema::Schema;
use someipx_codegen::{load_schema_from_str, parse_profiles_str};

pub(crate) struct SynthesizedBundle {
    pub(crate) sidl: String,
    pub(crate) profiles_toml: String,
    pub(crate) override_toml: String,
    pub(crate) schema: Schema,
}

pub(crate) fn synthesize_schema(seed: u64) -> SynthesizedBundle {
    let mut rng = Rng::new(seed);
    let profiles_toml = synthesize_profile_toml(&mut rng);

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

    let (fix_str_len, override_toml) =
        synthesize_override_toml(&mut rng, bf_carrier, bf_layout_toml);
    let sidl = synthesize_sidl((s8_a, s8_b, s8_c), bf_fields_sidl, fix_str_len);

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

fn synthesize_profile_toml(rng: &mut Rng) -> String {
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

    format!(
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
    )
}

fn synthesize_sidl(
    (s8_a, s8_b, s8_c): (usize, usize, usize),
    bf_fields_sidl: &str,
    fix_str_len: usize,
) -> String {
    format!(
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
    )
}

fn synthesize_override_toml(
    rng: &mut Rng,
    bf_carrier: &str,
    bf_layout_toml: &str,
) -> (usize, String) {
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

    (fix_str_len, override_toml)
}

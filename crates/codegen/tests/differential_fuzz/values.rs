//! Language-neutral value AST and randomized valid instance generation.

use crate::Rng;
use someipx_codegen::schema::{
    EnumDef, FieldType, NamedKind, Primitive, Schema, StructDef, TypeDef, UnionDef,
};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub(crate) enum Value {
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

pub(crate) struct TypeIndex<'a> {
    pub(crate) enums: BTreeMap<&'a str, &'a EnumDef>,
    pub(crate) structs: BTreeMap<&'a str, &'a StructDef>,
    pub(crate) unions: BTreeMap<&'a str, &'a UnionDef>,
}

impl<'a> TypeIndex<'a> {
    pub(crate) fn build(schema: &'a Schema) -> Self {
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

pub(crate) fn gen_value(
    rng: &mut Rng,
    ty: &FieldType,
    idx: &TypeIndex<'_>,
    compact: bool,
) -> Value {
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

pub(crate) fn gen_struct_value(rng: &mut Rng, sdef: &StructDef, idx: &TypeIndex<'_>) -> Value {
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

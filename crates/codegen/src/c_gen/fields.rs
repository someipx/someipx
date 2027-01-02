//! C99 field-level encoding, decoding, deallocation, and primitive read/write emission.

use super::{c_bool, c_encoding, c_little_endian, c_type_name, to_snake_case};
use crate::schema::{FieldType, NamedKind, Primitive};
use someipx_wire::codec::ByteOrder;
use std::fmt::Write;

pub(super) fn emit_c_encode_field(
    out: &mut String,
    ptr: &str,
    ty: &FieldType,
    order: ByteOrder,
    indent: &str,
    uid: usize,
) {
    let le = c_little_endian(order);
    match ty {
        FieldType::Primitive(p) => {
            emit_c_prim_write(out, *p, &format!("(*{ptr})"), le, indent);
        }
        FieldType::String(cfg) => match cfg.fixed_bytes {
            Some(fixed_len) => {
                writeln!(
                    out,
                    "{indent}rc = sx_w_fixed_str(w, *{ptr}, {fixed_len}U, {}, {}, {}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
                )
                .unwrap();
            }
            None => {
                let lw = cfg.length_width.byte_len();
                writeln!(
                    out,
                    "{indent}rc = sx_w_dyn_str(w, *{ptr}, {lw}, false, {}, {}, {}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
                )
                .unwrap();
            }
        },
        FieldType::Vec {
            elem,
            length_width,
            min_elements,
            max_elements,
        } => {
            let lw = length_width.byte_len();
            if *min_elements > 0 {
                writeln!(
                    out,
                    "{indent}if ({ptr}->len < {min_elements}U) return SX_CODEC_BOUNDS_EXCEEDED;"
                )
                .unwrap();
            }
            if let Some(max) = max_elements {
                writeln!(
                    out,
                    "{indent}if ({ptr}->len > {max}U) return SX_CODEC_BOUNDS_EXCEEDED;"
                )
                .unwrap();
            }
            writeln!(
                out,
                "{indent}if ({ptr}->len > 0 && {ptr}->items == NULL) return SX_CODEC_INVALID_ARGUMENT;"
            )
            .unwrap();
            writeln!(
                out,
                "{indent}{{ size_t vp_{uid} = 0; rc = sx_w_reserve(w, {lw}, &vp_{uid}); if (rc != SX_CODEC_OK) return rc; size_t vb_{uid} = w->pos;"
            )
            .unwrap();
            writeln!(
                out,
                "{indent}  for (size_t i_{uid} = 0; i_{uid} < {ptr}->len; ++i_{uid}) {{"
            )
            .unwrap();
            emit_c_encode_field(
                out,
                &format!("(&{ptr}->items[i_{uid}])"),
                elem,
                order,
                &format!("{indent}      "),
                uid * 16 + 2,
            );
            writeln!(out, "{indent}  }}").unwrap();
            writeln!(
                out,
                "{indent}  rc = sx_w_patch_len(w, vp_{uid}, {lw}, false, w->pos - vb_{uid}); if (rc != SX_CODEC_OK) return rc; }}"
            )
            .unwrap();
        }
        FieldType::Array {
            elem,
            count,
            length_width,
        } => {
            let lw = length_width.byte_len();
            if lw > 0 {
                writeln!(
                    out,
                    "{indent}{{ size_t ap_{uid} = 0; rc = sx_w_reserve(w, {lw}, &ap_{uid}); if (rc != SX_CODEC_OK) return rc; size_t ab_{uid} = w->pos;"
                )
                .unwrap();
                writeln!(
                    out,
                    "{indent}  for (size_t i_{uid} = 0; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_encode_field(
                    out,
                    &format!("(&(*{ptr})[i_{uid}])"),
                    elem,
                    order,
                    &format!("{indent}      "),
                    uid * 16 + 3,
                );
                writeln!(out, "{indent}  }}").unwrap();
                writeln!(
                    out,
                    "{indent}  rc = sx_w_patch_len(w, ap_{uid}, {lw}, false, w->pos - ab_{uid}); if (rc != SX_CODEC_OK) return rc; }}"
                )
                .unwrap();
            } else {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_encode_field(
                    out,
                    &format!("(&(*{ptr})[i_{uid}])"),
                    elem,
                    order,
                    &format!("{indent}    "),
                    uid * 16 + 3,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
        }
        FieldType::Named { name, .. } => {
            let snake = to_snake_case(name);
            writeln!(
                out,
                "{indent}rc = sx_encode_inner_{snake}(w, {ptr}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
    }
}

pub(super) fn emit_c_decode_field(
    out: &mut String,
    rbuf_expr: &str,
    ptr: &str,
    ty: &FieldType,
    order: ByteOrder,
    indent: &str,
    uid: usize,
) {
    let le = c_little_endian(order);
    match ty {
        FieldType::Primitive(p) => {
            emit_c_prim_read(out, *p, &format!("(*{ptr})"), le, rbuf_expr, indent);
        }
        FieldType::String(cfg) => match cfg.fixed_bytes {
            Some(fixed_len) => {
                writeln!(
                    out,
                    "{indent}rc = sx_r_fixed_str({rbuf_expr}, {fixed_len}U, {}, {}, {}, {ptr}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
                )
                .unwrap();
            }
            None => {
                let lw = cfg.length_width.byte_len();
                writeln!(
                    out,
                    "{indent}rc = sx_r_dyn_str({rbuf_expr}, {lw}, false, {}, {}, {}, {ptr}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
                )
                .unwrap();
            }
        },
        FieldType::Vec {
            elem,
            length_width,
            min_elements,
            max_elements,
        } => {
            let lw = length_width.byte_len();
            writeln!(out, "{indent}{{ size_t vlen_{uid} = 0; rc = sx_r_len_field({rbuf_expr}, {lw}, false, &vlen_{uid}); if (rc != SX_CODEC_OK) return rc;").unwrap();
            writeln!(
                out,
                "{indent}  if (vlen_{uid} > {rbuf_expr}->len - {rbuf_expr}->pos) return SX_CODEC_TRUNCATED;"
            )
            .unwrap();
            writeln!(
                out,
                "{indent}  sx_rbuf vsub_{uid} = {{ {rbuf_expr}->buf + {rbuf_expr}->pos, vlen_{uid}, 0, {rbuf_expr}->offset + {rbuf_expr}->pos }}; {rbuf_expr}->pos += vlen_{uid};"
            )
            .unwrap();
            emit_c_vec_decode_body(
                out,
                &format!("(&vsub_{uid})"),
                ptr,
                elem,
                order,
                *min_elements,
                *max_elements,
                &format!("{indent}  "),
                uid,
            );
            writeln!(out, "{indent}}}").unwrap();
        }
        FieldType::Array {
            elem,
            count,
            length_width,
        } => {
            let lw = length_width.byte_len();
            if lw > 0 {
                writeln!(out, "{indent}{{ size_t alen_{uid} = 0; rc = sx_r_len_field({rbuf_expr}, {lw}, false, &alen_{uid}); if (rc != SX_CODEC_OK) return rc;").unwrap();
                writeln!(
                    out,
                    "{indent}  if (alen_{uid} > {rbuf_expr}->len - {rbuf_expr}->pos) return SX_CODEC_TRUNCATED;"
                )
                .unwrap();
                writeln!(
                    out,
                    "{indent}  sx_rbuf asub_{uid} = {{ {rbuf_expr}->buf + {rbuf_expr}->pos, alen_{uid}, 0, {rbuf_expr}->offset + {rbuf_expr}->pos }}; {rbuf_expr}->pos += alen_{uid};"
                )
                .unwrap();
                writeln!(
                    out,
                    "{indent}  for (size_t i_{uid} = 0; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_decode_field(
                    out,
                    &format!("(&asub_{uid})"),
                    &format!("(&(*{ptr})[i_{uid}])"),
                    elem,
                    order,
                    &format!("{indent}      "),
                    uid * 16 + 4,
                );
                writeln!(out, "{indent}  }}").unwrap();
                writeln!(
                    out,
                    "{indent}  if (asub_{uid}.pos != asub_{uid}.len) return SX_CODEC_TRAILING_BYTES; }}"
                )
                .unwrap();
            } else {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_decode_field(
                    out,
                    rbuf_expr,
                    &format!("(&(*{ptr})[i_{uid}])"),
                    elem,
                    order,
                    &format!("{indent}    "),
                    uid * 16 + 4,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
        }
        FieldType::Named { name, .. } => {
            let snake = to_snake_case(name);
            writeln!(
                out,
                "{indent}rc = sx_decode_inner_{snake}({rbuf_expr}, {ptr}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_c_vec_decode_body(
    out: &mut String,
    sub_expr: &str,
    ptr: &str,
    elem: &FieldType,
    order: ByteOrder,
    min_elements: usize,
    max_elements: Option<usize>,
    indent: &str,
    uid: usize,
) {
    let elem_c = c_type_name(elem);
    writeln!(out, "{indent}size_t cap_{uid} = 0;").unwrap();
    writeln!(out, "{indent}while ({sub_expr}->pos < {sub_expr}->len) {{").unwrap();
    if let Some(max) = max_elements {
        writeln!(
            out,
            "{indent}    if ({ptr}->len >= {max}U) return SX_CODEC_BOUNDS_EXCEEDED;"
        )
        .unwrap();
    }
    writeln!(out, "{indent}    size_t before_{uid} = {sub_expr}->pos;").unwrap();
    writeln!(out, "{indent}    if ({ptr}->len == cap_{uid}) {{").unwrap();
    writeln!(
        out,
        "{indent}        size_t ncap = cap_{uid} == 0 ? 8U : cap_{uid} * 2U;"
    )
    .unwrap();
    writeln!(
        out,
        "{indent}        if (ncap <= cap_{uid} || ncap > SIZE_MAX / sizeof({elem_c})) return SX_CODEC_LENGTH_OVERFLOW;"
    )
    .unwrap();
    writeln!(
        out,
        "{indent}        {elem_c} *tmp = ({elem_c} *)realloc({ptr}->items, ncap * sizeof({elem_c}));"
    )
    .unwrap();
    writeln!(
        out,
        "{indent}        if (tmp == NULL) return SX_CODEC_OUT_OF_MEMORY;"
    )
    .unwrap();
    writeln!(out, "{indent}        {ptr}->items = tmp; cap_{uid} = ncap;").unwrap();
    writeln!(out, "{indent}    }}").unwrap();
    writeln!(
        out,
        "{indent}    memset(&{ptr}->items[{ptr}->len], 0, sizeof({elem_c}));"
    )
    .unwrap();
    writeln!(out, "{indent}    {ptr}->len += 1U;").unwrap();
    emit_c_decode_field(
        out,
        sub_expr,
        &format!("(&{ptr}->items[{ptr}->len - 1U])"),
        elem,
        order,
        &format!("{indent}    "),
        uid * 16 + 5,
    );
    writeln!(
        out,
        "{indent}    if ({sub_expr}->pos == before_{uid}) return SX_CODEC_INVALID_ARGUMENT;"
    )
    .unwrap();
    writeln!(out, "{indent}}}").unwrap();
    if min_elements > 0 {
        writeln!(
            out,
            "{indent}if ({ptr}->len < {min_elements}U) return SX_CODEC_BOUNDS_EXCEEDED;"
        )
        .unwrap();
    }
}

pub(super) fn emit_c_free_field(
    out: &mut String,
    ptr: &str,
    ty: &FieldType,
    indent: &str,
    uid: usize,
) {
    match ty {
        FieldType::Primitive(_) => {}
        FieldType::String(_) => {
            writeln!(out, "{indent}free(*{ptr}); *{ptr} = NULL;").unwrap();
        }
        FieldType::Vec { elem, .. } => {
            if field_needs_free(elem) {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0; i_{uid} < {ptr}->len; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_free_field(
                    out,
                    &format!("(&{ptr}->items[i_{uid}])"),
                    elem,
                    &format!("{indent}    "),
                    uid * 16 + 6,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
            writeln!(
                out,
                "{indent}free({ptr}->items); {ptr}->items = NULL; {ptr}->len = 0;"
            )
            .unwrap();
        }
        FieldType::Array { elem, count, .. } => {
            if field_needs_free(elem) {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_c_free_field(
                    out,
                    &format!("(&(*{ptr})[i_{uid}])"),
                    elem,
                    &format!("{indent}    "),
                    uid * 16 + 7,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
        }
        FieldType::Named { name, kind } => {
            if !matches!(kind, NamedKind::Enum { .. }) {
                let snake = to_snake_case(name);
                writeln!(out, "{indent}sx_free_inner_{snake}({ptr});").unwrap();
            }
        }
    }
}

fn field_needs_free(ty: &FieldType) -> bool {
    match ty {
        FieldType::Primitive(_) => false,
        FieldType::String(_) | FieldType::Vec { .. } => true,
        FieldType::Array { elem, .. } => field_needs_free(elem),
        FieldType::Named { kind, .. } => !matches!(kind, NamedKind::Enum { .. }),
    }
}

pub(super) fn emit_c_prim_write(
    out: &mut String,
    p: Primitive,
    expr: &str,
    le: &str,
    indent: &str,
) {
    let call = c_prim_write_call(p, expr, le);
    writeln!(
        out,
        "{indent}rc = {call}; if (rc != SX_CODEC_OK) return rc;"
    )
    .unwrap();
}

pub(super) fn c_prim_write_call(p: Primitive, expr: &str, le: &str) -> String {
    match p {
        Primitive::Bool => format!("sx_w_bool(w, {expr})"),
        Primitive::U8 => format!("sx_w_u8(w, {expr})"),
        Primitive::I8 => format!("sx_w_u8(w, (uint8_t)({expr}))"),
        Primitive::U16 => format!("sx_w_u16(w, {expr}, {le})"),
        Primitive::I16 => format!("sx_w_u16(w, (uint16_t)({expr}), {le})"),
        Primitive::U32 => format!("sx_w_u32(w, {expr}, {le})"),
        Primitive::I32 => format!("sx_w_u32(w, (uint32_t)({expr}), {le})"),
        Primitive::U64 => format!("sx_w_u64(w, {expr}, {le})"),
        Primitive::I64 => format!("sx_w_u64(w, (uint64_t)({expr}), {le})"),
        Primitive::F32 => format!("sx_w_f32(w, {expr}, {le})"),
        Primitive::F64 => format!("sx_w_f64(w, {expr}, {le})"),
    }
}

pub(super) fn emit_c_prim_read(
    out: &mut String,
    p: Primitive,
    target: &str,
    le: &str,
    rbuf: &str,
    indent: &str,
) {
    match p {
        Primitive::Bool => {
            writeln!(
                out,
                "{indent}rc = sx_r_bool({rbuf}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::U8 => {
            writeln!(
                out,
                "{indent}rc = sx_r_u8({rbuf}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::I8 => {
            writeln!(
                out,
                "{indent}{{ uint8_t tmp = 0; rc = sx_r_u8({rbuf}, &tmp); if (rc != SX_CODEC_OK) return rc; {target} = (int8_t)tmp; }}"
            )
            .unwrap();
        }
        Primitive::U16 => {
            writeln!(
                out,
                "{indent}rc = sx_r_u16({rbuf}, {le}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::I16 => {
            writeln!(
                out,
                "{indent}{{ uint16_t tmp = 0; rc = sx_r_u16({rbuf}, {le}, &tmp); if (rc != SX_CODEC_OK) return rc; {target} = (int16_t)tmp; }}"
            )
            .unwrap();
        }
        Primitive::U32 => {
            writeln!(
                out,
                "{indent}rc = sx_r_u32({rbuf}, {le}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::I32 => {
            writeln!(
                out,
                "{indent}{{ uint32_t tmp = 0; rc = sx_r_u32({rbuf}, {le}, &tmp); if (rc != SX_CODEC_OK) return rc; {target} = (int32_t)tmp; }}"
            )
            .unwrap();
        }
        Primitive::U64 => {
            writeln!(
                out,
                "{indent}rc = sx_r_u64({rbuf}, {le}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::I64 => {
            writeln!(
                out,
                "{indent}{{ uint64_t tmp = 0; rc = sx_r_u64({rbuf}, {le}, &tmp); if (rc != SX_CODEC_OK) return rc; {target} = (int64_t)tmp; }}"
            )
            .unwrap();
        }
        Primitive::F32 => {
            writeln!(
                out,
                "{indent}rc = sx_r_f32({rbuf}, {le}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
        Primitive::F64 => {
            writeln!(
                out,
                "{indent}rc = sx_r_f64({rbuf}, {le}, &{target}); if (rc != SX_CODEC_OK) return rc;"
            )
            .unwrap();
        }
    }
}

//! C++17 field-level encoding, decoding, and primitive read/write emission.

use super::{cpp_bool, cpp_encoding, cpp_ident, cpp_little_endian, cpp_type_name};
use crate::schema::{FieldType, Primitive};
use someipx_wire::codec::ByteOrder;
use std::fmt::Write;

pub(super) fn emit_cpp_vec_encode_loop(
    out: &mut String,
    vec_expr: &str,
    elem: &FieldType,
    order: ByteOrder,
    qual: &str,
    indent: &str,
    uid: usize,
) {
    writeln!(
        out,
        "{indent}for (size_t i_{uid} = 0U; i_{uid} < {vec_expr}.size(); ++i_{uid}) {{"
    )
    .unwrap();
    if matches!(elem, FieldType::Primitive(Primitive::Bool)) {
        // `std::vector<bool>::operator[]` returns a bit-reference proxy rather than `const bool&`.
        writeln!(
            out,
            "{indent}  const bool b_{uid} = static_cast<bool>({vec_expr}[i_{uid}]);"
        )
        .unwrap();
        emit_cpp_encode_field(
            out,
            &format!("b_{uid}"),
            elem,
            order,
            qual,
            &format!("{indent}  "),
            uid * 16 + 2,
        );
    } else {
        emit_cpp_encode_field(
            out,
            &format!("{vec_expr}[i_{uid}]"),
            elem,
            order,
            qual,
            &format!("{indent}  "),
            uid * 16 + 2,
        );
    }
    writeln!(out, "{indent}}}").unwrap();
}

pub(super) fn emit_cpp_encode_field(
    out: &mut String,
    val_expr: &str,
    ty: &FieldType,
    order: ByteOrder,
    qual: &str,
    indent: &str,
    uid: usize,
) {
    let le = cpp_little_endian(order);
    match ty {
        FieldType::Primitive(p) => {
            emit_cpp_prim_write(out, *p, val_expr, le, indent);
        }
        FieldType::String(cfg) => match cfg.fixed_bytes {
            Some(fixed_len) => {
                writeln!(
                    out,
                    "{indent}rc = detail::write_fixed_str(w, {val_expr}, {fixed_len}U, {}, {}, {}); if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
                )
                .unwrap();
            }
            None => {
                let lw = cfg.length_width.byte_len();
                writeln!(
                    out,
                    "{indent}rc = detail::write_dyn_str(w, {val_expr}, {lw}U, false, {}, {}, {}); if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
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
                    "{indent}if ({val_expr}.size() < {min_elements}U) return CodecError::BoundsExceeded;"
                )
                .unwrap();
            }
            if let Some(max) = max_elements {
                writeln!(
                    out,
                    "{indent}if ({val_expr}.size() > {max}U) return CodecError::BoundsExceeded;"
                )
                .unwrap();
            }
            writeln!(
                out,
                "{indent}{{ size_t vp_{uid} = 0U; rc = detail::reserve(w, {lw}U, vp_{uid}); if (rc != CodecError::Ok) return rc; const size_t vb_{uid} = w.pos;"
            )
            .unwrap();
            emit_cpp_vec_encode_loop(
                out,
                val_expr,
                elem,
                order,
                qual,
                &format!("{indent}  "),
                uid,
            );
            writeln!(
                out,
                "{indent}  rc = detail::patch_len(w, vp_{uid}, {lw}U, false, w.pos - vb_{uid}); if (rc != CodecError::Ok) return rc; }}"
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
                    "{indent}{{ size_t ap_{uid} = 0U; rc = detail::reserve(w, {lw}U, ap_{uid}); if (rc != CodecError::Ok) return rc; const size_t ab_{uid} = w.pos;"
                )
                .unwrap();
                writeln!(
                    out,
                    "{indent}  for (size_t i_{uid} = 0U; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_cpp_encode_field(
                    out,
                    &format!("{val_expr}[i_{uid}]"),
                    elem,
                    order,
                    qual,
                    &format!("{indent}    "),
                    uid * 16 + 3,
                );
                writeln!(out, "{indent}  }}").unwrap();
                writeln!(
                    out,
                    "{indent}  rc = detail::patch_len(w, ap_{uid}, {lw}U, false, w.pos - ab_{uid}); if (rc != CodecError::Ok) return rc; }}"
                )
                .unwrap();
            } else {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0U; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_cpp_encode_field(
                    out,
                    &format!("{val_expr}[i_{uid}]"),
                    elem,
                    order,
                    qual,
                    &format!("{indent}  "),
                    uid * 16 + 3,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
        }
        FieldType::Named { name, .. } => {
            let qchild = format!("{qual}{}", cpp_ident(name));
            writeln!(
                out,
                "{indent}rc = CodecTraits<{qchild}>::encode_inner(w, {val_expr}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_cpp_decode_field(
    out: &mut String,
    rbuf_expr: &str,
    target_expr: &str,
    ty: &FieldType,
    order: ByteOrder,
    qual: &str,
    indent: &str,
    uid: usize,
) {
    let le = cpp_little_endian(order);
    match ty {
        FieldType::Primitive(p) => {
            emit_cpp_prim_read(out, *p, target_expr, le, rbuf_expr, indent);
        }
        FieldType::String(cfg) => match cfg.fixed_bytes {
            Some(fixed_len) => {
                writeln!(
                    out,
                    "{indent}rc = detail::read_fixed_str({rbuf_expr}, {fixed_len}U, {}, {}, {}, {target_expr}); if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
                )
                .unwrap();
            }
            None => {
                let lw = cfg.length_width.byte_len();
                writeln!(
                    out,
                    "{indent}rc = detail::read_dyn_str({rbuf_expr}, {lw}U, false, {}, {}, {}, {target_expr}); if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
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
            writeln!(
                out,
                "{indent}{{ size_t vlen_{uid} = 0U; rc = detail::read_len_field({rbuf_expr}, {lw}U, false, vlen_{uid}); if (rc != CodecError::Ok) return rc;\n\
                 {indent}  if (vlen_{uid} > {rbuf_expr}.len - {rbuf_expr}.pos) return CodecError::Truncated;\n\
                 {indent}  detail::Reader vsub_{uid}{{{rbuf_expr}.buf + {rbuf_expr}.pos, vlen_{uid}, 0U, {rbuf_expr}.offset + {rbuf_expr}.pos}}; {rbuf_expr}.pos += vlen_{uid};"
            )
            .unwrap();
            emit_cpp_vec_decode_body(
                out,
                &format!("vsub_{uid}"),
                target_expr,
                elem,
                order,
                *min_elements,
                *max_elements,
                qual,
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
                writeln!(
                    out,
                    "{indent}{{ size_t alen_{uid} = 0U; rc = detail::read_len_field({rbuf_expr}, {lw}U, false, alen_{uid}); if (rc != CodecError::Ok) return rc;\n\
                     {indent}  if (alen_{uid} > {rbuf_expr}.len - {rbuf_expr}.pos) return CodecError::Truncated;\n\
                     {indent}  detail::Reader asub_{uid}{{{rbuf_expr}.buf + {rbuf_expr}.pos, alen_{uid}, 0U, {rbuf_expr}.offset + {rbuf_expr}.pos}}; {rbuf_expr}.pos += alen_{uid};\n\
                     {indent}  for (size_t i_{uid} = 0U; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_cpp_decode_field(
                    out,
                    &format!("asub_{uid}"),
                    &format!("{target_expr}[i_{uid}]"),
                    elem,
                    order,
                    qual,
                    &format!("{indent}    "),
                    uid * 16 + 4,
                );
                writeln!(
                    out,
                    "{indent}  }}\n\
                     {indent}  if (asub_{uid}.pos != asub_{uid}.len) return CodecError::TrailingBytes; }}"
                )
                .unwrap();
            } else {
                writeln!(
                    out,
                    "{indent}for (size_t i_{uid} = 0U; i_{uid} < {count}U; ++i_{uid}) {{"
                )
                .unwrap();
                emit_cpp_decode_field(
                    out,
                    rbuf_expr,
                    &format!("{target_expr}[i_{uid}]"),
                    elem,
                    order,
                    qual,
                    &format!("{indent}  "),
                    uid * 16 + 4,
                );
                writeln!(out, "{indent}}}").unwrap();
            }
        }
        FieldType::Named { name, .. } => {
            let qchild = format!("{qual}{}", cpp_ident(name));
            writeln!(
                out,
                "{indent}rc = CodecTraits<{qchild}>::decode_inner({rbuf_expr}, {target_expr}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_cpp_vec_decode_body(
    out: &mut String,
    sub_expr: &str,
    target_expr: &str,
    elem: &FieldType,
    order: ByteOrder,
    min_elements: usize,
    max_elements: Option<usize>,
    qual: &str,
    indent: &str,
    uid: usize,
) {
    let elem_cpp = cpp_type_name(elem, qual);
    writeln!(out, "{indent}{target_expr}.clear();").unwrap();
    writeln!(out, "{indent}while ({sub_expr}.pos < {sub_expr}.len) {{").unwrap();
    if let Some(max) = max_elements {
        writeln!(
            out,
            "{indent}  if ({target_expr}.size() >= {max}U) return CodecError::BoundsExceeded;"
        )
        .unwrap();
    }
    writeln!(
        out,
        "{indent}  const size_t before_{uid} = {sub_expr}.pos;\n\
         {indent}  {elem_cpp} item_{uid}{{}};"
    )
    .unwrap();
    emit_cpp_decode_field(
        out,
        sub_expr,
        &format!("item_{uid}"),
        elem,
        order,
        qual,
        &format!("{indent}  "),
        uid * 16 + 5,
    );
    writeln!(
        out,
        "{indent}  if ({sub_expr}.pos == before_{uid}) return CodecError::InvalidArgument;\n\
         {indent}  {target_expr}.push_back(std::move(item_{uid}));\n\
         {indent}}}"
    )
    .unwrap();
    if min_elements > 0 {
        writeln!(
            out,
            "{indent}if ({target_expr}.size() < {min_elements}U) return CodecError::BoundsExceeded;"
        )
        .unwrap();
    }
}

pub(super) fn emit_cpp_prim_write(
    out: &mut String,
    p: Primitive,
    expr: &str,
    le: &str,
    indent: &str,
) {
    let call = cpp_prim_write_call(p, expr, le);
    writeln!(
        out,
        "{indent}rc = {call}; if (rc != CodecError::Ok) return rc;"
    )
    .unwrap();
}

pub(super) fn cpp_prim_write_call(p: Primitive, expr: &str, le: &str) -> String {
    match p {
        Primitive::Bool => format!("detail::write_bool(w, {expr})"),
        Primitive::U8 => format!("detail::write_u8(w, {expr})"),
        Primitive::I8 => format!("detail::write_u8(w, static_cast<uint8_t>({expr}))"),
        Primitive::U16 => format!("detail::write_u16(w, {expr}, {le})"),
        Primitive::I16 => format!("detail::write_u16(w, static_cast<uint16_t>({expr}), {le})"),
        Primitive::U32 => format!("detail::write_u32(w, {expr}, {le})"),
        Primitive::I32 => format!("detail::write_u32(w, static_cast<uint32_t>({expr}), {le})"),
        Primitive::U64 => format!("detail::write_u64(w, {expr}, {le})"),
        Primitive::I64 => format!("detail::write_u64(w, static_cast<uint64_t>({expr}), {le})"),
        Primitive::F32 => format!("detail::write_f32(w, {expr}, {le})"),
        Primitive::F64 => format!("detail::write_f64(w, {expr}, {le})"),
    }
}

pub(super) fn emit_cpp_prim_read(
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
                "{indent}rc = detail::read_bool({rbuf}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::U8 => {
            writeln!(
                out,
                "{indent}rc = detail::read_u8({rbuf}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::I8 => {
            writeln!(
                out,
                "{indent}{{ uint8_t tmp = 0U; rc = detail::read_u8({rbuf}, tmp); if (rc != CodecError::Ok) return rc; {target} = static_cast<int8_t>(tmp); }}"
            )
            .unwrap();
        }
        Primitive::U16 => {
            writeln!(
                out,
                "{indent}rc = detail::read_u16({rbuf}, {le}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::I16 => {
            writeln!(
                out,
                "{indent}{{ uint16_t tmp = 0U; rc = detail::read_u16({rbuf}, {le}, tmp); if (rc != CodecError::Ok) return rc; {target} = static_cast<int16_t>(tmp); }}"
            )
            .unwrap();
        }
        Primitive::U32 => {
            writeln!(
                out,
                "{indent}rc = detail::read_u32({rbuf}, {le}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::I32 => {
            writeln!(
                out,
                "{indent}{{ uint32_t tmp = 0U; rc = detail::read_u32({rbuf}, {le}, tmp); if (rc != CodecError::Ok) return rc; {target} = static_cast<int32_t>(tmp); }}"
            )
            .unwrap();
        }
        Primitive::U64 => {
            writeln!(
                out,
                "{indent}rc = detail::read_u64({rbuf}, {le}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::I64 => {
            writeln!(
                out,
                "{indent}{{ uint64_t tmp = 0U; rc = detail::read_u64({rbuf}, {le}, tmp); if (rc != CodecError::Ok) return rc; {target} = static_cast<int64_t>(tmp); }}"
            )
            .unwrap();
        }
        Primitive::F32 => {
            writeln!(
                out,
                "{indent}rc = detail::read_f32({rbuf}, {le}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
        Primitive::F64 => {
            writeln!(
                out,
                "{indent}rc = detail::read_f64({rbuf}, {le}, {target}); if (rc != CodecError::Ok) return rc;"
            )
            .unwrap();
        }
    }
}

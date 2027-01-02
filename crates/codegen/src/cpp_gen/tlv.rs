//! C++17 TLV struct field encoding and decoding emission.

use super::fields::{
    emit_cpp_decode_field, emit_cpp_encode_field, emit_cpp_vec_decode_body,
    emit_cpp_vec_encode_loop,
};
use super::{cpp_bool, cpp_encoding, cpp_ident, cpp_type_name};
use crate::schema::{FieldDef, FieldType, StructDef, tlv_wire_info};
use someipx_wire::codec::LengthWidth;
use std::fmt::Write;

pub(super) fn emit_cpp_tlv_field_encode(
    out: &mut String,
    f: &FieldDef,
    uid: usize,
    width: LengthWidth,
    qual: &str,
) {
    let data_id = f.tlv_data_id.unwrap();
    let (wt_num, len_w) = tlv_wire_info(f, width);
    let tag_val: u16 = ((wt_num as u16) << 12) | (data_id & 0x0FFF);
    let fname = cpp_ident(&f.name);

    let (indent, val_expr) = if f.optional {
        writeln!(out, "    if (value.{fname}.has_value()) {{").unwrap();
        writeln!(out, "      const auto& tlv_val_{uid} = *value.{fname};").unwrap();
        ("      ", format!("tlv_val_{uid}"))
    } else {
        ("    ", format!("value.{fname}"))
    };

    writeln!(
        out,
        "{indent}rc = detail::write_u16(w, {tag_val}U, false); if (rc != CodecError::Ok) return rc;"
    )
    .unwrap();
    if len_w == 0 {
        emit_cpp_encode_field(out, &val_expr, &f.ty, f.byte_order, qual, indent, uid);
    } else {
        match &f.ty {
            FieldType::String(cfg) if cfg.fixed_bytes.is_none() => {
                writeln!(
                    out,
                    "{indent}rc = detail::write_dyn_str(w, {val_expr}, {len_w}U, false, {}, {}, {}); if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
                )
                .unwrap();
            }
            FieldType::Vec {
                elem,
                min_elements,
                max_elements,
                ..
            } => {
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
                    "{indent}{{ size_t tp_{uid} = 0U; rc = detail::reserve(w, {len_w}U, tp_{uid}); if (rc != CodecError::Ok) return rc; const size_t tb_{uid} = w.pos;"
                )
                .unwrap();
                emit_cpp_vec_encode_loop(
                    out,
                    &val_expr,
                    elem,
                    f.byte_order,
                    qual,
                    &format!("{indent}  "),
                    uid * 16 + 1,
                );
                writeln!(
                    out,
                    "{indent}  rc = detail::patch_len(w, tp_{uid}, {len_w}U, false, w.pos - tb_{uid}); if (rc != CodecError::Ok) return rc; }}"
                )
                .unwrap();
            }
            FieldType::Named { name, .. } => {
                let qchild = format!("{qual}{}", cpp_ident(name));
                writeln!(
                    out,
                    "{indent}{{ size_t tp_{uid} = 0U; rc = detail::reserve(w, {len_w}U, tp_{uid}); if (rc != CodecError::Ok) return rc; const size_t tb_{uid} = w.pos;\n\
                     {indent}  rc = CodecTraits<{qchild}>::encode_body(w, {val_expr}); if (rc != CodecError::Ok) return rc;\n\
                     {indent}  rc = detail::patch_len(w, tp_{uid}, {len_w}U, false, w.pos - tb_{uid}); if (rc != CodecError::Ok) return rc; }}"
                )
                .unwrap();
            }
            _ => {
                writeln!(
                    out,
                    "{indent}{{ size_t tp_{uid} = 0U; rc = detail::reserve(w, {len_w}U, tp_{uid}); if (rc != CodecError::Ok) return rc; const size_t tb_{uid} = w.pos;"
                )
                .unwrap();
                emit_cpp_encode_field(
                    out,
                    &val_expr,
                    &f.ty,
                    f.byte_order,
                    qual,
                    &format!("{indent}  "),
                    uid * 16 + 1,
                );
                writeln!(
                    out,
                    "{indent}  rc = detail::patch_len(w, tp_{uid}, {len_w}U, false, w.pos - tb_{uid}); if (rc != CodecError::Ok) return rc; }}"
                )
                .unwrap();
            }
        }
    }
    if f.optional {
        writeln!(out, "    }}").unwrap();
    }
}

pub(super) fn emit_cpp_tlv_struct_decode(out: &mut String, def: &StructDef, qual: &str) {
    let configured = def.length_width.byte_len();
    for (idx, _) in def.fields.iter().enumerate() {
        writeln!(out, "    bool seen_{idx} = false;").unwrap();
    }
    writeln!(out, "    while (cur.pos < cur.len) {{").unwrap();
    writeln!(
        out,
        "      uint16_t tag_raw = 0U;\n\
         \x20     rc = detail::read_u16(cur, false, tag_raw);\n\
         \x20     if (rc != CodecError::Ok) return rc;\n\
         \x20     const uint8_t wire_type = static_cast<uint8_t>((tag_raw >> 12U) & 0x07U);\n\
         \x20     const uint16_t data_id = static_cast<uint16_t>(tag_raw & 0x0FFFU);\n\
         \x20     switch (data_id) {{"
    )
    .unwrap();
    for (idx, f) in def.fields.iter().enumerate() {
        emit_cpp_tlv_field_decode_case(out, f, idx, def.length_width, configured, qual);
    }
    writeln!(
        out,
        "        default:\n\
         \x20         rc = detail::skip_tlv(cur, wire_type, {configured}U);\n\
         \x20         if (rc != CodecError::Ok) return rc;\n\
         \x20         break;\n\
         \x20     }}\n\
         \x20   }}"
    )
    .unwrap();
    for (idx, f) in def.fields.iter().enumerate() {
        if !f.optional {
            writeln!(
                out,
                "    if (!seen_{idx}) return CodecError::MissingTlvField;"
            )
            .unwrap();
        }
    }
}

fn emit_cpp_tlv_field_decode_case(
    out: &mut String,
    f: &FieldDef,
    idx: usize,
    root_width: LengthWidth,
    configured: usize,
    qual: &str,
) {
    let data_id = f.tlv_data_id.unwrap();
    let (expected_wt, len_w) = tlv_wire_info(f, root_width);
    let fname = cpp_ident(&f.name);
    let fty = cpp_type_name(&f.ty, qual);

    writeln!(out, "        case {data_id}U: {{").unwrap();
    writeln!(
        out,
        "          if (seen_{idx}) return CodecError::DuplicateTlvTag;"
    )
    .unwrap();
    if len_w == 0 {
        writeln!(
            out,
            "          if (wire_type != {expected_wt}U) return CodecError::InvalidTlvTag;\n\
             \x20         seen_{idx} = true;"
        )
        .unwrap();
        if f.optional {
            writeln!(out, "          {fty} ftmp_{idx}{{}};").unwrap();
            emit_cpp_decode_field(
                out,
                "cur",
                &format!("ftmp_{idx}"),
                &f.ty,
                f.byte_order,
                qual,
                "          ",
                idx,
            );
            writeln!(out, "          out_value.{fname} = std::move(ftmp_{idx});").unwrap();
        } else {
            emit_cpp_decode_field(
                out,
                "cur",
                &format!("out_value.{fname}"),
                &f.ty,
                f.byte_order,
                qual,
                "          ",
                idx,
            );
        }
    } else {
        writeln!(
            out,
            "          if (wire_type < 4U) return CodecError::InvalidTlvTag;\n\
             \x20         seen_{idx} = true;\n\
             \x20         size_t tlen_{idx} = 0U;\n\
             \x20         rc = detail::read_len_field(cur, detail::tlv_width(wire_type, {configured}U), false, tlen_{idx});\n\
             \x20         if (rc != CodecError::Ok) return rc;\n\
             \x20         if (tlen_{idx} > cur.len - cur.pos) return CodecError::Truncated;\n\
             \x20         detail::Reader tsub_{idx}{{cur.buf + cur.pos, tlen_{idx}, 0U, cur.offset + cur.pos}};\n\
             \x20         cur.pos += tlen_{idx};"
        )
        .unwrap();
        let target = if f.optional {
            writeln!(out, "          {fty} ftmp_{idx}{{}};").unwrap();
            format!("ftmp_{idx}")
        } else {
            format!("out_value.{fname}")
        };
        match &f.ty {
            FieldType::String(cfg) if cfg.fixed_bytes.is_none() => {
                writeln!(
                    out,
                    "          rc = detail::read_str_body(tsub_{idx}, tlen_{idx}, {}, {}, {}, false, {target});\n\
                     \x20         if (rc != CodecError::Ok) return rc;",
                    cpp_encoding(cfg.encoding),
                    cpp_bool(cfg.null_terminated),
                    cpp_bool(cfg.bom)
                )
                .unwrap();
            }
            FieldType::Vec {
                elem,
                min_elements,
                max_elements,
                ..
            } => {
                emit_cpp_vec_decode_body(
                    out,
                    &format!("tsub_{idx}"),
                    &target,
                    elem,
                    f.byte_order,
                    *min_elements,
                    *max_elements,
                    qual,
                    "          ",
                    idx,
                );
            }
            FieldType::Named { name, .. } => {
                let qchild = format!("{qual}{}", cpp_ident(name));
                writeln!(
                    out,
                    "          rc = CodecTraits<{qchild}>::decode_body(tsub_{idx}, {target});\n\
                     \x20         if (rc != CodecError::Ok) return rc;"
                )
                .unwrap();
            }
            _ => {
                emit_cpp_decode_field(
                    out,
                    &format!("tsub_{idx}"),
                    &target,
                    &f.ty,
                    f.byte_order,
                    qual,
                    "          ",
                    idx,
                );
                writeln!(
                    out,
                    "          if (tsub_{idx}.pos != tsub_{idx}.len) return CodecError::TrailingBytes;"
                )
                .unwrap();
            }
        }
        if f.optional {
            writeln!(out, "          out_value.{fname} = std::move({target});").unwrap();
        }
    }
    writeln!(out, "          break;\n        }}").unwrap();
}

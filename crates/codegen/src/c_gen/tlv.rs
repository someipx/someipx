//! C99 TLV struct field encoding and decoding emission.

use super::fields::{emit_c_decode_field, emit_c_encode_field, emit_c_vec_decode_body};
use super::{c_bool, c_encoding, c_ident, to_snake_case};
use crate::schema::{FieldDef, FieldType, StructDef, tlv_wire_info};
use someipx_wire::codec::LengthWidth;
use std::fmt::Write;

pub(super) fn emit_c_tlv_field_encode(
    out: &mut String,
    f: &FieldDef,
    uid: usize,
    width: LengthWidth,
) {
    let data_id = f.tlv_data_id.unwrap();
    let (wt_num, len_w) = tlv_wire_info(f, width);
    let tag_val: u16 = ((wt_num as u16) << 12) | (data_id & 0x0FFF);
    let tag_le = "false";
    let indent = if f.optional {
        writeln!(out, "    if (value->has_{}) {{", f.name).unwrap();
        "        "
    } else {
        "    "
    };

    writeln!(
        out,
        "{indent}rc = sx_w_u16(w, {tag_val}U, {tag_le}); if (rc != SX_CODEC_OK) return rc;"
    )
    .unwrap();
    let fname = c_ident(&f.name);
    let ptr = format!("(&value->{fname})");
    if len_w == 0 {
        emit_c_encode_field(out, &ptr, &f.ty, f.byte_order, indent, uid);
    } else {
        match &f.ty {
            FieldType::String(cfg) if cfg.fixed_bytes.is_none() => {
                writeln!(
                    out,
                    "{indent}rc = sx_w_dyn_str(w, value->{fname}, {len_w}, {tag_le}, {}, {}, {}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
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
                        "{indent}if ({ptr}->len < {min_elements}) return SX_CODEC_BOUNDS_EXCEEDED;"
                    )
                    .unwrap();
                }
                if let Some(max) = max_elements {
                    writeln!(
                        out,
                        "{indent}if ({ptr}->len > {max}) return SX_CODEC_BOUNDS_EXCEEDED;"
                    )
                    .unwrap();
                }
                writeln!(out, "{indent}{{ size_t tp_{uid} = 0; rc = sx_w_reserve(w, {len_w}, &tp_{uid}); if (rc != SX_CODEC_OK) return rc; size_t tb_{uid} = w->pos;").unwrap();
                writeln!(
                    out,
                    "{indent}  if ({ptr}->len > 0 && {ptr}->items == NULL) return SX_CODEC_INVALID_ARGUMENT;"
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
                    f.byte_order,
                    &format!("{indent}      "),
                    uid * 16 + 1,
                );
                writeln!(out, "{indent}  }}").unwrap();
                writeln!(
                    out,
                    "{indent}  rc = sx_w_patch_len(w, tp_{uid}, {len_w}, {tag_le}, w->pos - tb_{uid}); if (rc != SX_CODEC_OK) return rc; }}"
                )
                .unwrap();
            }
            _ => {
                writeln!(out, "{indent}{{ size_t tp_{uid} = 0; rc = sx_w_reserve(w, {len_w}, &tp_{uid}); if (rc != SX_CODEC_OK) return rc; size_t tb_{uid} = w->pos;").unwrap();
                if let FieldType::Named { name, .. } = &f.ty {
                    writeln!(out, "{indent}  rc = sx_encode_body_{}(w, {ptr}); if (rc != SX_CODEC_OK) return rc;", to_snake_case(name)).unwrap();
                } else {
                    emit_c_encode_field(
                        out,
                        &ptr,
                        &f.ty,
                        f.byte_order,
                        &format!("{indent}  "),
                        uid * 16 + 1,
                    );
                }
                writeln!(
                    out,
                    "{indent}  rc = sx_w_patch_len(w, tp_{uid}, {len_w}, {tag_le}, w->pos - tb_{uid}); if (rc != SX_CODEC_OK) return rc; }}"
                )
                .unwrap();
            }
        }
    }
    if f.optional {
        writeln!(out, "    }}").unwrap();
    }
}

pub(super) fn emit_c_tlv_struct_decode(out: &mut String, def: &StructDef) {
    let tag_le = "false";
    let configured = def.length_width.byte_len();
    for f in &def.fields {
        writeln!(out, "    bool seen_{} = false;", f.name).unwrap();
    }
    writeln!(out, "    while (cur->pos < cur->len) {{").unwrap();
    writeln!(out, "        uint16_t tag_raw = 0;").unwrap();
    writeln!(
        out,
        "        rc = sx_r_u16(cur, {tag_le}, &tag_raw); if (rc != SX_CODEC_OK) return rc;"
    )
    .unwrap();
    writeln!(
        out,
        "        uint8_t wire_type = (uint8_t)((tag_raw >> 12) & 0x07U);"
    )
    .unwrap();
    writeln!(
        out,
        "        uint16_t data_id = (uint16_t)(tag_raw & 0x0FFFU);"
    )
    .unwrap();
    writeln!(out, "        switch (data_id) {{").unwrap();
    for (idx, f) in def.fields.iter().enumerate() {
        emit_c_tlv_field_decode_case(out, f, idx, def.length_width, configured, tag_le);
    }
    writeln!(
        out,
        "        default: rc = sx_r_skip_tlv(cur, wire_type, {configured}); if (rc != SX_CODEC_OK) return rc; break;"
    )
    .unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }}").unwrap();
    for f in &def.fields {
        if !f.optional {
            writeln!(
                out,
                "    if (!seen_{}) return SX_CODEC_MISSING_TLV_FIELD;",
                f.name
            )
            .unwrap();
        }
    }
}

fn emit_c_tlv_field_decode_case(
    out: &mut String,
    f: &FieldDef,
    idx: usize,
    root_width: LengthWidth,
    configured: usize,
    tag_le: &str,
) {
    let data_id = f.tlv_data_id.unwrap();
    let (expected_wt, len_w) = tlv_wire_info(f, root_width);
    writeln!(out, "        case {data_id}U: {{").unwrap();
    writeln!(
        out,
        "            if (seen_{}) return SX_CODEC_DUPLICATE_TLV_TAG;",
        f.name
    )
    .unwrap();
    if len_w == 0 {
        writeln!(
            out,
            "            if (wire_type != {expected_wt}U) return SX_CODEC_INVALID_TLV_TAG;"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "            if (wire_type < 4U) return SX_CODEC_INVALID_TLV_TAG;"
        )
        .unwrap();
    }
    writeln!(out, "            seen_{} = true;", f.name).unwrap();
    if f.optional {
        writeln!(out, "            out_value->has_{} = true;", f.name).unwrap();
    }
    let fname = c_ident(&f.name);
    let ptr = format!("(&out_value->{fname})");
    if len_w == 0 {
        emit_c_decode_field(out, "cur", &ptr, &f.ty, f.byte_order, "            ", idx);
    } else {
        writeln!(out, "            size_t tlen_{idx} = 0;").unwrap();
        writeln!(
            out,
            "            rc = sx_r_len_field(cur, sx_tlv_width(wire_type, {configured}), {tag_le}, &tlen_{idx}); if (rc != SX_CODEC_OK) return rc;"
        )
        .unwrap();
        writeln!(
            out,
            "            if (tlen_{idx} > cur->len - cur->pos) return SX_CODEC_TRUNCATED;"
        )
        .unwrap();
        writeln!(
            out,
            "            sx_rbuf tsub_{idx} = {{ cur->buf + cur->pos, tlen_{idx}, 0, cur->offset + cur->pos }}; cur->pos += tlen_{idx};"
        )
        .unwrap();
        match &f.ty {
            FieldType::String(cfg) if cfg.fixed_bytes.is_none() => {
                writeln!(
                    out,
                    "            rc = sx_r_str_body(&tsub_{idx}, tlen_{idx}, {}, {}, {}, false, &out_value->{fname}); if (rc != SX_CODEC_OK) return rc;",
                    c_encoding(cfg.encoding),
                    c_bool(cfg.null_terminated),
                    c_bool(cfg.bom)
                )
                .unwrap();
            }
            FieldType::Vec {
                elem,
                min_elements,
                max_elements,
                ..
            } => {
                emit_c_vec_decode_body(
                    out,
                    &format!("(&tsub_{idx})"),
                    &ptr,
                    elem,
                    f.byte_order,
                    *min_elements,
                    *max_elements,
                    "            ",
                    idx,
                );
            }
            _ => {
                if let FieldType::Named { name, .. } = &f.ty {
                    writeln!(
                        out,
                        "            rc = sx_decode_body_{}(&tsub_{idx}, {ptr}); if (rc != SX_CODEC_OK) return rc;",
                        to_snake_case(name)
                    )
                    .unwrap();
                } else {
                    emit_c_decode_field(
                        out,
                        &format!("(&tsub_{idx})"),
                        &ptr,
                        &f.ty,
                        f.byte_order,
                        "            ",
                        idx,
                    );
                    writeln!(
                        out,
                        "            if (tsub_{idx}.pos != tsub_{idx}.len) return SX_CODEC_TRAILING_BYTES;"
                    )
                    .unwrap();
                }
            }
        }
    }
    writeln!(out, "            break;").unwrap();
    writeln!(out, "        }}").unwrap();
}

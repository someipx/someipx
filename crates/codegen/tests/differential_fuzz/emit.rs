//! Code emitters for Rust, C99, and C++17 value literals in differential harnesses.

use crate::values::Value;
use someipx_codegen::c_gen::{c_ident, to_snake_case, to_upper_snake_case};
use someipx_codegen::schema::FieldType;
use std::fmt::Write as _;

fn octal_escaped_bytes(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 4);
    for &b in s.as_bytes() {
        write!(out, "\\{b:03o}").unwrap();
    }
    out
}

pub(crate) fn emit_rust_value(v: &Value, mod_name: &str) -> String {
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

pub(crate) fn emit_cpp_value(v: &Value, ns: &str) -> String {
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

fn format_c_scalar_literal(v: &Value) -> Option<String> {
    Some(match v {
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::U8(x) => format!("(uint8_t){x}U"),
        Value::I8(x) if *x == i8::MIN => "(int8_t)(-127 - 1)".to_string(),
        Value::I8(x) => format!("(int8_t)({x})"),
        Value::U16(x) => format!("(uint16_t){x}U"),
        Value::I16(x) if *x == i16::MIN => "(int16_t)(-32767 - 1)".to_string(),
        Value::I16(x) => format!("(int16_t)({x})"),
        Value::U32(x) => format!("UINT32_C({x})"),
        Value::I32(x) if *x == i32::MIN => "(-2147483647 - 1)".to_string(),
        Value::I32(x) => format!("{x}"),
        Value::U64(x) => format!("UINT64_C({x})"),
        Value::I64(x) if *x == i64::MIN => "(-INT64_C(9223372036854775807) - 1)".to_string(),
        Value::I64(x) => format!("INT64_C({x})"),
        Value::F32Bits(b) => format!("bits_to_f32(UINT32_C({b}))"),
        Value::F64Bits(b) => format!("bits_to_f64(UINT64_C({b}))"),
        Value::Str(s) => format!("(char *)\"{}\"", octal_escaped_bytes(s)),
        _ => return None,
    })
}

/// Emit C11 statements initializing `target` without relying on non-constant aggregate quirks.
pub(crate) fn emit_c_assign(
    out: &mut String,
    target: &str,
    v: &Value,
    c_prefix: &str,
    uid: &mut usize,
    indent: &str,
) {
    if let Some(lit) = format_c_scalar_literal(v) {
        writeln!(out, "{indent}{target} = {lit};").unwrap();
        return;
    }
    match v {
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
        _ => unreachable!(),
    }
}

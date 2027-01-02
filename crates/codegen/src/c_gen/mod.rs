//! Generate self-contained C99 `.h` and `.c` serialization code.
//! Zero external dependencies beyond standard C99 headers (`<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<stdlib.h>`, `<string.h>`).

mod fields;
mod header;
mod source;
mod tlv;

pub use header::generate_c_header;
pub use source::generate_c_source;

use crate::schema::{FieldType, Schema, TypeDef};
use someipx_wire::codec::{ByteOrder, StringEncoding};
use std::borrow::Cow;

pub fn is_c_keyword(word: &str) -> bool {
    matches!(
        word,
        "auto"
            | "bool"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "true"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_Bool"
            | "_Complex"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
    )
}

pub fn c_ident(name: &str) -> String {
    if is_c_keyword(name) {
        format!("{name}_")
    } else {
        name.to_string()
    }
}

pub fn to_snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            let prev_lower_or_digit =
                i > 0 && (chars[i - 1].is_lowercase() || chars[i - 1].is_ascii_digit());
            let next_lower = i + 1 < chars.len() && chars[i + 1].is_lowercase();
            if i > 0 && (prev_lower_or_digit || (chars[i - 1].is_uppercase() && next_lower)) {
                out.push('_');
            }
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn to_upper_snake_case(name: &str) -> String {
    to_snake_case(name).to_ascii_uppercase()
}

pub(super) fn apply_c_prefix<'a>(schema: &'a Schema, symbol_prefix: &str) -> Cow<'a, Schema> {
    let trimmed = symbol_prefix.trim_end_matches('_');
    if trimmed.is_empty() {
        return Cow::Borrowed(schema);
    }
    let rename = |name: &str| format!("{trimmed}_{name}");
    let mut prefixed = schema.clone();
    for ty in &mut prefixed.types {
        match ty {
            TypeDef::Enum(e) => e.name = rename(&e.name),
            TypeDef::Struct(s) => {
                s.name = rename(&s.name);
                for f in &mut s.fields {
                    rename_field_type(&mut f.ty, &rename);
                }
            }
            TypeDef::Union(u) => {
                u.name = rename(&u.name);
                for v in &mut u.variants {
                    rename_field_type(&mut v.ty, &rename);
                }
            }
        }
    }
    Cow::Owned(prefixed)
}

fn rename_field_type(ty: &mut FieldType, rename: &impl Fn(&str) -> String) {
    match ty {
        FieldType::Vec { elem, .. } | FieldType::Array { elem, .. } => {
            rename_field_type(elem, rename)
        }
        FieldType::Named { name, .. } => *name = rename(name),
        FieldType::Primitive(_) | FieldType::String(_) => {}
    }
}

pub(super) fn type_def_name(ty: &TypeDef) -> &str {
    match ty {
        TypeDef::Enum(e) => &e.name,
        TypeDef::Struct(s) => &s.name,
        TypeDef::Union(u) => &u.name,
    }
}

pub(super) fn c_field_decl(ty: &FieldType, name: &str) -> String {
    format!("{} {name}", c_type_name(ty))
}

pub(super) fn c_type_name(ty: &FieldType) -> String {
    match ty {
        FieldType::Primitive(p) => p.c_name().to_string(),
        FieldType::String(_) => "char *".to_string(),
        FieldType::Vec { elem, .. } => c_vec_typedef(elem),
        FieldType::Array { .. } => format!("sx_{}", c_mangle_type(ty)),
        FieldType::Named { name, .. } => name.clone(),
    }
}

pub(super) fn c_vec_typedef(elem: &FieldType) -> String {
    format!("sx_vec_{}", c_mangle_type(elem))
}

fn c_mangle_type(ty: &FieldType) -> String {
    match ty {
        FieldType::Primitive(p) => p.rust_name().to_string(),
        FieldType::String(_) => "str".to_string(),
        FieldType::Vec { elem, .. } => format!("vec_{}", c_mangle_type(elem)),
        FieldType::Array { elem, count, .. } => format!("arr{count}_{}", c_mangle_type(elem)),
        FieldType::Named { name, .. } => to_snake_case(name),
    }
}

pub(super) fn c_bool(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

pub(super) fn c_little_endian(order: ByteOrder) -> &'static str {
    c_bool(order == ByteOrder::Little)
}

pub(super) fn c_encoding(enc: StringEncoding) -> &'static str {
    match enc {
        StringEncoding::Utf8 => "SX_ENC_UTF8",
        StringEncoding::Utf16Be => "SX_ENC_UTF16BE",
        StringEncoding::Utf16Le => "SX_ENC_UTF16LE",
    }
}

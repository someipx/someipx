//! Generate self-contained header-only C++17 RAII serialization code.
//! Zero external dependencies beyond standard C++17 library headers; fully compatible
//! with `-std=c++17 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -Wpedantic`.

mod fields;
mod header;
mod tlv;

pub use header::generate_cpp_header;

use crate::schema::{FieldType, NamedKind, Primitive};
use someipx_wire::codec::{ByteOrder, StringEncoding};
use std::collections::BTreeMap;

pub fn is_cpp_keyword(word: &str) -> bool {
    matches!(
        word,
        "alignas"
            | "alignof"
            | "and"
            | "and_eq"
            | "asm"
            | "auto"
            | "bitand"
            | "bitor"
            | "bool"
            | "break"
            | "case"
            | "catch"
            | "char"
            | "char16_t"
            | "char32_t"
            | "class"
            | "compl"
            | "const"
            | "constexpr"
            | "const_cast"
            | "continue"
            | "decltype"
            | "default"
            | "delete"
            | "do"
            | "double"
            | "dynamic_cast"
            | "else"
            | "enum"
            | "explicit"
            | "export"
            | "extern"
            | "false"
            | "float"
            | "for"
            | "friend"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "mutable"
            | "namespace"
            | "new"
            | "noexcept"
            | "not"
            | "not_eq"
            | "nullptr"
            | "operator"
            | "or"
            | "or_eq"
            | "private"
            | "protected"
            | "public"
            | "register"
            | "reinterpret_cast"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "static_assert"
            | "static_cast"
            | "struct"
            | "switch"
            | "template"
            | "this"
            | "thread_local"
            | "throw"
            | "true"
            | "try"
            | "typedef"
            | "typeid"
            | "typename"
            | "union"
            | "unsigned"
            | "using"
            | "virtual"
            | "void"
            | "volatile"
            | "wchar_t"
            | "while"
            | "xor"
            | "xor_eq"
    )
}

pub(super) fn cpp_ident(name: &str) -> String {
    if is_cpp_keyword(name) {
        format!("{name}_")
    } else {
        name.to_string()
    }
}

pub(super) fn ns_prefix(namespace: &str) -> String {
    let trimmed = namespace.trim_matches(':');
    if trimmed.is_empty() {
        "::".to_string()
    } else {
        format!("::{trimmed}::")
    }
}

pub(super) fn cpp_uint_literal(repr: Primitive, value: i128) -> String {
    match repr {
        Primitive::U64 => format!("{value}ULL"),
        _ => format!("{value}U"),
    }
}

pub(super) fn cpp_type_name(ty: &FieldType, qual: &str) -> String {
    match ty {
        FieldType::Primitive(p) => p.c_name().to_string(),
        FieldType::String(_) => "std::string".to_string(),
        FieldType::Vec { elem, .. } => format!("std::vector<{}>", cpp_type_name(elem, qual)),
        FieldType::Array { elem, count, .. } => {
            format!("std::array<{}, {count}>", cpp_type_name(elem, qual))
        }
        FieldType::Named { name, .. } => format!("{qual}{}", cpp_ident(name)),
    }
}

pub(super) fn cpp_default_init(ty: &FieldType, enum_defaults: &BTreeMap<String, String>) -> String {
    match ty {
        FieldType::Primitive(Primitive::Bool) => " = false".to_string(),
        FieldType::Primitive(Primitive::F32) => " = 0.0f".to_string(),
        FieldType::Primitive(Primitive::F64) => " = 0.0".to_string(),
        FieldType::Primitive(_) => " = 0".to_string(),
        FieldType::Named {
            name,
            kind: NamedKind::Enum { .. },
        } => format!(" = {}", enum_defaults[name]),
        FieldType::String(_)
        | FieldType::Vec { .. }
        | FieldType::Array { .. }
        | FieldType::Named { .. } => "{}".to_string(),
    }
}

pub(super) fn cpp_variant_zero_arg(
    ty: &FieldType,
    qual: &str,
    enum_defaults: &BTreeMap<String, String>,
) -> String {
    match ty {
        FieldType::Primitive(Primitive::Bool) => "false".to_string(),
        FieldType::Primitive(Primitive::F32) => "0.0f".to_string(),
        FieldType::Primitive(Primitive::F64) => "0.0".to_string(),
        FieldType::Primitive(p) => format!("static_cast<{}>(0)", p.c_name()),
        FieldType::Named {
            name,
            kind: NamedKind::Enum { .. },
        } => enum_defaults[name].clone(),
        _ => format!("{}{{}}", cpp_type_name(ty, qual)),
    }
}

pub(super) fn cpp_bool(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

pub(super) fn cpp_little_endian(order: ByteOrder) -> &'static str {
    cpp_bool(order == ByteOrder::Little)
}

pub(super) fn cpp_encoding(enc: StringEncoding) -> &'static str {
    match enc {
        StringEncoding::Utf8 => "detail::StrEnc::Utf8",
        StringEncoding::Utf16Be => "detail::StrEnc::Utf16Be",
        StringEncoding::Utf16Le => "detail::StrEnc::Utf16Le",
    }
}

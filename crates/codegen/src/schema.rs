//! Resolved Schema IR, serialization profiles, and optional exception overrides.

use serde::Deserialize;
use someipx_wire::codec::{ByteOrder, LengthWidth, StringEncoding, TlvWireType};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CodegenError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("schema parse error at line {line}, column {column}: {message}")]
    SchemaParse {
        line: usize,
        column: usize,
        message: String,
    },
    #[error("TOML configuration parse error: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("invalid schema: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Primitive {
    Bool,
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
}

impl Primitive {
    /// Strict `.sidl` and TOML primitive type identifier (no short aliases).
    pub fn from_sidl_ident(ident: &str) -> Option<Self> {
        match ident {
            "bool" => Some(Self::Bool),
            "uint8" => Some(Self::U8),
            "int8" => Some(Self::I8),
            "uint16" => Some(Self::U16),
            "int16" => Some(Self::I16),
            "uint32" => Some(Self::U32),
            "int32" => Some(Self::I32),
            "uint64" => Some(Self::U64),
            "int64" => Some(Self::I64),
            "float32" => Some(Self::F32),
            "float64" => Some(Self::F64),
            _ => None,
        }
    }

    pub fn is_unsigned(self) -> bool {
        matches!(self, Self::U8 | Self::U16 | Self::U32 | Self::U64)
    }

    pub fn byte_width(self) -> usize {
        match self {
            Self::Bool | Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }

    pub fn fits_i128(self, value: i128) -> bool {
        match self {
            Self::U8 => i128::from(u8::MIN) <= value && value <= i128::from(u8::MAX),
            Self::I8 => i128::from(i8::MIN) <= value && value <= i128::from(i8::MAX),
            Self::U16 => i128::from(u16::MIN) <= value && value <= i128::from(u16::MAX),
            Self::I16 => i128::from(i16::MIN) <= value && value <= i128::from(i16::MAX),
            Self::U32 => i128::from(u32::MIN) <= value && value <= i128::from(u32::MAX),
            Self::I32 => i128::from(i32::MIN) <= value && value <= i128::from(i32::MAX),
            Self::U64 => i128::from(u64::MIN) <= value && value <= i128::from(u64::MAX),
            Self::I64 => i128::from(i64::MIN) <= value && value <= i128::from(i64::MAX),
            Self::Bool | Self::F32 | Self::F64 => false,
        }
    }

    pub fn rust_name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    pub fn c_name(self) -> &'static str {
        match self {
            Self::Bool => "bool",
            Self::U8 => "uint8_t",
            Self::I8 => "int8_t",
            Self::U16 => "uint16_t",
            Self::I16 => "int16_t",
            Self::U32 => "uint32_t",
            Self::I32 => "int32_t",
            Self::U64 => "uint64_t",
            Self::I64 => "int64_t",
            Self::F32 => "float",
            Self::F64 => "double",
        }
    }
}

/// Raw parsed type AST from `.sidl` before binding a wire profile.
#[derive(Debug, Clone)]
pub enum RawTypeDef {
    Enum {
        name: String,
        repr: Option<Primitive>,
        variants: Vec<EnumVariant>,
    },
    Struct {
        name: String,
        fields: Vec<RawField>,
    },
    Union {
        name: String,
        variants: Vec<RawUnionVariant>,
    },
}

#[derive(Debug, Clone)]
pub struct EnumVariant {
    pub name: String,
    pub value: i128,
}

#[derive(Debug, Clone)]
pub struct RawField {
    pub name: String,
    pub data_id: Option<u16>,
    pub optional: bool,
    pub ty: RawTypeRef,
}

#[derive(Debug, Clone)]
pub struct RawUnionVariant {
    pub name: String,
    pub selector: u32,
    pub ty: RawTypeRef,
}

#[derive(Debug, Clone)]
pub enum RawTypeRef {
    Primitive(Primitive),
    String,
    FixedString(usize),
    Vec(Box<RawTypeRef>),
    Array(Box<RawTypeRef>, usize),
    Named(String),
}

// --- Shared project/service serialization profiles ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverlayByteOrder {
    #[default]
    Big,
    Little,
}

impl From<OverlayByteOrder> for ByteOrder {
    fn from(value: OverlayByteOrder) -> Self {
        match value {
            OverlayByteOrder::Big => Self::Big,
            OverlayByteOrder::Little => Self::Little,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverlayStringEncoding {
    #[default]
    Utf8,
    Utf16Be,
    Utf16Le,
}

impl From<OverlayStringEncoding> for StringEncoding {
    fn from(value: OverlayStringEncoding) -> Self {
        match value {
            OverlayStringEncoding::Utf8 => Self::Utf8,
            OverlayStringEncoding::Utf16Be => Self::Utf16Be,
            OverlayStringEncoding::Utf16Le => Self::Utf16Le,
        }
    }
}

fn default_schema_version() -> u32 {
    1
}

/// Project/service serialization wire profile matching AUTOSAR TransformationProps.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodecProfile {
    pub alignment_bytes: u8,
    pub byte_order: OverlayByteOrder,
    pub string_encoding: OverlayStringEncoding,
    pub string_null_terminated: bool,
    pub string_bom: bool,
    pub string_length_field_bytes: u8,
    pub struct_length_field_bytes: u8,
    pub fixed_array_length_field_bytes: u8,
    pub dynamic_array_length_field_bytes: u8,
    pub union_length_field_bytes: u8,
    pub union_selector_bytes: u8,
}

impl Default for CodecProfile {
    fn default() -> Self {
        Self {
            alignment_bytes: 1,
            byte_order: OverlayByteOrder::Big,
            string_encoding: OverlayStringEncoding::Utf8,
            string_null_terminated: true,
            string_bom: true,
            string_length_field_bytes: 4,
            struct_length_field_bytes: 0,
            fixed_array_length_field_bytes: 0,
            dynamic_array_length_field_bytes: 4,
            union_length_field_bytes: 4,
            union_selector_bytes: 4,
        }
    }
}

impl CodecProfile {
    pub fn validate(&self) -> Result<(), CodegenError> {
        if !is_valid_alignment(self.alignment_bytes) {
            return Err(CodegenError::Validation(format!(
                "invalid profile alignment_bytes {} (expected 1, 2, 4, 8, 16, or 32)",
                self.alignment_bytes
            )));
        }
        parse_nonzero_length_width(
            "profile string_length_field_bytes",
            self.string_length_field_bytes,
        )?;
        parse_length_width(
            "profile struct_length_field_bytes",
            self.struct_length_field_bytes,
        )?;
        parse_length_width(
            "profile fixed_array_length_field_bytes",
            self.fixed_array_length_field_bytes,
        )?;
        parse_nonzero_length_width(
            "profile dynamic_array_length_field_bytes",
            self.dynamic_array_length_field_bytes,
        )?;
        parse_length_width(
            "profile union_length_field_bytes",
            self.union_length_field_bytes,
        )?;
        parse_nonzero_length_width("profile union_selector_bytes", self.union_selector_bytes)?;
        Ok(())
    }
}

/// File declaring one or more named serialization profiles (`[profiles.<name>]`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilesFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub profiles: BTreeMap<String, CodecProfile>,
}

impl ProfilesFile {
    pub fn select(&self, name: Option<&str>) -> Result<&CodecProfile, CodegenError> {
        if self.schema_version != 1 {
            return Err(CodegenError::Validation(format!(
                "unsupported profiles schema_version {} (expected 1)",
                self.schema_version
            )));
        }
        if let Some(target) = name {
            return self.profiles.get(target).ok_or_else(|| {
                CodegenError::Validation(format!("unknown serialization profile `{target}`"))
            });
        }
        if let Some(def) = self.profiles.get("default") {
            return Ok(def);
        }
        if self.profiles.len() == 1 {
            return Ok(self.profiles.values().next().unwrap());
        }
        Err(CodegenError::Validation(
            "profiles file has multiple or zero profiles; specify `--profile <name>`".into(),
        ))
    }
}

// --- Optional rare per-type/per-field exception overrides (`--override`) ---

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodecOverrideFile {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub types: BTreeMap<String, TypeOverlay>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackedLayout {
    pub carrier: String,
    pub fields: BTreeMap<String, BitRange>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BitRange {
    pub offset: u8,
    pub width: u8,
}

impl BitRange {
    pub fn mask(self) -> u64 {
        u64::MAX >> (64 - self.width)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeOverlay {
    pub bitfield: Option<PackedLayout>,
    pub byte_order: Option<OverlayByteOrder>,
    pub repr: Option<String>,
    pub length_field_bytes: Option<u8>,
    pub selector_bytes: Option<u8>,
    #[serde(default)]
    pub fields: BTreeMap<String, FieldOverlay>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldOverlay {
    pub byte_order: Option<OverlayByteOrder>,
    pub length_field_bytes: Option<u8>,
    pub fixed_bytes: Option<usize>,
    pub encoding: Option<OverlayStringEncoding>,
    pub null_terminated: Option<bool>,
    pub bom: Option<bool>,
    pub min_elements: Option<usize>,
    pub max_elements: Option<usize>,
    pub alignment_bytes: Option<u8>,
}

// --- Resolved Schema IR ---

#[derive(Debug, Clone)]
pub struct Schema {
    pub types: Vec<TypeDef>,
}

#[derive(Debug, Clone)]
pub enum TypeDef {
    Enum(EnumDef),
    Struct(StructDef),
    Union(UnionDef),
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    pub name: String,
    pub repr: Primitive,
    pub byte_order: ByteOrder,
    pub variants: Vec<EnumVariant>,
}

#[derive(Debug, Clone)]
pub struct StructDef {
    pub packed: Option<(Primitive, Vec<BitRange>)>,
    pub name: String,
    pub is_tlv: bool,
    pub byte_order: ByteOrder,
    pub length_width: LengthWidth,
    pub fields: Vec<FieldDef>,
}

#[derive(Debug, Clone)]
pub struct FieldDef {
    pub name: String,
    pub optional: bool,
    pub alignment: usize,
    pub ty: FieldType,
    pub byte_order: ByteOrder,
    pub tlv_data_id: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct UnionDef {
    pub name: String,
    pub byte_order: ByteOrder,
    pub selector_width: LengthWidth,
    pub length_width: LengthWidth,
    pub variants: Vec<UnionVariant>,
}

#[derive(Debug, Clone)]
pub struct UnionVariant {
    pub name: String,
    pub selector: u32,
    pub ty: FieldType,
}

#[derive(Debug, Clone)]
pub enum FieldType {
    Primitive(Primitive),
    String(StringConfig),
    Vec {
        elem: Box<FieldType>,
        length_width: LengthWidth,
        min_elements: usize,
        max_elements: Option<usize>,
    },
    Array {
        elem: Box<FieldType>,
        count: usize,
        length_width: LengthWidth,
    },
    Named {
        name: String,
        kind: NamedKind,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedKind {
    Enum { repr: Primitive },
    Bitfield { repr: Primitive },
    Struct,
    Union,
}

#[derive(Debug, Clone, Copy)]
pub struct StringConfig {
    pub encoding: StringEncoding,
    pub fixed_bytes: Option<usize>,
    pub length_width: LengthWidth,
    pub null_terminated: bool,
    pub bom: bool,
}

fn is_valid_alignment(bytes: u8) -> bool {
    matches!(bytes, 1 | 2 | 4 | 8 | 16 | 32)
}

fn parse_length_width(ctx: &str, bytes: u8) -> Result<LengthWidth, CodegenError> {
    LengthWidth::from_bytes(bytes)
        .map_err(|_| CodegenError::Validation(format!("{ctx}: invalid length_field_bytes {bytes}")))
}

fn parse_nonzero_length_width(ctx: &str, bytes: u8) -> Result<LengthWidth, CodegenError> {
    let w = parse_length_width(ctx, bytes)?;
    if w == LengthWidth::Zero {
        return Err(CodegenError::Validation(format!(
            "{ctx} must be 1, 2, or 4 (got 0)"
        )));
    }
    Ok(w)
}

/// Bind parsed `.sidl` types with a wire `CodecProfile` and optional per-type overrides.
pub fn resolve_schema(
    raw_types: Vec<RawTypeDef>,
    profile: Option<&CodecProfile>,
    override_file: Option<CodecOverrideFile>,
) -> Result<Schema, CodegenError> {
    let default_profile = CodecProfile::default();
    let profile = profile.unwrap_or(&default_profile);
    profile.validate()?;

    let overlay = override_file.unwrap_or_else(|| CodecOverrideFile {
        schema_version: default_schema_version(),
        ..Default::default()
    });
    if overlay.schema_version != 1 {
        return Err(CodegenError::Validation(format!(
            "unsupported override schema_version {} (expected 1)",
            overlay.schema_version
        )));
    }
    let default_order: ByteOrder = profile.byte_order.into();

    let mut kind_map = BTreeMap::new();
    for raw in &raw_types {
        let name = match raw {
            RawTypeDef::Enum { name, .. }
            | RawTypeDef::Struct { name, .. }
            | RawTypeDef::Union { name, .. } => name,
        };
        if kind_map.contains_key(name) {
            return Err(CodegenError::Validation(format!(
                "duplicate type definition `{name}`"
            )));
        }
        let kind = match raw {
            RawTypeDef::Enum { repr, variants, .. } => {
                let ty_overlay = overlay.types.get(name);
                let resolved_repr = resolve_enum_repr(name, *repr, variants, ty_overlay)?;
                NamedKind::Enum {
                    repr: resolved_repr,
                }
            }
            RawTypeDef::Struct { .. } => {
                match overlay.types.get(name).and_then(|ov| ov.bitfield.as_ref()) {
                    Some(layout) => NamedKind::Bitfield {
                        repr: packed_carrier(name, layout)?,
                    },
                    None => NamedKind::Struct,
                }
            }
            RawTypeDef::Union { .. } => NamedKind::Union,
        };
        kind_map.insert(name.clone(), kind);
    }

    for overlay_name in overlay.types.keys() {
        if !kind_map.contains_key(overlay_name) {
            return Err(CodegenError::Validation(format!(
                "override references unknown type `{overlay_name}`"
            )));
        }
    }

    let mut types = Vec::with_capacity(raw_types.len());
    for raw in raw_types {
        match raw {
            RawTypeDef::Enum {
                name,
                repr,
                variants,
            } => {
                let ty_overlay = overlay.types.get(&name);
                if let Some(ov) = ty_overlay {
                    if !ov.fields.is_empty() {
                        return Err(CodegenError::Validation(format!(
                            "enum `{name}` cannot have field overrides"
                        )));
                    }
                    if ov.bitfield.is_some()
                        || ov.length_field_bytes.is_some()
                        || ov.selector_bytes.is_some()
                    {
                        return Err(CodegenError::Validation(format!(
                            "enum `{name}` only supports `repr` and `byte_order` overrides"
                        )));
                    }
                }
                let mut seen_names = BTreeSet::new();
                for v in &variants {
                    if !seen_names.insert(v.name.as_str()) {
                        return Err(CodegenError::Validation(format!(
                            "duplicate enum variant `{name}::{}`",
                            v.name
                        )));
                    }
                }
                let repr = resolve_enum_repr(&name, repr, &variants, ty_overlay)?;
                let byte_order = ty_overlay
                    .and_then(|ov| ov.byte_order)
                    .map_or(default_order, Into::into);
                types.push(TypeDef::Enum(EnumDef {
                    name,
                    repr,
                    byte_order,
                    variants,
                }));
            }
            RawTypeDef::Struct { name, fields } => {
                let ty_overlay = overlay.types.get(&name);
                let byte_order = ty_overlay
                    .and_then(|ov| ov.byte_order)
                    .map_or(default_order, Into::into);

                let has_ids = fields.iter().any(|f| f.data_id.is_some());
                let all_ids = fields.iter().all(|f| f.data_id.is_some());
                if has_ids && !all_ids {
                    return Err(CodegenError::Validation(format!(
                        "struct `{name}` mixes TLV field IDs with unnumbered fields"
                    )));
                }
                let is_tlv = has_ids && !fields.is_empty();

                let length_width = match ty_overlay.and_then(|ov| ov.length_field_bytes) {
                    Some(n) => parse_length_width(&format!("struct `{name}`"), n)?,
                    None if is_tlv => {
                        if profile.struct_length_field_bytes != 0 {
                            parse_length_width(
                                &format!("struct `{name}`"),
                                profile.struct_length_field_bytes,
                            )?
                        } else {
                            LengthWidth::Four
                        }
                    }
                    None => parse_length_width(
                        &format!("struct `{name}`"),
                        profile.struct_length_field_bytes,
                    )?,
                };
                if is_tlv && length_width == LengthWidth::Zero {
                    return Err(CodegenError::Validation(format!(
                        "TLV struct `{name}` requires a non-zero length_field_bytes"
                    )));
                }

                if let Some(ov) = ty_overlay {
                    if ov.repr.is_some() || ov.selector_bytes.is_some() {
                        return Err(CodegenError::Validation(format!(
                            "struct `{name}` does not support `repr` or `selector_bytes`"
                        )));
                    }
                    let field_names: BTreeSet<&str> =
                        fields.iter().map(|f| f.name.as_str()).collect();
                    for ov_field in ov.fields.keys() {
                        if !field_names.contains(ov_field.as_str()) {
                            return Err(CodegenError::Validation(format!(
                                "override references unknown field `{name}.{ov_field}`"
                            )));
                        }
                    }
                }

                let mut seen_names = BTreeSet::new();
                let mut seen_tlv_ids = BTreeSet::new();
                let mut resolved_fields = Vec::with_capacity(fields.len());
                for field in fields {
                    if !seen_names.insert(field.name.clone()) {
                        return Err(CodegenError::Validation(format!(
                            "duplicate field `{name}.{}`",
                            field.name
                        )));
                    }
                    let f_ov = ty_overlay.and_then(|ov| ov.fields.get(&field.name));
                    let field_order = f_ov
                        .and_then(|ov| ov.byte_order)
                        .map_or(byte_order, Into::into);

                    if field.optional && !is_tlv {
                        return Err(CodegenError::Validation(format!(
                            "optional field `{name}.{}` requires a TLV Data ID",
                            field.name
                        )));
                    }
                    if let Some(id) = field.data_id {
                        if id > 0x0FFF {
                            return Err(CodegenError::Validation(format!(
                                "TLV field `{name}.{}` Data ID {id} exceeds 12-bit max 4095",
                                field.name
                            )));
                        }
                        if !seen_tlv_ids.insert(id) {
                            return Err(CodegenError::Validation(format!(
                                "duplicate TLV Data ID {id} in struct `{name}`"
                            )));
                        }
                    }

                    let ty = resolve_field_type(
                        &format!("{name}.{}", field.name),
                        field.ty,
                        profile,
                        f_ov,
                        &kind_map,
                    )?;
                    let is_variable = matches!(
                        ty,
                        FieldType::Vec { .. }
                            | FieldType::String(StringConfig {
                                fixed_bytes: None,
                                ..
                            })
                    );
                    let alignment = match f_ov.and_then(|ov| ov.alignment_bytes) {
                        Some(a) => {
                            if !is_valid_alignment(a) || (a > 1 && (is_tlv || !is_variable)) {
                                return Err(CodegenError::Validation(format!(
                                    "invalid alignment on `{name}.{}`: only variable non-TLV fields may add padding",
                                    field.name
                                )));
                            }
                            usize::from(a)
                        }
                        None => {
                            if !is_tlv && is_variable {
                                usize::from(profile.alignment_bytes)
                            } else {
                                1
                            }
                        }
                    };
                    resolved_fields.push(FieldDef {
                        alignment,
                        name: field.name,
                        optional: field.optional,
                        ty,
                        byte_order: field_order,
                        tlv_data_id: field.data_id,
                    });
                }

                let packed = if let Some(layout) = ty_overlay.and_then(|ov| ov.bitfield.as_ref()) {
                    if is_tlv
                        || length_width != LengthWidth::Zero
                        || !ty_overlay.unwrap().fields.is_empty()
                    {
                        return Err(CodegenError::Validation(format!(
                            "bitfield `{name}` cannot have separate length, TLV or field overrides"
                        )));
                    }
                    Some(resolve_bitfield(&name, layout, &resolved_fields)?)
                } else {
                    None
                };

                types.push(TypeDef::Struct(StructDef {
                    packed,
                    name,
                    is_tlv,
                    byte_order,
                    length_width,
                    fields: resolved_fields,
                }));
            }
            RawTypeDef::Union { name, variants } => {
                let ty_overlay = overlay.types.get(&name);
                let byte_order = ty_overlay
                    .and_then(|ov| ov.byte_order)
                    .map_or(default_order, Into::into);
                let selector_bytes = ty_overlay
                    .and_then(|ov| ov.selector_bytes)
                    .unwrap_or(profile.union_selector_bytes);
                let selector_width = parse_nonzero_length_width(
                    &format!("union `{name}` selector"),
                    selector_bytes,
                )?;
                let length_bytes = ty_overlay
                    .and_then(|ov| ov.length_field_bytes)
                    .unwrap_or(profile.union_length_field_bytes);
                let length_width = parse_length_width(&format!("union `{name}`"), length_bytes)?;

                if let Some(ov) = ty_overlay
                    && (!ov.fields.is_empty() || ov.bitfield.is_some() || ov.repr.is_some())
                {
                    return Err(CodegenError::Validation(format!(
                        "union `{name}` only supports `byte_order`, `selector_bytes`, and `length_field_bytes`"
                    )));
                }

                let mut seen_names = BTreeSet::new();
                let mut seen_selectors = BTreeSet::new();
                let mut resolved_variants = Vec::with_capacity(variants.len());
                for variant in variants {
                    if !seen_names.insert(variant.name.clone()) {
                        return Err(CodegenError::Validation(format!(
                            "duplicate union variant `{name}::{}`",
                            variant.name
                        )));
                    }
                    if variant.selector == 0 {
                        return Err(CodegenError::Validation(format!(
                            "union `{name}`: selector 0 is reserved for NULL"
                        )));
                    }
                    if !seen_selectors.insert(variant.selector) {
                        return Err(CodegenError::Validation(format!(
                            "duplicate selector {} in union `{name}`",
                            variant.selector
                        )));
                    }
                    let max_sel = match selector_width {
                        LengthWidth::One => u32::from(u8::MAX),
                        LengthWidth::Two => u32::from(u16::MAX),
                        LengthWidth::Four => u32::MAX,
                        LengthWidth::Zero => 0,
                    };
                    if variant.selector > max_sel {
                        return Err(CodegenError::Validation(format!(
                            "union `{name}::{}` selector {} exceeds {selector_bytes}-byte width",
                            variant.name, variant.selector
                        )));
                    }
                    let ty = resolve_field_type(
                        &format!("{name}::{}", variant.name),
                        variant.ty,
                        profile,
                        None,
                        &kind_map,
                    )?;
                    resolved_variants.push(UnionVariant {
                        name: variant.name,
                        selector: variant.selector,
                        ty,
                    });
                }
                types.push(TypeDef::Union(UnionDef {
                    name,
                    byte_order,
                    selector_width,
                    length_width,
                    variants: resolved_variants,
                }));
            }
        }
    }

    let mut ordered = Vec::new();
    let mut sizes = BTreeMap::new();
    while !types.is_empty() {
        let ready = types
            .iter()
            .position(|ty| match ty {
                TypeDef::Enum(_) => true,
                TypeDef::Struct(s) => s.fields.iter().all(|f| dependency_ready(&f.ty, &sizes)),
                TypeDef::Union(u) => u.variants.iter().all(|v| dependency_ready(&v.ty, &sizes)),
            })
            .ok_or_else(|| {
                CodegenError::Validation(
                    "recursive type definitions have no finite deployment layout".into(),
                )
            })?;
        let ty = types.remove(ready);
        let (name, size) = match &ty {
            TypeDef::Enum(e) => (&e.name, Some(e.repr.byte_width())),
            TypeDef::Struct(s) => {
                let size = if let Some((carrier, _)) = &s.packed {
                    Some(carrier.byte_width())
                } else if s.is_tlv {
                    None
                } else {
                    s.fields
                        .iter()
                        .try_fold(s.length_width.byte_len(), |sum, f| {
                            sum.checked_add(fixed_size(&f.ty, &sizes)?)
                        })
                };
                (&s.name, size)
            }
            TypeDef::Union(u) => {
                let size = fixed_size(&u.variants[0].ty, &sizes).filter(|&n| {
                    u.variants
                        .iter()
                        .all(|v| fixed_size(&v.ty, &sizes) == Some(n))
                });
                if size.is_none() && u.length_width == LengthWidth::Zero {
                    return Err(CodegenError::Validation(format!(
                        "union `{}` without length requires equal, fixed-size alternatives",
                        u.name
                    )));
                }
                (
                    &u.name,
                    size.and_then(|n| {
                        n.checked_add(u.length_width.byte_len() + u.selector_width.byte_len())
                    }),
                )
            }
        };
        sizes.insert(name.clone(), size);
        ordered.push(ty);
    }
    inherit_tlv_widths(&mut ordered, &overlay)?;
    Ok(Schema { types: ordered })
}

// PRS_SOMEIP_00241..00244: the configured width belongs to the TLV root.
// Reverse dependency order visits every parent before its named children.
fn inherit_tlv_widths(
    types: &mut [TypeDef],
    overlay: &CodecOverrideFile,
) -> Result<(), CodegenError> {
    let mut inherited = BTreeMap::new();
    for ty in types.iter_mut().rev() {
        let (name, width, root) = match ty {
            TypeDef::Struct(s) if s.packed.is_none() => (&s.name, &mut s.length_width, s.is_tlv),
            TypeDef::Union(u) => (&u.name, &mut u.length_width, false),
            _ => continue,
        };
        if let Some(&parent) = inherited.get(name) {
            if overlay
                .types
                .get(name)
                .and_then(|o| o.length_field_bytes)
                .is_some()
                && *width != parent
            {
                return Err(CodegenError::Validation(format!(
                    "type `{name}` conflicts with inherited TLV length width"
                )));
            }
            *width = parent;
        } else if !root {
            continue;
        }
        let width = *width;
        match ty {
            TypeDef::Struct(s) => {
                for field in &mut s.fields {
                    if field.alignment != 1
                        || overlay
                            .types
                            .get(&s.name)
                            .and_then(|o| o.fields.get(&field.name))
                            .and_then(|o| o.length_field_bytes)
                            .is_some()
                    {
                        return Err(CodegenError::Validation(format!(
                            "{}.{} must use the TLV root's length width and byte alignment",
                            s.name, field.name
                        )));
                    }
                    inherit_member_width(&mut field.ty, width, &mut inherited)?;
                }
            }
            TypeDef::Union(u) => {
                for v in &mut u.variants {
                    inherit_member_width(&mut v.ty, width, &mut inherited)?;
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(())
}

fn inherit_member_width(
    ty: &mut FieldType,
    width: LengthWidth,
    named: &mut BTreeMap<String, LengthWidth>,
) -> Result<(), CodegenError> {
    match ty {
        FieldType::String(cfg) if cfg.fixed_bytes.is_none() => cfg.length_width = width,
        FieldType::Vec {
            elem, length_width, ..
        } => {
            *length_width = width;
            inherit_member_width(elem, width, named)?;
        }
        FieldType::Array {
            elem, length_width, ..
        } => {
            if *length_width != LengthWidth::Zero {
                *length_width = width;
            }
            inherit_member_width(elem, width, named)?;
        }
        FieldType::Named {
            name,
            kind: NamedKind::Struct | NamedKind::Union,
        } => match named.entry(name.clone()) {
            std::collections::btree_map::Entry::Occupied(e) if *e.get() != width => {
                return Err(CodegenError::Validation(format!(
                    "type `{name}` is shared by TLV roots with conflicting length widths"
                )));
            }
            entry => {
                entry.or_insert(width);
            }
        },
        _ => {}
    }
    Ok(())
}

fn dependency_ready(ty: &FieldType, sizes: &BTreeMap<String, Option<usize>>) -> bool {
    match ty {
        FieldType::Named { name, .. } => sizes.contains_key(name),
        FieldType::Array { elem, .. } | FieldType::Vec { elem, .. } => {
            dependency_ready(elem, sizes)
        }
        _ => true,
    }
}

fn fixed_size(ty: &FieldType, sizes: &BTreeMap<String, Option<usize>>) -> Option<usize> {
    match ty {
        FieldType::Primitive(p) => Some(p.byte_width()),
        FieldType::String(cfg) => cfg.fixed_bytes,
        FieldType::Vec { .. } => None,
        FieldType::Array {
            elem,
            count,
            length_width,
        } => length_width
            .byte_len()
            .checked_add(fixed_size(elem, sizes)?.checked_mul(*count)?),
        FieldType::Named { name, .. } => sizes[name],
    }
}

// PRS_SOMEIP_00300: transmit one unsigned scalar; the override describes
// slices of its numeric value, independently of that scalar's byte order.
fn packed_carrier(name: &str, layout: &PackedLayout) -> Result<Primitive, CodegenError> {
    Primitive::from_sidl_ident(&layout.carrier)
        .filter(|p| p.is_unsigned())
        .ok_or_else(|| {
            CodegenError::Validation(format!("bitfield `{name}` requires an unsigned carrier"))
        })
}

fn resolve_bitfield(
    name: &str,
    layout: &PackedLayout,
    fields: &[FieldDef],
) -> Result<(Primitive, Vec<BitRange>), CodegenError> {
    let carrier = packed_carrier(name, layout)?;
    if layout.fields.len() != fields.len() || fields.is_empty() {
        return Err(CodegenError::Validation(format!(
            "bitfield `{name}` must map every field exactly once"
        )));
    }
    let mut used = 0u64;
    let mut slices = Vec::new();
    for field in fields {
        let fail = || {
            CodegenError::Validation(format!(
                "bitfield `{name}.{}`: invalid or overlapping bit range",
                field.name
            ))
        };
        let range = *layout.fields.get(&field.name).ok_or_else(fail)?;
        let limit = match field.ty {
            FieldType::Primitive(Primitive::Bool) => 1,
            FieldType::Primitive(p) if p.is_unsigned() => p.byte_width() * 8,
            _ => return Err(fail()),
        };
        if range.width == 0
            || usize::from(range.width) > limit
            || usize::from(range.offset) + usize::from(range.width) > carrier.byte_width() * 8
        {
            return Err(fail());
        }
        let mask = range.mask() << range.offset;
        if used & mask != 0 {
            return Err(fail());
        }
        used |= mask;
        slices.push(range);
    }
    Ok((carrier, slices))
}

fn resolve_enum_repr(
    name: &str,
    schema_repr: Option<Primitive>,
    variants: &[EnumVariant],
    overlay: Option<&TypeOverlay>,
) -> Result<Primitive, CodegenError> {
    let ov_repr = match overlay.and_then(|ov| ov.repr.as_deref()) {
        Some(raw) => Some(
            Primitive::from_sidl_ident(raw)
                .filter(|p| p.is_unsigned())
                .ok_or_else(|| {
                    CodegenError::Validation(format!("enum `{name}`: invalid repr `{raw}`"))
                })?,
        ),
        None => None,
    };
    let repr = match (schema_repr, ov_repr) {
        (Some(s), Some(o)) if s != o => {
            return Err(CodegenError::Validation(format!(
                "enum `{name}` repr override `{}` conflicts with schema `: {}`",
                o.rust_name(),
                s.rust_name()
            )));
        }
        (Some(s), _) => s,
        (None, Some(o)) => o,
        (None, None) => Primitive::U8,
    };
    let mut seen = BTreeSet::new();
    for variant in variants {
        if !repr.fits_i128(variant.value) {
            return Err(CodegenError::Validation(format!(
                "enum `{name}::{}` value {} does not fit in `{}`",
                variant.name,
                variant.value,
                repr.rust_name()
            )));
        }
        if !seen.insert(variant.value) {
            return Err(CodegenError::Validation(format!(
                "enum `{name}` has duplicate discriminant {}",
                variant.value
            )));
        }
    }
    Ok(repr)
}

fn resolve_field_type(
    ctx: &str,
    raw: RawTypeRef,
    profile: &CodecProfile,
    overlay: Option<&FieldOverlay>,
    kind_map: &BTreeMap<String, NamedKind>,
) -> Result<FieldType, CodegenError> {
    match raw {
        RawTypeRef::Primitive(p) => {
            if let Some(ov) = overlay
                && (ov.length_field_bytes.is_some()
                    || ov.fixed_bytes.is_some()
                    || ov.encoding.is_some()
                    || ov.null_terminated.is_some()
                    || ov.bom.is_some()
                    || ov.min_elements.is_some()
                    || ov.max_elements.is_some())
            {
                return Err(CodegenError::Validation(format!(
                    "primitive field `{ctx}` only supports `byte_order`"
                )));
            }
            Ok(FieldType::Primitive(p))
        }
        RawTypeRef::String | RawTypeRef::FixedString(_) => {
            if let Some(ov) = overlay
                && (ov.min_elements.is_some() || ov.max_elements.is_some())
            {
                return Err(CodegenError::Validation(format!(
                    "string field `{ctx}` does not support `min_elements` / `max_elements`"
                )));
            }
            let schema_fixed = match raw {
                RawTypeRef::FixedString(n) => Some(n),
                _ => None,
            };
            let ov_fixed = overlay.and_then(|ov| ov.fixed_bytes);
            if let (Some(s), Some(o)) = (schema_fixed, ov_fixed)
                && s != o
            {
                return Err(CodegenError::Validation(format!(
                    "string field `{ctx}`: override fixed_bytes {o} conflicts with schema string<{s}>"
                )));
            }
            let fixed_bytes = schema_fixed.or(ov_fixed);
            if fixed_bytes == Some(0) {
                return Err(CodegenError::Validation(format!(
                    "string field `{ctx}`: fixed_bytes must be > 0"
                )));
            }
            let encoding: StringEncoding = overlay
                .and_then(|ov| ov.encoding)
                .unwrap_or(profile.string_encoding)
                .into();
            let length_width = match (fixed_bytes, overlay.and_then(|ov| ov.length_field_bytes)) {
                (Some(_), Some(_)) => {
                    return Err(CodegenError::Validation(format!(
                        "string field `{ctx}` cannot set both fixed length and `length_field_bytes`"
                    )));
                }
                (Some(_), None) => LengthWidth::Zero,
                (None, Some(n)) => parse_nonzero_length_width(&format!("string field `{ctx}`"), n)?,
                (None, None) => parse_nonzero_length_width(
                    &format!("string field `{ctx}`"),
                    profile.string_length_field_bytes,
                )?,
            };
            let null_terminated = overlay
                .and_then(|ov| ov.null_terminated)
                .unwrap_or(profile.string_null_terminated);
            let bom = overlay.and_then(|ov| ov.bom).unwrap_or(profile.string_bom);
            if let Some(len) = fixed_bytes {
                let unit = if encoding == StringEncoding::Utf8 {
                    1
                } else {
                    2
                };
                let overhead = usize::from(null_terminated) * unit
                    + usize::from(bom) * if unit == 1 { 3 } else { 2 };
                if len % unit != 0 || len < overhead {
                    return Err(CodegenError::Validation(format!(
                        "invalid fixed_bytes for string `{ctx}`"
                    )));
                }
            }
            Ok(FieldType::String(StringConfig {
                encoding,
                fixed_bytes,
                length_width,
                null_terminated,
                bom,
            }))
        }
        RawTypeRef::Vec(inner) => {
            if let Some(ov) = overlay
                && (ov.fixed_bytes.is_some()
                    || ov.encoding.is_some()
                    || ov.null_terminated.is_some()
                    || ov.bom.is_some())
            {
                return Err(CodegenError::Validation(format!(
                    "dynamic array field `{ctx}` does not support string options"
                )));
            }
            let length_bytes = overlay
                .and_then(|ov| ov.length_field_bytes)
                .unwrap_or(profile.dynamic_array_length_field_bytes);
            let length_width =
                parse_nonzero_length_width(&format!("dynamic array field `{ctx}`"), length_bytes)?;
            let min_elements = overlay.and_then(|ov| ov.min_elements).unwrap_or(0);
            let max_elements = overlay.and_then(|ov| ov.max_elements);
            if let Some(max) = max_elements
                && min_elements > max
            {
                return Err(CodegenError::Validation(format!(
                    "dynamic array field `{ctx}`: min_elements ({min_elements}) > max_elements ({max})"
                )));
            }
            let elem = resolve_field_type(ctx, *inner, profile, None, kind_map)?;
            Ok(FieldType::Vec {
                elem: Box::new(elem),
                length_width,
                min_elements,
                max_elements,
            })
        }
        RawTypeRef::Array(inner, count) => {
            if count == 0 {
                return Err(CodegenError::Validation(format!(
                    "array field `{ctx}`: fixed array length must be > 0"
                )));
            }
            if let Some(ov) = overlay
                && (ov.fixed_bytes.is_some()
                    || ov.encoding.is_some()
                    || ov.null_terminated.is_some()
                    || ov.bom.is_some()
                    || ov.min_elements.is_some()
                    || ov.max_elements.is_some())
            {
                return Err(CodegenError::Validation(format!(
                    "fixed array field `{ctx}` does not support string or dynamic bounds options"
                )));
            }
            let length_bytes = overlay
                .and_then(|ov| ov.length_field_bytes)
                .unwrap_or(profile.fixed_array_length_field_bytes);
            let length_width =
                parse_length_width(&format!("fixed array field `{ctx}`"), length_bytes)?;
            let elem = resolve_field_type(ctx, *inner, profile, None, kind_map)?;
            Ok(FieldType::Array {
                elem: Box::new(elem),
                count,
                length_width,
            })
        }
        RawTypeRef::Named(name) => {
            if let Some(ov) = overlay
                && (ov.length_field_bytes.is_some()
                    || ov.fixed_bytes.is_some()
                    || ov.encoding.is_some()
                    || ov.null_terminated.is_some()
                    || ov.bom.is_some()
                    || ov.min_elements.is_some()
                    || ov.max_elements.is_some())
            {
                return Err(CodegenError::Validation(format!(
                    "named field `{ctx}` cannot override member encoding options directly"
                )));
            }
            let Some(&kind) = kind_map.get(&name) else {
                return Err(CodegenError::Validation(format!(
                    "field `{ctx}` references unknown type `{name}`"
                )));
            };
            Ok(FieldType::Named { name, kind })
        }
    }
}

pub(crate) fn tlv_wire_info(f: &FieldDef, configured: LengthWidth) -> (u8, usize) {
    let basic = match &f.ty {
        FieldType::Primitive(p) => Some(*p),
        FieldType::Named {
            kind: NamedKind::Enum { repr } | NamedKind::Bitfield { repr },
            ..
        } => Some(*repr),
        _ => None,
    };
    match basic {
        Some(p) => (p.byte_width().trailing_zeros() as u8, 0),
        None => (
            match configured {
                LengthWidth::One => TlvWireType::Length8,
                LengthWidth::Two => TlvWireType::Length16,
                LengthWidth::Four => TlvWireType::Length32,
                LengthWidth::Zero => unreachable!("TLV root requires a length"),
            } as u8,
            configured.byte_len(),
        ),
    }
}

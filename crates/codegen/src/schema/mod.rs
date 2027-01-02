//! Resolved Schema IR, serialization profiles, and optional exception overrides.

mod profile;
mod resolve;

pub use profile::{
    BitRange, CodecOverrideFile, CodecProfile, FieldOverlay, OverlayByteOrder,
    OverlayStringEncoding, PackedLayout, ProfilesFile, TypeOverlay,
};
pub use resolve::resolve_schema;

use someipx_wire::codec::{ByteOrder, LengthWidth, StringEncoding, TlvWireType};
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

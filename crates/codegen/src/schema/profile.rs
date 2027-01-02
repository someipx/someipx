//! Shared serialization wire profiles and optional per-type/per-field exception overrides.

use super::CodegenError;
use serde::Deserialize;
use someipx_wire::codec::{ByteOrder, LengthWidth, StringEncoding};
use std::collections::BTreeMap;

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

pub(super) fn default_schema_version() -> u32 {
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

pub(super) fn is_valid_alignment(bytes: u8) -> bool {
    matches!(bytes, 1 | 2 | 4 | 8 | 16 | 32)
}

pub(super) fn parse_length_width(ctx: &str, bytes: u8) -> Result<LengthWidth, CodegenError> {
    LengthWidth::from_bytes(bytes)
        .map_err(|_| CodegenError::Validation(format!("{ctx}: invalid length_field_bytes {bytes}")))
}

pub(super) fn parse_nonzero_length_width(
    ctx: &str,
    bytes: u8,
) -> Result<LengthWidth, CodegenError> {
    let w = parse_length_width(ctx, bytes)?;
    if w == LengthWidth::Zero {
        return Err(CodegenError::Validation(format!(
            "{ctx} must be 1, 2, or 4 (got 0)"
        )));
    }
    Ok(w)
}

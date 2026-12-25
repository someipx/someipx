//! Code generator turning `.sidl` data definitions, a shared serialization profile,
//! and optional rare per-type overrides into standalone Rust, C99, and C++17 codecs.

pub mod c_gen;
pub mod cpp_gen;
pub mod parser;
pub mod rust_gen;
pub mod schema;

pub use schema::{CodecOverrideFile, CodecProfile, CodegenError, ProfilesFile, Schema};
use std::path::Path;

/// Parse a `.sidl` source + optional `CodecProfile` + optional rare override TOML into `Schema`.
pub fn load_schema_from_str(
    sidl_schema: &str,
    profile: Option<&CodecProfile>,
    override_toml: Option<&str>,
) -> Result<Schema, CodegenError> {
    let raw_types = parser::parse_sidl_schema(sidl_schema)?;
    let override_file = match override_toml {
        Some(text) => Some(toml::from_str::<CodecOverrideFile>(text)?),
        None => None,
    };
    schema::resolve_schema(raw_types, profile, override_file)
}

/// Parse a `profiles.toml` document declaring `[profiles.<name>]` wire profiles.
pub fn parse_profiles_str(toml_text: &str) -> Result<ProfilesFile, CodegenError> {
    let file = toml::from_str::<ProfilesFile>(toml_text)?;
    for p in file.profiles.values() {
        p.validate()?;
    }
    Ok(file)
}

/// Load `.sidl` schema, optional `profiles.toml` (selecting `profile_name`), and optional `--override`.
pub fn load_schema_from_files(
    schema_path: &Path,
    profiles_path: Option<&Path>,
    profile_name: Option<&str>,
    override_path: Option<&Path>,
) -> Result<Schema, CodegenError> {
    if profile_name.is_some() && profiles_path.is_none() {
        return Err(CodegenError::Validation(
            "`--profile` requires `--profiles <file>`".into(),
        ));
    }
    let sidl_schema = std::fs::read_to_string(schema_path)?;
    let profile = match profiles_path {
        Some(path) => {
            let raw = std::fs::read_to_string(path)?;
            let file = parse_profiles_str(&raw)?;
            Some(file.select(profile_name)?.clone())
        }
        None => None,
    };
    let override_toml = match override_path {
        Some(p) => Some(std::fs::read_to_string(p)?),
        None => None,
    };
    load_schema_from_str(&sidl_schema, profile.as_ref(), override_toml.as_deref())
}

pub fn generate_rust_code(schema: &Schema) -> String {
    rust_gen::generate_rust(schema)
}

pub fn generate_c_code(
    schema: &Schema,
    header_include: &str,
    guard_name: &str,
    symbol_prefix: &str,
) -> (String, String) {
    (
        c_gen::generate_c_header(schema, guard_name, symbol_prefix),
        c_gen::generate_c_source(schema, header_include, symbol_prefix),
    )
}

pub fn generate_cpp_code(schema: &Schema, guard_name: &str, namespace: &str) -> String {
    cpp_gen::generate_cpp_header(schema, guard_name, namespace)
}

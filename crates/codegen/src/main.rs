use someipx_codegen::{
    generate_c_code, generate_cpp_code, generate_rust_code, load_schema_from_files,
};
use std::path::{Path, PathBuf};

fn usage() -> ! {
    eprintln!(
        "Usage: someipx-gen --schema <schema.sidl> [--profiles <profiles.toml>] [--profile <name>] [--override <override.toml>] [--c-prefix <prefix>] [--cpp-namespace <ns>] [--rust <out.rs>] [--c-header <out.h>] [--c-source <out.c>] [--cpp-header <out.hpp>]"
    );
    std::process::exit(2);
}

fn is_valid_c_prefix(prefix: &str) -> bool {
    let mut chars = prefix.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_cpp_namespace(ns: &str) -> bool {
    if ns.is_empty() {
        return true;
    }
    ns.split("::").all(is_valid_c_prefix)
}

fn default_cpp_namespace_from_path(path: &Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("generated_codec");
    let mut out = String::with_capacity(stem.len() + 1);
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("generated_codec");
    } else if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if someipx_codegen::cpp_gen::is_cpp_keyword(&out) {
        out.push('_');
    }
    out
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut schema_path: Option<PathBuf> = None;
    let mut profiles_path: Option<PathBuf> = None;
    let mut profile_name: Option<String> = None;
    let mut override_path: Option<PathBuf> = None;
    let mut c_prefix = String::new();
    let mut cpp_namespace: Option<String> = None;
    let mut rust_out: Option<PathBuf> = None;
    let mut c_header_out: Option<PathBuf> = None;
    let mut c_source_out: Option<PathBuf> = None;
    let mut cpp_header_out: Option<PathBuf> = None;

    while let Some(flag) = args.next() {
        let Some(val) = args.next() else {
            usage();
        };
        match flag.as_str() {
            "--schema" => schema_path = Some(PathBuf::from(val)),
            "--profiles" => profiles_path = Some(PathBuf::from(val)),
            "--profile" => profile_name = Some(val),
            "--override" => override_path = Some(PathBuf::from(val)),
            "--c-prefix" => {
                if !is_valid_c_prefix(&val) {
                    eprintln!("invalid --c-prefix `{val}` (expected C identifier)");
                    std::process::exit(2);
                }
                c_prefix = val;
            }
            "--cpp-namespace" => {
                if !is_valid_cpp_namespace(&val) {
                    eprintln!(
                        "invalid --cpp-namespace `{val}` (expected empty or `::`-separated C++ identifiers)"
                    );
                    std::process::exit(2);
                }
                cpp_namespace = Some(val);
            }
            "--rust" => rust_out = Some(PathBuf::from(val)),
            "--c-header" => c_header_out = Some(PathBuf::from(val)),
            "--c-source" => c_source_out = Some(PathBuf::from(val)),
            "--cpp-header" => cpp_header_out = Some(PathBuf::from(val)),
            _ => usage(),
        }
    }

    let Some(schema_path) = schema_path else {
        usage();
    };
    if rust_out.is_none()
        && c_header_out.is_none()
        && c_source_out.is_none()
        && cpp_header_out.is_none()
    {
        eprintln!(
            "at least one output (--rust, --c-header, --c-source, or --cpp-header) must be specified"
        );
        std::process::exit(2);
    }

    let schema = match load_schema_from_files(
        &schema_path,
        profiles_path.as_deref(),
        profile_name.as_deref(),
        override_path.as_deref(),
    ) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("someipx-gen error: {err}");
            std::process::exit(1);
        }
    };

    if let Some(path) = rust_out {
        write_output(&path, &generate_rust_code(&schema));
    }

    if c_header_out.is_some() || c_source_out.is_some() {
        let header_name = c_header_out
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("generated_codec.h");
        let guard = header_guard_from_name(&c_prefix, header_name);
        let (header, source) = generate_c_code(&schema, header_name, &guard, &c_prefix);
        if let Some(path) = c_header_out {
            write_output(&path, &header);
        }
        if let Some(path) = c_source_out {
            write_output(&path, &source);
        }
    }

    if let Some(path) = cpp_header_out {
        let header_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("generated_codec.hpp");
        let ns = cpp_namespace.unwrap_or_else(|| default_cpp_namespace_from_path(&path));
        let ns_guard = ns.replace("::", "_");
        let guard = header_guard_from_name(&ns_guard, header_name);
        write_output(&path, &generate_cpp_code(&schema, &guard, &ns));
    }
}

fn write_output(path: &Path, content: &str) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).unwrap_or_else(|e| {
            eprintln!("failed to create directory {}: {e}", parent.display());
            std::process::exit(1);
        });
    }
    std::fs::write(path, content).unwrap_or_else(|e| {
        eprintln!("failed to write {}: {e}", path.display());
        std::process::exit(1);
    });
}

fn header_guard_from_name(prefix: &str, name: &str) -> String {
    let mut guard = String::from("SOMEIPX_GEN_");
    if !prefix.is_empty() {
        for ch in prefix.chars() {
            if ch.is_ascii_alphanumeric() {
                guard.push(ch.to_ascii_uppercase());
            } else {
                guard.push('_');
            }
        }
        guard.push('_');
    }
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            guard.push(ch.to_ascii_uppercase());
        } else {
            guard.push('_');
        }
    }
    guard
}

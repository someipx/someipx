//! Bounded configuration file input and sanitized TOML parse error formatting.

/// Maximum raw UTF-8 bytes in one configuration document, before parsing.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Maximum submitted documents for one daemon or application owner.
pub const MAX_OWNER_DOCUMENTS: usize = 64;

/// Read a bounded ordinary file through one opened descriptor. Unix opens
/// nonblocking first, then checks the descriptor, so FIFOs cannot block open
/// and a path replacement cannot turn the checked object into a stream.
pub fn read_bounded_regular_file(
    path: impl AsRef<std::path::Path>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let path = path.as_ref();
    let read_limit = limit.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file input limit overflow",
        )
    })?;
    let locate = |error: std::io::Error| {
        std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(locate)?;
    let metadata = file.metadata().map_err(locate)?;
    if !metadata.is_file() {
        return Err(locate(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ordinary file required",
        )));
    }
    let too_large = || {
        let allowance = if limit.is_multiple_of(1024 * 1024) {
            format!("{} MiB", limit / (1024 * 1024))
        } else {
            format!("{limit} bytes")
        };
        locate(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {allowance} input budget"),
        ))
    };
    if metadata.len() > limit as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(read_limit as u64)
        .read_to_end(&mut bytes)
        .map_err(locate)?;
    if bytes.len() > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

/// Read one bounded UTF-8 configuration. Symlinks to ordinary files are valid;
/// directories, devices and streams are rejected without waiting for input.
pub fn read_config_file(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let path = path.as_ref();
    let bytes = read_bounded_regular_file(path, MAX_DOCUMENT_BYTES)?;
    String::from_utf8(bytes).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: invalid UTF-8 configuration: {error}", path.display()),
        )
    })
}

/// Keep schema expectations and byte locations, never the offending input
/// value or TOML source line. Serde's expectation suffix is supplied by the
/// requested configuration type; the preceding value/variant/field is input.
pub fn safe_parse_reason(error: &toml::de::Error) -> String {
    let message = error.message();
    if matches!(
        message,
        "invalid IP address syntax" | "invalid socket address syntax"
    ) {
        return message.into();
    }
    let category = if message.starts_with("invalid type:") {
        "invalid configuration type"
    } else if message.starts_with("invalid value:") {
        "invalid configuration value"
    } else if message.starts_with("unknown variant ") {
        "unsupported configuration value"
    } else if message.starts_with("unknown field ") {
        "unknown configuration field"
    } else if message.starts_with("missing field ") {
        // Missing names are static schema fields, not received input values.
        return message.to_owned();
    } else if message.starts_with("duplicate field ") || message.starts_with("duplicate key") {
        return "duplicate configuration field".into();
    } else {
        return "invalid TOML syntax".into();
    };
    if let Some((_, expected)) = message.rsplit_once(", expected ") {
        format!("{category}; expected {expected}")
    } else {
        category.into()
    }
}

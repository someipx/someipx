//! Application configuration parsing and validation.

use super::{Error, ErrorCode, ThreadStartHook, ThreadStartInfo, WAIT, WorkerCounts, err};
use someipx_config::ConfigDocument;
use someipx_observability as app_log;
use std::{path::Path, sync::Arc, time::Duration};

/// Remove only SDK syntax, retaining every original byte offset for daemon errors.
pub(super) fn without_sdk_preserving_offsets(text: &str) -> Result<String, Error> {
    enum SpannedNode {
        Table(Vec<(toml::Spanned<String>, toml::Spanned<SpannedNode>)>),
        Leaf,
    }
    impl<'de> serde::Deserialize<'de> for SpannedNode {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = SpannedNode;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a TOML value")
                }
                fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(SpannedNode::Leaf)
                }
                fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(SpannedNode::Leaf)
                }
                fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(SpannedNode::Leaf)
                }
                fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(SpannedNode::Leaf)
                }
                fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(SpannedNode::Leaf)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    Ok(SpannedNode::Leaf)
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut entries = Vec::new();
                    while let Some(key) = map.next_key::<toml::Spanned<String>>()? {
                        let value = map.next_value::<toml::Spanned<SpannedNode>>()?;
                        entries.push((key, value));
                    }
                    Ok(SpannedNode::Table(entries))
                }
            }
            de.deserialize_any(Visitor)
        }
    }
    struct SdkSpans {
        key: std::ops::Range<usize>,
        node: toml::Spanned<SpannedNode>,
    }
    impl<'de> serde::Deserialize<'de> for SdkSpans {
        fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = SdkSpans;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a configuration table")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut sdk = None;
                    while let Some(key) = map.next_key::<toml::Spanned<String>>()? {
                        if key.get_ref() == "sdk" {
                            sdk = Some(SdkSpans {
                                key: key.span(),
                                node: map.next_value()?,
                            });
                        } else {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    sdk.ok_or_else(|| serde::de::Error::custom("missing SDK table"))
                }
            }
            de.deserialize_map(Visitor)
        }
    }
    fn collect_ranges(
        text: &str,
        key_span: std::ops::Range<usize>,
        node: &toml::Spanned<SpannedNode>,
        ranges: &mut Vec<std::ops::Range<usize>>,
    ) {
        let line_start = |pos: usize| text[..pos].rfind('\n').map_or(0, |i| i + 1);
        let span = node.span();
        match node.get_ref() {
            SpannedNode::Table(entries) => match text.as_bytes().get(span.start) {
                Some(b'{') => ranges.push(line_start(key_span.start)..span.end),
                Some(b'[') => {
                    ranges.push(span);
                    for (child_key, child_val) in entries {
                        collect_ranges(text, child_key.span(), child_val, ranges);
                    }
                }
                _ => {
                    // Implicit super-table (e.g. dotted `sdk.logging.level = ...`
                    // or standalone `[sdk.logging]` without an explicit `[sdk]` header).
                    for (child_key, child_val) in entries {
                        collect_ranges(text, child_key.span(), child_val, ranges);
                    }
                }
            },
            SpannedNode::Leaf => ranges.push(line_start(key_span.start)..span.end),
        }
    }
    let sdk: SdkSpans = toml::from_str(text).map_err(|e| {
        err(
            ErrorCode::InvalidConfig,
            &someipx_config::safe_parse_reason(&e),
        )
    })?;
    let mut ranges = Vec::new();
    collect_ranges(text, sdk.key, &sdk.node, &mut ranges);
    let mut bytes = text.as_bytes().to_vec();
    for range in ranges {
        for byte in &mut bytes[range] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
    }
    // Every removed non-ASCII code point was replaced in full with ASCII spaces.
    Ok(String::from_utf8(bytes).expect("masking TOML spans preserves UTF-8"))
}

/// Application configuration source. Accepts TOML text/files or a typed builder.
/// Validated eagerly so `connect` never fails late on a parse error.
#[derive(Clone)]
pub struct Config {
    pub(super) text: String,
    pub(super) control_timeout: Duration,
    pub(super) workers: WorkerCounts,
    pub(super) logging: Option<someipx_config::LoggingConfig>,
    pub(super) thread_start_hook: Option<ThreadStartHook>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("control_timeout", &self.control_timeout)
            .field("workers", &self.workers)
            .field("logging", &self.logging)
            .field("has_thread_start_hook", &self.thread_start_hook.is_some())
            .finish()
    }
}

impl Config {
    /// Parse and validate TOML configuration text.
    pub fn from_toml(text: impl Into<String>) -> Result<Self, Error> {
        Self::parse_source("<config>", text.into())
    }
    fn parse_source(source: &str, text: String) -> Result<Self, Error> {
        Self::parse_toml(text).inspect_err(|e| {
            // This parser uses sanitized field/byte diagnostics; never log the input document.
            app_log::warn(
                "sdk.config",
                format_args!("source={source:?} stage=validate reason={}", e.message),
            );
            let _ = app_log::flush(app_log::FLUSH_TIMEOUT);
        })
    }
    fn parse_toml(text: String) -> Result<Self, Error> {
        if text.len() > someipx_config::MAX_DOCUMENT_BYTES {
            return Err(err(
                ErrorCode::InvalidConfig,
                "configuration exceeds 1 MiB input budget",
            ));
        }
        let value: toml::Value = toml::from_str(&text).map_err(|e: toml::de::Error| {
            let position = e.span().map_or_else(
                || "configuration".into(),
                |span| format!("byte {}", span.start),
            );
            err(
                ErrorCode::InvalidConfig,
                &format!("{position}: {}", someipx_config::safe_parse_reason(&e)),
            )
        })?;
        let mut control_timeout = WAIT;
        let mut workers = WorkerCounts::default();
        let mut logging = None;
        let text = if let Some(sdk) = value.as_table().and_then(|table| table.get("sdk")) {
            let table = sdk
                .as_table()
                .ok_or_else(|| err(ErrorCode::InvalidConfig, "sdk must be a table"))?;
            for key in table.keys() {
                if !matches!(
                    key.as_str(),
                    "control_timeout_ms"
                        | "io_workers"
                        | "control_workers"
                        | "business_workers"
                        | "subscription_workers"
                        | "logging"
                ) {
                    return Err(err(
                        ErrorCode::InvalidConfig,
                        "unknown SDK configuration option",
                    ));
                }
            }
            if let Some(raw_logging) = table.get("logging") {
                let parsed: someipx_config::LoggingConfig = raw_logging
                    .clone()
                    .try_into()
                    .map_err(|e: toml::de::Error| {
                        err(
                            ErrorCode::InvalidConfig,
                            &someipx_config::safe_parse_reason(&e),
                        )
                    })?;
                parsed
                    .validate("<config>")
                    .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
                logging = Some(parsed);
            }
            if let Some(ms) = table.get("control_timeout_ms") {
                let ms = ms.as_integer().filter(|ms| *ms > 0).ok_or_else(|| {
                    err(
                        ErrorCode::InvalidConfig,
                        "control_timeout_ms must be positive",
                    )
                })?;
                control_timeout = Duration::from_millis(ms as u64);
            }
            let parse_worker = |key: &str, default: usize| -> Result<usize, Error> {
                match table.get(key) {
                    None => Ok(default),
                    Some(v) => {
                        let n = v
                            .as_integer()
                            .and_then(|i| usize::try_from(i).ok())
                            .filter(|n| (1..=16).contains(n))
                            .ok_or_else(|| {
                                err(
                                    ErrorCode::InvalidConfig,
                                    &format!("{key} must be an integer within 1..=16"),
                                )
                            })?;
                        Ok(n)
                    }
                }
            };
            workers = WorkerCounts::validate(
                parse_worker("io_workers", workers.io)?,
                parse_worker("control_workers", workers.control)?,
                parse_worker("business_workers", workers.business)?,
                parse_worker("subscription_workers", workers.subscription)?,
            )?;
            without_sdk_preserving_offsets(&text)?
        } else {
            text
        };
        ConfigDocument::parse("<config>", &text)
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, e.to_string()))?;
        Ok(Self {
            text,
            control_timeout,
            workers,
            logging,
            thread_start_hook: None,
        })
    }

    /// Apply optional `[sdk.logging]` settings without overriding explicit
    /// environment variables (`SOMEIPX_LOG` / `SOMEIPX_LOG_RATE_LIMIT`) or an
    /// already-installed external log handler.
    pub(super) fn apply_logging(&self) -> Result<(), Error> {
        let Some(cfg) = &self.logging else {
            return Ok(());
        };
        let has_env_filter = std::env::var(app_log::LOG_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        if !has_env_filter && (cfg.level.is_some() || !cfg.filters.is_empty()) {
            let filter = cfg
                .to_filter_config()
                .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
            app_log::set_filter(filter)
                .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
        }
        let has_env_rate = std::env::var(app_log::LOG_RATE_LIMIT_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        if !has_env_rate && cfg.rate_limit.is_some() {
            let rate = cfg
                .to_rate_limit_config()
                .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
            app_log::set_rate_limit(rate)
                .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
        }
        if let Some(path) = &cfg.file
            && !app_log::has_external_backend()
        {
            let max_bytes = cfg.max_bytes.unwrap_or(app_log::DEFAULT_MAX_FILE_BYTES);
            let keep_files = cfg.keep_files.unwrap_or(app_log::DEFAULT_KEEP_FILES);
            app_log::set_file_sink(Path::new(path), max_bytes, keep_files)
                .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))?;
        }
        Ok(())
    }

    /// Read and validate a TOML configuration file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let text = someipx_config::read_config_file(path)
            .inspect_err(|e| {
                app_log::warn(
                    "sdk.config",
                    format_args!("source={path:?} stage=read io={:?}", e.kind()),
                );
                let _ = app_log::flush(app_log::FLUSH_TIMEOUT);
            })
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, e.to_string()))?;
        Self::parse_source(&path.to_string_lossy(), text).map_err(|error| {
            Error::new(error.code, format!("{}: {}", path.display(), error.message))
        })
    }
    /// Typed construction for test fixtures and dynamic deployment.
    pub fn builder() -> ConfigBuilder {
        ConfigBuilder {
            doc: ConfigDocument {
                schema_version: 1,
                logging: None,
                runtime: None,
                domains: Vec::new(),
                services: Vec::new(),
                remote_services: Vec::new(),
                security_profiles: Vec::new(),
                source: String::new(),
            },
        }
    }
    pub fn with_control_timeout(mut self, timeout: Duration) -> Result<Self, Error> {
        if timeout.is_zero() {
            return Err(err(
                ErrorCode::InvalidConfig,
                "control timeout must be positive",
            ));
        }
        self.control_timeout = timeout;
        Ok(self)
    }
    /// Configure instance-level thread pool sizes (each within 1..=16).
    /// Defaults to 1 I/O + 2 Control + 2–4 Business threads (5–7 total).
    /// The first subscription starts `subscription_workers` (default 2) status callback threads.
    pub fn with_worker_counts(
        mut self,
        io_workers: usize,
        control_workers: usize,
        business_workers: usize,
        subscription_workers: usize,
    ) -> Result<Self, Error> {
        self.workers = WorkerCounts::validate(
            io_workers,
            control_workers,
            business_workers,
            subscription_workers,
        )?;
        Ok(self)
    }
    /// Register an optional hook invoked once on each SDK worker thread at startup
    /// (for scheduling priority, CPU affinity, or thread monitoring).
    pub fn with_thread_start_hook(
        mut self,
        hook: impl Fn(ThreadStartInfo<'_>) + Send + Sync + 'static,
    ) -> Self {
        self.thread_start_hook = Some(Arc::new(hook));
        self
    }
    pub(super) fn into_text(self) -> String {
        self.text
    }
}

/// Typed configuration builder. Uses typed configuration fields; `build` serializes to TOML and runs the full validation pass.
#[derive(Debug, Clone)]
pub struct ConfigBuilder {
    doc: ConfigDocument,
}

impl ConfigBuilder {
    pub fn schema_version(mut self, version: u32) -> Self {
        self.doc.schema_version = version;
        self
    }
    pub fn domain(mut self, domain: someipx_config::Domain) -> Self {
        self.doc.domains.push(domain);
        self
    }
    pub fn service(mut self, service: someipx_config::ProvidedServiceConfig) -> Self {
        self.doc.services.push(service);
        self
    }
    pub fn remote_service(mut self, remote: someipx_config::ConsumedServiceConfig) -> Self {
        self.doc.remote_services.push(remote);
        self
    }
    pub fn security_profile(mut self, profile: someipx_config::SecurityProfile) -> Self {
        self.doc.security_profiles.push(profile);
        self
    }
    pub fn build(self) -> Result<Config, Error> {
        let text = toml::to_string(&self.doc)
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, e.to_string()))?;
        Config::from_toml(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_logging_table_parses_and_strips_cleanly() {
        let with_sdk = r#"
schema_version = 1
[sdk]
control_timeout_ms = 2500
[sdk.logging]
level = "warn"
rate_limit = "protocol=30/250ms,data=off"
[sdk.logging.filters]
"sdk.call" = "debug"
[[domains]]
name = "d"
interface = "lo0"
address = "127.0.0.1"
"#;
        let parsed = Config::from_toml(with_sdk).unwrap();
        let log = parsed.logging.as_ref().unwrap();
        assert_eq!(log.level.as_deref(), Some("warn"));
        assert_eq!(
            log.rate_limit.as_deref(),
            Some("protocol=30/250ms,data=off")
        );
        assert_eq!(
            log.filters.get("sdk.call").map(String::as_str),
            Some("debug")
        );
        // Stripped text must still parse cleanly as a daemon ConfigDocument.
        let doc = ConfigDocument::parse("stripped", &parsed.text).unwrap();
        assert_eq!(doc.domains.len(), 1);

        // Standalone [sdk.logging] without an explicit [sdk] header, with inline filters.
        let standalone = r#"
schema_version = 1
[sdk.logging]
level = "error"
filters = { "sdk.call" = "trace" }
[[domains]]
name = "d2"
interface = "lo0"
address = "127.0.0.1"
"#;
        let parsed2 = Config::from_toml(standalone).unwrap();
        assert_eq!(
            parsed2.logging.as_ref().unwrap().level.as_deref(),
            Some("error")
        );
        assert_eq!(
            parsed2
                .logging
                .as_ref()
                .unwrap()
                .filters
                .get("sdk.call")
                .map(String::as_str),
            Some("trace")
        );
        let doc2 = ConfigDocument::parse("stripped2", &parsed2.text).unwrap();
        assert_eq!(doc2.domains.len(), 1);

        // Dotted keys + inline top-level sdk + reverse-order subtable headers.
        let dotted = r#"
schema_version = 1
sdk.logging.level = "debug"
sdk.logging.filters."sdk.call" = "warn"
[[domains]]
name = "d3"
interface = "lo0"
address = "127.0.0.1"
"#;
        let parsed3 = Config::from_toml(dotted).unwrap();
        assert_eq!(
            parsed3.logging.as_ref().unwrap().level.as_deref(),
            Some("debug")
        );
        assert_eq!(
            ConfigDocument::parse("stripped3", &parsed3.text)
                .unwrap()
                .domains
                .len(),
            1
        );

        let reverse_order = r#"
schema_version = 1
[sdk.logging.filters]
"sdk.call" = "debug"
[sdk.logging]
level = "warn"
[[domains]]
name = "d4"
interface = "lo0"
address = "127.0.0.1"
"#;
        let parsed4 = Config::from_toml(reverse_order).unwrap();
        assert_eq!(
            parsed4.logging.as_ref().unwrap().level.as_deref(),
            Some("warn")
        );
        assert_eq!(
            ConfigDocument::parse("stripped4", &parsed4.text)
                .unwrap()
                .domains
                .len(),
            1
        );

        // Invalid [sdk.logging] is rejected eagerly.
        assert!(Config::from_toml("schema_version = 1\n[sdk.logging]\nlevel = 'bogus'\n").is_err());
        assert!(
            Config::from_toml("schema_version = 1\n[sdk.logging]\nrate_limit = '0/500ms'\n")
                .is_err()
        );
    }
}

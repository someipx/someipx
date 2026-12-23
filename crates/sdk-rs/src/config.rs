//! Application configuration parsing and validation.

use super::{Error, ErrorCode, ThreadStartHook, ThreadStartInfo, WAIT, WorkerCounts, err};
use someipx_config::ConfigDocument;
use someipx_observability::application as app_log;
use std::{path::Path, sync::Arc, time::Duration};

/// Remove only SDK syntax, retaining every original byte offset for daemon errors.
pub(super) fn without_sdk_preserving_offsets(text: &str) -> Result<String, Error> {
    struct SdkSpans {
        key: std::ops::Range<usize>,
        table: toml::Spanned<
            std::collections::BTreeMap<toml::Spanned<String>, toml::Spanned<toml::Value>>,
        >,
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
                                table: map.next_value()?,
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
    let sdk: SdkSpans = toml::from_str(text).map_err(|e| {
        err(
            ErrorCode::InvalidConfig,
            &someipx_config::safe_parse_reason(&e),
        )
    })?;
    let span = sdk.table.span();
    let mut ranges = Vec::new();
    match text.as_bytes()[span.start] {
        b'[' => {
            ranges.push(span);
            ranges.extend(
                sdk.table
                    .get_ref()
                    .iter()
                    .map(|(key, value)| key.span().start..value.span().end),
            );
        }
        b'{' => ranges.push(sdk.key.start..span.end),
        _ => {
            // Dotted SDK assignments have no table header and may be interleaved
            // with unrelated root assignments. Remove each full key separately.
            for (key, value) in sdk.table.get_ref() {
                let start = text[..key.span().start].rfind('\n').map_or(0, |i| i + 1);
                ranges.push(start..value.span().end);
            }
        }
    }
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
    pub(super) thread_start_hook: Option<ThreadStartHook>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("control_timeout", &self.control_timeout)
            .field("workers", &self.workers)
            .field("has_thread_start_hook", &self.thread_start_hook.is_some())
            .finish()
    }
}

impl Config {
    /// Parse and validate TOML configuration text.
    pub fn from_toml(text: impl Into<String>) -> Result<Self, Error> {
        Self::parse_source("<config>", text.into())
    }
    fn init_log() -> Result<(), Error> {
        app_log::init().map_err(|e| {
            err(
                ErrorCode::InvalidConfig,
                &format!("cannot initialize application log: {e}"),
            )
        })
    }
    fn parse_source(source: &str, text: String) -> Result<Self, Error> {
        Self::init_log()?;
        Self::parse_toml(text).inspect_err(|e| {
            // This parser uses sanitized field/byte diagnostics; never log the input document.
            app_log::warn(
                "sdk.config",
                format_args!("source={source:?} stage=validate reason={}", e.message),
            );
            app_log::flush();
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
                ) {
                    return Err(err(
                        ErrorCode::InvalidConfig,
                        "unknown SDK configuration option",
                    ));
                }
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
            thread_start_hook: None,
        })
    }

    /// Read and validate a TOML configuration file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        Self::init_log()?;
        let text = someipx_config::read_config_file(path)
            .inspect_err(|e| {
                app_log::warn(
                    "sdk.config",
                    format_args!("source={path:?} stage=read io={:?}", e.kind()),
                );
                app_log::flush();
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

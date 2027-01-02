//! Configuration documents, logging/runtime settings, errors, and compiled effective state.

use crate::{
    io::{MAX_DOCUMENT_BYTES, safe_parse_reason},
    service::{
        ConsumedServiceConfig, Domain, EffectiveProvidedService, ProvidedServiceConfig,
        SecurityProfile, ServiceContract, ServiceKey, StaticSubscriber,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Process logging configuration embedded in the unified deployment TOML
/// (`[logging]` for `someipxd`; `[sdk.logging]` for applications).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub filters: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_files: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<String>,
}

impl LoggingConfig {
    pub fn validate(&self, source: &str) -> Result<(), ConfigError> {
        let err = |field: &str, reason: String| ConfigError {
            source_name: source.to_owned(),
            field: field.to_owned(),
            reason,
            other: String::new(),
        };
        let mut filter = someipx_observability::FilterConfig::default();
        if let Some(level) = &self.level {
            filter.level = someipx_observability::parse_level_filter(level)
                .map_err(|e| err("logging.level", e.to_string()))?;
        }
        for (target, level) in &self.filters {
            let parsed = someipx_observability::parse_level_filter(level)
                .map_err(|e| err("logging.filters", e.to_string()))?;
            filter.target_levels.insert(target.clone(), parsed);
        }
        filter
            .validate()
            .map_err(|e| err("logging.filters", e.to_string()))?;

        match &self.file {
            Some(path) if path.trim().is_empty() => {
                return Err(err("logging.file", "file path cannot be empty".into()));
            }
            None if self.max_bytes.is_some() || self.keep_files.is_some() => {
                return Err(err(
                    "logging",
                    "max_bytes and keep_files require logging.file".into(),
                ));
            }
            _ => {}
        }
        if let Some(max_bytes) = self.max_bytes
            && max_bytes < someipx_observability::MIN_MAX_FILE_BYTES
        {
            return Err(err(
                "logging.max_bytes",
                format!(
                    "expected at least {} bytes",
                    someipx_observability::MIN_MAX_FILE_BYTES
                ),
            ));
        }
        if let Some(keep_files) = self.keep_files
            && !(1..=someipx_observability::MAX_KEEP_FILES).contains(&keep_files)
        {
            return Err(err(
                "logging.keep_files",
                format!("expected 1..={}", someipx_observability::MAX_KEEP_FILES),
            ));
        }
        if let Some(rate_limit) = &self.rate_limit {
            someipx_observability::RateLimitConfig::parse_spec(rate_limit)
                .map_err(|e| err("logging.rate_limit", e.to_string()))?;
        }
        Ok(())
    }

    pub fn to_filter_config(&self) -> std::io::Result<someipx_observability::FilterConfig> {
        let mut filter = someipx_observability::FilterConfig::default();
        if let Some(level) = &self.level {
            filter.level = someipx_observability::parse_level_filter(level)?;
        }
        for (target, level) in &self.filters {
            filter.target_levels.insert(
                target.clone(),
                someipx_observability::parse_level_filter(level)?,
            );
        }
        filter.validate()?;
        Ok(filter)
    }

    pub fn to_rate_limit_config(&self) -> std::io::Result<someipx_observability::RateLimitConfig> {
        match &self.rate_limit {
            Some(spec) => someipx_observability::RateLimitConfig::parse_spec(spec),
            None => Ok(someipx_observability::RateLimitConfig::default()),
        }
    }
}

pub const DEFAULT_MAX_SESSIONS: usize = 128;
pub const MAX_CONFIGURABLE_SESSIONS: usize = 1024;
pub const DEFAULT_CENTRALIZED_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_CENTRALIZED_MEMORY_BYTES: usize = 64 * 1024;
pub const MAX_CENTRALIZED_MEMORY_BYTES: usize = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_SESSION_MEMORY_BYTES: usize = 8 * 1024 * 1024;
pub const MIN_SESSION_MEMORY_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAX_SESSION_PENDING_CALLS: usize = 4096;
pub const MAX_CONFIGURABLE_SESSION_PENDING_CALLS: usize = 65_536;

/// Deployment-only `[runtime]` admission and anti-noisy-neighbor quotas for `someipxd`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeLimitsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub centralized_memory_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_memory_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_pending_calls: Option<usize>,
}

/// Resolved daemon runtime resource ceilings applied at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRuntimeLimits {
    pub max_sessions: usize,
    pub centralized_memory_bytes: usize,
    pub max_session_memory_bytes: usize,
    pub max_session_pending_calls: usize,
}

impl Default for EffectiveRuntimeLimits {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            centralized_memory_bytes: DEFAULT_CENTRALIZED_MEMORY_BYTES,
            max_session_memory_bytes: DEFAULT_MAX_SESSION_MEMORY_BYTES,
            max_session_pending_calls: DEFAULT_MAX_SESSION_PENDING_CALLS,
        }
    }
}

impl EffectiveRuntimeLimits {
    pub fn validate(&self, source: &str) -> Result<(), ConfigError> {
        let err = |field: &str, reason: String| ConfigError {
            source_name: source.to_owned(),
            field: field.to_owned(),
            reason,
            other: String::new(),
        };
        if !(1..=MAX_CONFIGURABLE_SESSIONS).contains(&self.max_sessions) {
            return Err(err(
                "runtime.max_sessions",
                format!("expected 1..={MAX_CONFIGURABLE_SESSIONS} sessions"),
            ));
        }
        if !(MIN_CENTRALIZED_MEMORY_BYTES..=MAX_CENTRALIZED_MEMORY_BYTES)
            .contains(&self.centralized_memory_bytes)
        {
            return Err(err(
                "runtime.centralized_memory_bytes",
                format!(
                    "expected {MIN_CENTRALIZED_MEMORY_BYTES}..={MAX_CENTRALIZED_MEMORY_BYTES} bytes"
                ),
            ));
        }
        if self.max_session_memory_bytes < MIN_SESSION_MEMORY_BYTES
            || self.max_session_memory_bytes > self.centralized_memory_bytes
        {
            return Err(err(
                "runtime.max_session_memory_bytes",
                format!(
                    "expected {MIN_SESSION_MEMORY_BYTES}..={} bytes (must not exceed centralized_memory_bytes)",
                    self.centralized_memory_bytes
                ),
            ));
        }
        if !(1..=MAX_CONFIGURABLE_SESSION_PENDING_CALLS).contains(&self.max_session_pending_calls) {
            return Err(err(
                "runtime.max_session_pending_calls",
                format!(
                    "expected 1..={MAX_CONFIGURABLE_SESSION_PENDING_CALLS} pending calls per session"
                ),
            ));
        }
        Ok(())
    }
}

impl RuntimeLimitsConfig {
    pub fn resolve(&self, source: &str) -> Result<EffectiveRuntimeLimits, ConfigError> {
        let centralized_memory_bytes = self
            .centralized_memory_bytes
            .unwrap_or(DEFAULT_CENTRALIZED_MEMORY_BYTES);
        let max_session_memory_bytes = self
            .max_session_memory_bytes
            .unwrap_or_else(|| DEFAULT_MAX_SESSION_MEMORY_BYTES.min(centralized_memory_bytes));
        let limits = EffectiveRuntimeLimits {
            max_sessions: self.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS),
            centralized_memory_bytes,
            max_session_memory_bytes,
            max_session_pending_calls: self
                .max_session_pending_calls
                .unwrap_or(DEFAULT_MAX_SESSION_PENDING_CALLS),
        };
        limits.validate(source)?;
        Ok(limits)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logging: Option<LoggingConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeLimitsConfig>,
    #[serde(default)]
    pub domains: Vec<Domain>,
    #[serde(default)]
    pub services: Vec<ProvidedServiceConfig>,
    #[serde(default)]
    pub remote_services: Vec<ConsumedServiceConfig>,
    #[serde(default)]
    pub security_profiles: Vec<SecurityProfile>,
    #[serde(skip)]
    pub source: String,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{source_name}:{field}: {reason}{other}")]
pub struct ConfigError {
    pub source_name: String,
    pub field: String,
    pub reason: String,
    pub other: String,
}

impl ConfigDocument {
    pub fn contracts(&self) -> impl Iterator<Item = &ServiceContract> {
        self.services
            .iter()
            .map(|s| &s.contract)
            .chain(self.remote_services.iter().map(|s| &s.contract))
    }

    pub fn parse(source: impl Into<String>, text: &str) -> Result<Self, ConfigError> {
        let source = source.into();
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(ConfigError {
                source_name: source,
                field: "document".into(),
                reason: "configuration exceeds 1 MiB input budget".into(),
                other: String::new(),
            });
        }
        let mut doc: Self = toml::from_str(text).map_err(|e: toml::de::Error| ConfigError {
            source_name: source.clone(),
            field: e
                .span()
                .map(|s| format!("byte {}", s.start))
                .unwrap_or_default(),
            reason: safe_parse_reason(&e),
            other: String::new(),
        })?;
        doc.source = source;
        Ok(doc)
    }

    pub(crate) fn error(&self, field: impl Into<String>, reason: impl Into<String>) -> ConfigError {
        ConfigError {
            source_name: self.source.clone(),
            field: field.into(),
            reason: reason.into(),
            other: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EffectiveConfig {
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logging: Option<LoggingConfig>,
    pub runtime: EffectiveRuntimeLimits,
    pub domains: BTreeMap<String, Domain>,
    pub services: BTreeMap<ServiceKey, EffectiveProvidedService>,
    pub remote_services: BTreeMap<ServiceKey, ConsumedServiceConfig>,
    pub security_profiles: BTreeMap<String, SecurityProfile>,
    pub sources: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub e2e_clients: BTreeMap<(ServiceKey, u16, u32), String>,
    #[serde(skip)]
    pub deployment_e2e_clients: BTreeMap<(ServiceKey, u16, u32), String>,
    // Current declared rows only. Surviving unrelated commits preserve the
    // generation; removing then recreating a row starts a new relationship.
    #[serde(skip)]
    pub static_subscriber_generations: BTreeMap<ServiceKey, BTreeMap<StaticSubscriber, u64>>,
}

impl EffectiveConfig {
    pub fn remote_contract(&self, key: &ServiceKey) -> Option<&ServiceContract> {
        self.remote_services
            .get(key)
            .map(|s| &s.contract)
            .or_else(|| self.services.get(key).map(|s| &s.contract))
    }
}

/// Stable domain affinity, shared by network actors and IPC application sessions.
pub fn domain_worker(name: &str, workers: usize) -> usize {
    assert!(workers > 0);
    let hash = name.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    hash as usize % workers
}

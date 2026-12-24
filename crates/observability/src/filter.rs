//! Lightweight dynamic level and target-prefix log filter.
use log::{Level, LevelFilter};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    sync::{
        RwLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

pub const MAX_FILTERS: usize = 128;
pub const MAX_TARGET_BYTES: usize = 128;
pub const LOG_ENV: &str = "SOMEIPX_LOG";

const LEVELS: [LevelFilter; 6] = [
    LevelFilter::Off,
    LevelFilter::Error,
    LevelFilter::Warn,
    LevelFilter::Info,
    LevelFilter::Debug,
    LevelFilter::Trace,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterConfig {
    pub level: LevelFilter,
    pub target_levels: BTreeMap<String, LevelFilter>,
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self::with_level(LevelFilter::Info)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FilterSnapshot {
    pub level: String,
    pub filters: BTreeMap<String, String>,
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

impl FilterConfig {
    pub fn with_level(level: LevelFilter) -> Self {
        Self {
            level,
            target_levels: BTreeMap::new(),
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.target_levels.len() > MAX_FILTERS {
            return Err(invalid(format!(
                "at most {MAX_FILTERS} log target filters are allowed"
            )));
        }
        if self
            .target_levels
            .keys()
            .any(|t| t.is_empty() || t.len() > MAX_TARGET_BYTES)
        {
            return Err(invalid(format!(
                "log filter target must be 1..={MAX_TARGET_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Parse a compact spec such as `"warn,network.sd=debug,sdk.call=trace"`.
    pub fn parse_spec(spec: &str) -> io::Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(invalid("log filter specification must not be empty"));
        }
        let mut config = Self::default();
        let mut saw_global = false;
        for part in trimmed.split(',').map(str::trim) {
            if part.is_empty() {
                return Err(invalid("empty entry in log filter specification"));
            }
            if let Some((target, level)) = part.split_once('=') {
                let target = target.trim();
                let level = parse_level_filter(level.trim())?;
                if target.is_empty() || target.len() > MAX_TARGET_BYTES {
                    return Err(invalid(format!(
                        "log filter target must be 1..={MAX_TARGET_BYTES} bytes"
                    )));
                }
                config.target_levels.insert(target.to_owned(), level);
            } else {
                if saw_global {
                    return Err(invalid("duplicate global log level in specification"));
                }
                config.level = parse_level_filter(part)?;
                saw_global = true;
            }
        }
        config.validate()?;
        Ok(config)
    }

    /// Load default filter from `SOMEIPX_LOG`, falling back to `Info` if unset or invalid.
    pub fn from_env() -> Self {
        std::env::var(LOG_ENV)
            .ok()
            .and_then(|spec| Self::parse_spec(&spec).ok())
            .unwrap_or_default()
    }

    pub fn max_level(&self) -> LevelFilter {
        self.target_levels
            .values()
            .copied()
            .fold(self.level, std::cmp::max)
    }

    pub fn matches(&self, level: Level, target: &str) -> bool {
        let effective = self
            .target_levels
            .iter()
            .filter(|(p, _)| {
                target == p.as_str()
                    || target
                        .strip_prefix(p.as_str())
                        .is_some_and(|r| r.starts_with(['.', '/']) || r.starts_with("::"))
            })
            .max_by_key(|(p, _)| p.len())
            .map_or(self.level, |(_, &lvl)| lvl);
        level <= effective
    }

    pub fn snapshot(&self) -> FilterSnapshot {
        FilterSnapshot {
            level: level_filter_name(self.level).to_owned(),
            filters: self
                .target_levels
                .iter()
                .map(|(k, &v)| (k.clone(), level_filter_name(v).to_owned()))
                .collect(),
        }
    }
}

pub fn parse_level_filter(value: &str) -> io::Result<LevelFilter> {
    match value.to_ascii_lowercase().as_str() {
        "off" => Ok(LevelFilter::Off),
        "error" => Ok(LevelFilter::Error),
        "warn" | "warning" => Ok(LevelFilter::Warn),
        "info" => Ok(LevelFilter::Info),
        "debug" => Ok(LevelFilter::Debug),
        "trace" => Ok(LevelFilter::Trace),
        _ => Err(invalid(format!("invalid log level: {value}"))),
    }
}

pub fn level_filter_name(level: LevelFilter) -> &'static str {
    match level {
        LevelFilter::Off => "off",
        LevelFilter::Error => "error",
        LevelFilter::Warn => "warn",
        LevelFilter::Info => "info",
        LevelFilter::Debug => "debug",
        LevelFilter::Trace => "trace",
    }
}

fn encode(level: LevelFilter) -> u8 {
    LEVELS.iter().position(|&l| l == level).unwrap_or(5) as u8
}

fn decode(raw: u8) -> LevelFilter {
    LEVELS
        .get(raw as usize)
        .copied()
        .unwrap_or(LevelFilter::Trace)
}

/// Thread-safe, dynamically updatable filter with lock-free fast path.
pub(crate) struct DynamicFilter {
    max_level: AtomicU8,
    has_targets: AtomicBool,
    rules: RwLock<FilterConfig>,
}

impl DynamicFilter {
    pub(crate) fn new(config: FilterConfig) -> Self {
        Self {
            max_level: AtomicU8::new(encode(config.max_level())),
            has_targets: AtomicBool::new(!config.target_levels.is_empty()),
            rules: RwLock::new(config),
        }
    }

    #[inline]
    pub(crate) fn max_level(&self) -> LevelFilter {
        decode(self.max_level.load(Ordering::Relaxed))
    }

    #[inline]
    pub(crate) fn enabled(&self, level: Level, target: &str) -> bool {
        if level > self.max_level() {
            return false;
        }
        if !self.has_targets.load(Ordering::Acquire) {
            return true;
        }
        self.rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .matches(level, target)
    }

    pub(crate) fn update(&self, config: FilterConfig) -> LevelFilter {
        let max = config.max_level();
        let has_targets = !config.target_levels.is_empty();
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = config;
        self.has_targets.store(has_targets, Ordering::Release);
        self.max_level.store(encode(max), Ordering::Release);
        max
    }

    pub(crate) fn snapshot(&self) -> FilterSnapshot {
        self.rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot()
    }

    pub(crate) fn clone_config(&self) -> FilterConfig {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

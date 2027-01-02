//! Public logging configuration and external log-handler adapters for the SDK.
use super::super::Error;
use super::{ErrorCode, err};
use someipx_observability as app_log;
use std::{path::Path, sync::Arc};

/// Severity level for SDK log filtering and external log handler records.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

/// Sanitized log metadata record delivered to an external SDK log handler.
#[derive(Debug, Clone, Copy)]
pub struct LogRecord<'a> {
    pub level: LogLevel,
    pub wall_unix_ms: u64,
    pub mono_ms: u64,
    pub pid: u32,
    pub thread_id: Option<u64>,
    pub target: &'a str,
    pub thread_name: Option<&'a str>,
    pub message: &'a str,
    pub truncated: bool,
}

fn to_level_filter(level: LogLevel) -> app_log::LevelFilter {
    match level {
        LogLevel::Off => app_log::LevelFilter::Off,
        LogLevel::Error => app_log::LevelFilter::Error,
        LogLevel::Warn => app_log::LevelFilter::Warn,
        LogLevel::Info => app_log::LevelFilter::Info,
        LogLevel::Debug => app_log::LevelFilter::Debug,
        LogLevel::Trace => app_log::LevelFilter::Trace,
    }
}

/// Register a process-wide external log callback (replaces the active sink).
/// No local rotating log file or `someipx-log-sink` thread is created.
pub fn set_log_handler(handler: impl Fn(&LogRecord<'_>) + Send + Sync + 'static) {
    let adapter: app_log::LogHandler = Arc::new(move |record: &app_log::LogRecord<'_>| {
        let level = match record.level {
            app_log::Level::Error => LogLevel::Error,
            app_log::Level::Warn => LogLevel::Warn,
            app_log::Level::Info => LogLevel::Info,
            app_log::Level::Debug => LogLevel::Debug,
            app_log::Level::Trace => LogLevel::Trace,
        };
        handler(&LogRecord {
            level,
            wall_unix_ms: record.wall_unix_ms,
            mono_ms: record.mono_ms,
            pid: record.pid,
            thread_id: record.thread_id,
            target: record.target,
            thread_name: record.thread_name,
            message: record.message,
            truncated: record.truncated,
        });
    });
    app_log::set_external_handler(adapter);
}

/// Clear any installed external log handler or file sink and restore default `stderr` logging.
pub fn clear_log_handler() {
    app_log::clear_external_handler();
}

/// Route SDK log output to an explicit bounded rotating log file.
pub fn set_log_file(path: impl AsRef<Path>, max_bytes: u64, keep_files: u8) -> Result<(), Error> {
    app_log::set_file_sink(path.as_ref(), max_bytes, keep_files)
        .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Update the global SDK log level at runtime (clears per-target overrides).
pub fn set_log_level(level: LogLevel) {
    app_log::set_level(to_level_filter(level));
}

/// Parse and apply a compact SDK log filter specification at runtime
/// (for example `"warn,sdk.call=debug"`).
pub fn set_log_filter(spec: &str) -> Result<(), Error> {
    app_log::set_filter_spec(spec).map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Parse and apply a process-wide log rate-limit specification at runtime
/// (for example `"off"`, `"default"`, `"20/500ms"`, or `"protocol=30/250ms,data=10/1s"`).
pub fn set_log_rate_limit(spec: &str) -> Result<(), Error> {
    app_log::set_rate_limit_spec(spec)
        .map(|_| ())
        .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Forward SDK log records directly to the host process's installed Rust `log` crate facade.
pub fn use_rust_log_facade() -> Result<(), Error> {
    app_log::use_rust_log_facade().map_err(|e| err(ErrorCode::Conflict, &e.to_string()))
}

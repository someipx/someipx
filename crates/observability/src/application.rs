//! Process-wide SDK log destination. Independent of the host's global Rust logger.
//! When an external callback is registered before initialization, no rotating file
//! sink thread (`someipx-log-sink`) is spawned and no local log file is created.
use super::{Config, FilePolicy, LimitedText, Logger, prefix, record::Inline};
use std::{
    cell::Cell,
    fmt::{self, Write as _},
    io,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

/// Sanitized log record delivered to an embedded host's external log handler.
#[derive(Debug, Clone, Copy)]
pub struct ExternalLogRecord<'a> {
    pub level: log::Level,
    pub target: &'a str,
    pub thread_id: Option<u64>,
    pub thread_name: Option<&'a str>,
    pub message: &'a str,
    pub truncated: bool,
}

/// Process-wide external log callback installed before SDK initialization.
pub type ExternalLogHandler = Arc<dyn Fn(&ExternalLogRecord<'_>) + Send + Sync + 'static>;

enum Destination {
    File(Logger),
    External(ExternalLogHandler),
}

static DESTINATION: OnceLock<Destination> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());

thread_local! {
    static IN_EXTERNAL_LOG: Cell<bool> = const { Cell::new(false) };
}

/// Register an external log callback for the process before any SDK configuration
/// parsing or daemon connection. Prevents creating local rotating log files or
/// spawning `someipx-log-sink`.
pub fn set_external_handler(handler: ExternalLogHandler) -> io::Result<()> {
    let _guard = INIT.lock().unwrap_or_else(|e| e.into_inner());
    if DESTINATION.get().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "application log destination already initialized",
        ));
    }
    DESTINATION
        .set(Destination::External(handler))
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "application log destination already initialized",
            )
        })
}

/// Initialize once per host process, before parsing application configuration.
pub fn init() -> io::Result<()> {
    if DESTINATION.get().is_some() {
        return Ok(());
    }
    let _guard = INIT.lock().unwrap_or_else(|e| e.into_inner());
    if DESTINATION.get().is_none() {
        let logger = Logger::new(
            Config::default(),
            Box::new(FilePolicy::load()?.application()?),
        )?;
        let _ = DESTINATION.set(Destination::File(logger));
    }
    Ok(())
}

fn emit_external(
    handler: &ExternalLogHandler,
    level: log::Level,
    target: &str,
    args: fmt::Arguments<'_>,
) {
    if IN_EXTERNAL_LOG.get() {
        return;
    }
    let max_bytes = Config::default().max_text_bytes;
    let mut raw = LimitedText {
        text: String::new(),
        limit: max_bytes,
    };
    let truncated = fmt::write(&mut raw, args).is_err() || target.len() > 128;
    // Maintain PR-052 control-character and newline sanitization for external sinks.
    let mut safe_target = String::new();
    let _ = write!(&mut safe_target, "{}", Inline(prefix(target, 128), true));
    let mut safe_message = String::new();
    let _ = write!(&mut safe_message, "{}", Inline(&raw.text, false));
    let thread_id = super::current_thread_id();
    let current = std::thread::current();
    let thread_name = current.name().map(|name| prefix(name, 64));
    let record = ExternalLogRecord {
        level,
        target: &safe_target,
        thread_id,
        thread_name,
        message: &safe_message,
        truncated,
    };
    let previous = IN_EXTERNAL_LOG.replace(true);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        handler(&record);
    }));
    IN_EXTERNAL_LOG.set(previous);
}

fn emit(level: log::Level, target: &'static str, args: fmt::Arguments<'_>, priority: bool) {
    match DESTINATION.get() {
        Some(Destination::File(file)) if priority => file.emit_priority(level, target, args),
        Some(Destination::File(file)) => file.emit(level, target, args),
        Some(Destination::External(handler)) => emit_external(handler, level, target, args),
        None => {}
    }
}

pub fn info(target: &'static str, args: fmt::Arguments<'_>) {
    emit(log::Level::Info, target, args, false);
}
pub fn warn(target: &'static str, args: fmt::Arguments<'_>) {
    emit(log::Level::Warn, target, args, false);
}
pub fn resource_rejected(args: fmt::Arguments<'_>) {
    emit(
        log::Level::Warn,
        crate::resource::RESOURCE_TARGET,
        args,
        true,
    );
}
pub fn resource_recovered(args: fmt::Arguments<'_>) {
    emit(
        log::Level::Info,
        crate::resource::RESOURCE_TARGET,
        args,
        true,
    );
}
pub const FLUSH_TIMEOUT: Duration = Duration::from_millis(250);
pub fn flush() -> bool {
    match DESTINATION.get() {
        Some(Destination::File(file)) => file.flush(FLUSH_TIMEOUT),
        Some(Destination::External(_)) | None => true,
    }
}

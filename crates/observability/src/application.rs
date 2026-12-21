//! Process-wide SDK file destination. Independent of the host's global Rust logger.
use super::{Config, FilePolicy, Logger};
use std::{
    fmt, io,
    sync::{Mutex, OnceLock},
    time::Duration,
};

static FILE: OnceLock<Logger> = OnceLock::new();
static INIT: Mutex<()> = Mutex::new(());

/// Initialize once per host process, before parsing application configuration.
pub fn init() -> io::Result<()> {
    if FILE.get().is_some() {
        return Ok(());
    }
    let _guard = INIT.lock().unwrap();
    if FILE.get().is_none() {
        let logger = Logger::new(
            Config::default(),
            Box::new(FilePolicy::load()?.application()?),
        )?;
        let _ = FILE.set(logger);
    }
    Ok(())
}

pub fn info(target: &'static str, args: fmt::Arguments<'_>) {
    if let Some(file) = FILE.get() {
        file.emit(log::Level::Info, target, args);
    }
}
pub fn warn(target: &'static str, args: fmt::Arguments<'_>) {
    if let Some(file) = FILE.get() {
        file.emit(log::Level::Warn, target, args);
    }
}
pub fn resource_rejected(args: fmt::Arguments<'_>) {
    if let Some(file) = FILE.get() {
        file.emit_priority(log::Level::Warn, crate::resource::RESOURCE_TARGET, args);
    }
}
pub fn resource_recovered(args: fmt::Arguments<'_>) {
    if let Some(file) = FILE.get() {
        file.emit_priority(log::Level::Info, crate::resource::RESOURCE_TARGET, args);
    }
}
pub const FLUSH_TIMEOUT: Duration = Duration::from_millis(250);
pub fn flush() -> bool {
    FILE.get().is_none_or(|file| file.flush(FLUSH_TIMEOUT))
}

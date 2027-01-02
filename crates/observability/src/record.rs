//! Dual-timestamp record formatting, UTF-8 truncation, and single-line sanitization.
use crate::filter::MAX_TARGET_BYTES;
use jiff::{Timestamp, tz::TimeZone};
use std::{
    fmt::{self, Write as _},
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

/// Sanitized log metadata record delivered to external log handlers.
#[derive(Debug, Clone, Copy)]
pub struct LogRecord<'a> {
    pub level: log::Level,
    pub wall_unix_ms: u64,
    pub mono_ms: u64,
    pub pid: u32,
    pub thread_id: Option<u64>,
    pub target: &'a str,
    pub thread_name: Option<&'a str>,
    pub message: &'a str,
    pub truncated: bool,
}

/// Truncate at a UTF-8 boundary without ever allocating a full formatted record.
pub(crate) fn prefix(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

struct LimitedText {
    text: String,
    limit: usize,
}

impl fmt::Write for LimitedText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let part = prefix(s, self.limit - self.text.len());
        self.text.push_str(part);
        if part.len() == s.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

fn format_bounded<'a>(
    target: &'a str,
    args: fmt::Arguments<'_>,
    limit: usize,
) -> (String, &'a str, bool) {
    let mut out = LimitedText {
        text: String::new(),
        limit,
    };
    let truncated = fmt::write(&mut out, args).is_err() || target.len() > MAX_TARGET_BYTES;
    (out.text, prefix(target, MAX_TARGET_BYTES), truncated)
}

/// Build a sanitized `LogRecord` once and hand it to `f` (used by external callbacks
/// and the Rust `log` facade bridge).
pub(crate) fn with_sanitized(
    level: log::Level,
    target: &str,
    args: fmt::Arguments<'_>,
    limit: usize,
    f: impl FnOnce(&LogRecord<'_>),
) {
    let (raw_text, clamped_target, truncated) = format_bounded(target, args, limit);
    let mut safe_target = String::with_capacity(clamped_target.len());
    let _ = write!(&mut safe_target, "{}", Inline(clamped_target, true));
    let mut safe_message = String::with_capacity(raw_text.len());
    let _ = write!(&mut safe_message, "{}", Inline(&raw_text, false));
    let current = std::thread::current();
    let record = LogRecord {
        level,
        wall_unix_ms: wall_unix_ms(),
        mono_ms: monotonic_ms(),
        pid: std::process::id(),
        thread_id: current_thread_id(),
        target: &safe_target,
        thread_name: current.name().map(|name| prefix(name, 64)),
        message: &safe_message,
        truncated,
    };
    f(&record);
}

pub(crate) struct LineFormat {
    zone: TimeZone,
}

struct LimitedInlineWriter<'a> {
    out: &'a mut Vec<u8>,
    raw_len: usize,
    limit: usize,
}

impl fmt::Write for LimitedInlineWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let part = prefix(s, self.limit - self.raw_len);
        self.raw_len += part.len();
        write_inline_bytes(self.out, part, false);
        if part.len() == s.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

impl LineFormat {
    pub(crate) fn new() -> Self {
        Self {
            zone: TimeZone::system(),
        }
    }

    fn write_header(
        &self,
        out: &mut impl Write,
        level: log::Level,
        target: &str,
    ) -> io::Result<()> {
        let now = Timestamp::now().to_zoned(self.zone.clone());
        write!(
            out,
            "{} {level} pid={} tid=",
            now.strftime("%Y-%m-%d %H:%M:%S%.3f%:z"),
            std::process::id()
        )?;
        match current_thread_id() {
            Some(tid) => write!(out, "{tid}")?,
            None => out.write_all(b"-")?,
        }
        write!(out, " {} mono_ms={}", Inline(target, true), monotonic_ms())?;
        if let Some(name) = std::thread::current().name() {
            write!(out, " thread={}", Inline(prefix(name, 64), true))?;
        }
        Ok(())
    }

    /// Format a bounded, sanitized single log line directly into one pre-sized
    /// buffer; returns `(bytes, truncated)`.
    pub(crate) fn format_args(
        &self,
        level: log::Level,
        target: &str,
        args: fmt::Arguments<'_>,
        limit: usize,
    ) -> io::Result<(Vec<u8>, bool)> {
        let target_truncated = target.len() > MAX_TARGET_BYTES;
        let clamped_target = prefix(target, MAX_TARGET_BYTES);
        let mut line = Vec::with_capacity(256);
        self.write_header(&mut line, level, clamped_target)?;
        let sep_pos = line.len();
        if target_truncated {
            line.extend_from_slice(b" truncated=true");
        }
        line.extend_from_slice(b" - ");
        let mut writer = LimitedInlineWriter {
            out: &mut line,
            raw_len: 0,
            limit,
        };
        let msg_truncated = fmt::write(&mut writer, args).is_err();
        if msg_truncated && !target_truncated {
            line.splice(sep_pos..sep_pos, *b" truncated=true");
        }
        line.push(b'\n');
        Ok((line, target_truncated || msg_truncated))
    }

    pub(crate) fn write(
        &self,
        out: &mut impl Write,
        level: log::Level,
        target: &str,
        text: &str,
        truncated: bool,
    ) -> io::Result<()> {
        self.write_header(out, level, target)?;
        if truncated {
            out.write_all(b" truncated=true")?;
        }
        writeln!(out, " - {}", Inline(text, false))
    }
}

/// Current wall-clock Unix timestamp in milliseconds.
pub fn wall_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

/// Node-wide monotonic timestamp in milliseconds for cross-process correlation.
pub fn monotonic_ms() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        clock_ms(libc::CLOCK_BOOTTIME)
    }
    #[cfg(any(target_vendor = "apple", target_os = "nto"))]
    {
        clock_ms(libc::CLOCK_MONOTONIC)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "nto"
    )))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_millis() as u64
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "nto"
))]
fn clock_ms(clock_id: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(clock_id, &mut ts) } == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000)
            .saturating_add((ts.tv_nsec as u64) / 1_000_000)
    } else {
        0
    }
}

fn write_inline_bytes(out: &mut Vec<u8>, s: &str, escape_whitespace: bool) {
    let mut start = 0;
    for (at, ch) in s.char_indices() {
        if ch.is_control()
            || matches!(ch, '\u{2028}' | '\u{2029}')
            || (escape_whitespace && ch.is_whitespace())
        {
            out.extend_from_slice(&s.as_bytes()[start..at]);
            match ch {
                ' ' => out.extend_from_slice(b"\\x20"),
                '\u{2028}' | '\u{2029}' => {
                    let _ = write!(out, "{}", ch.escape_unicode());
                }
                _ => {
                    let _ = write!(out, "{}", ch.escape_debug());
                }
            }
            start = at + ch.len_utf8();
        }
    }
    out.extend_from_slice(&s.as_bytes()[start..]);
}

// Never let a user-supplied name or event create a second line or a terminal escape.
struct Inline<'a>(&'a str, bool);
impl fmt::Display for Inline<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut start = 0;
        for (at, ch) in self.0.char_indices() {
            if ch.is_control()
                || matches!(ch, '\u{2028}' | '\u{2029}')
                || (self.1 && ch.is_whitespace())
            {
                f.write_str(&self.0[start..at])?;
                match ch {
                    ' ' => f.write_str("\\x20")?,
                    '\u{2028}' | '\u{2029}' => write!(f, "{}", ch.escape_unicode())?,
                    _ => write!(f, "{}", ch.escape_debug())?,
                }
                start = at + ch.len_utf8();
            }
        }
        f.write_str(&self.0[start..])
    }
}

/// OS thread number matching debugger output (unlike Rust `ThreadId` or `pthread_t`).
/// Cached per thread to avoid issuing `SYS_gettid` / `pthread_threadid_np` per log line.
pub fn current_thread_id() -> Option<u64> {
    thread_local! {
        static TID: Option<u64> = fetch_thread_id();
    }
    TID.try_with(|&tid| tid)
        .unwrap_or_else(|_| fetch_thread_id())
}

fn fetch_thread_id() -> Option<u64> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        u64::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).ok()
    }
    #[cfg(target_vendor = "apple")]
    {
        let mut tid = 0;
        (unsafe { libc::pthread_threadid_np(libc::pthread_self(), &mut tid) } == 0).then_some(tid)
    }
    #[cfg(target_os = "nto")]
    {
        u64::try_from(unsafe { libc::gettid() }).ok()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "nto"
    )))]
    {
        None
    }
}

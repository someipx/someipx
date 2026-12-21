use jiff::{Timestamp, tz::TimeZone};
use std::{
    fmt,
    io::{self, Write},
    time::Instant,
};

pub(crate) struct LineFormat {
    started: Instant,
    zone: TimeZone,
}

impl LineFormat {
    pub(crate) fn new() -> Self {
        Self {
            started: Instant::now(),
            zone: TimeZone::system(),
        }
    }

    pub(crate) fn write(
        &self,
        out: &mut impl Write,
        level: log::Level,
        target: &str,
        text: &str,
        truncated: bool,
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
        write!(
            out,
            " {} elapsed_ms={}",
            Inline(target, true),
            self.started.elapsed().as_millis()
        )?;
        if let Some(name) = std::thread::current().name() {
            write!(out, " thread={}", Inline(crate::prefix(name, 64), true))?;
        }
        if truncated {
            out.write_all(b" truncated=true")?;
        }
        writeln!(out, " - {}", Inline(text, false))
    }
}

// Never let a user-supplied name or event create a second line or a terminal escape.
// Header values are single tokens; spaces in the event itself remain plain spaces.
pub(crate) struct Inline<'a>(pub(crate) &'a str, pub(crate) bool);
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

// A Rust ThreadId or pthread_t is not the thread number displayed by a debugger.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn current_thread_id() -> Option<u64> {
    // gettid takes no arguments; using the syscall avoids a minimum glibc version.
    u64::try_from(unsafe { libc::syscall(libc::SYS_gettid) }).ok()
}

#[cfg(target_vendor = "apple")]
pub fn current_thread_id() -> Option<u64> {
    let mut tid = 0;
    // pthread_self is the calling thread; the output lives through the call.
    let status = unsafe { libc::pthread_threadid_np(libc::pthread_self(), &mut tid) };
    (status == 0).then_some(tid)
}

#[cfg(target_os = "nto")]
pub fn current_thread_id() -> Option<u64> {
    u64::try_from(unsafe { libc::gettid() }).ok()
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "nto"
)))]
pub fn current_thread_id() -> Option<u64> {
    None
}

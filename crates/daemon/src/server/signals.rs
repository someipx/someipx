//! SIGHUP self-pipe signal handler and systemd watchdog interval resolution.

use std::{
    io,
    sync::atomic::{AtomicI32, Ordering},
};

/// Minimum interval between `sd_notify("WATCHDOG=1")` checks/datagrams.
pub(super) const MIN_WATCHDOG_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

pub(super) fn resolve_watchdog_interval(
    explicit: Option<std::time::Duration>,
    notify_systemd: bool,
) -> Option<std::time::Duration> {
    if !notify_systemd {
        return None;
    }
    if let Some(interval) = explicit {
        return Some(interval.max(MIN_WATCHDOG_INTERVAL));
    }
    if let Some(pid_raw) = std::env::var_os("WATCHDOG_PID") {
        let pid_ok = pid_raw
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|pid| pid == std::process::id());
        if !pid_ok {
            return None;
        }
    }
    let usec = std::env::var_os("WATCHDOG_USEC")
        .and_then(|v| v.to_str().and_then(|s| s.parse::<u64>().ok()))
        .filter(|&v| v > 0)?;
    Some(std::time::Duration::from_micros(usec / 2).max(MIN_WATCHDOG_INTERVAL))
}

static SIGHUP_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(target_os = "android")]
    unsafe {
        libc::__errno()
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe {
        libc::__error()
    }
    #[cfg(target_os = "nto")]
    unsafe {
        libc::__get_errno_ptr()
    }
}

extern "C" fn handle_sighup(_: libc::c_int) {
    let fd = SIGHUP_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        // Save and restore thread-local errno so interrupting a syscall never corrupts it.
        let saved = unsafe { *errno_ptr() };
        let byte = 1u8;
        // Async-signal-safe non-blocking write to self-pipe.
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
            *errno_ptr() = saved;
        }
    }
}

pub(super) struct SighupPipe {
    pub(super) read: std::os::unix::net::UnixStream,
    _write: std::os::unix::net::UnixStream,
}

impl SighupPipe {
    pub(super) fn install() -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        SIGHUP_WRITE_FD.store(write.as_raw_fd(), Ordering::SeqCst);
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_sighup as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) != 0 {
                SIGHUP_WRITE_FD.store(-1, Ordering::SeqCst);
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self {
            read,
            _write: write,
        })
    }
}

impl Drop for SighupPipe {
    fn drop(&mut self) {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut());
        }
        SIGHUP_WRITE_FD.store(-1, Ordering::SeqCst);
    }
}

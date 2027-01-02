//! Embeddable daemon host (`DaemonBuilder` / `DaemonHandle`) and native
//! `NOTIFY_SOCKET` (`sd_notify`) readiness reporting.
//!
//! Both the standalone `someipxd` CLI binary and in-process upper-platform hosts
//! (such as an AUTOSAR AP communication manager injecting a custom `Authorizer`)
//! run through this single canonical lifecycle implementation.

mod lifecycle;
mod signals;

use signals::MIN_WATCHDOG_INTERVAL;
#[cfg(test)]
use signals::resolve_watchdog_interval;
use std::{
    collections::BTreeSet,
    io,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Generate a nonzero 64-bit boot identifier from the OS CSPRNG.
pub fn generate_boot_id() -> io::Result<u64> {
    let mut bytes = [0u8; 8];
    loop {
        getrandom::fill(&mut bytes)
            .map_err(|e| io::Error::other(format!("boot id CSPRNG failed: {e}")))?;
        let boot = u64::from_ne_bytes(bytes);
        if boot != 0 {
            return Ok(boot);
        }
    }
}

/// Parse an octal Unix socket mode in `0600..=0777` preserving owner read/write.
pub fn parse_socket_mode(value: &str) -> io::Result<u32> {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket mode must be 1..4 octal digits (0600..0777)",
        ));
    }
    let mode = u32::from_str_radix(value, 8)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket mode"))?;
    if !(0o600..=0o777).contains(&mode) || (mode & 0o600) != 0o600 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket mode must be in 0600..0777 and preserve owner read/write",
        ));
    }
    Ok(mode)
}

/// Resolve a numeric GID or Unix group name via thread-safe `getgrnam_r`.
pub fn resolve_socket_group(value: &str) -> io::Result<libc::gid_t> {
    if value.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "socket group must not be empty",
        ));
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<libc::gid_t>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid numeric socket group")
        });
    }
    let name = std::ffi::CString::new(value)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket group name"))?;
    let initial = {
        let hinted = unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) };
        if hinted > 0 {
            (hinted as usize).clamp(1024, 65536)
        } else {
            1024
        }
    };
    let mut buffer = vec![0u8; initial];
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: `getgrnam_r` is thread-safe and writes into `group` and `buffer`.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut group,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("socket group not found: {value}"),
                ));
            }
            return Ok(group.gr_gid);
        }
        if rc == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize((buffer.len() * 2).min(1024 * 1024), 0);
            continue;
        }
        return Err(io::Error::from_raw_os_error(rc));
    }
}

pub(crate) fn is_accept_backoff_error(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// Send a `sd_notify`-compatible datagram (`READY=1`, `STOPPING=1`, `STATUS=...`)
/// to the socket named by `target` (filesystem path, or `@name` Linux abstract
/// socket). Returns `Ok(false)` when `target` is empty or unsupported.
pub fn send_sd_notify(target: &std::ffi::OsStr, state: &str) -> io::Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let raw = target.as_bytes();
    if raw.is_empty() {
        return Ok(false);
    }
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    if raw[0] == b'/' {
        socket.send_to(state.as_bytes(), Path::new(target))?;
        return Ok(true);
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if raw[0] == b'@' && raw.len() > 1 {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(&raw[1..])?;
        socket.send_to_addr(state.as_bytes(), &addr)?;
        return Ok(true);
    }
    Ok(false)
}

/// Send a `sd_notify`-compatible state update to the process `NOTIFY_SOCKET`
/// environment variable, if configured.
pub fn sd_notify(state: &str) -> io::Result<bool> {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    send_sd_notify(&target, state)
}

/// Metadata delivered once the daemon has bound its IPC sockets, prepared initial
/// endpoints, and started its reactor pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonReadyInfo {
    pub boot: u64,
    pub socket_path: PathBuf,
    pub admin_socket_path: Option<PathBuf>,
    pub workers: usize,
}

/// Callback invoked synchronously when the daemon is ready to accept connections.
pub type ReadyHook = Box<dyn FnOnce(DaemonReadyInfo) + Send>;

/// Builder for running `someipxd` standalone or embedded inside an upper-layer
/// platform process (for example an AUTOSAR AP communication manager).
pub struct DaemonBuilder {
    pub(super) socket_path: PathBuf,
    pub(super) socket_mode: u32,
    pub(super) socket_group: Option<libc::gid_t>,
    pub(super) admin_socket_path: Option<PathBuf>,
    pub(super) admin_uids: BTreeSet<u32>,
    pub(super) config_files: Vec<PathBuf>,
    pub(super) config_documents: Vec<someipx_config::AttachedDocument>,
    pub(super) allow_unconfigured: bool,
    pub(super) lock_platform_config: bool,
    pub(super) workers: Option<usize>,
    pub(super) authorizer: Option<Box<dyn someipx_runtime::Authorizer>>,
    pub(super) install_signal_handlers: bool,
    pub(super) configure_logging: bool,
    pub(super) notify_systemd: bool,
    pub(super) notify_socket_override: Option<std::ffi::OsString>,
    pub(super) watchdog_interval: Option<std::time::Duration>,
    pub(super) runtime_limits: Option<someipx_config::EffectiveRuntimeLimits>,
    pub(super) on_ready: Option<ReadyHook>,
}

impl Default for DaemonBuilder {
    fn default() -> Self {
        Self::new()
    }
}

pub(super) type SpawnReadySender =
    std::sync::mpsc::SyncSender<io::Result<(DaemonReadyInfo, Arc<someipx_runtime::Runtime>)>>;

impl DaemonBuilder {
    pub fn new() -> Self {
        Self {
            socket_path: PathBuf::from("/tmp/someipxd.sock"),
            socket_mode: 0o600,
            socket_group: None,
            admin_socket_path: None,
            admin_uids: BTreeSet::new(),
            config_files: Vec::new(),
            config_documents: Vec::new(),
            allow_unconfigured: false,
            lock_platform_config: false,
            workers: None,
            authorizer: None,
            install_signal_handlers: false,
            configure_logging: false,
            notify_systemd: false,
            notify_socket_override: None,
            watchdog_interval: None,
            runtime_limits: None,
            on_ready: None,
        }
    }

    pub fn socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.socket_path = path.into();
        self
    }

    pub fn socket_mode(mut self, mode: u32) -> Self {
        self.socket_mode = mode;
        self
    }

    pub fn socket_group(mut self, gid: Option<libc::gid_t>) -> Self {
        self.socket_group = gid;
        self
    }

    pub fn admin_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.admin_socket_path = Some(path.into());
        self
    }

    pub fn admin_uid(mut self, uid: u32) -> Self {
        self.admin_uids.insert(uid);
        self
    }

    pub fn admin_uids(mut self, uids: impl IntoIterator<Item = u32>) -> Self {
        self.admin_uids.extend(uids);
        self
    }

    pub fn config_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_files.push(path.into());
        self
    }

    pub fn config_document(mut self, document: someipx_config::AttachedDocument) -> Self {
        self.config_documents.push(document);
        self
    }

    pub fn allow_unconfigured(mut self, allow: bool) -> Self {
        self.allow_unconfigured = allow;
        self
    }

    pub fn lock_platform_config(mut self, lock: bool) -> Self {
        self.lock_platform_config = lock;
        self
    }

    pub fn workers(mut self, workers: usize) -> Self {
        self.workers = Some(workers);
        self
    }

    /// Install a synchronous embedding authorization policy (for example a bridge
    /// to an external IAM PDP) before the IPC accept loop opens.
    pub fn authorizer(mut self, authorizer: Box<dyn someipx_runtime::Authorizer>) -> Self {
        self.authorizer = Some(authorizer);
        self
    }

    /// Install process-wide `SIGINT`/`SIGTERM` and `SIGHUP` handlers. Disabled by
    /// default so embedded hosts keep full control over process signals.
    pub fn install_signal_handlers(mut self, install: bool) -> Self {
        self.install_signal_handlers = install;
        self
    }

    /// Initialize `someipx_observability` from startup `[logging]` / env settings.
    /// Disabled by default for embedded hosts that configure their own log sink.
    pub fn configure_logging(mut self, configure: bool) -> Self {
        self.configure_logging = configure;
        self
    }

    /// Send `READY=1` / `STOPPING=1` datagrams to `NOTIFY_SOCKET` (`sd_notify`).
    pub fn notify_systemd(mut self, notify: bool) -> Self {
        self.notify_systemd = notify;
        self
    }

    /// Explicit `sd_notify` destination socket path, overriding `NOTIFY_SOCKET`.
    pub fn notify_socket(mut self, path: impl Into<std::ffi::OsString>) -> Self {
        self.notify_socket_override = Some(path.into());
        self.notify_systemd = true;
        self
    }

    /// Explicitly configure the `sd_notify("WATCHDOG=1")` check/feed interval
    /// (clamped to a minimum of 10 ms), overriding `WATCHDOG_USEC` / `WATCHDOG_PID`.
    pub fn watchdog_interval(mut self, interval: std::time::Duration) -> Self {
        self.watchdog_interval = Some(interval.max(MIN_WATCHDOG_INTERVAL));
        self
    }

    /// Explicitly configure daemon runtime admission and per-session isolation
    /// ceilings, overriding any `[runtime]` table in startup deployment files.
    pub fn runtime_limits(mut self, limits: someipx_config::EffectiveRuntimeLimits) -> Self {
        self.runtime_limits = Some(limits);
        self
    }

    /// Register a callback invoked once the daemon is ready to accept connections.
    pub fn on_ready(mut self, hook: impl FnOnce(DaemonReadyInfo) + Send + 'static) -> Self {
        self.on_ready = Some(Box::new(hook));
        self
    }

    pub(super) fn emit_notify(&self, state: &str) {
        if !self.notify_systemd {
            return;
        }
        let outcome = if let Some(target) = &self.notify_socket_override {
            send_sd_notify(target, state)
        } else {
            sd_notify(state)
        };
        if let Err(error) = outcome {
            static NOTIFY_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = NOTIFY_RATE.check() {
                log::warn!(
                    target: "runtime.lifecycle",
                    "sd_notify failed state={} error={error}{}",
                    state.lines().next().unwrap_or(""),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }

    /// Run the daemon on the calling thread until `shutdown` transitions to `true`
    /// (or a termination signal arrives when `install_signal_handlers(true)`).
    pub fn run_with_shutdown(self, shutdown: tokio::sync::watch::Receiver<bool>) -> io::Result<()> {
        self.run_inner(shutdown, None)
    }

    /// Spawn the daemon on a dedicated OS thread and block until it is ready to
    /// accept IPC connections (or return the startup error immediately).
    pub fn spawn(self) -> io::Result<DaemonHandle> {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<
            io::Result<(DaemonReadyInfo, Arc<someipx_runtime::Runtime>)>,
        >(1);
        let join = std::thread::Builder::new()
            .name("someipxd-host".into())
            .spawn(move || {
                let notify_tx = ready_tx.clone();
                let res = self.run_inner(stop_rx, Some(notify_tx));
                if let Err(ref err) = res {
                    let _ = ready_tx.try_send(Err(io::Error::new(err.kind(), err.to_string())));
                }
                res
            })?;
        match ready_rx.recv() {
            Ok(Ok((info, runtime))) => Ok(DaemonHandle {
                info,
                runtime,
                stop: Some(stop_tx),
                join: Some(join),
            }),
            Ok(Err(err)) => {
                let _ = join.join();
                Err(err)
            }
            Err(_) => {
                let joined = join
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("daemon host thread panicked")));
                Err(joined.err().unwrap_or_else(|| {
                    io::Error::other("daemon exited before reporting readiness")
                }))
            }
        }
    }
}

/// Handle to a background daemon started via `DaemonBuilder::spawn`.
pub struct DaemonHandle {
    info: DaemonReadyInfo,
    runtime: Arc<someipx_runtime::Runtime>,
    stop: Option<tokio::sync::watch::Sender<bool>>,
    join: Option<std::thread::JoinHandle<io::Result<()>>>,
}

impl DaemonHandle {
    pub fn info(&self) -> &DaemonReadyInfo {
        &self.info
    }

    pub fn runtime(&self) -> &Arc<someipx_runtime::Runtime> {
        &self.runtime
    }

    /// Returns whether the daemon core is healthy (`!stopping && CoreHealth::ready()`).
    pub fn core_ready(&self) -> bool {
        self.runtime.core_ready()
    }

    /// Trigger graceful shutdown, wait for workers and socket cleanup, and
    /// return the daemon's exit status.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop_and_join()
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(true);
        }
        if let Some(join) = self.join.take() {
            join.join()
                .unwrap_or_else(|_| Err(io::Error::other("daemon host thread panicked")))
        } else {
            Ok(())
        }
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
    }
}

#[cfg(test)]
#[path = "../internal_tests/server_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "../internal_tests/lifecycle_closure_tests/mod.rs"]
mod lifecycle_closure_tests;

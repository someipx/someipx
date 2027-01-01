//! Embeddable daemon host (`DaemonBuilder` / `DaemonHandle`) and native
//! `NOTIFY_SOCKET` (`sd_notify`) readiness reporting.
//!
//! Both the standalone `someipxd` CLI binary and in-process upper-platform hosts
//! (such as an AUTOSAR AP communication manager injecting a custom `Authorizer`)
//! run through this single canonical lifecycle implementation.
use crate::{
    BoundSocketPath, Configuration, DaemonContext, execution, ipc_session, report_config_error,
};
use someipx_runtime::limits::*;
use std::{
    collections::BTreeSet,
    io,
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI32, Ordering},
    },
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

/// Minimum interval between `sd_notify("WATCHDOG=1")` checks/datagrams.
const MIN_WATCHDOG_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);

fn resolve_watchdog_interval(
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

/// Send a `sd_notify`-compatible state update to the process `NOTIFY_SOCKET`
/// environment variable, if configured.
pub fn sd_notify(state: &str) -> io::Result<bool> {
    let Some(target) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(false);
    };
    send_sd_notify(&target, state)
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

struct SighupPipe {
    read: std::os::unix::net::UnixStream,
    _write: std::os::unix::net::UnixStream,
}

impl SighupPipe {
    fn install() -> io::Result<Self> {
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
    socket_path: PathBuf,
    socket_mode: u32,
    socket_group: Option<libc::gid_t>,
    admin_socket_path: Option<PathBuf>,
    admin_uids: BTreeSet<u32>,
    config_files: Vec<PathBuf>,
    config_documents: Vec<someipx_config::AttachedDocument>,
    allow_unconfigured: bool,
    lock_platform_config: bool,
    workers: Option<usize>,
    authorizer: Option<Box<dyn someipx_runtime::Authorizer>>,
    install_signal_handlers: bool,
    configure_logging: bool,
    notify_systemd: bool,
    notify_socket_override: Option<std::ffi::OsString>,
    watchdog_interval: Option<std::time::Duration>,
    runtime_limits: Option<someipx_config::EffectiveRuntimeLimits>,
    on_ready: Option<ReadyHook>,
}

impl Default for DaemonBuilder {
    fn default() -> Self {
        Self::new()
    }
}

type SpawnReadySender =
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

    fn emit_notify(&self, state: &str) {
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

    fn run_inner(
        mut self,
        mut external_stop: tokio::sync::watch::Receiver<bool>,
        spawn_ready: Option<SpawnReadySender>,
    ) -> io::Result<()> {
        use someipx_observability as logging;
        if !(0o600..=0o777).contains(&self.socket_mode) || (self.socket_mode & 0o600) != 0o600 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "socket mode must be in 0600..0777 and preserve owner read/write",
            ));
        }
        let total_docs = self.config_files.len() + self.config_documents.len();
        if total_docs > someipx_config::MAX_OWNER_DOCUMENTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "at most {} startup configuration documents are allowed",
                    someipx_config::MAX_OWNER_DOCUMENTS
                ),
            ));
        }
        let worker_count = self.workers.unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1)
                .min(DEFAULT_REACTORS)
        });
        if !(1..=MAX_REACTORS).contains(&worker_count) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "workers must be 1..16",
            ));
        }
        if self.admin_socket_path.as_ref() == Some(&self.socket_path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--admin-socket must differ from --socket",
            ));
        }
        if self.configure_logging {
            // Bind the log facade immediately on default stderr so early --config
            // read/parse errors are reported before the configured async sink opens.
            logging::install_log_facade()?;
        }
        let mut admin_uids = std::mem::take(&mut self.admin_uids);
        if admin_uids.is_empty() {
            admin_uids.insert(unsafe { libc::geteuid() });
        }
        let boot = generate_boot_id()?;
        let mut initial = someipx_config::ConfigStore::new();
        let mut startup_docs = std::mem::take(&mut self.config_documents);
        for file_path in &self.config_files {
            let source = file_path.to_string_lossy();
            let text = someipx_config::read_config_file(file_path).inspect_err(|e| {
                log::warn!(target: "runtime.config", "configuration rejected source={source} stage=read reason={e}");
            })?;
            startup_docs.push(
                someipx_config::AttachedDocument::parse(source.as_ref(), &text)
                    .map_err(report_config_error)
                    .map_err(io::Error::other)?,
            );
        }
        if !startup_docs.is_empty() {
            initial
                .attach(someipx_config::ConfigOwner::Deployment, startup_docs)
                .map_err(report_config_error)
                .map_err(io::Error::other)?;
        }
        let runtime_limits = match self.runtime_limits {
            Some(limits) => {
                limits
                    .validate("DaemonBuilder::runtime_limits")
                    .map_err(report_config_error)
                    .map_err(io::Error::other)?;
                limits
            }
            None => initial.effective().runtime,
        };
        let runtime = Arc::new(someipx_runtime::Runtime::with_config(
            boot,
            someipx_runtime::RuntimeConfig {
                worker_count,
                max_sessions: runtime_limits.max_sessions,
                calls_quota_bytes: runtime_limits.centralized_memory_bytes,
                max_session_memory_bytes: runtime_limits.max_session_memory_bytes,
                max_session_pending_calls: runtime_limits.max_session_pending_calls,
                ..someipx_runtime::RuntimeConfig::default()
            },
        ));
        if let Some(authorizer) = self.authorizer.take() {
            runtime.set_authorizer(authorizer);
        }
        let daemon = DaemonContext::new(Arc::clone(&runtime));
        let file_logging = initial.effective().logging.clone();
        let has_env_filter = std::env::var(logging::LOG_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let startup_log_filter = if has_env_filter {
            logging::FilterConfig::from_env()
        } else if let Some(cfg) = &file_logging {
            cfg.to_filter_config()?
        } else {
            logging::FilterConfig::default()
        };
        let has_env_rate = std::env::var(logging::LOG_RATE_LIMIT_ENV)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());
        let startup_rate_limit = if has_env_rate {
            logging::RateLimitConfig::from_env()
        } else if let Some(cfg) = &file_logging {
            cfg.to_rate_limit_config()?
        } else {
            logging::RateLimitConfig::default()
        };
        if self.configure_logging {
            logging::set_rate_limit(startup_rate_limit)?;
            let sink: Box<dyn logging::Sink> =
                if let Some(path) = file_logging.as_ref().and_then(|c| c.file.as_deref()) {
                    let max_bytes = file_logging
                        .as_ref()
                        .and_then(|c| c.max_bytes)
                        .unwrap_or(logging::DEFAULT_MAX_FILE_BYTES);
                    let keep_files = file_logging
                        .as_ref()
                        .and_then(|c| c.keep_files)
                        .unwrap_or(logging::DEFAULT_KEEP_FILES);
                    Box::new(logging::FileSink::open(
                        Path::new(path),
                        max_bytes,
                        keep_files,
                    )?)
                } else {
                    Box::new(logging::ConsoleSink)
                };
            let log_config = logging::Config {
                filter: startup_log_filter.clone(),
                ..logging::Config::default()
            };
            logging::set_async_logger(logging::Logger::new(log_config, sink)?);
        }
        if !initial.effective().domains.is_empty()
            || !initial.effective().services.is_empty()
            || !initial.effective().remote_services.is_empty()
            || !initial.effective().security_profiles.is_empty()
        {
            if let Err(error) = daemon.endpoints().prepare(initial.effective()) {
                log::error!(
                    target: "runtime.config",
                    "configuration rejected source=daemon stage=endpoint_preparation reason={:?} detail={error}",
                    error.kind()
                );
                return Err(error);
            }
            for domain in initial.effective().domains.values() {
                if let Some(warning) = domain.sd_port_warning() {
                    log::warn!(target: "runtime.config", "{warning}");
                }
            }
        }
        let admin_policy = ipc_session::AdminPolicy {
            allowed_uids: admin_uids,
            require_admin_socket: self.admin_socket_path.is_some(),
            log_control: ipc_session::LogControl::new(startup_log_filter, startup_rate_limit),
        };
        if self.lock_platform_config {
            initial.set_platform_config_locked(true);
        }
        let path_display = self.socket_path.to_string_lossy().into_owned();
        let listener = std::os::unix::net::UnixListener::bind(&self.socket_path).inspect_err(|e| {
            log::error!(target:"runtime.lifecycle","stage=ipc_listen path={path_display:?} error={:?}",e.kind());
        })?;
        let socket_path = BoundSocketPath::capture(&self.socket_path)?;
        if let Some(gid) = self.socket_group {
            use std::os::unix::ffi::OsStrExt;
            let cpath = std::ffi::CString::new(self.socket_path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid socket path"))?;
            // SAFETY: `cpath` is NUL-terminated; `uid = u32::MAX` (-1) leaves owner unchanged.
            if unsafe { libc::chown(cpath.as_ptr(), u32::MAX, gid) } != 0 {
                let err = io::Error::last_os_error();
                log::error!(
                    target: "runtime.lifecycle",
                    "stage=ipc_chown path={path_display:?} gid={gid} error={err}"
                );
                return Err(err);
            }
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &self.socket_path,
            std::fs::Permissions::from_mode(self.socket_mode),
        )
        .inspect_err(|e| {
            log::error!(
                target: "runtime.lifecycle",
                "stage=ipc_chmod path={path_display:?} mode={:04o} error={e}",
                self.socket_mode
            );
        })?;
        listener.set_nonblocking(true)?;
        let (admin_listener, admin_socket_path) = if let Some(admin_path) = &self.admin_socket_path
        {
            let admin_display = admin_path.to_string_lossy().into_owned();
            let admin = std::os::unix::net::UnixListener::bind(admin_path).inspect_err(|e| {
                log::error!(
                    target: "runtime.lifecycle",
                    "stage=admin_ipc_listen path={admin_display:?} error={:?}",
                    e.kind()
                );
            })?;
            let guard = BoundSocketPath::capture(admin_path)?;
            std::fs::set_permissions(admin_path, std::fs::Permissions::from_mode(0o600))
                .inspect_err(|e| {
                    log::error!(
                        target: "runtime.lifecycle",
                        "stage=admin_ipc_chmod path={admin_display:?} error={e}"
                    );
                })?;
            admin.set_nonblocking(true)?;
            (Some(admin), Some(guard))
        } else {
            (None, None)
        };
        let sighup_pipe = if self.install_signal_handlers {
            Some(SighupPipe::install().inspect_err(|e| {
                log::error!(
                    target: "runtime.lifecycle",
                    "stage=sighup_install error={e}"
                );
            })?)
        } else {
            None
        };
        let ipc_listener = daemon.connection(someipx_runtime::connections::Identity {
            domain: String::new(),
            services: Vec::new(),
            role: "ipc_listener",
            transport: "unix",
            local: None,
            peer: None,
            recoverable: false,
        });
        ipc_listener.ready(None, None);
        let (configuration, config_worker) = Configuration::new(initial, Arc::clone(&daemon))?;
        let (stopping, shutdown) = tokio::sync::watch::channel(false);
        let (signal, mut requested) = tokio::sync::watch::channel(false);
        if self.install_signal_handlers {
            ctrlc::set_handler(move || {
                let _ = signal.send(true);
            })
            .map_err(io::Error::other)?;
        }
        let mut pool = execution::WorkerPool::start(
            Arc::clone(&daemon),
            configuration.clone(),
            admin_policy.clone(),
            self.allow_unconfigured,
            shutdown.clone(),
        )?;
        let reactor = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let ready_info = DaemonReadyInfo {
            boot,
            socket_path: self.socket_path.clone(),
            admin_socket_path: self.admin_socket_path.clone(),
            workers: worker_count,
        };
        let result = reactor.block_on(async {
            use tokio::io::AsyncReadExt;
            let listener = tokio::net::UnixListener::from_std(listener)?;
            let admin_listener = admin_listener
                .map(tokio::net::UnixListener::from_std)
                .transpose()?;
            let mut sighup_rx = sighup_pipe
                .as_ref()
                .map(|pipe| pipe.read.try_clone().and_then(tokio::net::UnixStream::from_std))
                .transpose()?;
            let mut sighup_buf = [0u8; 64];
            let mut reload_task: Option<tokio::task::JoinHandle<()>> = None;
            let mut reload_queued = false;
            let mut observers = tokio::task::JoinSet::new();
            let mut stop = shutdown;
            let spawn_reload = |cfg: Configuration| {
                tokio::spawn(async move {
                    log::info!(target: "runtime.config", "SIGHUP received; reloading security profiles");
                    if let Err(error) = cfg.reload_security().await {
                        log::warn!(target: "runtime.config", "SIGHUP security reload rejected: {error}");
                    }
                })
            };
            log::info!(
                target: "runtime.lifecycle",
                "someipxd async runtime ready: {path_display}; workers={worker_count} boot={boot}"
            );
            self.emit_notify(&format!(
                "READY=1\nSTATUS=someipxd ready (workers={worker_count}, boot={boot})\n"
            ));
            if let Some(hook) = self.on_ready.take() {
                hook(ready_info.clone());
            }
            if let Some(tx) = spawn_ready {
                let _ = tx.send(Ok((ready_info, Arc::clone(&runtime))));
            }
            if *external_stop.borrow() {
                return Ok::<(), io::Error>(());
            }
            let mut watchdog =
                resolve_watchdog_interval(self.watchdog_interval, self.notify_systemd).map(
                    |period| {
                        let mut interval = tokio::time::interval_at(
                            tokio::time::Instant::now() + period,
                            period,
                        );
                        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        interval
                    },
                );
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = runtime.worker_failure() => return Err(io::Error::other("domain worker exited unexpectedly")),
                    _ = requested.changed() => break,
                    _ = external_stop.changed() => {
                        if *external_stop.borrow() {
                            break;
                        }
                    }
                    _ = async {
                        match watchdog.as_mut() {
                            Some(interval) => {
                                interval.tick().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        if runtime.core_ready() {
                            self.emit_notify("WATCHDOG=1\n");
                        } else {
                            static WATCHDOG_SUPPRESSED_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = WATCHDOG_SUPPRESSED_RATE.check() {
                                log::warn!(
                                    target: "runtime.lifecycle",
                                    "sd_notify WATCHDOG=1 suppressed: core_ready=false{}",
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        }
                    }
                    read = async {
                        match sighup_rx.as_mut() {
                            Some(rx) => rx.read(&mut sighup_buf).await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match read {
                            Ok(0) => {
                                log::warn!(target: "runtime.config", "SIGHUP self-pipe closed; disabling SIGHUP reload");
                                sighup_rx = None;
                                continue;
                            }
                            Err(error) => {
                                log::warn!(target: "runtime.config", "SIGHUP self-pipe read failed: {error}; disabling SIGHUP reload");
                                sighup_rx = None;
                                continue;
                            }
                            Ok(_) => {}
                        }
                        if let Some(rx) = sighup_rx.as_mut() {
                            while rx.try_read(&mut sighup_buf).is_ok_and(|n| n > 0) {}
                        }
                        if reload_task.is_some() {
                            reload_queued = true;
                        } else {
                            reload_task = Some(spawn_reload(configuration.clone()));
                        }
                    }
                    done = async { reload_task.as_mut().unwrap().await }, if reload_task.is_some() => {
                        if let Err(error) = done {
                            log::warn!(target: "runtime.config", "SIGHUP reload task failed cancelled={}", error.is_cancelled());
                        }
                        if reload_queued {
                            reload_queued = false;
                            reload_task = Some(spawn_reload(configuration.clone()));
                        } else {
                            reload_task = None;
                        }
                    }
                    Some(done) = observers.join_next(), if !observers.is_empty() => {
                        if let Err(error) = done {
                            log::warn!(target: "runtime.lifecycle", "observer task failed cancelled={}", error.is_cancelled());
                        }
                    }
                    accepted = async {
                        match &admin_listener {
                            Some(l) => l.accept().await,
                            None => std::future::pending().await,
                        }
                    } => {
                        match accepted {
                            Ok((stream, _)) => {
                                if observers.len() < OBSERVER_SLOTS {
                                    observers.spawn(ipc_session::serve_admin(
                                        stream,
                                        Arc::clone(&runtime),
                                        configuration.clone(),
                                        admin_policy.clone(),
                                        stop.clone(),
                                    ));
                                } else {
                                    static ADMIN_SLOTS_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::protocol();
                                    if let Some(suppressed) = ADMIN_SLOTS_RATE.check() {
                                        log::warn!(
                                            target: "runtime.lifecycle",
                                            "event=admin_connection_dropped reason=observer_slots_full active={} limit={OBSERVER_SLOTS}{}",
                                            observers.len(),
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                }
                            }
                            Err(error) => {
                                static ADMIN_ACCEPT_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = ADMIN_ACCEPT_RATE.check() {
                                    log::warn!(
                                        target: "runtime.lifecycle",
                                        "admin IPC accept failed: {error}{}",
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                if is_accept_backoff_error(&error) {
                                    tokio::select! {
                                        _ = stop.changed() => break,
                                        _ = requested.changed() => break,
                                        _ = external_stop.changed() => {
                                            if *external_stop.borrow() {
                                                break;
                                            }
                                        }
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                    }
                                }
                            }
                        }
                    }
                    accepted = listener.accept() => {
                        let stream = match accepted {
                            Ok((stream, _)) => stream,
                            Err(error) => {
                                static IPC_ACCEPT_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = IPC_ACCEPT_RATE.check() {
                                    log::warn!(
                                        target: "runtime.lifecycle",
                                        "IPC accept failed: {error}{}",
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                if is_accept_backoff_error(&error) {
                                    tokio::select! {
                                        _ = stop.changed() => break,
                                        _ = requested.changed() => break,
                                        _ = external_stop.changed() => {
                                            if *external_stop.borrow() {
                                                break;
                                            }
                                        }
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                    }
                                }
                                continue;
                            }
                        };
                        let std_stream = match stream.into_std() {
                            Ok(stream) => stream,
                            Err(error) => {
                                static IPC_CONV_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = IPC_CONV_RATE.check() {
                                    log::warn!(
                                        target: "runtime.lifecycle",
                                        "IPC stream conversion failed: {error}{}",
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                continue;
                            }
                        };
                        if let Err(stream) = pool.dispatch(std_stream) {
                            if observers.len() < OBSERVER_SLOTS {
                                match tokio::net::UnixStream::from_std(stream) {
                                    Ok(stream) => {
                                        observers.spawn(ipc_session::serve_reserved(
                                            stream,
                                            Arc::clone(&runtime),
                                            configuration.clone(),
                                            admin_policy.clone(),
                                            stop.clone(),
                                        ));
                                    }
                                    Err(error) => {
                                        static OBS_CONV_RATE: someipx_observability::RateLimiter =
                                            someipx_observability::RateLimiter::protocol();
                                        if let Some(suppressed) = OBS_CONV_RATE.check() {
                                            log::warn!(
                                                target: "runtime.lifecycle",
                                                "observer stream conversion failed: {error}{}",
                                                someipx_observability::Suppressed(suppressed)
                                            );
                                        }
                                    }
                                }
                            } else {
                                static RES_DROP_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = RES_DROP_RATE.check() {
                                    log::warn!(
                                        target: "runtime.lifecycle",
                                        "event=ipc_connection_dropped reason=reserved_observer_slots_full active={} limit={OBSERVER_SLOTS}{}",
                                        observers.len(),
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(task) = reload_task.take() {
                task.abort();
                let _ = task.await;
            }
            observers.shutdown().await;
            Ok::<(), io::Error>(())
        });
        self.emit_notify("STOPPING=1\n");
        runtime.shutdown();
        let _ = stopping.send(true);
        let joined = pool.join();
        drop(configuration);
        let config_joined = config_worker.join();
        log::info!(
            target: "runtime.lifecycle",
            "reactor lock metrics: {}",
            runtime.runtime_lock_metrics()
        );
        drop(sighup_pipe);
        let removed = socket_path.remove();
        let admin_removed = admin_socket_path.map_or(Ok(()), BoundSocketPath::remove);
        if let Err(error) = &removed {
            log::warn!(target: "runtime.lifecycle", "IPC socket path cleanup failed: {error}");
        }
        if let Err(error) = &admin_removed {
            log::warn!(target: "runtime.lifecycle", "admin IPC socket path cleanup failed: {error}");
        }
        let resources_released =
            joined.is_ok() && config_joined.is_ok() && removed.is_ok() && admin_removed.is_ok();
        log::info!(
            target: "runtime.lifecycle",
            "daemon stopped resources_released={resources_released}"
        );
        if self.configure_logging && !someipx_observability::flush(LOG_FLUSH_TIMEOUT) {
            std::process::exit(1);
        }
        result
            .and(joined)
            .and(config_joined)
            .and(removed)
            .and(admin_removed)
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
mod tests {
    use super::*;
    use someipx_ipc::{Command, Error, ErrorCode, Request, ServerMessage};
    use someipx_runtime::{AuthorizationContext, Authorizer};
    use std::sync::atomic::AtomicUsize;

    struct DenyProvideAuthorizer {
        calls: Arc<AtomicUsize>,
    }
    impl Authorizer for DenyProvideAuthorizer {
        fn authorize(
            &self,
            command: &Command,
            _context: &AuthorizationContext<'_>,
        ) -> Result<(), Error> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if matches!(command, Command::Provide { .. }) {
                return Err(Error::new(
                    ErrorCode::NotOwner,
                    "provide denied by embedded IAM policy",
                ));
            }
            Ok(())
        }
    }

    #[test]
    fn accept_backoff_error_classifies_resource_exhaustion() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let err = io::Error::from_raw_os_error(code);
            assert!(is_accept_backoff_error(&err), "code={code}");
        }
        for code in [libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR] {
            let err = io::Error::from_raw_os_error(code);
            assert!(!is_accept_backoff_error(&err), "code={code}");
        }
    }

    #[test]
    fn embedded_daemon_builder_notifies_readiness_enforces_authorizer_and_stops_cleanly() {
        let dir = PathBuf::from(format!(
            "/tmp/sx-emb-{}-{}",
            std::process::id(),
            generate_boot_id().unwrap() & 0xffff_ffff
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock_path = dir.join("d.sock");
        let notify_path = dir.join("n.sock");
        let notify_rx = UnixDatagram::bind(&notify_path).unwrap();
        notify_rx
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();

        let auth_calls = Arc::new(AtomicUsize::new(0));
        let ready_boot = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let ready_boot_cb = Arc::clone(&ready_boot);

        let handle = DaemonBuilder::new()
            .socket_path(&sock_path)
            .workers(1)
            .allow_unconfigured(true)
            .notify_socket(&notify_path)
            .authorizer(Box::new(DenyProvideAuthorizer {
                calls: Arc::clone(&auth_calls),
            }))
            .on_ready(move |info| {
                ready_boot_cb.store(info.boot, Ordering::SeqCst);
            })
            .spawn()
            .unwrap();

        assert_ne!(handle.info().boot, 0);
        assert_eq!(ready_boot.load(Ordering::SeqCst), handle.info().boot);
        assert_eq!(handle.info().workers, 1);

        let mut buf = [0u8; 256];
        let n = notify_rx.recv(&mut buf).unwrap();
        let msg = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(msg.contains("READY=1"), "expected READY=1, got {msg:?}");

        // Exercise embedded Authorizer over the live IPC socket.
        let mut control = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        someipx_ipc::write_frame(
            &mut control,
            &Request {
                id: 1,
                session: None,
                command: Command::Attach {
                    name: "embed-test".into(),
                    config: String::new(),
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        let reply: ServerMessage =
            someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
        let (session, credential) = match reply {
            ServerMessage::Result {
                result:
                    Ok(someipx_ipc::Reply::BindRequired {
                        session,
                        credential,
                    }),
                ..
            } => (session, credential),
            other => panic!("unexpected attach reply: {other:?}"),
        };
        let mut data = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
        someipx_ipc::write_frame(
            &mut data,
            &Request {
                id: 2,
                session: Some(session),
                command: Command::BindData {
                    session,
                    credential,
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        let _: ServerMessage = someipx_ipc::read_frame(&mut data, someipx_ipc::MAX_FRAME).unwrap();
        let _: ServerMessage =
            someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
        someipx_ipc::write_frame(
            &mut control,
            &Request {
                id: 3,
                session: Some(session),
                command: Command::Provide {
                    service: someipx_ipc::ServiceKey {
                        domain: "local".into(),
                        service_id: 0x1234,
                        instance_id: 1,
                        major: 1,
                    },
                },
            },
            someipx_ipc::MAX_FRAME,
        )
        .unwrap();
        let provide_reply: ServerMessage =
            someipx_ipc::read_frame(&mut control, someipx_ipc::MAX_FRAME).unwrap();
        match provide_reply {
            ServerMessage::Result {
                id: 3,
                result: Err(err),
            } => assert_eq!(err.code, ErrorCode::NotOwner),
            other => panic!("expected authorizer rejection, got {other:?}"),
        }
        assert!(auth_calls.load(Ordering::Relaxed) >= 1);
        drop((control, data));

        handle.shutdown().unwrap();
        let n = notify_rx.recv(&mut buf).unwrap();
        let stopping = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(
            stopping.contains("STOPPING=1"),
            "expected STOPPING=1, got {stopping:?}"
        );
        assert!(!sock_path.exists(), "socket path should be cleaned up");
        std::fs::remove_file(&notify_path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn watchdog_emits_only_while_core_ready_and_stops_on_stale_or_failed_task() {
        use someipx_runtime::health::TaskState;
        use someipx_runtime::limits::HEALTH_STALE_AFTER;
        use std::time::{Duration, Instant};

        assert_eq!(
            resolve_watchdog_interval(Some(Duration::from_millis(1)), true),
            Some(MIN_WATCHDOG_INTERVAL)
        );
        assert_eq!(
            resolve_watchdog_interval(Some(Duration::from_millis(40)), false),
            None
        );

        let dir = PathBuf::from(format!(
            "/tmp/sx-wd-{}-{}",
            std::process::id(),
            generate_boot_id().unwrap() & 0xffff_ffff
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock_path = dir.join("d.sock");
        let notify_path = dir.join("n.sock");
        let notify_rx = UnixDatagram::bind(&notify_path).unwrap();
        notify_rx
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let handle = DaemonBuilder::new()
            .socket_path(&sock_path)
            .workers(1)
            .allow_unconfigured(true)
            .notify_socket(&notify_path)
            .watchdog_interval(Duration::from_millis(25))
            .spawn()
            .unwrap();

        let mut buf = [0u8; 256];
        // First datagram is READY=1.
        let n = notify_rx.recv(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("READY=1"));

        // Wait briefly until workers report Running and WATCHDOG=1 fires.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut watchdog_count = 0usize;
        while Instant::now() < deadline && watchdog_count < 2 {
            if let Ok(n) = notify_rx.recv(&mut buf)
                && std::str::from_utf8(&buf[..n])
                    .unwrap()
                    .contains("WATCHDOG=1")
            {
                watchdog_count += 1;
            }
        }
        assert!(handle.core_ready(), "healthy daemon must report core_ready");
        assert!(
            watchdog_count >= 2,
            "expected at least 2 WATCHDOG=1 datagrams while core_ready"
        );

        // Register a synthetic timed reactor task and let its heartbeat go stale.
        handle.runtime().expect_task(1, "synthetic_reactor", true);
        handle
            .runtime()
            .task_state(1, "synthetic_reactor", TaskState::Running);
        assert!(handle.core_ready());

        std::thread::sleep(HEALTH_STALE_AFTER + Duration::from_millis(80));
        assert!(
            !handle.core_ready(),
            "stale timed reactor must make core_ready() false"
        );
        // Drain any datagrams emitted before staleness took effect.
        notify_rx.set_nonblocking(true).unwrap();
        while notify_rx.recv(&mut buf).is_ok() {}
        notify_rx.set_nonblocking(false).unwrap();
        notify_rx
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        assert!(
            notify_rx.recv(&mut buf).is_err(),
            "WATCHDOG=1 must stop immediately when a timed reactor heartbeat is stale"
        );

        // Refreshing the stale reactor heartbeat restores core_ready() and WATCHDOG=1.
        handle
            .runtime()
            .task_state(1, "synthetic_reactor", TaskState::Running);
        assert!(handle.core_ready());
        notify_rx
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let n = notify_rx.recv(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .contains("WATCHDOG=1"),
            "WATCHDOG=1 should resume once stale heartbeat recovers"
        );

        // Permanent task failure stops WATCHDOG=1 immediately.
        handle
            .runtime()
            .task_state(1, "synthetic_reactor", TaskState::Failed);
        assert!(!handle.core_ready());
        notify_rx.set_nonblocking(true).unwrap();
        while notify_rx.recv(&mut buf).is_ok() {}
        notify_rx.set_nonblocking(false).unwrap();
        notify_rx
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        assert!(
            notify_rx.recv(&mut buf).is_err(),
            "WATCHDOG=1 must stop immediately when any critical task fails"
        );

        handle.shutdown().unwrap();
        notify_rx
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let n = notify_rx.recv(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .contains("STOPPING=1")
        );
        let _ = std::fs::remove_file(&notify_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn trace_include_direct_enforces_admin_policy_captures_local_direct_calls_and_recovers_on_disconnect()
     {
        use std::time::{Duration, Instant};

        let dir = PathBuf::from(format!(
            "/tmp/sx-trd-{}-{}",
            std::process::id(),
            generate_boot_id().unwrap() & 0xffff_ffff
        ));
        std::fs::create_dir(&dir).unwrap();
        let sock_path = dir.join("d.sock");
        let admin_path = dir.join("a.sock");
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let cfg_text = format!(
            "schema_version = 1\n\
             [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
             [[services]]\ndomain = 'local'\nservice_id = 0x2200\ninstance_id = 1\nmajor = 1\nudp_port = 33200\n\
             [[services.methods]]\nid = 1\ntransport = 'udp'\n\
             [[remote_services]]\ndomain = 'local'\nservice_id = 0x2200\ninstance_id = 1\nmajor = 1\naddress = '127.0.0.1'\nudp_port = 33200\n\
             [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
        );
        let handle = DaemonBuilder::new()
            .socket_path(&sock_path)
            .admin_socket_path(&admin_path)
            .workers(1)
            .config_document(
                someipx_config::AttachedDocument::parse("trd.toml", &cfg_text).unwrap(),
            )
            .spawn()
            .unwrap();

        let service = someipx_sdk::ServiceId {
            service_id: 0x2200,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let provider = someipx_sdk::Application::connect_blocking(
            &sock_path,
            "trd-provider",
            someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
        )
        .unwrap();
        provider
            .register_request_handler(service, 1, |req| {
                someipx_sdk::MethodResponse::response(someipx_sdk::ReturnCode::Ok, req.payload)
            })
            .unwrap();
        provider.offer_service(service).unwrap();

        let consumer = someipx_sdk::Application::connect_blocking(
            &sock_path,
            "trd-consumer",
            someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
        )
        .unwrap();
        let (tok_tx, tok_rx) = std::sync::mpsc::channel();
        let _watch = consumer
            .watch_service(
                someipx_sdk::ServiceMatch {
                    service_id: 0x2200,
                    instance: someipx_sdk::Instance::Exact(1),
                    major: 1,
                    minor: someipx_sdk::MinorMatch::Exact(0),
                    domain: Some("local".into()),
                },
                move |avail| {
                    if let someipx_sdk::ServiceAvailability::Available(token) = avail {
                        let _ = tok_tx.send(token);
                    }
                },
            )
            .unwrap();
        let token = tok_rx.recv_timeout(Duration::from_secs(3)).unwrap();

        let active_grants = || {
            handle
                .runtime()
                .capture_observer_snapshot(0, None)
                .unwrap()
                .into_value()["direct"]["active_grants"]
                .as_u64()
                .unwrap_or(0)
        };
        let wait_grants = |want: u64| {
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if active_grants() == want {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            false
        };
        assert!(
            wait_grants(1),
            "expected local direct grant to come online before trace"
        );

        // 1) Unauthorized path: --include-direct on regular socket must be rejected (NotOwner)
        //    when --admin-socket is configured, leaving direct grant untouched.
        {
            let mut reg = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();
            reg.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            someipx_ipc::write_frame(
                &mut reg,
                &Request {
                    id: 1,
                    session: None,
                    command: Command::TraceRequests {
                        service_id: 0x2200,
                        method: 1,
                        seconds: 1,
                        include_direct: true,
                    },
                },
                someipx_ipc::MAX_FRAME,
            )
            .unwrap();
            let reply: ServerMessage =
                someipx_ipc::read_frame(&mut reg, someipx_ipc::MAX_FRAME).unwrap();
            match reply {
                ServerMessage::Result {
                    id: 1,
                    result: Err(err),
                } => assert_eq!(err.code, ErrorCode::NotOwner),
                other => panic!("expected NotOwner on non-admin socket, got {other:?}"),
            }
            assert_eq!(active_grants(), 1);
        }

        // 2) Authorized path on --admin-socket: DirectOnline -> Centralized -> DirectOnline
        //    captures previously-direct local RR calls in `local` stage stats.
        {
            let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
            admin
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            someipx_ipc::write_frame(
                &mut admin,
                &Request {
                    id: 2,
                    session: None,
                    command: Command::TraceRequests {
                        service_id: 0x2200,
                        method: 1,
                        seconds: 1,
                        include_direct: true,
                    },
                },
                someipx_ipc::MAX_FRAME,
            )
            .unwrap();
            assert!(
                wait_grants(0),
                "expected direct grant to pause during trace --include-direct"
            );
            // Allow SDK control reader to process DirectDetach and switch to centralized path.
            std::thread::sleep(Duration::from_millis(50));
            for i in 0u8..5 {
                let (res_tx, res_rx) = std::sync::mpsc::channel();
                consumer
                    .call_with(
                        &token,
                        1,
                        vec![i; 16].into(),
                        Duration::from_secs(2),
                        u64::from(i),
                        Some(move |result: someipx_sdk::MethodResult| {
                            let _ = res_tx.send(result);
                        }),
                    )
                    .unwrap();
                let res = res_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                match res.outcome {
                    someipx_sdk::RequestOutcome::Response(resp) => {
                        assert_eq!(resp.payload.as_slice(), vec![i; 16].as_slice());
                    }
                    other => panic!("unexpected call outcome during --include-direct: {other:?}"),
                }
            }
            let reply: ServerMessage =
                someipx_ipc::read_frame(&mut admin, someipx_ipc::MAX_FRAME).unwrap();
            let snapshot = match reply {
                ServerMessage::Result {
                    id: 2,
                    result: Ok(someipx_ipc::Reply::Snapshot { value }),
                } => value,
                other => panic!("expected trace snapshot, got {other:?}"),
            };
            let local_complete = snapshot["local"]["complete"].as_u64().unwrap_or(0);
            assert!(
                local_complete >= 1,
                "expected local calls captured during --include-direct, got {snapshot}"
            );
            assert!(
                wait_grants(1),
                "expected direct grant to automatically recover after trace finished"
            );
        }

        // 3) Early client disconnect (simulating SIGKILL of someipxctl):
        //    RAII Drop must immediately restore direct grants without waiting 30s.
        {
            let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
            someipx_ipc::write_frame(
                &mut admin,
                &Request {
                    id: 3,
                    session: None,
                    command: Command::TraceRequests {
                        service_id: 0x2200,
                        method: 1,
                        seconds: 30,
                        include_direct: true,
                    },
                },
                someipx_ipc::MAX_FRAME,
            )
            .unwrap();
            assert!(
                wait_grants(0),
                "expected direct grant to pause during 30s trace"
            );
            drop(admin);
            assert!(
                wait_grants(1),
                "expected direct grant to automatically recover immediately after client disconnect"
            );
        }

        drop(token);
        consumer.shutdown_blocking().unwrap();
        provider.shutdown_blocking().unwrap();
        handle.shutdown().unwrap();
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn trace_include_direct_zero_errors_under_continuous_concurrent_direct_rr() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        use std::time::{Duration, Instant};

        let dir = std::env::temp_dir().join(format!(
            "sx-trd-stress-{}-{}",
            std::process::id(),
            generate_boot_id().unwrap() & 0xffff_ffff
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("d.sock");
        let admin_path = dir.join("a.sock");
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let cfg_text = format!(
            "schema_version = 1\n\
             [[domains]]\nname = 'local'\ninterface = '{iface}'\naddress = '127.0.0.1'\n\
             [[services]]\ndomain = 'local'\nservice_id = 0x2201\ninstance_id = 1\nmajor = 1\nudp_port = 33201\n\
             [[services.methods]]\nid = 1\ntransport = 'udp'\n\
             [[remote_services]]\ndomain = 'local'\nservice_id = 0x2201\ninstance_id = 1\nmajor = 1\naddress = '127.0.0.1'\nudp_port = 33201\n\
             [[remote_services.methods]]\nid = 1\ntransport = 'udp'\n"
        );
        let handle = DaemonBuilder::new()
            .socket_path(&sock_path)
            .admin_socket_path(&admin_path)
            .workers(2)
            .config_document(
                someipx_config::AttachedDocument::parse("trd-stress.toml", &cfg_text).unwrap(),
            )
            .spawn()
            .unwrap();

        let service = someipx_sdk::ServiceId {
            service_id: 0x2201,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let provider = someipx_sdk::Application::connect_blocking(
            &sock_path,
            "trd-stress-provider",
            someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
        )
        .unwrap();
        provider
            .register_request_handler(service, 1, |req| {
                // Brief handler work guarantees multiple RR calls are genuinely
                // in flight on the direct socketpair when trace --include-direct starts.
                std::thread::sleep(Duration::from_millis(2));
                someipx_sdk::MethodResponse::response(someipx_sdk::ReturnCode::Ok, req.payload)
            })
            .unwrap();
        provider.offer_service(service).unwrap();

        let consumer = Arc::new(
            someipx_sdk::Application::connect_blocking(
                &sock_path,
                "trd-stress-consumer",
                someipx_sdk::Config::from_toml(&cfg_text).unwrap(),
            )
            .unwrap(),
        );
        let (tok_tx, tok_rx) = std::sync::mpsc::channel();
        let _watch = consumer
            .watch_service(
                someipx_sdk::ServiceMatch {
                    service_id: 0x2201,
                    instance: someipx_sdk::Instance::Exact(1),
                    major: 1,
                    minor: someipx_sdk::MinorMatch::Exact(0),
                    domain: Some("local".into()),
                },
                move |avail| {
                    if let someipx_sdk::ServiceAvailability::Available(token) = avail {
                        let _ = tok_tx.send(token);
                    }
                },
            )
            .unwrap();
        let token = Arc::new(tok_rx.recv_timeout(Duration::from_secs(3)).unwrap());

        let wait_path = |want_direct: bool| {
            let deadline = Instant::now() + Duration::from_secs(4);
            while Instant::now() < deadline {
                let status = consumer.method_path(&token, 1);
                let ok = if want_direct {
                    matches!(status.route, someipx_sdk::MethodRoute::DirectOnline)
                } else {
                    matches!(status.route, someipx_sdk::MethodRoute::Centralized)
                };
                if ok {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            false
        };
        assert!(wait_path(true), "expected initial DirectOnline path");

        // Launch 4 concurrent caller threads hammering RR continuously with zero idle sleeps.
        let stop = Arc::new(AtomicBool::new(false));
        let ok_count = Arc::new(AtomicU64::new(0));
        let err_count = Arc::new(AtomicU64::new(0));
        let first_err: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));
        let mut workers = Vec::new();
        for worker_id in 0..4u8 {
            let consumer = Arc::clone(&consumer);
            let token = Arc::clone(&token);
            let stop = Arc::clone(&stop);
            let ok_count = Arc::clone(&ok_count);
            let err_count = Arc::clone(&err_count);
            let first_err = Arc::clone(&first_err);
            workers.push(std::thread::spawn(move || {
                let mut seq = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    seq += 1;
                    let mut payload = [0u8; 16];
                    payload[0] = worker_id;
                    payload[8..16].copy_from_slice(&seq.to_le_bytes());
                    let expected = payload;
                    let (res_tx, res_rx) = std::sync::mpsc::channel();
                    if let Err(e) = consumer.call_with(
                        &token,
                        1,
                        payload.to_vec().into(),
                        Duration::from_secs(4),
                        seq,
                        Some(move |result: someipx_sdk::MethodResult| {
                            let _ = res_tx.send(result);
                        }),
                    ) {
                        err_count.fetch_add(1, Ordering::Relaxed);
                        let mut slot = first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("submit error: {e:?}"));
                        }
                        continue;
                    }
                    match res_rx.recv_timeout(Duration::from_secs(4)) {
                        Ok(res) => match res.outcome {
                            someipx_sdk::RequestOutcome::Response(resp)
                                if resp.payload.as_slice() == expected =>
                            {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                            }
                            other => {
                                err_count.fetch_add(1, Ordering::Relaxed);
                                let mut slot = first_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(format!("unexpected outcome: {other:?}"));
                                }
                            }
                        },
                        Err(e) => {
                            err_count.fetch_add(1, Ordering::Relaxed);
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot = Some(format!("recv timeout: {e:?}"));
                            }
                        }
                    }
                }
            }));
        }

        // Wait until direct RR traffic is actively flowing.
        let warm_deadline = Instant::now() + Duration::from_secs(3);
        while ok_count.load(Ordering::Relaxed) < 40 && Instant::now() < warm_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ok_count.load(Ordering::Relaxed) >= 40);

        // Phase 1: Full 1-second trace --include-direct under live concurrent RR load.
        {
            let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
            admin
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            someipx_ipc::write_frame(
                &mut admin,
                &Request {
                    id: 10,
                    session: None,
                    command: Command::TraceRequests {
                        service_id: 0x2201,
                        method: 1,
                        seconds: 1,
                        include_direct: true,
                    },
                },
                someipx_ipc::MAX_FRAME,
            )
            .unwrap();
            let reply: ServerMessage =
                someipx_ipc::read_frame(&mut admin, someipx_ipc::MAX_FRAME).unwrap();
            let snapshot = match reply {
                ServerMessage::Result {
                    id: 10,
                    result: Ok(someipx_ipc::Reply::Snapshot { value }),
                } => value,
                other => panic!("expected trace snapshot, got {other:?}"),
            };
            let local_complete = snapshot["local"]["complete"].as_u64().unwrap_or(0);
            assert!(
                local_complete > 0,
                "expected local.complete > 0 during live --include-direct trace, got {snapshot}"
            );
            assert!(
                wait_path(true),
                "expected DirectOnline recovery after live trace finished"
            );
        }

        // Phase 2: Mid-flight abrupt disconnect of diagnostic client while traffic keeps flowing.
        {
            let mut admin = std::os::unix::net::UnixStream::connect(&admin_path).unwrap();
            someipx_ipc::write_frame(
                &mut admin,
                &Request {
                    id: 11,
                    session: None,
                    command: Command::TraceRequests {
                        service_id: 0x2201,
                        method: 1,
                        seconds: 30,
                        include_direct: true,
                    },
                },
                someipx_ipc::MAX_FRAME,
            )
            .unwrap();
            assert!(
                wait_path(false),
                "expected Centralized path while second --include-direct trace is active"
            );
            // Keep hammering centralized path briefly, then abruptly drop admin connection.
            std::thread::sleep(Duration::from_millis(120));
            drop(admin);
            assert!(
                wait_path(true),
                "expected DirectOnline recovery immediately after abrupt diagnostic disconnect"
            );
            // Keep hammering restored DirectOnline path briefly.
            std::thread::sleep(Duration::from_millis(100));
        }

        stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().unwrap();
        }
        assert_eq!(
            err_count.load(Ordering::Relaxed),
            0,
            "trace --include-direct must cause ZERO errors on concurrent live direct RR calls (ok={}, first_err={:?})",
            ok_count.load(Ordering::Relaxed),
            *first_err.lock().unwrap()
        );
        assert!(
            ok_count.load(Ordering::Relaxed) > 100,
            "expected substantial concurrent RR throughput, got {}",
            ok_count.load(Ordering::Relaxed)
        );

        drop(token);
        Arc::try_unwrap(consumer)
            .ok()
            .expect("unique consumer")
            .shutdown_blocking()
            .unwrap();
        provider.shutdown_blocking().unwrap();
        handle.shutdown().unwrap();
        let _ = std::fs::remove_dir(&dir);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_abstract_notify_socket_delivers_sd_notify_state() {
        #[cfg(target_os = "android")]
        use std::os::android::net::SocketAddrExt;
        #[cfg(target_os = "linux")]
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::SocketAddr;
        let abstract_name = format!(
            "someipx-sd-notify-test-{}-{}",
            std::process::id(),
            generate_boot_id().unwrap() & 0xffff_ffff
        );
        let addr = SocketAddr::from_abstract_name(&abstract_name).unwrap();
        let rx = UnixDatagram::bind_addr(&addr).unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let notify_target = format!("@{abstract_name}");
        assert!(
            send_sd_notify(
                std::ffi::OsStr::new(&notify_target),
                "READY=1\nSTATUS=abstract"
            )
            .unwrap()
        );
        let mut buf = [0u8; 128];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1\nSTATUS=abstract");
    }
}

#[cfg(all(test, unix))]
#[path = "internal_tests/lifecycle_closure_tests.rs"]
mod lifecycle_closure_tests;

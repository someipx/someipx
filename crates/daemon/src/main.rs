// Non-Unix builds ship the unsupported IPC entry point below.
#[cfg(unix)]
use someipx_daemon::{
    BoundSocketPath, Configuration, DaemonContext, attach_configuration, execution, ipc_session,
    report_config_error,
};
#[cfg(unix)]
use someipx_runtime::limits::*;

#[cfg(unix)]
fn generate_boot_id() -> std::io::Result<u64> {
    let mut bytes = [0u8; 8];
    loop {
        getrandom::fill(&mut bytes)
            .map_err(|e| std::io::Error::other(format!("boot id CSPRNG failed: {e}")))?;
        let boot = u64::from_ne_bytes(bytes);
        if boot != 0 {
            return Ok(boot);
        }
    }
}

#[cfg(unix)]
fn parse_socket_mode(value: &str) -> std::io::Result<u32> {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket mode must be 1..4 octal digits (0600..0777)",
        ));
    }
    let mode = u32::from_str_radix(value, 8).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket mode")
    })?;
    if !(0o600..=0o777).contains(&mode) || (mode & 0o600) != 0o600 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket mode must be in 0600..0777 and preserve owner read/write",
        ));
    }
    Ok(mode)
}

#[cfg(unix)]
fn resolve_socket_group(value: &str) -> std::io::Result<libc::gid_t> {
    if value.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket group must not be empty",
        ));
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<libc::gid_t>().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid numeric socket group",
            )
        });
    }
    let name = std::ffi::CString::new(value).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid socket group name",
        )
    })?;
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
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("socket group not found: {value}"),
                ));
            }
            return Ok(group.gr_gid);
        }
        if rc == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize((buffer.len() * 2).min(1024 * 1024), 0);
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(rc));
    }
}

#[cfg(unix)]
fn is_accept_backoff_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    run_daemon().inspect_err(|_| {
        // Failed startup has no normal shutdown sequence to drain its diagnostic records.
        someipx_observability::flush(LOG_FLUSH_TIMEOUT);
    })
}

#[cfg(unix)]
static SIGHUP_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[cfg(unix)]
unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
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

#[cfg(unix)]
extern "C" fn handle_sighup(_: libc::c_int) {
    let fd = SIGHUP_WRITE_FD.load(std::sync::atomic::Ordering::Relaxed);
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

#[cfg(unix)]
struct SighupPipe {
    read: std::os::unix::net::UnixStream,
    _write: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl SighupPipe {
    fn install() -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        SIGHUP_WRITE_FD.store(write.as_raw_fd(), std::sync::atomic::Ordering::SeqCst);
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_sighup as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) != 0 {
                SIGHUP_WRITE_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Self {
            read,
            _write: write,
        })
    }
}

#[cfg(unix)]
impl Drop for SighupPipe {
    fn drop(&mut self) {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut());
        }
        SIGHUP_WRITE_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn run_daemon() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os()
        .map(|argument| {
            argument.into_string().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "arguments must be UTF-8")
            })
        })
        .collect::<std::io::Result<_>>()?;
    if args.iter().any(|x| x == "--help") {
        println!(
            "someipxd [--socket PATH] [--socket-mode MODE] [--socket-group GROUP] [--admin-socket PATH] [--admin-uid UID ...] [--lock-platform-config] [--config FILE ...] [--log-level LEVEL] [--log-filter TARGET=LEVEL ...] [--log-file FILE [--log-max-bytes BYTES] [--log-keep-files 1..64]] [--allow-unconfigured] [--workers 1..16]\nSee doc/progress.md for implementation status."
        );
        return Ok(());
    }
    let mut cursor = 1;
    let mut config_files = 0;
    while cursor < args.len() {
        match args[cursor].as_str() {
            "--allow-unconfigured" | "--lock-platform-config" => cursor += 1,
            "--socket" | "--socket-mode" | "--socket-group" | "--admin-socket" | "--admin-uid"
            | "--config" | "--log-level" | "--log-file" | "--log-max-bytes"
            | "--log-keep-files" | "--log-filter" | "--workers" => {
                if args.get(cursor + 1).is_none_or(|v| v.starts_with("--")) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "missing option value",
                    ));
                }
                if args[cursor] == "--config" {
                    config_files += 1;
                    if config_files > someipx_config::MAX_OWNER_DOCUMENTS {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "at most {} startup configuration files are allowed",
                                someipx_config::MAX_OWNER_DOCUMENTS
                            ),
                        ));
                    }
                }
                cursor += 2;
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown option: {other}"),
                ));
            }
        }
    }
    use someipx_observability as logging;
    let value = |flag: &str| {
        args.windows(2)
            .find(|a| a[0] == flag)
            .map(|a| a[1].as_str())
    };
    let mut log_config = logging::Config::default();
    let cli_level = value("--log-level");
    let cli_filters: Vec<_> = args
        .windows(2)
        .filter(|a| a[0] == "--log-filter")
        .map(|a| a[1].as_str())
        .collect();
    if cli_level.is_none() && cli_filters.is_empty() {
        log_config.filter = logging::FilterConfig::from_env();
    } else {
        if let Some(level) = cli_level {
            log_config.filter.level = logging::parse_level_filter(level)?;
        }
        for filter in cli_filters {
            let (target, level) = filter.split_once('=').ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "log filter requires target=level",
                )
            })?;
            log_config
                .filter
                .target_levels
                .insert(target.into(), logging::parse_level_filter(level)?);
        }
    }
    let startup_log_filter = log_config.filter.clone();
    let max_bytes_arg = value("--log-max-bytes");
    let keep_files_arg = value("--log-keep-files");
    if value("--log-file").is_none() && (max_bytes_arg.is_some() || keep_files_arg.is_some()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--log-max-bytes and --log-keep-files require --log-file",
        ));
    }
    let sink: Box<dyn logging::Sink> = if let Some(path) = value("--log-file") {
        let max_bytes = max_bytes_arg
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --log-max-bytes")
            })?
            .unwrap_or(logging::DEFAULT_MAX_FILE_BYTES);
        if max_bytes < logging::MIN_MAX_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "--log-max-bytes must be at least {}",
                    logging::MIN_MAX_FILE_BYTES
                ),
            ));
        }
        let keep_files = keep_files_arg
            .map(str::parse::<u8>)
            .transpose()
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --log-keep-files")
            })?
            .unwrap_or(logging::DEFAULT_KEEP_FILES);
        Box::new(logging::FileSink::open(
            std::path::Path::new(path),
            max_bytes,
            keep_files,
        )?)
    } else {
        Box::new(logging::ConsoleSink)
    };
    logging::install_global(logging::Logger::new(log_config, sink)?)?;
    let allow_unconfigured = args.iter().any(|a| a == "--allow-unconfigured");
    let lock_platform_config = args.iter().any(|a| a == "--lock-platform-config");
    let socket_mode = value("--socket-mode")
        .map(parse_socket_mode)
        .transpose()?
        .unwrap_or(0o600);
    let socket_group = value("--socket-group")
        .map(resolve_socket_group)
        .transpose()?;
    let worker_count = value("--workers")
        .map(str::parse::<usize>)
        .transpose()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid worker count"))?
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1)
                .min(DEFAULT_REACTORS)
        });
    if !(1..=MAX_REACTORS).contains(&worker_count) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workers must be 1..16",
        ));
    }
    let path = args
        .windows(2)
        .find(|a| a[0] == "--socket")
        .map(|a| a[1].clone())
        .unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let admin_socket_arg = value("--admin-socket").map(str::to_owned);
    if admin_socket_arg.as_deref() == Some(path.as_str()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--admin-socket must differ from --socket",
        ));
    }
    let mut admin_uids = std::collections::BTreeSet::new();
    for pair in args.windows(2).filter(|a| a[0] == "--admin-uid") {
        let uid = pair[1].parse::<u32>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --admin-uid")
        })?;
        admin_uids.insert(uid);
    }
    if admin_uids.is_empty() {
        admin_uids.insert(unsafe { libc::geteuid() });
    }
    let admin_policy = ipc_session::AdminPolicy {
        allowed_uids: admin_uids,
        require_admin_socket: admin_socket_arg.is_some(),
        log_control: ipc_session::LogControl::new(startup_log_filter),
    };
    let boot = generate_boot_id()?;
    let runtime = std::sync::Arc::new(someipx_runtime::Runtime::with_shards(boot, worker_count));
    let daemon = DaemonContext::new(std::sync::Arc::clone(&runtime));
    let mut initial = someipx_config::ConfigStore::new();
    let mut load_startup = || -> std::io::Result<()> {
        let mut documents = Vec::new();
        for pair in args.windows(2).filter(|a| a[0] == "--config") {
            let source = &pair[1];
            let text = someipx_config::read_config_file(source).inspect_err(|e| {
                log::warn!(target: "runtime.config", "configuration rejected source={source} stage=read reason={e}");
            })?;
            documents.push(
                someipx_config::AttachedDocument::parse(source, &text)
                    .map_err(report_config_error)
                    .map_err(std::io::Error::other)?,
            );
        }
        if !documents.is_empty() {
            attach_configuration(
                &mut initial,
                daemon.endpoints(),
                someipx_config::ConfigOwner::Deployment,
                documents,
            )
            .map_err(std::io::Error::other)?;
        }
        Ok(())
    };
    load_startup()?;
    if lock_platform_config {
        initial.set_platform_config_locked(true);
    }
    let listener = std::os::unix::net::UnixListener::bind(&path).inspect_err(|e| {
        log::error!(target:"runtime.lifecycle","stage=ipc_listen path={path:?} error={:?}",e.kind());
    })?;
    let socket_path = BoundSocketPath::capture(&path)?;
    if let Some(gid) = socket_group {
        let cpath = std::ffi::CString::new(path.as_str()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket path")
        })?;
        // SAFETY: `cpath` is NUL-terminated; `uid = u32::MAX` (-1) leaves owner unchanged.
        if unsafe { libc::chown(cpath.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode))?;
    listener.set_nonblocking(true)?;
    let (admin_listener, admin_socket_path) = if let Some(admin_path) = &admin_socket_arg {
        let admin = std::os::unix::net::UnixListener::bind(admin_path)?;
        let guard = BoundSocketPath::capture(admin_path)?;
        std::fs::set_permissions(admin_path, std::fs::Permissions::from_mode(0o600))?;
        admin.set_nonblocking(true)?;
        (Some(admin), Some(guard))
    } else {
        (None, None)
    };
    let sighup_pipe = SighupPipe::install()?;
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
    let (configuration, config_worker) =
        Configuration::new(initial, std::sync::Arc::clone(&daemon))?;
    let (stopping, shutdown) = tokio::sync::watch::channel(false);
    let (signal, mut requested) = tokio::sync::watch::channel(false);
    ctrlc::set_handler(move || {
        let _ = signal.send(true);
    })
    .map_err(std::io::Error::other)?;
    let mut pool = execution::WorkerPool::start(
        worker_count,
        std::sync::Arc::clone(&daemon),
        configuration.clone(),
        admin_policy.clone(),
        allow_unconfigured,
        shutdown.clone(),
    )?;
    let reactor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = reactor.block_on(async {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let admin_listener = admin_listener
            .map(tokio::net::UnixListener::from_std)
            .transpose()?;
        let mut sighup_rx = tokio::net::UnixStream::from_std(sighup_pipe.read.try_clone()?)?;
        let mut sighup_buf = [0u8; 64];
        let mut sighup_open = true;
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
            "someipxd async runtime ready: {path}; workers={worker_count} boot={boot}"
        );
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = requested.changed() => break,
                read = sighup_rx.read(&mut sighup_buf), if sighup_open => {
                    match read {
                        Ok(0) => {
                            log::warn!(target: "runtime.config", "SIGHUP self-pipe closed; disabling SIGHUP reload");
                            sighup_open = false;
                            continue;
                        }
                        Err(error) => {
                            log::warn!(target: "runtime.config", "SIGHUP self-pipe read failed: {error}; disabling SIGHUP reload");
                            sighup_open = false;
                            continue;
                        }
                        Ok(_) => {}
                    }
                    // Coalesce queued SIGHUP bytes and run reloads single-flight off the accept loop.
                    while sighup_rx.try_read(&mut sighup_buf).is_ok_and(|n| n > 0) {}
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
                                    std::sync::Arc::clone(&runtime),
                                    configuration.clone(),
                                    admin_policy.clone(),
                                    stop.clone(),
                                ));
                            }
                        }
                        Err(error) => {
                            log::warn!(target: "runtime.lifecycle", "admin IPC accept failed: {error}");
                            if is_accept_backoff_error(&error) {
                                tokio::select! {
                                    _ = stop.changed() => break,
                                    _ = requested.changed() => break,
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
                            log::warn!(target: "runtime.lifecycle", "IPC accept failed: {error}");
                            if is_accept_backoff_error(&error) {
                                tokio::select! {
                                    _ = stop.changed() => break,
                                    _ = requested.changed() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                }
                            }
                            continue;
                        }
                    };
                    let std_stream = match stream.into_std() {
                        Ok(stream) => stream,
                        Err(error) => {
                            log::warn!(target: "runtime.lifecycle", "IPC stream conversion failed: {error}");
                            continue;
                        }
                    };
                    if let Err(stream) = pool.dispatch(std_stream)
                        && observers.len() < OBSERVER_SLOTS
                    {
                        match tokio::net::UnixStream::from_std(stream) {
                            Ok(stream) => {
                                observers.spawn(ipc_session::serve_reserved(
                                    stream,
                                    std::sync::Arc::clone(&runtime),
                                    configuration.clone(),
                                    admin_policy.clone(),
                                    stop.clone(),
                                ));
                            }
                            Err(error) => {
                                log::warn!(target: "runtime.lifecycle", "observer stream conversion failed: {error}");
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
        Ok::<(), std::io::Error>(())
    });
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
    log::info!(
        target: "runtime.lifecycle",
        "daemon stopped resources_released=true"
    );
    if !someipx_observability::flush(LOG_FLUSH_TIMEOUT) {
        // The sink itself may be blocked. Reporting synchronously to stderr
        // would bypass the deadline and can prevent process termination.
        // Network tasks, IPC cleanup and worker joins have already completed.
        std::process::exit(1);
    }
    result
        .and(joined)
        .and(config_joined)
        .and(removed)
        .and(admin_removed)
}

#[cfg(not(unix))]
fn main() {
    eprintln!("local transport backend unavailable on this build");
    std::process::exit(1);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn captured_socket_path_cleanup_skips_completed_replacements() {
        use std::os::unix::{fs::symlink, net::UnixListener};
        let directory = std::env::temp_dir().join(format!(
            "sx-owned-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("ipc");
        let failed_startup = || -> std::io::Result<()> {
            let _listener = UnixListener::bind(&path)?;
            let _owned_path = BoundSocketPath::capture(&path)?;
            Err(std::io::Error::other("later startup step failed"))
        };
        assert!(failed_startup().is_err());
        assert!(!path.exists(), "startup failure retained its socket path");
        for replacement in ["listener", "file", "symlink"] {
            let listener = UnixListener::bind(&path).unwrap();
            let owned_path = BoundSocketPath::capture(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let replacement_listener = if replacement == "listener" {
                Some(UnixListener::bind(&path).unwrap())
            } else {
                if replacement == "file" {
                    std::fs::write(&path, b"new owner").unwrap();
                } else {
                    symlink("new-owner-target", &path).unwrap();
                }
                None
            };
            owned_path.remove().unwrap();
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{replacement}");
            drop((replacement_listener, listener));
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn accept_backoff_error_classifies_resource_exhaustion() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(is_accept_backoff_error(&err), "code={code}");
        }
        for code in [libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(!is_accept_backoff_error(&err), "code={code}");
        }
    }

    #[test]
    fn parse_socket_mode_validates_octal_bounds_and_owner_rw() {
        for (input, expected) in [
            ("0600", 0o600),
            ("600", 0o600),
            ("0660", 0o660),
            ("660", 0o660),
            ("0666", 0o666),
            ("0770", 0o770),
        ] {
            assert_eq!(parse_socket_mode(input).unwrap(), expected, "{input}");
        }
        for bad in [
            "", "0000", "0400", "0500", "0888", "01660", "4777", "abc", "-0600", "00600",
        ] {
            assert!(parse_socket_mode(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn resolve_socket_group_handles_numeric_named_and_missing_groups() {
        assert_eq!(resolve_socket_group("0").unwrap(), 0);
        assert_eq!(resolve_socket_group("42").unwrap(), 42);
        assert!(resolve_socket_group("").is_err());
        assert!(resolve_socket_group("bad\0name").is_err());
        assert_eq!(
            resolve_socket_group("someipx_nonexistent_group_xyz")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        let egid = unsafe { libc::getegid() };
        let mut group = unsafe { std::mem::zeroed::<libc::group>() };
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(
                egid,
                &mut group,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 && !result.is_null() && !group.gr_name.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(group.gr_name) }
                .to_str()
                .unwrap();
            assert_eq!(resolve_socket_group(name).unwrap(), egid);
        }
    }

    #[test]
    fn generate_boot_id_is_nonzero_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let id = generate_boot_id().unwrap();
            assert_ne!(id, 0);
            assert!(seen.insert(id), "duplicate boot id {id}");
        }
    }
}

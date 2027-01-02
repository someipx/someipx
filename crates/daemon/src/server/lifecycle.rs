//! Daemon startup initialization, IPC listener accept loop, and graceful teardown.

use super::signals::{SighupPipe, resolve_watchdog_interval};
use super::{
    DaemonBuilder, DaemonReadyInfo, SpawnReadySender, generate_boot_id, is_accept_backoff_error,
};
use crate::{
    BoundSocketPath, Configuration, DaemonContext, execution, ipc_session, report_config_error,
};
use someipx_observability as logging;
use someipx_runtime::limits::*;
use std::{io, path::Path, sync::Arc};

struct BoundIpcListeners {
    listener: std::os::unix::net::UnixListener,
    socket_path: BoundSocketPath,
    admin_listener: Option<std::os::unix::net::UnixListener>,
    admin_socket_path: Option<BoundSocketPath>,
}

impl DaemonBuilder {
    fn validate_options(&self) -> io::Result<usize> {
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
        Ok(worker_count)
    }

    fn load_initial_config(
        &mut self,
    ) -> io::Result<(
        someipx_config::ConfigStore,
        someipx_config::EffectiveRuntimeLimits,
    )> {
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
        Ok((initial, runtime_limits))
    }

    fn configure_startup_logging(
        &self,
        initial: &someipx_config::ConfigStore,
    ) -> io::Result<(logging::FilterConfig, logging::RateLimitConfig)> {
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
        Ok((startup_log_filter, startup_rate_limit))
    }

    fn bind_ipc_listeners(&self, path_display: &str) -> io::Result<BoundIpcListeners> {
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
        Ok(BoundIpcListeners {
            listener,
            socket_path,
            admin_listener,
            admin_socket_path,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_accept_loop(
        &mut self,
        listener: std::os::unix::net::UnixListener,
        admin_listener: Option<std::os::unix::net::UnixListener>,
        sighup_pipe: Option<&SighupPipe>,
        runtime: &Arc<someipx_runtime::Runtime>,
        configuration: &Configuration,
        admin_policy: &ipc_session::AdminPolicy,
        pool: &mut execution::WorkerPool,
        mut stop: tokio::sync::watch::Receiver<bool>,
        mut requested: tokio::sync::watch::Receiver<bool>,
        external_stop: &mut tokio::sync::watch::Receiver<bool>,
        ready_info: DaemonReadyInfo,
        path_display: &str,
        spawn_ready: Option<SpawnReadySender>,
    ) -> io::Result<()> {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let admin_listener = admin_listener
            .map(tokio::net::UnixListener::from_std)
            .transpose()?;
        let mut sighup_rx = sighup_pipe
            .map(|pipe| {
                pipe.read
                    .try_clone()
                    .and_then(tokio::net::UnixStream::from_std)
            })
            .transpose()?;
        let mut sighup_buf = [0u8; 64];
        let mut reload_task: Option<tokio::task::JoinHandle<()>> = None;
        let mut reload_queued = false;
        let mut observers = tokio::task::JoinSet::new();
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
            "someipxd async runtime ready: {path_display}; workers={} boot={}",
            ready_info.workers,
            ready_info.boot
        );
        self.emit_notify(&format!(
            "READY=1\nSTATUS=someipxd ready (workers={}, boot={})\n",
            ready_info.workers, ready_info.boot
        ));
        if let Some(hook) = self.on_ready.take() {
            hook(ready_info.clone());
        }
        if let Some(tx) = spawn_ready {
            let _ = tx.send(Ok((ready_info, Arc::clone(runtime))));
        }
        if *external_stop.borrow() {
            return Ok(());
        }
        let mut watchdog = resolve_watchdog_interval(self.watchdog_interval, self.notify_systemd)
            .map(|period| {
                let mut interval =
                    tokio::time::interval_at(tokio::time::Instant::now() + period, period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                interval
            });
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
                    self.handle_watchdog_tick(runtime);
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
                    if self
                        .handle_admin_accept(
                            accepted,
                            &mut observers,
                            runtime,
                            configuration,
                            admin_policy,
                            &mut stop,
                            &mut requested,
                            external_stop,
                        )
                        .await
                    {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    if self
                        .handle_main_accept(
                            accepted,
                            pool,
                            &mut observers,
                            runtime,
                            configuration,
                            admin_policy,
                            &mut stop,
                            &mut requested,
                            external_stop,
                        )
                        .await
                    {
                        break;
                    }
                }
            }
        }
        if let Some(task) = reload_task.take() {
            task.abort();
            let _ = task.await;
        }
        observers.shutdown().await;
        Ok(())
    }

    fn handle_watchdog_tick(&self, runtime: &someipx_runtime::Runtime) {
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

    #[allow(clippy::too_many_arguments)]
    async fn handle_admin_accept(
        &self,
        accepted: io::Result<(tokio::net::UnixStream, tokio::net::unix::SocketAddr)>,
        observers: &mut tokio::task::JoinSet<()>,
        runtime: &Arc<someipx_runtime::Runtime>,
        configuration: &Configuration,
        admin_policy: &ipc_session::AdminPolicy,
        stop: &mut tokio::sync::watch::Receiver<bool>,
        requested: &mut tokio::sync::watch::Receiver<bool>,
        external_stop: &mut tokio::sync::watch::Receiver<bool>,
    ) -> bool {
        match accepted {
            Ok((stream, _)) => {
                if observers.len() < OBSERVER_SLOTS {
                    observers.spawn(ipc_session::serve_admin(
                        stream,
                        Arc::clone(runtime),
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
                false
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
                    return accept_backoff_sleep(stop, requested, external_stop).await;
                }
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_main_accept(
        &self,
        accepted: io::Result<(tokio::net::UnixStream, tokio::net::unix::SocketAddr)>,
        pool: &mut execution::WorkerPool,
        observers: &mut tokio::task::JoinSet<()>,
        runtime: &Arc<someipx_runtime::Runtime>,
        configuration: &Configuration,
        admin_policy: &ipc_session::AdminPolicy,
        stop: &mut tokio::sync::watch::Receiver<bool>,
        requested: &mut tokio::sync::watch::Receiver<bool>,
        external_stop: &mut tokio::sync::watch::Receiver<bool>,
    ) -> bool {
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
                    return accept_backoff_sleep(stop, requested, external_stop).await;
                }
                return false;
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
                return false;
            }
        };
        if let Err(stream) = pool.dispatch(std_stream) {
            if observers.len() < OBSERVER_SLOTS {
                match tokio::net::UnixStream::from_std(stream) {
                    Ok(stream) => {
                        observers.spawn(ipc_session::serve_reserved(
                            stream,
                            Arc::clone(runtime),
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
        false
    }

    pub(super) fn run_inner(
        mut self,
        mut external_stop: tokio::sync::watch::Receiver<bool>,
        spawn_ready: Option<SpawnReadySender>,
    ) -> io::Result<()> {
        let worker_count = self.validate_options()?;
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
        let (mut initial, runtime_limits) = self.load_initial_config()?;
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
        let (startup_log_filter, startup_rate_limit) = self.configure_startup_logging(&initial)?;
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
        let BoundIpcListeners {
            listener,
            socket_path,
            admin_listener,
            admin_socket_path,
        } = self.bind_ipc_listeners(&path_display)?;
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
        let (signal, requested) = tokio::sync::watch::channel(false);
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
        let result = reactor.block_on(self.run_accept_loop(
            listener,
            admin_listener,
            sighup_pipe.as_ref(),
            &runtime,
            &configuration,
            &admin_policy,
            &mut pool,
            shutdown,
            requested,
            &mut external_stop,
            ready_info,
            &path_display,
            spawn_ready,
        ));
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

async fn accept_backoff_sleep(
    stop: &mut tokio::sync::watch::Receiver<bool>,
    requested: &mut tokio::sync::watch::Receiver<bool>,
    external_stop: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = stop.changed() => true,
        _ = requested.changed() => true,
        _ = external_stop.changed() => *external_stop.borrow(),
        _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => false,
    }
}

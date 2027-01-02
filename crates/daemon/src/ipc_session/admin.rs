//! Administrative and read-only observer IPC command handling, log control, and trace windows.

use super::{error, send};
use crate::Configuration;
use someipx_ipc::*;
use someipx_runtime::Runtime;
use someipx_runtime::limits::*;
use std::sync::Arc;
use tokio::{net::UnixStream, sync::watch};

#[derive(Clone, Debug)]
pub struct LogControl {
    startup_filter: Arc<someipx_observability::FilterConfig>,
    startup_rate_limit: someipx_observability::RateLimitConfig,
    filter_generation: Arc<std::sync::atomic::AtomicU64>,
    rate_limit_generation: Arc<std::sync::atomic::AtomicU64>,
}

impl LogControl {
    pub fn new(
        startup_filter: someipx_observability::FilterConfig,
        startup_rate_limit: someipx_observability::RateLimitConfig,
    ) -> Self {
        Self {
            startup_filter: Arc::new(startup_filter),
            startup_rate_limit,
            filter_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            rate_limit_generation: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn apply(
        &self,
        spec: Option<String>,
        rate_limit: Option<String>,
        duration_secs: Option<u32>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<(), Error> {
        use std::sync::atomic::Ordering;
        if spec.is_none() && rate_limit.is_none() {
            if duration_secs.is_some() {
                return Err(error(
                    ErrorCode::InvalidConfig,
                    "log reset does not accept a duration",
                ));
            }
            self.filter_generation.fetch_add(1, Ordering::SeqCst);
            self.rate_limit_generation.fetch_add(1, Ordering::SeqCst);
            someipx_observability::set_filter((*self.startup_filter).clone())
                .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;
            someipx_observability::set_rate_limit(self.startup_rate_limit)
                .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;
            log::info!(
                target: "runtime.admin",
                "log configuration reset to startup defaults"
            );
            return Ok(());
        }
        if let Some(secs) = duration_secs
            && !(1..=3600).contains(&secs)
        {
            return Err(error(
                ErrorCode::InvalidConfig,
                "log override duration must be 1..=3600 seconds",
            ));
        }
        let parsed_filter = spec
            .as_deref()
            .map(someipx_observability::FilterConfig::parse_spec)
            .transpose()
            .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;
        let parsed_rate = rate_limit
            .as_deref()
            .map(someipx_observability::RateLimitConfig::parse_spec)
            .transpose()
            .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;

        let filter_gen = parsed_filter
            .as_ref()
            .map(|_| self.filter_generation.fetch_add(1, Ordering::SeqCst) + 1);
        let rate_gen = parsed_rate
            .as_ref()
            .map(|_| self.rate_limit_generation.fetch_add(1, Ordering::SeqCst) + 1);

        if let Some(parsed) = parsed_filter {
            someipx_observability::set_filter(parsed)
                .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;
            log::info!(
                target: "runtime.admin",
                "log filter updated spec={} duration_secs={}",
                spec.as_deref().unwrap_or("-"),
                duration_secs.unwrap_or(0)
            );
        }
        if let Some(parsed) = parsed_rate {
            someipx_observability::set_rate_limit(parsed)
                .map_err(|e| error(ErrorCode::InvalidConfig, &e.to_string()))?;
            log::info!(
                target: "runtime.admin",
                "log rate limit updated rate_limit={parsed} duration_secs={}",
                duration_secs.unwrap_or(0)
            );
        }
        if let Some(secs) = duration_secs {
            let startup_filter = Arc::clone(&self.startup_filter);
            let startup_rate = self.startup_rate_limit;
            let current_filter_gen = Arc::clone(&self.filter_generation);
            let current_rate_gen = Arc::clone(&self.rate_limit_generation);
            tokio::spawn(async move {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(std::time::Duration::from_secs(secs.into())) => {}
                }
                if let Some(g) = filter_gen
                    && current_filter_gen.load(Ordering::SeqCst) == g
                {
                    let _ = someipx_observability::set_filter((*startup_filter).clone());
                    log::info!(
                        target: "runtime.admin",
                        "temporary log filter expired; restored startup configuration"
                    );
                }
                if let Some(g) = rate_gen
                    && current_rate_gen.load(Ordering::SeqCst) == g
                {
                    let _ = someipx_observability::set_rate_limit(startup_rate);
                    log::info!(
                        target: "runtime.admin",
                        "temporary log rate limit expired; restored startup configuration"
                    );
                }
            });
        }
        Ok(())
    }
}

impl Default for LogControl {
    fn default() -> Self {
        Self::new(
            someipx_observability::FilterConfig::default(),
            someipx_observability::RateLimitConfig::default(),
        )
    }
}

#[derive(Clone, Debug)]
pub struct AdminPolicy {
    pub allowed_uids: std::collections::BTreeSet<u32>,
    pub require_admin_socket: bool,
    pub log_control: LogControl,
}

impl AdminPolicy {
    #[cfg(test)]
    pub fn for_current_user() -> Self {
        let mut allowed_uids = std::collections::BTreeSet::new();
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        allowed_uids.insert(unsafe { libc::geteuid() });
        Self {
            allowed_uids,
            require_admin_socket: false,
            log_control: LogControl::default(),
        }
    }
}

pub(super) fn is_observer(frame: &Frame<Request>) -> bool {
    frame.lane == Lane::Control
        && frame.value.session.is_none()
        && frame.value.id != 0
        && matches!(
            frame.value.command,
            Command::Snapshot
                | Command::TraceRequests {
                    include_direct: false,
                    ..
                }
                | Command::FlightEvents { .. }
        )
}

pub(super) fn is_admin(frame: &Frame<Request>) -> bool {
    frame.lane == Lane::Control
        && frame.value.session.is_none()
        && frame.value.id != 0
        && matches!(
            frame.value.command,
            Command::ReloadSecurity
                | Command::PauseDomain { .. }
                | Command::ResumeDomain { .. }
                | Command::SetLogFilter { .. }
                | Command::TraceRequests {
                    include_direct: true,
                    ..
                }
        )
}

async fn run_trace_window(
    stream: &mut UnixStream,
    runtime: &Arc<Runtime>,
    service_id: u16,
    method: u16,
    seconds: u16,
    include_direct: bool,
    stop: &mut watch::Receiver<bool>,
) -> Option<Result<Reply, Error>> {
    let rt = runtime.clone();
    let start = tokio::task::spawn_blocking(move || {
        rt.start_request_trace(service_id, method, seconds, include_direct)
    })
    .await;
    match start.unwrap_or_else(|e| Err(error(ErrorCode::Unavailable, &e.to_string()))) {
        Ok(trace) => {
            // Trace connections are one-shot. EOF or shutdown drops `trace`
            // immediately, disarming capture and restoring direct channels.
            use tokio::io::AsyncReadExt;
            let mut byte = [0];
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(seconds.into())) => {
                    Some(Ok(Reply::Snapshot {
                        value: trace.finish(),
                    }))
                }
                _ = stop.changed() => None,
                _ = stream.read(&mut byte) => None,
            }
        }
        Err(e) => Some(Err(e)),
    }
}

fn authorize_admin_request(
    stream: &UnixStream,
    runtime: &Runtime,
    admin_policy: &AdminPolicy,
    frame: &Frame<Request>,
    from_admin_socket: bool,
) -> Result<(), Error> {
    let id = frame.value.id;
    let cmd_name = match &frame.value.command {
        Command::ReloadSecurity => "reload_security",
        Command::PauseDomain { .. } => "pause_domain",
        Command::ResumeDomain { .. } => "resume_domain",
        Command::SetLogFilter { .. } => "set_log_filter",
        Command::TraceRequests { .. } => "trace_requests",
        _ => "admin",
    };
    let mut caller_uid = None;
    let mut caller_pid = None;
    let auth = (|| -> Result<(), (&'static str, Error)> {
        if !from_admin_socket && admin_policy.require_admin_socket {
            return Err((
                "admin_socket_required",
                error(
                    ErrorCode::NotOwner,
                    "administrative command requires --admin-socket",
                ),
            ));
        }
        let peer = someipx_ipc::local_auth::peer_identity(stream).map_err(|io_err| {
            (
                "peer_identity_failed",
                error(
                    ErrorCode::NotOwner,
                    &format!(
                        "failed to verify caller identity for administrative command ({:?})",
                        io_err.kind()
                    ),
                ),
            )
        })?;
        caller_uid = Some(peer.uid);
        caller_pid = peer.pid;
        if !admin_policy.allowed_uids.contains(&peer.uid) {
            return Err((
                "uid_not_allowed",
                error(
                    ErrorCode::NotOwner,
                    "caller UID is not authorized for administrative commands",
                ),
            ));
        }
        runtime
            .authorize_admin(id, &frame.value.command, &peer)
            .map_err(|err| ("authorizer_denied", err))
    })();
    if let Err((reason, err)) = auth {
        static ADMIN_DENY_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        runtime.record_flight_event(
            "security",
            "admin_denied",
            None,
            None,
            None,
            format!("cmd={cmd_name} reason={reason} uid={caller_uid:?} pid={caller_pid:?}"),
        );
        if let Some(suppressed) = ADMIN_DENY_RATE.check() {
            log::warn!(
                target: "runtime.admin",
                "event=admin_denied cmd={cmd_name} from_admin_socket={from_admin_socket} uid={caller_uid:?} pid={caller_pid:?} reason={reason} error={:?}{}",
                err.code,
                someipx_observability::Suppressed(suppressed)
            );
        }
        return Err(err);
    }
    Ok(())
}

async fn execute_admin_command(
    command: Command,
    runtime: &Arc<Runtime>,
    config: &Configuration,
    admin_policy: &AdminPolicy,
    stop: &mut watch::Receiver<bool>,
) -> Result<Reply, Error> {
    match command {
        Command::ReloadSecurity => config
            .reload_security()
            .await
            .map(|_| Reply::Accepted)
            .map_err(|msg| error(ErrorCode::InvalidConfig, &msg)),
        Command::PauseDomain { domain } => {
            if domain.is_empty() || domain.len() > 128 {
                return Err(error(ErrorCode::InvalidConfig, "invalid domain name"));
            }
            if !config.has_domain(&domain) {
                return Err(error(ErrorCode::Unavailable, "unknown domain"));
            }
            let (_, mut active) = runtime.pause_domain_and_watch_sd(domain.clone()).await?;
            // Wait until the domain's SD worker finishes StopOffer/StopSubscribe flush.
            let wait = tokio::time::timeout(
                SD_CLOSE_TIMEOUT + std::time::Duration::from_secs(1),
                async {
                    loop {
                        if !active.borrow().contains(&domain) {
                            return;
                        }
                        tokio::select! {
                            _ = stop.changed() => return,
                            changed = active.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                },
            )
            .await;
            if wait.is_err() {
                log::warn!(target: "runtime.admin", "domain={domain} pause timed out waiting for SD close flush");
            }
            Ok(Reply::Accepted)
        }
        Command::ResumeDomain { domain } => {
            if domain.is_empty() || domain.len() > 128 {
                return Err(error(ErrorCode::InvalidConfig, "invalid domain name"));
            }
            if !config.has_domain(&domain) {
                return Err(error(ErrorCode::Unavailable, "unknown domain"));
            }
            runtime.resume_domain_on_owner(domain).await?;
            Ok(Reply::Accepted)
        }
        Command::SetLogFilter {
            spec,
            rate_limit,
            duration_secs,
        } => {
            admin_policy
                .log_control
                .apply(spec, rate_limit, duration_secs, stop.clone())?;
            Ok(Reply::Accepted)
        }
        _ => Err(error(ErrorCode::NotOwner, "unsupported admin command")),
    }
}

pub(super) async fn reply_admin(
    mut stream: UnixStream,
    runtime: Arc<Runtime>,
    config: Configuration,
    admin_policy: AdminPolicy,
    frame: Frame<Request>,
    from_admin_socket: bool,
    mut stop: watch::Receiver<bool>,
) {
    let id = frame.value.id;
    if let Err(err) =
        authorize_admin_request(&stream, &runtime, &admin_policy, &frame, from_admin_socket)
    {
        let _ = send(
            &mut stream,
            &ServerMessage::Result {
                id,
                result: Err(err),
            },
            Lane::Control,
        )
        .await;
        return;
    }
    if let Command::TraceRequests {
        service_id,
        method,
        seconds,
        include_direct: true,
    } = frame.value.command
    {
        let Some(result) = run_trace_window(
            &mut stream,
            &runtime,
            service_id,
            method,
            seconds,
            true,
            &mut stop,
        )
        .await
        else {
            return;
        };
        let _ = send(
            &mut stream,
            &ServerMessage::Result { id, result },
            Lane::Control,
        )
        .await;
        return;
    }
    let result = execute_admin_command(
        frame.value.command,
        &runtime,
        &config,
        &admin_policy,
        &mut stop,
    )
    .await;
    let _ = send(
        &mut stream,
        &ServerMessage::Result { id, result },
        Lane::Control,
    )
    .await;
}

/// Serve a connection accepted on the dedicated `--admin-socket` listener.
/// Accepts administrative commands and read-only observer queries; rejects app attaches.
pub async fn serve_admin(
    mut stream: UnixStream,
    runtime: Arc<Runtime>,
    config: Configuration,
    admin_policy: AdminPolicy,
    stop: watch::Receiver<bool>,
) {
    static ADMIN_HS_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::protocol();
    match tokio::time::timeout(
        IPC_HANDSHAKE_TIMEOUT,
        read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME),
    )
    .await
    {
        Ok(Ok(frame)) => {
            if is_admin(&frame) {
                reply_admin(stream, runtime, config, admin_policy, frame, true, stop).await;
            } else if is_observer(&frame) {
                reply_observer(stream, runtime, frame, stop).await;
            } else if frame.value.id != 0 && frame.value.session.is_none() {
                if let Some(suppressed) = ADMIN_HS_RATE.check() {
                    log::warn!(
                        target: "runtime.admin",
                        "event=admin_socket_command_rejected reason=attach_not_permitted{}",
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                let _ = send(
                    &mut stream,
                    &ServerMessage::Result {
                        id: frame.value.id,
                        result: Err(error(
                            ErrorCode::NotOwner,
                            "application attach is not permitted on admin socket",
                        )),
                    },
                    Lane::Control,
                )
                .await;
            } else if let Some(suppressed) = ADMIN_HS_RATE.check() {
                log::warn!(
                    target: "runtime.admin",
                    "event=admin_socket_frame_ignored id={} has_session={}{}",
                    frame.value.id,
                    frame.value.session.is_some(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        Ok(Err(error)) => {
            if error.kind() != std::io::ErrorKind::UnexpectedEof
                && let Some(suppressed) = ADMIN_HS_RATE.check()
            {
                log::warn!(
                    target: "runtime.admin",
                    "event=admin_handshake_failed kind={:?} error={error}{}",
                    error.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        Err(_) => {
            if let Some(suppressed) = ADMIN_HS_RATE.check() {
                log::warn!(
                    target: "runtime.admin",
                    "event=admin_handshake_timeout{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }
}

fn log_observer_denied(
    runtime: &Runtime,
    cmd: &'static str,
    service_id: Option<u16>,
    uid: Option<u32>,
    pid: Option<u32>,
    err: &Error,
    rate: &someipx_observability::RateLimiter,
) {
    runtime.record_flight_event(
        "security",
        "observer_denied",
        None,
        service_id,
        None,
        format!("cmd={cmd} uid={uid:?} pid={pid:?}"),
    );
    if let Some(suppressed) = rate.check() {
        log::warn!(
            target: "runtime.admin",
            "event=observer_denied cmd={cmd} uid={uid:?} pid={pid:?} error={:?}{}",
            err.code,
            someipx_observability::Suppressed(suppressed)
        );
    }
}

pub(super) async fn reply_observer(
    mut stream: UnixStream,
    runtime: Arc<Runtime>,
    frame: Frame<Request>,
    mut stop: watch::Receiver<bool>,
) {
    static OBSERVER_ERR_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::protocol();
    let id = frame.value.id;
    let peer = match someipx_ipc::local_auth::peer_identity(&stream) {
        Ok(peer) => Some(peer),
        Err(error) => {
            log::debug!(
                target: "runtime.admin",
                "event=observer_peer_identity_failed kind={:?} error={error}",
                error.kind()
            );
            None
        }
    };
    let uid = peer.as_ref().map(|p| p.uid);
    let pid = peer.as_ref().and_then(|p| p.pid);
    if let Command::TraceRequests {
        service_id,
        method,
        seconds,
        include_direct: false,
    } = frame.value.command
    {
        if let Err(err) = runtime.authorize_observer(id, &frame.value.command, peer.as_ref()) {
            log_observer_denied(
                &runtime,
                "trace_requests",
                Some(service_id),
                uid,
                pid,
                &err,
                &OBSERVER_ERR_RATE,
            );
            let _ = send(
                &mut stream,
                &ServerMessage::Result {
                    id,
                    result: Err(err),
                },
                Lane::Control,
            )
            .await;
            return;
        }
        let Some(result) = run_trace_window(
            &mut stream,
            &runtime,
            service_id,
            method,
            seconds,
            false,
            &mut stop,
        )
        .await
        else {
            return;
        };
        let _ = send(
            &mut stream,
            &ServerMessage::Result { id, result },
            Lane::Control,
        )
        .await;
        return;
    }
    if let Command::FlightEvents {
        domain,
        category,
        limit,
    } = frame.value.command
    {
        let permit = runtime.try_acquire_observer_snapshot_permit();
        let result = if permit.is_some() {
            let res = runtime.observer_flight_events(id, peer.as_ref(), domain, category, limit);
            if let Err(err) = &res
                && err.code == ErrorCode::NotOwner
            {
                log_observer_denied(
                    &runtime,
                    "flight_events",
                    None,
                    uid,
                    pid,
                    err,
                    &OBSERVER_ERR_RATE,
                );
            }
            res
        } else {
            if let Some(suppressed) = OBSERVER_ERR_RATE.check() {
                log::warn!(
                    target: "runtime.diagnostics",
                    "event=observer_snapshot_busy cmd=flight_events uid={uid:?} pid={pid:?}{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
            Err(Error::resource_exhausted(
                ResourceCause::ItemsExhausted,
                "status busy",
            ))
        };
        let _ = send(
            &mut stream,
            &ServerMessage::Result { id, result },
            Lane::Control,
        )
        .await;
        drop(permit);
        return;
    }
    let mut permit = runtime.try_acquire_observer_snapshot_permit();
    let result = if let Some(held) = permit.take() {
        let rt = Arc::clone(&runtime);
        let res = match tokio::task::spawn_blocking(move || {
            (rt.capture_observer_snapshot(id, peer.as_ref()), held)
        })
        .await
        {
            Ok((snapshot, held)) => {
                permit = Some(held);
                snapshot.map(|data| Reply::Snapshot {
                    value: data.into_value(),
                })
            }
            Err(e) => Err(error(ErrorCode::Unavailable, &e.to_string())),
        };
        if let Err(err) = &res
            && err.code == ErrorCode::NotOwner
        {
            log_observer_denied(
                &runtime,
                "snapshot",
                None,
                uid,
                pid,
                err,
                &OBSERVER_ERR_RATE,
            );
        }
        res
    } else {
        if let Some(suppressed) = OBSERVER_ERR_RATE.check() {
            log::warn!(
                target: "runtime.diagnostics",
                "event=observer_snapshot_busy cmd=snapshot uid={uid:?} pid={pid:?}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
        Err(Error::resource_exhausted(
            ResourceCause::ItemsExhausted,
            "status busy",
        ))
    };
    let _ = send(
        &mut stream,
        &ServerMessage::Result { id, result },
        Lane::Control,
    )
    .await;
    drop(permit);
}

/// Reserved handshakes allow read-only queries and authorized admin commands
/// even when regular IPC slots are full, never attaching an application or data stream.
pub async fn serve_reserved(
    mut stream: UnixStream,
    runtime: Arc<Runtime>,
    config: Configuration,
    admin_policy: AdminPolicy,
    stop: watch::Receiver<bool>,
) {
    static RESERVED_HS_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::protocol();
    match tokio::time::timeout(
        IPC_HANDSHAKE_TIMEOUT,
        read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME),
    )
    .await
    {
        Ok(Ok(frame)) => {
            if is_observer(&frame) {
                reply_observer(stream, runtime, frame, stop).await;
            } else if is_admin(&frame) {
                reply_admin(stream, runtime, config, admin_policy, frame, false, stop).await;
            } else if frame.value.id != 0
                && frame.value.session.is_none()
                && matches!(frame.value.command, Command::Attach { .. })
            {
                if let Some(suppressed) = RESERVED_HS_RATE.check() {
                    log::warn!(
                        target: "runtime.session",
                        "event=reserved_attach_rejected reason=ipc_connection_capacity{}",
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                let _ = send(
                    &mut stream,
                    &ServerMessage::Result {
                        id: frame.value.id,
                        result: Err(Error::resource_exhausted(
                            ResourceCause::ItemsExhausted,
                            "IPC connection capacity",
                        )),
                    },
                    Lane::Control,
                )
                .await;
            }
        }
        Ok(Err(error)) => {
            if error.kind() != std::io::ErrorKind::UnexpectedEof
                && let Some(suppressed) = RESERVED_HS_RATE.check()
            {
                log::warn!(
                    target: "runtime.session",
                    "event=reserved_handshake_failed kind={:?} error={error}{}",
                    error.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        Err(_) => {
            if let Some(suppressed) = RESERVED_HS_RATE.check() {
                log::warn!(
                    target: "runtime.session",
                    "event=reserved_handshake_timeout{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }
}

//! Authenticated dual-lane IPC sessions.
use crate::{
    Configuration,
    context::{DaemonContext, WorkerContext},
    execution::Admission,
};
use someipx_ipc::*;
use someipx_runtime::limits::*;
use someipx_runtime::{
    Runtime, RuntimeLaneReceiver, RuntimeReceiver, SessionHandle, runtime_channel,
};
use std::{rc::Rc, sync::Arc};
use tokio::{
    net::UnixStream,
    sync::{oneshot, watch},
};
pub(crate) struct Binding {
    session: Session,
    expected_peer: someipx_ipc::local_auth::PeerIdentity,
    credential: String,
    sender: oneshot::Sender<(
        std::os::unix::net::UnixStream,
        Admission,
        someipx_runtime::connections::Connection,
    )>,
}
struct BoundSession {
    daemon: Arc<DaemonContext>,
    session: SessionHandle,
    reason: TerminationReason,
}
impl Drop for BoundSession {
    fn drop(&mut self) {
        self.daemon.bindings().lock().remove(&*self.session);
        self.daemon
            .runtime()
            .disconnect_with_reason(&self.session, self.reason);
    }
}
fn error(code: ErrorCode, text: &str) -> Error {
    Error::new(code, text)
}
async fn send(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    message: &ServerMessage,
    lane: Lane,
) -> std::io::Result<()> {
    // write_message_async enforces the same 2-second write deadline lazily on backpressure.
    write_message_async(stream, message, lane, usize::MAX).await
}
async fn bind_data(
    mut stream: UnixStream,
    permit: Admission,
    ctx: &Rc<WorkerContext>,
    first: Frame<Request>,
    diagnostic: someipx_runtime::connections::Connection,
) {
    let id = first.value.id;
    let Command::BindData {
        session,
        credential,
    } = first.value.command
    else {
        return;
    };
    let peer = match someipx_ipc::local_auth::peer_identity(&stream) {
        Ok(peer) => peer,
        Err(error) => {
            static BIND_AUTH_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = BIND_AUTH_RATE.check() {
                log::warn!(
                    target: "runtime.session",
                    "event=bind_data_rejected session={} stage=peer_identity kind={:?} error={error}{}",
                    session.id,
                    error.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return;
        }
    };
    let binding = {
        let mut registry = ctx.daemon().bindings().lock();
        if first.lane == Lane::Data
            && first.value.session == Some(session)
            && registry.get(&session).is_some_and(|b| {
                b.session == session
                    && someipx_ipc::local_auth::verify_peer_identity(&b.expected_peer, &peer)
                    && b.credential == credential
            })
        {
            registry.remove(&session)
        } else {
            None
        }
    };
    let Some(binding) = binding else {
        static BIND_REJECT_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = BIND_REJECT_RATE.check() {
            log::warn!(
                target: "runtime.session",
                "event=bind_data_rejected session={} lane={:?} uid={} pid={:?} reason=invalid_or_expired_binding{}",
                session.id,
                first.lane,
                peer.uid,
                peer.pid,
                someipx_observability::Suppressed(suppressed)
            );
        }
        diagnostic.failed(std::io::ErrorKind::PermissionDenied);
        let _ = send(
            &mut stream,
            &ServerMessage::Result {
                id,
                result: Err(error(
                    ErrorCode::NotOwner,
                    "invalid or expired lane binding",
                )),
            },
            Lane::Data,
        )
        .await;
        return;
    };
    if let Err(error) = tune_data_socket(&stream) {
        static DATA_BUF_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = DATA_BUF_RATE.check() {
            log::warn!(
                target: "runtime.session",
                "stage=data_buffers session={} io={error}{}",
                session.id,
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
    if let Err(error) = send(
        &mut stream,
        &ServerMessage::Result {
            id,
            result: Ok(Reply::Accepted),
        },
        Lane::Data,
    )
    .await
    {
        static BIND_SEND_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = BIND_SEND_RATE.check() {
            log::warn!(
                target: "runtime.session",
                "event=bind_data_failed session={} stage=send_accepted kind={:?} error={error}{}",
                session.id,
                error.kind(),
                someipx_observability::Suppressed(suppressed)
            );
        }
        return;
    }
    match stream.into_std() {
        Ok(stream) => {
            diagnostic.session(session.id, "ipc_data");
            diagnostic.ready(None, None);
            if binding.sender.send((stream, permit, diagnostic)).is_err() {
                log::warn!(
                    target: "runtime.session",
                    "event=bind_data_failed session={} stage=handoff reason=control_session_gone",
                    session.id
                );
            }
        }
        Err(error) => {
            log::warn!(
                target: "runtime.session",
                "event=bind_data_failed session={} stage=into_std kind={:?} error={error}",
                session.id,
                error.kind()
            );
        }
    }
}
async fn reader(
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    ctx: &Rc<WorkerContext>,
    session: &SessionHandle,
    lane: Lane,
) -> std::io::Result<()> {
    let buffers = ReceiveBuffers::new(IPC_QUEUE_BYTES);
    let mut burst = FrameBurst::default();
    loop {
        let received = burst
            .receive(read_message_budgeted::<Request>(read, &buffers, lane))
            .await?;
        let frame = received.frame;
        if frame.lane != lane || (!received.rejected && frame.value.expected_lane() != lane) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "IPC lane mismatch",
            ));
        }
        if matches!(
            frame.value.command,
            Command::Attach { .. } | Command::BindData { .. }
        ) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "handshake cannot repeat",
            ));
        }
        let close = matches!(frame.value.command, Command::Close);
        let runtime = ctx.runtime();
        if !received.rejected && matches!(frame.value.command, Command::Snapshot) {
            if let Some((id, permit)) = runtime.prepare_session_snapshot(session, frame.value) {
                let rt = Arc::clone(runtime);
                let (data, permit) =
                    tokio::task::spawn_blocking(move || (rt.capture_snapshot(), permit))
                        .await
                        .map_err(std::io::Error::other)?;
                runtime.complete_session_snapshot(
                    session,
                    id,
                    data.map_err(|e| std::io::Error::other(e.message))?
                        .into_value(),
                    permit,
                );
            }
        } else {
            let rejection = received.rejected.then(|| {
                Error::resource_exhausted(
                    ResourceCause::BytesExhausted,
                    "daemon IPC receive byte budget",
                )
            });
            runtime
                .dispatch_ipc(session, frame.value, rejection, received.retained_bytes)
                .await
                .map_err(|e| std::io::Error::other(e.message))?;
        }
        if close {
            return Ok(());
        }
    }
}
async fn lane_writer(
    write: &mut (impl tokio::io::AsyncWrite + Unpin),
    rx: &mut RuntimeLaneReceiver,
    ctx: &Rc<WorkerContext>,
    session: &SessionHandle,
    trace: &someipx_runtime::request_trace::RequestTrace,
    lane: Lane,
) -> std::io::Result<()> {
    let mut burst = someipx_ipc::FrameBurst::default();
    // Hold the full `QueuedMessage` (including its lane byte permit) until the
    // socket write finishes, fails, or is cancelled so queued + writing weight
    // stays bounded by `SESSION_QUEUE_BYTES`.
    while let Some(queued) = burst.receive(rx.recv_queued()).await {
        let message = &queued.message;
        if let ServerMessage::Event(Event::Invocation {
            timing_ns: Some(_),
            token,
            ..
        }) = message
        {
            trace.ipc_dispatch(*token);
        }
        #[cfg(test)]
        ctx.record_latency_writing(message);
        #[cfg(not(test))]
        let _ = ctx;
        send(write, message, lane).await?;
        if let ServerMessage::Event(Event::Invocation {
            token,
            fire_and_forget: false,
            ..
        }) = message
        {
            session.record_ipc_written(*token);
        }
    }
    Ok(())
}
async fn dual(
    control: UnixStream,
    data: UnixStream,
    ctx: &Rc<WorkerContext>,
    mut bound: BoundSession,
    rx: RuntimeReceiver,
    mut stop: watch::Receiver<bool>,
    diagnostics: (
        someipx_runtime::connections::Connection,
        someipx_runtime::connections::Connection,
    ),
) {
    let session = bound.session.clone();
    let (cr, mut cw) = control.into_split();
    let (dr, mut dw) = data.into_split();
    let mut cr = rights::ControlReader::plain(cr.as_ref());
    let mut dr = buffered_lane(dr);
    let (mut control_rx, mut data_rx) = rx.split();
    let control_read = reader(&mut cr, ctx, &session, Lane::Control);
    let data_read = reader(&mut dr, ctx, &session, Lane::Data);
    let trace = ctx.runtime().request_trace().clone();
    let control_write = async {
        use std::os::fd::AsFd;
        while let Some(queued) = control_rx.recv_queued().await {
            let message = &queued.message;
            if let ServerMessage::Event(Event::DirectAttach {
                endpoint: Some(fd), ..
            }) = message
            {
                let frame = encode_frame(message, Lane::Control, MAX_FRAME)?;
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    rights::write_attached(cw.as_ref(), &frame, fd.as_fd()),
                )
                .await??;
            } else {
                #[cfg(test)]
                ctx.record_latency_writing(message);
                send(&mut cw, message, Lane::Control).await?;
            }
        }
        Ok::<_, std::io::Error>(())
    };
    let data_trace = trace.clone();
    let data_ctx = ctx.clone();
    let data_session = session.clone();
    let data_write = async move {
        let result = lane_writer(
            &mut dw,
            &mut data_rx,
            &data_ctx,
            &data_session,
            &data_trace,
            Lane::Data,
        )
        .await;
        // A drained queue is not session teardown. Keep the socket open via
        // its read half until the peer has consumed its control Close reply.
        dw.forget();
        result
    };
    tokio::pin!(control_write);
    tokio::pin!(data_write);
    let (closed_normally, control_done, data_done, trigger, io_detail) = tokio::select! {biased;
        result=control_read=>{
            match result {
                Ok(()) => (true, false, false, "control_close", None),
                Err(error) => {
                    let eof = error.kind() == std::io::ErrorKind::UnexpectedEof;
                    if !eof {
                        diagnostics.0.failed(error.kind());
                    }
                    (false, false, false, if eof { "control_eof" } else { "control_read" }, (!eof).then_some(error))
                }
            }
        },
        result=data_read=>{
            match result {
                Ok(()) => (false, false, false, "data_close", None),
                Err(error) => {
                    let eof = error.kind() == std::io::ErrorKind::UnexpectedEof;
                    if !eof {
                        diagnostics.1.failed(error.kind());
                    }
                    (false, false, false, if eof { "data_eof" } else { "data_read" }, (!eof).then_some(error))
                }
            }
        },
        result=&mut control_write=>{
            match result {
                Ok(()) => (false, true, false, "control_write_closed", None),
                Err(error) => {
                    diagnostics.0.failed(error.kind());
                    (false, true, false, "control_write", Some(error))
                }
            }
        },
        result=&mut data_write=>{
            match result {
                Ok(()) => (false, false, true, "data_write_closed", None),
                Err(error) => {
                    diagnostics.1.failed(error.kind());
                    (false, false, true, "data_write", Some(error))
                }
            }
        },
        _=stop.changed()=>(false, false, false, "daemon_stopping", None),
    };
    if let Some(error) = &io_detail {
        static IPC_IO_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = IPC_IO_RATE.check() {
            log::warn!(
                target: "runtime.session",
                "event=ipc_lane_error boot={} session={} trigger={trigger} kind={:?} error={error}{}",
                session.boot,
                session.id,
                error.kind(),
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
    // Another worker can accept the same application as soon as the client
    // observes EOF. Release the old name before dropping either socket half.
    let stopping = ctx.runtime().is_stopping();
    bound.reason = if stopping || closed_normally {
        TerminationReason::GracefulShutdown
    } else {
        TerminationReason::ControlDisconnect
    };
    let end_reason = bound.reason;
    drop(bound);
    session.disconnected().await;
    log::info!(
        target:"runtime.session",
        "session_end boot={} session={} trigger={trigger} close_received={closed_normally} daemon_stopping={stopping} reason={end_reason:?}",
        session.boot,
        session.id
    );
    if stopping || closed_normally {
        // Either writer can finish before the stop signal reaches this reactor.
        // Do not let a data EOF overtake a pending control terminal/Close Ack.
        let drain = tokio::time::timeout(IPC_CLOSE_TIMEOUT, async {
            if !control_done {
                (&mut control_write).await?;
            }
            if !data_done {
                (&mut data_write).await?;
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        match drain {
            Err(_) => log::warn!(
                target: "runtime.session",
                "IPC shutdown drain deadline exceeded session={}",
                session.id
            ),
            Ok(Err(error)) => log::debug!(
                target: "runtime.session",
                "IPC shutdown write failed session={} kind={:?} error={error}",
                session.id,
                error.kind()
            ),
            Ok(Ok(())) => {}
        }
        use tokio::io::AsyncReadExt;
        let mut byte = [0u8; 1];
        let _ = tokio::time::timeout(IPC_CLOSE_TIMEOUT, cr.read(&mut byte)).await;
    }
}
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

fn is_observer(frame: &Frame<Request>) -> bool {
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

fn is_admin(frame: &Frame<Request>) -> bool {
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

async fn reply_admin(
    mut stream: UnixStream,
    runtime: Arc<Runtime>,
    config: Configuration,
    admin_policy: AdminPolicy,
    frame: Frame<Request>,
    from_admin_socket: bool,
    mut stop: watch::Receiver<bool>,
) {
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
        let peer = someipx_ipc::local_auth::peer_identity(&stream).map_err(|io_err| {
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
    let result = async {
        match frame.value.command {
            Command::ReloadSecurity => {
                config
                    .reload_security()
                    .await
                    .map(|_| Reply::Accepted)
                    .map_err(|msg| error(ErrorCode::InvalidConfig, &msg))
            }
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

async fn reply_observer(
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
            runtime.record_flight_event(
                "security",
                "observer_denied",
                None,
                Some(service_id),
                None,
                format!("cmd=trace_requests uid={uid:?} pid={pid:?}"),
            );
            if let Some(suppressed) = OBSERVER_ERR_RATE.check() {
                log::warn!(
                    target: "runtime.admin",
                    "event=observer_denied cmd=trace_requests uid={uid:?} pid={pid:?} error={:?}{}",
                    err.code,
                    someipx_observability::Suppressed(suppressed)
                );
            }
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
                runtime.record_flight_event(
                    "security",
                    "observer_denied",
                    None,
                    None,
                    None,
                    format!("cmd=flight_events uid={uid:?} pid={pid:?}"),
                );
                if let Some(suppressed) = OBSERVER_ERR_RATE.check() {
                    log::warn!(
                        target: "runtime.admin",
                        "event=observer_denied cmd=flight_events uid={uid:?} pid={pid:?} error={:?}{}",
                        err.code,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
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
            runtime.record_flight_event(
                "security",
                "observer_denied",
                None,
                None,
                None,
                format!("cmd=snapshot uid={uid:?} pid={pid:?}"),
            );
            if let Some(suppressed) = OBSERVER_ERR_RATE.check() {
                log::warn!(
                    target: "runtime.admin",
                    "event=observer_denied cmd=snapshot uid={uid:?} pid={pid:?} error={:?}{}",
                    err.code,
                    someipx_observability::Suppressed(suppressed)
                );
            }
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
fn ipc_connection(ctx: &Rc<WorkerContext>) -> someipx_runtime::connections::Connection {
    let connection = ctx.connection(someipx_runtime::connections::Identity {
        domain: String::new(),
        services: Vec::new(),
        role: "ipc_pending",
        transport: "unix",
        local: None,
        peer: None,
        recoverable: false,
    });
    connection.handshaking();
    connection
}
pub(crate) async fn run(
    mut stream: UnixStream,
    permit: Admission,
    ctx: Rc<WorkerContext>,
    config: Configuration,
    admin_policy: AdminPolicy,
    allow_unconfigured: bool,
    mut stop: watch::Receiver<bool>,
) {
    let first = tokio::select! {
        _ = stop.changed() => return,
        result = tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, async {read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME).await}) => match result {
            Ok(Ok(frame)) => frame,
            Ok(Err(error)) => {
                if error.kind() != std::io::ErrorKind::UnexpectedEof { ipc_connection(&ctx).failed(error.kind()); }
                return;
            }
            Err(_) => { ipc_connection(&ctx).failed(std::io::ErrorKind::TimedOut); return; }
        }
    };
    if is_observer(&first) {
        reply_observer(stream, Arc::clone(ctx.runtime()), first, stop).await;
        return;
    }
    if is_admin(&first) {
        reply_admin(
            stream,
            Arc::clone(ctx.runtime()),
            config,
            admin_policy,
            first,
            false,
            stop,
        )
        .await;
        return;
    }
    let diagnostic = ipc_connection(&ctx);
    if matches!(first.value.command, Command::BindData { .. }) {
        bind_data(stream, permit, &ctx, first, diagnostic).await;
        return;
    }
    if first.value.session.is_some() || first.value.id == 0 || first.lane != Lane::Control {
        return;
    }
    let id = first.value.id;
    let (name, text) = match first.value.command {
        Command::Attach { name, config } => (name, config),
        _ => return,
    };
    if name.is_empty() || name.len() > 128 {
        let _ = send(
            &mut stream,
            &ServerMessage::Result {
                id,
                result: Err(error(ErrorCode::InvalidConfig, "invalid application name")),
            },
            Lane::Control,
        )
        .await;
        return;
    }
    let source = format!("application:{name}:{}", ctx.daemon().next_source());
    let declaration = match config.change(&source, Some(text)).await {
        Ok(d) => d,
        Err(e) => {
            let _ = send(
                &mut stream,
                &ServerMessage::Result {
                    id,
                    result: Err(Error::new(ErrorCode::InvalidConfig, e)),
                },
                Lane::Control,
            )
            .await;
            return;
        }
    };
    let inferred_domain = declaration
        .as_ref()
        .and_then(|doc| {
            if doc.domains.len() == 1 {
                return Some(doc.domains[0].name.clone());
            }
            let mut single: Option<&str> = None;
            for domain_name in doc
                .services
                .iter()
                .map(|s| s.contract.domain.as_str())
                .chain(
                    doc.remote_services
                        .iter()
                        .map(|r| r.contract.domain.as_str()),
                )
            {
                match single {
                    None => single = Some(domain_name),
                    Some(existing) if existing == domain_name => {}
                    Some(_) => return None,
                }
            }
            single.map(str::to_owned)
        })
        .or_else(|| config.sole_domain());
    let target = ctx.daemon().session_worker(inferred_domain.as_deref());
    let stream = match stream.into_std() {
        Ok(stream) => stream,
        Err(error) => {
            log::warn!(
                target: "runtime.session",
                "event=attach_aborted source={source} stage=into_std kind={:?} error={error}",
                error.kind()
            );
            let _ = config.change(&source, None).await;
            return;
        }
    };
    let prepared = PreparedSession {
        permit,
        stream,
        name,
        source,
        declaration,
        id,
        diagnostic,
    };
    let prepared = if target != ctx.worker_index() {
        match ctx.daemon().handoff(prepared, target) {
            Ok(()) => return,
            Err(prepared) => {
                static HANDOFF_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = HANDOFF_RATE.check() {
                    log::warn!(
                        target: "runtime.session",
                        "event=worker_handoff_fallback source={} target_worker={target} active_worker={}{}",
                        prepared.source,
                        ctx.worker_index(),
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                *prepared
            }
        }
    } else {
        prepared
    };
    run_prepared(prepared, ctx, config, allow_unconfigured, stop).await;
}

/// Validated logical session transferred to its final worker before core attach.
/// The data lane later follows this worker through the one-time binding registry.
pub(crate) struct PreparedSession {
    permit: Admission,
    stream: std::os::unix::net::UnixStream,
    name: String,
    source: String,
    declaration: Option<someipx_config::ConfigDocument>,
    id: u64,
    diagnostic: someipx_runtime::connections::Connection,
}
pub(crate) async fn run_prepared(
    prepared: PreparedSession,
    ctx: Rc<WorkerContext>,
    config: Configuration,
    allow_unconfigured: bool,
    mut stop: watch::Receiver<bool>,
) {
    let PreparedSession {
        permit: _control_permit,
        stream,
        name,
        source,
        declaration,
        id,
        diagnostic,
    } = prepared;
    let mut stream = match UnixStream::from_std(stream) {
        Ok(stream) => stream,
        Err(error) => {
            log::warn!(
                target: "runtime.session",
                "event=attach_aborted source={source} stage=from_std kind={:?} error={error}",
                error.kind()
            );
            let _ = config.change(&source, None).await;
            return;
        }
    };
    let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let attached = {
        let runtime = ctx.runtime();
        match declaration.as_ref() {
            Some(doc) => runtime.attach_configured(name, tx, doc),
            None if allow_unconfigured => runtime.attach(name, tx),
            None => runtime.attach_configured(
                name,
                tx,
                &someipx_config::ConfigDocument::parse(&source, "schema_version=1").unwrap(),
            ),
        }
    };
    match attached {
        Err(e) => {
            static ATTACH_REJECT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ATTACH_REJECT_RATE.check() {
                log::warn!(
                    target: "runtime.session",
                    "attach rejected source={source:?} error={:?} detail={}{}",
                    e.code,
                    e.message,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            let _ = send(
                &mut stream,
                &ServerMessage::Result { id, result: Err(e) },
                Lane::Control,
            )
            .await;
        }
        Ok(session) => {
            let local_client_id = session.local_client_id();
            let e2e_client_ids = session.e2e_client_ids();
            let raw_session = *session;
            diagnostic.session(session.id, "ipc_control");
            if let Some(doc) = &declaration {
                diagnostic.services(
                    doc.contracts()
                        .map(|s| someipx_ipc::ServiceKey {
                            domain: s.domain.clone(),
                            service_id: s.service_id,
                            instance_id: s.instance_id,
                            major: s.major,
                        })
                        .collect(),
                );
            }
            diagnostic.ready(None, None);
            ctx.record_session();
            let bound = BoundSession {
                daemon: Arc::clone(ctx.daemon()),
                session: session.clone(),
                reason: TerminationReason::ControlDisconnect,
            };
            let mut secret = [0u8; 32];
            static HS_FAIL_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Err(err) = getrandom::fill(&mut secret) {
                if let Some(suppressed) = HS_FAIL_RATE.check() {
                    log::warn!(
                        target: "runtime.session",
                        "event=handshake_aborted session={} stage=credential_rng error={err}{}",
                        session.id,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
            } else {
                let credential = secret
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                match someipx_ipc::local_auth::peer_identity(&stream) {
                    Err(err) => {
                        if let Some(suppressed) = HS_FAIL_RATE.check() {
                            log::warn!(
                                target: "runtime.session",
                                "event=handshake_aborted session={} stage=peer_identity kind={:?} error={err}{}",
                                session.id,
                                err.kind(),
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                    }
                    Ok(expected_peer) => {
                        ctx.runtime()
                            .set_peer_identity(&session, expected_peer.clone());
                        let (tx, joined) = oneshot::channel();
                        ctx.daemon().bindings().lock().insert(
                            raw_session,
                            Binding {
                                session: raw_session,
                                expected_peer,
                                credential: credential.clone(),
                                sender: tx,
                            },
                        );
                        if let Err(err) = send(
                            &mut stream,
                            &ServerMessage::Result {
                                id,
                                result: Ok(Reply::BindRequired {
                                    session: raw_session,
                                    credential,
                                }),
                            },
                            Lane::Control,
                        )
                        .await
                        {
                            if let Some(suppressed) = HS_FAIL_RATE.check() {
                                log::warn!(
                                    target: "runtime.session",
                                    "event=handshake_aborted session={} stage=send_bind_required kind={:?} error={err}{}",
                                    session.id,
                                    err.kind(),
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        } else {
                            let joined_res = tokio::select! {
                                _ = stop.changed() => Err("daemon_stopping"),
                                result = tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, joined) => match result {
                                    Ok(Ok(item)) => Ok(item),
                                    Ok(Err(_)) => Err("binding_cancelled"),
                                    Err(_) => Err("bind_data_timeout"),
                                },
                            };
                            match joined_res {
                                Err(stage_reason) => {
                                    if stage_reason != "daemon_stopping"
                                        && let Some(suppressed) = HS_FAIL_RATE.check()
                                    {
                                        log::warn!(
                                            target: "runtime.session",
                                            "event=handshake_aborted session={} stage=await_bind_data reason={stage_reason}{}",
                                            session.id,
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                }
                                Ok((s, _data_permit, data_diagnostic)) => {
                                    match UnixStream::from_std(s) {
                                        Err(err) => {
                                            if let Some(suppressed) = HS_FAIL_RATE.check() {
                                                log::warn!(
                                                    target: "runtime.session",
                                                    "event=handshake_aborted session={} stage=data_from_std kind={:?} error={err}{}",
                                                    session.id,
                                                    err.kind(),
                                                    someipx_observability::Suppressed(suppressed)
                                                );
                                            }
                                        }
                                        Ok(data) => {
                                            if let Err(err) = send(
                                                &mut stream,
                                                &ServerMessage::Result {
                                                    id,
                                                    result: Ok(Reply::Attached {
                                                        session: raw_session,
                                                        local_client_id,
                                                        e2e_client_ids,
                                                    }),
                                                },
                                                Lane::Control,
                                            )
                                            .await
                                            {
                                                if let Some(suppressed) = HS_FAIL_RATE.check() {
                                                    log::warn!(
                                                        target: "runtime.session",
                                                        "event=handshake_aborted session={} stage=send_attached kind={:?} error={err}{}",
                                                        session.id,
                                                        err.kind(),
                                                        someipx_observability::Suppressed(suppressed)
                                                    );
                                                }
                                            } else {
                                                data_diagnostic.scope_from(&diagnostic);
                                                dual(
                                                    stream,
                                                    data,
                                                    &ctx,
                                                    bound,
                                                    rx,
                                                    stop,
                                                    (diagnostic.clone(), data_diagnostic),
                                                )
                                                .await;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = config.change(&source, None).await;
}

#[cfg(test)]
mod lane_writer_budget_tests {
    use super::*;
    use someipx_ipc::protocol::{message_type, return_code};
    use someipx_runtime::limits::SESSION_QUEUE_ITEMS;

    fn response_msg(id: u64, payload_len: usize) -> ServerMessage {
        ServerMessage::Result {
            id,
            result: Ok(Reply::Response {
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![0x5a; payload_len].into(),
                wire_prefix: None,
            }),
        }
    }

    async fn read_one_frame(
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
    ) -> Frame<ServerMessage> {
        read_message_async::<ServerMessage>(reader, usize::MAX)
            .await
            .expect("expected valid IPC frame")
    }

    #[tokio::test]
    async fn lane_writer_holds_data_permit_through_partial_write_recovers_and_isolates_control() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let runtime = Arc::new(Runtime::new(1));
                let daemon = DaemonContext::new(Arc::clone(&runtime));
                let worker = WorkerContext::new(0, Arc::clone(&daemon));
                let (tx, rx) = runtime_channel(2);
                let session = runtime.attach("slow-writer".into(), tx.clone()).unwrap();
                let (mut control_rx, mut data_rx) = rx.split();

                // Exact single-message Reply::Response ceiling: payload + 512 == 8 MiB.
                let exact_max_payload = IPC_QUEUE_BYTES - 512;
                assert_eq!(exact_max_payload, 8_388_096);
                assert!(tx.try_send(response_msg(1, exact_max_payload + 1)).is_err());
                assert_eq!(tx.queued_bytes(), 0);

                // Small duplex buffer forces `send()` to block mid-write on the 8,388,096 B frame.
                let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                let trace = runtime.request_trace().clone();
                let writer_ctx = Rc::clone(&worker);
                let writer_session = session.clone();
                let writer_task = tokio::task::spawn_local(async move {
                    lane_writer(
                        &mut writer_half,
                        &mut data_rx,
                        &writer_ctx,
                        &writer_session,
                        &trace,
                        Lane::Data,
                    )
                    .await
                });

                // Enqueue exact-capacity Reply::Response (8,388,096 B payload + 512 B = 8 MiB).
                tx.try_send(response_msg(2, exact_max_payload)).unwrap();
                // Wait until `lane_writer` has dequeued the frame and partially written into duplex.
                let mut hdr = [0u8; 16];
                use tokio::io::AsyncReadExt;
                peer_read.read_exact(&mut hdr).await.unwrap();

                // While stalled in partial write, the Data byte permit MUST still be held!
                assert_eq!(tx.queued_bytes(), IPC_QUEUE_BYTES);
                // A small 1 KiB response that easily fits alone MUST be rejected by cumulative bytes.
                assert!(
                    tx.try_send(response_msg(3, 1024)).is_err(),
                    "in-flight write must keep byte budget occupied until socket write finishes"
                );
                // Control lane remains completely independent while Data lane is stalled!
                tx.try_send(ServerMessage::Result {
                    id: 99,
                    result: Ok(Reply::Accepted),
                })
                .unwrap();
                assert!(matches!(
                    control_rx.recv_queued().await.unwrap().message,
                    ServerMessage::Result {
                        id: 99,
                        result: Ok(Reply::Accepted)
                    }
                ));

                // Drain the remaining bytes of frame 2 so the write completes.
                let body_len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
                let mut remaining = body_len;
                let mut scratch = vec![0u8; 64 * 1024];
                while remaining > 0 {
                    let take = remaining.min(scratch.len());
                    let n = peer_read.read(&mut scratch[..take]).await.unwrap();
                    assert!(n > 0);
                    remaining -= n;
                }

                // Wait for writer loop to drop `queued` and return to `recv_queued()`.
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while tx.queued_bytes() != 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("data lane byte budget must recover to 0 after write completes");

                // Item-slot bound: with mpsc capacity 2 + 1 actively writing, 3 small frames fit and 4th fails.
                tx.try_send(response_msg(10, 8192)).unwrap();
                // Reading frame 10's 16-byte header proves `lane_writer` dequeued frame 10 and is
                // now stalled writing the rest of its 8 KiB body into the 4 KiB duplex buffer.
                let mut hdr10 = [0u8; 16];
                peer_read.read_exact(&mut hdr10).await.unwrap();
                tx.try_send(response_msg(11, 64)).unwrap();
                tx.try_send(response_msg(12, 64)).unwrap();
                // Channel holds 11 + 12 (capacity 2) while 10 is actively writing -> 13 hits item cap.
                assert!(tx.try_send(response_msg(13, 64)).is_err());

                // Finish draining frame 10's remaining body, then verify frames 11 and 12 arrive in order.
                let body10_len = u32::from_be_bytes(hdr10[8..12].try_into().unwrap()) as usize;
                let mut body10 = vec![0u8; body10_len];
                peer_read.read_exact(&mut body10).await.unwrap();
                let frame10 = decode_frame::<ServerMessage>(hdr10, body10.into(), usize::MAX).unwrap();
                assert!(matches!(
                    frame10.value,
                    ServerMessage::Result {
                        id: 10,
                        result: Ok(Reply::Response { payload, .. })
                    } if payload.len() == 8192
                ));
                for expected_id in [11u64, 12] {
                    let frame = read_one_frame(&mut peer_read).await;
                    assert!(matches!(
                        frame.value,
                        ServerMessage::Result { id, result: Ok(Reply::Response { .. }) } if id == expected_id
                    ));
                }
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while tx.queued_bytes() != 0 {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();

                runtime.disconnect(&session);
                drop(tx);
                writer_task.await.unwrap().unwrap();
            })
            .await;
    }

    #[tokio::test]
    async fn lane_writer_releases_in_flight_permit_on_disconnect_timeout_and_cancel() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let runtime = Arc::new(Runtime::new(2));
                let daemon = DaemonContext::new(Arc::clone(&runtime));
                let worker = WorkerContext::new(0, Arc::clone(&daemon));

                // Case 1: Peer disconnect (BrokenPipe) mid-write releases permit immediately.
                {
                    let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
                    let session = runtime
                        .attach("writer-disconnect".into(), tx.clone())
                        .unwrap();
                    let (_crx, mut data_rx) = rx.split();
                    let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                    let trace = runtime.request_trace().clone();
                    let writer_ctx = Rc::clone(&worker);
                    let writer_session = session.clone();
                    let task = tokio::task::spawn_local(async move {
                        lane_writer(
                            &mut writer_half,
                            &mut data_rx,
                            &writer_ctx,
                            &writer_session,
                            &trace,
                            Lane::Data,
                        )
                        .await
                    });
                    tx.try_send(response_msg(1, 64 * 1024)).unwrap();
                    let mut byte = [0u8; 1];
                    use tokio::io::AsyncReadExt;
                    peer_read.read_exact(&mut byte).await.unwrap();
                    assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
                    drop(peer_read);
                    assert!(task.await.unwrap().is_err());
                    assert_eq!(tx.queued_bytes(), 0);
                    runtime.disconnect(&session);
                }

                // Case 2: Task cancellation (abort) mid-write releases permit immediately.
                {
                    let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
                    let session = runtime.attach("writer-cancel".into(), tx.clone()).unwrap();
                    let (_crx, mut data_rx) = rx.split();
                    let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                    let trace = runtime.request_trace().clone();
                    let writer_ctx = Rc::clone(&worker);
                    let writer_session = session.clone();
                    let task = tokio::task::spawn_local(async move {
                        lane_writer(
                            &mut writer_half,
                            &mut data_rx,
                            &writer_ctx,
                            &writer_session,
                            &trace,
                            Lane::Data,
                        )
                        .await
                    });
                    tx.try_send(response_msg(1, 64 * 1024)).unwrap();
                    let mut byte = [0u8; 1];
                    use tokio::io::AsyncReadExt;
                    peer_read.read_exact(&mut byte).await.unwrap();
                    assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
                    task.abort();
                    let _ = task.await;
                    assert_eq!(tx.queued_bytes(), 0);
                    drop(peer_read);
                    runtime.disconnect(&session);
                }
            })
            .await;
    }

    #[tokio::test(start_paused = true)]
    async fn lane_writer_releases_in_flight_permit_on_write_timeout() {
        let local = tokio::task::LocalSet::new();
        local
            .run_until(async {
                let runtime = Arc::new(Runtime::new(3));
                let daemon = DaemonContext::new(Arc::clone(&runtime));
                let worker = WorkerContext::new(0, Arc::clone(&daemon));
                let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
                let session = runtime.attach("writer-timeout".into(), tx.clone()).unwrap();
                let (_crx, mut data_rx) = rx.split();
                let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                let trace = runtime.request_trace().clone();
                let writer_ctx = Rc::clone(&worker);
                let writer_session = session.clone();
                let task = tokio::task::spawn_local(async move {
                    lane_writer(
                        &mut writer_half,
                        &mut data_rx,
                        &writer_ctx,
                        &writer_session,
                        &trace,
                        Lane::Data,
                    )
                    .await
                });
                tx.try_send(response_msg(1, 64 * 1024)).unwrap();
                let mut byte = [0u8; 1];
                use tokio::io::AsyncReadExt;
                peer_read.read_exact(&mut byte).await.unwrap();
                assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
                tokio::time::advance(std::time::Duration::from_secs(3)).await;
                let err = task.await.unwrap().unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
                assert_eq!(tx.queued_bytes(), 0);
                drop(peer_read);
                runtime.disconnect(&session);
            })
            .await;
    }
}

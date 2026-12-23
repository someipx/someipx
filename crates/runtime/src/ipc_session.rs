//! Authenticated dual-lane IPC sessions.
use crate::{Configuration, State, execution::Admission};
use parking_lot::Mutex;
use someipx_ipc::*;
use someipx_runtime::limits::*;
use someipx_runtime::{RuntimeLaneReceiver, RuntimeReceiver, runtime_channel};
use std::{
    collections::HashMap,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    net::UnixStream,
    sync::{oneshot, watch},
};
struct Binding {
    session: Session,
    expected_peer: someipx_ipc::local_auth::PeerIdentity,
    credential: String,
    sender: oneshot::Sender<(
        std::os::unix::net::UnixStream,
        Admission,
        someipx_runtime::connections::Connection,
    )>,
}
static BINDINGS: OnceLock<Mutex<HashMap<Session, Binding>>> = OnceLock::new();
static SOURCE: AtomicU64 = AtomicU64::new(1);
fn bindings() -> &'static Mutex<HashMap<Session, Binding>> {
    BINDINGS.get_or_init(|| Mutex::new(HashMap::new()))
}
struct BoundSession {
    state: State,
    session: Session,
    reason: TerminationReason,
}
impl Drop for BoundSession {
    fn drop(&mut self) {
        bindings().lock().remove(&self.session);
        self.state
            .borrow_mut()
            .disconnect_with_reason(self.session.id, self.reason);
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
    let Ok(peer) = someipx_ipc::local_auth::peer_identity(&stream) else {
        return;
    };
    let binding = {
        let mut registry = bindings().lock();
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
        log::warn!(target:"runtime.session", "stage=data_buffers session={} io={error}",session.id);
    }
    if send(
        &mut stream,
        &ServerMessage::Result {
            id,
            result: Ok(Reply::Accepted),
        },
        Lane::Data,
    )
    .await
    .is_err()
    {
        return;
    }
    if let Ok(stream) = stream.into_std() {
        diagnostic.session(session.id, "ipc_data");
        diagnostic.ready(None, None);
        let _ = binding.sender.send((stream, permit, diagnostic));
    }
}
async fn reader(
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    state: &State,
    session: Session,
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
        if received.rejected {
            state.borrow_mut().reject_request(
                session.id,
                frame.value,
                Error::resource_exhausted(
                    ResourceCause::BytesExhausted,
                    "daemon IPC receive byte budget",
                ),
            );
        } else if matches!(frame.value.command, Command::Snapshot) {
            let prepared = state
                .borrow_mut()
                .prepare_session_snapshot(session.id, frame.value);
            if let Some((id, data, permit)) = prepared {
                let value = data.into_value();
                state
                    .borrow()
                    .complete_session_snapshot(session.id, id, value, permit);
            }
        } else {
            let plans = {
                let mut runtime = state.borrow_mut();
                runtime.handle(session.id, frame.value);
                runtime.take_direct_attachments()
            };
            for plan in plans {
                let pair = plan.socket_pair();
                state.borrow_mut().finish_direct_attachment(plan, pair);
            }
        }
        if close {
            return Ok(());
        }
    }
}
async fn lane_writer(
    write: &mut (impl tokio::io::AsyncWrite + Unpin),
    rx: &mut RuntimeLaneReceiver,
    ipc_written: Option<&std::sync::Arc<AtomicU64>>,
    trace: &someipx_runtime::request_trace::RequestTrace,
    lane: Lane,
) -> std::io::Result<()> {
    let mut burst = someipx_ipc::FrameBurst::default();
    while let Some(message) = burst.receive(rx.recv()).await {
        if let ServerMessage::Event(Event::Invocation {
            timing_ns: Some(_),
            token,
            ..
        }) = &message
        {
            trace.ipc_dispatch(*token);
        }
        #[cfg(test)]
        crate::host::latency::writing(&message);
        send(write, &message, lane).await?;
        if let ServerMessage::Event(Event::Invocation {
            token,
            fire_and_forget: false,
            ..
        }) = &message
            && let Some(tracker) = ipc_written
        {
            tracker.fetch_max(*token, Ordering::Release);
        }
    }
    Ok(())
}
async fn dual(
    control: UnixStream,
    data: UnixStream,
    state: &State,
    mut bound: BoundSession,
    rx: RuntimeReceiver,
    mut stop: watch::Receiver<bool>,
    diagnostics: (
        someipx_runtime::connections::Connection,
        someipx_runtime::connections::Connection,
    ),
) {
    let session = bound.session;
    let (cr, mut cw) = control.into_split();
    let (dr, mut dw) = data.into_split();
    let mut cr = rights::ControlReader::plain(cr.as_ref());
    let mut dr = buffered_lane(dr);
    let (mut control_rx, mut data_rx) = rx.split();
    let control_read = reader(&mut cr, state, session, Lane::Control);
    let data_read = reader(&mut dr, state, session, Lane::Data);
    let (trace, ipc_written) = {
        let runtime = state.borrow();
        (
            runtime.request_trace.clone(),
            runtime.app_ipc_written_tracker(session.id),
        )
    };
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
                crate::host::latency::writing(message);
                send(&mut cw, message, Lane::Control).await?;
            }
        }
        Ok::<_, std::io::Error>(())
    };
    let data_trace = trace.clone();
    let data_write = async move {
        let result = lane_writer(
            &mut dw,
            &mut data_rx,
            ipc_written.as_ref(),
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
    let (closed_normally, control_done, data_done) = tokio::select! {biased;
        result=control_read=>{if let Err(error)=&result && error.kind()!=std::io::ErrorKind::UnexpectedEof {diagnostics.0.failed(error.kind());}(result.is_ok(), false, false)},
        result=data_read=>{if let Err(error)=result && error.kind()!=std::io::ErrorKind::UnexpectedEof {diagnostics.1.failed(error.kind());}(false, false, false)},
        result=&mut control_write=>{if let Err(error)=result {diagnostics.0.failed(error.kind());}(false, true, false)},
        result=&mut data_write=>{if let Err(error)=result {diagnostics.1.failed(error.kind());}(false, false, true)},
        _=stop.changed()=>(false, false, false),
    };
    // Another worker can accept the same application as soon as the client
    // observes EOF. Release the old name before dropping either socket half.
    let stopping = state.borrow().is_stopping();
    bound.reason = if stopping || closed_normally {
        TerminationReason::GracefulShutdown
    } else {
        TerminationReason::ControlDisconnect
    };
    let end_reason = bound.reason;
    drop(bound);
    log::info!(
        target:"runtime.session",
        "session_end boot={} session={} close_received={closed_normally} daemon_stopping={stopping} reason={end_reason:?}",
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
                "IPC shutdown drain deadline exceeded session={}",
                session.id
            ),
            Ok(Err(error)) => log::debug!(
                "IPC shutdown write failed session={} reason={:?}",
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
pub(crate) struct AdminPolicy {
    pub allowed_uids: std::collections::BTreeSet<u32>,
    pub require_admin_socket: bool,
}
impl AdminPolicy {
    #[cfg(test)]
    pub(crate) fn for_current_user() -> Self {
        let mut allowed_uids = std::collections::BTreeSet::new();
        // SAFETY: `geteuid` has no preconditions and always succeeds.
        allowed_uids.insert(unsafe { libc::geteuid() });
        Self {
            allowed_uids,
            require_admin_socket: false,
        }
    }
}

fn is_observer(frame: &Frame<Request>) -> bool {
    frame.lane == Lane::Control
        && frame.value.session.is_none()
        && frame.value.id != 0
        && matches!(
            frame.value.command,
            Command::Snapshot | Command::TraceRequests { .. }
        )
}

fn is_admin(frame: &Frame<Request>) -> bool {
    frame.lane == Lane::Control
        && frame.value.session.is_none()
        && frame.value.id != 0
        && matches!(
            frame.value.command,
            Command::ReloadSecurity | Command::PauseDomain { .. } | Command::ResumeDomain { .. }
        )
}

async fn reply_admin(
    mut stream: UnixStream,
    state: State,
    config: Configuration,
    admin_policy: AdminPolicy,
    frame: Frame<Request>,
    from_admin_socket: bool,
    mut stop: watch::Receiver<bool>,
) {
    let id = frame.value.id;
    let result = async {
        if !from_admin_socket && admin_policy.require_admin_socket {
            return Err(error(
                ErrorCode::NotOwner,
                "administrative command requires --admin-socket",
            ));
        }
        let peer = someipx_ipc::local_auth::peer_identity(&stream).map_err(|_| {
            error(
                ErrorCode::NotOwner,
                "failed to verify caller identity for administrative command",
            )
        })?;
        if !admin_policy.allowed_uids.contains(&peer.uid) {
            return Err(error(
                ErrorCode::NotOwner,
                "caller UID is not authorized for administrative commands",
            ));
        }
        state
            .borrow()
            .authorize_admin(id, &frame.value.command, &peer)?;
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
                let mut active = {
                    let mut runtime = state.borrow_mut();
                    runtime.pause_domain(&domain);
                    runtime.active_sd_domains()
                };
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
                let plans = {
                    let mut runtime = state.borrow_mut();
                    runtime.resume_domain(&domain);
                    runtime.take_direct_attachments()
                };
                for plan in plans {
                    let pair = plan.socket_pair();
                    state.borrow_mut().finish_direct_attachment(plan, pair);
                }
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
pub(crate) async fn serve_admin(
    mut stream: UnixStream,
    state: State,
    config: Configuration,
    admin_policy: AdminPolicy,
    stop: watch::Receiver<bool>,
) {
    if let Ok(Ok(frame)) = tokio::time::timeout(
        IPC_HANDSHAKE_TIMEOUT,
        read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME),
    )
    .await
    {
        if is_admin(&frame) {
            reply_admin(stream, state, config, admin_policy, frame, true, stop).await;
        } else if is_observer(&frame) {
            reply_observer(stream, state, frame, stop).await;
        } else if frame.value.id != 0 && frame.value.session.is_none() {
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
        }
    }
}

async fn reply_observer(
    mut stream: UnixStream,
    state: State,
    frame: Frame<Request>,
    mut stop: watch::Receiver<bool>,
) {
    let id = frame.value.id;
    let peer = someipx_ipc::local_auth::peer_identity(&stream).ok();
    if let Command::TraceRequests {
        service_id,
        method,
        seconds,
    } = frame.value.command
    {
        let capture = {
            let runtime = state.borrow();
            runtime
                .authorize_observer(id, &frame.value.command, peer.as_ref())
                .and_then(|()| runtime.request_trace.start(service_id, method, seconds))
        };
        let result = match capture {
            Ok(trace) => {
                // Trace connections are one-shot. EOF releases the window immediately.
                use tokio::io::AsyncReadExt;
                let mut byte = [0];
                tokio::select! {
                    _=tokio::time::sleep(std::time::Duration::from_secs(seconds.into()))=>{},
                    _=stop.changed()=>return,
                    _=stream.read(&mut byte)=>return,
                }
                Ok(Reply::Snapshot {
                    value: trace.finish(),
                })
            }
            Err(e) => Err(e),
        };
        let _ = send(
            &mut stream,
            &ServerMessage::Result { id, result },
            Lane::Control,
        )
        .await;
        return;
    }
    let permit = state.borrow().try_acquire_observer_snapshot_permit();
    let result = if permit.is_some() {
        let captured = state.borrow().capture_observer_snapshot(id, peer.as_ref());
        captured.map(|data| Reply::Snapshot {
            value: data.into_value(),
        })
    } else {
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
pub(crate) async fn serve_reserved(
    mut stream: UnixStream,
    state: State,
    config: Configuration,
    admin_policy: AdminPolicy,
    stop: watch::Receiver<bool>,
) {
    if let Ok(Ok(frame)) = tokio::time::timeout(
        IPC_HANDSHAKE_TIMEOUT,
        read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME),
    )
    .await
    {
        if is_observer(&frame) {
            reply_observer(stream, state, frame, stop).await;
        } else if is_admin(&frame) {
            reply_admin(stream, state, config, admin_policy, frame, false, stop).await;
        } else if frame.value.id != 0
            && frame.value.session.is_none()
            && matches!(frame.value.command, Command::Attach { .. })
        {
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
}
fn ipc_connection() -> someipx_runtime::connections::Connection {
    let connection = crate::execution::connection(someipx_runtime::connections::Identity {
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
    state: State,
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
                if error.kind() != std::io::ErrorKind::UnexpectedEof { ipc_connection().failed(error.kind()); }
                return;
            }
            Err(_) => { ipc_connection().failed(std::io::ErrorKind::TimedOut); return; }
        }
    };
    if is_observer(&first) {
        reply_observer(stream, state, first, stop).await;
        return;
    }
    if is_admin(&first) {
        reply_admin(stream, state, config, admin_policy, first, false, stop).await;
        return;
    }
    let diagnostic = ipc_connection();
    if matches!(first.value.command, Command::BindData { .. }) {
        bind_data(stream, permit, first, diagnostic).await;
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
    let source = format!(
        "application:{name}:{}",
        SOURCE.fetch_add(1, Ordering::Relaxed)
    );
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
    let target = crate::execution::session_worker(inferred_domain.as_deref());
    let stream = match stream.into_std() {
        Ok(stream) => stream,
        Err(_) => {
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
    let prepared = if target != crate::execution::current_worker() {
        match crate::execution::handoff(prepared, target) {
            Ok(()) => return,
            Err(prepared) => *prepared,
        }
    } else {
        prepared
    };
    run_prepared(prepared, state, config, allow_unconfigured, stop).await;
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
    state: State,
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
        Err(_) => {
            let _ = config.change(&source, None).await;
            return;
        }
    };
    let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let attached = {
        let mut runtime = state.borrow_mut();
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
            log::warn!(target:"runtime.session","attach rejected source={source:?} error={:?}",e.code);
            let _ = send(
                &mut stream,
                &ServerMessage::Result { id, result: Err(e) },
                Lane::Control,
            )
            .await;
        }
        Ok(session) => {
            let (local_client_id, e2e_client_ids) = state.borrow().attach_client_ids(session.id);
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
            crate::execution::record_session();
            let bound = BoundSession {
                state: state.clone(),
                session,
                reason: TerminationReason::ControlDisconnect,
            };
            let mut secret = [0u8; 32];
            if getrandom::fill(&mut secret).is_ok() {
                let credential = secret
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                if let Ok(expected_peer) = someipx_ipc::local_auth::peer_identity(&stream) {
                    state
                        .borrow_mut()
                        .set_peer_identity(session.id, expected_peer.clone());
                    let (tx, joined) = oneshot::channel();
                    bindings().lock().insert(
                        session,
                        Binding {
                            session,
                            expected_peer,
                            credential: credential.clone(),
                            sender: tx,
                        },
                    );
                    if send(
                        &mut stream,
                        &ServerMessage::Result {
                            id,
                            result: Ok(Reply::BindRequired {
                                session,
                                credential,
                            }),
                        },
                        Lane::Control,
                    )
                    .await
                    .is_ok()
                    {
                        let joined = tokio::select! {_=stop.changed()=>None,result=tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT,joined)=>result.ok().and_then(Result::ok)};
                        if let Some((data, _data_permit, data_diagnostic)) =
                            joined.and_then(|(s, permit, diagnostic)| {
                                UnixStream::from_std(s)
                                    .ok()
                                    .map(|stream| (stream, permit, diagnostic))
                            })
                            && send(
                                &mut stream,
                                &ServerMessage::Result {
                                    id,
                                    result: Ok(Reply::Attached {
                                        session,
                                        local_client_id,
                                        e2e_client_ids,
                                    }),
                                },
                                Lane::Control,
                            )
                            .await
                            .is_ok()
                        {
                            data_diagnostic.scope_from(&diagnostic);
                            dual(
                                stream,
                                data,
                                &state,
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
    let _ = config.change(&source, None).await;
}

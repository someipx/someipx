//! Dual-lane (Control + Data) IPC readers, writers, and data-lane binding handoff.

use super::{BoundSession, error, send};
use crate::{context::WorkerContext, execution::Admission};
use someipx_ipc::*;
use someipx_runtime::limits::*;
use someipx_runtime::{RuntimeLaneReceiver, RuntimeReceiver, SessionHandle};
use std::{rc::Rc, sync::Arc};
use tokio::{net::UnixStream, sync::watch};

pub(super) async fn bind_data(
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

pub(super) async fn lane_writer(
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

async fn control_writer(
    cw: &mut tokio::net::unix::OwnedWriteHalf,
    control_rx: &mut RuntimeLaneReceiver,
    ctx: &Rc<WorkerContext>,
) -> std::io::Result<()> {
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
            #[cfg(not(test))]
            let _ = ctx;
            send(cw, message, Lane::Control).await?;
        }
    }
    Ok(())
}

pub(super) async fn dual(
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
    let control_write = control_writer(&mut cw, &mut control_rx, ctx);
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
        result = control_read => {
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
        result = data_read => {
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
        result = &mut control_write => {
            match result {
                Ok(()) => (false, true, false, "control_write_closed", None),
                Err(error) => {
                    diagnostics.0.failed(error.kind());
                    (false, true, false, "control_write", Some(error))
                }
            }
        },
        result = &mut data_write => {
            match result {
                Ok(()) => (false, false, true, "data_write_closed", None),
                Err(error) => {
                    diagnostics.1.failed(error.kind());
                    (false, false, true, "data_write", Some(error))
                }
            }
        },
        _ = stop.changed() => (false, false, false, "daemon_stopping", None),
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

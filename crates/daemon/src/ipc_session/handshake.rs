//! Initial IPC connection handshake, worker handoff, and dual-lane session setup.

use super::admin::{AdminPolicy, is_admin, is_observer, reply_admin, reply_observer};
use super::lanes::{bind_data, dual};
use super::{Binding, BoundSession, error, send};
use crate::{Configuration, context::WorkerContext, execution::Admission};
use someipx_ipc::*;
use someipx_runtime::limits::*;
use someipx_runtime::{RuntimeReceiver, SessionHandle, runtime_channel};
use std::{rc::Rc, sync::Arc};
use tokio::{
    net::UnixStream,
    sync::{oneshot, watch},
};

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

fn infer_session_domain(
    declaration: Option<&someipx_config::ConfigDocument>,
    config: &Configuration,
) -> Option<String> {
    declaration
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
        .or_else(|| config.sole_domain())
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
        result = tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, async {
            read_message_async::<Request>(&mut rights::ControlReader::plain(&stream), MAX_FRAME).await
        }) => match result {
            Ok(Ok(frame)) => frame,
            Ok(Err(error)) => {
                if error.kind() != std::io::ErrorKind::UnexpectedEof {
                    ipc_connection(&ctx).failed(error.kind());
                }
                return;
            }
            Err(_) => {
                ipc_connection(&ctx).failed(std::io::ErrorKind::TimedOut);
                return;
            }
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
    let inferred_domain = infer_session_domain(declaration.as_ref(), &config);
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

#[allow(clippy::too_many_arguments)]
async fn complete_attached_session(
    mut stream: UnixStream,
    id: u64,
    session: SessionHandle,
    rx: RuntimeReceiver,
    ctx: &Rc<WorkerContext>,
    declaration: Option<&someipx_config::ConfigDocument>,
    diagnostic: someipx_runtime::connections::Connection,
    mut stop: watch::Receiver<bool>,
) {
    let local_client_id = session.local_client_id();
    let e2e_client_ids = session.e2e_client_ids();
    let raw_session = *session;
    diagnostic.session(session.id, "ipc_control");
    if let Some(doc) = declaration {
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
    static HS_FAIL_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::protocol();
    let mut secret = [0u8; 32];
    if let Err(err) = getrandom::fill(&mut secret) {
        if let Some(suppressed) = HS_FAIL_RATE.check() {
            log::warn!(
                target: "runtime.session",
                "event=handshake_aborted session={} stage=credential_rng error={err}{}",
                session.id,
                someipx_observability::Suppressed(suppressed)
            );
        }
        return;
    }
    let credential = secret
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let expected_peer = match someipx_ipc::local_auth::peer_identity(&stream) {
        Ok(peer) => peer,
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
            return;
        }
    };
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
        return;
    }
    let joined_res = tokio::select! {
        _ = stop.changed() => Err("daemon_stopping"),
        result = tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, joined) => match result {
            Ok(Ok(item)) => Ok(item),
            Ok(Err(_)) => Err("binding_cancelled"),
            Err(_) => Err("bind_data_timeout"),
        },
    };
    let (s, _data_permit, data_diagnostic) = match joined_res {
        Ok(item) => item,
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
            return;
        }
    };
    let data = match UnixStream::from_std(s) {
        Ok(data) => data,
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
            return;
        }
    };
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
        return;
    }
    data_diagnostic.scope_from(&diagnostic);
    dual(
        stream,
        data,
        ctx,
        bound,
        rx,
        stop,
        (diagnostic.clone(), data_diagnostic),
    )
    .await;
}

pub(crate) async fn run_prepared(
    prepared: PreparedSession,
    ctx: Rc<WorkerContext>,
    config: Configuration,
    allow_unconfigured: bool,
    stop: watch::Receiver<bool>,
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
            complete_attached_session(
                stream,
                id,
                session,
                rx,
                &ctx,
                declaration.as_ref(),
                diagnostic,
                stop,
            )
            .await;
        }
    }
    let _ = config.change(&source, None).await;
}

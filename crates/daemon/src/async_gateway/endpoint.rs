//! Gateway endpoint lifecycle: UDP/TCP/TLS/DTLS listeners and worker reconciliation.

#[cfg(unix)]
use super::connection::dtls_connection;
use super::connection::{
    ConnectionContext, Reader, connection_registered, tcp_connection, tls_connection,
};
#[cfg(unix)]
use super::invalid;
use super::registry::RegistryGuard;
use super::writer::{Binding, Writer};
use super::writer_datagram::datagram_writer;
use super::{Table, key};
use crate::context::WorkerContext;
use someipx_config::Transport;
use someipx_ipc::ServiceKey;
use std::{cell::RefCell, io, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AcceptErrorAction {
    /// Peer aborted/reset before `accept` completed or syscall interrupted; keep listening.
    Retry,
    /// Descriptor or buffer exhaustion; back off briefly without dropping the listener.
    Backoff,
    /// Listener descriptor itself is invalid; stop this worker for recovery.
    Fatal,
}

pub(super) fn classify_accept_error(error: &io::Error) -> AcceptErrorAction {
    if matches!(
        error.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) {
        return AcceptErrorAction::Retry;
    }
    #[cfg(unix)]
    if matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    ) {
        return AcceptErrorAction::Backoff;
    }
    AcceptErrorAction::Fatal
}

pub(super) struct EndpointConfig {
    pub(super) epoch: u64,
    pub(super) interface: String,
    pub(super) socket_buffers: someipx_config::SocketBuffers,
    pub(super) socket_qos: someipx_config::SocketQos,
    pub(super) tcp_keepalive: someipx_config::TcpKeepalive,
    pub(super) multicast_ttl: Option<u8>,
    pub(super) addr: SocketAddr,
    pub(super) transport: Transport,
    pub(super) budget: usize,
    pub(super) profile: Option<someipx_config::SecurityProfile>,
    pub(super) drain: bool,
    pub(super) tp_timeout_ms: u64,
    pub(super) tp_separation_time_us: u32,
    pub(super) receive_return_code: someipx_wire::ReceiveReturnCode,
}

pub(super) async fn endpoint(
    settings: EndpointConfig,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
) -> io::Result<()> {
    let result = endpoint_work(settings, table, ctx, stop, diagnostic.clone()).await;
    if let Err(error) = &result {
        diagnostic.failed(error.kind());
    }
    result
}

async fn run_udp_endpoint(
    settings: EndpointConfig,
    binding: Binding,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
    children: &mut JoinSet<()>,
) -> io::Result<()> {
    let raw = ctx.endpoints().udp(settings.addr, false)?;
    crate::udp_diagnostics::observe(&diagnostic, &raw, settings.socket_buffers);
    diagnostic.ready(Some(raw.local_addr()?), None);
    raw.set_nonblocking(true)?;
    if settings.drain {
        drain_udp(&raw).await;
    }
    someipx_platform::set_multicast_interface(&raw, settings.addr)?;
    let socket = Rc::new(tokio::net::UdpSocket::from_std(raw)?);
    let (writer, writes) = Writer::channel(binding.clone());
    let read = socket.clone();
    let write_active = writer.active.clone();
    let writer_binding = binding.clone();
    children.spawn_local(async move {
        datagram_writer(socket.as_ref(), writes, write_active, writer_binding, false).await;
    });
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Udp,
            peer: settings.addr,
            budget: settings.budget,
            tp_timeout_ms: settings.tp_timeout_ms,
            domain_tp_separation_time_us: settings.tp_separation_time_us,
            receive_return_code: settings.receive_return_code,
            diagnostic,
        },
        Reader::Udp(read),
        writer,
        None,
    )
    .await;
    Ok(())
}

type PlainTcpAdmitter = Rc<dyn Fn(tokio::net::TcpStream, SocketAddr)>;

#[allow(clippy::too_many_arguments)]
fn make_plain_tcp_admitter(
    addr: SocketAddr,
    tcp_tuning: someipx_config::SocketTuning,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    shared_children: Rc<RefCell<JoinSet<()>>>,
    children_added: Rc<tokio::sync::Notify>,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    binding: Binding,
) -> PlainTcpAdmitter {
    Rc::new(move |stream: tokio::net::TcpStream, peer: SocketAddr| {
        if shared_children.borrow().len() >= 64 {
            static TCP_CAP_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = TCP_CAP_RATE.check() {
                let dom = table
                    .borrow()
                    .first()
                    .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                log::warn!(
                    target: "network.listener",
                    "event=connection_cap_rejected domain={dom} transport=tcp local={addr} peer={peer} limit=64{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return;
        }
        let initial_services = table.borrow().clone();
        let connection = ctx.connection(someipx_runtime::connections::Identity {
            domain: initial_services
                .first()
                .map(|s| s.domain.clone())
                .unwrap_or_default(),
            services: initial_services.iter().map(key).collect(),
            role: "inbound",
            transport: "tcp",
            local: Some(addr),
            peer: Some(peer),
            recoverable: false,
        });
        if let Err(error) = someipx_platform::configure_async_tcp_stream(&stream, tcp_tuning) {
            connection.failed(error.kind());
            return;
        }
        connection.ready(None, None);
        connection.services(initial_services.iter().map(key).collect());
        let stream = Rc::new(stream);
        let (writer, writes) = Writer::channel(binding.clone());
        let registry_guard = RegistryGuard {
            ctx: ctx.clone(),
            generation: ctx.daemon().next_gateway_generation(),
        };
        ctx.gateway().register(
            &initial_services,
            peer,
            &Transport::Tcp,
            &writer,
            None,
            usize::MAX,
            0,
            registry_guard.generation,
        );
        let was_empty = shared_children.borrow().is_empty();
        shared_children.borrow_mut().spawn_local(tcp_connection(
            stream,
            peer,
            table.clone(),
            ctx.clone(),
            stop.clone(),
            (tp_timeout_ms, receive_return_code, connection),
            writer,
            writes,
            (registry_guard, initial_services),
        ));
        if was_empty {
            children_added.notify_one();
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_tls_inbound(
    addr: SocketAddr,
    peer: SocketAddr,
    stream: tokio::net::TcpStream,
    tcp_tuning: someipx_config::SocketTuning,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    profile: Option<someipx_config::SecurityProfile>,
    contexts: Option<crate::endpoint_pool::SecurityContexts>,
    shared_children: &Rc<RefCell<JoinSet<()>>>,
    table: &Table,
    ctx: &Rc<WorkerContext>,
    stop: &watch::Receiver<bool>,
    binding: &Binding,
) {
    if shared_children.borrow().len() >= 64 {
        static TLS_CAP_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = TLS_CAP_RATE.check() {
            let dom = table
                .borrow()
                .first()
                .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
            log::warn!(
                target: "network.listener",
                "event=connection_cap_rejected domain={dom} transport=tls local={addr} peer={peer} limit=64{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
        return;
    }
    let (table, child_ctx, child_stop, binding) =
        (table.clone(), ctx.clone(), stop.clone(), binding.clone());
    let connection = ctx.connection(someipx_runtime::connections::Identity {
        domain: table
            .borrow()
            .first()
            .map(|s| s.domain.clone())
            .unwrap_or_default(),
        services: table.borrow().iter().map(key).collect(),
        role: "inbound",
        transport: "tls",
        local: Some(addr),
        peer: Some(peer),
        recoverable: false,
    });
    shared_children.borrow_mut().spawn_local(async move {
        connection.handshaking();
        if let Some(acceptor) = contexts.and_then(|c| c.tls_server) {
            match someipx_platform::async_security::tls_accept(
                &acceptor,
                stream,
                tcp_tuning,
                Duration::from_millis(profile.unwrap().handshake_timeout_ms),
            )
            .await
            {
                Ok(tls) => {
                    tls_connection(
                        tls,
                        peer,
                        table,
                        child_ctx,
                        child_stop,
                        (
                            tp_timeout_ms,
                            receive_return_code,
                            connection.clone(),
                            binding,
                        ),
                    )
                    .await
                }
                Err(error) => {
                    connection.failed(error.kind());
                    let dom = table.borrow().first().map(|s| s.domain.clone());
                    child_ctx.runtime().record_flight_event(
                        "security",
                        "handshake_failed",
                        dom.as_deref(),
                        None,
                        None,
                        format!("transport=tls peer={peer} kind={:?}", error.kind()),
                    );
                    static TLS_ACCEPT_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = TLS_ACCEPT_RATE.check() {
                        log::warn!(
                            target: "network.connection",
                            "event=handshake_failed role=inbound domain={} transport=tls local={addr} peer={peer} kind={:?} detail={error}{}",
                            dom.as_deref().unwrap_or("-"),
                            error.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
        } else {
            connection.failed(io::ErrorKind::InvalidInput);
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_or_tls_endpoint(
    settings: EndpointConfig,
    contexts: Option<crate::endpoint_pool::SecurityContexts>,
    binding: Binding,
    table: Table,
    ctx: Rc<WorkerContext>,
    mut stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
) -> io::Result<()> {
    let raw = ctx
        .endpoints()
        .tcp(settings.addr, settings.transport == Transport::Tls)?;
    raw.set_nonblocking(true)?;
    if settings.drain {
        for _ in 0..4096 {
            match raw.accept() {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => break,
            }
            tokio::task::yield_now().await;
        }
    }
    let try_raw = if settings.transport == Transport::Tcp {
        Some(raw.try_clone()?)
    } else {
        None
    };
    let listener = tokio::net::TcpListener::from_std(raw)?;
    diagnostic.ready(Some(listener.local_addr()?), None);
    let shared_children: Rc<RefCell<JoinSet<()>>> = Rc::new(RefCell::new(JoinSet::new()));
    let children_added = Rc::new(tokio::sync::Notify::new());
    let tcp_tuning =
        someipx_config::SocketTuning::new(settings.socket_buffers.tcp(), settings.socket_qos)
            .with_tcp_keepalive(settings.tcp_keepalive);
    let admit_plain_tcp = make_plain_tcp_admitter(
        settings.addr,
        tcp_tuning,
        settings.tp_timeout_ms,
        settings.receive_return_code,
        shared_children.clone(),
        children_added.clone(),
        table.clone(),
        ctx.clone(),
        stop.clone(),
        binding.clone(),
    );
    let _tcp_hook_guard = try_raw.map(|try_raw| {
        let table = table.clone();
        let shared_children = shared_children.clone();
        let admit_plain_tcp = admit_plain_tcp.clone();
        let hook_ctx = ctx.clone();
        ctx.gateway().register_tcp_acceptor(
            hook_ctx,
            Rc::new(move |wanted: &ServiceKey| {
                if !table.borrow().iter().any(|s| key(s) == *wanted) {
                    return;
                }
                for _ in 0..64 {
                    if shared_children.borrow().len() >= 64 {
                        break;
                    }
                    match try_raw.accept() {
                        Ok((std_stream, peer)) => {
                            if std_stream.set_nonblocking(true).is_ok()
                                && let Ok(stream) = tokio::net::TcpStream::from_std(std_stream)
                            {
                                admit_plain_tcp(stream, peer);
                            }
                        }
                        Err(error)
                            if error.kind() != io::ErrorKind::WouldBlock
                                && classify_accept_error(&error) == AcceptErrorAction::Retry =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            }),
        )
    });
    let addr = settings.addr;
    loop {
        let has_children = !shared_children.borrow().is_empty();
        tokio::select! {
            biased;
            _ = binding.wait_invalidated() => break,
            _ = stop.changed() => break,
            _ = children_added.notified(), if !has_children => {},
            Some(joined) = std::future::poll_fn(|cx| shared_children.borrow_mut().poll_join_next(cx)), if has_children => {
                if let Err(err) = joined && err.is_panic() {
                    log::error!(
                        target: "network.listener",
                        "event=inbound_connection_panicked transport={} local={addr}",
                        crate::execution::transport(&settings.transport)
                    );
                }
            },
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => match classify_accept_error(&error) {
                        AcceptErrorAction::Retry => continue,
                        AcceptErrorAction::Backoff => {
                            static ACCEPT_BACKOFF_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = ACCEPT_BACKOFF_RATE.check() {
                                let dom = table
                                    .borrow()
                                    .first()
                                    .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                                log::warn!(
                                    target: "network.listener",
                                    "event=tcp_accept_backoff domain={dom} transport={} local={addr} error={error}{}",
                                    crate::execution::transport(&settings.transport),
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            tokio::select! {
                                biased;
                                _ = binding.wait_invalidated() => break,
                                _ = stop.changed() => break,
                                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            }
                            continue;
                        }
                        AcceptErrorAction::Fatal => return Err(error),
                    },
                };
                if settings.transport == Transport::Tcp {
                    admit_plain_tcp(stream, peer);
                } else {
                    spawn_tls_inbound(
                        addr,
                        peer,
                        stream,
                        tcp_tuning,
                        settings.tp_timeout_ms,
                        settings.receive_return_code,
                        settings.profile.clone(),
                        contexts.clone(),
                        &shared_children,
                        &table,
                        &ctx,
                        &stop,
                        &binding,
                    );
                }
            },
        }
    }
    drop(_tcp_hook_guard);
    shared_children.borrow_mut().abort_all();
    while std::future::poll_fn(|cx| shared_children.borrow_mut().poll_join_next(cx))
        .await
        .is_some()
    {}
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_dtls_endpoint(
    settings: EndpointConfig,
    contexts: Option<crate::endpoint_pool::SecurityContexts>,
    binding: Binding,
    table: Table,
    ctx: Rc<WorkerContext>,
    mut stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
    children: &mut JoinSet<()>,
) -> io::Result<()> {
    let addr = settings.addr;
    let raw = ctx.endpoints().udp(addr, true)?;
    crate::udp_diagnostics::observe(&diagnostic, &raw, settings.socket_buffers);
    raw.set_nonblocking(true)?;
    if settings.drain {
        drain_udp(&raw).await;
    }
    let profile = settings.profile.ok_or_else(|| invalid("DTLS profile"))?;
    let context = contexts
        .unwrap()
        .dtls_server
        .ok_or_else(|| invalid("DTLS identity"))?;
    let mut listener = someipx_platform::async_dtls::Listener::new(raw, context)?;
    diagnostic.ready(Some(listener.local_addr()?), None);
    let peers = Rc::new(RefCell::new(std::collections::BTreeSet::new()));
    loop {
        tokio::select! {
            biased;
            _ = binding.wait_invalidated() => break,
            _ = stop.changed() => break,
            Some(joined) = children.join_next(), if !children.is_empty() => {
                if let Err(err) = joined && err.is_panic() {
                    log::error!(
                        target: "network.listener",
                        "event=inbound_connection_panicked transport=dtls local={addr}"
                    );
                }
            },
            verified = listener.listen_verified() => {
                let (verified_client, raw_peer) = verified?;
                let peer = match someipx_platform::scope_socket_addr(raw_peer, &settings.interface) {
                    Ok(scoped) => scoped,
                    Err(error) => {
                        static DTLS_SCOPE_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = DTLS_SCOPE_RATE.check() {
                            log::warn!(
                                target: "network.listener",
                                "event=dtls_peer_scope_failed local={addr} peer={raw_peer} interface={} error={error}{}",
                                settings.interface,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        continue;
                    }
                };
                if peers.borrow().len() >= 32 || !peers.borrow_mut().insert(peer) {
                    static DTLS_CAP_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = DTLS_CAP_RATE.check() {
                        let dom = table
                            .borrow()
                            .first()
                            .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
                        let reason = if peers.borrow().len() >= 32 {
                            "peer_limit"
                        } else {
                            "duplicate_peer"
                        };
                        log::warn!(
                            target: "network.listener",
                            "event=connection_cap_rejected domain={dom} transport=dtls local={addr} peer={peer} reason={reason} active={} limit=32{}",
                            peers.borrow().len(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    continue;
                }
                let raw = someipx_platform::bind_reusable_udp(
                    addr,
                    &settings.interface,
                    someipx_config::SocketTuning::new(
                        settings.socket_buffers.udp(),
                        settings.socket_qos,
                    )
                    .with_multicast_ttl(settings.multicast_ttl),
                )?;
                let (table, child_ctx, child_stop, peers, binding) = (
                    table.clone(),
                    ctx.clone(),
                    stop.clone(),
                    peers.clone(),
                    binding.clone(),
                );
                let timeout = Duration::from_millis(profile.handshake_timeout_ms);
                let connection = ctx.connection(someipx_runtime::connections::Identity {
                    domain: table
                        .borrow()
                        .first()
                        .map(|s| s.domain.clone())
                        .unwrap_or_default(),
                    services: table.borrow().iter().map(key).collect(),
                    role: "inbound",
                    transport: "dtls",
                    local: Some(addr),
                    peer: Some(peer),
                    recoverable: false,
                });
                crate::udp_diagnostics::observe(&connection, &raw, settings.socket_buffers);
                connection.handshaking();
                let budget = settings.budget;
                let tp_timeout_ms = settings.tp_timeout_ms;
                let tp_separation_time_us = settings.tp_separation_time_us;
                let receive_return_code = settings.receive_return_code;
                children.spawn_local(async move {
                    match someipx_platform::async_dtls::Session::accept_verified(
                        verified_client,
                        raw,
                        peer,
                        timeout,
                        budget as u32,
                    )
                    .await
                    {
                        Ok(session) => {
                            dtls_connection(
                                session,
                                peer,
                                table,
                                child_ctx,
                                child_stop,
                                (
                                    tp_timeout_ms,
                                    tp_separation_time_us,
                                    receive_return_code,
                                    connection.clone(),
                                    binding,
                                ),
                            )
                            .await
                        }
                        Err(error) => {
                            connection.failed(error.kind());
                            let dom = table.borrow().first().map(|s| s.domain.clone());
                            child_ctx.runtime().record_flight_event(
                                "security",
                                "handshake_failed",
                                dom.as_deref(),
                                None,
                                None,
                                format!("transport=dtls peer={peer} kind={:?}", error.kind()),
                            );
                            static DTLS_ACCEPT_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = DTLS_ACCEPT_RATE.check() {
                                log::warn!(
                                    target: "network.connection",
                                    "event=handshake_failed role=inbound domain={} transport=dtls local={addr} peer={peer} kind={:?} detail={error}{}",
                                    dom.as_deref().unwrap_or("-"),
                                    error.kind(),
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                        }
                    }
                    peers.borrow_mut().remove(&peer);
                });
            },
        }
    }
    Ok(())
}

async fn endpoint_work(
    settings: EndpointConfig,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    diagnostic: someipx_runtime::connections::Connection,
) -> io::Result<()> {
    let contexts = settings
        .profile
        .as_ref()
        .map(|p| ctx.endpoints().security_profile(p))
        .transpose()?;
    let security = contexts.clone();
    let datagram = matches!(settings.transport, Transport::Udp | Transport::Dtls);
    let secure = matches!(settings.transport, Transport::Tls | Transport::Dtls);
    let endpoints = Arc::clone(ctx.endpoints());
    let endpoints_check = Arc::clone(&endpoints);
    let addr = settings.addr;
    let epoch = settings.epoch;
    let binding = Binding::new(endpoints, move || {
        endpoints_check.generation(addr, datagram, secure) == Some(epoch)
            && security
                .as_ref()
                .is_none_or(crate::endpoint_pool::SecurityContexts::current)
    });
    let mut children = JoinSet::new();
    let result = match settings.transport {
        Transport::Udp => {
            run_udp_endpoint(
                settings,
                binding,
                table,
                ctx,
                stop,
                diagnostic,
                &mut children,
            )
            .await
        }
        Transport::Tcp | Transport::Tls => {
            run_tcp_or_tls_endpoint(settings, contexts, binding, table, ctx, stop, diagnostic).await
        }
        Transport::Dtls => {
            #[cfg(unix)]
            {
                run_dtls_endpoint(
                    settings,
                    contexts,
                    binding,
                    table,
                    ctx,
                    stop,
                    diagnostic,
                    &mut children,
                )
                .await
            }
            #[cfg(not(unix))]
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DTLS backend unavailable",
            ))
        }
    };
    children.abort_all();
    while children.join_next().await.is_some() {}
    result
}

async fn drain_udp(socket: &std::net::UdpSocket) {
    let mut bytes = [0; 65536];
    for _ in 0..4096 {
        if socket.recv_from(&mut bytes).is_err() {
            break;
        }
        tokio::task::yield_now().await;
    }
}

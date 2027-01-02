//! Inbound network connection loop, response routing, and per-transport wrappers.

use super::codec_reply::{
    DirectResponder, encode_send, error, header, runtime_error_code, try_idle_tcp_response,
    try_idle_udp_response,
};
use super::connection_ingress::InboundDispatcher;
use super::registry::{RegistryGuard, SessionGuard};
#[cfg(unix)]
use super::writer::Binding;
use super::writer::{AssociationGuard, WriteJob, WriteScope, Writer, stream_writer_inner};
#[cfg(unix)]
use super::writer_datagram::datagram_writer_inner;
use super::{Table, key};
use crate::context::WorkerContext;
use crate::stream_send::RcTcpWrite;
use someipx_config::{EffectiveProvidedService, Transport};
use someipx_ipc::{Reply, ServerMessage};
use someipx_runtime::limits::*;
use someipx_runtime::runtime_channel;
use someipx_wire::protocol::return_code;
use someipx_wire::{Message, Reassembler, TcpDecoder, TpConfig};
use std::{
    cell::RefCell, collections::HashMap, io, net::SocketAddr, rc::Rc, sync::Arc, time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{mpsc, watch},
    task::JoinSet,
};

pub(super) enum Received<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
}

impl Received<'_> {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }

    pub(super) fn into_bytes(self) -> bytes::Bytes {
        match self {
            Self::Borrowed(bytes) => bytes::Bytes::copy_from_slice(bytes),
            Self::Owned(bytes) => bytes.into(),
        }
    }
}

pub(super) enum Reader {
    Stream(Box<dyn AsyncRead + Unpin>, SocketAddr),
    Tcp(Rc<tokio::net::TcpStream>, SocketAddr),
    Udp(Rc<tokio::net::UdpSocket>),
    #[cfg(unix)]
    Dtls(someipx_platform::async_dtls::Session, SocketAddr),
}

enum ReceiveChunk<'a> {
    Single(Received<'a>, SocketAddr),
    UdpBatch(usize),
}

impl Reader {
    fn direct_responder(&self) -> DirectResponder {
        match self {
            Self::Udp(socket) => DirectResponder::Udp(socket.clone()),
            Self::Tcp(stream, _) => DirectResponder::Tcp(stream.clone()),
            _ => DirectResponder::None,
        }
    }

    fn direct_udp(&self) -> Option<Rc<tokio::net::UdpSocket>> {
        match self {
            Self::Udp(socket) => Some(socket.clone()),
            _ => None,
        }
    }

    async fn receive<'a>(
        &mut self,
        buffer: &'a mut [u8],
        udp_batch: &mut Option<someipx_transport::datagram::UdpRecvBatch>,
    ) -> io::Result<ReceiveChunk<'a>> {
        match self {
            Self::Stream(read, peer) => {
                let n = read.read(buffer).await?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
                }
                Ok(ReceiveChunk::Single(
                    Received::Borrowed(&buffer[..n]),
                    *peer,
                ))
            }
            Self::Tcp(stream, peer) => loop {
                match stream.try_read(buffer) {
                    Ok(0) => {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed"));
                    }
                    Ok(n) => {
                        return Ok(ReceiveChunk::Single(
                            Received::Borrowed(&buffer[..n]),
                            *peer,
                        ));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        stream.readable().await?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            },
            Self::Udp(socket) => {
                let n = udp_batch
                    .as_mut()
                    .expect("UDP reader allocates receive batch")
                    .recv_from_batch(socket, 16)
                    .await?;
                Ok(ReceiveChunk::UdpBatch(n))
            }
            #[cfg(unix)]
            Self::Dtls(session, peer) => Ok(ReceiveChunk::Single(
                Received::Owned(session.receive(IDLE_CONNECTION_TIMEOUT).await?),
                *peer,
            )),
        }
    }
}

pub(super) struct ConnectionContext {
    pub(super) table: Table,
    pub(super) ctx: Rc<WorkerContext>,
    pub(super) stop: watch::Receiver<bool>,
    pub(super) transport: Transport,
    pub(super) peer: SocketAddr,
    pub(super) budget: usize,
    pub(super) tp_timeout_ms: u64,
    pub(super) domain_tp_separation_time_us: u32,
    pub(super) receive_return_code: someipx_wire::ReceiveReturnCode,
    pub(super) diagnostic: someipx_runtime::connections::Connection,
}

pub(super) struct ResponseRoute {
    pub(super) original: Message,
    pub(super) target: SocketAddr,
    pub(super) cfg: TpConfig,
    pub(super) tp_separation: Duration,
    pub(super) sample: Option<u64>,
}

pub(super) type RouteMap =
    Rc<RefCell<HashMap<u64, ResponseRoute, someipx_runtime::FastBuildHasher>>>;

async fn run_responder_loop(
    mut rx: someipx_runtime::RuntimeReceiver,
    routes: RouteMap,
    writer: Writer,
    trace: someipx_runtime::request_trace::RequestTrace,
    direct: DirectResponder,
    datagram: bool,
    responder_transport: &'static str,
) -> io::Result<()> {
    let mut burst = someipx_ipc::FrameBurst::default();
    while let Some(result) = burst.receive(rx.recv()).await {
        let ServerMessage::Result { id, result } = result else {
            continue;
        };
        let Some(ResponseRoute {
            original,
            target,
            cfg,
            tp_separation,
            sample,
        }) = routes.borrow_mut().remove(&id)
        else {
            continue;
        };
        let response = match result {
            Ok(Reply::Response {
                message_type,
                return_code,
                payload,
                ..
            }) => Some(Message {
                message_type,
                return_code,
                payload: payload.into_bytes(),
                ..header(&original)
            }),
            // PRS_SOMEIP_00191: E_NOT_REACHABLE(5)/E_TIMEOUT(6) are internal only.
            Err(e) => error(&original, runtime_error_code(e.code)),
            _ => None,
        };
        let mut scope = sample.map_or(WriteScope::Protocol, |id| {
            WriteScope::Traced(trace.clone(), id)
        });
        if let Some(response) = &response {
            match &direct {
                DirectResponder::Udp(socket) => {
                    if try_idle_udp_response(
                        socket.as_ref(),
                        &writer,
                        response,
                        target,
                        &cfg,
                        &scope,
                    )? {
                        continue;
                    }
                }
                DirectResponder::Tcp(stream) => {
                    match try_idle_tcp_response(stream.as_ref(), &writer, response, target, scope)?
                    {
                        None => continue,
                        Some(returned) => scope = returned,
                    }
                }
                DirectResponder::None => {}
            }
        }
        if let Some(response) = response
            && let Err(failure) = encode_send(
                &writer,
                &response,
                target,
                &cfg,
                datagram,
                false,
                tp_separation,
                scope,
            )
        {
            static RESP_REJECT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = RESP_REJECT_RATE.check() {
                log::warn!(
                    target: "network.egress",
                    "event=response_rejected transport={responder_transport} peer={target} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} reason={:?} detail={failure}{}",
                    original.service_id,
                    original.method_id,
                    original.client_id,
                    original.session_id,
                    failure.kind(),
                    someipx_observability::Suppressed(suppressed)
                );
            }
            if writer.tx.is_closed() {
                break;
            }
            if let Some(response) = error(&original, return_code::NOT_OK) {
                let _ = writer.send(
                    vec![response.encode().unwrap_or_default()],
                    target,
                    WriteScope::Protocol,
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) async fn connection(context: ConnectionContext, incoming: Reader, writer: Writer) {
    connection_registered(context, incoming, writer, None).await;
}

pub(super) async fn connection_registered(
    context: ConnectionContext,
    mut incoming: Reader,
    writer: Writer,
    pre_registered: Option<(RegistryGuard, Rc<Vec<EffectiveProvidedService>>)>,
) {
    let ConnectionContext {
        table,
        ctx,
        mut stop,
        transport,
        peer,
        budget,
        tp_timeout_ms,
        domain_tp_separation_time_us,
        receive_return_code,
        diagnostic,
    } = context;
    let runtime = Arc::clone(ctx.runtime());
    let (registry_guard, mut registered) = match pre_registered {
        Some((guard, initial)) => (guard, Some(initial)),
        None => (
            RegistryGuard {
                ctx: ctx.clone(),
                generation: ctx.daemon().next_gateway_generation(),
            },
            None,
        ),
    };
    let generation = registry_guard.generation;
    let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let session = match runtime.attach_network(format!("network-async-{generation}"), tx) {
        Ok(s) => s,
        Err(error) => {
            diagnostic.failed(io::ErrorKind::Other);
            let dom = table
                .borrow()
                .first()
                .map_or_else(|| "-".to_owned(), |s| s.domain.clone());
            static ATTACH_NET_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ATTACH_NET_RATE.check() {
                log::warn!(
                    target: "network.connection",
                    "event=inbound_session_attach_failed domain={dom} peer={peer} transport={} error={:?}{}",
                    crate::execution::transport(&transport),
                    error.code,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return;
        }
    };
    let _guard = SessionGuard {
        registry: registry_guard,
        session: session.clone(),
    };
    let datagram = matches!(transport, Transport::Udp | Transport::Dtls);
    let _association = AssociationGuard(writer.active.clone());
    let mut input = if matches!(incoming, Reader::Udp(_)) {
        Vec::new()
    } else if datagram {
        // DTLS must receive an entire datagram in one read.
        vec![0; 65536]
    } else {
        vec![0; TCP_READ_BYTES]
    };
    let mut udp_batch =
        matches!(incoming, Reader::Udp(_)).then(someipx_transport::datagram::UdpRecvBatch::new);
    let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
    let receiver = diagnostic.clone();
    let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
    if datagram {
        receiver.observe_datagram_budget(&receive_budget);
    }
    let reassembly = Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms)
        .observe_failures(move |peer, id, failure| {
            receiver.reassembly_failure(Some(peer), id, failure)
        });
    let trace = runtime.request_trace().clone();
    let routes: RouteMap = Rc::new(RefCell::new(HashMap::with_hasher(
        someipx_runtime::FastBuildHasher::new(),
    )));
    let mut tick = tokio::time::interval(NETWORK_RECONCILE);
    let direct = incoming.direct_responder();
    let direct_udp = incoming.direct_udp();
    let responder = run_responder_loop(
        rx,
        routes.clone(),
        writer.clone(),
        trace.clone(),
        direct,
        datagram,
        crate::execution::transport(&transport),
    );
    let mut dispatcher = InboundDispatcher {
        ctx: ctx.clone(),
        runtime,
        session,
        writer: writer.clone(),
        transport: transport.clone(),
        datagram,
        budget,
        tp_timeout_ms,
        domain_tp_separation_time_us,
        receive_return_code,
        diagnostic: diagnostic.clone(),
        trace,
        started: tokio::time::Instant::now(),
        routes,
        reassembly,
        peers: HashMap::with_hasher(someipx_runtime::FastBuildHasher::new()),
        operation: 0,
    };
    let binding_invalidated = writer.binding.wait_invalidated();
    let active_notify = writer.active.notifier();
    tokio::pin!(responder, binding_invalidated);
    let mut last_queue: Option<(usize, usize)> = None;
    loop {
        let services = table.borrow().clone();
        let queue_state = (
            writer.tx.max_capacity() - writer.tx.capacity(),
            writer.bytes.get(),
        );
        if last_queue != Some(queue_state) {
            diagnostic.queue(queue_state.0, Some(queue_state.1));
            last_queue = Some(queue_state);
        }
        if services.is_empty() || *stop.borrow() || !writer.binding.is_valid() {
            break;
        }
        if registered
            .as_ref()
            .is_none_or(|previous| !Rc::ptr_eq(previous, &services))
        {
            diagnostic.services(services.iter().map(key).collect());
            ctx.gateway().register(
                &services,
                peer,
                &transport,
                &writer,
                direct_udp.clone(),
                budget,
                domain_tp_separation_time_us,
                generation,
            );
            registered = Some(services.clone());
        }
        if !writer.active.is_alive() {
            break;
        }
        tokio::select! {
            biased;
            _ = active_notify.notified() => break,
            _ = &mut binding_invalidated => break,
            _ = stop.changed() => break,
            _ = writer.tx.closed() => {
                if !*stop.borrow() {
                    diagnostic.failed(writer.last_error.get().unwrap_or(io::ErrorKind::BrokenPipe));
                }
                break
            },
            _ = tick.tick(), if !dispatcher.reassembly.is_empty() || !dispatcher.peers.is_empty() => {
                dispatcher.expire_state();
            },
            result = &mut responder => {
                if let Err(error) = result {
                    diagnostic.failed(error.kind());
                }
                break;
            },
            data = incoming.receive(&mut input, &mut udp_batch) => {
                let chunk = match data {
                    Ok(chunk) => chunk,
                    Err(error) => {
                        if error.kind() != io::ErrorKind::UnexpectedEof {
                            diagnostic.failed(error.kind());
                        }
                        break;
                    }
                };
                match chunk {
                    ReceiveChunk::UdpBatch(batch_len) => {
                        if dispatcher.handle_udp_batch(&services, &incoming, &mut udp_batch, batch_len) {
                            break;
                        }
                    }
                    ReceiveChunk::Single(received_data, source) => {
                        if dispatcher
                            .handle_single_chunk(&services, &mut decoder, received_data, source)
                            .await
                        {
                            break;
                        }
                    }
                }
            },
        }
    }
    // Stop accepting subscriptions immediately, before graceful output drain.
    writer.active.revoke();
    writer.flush().await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn tcp_connection(
    stream: Rc<tokio::net::TcpStream>,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
    ),
    writer: Writer,
    writes: mpsc::Receiver<WriteJob>,
    pre_registered: (RegistryGuard, Rc<Vec<EffectiveProvidedService>>),
) {
    let (tp_timeout_ms, receive_return_code, diagnostic) = settings;
    let mut tasks = JoinSet::new();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(stream_writer_inner(
        RcTcpWrite(stream.clone()),
        writes,
        write_active,
        false,
        Some(peer),
        Some(write_error),
    ));
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Tcp,
            peer,
            budget: usize::MAX,
            tp_timeout_ms,
            domain_tp_separation_time_us: 0,
            receive_return_code,
            diagnostic,
        },
        Reader::Tcp(stream, peer),
        writer,
        Some(pre_registered),
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

pub(super) async fn tls_connection(
    stream: someipx_platform::async_security::TlsStream,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
        super::writer::Binding,
    ),
) {
    let (tp_timeout_ms, receive_return_code, diagnostic, binding) = settings;
    diagnostic.ready(None, None);
    let (read, write) = someipx_platform::async_security::split_tls(stream, ());
    let (writer, writes) = Writer::channel(binding);
    let registry_guard = RegistryGuard {
        ctx: ctx.clone(),
        generation: ctx.daemon().next_gateway_generation(),
    };
    let initial_services = table.borrow().clone();
    diagnostic.services(initial_services.iter().map(key).collect());
    ctx.gateway().register(
        &initial_services,
        peer,
        &Transport::Tls,
        &writer,
        None,
        usize::MAX,
        0,
        registry_guard.generation,
    );
    let mut tasks = JoinSet::new();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(stream_writer_inner(
        write,
        writes,
        write_active,
        true,
        Some(peer),
        Some(write_error),
    ));
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Tls,
            peer,
            budget: usize::MAX,
            tp_timeout_ms,
            domain_tp_separation_time_us: 0,
            receive_return_code,
            diagnostic,
        },
        Reader::Stream(Box::new(read), peer),
        writer,
        Some((registry_guard, initial_services)),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_millis(50), tasks.join_next()).await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(unix)]
pub(super) async fn dtls_connection(
    session: someipx_platform::async_dtls::Session,
    peer: SocketAddr,
    table: Table,
    ctx: Rc<WorkerContext>,
    stop: watch::Receiver<bool>,
    settings: (
        u64,
        u32,
        someipx_wire::ReceiveReturnCode,
        someipx_runtime::connections::Connection,
        Binding,
    ),
) {
    let (tp_timeout_ms, domain_tp_separation_time_us, receive_return_code, diagnostic, binding) =
        settings;
    diagnostic.ready(Some(session.local_addr().unwrap_or(peer)), Some(peer));
    let budget = session.plaintext_budget();
    let (writer, writes) = Writer::channel(binding.clone());
    let mut tasks = JoinSet::new();
    let reader = session.clone();
    let write_active = writer.active.clone();
    let write_error = writer.last_error.clone();
    tasks.spawn_local(async move {
        datagram_writer_inner(
            &session,
            writes,
            write_active,
            binding,
            true,
            Some(write_error),
        )
        .await;
    });
    connection_registered(
        ConnectionContext {
            table,
            ctx,
            stop,
            transport: Transport::Dtls,
            peer,
            budget,
            tp_timeout_ms,
            domain_tp_separation_time_us,
            receive_return_code,
            diagnostic,
        },
        Reader::Dtls(reader, peer),
        writer,
        None,
    )
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

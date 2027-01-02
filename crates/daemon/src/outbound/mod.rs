//! Shared client physical associations: one decoder for concurrent RPC and notification users.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.

mod actor;
mod connect;
#[cfg(unix)]
mod dtls;
mod notifications;
mod stream;
mod submit;
mod udp;
mod udp_io;

pub use notifications::Notifications;
#[cfg(unix)]
pub(crate) use udp::{UdpReceiverTask, run_udp_receiver};

#[cfg(test)]
use actor::{actor_at, handle_event};
#[cfg(test)]
use connect::connect;
#[cfg(test)]
use stream::stream;
#[cfg(test)]
use udp::{datagram, datagram_receive_loop};
#[cfg(test)]
use udp_io::{
    ReceiveBurst, UDP_BATCH_SIZE, UdpSocketHandle, UdpWriteHandle, datagram_batch_events,
    deliver_datagram_event, write_udp_request_unpaced,
};

use crate::context::WorkerContext;
#[cfg(test)]
use someipx_config::SecurityProfile;
use someipx_config::{ClientIdPrefix, ServiceContract, Transport};
use someipx_protocol::outbound::{OutboundPendingKey, OutboundWireHeader};
use someipx_protocol::time::{FineMonoTime, MonoTime};
#[cfg(test)]
use someipx_protocol::{
    call::TerminalKind,
    outbound::{OutboundAssociationCore, OutboundResponseDecision},
};
use someipx_runtime::limits::*;
use someipx_wire::{Message, TpConfig};
#[cfg(test)]
use someipx_wire::{
    Reassembler,
    protocol::{message_type, return_code},
    segment_parts,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    io,
    net::SocketAddr,
    rc::{Rc, Weak},
    sync::{Arc, Weak as SyncWeak},
    task::Poll,
    time::Duration,
};
#[cfg(test)]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::Instant,
};

pub(super) type SharedMembers = Arc<parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>>;

pub(super) fn failure(kind: io::ErrorKind, message: impl Into<String>) -> io::Error {
    io::Error::new(kind, message.into())
}

pub(super) fn protocol(e: someipx_wire::Error) -> io::Error {
    failure(
        if e == someipx_wire::Error::ResourceExhausted {
            io::ErrorKind::OutOfMemory
        } else {
            io::ErrorKind::InvalidData
        },
        e.to_string(),
    )
}

pub(super) fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| failure(io::ErrorKind::TimedOut, "request deadline"))
}

struct Reservation {
    used: Rc<Cell<usize>>,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let cur = self.used.get();
        debug_assert!(cur >= self.bytes, "outbound byte reservation underflow");
        if let Some(next) = cur.checked_sub(self.bytes) {
            self.used.set(next);
        }
    }
}

type Permit = Rc<Reservation>;

struct Cancellation(Rc<Cell<bool>>);

impl Drop for Cancellation {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

struct Call {
    runtime_call: Option<(Arc<someipx_runtime::Runtime>, u64)>,
    cancelled: Rc<Cell<bool>>,
    service_id: u16,
    major: u8,
    method: u16,
    ordinary_e2e: bool,
    wire_prefix: Option<[u8; 8]>,
    payload: someipx_ipc::Payload,
    ff: bool,
    tp_separation: Duration,
    deadline: Instant,
    result: oneshot::Sender<io::Result<Option<Message>>>,
    permit: Permit,
}

struct Inner {
    ctx: Rc<WorkerContext>,
    route: crate::remote::Route,
    service: Arc<ServiceContract>,
    network_interface: String,
    network_generation: Option<u64>,
    client_id_prefix: ClientIdPrefix,
    local: SocketAddr,
    socket_buffers: someipx_config::SocketBuffers,
    domain_qos: someipx_config::DomainQos,
    tcp_keepalive: someipx_config::TcpKeepalive,
    multicast_ttl: Option<u8>,
    tp_timeout_ms: u64,
    tp_separation_time_us: u32,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    budget: usize,
    security: Option<crate::endpoint_pool::SecurityContexts>,
    actors: RefCell<HashMap<Transport, Rc<Association>>>,
    used: Rc<Cell<usize>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        for (transport, association) in self.actors.borrow().iter() {
            let other_method = association
                .shared
                .method_members
                .borrow()
                .iter()
                .filter_map(SyncWeak::upgrade)
                .any(|member| {
                    member.key() == self.service.key() && !Arc::ptr_eq(&member, &self.service)
                });
            let notifications = association
                .shared
                .notifications
                .borrow()
                .contains_key(&(self.service.service_id, self.service.major));
            if !other_method && !notifications {
                let key = &self.service.key();
                self.ctx.connections().forget_outbound(
                    &someipx_ipc::ServiceKey {
                        domain: key.domain.clone(),
                        service_id: key.service_id,
                        instance_id: key.instance_id,
                        major: key.major,
                    },
                    crate::execution::transport(transport),
                    Some(association.definition.target),
                );
            }
            association.shared.bump_members();
            association.shared.wake.notify_one();
        }
    }
}

#[derive(Clone)]
pub struct Outbound {
    inner: Rc<Inner>,
}

impl Outbound {
    pub fn new(
        ctx: Rc<WorkerContext>,
        route: crate::remote::Route,
        domain: &someipx_config::Domain,
        security: Option<crate::endpoint_pool::SecurityContexts>,
    ) -> Self {
        let network_generation = ctx.host().generation(domain);
        Self {
            inner: Rc::new(Inner {
                ctx,
                service: Arc::new(route.interface.clone()),
                local: SocketAddr::new(domain.address, 0),
                route,
                network_interface: domain.interface.clone(),
                network_generation,
                client_id_prefix: domain.client_id_prefix,
                socket_buffers: domain.socket_buffers,
                domain_qos: domain.qos,
                tcp_keepalive: domain.tcp_keepalive,
                multicast_ttl: domain.multicast_ttl,
                tp_timeout_ms: domain.tp_reassembly_timeout_ms,
                tp_separation_time_us: domain.tp_separation_time_us,
                receive_return_code: crate::host::receive_return_code(domain),
                budget: someipx_config::UDP_DATAGRAM_BUDGET,
                security,
                actors: RefCell::new(HashMap::new()),
                used: Rc::new(Cell::new(0)),
            }),
        }
    }

    fn resolve_or_acquire_association(
        &self,
        transport: Transport,
        network_generation: u64,
    ) -> io::Result<Rc<Association>> {
        let id = transport.clone();
        if let Some(existing) = self.inner.actors.borrow().get(&id).cloned() {
            return Ok(existing);
        }
        let definition = Definition {
            ctx: self.inner.ctx.clone(),
            socket_buffers: self.inner.socket_buffers,
            socket_qos: self
                .inner
                .domain_qos
                .for_transport(&transport)
                .merge_override(self.inner.service.qos),
            tcp_keepalive: self.inner.tcp_keepalive,
            multicast_ttl: self.inner.multicast_ttl,
            network_interface: self.inner.network_interface.clone(),
            network_generation,
            network_address: self.inner.local.ip(),
            client_id_prefix: self.inner.client_id_prefix,
            interface: self.inner.route.interface.clone(),
            target: someipx_platform::scope_socket_addr(
                self.inner.route.endpoint(&transport).ok_or_else(|| {
                    failure(
                        io::ErrorKind::NotConnected,
                        "remote transport endpoint missing",
                    )
                })?,
                &self.inner.network_interface,
            )?,
            local: someipx_platform::scope_socket_addr(
                if transport == Transport::Udp {
                    self.inner
                        .route
                        .static_subscription
                        .as_ref()
                        .filter(|s| !s.local_endpoint.ip().is_multicast())
                        .map_or(self.inner.local, |s| s.local_endpoint)
                } else {
                    self.inner.local
                },
                &self.inner.network_interface,
            )?,
            tp_timeout_ms: self.inner.tp_timeout_ms,
            receive_return_code: self.inner.receive_return_code,
            budget: self.inner.budget,
            security: if matches!(transport, Transport::Tls | Transport::Dtls) {
                self.inner.security.clone()
            } else {
                None
            },
            transport,
        };
        let association = acquire(definition, self.inner.service.clone())?;
        let mut methods = association.shared.method_members.borrow_mut();
        methods.retain(|member| member.strong_count() != 0);
        methods.push(Arc::downgrade(&self.inner.service));
        drop(methods);
        self.inner
            .actors
            .borrow_mut()
            .insert(id, association.clone());
        Ok(association)
    }

    pub async fn call(
        &self,
        runtime_call: Option<(Arc<someipx_runtime::Runtime>, u64)>,
        method: u16,
        payload: impl Into<someipx_ipc::Payload>,
        wire_prefix: Option<[u8; 8]>,
        ff: bool,
        timeout: Duration,
    ) -> io::Result<Option<Message>> {
        let payload = payload.into();
        let member = self
            .inner
            .route
            .interface
            .methods
            .iter()
            .find(|m| m.id == method)
            .ok_or_else(|| failure(io::ErrorKind::InvalidInput, "unknown remote method"))?;
        if member.fire_and_forget != ff {
            return Err(failure(
                io::ErrorKind::InvalidInput,
                "method semantics/payload budget",
            ));
        }
        if timeout.is_zero() {
            return Err(failure(io::ErrorKind::TimedOut, "request deadline"));
        }
        if matches!(member.transport, Transport::Tls | Transport::Dtls)
            && self
                .inner
                .security
                .as_ref()
                .is_none_or(|security| !security.current())
        {
            return Err(failure(
                io::ErrorKind::NotConnected,
                "client security context is no longer current",
            ));
        }
        let network_generation = self
            .inner
            .network_generation
            .filter(|generation| {
                self.inner
                    .ctx
                    .host()
                    .network_generation(&self.inner.network_interface, self.inner.local.ip())
                    == Some(*generation)
            })
            .ok_or_else(|| {
                failure(
                    io::ErrorKind::NotConnected,
                    "outbound network generation is no longer online",
                )
            })?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| failure(io::ErrorKind::InvalidInput, "deadline overflow"))?;
        let used = self.inner.used.get();
        if payload.len() > NETWORK_QUEUE_BYTES - used {
            return Err(failure(io::ErrorKind::WouldBlock, "outbound payload quota"));
        }
        self.inner.used.set(used + payload.len());
        let permit = Rc::new(Reservation {
            used: self.inner.used.clone(),
            bytes: payload.len(),
        });
        let association =
            self.resolve_or_acquire_association(member.transport.clone(), network_generation)?;
        let ordinary_e2e = self
            .inner
            .service
            .member_e2e(method)
            .is_some_and(|c| !c.protection.profile.method());
        let cancelled = Rc::new(Cell::new(false));
        let _cancellation = Cancellation(cancelled.clone());
        let tp_separation = Duration::from_micros(u64::from(
            self.inner
                .service
                .effective_tp_separation_time_us(method, self.inner.tp_separation_time_us),
        ));
        let (tx, rx) = oneshot::channel();
        association
            .requests
            .try_send(Call {
                runtime_call,
                cancelled,
                service_id: self.inner.service.service_id,
                major: self.inner.service.major,
                method,
                ordinary_e2e,
                wire_prefix,
                payload,
                ff,
                tp_separation,
                deadline,
                result: tx,
                permit,
            })
            .map_err(|_| failure(io::ErrorKind::WouldBlock, "outbound request queue full"))?;
        tokio::time::timeout_at(deadline, rx)
            .await
            .map_err(|_| failure(io::ErrorKind::TimedOut, "request deadline"))?
            .map_err(|_| failure(io::ErrorKind::ConnectionAborted, "connection actor closed"))?
    }
}

pub(super) fn local_binding(
    route: &crate::remote::Route,
    domain: &someipx_config::Domain,
    transport: &Transport,
) -> SocketAddr {
    route
        .static_subscription
        .as_ref()
        .filter(|subscription| {
            *transport == Transport::Udp && !subscription.local_endpoint.ip().is_multicast()
        })
        .map(|subscription| subscription.local_endpoint)
        .unwrap_or_else(|| SocketAddr::new(domain.address, 0))
}

#[derive(Clone)]
pub struct Readiness {
    pub(crate) local: Rc<Cell<Option<SocketAddr>>>,
    pub(crate) active: Rc<Cell<bool>>,
    pub(super) failure: Rc<RefCell<Option<(io::ErrorKind, String)>>>,
}

impl Readiness {
    pub(crate) fn new() -> Self {
        Self {
            local: Rc::new(Cell::new(None)),
            active: Rc::new(Cell::new(false)),
            failure: Rc::new(RefCell::new(None)),
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.active.get().then(|| self.local.get()).flatten()
    }

    pub(super) fn fail(&self, kind: io::ErrorKind, message: &str) {
        self.active.set(false);
        *self.failure.borrow_mut() = Some((kind, message.into()));
    }
}

pub(super) struct NotificationSink {
    pub(super) token: Rc<()>,
    pub(super) sender: mpsc::Sender<Message>,
    pub(super) wake: Rc<tokio::sync::Notify>,
}

pub(super) struct Shared {
    pub(super) readiness: RefCell<Readiness>,
    pub(super) reserved_client: Cell<Option<Rc<ClientId>>>,
    pub(super) client_id: Cell<u16>,
    pub(super) members: SharedMembers,
    pub(super) members_version: Cell<u64>,
    pub(super) method_members: RefCell<Vec<SyncWeak<ServiceContract>>>,
    pub(super) notifications: RefCell<HashMap<(u16, u8), NotificationSink>>,
    pub(super) wake: tokio::sync::Notify,
    pub(super) diagnostic: RefCell<Option<someipx_runtime::connections::Connection>>,
    #[cfg(test)]
    last_udp: RefCell<Option<UdpSocketHandle>>,
}

impl Shared {
    pub(super) fn new() -> Self {
        Self {
            readiness: RefCell::new(Readiness::new()),
            reserved_client: Cell::new(None),
            client_id: Cell::new(0),
            members: Arc::new(parking_lot::RwLock::new(Vec::new())),
            members_version: Cell::new(1),
            method_members: RefCell::new(Vec::new()),
            notifications: RefCell::new(HashMap::new()),
            wake: tokio::sync::Notify::new(),
            diagnostic: RefCell::new(None),
            #[cfg(test)]
            last_udp: RefCell::new(None),
        }
    }

    pub(super) fn bump_members(&self) {
        self.members_version
            .set(self.members_version.get().wrapping_add(1));
    }

    pub(super) fn service_keys(&self) -> Vec<someipx_ipc::ServiceKey> {
        let mut services: Vec<_> = self
            .members
            .read()
            .iter()
            .filter_map(SyncWeak::upgrade)
            .map(|s| someipx_ipc::ServiceKey {
                domain: s.domain.clone(),
                service_id: s.service_id,
                instance_id: s.instance_id,
                major: s.major,
            })
            .collect();
        services.sort();
        services.dedup();
        services
    }

    pub(super) fn wake_consumers(&self) {
        for sink in self.notifications.borrow().values() {
            sink.wake.notify_one();
        }
    }

    fn publish(&self, connection: &Connection) {
        *self.readiness.borrow_mut() = connection.readiness.clone();
        *self.diagnostic.borrow_mut() = Some(connection.diagnostic.clone());
        self.wake_consumers();
    }
}

struct Association {
    definition: Definition,
    requests: mpsc::Sender<Call>,
    shared: Rc<Shared>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Association {
    fn drop(&mut self) {
        self.shared.readiness.borrow().fail(
            io::ErrorKind::ConnectionAborted,
            "physical association owner released",
        );
        // Losing a failed receiver during an internal retry is not withdrawal
        // of the application's subscription intent. Its fault stays indexed
        // until recovery or explicit release_notifications.
        self.task.abort();
    }
}

#[derive(Default)]
pub(crate) struct OutboundRegistry {
    associations: RefCell<Vec<Weak<Association>>>,
}

fn same_physical(a: &Definition, b: &Definition) -> bool {
    a.interface.domain == b.interface.domain
        && a.network_interface == b.network_interface
        && a.network_generation == b.network_generation
        && a.client_id_prefix == b.client_id_prefix
        && a.local == b.local
        && a.target == b.target
        && a.transport == b.transport
        && a.socket_buffers == b.socket_buffers
        && a.socket_qos == b.socket_qos
        && a.tcp_keepalive == b.tcp_keepalive
        && a.multicast_ttl == b.multicast_ttl
        && a.security
            .as_ref()
            .map(|context| context.context_generation)
            == b.security
                .as_ref()
                .map(|context| context.context_generation)
        && a.tp_timeout_ms == b.tp_timeout_ms
        && a.receive_return_code == b.receive_return_code
        && a.budget == b.budget
}

// Reuse the runtime-scoped Client ID pool shared with Ordinary Profile E2E apps.
pub(super) type ClientId = someipx_runtime::ClientIdLease;

pub(super) fn allocate_client_id(
    ctx: &WorkerContext,
    prefix: ClientIdPrefix,
    transport: &Transport,
    tp_timeout_ms: u64,
) -> io::Result<Rc<ClientId>> {
    ctx.client_ids()
        .allocate(
            prefix,
            someipx_runtime::client_id_quarantine(transport, tp_timeout_ms),
        )
        .map(Rc::new)
}

fn new_association(definition: Definition, next: u32) -> io::Result<Rc<Association>> {
    let client_id = allocate_client_id(
        &definition.ctx,
        definition.client_id_prefix,
        &definition.transport,
        definition.tp_timeout_ms,
    )?;
    let (requests, receiver) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let shared = Rc::new(Shared::new());
    shared.reserved_client.set(Some(client_id));
    let task = tokio::task::spawn_local(actor::actor_at(
        definition.clone(),
        receiver,
        next,
        shared.clone(),
    ));
    Ok(Rc::new(Association {
        definition,
        requests,
        shared,
        task,
    }))
}

fn acquire(definition: Definition, service: Arc<ServiceContract>) -> io::Result<Rc<Association>> {
    let ctx = definition.ctx.clone();
    let mut entries = ctx.outbound().associations.borrow_mut();
    entries.retain(|entry| entry.strong_count() != 0);
    let association = if let Some(existing) = entries
        .iter()
        .filter_map(Weak::upgrade)
        .find(|a| same_physical(&a.definition, &definition))
    {
        existing
    } else {
        let association = new_association(definition, 1)?;
        entries.push(Rc::downgrade(&association));
        association
    };
    let mut members = association.shared.members.write();
    members.retain(|member| member.strong_count() != 0);
    members.push(Arc::downgrade(&service));
    drop(members);
    association.shared.bump_members();
    association.shared.wake.notify_one();
    Ok(association)
}

/// Subscription intent was explicitly withdrawn. Preserve a shared physical
/// fault when the same service still has a method user for that peer.
pub fn release_notifications(
    ctx: &WorkerContext,
    service: &someipx_ipc::ServiceKey,
    transport: &Transport,
) {
    let method_peers = ctx
        .outbound()
        .associations
        .borrow()
        .iter()
        .filter_map(Weak::upgrade)
        .filter(|a| {
            a.definition.interface.domain == service.domain && &a.definition.transport == transport
        })
        .filter(|a| {
            a.shared
                .method_members
                .borrow()
                .iter()
                .filter_map(SyncWeak::upgrade)
                .any(|member| {
                    member.domain == service.domain
                        && member.service_id == service.service_id
                        && member.instance_id == service.instance_id
                        && member.major == service.major
                })
        })
        .map(|a| a.definition.target)
        .collect();
    ctx.connections().forget_unused_outbound(
        service,
        crate::execution::transport(transport),
        &method_peers,
    );
}

pub(super) fn known_tp(
    members: &parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>,
    message: &Message,
) -> bool {
    members
        .read()
        .iter()
        .filter_map(SyncWeak::upgrade)
        .any(|s| {
            s.service_id == message.service_id
                && s.major == message.interface_version
                && (s.methods.iter().any(|m| m.id == message.method_id)
                    || s.events.iter().any(|e| e.id == message.method_id))
        })
}

#[derive(Clone)]
pub(super) struct Definition {
    pub(super) ctx: Rc<WorkerContext>,
    pub(super) socket_buffers: someipx_config::SocketBuffers,
    pub(super) socket_qos: someipx_config::SocketQos,
    pub(super) tcp_keepalive: someipx_config::TcpKeepalive,
    pub(super) multicast_ttl: Option<u8>,
    pub(super) network_interface: String,
    pub(super) network_generation: u64,
    pub(super) network_address: std::net::IpAddr,
    pub(super) client_id_prefix: ClientIdPrefix,
    pub(super) interface: ServiceContract,
    pub(super) target: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) tp_timeout_ms: u64,
    pub(super) receive_return_code: someipx_wire::ReceiveReturnCode,
    pub(super) budget: usize,
    pub(super) security: Option<crate::endpoint_pool::SecurityContexts>,
    pub(super) transport: Transport,
}

impl Definition {
    pub(super) fn binding_current(&self) -> bool {
        self.ctx
            .host()
            .network_generation(&self.network_interface, self.network_address)
            == Some(self.network_generation)
            && self
                .security
                .as_ref()
                .is_none_or(crate::endpoint_pool::SecurityContexts::current)
    }
}

#[inline]
pub(super) fn fine_from_instant(origin: Instant, at: Instant) -> FineMonoTime {
    FineMonoTime::from_nanos(at.saturating_duration_since(origin).as_nanos())
}

#[inline]
pub(super) fn mono_from_instant(origin: Instant, at: Instant) -> MonoTime {
    MonoTime::from_micros(
        at.saturating_duration_since(origin)
            .as_micros()
            .min(u64::MAX as u128) as u64,
    )
}

#[inline]
pub(super) fn wire_header(message: &Message) -> OutboundWireHeader {
    OutboundWireHeader {
        service_id: message.service_id,
        method_id: message.method_id,
        client_id: message.client_id,
        session_id: message.session_id,
        interface_version: message.interface_version,
        message_type: message.message_type,
        return_code: message.return_code,
    }
}

/// Execution-layer resources for one pending outbound request, indexed by the
/// exact [`OutboundPendingKey`] owned by [`OutboundAssociationCore`].
struct PendingResources {
    job_id: u64,
    result: oneshot::Sender<io::Result<Option<Message>>>,
    sent: Rc<Cell<Option<FineMonoTime>>>,
    _permit: Permit,
}

struct SendJob {
    job_id: u64,
    origin: Instant,
    runtime_call: Option<(Arc<someipx_runtime::Runtime>, u64)>,
    binding: Rc<Definition>,
    _permit: Permit,
    cancelled: Rc<Cell<bool>>,
    sent: Rc<Cell<Option<FineMonoTime>>>,
    message: Message,
    ff: bool,
    /// Bytes of the 16-byte stream header + payload already written directly.
    stream_offset: usize,
    cfg: TpConfig,
    tp_separation: Duration,
    deadline: Instant,
}

impl SendJob {
    pub(super) fn mark_written(&self) {
        self.mark_written_at(Instant::now());
    }

    pub(super) fn mark_written_at(&self, at: Instant) {
        self.sent.set(Some(fine_from_instant(self.origin, at)));
        if let Some((runtime, token)) = &self.runtime_call {
            runtime.outbound_written(*token);
        }
    }
}

pub(super) type PendingKey = OutboundPendingKey;

pub(super) fn pending_key_of(message: &Message) -> PendingKey {
    OutboundPendingKey {
        service_id: message.service_id,
        method_id: message.method_id,
        client_id: message.client_id,
        session_id: message.session_id,
    }
}

pub(super) enum Event {
    Message(Message, Instant),
    Rejected(Message, io::Error, Instant),
    Sent(PendingKey, u64),
    Failed(io::Error),
}

struct Connection {
    writer: mpsc::Sender<SendJob>,
    writer_busy: Rc<Cell<bool>>,
    events: mpsc::Receiver<Event>,
    tasks: JoinSet<()>,
    udp: Option<udp_io::UdpSocketHandle>,
    tcp: Option<Rc<tokio::net::TcpStream>>,
    client: Option<Rc<ClientId>>,
    budget: usize,
    diagnostic: someipx_runtime::connections::Connection,
    readiness: Readiness,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.readiness.fail(
            io::ErrorKind::ConnectionAborted,
            "physical association closed",
        );
        self.tasks.abort_all();
    }
}

/// Check immediately before every resumed I/O poll and independently wake a
/// blocked operation when its actual network or prepared security binding ends.
pub(super) async fn while_bound<T>(
    binding: &Definition,
    future: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let invalidated = binding
        .ctx
        .endpoints()
        .wait_invalidated(|| binding.binding_current());
    tokio::pin!(future, invalidated);
    std::future::poll_fn(|cx| {
        if !binding.binding_current() || invalidated.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(failure(
                io::ErrorKind::ConnectionAborted,
                "association binding changed during I/O",
            )));
        }
        future.as_mut().poll(cx)
    })
    .await
}

#[cfg(test)]
#[path = "../internal_tests/outbound_tests/mod.rs"]
mod tests;

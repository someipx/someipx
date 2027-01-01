//! Shared client physical associations: one decoder for concurrent RPC and notification users.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use crate::context::WorkerContext;
use crate::stream_send::RcTcpWrite;
use someipx_config::{ClientIdPrefix, SecurityProfile, ServiceContract, Transport};
use someipx_protocol::call::TerminalKind;
use someipx_protocol::outbound::{
    OrdinaryE2eStreamKey, OutboundAssociationCore, OutboundFfSentDecision,
    OutboundIncomingDecision, OutboundPendingKey, OutboundRejectedDecision,
    OutboundResponseDecision, OutboundSubmitError, OutboundWireHeader,
};
use someipx_protocol::time::{FineMonoTime, MonoTime};
use someipx_runtime::limits::*;
use someipx_wire::protocol::{HEADER_BYTES, message_type, return_code};
use someipx_wire::{
    Message, Reassembler, TcpDecoder, TpConfig, decode_datagram, decode_datagram_owned,
    segment_parts,
};
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    io,
    net::SocketAddr,
    rc::{Rc, Weak},
    sync::{Arc, Weak as SyncWeak},
    task::Poll,
    time::Duration,
};
type SharedMembers = Arc<parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>>;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time::{Instant, sleep_until},
};
fn failure(kind: io::ErrorKind, message: impl Into<String>) -> io::Error {
    io::Error::new(kind, message.into())
}
fn protocol(e: someipx_wire::Error) -> io::Error {
    failure(
        if e == someipx_wire::Error::ResourceExhausted {
            io::ErrorKind::OutOfMemory
        } else {
            io::ErrorKind::InvalidData
        },
        e.to_string(),
    )
}
fn remaining(deadline: Instant) -> io::Result<Duration> {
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
    runtime_call: Option<(std::sync::Arc<someipx_runtime::Runtime>, u64)>,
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
    pub async fn call(
        &self,
        runtime_call: Option<(std::sync::Arc<someipx_runtime::Runtime>, u64)>,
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
        let transport = member.transport.clone();
        let id = transport.clone();
        let existing = self.inner.actors.borrow().get(&id).cloned();
        let association = if let Some(association) = existing {
            association
        } else {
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
            association
        };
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
fn local_binding(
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
    failure: Rc<RefCell<Option<(io::ErrorKind, String)>>>,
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
    fn fail(&self, kind: io::ErrorKind, message: &str) {
        self.active.set(false);
        *self.failure.borrow_mut() = Some((kind, message.into()));
    }
}
struct NotificationSink {
    token: Rc<()>,
    sender: mpsc::Sender<Message>,
    wake: Rc<tokio::sync::Notify>,
}
struct Shared {
    readiness: RefCell<Readiness>,
    reserved_client: Cell<Option<Rc<ClientId>>>,
    client_id: Cell<u16>,
    members: SharedMembers,
    members_version: Cell<u64>,
    method_members: RefCell<Vec<SyncWeak<ServiceContract>>>,
    notifications: RefCell<HashMap<(u16, u8), NotificationSink>>,
    wake: tokio::sync::Notify,
    diagnostic: RefCell<Option<someipx_runtime::connections::Connection>>,
    #[cfg(test)]
    last_udp: RefCell<Option<UdpSocketHandle>>,
}
impl Shared {
    fn new() -> Self {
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
    fn bump_members(&self) {
        self.members_version
            .set(self.members_version.get().wrapping_add(1));
    }
    fn service_keys(&self) -> Vec<someipx_ipc::ServiceKey> {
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
    fn wake_consumers(&self) {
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
type ClientId = someipx_runtime::ClientIdLease;
fn allocate_client_id(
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
    let task =
        tokio::task::spawn_local(actor_at(definition.clone(), receiver, next, shared.clone()));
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
pub struct Notifications {
    association: Rc<Association>,
    _service: Arc<ServiceContract>,
    token: Rc<()>,
    key: (u16, u8),
    messages: mpsc::Receiver<Message>,
    observed: Cell<Option<usize>>,
}
impl Drop for Notifications {
    fn drop(&mut self) {
        let mut sinks = self.association.shared.notifications.borrow_mut();
        if sinks
            .get(&self.key)
            .is_some_and(|sink| Rc::ptr_eq(&sink.token, &self.token))
        {
            sinks.remove(&self.key);
        }
        self.association.shared.wake.notify_one();
    }
}
impl Notifications {
    pub fn connect(
        ctx: Rc<WorkerContext>,
        domain: &someipx_config::Domain,
        route: &crate::remote::Route,
        security: Option<SecurityProfile>,
        transport: Transport,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        let security = if matches!(transport, Transport::Tls | Transport::Dtls) {
            Some(
                ctx.endpoints()
                    .security_profile(security.as_ref().ok_or_else(|| {
                        failure(
                            io::ErrorKind::PermissionDenied,
                            "notification security profile missing",
                        )
                    })?)?,
            )
        } else {
            None
        };
        let network_generation = ctx.host().generation(domain).ok_or_else(|| {
            failure(
                io::ErrorKind::NotConnected,
                "notification network is offline",
            )
        })?;
        let definition = Definition {
            ctx,
            socket_buffers: domain.socket_buffers,
            socket_qos: domain
                .qos
                .for_transport(&transport)
                .merge_override(route.interface.qos),
            tcp_keepalive: domain.tcp_keepalive,
            multicast_ttl: domain.multicast_ttl,
            network_interface: domain.interface.clone(),
            network_generation,
            network_address: domain.address,
            client_id_prefix: domain.client_id_prefix,
            interface: route.interface.clone(),
            target: someipx_platform::scope_socket_addr(
                route.endpoint(&transport).ok_or_else(|| {
                    failure(io::ErrorKind::NotConnected, "notification endpoint missing")
                })?,
                &domain.interface,
            )?,
            local: someipx_platform::scope_socket_addr(
                local_binding(route, domain, &transport),
                &domain.interface,
            )?,
            tp_timeout_ms: domain.tp_reassembly_timeout_ms,
            receive_return_code: crate::host::receive_return_code(domain),
            budget: someipx_config::UDP_DATAGRAM_BUDGET,
            security,
            transport,
        };
        let service = Arc::new(route.interface.clone());
        let association = acquire(definition, service.clone())?;
        if association
            .shared
            .readiness
            .borrow()
            .failure
            .borrow()
            .is_some()
        {
            *association.shared.readiness.borrow_mut() = Readiness::new();
        }
        let key = (service.service_id, service.major);
        let token = Rc::new(());
        let (sender, messages) = mpsc::channel(2);
        if association.shared.notifications.borrow().contains_key(&key) {
            return Err(failure(
                io::ErrorKind::AlreadyExists,
                "notification receiver already registered",
            ));
        }
        association.shared.notifications.borrow_mut().insert(
            key,
            NotificationSink {
                token: token.clone(),
                sender,
                wake,
            },
        );
        association.shared.wake.notify_one();
        Ok(Self {
            association,
            _service: service,
            token,
            key,
            messages,
            observed: Cell::new(None),
        })
    }
    pub fn readiness(&self) -> Readiness {
        if !self.association.definition.binding_current() {
            self.association.shared.readiness.borrow().fail(
                io::ErrorKind::ConnectionAborted,
                "association binding changed",
            );
            self.association.shared.wake.notify_one();
        }

        self.association.shared.readiness.borrow().clone()
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if !self.association.definition.binding_current() {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "notification association binding changed",
            ));
        }

        let readiness = self.readiness();
        let identity = Rc::as_ptr(&readiness.active) as usize;
        if self
            .observed
            .get()
            .is_some_and(|previous| previous != identity)
        {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "notification association replaced",
            ));
        }
        if let Some((kind, message)) = &*readiness.failure.borrow() {
            return Err(failure(*kind, message.clone()));
        }
        let local = readiness.local_addr().ok_or_else(|| {
            failure(
                io::ErrorKind::WouldBlock,
                "notification association connecting",
            )
        })?;
        self.observed.set(Some(identity));
        Ok(local)
    }
    pub fn has_messages(&self) -> bool {
        !self.messages.is_empty()
    }
    pub fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        if let Err(error) = self.local_addr() {
            return Err(
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) {
                    error
                } else {
                    failure(io::ErrorKind::ConnectionAborted, error.to_string())
                },
            );
        }
        self.messages
            .try_recv()
            .map(|message| (message, self.association.definition.target))
            .map_err(|e| {
                failure(
                    if matches!(e, mpsc::error::TryRecvError::Empty) {
                        io::ErrorKind::WouldBlock
                    } else {
                        io::ErrorKind::ConnectionAborted
                    },
                    "notification inbox unavailable",
                )
            })
    }
    pub fn abandon(&self) {
        self.association.shared.wake.notify_one();
    }
}
fn known_tp(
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
struct Definition {
    ctx: Rc<WorkerContext>,
    socket_buffers: someipx_config::SocketBuffers,
    socket_qos: someipx_config::SocketQos,
    tcp_keepalive: someipx_config::TcpKeepalive,
    multicast_ttl: Option<u8>,
    network_interface: String,
    network_generation: u64,
    network_address: std::net::IpAddr,
    client_id_prefix: ClientIdPrefix,
    interface: ServiceContract,
    target: SocketAddr,
    local: SocketAddr,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    budget: usize,
    security: Option<crate::endpoint_pool::SecurityContexts>,
    transport: Transport,
}
impl Definition {
    fn binding_current(&self) -> bool {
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
fn fine_from_instant(origin: Instant, at: Instant) -> FineMonoTime {
    FineMonoTime::from_nanos(at.saturating_duration_since(origin).as_nanos())
}

#[inline]
fn mono_from_instant(origin: Instant, at: Instant) -> MonoTime {
    MonoTime::from_micros(
        at.saturating_duration_since(origin)
            .as_micros()
            .min(u64::MAX as u128) as u64,
    )
}

#[inline]
fn wire_header(message: &Message) -> OutboundWireHeader {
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
    runtime_call: Option<(std::sync::Arc<someipx_runtime::Runtime>, u64)>,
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
    fn mark_written(&self) {
        self.mark_written_at(Instant::now());
    }
    fn mark_written_at(&self, at: Instant) {
        self.sent.set(Some(fine_from_instant(self.origin, at)));
        if let Some((runtime, token)) = &self.runtime_call {
            runtime.outbound_written(*token);
        }
    }
}

type PendingKey = OutboundPendingKey;

fn pending_key_of(message: &Message) -> PendingKey {
    OutboundPendingKey {
        service_id: message.service_id,
        method_id: message.method_id,
        client_id: message.client_id,
        session_id: message.session_id,
    }
}

enum Event {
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
    udp: Option<UdpSocketHandle>,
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
async fn while_bound<T>(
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
async fn write_stream_from<W: AsyncWrite + Unpin>(
    write: &mut W,
    header: &[u8; 16],
    payload: &[u8],
    offset: usize,
) -> io::Result<()> {
    if offset == 0 {
        return crate::stream_send::write_frame(write, header, payload).await;
    }
    if offset < 16 {
        let mut h = offset;
        let mut p = 0usize;
        while h < 16 || p < payload.len() {
            let written = if h < 16 && p < payload.len() {
                write
                    .write_vectored(&[
                        io::IoSlice::new(&header[h..]),
                        io::IoSlice::new(&payload[p..]),
                    ])
                    .await?
            } else if h < 16 {
                write.write(&header[h..]).await?
            } else {
                write.write(&payload[p..]).await?
            };
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial stream write",
                ));
            }
            let take = written.min(16 - h);
            h += take;
            p += written - take;
        }
        return Ok(());
    }
    let tail = &payload[offset - 16..];
    if !tail.is_empty() {
        write.write_all(tail).await?;
    }
    Ok(())
}
async fn plain_tcp(
    socket: tokio::net::TcpStream,
    client: Rc<ClientId>,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let readiness = Readiness::new();
    readiness.local.set(local);
    readiness.active.set(true);
    let stream = Rc::new(socket);
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, mut jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let reader_tx = tx.clone();
    let reader_readiness = readiness.clone();
    let reader_diagnostic = diagnostic.clone();
    let writer_readiness = readiness.clone();
    let read_stream = stream.clone();
    let read_client = client.clone();
    tasks.spawn_local(async move {
        let _client = read_client;
        let mut bytes = vec![0u8; TCP_READ_BYTES];
        let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
        loop {
            let read_result = loop {
                match read_stream.try_read(&mut bytes) {
                    Ok(n) => break Ok(n),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if let Err(e) = read_stream.readable().await {
                            break Err(e);
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            match read_result {
                Ok(0) => {
                    reader_readiness.fail(io::ErrorKind::UnexpectedEof, "remote stream closed");
                    let _ = reader_tx
                        .send(Event::Failed(failure(
                            io::ErrorKind::UnexpectedEof,
                            "remote stream closed",
                        )))
                        .await;
                    break;
                }
                Ok(n) => {
                    let received_at = Instant::now();
                    match decoder.push(&bytes[..n]) {
                        Ok(messages) => {
                            for message in messages {
                                let event = Event::Message(message, received_at);
                                match reader_tx.try_send(event) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(event)) => {
                                        if reader_tx.send(event).await.is_err() {
                                            return;
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                                }
                            }
                        }
                        Err(e) => {
                            for message in decoder.take_valid_prefix() {
                                if reader_tx
                                    .send(Event::Message(message, received_at))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            reader_diagnostic.decode_failure(&e);
                            reader_readiness.fail(io::ErrorKind::InvalidData, &e.to_string());
                            let _ = reader_tx.send(Event::Failed(protocol(e))).await;
                            break;
                        }
                    }
                }
                Err(e) => {
                    reader_readiness.fail(e.kind(), &e.to_string());
                    let _ = reader_tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
    });
    let write_stream = stream.clone();
    let busy = writer_busy.clone();
    tasks.spawn_local(async move {
        let _client = client;
        let mut write = RcTcpWrite(write_stream);
        while let Some(job) = jobs.recv().await {
            if job.stream_offset == 0 && (job.cancelled.get() || Instant::now() >= job.deadline) {
                continue;
            }
            busy.set(true);
            let result = match job.message.encode_header() {
                Ok(header) => {
                    let total = 16 + job.message.payload.len();
                    let mut offset = job.stream_offset;
                    let mut immediate = Ok(());
                    if offset < total && job.binding.binding_current() {
                        let parts = if offset < 16 {
                            [
                                io::IoSlice::new(&header[offset..]),
                                io::IoSlice::new(&job.message.payload),
                            ]
                        } else {
                            [
                                io::IoSlice::new(&[]),
                                io::IoSlice::new(&job.message.payload[offset - 16..]),
                            ]
                        };
                        let active = if offset < 16 && !job.message.payload.is_empty() {
                            &parts[..]
                        } else if offset < 16 {
                            &parts[..1]
                        } else {
                            &parts[1..]
                        };
                        match write.0.try_write_vectored(active) {
                            Ok(0) => {
                                immediate = Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "partial stream write",
                                ));
                            }
                            Ok(n) => offset += n,
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(e) => immediate = Err(e),
                        }
                    }
                    match immediate {
                        Ok(()) if offset >= total => Ok(()),
                        Ok(()) => tokio::time::timeout_at(
                            job.deadline,
                            while_bound(
                                &job.binding,
                                write_stream_from(
                                    &mut write,
                                    &header,
                                    &job.message.payload,
                                    offset,
                                ),
                            ),
                        )
                        .await
                        .map_err(|_| failure(io::ErrorKind::TimedOut, "stream send deadline"))
                        .and_then(|v| v),
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(protocol(e)),
            };
            busy.set(false);
            match result {
                Ok(()) => {
                    // PRS_SOMEIP_00928: commit the fact before awaiting the
                    // event queue; the reader may enqueue a response first.
                    job.mark_written();
                    if job.ff
                        && tx
                            .send(Event::Sent(pending_key_of(&job.message), job.job_id))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    writer_readiness.fail(e.kind(), &e.to_string());
                    let _ = tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
        let _ = write.shutdown().await;
    });
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: Some(stream),
        client: None,
        budget: usize::MAX,
        diagnostic,
        readiness,
    }
}
#[cfg(test)]
async fn stream<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    socket: S,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let (read, write) = tokio::io::split(socket);
    stream_halves(read, write, diagnostic, local, receive_return_code).await
}
async fn stream_halves<R: AsyncRead + Unpin + 'static, W: AsyncWrite + Unpin + 'static>(
    mut read: R,
    mut write: W,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let readiness = Readiness::new();
    readiness.local.set(local);
    readiness.active.set(true);
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, mut jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let reader_tx = tx.clone();
    let reader_readiness = readiness.clone();
    let reader_diagnostic = diagnostic.clone();
    let writer_readiness = readiness.clone();
    tasks.spawn_local(async move {
        let mut bytes = vec![0u8; TCP_READ_BYTES];
        let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
        loop {
            match read.read(&mut bytes).await {
                Ok(0) => {
                    reader_readiness.fail(io::ErrorKind::UnexpectedEof, "remote stream closed");
                    let _ = reader_tx
                        .send(Event::Failed(failure(
                            io::ErrorKind::UnexpectedEof,
                            "remote stream closed",
                        )))
                        .await;
                    break;
                }
                Ok(n) => {
                    let received_at = Instant::now();
                    match decoder.push(&bytes[..n]) {
                        Ok(messages) => {
                            for message in messages {
                                let event = Event::Message(message, received_at);
                                match reader_tx.try_send(event) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(event)) => {
                                        if reader_tx.send(event).await.is_err() {
                                            return;
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                                }
                            }
                        }
                        Err(e) => {
                            for message in decoder.take_valid_prefix() {
                                if reader_tx
                                    .send(Event::Message(message, received_at))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            reader_diagnostic.decode_failure(&e);
                            reader_readiness.fail(io::ErrorKind::InvalidData, &e.to_string());
                            let _ = reader_tx.send(Event::Failed(protocol(e))).await;
                            break;
                        }
                    }
                }
                Err(e) => {
                    reader_readiness.fail(e.kind(), &e.to_string());
                    let _ = reader_tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
    });
    let busy = writer_busy.clone();
    tasks.spawn_local(async move {
        while let Some(job) = jobs.recv().await {
            if job.cancelled.get() || Instant::now() >= job.deadline {
                continue;
            }
            busy.set(true);
            let result = match job.message.encode_header() {
                Ok(header) => tokio::time::timeout_at(
                    job.deadline,
                    while_bound(
                        &job.binding,
                        crate::stream_send::write_frame(&mut write, &header, &job.message.payload),
                    ),
                )
                .await
                .map_err(|_| failure(io::ErrorKind::TimedOut, "stream send deadline"))
                .and_then(|v| v),
                Err(e) => Err(protocol(e)),
            };
            busy.set(false);
            match result {
                Ok(()) => {
                    // PRS_SOMEIP_00928: commit the fact before awaiting the
                    // event queue; the reader may enqueue a response first.
                    job.mark_written();
                    if job.ff
                        && tx
                            .send(Event::Sent(pending_key_of(&job.message), job.job_id))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    writer_readiness.fail(e.kind(), &e.to_string());
                    let _ = tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
        let _ = write.shutdown().await;
    });
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: None,
        client: None,
        budget: usize::MAX,
        diagnostic,
        readiness,
    }
}
/// Preserve the bounded FIFO send while incomplete TP messages continue to
/// expire. Cancelling and recreating the send on each tick could lose its slot.
async fn deliver_datagram_event(
    event: Event,
    sender: &mpsc::Sender<Event>,
    reassembly: &mut Reassembler,
    origin: Instant,
    expiry: &mut tokio::time::Interval,
) -> Result<(), mpsc::error::SendError<Event>> {
    let event = match sender.try_send(event) {
        Ok(()) => return Ok(()),
        Err(mpsc::error::TrySendError::Full(event)) => event,
        Err(mpsc::error::TrySendError::Closed(event)) => return Err(mpsc::error::SendError(event)),
    };
    let send = sender.send(event);
    tokio::pin!(send);
    loop {
        tokio::select! {
            result = &mut send => return result,
            // PRS_SOMEIP_00379 applies even when the application cannot yet
            // accept a complete response or its resource-rejection event.
            _ = expiry.tick() => reassembly.expire(origin.elapsed().as_millis() as u64),
        }
    }
}
const UDP_BATCH_SIZE: usize = 16;
// A short recvmmsg does not imply Pending: the next datagram may already
// be ready. Bound consecutive work even when every receive completes inline
// so the same reactor can drain SDK session queues.
#[derive(Default)]
struct ReceiveBurst {
    count: usize,
    saw_tp: bool,
}

impl ReceiveBurst {
    fn capacity(&self) -> usize {
        let limit = if self.saw_tp {
            NETWORK_DATAGRAM_BURST
        } else {
            UDP_BATCH_SIZE
        };
        (limit - self.count).min(UDP_BATCH_SIZE)
    }

    async fn account(&mut self, count: usize, saw_tp: bool) {
        self.count += count;
        self.saw_tp |= saw_tp;
        if self.capacity() == 0 {
            *self = Self::default();
            tokio::task::yield_now().await;
        }
    }
}

/// Process every message in this receive batch before a downstream await.
/// Otherwise a queued prefix could move a later TP segment's reception time.
#[allow(clippy::too_many_arguments)]
fn datagram_batch_events(
    mut frames: &[&[u8]],
    receive_return_code: someipx_wire::ReceiveReturnCode,
    members: &parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>,
    reassembly: &mut Reassembler,
    origin: Instant,
    received_at: Instant,
    diagnostic: &someipx_runtime::connections::Connection,
    out: &mut Vec<Event>,
) -> bool {
    let received_ms = received_at.duration_since(origin).as_millis() as u64;
    let mut saw_tp = false;
    while let Some((&raw, rest)) = frames.split_first() {
        frames = rest;
        let single_frame = raw.len() >= HEADER_BYTES
            && (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize).checked_add(8)
                == Some(raw.len());
        if !single_frame {
            saw_tp |= datagram_events(
                decode_datagram(raw, usize::MAX, receive_return_code),
                members,
                reassembly,
                origin,
                received_at,
                diagnostic,
                out,
            );
            continue;
        }
        let (header, payload) = match Message::decode_borrowed(raw, usize::MAX, receive_return_code)
        {
            Ok(decoded) => decoded,
            Err(error) => {
                diagnostic.decode_failure(&error);
                continue;
            }
        };
        let is_tp = header.message_type & message_type::TP_FLAG != 0;
        saw_tp |= is_tp;
        if is_tp && !known_tp(members, &header) {
            continue;
        }
        let fields = Message {
            payload: Default::default(),
            ..header
        };
        match reassembly.push_borrowed(1, header, payload, received_ms) {
            Ok(Some(message)) => out.push(Event::Message(message, received_at)),
            Ok(None) if !frames.is_empty() => {
                // Connected UDP fixes the peer. Equal frame size and identical
                // SOME/IP header imply the same validated member, session and code.
                let mut bodies = [&[][..]; UDP_BATCH_SIZE - 1];
                let mut count = 0;
                for (body, next) in bodies.iter_mut().zip(frames) {
                    if next.len() != raw.len() || next[..HEADER_BYTES] != raw[..HEADER_BYTES] {
                        break;
                    }
                    *body = &next[HEADER_BYTES..];
                    count += 1;
                }
                let used = reassembly.extend_contiguous(1, &fields, &bodies[..count], received_ms);
                frames = &frames[used..];
            }
            Err(someipx_wire::Error::ResourceExhausted) => out.push(Event::Rejected(
                fields,
                protocol(someipx_wire::Error::ResourceExhausted),
                received_at,
            )),
            Ok(None) | Err(_) => {}
        }
    }
    saw_tp
}
fn datagram_events(
    messages: Vec<Result<Message, someipx_wire::Error>>,
    members: &parking_lot::RwLock<Vec<SyncWeak<ServiceContract>>>,
    reassembly: &mut Reassembler,
    origin: Instant,
    received_at: Instant,
    diagnostic: &someipx_runtime::connections::Connection,
    out: &mut Vec<Event>,
) -> bool {
    let received_ms = received_at.duration_since(origin).as_millis() as u64;
    let mut saw_tp = false;
    for frame in messages {
        let message = match frame {
            Ok(message) => message,
            Err(error) => {
                diagnostic.decode_failure(&error);
                continue;
            }
        };
        let is_tp = message.message_type & message_type::TP_FLAG != 0;
        if is_tp {
            saw_tp = true;
            if !known_tp(members, &message) {
                continue;
            }
        }
        let header_fields = (
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
            message.interface_version,
            message.message_type,
            message.return_code,
        );
        match reassembly.push(1, message, received_ms) {
            Ok(Some(message)) => out.push(Event::Message(message, received_at)),
            Err(someipx_wire::Error::ResourceExhausted) => out.push(Event::Rejected(
                Message {
                    service_id: header_fields.0,
                    method_id: header_fields.1,
                    client_id: header_fields.2,
                    session_id: header_fields.3,
                    interface_version: header_fields.4,
                    message_type: header_fields.5,
                    return_code: header_fields.6,
                    payload: Default::default(),
                },
                protocol(someipx_wire::Error::ResourceExhausted),
                received_at,
            )),
            _ => {}
        }
    }
    saw_tp
}
struct PacedSendJob {
    job: SendJob,
    segments: Vec<someipx_wire::Segment>,
    next_index: usize,
    next_send: tokio::time::Instant,
}

#[cfg(test)]
#[derive(Default)]
struct UdpSendStats {
    direct_sends: Cell<usize>,
    direct_would_block: Cell<usize>,
    queued_jobs: Cell<usize>,
    batch_calls: Cell<usize>,
    batch_segments: Cell<usize>,
    batch_would_block: Cell<usize>,
    single_segment_sends: Cell<usize>,
    async_writable_waits: Cell<usize>,
    writable_fd_registrations: Cell<usize>,
    yields: Cell<usize>,
}

#[cfg(test)]
#[derive(Default)]
struct UdpTestFaults {
    try_send_would_block: usize,
    try_send_error: Option<io::ErrorKind>,
    batch_plan: VecDeque<io::Result<usize>>,
}

#[derive(Clone)]
enum UdpSocketKind {
    Local(Rc<tokio::net::UdpSocket>),
    #[cfg(unix)]
    Offloaded(Rc<std::net::UdpSocket>),
}

#[derive(Clone)]
struct UdpSocketHandle {
    kind: UdpSocketKind,
    #[cfg(test)]
    stats: Rc<UdpSendStats>,
    #[cfg(test)]
    faults: Rc<RefCell<UdpTestFaults>>,
}

impl UdpSocketHandle {
    fn local(socket: Rc<tokio::net::UdpSocket>) -> Self {
        Self {
            kind: UdpSocketKind::Local(socket),
            #[cfg(test)]
            stats: Rc::new(UdpSendStats::default()),
            #[cfg(test)]
            faults: Rc::new(RefCell::new(UdpTestFaults::default())),
        }
    }

    #[cfg(unix)]
    fn offloaded(socket: Rc<std::net::UdpSocket>) -> Self {
        Self {
            kind: UdpSocketKind::Offloaded(socket),
            #[cfg(test)]
            stats: Rc::new(UdpSendStats::default()),
            #[cfg(test)]
            faults: Rc::new(RefCell::new(UdpTestFaults::default())),
        }
    }

    #[cfg(test)]
    fn is_local(&self) -> bool {
        matches!(self.kind, UdpSocketKind::Local(_))
    }

    fn local_socket(&self) -> Option<&Rc<tokio::net::UdpSocket>> {
        match &self.kind {
            UdpSocketKind::Local(socket) => Some(socket),
            #[cfg(unix)]
            UdpSocketKind::Offloaded(_) => None,
        }
    }

    fn raw_try_send(&self, buf: &[u8]) -> io::Result<usize> {
        loop {
            let result = match &self.kind {
                UdpSocketKind::Local(socket) => socket.try_send(buf),
                #[cfg(unix)]
                UdpSocketKind::Offloaded(raw) => raw.send(buf),
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        #[cfg(test)]
        {
            let mut faults = self.faults.borrow_mut();
            if let Some(kind) = faults.try_send_error.take() {
                return Err(io::Error::new(kind, "injected udp try_send error"));
            }
            if faults.try_send_would_block > 0 {
                faults.try_send_would_block -= 1;
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
        }
        self.raw_try_send(buf)
    }

    #[cfg(any(target_os = "linux", test))]
    fn try_send_segments(&self, segments: &[someipx_wire::Segment]) -> Option<io::Result<usize>> {
        if segments.len() <= 1 {
            return None;
        }
        #[cfg(test)]
        if let Some(scripted) = self.faults.borrow_mut().batch_plan.pop_front() {
            return Some(match scripted {
                Err(e) => Err(e),
                Ok(0) => Ok(0),
                Ok(cap) => {
                    let count = cap.min(segments.len());
                    #[cfg(target_os = "linux")]
                    if count >= 2 {
                        return match &self.kind {
                            UdpSocketKind::Local(socket) => {
                                someipx_transport::datagram::try_send_segments(
                                    socket.as_ref(),
                                    None,
                                    &segments[..count],
                                    None,
                                )
                            }
                            UdpSocketKind::Offloaded(raw) => {
                                someipx_transport::datagram::try_send_segments(
                                    raw.as_ref(),
                                    None,
                                    &segments[..count],
                                    None,
                                )
                            }
                        };
                    }
                    let mut scratch = Vec::new();
                    let mut sent = 0;
                    for segment in &segments[..count] {
                        segment.encode_into(&mut scratch);
                        match self.raw_try_send(&scratch) {
                            Ok(n) if n == scratch.len() => sent += 1,
                            Ok(_) => {
                                return Some(if sent == 0 {
                                    Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"))
                                } else {
                                    Ok(sent)
                                });
                            }
                            Err(e) => {
                                return Some(if sent == 0 { Err(e) } else { Ok(sent) });
                            }
                        }
                    }
                    Ok(sent)
                }
            });
        }
        #[cfg(target_os = "linux")]
        {
            match &self.kind {
                UdpSocketKind::Local(socket) => someipx_transport::datagram::try_send_segments(
                    socket.as_ref(),
                    None,
                    segments,
                    None,
                ),
                UdpSocketKind::Offloaded(raw) => someipx_transport::datagram::try_send_segments(
                    raw.as_ref(),
                    None,
                    segments,
                    None,
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

struct UdpWriteHandle {
    socket: UdpSocketHandle,
    // Registered with WRITABLE interest only on first WouldBlock so the
    // domain reactor never receives EPOLLIN wakeups for offloaded sockets.
    #[cfg(unix)]
    writable: Option<tokio::io::unix::AsyncFd<std::os::unix::io::OwnedFd>>,
}

impl UdpWriteHandle {
    fn new(socket: UdpSocketHandle) -> Self {
        Self {
            socket,
            #[cfg(unix)]
            writable: None,
        }
    }

    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.socket.try_send(buf)
    }

    #[cfg(any(target_os = "linux", test))]
    fn try_send_segments(&self, segments: &[someipx_wire::Segment]) -> Option<io::Result<usize>> {
        self.socket.try_send_segments(segments)
    }

    async fn send(&mut self, buf: &[u8], deadline: Instant) -> io::Result<(Instant, usize)> {
        #[cfg(test)]
        self.socket
            .stats
            .async_writable_waits
            .set(self.socket.stats.async_writable_waits.get() + 1);
        match &self.socket.kind {
            UdpSocketKind::Local(socket) => loop {
                socket.writable().await?;
                let before_send = Instant::now();
                if before_send >= deadline {
                    return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
                }
                match socket.try_send(buf) {
                    Ok(n) => return Ok((before_send, n)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            },
            #[cfg(unix)]
            UdpSocketKind::Offloaded(raw) => {
                if self.writable.is_none() {
                    let dup = raw.try_clone()?;
                    self.writable = Some(tokio::io::unix::AsyncFd::with_interest(
                        std::os::unix::io::OwnedFd::from(dup),
                        tokio::io::Interest::WRITABLE,
                    )?);
                    #[cfg(test)]
                    self.socket
                        .stats
                        .writable_fd_registrations
                        .set(self.socket.stats.writable_fd_registrations.get() + 1);
                }
                let fd = self.writable.as_ref().unwrap();
                loop {
                    let mut guard = fd.writable().await?;
                    let before_send = Instant::now();
                    if before_send >= deadline {
                        return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
                    }
                    match raw.send(buf) {
                        Ok(n) => return Ok((before_send, n)),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
    }
}

async fn send_udp_segment(
    write: &mut UdpWriteHandle,
    job: &SendJob,
    segment: &someipx_wire::Segment,
    bytes: &mut Vec<u8>,
) -> io::Result<Instant> {
    if !job.binding.binding_current() {
        return Err(failure(
            io::ErrorKind::ConnectionAborted,
            "association binding changed during I/O",
        ));
    }
    remaining(job.deadline)?;
    segment.encode_into(bytes);
    // Capture the send timestamp immediately before the succeeding transmit
    // syscall so an offloaded receiver on another CPU core cannot observe the
    // peer's reply with a monotonic timestamp earlier than `pending.sent`.
    let before_send = Instant::now();
    if before_send >= job.deadline {
        return Err(failure(io::ErrorKind::TimedOut, "UDP send deadline"));
    }
    let (sent_at, sent) = match write.try_send(bytes) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => tokio::time::timeout_at(
            job.deadline,
            while_bound(&job.binding, write.send(bytes, job.deadline)),
        )
        .await
        .map_err(|_| failure(io::ErrorKind::TimedOut, "UDP send deadline"))??,
        other => (before_send, other?),
    };
    if sent != bytes.len() {
        return Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"));
    }
    #[cfg(test)]
    write
        .socket
        .stats
        .single_segment_sends
        .set(write.socket.stats.single_segment_sends.get() + 1);
    Ok(sent_at)
}

async fn write_udp_request_unpaced(
    write: &mut UdpWriteHandle,
    job: &SendJob,
    segments: &[someipx_wire::Segment],
    bytes: &mut Vec<u8>,
) -> io::Result<Instant> {
    let total = segments.len();
    let mut index = 0;
    let mut last_sent_at = Instant::now();
    while index < total {
        if !job.binding.binding_current() {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "association binding changed during I/O",
            ));
        }
        remaining(job.deadline)?;
        #[cfg(any(target_os = "linux", test))]
        if total > 1 {
            let burst_end =
                (((index / NETWORK_DATAGRAM_BURST) + 1) * NETWORK_DATAGRAM_BURST).min(total);
            let before_batch = Instant::now();
            if let Some(batch) = write.try_send_segments(&segments[index..burst_end]) {
                match batch {
                    Ok(sent) if sent > 0 => {
                        #[cfg(test)]
                        {
                            write
                                .socket
                                .stats
                                .batch_calls
                                .set(write.socket.stats.batch_calls.get() + 1);
                            write
                                .socket
                                .stats
                                .batch_segments
                                .set(write.socket.stats.batch_segments.get() + sent);
                        }
                        index += sent;
                        if index == total {
                            last_sent_at = before_batch;
                        }
                        if index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
                            #[cfg(test)]
                            write
                                .socket
                                .stats
                                .yields
                                .set(write.socket.stats.yields.get() + 1);
                            tokio::task::yield_now().await;
                        }
                        continue;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        #[cfg(test)]
                        write
                            .socket
                            .stats
                            .batch_would_block
                            .set(write.socket.stats.batch_would_block.get() + 1);
                    }
                    Err(e) => return Err(e),
                    Ok(_) => {
                        return Err(failure(io::ErrorKind::WriteZero, "partial UDP datagram"));
                    }
                }
            }
        }
        last_sent_at = send_udp_segment(write, job, &segments[index], bytes).await?;
        index += 1;
        if index < total && index.is_multiple_of(NETWORK_DATAGRAM_BURST) {
            // Yield between bursts, never between the final send and
            // its timestamp: a fast response is gated by that timestamp.
            #[cfg(test)]
            write
                .socket
                .stats
                .yields
                .set(write.socket.stats.yields.get() + 1);
            tokio::task::yield_now().await;
        }
    }
    Ok(last_sent_at)
}
#[cfg(unix)]
pub(crate) struct UdpReceiverTask {
    registered: oneshot::Sender<io::Result<()>>,
    socket: std::net::UdpSocket,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
}

#[cfg(unix)]
pub(crate) async fn run_udp_receiver(
    task: UdpReceiverTask,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    if task.registered.is_closed() || *stop.borrow() {
        return;
    }
    let socket = match tokio::net::UdpSocket::from_std(task.socket) {
        Ok(socket) => socket,
        Err(e) => {
            let _ = task.registered.send(Err(e));
            return;
        }
    };
    if task.registered.send(Ok(())).is_err() {
        return;
    }
    tokio::select! {
        _ = stop.changed() => {},
        _ = datagram_receive_loop(
            &socket,
            task.members,
            task.tp_timeout_ms,
            task.receive_return_code,
            task.diagnostic,
            task.reader_tx,
            None,
        ) => {},
    }
}

async fn datagram_receive_loop(
    read: &tokio::net::UdpSocket,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    receiver: someipx_runtime::connections::Connection,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Option<Readiness>,
) {
    let mut batch = someipx_transport::datagram::UdpRecvBatch::new();
    let mut ready_events = Vec::with_capacity(8);
    let decoder_diagnostic = receiver.clone();
    let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
    receiver.observe_datagram_budget(&receive_budget);
    let mut reassembly =
        Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms)
            .observe_failures(move |_, id, failure| receiver.reassembly_failure(None, id, failure));
    let start = Instant::now();
    let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
    let mut burst = ReceiveBurst::default();
    loop {
        if burst.saw_tp {
            // Keep multi-segment TP bursts on recvmmsg instead of dropping
            // back to single-datagram try_recv after a partial read.
            batch.clear_short();
        }
        let received = tokio::select! {
            _ = reader_tx.closed() => break,
            _ = expiry.tick(), if !reassembly.is_empty() => { reassembly.expire(start.elapsed().as_millis() as u64); continue; },
            received = batch.recv_batch(read, burst.capacity()) => received,
        };
        match received {
            Ok(batch_len) => {
                let received_at = Instant::now();
                ready_events.clear();
                let mut frames = [&[][..]; UDP_BATCH_SIZE];
                for (idx, frame) in frames[..batch_len].iter_mut().enumerate() {
                    *frame = batch.slot(idx).0;
                }
                let saw_tp = datagram_batch_events(
                    &frames[..batch_len],
                    receive_return_code,
                    &members,
                    &mut reassembly,
                    start,
                    received_at,
                    &decoder_diagnostic,
                    &mut ready_events,
                );
                for event in ready_events.drain(..) {
                    if deliver_datagram_event(
                        event,
                        &reader_tx,
                        &mut reassembly,
                        start,
                        &mut expiry,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                burst.account(batch_len, saw_tp).await;
            }
            Err(e) => {
                if let Some(readiness) = &reader_readiness {
                    readiness.fail(e.kind(), &e.to_string());
                }
                let _ = deliver_datagram_event(
                    Event::Failed(e),
                    &reader_tx,
                    &mut reassembly,
                    start,
                    &mut expiry,
                )
                .await;
                break;
            }
        }
    }
}

async fn datagram(
    socket: std::net::UdpSocket,
    budget: usize,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
    #[cfg(unix)] offload: Option<(&crate::context::DaemonContext, usize, Instant)>,
) -> io::Result<Connection> {
    let local_addr = socket.local_addr()?;
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let local =
        |raw| tokio::net::UdpSocket::from_std(raw).map(|s| UdpSocketHandle::local(Rc::new(s)));
    #[cfg(unix)]
    let udp = if let Some((daemon, target_worker, deadline)) = offload
        && let Ok(raw) = socket.try_clone()
    {
        let (registered, registration) = oneshot::channel();
        let task = UdpReceiverTask {
            registered,
            socket,
            members: Arc::clone(&members),
            tp_timeout_ms,
            receive_return_code,
            diagnostic: diagnostic.clone(),
            reader_tx: tx.clone(),
        };
        match daemon.spawn_udp_receiver(target_worker, task) {
            Ok(()) => {
                // Queue admission only transfers ownership. Do not publish a
                // writable association until its reader is registered.
                tokio::time::timeout_at(deadline, registration)
                    .await
                    .map_err(|_| {
                        failure(
                            io::ErrorKind::TimedOut,
                            "UDP receiver registration deadline",
                        )
                    })?
                    .map_err(|_| {
                        failure(
                            io::ErrorKind::ConnectionAborted,
                            "UDP receiver stopped before registration",
                        )
                    })??;
                UdpSocketHandle::offloaded(Rc::new(raw))
            }
            Err(task) => local(task.socket)?,
        }
    } else {
        local(socket)?
    };
    #[cfg(not(unix))]
    let udp = local(socket)?;
    let mut write = UdpWriteHandle::new(udp.clone());
    let (writer, mut jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let readiness = Readiness::new();
    readiness.local.set(Some(local_addr));
    readiness.active.set(true);
    let writer_readiness = readiness.clone();
    if let Some(read) = udp.local_socket().cloned() {
        let reader_readiness = readiness.clone();
        let reader_tx = tx.clone();
        let receiver = diagnostic.clone();
        tasks.spawn_local(async move {
            datagram_receive_loop(
                &read,
                members,
                tp_timeout_ms,
                receive_return_code,
                receiver,
                reader_tx,
                Some(reader_readiness),
            )
            .await;
        });
    }
    let busy = writer_busy.clone();
    tasks.spawn_local(async move {
        let mut bytes = Vec::new();
        // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: pace multi-segment TP jobs
        // per message without blocking distinct `(service_id, method_id)` streams,
        // while keeping same-stream messages strictly FIFO so TP sessions never
        // interleave or overtake each other on the wire.
        let mut paced: Vec<PacedSendJob> = Vec::new();
        let mut deferred: HashMap<(u16, u16), VecDeque<SendJob>> = HashMap::new();

        macro_rules! dispatch_udp_job {
            ($job:expr) => {{
                let job: SendJob = $job;
                if job.cancelled.get() || Instant::now() >= job.deadline {
                    Ok(false)
                } else {
                    busy.set(true);
                    let segments: Vec<_> =
                        match segment_parts(&job.message, &job.cfg).map_err(protocol) {
                            Ok(parts) => parts.collect(),
                            Err(e) => {
                                busy.set(!paced.is_empty() || !deferred.is_empty());
                                writer_readiness.fail(e.kind(), &e.to_string());
                                let _ = tx.send(Event::Failed(e)).await;
                                return;
                            }
                        };
                    if segments.len() <= 1 || job.tp_separation.is_zero() {
                        let result =
                            write_udp_request_unpaced(&mut write, &job, &segments, &mut bytes)
                                .await;
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        match result {
                            Ok(sent_at) => {
                                job.mark_written_at(sent_at);
                                if job.ff
                                    && tx
                                        .send(Event::Sent(
                                            pending_key_of(&job.message),
                                            job.job_id,
                                        ))
                                        .await
                                        .is_err()
                                {
                                    return;
                                }
                                Ok(false)
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                                // Only this request missed its own deadline; keep shared socket alive.
                                Ok(false)
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        let result =
                            send_udp_segment(&mut write, &job, &segments[0], &mut bytes).await;
                        match result {
                            Ok(_) => {
                                let next_send = tokio::time::Instant::now() + job.tp_separation;
                                paced.push(PacedSendJob {
                                    job,
                                    segments,
                                    next_index: 1,
                                    next_send,
                                });
                                busy.set(true);
                                Ok(true)
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                                busy.set(!paced.is_empty() || !deferred.is_empty());
                                Ok(false)
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }};
        }

        macro_rules! drain_deferred_udp {
            ($key:expr) => {{
                let key = $key;
                loop {
                    let next_job = deferred.get_mut(&key).and_then(VecDeque::pop_front);
                    if deferred.get(&key).is_some_and(VecDeque::is_empty) {
                        deferred.remove(&key);
                    }
                    let Some(job) = next_job else {
                        break;
                    };
                    match dispatch_udp_job!(job) {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(e) => {
                            busy.set(!paced.is_empty() || !deferred.is_empty());
                            writer_readiness.fail(e.kind(), &e.to_string());
                            let _ = tx.send(Event::Failed(e)).await;
                            return;
                        }
                    }
                }
                busy.set(!paced.is_empty() || !deferred.is_empty());
            }};
        }

        loop {
            let earliest = paced.iter().map(|p| p.next_send).min();
            enum Wake {
                Incoming(Option<SendJob>),
                PacedDue,
            }
            let wake = tokio::select! {
                incoming = jobs.recv() => Wake::Incoming(incoming),
                _ = async {
                    match earliest {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if earliest.is_some() => Wake::PacedDue,
            };
            match wake {
                Wake::Incoming(None) => break,
                Wake::Incoming(Some(job)) => {
                    if job.cancelled.get() || Instant::now() >= job.deadline {
                        continue;
                    }
                    let key = (job.message.service_id, job.message.method_id);
                    if paced
                        .iter()
                        .any(|p| (p.job.message.service_id, p.job.message.method_id) == key)
                    {
                        deferred.entry(key).or_default().push_back(job);
                        busy.set(true);
                        continue;
                    }
                    if let Err(e) = dispatch_udp_job!(job) {
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        writer_readiness.fail(e.kind(), &e.to_string());
                        let _ = tx.send(Event::Failed(e)).await;
                        break;
                    }
                }
                Wake::PacedDue => {
                    let now = tokio::time::Instant::now();
                    let mut i = 0;
                    let mut completed_keys: Vec<(u16, u16)> = Vec::new();
                    let mut fatal = false;
                    while i < paced.len() {
                        if paced[i].job.cancelled.get() || now >= paced[i].job.deadline {
                            let removed = paced.swap_remove(i);
                            completed_keys.push((
                                removed.job.message.service_id,
                                removed.job.message.method_id,
                            ));
                            continue;
                        }
                        if paced[i].next_send > now {
                            i += 1;
                            continue;
                        }
                        let idx = paced[i].next_index;
                        let result = send_udp_segment(
                            &mut write,
                            &paced[i].job,
                            &paced[i].segments[idx],
                            &mut bytes,
                        )
                        .await;
                        match result {
                            Ok(sent_at) => {
                                if idx + 1 >= paced[i].segments.len() {
                                    let finished = paced.swap_remove(i);
                                    let key = (
                                        finished.job.message.service_id,
                                        finished.job.message.method_id,
                                    );
                                    // A TP request is complete only after its final datagram.
                                    finished.job.mark_written_at(sent_at);
                                    if finished.job.ff
                                        && tx
                                            .send(Event::Sent(
                                                pending_key_of(&finished.job.message),
                                                finished.job.job_id,
                                            ))
                                            .await
                                            .is_err()
                                    {
                                        fatal = true;
                                        break;
                                    }
                                    completed_keys.push(key);
                                } else {
                                    paced[i].next_index = idx + 1;
                                    paced[i].next_send =
                                        tokio::time::Instant::now() + paced[i].job.tp_separation;
                                    i += 1;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                                // Only this paced request missed its own deadline; keep shared socket alive.
                                let removed = paced.swap_remove(i);
                                completed_keys.push((
                                    removed.job.message.service_id,
                                    removed.job.message.method_id,
                                ));
                            }
                            Err(e) => {
                                writer_readiness.fail(e.kind(), &e.to_string());
                                let _ = tx.send(Event::Failed(e)).await;
                                fatal = true;
                                break;
                            }
                        }
                    }
                    if fatal {
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        break;
                    }
                    for key in completed_keys {
                        drain_deferred_udp!(key);
                    }
                    busy.set(!paced.is_empty() || !deferred.is_empty());
                }
            }
        }
    });
    Ok(Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: Some(udp),
        tcp: None,
        client: None,
        budget,
        diagnostic,
        readiness,
    })
}
#[cfg(unix)]
async fn dtls(
    socket: someipx_platform::async_dtls::Session,
    members: SharedMembers,
    tp_timeout_ms: u64,
    receive_return_code: someipx_wire::ReceiveReturnCode,
    diagnostic: someipx_runtime::connections::Connection,
) -> Connection {
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, mut jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let readiness = Readiness::new();
    readiness.local.set(socket.local_addr().ok());
    readiness.active.set(true);
    let reader_readiness = readiness.clone();
    let writer_readiness = readiness.clone();
    let read = socket.clone();
    let reader_tx = tx.clone();
    let budget = socket.plaintext_budget();
    let receiver = diagnostic.clone();
    tasks.spawn_local(async move {
        let mut ready_events = Vec::with_capacity(8);
        let decoder_diagnostic=receiver.clone();
        let receive_budget = someipx_wire::ByteBudget::new(TP_RECEIVER_BYTES);
        receiver.observe_datagram_budget(&receive_budget);
        let mut reassembly = Reassembler::with_budget(receive_budget, TP_RECEIVER_SESSIONS, tp_timeout_ms).observe_failures(move |_,id,failure|receiver.reassembly_failure(None,id,failure));
        let start = Instant::now();
        let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
        loop {
            let received = tokio::select! {
                _ = expiry.tick(), if !reassembly.is_empty() => { reassembly.expire(start.elapsed().as_millis() as u64); continue; },
                received = read.receive(IDLE_CONNECTION_TIMEOUT) => received,
            };
            match received {
                Ok(bytes) => {
                    let received_at = Instant::now();
                    ready_events.clear();
                    datagram_events(
                        decode_datagram_owned(bytes.into(), usize::MAX, receive_return_code),
                        &members, &mut reassembly, start, received_at, &decoder_diagnostic, &mut ready_events,
                    );
                    for event in ready_events.drain(..) {
                        if deliver_datagram_event(event, &reader_tx, &mut reassembly, start, &mut expiry).await.is_err() { return; }
                    }
                }
                Err(e) => {
                    reader_readiness.fail(e.kind(), &e.to_string());
                    let _ = deliver_datagram_event(Event::Failed(e), &reader_tx, &mut reassembly, start, &mut expiry).await;
                    break;
                }
            }
        }
    });
    let busy = writer_busy.clone();
    tasks.spawn_local(async move {
        // PRS_SOMEIP_00731 + PRS_SOMEIP_00742/00750: enforce per-(service, method)
        // FIFO serialization for paced DTLS TP bursts while allowing distinct
        // streams to proceed without head-of-line delay.
        let mut paced: Vec<PacedSendJob> = Vec::new();
        let mut deferred: HashMap<(u16, u16), VecDeque<SendJob>> = HashMap::new();

        macro_rules! dispatch_dtls_job {
            ($job:expr) => {{
                let job: SendJob = $job;
                if job.cancelled.get() || Instant::now() >= job.deadline {
                    Ok(false)
                } else {
                    busy.set(true);
                    let segments: Vec<_> =
                        match segment_parts(&job.message, &job.cfg).map_err(protocol) {
                            Ok(parts) => parts.collect(),
                            Err(e) => {
                                busy.set(!paced.is_empty() || !deferred.is_empty());
                                writer_readiness.fail(e.kind(), &e.to_string());
                                let _ = tx.send(Event::Failed(e)).await;
                                return;
                            }
                        };
                    if segments.len() <= 1 || job.tp_separation.is_zero() {
                        let result = async {
                            for part in &segments {
                                let timeout = remaining(job.deadline)?;
                                while_bound(&job.binding, socket.send(&part.encode(), timeout))
                                    .await?;
                            }
                            Ok::<_, io::Error>(())
                        }
                        .await;
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        match result {
                            Ok(()) => {
                                job.mark_written();
                                if job.ff
                                    && tx
                                        .send(Event::Sent(
                                            pending_key_of(&job.message),
                                            job.job_id,
                                        ))
                                        .await
                                        .is_err()
                                {
                                    return;
                                }
                                Ok(false)
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut && !socket.is_failed() => {
                                // Only this request missed its own deadline before poisoning DTLS state.
                                Ok(false)
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        let result = async {
                            let timeout = remaining(job.deadline)?;
                            while_bound(&job.binding, socket.send(&segments[0].encode(), timeout))
                                .await
                        }
                        .await;
                        match result {
                            Ok(_) => {
                                let next_send = tokio::time::Instant::now() + job.tp_separation;
                                paced.push(PacedSendJob {
                                    job,
                                    segments,
                                    next_index: 1,
                                    next_send,
                                });
                                busy.set(true);
                                Ok(true)
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut && !socket.is_failed() => {
                                busy.set(!paced.is_empty() || !deferred.is_empty());
                                Ok(false)
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }};
        }

        macro_rules! drain_deferred_dtls {
            ($key:expr) => {{
                let key = $key;
                loop {
                    let next_job = deferred.get_mut(&key).and_then(VecDeque::pop_front);
                    if deferred.get(&key).is_some_and(VecDeque::is_empty) {
                        deferred.remove(&key);
                    }
                    let Some(job) = next_job else {
                        break;
                    };
                    match dispatch_dtls_job!(job) {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(e) => {
                            busy.set(!paced.is_empty() || !deferred.is_empty());
                            writer_readiness.fail(e.kind(), &e.to_string());
                            let _ = tx.send(Event::Failed(e)).await;
                            return;
                        }
                    }
                }
                busy.set(!paced.is_empty() || !deferred.is_empty());
            }};
        }

        loop {
            let earliest = paced.iter().map(|p| p.next_send).min();
            enum Wake {
                Incoming(Option<SendJob>),
                PacedDue,
            }
            let wake = tokio::select! {
                incoming = jobs.recv() => Wake::Incoming(incoming),
                _ = async {
                    match earliest {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if earliest.is_some() => Wake::PacedDue,
            };
            match wake {
                Wake::Incoming(None) => break,
                Wake::Incoming(Some(job)) => {
                    if job.cancelled.get() || Instant::now() >= job.deadline {
                        continue;
                    }
                    let key = (job.message.service_id, job.message.method_id);
                    if paced
                        .iter()
                        .any(|p| (p.job.message.service_id, p.job.message.method_id) == key)
                    {
                        deferred.entry(key).or_default().push_back(job);
                        busy.set(true);
                        continue;
                    }
                    if let Err(e) = dispatch_dtls_job!(job) {
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        writer_readiness.fail(e.kind(), &e.to_string());
                        let _ = tx.send(Event::Failed(e)).await;
                        break;
                    }
                }
                Wake::PacedDue => {
                    let now = tokio::time::Instant::now();
                    let mut i = 0;
                    let mut completed_keys: Vec<(u16, u16)> = Vec::new();
                    let mut fatal = false;
                    while i < paced.len() {
                        if paced[i].job.cancelled.get() || now >= paced[i].job.deadline {
                            let removed = paced.swap_remove(i);
                            completed_keys
                                .push((removed.job.message.service_id, removed.job.message.method_id));
                            continue;
                        }
                        if paced[i].next_send > now {
                            i += 1;
                            continue;
                        }
                        let idx = paced[i].next_index;
                        let result = async {
                            let timeout = remaining(paced[i].job.deadline)?;
                            while_bound(
                                &paced[i].job.binding,
                                socket.send(&paced[i].segments[idx].encode(), timeout),
                            )
                            .await
                        }
                        .await;
                        match result {
                            Ok(_) => {
                                if idx + 1 >= paced[i].segments.len() {
                                    let finished = paced.swap_remove(i);
                                    let key = (
                                        finished.job.message.service_id,
                                        finished.job.message.method_id,
                                    );
                                    finished.job.mark_written();
                                    if finished.job.ff
                                        && tx
                                            .send(Event::Sent(
                                                pending_key_of(&finished.job.message),
                                                finished.job.job_id,
                                            ))
                                            .await
                                            .is_err()
                                    {
                                        fatal = true;
                                        break;
                                    }
                                    completed_keys.push(key);
                                } else {
                                    paced[i].next_index = idx + 1;
                                    paced[i].next_send =
                                        tokio::time::Instant::now() + paced[i].job.tp_separation;
                                    i += 1;
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::TimedOut && !socket.is_failed() => {
                                let removed = paced.swap_remove(i);
                                completed_keys.push((
                                    removed.job.message.service_id,
                                    removed.job.message.method_id,
                                ));
                            }
                            Err(e) => {
                                writer_readiness.fail(e.kind(), &e.to_string());
                                let _ = tx.send(Event::Failed(e)).await;
                                fatal = true;
                                break;
                            }
                        }
                    }
                    if fatal {
                        busy.set(!paced.is_empty() || !deferred.is_empty());
                        break;
                    }
                    for key in completed_keys {
                        drain_deferred_dtls!(key);
                    }
                    busy.set(!paced.is_empty() || !deferred.is_empty());
                }
            }
        }
    });
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: None,
        client: None,
        budget,
        diagnostic,
        readiness,
    }
}
async fn connect(d: &Definition, deadline: Instant, shared: &Shared) -> io::Result<Connection> {
    if !d.binding_current() {
        return Err(failure(
            io::ErrorKind::NotConnected,
            "association binding changed",
        ));
    }

    let client_id = match shared.reserved_client.take() {
        Some(reserved) => reserved,
        None => allocate_client_id(&d.ctx, d.client_id_prefix, &d.transport, d.tp_timeout_ms)?,
    };
    let lease = client_id.clone();
    shared.client_id.set(client_id.value);
    if let Some(previous) = shared.diagnostic.borrow().as_ref() {
        previous.services(shared.service_keys());
    }
    let diagnostic = d.ctx.connection(someipx_runtime::connections::Identity {
        domain: d.interface.domain.clone(),
        services: shared.service_keys(),
        role: "outbound",
        transport: crate::execution::transport(&d.transport),
        local: Some(d.local),
        peer: Some(d.target),
        recoverable: true,
    });
    if matches!(d.transport, Transport::Tls | Transport::Dtls) {
        diagnostic.handshaking();
    }
    *shared.diagnostic.borrow_mut() = Some(diagnostic.clone());
    let result = connect_work(
        d,
        deadline,
        diagnostic.clone(),
        shared.members.clone(),
        client_id,
    )
    .await
    .and_then(|mut connection| {
        if !d.binding_current() {
            return Err(failure(
                io::ErrorKind::NotConnected,
                "association binding changed during connection setup",
            ));
        }
        connection.client = Some(lease);
        #[cfg(test)]
        {
            *shared.last_udp.borrow_mut() = connection.udp.clone();
        }
        diagnostic.ready(connection.readiness.local.get(), Some(d.target));
        Ok(connection)
    });
    if let Err(error) = &result {
        diagnostic.failed(error.kind());
        if matches!(d.transport, Transport::Tls | Transport::Dtls) {
            d.ctx.runtime().record_flight_event(
                "security",
                "outbound_handshake_failed",
                Some(&d.interface.domain),
                None,
                None,
                format!(
                    "transport={} peer={} kind={:?}",
                    crate::execution::transport(&d.transport),
                    d.target,
                    error.kind()
                ),
            );
        }
        static CONNECT_ERR_RATE: someipx_observability::KeyedRateLimiter<4> =
            someipx_observability::KeyedRateLimiter::protocol();
        let slot = match d.transport {
            Transport::Udp => 0,
            Transport::Tcp => 1,
            Transport::Tls => 2,
            Transport::Dtls => 3,
        };
        if let Some(suppressed) = CONNECT_ERR_RATE.check(slot) {
            log::warn!(
                target: "network.connection",
                "event=connect_failed role=outbound domain={} transport={} peer={} kind={:?} detail={error}{}",
                d.interface.domain,
                crate::execution::transport(&d.transport),
                d.target,
                error.kind(),
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
    result
}
async fn connect_work(
    d: &Definition,
    deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    members: SharedMembers,
    client_id: Rc<ClientId>,
) -> io::Result<Connection> {
    let target = d.target;
    match d.transport {
        Transport::Udp => {
            let raw = if d.local.port() != 0 {
                d.ctx.endpoints().static_receiver(d.local)?
            } else {
                someipx_platform::bind_domain_udp(
                    d.local,
                    &d.network_interface,
                    someipx_config::SocketTuning::new(d.socket_buffers.udp(), d.socket_qos)
                        .with_multicast_ttl(d.multicast_ttl),
                )?
            };
            crate::udp_diagnostics::observe(&diagnostic, &raw, d.socket_buffers);
            raw.set_nonblocking(true)?;
            raw.connect(target)?;
            #[cfg(unix)]
            let offload = {
                let workers = d.ctx.daemon().worker_count();
                let active_udp = d
                    .ctx
                    .outbound()
                    .associations
                    .borrow()
                    .iter()
                    .filter_map(Weak::upgrade)
                    .filter(|a| a.definition.transport == Transport::Udp)
                    .count();
                if workers > 1 && active_udp > 1 {
                    let slot = d.ctx.next_udp_receiver_slot();
                    // Keep the first outbound UDP association local for single-service
                    // RR latency and spread additional UDP/TP receivers across peer
                    // workers so high-fanout reception does not contend with domain IPC
                    // writers.
                    let target_worker =
                        (d.ctx.worker_index() + 1 + (slot % (workers - 1))) % workers;
                    Some((d.ctx.daemon().as_ref(), target_worker, deadline))
                } else {
                    None
                }
            };
            datagram(
                raw,
                d.budget,
                members,
                d.tp_timeout_ms,
                d.receive_return_code,
                diagnostic,
                #[cfg(unix)]
                offload,
            )
            .await
        }
        Transport::Tcp => {
            let tuning = someipx_config::SocketTuning::new(d.socket_buffers.tcp(), d.socket_qos)
                .with_tcp_keepalive(d.tcp_keepalive);
            let socket =
                someipx_platform::bind_async_tcp_client(d.local, &d.network_interface, tuning)?;
            let socket = tokio::time::timeout_at(deadline, socket.connect(target))
                .await
                .map_err(|_| failure(io::ErrorKind::TimedOut, "TCP connect deadline"))??;
            someipx_platform::configure_async_tcp_stream(&socket, tuning)?;
            let local = socket.local_addr()?;
            Ok(plain_tcp(
                socket,
                client_id,
                diagnostic,
                Some(local),
                d.receive_return_code,
            )
            .await)
        }
        Transport::Tls => {
            let context = d
                .security
                .as_ref()
                .ok_or_else(|| failure(io::ErrorKind::PermissionDenied, "TLS profile"))?;
            let profile = &context.definition;
            let name = profile
                .server_name
                .clone()
                .unwrap_or_else(|| d.target.ip().to_string());
            let socket = someipx_platform::async_security::tls_connect_bound_with_context(
                d.local,
                &d.network_interface,
                someipx_config::SocketTuning::new(d.socket_buffers.tcp(), d.socket_qos)
                    .with_tcp_keepalive(d.tcp_keepalive),
                target,
                &name,
                &context.tls_client,
                remaining(deadline)?.min(Duration::from_millis(profile.handshake_timeout_ms)),
            )
            .await?;
            let local = socket.get_ref().local_addr()?;
            let (read, write) = someipx_platform::async_security::split_tls(socket, client_id);
            Ok(stream_halves(read, write, diagnostic, Some(local), d.receive_return_code).await)
        }
        Transport::Dtls => {
            #[cfg(unix)]
            {
                let context = d
                    .security
                    .as_ref()
                    .ok_or_else(|| failure(io::ErrorKind::PermissionDenied, "DTLS profile"))?;
                let profile = &context.definition;
                let name = profile
                    .server_name
                    .clone()
                    .unwrap_or_else(|| d.target.ip().to_string());
                let raw = someipx_platform::bind_domain_udp(
                    d.local,
                    &d.network_interface,
                    someipx_config::SocketTuning::new(d.socket_buffers.udp(), d.socket_qos)
                        .with_multicast_ttl(d.multicast_ttl),
                )?;
                crate::udp_diagnostics::observe(&diagnostic, &raw, d.socket_buffers);
                let session = someipx_platform::async_dtls::Session::connect_with_context(
                    raw,
                    target,
                    &name,
                    &context.dtls_client,
                    remaining(deadline)?.min(Duration::from_millis(profile.handshake_timeout_ms)),
                    d.budget as u32,
                )
                .await?;
                Ok(dtls(
                    session,
                    members,
                    d.tp_timeout_ms,
                    d.receive_return_code,
                    diagnostic,
                )
                .await)
            }
            #[cfg(not(unix))]
            {
                Err(failure(
                    io::ErrorKind::Unsupported,
                    "DTLS backend unavailable",
                ))
            }
        }
    }
}
fn ordinary_e2e_key(call: &Call) -> io::Result<Option<(OrdinaryE2eStreamKey, u16)>> {
    match (call.ordinary_e2e, call.wire_prefix) {
        (true, Some(prefix)) => {
            let client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
            let session_id = u16::from_be_bytes([prefix[2], prefix[3]]);
            // PRS_SOMEIP_00521 / PRS_SOMEIP_00932: active session IDs start at 1.
            if session_id == 0 {
                return Err(failure(
                    io::ErrorKind::InvalidInput,
                    "Ordinary Profile E2E session_id must be nonzero",
                ));
            }
            Ok(Some((
                OrdinaryE2eStreamKey {
                    service_id: call.service_id,
                    method_id: call.method,
                    client_id,
                },
                session_id,
            )))
        }
        (true, None) => Err(failure(
            io::ErrorKind::InvalidInput,
            "Ordinary Profile E2E call requires wire_prefix",
        )),
        (false, Some(_)) => Err(failure(
            io::ErrorKind::InvalidInput,
            "wire_prefix is only allowed for Ordinary Profile E2E calls",
        )),
        (false, None) => Ok(None),
    }
}

struct RetiredSocket {
    epoch_id: u64,
    _udp: UdpSocketHandle,
    _diagnostic: someipx_runtime::connections::Connection,
}

// PRS_SOMEIP_00521: Before reusing a Session ID (either daemon-allocated `next > 65535`
// or SDK-allocated Ordinary Profile E2E wrapping `65535 -> 1`), rotate the transport
// epoch (new ephemeral UDP source port or new TCP/TLS/DTLS connection) and quarantine the
// retired UDP socket so late responses cannot alias the wrapped request.
fn rotate_transport_epoch(
    definition: &Definition,
    origin: Instant,
    connection: &mut Option<Connection>,
    core: &mut OutboundAssociationCore,
    retired: &mut VecDeque<RetiredSocket>,
) -> io::Result<()> {
    let track_retired_udp = connection
        .as_ref()
        .is_some_and(|c| c.udp.is_some() && definition.local.port() == 0);
    let retire_until = mono_from_instant(origin, Instant::now() + UDP_RETIRED_LIFETIME);
    let retired_epoch_id = core
        .rotate_epoch(track_retired_udp, retire_until)
        .map_err(|err| match err {
            OutboundSubmitError::RetiredTransportQuota => {
                failure(io::ErrorKind::WouldBlock, "retired transport quota")
            }
            OutboundSubmitError::AlreadyPending => failure(
                io::ErrorKind::WouldBlock,
                "request (service_id, method_id, client_id, session_id) already pending",
            ),
            OutboundSubmitError::PendingCapacityFull => {
                failure(io::ErrorKind::WouldBlock, "outbound pending limit")
            }
        })?;
    if let Some(mut old) = connection.take() {
        if let (Some(epoch_id), Some(udp)) = (retired_epoch_id, old.udp.take()) {
            old.diagnostic.retired();
            retired.push_back(RetiredSocket {
                epoch_id,
                _udp: udp,
                _diagnostic: old.diagnostic.clone(),
            });
        }
        drop(old);
    }
    Ok(())
}

async fn actor_at(
    definition: Definition,
    mut requests: mpsc::Receiver<Call>,
    next: u32,
    shared: Rc<Shared>,
) {
    let origin = Instant::now();
    let definition = Rc::new(definition);
    let mut core = OutboundAssociationCore::new(next, OUTBOUND_PENDING_CALLS, UDP_RETIRED_SOCKETS);
    let mut pending_res: HashMap<PendingKey, PendingResources> = HashMap::new();
    let mut retired_sockets: VecDeque<RetiredSocket> = VecDeque::new();
    let mut connection: Option<Connection> = None;
    let mut notifications: VecDeque<(mpsc::Sender<Message>, Rc<tokio::sync::Notify>, Message)> =
        VecDeque::new();
    let mut deferred_call: Option<Call> = None;

    let binding_invalidated = definition
        .ctx
        .endpoints()
        .wait_invalidated(|| definition.binding_current());
    let expiry_sleep = sleep_until(Instant::now() + IDLE_CONNECTION_TIMEOUT);
    tokio::pin!(binding_invalidated, expiry_sleep);
    let mut sleep_target: Option<Instant> = None;
    let mut earliest_deadline: Option<Instant> = None;
    let mut last_services_version = 0u64;
    let mut last_queue_depth: Option<usize> = None;
    let mut had_connection = false;
    loop {
        if !definition.binding_current() {
            break;
        }
        if let Some(c) = &connection {
            if !had_connection {
                had_connection = true;
                last_services_version = 0;
                last_queue_depth = None;
            }
            if c.readiness.active.get()
                && !Rc::ptr_eq(&shared.readiness.borrow().active, &c.readiness.active)
            {
                shared.publish(c);
            }
            let version = shared.members_version.get();
            if version != last_services_version {
                c.diagnostic.services(shared.service_keys());
                last_services_version = version;
            }
            let depth = c.writer.max_capacity() - c.writer.capacity();
            if last_queue_depth != Some(depth) {
                c.diagnostic.queue(depth, None);
                last_queue_depth = Some(depth);
            }
        } else {
            had_connection = false;
        }
        let mut now: Option<Instant> = None;
        if core.retired_count() > 0 {
            let current = *now.get_or_insert_with(Instant::now);
            let reclaimed = core.reclaim_retired(mono_from_instant(origin, current));
            if !reclaimed.is_empty() {
                retired_sockets.retain(|r| !reclaimed.contains(&r.epoch_id));
            }
        }
        if !core.is_pending_empty()
            && (core.pending_len() >= OUTBOUND_PENDING_CALLS
                || earliest_deadline.is_none_or(|d| d <= *now.get_or_insert_with(Instant::now)))
        {
            let current = *now.get_or_insert_with(Instant::now);
            let abandoned: Vec<PendingKey> = pending_res
                .iter()
                .filter_map(|(&k, res)| res.result.is_closed().then_some(k))
                .collect();
            let expired = core.expire_pending(fine_from_instant(origin, current), &abandoned);
            for (key, _) in expired {
                if let Some(res) = pending_res.remove(&key) {
                    let _ = res
                        .result
                        .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
                }
            }
            earliest_deadline = core
                .earliest_pending_deadline()
                .map(|d| origin + Duration::from_nanos(d.as_nanos().min(u64::MAX as u128) as u64));
        } else if core.is_pending_empty() {
            earliest_deadline = None;
        }
        if core.is_pending_empty()
            && let Some(call) = deferred_call.take()
        {
            let call_deadline = call.deadline;
            submit(
                call,
                &definition,
                origin,
                &mut core,
                &mut pending_res,
                &mut retired_sockets,
                &mut connection,
                &shared,
            )
            .await;
            if !core.is_pending_empty() {
                earliest_deadline =
                    Some(earliest_deadline.map_or(call_deadline, |d| d.min(call_deadline)));
            }
        }
        if let Some(call) = deferred_call.as_ref()
            && (call.result.is_closed() || call.deadline <= *now.get_or_insert_with(Instant::now))
        {
            let call = deferred_call.take().unwrap();
            if !call.result.is_closed() {
                let _ = call.result.send(Err(failure(
                    io::ErrorKind::TimedOut,
                    "queued request expired waiting for transport epoch rotation",
                )));
            }
        }
        if let Some(call) = deferred_call.as_ref() {
            earliest_deadline =
                Some(earliest_deadline.map_or(call.deadline, |d| d.min(call.deadline)));
        }
        let retired_deadline = core
            .next_retired_expiry()
            .map(|until| origin + Duration::from_micros(until.as_micros()));
        let timer_deadline = match (earliest_deadline, retired_deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let desired_target = timer_deadline
            .unwrap_or_else(|| *now.get_or_insert_with(Instant::now) + IDLE_CONNECTION_TIMEOUT);
        let needs_reset = match sleep_target {
            None => true,
            Some(current_target) => match timer_deadline {
                Some(d) => d != current_target,
                // Idle fallback only needs updating when a real deadline cleared
                // or the idle timer actually elapsed.
                None => current_target <= *now.get_or_insert_with(Instant::now),
            },
        };
        if needs_reset {
            expiry_sleep.as_mut().reset(desired_target);
            sleep_target = Some(desired_target);
        }
        let notification_sender = notifications.front().map(|(sender, _, _)| sender.clone());
        tokio::select! {
            _ = &mut binding_invalidated => break,
            _ = &mut expiry_sleep => {
                sleep_target = None;
                earliest_deadline = None;
            }
            _ = shared.wake.notified() => {
                if connection.is_none() && !shared.notifications.borrow().is_empty() {
                    match while_bound(&definition, connect(&definition, Instant::now() + definition.security.as_ref().map_or(EVENT_CONNECT_TIMEOUT, |profile| Duration::from_millis(profile.definition.handshake_timeout_ms)), &shared)).await {
                        Ok(c) => { shared.publish(&c); connection = Some(c); },
                        Err(e) => { shared.readiness.borrow().fail(e.kind(), &e.to_string()); shared.wake_consumers(); }
                    }
                }
            }
            permit = async { match notification_sender { Some(sender) => Some(sender.reserve_owned().await), None => std::future::pending().await } } => {
                let (_, wake, message) = notifications.pop_front().unwrap();
                if let Some(Ok(permit)) = permit { permit.send(message); wake.notify_one(); }
            }
            event = async {
                match &mut connection {
                    Some(connection) => connection.events.recv().await,
                    None => std::future::pending().await,
                }
            }, if notifications.len() < OUTBOUND_QUEUE_ITEMS => {
                if !definition.binding_current(){break;}

                match event {
                    Some(Event::Message(message, _))
                        if message.message_type == message_type::NOTIFICATION =>
                    {
                        if let Some(sink) = shared
                            .notifications
                            .borrow()
                            .get(&(message.service_id, message.interface_version))
                        {
                            if notifications.is_empty() {
                                match sink.sender.try_send(message) {
                                    Ok(()) => sink.wake.notify_one(),
                                    Err(mpsc::error::TrySendError::Full(message)) => {
                                        notifications.push_back((
                                            sink.sender.clone(),
                                            sink.wake.clone(),
                                            message,
                                        ));
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                                }
                            } else {
                                notifications.push_back((
                                    sink.sender.clone(),
                                    sink.wake.clone(),
                                    message,
                                ));
                            }
                        }
                    }
                    event => {
                        let failure_detail = match &event {
                            None => Some((io::ErrorKind::ConnectionAborted, "transport actor ended".to_string())),
                            Some(Event::Failed(error)) => Some((error.kind(), error.to_string())),
                            _ => None,
                        };
                        handle_event(
                            event,
                            &definition,
                            origin,
                            &mut core,
                            &mut pending_res,
                            &mut connection,
                        );
                        if let Some((kind, detail)) = failure_detail {
                            shared.readiness.borrow().fail(kind, &detail);
                            earliest_deadline = None;
                            notifications.clear();
                            shared.wake_consumers();
                            if !shared.notifications.borrow().is_empty() { shared.wake.notify_one(); }
                        }
                    }
                }
            },
            call = requests.recv(), if deferred_call.is_none() && core.can_accept_more() => {
                let Some(call) = call else { break; };
                let call_deadline = call.deadline;
                match ordinary_e2e_key(&call) {
                    Ok(ordinary) => match core.classify_incoming(ordinary) {
                        OutboundIncomingDecision::AlreadyPending => {
                            let _ = call.result.send(Err(failure(
                                io::ErrorKind::WouldBlock,
                                "request (service_id, method_id, client_id, session_id) already pending",
                            )));
                        }
                        OutboundIncomingDecision::DeferForRotation => {
                            deferred_call = Some(call);
                            earliest_deadline = Some(
                                earliest_deadline.map_or(call_deadline, |d| d.min(call_deadline)),
                            );
                        }
                        OutboundIncomingDecision::Proceed => {
                            submit(
                                call,
                                &definition,
                                origin,
                                &mut core,
                                &mut pending_res,
                                &mut retired_sockets,
                                &mut connection,
                                &shared,
                            )
                            .await;
                            if !core.is_pending_empty() {
                                earliest_deadline = Some(
                                    earliest_deadline.map_or(call_deadline, |d| d.min(call_deadline)),
                                );
                            }
                        }
                    },
                    Err(_) => {
                        submit(
                            call,
                            &definition,
                            origin,
                            &mut core,
                            &mut pending_res,
                            &mut retired_sockets,
                            &mut connection,
                            &shared,
                        )
                        .await;
                        if !core.is_pending_empty() {
                            earliest_deadline = Some(
                                earliest_deadline.map_or(call_deadline, |d| d.min(call_deadline)),
                            );
                        }
                    }
                }
            }
        }
    }
    if let Some(call) = deferred_call {
        let _ = call.result.send(Err(failure(
            io::ErrorKind::ConnectionAborted,
            "outbound owner closed",
        )));
    }
    drop(connection);
    let k = &definition.interface.key();
    let peer = Some(definition.target);
    definition.ctx.connections().forget_outbound(
        &someipx_ipc::ServiceKey {
            domain: k.domain.clone(),
            service_id: k.service_id,
            instance_id: k.instance_id,
            major: k.major,
        },
        crate::execution::transport(&definition.transport),
        peer,
    );
    let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
    for (key, _) in drained {
        if let Some(res) = pending_res.remove(&key) {
            let _ = res.result.send(Err(failure(
                io::ErrorKind::ConnectionAborted,
                "outbound owner closed",
            )));
        }
    }
}

fn sync_send_completion(
    core: &mut OutboundAssociationCore,
    pending_res: &HashMap<PendingKey, PendingResources>,
    key: PendingKey,
) {
    if let Some(res) = pending_res.get(&key)
        && let Some(written_at) = res.sent.get()
    {
        core.mark_send_completed(key, res.job_id, written_at);
    }
}

fn handle_event(
    event: Option<Event>,
    definition: &Definition,
    origin: Instant,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    connection: &mut Option<Connection>,
) {
    let now = fine_from_instant(origin, Instant::now());
    match event {
        Some(Event::Sent(id, job_id)) => {
            sync_send_completion(core, pending_res, id);
            if let OutboundFfSentDecision::Completed { key, terminal, .. } =
                core.on_ff_sent(id, job_id, now)
                && let Some(res) = pending_res.remove(&key)
            {
                let outcome = if terminal == TerminalKind::Timeout {
                    Err(failure(io::ErrorKind::TimedOut, "request deadline"))
                } else {
                    Ok(None)
                };
                let _ = res.result.send(outcome);
            }
        }
        Some(Event::Message(message, received_at)) => {
            definition
                .ctx
                .record_network(&definition.interface.domain, message.payload.len());
            let key = pending_key_of(&message);
            sync_send_completion(core, pending_res, key);
            let hdr = wire_header(&message);
            let recv_fine = fine_from_instant(origin, received_at);
            match core.on_response(&hdr, recv_fine, now) {
                OutboundResponseDecision::Ignored(reason) => {
                    let reason_str = reason.as_str();
                    static RESP_RATE: someipx_observability::KeyedRateLimiter<6> =
                        someipx_observability::KeyedRateLimiter::data_path();
                    let slot = match reason_str {
                        "client_id" => 0,
                        "session_id" => 1,
                        "service_id" => 2,
                        "method_id" => 3,
                        "interface_version" => 4,
                        _ => 5,
                    };
                    if let Some(suppressed) = RESP_RATE.check(slot) {
                        log::warn!(
                            target: "network.response",
                            "ignored reason={reason_str} domain={} peer={} transport={} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} iface_ver={}{}",
                            definition.interface.domain,
                            definition.target,
                            crate::execution::transport(&definition.transport),
                            message.service_id,
                            message.method_id,
                            message.client_id,
                            message.session_id,
                            message.interface_version,
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
                OutboundResponseDecision::Complete { key, terminal, .. } => {
                    if let Some(res) = pending_res.remove(&key) {
                        let outcome = if terminal == TerminalKind::Timeout {
                            Err(failure(io::ErrorKind::TimedOut, "request deadline"))
                        } else {
                            Ok(Some(message))
                        };
                        let _ = res.result.send(outcome);
                    }
                }
            }
        }
        Some(Event::Rejected(message, error, received_at)) => {
            let key = pending_key_of(&message);
            sync_send_completion(core, pending_res, key);
            let hdr = wire_header(&message);
            let recv_fine = fine_from_instant(origin, received_at);
            match core.on_rejected(&hdr, recv_fine, now) {
                OutboundRejectedDecision::FailMatched { key, timed_out, .. } => {
                    if let Some(res) = pending_res.remove(&key) {
                        let err = if timed_out {
                            failure(io::ErrorKind::TimedOut, "request deadline")
                        } else {
                            error
                        };
                        let _ = res.result.send(Err(err));
                    }
                }
                OutboundRejectedDecision::Orphan => {
                    static ORPHAN_REJ_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = ORPHAN_REJ_RATE.check() {
                        log::warn!(
                            target: "network.response",
                            "event=inbound_message_rejected domain={} peer={} transport={} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} kind={:?} error={error}{}",
                            definition.interface.domain,
                            definition.target,
                            crate::execution::transport(&definition.transport),
                            message.service_id,
                            message.method_id,
                            message.client_id,
                            message.session_id,
                            error.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
        }
        error => {
            let error = match error {
                Some(Event::Failed(e)) => e,
                _ => failure(io::ErrorKind::ConnectionAborted, "transport actor ended"),
            };
            let drained = core.on_transport_failed(now);
            for (key, _) in drained {
                if let Some(res) = pending_res.remove(&key) {
                    let _ = res
                        .result
                        .send(Err(failure(error.kind(), error.to_string())));
                }
            }
            if let Some(c) = connection.as_ref() {
                c.diagnostic.failed(error.kind());
            }
            *connection = None;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn submit(
    mut call: Call,
    definition: &Rc<Definition>,
    origin: Instant,
    core: &mut OutboundAssociationCore,
    pending_res: &mut HashMap<PendingKey, PendingResources>,
    retired_sockets: &mut VecDeque<RetiredSocket>,
    connection: &mut Option<Connection>,
    shared: &Shared,
) {
    if !definition.binding_current() {
        let _ = call.result.send(Err(failure(
            io::ErrorKind::NotConnected,
            "association binding changed",
        )));
        return;
    }

    if call.result.is_closed() {
        return;
    }
    if remaining(call.deadline).is_err() {
        let _ = call.result.send(Err(failure(
            io::ErrorKind::TimedOut,
            "queued request expired",
        )));
        return;
    }
    // Validate Ordinary Profile E2E header ownership before rotating or connecting.
    let ordinary_key = match ordinary_e2e_key(&call) {
        Ok(k) => k,
        Err(e) => {
            let _ = call.result.send(Err(e));
            return;
        }
    };
    if core.needs_epoch_rotation(ordinary_key) {
        // PRS_SOMEIP_00521: Session ID wrapped; change transport epoch before reuse.
        if let Err(e) =
            rotate_transport_epoch(definition, origin, connection, core, retired_sockets)
        {
            let _ = call.result.send(Err(e));
            return;
        }
    }
    if connection.is_none() {
        let result = tokio::select! {
            result=while_bound(definition,connect(definition,call.deadline,shared))=>result,
            _=call.result.closed()=>return,
        };
        match result {
            Ok(c) => *connection = Some(c),
            Err(e) => {
                shared.readiness.borrow().fail(e.kind(), &e.to_string());
                shared.wake_consumers();
                let _ = call.result.send(Err(e));
                return;
            }
        }
    }
    if call.result.is_closed() {
        return;
    }
    if remaining(call.deadline).is_err() {
        let _ = call
            .result
            .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
        return;
    }
    let c = connection.as_ref().unwrap();
    if let Some(lease) = &c.client {
        lease.observe_deadline(call.deadline.into_std());
    }
    let (id, job_id) = match core.allocate_request_ids(
        call.service_id,
        call.method,
        shared.client_id.get(),
        ordinary_key,
    ) {
        Ok(allocated) => allocated,
        Err(OutboundSubmitError::AlreadyPending) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "request (service_id, method_id, client_id, session_id) already pending",
            )));
            return;
        }
        Err(OutboundSubmitError::PendingCapacityFull) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "outbound pending limit",
            )));
            return;
        }
        Err(OutboundSubmitError::RetiredTransportQuota) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "retired transport quota",
            )));
            return;
        }
    };
    let message = Message {
        service_id: call.service_id,
        method_id: call.method,
        client_id: id.client_id,
        session_id: id.session_id,
        interface_version: call.major,
        message_type: if call.ff {
            message_type::REQUEST_NO_RETURN
        } else {
            message_type::REQUEST
        },
        return_code: return_code::OK,
        payload: call.payload.into_bytes(),
    };
    let outbound_origin = call.runtime_call.as_ref().map(|_| {
        use someipx_ipc::{RequestOrigin, RequestTransport};
        RequestOrigin::Network {
            peer: definition.target,
            transport: match definition.transport {
                Transport::Udp => RequestTransport::Udp,
                Transport::Tcp => RequestTransport::Tcp,
                Transport::Tls => RequestTransport::Tls,
                Transport::Dtls => RequestTransport::Dtls,
            },
            client_id: message.client_id,
            session_id: message.session_id,
        }
    });
    let cfg = TpConfig {
        datagram_budget: c.budget,
    };
    let sent = Rc::new(Cell::new(None));
    let deadline_fine = fine_from_instant(origin, call.deadline);
    let writer_idle = !c.writer_busy.get() && c.writer.capacity() == c.writer.max_capacity();
    // Idle plain-UDP direct write: bypass the writer channel/task for single-datagram requests.
    if writer_idle
        && let Some(udp) = &c.udp
        && message.payload.len() <= 1400
        && message.payload.len() + 16 <= c.budget
        && let Ok(encoded_header) = message.encode_header()
    {
        let mut packet = [0u8; 1416];
        let total = 16 + message.payload.len();
        packet[..16].copy_from_slice(&encoded_header);
        packet[16..total].copy_from_slice(&message.payload);
        // Capture the send timestamp immediately before the non-blocking transmit
        // syscall so an offloaded receiver on another CPU core cannot observe the
        // peer's reply with a monotonic timestamp earlier than `written_at`.
        let before_send = Instant::now();
        if before_send >= call.deadline {
            let _ = call
                .result
                .send(Err(failure(io::ErrorKind::TimedOut, "request deadline")));
            return;
        }
        match udp.try_send(&packet[..total]) {
            Ok(n) if n == total => {
                #[cfg(test)]
                udp.stats.direct_sends.set(udp.stats.direct_sends.get() + 1);
                let sent_fine = fine_from_instant(origin, before_send);
                sent.set(Some(sent_fine));
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, true);
                }
                if call.ff {
                    let _ = call.result.send(Ok(None));
                } else {
                    core.insert_pending(
                        id,
                        job_id,
                        call.major,
                        false,
                        deadline_fine,
                        Some(sent_fine),
                    );
                    pending_res.insert(
                        id,
                        PendingResources {
                            job_id,
                            result: call.result,
                            sent,
                            _permit: call.permit,
                        },
                    );
                }
                return;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                #[cfg(test)]
                udp.stats
                    .direct_would_block
                    .set(udp.stats.direct_would_block.get() + 1);
            }
            Ok(_) => {
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, false);
                }
                let err = failure(io::ErrorKind::WriteZero, "partial UDP datagram");
                c.readiness.fail(err.kind(), &err.to_string());
                c.diagnostic.failed(err.kind());
                let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
                for (k, _) in drained {
                    if let Some(res) = pending_res.remove(&k) {
                        let _ = res.result.send(Err(failure(err.kind(), err.to_string())));
                    }
                }
                let _ = call.result.send(Err(err));
                *connection = None;
                shared.wake_consumers();
                if !shared.notifications.borrow().is_empty() {
                    shared.wake.notify_one();
                }
                return;
            }
            Err(e) => {
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, false);
                }
                c.readiness.fail(e.kind(), &e.to_string());
                c.diagnostic.failed(e.kind());
                let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
                for (k, _) in drained {
                    if let Some(res) = pending_res.remove(&k) {
                        let _ = res.result.send(Err(failure(e.kind(), e.to_string())));
                    }
                }
                let _ = call.result.send(Err(e));
                *connection = None;
                shared.wake_consumers();
                if !shared.notifications.borrow().is_empty() {
                    shared.wake.notify_one();
                }
                return;
            }
        }
    }
    // Idle plain-TCP direct write: write vectored directly and enqueue only any partial tail.
    let mut stream_offset = 0usize;
    if writer_idle
        && let Some(tcp) = &c.tcp
        && let Ok(encoded_header) = message.encode_header()
    {
        let total = 16 + message.payload.len();
        let parts = [
            io::IoSlice::new(&encoded_header),
            io::IoSlice::new(&message.payload),
        ];
        let active = if message.payload.is_empty() {
            &parts[..1]
        } else {
            &parts[..]
        };
        match tcp.try_write_vectored(active) {
            Ok(n) if n == total => {
                let sent_fine = fine_from_instant(origin, Instant::now());
                sent.set(Some(sent_fine));
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, true);
                }
                if call.ff {
                    let _ = call.result.send(Ok(None));
                } else {
                    core.insert_pending(
                        id,
                        job_id,
                        call.major,
                        false,
                        deadline_fine,
                        Some(sent_fine),
                    );
                    pending_res.insert(
                        id,
                        PendingResources {
                            job_id,
                            result: call.result,
                            sent,
                            _permit: call.permit,
                        },
                    );
                }
                return;
            }
            Ok(0) => {
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, false);
                }
                let err = failure(io::ErrorKind::WriteZero, "partial stream write");
                c.readiness.fail(err.kind(), &err.to_string());
                c.diagnostic.failed(err.kind());
                let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
                for (k, _) in drained {
                    if let Some(res) = pending_res.remove(&k) {
                        let _ = res.result.send(Err(failure(err.kind(), err.to_string())));
                    }
                }
                let _ = call.result.send(Err(err));
                *connection = None;
                return;
            }
            Ok(n) => {
                stream_offset = n;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => {
                if let (Some((runtime, token)), Some(origin)) =
                    (&call.runtime_call, outbound_origin)
                {
                    runtime.outbound_dispatched(*token, origin, false);
                }
                c.readiness.fail(e.kind(), &e.to_string());
                c.diagnostic.failed(e.kind());
                let drained = core.on_transport_failed(fine_from_instant(origin, Instant::now()));
                for (k, _) in drained {
                    if let Some(res) = pending_res.remove(&k) {
                        let _ = res.result.send(Err(failure(e.kind(), e.to_string())));
                    }
                }
                let _ = call.result.send(Err(e));
                *connection = None;
                return;
            }
        }
    }
    if let (Some((runtime, token)), Some(origin)) = (&call.runtime_call, outbound_origin) {
        runtime.outbound_dispatched(*token, origin, false);
    }
    match c.writer.try_send(SendJob {
        job_id,
        origin,
        runtime_call: call.runtime_call,
        binding: definition.clone(),
        _permit: call.permit.clone(),
        cancelled: call.cancelled,
        sent: sent.clone(),
        message,
        ff: call.ff,
        stream_offset,
        cfg,
        tp_separation: call.tp_separation,
        deadline: call.deadline,
    }) {
        Ok(()) => {
            #[cfg(test)]
            if let Some(udp) = &c.udp {
                udp.stats.queued_jobs.set(udp.stats.queued_jobs.get() + 1);
            }
            core.insert_pending(id, job_id, call.major, call.ff, deadline_fine, None);
            pending_res.insert(
                id,
                PendingResources {
                    job_id,
                    result: call.result,
                    sent,
                    _permit: call.permit,
                },
            );
        }
        Err(_) => {
            let _ = call.result.send(Err(failure(
                io::ErrorKind::WouldBlock,
                "connection write queue full",
            )));
        }
    }
}

#[cfg(test)]
#[path = "internal_tests/outbound_tests.rs"]
mod tests;

//! Consumer-side notification receiver state, action application, and socket draining.
//!
//! Unicast reception runs on shared client associations (`crate::outbound::Notifications`);
//! only plaintext UDP multicast reception uses an independent socket and decoder.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.

use super::{
    api, current_interest_period, current_subscription_period, event_member_specs,
    from_proto_sub_status, mono_now, proto_transport, service_consumers_map,
};
use crate::outbound::Readiness;
use crate::remote::Route;
use someipx_config::{Domain, ServiceKey};
use someipx_ipc::SubscriptionState;
use someipx_protocol::id::{
    EventgroupDemandPeriod, HandleId, RemoteInterestPeriod, SubscriptionPeriod,
};
use someipx_protocol::subscription::{ConsumerAction, ConsumerGroupLedger, EventMemberSpec};
use someipx_protocol::time::MonoTime;
use someipx_runtime::limits::*;
use someipx_wire::protocol::{HEADER_BYTES, message_type};
use someipx_wire::{Message, Reassembler, ReceiveReturnCode, decode_datagram};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
    net::{SocketAddr, UdpSocket},
    rc::Rc,
    sync::Arc,
};
use tokio::{sync::mpsc, task::JoinHandle};

const MULTICAST_CHANNEL_CAPACITY: usize = 32;
const MULTICAST_BATCH_SLOTS: usize = 16;

type Failure = Rc<RefCell<Option<(io::ErrorKind, String)>>>;

struct AssociationGuard(Readiness);
impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.0.active.set(false);
    }
}

#[derive(Clone)]
struct EventSender {
    tx: mpsc::Sender<Message>,
    wake: Rc<tokio::sync::Notify>,
    diagnostic: someipx_runtime::connections::Connection,
    readiness: Readiness,
    source: SocketAddr,
}

impl EventSender {
    async fn send(&self, message: Message) -> Result<(), mpsc::error::SendError<Message>> {
        self.diagnostic
            .queue(self.tx.max_capacity() - self.tx.capacity(), None);
        self.tx.send(message).await?;
        self.wake.notify_one();
        Ok(())
    }

    fn wake(&self) {
        self.readiness.active.set(true);
        self.diagnostic
            .ready(self.readiness.local.get(), Some(self.source));
        self.wake.notify_one();
    }
}

fn multicast_identity(
    domain: &Domain,
    remote: &Route,
    source: SocketAddr,
) -> io::Result<someipx_runtime::connections::Identity> {
    let k = &remote.interface.key();
    Ok(someipx_runtime::connections::Identity {
        domain: domain.name.clone(),
        services: vec![someipx_ipc::ServiceKey {
            domain: k.domain.clone(),
            service_id: k.service_id,
            instance_id: k.instance_id,
            major: k.major,
        }],
        role: "event_multicast",
        transport: "udp",
        local: Some(someipx_platform::scope_socket_addr(
            SocketAddr::new(domain.address, 0),
            &domain.interface,
        )?),
        peer: Some(source),
        recoverable: true,
    })
}

fn log_multicast_budget_drop(message: &Message, error: &someipx_wire::Error) {
    static MCAST_BUDGET_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::data_path();
    if let Some(suppressed) = MCAST_BUDGET_RATE.check() {
        log::warn!(
            target: "network.event",
            "event=multicast_receive_budget_dropped svc=0x{:04x} event_id=0x{:04x} cli=0x{:04x} ses=0x{:04x} error={error:?}{}",
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
            someipx_observability::Suppressed(suppressed)
        );
    }
}

/// Decode a batch of multicast datagrams from the shared worker receive buffer
/// before any downstream `.await` so queued prefixes cannot shift TP expiry.
fn decode_multicast_batch(
    mut frames: &[&[u8]],
    receive_return_code: ReceiveReturnCode,
    reassembly: &mut Reassembler,
    received_ms: u64,
    diagnostic: &someipx_runtime::connections::Connection,
    out: &mut Vec<Message>,
) {
    while let Some((&raw, rest)) = frames.split_first() {
        frames = rest;
        let single_frame = raw.len() >= HEADER_BYTES
            && (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize).checked_add(8)
                == Some(raw.len());
        if !single_frame {
            for decoded in decode_datagram(raw, usize::MAX, receive_return_code) {
                let message = match decoded {
                    Ok(message) => message,
                    Err(error) => {
                        diagnostic.decode_failure(&error);
                        continue;
                    }
                };
                let is_tp = message.message_type & message_type::TP_FLAG != 0;
                let fields = Message {
                    payload: Default::default(),
                    ..message
                };
                match reassembly.push(1, message, received_ms) {
                    Ok(Some(complete)) => out.push(complete),
                    Ok(None) => {}
                    Err(error) if !is_tp => log_multicast_budget_drop(&fields, &error),
                    Err(_) => {}
                }
            }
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
        let fields = Message {
            payload: Default::default(),
            ..header
        };
        match reassembly.push_borrowed(1, header, payload, received_ms) {
            Ok(Some(complete)) => out.push(complete),
            Ok(None) if !frames.is_empty() => {
                let mut bodies = [&[][..]; MULTICAST_BATCH_SLOTS - 1];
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
            Ok(None) => {}
            Err(error) if !is_tp => log_multicast_budget_drop(&fields, &error),
            Err(_) => {}
        }
    }
}

async fn flush_multicast_messages(
    pending: &mut Vec<Message>,
    reassembly: &mut Reassembler,
    origin: tokio::time::Instant,
    expiry: &mut tokio::time::Interval,
    tx: &EventSender,
) -> io::Result<()> {
    for message in pending.drain(..) {
        let send = tx.send(message);
        tokio::pin!(send);
        loop {
            tokio::select! {
                result = &mut send => {
                    result.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "event consumer closed"))?;
                    break;
                }
                // PRS_SOMEIP_00379: waiting for a slow event consumer must
                // not suspend unrelated incomplete TP assemblies' expiry.
                // Keep this one complete message until its bounded slot is
                // available; advancing the timer must not cancel its send.
                _ = expiry.tick() => reassembly.expire(origin.elapsed().as_millis() as u64),
            }
        }
    }
    Ok(())
}

pub(super) struct MulticastReceiver {
    diagnostic: someipx_runtime::connections::Connection,
    readiness: Readiness,
    failure: Failure,
    source: SocketAddr,
    messages: mpsc::Receiver<Message>,
    task: JoinHandle<()>,
}

impl Drop for MulticastReceiver {
    fn drop(&mut self) {
        self.readiness.active.set(false);
        self.task.abort();
    }
}

impl MulticastReceiver {
    pub(super) fn abandon(&self) {
        self.diagnostic.abandon();
    }

    fn launch<F, Fut>(
        diagnostic: someipx_runtime::connections::Connection,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
        work: F,
    ) -> Self
    where
        F: FnOnce(Rc<Cell<Option<SocketAddr>>>, EventSender) -> Fut + 'static,
        Fut: std::future::Future<Output = io::Result<()>> + 'static,
    {
        let readiness = Readiness::new();
        let local = readiness.local.clone();
        let failure: Failure = Rc::new(RefCell::new(None));
        let (tx, messages) = mpsc::channel(MULTICAST_CHANNEL_CAPACITY);
        let task_local = local.clone();
        let task_failure = failure.clone();
        let tx = EventSender {
            tx,
            wake: wake.clone(),
            diagnostic: diagnostic.clone(),
            readiness: readiness.clone(),
            source,
        };
        let task_readiness = readiness.clone();
        let task_diagnostic = diagnostic.clone();
        let task = tokio::task::spawn_local(async move {
            let _association = AssociationGuard(task_readiness);
            if let Err(error) = work(task_local, tx).await {
                task_diagnostic.failed(error.kind());
                *task_failure.borrow_mut() = Some((error.kind(), error.to_string()));
                wake.notify_one();
            }
        });
        Self {
            diagnostic,
            readiness,
            failure,
            source,
            messages,
            task,
        }
    }

    pub(super) fn from_multicast_socket(
        ctx: &Rc<crate::context::WorkerContext>,
        socket: UdpSocket,
        group: SocketAddr,
        source: SocketAddr,
        domain: &Domain,
        remote: &Route,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        if !group.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dedicated receiver requires a multicast group",
            ));
        }
        let source = someipx_platform::scope_socket_addr(source, &domain.interface)?;
        let tp_timeout_ms = domain.tp_reassembly_timeout_ms;
        let receive_return_code = crate::host::receive_return_code(domain);
        let mut identity = multicast_identity(domain, remote, source)?;
        identity.local = Some(socket.local_addr()?);
        socket.set_nonblocking(true)?;
        socket.set_read_timeout(None)?;
        let diagnostic = ctx.connections().register(identity);
        crate::udp_diagnostics::observe(&diagnostic, &socket, domain.socket_buffers);
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        let ctx = Rc::clone(ctx);
        Ok(Self::launch(
            diagnostic,
            source,
            wake,
            move |local, tx| async move {
                local.set(Some(socket.local_addr()?));
                tx.wake();
                let origin = tokio::time::Instant::now();
                let receiver = tx.diagnostic.clone();
                let receive_budget = someipx_wire::ByteBudget::new(EVENT_TP_BYTES);
                receiver.observe_datagram_budget(&receive_budget);
                let mut reassembly =
                    Reassembler::with_budget(receive_budget, EVENT_TP_SESSIONS, tp_timeout_ms)
                        .observe_failures(move |_, id, failure| {
                            receiver.reassembly_failure(Some(source), id, failure)
                        });
                let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
                let mut pending = Vec::with_capacity(MULTICAST_BATCH_SLOTS);
                let mut last_was_short = false;
                loop {
                    let received = ctx.with_udp_recv_batch(|batch| {
                        let count = if last_was_short {
                            last_was_short = false;
                            batch.try_recv_from_single(&socket)?
                        } else {
                            let n = batch.try_recv_from_batch(&socket, MULTICAST_BATCH_SLOTS)?;
                            last_was_short = batch.last_was_short();
                            n
                        };
                        let received_ms = origin.elapsed().as_millis() as u64;
                        reassembly.expire(received_ms);
                        let mut frames = [&[][..]; MULTICAST_BATCH_SLOTS];
                        let mut matched = 0usize;
                        for idx in 0..count {
                            let (bytes, peer) = batch.slot(idx);
                            let Some(peer) = peer else {
                                continue;
                            };
                            if peer != source {
                                static MCAST_SRC_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::data_path();
                                if let Some(suppressed) = MCAST_SRC_RATE.check() {
                                    log::debug!(
                                        target: "network.event",
                                        "event=multicast_source_mismatch expected={source} actual={peer}{}",
                                        someipx_observability::Suppressed(suppressed)
                                    );
                                }
                                continue;
                            }
                            frames[matched] = bytes;
                            matched += 1;
                        }
                        if matched > 0 {
                            decode_multicast_batch(
                                &frames[..matched],
                                receive_return_code,
                                &mut reassembly,
                                received_ms,
                                &tx.diagnostic,
                                &mut pending,
                            );
                        }
                        Ok::<_, io::Error>(count)
                    });
                    match received {
                        Ok(_) => {
                            if !pending.is_empty() {
                                flush_multicast_messages(
                                    &mut pending,
                                    &mut reassembly,
                                    origin,
                                    &mut expiry,
                                    &tx,
                                )
                                .await?;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            last_was_short = false;
                            tokio::select! {
                                _ = expiry.tick(), if !reassembly.is_empty() => {
                                    reassembly.expire(origin.elapsed().as_millis() as u64);
                                }
                                readable = socket.readable() => readable?,
                            }
                        }
                        Err(e) => return Err(e),
                    }
                }
            },
        ))
    }

    pub(super) fn multicast(
        ctx: &Rc<crate::context::WorkerContext>,
        group: SocketAddr,
        domain: &Domain,
        remote: &Route,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        let group = someipx_platform::scope_socket_addr(group, &domain.interface)?;
        let socket = someipx_platform::bind_multicast_udp(
            group,
            &domain.interface,
            someipx_config::SocketTuning::new(
                domain.socket_buffers.udp(),
                domain.qos.udp().merge_override(remote.interface.qos),
            ),
        )?;
        someipx_platform::join_multicast_group(
            &socket,
            group.ip(),
            someipx_platform::scope_socket_addr(
                SocketAddr::new(domain.address, 0),
                &domain.interface,
            )?,
        )?;
        Self::from_multicast_socket(ctx, socket, group, source, domain, remote, wake)
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some((kind, message)) = &*self.failure.borrow() {
            return Err(io::Error::new(*kind, message.clone()));
        }
        self.readiness.local_addr().ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "event association connecting")
        })
    }

    pub(super) fn readiness(&self) -> Readiness {
        self.readiness.clone()
    }

    pub(super) fn has_messages(&self) -> bool {
        !self.messages.is_empty()
    }

    pub(super) fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        match self.messages.try_recv() {
            Ok(message) => Ok((message, self.source)),
            Err(mpsc::error::TryRecvError::Empty) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "event inbox empty",
            )),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                let failure = self.failure.borrow();
                let (kind, message) = failure.as_ref().cloned().unwrap_or((
                    io::ErrorKind::UnexpectedEof,
                    "event association closed".into(),
                ));
                Err(io::Error::new(kind, message))
            }
        }
    }
}

/// Unicast uses the shared method/notification owner. Only multicast reception
/// has an independent socket and decoder.
pub(super) enum ReceiverSocket {
    Unicast(crate::outbound::Notifications),
    Multicast(MulticastReceiver),
}

impl ReceiverSocket {
    pub(super) fn unicast(
        ctx: Rc<crate::context::WorkerContext>,
        domain: &Domain,
        route: &Route,
        security: Option<someipx_config::SecurityProfile>,
        transport: someipx_config::Transport,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        crate::outbound::Notifications::connect(ctx, domain, route, security, transport, wake)
            .map(Self::Unicast)
    }

    pub(super) fn from_multicast_socket(
        ctx: &Rc<crate::context::WorkerContext>,
        socket: UdpSocket,
        group: SocketAddr,
        source: SocketAddr,
        domain: &Domain,
        remote: &Route,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        MulticastReceiver::from_multicast_socket(ctx, socket, group, source, domain, remote, wake)
            .map(Self::Multicast)
    }

    pub(super) fn multicast(
        ctx: &Rc<crate::context::WorkerContext>,
        group: SocketAddr,
        domain: &Domain,
        remote: &Route,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        MulticastReceiver::multicast(ctx, group, domain, remote, source, wake).map(Self::Multicast)
    }

    pub(super) fn abandon(&self) {
        match self {
            Self::Unicast(r) => r.abandon(),
            Self::Multicast(r) => r.abandon(),
        }
    }

    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Unicast(r) => r.local_addr(),
            Self::Multicast(r) => r.local_addr(),
        }
    }

    pub(super) fn readiness(&self) -> Readiness {
        match self {
            Self::Unicast(r) => r.readiness(),
            Self::Multicast(r) => r.readiness(),
        }
    }

    pub(super) fn has_messages(&self) -> bool {
        match self {
            Self::Unicast(r) => r.has_messages(),
            Self::Multicast(r) => r.has_messages(),
        }
    }

    pub(super) fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        match self {
            Self::Unicast(r) => r.try_recv(),
            Self::Multicast(r) => r.try_recv(),
        }
    }
}

/// Shard-revision-keyed cache of consumer control state for a single receiver.
///
/// Refreshed lazily whenever the domain shard's `control_revision` advances so
/// steady-state notification delivery avoids repeated shard lock acquisitions
/// and O(N_shard) subscription-intent clones.
#[derive(Default)]
pub(super) struct CachedReceiverControl {
    watch: Option<tokio::sync::watch::Receiver<u64>>,
    loaded_revision: Option<u64>,
    interest_period: Option<RemoteInterestPeriod>,
    sub_period: Option<SubscriptionPeriod>,
    group_demand_periods: BTreeMap<u16, EventgroupDemandPeriod>,
    consumers: BTreeMap<HandleId, Vec<u16>>,
    event_specs: HashMap<u16, EventMemberSpec, someipx_runtime::FastBuildHasher>,
}

impl CachedReceiverControl {
    fn refresh(&mut self, runtime: &someipx_runtime::Runtime, key: &ServiceKey) {
        let watch = self
            .watch
            .get_or_insert_with(|| runtime.control_changes_for_domain(&key.domain));
        let current_rev = *watch.borrow();
        if self.loaded_revision == Some(current_rev) {
            return;
        }
        self.interest_period = current_interest_period(runtime, key);
        self.sub_period = current_subscription_period(runtime, key);
        self.group_demand_periods = runtime.service_group_demand_periods(&api(key));
        self.consumers = service_consumers_map(runtime, key);
        self.loaded_revision = Some(current_rev);
    }

    fn spec_for<'a>(
        specs: &'a mut HashMap<u16, EventMemberSpec, someipx_runtime::FastBuildHasher>,
        member: &someipx_config::Event,
        field: bool,
    ) -> &'a EventMemberSpec {
        let transport = proto_transport(&member.transport);
        let up_to_date = specs.get(&member.id).is_some_and(|cached| {
            cached.is_field_notifier == field
                && cached.transport == transport
                && cached.groups.len() == member.groups.len()
                && member.groups.iter().all(|g| cached.groups.contains(g))
        });
        if !up_to_date {
            specs.insert(
                member.id,
                EventMemberSpec {
                    id: member.id,
                    transport,
                    groups: member.groups.iter().copied().collect(),
                    is_field_notifier: field,
                },
            );
        }
        &specs[&member.id]
    }
}

pub(super) struct PendingSample {
    pub(super) wire_prefix: Option<[u8; 8]>,
    pub(super) payload: someipx_ipc::Payload,
}

pub(super) struct Receiver {
    pub(super) ledger: ConsumerGroupLedger,
    pub(super) udp: ReceiverSocket,
    pub(super) source: SocketAddr,
    pub(super) static_endpoint: Option<SocketAddr>,
    pub(super) known_fields: BTreeMap<u16, (Option<[u8; 8]>, someipx_ipc::Payload)>,
    pub(super) pending: BTreeMap<u16, PendingSample>,
    pub(super) multicast: BTreeMap<u16, (SocketAddr, ReceiverSocket)>,
    pub(super) last_multicast_group: u16,
    pub(super) control: CachedReceiverControl,
}

fn deliver_received_message(
    k: &ServiceKey,
    receiver: &mut Receiver,
    remote: &Route,
    member: &someipx_config::Event,
    message: Message,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
) {
    let field = remote
        .interface
        .fields
        .iter()
        .any(|field| field.notifier == Some(member.id));
    let wire_prefix = remote
        .interface
        .member_e2e(member.id)
        .is_some_and(|c| !c.protection.profile.method())
        .then(|| message.protection_prefix());
    receiver.notification(
        k,
        &remote.interface,
        member,
        field,
        wire_prefix,
        message.payload.into(),
        state,
        mono_now(clock_origin),
    );
}

fn drain_multicast_sockets(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    period_ok: &mut Option<bool>,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) -> bool {
    let mut multicast_messages = Vec::new();
    // The group cursor is a key, so a removed group needs no special
    // handling. Split the ordered map into disjoint ranges to wrap once.
    use std::ops::Bound::{Excluded, Included, Unbounded};
    let last = receiver.last_multicast_group;
    let mut remaining = 16;
    let mut failed_multicast = Vec::new();
    let mut control_stale = false;
    for range in [(Excluded(last), Unbounded), (Unbounded, Included(last))] {
        for (&group, (_, socket)) in receiver.multicast.range_mut(range).take(remaining) {
            receiver.last_multicast_group = group;
            remaining -= 1;
            if !receiver.ledger.active_groups().contains(&group) {
                continue;
            }
            match socket.try_recv() {
                Ok((m, source))
                    if source == receiver.source
                        && m.service_id == k.service_id
                        && m.interface_version == k.major
                        && m.message_type == message_type::NOTIFICATION
                        && receiver.ledger.events().contains(&m.method_id) =>
                {
                    let ok = *period_ok.get_or_insert_with(|| {
                        receiver.control.refresh(state.as_ref(), k);
                        receiver.ledger.periods_match(
                            receiver.control.interest_period,
                            receiver.control.sub_period,
                        )
                    });
                    if ok {
                        multicast_messages.push((m, group));
                    }
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(e) => {
                    let ok = *period_ok.get_or_insert_with(|| {
                        receiver.control.refresh(state.as_ref(), k);
                        receiver.ledger.periods_match(
                            receiver.control.interest_period,
                            receiver.control.sub_period,
                        )
                    });
                    if !ok {
                        control_stale = true;
                        break;
                    }
                    static MCAST_RECV_ERR_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = MCAST_RECV_ERR_RATE.check() {
                        log::warn!(
                            target: "network.event",
                            "event=multicast_receiver_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} peer={} kind={:?} error={e}{}",
                            k.domain,
                            k.service_id,
                            k.instance_id,
                            k.major,
                            receiver.source,
                            e.kind(),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                    state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                        service: api(k),
                        group: Some(group),
                        event: None,
                        peer: Some(receiver.source),
                        endpoint: None,
                        stage: "multicast_receive",
                        error: Some(std::borrow::Cow::Owned(format!("{:?}", e.kind()))),
                        reason: None,
                    });
                    failed_multicast.push(group);
                }
            }
        }
        if control_stale {
            return false;
        }
    }
    for group in failed_multicast {
        receiver.multicast.remove(&group);
        receiver.ledger.deactivate_group(group);
        failed.push((k.clone(), SubscriptionState::Recovering));
    }
    for (message, group) in multicast_messages {
        if let Some(remote) = routes.get(k)
            && let Some(member) = remote
                .interface
                .events
                .iter()
                .find(|member| member.id == message.method_id && member.groups.contains(&group))
        {
            deliver_received_message(k, receiver, remote, member, message, state, clock_origin);
        }
    }
    true
}

fn drain_unicast_socket(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    period_ok: &mut Option<bool>,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) {
    for _ in 0..16 {
        match receiver.udp.try_recv() {
            Ok((m, source))
                if source == receiver.source
                    && m.service_id == k.service_id
                    && m.interface_version == k.major
                    && m.message_type == message_type::NOTIFICATION
                    && receiver.ledger.events().contains(&m.method_id) =>
            {
                if !receiver.periods_match_cached(k, state.as_ref(), period_ok) {
                    break;
                }
                let Some(remote) = routes.get(k) else {
                    continue;
                };
                let Some(member) = remote.interface.events.iter().find(|e| e.id == m.method_id)
                else {
                    continue;
                };
                deliver_received_message(k, receiver, remote, member, m, state, clock_origin);
            }
            Ok(_) => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(e) => {
                if !receiver.periods_match_cached(k, state.as_ref(), period_ok) {
                    break;
                }
                state.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                    service: api(k),
                    group: None,
                    event: None,
                    peer: Some(receiver.source),
                    endpoint: None,
                    stage: "notification_receive",
                    error: Some(std::borrow::Cow::Owned(format!("{:?}", e.kind()))),
                    reason: None,
                });
                failed.push((
                    k.clone(),
                    if e.kind() == std::io::ErrorKind::OutOfMemory {
                        SubscriptionState::Rejected
                    } else {
                        SubscriptionState::Recovering
                    },
                ));
                break;
            }
        }
    }
}

pub(super) fn drain_one_receiver(
    k: &ServiceKey,
    receiver: &mut Receiver,
    routes: &BTreeMap<ServiceKey, Route>,
    state: &Arc<someipx_runtime::Runtime>,
    clock_origin: tokio::time::Instant,
    failed: &mut Vec<(ServiceKey, SubscriptionState)>,
) {
    let mut period_ok: Option<bool> = None;

    if !receiver.multicast.is_empty()
        && !drain_multicast_sockets(
            k,
            receiver,
            routes,
            state,
            clock_origin,
            &mut period_ok,
            failed,
        )
    {
        return;
    }

    drain_unicast_socket(
        k,
        receiver,
        routes,
        state,
        clock_origin,
        &mut period_ok,
        failed,
    );
}

impl Receiver {
    fn periods_match_cached(
        &mut self,
        key: &ServiceKey,
        runtime: &someipx_runtime::Runtime,
        cache: &mut Option<bool>,
    ) -> bool {
        *cache.get_or_insert_with(|| {
            self.control.refresh(runtime, key);
            self.ledger
                .periods_match(self.control.interest_period, self.control.sub_period)
        })
    }

    pub(super) fn apply_consumer_actions(
        &mut self,
        key: &ServiceKey,
        runtime: &someipx_runtime::Runtime,
        actions: Vec<ConsumerAction>,
        live_sample: Option<(u16, Option<[u8; 8]>, &someipx_ipc::Payload)>,
    ) {
        let api_key = api(key);
        for action in actions {
            match action {
                ConsumerAction::SetStatus {
                    events,
                    state,
                    recipients,
                } => {
                    let raw_recipients: Option<BTreeSet<u64>> =
                        recipients.map(|set| set.into_iter().map(HandleId::raw).collect());
                    runtime.network_subscription_status(
                        &api_key,
                        &events,
                        from_proto_sub_status(state),
                        raw_recipients.as_ref(),
                    );
                }
                ConsumerAction::DeliverCachedField {
                    event_id,
                    recipients,
                } => {
                    if let Some((wire_prefix, payload)) = self.known_fields.get(&event_id).cloned()
                    {
                        let raw: BTreeSet<u64> =
                            recipients.into_iter().map(HandleId::raw).collect();
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            wire_prefix,
                            payload,
                            Some(&raw),
                        );
                    }
                }
                ConsumerAction::DeliverLive { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            wire_prefix,
                            payload.clone(),
                            None,
                        );
                    }
                }
                ConsumerAction::StoreCachedField { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        self.known_fields
                            .insert(event_id, (wire_prefix, payload.clone()));
                    }
                }
                ConsumerAction::EvictCachedFields { event_ids } => {
                    for event_id in event_ids {
                        self.known_fields.remove(&event_id);
                    }
                }
                ConsumerAction::FieldCacheExhausted { event_id } => {
                    self.known_fields.remove(&event_id);
                    runtime.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                        service: api_key.clone(),
                        group: None,
                        event: Some(event_id),
                        peer: None,
                        endpoint: None,
                        stage: "field_cache",
                        error: Some(std::borrow::Cow::Borrowed("ResourceExhausted")),
                        reason: None,
                    });
                }
                ConsumerAction::StorePendingSample { event_id } => {
                    if let Some((sample_event, wire_prefix, payload)) = live_sample
                        && sample_event == event_id
                    {
                        self.pending.insert(
                            event_id,
                            PendingSample {
                                wire_prefix,
                                payload: payload.clone(),
                            },
                        );
                    }
                }
                ConsumerAction::PendingBufferExhausted { event_id } => {
                    runtime.record_subscription_failure(someipx_runtime::SubscriptionFailure {
                        service: api_key.clone(),
                        group: None,
                        event: Some(event_id),
                        peer: None,
                        endpoint: None,
                        stage: "pending_notification",
                        error: Some(std::borrow::Cow::Borrowed("ResourceExhausted")),
                        reason: None,
                    });
                }
                ConsumerAction::FlushPendingSample {
                    event_id,
                    recipients,
                    cache_field,
                } => {
                    if let Some(sample) = self.pending.remove(&event_id) {
                        if cache_field {
                            let mut sub_actions = Vec::new();
                            self.ledger.record_cache_field(
                                event_id,
                                sample.payload.len(),
                                &mut sub_actions,
                            );
                            self.apply_consumer_actions(
                                key,
                                runtime,
                                sub_actions,
                                Some((event_id, sample.wire_prefix, &sample.payload)),
                            );
                        }
                        let raw: BTreeSet<u64> =
                            recipients.into_iter().map(HandleId::raw).collect();
                        runtime.deliver_network_notification(
                            api_key.clone(),
                            event_id,
                            sample.wire_prefix,
                            sample.payload,
                            Some(&raw),
                        );
                    }
                }
                ConsumerAction::DropPendingSamples { event_ids } => {
                    for event_id in event_ids {
                        self.pending.remove(&event_id);
                    }
                }
                ConsumerAction::DropMulticast { group } => {
                    if let Some((_, socket)) = self.multicast.remove(&group) {
                        socket.abandon();
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn retain_current_fields(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        runtime: &someipx_runtime::Runtime,
    ) {
        let specs = event_member_specs(interface);
        let mut actions = Vec::new();
        self.ledger.retain_current_fields(&specs, &mut actions);
        self.apply_consumer_actions(key, runtime, actions, None);
    }

    pub(super) fn project_consumers(
        &mut self,
        key: &ServiceKey,
        interface: &someipx_config::ServiceContract,
        consumers: &BTreeMap<HandleId, Vec<u16>>,
        state: &Arc<someipx_runtime::Runtime>,
    ) {
        let runtime = state.as_ref();
        self.control.refresh(runtime, key);
        if !self
            .ledger
            .periods_match(self.control.interest_period, self.control.sub_period)
        {
            return;
        }
        let specs = event_member_specs(interface);
        let mut actions = Vec::new();
        self.ledger
            .project_consumers(&specs, consumers, &mut actions);
        self.apply_consumer_actions(key, runtime, actions, None);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn notification(
        &mut self,
        key: &ServiceKey,
        _interface: &someipx_config::ServiceContract,
        member: &someipx_config::Event,
        field: bool,
        wire_prefix: Option<[u8; 8]>,
        payload: someipx_ipc::Payload,
        state: &Arc<someipx_runtime::Runtime>,
        now: MonoTime,
    ) {
        let runtime = state.as_ref();
        self.control.refresh(runtime, key);
        if !self
            .ledger
            .periods_match(self.control.interest_period, self.control.sub_period)
        {
            return;
        }
        if !self.control.group_demand_periods.is_empty()
            && member.groups.iter().all(|g| {
                self.ledger.group_binding(*g).is_some_and(|b| {
                    self.control.group_demand_periods.get(g) != Some(&b.demand_period)
                })
            })
        {
            return;
        }
        let spec = CachedReceiverControl::spec_for(&mut self.control.event_specs, member, field);
        let mut actions = Vec::new();
        self.ledger.on_notification(
            now,
            spec,
            payload.len(),
            &self.control.consumers,
            &mut actions,
        );
        self.apply_consumer_actions(
            key,
            runtime,
            actions,
            Some((member.id, wire_prefix, &payload)),
        );
    }
}

#[cfg(test)]
mod multicast_receiver_tests {
    use super::*;
    use std::time::Duration;

    fn test_identity() -> someipx_runtime::connections::Identity {
        someipx_runtime::connections::Identity {
            domain: "association-test".into(),
            services: Vec::new(),
            role: "event_multicast",
            transport: "udp",
            local: None,
            peer: Some("127.0.0.1:30500".parse().unwrap()),
            recoverable: true,
        }
    }

    async fn enqueue_datagram(
        bytes: &[u8],
        receive_return_code: ReceiveReturnCode,
        reassembly: &mut Reassembler,
        origin: tokio::time::Instant,
        expiry: &mut tokio::time::Interval,
        tx: &EventSender,
    ) -> io::Result<()> {
        let received_ms = origin.elapsed().as_millis() as u64;
        reassembly.expire(received_ms);
        let mut pending = Vec::new();
        decode_multicast_batch(
            &[bytes],
            receive_return_code,
            reassembly,
            received_ms,
            &tx.diagnostic,
            &mut pending,
        );
        flush_multicast_messages(&mut pending, reassembly, origin, expiry, tx).await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_event_delivery_does_not_suspend_tp_expiry_or_drop_complete_messages() {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget.clone(), 4, 40);
        let origin = tokio::time::Instant::now();
        let mut expiry = tokio::time::interval(Duration::from_millis(5));
        let (sender, mut receiver) = mpsc::channel(2);
        let connections = someipx_runtime::connections::Monitor::default();
        let tx = EventSender {
            tx: sender,
            wake: Rc::new(tokio::sync::Notify::new()),
            diagnostic: connections.register(test_identity()),
            readiness: Readiness::new(),
            source: "127.0.0.1:30500".parse().unwrap(),
        };
        let notification = |value| Message {
            service_id: 4660,
            method_id: 32770,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: vec![value].into(),
        };
        let partial = Message {
            method_id: 32769,
            message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
            payload: [1u32.to_be_bytes().as_slice(), &[9; 16]].concat().into(),
            ..notification(0)
        }
        .encode()
        .unwrap();
        enqueue_datagram(
            &partial,
            ReceiveReturnCode::FullByte,
            &mut reassembly,
            origin,
            &mut expiry,
            &tx,
        )
        .await
        .unwrap();
        assert_eq!(reassembly.usage().0, 1);
        for value in [1, 2] {
            enqueue_datagram(
                &notification(value).encode().unwrap(),
                ReceiveReturnCode::FullByte,
                &mut reassembly,
                origin,
                &mut expiry,
                &tx,
            )
            .await
            .unwrap();
        }
        assert_eq!(receiver.len(), 2);
        let bytes = notification(3).encode().unwrap();
        {
            let waiting = enqueue_datagram(
                &bytes,
                ReceiveReturnCode::FullByte,
                &mut reassembly,
                origin,
                &mut expiry,
                &tx,
            );
            tokio::pin!(waiting);
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut waiting)
                    .await
                    .is_err()
            );
            assert_eq!(receiver.len(), 2, "the consumer has not resumed");
            assert_eq!(
                budget.used(),
                3,
                "only the two queued messages and one blocked complete message may remain; the TP assembly must expire independently"
            );
            let first = receiver.recv().await.unwrap();
            assert_eq!(first.payload.as_ref(), &[1]);
            drop(first);
            tokio::time::timeout(Duration::from_secs(1), &mut waiting)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(reassembly.usage().0, 0);
        for value in [2, 3] {
            let message = receiver.recv().await.unwrap();
            assert_eq!(
                message.payload.as_ref(),
                &[value],
                "full messages retain order across backpressure"
            );
        }
        assert!(receiver.try_recv().is_err());
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_datagram_prefix_does_not_retime_its_partial_tp_tail() {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget.clone(), 4, 40);
        let origin = tokio::time::Instant::now();
        let mut expiry = tokio::time::interval(Duration::from_millis(5));
        let (sender, mut receiver) = mpsc::channel(2);
        let connections = someipx_runtime::connections::Monitor::default();
        let tx = EventSender {
            tx: sender,
            wake: Rc::new(tokio::sync::Notify::new()),
            diagnostic: connections.register(test_identity()),
            readiness: Readiness::new(),
            source: "127.0.0.1:30500".parse().unwrap(),
        };
        let message = Message {
            service_id: 4660,
            method_id: 32769,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: vec![1].into(),
        };
        let mut bytes = Vec::new();
        for value in [1, 2, 3] {
            bytes.extend(
                Message {
                    payload: vec![value].into(),
                    ..message.clone()
                }
                .encode()
                .unwrap(),
            );
        }
        bytes.extend(
            Message {
                message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
                payload: [1u32.to_be_bytes().as_slice(), &[9; 16]].concat().into(),
                ..message.clone()
            }
            .encode()
            .unwrap(),
        );
        {
            let send = enqueue_datagram(
                &bytes,
                ReceiveReturnCode::FullByte,
                &mut reassembly,
                origin,
                &mut expiry,
                &tx,
            );
            tokio::pin!(send);
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut send)
                    .await
                    .is_err()
            );
            assert_eq!(
                budget.used(),
                3,
                "the tail assembly must expire even before the prefix is consumed"
            );
            assert_eq!(receiver.recv().await.unwrap().payload.as_ref(), &[1]);
            send.await.unwrap();
        }
        assert_eq!(reassembly.usage().0, 0);
        for value in [2, 3] {
            assert_eq!(receiver.recv().await.unwrap().payload.as_ref(), &[value]);
        }
        let last = Message {
            message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
            payload: [16u32.to_be_bytes().as_slice(), &[8]].concat().into(),
            ..message
        }
        .encode()
        .unwrap();
        enqueue_datagram(
            &last,
            ReceiveReturnCode::FullByte,
            &mut reassembly,
            origin,
            &mut expiry,
            &tx,
        )
        .await
        .unwrap();
        assert!(
            receiver.try_recv().is_err(),
            "the expired first segment cannot complete"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn multicast_decode_honors_domain_receive_return_code() {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget, 4, 40);
        let connections = someipx_runtime::connections::Monitor::default();
        let diagnostic = connections.register(test_identity());
        let mut raw = Message {
            service_id: 0x1234,
            method_id: 0x8001,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: vec![0x42].into(),
        }
        .encode()
        .unwrap();
        // Set upper two reserved bits in return_code (byte 15): low 6 bits stay E_OK (0).
        raw[15] = 0x80;

        let mut full_byte_out = Vec::new();
        decode_multicast_batch(
            &[&raw],
            ReceiveReturnCode::FullByte,
            &mut reassembly,
            0,
            &diagnostic,
            &mut full_byte_out,
        );
        assert!(
            full_byte_out.is_empty(),
            "full_byte return-code mode must reject non-zero upper bits on notification return codes"
        );

        let mut low6_out = Vec::new();
        decode_multicast_batch(
            &[&raw],
            ReceiveReturnCode::Low6Bits,
            &mut reassembly,
            0,
            &diagnostic,
            &mut low6_out,
        );
        assert_eq!(low6_out.len(), 1);
        assert_eq!(low6_out[0].return_code, 0x80);
        assert_eq!(low6_out[0].payload.as_ref(), &[0x42]);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn readiness_waits_for_setup_and_is_revoked_before_receiver_cleanup() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let address: SocketAddr = "127.0.0.1:30501".parse().unwrap();
                let (connected, connection) = tokio::sync::oneshot::channel();
                let (started, start) = tokio::sync::oneshot::channel();
                let (closed, close) = tokio::sync::oneshot::channel();
                let connections = someipx_runtime::connections::Monitor::default();
                let mut receiver = MulticastReceiver::launch(
                    connections.register(test_identity()),
                    address,
                    Rc::new(tokio::sync::Notify::new()),
                    move |local, tx| async move {
                        connection.await.unwrap();
                        local.set(Some(address));
                        tx.wake();
                        started.send(()).unwrap();
                        close.await.unwrap();
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "closed after multicast setup",
                        ))
                    },
                );
                let readiness = receiver.readiness();
                assert!(
                    readiness.local_addr().is_none(),
                    "multicast setup must not advertise a usable endpoint"
                );
                connected.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(1), start)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(readiness.local_addr(), Some(address));
                closed.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(1), &mut receiver.task)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    readiness.local_addr().is_none(),
                    "ACK validation must see failure while Receiver is still retained"
                );
                assert!(receiver.local_addr().is_err());
                let (started, start) = tokio::sync::oneshot::channel();
                let receiver = MulticastReceiver::launch(
                    connections.register(test_identity()),
                    address,
                    Rc::new(tokio::sync::Notify::new()),
                    move |local, tx| async move {
                        local.set(Some(address));
                        tx.wake();
                        started.send(()).unwrap();
                        std::future::pending::<io::Result<()>>().await
                    },
                );
                let readiness = receiver.readiness();
                tokio::time::timeout(Duration::from_secs(1), start)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(readiness.local_addr(), Some(address));
                drop(receiver);
                assert!(
                    readiness.local_addr().is_none(),
                    "ownership removal revokes readiness before cancellation is polled"
                );
            })
            .await;
    }
}

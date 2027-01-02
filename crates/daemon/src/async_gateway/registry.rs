//! Gateway registration table, connection takeover ownership, and notification fan-out.

use super::codec_reply::{datagram_wire_bytes, encode_send};
use super::writer::{SupersessionState, WriteBody, WriteScope, Writer};
use super::writer_datagram::continue_after_datagram_error;
use super::{LivenessFlag, NotificationTarget, invalid, key, peer_unreachable};
use crate::context::WorkerContext;
use someipx_config::{EffectiveProvidedService, Transport};
use someipx_ipc::ServiceKey;
use someipx_wire::protocol::message_type;
use someipx_wire::{Message, TpConfig, segment_parts};
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, HashMap},
    io,
    net::SocketAddr,
    rc::Rc,
    time::Duration,
};

pub(super) struct Notification {
    // Only events that encountered pressure retain a starting target.
    next_udp_target: RefCell<HashMap<u16, SocketAddr>>,
    generation: u64,
    registered: LivenessFlag,
    writer: Writer,
    udp: Option<Rc<tokio::net::UdpSocket>>,
    service: EffectiveProvidedService,
    domain_tp_separation_time_us: u32,
    budget: usize,
}

impl Notification {
    fn supports(&self, method_id: u16, transport: &Transport) -> bool {
        self.service
            .events
            .iter()
            .any(|e| e.id == method_id && e.transport == *transport)
    }

    fn enqueue_notification(
        &self,
        message: &Message,
        target: &NotificationTarget,
        datagram: bool,
        fixed_session: bool,
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        let tp_separation = if datagram {
            Duration::from_micros(u64::from(self.service.effective_tp_separation_time_us(
                message.method_id,
                self.domain_tp_separation_time_us,
            )))
        } else {
            Duration::ZERO
        };
        encode_send(
            &self.writer,
            message,
            target.address,
            &TpConfig {
                datagram_budget: self.budget,
            },
            datagram,
            fixed_session,
            tp_separation,
            WriteScope::Publication(validity.clone(), target.failures.clone()),
        )
    }
}

pub(super) type TcpAcceptHook = Rc<dyn Fn(&ServiceKey)>;

struct ActiveRegistrationTask {
    generation: u64,
    superseded: std::rc::Weak<RefCell<SupersessionState>>,
}

impl ActiveRegistrationTask {
    fn is_live(&self) -> bool {
        self.superseded
            .upgrade()
            .is_some_and(|s| s.borrow().active.is_alive())
    }
}

#[derive(Default)]
pub(crate) struct GatewayRegistry {
    pub(super) entries: RefCell<HashMap<(ServiceKey, SocketAddr, Transport), Notification>>,
    /// Live registration tasks per `(peer, transport)` holding only `Weak`
    /// references to writer history and liveness. Pruned on
    /// `unregister` and `register` so memory stays bounded by active tasks.
    active_tasks: RefCell<HashMap<(SocketAddr, Transport), Vec<ActiveRegistrationTask>>>,
    tcp_acceptors: RefCell<BTreeMap<u64, TcpAcceptHook>>,
    next_acceptor_id: Cell<u64>,
}

impl Drop for GatewayRegistry {
    fn drop(&mut self) {
        for entry in self.entries.get_mut().values() {
            entry.registered.revoke();
        }
    }
}

pub(super) struct TcpAcceptHookGuard {
    ctx: Rc<WorkerContext>,
    id: u64,
}

impl Drop for TcpAcceptHookGuard {
    fn drop(&mut self) {
        self.ctx
            .gateway()
            .tcp_acceptors
            .borrow_mut()
            .remove(&self.id);
    }
}

fn notification_unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "notification endpoint unavailable",
    )
}

#[cfg(target_os = "linux")]
fn try_direct_udp_batch_linux(
    entry: &Notification,
    udp: &tokio::net::UdpSocket,
    header: [u8; 16],
    payload: &[u8],
    slice: &[NotificationTarget],
    start: usize,
) -> Option<usize> {
    let mut sent_offset = 0usize;
    let mut batch = [(SocketAddr::from(([0, 0, 0, 0], 0)), None); 24];
    let mut offsets = [0usize; 24];
    let mut sid = entry.writer.notification_session.get();
    let next_sid = |s: u16| if s == u16::MAX { 1 } else { s + 1 };
    let mut iter = slice[start..].iter().chain(&slice[..start]).enumerate();
    loop {
        let mut count = 0usize;
        for (offset, target) in iter.by_ref() {
            if !target.failures.is_empty() && !target.failures.iter().any(|f| (f.valid)()) {
                sent_offset = offset + 1;
                continue;
            }
            batch[count] = (target.address, Some(sid));
            offsets[count] = offset;
            sid = next_sid(sid);
            count += 1;
            if count == batch.len() {
                break;
            }
        }
        if count == 0 {
            return None;
        }
        if count == 1 {
            break;
        }
        match someipx_transport::datagram::try_send_to_many(udp, header, payload, &batch[..count]) {
            Some(Ok(sent)) => {
                let mut cur = entry.writer.notification_session.get();
                for _ in 0..sent {
                    cur = next_sid(cur);
                }
                entry.writer.notification_session.set(cur);
                if sent == count {
                    sent_offset = offsets[count - 1] + 1;
                    if sent_offset >= slice.len() {
                        return None;
                    }
                    sid = cur;
                } else {
                    sent_offset = offsets[sent];
                    break;
                }
            }
            Some(Err(ref error)) if error.kind() == io::ErrorKind::WouldBlock => {
                return Some(offsets[0]);
            }
            Some(Err(_)) | None => {
                sent_offset = offsets[0];
                break;
            }
        }
    }
    Some(sent_offset)
}

/// Fast-path direct UDP fan-out when the writer queue is completely idle.
/// Returns `Ok(None)` when all targets have been handled, or `Ok(Some(skip))`
/// with the offset where queued fallback must resume.
fn try_direct_udp_notify(
    entry: &Notification,
    fixed_session: bool,
    message: &Message,
    slice: &[NotificationTarget],
    start: usize,
    validity: &someipx_runtime::PublicationValidity,
) -> io::Result<Option<usize>> {
    if fixed_session
        || entry.writer.bytes.get() != 0
        || entry.writer.tx.capacity() != entry.writer.tx.max_capacity()
        || !entry.writer.ready()
        || message.payload.len() > 1400
        || message.payload.len() + 16 > entry.budget
    {
        return Ok(Some(0));
    }
    let Some(udp) = &entry.udp else {
        return Ok(Some(0));
    };
    if !validity.is_valid() {
        return Ok(None);
    }
    let Ok(header) = message.encode_header() else {
        return Ok(Some(0));
    };
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut sent_offset = 0usize;
    #[cfg(target_os = "linux")]
    if slice.len() > 1 {
        let Some(next_offset) =
            try_direct_udp_batch_linux(entry, udp.as_ref(), header, &message.payload, slice, start)
        else {
            return Ok(None);
        };
        sent_offset = next_offset;
    }
    let mut packet = [0u8; 1416];
    let n = 16 + message.payload.len();
    packet[..16].copy_from_slice(&header);
    packet[16..n].copy_from_slice(&message.payload);
    for (offset, target) in slice[start..]
        .iter()
        .chain(&slice[..start])
        .enumerate()
        .skip(sent_offset)
    {
        if !validity.is_valid()
            || (!target.failures.is_empty() && !target.failures.iter().any(|f| (f.valid)()))
        {
            continue;
        }
        let sid = entry.writer.notification_session.get();
        packet[10..12].copy_from_slice(&sid.to_be_bytes());
        match udp.try_send_to(&packet[..n], target.address) {
            Ok(sent) if sent == n => {
                entry
                    .writer
                    .notification_session
                    .set(if sid == u16::MAX { 1 } else { sid + 1 });
            }
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Ok(Some(offset));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial datagram send",
                ));
            }
            Err(error) => {
                if peer_unreachable(&error) {
                    for failure in &target.failures {
                        (failure.fail)();
                    }
                }
                if !continue_after_datagram_error(target.address, &error) {
                    return Err(error);
                }
            }
        }
    }
    Ok(None)
}

fn notify_udp_targets(
    entry: &Notification,
    fixed_session: bool,
    message: &Message,
    targets: &[NotificationTarget],
    validity: &someipx_runtime::PublicationValidity,
) -> io::Result<()> {
    if let [target] = targets {
        if try_direct_udp_notify(entry, fixed_session, message, targets, 0, validity)?.is_none() {
            return Ok(());
        }
        return entry.enqueue_notification(message, target, true, fixed_session, validity);
    }
    let mut cursors = entry.next_udp_target.borrow_mut();
    let start = cursors
        .remove(&message.method_id)
        .and_then(|address| targets.iter().position(|target| target.address == address))
        .unwrap_or(0);
    let Some(skip) =
        try_direct_udp_notify(entry, fixed_session, message, targets, start, validity)?
    else {
        return Ok(());
    };
    let tp = TpConfig {
        datagram_budget: entry.budget,
    };
    let parts = segment_parts(message, &tp).map_err(|e| invalid(&e.to_string()))?;
    let bytes = datagram_wire_bytes(parts.len(), message.payload.len())?;
    let parts = Cell::new(Some(parts));
    let shared = std::cell::OnceCell::new();
    let tp_separation = Duration::from_micros(u64::from(
        entry
            .service
            .effective_tp_separation_time_us(message.method_id, entry.domain_tp_separation_time_us),
    ));
    for target in targets[start..].iter().chain(&targets[..start]).skip(skip) {
        let result = entry.writer.enqueue(
            bytes,
            || {
                WriteBody::Segments(Rc::clone(
                    shared.get_or_init(|| parts.take().unwrap().collect()),
                ))
            },
            message.message_type == message_type::NOTIFICATION && !fixed_session,
            None,
            target.address,
            tp_separation,
            WriteScope::Publication(validity.clone(), target.failures.clone()),
        );
        if let Err(error) = result {
            if error.kind() == io::ErrorKind::WouldBlock {
                cursors.insert(message.method_id, target.address);
            }
            return Err(error);
        }
    }
    Ok(())
}

impl GatewayRegistry {
    pub(super) fn register_tcp_acceptor(
        &self,
        ctx: Rc<WorkerContext>,
        hook: TcpAcceptHook,
    ) -> TcpAcceptHookGuard {
        let id = self.next_acceptor_id.get().wrapping_add(1);
        self.next_acceptor_id.set(id);
        self.tcp_acceptors.borrow_mut().insert(id, hook);
        TcpAcceptHookGuard { ctx, id }
    }

    /// PRS_SOMEIPSD_00712: a remote subscriber completes TCP connect() before
    /// sending SubscribeEventgroup over UDP. Drain any already-completed kernel
    /// TCP handshakes before deciding SD admission so UDP SD polling cannot
    /// outrun the local listener task.
    pub fn drain_pending_tcp_accepts(&self, service: &ServiceKey) {
        let hooks: Vec<TcpAcceptHook> = self.tcp_acceptors.borrow().values().cloned().collect();
        for hook in hooks {
            hook(service);
        }
    }

    /// Snapshot all currently ready connection-oriented provider associations in `domain`.
    pub fn active_associations_for_domain(
        &self,
        domain: &str,
    ) -> BTreeMap<someipx_protocol::id::AssociationKey, someipx_protocol::id::AssociationGeneration>
    {
        let mut out = BTreeMap::new();
        for ((service, peer, transport), entry) in self.entries.borrow().iter() {
            if service.domain != domain || !entry.writer.ready() || !entry.registered.is_alive() {
                continue;
            }
            let Some(proto_transport) = (match transport {
                Transport::Udp => None,
                Transport::Tcp => Some(someipx_protocol::id::ProviderTransport::Tcp),
                Transport::Tls => Some(someipx_protocol::id::ProviderTransport::Tls),
                Transport::Dtls => Some(someipx_protocol::id::ProviderTransport::Dtls),
            }) else {
                continue;
            };
            out.insert(
                someipx_protocol::id::AssociationKey {
                    service: someipx_protocol::id::ServiceKey {
                        service: service.service_id,
                        instance: service.instance_id,
                        major: service.major,
                    },
                    peer: *peer,
                    transport: proto_transport,
                },
                someipx_protocol::id::AssociationGeneration(entry.generation),
            );
        }
        out
    }

    pub fn udp_ready(&self, service: &ServiceKey) -> bool {
        self.entries.borrow().iter().any(|((k, _, t), entry)| {
            k == service
                && *t == Transport::Udp
                && entry.writer.ready()
                && entry.registered.is_alive()
        })
    }

    /// Capture live transport-readiness flags (`entry.registered` and
    /// `entry.writer.active`) for every transport dependency recorded when an
    /// SD provider subscription was admitted, pinned to each registration's
    /// exact monotonic generation.
    ///
    /// Because `AssociationGuard::drop` revokes `writer.active` synchronously on
    /// the worker thread and `GatewayRegistry::register` / `unregister`
    /// synchronously revoke `entry.registered` whenever a registration is
    /// replaced, filtered out, or removed (without harming unrelated services
    /// sharing the same `Writer` or same-generation refreshes), any queued or
    /// already-pending notification on a sibling transport observes invalidation
    /// immediately before the next SD discovery poll runs, closing the
    /// stale-delivery window in both disconnect-first and replace-first orders.
    pub fn capture_transport_liveness(
        &self,
        domain: &str,
        service: &ServiceKey,
        deps: &someipx_protocol::sd::ProviderSubscriptionDeps,
    ) -> Option<Vec<LivenessFlag>> {
        let entries = self.entries.borrow();
        let mut flags = Vec::with_capacity(
            (usize::from(deps.requires_udp_ready) + deps.required_associations.len()) * 2,
        );
        if deps.requires_udp_ready {
            let (registered, active) = entries.iter().find_map(|((k, _, t), entry)| {
                (k == service
                    && *t == Transport::Udp
                    && entry.writer.ready()
                    && entry.registered.is_alive())
                .then(|| (entry.registered.clone(), entry.writer.active.clone()))
            })?;
            flags.push(registered);
            flags.push(active);
        }
        for (assoc_key, expected_gen) in &deps.required_associations {
            let transport = match assoc_key.transport {
                someipx_protocol::id::ProviderTransport::Udp => Transport::Udp,
                someipx_protocol::id::ProviderTransport::Tcp => Transport::Tcp,
                someipx_protocol::id::ProviderTransport::Tls => Transport::Tls,
                someipx_protocol::id::ProviderTransport::Dtls => Transport::Dtls,
            };
            let lookup_key = (
                ServiceKey {
                    domain: domain.to_string(),
                    service_id: assoc_key.service.service,
                    instance_id: assoc_key.service.instance,
                    major: assoc_key.service.major,
                },
                assoc_key.peer,
                transport,
            );
            let entry = entries.get(&lookup_key)?;
            if entry.generation != expected_gen.raw()
                || !entry.writer.ready()
                || !entry.registered.is_alive()
            {
                return None;
            }
            flags.push(entry.registered.clone());
            flags.push(entry.writer.active.clone());
        }
        Some(flags)
    }

    pub fn send_udp_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(
            fixed_session,
            service,
            message,
            targets,
            Some(Transport::Udp),
            validity,
        )
    }

    pub fn send_tcp_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(
            fixed_session,
            service,
            message,
            targets,
            Some(Transport::Tcp),
            validity,
        )
    }

    pub fn send_secure_notification(
        &self,
        service: &ServiceKey,
        message: &Message,
        fixed_session: bool,
        targets: &[NotificationTarget],
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        self.notify(fixed_session, service, message, targets, None, validity)
    }

    pub fn notify(
        &self,
        fixed_session: bool,
        service: &ServiceKey,
        message: &Message,
        targets: &[NotificationTarget],
        transport: Option<Transport>,
        validity: &someipx_runtime::PublicationValidity,
    ) -> io::Result<()> {
        if message.message_type != message_type::NOTIFICATION
            || message.service_id != service.service_id
            || message.interface_version != service.major
        {
            return Err(invalid("notification header or payload"));
        }
        if targets.is_empty() {
            return Ok(());
        }
        let registry = self.entries.borrow();
        if transport == Some(Transport::Udp) {
            // All UDP destinations share a single writer and the same wire size.
            // No slot or bytes can be released until this synchronous pass returns.
            let entry = registry
                .iter()
                .find(|((k, _, t), entry)| {
                    k == service && *t == Transport::Udp && entry.supports(message.method_id, t)
                })
                .map(|(_, entry)| entry)
                .ok_or_else(notification_unavailable)?;
            return notify_udp_targets(entry, fixed_session, message, targets, validity);
        }
        let mut first_error = None;
        for target in targets {
            let result = registry
                .iter()
                .find(|((k, p, t), entry)| {
                    k == service
                        && (*t == Transport::Udp || *p == target.address)
                        && transport.as_ref().is_none_or(|want| want == t)
                        && entry.supports(message.method_id, t)
                })
                .ok_or_else(notification_unavailable)
                .and_then(|((_, _, t), entry)| {
                    entry.enqueue_notification(
                        message,
                        target,
                        matches!(t, Transport::Udp | Transport::Dtls),
                        fixed_session,
                        validity,
                    )
                });
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    #[cfg(test)]
    pub(crate) fn register_for_test(
        &self,
        services: &[EffectiveProvidedService],
        peer: SocketAddr,
        transport: &Transport,
        writer: &Writer,
        generation: u64,
    ) {
        self.register(services, peer, transport, writer, None, 1416, 0, generation);
    }

    #[cfg(test)]
    pub(crate) fn unregister_for_test(&self, generation: u64) {
        self.unregister(generation);
    }

    #[cfg(test)]
    pub(crate) fn active_task_count_for_test(&self) -> usize {
        self.active_tasks.borrow().values().map(Vec::len).sum()
    }

    pub(super) fn unregister(&self, generation: u64) {
        self.entries.borrow_mut().retain(|_, v| {
            let keep = v.generation != generation;
            if !keep {
                v.registered.revoke();
            }
            keep
        });
        self.active_tasks.borrow_mut().retain(|_, tasks| {
            tasks.retain(|task| task.generation != generation && task.is_live());
            !tasks.is_empty()
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn register(
        &self,
        table: &[EffectiveProvidedService],
        peer: SocketAddr,
        t: &Transport,
        writer: &Writer,
        udp: Option<Rc<tokio::net::UdpSocket>>,
        budget: usize,
        domain_tp_separation_time_us: u32,
        generation: u64,
    ) {
        let mut r = self.entries.borrow_mut();
        let mut active_tasks = self.active_tasks.borrow_mut();
        if !writer.ready() {
            r.retain(|_, v| {
                let keep = v.generation != generation;
                if !keep {
                    v.registered.revoke();
                }
                keep
            });
            active_tasks.retain(|_, tasks| {
                tasks.retain(|task| task.generation != generation && task.is_live());
                !tasks.is_empty()
            });
            return;
        }
        let peer_tasks = active_tasks.entry((peer, t.clone())).or_default();
        peer_tasks.retain(ActiveRegistrationTask::is_live);
        let current_task = ActiveRegistrationTask {
            generation,
            superseded: writer.downgrade_superseded(),
        };
        if let Some(existing_task) = peer_tasks
            .iter_mut()
            .find(|task| task.generation == generation)
        {
            *existing_task = current_task;
        } else {
            peer_tasks.push(current_task);
        }
        r.retain(|k, v| {
            let keep = v.generation != generation || table.iter().any(|s| key(s) == k.0);
            if !keep {
                v.registered.revoke();
            }
            keep
        });
        for s in table {
            let entry_key = (key(s), peer, t.clone());
            if writer.superseded.borrow().keys.contains(&entry_key) {
                continue;
            }
            let registered = match r.get(&entry_key) {
                Some(existing) if existing.generation > generation => {
                    writer.superseded.borrow_mut().mark_superseded(&entry_key);
                    if !writer.active.is_alive() {
                        break;
                    }
                    continue;
                }
                Some(existing)
                    if existing.generation == generation
                        && existing.writer.active.ptr_eq(&writer.active)
                        && existing.registered.is_alive() =>
                {
                    existing.registered.clone()
                }
                Some(existing) => {
                    existing.registered.revoke();
                    // The live-task walk below also covers the previous owner.
                    LivenessFlag::new()
                }
                None => LivenessFlag::new(),
            };
            // Mark every still-live older connection task on the same
            // `(peer, transport)` as superseded for `entry_key`, even when that
            // older task had temporarily filtered `entry_key` out of `entries`.
            for task in peer_tasks.iter() {
                if task.generation < generation
                    && let Some(superseded) = task.superseded.upgrade()
                {
                    superseded.borrow_mut().mark_superseded(&entry_key);
                }
            }
            r.insert(
                entry_key,
                Notification {
                    next_udp_target: RefCell::default(),
                    generation,
                    registered,
                    writer: writer.clone(),
                    udp: udp.clone(),
                    service: s.clone(),
                    domain_tp_separation_time_us,
                    budget,
                },
            );
        }
    }
}

pub(super) struct RegistryGuard {
    pub(super) ctx: Rc<WorkerContext>,
    pub(super) generation: u64,
}

impl Drop for RegistryGuard {
    fn drop(&mut self) {
        self.ctx.gateway().unregister(self.generation);
    }
}

pub(super) struct SessionGuard {
    pub(super) registry: RegistryGuard,
    pub(super) session: someipx_runtime::SessionHandle,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.registry
            .ctx
            .gateway()
            .unregister(self.registry.generation);
        self.registry.ctx.runtime().disconnect(&self.session);
    }
}

//! Gateway registration table, connection takeover ownership, and notification fan-out.

use super::codec_reply::{datagram_wire_bytes, encode_send};
use super::writer::{WriteBody, WriteScope, Writer};
use super::writer_datagram::continue_after_datagram_error;
use super::{
    LivenessFlag, NotificationParticipant, NotificationTarget, invalid, key, peer_unreachable,
};
use crate::context::WorkerContext;
use crate::stream_send::SmallDatagramBuf;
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
            WriteScope::Publication(validity.clone(), target.participants.clone()),
        )
    }
}

pub(super) type TcpAcceptHook = Rc<dyn Fn(&ServiceKey)>;

#[derive(Default)]
pub(crate) struct GatewayRegistry {
    pub(super) entries: RefCell<HashMap<(ServiceKey, SocketAddr, Transport), Notification>>,
    /// Secondary O(1) index from UDP `ServiceKey` to its registered socket address.
    udp_peers: RefCell<HashMap<ServiceKey, SocketAddr>>,
    readiness_revision: Rc<Cell<u64>>,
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
    fixed_session: bool,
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
            if !target.participants.is_empty()
                && !target
                    .participants
                    .iter()
                    .any(NotificationParticipant::is_valid)
            {
                sent_offset = offset + 1;
                continue;
            }
            let session_override = if fixed_session {
                None
            } else {
                let assigned = sid;
                sid = next_sid(sid);
                Some(assigned)
            };
            batch[count] = (target.address, session_override);
            offsets[count] = offset;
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
                if !fixed_session {
                    let mut cur = entry.writer.notification_session.get();
                    for _ in 0..sent {
                        cur = next_sid(cur);
                    }
                    entry.writer.notification_session.set(cur);
                    sid = cur;
                }
                if sent == count {
                    sent_offset = offsets[count - 1] + 1;
                    if sent_offset >= slice.len() {
                        return None;
                    }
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
/// Supports both daemon-assigned sessions and fixed E2E session IDs.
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
    if entry.writer.bytes.get() != 0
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
        let Some(next_offset) = try_direct_udp_batch_linux(
            entry,
            udp.as_ref(),
            fixed_session,
            header,
            &message.payload,
            slice,
            start,
        ) else {
            return Ok(None);
        };
        sent_offset = next_offset;
    }
    let mut packet = SmallDatagramBuf::encode(&header, &message.payload);
    let n = packet.as_slice().len();
    for (offset, target) in slice[start..]
        .iter()
        .chain(&slice[..start])
        .enumerate()
        .skip(sent_offset)
    {
        if !validity.is_valid()
            || (!target.participants.is_empty()
                && !target
                    .participants
                    .iter()
                    .any(NotificationParticipant::is_valid))
        {
            continue;
        }
        let sid = if fixed_session {
            None
        } else {
            let sid = entry.writer.notification_session.get();
            packet.set_session_id(sid);
            Some(sid)
        };
        let send_result = loop {
            match udp.try_send_to(packet.as_slice(), target.address) {
                Err(ref error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => break other,
            }
        };
        match send_result {
            Ok(sent) if sent == n => {
                if let Some(sid) = sid {
                    entry.writer.notification_session.set(if sid == u16::MAX {
                        1
                    } else {
                        sid + 1
                    });
                }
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
                    for participant in &target.participants {
                        participant.fail();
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
            WriteScope::Publication(validity.clone(), target.participants.clone()),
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
    #[inline]
    pub(crate) fn readiness_revision(&self) -> u64 {
        self.readiness_revision.get()
    }

    #[inline]
    fn bump_readiness_revision(&self) {
        self.readiness_revision
            .set(self.readiness_revision.get().wrapping_add(1));
    }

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
        let Some(&peer) = self.udp_peers.borrow().get(service) else {
            return false;
        };
        self.entries
            .borrow()
            .get(&(service.clone(), peer, Transport::Udp))
            .is_some_and(|entry| entry.writer.ready() && entry.registered.is_alive())
    }

    /// Capture live transport-readiness flags (`entry.registered` and
    /// `entry.writer.active`) for every transport dependency recorded when an
    /// SD provider subscription was admitted, pinned to each registration's
    /// exact monotonic generation.
    pub fn capture_transport_liveness(
        &self,
        domain: &str,
        service: &ServiceKey,
        deps: &someipx_protocol::sd::ProviderRegistrationInfo,
    ) -> Option<Vec<LivenessFlag>> {
        let entries = self.entries.borrow();
        let mut flags = Vec::with_capacity(
            (usize::from(deps.requires_udp_ready) + deps.required_associations.len()) * 2,
        );
        if deps.requires_udp_ready {
            let peer = *self.udp_peers.borrow().get(service)?;
            let entry = entries.get(&(service.clone(), peer, Transport::Udp))?;
            if !entry.writer.ready() || !entry.registered.is_alive() {
                return None;
            }
            flags.push(entry.registered.clone());
            flags.push(entry.writer.active.clone());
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

    #[cfg(test)]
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
            let peer = *self
                .udp_peers
                .borrow()
                .get(service)
                .ok_or_else(notification_unavailable)?;
            let entry = registry
                .get(&(service.clone(), peer, Transport::Udp))
                .filter(|entry| entry.supports(message.method_id, &Transport::Udp))
                .ok_or_else(notification_unavailable)?;
            return notify_udp_targets(entry, fixed_session, message, targets, validity);
        }
        let mut first_error = None;
        let udp_peer = transport
            .is_none()
            .then(|| self.udp_peers.borrow().get(service).copied())
            .flatten();
        let mut lookup = (
            service.clone(),
            targets[0].address,
            transport.clone().unwrap_or(Transport::Tls),
        );
        for target in targets {
            let found = if let Some(ref wanted) = transport {
                lookup.1 = target.address;
                lookup.2 = wanted.clone();
                registry
                    .get(&lookup)
                    .filter(|entry| entry.supports(message.method_id, wanted))
                    .map(|entry| (matches!(wanted, Transport::Udp | Transport::Dtls), entry))
            } else {
                lookup.1 = target.address;
                let mut matched = None;
                for candidate in [Transport::Tls, Transport::Dtls, Transport::Tcp] {
                    lookup.2 = candidate.clone();
                    if let Some(entry) = registry
                        .get(&lookup)
                        .filter(|entry| entry.supports(message.method_id, &candidate))
                    {
                        matched = Some((matches!(candidate, Transport::Dtls), entry));
                        break;
                    }
                }
                if matched.is_none()
                    && let Some(peer) = udp_peer
                {
                    lookup.1 = peer;
                    lookup.2 = Transport::Udp;
                    if let Some(entry) = registry
                        .get(&lookup)
                        .filter(|entry| entry.supports(message.method_id, &Transport::Udp))
                    {
                        matched = Some((true, entry));
                    }
                }
                matched
            };
            let result =
                found
                    .ok_or_else(notification_unavailable)
                    .and_then(|(datagram, entry)| {
                        entry.enqueue_notification(
                            message,
                            target,
                            datagram,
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

    pub(super) fn unregister(&self, generation: u64) {
        let mut entries = self.entries.borrow_mut();
        let mut udp_peers = self.udp_peers.borrow_mut();
        let mut changed = false;
        entries.retain(|k, v| {
            let keep = v.generation != generation;
            if !keep {
                changed = true;
                v.registered.revoke();
                if k.2 == Transport::Udp && udp_peers.get(&k.0) == Some(&k.1) {
                    udp_peers.remove(&k.0);
                }
            }
            keep
        });
        if changed {
            self.bump_readiness_revision();
        }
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
        let mut udp_peers = self.udp_peers.borrow_mut();
        let mut changed = false;
        if !writer.ready() {
            r.retain(|k, v| {
                let keep = v.generation != generation;
                if !keep {
                    changed = true;
                    v.registered.revoke();
                    if k.2 == Transport::Udp && udp_peers.get(&k.0) == Some(&k.1) {
                        udp_peers.remove(&k.0);
                    }
                }
                keep
            });
            if changed {
                self.bump_readiness_revision();
            }
            return;
        }

        // Check whether a newer generation already owns this `(peer, transport)`
        // (for connection-oriented transports) or any UDP service in `table`.
        let incoming_stale = if *t == Transport::Udp {
            table.iter().any(|s| {
                let sk = key(s);
                udp_peers
                    .get(&sk)
                    .and_then(|&old_peer| r.get(&(sk, old_peer, Transport::Udp)))
                    .is_some_and(|existing| existing.generation > generation)
            })
        } else {
            r.iter().any(|((_, p, tr), existing)| {
                *p == peer && tr == t && existing.generation > generation
            })
        };
        if incoming_stale {
            writer.active.revoke();
            r.retain(|k, v| {
                let keep = v.generation != generation;
                if !keep {
                    changed = true;
                    v.registered.revoke();
                    if k.2 == Transport::Udp && udp_peers.get(&k.0) == Some(&k.1) {
                        udp_peers.remove(&k.0);
                    }
                }
                keep
            });
            if changed {
                self.bump_readiness_revision();
            }
            return;
        }

        // For connection-oriented transports, retire any older generation still
        // registered on the same `(peer, transport)` before installing the new one.
        if *t != Transport::Udp {
            r.retain(|(_, p, tr), existing| {
                if *p == peer && tr == t && existing.generation < generation {
                    changed = true;
                    existing.registered.revoke();
                    if !existing.writer.active.ptr_eq(&writer.active) {
                        existing.writer.active.revoke();
                    }
                    false
                } else {
                    true
                }
            });
        }

        // Drop services that were removed from this generation's active table.
        r.retain(|k, v| {
            let keep = v.generation != generation || table.iter().any(|s| key(s) == k.0);
            if !keep {
                changed = true;
                v.registered.revoke();
                if k.2 == Transport::Udp && udp_peers.get(&k.0) == Some(&k.1) {
                    udp_peers.remove(&k.0);
                }
            }
            keep
        });

        writer.active.attach_revision(&self.readiness_revision);

        for s in table {
            let sk = key(s);
            if *t == Transport::Udp
                && let Some(&old_peer) = udp_peers.get(&sk)
                && old_peer != peer
                && let Some(old) = r.remove(&(sk.clone(), old_peer, Transport::Udp))
            {
                changed = true;
                old.registered.revoke();
                if !old.writer.active.ptr_eq(&writer.active) {
                    old.writer.active.revoke();
                }
                udp_peers.remove(&sk);
            }
            let entry_key = (sk.clone(), peer, t.clone());
            let registered = match r.get(&entry_key) {
                Some(existing)
                    if existing.generation == generation
                        && existing.writer.active.ptr_eq(&writer.active)
                        && existing.registered.is_alive() =>
                {
                    existing.registered.clone()
                }
                Some(existing) => {
                    changed = true;
                    existing.registered.revoke();
                    if !existing.writer.active.ptr_eq(&writer.active) {
                        existing.writer.active.revoke();
                    }
                    let flag = LivenessFlag::new();
                    flag.attach_revision(&self.readiness_revision);
                    flag
                }
                None => {
                    changed = true;
                    let flag = LivenessFlag::new();
                    flag.attach_revision(&self.readiness_revision);
                    flag
                }
            };
            if *t == Transport::Udp {
                udp_peers.insert(sk, peer);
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
        if changed {
            self.bump_readiness_revision();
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

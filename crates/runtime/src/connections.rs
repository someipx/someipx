//! Bounded live socket/association diagnostics. Never retains payloads, credentials or error text.
use crate::limits::DIAGNOSTIC_OBJECTS;
use parking_lot::Mutex;
use serde::Serialize;
use someipx_ipc::ServiceKey;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

const TRACKED: usize = 4096;
const MAX_TP_FAILURES: usize = 64;
const UNSET_QUEUE: usize = usize::MAX;

struct QueueTelemetry {
    items: AtomicUsize,
    bytes: AtomicUsize,
}

impl QueueTelemetry {
    fn new() -> Self {
        Self {
            items: AtomicUsize::new(UNSET_QUEUE),
            bytes: AtomicUsize::new(UNSET_QUEUE),
        }
    }

    fn load(&self) -> (Option<usize>, Option<usize>) {
        let items = self.items.load(Ordering::Relaxed);
        let bytes = self.bytes.load(Ordering::Relaxed);
        (
            (items != UNSET_QUEUE).then_some(items),
            (bytes != UNSET_QUEUE).then_some(bytes),
        )
    }
}

type Key = (
    String,
    &'static str,
    &'static str,
    Vec<ServiceKey>,
    Option<SocketAddr>,
    Option<SocketAddr>,
);

fn normalized_local(role: &str, local: Option<SocketAddr>) -> Option<SocketAddr> {
    if matches!(role, "outbound" | "static_control") {
        local.map(|mut p| {
            p.set_port(0);
            p
        })
    } else {
        local
    }
}

fn identity_matches_key(identity: &Identity, key: &Key) -> bool {
    identity.role == key.1
        && identity.transport == key.2
        && identity.peer == key.4
        && normalized_local(identity.role, identity.local) == key.5
        && identity.domain == key.0
        && identity.services == key.3
}

#[derive(Clone, Debug)]
pub struct Identity {
    pub domain: String,
    pub services: Vec<ServiceKey>,
    pub role: &'static str,
    pub transport: &'static str,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    /// True only where an explicit local intent can establish this association again.
    pub recoverable: bool,
}

impl Identity {
    fn key(&self) -> Key {
        (
            self.domain.clone(),
            self.role,
            self.transport,
            self.services.clone(),
            self.peer,
            normalized_local(self.role, self.local),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Connecting,
    Handshaking,
    Ready,
    Failed,
    Closed,
    Retired,
}

#[derive(Clone, Serialize)]
pub struct UdpBuffers {
    pub receive_requested_bytes: u32,
    pub send_requested_bytes: u32,
    pub receive_actual_bytes: usize,
    pub send_actual_bytes: usize,
    pub receive_limited: bool,
    pub send_limited: bool,
}

struct UdpDiagnostics {
    buffers: Option<UdpBuffers>,
    drops: Box<dyn Fn() -> Option<u32> + Send + Sync>,
}

struct Entry {
    udp: Option<UdpDiagnostics>,
    identity: Identity,
    session: Option<u64>,
    state: State,
    since: Instant,
    incarnation: u64,
    queue: Arc<QueueTelemetry>,
    datagram_budget: Option<someipx_wire::ByteBudget>,
    error: Option<String>,
}

#[derive(Serialize)]
struct ClosedEntry {
    id: u64,
    domain: String,
    services: Vec<ServiceKey>,
    services_truncated: usize,
    session_id: Option<u64>,
    role: &'static str,
    transport: &'static str,
    local: Option<SocketAddr>,
    local_bind_address: Option<IpAddr>,
    peer: Option<SocketAddr>,
    state: State,
    state_age_ms: u128,
    incarnation: u64,
    socket_ready: bool,
    queue_items: Option<usize>,
    queue_bytes: Option<usize>,
    datagram_retained_bytes: Option<usize>,
    error_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_buffers: Option<Option<UdpBuffers>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    udp_socket_drops: Option<Option<u32>>,
}

#[derive(Serialize)]
struct TpFailureEntry {
    unix_millis: u128,
    connection_id: Option<u64>,
    domain: Option<String>,
    role: Option<&'static str>,
    peer: Option<SocketAddr>,
    service: u16,
    method: u16,
    client_id: u16,
    session_id: u16,
    reason: &'static str,
    superseded_by_session: Option<u16>,
}

#[derive(Serialize)]
struct FaultSnapshot<'a> {
    domain: &'a str,
    connection_id: Option<u64>,
    role: &'static str,
    transport: &'static str,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    error_kind: &'a str,
    services: &'a [ServiceKey],
    services_truncated: usize,
    unresolved_ms: u128,
}

impl Entry {
    fn snapshot(&self, id: u64) -> ClosedEntry {
        let (queue_items, queue_bytes) = self.queue.load();
        let (udp_buffers, udp_socket_drops) = match &self.udp {
            Some(udp) => (Some(udp.buffers.clone()), Some((udp.drops)())),
            None => (None, None),
        };
        ClosedEntry {
            id,
            domain: self.identity.domain.clone(),
            services: self.identity.services.iter().take(64).cloned().collect(),
            services_truncated: self.identity.services.len().saturating_sub(64),
            session_id: self.session,
            role: self.identity.role,
            transport: self.identity.transport,
            local: self.identity.local.filter(|p| p.port() != 0),
            local_bind_address: self
                .identity
                .local
                .filter(|p| p.port() == 0)
                .map(|p| p.ip()),
            peer: self.identity.peer,
            state: self.state,
            state_age_ms: self.since.elapsed().as_millis(),
            incarnation: self.incarnation,
            socket_ready: self.state == State::Ready,
            queue_items,
            queue_bytes,
            datagram_retained_bytes: self.datagram_budget.as_ref().map(|b| b.used()),
            error_kind: self.error.clone(),
            udp_buffers,
            udp_socket_drops,
        }
    }

    fn into_closed(mut self, id: u64) -> ClosedEntry {
        if self.state != State::Failed {
            self.state = State::Closed;
            self.since = Instant::now();
        }
        let (queue_items, queue_bytes) = self.queue.load();
        let services_truncated = self.identity.services.len().saturating_sub(64);
        self.identity.services.truncate(64);
        let (udp_buffers, udp_socket_drops) = match self.udp {
            Some(udp) => (Some(udp.buffers), Some((udp.drops)())),
            None => (None, None),
        };
        ClosedEntry {
            id,
            domain: self.identity.domain,
            services: self.identity.services,
            services_truncated,
            session_id: self.session,
            role: self.identity.role,
            transport: self.identity.transport,
            local: self.identity.local.filter(|p| p.port() != 0),
            local_bind_address: self
                .identity
                .local
                .filter(|p| p.port() == 0)
                .map(|p| p.ip()),
            peer: self.identity.peer,
            state: self.state,
            state_age_ms: self.since.elapsed().as_millis(),
            incarnation: self.incarnation,
            socket_ready: self.state == State::Ready,
            queue_items,
            queue_bytes,
            datagram_retained_bytes: self.datagram_budget.as_ref().map(|b| b.used()),
            error_kind: self.error,
            udp_buffers,
            udp_socket_drops,
        }
    }
}

struct Fault {
    since: Instant,
    domain: String,
    services: Vec<ServiceKey>,
    connection_id: Option<u64>,
    role: &'static str,
    transport: &'static str,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    error: String,
}

#[derive(Default, Serialize)]
struct Metrics {
    registered_objects: u64,
    released_objects: u64,
    failure_events: u64,
    handshake_failures: u64,
    tp_timeouts: u64,
    tp_session_superseded: u64,
    tp_resource_rejections: u64,
    tp_invalid_segments: u64,
    recoveries: u64,
    recovery_total_ms: u64,
    recovery_max_ms: u64,
    abandoned_recoveries: u64,
    affected_service_observations: u64,
    affected_domain_observations: u64,
    history_evicted: u64,
    interface_outages: u64,
    interface_abandoned: u64,
    interface_recoveries: u64,
    interface_recovery_total_ms: u64,
    interface_recovery_max_ms: u64,
}

#[derive(Default)]
struct Book {
    next: u64,
    entries: BTreeMap<u64, Entry>,
    recent: VecDeque<ClosedEntry>,
    recent_tp_failures: VecDeque<TpFailureEntry>,
    faults: BTreeMap<Key, Fault>,
    metrics: Metrics,
    domains: BTreeMap<String, bool>,
    outages: BTreeMap<String, Instant>,
    flight_recorder: Option<Arc<crate::flight_recorder::FlightRecorder>>,
}

impl Book {
    // Service membership can change without changing the failed physical
    // association. Move its index and preserve the first failure's clock.
    fn move_fault(&mut self, old: &Key, new: Key, services: Vec<ServiceKey>) {
        let Some(mut fault) = self.faults.remove(old) else {
            return;
        };
        if services.is_empty() {
            self.metrics.abandoned_recoveries = self.metrics.abandoned_recoveries.saturating_add(1);
            return;
        }
        if let Some(existing) = self.faults.remove(&new)
            && existing.since < fault.since
        {
            fault = existing;
        }
        fault.services = services;
        fault.domain = new.0.clone();
        self.faults.insert(new, fault);
    }

    fn forget_member(&mut self, service: &ServiceKey, matches: impl Fn(&Fault) -> bool) {
        let affected: Vec<_> = self
            .faults
            .iter()
            .filter(|(_, f)| matches(f) && f.services.contains(service))
            .map(|(key, _)| key.clone())
            .collect();
        for old in affected {
            let services: Vec<_> = old.3.iter().filter(|s| *s != service).cloned().collect();
            let mut new = old.clone();
            new.3 = services.clone();
            self.move_fault(&old, new, services.clone());
            for entry in self
                .entries
                .values_mut()
                .filter(|e| identity_matches_key(&e.identity, &old))
            {
                entry.identity.services = services.clone();
            }
        }
    }
}

#[derive(Default)]
struct MonitorInner {
    book: Mutex<Book>,
    has_faults: AtomicBool,
}

impl MonitorInner {
    #[inline]
    fn sync_faults(&self, book: &Book) {
        self.has_faults
            .store(!book.faults.is_empty(), Ordering::Release);
    }
}

#[derive(Clone, Default)]
pub struct Monitor(Arc<MonitorInner>);

#[derive(Clone)]
pub struct Connection(Arc<Lease>);

struct Lease {
    monitor: Monitor,
    id: Option<u64>,
    queue: Option<Arc<QueueTelemetry>>,
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(id) = self.id else {
            return;
        };
        let mut b = self.monitor.0.book.lock();
        if let Some(entry) = b.entries.remove(&id) {
            let record = entry.into_closed(id);
            b.recent.push_back(record);
            while b.recent.len() > DIAGNOSTIC_OBJECTS {
                b.recent.pop_front();
                b.metrics.history_evicted = b.metrics.history_evicted.saturating_add(1);
            }
            b.metrics.released_objects = b.metrics.released_objects.saturating_add(1);
        }
    }
}

impl Monitor {
    pub fn with_flight_recorder(recorder: Arc<crate::flight_recorder::FlightRecorder>) -> Self {
        let monitor = Self::default();
        monitor.0.book.lock().flight_recorder = Some(recorder);
        monitor
    }

    pub fn register(&self, identity: Identity) -> Connection {
        let mut b = self.0.book.lock();
        let mut omitted_info = None;
        let (id, queue) = if b.entries.len() < TRACKED && b.next < u64::MAX {
            b.next += 1;
            let id = b.next;
            let queue = Arc::new(QueueTelemetry::new());
            b.entries.insert(
                id,
                Entry {
                    identity,
                    session: None,
                    state: State::Connecting,
                    since: Instant::now(),
                    incarnation: 0,
                    queue: Arc::clone(&queue),
                    datagram_budget: None,
                    udp: None,
                    error: None,
                },
            );
            b.metrics.registered_objects = b.metrics.registered_objects.saturating_add(1);
            (Some(id), Some(queue))
        } else {
            omitted_info = Some((
                identity.domain,
                identity.role,
                identity.transport,
                b.entries.len(),
            ));
            (None, None)
        };
        drop(b);
        if let Some((domain, role, transport, entries)) = omitted_info {
            static OMIT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = OMIT_RATE.check() {
                log::warn!(
                    target: "network.connection",
                    "event=monitor_registration_omitted domain={domain} role={role} transport={transport} active={entries}{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
        Connection(Arc::new(Lease {
            monitor: self.clone(),
            id,
            queue,
        }))
    }

    /// Called on explicit withdrawal of the last local use, not on a failed attempt.
    pub fn forget_service(&self, service: &ServiceKey) {
        let mut b = self.0.book.lock();
        b.forget_member(service, |_| true);
        self.0.sync_faults(&b);
    }

    pub fn forget_outbound(&self, service: &ServiceKey, transport: &str, peer: Option<SocketAddr>) {
        let mut b = self.0.book.lock();
        b.forget_member(service, |f| {
            f.role == "outbound" && f.transport == transport && f.peer == peer
        });
        self.0.sync_faults(&b);
    }

    pub fn forget_unused_outbound(
        &self,
        service: &ServiceKey,
        transport: &str,
        method_peers: &BTreeSet<SocketAddr>,
    ) {
        let mut b = self.0.book.lock();
        b.forget_member(service, |f| {
            f.role == "outbound"
                && f.transport == transport
                && f.peer.is_none_or(|peer| !method_peers.contains(&peer))
        });
        self.0.sync_faults(&b);
    }

    pub fn forget_multicast(&self, service: &ServiceKey) {
        let mut b = self.0.book.lock();
        b.forget_member(service, |f| f.role == "event_multicast");
        self.0.sync_faults(&b);
    }

    #[inline]
    pub fn healthy(&self, service: &ServiceKey) -> bool {
        if !self.0.has_faults.load(Ordering::Acquire) {
            return true;
        }
        let b = self.0.book.lock();
        !b.faults.values().any(|f| {
            f.domain == service.domain && (f.services.is_empty() || f.services.contains(service))
        })
    }

    pub fn forget_domain(&self, domain: &str) {
        let mut b = self.0.book.lock();
        let before = b.faults.len();
        b.faults.retain(|_, f| f.domain != domain);
        self.0.sync_faults(&b);
        b.metrics.abandoned_recoveries = b
            .metrics
            .abandoned_recoveries
            .saturating_add((before - b.faults.len()) as u64);
        b.domains.remove(domain);
        if b.outages.remove(domain).is_some() {
            b.metrics.interface_abandoned = b.metrics.interface_abandoned.saturating_add(1);
        }
    }

    pub fn domain_state(&self, domain: &str, online: bool) {
        let mut b = self.0.book.lock();
        if b.domains.len() >= TRACKED && !b.domains.contains_key(domain) {
            return;
        }
        let previous = b.domains.insert(domain.into(), online);
        if previous == Some(true) && !online {
            b.outages.insert(domain.into(), Instant::now());
            b.metrics.interface_outages = b.metrics.interface_outages.saturating_add(1);
        }
        if online && let Some(since) = b.outages.remove(domain) {
            let ms = since.elapsed().as_millis().min(u64::MAX as u128) as u64;
            b.metrics.interface_recoveries = b.metrics.interface_recoveries.saturating_add(1);
            b.metrics.interface_recovery_total_ms =
                b.metrics.interface_recovery_total_ms.saturating_add(ms);
            b.metrics.interface_recovery_max_ms = b.metrics.interface_recovery_max_ms.max(ms);
        }
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let b = self.0.book.lock();
        let active: Vec<ClosedEntry> = b
            .entries
            .iter()
            .take(DIAGNOSTIC_OBJECTS)
            .map(|(id, e)| e.snapshot(*id))
            .collect();
        let faults: Vec<FaultSnapshot<'_>> = b
            .faults
            .values()
            .take(DIAGNOSTIC_OBJECTS)
            .map(|f| FaultSnapshot {
                domain: &f.domain,
                connection_id: f.connection_id,
                role: f.role,
                transport: f.transport,
                local: f.local,
                peer: f.peer,
                error_kind: &f.error,
                services: &f.services[..f.services.len().min(64)],
                services_truncated: f.services.len().saturating_sub(64),
                unresolved_ms: f.since.elapsed().as_millis(),
            })
            .collect();
        serde_json::json!({
            "active": active,
            "recent_closed": b.recent,
            "recent_closed_truncated": 0usize,
            "active_count": b.entries.len(),
            "truncated": b.entries.len().saturating_sub(active.len()),
            "health": {
                "status": if b.faults.is_empty() { "healthy" } else { "degraded" },
                "unresolved": b.faults.len(),
                "affected": faults,
                "affected_truncated": b.faults.len().saturating_sub(faults.len()),
            },
            "recent_tp_failures": b.recent_tp_failures,
            "metrics": b.metrics,
            "recovery_in_progress": b.faults.len(),
            "interface_recovery_in_progress": b.outages.len(),
            "semantics": "process-lifetime cumulative; recovery=first observed failure to successful re-establishment of the same intended association; socket ready does not prove peer liveness; null queue fields are not measured"
        })
    }
}

impl Connection {
    /// The sampler runs under the monitor lock. It must be nonblocking and
    /// must not retain the socket or call back into the monitor.
    pub fn observe_udp(
        &self,
        buffers: Option<UdpBuffers>,
        drops: impl Fn() -> Option<u32> + Send + Sync + 'static,
    ) {
        let mut book = self.0.monitor.0.book.lock();
        if let Some(entry) = self.0.id.and_then(|id| book.entries.get_mut(&id)) {
            entry.udp = Some(UdpDiagnostics {
                buffers,
                drops: Box::new(drops),
            });
        }
    }

    /// Read the receiver's actual reservations at snapshot time, including
    /// completed payloads still owned by a downstream consumer.
    pub fn observe_datagram_budget(&self, budget: &someipx_wire::ByteBudget) {
        let mut book = self.0.monitor.0.book.lock();
        if let Some(entry) = self.0.id.and_then(|id| book.entries.get_mut(&id)) {
            entry.datagram_budget = Some(budget.clone());
        }
    }

    pub fn decode_failure(&self, error: &someipx_wire::Error) {
        static RATE: someipx_observability::KeyedRateLimiter<4> =
            someipx_observability::KeyedRateLimiter::data_path();
        let (conn, domain, role, transport, peer) = {
            let book = self.0.monitor.0.book.lock();
            let identity = self
                .0
                .id
                .and_then(|id| book.entries.get(&id))
                .map(|entry| &entry.identity);
            (
                self.0.id.unwrap_or(0),
                identity.map_or_else(|| "-".to_owned(), |i| i.domain.clone()),
                identity.map_or("-", |i| i.role),
                identity.map_or("-", |i| i.transport),
                identity.and_then(|i| i.peer),
            )
        };
        let slot = match transport {
            "udp" => 0,
            "tcp" => 1,
            "tls" => 2,
            _ => 3,
        };
        let Some(suppressed) = RATE.check(slot) else {
            return;
        };
        match peer {
            Some(peer) => log::warn!(
                target: "network.response",
                "ignored reason=decode error={error:?} conn={conn} domain={domain} role={role} peer={peer} transport={transport}{}",
                someipx_observability::Suppressed(suppressed)
            ),
            None => log::warn!(
                target: "network.response",
                "ignored reason=decode error={error:?} conn={conn} domain={domain} role={role} transport={transport}{}",
                someipx_observability::Suppressed(suppressed)
            ),
        }
    }

    pub fn reassembly_failure(
        &self,
        source: Option<SocketAddr>,
        id: someipx_wire::tp::FragmentId,
        failure: someipx_wire::tp::ReassemblyFailure,
    ) {
        // Rate-limit independently per (role, reason) so inbound/outbound/event
        // TP failures or distinct failure causes never mask one another.
        static RATE: someipx_observability::KeyedRateLimiter<16> =
            someipx_observability::KeyedRateLimiter::protocol();
        use someipx_wire::tp::ReassemblyFailure;
        let (recorder, flight_domain, log_payload) = {
            let mut book = self.0.monitor.0.book.lock();
            let mut superseded_by = None;
            let mut wire_error: Option<someipx_wire::Error> = None;
            let (reason, reason_idx) = match failure {
                ReassemblyFailure::InactivityTimeout => {
                    book.metrics.tp_timeouts += 1;
                    ("inactivity_timeout", 0usize)
                }
                ReassemblyFailure::SessionSuperseded { by_session } => {
                    book.metrics.tp_session_superseded += 1;
                    superseded_by = Some(by_session);
                    ("session_superseded", 1)
                }
                ReassemblyFailure::Rejected(someipx_wire::Error::ResourceExhausted) => {
                    book.metrics.tp_resource_rejections += 1;
                    ("resource_exhausted", 2)
                }
                ReassemblyFailure::Rejected(err) => {
                    book.metrics.tp_invalid_segments += 1;
                    wire_error = Some(err);
                    ("invalid_segment", 3)
                }
            };
            let entry = self.0.id.and_then(|k| book.entries.get(&k));
            let peer = source.or_else(|| entry.and_then(|e| e.identity.peer));
            let entry_domain = entry.map(|e| e.identity.domain.clone());
            let entry_role = entry.map(|e| e.identity.role);
            let role = entry_role.unwrap_or("-");
            let role_idx = match role {
                "inbound" => 0usize,
                "outbound" => 1,
                "event_multicast" | "notification" => 2,
                _ => 3,
            };
            let event = TpFailureEntry {
                unix_millis: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
                connection_id: self.0.id,
                domain: entry_domain.clone(),
                role: entry_role,
                peer,
                service: id.service,
                method: id.method,
                client_id: id.client,
                session_id: id.session,
                reason,
                superseded_by_session: superseded_by,
            };
            let recorder = book.flight_recorder.clone();
            if book.recent_tp_failures.len() == MAX_TP_FAILURES {
                book.recent_tp_failures.pop_front();
            }
            book.recent_tp_failures.push_back(event);
            let log_payload = RATE.check(role_idx * 4 + reason_idx).map(|suppressed| {
                let conn = self.0.id.unwrap_or(0);
                let domain = entry_domain.as_deref().unwrap_or("-");
                let mut msg =
                    format!("event=reassembly_failed conn={conn} domain={domain} role={role}");
                if let Some(peer) = peer {
                    let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" peer={peer}"));
                }
                let _ = std::fmt::Write::write_fmt(
                    &mut msg,
                    format_args!(
                        " svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} reason={reason}",
                        id.service, id.method, id.client, id.session
                    ),
                );
                if let Some(err) = &wire_error {
                    let _ =
                        std::fmt::Write::write_fmt(&mut msg, format_args!(" wire_error={err:?}"));
                }
                if let Some(by) = superseded_by {
                    let _ = std::fmt::Write::write_fmt(
                        &mut msg,
                        format_args!(" superseded_by=0x{by:04x}"),
                    );
                }
                (msg, suppressed)
            });
            let detail = recorder.as_ref().map(|_| {
                let mut detail = format!(
                    "role={role} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} reason={reason}",
                    id.method, id.client, id.session
                );
                if let Some(err) = &wire_error {
                    let _ = std::fmt::Write::write_fmt(
                        &mut detail,
                        format_args!(" wire_error={err:?}"),
                    );
                }
                if let Some(by) = superseded_by {
                    let _ = std::fmt::Write::write_fmt(
                        &mut detail,
                        format_args!(" superseded_by=0x{by:04x}"),
                    );
                }
                detail
            });
            (recorder.zip(detail), entry_domain, log_payload)
        };
        if let Some((recorder, detail)) = recorder {
            recorder.record(
                "tp",
                "reassembly_failed",
                flight_domain.as_deref(),
                Some(id.service),
                None,
                detail,
            );
        }
        if let Some((msg, suppressed)) = log_payload {
            log::warn!(
                target: "network.tp",
                "{msg}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    pub fn session(&self, session: u64, role: &'static str) {
        let mut b = self.0.monitor.0.book.lock();
        if let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) {
            e.session = Some(session);
            e.identity.role = role;
        }
    }

    pub fn abandon(&self) {
        let mut b = self.0.monitor.0.book.lock();
        let Some(key) = self
            .0
            .id
            .and_then(|id| b.entries.get(&id))
            .map(|e| e.identity.key())
        else {
            return;
        };
        if b.faults.remove(&key).is_some() {
            self.0.monitor.0.sync_faults(&b);
            b.metrics.abandoned_recoveries = b.metrics.abandoned_recoveries.saturating_add(1);
        }
    }

    pub fn retired(&self) {
        self.change(State::Retired);
    }

    pub fn scope_from(&self, other: &Self) {
        let services = {
            let b = other.0.monitor.0.book.lock();
            other
                .0
                .id
                .and_then(|id| b.entries.get(&id))
                .map(|e| e.identity.services.clone())
        };
        if let Some(services) = services {
            self.services(services);
        }
    }

    pub fn handshaking(&self) {
        self.change(State::Handshaking);
    }

    fn change(&self, state: State) {
        let mut b = self.0.monitor.0.book.lock();
        if let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) {
            e.state = state;
            e.since = Instant::now();
        }
    }

    pub fn services(&self, services: Vec<ServiceKey>) {
        let mut b = self.0.monitor.0.book.lock();
        let Some(id) = self.0.id else { return };
        let Some(e) = b.entries.get(&id) else { return };
        let old_key = e.identity.key();
        let mut identity = e.identity.clone();
        identity.services = services;
        if let Some(first) = identity.services.first()
            && identity.services.iter().all(|s| s.domain == first.domain)
        {
            identity.domain = first.domain.clone();
        }
        b.move_fault(&old_key, identity.key(), identity.services.clone());
        self.0.monitor.0.sync_faults(&b);
        if let Some(e) = b.entries.get_mut(&id) {
            e.identity = identity;
        }
    }

    pub fn ready(&self, local: Option<SocketAddr>, peer: Option<SocketAddr>) {
        let mut b = self.0.monitor.0.book.lock();
        let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) else {
            return;
        };
        if let Some(local) = local {
            e.identity.local = Some(local);
        }
        if let Some(peer) = peer {
            e.identity.peer = Some(peer);
        }
        let key = e.identity.key();
        if e.state != State::Ready {
            e.incarnation = e.incarnation.saturating_add(1);
            e.since = Instant::now();
        }
        e.state = State::Ready;
        e.error = None;
        let recovered_log = if let Some(f) = b.faults.remove(&key) {
            self.0.monitor.0.sync_faults(&b);
            let ms = f.since.elapsed().as_millis().min(u64::MAX as u128) as u64;
            let mut msg = format!(
                "recovered id={} failed_id={} domain={} role={} transport={}",
                self.0.id.unwrap_or(0),
                f.connection_id.unwrap_or(0),
                f.domain,
                f.role,
                f.transport
            );
            if let Some(local) = f.local {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" local={local}"));
            }
            if let Some(peer) = f.peer {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" peer={peer}"));
            }
            b.metrics.recoveries = b.metrics.recoveries.saturating_add(1);
            b.metrics.recovery_total_ms = b.metrics.recovery_total_ms.saturating_add(ms);
            b.metrics.recovery_max_ms = b.metrics.recovery_max_ms.max(ms);
            Some((msg, ms, f.error))
        } else {
            None
        };
        drop(b);
        if let Some((msg, ms, prior_error)) = recovered_log {
            log::info!(
                target: "network.connection",
                "{msg} elapsed_ms={ms} prior_error={prior_error}"
            );
        }
    }

    fn format_failed_log(id: u64, e: &Entry, kind: io::ErrorKind) -> String {
        let mut msg = format!(
            "failed id={id} domain={} role={} transport={}",
            e.identity.domain, e.identity.role, e.identity.transport
        );
        if let Some(session) = e.session {
            let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" session={session}"));
        }
        if let Some(local) = e.identity.local {
            let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" local={local}"));
        }
        if let Some(peer) = e.identity.peer {
            let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" peer={peer}"));
        }
        let _ = std::fmt::Write::write_fmt(
            &mut msg,
            format_args!(
                " previous={:?} error={kind:?} service_count={}",
                e.state,
                e.identity.services.len()
            ),
        );
        if !e.identity.services.is_empty() {
            msg.push_str(" services=");
            for (idx, s) in e.identity.services.iter().take(4).enumerate() {
                if idx > 0 {
                    msg.push(',');
                }
                let _ = std::fmt::Write::write_fmt(
                    &mut msg,
                    format_args!("0x{:04x}:0x{:04x}", s.service_id, s.instance_id),
                );
            }
        }
        msg
    }

    pub fn failed(&self, kind: io::ErrorKind) {
        static FAIL_RATE: someipx_observability::KeyedRateLimiter<16> =
            someipx_observability::KeyedRateLimiter::protocol();
        static OMIT_FAULT_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        let (log_payload, omitted_fault) = {
            let mut b = self.0.monitor.0.book.lock();
            let Some(id) = self.0.id else {
                drop(b);
                if let Some(suppressed) = FAIL_RATE.check(15) {
                    log::warn!(
                        target: "network.connection",
                        "failed id=0 omitted=true error={kind:?}{}",
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                return;
            };
            let Some(e) = b.entries.get_mut(&id) else {
                return;
            };
            if e.state == State::Failed {
                return;
            }
            let role_slot = match e.identity.role {
                "inbound" => 0usize,
                "outbound" => 1,
                "listener" | "discovery" => 2,
                _ => 3,
            };
            let transport_slot = match e.identity.transport {
                "tcp" => 0usize,
                "tls" => 1,
                "dtls" => 2,
                _ => 3,
            };
            let log_payload = FAIL_RATE
                .check(role_slot * 4 + transport_slot)
                .map(|suppressed| (Self::format_failed_log(id, e, kind), suppressed));
            let handshake = e.state == State::Handshaking;
            e.state = State::Failed;
            e.since = Instant::now();
            e.error = Some(format!("{kind:?}"));
            let (role, transport, local, peer) = (
                e.identity.role,
                e.identity.transport,
                e.identity.local,
                e.identity.peer,
            );
            let (key, recoverable, domain, services) = (
                e.identity.key(),
                e.identity.recoverable,
                e.identity.domain.clone(),
                e.identity.services.clone(),
            );
            b.metrics.failure_events = b.metrics.failure_events.saturating_add(1);
            b.metrics.handshake_failures = b
                .metrics
                .handshake_failures
                .saturating_add(u64::from(handshake));
            b.metrics.affected_service_observations = b
                .metrics
                .affected_service_observations
                .saturating_add(services.len() as u64);
            b.metrics.affected_domain_observations = b
                .metrics
                .affected_domain_observations
                .saturating_add(u64::from(!domain.is_empty()));
            let mut omitted_fault = None;
            if recoverable && !b.faults.contains_key(&key) {
                if b.faults.len() < TRACKED {
                    b.faults.insert(
                        key,
                        Fault {
                            since: Instant::now(),
                            domain,
                            services,
                            connection_id: self.0.id,
                            role,
                            transport,
                            local,
                            peer,
                            error: format!("{kind:?}"),
                        },
                    );
                    self.0.monitor.0.sync_faults(&b);
                } else {
                    omitted_fault = Some((domain, role, transport, b.faults.len()));
                }
            }
            (log_payload, omitted_fault)
        };
        if let Some((msg, suppressed)) = log_payload {
            log::warn!(
                target: "network.connection",
                "{msg}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
        if let Some((domain, role, transport, faults)) = omitted_fault
            && let Some(suppressed) = OMIT_FAULT_RATE.check()
        {
            log::warn!(
                target: "network.connection",
                "event=monitor_fault_omitted domain={domain} role={role} transport={transport} faults={faults}{}",
                someipx_observability::Suppressed(suppressed)
            );
        }
    }

    pub fn queue(&self, items: usize, bytes: Option<usize>) {
        if let Some(queue) = &self.0.queue {
            queue
                .items
                .store(items.min(UNSET_QUEUE - 1), Ordering::Relaxed);
            queue.bytes.store(
                bytes.map_or(UNSET_QUEUE, |b| b.min(UNSET_QUEUE - 1)),
                Ordering::Relaxed,
            );
        }
    }
}

#[cfg(test)]
#[path = "internal_tests/connections_tests.rs"]
mod tests;

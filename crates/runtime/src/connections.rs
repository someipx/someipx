//! Bounded live socket/association diagnostics. Never retains payloads, credentials or error text.
use crate::limits::DIAGNOSTIC_OBJECTS;
use parking_lot::Mutex;
use serde::Serialize;
use someipx_ipc::ServiceKey;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};
const TRACKED: usize = 4096;
const METADATA_BYTES: usize = 8 * 1024 * 1024;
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
    fn weight(&self) -> usize {
        512usize
            .saturating_add(self.domain.capacity())
            .saturating_add(self.services.capacity() * std::mem::size_of::<ServiceKey>())
            .saturating_add(
                self.services
                    .iter()
                    .map(|s| s.domain.capacity())
                    .sum::<usize>(),
            )
    }
    fn key(&self) -> Key {
        (
            self.domain.clone(),
            self.role,
            self.transport,
            self.services.clone(),
            self.peer,
            if matches!(self.role, "outbound" | "static_control") {
                self.local.map(|mut p| {
                    p.set_port(0);
                    p
                })
            } else {
                self.local
            },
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
#[derive(Serialize)]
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
    weight: usize,
    session: Option<u64>,
    state: State,
    since: Instant,
    incarnation: u64,
    queue: Arc<QueueTelemetry>,
    datagram_budget: Option<someipx_wire::ByteBudget>,
    error: Option<String>,
}
impl Entry {
    fn snapshot(&self, id: u64) -> serde_json::Value {
        let (queue_items, queue_bytes) = self.queue.load();
        let mut record = serde_json::json!({"id":id,"domain":self.identity.domain,"services":self.identity.services.iter().take(64).collect::<Vec<_>>(),"services_truncated":self.identity.services.len().saturating_sub(64),
            "session_id":self.session,"role":self.identity.role,"transport":self.identity.transport,"local":self.identity.local.filter(|p|p.port()!=0),"local_bind_address":self.identity.local.filter(|p|p.port()==0).map(|p|p.ip()),"peer":self.identity.peer,"state":self.state,
            "state_age_ms":self.since.elapsed().as_millis(),"incarnation":self.incarnation,"socket_ready":self.state==State::Ready,
            "queue_items":queue_items,"queue_bytes":queue_bytes,"datagram_retained_bytes":self.datagram_budget.as_ref().map(|b| b.used()),"error_kind":self.error});
        if let Some(udp) = &self.udp {
            record["udp_buffers"] = serde_json::json!(udp.buffers);
            record["udp_socket_drops"] = serde_json::json!((udp.drops)());
        }
        record
    }
}
struct Fault {
    since: Instant,
    domain: String,
    services: Vec<ServiceKey>,
    weight: usize,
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
    omitted_registrations: u64,
    omitted_faults: u64,
    omitted_updates: u64,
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
    recent: VecDeque<serde_json::Value>,
    recent_tp_failures: VecDeque<serde_json::Value>,
    faults: BTreeMap<Key, Fault>,
    metrics: Metrics,
    omitted_active: usize,
    entry_bytes: usize,
    fault_bytes: usize,
    recent_bytes: usize,
    domains: BTreeMap<String, bool>,
    outages: BTreeMap<String, Instant>,
    flight_recorder: Option<Arc<crate::flight_recorder::FlightRecorder>>,
}
impl Book {
    // Service membership can change without changing the failed physical
    // association. Move its index and preserve the first failure's clock.
    fn move_fault(&mut self, old: &Key, new: Key, services: Vec<ServiceKey>) -> bool {
        let Some(fault) = self.faults.get(old) else {
            return true;
        };
        let weight = fault_weight(&new.0, &services);
        let released = fault.weight
            + if old != &new {
                self.faults.get(&new).map_or(0, |f| f.weight)
            } else {
                0
            };
        if !services.is_empty()
            && weight > METADATA_BYTES.saturating_sub(self.fault_bytes.saturating_sub(released))
        {
            return false;
        }
        let mut fault = self.faults.remove(old).unwrap();
        self.fault_bytes = self.fault_bytes.saturating_sub(fault.weight);
        if services.is_empty() {
            self.metrics.abandoned_recoveries = self.metrics.abandoned_recoveries.saturating_add(1);
            return true;
        }
        if let Some(existing) = self.faults.remove(&new) {
            self.fault_bytes = self.fault_bytes.saturating_sub(existing.weight);
            if existing.since < fault.since {
                fault = existing;
            }
        }
        fault.services = services;
        fault.domain = new.0.clone();
        fault.weight = weight;
        self.fault_bytes += weight;
        self.faults.insert(new, fault);
        true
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
            // Removing metadata cannot exceed the previous bounded storage.
            self.move_fault(&old, new, services.clone());
            for entry in self
                .entries
                .values_mut()
                .filter(|e| e.identity.key() == old)
            {
                entry.identity.services = services.clone();
                entry.weight = entry.identity.weight();
            }
        }
        self.entry_bytes = self.entries.values().map(|e| e.weight).sum();
    }
}
fn fault_weight(domain: &String, services: &[ServiceKey]) -> usize {
    1024usize.saturating_add(domain.capacity()).saturating_add(
        services
            .iter()
            .map(|s| s.domain.capacity() + std::mem::size_of::<ServiceKey>())
            .sum::<usize>()
            * 2,
    )
}
#[derive(Clone, Default)]
pub struct Monitor(Arc<Mutex<Book>>);
#[derive(Clone)]
pub struct Connection(Arc<Lease>);
struct Lease {
    monitor: Monitor,
    id: Option<u64>,
    queue: Option<Arc<QueueTelemetry>>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let mut b = self.monitor.0.lock();
        if let Some(id) = self.id {
            if let Some(mut e) = b.entries.remove(&id) {
                b.entry_bytes = b.entry_bytes.saturating_sub(e.weight);
                if e.state != State::Failed {
                    e.state = State::Closed;
                    e.since = Instant::now();
                }
                let record = e.snapshot(id);
                b.recent_bytes = b
                    .recent_bytes
                    .saturating_add(serde_json::to_vec(&record).map_or(usize::MAX, |v| v.len()));
                b.recent.push_back(record);
                while b.recent.len() > DIAGNOSTIC_OBJECTS
                    || b.recent_bytes > crate::limits::DIAGNOSTIC_BYTES / 2
                {
                    if let Some(record) = b.recent.pop_front() {
                        b.recent_bytes = b
                            .recent_bytes
                            .saturating_sub(serde_json::to_vec(&record).map_or(0, |v| v.len()));
                        b.metrics.history_evicted = b.metrics.history_evicted.saturating_add(1);
                    } else {
                        break;
                    }
                }

                b.metrics.released_objects = b.metrics.released_objects.saturating_add(1);
            }
        } else {
            b.omitted_active = b.omitted_active.saturating_sub(1);
        }
    }
}
impl Monitor {
    pub fn with_flight_recorder(recorder: Arc<crate::flight_recorder::FlightRecorder>) -> Self {
        let monitor = Self::default();
        monitor.0.lock().flight_recorder = Some(recorder);
        monitor
    }

    pub fn register(&self, identity: Identity) -> Connection {
        let mut b = self.0.lock();
        let weight = identity.weight();
        let mut omitted_info = None;
        let (id, queue) = if b.entries.len() < TRACKED
            && b.next < u64::MAX
            && weight <= METADATA_BYTES.saturating_sub(b.entry_bytes)
        {
            b.entry_bytes += weight;
            b.next += 1;
            let id = b.next;
            let queue = Arc::new(QueueTelemetry::new());
            b.entries.insert(
                id,
                Entry {
                    identity,
                    weight,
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
            b.omitted_active += 1;
            b.metrics.omitted_registrations = b.metrics.omitted_registrations.saturating_add(1);
            omitted_info = Some((
                identity.domain,
                identity.role,
                identity.transport,
                b.entries.len(),
                b.entry_bytes,
            ));
            (None, None)
        };
        drop(b);
        if let Some((domain, role, transport, entries, entry_bytes)) = omitted_info {
            static OMIT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = OMIT_RATE.check() {
                log::warn!(
                    target: "network.connection",
                    "event=monitor_registration_omitted domain={domain} role={role} transport={transport} active={entries} bytes={entry_bytes}{}",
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
        let mut b = self.0.lock();
        b.forget_member(service, |_| true);
    }
    pub fn forget_outbound(&self, service: &ServiceKey, transport: &str, peer: Option<SocketAddr>) {
        let mut b = self.0.lock();
        b.forget_member(service, |f| {
            f.role == "outbound" && f.transport == transport && f.peer == peer
        });
    }
    pub fn forget_unused_outbound(
        &self,
        service: &ServiceKey,
        transport: &str,
        method_peers: &BTreeSet<SocketAddr>,
    ) {
        let mut b = self.0.lock();
        b.forget_member(service, |f| {
            f.role == "outbound"
                && f.transport == transport
                && f.peer.is_none_or(|peer| !method_peers.contains(&peer))
        });
    }
    pub fn forget_multicast(&self, service: &ServiceKey) {
        let mut b = self.0.lock();
        b.forget_member(service, |f| f.role == "event_multicast");
    }
    pub fn healthy(&self, service: &ServiceKey) -> bool {
        let b = self.0.lock();
        !b.faults.values().any(|f| {
            f.domain == service.domain && (f.services.is_empty() || f.services.contains(service))
        })
    }
    pub fn forget_domain(&self, domain: &str) {
        let mut b = self.0.lock();
        let before = b.faults.len();
        b.faults.retain(|_, f| f.domain != domain);
        b.fault_bytes = b.faults.values().map(|f| f.weight).sum();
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
        let mut b = self.0.lock();
        if b.domains.len() >= TRACKED && !b.domains.contains_key(domain) {
            b.metrics.omitted_faults = b.metrics.omitted_faults.saturating_add(1);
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
        let b = self.0.lock();
        let mut budget = crate::limits::DIAGNOSTIC_BYTES / 2;
        let active = bounded(b.entries.iter().map(|(id, e)| e.snapshot(*id)), &mut budget);
        let faults:Vec<_>=b.faults.values().take(DIAGNOSTIC_OBJECTS).map(|f|serde_json::json!({"domain":f.domain,"connection_id":f.connection_id,"role":f.role,"transport":f.transport,"local":f.local,"peer":f.peer,"error_kind":f.error,"services":f.services.iter().take(64).collect::<Vec<_>>(),"services_truncated":f.services.len().saturating_sub(64),"unresolved_ms":f.since.elapsed().as_millis()})).collect();
        let recent = bounded(b.recent.iter().cloned(), &mut budget);
        let faults = bounded(faults.into_iter(), &mut budget);
        serde_json::json!({"active":active,"recent_closed":recent,"recent_closed_truncated":b.recent.len().saturating_sub(recent.len()),"active_count":b.entries.len()+b.omitted_active,"tracked_metadata_bytes":b.entry_bytes,"fault_metadata_bytes":b.fault_bytes,"metadata_budget_bytes":METADATA_BYTES,
            "truncated":b.entries.len().saturating_sub(active.len())+b.omitted_active,
            "health":{"status":if b.omitted_active>0 || b.metrics.omitted_faults>0 || b.metrics.omitted_updates>0 {"unknown"} else if b.faults.is_empty(){"healthy"}else{"degraded"},"unresolved":b.faults.len(),"affected":faults,"affected_truncated":b.faults.len().saturating_sub(faults.len()),"coverage_complete":b.omitted_active==0 && b.metrics.omitted_faults==0 && b.metrics.omitted_updates==0,"metrics_complete":b.metrics.omitted_registrations==0 && b.metrics.omitted_faults==0 && b.metrics.omitted_updates==0},
            "recent_tp_failures":b.recent_tp_failures,"metrics":b.metrics,"recovery_in_progress":b.faults.len(),"interface_recovery_in_progress":b.outages.len(),"semantics":"process-lifetime cumulative; recovery=first observed failure to successful re-establishment of the same intended association; socket ready does not prove peer liveness; null queue fields are not measured"})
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
        let mut book = self.0.monitor.0.lock();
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
        let mut book = self.0.monitor.0.lock();
        if let Some(entry) = self.0.id.and_then(|id| book.entries.get_mut(&id)) {
            entry.datagram_budget = Some(budget.clone());
        }
    }
    pub fn decode_failure(&self, error: &someipx_wire::Error) {
        static RATE: someipx_observability::KeyedRateLimiter<4> =
            someipx_observability::KeyedRateLimiter::data_path();
        let (conn, domain, role, transport, peer) = {
            let book = self.0.monitor.0.lock();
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
            let mut book = self.0.monitor.0.lock();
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
            let domain = entry.map_or_else(|| "-".to_owned(), |e| e.identity.domain.clone());
            let role = entry.map_or("-", |e| e.identity.role);
            let role_idx = match role {
                "inbound" => 0usize,
                "outbound" => 1,
                "event_multicast" | "notification" => 2,
                _ => 3,
            };
            let event = serde_json::json!({"unix_millis":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis(),
                "connection_id":self.0.id,"domain":entry.map(|e|&e.identity.domain),"role":entry.map(|e|e.identity.role),
                "peer":peer,"service":id.service,"method":id.method,
                "client_id":id.client,"session_id":id.session,"reason":reason,"superseded_by_session":superseded_by});
            let recorder = book.flight_recorder.clone();
            let flight_domain = entry.map(|e| e.identity.domain.clone());
            if book.recent_tp_failures.len() == 64 {
                book.recent_tp_failures.pop_front();
            }
            book.recent_tp_failures.push_back(event);
            let log_payload = RATE.check(role_idx * 4 + reason_idx).map(|suppressed| {
                let conn = self.0.id.unwrap_or(0);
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
            (recorder.zip(detail), flight_domain, log_payload)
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
        let mut b = self.0.monitor.0.lock();
        if let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) {
            e.session = Some(session);
            e.identity.role = role;
        }
    }
    pub fn abandon(&self) {
        let mut b = self.0.monitor.0.lock();
        let Some(key) = self
            .0
            .id
            .and_then(|id| b.entries.get(&id))
            .map(|e| e.identity.key())
        else {
            return;
        };
        if let Some(f) = b.faults.remove(&key) {
            b.fault_bytes = b.fault_bytes.saturating_sub(f.weight);
            b.metrics.abandoned_recoveries = b.metrics.abandoned_recoveries.saturating_add(1);
        }
    }
    pub fn retired(&self) {
        self.change(State::Retired);
    }
    pub fn scope_from(&self, other: &Self) {
        let services = {
            let b = other.0.monitor.0.lock();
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
        let mut b = self.0.monitor.0.lock();
        if let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) {
            e.state = state;
            e.since = Instant::now();
        }
    }
    pub fn services(&self, services: Vec<ServiceKey>) {
        let mut b = self.0.monitor.0.lock();
        let Some(id) = self.0.id else { return };
        let Some(e) = b.entries.get(&id) else { return };
        let old = e.weight;
        let old_key = e.identity.key();
        let mut identity = e.identity.clone();
        identity.services = services;
        if let Some(first) = identity.services.first()
            && identity.services.iter().all(|s| s.domain == first.domain)
        {
            identity.domain = first.domain.clone();
        }
        let weight = identity.weight();
        if weight > METADATA_BYTES.saturating_sub(b.entry_bytes.saturating_sub(old)) {
            b.metrics.omitted_updates = b.metrics.omitted_updates.saturating_add(1);
            return;
        }
        if !b.move_fault(&old_key, identity.key(), identity.services.clone()) {
            b.metrics.omitted_updates = b.metrics.omitted_updates.saturating_add(1);
            return;
        }
        b.entry_bytes = b.entry_bytes - old + weight;
        let e = b.entries.get_mut(&id).unwrap();
        e.identity = identity;
        e.weight = weight;
    }
    pub fn ready(&self, local: Option<SocketAddr>, peer: Option<SocketAddr>) {
        let mut b = self.0.monitor.0.lock();
        let Some(e) = self.0.id.and_then(|id| b.entries.get_mut(&id)) else {
            return;
        };
        if let Some(local) = local {
            e.identity.local = Some(local)
        }
        if let Some(peer) = peer {
            e.identity.peer = Some(peer)
        }
        let key = e.identity.key();
        if e.state != State::Ready {
            e.incarnation = e.incarnation.saturating_add(1);
            e.since = Instant::now();
        }
        e.state = State::Ready;
        e.error = None;
        let recovered_log = if let Some(f) = b.faults.remove(&key) {
            b.fault_bytes = b.fault_bytes.saturating_sub(f.weight);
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
    pub fn failed(&self, kind: io::ErrorKind) {
        static FAIL_RATE: someipx_observability::KeyedRateLimiter<16> =
            someipx_observability::KeyedRateLimiter::protocol();
        static OMIT_FAULT_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        let (log_payload, omitted_fault) = {
            let mut b = self.0.monitor.0.lock();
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
                .map(|suppressed| {
                    let mut msg = format!(
                        "failed id={id} domain={} role={} transport={}",
                        e.identity.domain, e.identity.role, e.identity.transport
                    );
                    if let Some(session) = e.session {
                        let _ = std::fmt::Write::write_fmt(
                            &mut msg,
                            format_args!(" session={session}"),
                        );
                    }
                    if let Some(local) = e.identity.local {
                        let _ =
                            std::fmt::Write::write_fmt(&mut msg, format_args!(" local={local}"));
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
                    (msg, suppressed)
                });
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
                let weight = fault_weight(&domain, &services);
                if b.faults.len() < TRACKED
                    && weight <= METADATA_BYTES.saturating_sub(b.fault_bytes)
                {
                    b.fault_bytes += weight;
                    b.faults.insert(
                        key,
                        Fault {
                            since: Instant::now(),
                            domain,
                            services,
                            weight,
                            connection_id: self.0.id,
                            role,
                            transport,
                            local,
                            peer,
                            error: format!("{kind:?}"),
                        },
                    );
                } else {
                    b.metrics.omitted_faults = b.metrics.omitted_faults.saturating_add(1);
                    omitted_fault = Some((domain, role, transport, b.faults.len(), b.fault_bytes));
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
        if let Some((domain, role, transport, faults, fault_bytes)) = omitted_fault
            && let Some(suppressed) = OMIT_FAULT_RATE.check()
        {
            log::warn!(
                target: "network.connection",
                "event=monitor_fault_omitted domain={domain} role={role} transport={transport} faults={faults} bytes={fault_bytes}{}",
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
fn bounded(
    values: impl Iterator<Item = serde_json::Value>,
    budget: &mut usize,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    for value in values.take(DIAGNOSTIC_OBJECTS) {
        let cost = serde_json::to_vec(&value).map_or(usize::MAX, |v| v.len());
        if cost > *budget {
            break;
        }
        *budget -= cost;
        out.push(value);
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> Identity {
        Identity {
            domain: "d".into(),
            services: vec![ServiceKey {
                domain: "d".into(),
                service_id: 1,
                instance_id: 1,
                major: 1,
            }],
            role: "outbound",
            transport: "tcp",
            local: Some("127.0.0.1:0".parse().unwrap()),
            peer: Some("127.0.0.1:1234".parse().unwrap()),
            recoverable: true,
        }
    }
    #[test]
    fn multicast_withdrawal_does_not_remove_shared_unicast_recovery() {
        let monitor = Monitor::default();
        let service = identity().services[0].clone();
        let unicast = monitor.register(identity());
        let mut spec = identity();
        spec.role = "event_multicast";
        spec.transport = "udp";
        spec.local = Some("0.0.0.0:30500".parse().unwrap());
        let multicast = monitor.register(spec);
        unicast.failed(io::ErrorKind::ConnectionReset);
        multicast.failed(io::ErrorKind::AddrNotAvailable);
        assert_eq!(monitor.snapshot()["health"]["unresolved"], 2);
        monitor.forget_multicast(&service);
        let view = monitor.snapshot();
        assert_eq!(view["health"]["unresolved"], 1);
        assert_eq!(view["health"]["affected"][0]["role"], "outbound");
        assert_eq!(view["metrics"]["abandoned_recoveries"], 1);
        unicast.ready(None, None);
        assert_eq!(monitor.snapshot()["metrics"]["recoveries"], 1);
        assert_eq!(monitor.snapshot()["health"]["unresolved"], 0);
    }
    #[test]
    fn shared_fault_membership_changes_preserve_remaining_service_and_one_recovery() {
        for add_after_failure in [false, true] {
            let monitor = Monitor::default();
            let mut spec = identity();
            let first = spec.services[0].clone();
            let mut second = first.clone();
            second.service_id += 1;
            if !add_after_failure {
                spec.services.push(second.clone());
            }
            let connection = monitor.register(spec);
            connection.failed(io::ErrorKind::ConnectionReset);
            if add_after_failure {
                connection.services(vec![first.clone(), second.clone()]);
            }
            assert_eq!(monitor.snapshot()["health"]["unresolved"], 1);
            assert_eq!(
                monitor.snapshot()["health"]["affected"][0]["services"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            monitor.forget_service(&first);
            let view = monitor.snapshot();
            assert_eq!(view["health"]["unresolved"], 1);
            assert_eq!(
                view["health"]["affected"][0]["services"][0]["service_id"],
                second.service_id
            );
            assert_eq!(
                view["health"]["affected"][0]["services"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
            assert_eq!(view["metrics"]["abandoned_recoveries"], 0);
            connection.services(vec![second]);
            connection.ready(Some("127.0.0.1:40001".parse().unwrap()), None);
            connection.ready(None, None);
            let view = monitor.snapshot();
            assert_eq!(view["health"]["unresolved"], 0);
            assert_eq!(view["metrics"]["recoveries"], 1);
            assert_eq!(view["metrics"]["failure_events"], 1);
        }
    }
    #[test]
    fn local_link_local_zones_remain_distinct_when_ports_are_normalized() {
        let mut first = identity();
        first.local = Some("[fe80::1%1]:40000".parse().unwrap());
        let mut second = first.clone();
        second.local = Some("[fe80::1%2]:40001".parse().unwrap());
        assert_ne!(first.key(), second.key());
        let mut same_zone = first.clone();
        same_zone.local = Some("[fe80::1%1]:50000".parse().unwrap());
        assert_eq!(first.key(), same_zone.key());
    }
    #[test]
    fn failure_recovery_is_scoped_bounded_and_releases_objects() {
        let monitor = Monitor::default();
        let one = monitor.register(identity());
        let mut other = identity();
        other.domain = "other".into();
        other.peer = Some("127.0.0.1:5678".parse().unwrap());
        let two = monitor.register(other);
        one.handshaking();
        one.failed(io::ErrorKind::PermissionDenied);
        one.failed(io::ErrorKind::PermissionDenied);
        two.ready(None, None);
        assert_eq!(monitor.snapshot()["health"]["unresolved"], 1);
        assert_eq!(monitor.snapshot()["metrics"]["handshake_failures"], 1);
        drop(one);
        let next = monitor.register(identity());
        next.ready(Some("127.0.0.1:40000".parse().unwrap()), None);
        assert_eq!(monitor.snapshot()["metrics"]["recoveries"], 1);
        assert_eq!(monitor.snapshot()["health"]["unresolved"], 0);
        next.failed(io::ErrorKind::ConnectionReset);
        monitor.forget_service(&identity().services[0]);
        assert_eq!(monitor.snapshot()["metrics"]["abandoned_recoveries"], 1);
        drop(next);
        drop(two);
        assert_eq!(monitor.snapshot()["active_count"], 0);
        let all: Vec<_> = (0..TRACKED + 1)
            .map(|_| monitor.register(identity()))
            .collect();
        let view = monitor.snapshot();
        assert!(view["active"].as_array().unwrap().len() <= DIAGNOSTIC_OBJECTS);
        assert_eq!(
            view["active"].as_array().unwrap().len() + view["truncated"].as_u64().unwrap() as usize,
            TRACKED + 1
        );
        assert_eq!(monitor.snapshot()["health"]["coverage_complete"], false);
        drop(all);
        assert_eq!(monitor.snapshot()["active_count"], 0);
        let mut oversized = identity();
        oversized.domain = "d".repeat(METADATA_BYTES + 1);
        let omitted = monitor.register(oversized);
        let view = monitor.snapshot();
        assert_eq!(view["tracked_metadata_bytes"], 0);
        assert_eq!(view["active_count"], 1);
        assert_eq!(view["health"]["status"], "unknown");
        assert_eq!(view["health"]["metrics_complete"], false);
        drop(omitted);
        assert_eq!(monitor.snapshot()["active_count"], 0);
    }
    #[test]
    fn retained_datagram_bytes_follow_the_last_payload_reference() {
        let monitor = Monitor::default();
        let connection = monitor.register(identity());
        let retained = || monitor.snapshot()["active"][0]["datagram_retained_bytes"].clone();
        assert!(retained().is_null());
        let budget = someipx_wire::ByteBudget::new(128);
        connection.observe_datagram_budget(&budget);
        let payload = budget
            .retain(bytes::Bytes::from_static(b"test"), 0)
            .unwrap();
        let slice = payload.slice(1..2);
        drop(payload);
        assert_eq!(retained(), 4);
        drop(slice);
        assert_eq!(retained(), 0);
    }

    #[test]
    fn concurrent_snapshots_preserve_cumulative_recovery_metrics() {
        let monitor = Monitor::default();
        let start = Instant::now();
        std::thread::scope(|scope| {
            for i in 0..4 {
                let m = monitor.clone();
                scope.spawn(move || {
                    let mut spec = identity();
                    spec.peer = Some(SocketAddr::from(([127, 0, 0, 1], 10000 + i)));
                    let c = m.register(spec);
                    for _ in 0..250 {
                        c.failed(io::ErrorKind::ConnectionReset);
                        c.ready(None, None);
                    }
                });
            }
            for _ in 0..4 {
                let m = monitor.clone();
                scope.spawn(move || {
                    for _ in 0..250 {
                        let _ = m.snapshot();
                    }
                });
            }
        });
        monitor.domain_state("d", true);
        monitor.domain_state("d", false);
        monitor.domain_state("d", false);
        monitor.domain_state("d", true);
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot["metrics"]["interface_outages"], 1);
        assert_eq!(snapshot["metrics"]["interface_recoveries"], 1);
        assert_eq!(snapshot["metrics"]["recoveries"], 1000);
        assert_eq!(snapshot["metrics"]["failure_events"], 1000);
        assert_eq!(snapshot["active_count"], 0);
        eprintln!(
            "1000 fault/recovery cycles + 1000 concurrent snapshots: {}us",
            start.elapsed().as_micros()
        );
    }
}

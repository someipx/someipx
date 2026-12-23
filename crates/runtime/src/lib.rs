//! First-stage runtime: explicit ownership, session isolation and bounded local routing.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use someipx_wire::protocol::message_type;
use someipx_wire::protocol::return_code;
pub mod connections;
pub mod direct;
mod file_diagnostics;
pub mod health;
pub mod limits;
pub mod request_trace;
mod snapshot;
use file_diagnostics::DispatchProgress;
use limits::*;
use parking_lot::Mutex;
use someipx_ipc::*;
use someipx_observability::resource::{RejectionTracker, ResourceKind, ResourceReason};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
mod channel;
mod metrics;
use channel::*;
pub use channel::{
    QueuedMessage, RuntimeLaneReceiver, RuntimeReceiver, RuntimeSender, runtime_channel,
};
pub use metrics::FastBuildHasher;
use metrics::*;
pub use snapshot::SnapshotData;

#[derive(Clone)]
enum Resource {
    Find(DiscoveryQuery),
    Provide(ServiceKey),
    Use(ServiceKey),
    Method(ServiceKey, u16),
    Event(ServiceKey, u16),
    Subscribe(ServiceKey, Vec<u16>),
    Field {
        service: ServiceKey,
        field_id: u16,
        getter: Option<u16>,
        setter: Option<u16>,
        notifier: Option<u16>,
        value: Option<Payload>,
        value_wire_prefix: Option<[u8; 8]>,
    },
}
struct Owned {
    owner: u64,
    charged_bytes: usize,
    // Held solely for its Drop guard so daemon-owned locks release with the resource.
    resource: Resource,
}
fn resource_metadata_bytes(resource: &Resource) -> usize {
    // Charge fixed Owned + HashMap/index entry overhead plus dynamic string/vector
    // capacities. Field payload bytes are already accounted in retained_payloads.
    let dynamic = match resource {
        Resource::Find(query) => query.domain.capacity(),
        Resource::Provide(service)
        | Resource::Use(service)
        | Resource::Method(service, _)
        | Resource::Event(service, _)
        | Resource::Field { service, .. } => service.domain.capacity(),
        Resource::Subscribe(service, events) => {
            service.domain.capacity() + events.capacity() * std::mem::size_of::<u16>()
        }
    };
    std::mem::size_of::<Owned>() + 128 + dynamic
}
fn pending_metadata_bytes(pending: &Pending) -> usize {
    let dynamic = pending
        .site
        .service
        .as_ref()
        .map_or(0, |service| service.domain.capacity());
    std::mem::size_of::<Pending>() + 128 + dynamic
}
/// A publication's registration, owner Provide period and complete local Offer period.
#[derive(Clone, Debug)]
pub struct PublicationValidity {
    identity: (u64, u64, u64),
    registration: tokio::sync::watch::Receiver<bool>,
    provider: tokio::sync::watch::Receiver<bool>,
    local_offer: tokio::sync::watch::Receiver<bool>,
}
impl PublicationValidity {
    /// (registration, owner Provide period, complete local Offer period).
    pub fn identity(&self) -> (u64, u64, u64) {
        self.identity
    }
    pub fn is_valid(&self) -> bool {
        let registration = *self.registration.borrow();
        let provider = *self.provider.borrow();
        let local_offer = *self.local_offer.borrow();
        registration
            && provider
            && local_offer
            && self.registration.has_changed().is_ok()
            && self.provider.has_changed().is_ok()
            && self.local_offer.has_changed().is_ok()
    }
    pub async fn invalidated(&self) {
        let mut registration = self.registration.clone();
        let mut provider = self.provider.clone();
        let mut local_offer = self.local_offer.clone();
        loop {
            if !*registration.borrow_and_update()
                || !*provider.borrow_and_update()
                || !*local_offer.borrow_and_update()
            {
                return;
            }
            tokio::select! {
                result = registration.changed() => if result.is_err() { return; },
                result = provider.changed() => if result.is_err() { return; },
                result = local_offer.changed() => if result.is_err() { return; },
            }
        }
    }
}
/// Process-wide Client ID pool shared between outbound transport associations
/// and Ordinary Profile E2E applications. Stream (TCP/TLS) and non-datagram E2E
/// leases return immediately on drop; datagram (UDP/DTLS) leases enter a
/// monotonic-clock quarantine before becoming allocatable again so late
/// responses cannot collide with a new lease.
struct ClientIds {
    used: [u64; 1024],
    quarantined: std::collections::BinaryHeap<std::cmp::Reverse<(Instant, u16)>>,
}
impl ClientIds {
    const fn new() -> Self {
        Self {
            used: [0; 1024],
            quarantined: std::collections::BinaryHeap::new(),
        }
    }
    fn reclaim_expired(&mut self, now: Instant) {
        while let Some(&std::cmp::Reverse((release_at, id))) = self.quarantined.peek() {
            if release_at > now {
                break;
            }
            self.quarantined.pop();
            let idx = usize::from(id);
            self.used[idx / 64] &= !(1u64 << (idx % 64));
        }
    }
    fn allocate_at(
        &mut self,
        prefix: someipx_config::ClientIdPrefix,
        now: Instant,
    ) -> std::io::Result<u16> {
        self.reclaim_expired(now);
        let (first, last) = prefix.bounds().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid Client ID prefix")
        })?;
        let (first, last) = (usize::from(first), usize::from(last));
        for (offset, used) in self.used[first / 64..=last / 64].iter_mut().enumerate() {
            let base = (first / 64 + offset) * 64;
            let low = first.saturating_sub(base);
            let high = (last - base).min(63);
            let mask = (u64::MAX << low) & (u64::MAX >> (63 - high));
            let available = !*used & mask;
            if available != 0 {
                let bit = available.trailing_zeros();
                *used |= 1u64 << bit;
                return Ok((base + bit as usize) as u16);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            format!(
                "Client ID prefix value={} bits={} exhausted",
                prefix.value, prefix.bits
            ),
        ))
    }
    fn release_at(&mut self, id: u16, quarantine_until: Option<Instant>, now: Instant) {
        self.reclaim_expired(now);
        match quarantine_until {
            Some(until) if until > now => {
                // Keep the `used` bit set until `until` elapses.
                self.quarantined.push(std::cmp::Reverse((until, id)));
            }
            _ => {
                let idx = usize::from(id);
                self.used[idx / 64] &= !(1u64 << (idx % 64));
            }
        }
    }
}
/// Monotonic-clock Client ID allocator supporting immediate stream reuse and
/// timed datagram quarantine. Accepts an injectable clock for deterministic tests.
pub struct ClientIdPool {
    inner: Mutex<ClientIds>,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
}
impl Default for ClientIdPool {
    fn default() -> Self {
        Self::new()
    }
}
impl ClientIdPool {
    pub fn new() -> Self {
        Self::with_clock(Instant::now)
    }
    pub fn with_clock(clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
        Self {
            inner: Mutex::new(ClientIds::new()),
            clock: Box::new(clock),
        }
    }
    fn now(&self) -> Instant {
        (self.clock)()
    }
    pub fn allocate(
        self: &std::sync::Arc<Self>,
        prefix: someipx_config::ClientIdPrefix,
        quarantine: Option<Duration>,
    ) -> std::io::Result<ClientIdLease> {
        let now = self.now();
        let value = self.inner.lock().allocate_at(prefix, now)?;
        Ok(ClientIdLease {
            value,
            quarantine,
            min_release_at: Mutex::new(None),
            pool: std::sync::Arc::clone(self),
        })
    }
    fn release(&self, id: u16, quarantine_until: Option<Instant>) {
        let now = self.now();
        self.inner.lock().release_at(id, quarantine_until, now);
    }
}
static CLIENT_IDS: std::sync::LazyLock<std::sync::Arc<ClientIdPool>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(ClientIdPool::new()));

pub struct ClientIdLease {
    pub value: u16,
    quarantine: Option<Duration>,
    min_release_at: Mutex<Option<Instant>>,
    pool: std::sync::Arc<ClientIdPool>,
}
impl std::fmt::Debug for ClientIdLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientIdLease")
            .field("value", &self.value)
            .field("quarantine", &self.quarantine)
            .finish()
    }
}
impl ClientIdLease {
    /// Record an in-flight datagram request's deadline so quarantine on drop
    /// extends past the latest response window plus the datagram lifetime margin.
    pub fn observe_deadline(&self, deadline: Instant) {
        if self.quarantine.is_some() {
            let mut guard = self.min_release_at.lock();
            if guard.is_none_or(|existing| deadline > existing) {
                *guard = Some(deadline);
            }
        }
    }
}
impl Drop for ClientIdLease {
    fn drop(&mut self) {
        let until = self.quarantine.map(|delay| {
            let now = self.pool.now();
            let base = now.checked_add(delay).unwrap_or(now);
            let from_deadline = self
                .min_release_at
                .lock()
                .and_then(|deadline| deadline.checked_add(delay));
            from_deadline.map_or(base, |extended| base.max(extended))
        });
        self.pool.release(self.value, until);
    }
}
pub fn allocate_client_id(
    prefix: someipx_config::ClientIdPrefix,
    quarantine: Option<Duration>,
) -> std::io::Result<ClientIdLease> {
    CLIENT_IDS.allocate(prefix, quarantine)
}
/// Compute the quarantine duration for a datagram transport Client ID lease.
/// Stream transports return `None` (immediate recycle on drop).
pub fn client_id_quarantine(
    transport: &someipx_config::Transport,
    tp_reassembly_timeout_ms: u64,
) -> Option<Duration> {
    match transport {
        someipx_config::Transport::Tcp | someipx_config::Transport::Tls => None,
        someipx_config::Transport::Udp | someipx_config::Transport::Dtls => {
            Some(DATAGRAM_CLIENT_ID_QUARANTINE.max(Duration::from_millis(tp_reassembly_timeout_ms)))
        }
    }
}

/// Network work retains its origin until the actual writer accepts it.
pub struct NetworkPublication {
    pub service: ServiceKey,
    pub event: u16,
    pub wire_prefix: Option<[u8; 8]>,
    pub payload: Payload,
    pub validity: PublicationValidity,
}
#[derive(Default)]
struct PublicationQueue {
    domains: HashMap<String, std::collections::VecDeque<NetworkPublication>>,
    items: usize,
    bytes: usize,
}
impl PublicationQueue {
    fn push(&mut self, publication: NetworkPublication) -> bool {
        if self.items >= 4096 || publication.payload.len() > 8 * 1024 * 1024 - self.bytes {
            return false;
        }
        self.items += 1;
        self.bytes += publication.payload.len();
        self.domains
            .entry(publication.service.domain.clone())
            .or_default()
            .push_back(publication);
        true
    }
    fn pop(&mut self, domain: &str) -> Option<NetworkPublication> {
        let queue = self.domains.get_mut(domain)?;
        let publication = queue.pop_front()?;
        self.items -= 1;
        self.bytes -= publication.payload.len();
        if queue.is_empty() {
            self.domains.remove(domain);
        }
        Some(publication)
    }
    fn retain(&mut self, mut valid: impl FnMut(&NetworkPublication) -> bool) {
        self.domains.retain(|_, queue| {
            queue.retain(|publication| {
                if valid(publication) {
                    true
                } else {
                    self.items -= 1;
                    self.bytes -= publication.payload.len();
                    false
                }
            });
            !queue.is_empty()
        });
    }
    fn clear(&mut self) {
        self.domains.clear();
        self.items = 0;
        self.bytes = 0;
    }
}
struct AccessToken {
    epoch: u64,
    invalidated: bool,
}
/// Metadata follows a call until its final result enters the caller's IPC queue.
#[derive(Clone, Debug, serde::Serialize)]
struct CallSite {
    #[serde(flatten)]
    progress: DispatchProgress,
    service: Option<ServiceKey>,
    method: u16,
    handle: Option<u64>,
    trace_id: u64,
    origin: RequestOrigin,
    outbound: Option<RequestOrigin>,
}
struct Pending {
    charged_bytes: usize,
    site: CallSite,
    access: Option<u64>,
    send_only: bool,
    caller: u64,
    operation: u64,
    handler: u64,
    handler_handle: u64,
    deadline: Instant,
    field: Option<u64>,
    field_e2e: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppRole {
    Local,
    RemoteProxy,
    NetworkIngress,
}
struct App {
    role: AppRole,
    remote_interest: Option<(ServiceKey, u64)>,
    retained_payloads: ByteBudget,
    session: Session,
    local_client_id: u16,
    e2e_client_ids: std::collections::BTreeMap<String, ClientIdLease>,
    name: String,
    tx: RuntimeSender,
    last_ipc_written_token: std::sync::Arc<std::sync::atomic::AtomicU64>,
    require_service_tokens: bool,
    peer_identity: Option<someipx_ipc::local_auth::PeerIdentity>,
    callback_probes: std::collections::VecDeque<u64>,
    seen: SeenWindow,
    cancelled: std::collections::BTreeMap<u64, bool>,
    config: Option<someipx_config::ConfigDocument>,
    rejections: RejectionTracker,
}
/// Role of a daemon-managed background thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DaemonThreadRole {
    Reactor,
    Configuration,
}

/// Metadata passed to the daemon thread-start hook when a worker thread starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonThreadStartInfo<'a> {
    pub role: DaemonThreadRole,
    pub index: usize,
    pub name: &'a str,
}

/// Optional callback invoked once on each newly spawned daemon worker thread.
pub type DaemonThreadStartHook =
    std::sync::Arc<dyn Fn(DaemonThreadStartInfo<'_>) + Send + Sync + 'static>;

static DAEMON_THREAD_START_HOOK: Mutex<Option<DaemonThreadStartHook>> = Mutex::new(None);

/// Install or clear the optional daemon thread-start hook.
pub fn set_thread_start_hook(hook: Option<DaemonThreadStartHook>) {
    *DAEMON_THREAD_START_HOOK.lock() = hook;
}

/// Invoke the installed daemon thread-start hook, isolating panics from worker startup.
pub fn invoke_thread_start_hook(role: DaemonThreadRole, index: usize, name: &str) {
    let hook = DAEMON_THREAD_START_HOOK.lock().clone();
    if let Some(hook) = hook
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hook(DaemonThreadStartInfo { role, index, name });
        }))
        .is_err()
    {
        log::warn!(target: "runtime.lifecycle", "reason=thread_start_hook_panic role={role:?} index={index}");
    }
}

/// Trusted operation details supplied by the daemon, never by an IPC payload.
/// Application names and network addresses are policy inputs, not authenticated
/// identities. Token-scoped commands and their resolved commands share this context.
pub struct AuthorizationContext<'a> {
    pub application: &'a str,
    pub session: Session,
    pub operation_id: u64,
    /// Kernel-verified local IPC peer identity, when available.
    pub peer_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    /// The exact context delivered to the method handler. Non-call operations
    /// have no business deadline and report deadline_unix_ms = 0.
    pub request: &'a RequestContext,
}
/// Member eligible for local direct (`socketpair`) bypass authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectMember {
    Method { id: u16, fire_and_forget: bool },
    Event { id: u16, subscription: u64 },
}
/// Trusted peer and member context supplied when deciding whether to issue a
/// local direct (`socketpair`) grant.
pub struct DirectGrantContext<'a> {
    pub caller_application: &'a str,
    pub caller_session: Session,
    pub caller_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub provider_application: &'a str,
    pub provider_session: Session,
    pub provider_identity: &'a someipx_ipc::local_auth::PeerIdentity,
    pub service: &'a ServiceKey,
    pub minor: u32,
    pub member: DirectMember,
}
/// Snapshot of an active direct grant passed to revocation predicates.
pub struct DirectGrantInfo<'a> {
    pub key: GrantKey,
    pub generation: u64,
    pub caller_session: Session,
    pub caller_application: &'a str,
    pub caller_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub provider_session: Session,
    pub provider_application: &'a str,
    pub provider_identity: Option<&'a someipx_ipc::local_auth::PeerIdentity>,
    pub service: &'a ServiceKey,
    pub methods: &'a [u16],
    pub subscription: Option<u64>,
}
/// An embedding policy may deny any command, including internal/dev sessions.
/// Called synchronously while runtime state is held. Implementations must return
/// promptly, must not perform blocking I/O, and must not re-enter the runtime.
pub trait Authorizer: Send + Sync {
    fn authorize(&self, command: &Command, context: &AuthorizationContext<'_>)
    -> Result<(), Error>;
    /// Authorize issuing a local direct (`socketpair`) grant for one member.
    /// Defaults to fail-closed (denies direct bypass so traffic stays on the
    /// centralized daemon path where `authorize` runs per operation).
    fn authorize_direct(&self, _context: &DirectGrantContext<'_>) -> Result<(), Error> {
        Err(Error::new(
            ErrorCode::NotOwner,
            "direct channel denied by default authorizer policy",
        ))
    }
}
struct OperationContext {
    dispatch: std::cell::Cell<DispatchProgress>,
    sampled: bool,
    local_received: Option<u64>,
    request: RequestContext,
    deadline: Option<Instant>,
}
pub struct Runtime {
    next_local_client_id: u16,
    pub request_trace: request_trace::RequestTrace,
    scheduler_samples: u64,
    scheduler_max_us: u64,
    scheduler_over_10ms: u64,
    stopping: bool,
    health: health::CoreHealth,
    connections: connections::Monitor,
    subscription_states: HashMap<u64, SubscriptionState>,
    // Only current subscription handles, each bound to the local complete-offer
    // period whose Field initial values it has already received.
    local_subscription_periods: HashMap<u64, u64>,
    found: std::collections::BTreeMap<ServiceKey, u32>,
    discovery: HashMap<ServiceKey, bool>,
    offline_domains: std::collections::HashSet<String>,
    paused_domains: std::collections::HashSet<String>,
    domain_pause_tx: tokio::sync::watch::Sender<u64>,
    active_sd_domains_tx: tokio::sync::watch::Sender<std::collections::BTreeSet<String>>,
    authorizer: Option<Box<dyn Authorizer>>,
    direct: direct::DirectCoordinator,
    centralized_calls_forwarded: u64,
    registry_bytes: usize,
    centralized_calls_bytes: usize,
    rejections: RejectionTracker,
    diagnostics: serde_json::Value,
    diagnostics_projected: std::sync::Arc<serde_json::Value>,
    observer_snapshot_permits: std::sync::Arc<tokio::sync::Semaphore>,
    app_snapshot_permits: std::sync::Arc<tokio::sync::Semaphore>,
    recent_failures: Mutex<std::collections::VecDeque<serde_json::Value>>,
    metrics: RuntimeMetrics,
    failed: Mutex<Vec<u64>>,
    network_publications: Mutex<PublicationQueue>,
    publication_wakeups: HashMap<String, std::sync::Weak<tokio::sync::Notify>>,
    control_revision: tokio::sync::watch::Sender<u64>,
    provider_epochs: HashMap<(u64, ServiceKey), u64>,
    local_offers: std::collections::BTreeMap<ServiceKey, u64>,
    service_interests: std::collections::BTreeMap<ServiceKey, u64>,
    local_interest_counts: HashMap<ServiceKey, usize>,
    uncovered_remote_interests: bool,
    publication_lifetimes: HashMap<u64, tokio::sync::watch::Sender<bool>>,
    network_active: HashMap<u64, std::collections::HashSet<u16>>,
    transport_ready: HashMap<ServiceKey, bool>,
    boot: u64,
    next: u64,
    apps: FastMap<u64, App>,
    network_sessions: usize,
    resources: FastMap<u64, Owned>,
    method_index: FastMap<MemberIndexKey, Vec<u64>>,
    subscribers_index: FastMap<MemberIndexKey, Vec<u64>>,
    provide_index: FastMap<ProvideIndexKey, Vec<u64>>,
    provider_counts: FastMap<ServiceKey, usize>,
    use_counts: FastMap<ServiceKey, usize>,
    calls: FastMap<u64, Pending>,
    call_deadlines: std::collections::BinaryHeap<std::cmp::Reverse<(Instant, u64)>>,
    access_tokens: HashMap<u64, AccessToken>,
    access_children: HashMap<u64, u64>,
    service_epochs: HashMap<ServiceKey, u64>,
    live_services: std::collections::HashSet<ServiceKey>,
    suspended_services: std::collections::HashSet<ServiceKey>,
}
impl Runtime {
    pub fn is_stopping(&self) -> bool {
        self.stopping
    }
    pub fn boot(&self) -> u64 {
        self.boot
    }
    pub fn control_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.control_revision.subscribe()
    }
    fn notify_control(&self) {
        self.control_revision
            .send_modify(|rev| *rev = rev.wrapping_add(1));
    }
    /// Declare expected tasks before accepting IPC so startup cannot look ready early.
    pub fn connections(&self) -> connections::Monitor {
        self.connections.clone()
    }
    pub fn expect_task(&mut self, worker: usize, component: &'static str, heartbeat: bool) {
        self.health.expect(worker, component, heartbeat);
    }
    pub fn task_state(&mut self, worker: usize, component: &'static str, state: health::TaskState) {
        self.health.update(worker, component, state);
    }

    pub fn observe_scheduler_lag(&mut self, lag: Duration) {
        let micros = lag.as_micros().min(u64::MAX as u128) as u64;
        self.scheduler_samples = self.scheduler_samples.saturating_add(1);
        self.scheduler_max_us = self.scheduler_max_us.max(micros);
        if lag > Duration::from_millis(10) {
            self.scheduler_over_10ms = self.scheduler_over_10ms.saturating_add(1);
        }
    }
    fn json_encoded_len(value: &serde_json::Value) -> Option<usize> {
        struct CountingWriter(usize);
        impl std::io::Write for CountingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0 = self.0.saturating_add(buf.len());
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut counter = CountingWriter(0);
        serde_json::to_writer(&mut counter, value).ok()?;
        Some(counter.0)
    }
    fn refresh_diagnostics_projection(&mut self) {
        let size = Self::json_encoded_len(&self.diagnostics).unwrap_or(usize::MAX);
        let projected = if size <= DIAGNOSTIC_BYTES {
            self.diagnostics.clone()
        } else {
            serde_json::json!({"truncated": true, "encoded_bytes": size})
        };
        self.diagnostics_projected = std::sync::Arc::new(projected);
    }
    pub fn try_acquire_observer_snapshot_permit(
        &self,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.observer_snapshot_permits
            .clone()
            .try_acquire_owned()
            .ok()
    }
    pub fn try_acquire_app_snapshot_permit(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.app_snapshot_permits.clone().try_acquire_owned().ok()
    }
    /// Merge top-level diagnostic fields published by an independent subsystem
    /// (configuration commits or periodic runtime telemetry) without clobbering
    /// fields owned by other subsystems (such as SD domain status).
    pub fn update_diagnostics(&mut self, fields: serde_json::Value) {
        if let serde_json::Value::Object(entries) = fields {
            if !self.diagnostics.is_object() {
                self.diagnostics = serde_json::Value::Object(serde_json::Map::new());
            }
            let target = self
                .diagnostics
                .as_object_mut()
                .expect("diagnostics initialized as JSON object");
            for (key, value) in entries {
                target.insert(key, value);
            }
        } else {
            self.diagnostics = fields;
        }
        self.refresh_diagnostics_projection();
    }
    /// Update one live SD instance. Removing the instance removes its view;
    /// restarting it publishes fresh counters instead of retaining old state.
    pub fn set_sd_diagnostics(&mut self, domain: &str, status: Option<serde_json::Value>) {
        if let Some(status) = status {
            if self.diagnostics.get("sd").is_none() {
                self.diagnostics["sd"] = serde_json::json!({});
            }
            self.diagnostics["sd"][domain] = status;
        } else if let Some(domains) = self
            .diagnostics
            .get_mut("sd")
            .and_then(serde_json::Value::as_object_mut)
        {
            domains.remove(domain);
            if domains.is_empty() {
                self.diagnostics.as_object_mut().unwrap().remove("sd");
            }
        }
        self.refresh_diagnostics_projection();
    }
    pub fn set_authorizer(&mut self, authorizer: Box<dyn Authorizer>) {
        self.authorizer = Some(authorizer);
        self.revalidate_direct_grants("authorizer updated");
    }
    pub fn set_peer_identity(&mut self, app: u64, identity: someipx_ipc::local_auth::PeerIdentity) {
        if let Some(application) = self.apps.get_mut(&app) {
            application.peer_identity = Some(identity);
        }
    }
    fn count(&self, name: &str) {
        self.metrics.inc(name);
    }
    pub fn app_ipc_written_tracker(
        &self,
        app: u64,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicU64>> {
        self.apps
            .get(&app)
            .map(|a| std::sync::Arc::clone(&a.last_ipc_written_token))
    }
    pub(crate) fn handler_wrote_ipc(&self, handler: u64, trace_id: u64) -> bool {
        self.apps.get(&handler).is_some_and(|app| {
            app.last_ipc_written_token
                .load(std::sync::atomic::Ordering::Acquire)
                >= trace_id
        })
    }
    fn insert_call(&mut self, token: u64, mut pending: Pending) {
        let charged = pending_metadata_bytes(&pending);
        pending.charged_bytes = charged;
        self.centralized_calls_bytes = self.centralized_calls_bytes.saturating_add(charged);
        if !self.uncovered_remote_interests
            && self
                .apps
                .get(&pending.handler)
                .is_some_and(|app| app.role == AppRole::RemoteProxy)
            && let Some(owned) = self.resources.get(&pending.handler_handle)
        {
            match &owned.resource {
                Resource::Method(service, _) | Resource::Field { service, .. }
                    if self
                        .local_interest_counts
                        .get(service)
                        .copied()
                        .unwrap_or(0)
                        == 0 =>
                {
                    self.uncovered_remote_interests = true;
                }
                _ => {}
            }
        }
        let deadline = pending.deadline;
        self.calls.insert(token, pending);
        self.call_deadlines
            .push(std::cmp::Reverse((deadline, token)));
    }
    fn remove_call(&mut self, token: u64) -> Option<Pending> {
        let pending = self.calls.remove(&token)?;
        if self.calls.is_empty() {
            self.call_deadlines.clear();
        } else if self.call_deadlines.len() > 256
            && self.call_deadlines.len() > self.calls.len().saturating_mul(4)
        {
            self.call_deadlines = self
                .calls
                .iter()
                .map(|(&id, call)| std::cmp::Reverse((call.deadline, id)))
                .collect();
        }
        self.centralized_calls_bytes = self
            .centralized_calls_bytes
            .saturating_sub(pending.charged_bytes);
        if self.rejections.has_active() {
            self.rejections.record_recovered(
                ResourceKind::DaemonCentralizedCalls,
                ResourceReason::BytesExhausted,
            );
        }
        Some(pending)
    }
    fn index_resource(&mut self, handle: u64, owner: u64, resource: &Resource) {
        let local_owner = self
            .apps
            .get(&owner)
            .is_some_and(|app| app.role == AppRole::Local);
        match resource {
            Resource::Use(service) => {
                *self.use_counts.entry(service.clone()).or_insert(0) += 1;
                if local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                }
            }
            Resource::Provide(service) => {
                *self.provider_counts.entry(service.clone()).or_insert(0) += 1;
                self.provide_index
                    .entry(provide_index_key(owner, service))
                    .or_default()
                    .push(handle);
            }
            Resource::Method(service, method) => {
                self.method_index
                    .entry(member_index_key(service, *method))
                    .or_default()
                    .push(handle);
            }
            Resource::Field {
                service,
                getter,
                setter,
                ..
            } => {
                for method in (*getter).into_iter().chain(*setter) {
                    self.method_index
                        .entry(member_index_key(service, method))
                        .or_default()
                        .push(handle);
                }
            }
            Resource::Subscribe(service, events) => {
                if local_owner {
                    *self
                        .local_interest_counts
                        .entry(service.clone())
                        .or_insert(0) += 1;
                }
                for &event in events {
                    self.subscribers_index
                        .entry(member_index_key(service, event))
                        .or_default()
                        .push(handle);
                }
            }
            _ => {}
        }
    }
    fn unindex_resource(&mut self, handle: u64, owner: u64, resource: &Resource) {
        fn remove_from<K: Eq + std::hash::Hash>(
            map: &mut FastMap<K, Vec<u64>>,
            key: K,
            handle: u64,
        ) {
            if let Some(handles) = map.get_mut(&key) {
                handles.retain(|&h| h != handle);
                if handles.is_empty() {
                    map.remove(&key);
                }
            }
        }
        let local_owner = self
            .apps
            .get(&owner)
            .is_some_and(|app| app.role == AppRole::Local);
        match resource {
            Resource::Use(service) => {
                if let Some(count) = self.use_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.use_counts.remove(service);
                    }
                }
                if local_owner && let Some(count) = self.local_interest_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.local_interest_counts.remove(service);
                    }
                }
            }
            Resource::Provide(service) => {
                if let Some(count) = self.provider_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.provider_counts.remove(service);
                    }
                }
                remove_from(
                    &mut self.provide_index,
                    provide_index_key(owner, service),
                    handle,
                );
            }
            Resource::Method(service, method) => {
                remove_from(
                    &mut self.method_index,
                    member_index_key(service, *method),
                    handle,
                );
            }
            Resource::Field {
                service,
                getter,
                setter,
                ..
            } => {
                for method in (*getter).into_iter().chain(*setter) {
                    remove_from(
                        &mut self.method_index,
                        member_index_key(service, method),
                        handle,
                    );
                }
            }
            Resource::Subscribe(service, events) => {
                if local_owner && let Some(count) = self.local_interest_counts.get_mut(service) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.local_interest_counts.remove(service);
                    }
                }
                for &event in events {
                    remove_from(
                        &mut self.subscribers_index,
                        member_index_key(service, event),
                        handle,
                    );
                }
            }
            _ => {}
        }
    }

    pub fn reject(&self, app: u64, id: u64, error: Error) {
        self.result(app, id, Err(error));
    }

    pub fn attach_client_ids(
        &self,
        session_id: u64,
    ) -> (u16, std::collections::BTreeMap<String, u16>) {
        self.apps
            .get(&session_id)
            .map_or((0, std::collections::BTreeMap::new()), |a| {
                (
                    a.local_client_id,
                    a.e2e_client_ids
                        .iter()
                        .map(|(domain, lease)| (domain.clone(), lease.value))
                        .collect(),
                )
            })
    }
    fn member_e2e(
        &self,
        app: u64,
        s: &ServiceKey,
        id: u16,
        consumer: bool,
    ) -> Option<&someipx_config::E2eConfig> {
        let doc = self.apps.get(&app)?.config.as_ref()?;
        let contract = doc
            .remote_services
            .iter()
            .filter(|_| consumer)
            .map(|s| &s.contract)
            .chain(doc.services.iter().map(|s| &s.contract))
            .find(|c| {
                c.domain == s.domain
                    && c.service_id == s.service_id
                    && c.instance_id == s.instance_id
                    && c.major == s.major
            })?;
        contract.member_e2e(id)
    }
    fn field_has_e2e(
        &self,
        owner: u64,
        service: &ServiceKey,
        getter: Option<u16>,
        setter: Option<u16>,
        notifier: Option<u16>,
    ) -> bool {
        [getter, setter, notifier]
            .into_iter()
            .flatten()
            .any(|id| self.member_e2e(owner, service, id, false).is_some())
    }
    /// ConfigStore validates the document transaction before this attachment.
    pub fn attach_configured(
        &mut self,
        name: String,
        tx: RuntimeSender,
        document: &someipx_config::ConfigDocument,
    ) -> Result<Session, Error> {
        self.attach_session(name, tx, AppRole::Local, Some(document.clone()))
    }
    /// Attach a daemon-owned proxy for a remote service. IPC attachments never
    /// select this role, regardless of their user-supplied application name.
    pub fn attach_remote_proxy(
        &mut self,
        name: String,
        tx: RuntimeSender,
        document: &someipx_config::ConfigDocument,
        period: u64,
    ) -> Result<Session, Error> {
        self.refresh_service_interests();
        let [interface] = document.services.as_slice() else {
            return Err(Self::err(
                ErrorCode::InvalidConfig,
                "remote proxy requires one service",
            ));
        };
        let service = ServiceKey {
            domain: interface.domain.clone(),
            service_id: interface.service_id,
            instance_id: interface.instance_id,
            major: interface.major,
        };
        if self.service_interests.get(&service) != Some(&period) {
            return Err(Self::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        let session =
            self.attach_session(name, tx, AppRole::RemoteProxy, Some(document.clone()))?;
        self.apps.get_mut(&session.id).unwrap().remote_interest = Some((service, period));
        Ok(session)
    }
    fn authorize(
        &self,
        app: u64,
        operation: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Result<(), Error> {
        if let (Some(policy), Some(application)) = (&self.authorizer, self.apps.get(&app)) {
            policy.authorize(
                command,
                &AuthorizationContext {
                    application: &application.name,
                    session: application.session,
                    operation_id: operation,
                    peer_identity: application.peer_identity.as_ref(),
                    request: &context.request,
                },
            )?;
        }

        let Some(doc) = self.apps.get(&app).and_then(|a| a.config.as_ref()) else {
            return Ok(());
        };
        let find = |key: &ServiceKey, provide: bool| -> Option<&someipx_config::ServiceContract> {
            doc.services
                .iter()
                .map(|s| &s.contract)
                .chain(
                    doc.remote_services
                        .iter()
                        .filter(|_| !provide)
                        .map(|r| &r.contract),
                )
                .find(|s| {
                    s.domain == key.domain
                        && s.service_id == key.service_id
                        && s.instance_id == key.instance_id
                        && s.major == key.major
                })
        };
        let denied = || {
            Self::err(
                ErrorCode::NotOwner,
                "operation is outside this application's declared interface",
            )
        };
        match command {
            Command::Find {
                domain, service_id, ..
            } => {
                if !doc
                    .contracts()
                    .any(|s| &s.domain == domain && s.service_id == *service_id)
                {
                    return Err(denied());
                }
            }
            Command::Provide { service } => {
                find(service, true).ok_or_else(denied)?;
            }
            Command::Use { service } => {
                find(service, false).ok_or_else(denied)?;
            }
            Command::AcquireService { service, minor } => {
                let interface = find(service, false).ok_or_else(denied)?;
                if *minor < interface.minor {
                    return Err(Self::err(
                        ErrorCode::Unavailable,
                        "offered minor is below declared interface minimum",
                    ));
                }
            }
            Command::RegisterMethod {
                service, method, ..
            } => {
                if !find(service, true).is_some_and(|s| s.methods.iter().any(|m| m.id == *method)) {
                    return Err(denied());
                }
            }
            Command::RegisterEvent { service, event } => {
                if !find(service, true).is_some_and(|s| s.events.iter().any(|e| e.id == *event)) {
                    return Err(denied());
                }
            }
            Command::Subscribe { service, events } => {
                let s = find(service, false).ok_or_else(denied)?;
                if events
                    .iter()
                    .any(|id| !s.events.iter().any(|e| e.id == *id))
                {
                    return Err(denied());
                }
            }
            Command::RegisterField {
                service,
                getter,
                setter,
                notifier,
                ..
            } => {
                let s = find(service, true).ok_or_else(denied)?;
                if !s
                    .fields
                    .iter()
                    .any(|f| f.getter == *getter && f.setter == *setter && f.notifier == *notifier)
                {
                    return Err(denied());
                }
            }
            Command::Call {
                service,
                method,
                fire_and_forget,
                ..
            } => {
                let s = find(service, false).ok_or_else(denied)?;
                let m = s
                    .methods
                    .iter()
                    .find(|m| m.id == *method)
                    .ok_or_else(denied)?;
                if m.fire_and_forget != *fire_and_forget {
                    return Err(Self::err(
                        ErrorCode::InvalidMessage,
                        "call mode differs from interface",
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Complete local services and their current Offer period. Capability loss
    /// or the last local withdrawal ends it; interface downtime does not.
    pub fn offered_services(&self) -> Vec<(ServiceKey, u64)> {
        self.local_offers
            .iter()
            .map(|(key, generation)| (key.clone(), *generation))
            .collect()
    }
    fn refresh_local_offers(&mut self) {
        let current: std::collections::BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|owned| {
                if let Resource::Provide(service) = &owned.resource {
                    self.compute_local_available(service)
                        .then_some(service.clone())
                } else {
                    None
                }
            })
            .collect();
        let lost: Vec<_> = self
            .local_offers
            .keys()
            .filter(|service| !current.contains(*service))
            .cloned()
            .collect();
        for service in lost {
            let generation = self.local_offers.remove(&service).unwrap();
            if let Some(lifetime) = self.publication_lifetimes.remove(&generation) {
                lifetime.send_replace(false);
            }
        }
        for service in current {
            if !self.local_offers.contains_key(&service) {
                let generation = self.id();
                self.local_offers.insert(service, generation);
                self.publication_lifetimes
                    .insert(generation, tokio::sync::watch::channel(true).0);
            }
        }
    }
    pub fn discovery_queries(&self) -> Vec<DiscoveryQuery> {
        self.resources
            .values()
            .filter_map(|r| {
                if let Resource::Find(q) = &r.resource {
                    Some(q.clone())
                } else {
                    None
                }
            })
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    fn query_matches(q: &DiscoveryQuery, s: &ServiceKey, minor: u32) -> bool {
        q.domain == s.domain
            && q.service_id == s.service_id
            && q.instance_id.is_none_or(|i| i == s.instance_id)
            && q.major.is_none_or(|v| v == s.major)
            && q.minor.is_none_or(|v| minor >= v)
    }
    pub fn discovery_capacity(&self) -> usize {
        MAX_DISCOVERED_SERVICES.saturating_sub(self.found.len())
    }
    /// Admit metadata before announcing it, so later Find operations replay
    /// exactly the same current version. A rejected new identity can be retried
    /// from the SD engine's live instances after capacity becomes available.
    pub fn discovered(
        &mut self,
        service: ServiceKey,
        minor: u32,
        available: bool,
    ) -> Result<(), Error> {
        let previous = self.found.get(&service).copied();
        if available {
            if previous == Some(minor) {
                return Ok(());
            }
            if previous.is_none() && self.discovery_capacity() == 0 {
                return Err(Self::err(
                    ErrorCode::ResourceExhausted,
                    "discovery cache full",
                ));
            }
            if let Some(previous) = previous {
                // Revoke the old remote incarnation under the same lock that
                // publishes the new minor. Otherwise AcquireService could
                // grant the new minor against the old route/epoch in between.
                if self.discovery.get(&service) == Some(&true) {
                    self.discovery_status(service.clone(), false);
                }
                self.found.insert(service.clone(), minor);
                self.discovery_event(&service, previous, false);
            } else {
                self.found.insert(service.clone(), minor);
            }
        } else {
            // A delayed loss for an older Offer must not erase its replacement.
            if previous != Some(minor) {
                return Ok(());
            }
            if self.discovery.get(&service) == Some(&true) {
                self.discovery_status(service.clone(), false);
            }
            self.found.remove(&service);
        }
        self.discovery_event(&service, minor, available);
        if !available {
            self.prune_network_service_state();
        }
        self.notify_control();
        Ok(())
    }
    fn discovery_event(&self, service: &ServiceKey, minor: u32, available: bool) {
        log::info!(target:"network.sd","boot={} discovery service={service:?} minor={minor} available={available}",self.boot);
        let mut owners = std::collections::HashSet::new();
        for r in self.resources.values() {
            if let Resource::Find(q) = &r.resource
                && Self::query_matches(q, service, minor)
                && owners.insert(r.owner)
            {
                self.event(
                    r.owner,
                    Event::Discovered {
                        service: service.clone(),
                        minor,
                        available,
                    },
                );
            }
        }
    }
    fn current_service_interests(&self) -> std::collections::BTreeSet<ServiceKey> {
        let mut interests: std::collections::BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|r| {
                if self
                    .apps
                    .get(&r.owner)
                    .is_some_and(|app| app.role == AppRole::Local)
                {
                    match &r.resource {
                        Resource::Use(service) | Resource::Subscribe(service, _) => {
                            return Some(service.clone());
                        }
                        _ => {}
                    }
                }
                None
            })
            .collect();
        let now = Instant::now();
        for pending in self.calls.values() {
            if pending.deadline <= now
                || !self.apps.contains_key(&pending.caller)
                || !self
                    .apps
                    .get(&pending.handler)
                    .is_some_and(|app| app.role == AppRole::RemoteProxy)
                || pending
                    .access
                    .is_some_and(|handle| self.access_service(pending.caller, handle).is_err())
            {
                continue;
            }
            if let Some(owned) = self.resources.get(&pending.handler_handle) {
                match &owned.resource {
                    Resource::Method(service, _) | Resource::Field { service, .. } => {
                        interests.insert(service.clone());
                    }
                    _ => {}
                }
            }
        }
        interests
    }
    fn prune_network_service_state(&mut self) {
        if self.discovery.is_empty() && self.transport_ready.is_empty() {
            return;
        }
        let mut current: std::collections::BTreeSet<_> = self
            .resources
            .values()
            .filter_map(|owned| match &owned.resource {
                Resource::Provide(service)
                | Resource::Use(service)
                | Resource::Method(service, _)
                | Resource::Event(service, _)
                | Resource::Subscribe(service, _)
                | Resource::Field { service, .. } => Some(service.clone()),
                Resource::Find(_) => None,
            })
            .collect();
        current.extend(self.found.keys().cloned());
        current.extend(
            self.apps
                .values()
                .filter_map(|app| app.config.as_ref())
                .flat_map(|document| document.contracts())
                .map(|service| ServiceKey {
                    domain: service.domain.clone(),
                    service_id: service.service_id,
                    instance_id: service.instance_id,
                    major: service.major,
                }),
        );
        self.discovery
            .retain(|service, _| current.contains(service));
        self.transport_ready
            .retain(|service, _| current.contains(service));
    }
    fn refresh_service_interests_if_needed(&mut self) {
        if self.uncovered_remote_interests {
            self.refresh_service_interests();
        }
    }
    fn refresh_service_interests(&mut self) {
        let current = self.current_service_interests();
        let mut changed = false;
        self.service_interests.retain(|service, _| {
            if current.contains(service) {
                true
            } else {
                self.connections.forget_service(service);
                self.transport_ready.remove(service);
                changed = true;
                false
            }
        });
        for service in current {
            if !self.service_interests.contains_key(&service) {
                let period = self.id();
                self.service_interests.insert(service, period);
                changed = true;
            }
        }
        self.uncovered_remote_interests = self.service_interests.keys().any(|service| {
            self.local_interest_counts
                .get(service)
                .copied()
                .unwrap_or(0)
                == 0
        });
        self.prune_network_service_state();
        if changed {
            self.notify_control();
        }
    }
    /// O(1) zero-allocation check of a remote service's active interest period.
    pub fn used_service_period(&self, service: &ServiceKey) -> Option<u64> {
        let period = *self.service_interests.get(service)?;
        if self
            .local_interest_counts
            .get(service)
            .copied()
            .unwrap_or(0)
            > 0
        {
            return Some(period);
        }
        let now = Instant::now();
        let active_call = self.calls.values().any(|pending| {
            pending.deadline > now
                && self.apps.contains_key(&pending.caller)
                && self
                    .apps
                    .get(&pending.handler)
                    .is_some_and(|app| app.role == AppRole::RemoteProxy)
                && pending
                    .access
                    .is_none_or(|handle| self.access_service(pending.caller, handle).is_ok())
                && self
                    .resources
                    .get(&pending.handler_handle)
                    .is_some_and(|owned| match &owned.resource {
                        Resource::Method(s, _) | Resource::Field { service: s, .. } => s == service,
                        _ => false,
                    })
        });
        active_call.then_some(period)
    }
    /// Continuous local interest in each remote service. The identity changes
    /// only after the last Use, subscription and valid remote call have ended.
    /// It identifies a service member, never a cross-service physical connection.
    pub fn used_services(&self) -> Vec<(ServiceKey, u64)> {
        if !self.uncovered_remote_interests {
            return self
                .service_interests
                .iter()
                .map(|(service, period)| (service.clone(), *period))
                .collect();
        }
        let current = self.current_service_interests();
        self.service_interests
            .iter()
            .filter(|(service, _)| current.contains(*service))
            .map(|(service, period)| (service.clone(), *period))
            .collect()
    }
    pub fn discovery_status(&mut self, service: ServiceKey, discovered: bool) {
        let previous = self.discovery.insert(service.clone(), discovered);
        if previous != Some(discovered) {
            self.notify_control();
            log::info!(
                "discovery changed service={} instance={} major={} available={discovered} domain={:?} boot={}",
                service.service_id,
                service.instance_id,
                service.major,
                service.domain,
                self.boot
            );
        }
        if previous == Some(true)
            && !discovered
            && !self.domain_effectively_offline(&service.domain)
            && !self.local_available(&service)
        {
            let epoch = self.id();
            self.service_epochs.insert(service.clone(), epoch);
            self.invalidate_changed_access();
        }
        if !discovered {
            self.transport_ready.insert(service.clone(), false);
            let tokens:Vec<_>=self.calls.iter().filter(|(_,p)|self.apps.get(&p.handler).is_some_and(|a|a.role == AppRole::RemoteProxy) && self.resources.get(&p.handler_handle).is_some_and(|r|matches!(&r.resource,Resource::Method(s,_)|Resource::Field{service:s,..} if s==&service))).map(|(t,_)|*t).collect();
            for token in tokens {
                if let Some(p) = self.remove_call(token) {
                    self.finish_call(
                        &p,
                        Err(Self::err(
                            ErrorCode::Unavailable,
                            "service withdrawn; remote execution may have occurred",
                        )),
                        "lifecycle",
                    );
                }
            }
            let handles: Vec<_> = self
                .resources
                .iter()
                .filter(|(_, r)| matches!(&r.resource,Resource::Subscribe(s,_) if s==&service))
                .map(|(h, _)| *h)
                .collect();
            for h in handles {
                self.subscription_states
                    .insert(h, SubscriptionState::WaitingService);
                self.network_active.remove(&h);
            }
        }
        self.emit_service_state(&service, discovered || self.local_available(&service));
        self.refresh_service_interests();
    }
    fn emit_service_state(&self, service: &ServiceKey, discovered: bool) {
        for app in self.apps.keys() {
            self.event(
                *app,
                Event::Service {
                    service: service.clone(),
                    minor: self.service_minor(service),
                    discovered: discovered && !self.domain_effectively_offline(&service.domain),
                    transport_ready: self.ready(service),
                },
            );
        }
    }

    fn service_minor(&self, service: &ServiceKey) -> Option<u32> {
        if !self.local_available(service)
            && let Some(minor) = self.found.get(service)
        {
            return Some(*minor);
        }
        for (owner, app) in &self.apps {
            if self.local_available(service)
                && !self.resources.values().any(|r| {
                    r.owner == *owner
                        && matches!(&r.resource, Resource::Provide(key) if key == service)
                        && self.capable(*owner, service)
                        && app.role == AppRole::Local
                })
            {
                continue;
            }
            let Some(doc) = &app.config else { continue };
            if let Some(interface) = doc.contracts().find(|s| {
                s.domain == service.domain
                    && s.service_id == service.service_id
                    && s.instance_id == service.instance_id
                    && s.major == service.major
            }) {
                if self.local_available(service)
                    || doc
                        .domains
                        .iter()
                        .any(|d| d.name == service.domain && d.discovery.is_none())
                {
                    return Some(interface.minor);
                }
                return None;
            }
        }
        // Unconfigured internal test/embedding sessions use the default interface.
        Some(0)
    }
    fn compute_local_available(&self, s: &ServiceKey) -> bool {
        self.local_capabilities_complete(s)
            && self.resources.values().any(|r| {
                matches!(&r.resource,Resource::Provide(k) if k==s)
                    && self.capable(r.owner, s)
                    && self
                        .apps
                        .get(&r.owner)
                        .is_some_and(|a| a.role == AppRole::Local)
            })
    }
    fn local_available(&self, s: &ServiceKey) -> bool {
        self.local_offers.contains_key(s)
    }
    fn ready(&self, s: &ServiceKey) -> bool {
        !self.domain_effectively_offline(&s.domain)
            && (self.local_available(s)
                || (self.connections.healthy(s)
                    && self.discovery.get(s) != Some(&false)
                    && self.transport_ready.get(s).copied().unwrap_or(false)))
    }
    pub fn set_transport_ready(&mut self, service: ServiceKey, ready: bool) {
        let effective_ready = ready
            && self.discovery.get(&service) != Some(&false)
            && !self.domain_effectively_offline(&service.domain);
        if self.transport_ready.get(&service) == Some(&effective_ready) {
            return;
        }
        let before = self.ready(&service);
        self.transport_ready
            .insert(service.clone(), effective_ready);
        if before == self.ready(&service) {
            return;
        }
        self.emit_service_state(
            &service,
            self.local_available(&service)
                || self
                    .discovery
                    .get(&service)
                    .copied()
                    .unwrap_or_else(|| self.available(&service)),
        );
        self.notify_control();
    }
    fn domain_services(&self, domain: &str) -> std::collections::BTreeSet<ServiceKey> {
        self.discovery
            .keys()
            .chain(self.transport_ready.keys())
            .cloned()
            .chain(
                self.resources
                    .values()
                    .filter_map(|owned| match &owned.resource {
                        Resource::Provide(service)
                        | Resource::Use(service)
                        | Resource::Method(service, _)
                        | Resource::Event(service, _)
                        | Resource::Subscribe(service, _)
                        | Resource::Field { service, .. } => Some(service.clone()),
                        Resource::Find(_) => None,
                    }),
            )
            .filter(|service| service.domain == domain)
            .collect()
    }
    pub(crate) fn domain_effectively_offline(&self, domain: &str) -> bool {
        self.offline_domains.contains(domain) || self.paused_domains.contains(domain)
    }
    fn deactivate_domain(&mut self, domain: &str, reason: &str, error_message: &str) {
        self.notify_control();
        self.suspended_services.extend(
            self.live_services
                .iter()
                .filter(|service| service.domain == domain)
                .cloned(),
        );
        self.revoke_grants_matching(|g| g.service.domain == domain, reason);
        let handles: Vec<_> = self
            .resources
            .iter()
            .filter(|(_, r)| {
                matches!(&r.resource, Resource::Subscribe(s, _) if s.domain == domain && !self.local_available(s))
            })
            .map(|(h, _)| *h)
            .collect();
        for h in handles {
            self.network_active.remove(&h);
            self.subscription_states
                .insert(h, SubscriptionState::WaitingService);
        }
        let keys: Vec<_> = self
            .transport_ready
            .keys()
            .filter(|s| s.domain == domain)
            .cloned()
            .collect();
        for key in keys {
            self.set_transport_ready(key, false);
        }
        let tokens: Vec<_> = self
            .calls
            .iter()
            .filter(|(_, p)| {
                self.apps
                    .get(&p.handler)
                    .is_some_and(|a| a.role == AppRole::RemoteProxy)
                    && self.resources.get(&p.handler_handle).is_some_and(|r| {
                        matches!(&r.resource, Resource::Method(s, _) | Resource::Field { service: s, .. } if s.domain == domain)
                    })
            })
            .map(|(t, _)| *t)
            .collect();
        for token in tokens {
            if let Some(p) = self.remove_call(token) {
                self.finish_call(
                    &p,
                    Err(Self::err(ErrorCode::Unavailable, error_message)),
                    "lifecycle",
                );
            }
        }
        for service in self.domain_services(domain) {
            self.emit_service_state(&service, false);
        }
        self.refresh_service_interests();
    }
    pub fn set_domain_online(&mut self, domain: &str, online: bool) {
        let effective_online = online && !self.paused_domains.contains(domain);
        self.connections.domain_state(domain, effective_online);
        if self.offline_domains.contains(domain) == online {
            log::info!(target: "runtime.domain", "domain={domain} online={online} paused={}", self.paused_domains.contains(domain));
        }
        if online {
            if self.offline_domains.remove(domain) && !self.paused_domains.contains(domain) {
                for service in self.domain_services(domain) {
                    self.emit_service_state(&service, self.available(&service));
                }
                self.notify_control();
            }
            return;
        }
        self.offline_domains.insert(domain.into()); // Reconnect establishes readiness separately.
        self.deactivate_domain(
            domain,
            "domain offline",
            "network domain offline; remote execution may have occurred",
        );
    }
    /// Administratively pause all SD and business traffic for a single domain
    /// without altering other domains or physical interface state.
    pub fn pause_domain(&mut self, domain: &str) -> bool {
        if !self.paused_domains.insert(domain.to_owned()) {
            return false;
        }
        log::info!(target: "runtime.domain", "domain={domain} paused=true");
        self.connections.domain_state(domain, false);
        self.deactivate_domain(
            domain,
            "domain paused",
            "network domain paused; remote execution may have occurred",
        );
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        true
    }
    /// Resume a previously paused domain. If the physical interface is still
    /// offline, services remain unavailable until the host reports it online.
    pub fn resume_domain(&mut self, domain: &str) -> bool {
        if !self.paused_domains.remove(domain) {
            return false;
        }
        log::info!(target: "runtime.domain", "domain={domain} paused=false offline={}", self.offline_domains.contains(domain));
        self.domain_pause_tx
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        if !self.offline_domains.contains(domain) {
            self.connections.domain_state(domain, true);
            for service in self.domain_services(domain) {
                self.emit_service_state(&service, self.available(&service));
                if self.local_available(&service) {
                    self.maybe_propose_direct_for_service(&service);
                }
            }
        }
        self.notify_control();
        true
    }
    pub fn is_domain_paused(&self, domain: &str) -> bool {
        self.paused_domains.contains(domain)
    }
    pub fn domain_pause_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.domain_pause_tx.subscribe()
    }
    pub fn set_sd_domain_active(&mut self, domain: &str, active: bool) {
        self.active_sd_domains_tx.send_modify(|set| {
            if active {
                set.insert(domain.to_owned());
            } else {
                set.remove(domain);
            }
        });
    }
    pub fn active_sd_domains(
        &self,
    ) -> tokio::sync::watch::Receiver<std::collections::BTreeSet<String>> {
        self.active_sd_domains_tx.subscribe()
    }
    /// Forget a domain removed from the effective deployment, not a temporary
    /// interface outage. The host adapter owns this configuration-removal signal.
    pub fn forget_domain(&mut self, domain: &str) {
        self.publication_wakeups.remove(domain);
        self.set_domain_online(domain, false);
        let tokens: Vec<_> = self.access_tokens.keys().filter(|handle| self.resources.get(handle).is_some_and(|owned| matches!(&owned.resource, Resource::Use(service) if service.domain == domain))).copied().collect();
        for handle in tokens {
            self.access_tokens.get_mut(&handle).unwrap().invalidated = true;
            self.end_access(handle, ErrorCode::Unavailable, "network domain removed");
        }
        self.offline_domains.remove(domain);
        if self.paused_domains.remove(domain) {
            self.domain_pause_tx
                .send_modify(|rev| *rev = rev.wrapping_add(1));
        }
        self.set_sd_domain_active(domain, false);
        self.connections.forget_domain(domain);
        self.discovery.retain(|service, _| service.domain != domain);
        self.transport_ready
            .retain(|service, _| service.domain != domain);
        self.found.retain(|service, _| service.domain != domain);
        self.service_epochs
            .retain(|service, _| service.domain != domain);
        self.suspended_services
            .retain(|service| service.domain != domain);
        self.live_services
            .retain(|service| service.domain != domain);
        self.service_interests
            .retain(|service, _| service.domain != domain);
    }
    /// Preserve each local subscription identity: a second Field consumer needs
    /// initial data even when it shares the same network group/event selection.
    pub fn subscription_intents(&self) -> Vec<(u64, ServiceKey, Vec<u16>)> {
        self.resources
            .iter()
            .filter_map(|(handle, resource)| {
                if let Resource::Subscribe(service, events) = &resource.resource
                    && self
                        .apps
                        .get(&resource.owner)
                        .is_some_and(|app| app.role == AppRole::Local)
                    && !self.local_available(service)
                {
                    Some((*handle, service.clone(), events.clone()))
                } else {
                    None
                }
            })
            .collect()
    }
    pub fn network_subscription_status(
        &mut self,
        service: &ServiceKey,
        event_ids: &[u16],
        state: SubscriptionState,
        recipients: Option<&std::collections::BTreeSet<u64>>,
    ) {
        for (h, r) in &self.resources {
            if recipients.is_none_or(|selected| selected.contains(h))
                && matches!(&r.resource,Resource::Subscribe(s,ids) if s==service && ids.iter().any(|id|event_ids.contains(id)))
            {
                let previous = self.subscription_states.insert(*h, state);
                let active = self.network_active.entry(*h).or_default();
                let mut changed = false;
                for event in event_ids {
                    changed |= if matches!(state, SubscriptionState::Active) {
                        active.insert(*event)
                    } else {
                        active.remove(event)
                    };
                }
                if previous != Some(state) || changed {
                    self.event(r.owner, Event::Subscription { handle: *h, state });
                }
            }
        }
    }
    pub fn deliver_network_notification(
        &self,
        service: ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        recipients: Option<&std::collections::BTreeSet<u64>>,
    ) {
        let Some(handles) = self
            .subscribers_index
            .get(&member_index_key(&service, event))
        else {
            return;
        };
        if handles.len() == 1 {
            let h = handles[0];
            if let Some(r) = self.resources.get(&h)
                && recipients.is_none_or(|selected| selected.contains(&h))
                && self
                    .network_active
                    .get(&h)
                    .is_some_and(|ids| ids.contains(&event))
                && matches!(&r.resource, Resource::Subscribe(s, _) if s == &service)
                && self.scoped_subscription_available(h)
            {
                self.event(
                    r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service,
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        let mut owners = std::collections::HashSet::with_capacity(handles.len());
        for &h in handles {
            let Some(r) = self.resources.get(&h) else {
                continue;
            };
            if recipients.is_none_or(|selected| selected.contains(&h))
                && self
                    .network_active
                    .get(&h)
                    .is_some_and(|ids| ids.contains(&event))
                && matches!(&r.resource, Resource::Subscribe(s, _) if s == &service)
                && self.scoped_subscription_available(h)
                && owners.insert((r.owner, self.access_children.contains_key(&h).then_some(h)))
            {
                self.event(
                    r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service: service.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }
    fn publication_validity(&self, publisher: u64, service: &ServiceKey) -> PublicationValidity {
        let owner = self.resources[&publisher].owner;
        let epoch = self.provider_epochs[&(owner, service.clone())];
        let local_offer = self.local_offers[service];
        PublicationValidity {
            identity: (publisher, epoch, local_offer),
            registration: self.publication_lifetimes[&publisher].subscribe(),
            provider: self.publication_lifetimes[&epoch].subscribe(),
            local_offer: self.publication_lifetimes[&local_offer].subscribe(),
        }
    }
    fn publication_current(&self, publication: &NetworkPublication) -> bool {
        publication.validity.is_valid()
    }
    /// One domain worker owns this wakeup; coalesced permits also cover a
    /// publication arriving between draining its queue and starting to wait.
    pub fn network_publication_wakeup(
        &mut self,
        domain: &str,
    ) -> std::sync::Arc<tokio::sync::Notify> {
        self.publication_wakeups
            .retain(|_, wake| wake.strong_count() != 0);
        if let Some(wake) = self
            .publication_wakeups
            .get(domain)
            .and_then(std::sync::Weak::upgrade)
        {
            return wake;
        }
        let wake = std::sync::Arc::new(tokio::sync::Notify::new());
        self.publication_wakeups
            .insert(domain.into(), std::sync::Arc::downgrade(&wake));
        wake
    }
    pub fn take_network_publications(&self, domain: &str, limit: usize) -> Vec<NetworkPublication> {
        let mut queue = self.network_publications.lock();
        let mut taken = Vec::new();
        // Domain-local FIFO pops do not rescan/move other domains or the
        // remaining backlog. Lifecycle changes eagerly reclaim invalid work;
        // revalidate again here to cover delayed submissions from an old period.
        while taken.len() < limit {
            let Some(publication) = queue.pop(domain) else {
                break;
            };
            if self.publication_current(&publication) && self.local_available(&publication.service)
            {
                taken.push(publication);
            }
        }
        if queue.domains.contains_key(domain)
            && let Some(wake) = self
                .publication_wakeups
                .get(domain)
                .and_then(std::sync::Weak::upgrade)
        {
            wake.notify_one();
        }
        taken
    }
    pub fn field_initial_values(
        &self,
        service: &ServiceKey,
        events: &[u16],
    ) -> Vec<NetworkPublication> {
        self.resources
            .iter()
            .filter_map(|(handle, r)| match &r.resource {
                Resource::Field {
                    service: s,
                    notifier: Some(n),
                    value: Some(v),
                    value_wire_prefix,
                    ..
                } if s == service
                    && events.contains(n)
                    && self.provider(r.owner, s)
                    && self.local_offers.contains_key(s) =>
                {
                    Some(NetworkPublication {
                        service: s.clone(),
                        event: *n,
                        wire_prefix: *value_wire_prefix,
                        payload: v.clone(),
                        validity: self.publication_validity(*handle, s),
                    })
                }
                _ => None,
            })
            .collect()
    }

    pub fn shutdown(&mut self) {
        if self.stopping {
            return;
        }
        self.stopping = true;
        log::info!(
            "shutdown started applications={} pending_calls={} resources={}",
            self.apps.len(),
            self.calls.len(),
            self.resources.len()
        );
        // Deliver direct revocations and pending terminals before closing any app,
        // independent of map order, so peers observe DirectDetach before control EOF.
        self.revoke_all_direct_grants("daemon stopping");
        self.call_deadlines.clear();
        for (_, pending) in self.calls.drain().collect::<Vec<_>>() {
            self.centralized_calls_bytes = self
                .centralized_calls_bytes
                .saturating_sub(pending.charged_bytes);
            self.finish_call(
                &pending,
                Err(Self::err(
                    ErrorCode::Disconnected,
                    "daemon stopping; execution may have occurred",
                )),
                "lifecycle",
            );
        }
        let ids: Vec<_> = self.apps.keys().copied().collect();
        for id in ids {
            self.event(
                id,
                Event::Closed {
                    reason: Self::err(ErrorCode::Disconnected, "daemon stopping"),
                },
            );
            self.disconnect(id);
        }
        self.network_publications.lock().clear();
        self.failed.lock().clear();
    }
    /// Internal transport completion, never a remote business response.
    pub fn complete_send(&mut self, token: u64, outcome: Result<(), Error>) {
        if !self.calls.get(&token).is_some_and(|p| p.send_only) {
            return;
        }
        let p = self.remove_call(token).unwrap();
        if p.deadline <= Instant::now() {
            self.finish_call(
                &p,
                Err(Self::err(
                    ErrorCode::Timeout,
                    "local send deadline expired; delivery may have occurred",
                )),
                "transport",
            );
        } else {
            self.finish_call(&p, outcome.map(|()| Reply::Accepted), "transport");
        }
        self.refresh_service_interests();
    }
    /// Terminal local transport failure; never manufactures a SOME/IP Error message.
    pub fn fail_request(&mut self, token: u64, error: Error) {
        if let Some(p) = self.remove_call(token) {
            self.finish_call(
                &p,
                Err(if p.deadline <= Instant::now() {
                    Self::err(ErrorCode::Timeout, "request deadline expired")
                } else {
                    error
                }),
                "transport",
            );
        }
        self.refresh_service_interests();
    }
    pub fn request_remaining(&self, token: u64) -> Option<Duration> {
        self.calls
            .get(&token)
            .and_then(|p| p.deadline.checked_duration_since(Instant::now()))
            .filter(|d| !d.is_zero())
    }
    pub fn request_pending(&self, token: u64) -> bool {
        self.request_remaining(token).is_some()
    }

    pub fn new(boot: u64) -> Self {
        Self {
            next_local_client_id: 1,
            request_trace: Default::default(),
            scheduler_samples: 0,
            scheduler_max_us: 0,
            scheduler_over_10ms: 0,
            stopping: false,
            health: health::CoreHealth::default(),
            connections: connections::Monitor::default(),
            subscription_states: HashMap::new(),
            local_subscription_periods: HashMap::new(),
            found: std::collections::BTreeMap::new(),
            discovery: HashMap::new(),
            offline_domains: std::collections::HashSet::new(),
            paused_domains: std::collections::HashSet::new(),
            domain_pause_tx: tokio::sync::watch::channel(0).0,
            active_sd_domains_tx: tokio::sync::watch::channel(std::collections::BTreeSet::new()).0,
            authorizer: None,
            direct: direct::DirectCoordinator::new(),
            centralized_calls_forwarded: 0,
            registry_bytes: 0,
            centralized_calls_bytes: 0,
            rejections: RejectionTracker::new(),
            diagnostics: serde_json::Value::Null,
            diagnostics_projected: std::sync::Arc::new(serde_json::Value::Null),
            observer_snapshot_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                OBSERVER_SLOTS,
            )),
            app_snapshot_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                APP_SNAPSHOT_SLOTS,
            )),
            recent_failures: Default::default(),
            metrics: RuntimeMetrics::default(),
            failed: Mutex::new(Vec::new()),
            network_publications: Mutex::new(PublicationQueue::default()),
            publication_wakeups: HashMap::new(),
            control_revision: tokio::sync::watch::channel(0).0,
            provider_epochs: HashMap::new(),
            local_offers: std::collections::BTreeMap::new(),
            service_interests: std::collections::BTreeMap::new(),
            local_interest_counts: HashMap::new(),
            uncovered_remote_interests: false,
            publication_lifetimes: HashMap::new(),
            network_active: HashMap::new(),
            transport_ready: HashMap::new(),
            boot,
            next: 1,
            apps: FastMap::default(),
            network_sessions: 0,
            resources: FastMap::default(),
            method_index: FastMap::default(),
            subscribers_index: FastMap::default(),
            provide_index: FastMap::default(),
            provider_counts: FastMap::default(),
            use_counts: FastMap::default(),
            calls: FastMap::default(),
            call_deadlines: std::collections::BinaryHeap::new(),
            access_tokens: HashMap::new(),
            access_children: HashMap::new(),
            service_epochs: HashMap::new(),
            live_services: Default::default(),
            suspended_services: Default::default(),
        }
    }
    fn id(&mut self) -> u64 {
        let id = self.next;
        self.next = self
            .next
            .checked_add(1)
            .expect("runtime identity exhausted");
        id
    }
    fn retain_payload(&self, app: u64, payload: Payload) -> Result<Payload, Error> {
        let application = self
            .apps
            .get(&app)
            .ok_or_else(|| Self::err(ErrorCode::Disconnected, "application unavailable"))?;
        match application
            .retained_payloads
            .retain(payload.into_bytes(), 128)
        {
            Ok(bytes) => {
                if application.rejections.has_active() {
                    application.rejections.record_recovered(
                        ResourceKind::DaemonRetainedField,
                        ResourceReason::BytesExhausted,
                    );
                    application.rejections.record_recovered(
                        ResourceKind::DaemonRetainedField,
                        ResourceReason::SingleItemTooLarge,
                    );
                }
                Ok(Payload::from(bytes))
            }
            Err(rejection) => {
                let reason = if rejection.requested > rejection.limit {
                    ResourceReason::SingleItemTooLarge
                } else {
                    ResourceReason::BytesExhausted
                };
                application.rejections.record_rejection(
                    ResourceKind::DaemonRetainedField,
                    reason,
                    format_args!(
                        "boot={} session={app} app={} stage=field_retain used={} limit={} requested={}",
                        self.boot, application.name, rejection.used, rejection.limit, rejection.requested
                    ),
                );
                Err(Self::err_resource(reason, "retained Field byte budget"))
            }
        }
    }
    fn err(code: ErrorCode, msg: &str) -> Error {
        Error::new(code, msg)
    }
    fn err_resource(reason: ResourceReason, msg: &str) -> Error {
        let cause = match reason {
            ResourceReason::ItemsExhausted => ResourceCause::ItemsExhausted,
            ResourceReason::BytesExhausted => ResourceCause::BytesExhausted,
            ResourceReason::SingleItemTooLarge => ResourceCause::SingleItemTooLarge,
            ResourceReason::IdSpaceExhausted => ResourceCause::IdSpaceExhausted,
            ResourceReason::AllocFailed => ResourceCause::AllocFailed,
        };
        Error::resource_exhausted(cause, msg)
    }
    fn result(&self, app: u64, id: u64, result: Result<Reply, Error>) {
        self.deliver_result(app, id, result, None, "operation");
    }
    // Never export arbitrary policy, transport or application error messages.
    // These local causes are fixed strings created by the runtime itself.
    fn call_reason(e: &Error) -> Option<&'static str> {
        match e.message.as_str() {
            "no method handler" => Some("no_handler"),
            "service unavailable" | "service temporarily unavailable" => {
                Some("service_unavailable")
            }
            "service incarnation changed; find again" => Some("service_changed"),
            "application receive queue exhausted" => Some("handler_queue_full"),
            "response queue byte/item budget" => Some("response_queue_full"),
            "deadline elapsed before dispatch" => Some("deadline_before_dispatch"),
            "handler disconnected; execution may have occurred" => Some("handler_disconnected"),
            "invalid or owned method" => Some("method_already_owned"),
            "invalid or owned event" => Some("event_already_owned"),
            "service withdrawn; remote execution may have occurred" => Some("service_withdrawn"),
            "network domain offline; remote execution may have occurred" => Some("domain_offline"),
            "daemon stopping; execution may have occurred" => Some("daemon_stopping"),
            "SDK wait deadline elapsed" => Some("caller_deadline"),
            "SDK deadline elapsed before dispatch" => Some("caller_deadline_before_dispatch"),
            "cancelled before dispatch" => Some("cancelled_before_dispatch"),
            "cancelled wait; remote execution may continue" => Some("caller_cancelled"),
            "field uninitialized" => Some("field_uninitialized"),
            "getter payload must be empty" => Some("invalid_getter_payload"),
            "handler released" => Some("handler_released"),
            "application pending call quota (128)" => Some("caller_pending_limit"),
            "call quota" => Some("daemon_pending_limit"),
            "application resource quota" => Some("app_resource_limit"),
            "resource quota" => Some("daemon_resource_limit"),
            "daemon IPC receive byte budget" => Some("ipc_receive_capacity"),
            "late reply" => Some("late_reply"),
            "completed/FF request" => Some("no_pending_request"),
            "network domain or service unavailable" => Some("network_unavailable"),
            "remote service concurrent request limit" => Some("remote_pending_limit"),
            "method requires an interface declaration" => Some("method_not_declared"),
            "publisher has no active provide" => Some("publisher_not_providing"),
            "retained Field byte budget" => Some("field_cache_capacity"),
            "remote route or invocation owner released" => Some("remote_route_released"),
            "operation is outside this application's declared interface" => {
                Some("outside_declared_interface")
            }
            "call mode differs from interface" => Some("wrong_call_mode"),
            "field setter busy" => Some("field_setter_busy"),
            _ => None,
        }
    }
    fn finish_call(
        &mut self,
        pending: &Pending,
        result: Result<Reply, Error>,
        stage: &'static str,
    ) {
        // Only ask a configured local SDK on a failed wait. Never enqueue diagnostics
        // on the business path of a successful request or disconnect a busy provider.
        if result.as_ref().is_err_and(|e| e.code == ErrorCode::Timeout)
            && !pending.send_only
            && pending.site.progress.last_confirmed != "handler_reply"
            && let Some(app) = self.apps.get_mut(&pending.handler)
            && app.role == AppRole::Local
            && app.require_service_tokens
        {
            let token = pending.site.trace_id;
            if app
                .tx
                .try_send(ServerMessage::Event(Event::InspectCallback { token }))
                .is_ok()
            {
                if app.callback_probes.len() == CALLBACK_PROBE_HISTORY {
                    app.callback_probes.pop_front();
                }
                app.callback_probes.push_back(token);
            } else {
                log::warn!(target:"runtime.callback","boot={} trace_id={token} handler_session={} observation=probe_not_queued",self.boot,pending.handler);
            }
        }
        let non_ok = match &result {
            Err(_) => true,
            Ok(Reply::Response { return_code, .. }) => *return_code != return_code::OK,
            _ => false,
        };
        let mut updated_site;
        let site = if non_ok
            && pending.site.progress.last_confirmed == "handler_queue"
            && self.handler_wrote_ipc(pending.handler, pending.site.trace_id)
        {
            updated_site = pending.site.clone();
            updated_site.progress.last_confirmed = "handler_ipc_write_complete";
            &updated_site
        } else {
            &pending.site
        };
        self.deliver_result(pending.caller, pending.operation, result, Some(site), stage);
    }
    fn deliver_result(
        &self,
        app: u64,
        id: u64,
        result: Result<Reply, Error>,
        site: Option<&CallSite>,
        stage: &'static str,
    ) {
        self.deliver_result_with_permit(app, id, result, site, stage, None);
    }
    fn deliver_result_with_permit(
        &self,
        app: u64,
        id: u64,
        mut result: Result<Reply, Error>,
        site: Option<&CallSite>,
        mut stage: &'static str,
        mut snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) {
        loop {
            let reason = result.as_ref().err().and_then(Self::call_reason);
            let code = result.as_ref().err().map(|e| e.code.clone());
            let response = match &result {
                Ok(Reply::Response { return_code, .. }) => Some(*return_code),
                _ => None,
            };
            match self.try_send_with_permit(
                app,
                ServerMessage::Result { id, result },
                snapshot_permit.take(),
            ) {
                Ok(()) => {
                    if let Some(site) = site {
                        self.request_trace.local_result_enqueued(site.trace_id);
                    }
                    let counter = match (&code, response) {
                        (Some(ErrorCode::Timeout), _) => Some("timeout"),
                        (Some(ErrorCode::Cancelled), _) => Some("cancelled"),
                        (Some(_), _) => Some("operation_error"),
                        (None, Some(return_code::OK)) => Some("call_success"),
                        (None, Some(_)) => Some("call_error"),
                        _ => None,
                    };
                    if let Some(name) = counter {
                        self.count(name);
                    }
                    if code.is_some() || response.is_some_and(|rc| rc != return_code::OK) {
                        if let Some(site) = site {
                            let mut details = serde_json::json!({"app":app,"operation":id,"stage":stage,
                                "error":code,"reason":reason,"return_code":response,"call":site});
                            if reason == Some("no_handler")
                                && let Some(service) = &site.service
                            {
                                // A method may be registered by a session that doesn't provide this service.
                                details["registered_handler"] = self.registered_handler(service,site.method)
                                    .map_or(serde_json::Value::Null,|(handle,owner)|serde_json::json!({"handle":handle,"session":owner,"providing":self.provider(owner,service)}));
                            }
                            self.record_failure("call_failures", details);
                        } else {
                            log::warn!(target:"runtime.result","boot={} app={app} operation={id} stage={stage} error={code:?} return_code={response:?}",self.boot);
                        }
                    } else {
                        log::debug!(target:"runtime.result","app={app} operation={id} result queued");
                    }
                    return;
                }
                Err(error) if response.is_some() && error.code == ErrorCode::ResourceExhausted => {
                    stage = "response_queue";
                    result = Err(Self::err(error.code, "response queue byte/item budget"));
                }
                Err(error) => {
                    self.record_failure(
                        "undelivered_failures",
                        serde_json::json!({"app":app,"operation":id,
                        "stage":"result_delivery","error":error.code,"attempted_stage":stage,"result_error":code,"reason":reason,"return_code":response,"call":site}),
                    );
                    self.mark_session_failed(app);
                    return;
                }
            }
        }
    }
    /// Fixed-size history of failures only; callers supply bounded metadata, never an Error's free text.
    pub fn record_failure(&self, kind: &'static str, details: serde_json::Value) {
        self.count(kind);
        let event = serde_json::json!({"unix_millis":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis(),
            "boot":self.boot,"kind":kind,"details":details});
        log::warn!(target:"runtime.failure","{event}");
        let mut history = self.recent_failures.lock();
        if history.len() == 64 {
            history.pop_front();
        }
        history.push_back(event);
    }
    pub fn outbound_identity(&mut self, token: u64, origin: RequestOrigin) {
        if let Some(p) = self.calls.get_mut(&token) {
            p.site.outbound = Some(origin);
            p.site.progress.last_confirmed = "wire_id_assigned";
        }
    }
    pub fn outbound_dispatched(&mut self, token: u64, origin: RequestOrigin, written: bool) {
        if let Some(p) = self.calls.get_mut(&token) {
            p.site.outbound = Some(origin);
            p.site.progress.last_confirmed = if written {
                "transport_write_complete"
            } else {
                "wire_id_assigned"
            };
        }
    }
    pub fn outbound_written(&mut self, token: u64) {
        if let Some(p) = self.calls.get_mut(&token) {
            p.site.progress.last_confirmed = "transport_write_complete";
        }
    }
    fn try_send(&self, app: u64, message: ServerMessage) -> Result<(), Error> {
        self.try_send_with_permit(app, message, None)
    }
    fn try_send_with_permit(
        &self,
        app: u64,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<(), Error> {
        let application = self
            .apps
            .get(&app)
            .ok_or_else(|| Self::err(ErrorCode::Disconnected, "application unavailable"))?;
        match application.tx.try_send_detailed(message, snapshot_permit) {
            Ok(cleared) => {
                if cleared != 0 {
                    if cleared & QUEUE_REJECT_ITEMS != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_BYTES != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                        );
                    }
                    if cleared & QUEUE_REJECT_OVERSIZE != 0 {
                        application.rejections.record_recovered(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                        );
                    }
                }
                Ok(())
            }
            Err((reject, _)) => {
                self.count("session_queue_failure");
                match reject {
                    QueueReject::Closed => Err(Self::err(
                        ErrorCode::Disconnected,
                        "application receive queue closed",
                    )),
                    QueueReject::Items { limit } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::ItemsExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested=1",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::ItemsExhausted,
                            "application receive queue exhausted",
                        ))
                    }
                    QueueReject::Bytes {
                        used,
                        limit,
                        requested,
                    } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::BytesExhausted,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue used={used} limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::BytesExhausted,
                            "application receive queue exhausted",
                        ))
                    }
                    QueueReject::SingleItemTooLarge { limit, requested } => {
                        application.rejections.record_rejection(
                            ResourceKind::DaemonSessionQueue,
                            ResourceReason::SingleItemTooLarge,
                            format_args!(
                                "boot={} session={app} app={} stage=handler_queue limit={limit} requested={requested}",
                                self.boot, application.name
                            ),
                        );
                        Err(Self::err_resource(
                            ResourceReason::SingleItemTooLarge,
                            "application receive queue exhausted",
                        ))
                    }
                }
            }
        }
    }
    fn mark_session_failed(&self, app: u64) -> bool {
        if !self.apps.contains_key(&app) {
            return false;
        }
        let mut failed = self.failed.lock();
        if !failed.contains(&app) {
            failed.push(app);
            return true;
        }
        false
    }
    fn event(&self, app: u64, e: Event) {
        if let Event::Subscription { handle, state } = &e {
            log::info!(target:"runtime.subscription","boot={} app={app} handle={handle} state={state:?}",self.boot);
        }
        if let Some(a) = self.apps.get(&app)
            && let Err(err) = a.tx.try_send(ServerMessage::Event(e))
        {
            use tokio::sync::mpsc::error::TrySendError;
            let (cause, message) = match err {
                TrySendError::Full(m) => ("queue_full", m),
                TrySendError::Closed(m) => ("queue_closed", m),
            };
            self.count("session_queue_failure");
            if self.mark_session_failed(app)
                && let ServerMessage::Event(event) = *message
            {
                log::warn!(target:"runtime.delivery","boot={} app={app} action=disconnect reason={cause} {}",self.boot,file_diagnostics::event_identity(&event));
            }
        }
    }
    fn proxy_interest_current(&self, app: &App) -> bool {
        app.role != AppRole::RemoteProxy
            || app
                .remote_interest
                .as_ref()
                .is_some_and(|(service, period)| {
                    self.service_interests.get(service) == Some(period)
                })
    }
    fn provider(&self, owner: u64, s: &ServiceKey) -> bool {
        if !self.apps.get(&owner).is_some_and(|app| {
            self.proxy_interest_current(app)
                && app
                    .remote_interest
                    .as_ref()
                    .is_none_or(|(service, _)| service == s)
        }) {
            return false;
        }
        self.provide_index
            .get(&provide_index_key(owner, s))
            .is_some_and(|handles| {
                handles.iter().any(|h| {
                    self.resources.get(h).is_some_and(|r| {
                        r.owner == owner && matches!(&r.resource, Resource::Provide(k) if k == s)
                    })
                })
            })
    }
    fn provider_generation(&self, service: &ServiceKey) -> u64 {
        if self.live_services.contains(service) {
            self.service_epochs.get(service).copied().unwrap_or(0)
        } else {
            0
        }
    }
    fn access_service(&self, app: u64, handle: u64) -> Result<ServiceKey, Error> {
        let resource = self
            .resources
            .get(&handle)
            .ok_or_else(|| Self::err(ErrorCode::AlreadyReleased, "service token released"))?;
        if resource.owner != app {
            return Err(Self::err(ErrorCode::NotOwner, "service token owner"));
        }
        let token = self
            .access_tokens
            .get(&handle)
            .ok_or_else(|| Self::err(ErrorCode::InvalidMessage, "not a service token"))?;
        let Resource::Use(service) = &resource.resource else {
            unreachable!()
        };
        if token.invalidated || token.epoch != self.provider_generation(service) {
            return Err(Self::err(
                ErrorCode::StaleHandle,
                "service incarnation changed; find again",
            ));
        }
        if self.domain_effectively_offline(&service.domain) || !self.available(service) {
            return Err(Self::err(
                ErrorCode::Unavailable,
                "service temporarily unavailable",
            ));
        }
        Ok(service.clone())
    }
    fn scoped_subscription_available(&self, handle: u64) -> bool {
        self.access_children.get(&handle).is_none_or(|parent| {
            self.resources
                .get(&handle)
                .is_some_and(|owned| self.access_service(owned.owner, *parent).is_ok())
        })
    }
    fn method_mode(&self, app: u64, service: &ServiceKey, method: u16) -> Result<bool, Error> {
        let configured = |doc: &someipx_config::ConfigDocument| {
            doc.contracts()
                .find(|s| {
                    s.domain == service.domain
                        && s.service_id == service.service_id
                        && s.instance_id == service.instance_id
                        && s.major == service.major
                })
                .and_then(|s| s.methods.iter().find(|m| m.id == method))
                .map(|m| m.fire_and_forget)
        };
        self.apps
            .get(&app)
            .and_then(|app| app.config.as_ref())
            .and_then(configured)
            .or_else(|| {
                self.apps
                    .iter()
                    .filter(|(owner, _)| self.provider(**owner, service))
                    .filter_map(|(_, app)| app.config.as_ref())
                    .find_map(configured)
            })
            .ok_or_else(|| {
                Self::err(
                    ErrorCode::InvalidConfig,
                    "method requires an interface declaration",
                )
            })
    }
    fn end_access(&mut self, handle: u64, code: ErrorCode, message: &str) {
        let children: Vec<_> = self
            .access_children
            .iter()
            .filter_map(|(child, parent)| (*parent == handle).then_some(*child))
            .collect();
        for child in children {
            self.access_children.remove(&child);
            self.network_active.remove(&child);
            self.subscription_states.remove(&child);
            self.local_subscription_periods.remove(&child);
            if let Some(owned) = self.remove_resource(child, "token_ended") {
                self.event(
                    owned.owner,
                    Event::Subscription {
                        handle: child,
                        state: SubscriptionState::Closed,
                    },
                );
            }
        }
        // Only match grants bound to this daemon boot's current token resource.
        let token_ref = self.resources.get(&handle).and_then(|owned| {
            self.apps.get(&owned.owner).map(|app| ControlResourceRef {
                session: app.session,
                handle,
            })
        });
        if let Some(token_ref) = token_ref {
            self.revoke_grants_matching(|g| g.token_resource == token_ref, message);
        }
        let pending: Vec<_> = self
            .calls
            .iter()
            .filter_map(|(token, p)| (p.access == Some(handle)).then_some(*token))
            .collect();
        for token in pending {
            if let Some(p) = self.remove_call(token) {
                self.finish_call(&p, Err(Self::err(code.clone(), message)), "lifecycle");
            }
        }
    }
    fn invalidate_changed_access(&mut self) {
        self.refresh_local_offers();
        self.provider_epochs.retain(|(owner, service), _| {
            self.resources.values().any(|registered| {
                registered.owner == *owner
                    && matches!(&registered.resource, Resource::Provide(key) if key == service)
            })
        });
        self.publication_lifetimes.retain(|handle, lifetime| {
            let live = self.resources.get(handle).is_some_and(|resource| {
                matches!(
                    resource.resource,
                    Resource::Event(..) | Resource::Field { .. }
                )
            }) || self.provider_epochs.values().any(|epoch| epoch == handle)
                || self.local_offers.values().any(|epoch| epoch == handle);
            if !live {
                lifetime.send_replace(false);
            }
            live
        });
        self.network_publications
            .lock()
            .retain(|publication| self.publication_current(publication));
        self.suspended_services.retain(|service| {
            self.resources
                .values()
                .any(|owned| matches!(&owned.resource,Resource::Use(key) if key==service))
        });
        let current: std::collections::HashSet<_> = self
            .resources
            .values()
            .filter_map(|owned| match &owned.resource {
                Resource::Provide(service) => Some(service.clone()),
                _ => None,
            })
            .collect();
        for service in &current {
            if !self.live_services.contains(service) {
                let epoch = self.id();
                self.service_epochs.insert(service.clone(), epoch);
            }
            if !self.domain_effectively_offline(&service.domain) {
                self.suspended_services.remove(service);
            }
        }
        self.live_services.retain(|service| {
            current.contains(service) || self.suspended_services.contains(service)
        });
        self.live_services.extend(current);
        let stale: Vec<_> = self
            .access_tokens
            .iter()
            .filter_map(|(handle, token)| {
                let resource = self.resources.get(handle)?;
                let Resource::Use(service) = &resource.resource else {
                    return None;
                };
                (!token.invalidated && token.epoch != self.provider_generation(service))
                    .then_some(*handle)
            })
            .collect();
        for handle in stale {
            self.access_tokens.get_mut(&handle).unwrap().invalidated = true;
            self.end_access(
                handle,
                ErrorCode::Unavailable,
                "service incarnation changed",
            );
        }
        self.service_epochs.retain(|service, _| {
            self.live_services.contains(service)
                || self
                    .resources
                    .values()
                    .any(|owned| matches!(&owned.resource,Resource::Use(key) if key==service))
        });
        self.refresh_service_interests();
    }
    fn declared_events(&self, owner: u64, service: &ServiceKey) -> bool {
        self.apps
            .get(&owner)
            .and_then(|app| app.config.as_ref())
            .is_some_and(|doc| {
                doc.services.iter().any(|s| {
                    s.domain == service.domain
                        && s.service_id == service.service_id
                        && s.instance_id == service.instance_id
                        && s.major == service.major
                        && s.events.iter().any(|event| {
                            !s.fields
                                .iter()
                                .any(|field| field.notifier == Some(event.id))
                        })
                })
            })
    }
    // A local service is offered as a whole. Remote proxies may provide an
    // independent client route, but never supply missing local capabilities.
    fn local_capabilities_complete(&self, service: &ServiceKey) -> bool {
        let owners: std::collections::HashSet<_> = self
            .resources
            .values()
            .filter_map(|r| {
                (matches!(&r.resource, Resource::Provide(k) if k==service)
                    && self
                        .apps
                        .get(&r.owner)
                        .is_some_and(|app| app.role == AppRole::Local))
                .then_some(r.owner)
            })
            .collect();
        let declarations: Vec<_> = owners
            .iter()
            .filter_map(|owner| self.apps.get(owner))
            .filter_map(|app| app.config.as_ref())
            .flat_map(|doc| &doc.services)
            .filter(|s| {
                s.domain == service.domain
                    && s.service_id == service.service_id
                    && s.instance_id == service.instance_id
                    && s.major == service.major
            })
            .collect();
        if declarations.is_empty() {
            return true;
        }
        let mut methods = std::collections::HashSet::new();
        let mut fields = std::collections::HashSet::new();
        for r in self
            .resources
            .values()
            .filter(|r| owners.contains(&r.owner))
        {
            match &r.resource {
                Resource::Method(k, method) if k == service => {
                    methods.insert(*method);
                }
                Resource::Field {
                    service: k,
                    getter,
                    setter,
                    notifier,
                    value,
                    ..
                } if k == service => {
                    if value.is_some() {
                        methods.extend(getter);
                    }
                    methods.extend(setter);
                    if (getter.is_none() && notifier.is_none()) || value.is_some() {
                        fields.insert((*getter, *setter, *notifier));
                    }
                }
                _ => {}
            }
        }
        declarations.iter().all(|config| {
            config.methods.iter().all(|m| methods.contains(&m.id))
                && config
                    .fields
                    .iter()
                    .all(|f| fields.contains(&(f.getter, f.setter, f.notifier)))
        })
    }
    fn capable(&self, owner: u64, s: &ServiceKey) -> bool {
        let remote_events = self.apps.get(&owner).is_some_and(|app| {
            app.role == AppRole::RemoteProxy
                && app.config.as_ref().is_some_and(|doc| {
                    doc.services.iter().any(|config| {
                        config.domain == s.domain
                            && config.service_id == s.service_id
                            && config.instance_id == s.instance_id
                            && config.major == s.major
                            && !config.events.is_empty()
                    })
                })
        });
        remote_events
            || self.declared_events(owner, s)
            || self.resources.values().any(|r| {
                r.owner == owner
                    && match &r.resource {
                        Resource::Method(k, _) | Resource::Event(k, _) => k == s,
                        Resource::Field {
                            service: k,
                            getter,
                            notifier,
                            value,
                            ..
                        } => {
                            k == s && ((getter.is_none() && notifier.is_none()) || value.is_some())
                        }
                        _ => false,
                    }
            })
    }
    fn available(&self, s: &ServiceKey) -> bool {
        self.local_available(s) || self.remote_available(s)
    }
    fn remote_available(&self, s: &ServiceKey) -> bool {
        self.discovery.get(s) != Some(&false)
            && self.resources.values().any(|r| {
                matches!(&r.resource, Resource::Provide(k) if k == s)
                    && self
                        .apps
                        .get(&r.owner)
                        .is_some_and(|app| app.role == AppRole::RemoteProxy)
                    && self.provider(r.owner, s)
                    && self.capable(r.owner, s)
            })
    }
    fn owns_event(&self, s: &ServiceKey, e: u16) -> bool {
        self.resources.values().any(|r| match &r.resource {
            Resource::Event(k, id) => k == s && *id == e,
            Resource::Field {
                service, notifier, ..
            } => service == s && *notifier == Some(e),
            _ => false,
        })
    }
    fn alloc(&mut self, owner: u64, resource: Resource) -> Result<Reply, Error> {
        let charged_bytes = resource_metadata_bytes(&resource);
        if charged_bytes > REGISTRY_MEMORY_BYTES.saturating_sub(self.registry_bytes) {
            let app_name = self.apps.get(&owner).map(|a| a.name.as_str()).unwrap_or("");
            let reason = if charged_bytes > REGISTRY_MEMORY_BYTES {
                ResourceReason::SingleItemTooLarge
            } else {
                ResourceReason::BytesExhausted
            };
            self.rejections.record_rejection(
                ResourceKind::DaemonRegistry,
                reason,
                format_args!(
                    "boot={} session={owner} app={app_name} stage=registry_alloc used={} limit={REGISTRY_MEMORY_BYTES} requested={charged_bytes}",
                    self.boot, self.registry_bytes
                ),
            );
            return Err(Self::err_resource(reason, "registry memory byte budget"));
        }
        if self.rejections.has_active() {
            self.rejections.record_recovered(
                ResourceKind::DaemonRegistry,
                ResourceReason::SingleItemTooLarge,
            );
        }
        let h = self.id();
        if let Resource::Provide(service) = &resource {
            // Multiple outstanding Provide references are one continuous
            // providing period. Only the first reference starts a new epoch.
            self.provider_epochs
                .entry((owner, service.clone()))
                .or_insert(h);
        }
        if matches!(
            resource,
            Resource::Event(..) | Resource::Field { .. } | Resource::Provide(..)
        ) {
            self.publication_lifetimes
                .insert(h, tokio::sync::watch::channel(true).0);
        }
        let affects_offer = matches!(
            resource,
            Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        );
        let affects_interest = matches!(resource, Resource::Use(..) | Resource::Subscribe(..));
        // A second local owner makes the service collaborative, even before
        // that application publishes its own offer.
        if affects_offer
            && !self.direct.grants.is_empty()
            && self
                .apps
                .get(&owner)
                .is_some_and(|a| a.role == AppRole::Local)
            && let Resource::Provide(s)
            | Resource::Method(s, _)
            | Resource::Event(s, _)
            | Resource::Field { service: s, .. } = &resource
        {
            self.revoke_grants_matching(
                |g| g.service == *s && g.provider != owner,
                "additional local provider",
            );
        }
        resource.log_change(self.boot, owner, h, "registered");
        self.index_resource(h, owner, &resource);
        self.resources.insert(
            h,
            Owned {
                owner,
                charged_bytes,
                resource,
            },
        );
        self.registry_bytes = self.registry_bytes.saturating_add(charged_bytes);
        if affects_offer {
            self.refresh_local_offers();
        }
        if affects_interest {
            self.refresh_service_interests();
        }
        Ok(Reply::Handle { handle: h })
    }
    fn remove_resource(&mut self, handle: u64, cause: &str) -> Option<Owned> {
        let owned = self.resources.remove(&handle)?;
        self.registry_bytes = self.registry_bytes.saturating_sub(owned.charged_bytes);
        if self.rejections.has_active() {
            self.rejections
                .record_recovered(ResourceKind::DaemonRegistry, ResourceReason::BytesExhausted);
        }
        self.unindex_resource(handle, owned.owner, &owned.resource);
        if matches!(
            owned.resource,
            Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        ) {
            self.refresh_local_offers();
        }
        if matches!(
            owned.resource,
            Resource::Use(..)
                | Resource::Subscribe(..)
                | Resource::Provide(..)
                | Resource::Method(..)
                | Resource::Event(..)
                | Resource::Field { .. }
        ) {
            self.refresh_service_interests();
        }
        owned
            .resource
            .log_change(self.boot, owned.owner, handle, cause);
        Some(owned)
    }
    pub fn attach(&mut self, name: String, tx: RuntimeSender) -> Result<Session, Error> {
        self.attach_session(name, tx, AppRole::Local, None)
    }
    /// Attach an inbound network adapter session under its own bounded quota
    /// (`MAX_NETWORK_SESSIONS`), keeping local application admission (`MAX_SESSIONS`) exclusive.
    pub fn attach_network(&mut self, name: String, tx: RuntimeSender) -> Result<Session, Error> {
        self.attach_session(name, tx, AppRole::NetworkIngress, None)
    }
    fn attach_session(
        &mut self,
        name: String,
        tx: RuntimeSender,
        role: AppRole,
        config: Option<someipx_config::ConfigDocument>,
    ) -> Result<Session, Error> {
        if self.stopping {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        // The IPC application limit does not apply to daemon-generated proxy
        // labels, which include the complete (already validated) service key.
        if name.is_empty() || role == AppRole::Local && name.len() > 128 {
            return Err(Self::err(ErrorCode::InvalidConfig, "application name"));
        }
        if role == AppRole::NetworkIngress {
            if self.network_sessions >= MAX_NETWORK_SESSIONS {
                self.rejections.record_rejection(
                    ResourceKind::DaemonSessions,
                    ResourceReason::ItemsExhausted,
                    format_args!(
                        "boot={} app={name} stage=network_session_attach used={} limit={MAX_NETWORK_SESSIONS} requested=1",
                        self.boot, self.network_sessions
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "network session quota",
                ));
            }
        } else {
            let application_sessions = self.apps.len().saturating_sub(self.network_sessions);
            if application_sessions >= MAX_SESSIONS {
                self.rejections.record_rejection(
                    ResourceKind::DaemonSessions,
                    ResourceReason::ItemsExhausted,
                    format_args!(
                        "boot={} app={name} stage=session_attach used={application_sessions} limit={MAX_SESSIONS} requested=1",
                        self.boot
                    ),
                );
                return Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "application quota",
                ));
            }
        }
        if self.rejections.has_active() {
            self.rejections
                .record_recovered(ResourceKind::DaemonSessions, ResourceReason::ItemsExhausted);
        }
        if self.apps.values().any(|a| a.name == name && a.role == role) {
            return Err(Self::err(
                ErrorCode::Conflict,
                "application name already active",
            ));
        }
        let mut e2e_client_ids = std::collections::BTreeMap::new();
        if role == AppRole::Local
            && let Some(doc) = &config
        {
            let domains: std::collections::BTreeSet<_> = doc
                .remote_services
                .iter()
                .filter(|r| {
                    r.contract.methods.iter().any(|m| {
                        r.contract
                            .member_e2e(m.id)
                            .is_some_and(|c| !c.protection.profile.method())
                    }) || r.contract.fields.iter().any(|f| {
                        [f.getter, f.setter].into_iter().flatten().any(|id| {
                            r.contract
                                .member_e2e(id)
                                .is_some_and(|c| !c.protection.profile.method())
                        })
                    })
                })
                .map(|r| r.contract.domain.as_str())
                .collect();
            for domain_name in domains {
                let domain = doc
                    .domains
                    .iter()
                    .find(|d| d.name == domain_name)
                    .ok_or_else(|| {
                        Self::err(
                            ErrorCode::InvalidConfig,
                            "remote service references unknown domain",
                        )
                    })?;
                let uses_datagram = doc
                    .remote_services
                    .iter()
                    .filter(|r| r.contract.domain == domain_name)
                    .any(|r| {
                        r.contract.methods.iter().any(|m| {
                            matches!(
                                m.transport,
                                someipx_config::Transport::Udp | someipx_config::Transport::Dtls
                            ) && r
                                .contract
                                .member_e2e(m.id)
                                .is_some_and(|c| !c.protection.profile.method())
                        })
                    });
                let quarantine = uses_datagram.then(|| {
                    DATAGRAM_CLIENT_ID_QUARANTINE
                        .max(Duration::from_millis(domain.tp_reassembly_timeout_ms))
                });
                let lease =
                    allocate_client_id(domain.client_id_prefix, quarantine).map_err(|_| {
                        Self::err_resource(
                            ResourceReason::IdSpaceExhausted,
                            "E2E Client ID prefix exhausted",
                        )
                    })?;
                e2e_client_ids.insert(domain_name.to_string(), lease);
            }
        }
        let local_client_id = if role == AppRole::NetworkIngress {
            0
        } else {
            let mut candidate = self.next_local_client_id;
            let mut tries = 0usize;
            loop {
                if candidate == 0 {
                    candidate = 1;
                }
                if !self.apps.values().any(|a| a.local_client_id == candidate) {
                    self.next_local_client_id = candidate.wrapping_add(1);
                    if self.next_local_client_id == 0 {
                        self.next_local_client_id = 1;
                    }
                    break candidate;
                }
                candidate = candidate.wrapping_add(1);
                tries += 1;
                if tries >= usize::from(u16::MAX) {
                    return Err(Self::err_resource(
                        ResourceReason::IdSpaceExhausted,
                        "local Client ID space exhausted",
                    ));
                }
            }
        };
        let id = self.id();
        let session = Session {
            boot: self.boot,
            id,
            generation: id,
        };
        if role == AppRole::NetworkIngress {
            self.network_sessions += 1;
        }
        self.apps.insert(
            id,
            App {
                role,
                remote_interest: None,
                retained_payloads: ByteBudget::new(SESSION_QUEUE_BYTES),
                session,
                local_client_id,
                e2e_client_ids,
                name,
                tx,
                last_ipc_written_token: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
                require_service_tokens: false,
                peer_identity: None,
                callback_probes: Default::default(),
                seen: Default::default(),
                cancelled: Default::default(),
                config,
                rejections: RejectionTracker::new(),
            },
        );
        log::info!(
            target:"runtime.session","application attached session={} applications={} name={:?} role={role:?} boot={}",
            session.id,
            self.apps.len(),self.apps[&id].name,self.boot
        );
        Ok(session)
    }
    fn notify_service(&mut self, s: &ServiceKey) {
        let up = self.available(s) && !self.domain_effectively_offline(&s.domain);
        log::info!(
            "service state service={} instance={} major={} available={up} transport_ready={} domain={:?} boot={}",
            s.service_id,
            s.instance_id,
            s.major,
            self.ready(s),
            s.domain,
            self.boot
        );
        for a in self.apps.keys() {
            self.event(
                *a,
                Event::Service {
                    service: s.clone(),
                    minor: self.service_minor(s),
                    discovered: up,
                    transport_ready: self.ready(s),
                },
            );
        }
        let local = self.local_available(s);
        let subscriptions: Vec<_> = self
            .resources
            .iter()
            .filter_map(|(handle, owned)| {
                matches!(&owned.resource, Resource::Subscribe(key, _) if key == s)
                    .then_some((*handle, owned.owner))
            })
            .collect();
        for (handle, owner) in subscriptions {
            // A proxy's Provide is service/method availability, not an ACK for
            // every eventgroup. Preserve the independently tracked network
            // state; a real loss of discovery resets it before this projection.
            let state = if local {
                SubscriptionState::Active
            } else {
                self.subscription_states
                    .get(&handle)
                    .copied()
                    .filter(|state| {
                        *state != SubscriptionState::Active
                            || self
                                .network_active
                                .get(&handle)
                                .is_some_and(|events| !events.is_empty())
                    })
                    .unwrap_or(SubscriptionState::WaitingService)
            };
            if self.subscription_states.insert(handle, state) != Some(state) {
                self.event(owner, Event::Subscription { handle, state });
            }
            if local {
                self.deliver_local_initial(handle);
            }
        }
    }
    fn deliver_local_initial(&mut self, handle: u64) {
        let Some(Owned {
            owner,
            resource: Resource::Subscribe(service, events),
            ..
        }) = self.resources.get(&handle)
        else {
            return;
        };
        if !self.local_available(service) || !self.scoped_subscription_available(handle) {
            return;
        }
        let Some(period) = self.local_offers.get(service).copied() else {
            return;
        };
        if self.local_subscription_periods.get(&handle) == Some(&period) {
            return;
        }
        let (owner, service, events) = (*owner, service.clone(), events.clone());
        self.local_subscription_periods.insert(handle, period);
        // PRS_SOMEIP_00909: a waiting local consumer receives the current
        // Field value when it becomes subscribed, not only when it was created.
        for resource in self.resources.values() {
            if let Resource::Field {
                service: key,
                notifier: Some(event),
                value: Some(value),
                value_wire_prefix,
                ..
            } = &resource.resource
                && key == &service
                && events.contains(event)
                && self.provider(resource.owner, key)
                && self
                    .apps
                    .get(&resource.owner)
                    .is_some_and(|app| app.role == AppRole::Local)
            {
                self.event(
                    owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&handle).then_some(handle),
                        service: service.clone(),
                        event: *event,
                        wire_prefix: *value_wire_prefix,
                        payload: value.clone(),
                    },
                );
            }
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn publish(
        &self,
        publisher: u64,
        s: &ServiceKey,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: Payload,
        deliver_local: bool,
        delivered: &[u64],
    ) {
        // A delayed Setter may still complete while another cooperative
        // capability is absent. Preserve its actual value/result, but do not
        // publish on the withdrawn local subscription relationship.
        if !self.local_available(s) {
            return;
        }
        {
            let mut q = self.network_publications.lock();
            if !q.push(NetworkPublication {
                service: s.clone(),
                event,
                wire_prefix,
                payload: payload.clone(),
                validity: self.publication_validity(publisher, s),
            }) {
                log::warn!(target:"runtime.delivery","boot={} stage=publication_queue service={s:?} event={event} handle={publisher} queued_items={} queued_bytes={} reason=capacity",self.boot,q.items,q.bytes);
                for id in self.apps.keys() {
                    self.event(*id, Event::Gap { dropped: 1 });
                }
            } else if let Some(wake) = self
                .publication_wakeups
                .get(&s.domain)
                .and_then(std::sync::Weak::upgrade)
            {
                wake.notify_one();
            }
        }
        // A first value may just have made the service ready. In that case
        // local activation supplies its one initial after Active, while this
        // explicit update still retains its requested network publication.
        if !deliver_local {
            return;
        }
        let Some(handles) = self.subscribers_index.get(&member_index_key(s, event)) else {
            return;
        };
        if handles.len() == 1 {
            let h = handles[0];
            if delivered.contains(&h) {
                return;
            }
            if let Some(r) = self.resources.get(&h)
                && matches!(&r.resource, Resource::Subscribe(k, _) if k == s)
                && self.scoped_subscription_available(h)
            {
                self.event(
                    r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service: s.clone(),
                        event,
                        wire_prefix,
                        payload,
                    },
                );
            }
            return;
        }
        let delivered_set = (handles.len() > 8 && delivered.len() > 8).then(|| {
            delivered
                .iter()
                .copied()
                .collect::<std::collections::HashSet<_>>()
        });
        let already_delivered = |h: u64| {
            delivered_set
                .as_ref()
                .map_or_else(|| delivered.contains(&h), |set| set.contains(&h))
        };
        let mut seen = std::collections::HashSet::with_capacity(handles.len());
        for &h in handles {
            if already_delivered(h) {
                continue;
            }
            let Some(r) = self.resources.get(&h) else {
                continue;
            };
            if matches!(&r.resource, Resource::Subscribe(k, _) if k == s)
                && self.scoped_subscription_available(h)
                && seen.insert((r.owner, self.access_children.contains_key(&h).then_some(h)))
            {
                self.event(
                    r.owner,
                    Event::Notification {
                        subscription: self.access_children.contains_key(&h).then_some(h),
                        service: s.clone(),
                        event,
                        wire_prefix,
                        payload: payload.clone(),
                    },
                );
            }
        }
    }
    fn registered_handler(&self, s: &ServiceKey, m: u16) -> Option<(u64, u64)> {
        let handles = self.method_index.get(&member_index_key(s, m))?;
        handles.iter().find_map(|&handle| {
            let r = self.resources.get(&handle)?;
            let matches = match &r.resource {
                Resource::Method(k, id) => k == s && *id == m,
                Resource::Field {
                    service,
                    getter,
                    setter,
                    ..
                } => service == s && (*getter == Some(m) || *setter == Some(m)),
                _ => false,
            };
            matches.then_some((handle, r.owner))
        })
    }
    pub fn disconnect(&mut self, app: u64) {
        self.disconnect_with_reason(app, TerminationReason::GracefulShutdown);
    }
    pub fn disconnect_with_reason(&mut self, app: u64, reason: TerminationReason) {
        self.handle_direct_disconnect(app, reason);
        let removed_app = self.apps.remove(&app);
        if removed_app
            .as_ref()
            .is_some_and(|a| a.role == AppRole::NetworkIngress)
        {
            self.network_sessions = self.network_sessions.saturating_sub(1);
        }
        let written_token = removed_app.as_ref().map_or(0, |a| {
            a.last_ipc_written_token
                .load(std::sync::atomic::Ordering::Acquire)
        });
        if let Some(a) = &removed_app {
            log::info!(target:"runtime.session","application disconnected session={app} name={:?} boot={}",a.name,self.boot);
        }
        let mut removed_handles = Vec::new();
        let mut affected = Vec::new();
        for (&handle, r) in &self.resources {
            if r.owner == app {
                removed_handles.push(handle);
                if let Resource::Provide(s) = &r.resource {
                    affected.push(s.clone());
                }
            }
        }
        let had_registry_release = !removed_handles.is_empty();
        for handle in removed_handles {
            if let Some(r) = self.resources.remove(&handle) {
                self.registry_bytes = self.registry_bytes.saturating_sub(r.charged_bytes);
                self.unindex_resource(handle, app, &r.resource);
                r.resource
                    .log_change(self.boot, app, handle, "session_ended");
            }
        }
        if had_registry_release && self.rejections.has_active() {
            self.rejections
                .record_recovered(ResourceKind::DaemonRegistry, ResourceReason::BytesExhausted);
        }
        self.access_tokens
            .retain(|handle, _| self.resources.contains_key(handle));
        self.access_children.retain(|handle, parent| {
            self.resources.contains_key(handle) && self.access_tokens.contains_key(parent)
        });
        self.invalidate_changed_access();
        self.network_active
            .retain(|h, _| self.resources.contains_key(h));
        self.subscription_states
            .retain(|h, _| self.resources.contains_key(h));
        self.local_subscription_periods
            .retain(|h, _| self.resources.contains_key(h));
        let ids: Vec<_> = self
            .calls
            .iter()
            .filter(|(_, p)| p.caller == app || p.handler == app)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(mut p) = self.remove_call(id) {
                if p.caller == app {
                    if p.site.progress.last_confirmed == "handler_queue"
                        && self.handler_wrote_ipc(p.handler, p.site.trace_id)
                    {
                        p.site.progress.last_confirmed = "handler_ipc_write_complete";
                    }
                    self.record_failure("abandoned_calls",serde_json::json!({
                        "app":app,"operation":p.operation,"stage":"lifecycle","reason":"caller_disconnected","call":p.site
                    }));
                    continue;
                }
                if p.handler == app
                    && p.site.progress.last_confirmed == "handler_queue"
                    && written_token >= p.site.trace_id
                {
                    p.site.progress.last_confirmed = "handler_ipc_write_complete";
                }
                self.finish_call(
                    &p,
                    Err(Self::err(
                        ErrorCode::Disconnected,
                        "handler disconnected; execution may have occurred",
                    )),
                    "lifecycle",
                );
            }
        }
        for s in affected {
            self.notify_service(&s);
        }
        self.refresh_service_interests();
        self.notify_control();
    }
    pub fn expire(&mut self) {
        self.expire_at(Instant::now());
    }
    #[cfg(test)]
    fn set_call_deadline(&mut self, token: u64, deadline: Instant) {
        if let Some(p) = self.calls.get_mut(&token) {
            p.deadline = deadline;
            self.call_deadlines
                .push(std::cmp::Reverse((deadline, token)));
        }
    }
    fn expire_at(&mut self, now: Instant) {
        let failed = {
            let mut guard = self.failed.lock();
            if guard.is_empty() {
                Vec::new()
            } else {
                std::mem::take(&mut *guard)
            }
        };
        let had_failed = !failed.is_empty();
        for app in failed {
            self.disconnect_with_reason(app, TerminationReason::ControlDisconnect);
        }

        let mut had_expired = false;
        while let Some(&std::cmp::Reverse((deadline, id))) = self.call_deadlines.peek() {
            if deadline > now {
                break;
            }
            self.call_deadlines.pop();
            if !self.calls.get(&id).is_some_and(|p| p.deadline <= now) {
                continue;
            }
            let Some(p) = self.remove_call(id) else {
                continue;
            };
            had_expired = true;
            self.finish_call(
                &p,
                Err(Self::err(
                    ErrorCode::Timeout,
                    "deadline elapsed; execution may have occurred",
                )),
                if p.send_only {
                    "await_local_send"
                } else {
                    "await_reply"
                },
            );
        }
        self.expire_direct_attach_fds(now);
        if had_failed || had_expired || self.uncovered_remote_interests {
            self.refresh_service_interests();
        }
    }
    /// Trusted network adapter entry point. Origin is never accepted from IPC payloads.
    pub fn handle_inbound(
        &mut self,
        app: u64,
        req: Request,
        origin: RequestOrigin,
        received: Option<u64>,
    ) -> Option<u64> {
        let mut context = self.operation_context(app, &req.command, Some(origin));
        let sample = match &req.command {
            Command::Call {
                service,
                method,
                fire_and_forget: false,
                ..
            } => self.request_trace.begin(
                service.service_id,
                *method,
                context.request.trace_id,
                received,
            ),
            _ => None,
        };
        context.sampled = sample.is_some();
        self.handle_admitted(app, req, None, context);
        sample
    }
    /// Validate, authorize, acquire a shared snapshot permit, and capture
    /// snapshot data under the runtime lock so JSON building can run unlocked.
    pub fn prepare_session_snapshot(
        &mut self,
        app: u64,
        req: Request,
    ) -> Option<(u64, SnapshotData, tokio::sync::OwnedSemaphorePermit)> {
        let context = self.operation_context(app, &req.command, None);
        let valid = self
            .apps
            .get(&app)
            .is_some_and(|a| req.session == Some(a.session) && a.seen.accepts(req.id));
        if !valid {
            self.deliver_result(
                app,
                req.id,
                Err(Self::err(
                    ErrorCode::StaleHandle,
                    "stale session or operation sequence",
                )),
                None,
                "admission",
            );
            return None;
        }
        let a = self.apps.get_mut(&app).unwrap();
        a.seen.record(req.id);
        if !a.cancelled.is_empty() {
            let floor = a.seen.highest_id().saturating_sub(OPERATION_REORDER_WINDOW);
            while a
                .cancelled
                .first_key_value()
                .is_some_and(|(id, _)| *id <= floor)
            {
                a.cancelled.pop_first();
            }
        }
        if let Some(application) = self.apps.get(&app)
            && application.rejections.has_active()
        {
            application.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }
        if let Err(error) = self.authorize(app, req.id, &req.command, &context) {
            self.deliver_result(app, req.id, Err(error), None, "dispatch");
            return None;
        }
        let Some(permit) = self.try_acquire_app_snapshot_permit() else {
            self.deliver_result(
                app,
                req.id,
                Err(Self::err_resource(
                    ResourceReason::ItemsExhausted,
                    "status busy",
                )),
                None,
                "dispatch",
            );
            return None;
        };
        Some((req.id, self.capture_snapshot(), permit))
    }
    /// Enqueue a snapshot result built outside the runtime lock while keeping
    /// the concurrency permit attached until the IPC control writer finishes.
    pub fn complete_session_snapshot(
        &self,
        app: u64,
        id: u64,
        value: serde_json::Value,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        self.deliver_result_with_permit(
            app,
            id,
            Ok(Reply::Snapshot { value }),
            None,
            "dispatch",
            Some(permit),
        );
    }
    pub fn handle(&mut self, app: u64, req: Request) {
        if matches!(req.command, Command::Snapshot) {
            if let Some((id, data, permit)) = self.prepare_session_snapshot(app, req) {
                self.complete_session_snapshot(app, id, data.into_value(), permit);
            }
            return;
        }
        let mut context = self.operation_context(app, &req.command, None);
        context.local_received = self.request_trace.received();
        self.handle_admitted(app, req, None, context);
    }
    pub fn reject_request(&mut self, app: u64, req: Request, reason: Error) {
        let context = self.operation_context(app, &req.command, None);
        self.handle_admitted(app, req, Some(reason), context);
    }
    fn call_site(
        &self,
        app: u64,
        command: &Command,
        context: &OperationContext,
    ) -> Option<CallSite> {
        let (key, method, handle) = match command {
            Command::Call {
                service, method, ..
            } => (Some(service), *method, None),
            Command::CallWithToken { handle, method, .. } => {
                let service = self
                    .resources
                    .get(handle)
                    .filter(|r| r.owner == app)
                    .and_then(|r| {
                        if let Resource::Use(s) = &r.resource {
                            Some(s)
                        } else {
                            None
                        }
                    });
                (service, *method, Some(*handle))
            }
            _ => return None,
        };
        let service = key.map(|key| ServiceKey {
            domain: key.domain.chars().take(128).collect(),
            service_id: key.service_id,
            instance_id: key.instance_id,
            major: key.major,
        });
        Some(CallSite {
            progress: context.dispatch.get(),
            service,
            method,
            handle,
            trace_id: context.request.trace_id,
            origin: context.request.origin.clone(),
            outbound: None,
        })
    }
    fn handle_admitted(
        &mut self,
        app: u64,
        req: Request,
        rejection: Option<Error>,
        context: OperationContext,
    ) {
        let (target, operation) = match &req.command {
            Command::Call { .. } | Command::CallWithToken { .. } => ("runtime.call", "call"),
            Command::Reply { .. } => ("runtime.call", "reply"),
            Command::Cancel { .. } => ("runtime.call", "cancel"),
            Command::Subscribe { .. } | Command::SubscribeWithToken { .. } => {
                ("runtime.subscribe", "subscribe")
            }
            Command::PublishRemaining { .. } | Command::Publish { .. } => {
                ("runtime.event", "publish")
            }
            Command::UpdateField { .. } => ("runtime.field", "update"),
            Command::Attach { .. } | Command::BindData { .. } => ("runtime.config", "attach"),
            Command::Close => ("runtime.config", "close"),
            Command::Provide { .. } => ("runtime.service", "provide"),
            Command::Use { .. } | Command::AcquireService { .. } => ("runtime.service", "use"),
            Command::CallbackObservation { .. } => ("runtime.callback", "observation"),
            Command::RequireServiceTokens => ("runtime.session", "require_tokens"),
            Command::Find { .. } => ("runtime.service", "find"),
            Command::Release { .. } => ("runtime.service", "release"),
            Command::RegisterMethod { .. } => ("runtime.config", "register_method"),
            Command::RegisterEvent { .. } => ("runtime.config", "register_event"),
            Command::RegisterField { .. } => ("runtime.config", "register_field"),
            Command::DirectAttachAck { .. } => ("runtime.direct", "direct_attach_ack"),
            Command::DirectDetach { .. } => ("runtime.direct", "direct_detach"),
            Command::Snapshot | Command::TraceRequests { .. } => ("runtime.diagnostics", "observe"),
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. } => ("runtime.admin", "admin"),
        };
        log::debug!(target: target, "app={app} operation={} kind={operation} received", req.id);
        let is_call = matches!(
            req.command,
            Command::Call { .. } | Command::CallWithToken { .. }
        );
        let action = file_diagnostics::CommandIdentity::of(&req.command);
        let valid = self
            .apps
            .get(&app)
            .is_some_and(|a| req.session == Some(a.session) && a.seen.accepts(req.id));
        if !valid {
            let site = self.call_site(app, &req.command, &context);
            self.deliver_result(
                app,
                req.id,
                Err(Self::err(
                    ErrorCode::StaleHandle,
                    "stale session or operation sequence",
                )),
                site.as_ref(),
                "admission",
            );
            return;
        }
        let a = self.apps.get_mut(&app).unwrap();
        a.seen.record(req.id);
        if !a.cancelled.is_empty() {
            let floor = a.seen.highest_id().saturating_sub(OPERATION_REORDER_WINDOW);
            while a
                .cancelled
                .first_key_value()
                .is_some_and(|(id, _)| *id <= floor)
            {
                a.cancelled.pop_first();
            }
            if is_call && let Some(deadline_elapsed) = a.cancelled.remove(&req.id) {
                let site = self.call_site(app, &req.command, &context);
                self.deliver_result(
                    app,
                    req.id,
                    Err(if deadline_elapsed {
                        Self::err(ErrorCode::Timeout, "SDK deadline elapsed before dispatch")
                    } else {
                        Self::err(ErrorCode::Cancelled, "cancelled before dispatch")
                    }),
                    site.as_ref(),
                    "admission",
                );
                return;
            }
        }
        if let Some(reason) = rejection {
            let site = self.call_site(app, &req.command, &context);
            if reason.code == ErrorCode::ResourceExhausted
                && let Some(application) = self.apps.get(&app)
            {
                application.rejections.record_rejection(
                    ResourceKind::DaemonIpcReceive,
                    ResourceReason::BytesExhausted,
                    format_args!(
                        "boot={} session={app} operation={} app={} stage=ipc_receive limit={IPC_QUEUE_BYTES}",
                        self.boot, req.id, application.name
                    ),
                );
            }
            if let Command::Reply { token, .. } = &req.command
                && self
                    .calls
                    .get(token)
                    .is_some_and(|pending| pending.handler == app)
            {
                self.fail_request(*token, reason.clone());
            }
            self.deliver_result(app, req.id, Err(reason), site.as_ref(), "ipc_admission");
            return;
        }
        if let Some(application) = self.apps.get(&app)
            && application.rejections.has_active()
        {
            application.rejections.record_recovered(
                ResourceKind::DaemonIpcReceive,
                ResourceReason::BytesExhausted,
            );
        }
        let affected = match &req.command {
            Command::RegisterMethod { service, .. }
            | Command::RegisterField { service, .. }
            | Command::RegisterEvent { service, .. } => Some(service.clone()),
            Command::UpdateField { handle, .. } => self.resources.get(handle).and_then(|r| {
                if let Resource::Field { service, .. } = &r.resource {
                    Some(service.clone())
                } else {
                    None
                }
            }),
            _ => None,
        };
        let previous = affected
            .as_ref()
            .map(|s| (self.available(s), self.local_available(s)));
        let id = req.id;
        // Preserve call metadata only if a call could fail or return an immediate result.
        let mut call_meta = is_call.then(|| match &req.command {
            Command::Call {
                service, method, ..
            } => (Some(service.clone()), *method, None),
            Command::CallWithToken { handle, method, .. } => (None, *method, Some(*handle)),
            _ => unreachable!(),
        });
        let is_control = !matches!(
            req.command,
            Command::Call { .. }
                | Command::CallWithToken { .. }
                | Command::Reply { .. }
                | Command::Cancel { .. }
                | Command::PublishRemaining { .. }
                | Command::Publish { .. }
                | Command::Snapshot
                | Command::TraceRequests { .. }
                | Command::CallbackObservation { .. }
                | Command::DirectAttachAck { .. }
        );
        let outcome = self.execute_context(app, id, req.command, &context);
        if is_control && outcome.is_ok() {
            self.notify_control();
        }
        let site = if !matches!(outcome, Ok(None)) {
            call_meta.take().map(|(service, method, handle)| {
                let key = service.or_else(|| {
                    handle
                        .and_then(|h| self.resources.get(&h))
                        .filter(|r| r.owner == app)
                        .and_then(|r| match &r.resource {
                            Resource::Use(s) => Some(s.clone()),
                            _ => None,
                        })
                });
                let service = key.map(|key| ServiceKey {
                    domain: key.domain.chars().take(128).collect(),
                    service_id: key.service_id,
                    instance_id: key.instance_id,
                    major: key.major,
                });
                CallSite {
                    progress: context.dispatch.get(),
                    service,
                    method,
                    handle,
                    trace_id: context.request.trace_id,
                    origin: context.request.origin.clone(),
                    outbound: None,
                }
            })
        } else {
            None
        };
        if let Err(error) = &outcome
            && site.is_none()
        {
            log::warn!(target:"runtime.operation", "boot={} app={app} operation={id} kind={operation} {} error={:?} reason={}", self.boot, action, error.code, Self::call_reason(error).unwrap_or("unspecified"));
        }
        match outcome {
            Ok(Some(reply)) => self.deliver_result(app, id, Ok(reply), site.as_ref(), "dispatch"),
            Ok(None) => {}
            Err(e) => self.deliver_result(app, id, Err(e), site.as_ref(), "dispatch"),
        }
        if let Some(service) = affected
            && previous != Some((self.available(&service), self.local_available(&service)))
        {
            self.invalidate_changed_access();
            self.notify_service(&service);
        }
    }
    fn operation_context(
        &mut self,
        app: u64,
        c: &Command,
        origin: Option<RequestOrigin>,
    ) -> OperationContext {
        let timeout_ms = match c {
            Command::Call { timeout_ms, .. } | Command::CallWithToken { timeout_ms, .. } => {
                Some((*timeout_ms).min(86_400_000))
            }
            _ => None,
        };
        let needs_origin = self.authorizer.is_some() || timeout_ms.is_some();
        OperationContext {
            dispatch: Default::default(),
            sampled: false,
            local_received: None,
            request: RequestContext {
                origin: origin.unwrap_or_else(|| RequestOrigin::Local {
                    application: if needs_origin {
                        self.apps
                            .get(&app)
                            .map(|application| application.name.clone())
                            .unwrap_or_default()
                    } else {
                        String::new()
                    },
                    session_id: app,
                }),
                daemon_boot: self.boot,
                trace_id: self.id(),
                deadline_local: timeout_ms.and_then(|timeout| {
                    LocalDeadline::from_timeout(Duration::from_millis(timeout))
                }),
                deadline_unix_ms: timeout_ms.map_or(0, |timeout| {
                    (std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .min(u64::MAX as u128) as u64)
                        .saturating_add(timeout)
                }),
            },
            // Establish this before policy execution. A slow policy cannot
            // grant the request a fresh timeout when dispatch eventually starts.
            deadline: timeout_ms.map(|timeout| {
                Instant::now()
                    .checked_add(Duration::from_millis(timeout))
                    .unwrap()
            }),
        }
    }
    #[cfg(test)]
    fn execute(&mut self, app: u64, operation: u64, c: Command) -> Result<Option<Reply>, Error> {
        let context = self.operation_context(app, &c, None);
        let result = self.execute_context(app, operation, c, &context);
        for plan in self.take_direct_attachments() {
            let pair = plan.socket_pair();
            self.finish_direct_attachment(plan, pair);
        }
        result
    }
    fn execute_context(
        &mut self,
        app: u64,
        operation: u64,
        c: Command,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        self.refresh_service_interests_if_needed();
        let result = self.execute_scoped(app, operation, c, None, context);
        self.refresh_service_interests_if_needed();
        result
    }
    fn validate_command_identifiers(command: &Command) -> Result<(), Error> {
        use someipx_config::{valid_event_id, valid_method_id};
        let valid = match command {
            Command::RegisterMethod { method, .. }
            | Command::Call { method, .. }
            | Command::CallWithToken { method, .. } => valid_method_id(*method),
            Command::RegisterEvent { event, .. } => valid_event_id(*event),
            Command::RegisterField {
                getter,
                setter,
                notifier,
                ..
            } => {
                getter.iter().chain(setter).all(|id| valid_method_id(*id))
                    && notifier.is_none_or(valid_event_id)
            }
            Command::Subscribe { events, .. } | Command::SubscribeWithToken { events, .. } => {
                events.iter().all(|id| valid_event_id(*id))
            }
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(Self::err(
                ErrorCode::InvalidConfig,
                "reserved Method/Event identifier",
            ))
        }
    }
    fn execute_scoped(
        &mut self,
        app: u64,
        operation: u64,
        c: Command,
        access: Option<u64>,
        context: &OperationContext,
    ) -> Result<Option<Reply>, Error> {
        if self.stopping && !matches!(c, Command::Snapshot | Command::Close) {
            return Err(Self::err(ErrorCode::Disconnected, "daemon stopping"));
        }
        Self::validate_command_identifiers(&c)?;
        if access.is_none()
            && self
                .apps
                .get(&app)
                .is_some_and(|app| app.require_service_tokens)
            && matches!(c, Command::Call { .. } | Command::Subscribe { .. })
        {
            return Err(Self::err(
                ErrorCode::NotOwner,
                "service token required for this session",
            ));
        }
        let service = match &c {
            Command::Provide { service }
            | Command::Use { service }
            | Command::AcquireService { service, .. }
            | Command::RegisterMethod { service, .. }
            | Command::RegisterEvent { service, .. }
            | Command::RegisterField { service, .. }
            | Command::Subscribe { service, .. }
            | Command::Call { service, .. } => Some(service),
            _ => None,
        };
        if service.is_some_and(|s| s.domain.is_empty() || s.domain.len() > 128) {
            return Err(Self::err(
                ErrorCode::InvalidConfig,
                "service domain must contain 1..128 bytes",
            ));
        }
        self.authorize(app, operation, &c, context)?;
        // A synchronous policy can consume the last in-flight call's deadline.
        // Observe that zero-interest boundary before admitting new work.
        self.refresh_service_interests_if_needed();
        if self
            .apps
            .get(&app)
            .is_some_and(|app| !self.proxy_interest_current(app))
            && !matches!(
                c,
                Command::Close
                    | Command::Release { .. }
                    | Command::Reply { .. }
                    | Command::Snapshot
            )
        {
            return Err(Self::err(
                ErrorCode::StaleHandle,
                "remote interest period ended",
            ));
        }
        // Policy execution and token resolution consume the original call
        // deadline too. Check before either an Invocation or a cached Getter
        // result can escape; there may be no pending call for expire() to see.
        if context
            .deadline
            .is_some_and(|deadline| deadline <= Instant::now())
        {
            return Err(Self::err(
                ErrorCode::Timeout,
                "deadline elapsed before dispatch",
            ));
        }
        let reply = match c {
            Command::RequireServiceTokens => {
                self.apps
                    .get_mut(&app)
                    .ok_or_else(|| Self::err(ErrorCode::Disconnected, "application unavailable"))?
                    .require_service_tokens = true;
                Reply::Accepted
            }
            Command::AcquireService { service, minor } => {
                if self.service_minor(&service) != Some(minor)
                    || !self.available(&service)
                    || self.domain_effectively_offline(&service.domain)
                {
                    return Err(Self::err(ErrorCode::Unavailable, "service unavailable"));
                }
                let epoch = self.provider_generation(&service);
                let reply = self.alloc(app, Resource::Use(service.clone()))?;
                if let Reply::Handle { handle } = reply {
                    self.access_tokens.insert(
                        handle,
                        AccessToken {
                            epoch,
                            invalidated: false,
                        },
                    );
                    self.maybe_propose_direct_for_token(app, handle, &service, minor);
                }
                reply
            }
            Command::CallWithToken {
                handle,
                method,
                payload,
                timeout_ms,
                wire_prefix,
            } => {
                let service = self.access_service(app, handle)?;
                let fire_and_forget = self.method_mode(app, &service, method)?;
                return self.execute_scoped(
                    app,
                    operation,
                    Command::Call {
                        service,
                        method,
                        payload,
                        timeout_ms,
                        fire_and_forget,
                        wire_prefix,
                    },
                    Some(handle),
                    context,
                );
            }
            Command::SubscribeWithToken { handle, events } => {
                let service = self.access_service(app, handle)?;
                return self.execute_scoped(
                    app,
                    operation,
                    Command::Subscribe { service, events },
                    Some(handle),
                    context,
                );
            }
            Command::Find {
                domain,
                service_id,
                instance_id,
                major,
                minor,
            } => {
                if domain.is_empty()
                    || domain.len() > 128
                    || service_id == 0
                    || service_id == 0xffff
                    || instance_id == Some(0xffff)
                    || major == Some(0xff)
                    || minor == Some(u32::MAX)
                {
                    return Err(Self::err(
                        ErrorCode::InvalidMessage,
                        "use null for wildcard versions and instance; service must be concrete",
                    ));
                }
                let query = DiscoveryQuery {
                    domain,
                    service_id,
                    instance_id,
                    major,
                    minor,
                };
                let reply = self.alloc(app, Resource::Find(query.clone()))?;
                for (service, minor) in &self.found {
                    if Self::query_matches(&query, service, *minor) {
                        self.event(
                            app,
                            Event::Discovered {
                                service: service.clone(),
                                minor: *minor,
                                available: true,
                            },
                        );
                    }
                }
                reply
            }
            Command::Attach { .. } | Command::BindData { .. } => {
                return Err(Self::err(ErrorCode::Conflict, "already attached"));
            }
            Command::Close => {
                self.result(app, operation, Ok(Reply::Accepted));
                self.disconnect(app);
                return Ok(None);
            }
            Command::Provide { service } => {
                if self
                    .apps
                    .get(&app)
                    .is_some_and(|a| a.role == AppRole::RemoteProxy)
                {
                    self.discovery.insert(service.clone(), true);
                }
                let reply = self.alloc(app, Resource::Provide(service.clone()))?;
                self.invalidate_changed_access();
                self.notify_service(&service);
                reply
            }
            Command::Use { service } => {
                let r = self.alloc(app, Resource::Use(service.clone()))?;
                self.event(
                    app,
                    Event::Service {
                        service: service.clone(),
                        minor: self.service_minor(&service),
                        discovered: self.available(&service)
                            && !self.domain_effectively_offline(&service.domain),
                        transport_ready: self.ready(&service),
                    },
                );
                r
            }
            Command::RegisterMethod { service, method } => {
                if self.registered_handler(&service, method).is_some() {
                    return Err(Self::err(ErrorCode::Conflict, "invalid or owned method"));
                }
                let reply = self.alloc(app, Resource::Method(service.clone(), method))?;
                self.maybe_propose_direct_for_service(&service);
                reply
            }
            Command::RegisterEvent { service, event } => {
                if self.owns_event(&service, event) {
                    return Err(Self::err(ErrorCode::Conflict, "invalid or owned event"));
                }
                let reply = self.alloc(app, Resource::Event(service.clone(), event))?;
                self.maybe_propose_direct_for_service(&service);
                reply
            }
            Command::RegisterField {
                service,
                field,
                getter,
                setter,
                notifier,
                initial,
                initial_wire_prefix,
            } => {
                if self.resources.values().any(|r|matches!(&r.resource,Resource::Field{service:k,field_id,..} if k==&service&&*field_id==field)){return Err(Self::err(ErrorCode::Conflict,"Field already owned"));}
                if getter.is_none() && setter.is_none() && notifier.is_none() {
                    return Err(Self::err(
                        ErrorCode::InvalidConfig,
                        "field needs capability",
                    ));
                }
                if getter.is_some() && getter == setter
                    || getter
                        .into_iter()
                        .chain(setter)
                        .any(|m| self.registered_handler(&service, m).is_some())
                    || notifier.is_some_and(|n| self.owns_event(&service, n))
                {
                    return Err(Self::err(
                        ErrorCode::Conflict,
                        "field identifiers/value invalid",
                    ));
                }
                let initial = initial
                    .map(|value| self.retain_payload(app, value))
                    .transpose()?;
                let value_wire_prefix = initial.as_ref().and(initial_wire_prefix);
                self.alloc(
                    app,
                    Resource::Field {
                        service,
                        field_id: field,
                        getter,
                        setter,
                        notifier,
                        value: initial,
                        value_wire_prefix,
                    },
                )?
            }
            Command::Subscribe {
                service,
                mut events,
            } => {
                if events.is_empty() || events.len() > 1024 {
                    return Err(Self::err(ErrorCode::InvalidConfig, "event selection"));
                }
                events.sort_unstable();
                events.dedup();
                let r = self.alloc(app, Resource::Subscribe(service.clone(), events.clone()))?;
                if let (Some(parent), Reply::Handle { handle }) = (access, &r) {
                    self.access_children.insert(*handle, parent);
                }
                if let Reply::Handle { handle } = r {
                    let state = if self.local_available(&service) {
                        SubscriptionState::Active
                    } else {
                        SubscriptionState::WaitingService
                    };
                    self.subscription_states.insert(handle, state);
                    self.event(app, Event::Subscription { handle, state });
                }
                if let Reply::Handle { handle } = r {
                    self.deliver_local_initial(handle);
                    self.maybe_propose_direct_for_service(&service);
                }
                r
            }
            Command::Release { handle } => {
                if self.access_tokens.contains_key(&handle) {
                    let owner = self.resources.get(&handle).map(|r| r.owner);
                    if owner != Some(app) {
                        return Err(Self::err(ErrorCode::NotOwner, "service token owner"));
                    }
                    self.end_access(handle, ErrorCode::Cancelled, "service token released");
                    self.access_tokens.remove(&handle);
                    self.remove_resource(handle, "released");
                    self.invalidate_changed_access();
                    return Ok(Some(Reply::Accepted));
                }
                let Some(r) = self.resources.get(&handle) else {
                    return Err(Self::err(ErrorCode::AlreadyReleased, "resource released"));
                };
                if r.owner != app {
                    return Err(Self::err(ErrorCode::NotOwner, "resource owner"));
                }
                let app_session = self.apps.get(&app).map(|a| a.session);
                self.access_children.remove(&handle);
                let r = self.remove_resource(handle, "released").unwrap();
                self.network_active.remove(&handle);
                self.subscription_states.remove(&handle);
                self.local_subscription_periods.remove(&handle);
                let affected = match &r.resource {
                    Resource::Provide(s)
                    | Resource::Method(s, _)
                    | Resource::Event(s, _)
                    | Resource::Field { service: s, .. } => Some(s.clone()),
                    _ => None,
                };
                let withdrawn = match &r.resource {
                    Resource::Provide(s) if !self.provider(app, s) => Some(s.clone()),
                    _ => None,
                };
                match &r.resource {
                    Resource::Provide(s) => {
                        let s = s.clone();
                        let is_withdrawn = withdrawn.is_some();
                        let provider_ref =
                            app_session.map(|session| ControlResourceRef { session, handle });
                        self.revoke_grants_matching(
                            |g| {
                                g.provider == app
                                    && g.service == s
                                    && (is_withdrawn
                                        || (provider_ref.is_some()
                                            && Some(g.provider_resource) == provider_ref))
                            },
                            "provider released",
                        );
                    }
                    Resource::Subscribe(..) => {
                        self.revoke_grants_matching(
                            |g| g.subscription == Some(handle),
                            "subscription released",
                        );
                    }
                    Resource::Event(s, m) | Resource::Method(s, m) => {
                        let s = s.clone();
                        let m = *m;
                        self.revoke_grants_matching(
                            |g| g.provider == app && g.service == s && g.methods.contains(&m),
                            "method released",
                        );
                    }
                    _ => {}
                }
                let pending: Vec<_> = self
                    .calls
                    .iter()
                    .filter(|(_, p)| p.handler_handle == handle || withdrawn.as_ref().is_some_and(|s|p.handler==app && self.resources.get(&p.handler_handle).is_some_and(|r|matches!(&r.resource,Resource::Method(k,_)|Resource::Field{service:k,..} if k==s))))
                    .map(|(t, _)| *t)
                    .collect();
                for t in pending {
                    if let Some(p) = self.remove_call(t) {
                        self.finish_call(
                            &p,
                            Err(Self::err(ErrorCode::Unavailable, "handler released")),
                            "lifecycle",
                        );
                    }
                }
                self.invalidate_changed_access();
                if let Some(s) = affected {
                    self.notify_service(&s);
                }
                match r.resource {
                    Resource::Use(service) => {
                        if !self.resources.values().any(|r| {
                            r.owner == app && matches!(&r.resource,Resource::Use(s) if s==&service)
                        }) {
                            let children:Vec<_>=self.resources.iter().filter(|(_,r)|r.owner==app&&matches!(&r.resource,Resource::Subscribe(s,_) if s==&service)).map(|(h,_)|*h).collect();
                            for h in children {
                                self.remove_resource(h, "use_released");
                                self.network_active.remove(&h);
                                self.subscription_states.remove(&h);
                                self.local_subscription_periods.remove(&h);
                                self.access_children.remove(&h);
                                self.event(
                                    app,
                                    Event::Subscription {
                                        handle: h,
                                        state: SubscriptionState::Closed,
                                    },
                                );
                            }
                        }
                    }
                    Resource::Subscribe(_, _) => self.event(
                        app,
                        Event::Subscription {
                            handle,
                            state: SubscriptionState::Closed,
                        },
                    ),
                    _ => {}
                }
                Reply::Accepted
            }
            cmd @ (Command::Publish { .. } | Command::PublishRemaining { .. }) => {
                let is_remaining = matches!(cmd, Command::PublishRemaining { .. });
                let (handle, payload, wire_prefix, delivered) = match cmd {
                    Command::Publish {
                        handle,
                        payload,
                        wire_prefix,
                    } => (handle, payload, wire_prefix, Vec::new()),
                    Command::PublishRemaining {
                        handle,
                        payload,
                        wire_prefix,
                        delivered,
                    } => (handle, payload, wire_prefix, delivered),
                    _ => unreachable!(),
                };
                let reject = |this: &mut Self, err: Error| {
                    if is_remaining {
                        this.metrics.inc("publish_remaining_rejected");
                        // Exact metric counting; rate-limit warning logs to 1/s.
                        static LAST_WARN_NS: std::sync::atomic::AtomicU64 =
                            std::sync::atomic::AtomicU64::new(0);
                        let now = monotonic_ns();
                        let last = LAST_WARN_NS.load(std::sync::atomic::Ordering::Relaxed);
                        if (last == 0 || now.saturating_sub(last) >= 1_000_000_000)
                            && LAST_WARN_NS
                                .compare_exchange(
                                    last,
                                    now,
                                    std::sync::atomic::Ordering::Relaxed,
                                    std::sync::atomic::Ordering::Relaxed,
                                )
                                .is_ok()
                        {
                            log::warn!(
                                target: "runtime.event",
                                "boot={} app={app} handle={handle} kind=publish_remaining reason=rejected error={:?} message={}",
                                this.boot,
                                err.code,
                                err.message
                            );
                        }
                    }
                    Err(err)
                };
                let Some(r) = self.resources.get(&handle) else {
                    return reject(self, Self::err(ErrorCode::StaleHandle, "publisher"));
                };
                if r.owner != app {
                    return reject(self, Self::err(ErrorCode::NotOwner, "publisher owner"));
                }
                let Resource::Event(s, e) = &r.resource else {
                    return reject(
                        self,
                        Self::err(ErrorCode::InvalidMessage, "not event handle"),
                    );
                };
                if !self.provider(app, s) || !self.local_available(s) {
                    return reject(
                        self,
                        Self::err(ErrorCode::Unavailable, "publisher has no active provide"),
                    );
                }
                let s = s.clone();
                let e = *e;
                self.publish(handle, &s, e, wire_prefix, payload, true, &delivered);
                if is_remaining {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::UpdateField {
                handle,
                payload,
                notify,
                wire_prefix,
            } => {
                let is_e2e_field = self.resources.get(&handle).is_some_and(|r| {
                    matches!(
                        &r.resource,
                        Resource::Field {
                            service,
                            getter,
                            setter,
                            notifier,
                            ..
                        } if self.field_has_e2e(r.owner, service, *getter, *setter, *notifier)
                    )
                });
                if !is_e2e_field && self.calls.values().any(|p| p.field == Some(handle)) {
                    return Err(Self::err(ErrorCode::Conflict, "field setter pending"));
                }
                let already_local=self.resources.get(&handle).is_some_and(|resource|matches!(&resource.resource,Resource::Field{service,..} if self.local_available(service)));
                let payload = self.retain_payload(app, payload)?;
                let r = self
                    .resources
                    .get_mut(&handle)
                    .ok_or_else(|| Self::err(ErrorCode::StaleHandle, "field"))?;
                if r.owner != app {
                    return Err(Self::err(ErrorCode::NotOwner, "field owner"));
                }
                let Resource::Field {
                    service,
                    notifier,
                    value,
                    value_wire_prefix,
                    ..
                } = &mut r.resource
                else {
                    return Err(Self::err(ErrorCode::InvalidMessage, "not field handle"));
                };
                let initialized = value.is_some();
                *value = Some(payload.clone());
                *value_wire_prefix = wire_prefix;
                let (s, n) = (service.clone(), *notifier);
                if !initialized {
                    self.refresh_local_offers();
                }
                if notify
                    && self.provider(app, &s)
                    && self.available(&s)
                    && let Some(n) = n
                {
                    self.publish(handle, &s, n, wire_prefix, payload, already_local, &[]);
                }
                Reply::Accepted
            }
            Command::Call {
                service,
                method,
                payload,
                timeout_ms: _,
                fire_and_forget,
                wire_prefix,
            } => {
                let estimated_call_bytes =
                    std::mem::size_of::<Pending>() + 128 + service.domain.len();
                if estimated_call_bytes
                    > CENTRALIZED_CALLS_MEMORY_BYTES.saturating_sub(self.centralized_calls_bytes)
                {
                    let app_name = self.apps.get(&app).map(|a| a.name.as_str()).unwrap_or("");
                    let reason = if estimated_call_bytes > CENTRALIZED_CALLS_MEMORY_BYTES {
                        ResourceReason::SingleItemTooLarge
                    } else {
                        ResourceReason::BytesExhausted
                    };
                    self.rejections.record_rejection(
                        ResourceKind::DaemonCentralizedCalls,
                        reason,
                        format_args!(
                            "boot={} session={app} operation={operation} app={app_name} stage=call_admission used={} limit={CENTRALIZED_CALLS_MEMORY_BYTES} requested={estimated_call_bytes}",
                            self.boot, self.centralized_calls_bytes
                        ),
                    );
                    return Err(Self::err_resource(
                        reason,
                        "centralized pending call byte budget",
                    ));
                }
                // Local completeness changes on registration, field initialization or withdrawal,
                // not on each call. Use the same active offer as service discovery.
                if !self.local_offers.contains_key(&service) && !self.remote_available(&service) {
                    return Err(Self::err(ErrorCode::Unavailable, "service unavailable"));
                }
                let mut target = None;
                let mut field_e2e = false;
                if let Some(handles) = self.method_index.get(&member_index_key(&service, method)) {
                    for &h in handles {
                        let Some(r) = self.resources.get(&h) else {
                            continue;
                        };
                        match &r.resource {
                            Resource::Method(k, m)
                                if k == &service
                                    && *m == method
                                    && self.provider(r.owner, &service) =>
                            {
                                target = Some((r.owner, None, h));
                                break;
                            }
                            Resource::Field {
                                service: k,
                                getter,
                                setter,
                                notifier,
                                value,
                                ..
                            } if k == &service
                                && (*getter == Some(method) || *setter == Some(method))
                                && self.provider(r.owner, &service) =>
                            {
                                let e2e_field =
                                    self.field_has_e2e(r.owner, k, *getter, *setter, *notifier);
                                if *getter == Some(method) {
                                    if fire_and_forget {
                                        return Err(Self::err(
                                            ErrorCode::InvalidMessage,
                                            "Field accessor requires RR",
                                        ));
                                    }
                                    if e2e_field {
                                        field_e2e = true;
                                        target = Some((r.owner, None, h));
                                        break;
                                    }
                                    if !payload.is_empty() {
                                        return Err(Self::err(
                                            ErrorCode::InvalidMessage,
                                            "getter payload must be empty",
                                        ));
                                    }
                                    return Ok(Some(Reply::Response {
                                        message_type: message_type::RESPONSE,
                                        return_code: return_code::OK,
                                        payload: value.clone().ok_or_else(|| {
                                            Self::err(ErrorCode::Unavailable, "field uninitialized")
                                        })?,
                                        wire_prefix: None,
                                    }));
                                }
                                if *setter == Some(method) {
                                    if fire_and_forget {
                                        return Err(Self::err(
                                            ErrorCode::InvalidMessage,
                                            "Field accessor requires RR",
                                        ));
                                    }
                                    field_e2e = e2e_field;
                                    target = Some((r.owner, Some(h), h));
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let (handler, field, handler_handle) =
                    target.ok_or_else(|| Self::err(ErrorCode::Unavailable, "no method handler"))?;
                let is_remote = self
                    .apps
                    .get(&handler)
                    .is_some_and(|a| a.role == AppRole::RemoteProxy);
                let is_network_inbound = matches!(
                    context.request.origin,
                    someipx_ipc::RequestOrigin::Network { .. }
                );
                let caller_e2e = self.member_e2e(app, &service, method, true);
                let provider_e2e = (!is_remote)
                    .then(|| self.member_e2e(handler, &service, method, false))
                    .flatten();
                let is_ordinary = caller_e2e
                    .or(provider_e2e)
                    .is_some_and(|c| !c.protection.profile.method());
                if !is_ordinary {
                    if wire_prefix.is_some() {
                        return Err(Self::err(
                            ErrorCode::InvalidMessage,
                            "wire_prefix is only allowed for Ordinary Profile E2E calls",
                        ));
                    }
                } else if !is_network_inbound {
                    let Some(prefix) = wire_prefix else {
                        return Err(Self::err(
                            ErrorCode::InvalidMessage,
                            "Ordinary Profile E2E call requires wire_prefix",
                        ));
                    };
                    let got_client_id = u16::from_be_bytes([prefix[0], prefix[1]]);
                    let expected_client_id = if is_remote {
                        self.apps
                            .get(&app)
                            .and_then(|a| a.e2e_client_ids.get(&service.domain))
                            .map(|l| l.value)
                            .ok_or_else(|| {
                                Self::err(
                                    ErrorCode::InvalidConfig,
                                    "missing E2E Client ID lease for remote domain",
                                )
                            })?
                    } else {
                        // A consumer declaring `remote_services` in this domain uses its
                        // domain lease when calling via daemon; a pure-local caller uses
                        // `local_client_id`. Any other Client ID is rejected.
                        self.apps
                            .get(&app)
                            .map(|a| {
                                a.e2e_client_ids
                                    .get(&service.domain)
                                    .map(|l| l.value)
                                    .unwrap_or(a.local_client_id)
                            })
                            .ok_or_else(|| Self::err(ErrorCode::Disconnected, "caller missing"))?
                    };
                    if got_client_id != expected_client_id {
                        return Err(Self::err(
                            ErrorCode::InvalidMessage,
                            "wire_prefix client_id does not match caller lease",
                        ));
                    }
                } else if wire_prefix.is_none() {
                    return Err(Self::err(
                        ErrorCode::InvalidMessage,
                        "Ordinary Profile E2E call requires wire_prefix",
                    ));
                }
                context
                    .dispatch
                    .set(DispatchProgress::selected(handler, handler_handle));
                if (self.domain_effectively_offline(&service.domain)
                    || self.discovery.get(&service) == Some(&false))
                    && self
                        .apps
                        .get(&handler)
                        .is_some_and(|a| a.role == AppRole::RemoteProxy)
                {
                    return Err(Self::err(
                        ErrorCode::Unavailable,
                        "network domain or service unavailable",
                    ));
                }
                if field.is_some() && self.calls.values().any(|p| p.field == field) {
                    return Err(Self::err(ErrorCode::ResourceExhausted, "field setter busy"));
                }
                let token = context.request.trace_id;
                let sampled = context.sampled
                    || (!fire_and_forget
                        && context.local_received.is_some()
                        && self
                            .apps
                            .get(&handler)
                            .is_some_and(|a| a.role == AppRole::Local)
                        && self
                            .request_trace
                            .begin_local(service.service_id, method, token, context.local_received)
                            .is_some());
                let wait_send = fire_and_forget
                    && self
                        .apps
                        .get(&handler)
                        .is_some_and(|a| a.role == AppRole::RemoteProxy);
                if !fire_and_forget || wait_send {
                    let deadline = context.deadline.expect("call context owns its deadline");
                    if is_remote
                        && let Some(lease) = self
                            .apps
                            .get(&app)
                            .and_then(|caller| caller.e2e_client_ids.get(&service.domain))
                    {
                        lease.observe_deadline(deadline);
                    }
                    self.insert_call(
                        token,
                        Pending {
                            charged_bytes: 0,
                            site: CallSite {
                                progress: DispatchProgress {
                                    last_confirmed: "handler_queue",
                                    ..context.dispatch.get()
                                },
                                service: Some(service.clone()),
                                method,
                                handle: access,
                                trace_id: token,
                                origin: context.request.origin.clone(),
                                outbound: None,
                            },
                            access,
                            send_only: wait_send,
                            caller: app,
                            operation,
                            handler,
                            handler_handle,
                            deadline,
                            field,
                            field_e2e,
                        },
                    );
                    if self.rejections.has_active() {
                        self.rejections.record_recovered(
                            ResourceKind::DaemonCentralizedCalls,
                            ResourceReason::SingleItemTooLarge,
                        );
                    }
                }
                let delivery = self.try_send(
                    handler,
                    ServerMessage::Event(Event::Invocation {
                        timing_ns: sampled.then_some(0),
                        context: Box::new(context.request.clone()),
                        token,
                        service,
                        method,
                        payload,
                        fire_and_forget,
                        wire_prefix,
                    }),
                );
                if let Err(error) = delivery {
                    self.remove_call(token);
                    if error.code == ErrorCode::Disconnected {
                        self.mark_session_failed(handler);
                    }
                    return Err(error);
                }
                context.dispatch.set(DispatchProgress {
                    last_confirmed: "handler_queue",
                    ..context.dispatch.get()
                });
                self.centralized_calls_forwarded =
                    self.centralized_calls_forwarded.saturating_add(1);
                if fire_and_forget && !wait_send {
                    Reply::Accepted
                } else {
                    return Ok(None);
                }
            }
            Command::Reply {
                confirm,
                sdk_failure,
                timing,
                token,
                message_type,
                return_code,
                payload,
                wire_prefix,
            } => {
                // PRS_SOMEIP_00191: reachability and timeout codes are internal
                // results, not values an application may send in a response.
                if !matches!(message_type, message_type::RESPONSE | message_type::ERROR)
                    || message_type == message_type::ERROR && return_code == return_code::OK
                    || matches!(
                        return_code,
                        return_code::NOT_REACHABLE | return_code::TIMEOUT
                    )
                {
                    return Err(Self::err(
                        ErrorCode::InvalidMessage,
                        "invalid response type/return code",
                    ));
                }
                let p = self
                    .calls
                    .get(&token)
                    .ok_or_else(|| Self::err(ErrorCode::StaleHandle, "completed/FF request"))?;
                if p.send_only {
                    return Err(Self::err(
                        ErrorCode::InvalidMessage,
                        "FF has no business reply",
                    ));
                }
                if p.handler != app {
                    return Err(Self::err(ErrorCode::NotOwner, "request handler"));
                }
                if let Some(s) = timing {
                    self.request_trace.sdk_reply(token, s);
                }
                let mut p = self.remove_call(token).unwrap();
                p.site.progress.last_confirmed = "handler_reply";
                if return_code != return_code::OK {
                    p.site.progress.sdk_failure = sdk_failure;
                }
                if p.deadline <= Instant::now() {
                    self.finish_call(
                        &p,
                        Err(Self::err(ErrorCode::Timeout, "late reply")),
                        "reply",
                    );
                    return Err(Self::err(ErrorCode::StaleHandle, "late reply"));
                }
                let mut cached = None;
                let payload = if return_code == 0 && p.field.is_some() && !p.field_e2e {
                    match self.retain_payload(app, payload) {
                        Ok(value) => {
                            cached = Some(value.clone());
                            value
                        }
                        Err(error) => {
                            self.finish_call(&p, Err(error.clone()), "lifecycle");
                            return Err(error);
                        }
                    }
                } else {
                    payload
                };
                let mut notification = None;
                if return_code == 0
                    && !p.field_e2e
                    && let Some(h) = p.field
                    && let Some(Owned {
                        resource:
                            Resource::Field {
                                service,
                                notifier,
                                value,
                                value_wire_prefix,
                                ..
                            },
                        ..
                    }) = self.resources.get_mut(&h)
                {
                    *value = cached.clone();
                    *value_wire_prefix = None;
                    notification = notifier.map(|n| (h, service.clone(), n));
                }
                if let Some((publisher, s, n)) = notification
                    && self.provider(app, &s)
                {
                    self.publish(publisher, &s, n, None, cached.unwrap(), true, &[]);
                }
                self.finish_call(
                    &p,
                    Ok(Reply::Response {
                        message_type,
                        return_code,
                        payload,
                        wire_prefix,
                    }),
                    "reply",
                );
                if !confirm {
                    return Ok(None);
                }
                Reply::Accepted
            }
            Command::CallbackObservation { token, state } => {
                let outstanding = &mut self.apps.get_mut(&app).unwrap().callback_probes;
                let i = outstanding
                    .iter()
                    .position(|&t| t == token)
                    .ok_or_else(|| {
                        Self::err(ErrorCode::StaleHandle, "callback observation not requested")
                    })?;
                outstanding.remove(i);
                log::info!(target:"runtime.callback","boot={} trace_id={token} handler_session={app} observation={state:?}",self.boot);
                Reply::Accepted
            }
            Command::Cancel {
                operation: op,
                deadline_elapsed,
            } => {
                let a = self.apps.get_mut(&app).unwrap();
                if !a.seen.contains(op)
                    && op > a.seen.highest_id().saturating_sub(OPERATION_REORDER_WINDOW)
                    && op <= a.seen.highest_id().saturating_add(OPERATION_REORDER_WINDOW)
                    && a.cancelled.len() < OPERATION_REORDER_WINDOW as usize
                {
                    a.cancelled.entry(op).or_insert(deadline_elapsed);
                }
                let token = self
                    .calls
                    .iter()
                    .find(|(_, p)| p.caller == app && p.operation == op)
                    .map(|(t, _)| *t);
                if let Some(p) = token.and_then(|t| self.remove_call(t)) {
                    self.finish_call(
                        &p,
                        Err(if deadline_elapsed {
                            Self::err(ErrorCode::Timeout, "SDK wait deadline elapsed")
                        } else {
                            Self::err(
                                ErrorCode::Cancelled,
                                "cancelled wait; remote execution may continue",
                            )
                        }),
                        "cancel",
                    );
                }
                Reply::Accepted
            }
            Command::TraceRequests { .. } => {
                return Err(Self::err(
                    ErrorCode::NotOwner,
                    "trace requires diagnostic connection",
                ));
            }
            Command::DirectAttachAck { key, generation } => {
                self.handle_direct_attach_ack(app, key, generation);
                return Ok(None);
            }
            Command::DirectDetach {
                key,
                generation,
                reason,
            } => {
                self.handle_direct_detach(app, key, generation, reason)?;
                Reply::Accepted
            }
            Command::ReloadSecurity
            | Command::PauseDomain { .. }
            | Command::ResumeDomain { .. } => {
                return Err(Self::err(
                    ErrorCode::NotOwner,
                    "administrative command requires privileged control channel",
                ));
            }
            Command::Snapshot => {
                let Some(_permit) = self.try_acquire_app_snapshot_permit() else {
                    return Err(Self::err_resource(
                        ResourceReason::ItemsExhausted,
                        "status busy",
                    ));
                };
                Reply::Snapshot {
                    value: self.snapshot(),
                }
            }
        };
        Ok(Some(reply))
    }
}
#[cfg(test)]
#[path = "internal_tests/runtime_lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/runtime_payload_budget_tests.rs"]
mod payload_budget_tests;

#[cfg(test)]
#[path = "internal_tests/runtime_rejected_frame_tests.rs"]
mod rejected_frame_tests;

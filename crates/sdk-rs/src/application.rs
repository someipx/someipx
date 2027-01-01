//! Ordinary-function business API. Accepted calls deliver one terminal callback.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use super::{
    Client, Command, Error, ErrorCode, Event, Payload, Reply, ServiceKey, SubscriptionState,
    disconnected, io_error, resource_error,
};
use parking_lot::{Condvar, Mutex, RwLock};
use someipx_config::{ConfigDocument, ServiceContract};
use someipx_ipc::protocol::message_type;
use someipx_ipc::protocol::return_code;
use someipx_ipc::{ResourceCause, Session};
use someipx_observability as app_log;
use someipx_observability::resource::ResourceKind;
pub use someipx_wire::e2e::{E2eStatus, ProfileCheckStatus, SmState};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "config.rs"]
mod config;
pub use config::{Config, ConfigBuilder};

#[path = "pools.rs"]
mod pools;
pub(super) use pools::*;
pub use pools::{SdkThreadRole, ThreadStartHook, ThreadStartInfo, set_thread_start_hook};

#[path = "types.rs"]
mod types;
pub use types::*;

/// Severity level for SDK log filtering and external log handler records.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

/// Sanitized log metadata record delivered to an external SDK log handler.
#[derive(Debug, Clone, Copy)]
pub struct LogRecord<'a> {
    pub level: LogLevel,
    pub wall_unix_ms: u64,
    pub mono_ms: u64,
    pub pid: u32,
    pub thread_id: Option<u64>,
    pub target: &'a str,
    pub thread_name: Option<&'a str>,
    pub message: &'a str,
    pub truncated: bool,
}

fn to_level_filter(level: LogLevel) -> app_log::LevelFilter {
    match level {
        LogLevel::Off => app_log::LevelFilter::Off,
        LogLevel::Error => app_log::LevelFilter::Error,
        LogLevel::Warn => app_log::LevelFilter::Warn,
        LogLevel::Info => app_log::LevelFilter::Info,
        LogLevel::Debug => app_log::LevelFilter::Debug,
        LogLevel::Trace => app_log::LevelFilter::Trace,
    }
}

/// Register a process-wide external log callback (replaces the active sink).
/// No local rotating log file or `someipx-log-sink` thread is created.
pub fn set_log_handler(handler: impl Fn(&LogRecord<'_>) + Send + Sync + 'static) {
    let adapter: app_log::LogHandler = Arc::new(move |record: &app_log::LogRecord<'_>| {
        let level = match record.level {
            app_log::Level::Error => LogLevel::Error,
            app_log::Level::Warn => LogLevel::Warn,
            app_log::Level::Info => LogLevel::Info,
            app_log::Level::Debug => LogLevel::Debug,
            app_log::Level::Trace => LogLevel::Trace,
        };
        handler(&LogRecord {
            level,
            wall_unix_ms: record.wall_unix_ms,
            mono_ms: record.mono_ms,
            pid: record.pid,
            thread_id: record.thread_id,
            target: record.target,
            thread_name: record.thread_name,
            message: record.message,
            truncated: record.truncated,
        });
    });
    app_log::set_external_handler(adapter);
}

/// Clear any installed external log handler or file sink and restore default `stderr` logging.
pub fn clear_log_handler() {
    app_log::clear_external_handler();
}

/// Route SDK log output to an explicit bounded rotating log file.
pub fn set_log_file(path: impl AsRef<Path>, max_bytes: u64, keep_files: u8) -> Result<(), Error> {
    app_log::set_file_sink(path.as_ref(), max_bytes, keep_files)
        .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Update the global SDK log level at runtime (clears per-target overrides).
pub fn set_log_level(level: LogLevel) {
    app_log::set_level(to_level_filter(level));
}

/// Parse and apply a compact SDK log filter specification at runtime
/// (for example `"warn,sdk.call=debug"`).
pub fn set_log_filter(spec: &str) -> Result<(), Error> {
    app_log::set_filter_spec(spec).map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Parse and apply a process-wide log rate-limit specification at runtime
/// (for example `"off"`, `"default"`, `"20/500ms"`, or `"protocol=30/250ms,data=10/1s"`).
pub fn set_log_rate_limit(spec: &str) -> Result<(), Error> {
    app_log::set_rate_limit_spec(spec)
        .map(|_| ())
        .map_err(|e| err(ErrorCode::InvalidConfig, &e.to_string()))
}

/// Forward SDK log records directly to the host process's installed Rust `log` crate facade.
pub fn use_rust_log_facade() -> Result<(), Error> {
    app_log::use_rust_log_facade().map_err(|e| err(ErrorCode::Conflict, &e.to_string()))
}

#[path = "e2e.rs"]
mod e2e;

#[path = "handlers.rs"]
mod handlers;
pub use handlers::{ApplicationRequest, HandlerResult, ResponseSender, Setter};

/// Default local management deadline; does not extend a remote business deadline.
const WAIT: Duration = Duration::from_secs(5);
pub(super) const CALLBACK_SLOTS: usize = 128;
const CALLBACK_INCOMING_BYTES: usize = 32 * 1024 * 1024;
pub(super) const CALLBACK_RESULT_BYTES: usize = 64 * 1024 * 1024;
/// Conservative scheduling/accounting overhead per retained callback payload.
pub(super) const CALLBACK_PAYLOAD_OVERHEAD: usize = 512;
/// Tombstones bound duplicate unsubscribe handling; they do not retain payloads.
const RETIRED_SUBSCRIPTIONS: usize = 1024;
const RECONNECT_BACKOFF: [Duration; 5] = [
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];
type RequestHandler = Arc<dyn Fn(ApplicationRequest, ResponseSender) + Send + Sync>;
type EventHandler = Arc<dyn Fn(EventNotification) + Send + Sync>;

/// How a reconnect loop ended: by committing a reconnect, or by stopping.
struct ReconnectEnd {
    committed: bool,
}
/// Writer side of the control connection state. Holding this lock orders every
/// state change, client swap and reconnect-loop ownership change.
#[derive(Default)]
struct ControlTransition {
    // A reconnect loop is running. Only one may run at a time.
    reconnecting: bool,
}
/// Active daemon Offer handle bound to its monotonic control-session binding
/// and offer period so queued Event/Field publications can never cross a
/// StopOffer/Offer cycle OR a daemon restart reusing identical numeric handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OfferBinding {
    handle: u64,
    session_binding: someipx_protocol::id::SessionBindingId,
    offer_period: u64,
}

/// Active daemon Field handle bound to its local registration incarnation and
/// monotonic control-session binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FieldBinding {
    reg_id: someipx_protocol::field::FieldRegistrationId,
    binding_id: someipx_protocol::id::SessionBindingId,
    handle: u64,
}

type FieldSetterEntry = (
    FieldAccessors,
    someipx_protocol::field::FieldRegistrationId,
    someipx_protocol::id::SessionBindingId,
    u64,
    Option<u16>,
);

#[derive(Default)]
struct Book {
    active_callbacks: HashMap<u64, handlers::ActiveCallback>,
    watches: HashMap<ServiceId, ServiceWatch>,
    subscription_handlers: HashMap<(u64, u16), SubscriptionHandler>,
    subscription_reported: HashMap<u64, SubscriptionState>,
    data_loss: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    requests: HashMap<(ServiceId, u16), (u64, RequestHandler)>,
    request_handlers: HashMap<(ServiceId, Method), RequestHandler>,
    results: HashMap<(u64, u16), ResultHandler>,
    events: HashMap<(u64, u16), EventHandler>,
    offers: HashMap<ServiceId, OfferBinding>,
    // Local provider state survives daemon control disconnects so offline
    // stop_offer_service / unregister_field work without relying on daemon handles.
    // The value is the local offer generation: a request admitted under one offer
    // must not run after StopOffer, even if the service is offered again.
    local_offers: HashMap<ServiceId, u64>,
    // In-flight `offer_service` generations open local request admission before
    // `Command::Provide` returns on the control lane, without exposing an
    // unconfirmed offer to reconnect reconciliation.
    pending_offers: HashMap<ServiceId, u64>,
    next_offer_generation: u64,
    next_session_binding: u64,
    session_binding: u64,
    publications: HashMap<(ServiceId, u16), u64>,
    fields: HashMap<(ServiceId, FieldAccessors), FieldBinding>,
    field_getters: HashMap<(ServiceId, u16), FieldAccessors>,
    field_setters: HashMap<(ServiceId, u16), FieldSetterEntry>,
    local_fields:
        HashMap<(ServiceId, FieldAccessors), someipx_protocol::field::FieldRegistrationId>,
    tokens: HashMap<u64, ServiceToken>,
    subscriptions: HashMap<u64, (u64, SubscriptionState)>,
    event_subscriptions: HashMap<(u64, u16), u64>,
    subscription_creations: HashMap<(u64, u16), u64>,
    early_notifications: HashMap<u64, Vec<Event>>,
    retired_subscriptions: std::collections::VecDeque<u64>,
}
impl Book {
    fn current_session_binding(&mut self) -> someipx_protocol::id::SessionBindingId {
        if self.session_binding == 0 {
            self.advance_session_binding()
        } else {
            someipx_protocol::id::SessionBindingId(self.session_binding)
        }
    }
    fn advance_session_binding(&mut self) -> someipx_protocol::id::SessionBindingId {
        self.next_session_binding = self.next_session_binding.wrapping_add(1).max(1);
        self.session_binding = self.next_session_binding;
        someipx_protocol::id::SessionBindingId(self.session_binding)
    }
    fn allocate_offer_generation(&mut self) -> u64 {
        self.next_offer_generation = self.next_offer_generation.wrapping_add(1).max(1);
        self.next_offer_generation
    }
    /// Open local admission for `service`. Repeating an Offer that is still open
    /// keeps its generation; offering again after StopOffer starts a new one.
    fn open_local_offer(&mut self, service: ServiceId) -> u64 {
        if let Some(generation) = self.local_offers.get(&service) {
            return *generation;
        }
        let generation = self
            .pending_offers
            .remove(&service)
            .unwrap_or_else(|| self.allocate_offer_generation());
        self.local_offers.insert(service, generation);
        generation
    }
    fn begin_pending_offer(&mut self, service: ServiceId) -> u64 {
        if let Some(generation) = self.local_offers.get(&service) {
            return *generation;
        }
        let generation = self.allocate_offer_generation();
        self.pending_offers.insert(service, generation);
        generation
    }
    fn cancel_pending_offer(&mut self, service: ServiceId, generation: u64) {
        if self.pending_offers.get(&service) == Some(&generation) {
            self.pending_offers.remove(&service);
        }
    }
    pub(super) fn admitted_offer_generation(&self, service: ServiceId) -> Option<u64> {
        self.local_offers
            .get(&service)
            .or_else(|| self.pending_offers.get(&service))
            .copied()
    }
    /// The final check before user code runs, shared by the centralized and
    /// direct paths: the request still belongs to the offer that admitted it
    /// and the method still routes to the same handler.
    fn request_still_admitted(
        &self,
        service: ServiceId,
        method: u16,
        offer_generation: u64,
        handler: &RequestHandler,
    ) -> bool {
        self.admitted_offer_generation(service) == Some(offer_generation)
            && self
                .requests
                .get(&(service, method))
                .is_some_and(|(_, current)| Arc::ptr_eq(current, handler))
    }
}
pub(super) struct Inner {
    discovery: Mutex<discovery::Discovery>,
    control_timeout: Duration,
    endpoint: PathBuf,
    name: String,
    config: Mutex<Option<String>>,
    client: RwLock<Arc<Client>>,
    last_session: Mutex<Session>,
    // Control connection state for lock-free readers. Every change goes through
    // `control_transition`, together with the client swap and the direct
    // manager's online flag, so a disconnect cannot interleave with a reconnect
    // commit and leave the application reporting Online on a dead session.
    control: AtomicU8,
    control_transition: Mutex<ControlTransition>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    pools: Arc<SdkPools>,
    direct: Arc<direct::DirectManager>,
    interfaces: HashMap<ServiceId, ServiceContract>,
    e2e_configs: HashMap<(ServiceId, u16), Arc<someipx_config::E2eConfig>>,
    e2e: Mutex<e2e::E2eState>,
    field_serial: Mutex<()>,
    identity: u64,
    book: Mutex<Book>,
    administration: Mutex<()>,
    loss_reservation: Mutex<
        Option<(
            tokio::sync::OwnedSemaphorePermit,
            tokio::sync::OwnedSemaphorePermit,
        )>,
    >,
    changed: Condvar,
    closed: AtomicBool,
}
impl Inner {
    pub(super) fn client(&self) -> Arc<Client> {
        self.client.read().clone()
    }
    fn control(&self) -> ControlState {
        match self.control.load(Ordering::Acquire) {
            x if x == ControlState::Online as u8 => ControlState::Online,
            x if x == ControlState::Reconciling as u8 => ControlState::Reconciling,
            _ => ControlState::Offline,
        }
    }
    /// Offline or still reconciling: daemon-backed operations are unavailable.
    pub(super) fn control_offline(&self) -> bool {
        self.control() != ControlState::Online
    }
    /// Change the published state. Callers hold `control_transition`.
    fn set_control(&self, _transition: &ControlTransition, state: ControlState) {
        self.control.store(state as u8, Ordering::Release);
    }
    fn begin_reconnect(&self, client: Arc<Client>) {
        let transition = self.control_transition.lock();
        self.set_control(&transition, ControlState::Reconciling);
        self.e2e
            .lock()
            .set_client_ids(client.local_client_id(), client.e2e_client_ids().clone());
        *self.client.write() = client.clone();
        // Provide may cause DirectAttach before the restore reply is delivered.
        self.direct.bind_app(client);
    }
    #[cfg(all(test, unix))]
    pub(super) fn for_test(
        client: Arc<Client>,
        interfaces: HashMap<ServiceId, ServiceContract>,
        control_timeout: Duration,
    ) -> Arc<Self> {
        let session = client.session();
        let name = client.app_name().to_owned();
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let pools = SdkPools::new(WorkerCounts::default(), None).unwrap();
        let direct = Arc::new(direct::DirectManager::new(
            name.clone(),
            session,
            pools.clone(),
        ));
        static TEST_IDS: AtomicU64 = AtomicU64::new(1_000_000);
        let e2e_configs = e2e::build_config_map(&interfaces);
        let e2e = Mutex::new(e2e::E2eState::default());
        e2e.lock()
            .set_client_ids(client.local_client_id(), client.e2e_client_ids().clone());
        let inner = Arc::new(Self {
            discovery: Mutex::new(Default::default()),
            control_timeout,
            endpoint: PathBuf::new(),
            name,
            config: Mutex::new(None),
            client: RwLock::new(client.clone()),
            last_session: Mutex::new(session),
            control: AtomicU8::new(ControlState::Online as u8),
            control_transition: Mutex::new(ControlTransition::default()),
            shutdown_tx,
            pools,
            direct,
            interfaces,
            e2e_configs,
            e2e,
            field_serial: Mutex::new(()),
            identity: TEST_IDS.fetch_add(1, Ordering::Relaxed),
            book: Mutex::new(Book::default()),
            administration: Mutex::new(()),
            loss_reservation: Mutex::new(None),
            changed: Condvar::new(),
            closed: AtomicBool::new(false),
        });
        inner.direct.bind_app(client);
        inner
    }
}
/// One configured business application. Methods use ordinary calling threads;
/// discovery, subscription, calls and publication submissions are nonwaiting.
/// Business, control, results and diagnostics use separate bounded worker lanes.
#[derive(Clone)]
pub struct Application {
    inner: Arc<Inner>,
}
impl Application {
    /// Async first-class entry. Connects to the daemon at `endpoint`, attaches the
    /// configuration and arms discovery. Initialization completes once; there is no
    /// half-initialized object.
    pub async fn connect(
        endpoint: impl AsRef<Path>,
        name: impl Into<String>,
        config: Config,
    ) -> Result<Self, Error> {
        config.apply_logging()?;
        let endpoint = endpoint.as_ref().to_owned();
        let name = name.into();
        let timeout = config.control_timeout;
        let workers = config.workers;
        let pools = SdkPools::new(workers, config.thread_start_hook.clone())?;
        let connect_pools = pools.clone();
        let handle = pools.io.handle()?;
        let result = handle
            .spawn(async move {
                let connect = Self::connect_impl(
                    endpoint.clone(),
                    name.clone(),
                    config.into_text(),
                    timeout,
                    connect_pools,
                );
                let result = tokio::time::timeout(timeout, connect)
                    .await
                    .map_err(|_| err(ErrorCode::Timeout, "connect deadline elapsed"))
                    .and_then(|r| r);
                if let Err(e) = &result {
                    app_log::warn(
                        "sdk.connect",
                        format_args!(
                            "app={name:?} endpoint={endpoint:?} stage=initialization_failed error={:?} reason={}",
                            e.code,
                            local_cause(e)
                        ),
                    );
                    flush_file().await;
                }
                result
            })
            .await
            .map_err(|_| err(ErrorCode::Disconnected, "connect task stopped"))?;
        if result.is_err() {
            pools.shutdown();
        }
        result
    }

    /// Blocking convenience wrapper. Runs initialization on the application's
    /// own pool, so it is safe to call from any thread including an async runtime.
    pub fn connect_blocking(
        endpoint: impl AsRef<Path>,
        name: impl Into<String>,
        config: Config,
    ) -> Result<Self, Error> {
        config.apply_logging()?;
        let path = endpoint.as_ref().to_owned();
        let name = name.into();
        let timeout = config.control_timeout;
        let pools = SdkPools::new(config.workers, config.thread_start_hook.clone())?;
        let connect_pools = pools.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        pools.io.handle()?.spawn(async move {
            let connect = Self::connect_impl(
                path.clone(),
                name.clone(),
                config.into_text(),
                timeout,
                connect_pools,
            );
            let result = tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| err(ErrorCode::Timeout, "connect deadline elapsed"))
                .and_then(|r| r);
            if let Err(e) = &result {
                app_log::warn(
                    "sdk.connect",
                    format_args!(
                        "app={name:?} endpoint={path:?} stage=initialization_failed error={:?} reason={}",
                        e.code,
                        local_cause(e)
                    ),
                );
                flush_file().await;
            }
            let _ = tx.try_send(result);
        });
        // The connection still has its original deadline; allow the failure record
        // to finish writing before a short-lived blocking caller can exit.
        let wait = timeout.saturating_add(app_log::FLUSH_TIMEOUT);
        let result = rx
            .recv_timeout(wait)
            .map_err(|_| err(ErrorCode::Timeout, "connect deadline elapsed"))?;
        if result.is_err() {
            pools.shutdown();
        }
        result
    }
    async fn connect_impl(
        path: PathBuf,
        name: String,
        config: String,
        timeout: Duration,
        pools: Arc<SdkPools>,
    ) -> Result<Self, Error> {
        let (interfaces, remote_services) = Self::interfaces(&name, &config)?;
        let client = Client::connect_async(&path, &name, &config, pools.io.clone()).await?;
        client.submit(Command::RequireServiceTokens)?.await?;
        Self::spawn_dispatcher(
            path,
            name,
            config,
            client,
            interfaces,
            remote_services,
            timeout,
            pools,
        )
    }
    fn interfaces(
        name: &str,
        config: &str,
    ) -> Result<
        (
            HashMap<ServiceId, ServiceContract>,
            std::collections::HashSet<ServiceId>,
        ),
        Error,
    > {
        let doc = ConfigDocument::parse(name, config)
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, e.to_string()))?;
        let mut interfaces = HashMap::new();
        let mut remote_services = std::collections::HashSet::new();
        for (is_remote, mut interface) in doc
            .services
            .into_iter()
            .map(|s| (false, s.contract))
            .chain(doc.remote_services.into_iter().map(|s| (true, s.contract)))
        {
            interface.normalize();
            // The SDK dispatches by member ID. Ports are resolved by the daemon
            // and may differ between a provider and a consumer of this contract.
            interface.udp_port = None;
            interface.tcp_port = None;
            let service = ServiceId {
                service_id: interface.service_id,
                instance_id: interface.instance_id,
                major: interface.major,
                minor: interface.minor,
            };
            if is_remote {
                remote_services.insert(service);
            }
            if interfaces.values().any(|existing: &ServiceContract| {
                existing.service_id == interface.service_id
                    && existing.instance_id == interface.instance_id
                    && existing.major == interface.major
                    && existing.domain != interface.domain
            }) {
                return Err(err(
                    ErrorCode::InvalidConfig,
                    "a public service identity must bind to one domain per application",
                ));
            }
            match interfaces.entry(service) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(interface);
                }
                std::collections::hash_map::Entry::Occupied(mut entry) => {
                    // The consumer supplies its own Source ID. It is not part of
                    // the provided wire contract, but it is needed to send calls.
                    let provided = entry.get_mut();
                    for (dst, src) in provided
                        .methods
                        .iter_mut()
                        .zip(&interface.methods)
                        .map(|(a, b)| (&mut a.e2e, &b.e2e))
                        .chain(
                            provided
                                .fields
                                .iter_mut()
                                .zip(&interface.fields)
                                .map(|(a, b)| (&mut a.e2e, &b.e2e)),
                        )
                    {
                        if let (Some(a), Some(b)) = (dst, src)
                            && a.source_id.is_none()
                        {
                            a.source_id = b.source_id;
                        }
                    }
                    if provided == &interface {
                        continue;
                    }
                    return Err(err(
                        ErrorCode::InvalidConfig,
                        "ambiguous service ID/instance in application configuration",
                    ));
                }
            }
        }
        Ok((interfaces, remote_services))
    }
    #[allow(clippy::too_many_arguments)]
    fn spawn_dispatcher(
        endpoint: PathBuf,
        name: String,
        config: String,
        client: Client,
        interfaces: HashMap<ServiceId, ServiceContract>,
        remote_services: std::collections::HashSet<ServiceId>,
        control_timeout: Duration,
        pools: Arc<SdkPools>,
    ) -> Result<Self, Error> {
        let client = Arc::new(client);
        let session = client.session();
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        let direct = Arc::new(direct::DirectManager::new(
            name.clone(),
            session,
            pools.clone(),
        ));
        static IDENTITIES: AtomicU64 = AtomicU64::new(1);
        let loss_reservation = Mutex::new(Some(pools.diagnostics.reserve_loss()?));
        let e2e_configs = e2e::build_config_map(&interfaces);
        let e2e = Mutex::new(e2e::E2eState::default());
        {
            let mut state = e2e.lock();
            state.set_client_ids(client.local_client_id(), client.e2e_client_ids().clone());
            state.set_remote_services(remote_services);
        }
        let inner = Arc::new(Inner {
            discovery: Mutex::new(Default::default()),
            control_timeout,
            endpoint,
            name,
            config: Mutex::new(Some(config)),
            client: RwLock::new(client.clone()),
            last_session: Mutex::new(session),
            control: AtomicU8::new(ControlState::Online as u8),
            control_transition: Mutex::new(ControlTransition::default()),
            shutdown_tx,
            pools,
            direct,
            interfaces,
            e2e_configs,
            e2e,
            field_serial: Mutex::new(()),
            identity: IDENTITIES.fetch_add(1, Ordering::Relaxed),
            book: Mutex::new(Book::default()),
            administration: Mutex::new(()),
            loss_reservation,
            changed: Condvar::new(),
            closed: AtomicBool::new(false),
        });
        inner.direct.bind_app(client.clone());
        Self::attach_client_loop(&inner, client)?;
        Ok(Self { inner })
    }
    fn attach_client_loop(inner: &Arc<Inner>, client: Arc<Client>) -> Result<(), Error> {
        let weak = Arc::downgrade(inner);
        let _ = client.inner.application.set(weak.clone());
        let runtime = inner.pools.io.handle()?;
        runtime.spawn(client.clone().run_deadlines());
        runtime.spawn(async move {
            loop {
                let event = client.next_event_async(Duration::from_secs(1)).await;
                let Some(inner) = weak.upgrade() else { break };
                if inner.closed.load(Ordering::Acquire) {
                    break;
                }
                match event {
                    Ok(Event::Closed { reason }) => {
                        inner.connection_closed(&client, reason.into());
                        break;
                    }
                    Ok(event) => inner.dispatch(&client.inner, event),
                    Err(e) if e.code == ErrorCode::Timeout => {}
                    Err(error) => {
                        inner.connection_closed(&client, error);
                        break;
                    }
                }
            }
        });
        Ok(())
    }
    /// Match the complete public identity against this application configuration.
    /// Minor is part of the exact identity; a caller-supplied minor must not be
    /// silently normalized to the configured value.
    fn interface(&self, service: ServiceId) -> Result<(ServiceId, &ServiceContract), Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(err(ErrorCode::Disconnected, "application is closed"));
        }
        self.inner
            .interfaces
            .iter()
            .find(|(id, _)| **id == service)
            .map(|(id, config)| (*id, config))
            .ok_or_else(|| err(ErrorCode::NotOwner, "service not declared by application"))
    }
    fn execute(&self, command: Command) -> Result<Reply, Error> {
        self.inner
            .client()
            .execute(command, self.inner.control_timeout)
    }
    fn handle(&self, command: Command) -> Result<u64, Error> {
        let client = self.inner.client();
        self.handle_on(&client, command)
    }
    fn handle_on(&self, client: &Arc<Client>, command: Command) -> Result<u64, Error> {
        let deadline = Instant::now()
            .checked_add(self.inner.control_timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "management deadline too large"))?;
        let operation = client.submit(command)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        // The task, rather than the blocking caller, owns an accepted creation.
        // A local deadline never discards a later successful daemon allocation.
        let task_client = client.clone();
        self.inner.pools.io.handle()?.spawn(async move {
            let result = resource_result(
                operation,
                task_client.clone(),
                deadline.saturating_duration_since(Instant::now()),
            )
            .await;
            if let Err(std::sync::mpsc::SendError(Ok(Reply::Handle { handle }))) = tx.send(result) {
                cleanup_handle(&task_client, handle);
            }
        });
        match rx
            .recv()
            .map_err(|_| err(ErrorCode::Disconnected, "management task stopped"))??
        {
            Reply::Handle { handle }
                if self.is_connected()
                    && !client.is_closed()
                    && Arc::ptr_eq(&self.inner.client(), client) =>
            {
                Ok(handle)
            }
            Reply::Handle { handle } => {
                cleanup_handle(client, handle);
                Err(err(ErrorCode::Disconnected, "application connection ended"))
            }
            _ => Err(err(ErrorCode::InvalidMessage, "expected resource handle")),
        }
    }
    fn release_handle(&self, handle: u64) -> Result<(), Error> {
        match self.execute(Command::Release { handle }) {
            Ok(Reply::Accepted) => Ok(()),
            // A previous timed-out Release may already have completed. Handles
            // are unique within this application session, so this confirms removal.
            Err(error) if error.code == ErrorCode::AlreadyReleased => Ok(()),
            Err(error) => Err(error),
            _ => Err(err(
                ErrorCode::InvalidMessage,
                "expected release acknowledgement",
            )),
        }
    }
    fn token(&self, token: &ServiceToken) -> Result<&ServiceContract, Error> {
        if token.0.owner != self.inner.identity {
            return Err(err(
                ErrorCode::NotOwner,
                "service token belongs to another application",
            ));
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        Ok(self.interface(token.0.interface)?.1)
    }
    /// Control-operation deadline shared with language bindings.
    pub fn control_timeout(&self) -> Duration {
        self.inner.control_timeout
    }
    #[cfg(all(test, unix))]
    pub(super) fn results_semaphores_for_test(
        &self,
    ) -> (&Arc<tokio::sync::Semaphore>, &Arc<tokio::sync::Semaphore>) {
        (
            &self.inner.pools.results.slots,
            &self.inner.pools.results.bytes,
        )
    }
    pub fn control_state(&self) -> ControlState {
        if self.inner.closed.load(Ordering::Acquire) || self.inner.client().is_closed() {
            ControlState::Offline
        } else {
            self.inner.control()
        }
    }
    pub fn is_connected(&self) -> bool {
        self.control_state() == ControlState::Online
    }
    #[cfg(all(test, unix))]
    pub(in crate::engine) fn publication_slots_for_test(
        &self,
    ) -> (&Arc<tokio::sync::Semaphore>, &Arc<tokio::sync::Semaphore>) {
        (
            &self.inner.pools.business.incoming_slots,
            &self.inner.pools.results.slots,
        )
    }
    #[cfg(all(test, unix))]
    pub(crate) fn direct_grant_count_for_test(&self) -> usize {
        self.inner.direct.grant_count()
    }
    #[cfg(all(test, unix))]
    pub(crate) fn direct_connection_count_for_test(&self) -> usize {
        self.inner.direct.connection_count()
    }
    #[cfg(all(test, unix))]
    pub(crate) fn add_business_incoming_slots_for_test(&self, extra: usize) {
        self.inner.pools.business.incoming_slots.add_permits(extra);
    }
    #[cfg(all(test, unix))]
    pub(crate) fn lane_io_threads_for_test(
        &self,
    ) -> (Option<std::thread::ThreadId>, Option<std::thread::ThreadId>) {
        self.inner.client().lane_io_threads()
    }
    #[cfg(all(test, unix))]
    pub(crate) fn direct_connection_io_threads_for_test(
        &self,
    ) -> Vec<Option<std::thread::ThreadId>> {
        self.inner.direct.connection_io_threads()
    }
    pub fn method_path(&self, token: &ServiceToken, method: u16) -> MethodPathStatus {
        if self.inner.closed.load(Ordering::Acquire) {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::AppClosed,
            };
        }
        if token.0.owner != self.inner.identity {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::WrongTokenOwner,
            };
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::TokenReleased,
            };
        }
        if validate_method_id(method).is_err() {
            return MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::InvalidMethod,
            };
        }
        let control = self.control_state();
        if control == ControlState::Online && self.inner.direct.route_status(token.0.handle, method)
        {
            return MethodPathStatus {
                route: MethodRoute::DirectOnline,
                reason: UnavailableReason::None,
            };
        }
        match control {
            ControlState::Online => MethodPathStatus {
                route: MethodRoute::Centralized,
                reason: UnavailableReason::None,
            },
            ControlState::Reconciling => MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::ControlReconciling,
            },
            ControlState::Offline => MethodPathStatus {
                route: MethodRoute::Unavailable,
                reason: UnavailableReason::ControlOffline,
            },
        }
    }
    pub fn event_path(&self, token: &ServiceToken, event: u16) -> EventPathStatus {
        if self.inner.closed.load(Ordering::Acquire) {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::AppClosed,
            };
        }
        if token.0.owner != self.inner.identity {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::WrongTokenOwner,
            };
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::TokenReleased,
            };
        }
        if validate_event_id(event).is_err() {
            return EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::InvalidEvent,
            };
        }
        match self.control_state() {
            ControlState::Reconciling => EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::ControlReconciling,
            },
            ControlState::Offline => EventPathStatus {
                route: EventRoute::Unavailable,
                reason: UnavailableReason::ControlOffline,
            },
            ControlState::Online => {
                let subscription = {
                    let book = self.inner.book.lock();
                    match book
                        .event_subscriptions
                        .get(&(token.0.local_id, event))
                        .copied()
                    {
                        None => None,
                        Some(0) => Some((0, SubscriptionState::PendingAck)),
                        Some(handle) => {
                            let state = book
                                .subscriptions
                                .get(&handle)
                                .map(|(_, s)| *s)
                                .unwrap_or(SubscriptionState::PendingAck);
                            Some((handle, state))
                        }
                    }
                };
                match subscription {
                    None => EventPathStatus {
                        route: EventRoute::Unavailable,
                        reason: UnavailableReason::NotSubscribed,
                    },
                    Some((sub_handle, SubscriptionState::Active)) if sub_handle != 0 => {
                        if self
                            .inner
                            .direct
                            .event_route_status(token.0.handle, sub_handle, event)
                        {
                            EventPathStatus {
                                route: EventRoute::DirectOnline,
                                reason: UnavailableReason::None,
                            }
                        } else {
                            EventPathStatus {
                                route: EventRoute::Centralized,
                                reason: UnavailableReason::None,
                            }
                        }
                    }
                    Some(_) => EventPathStatus {
                        route: EventRoute::Unavailable,
                        reason: UnavailableReason::SubscriptionInactive,
                    },
                }
            }
        }
    }
    pub fn set_data_loss_handler(
        &self,
        handler: impl Fn(u64) + Send + Sync + 'static,
    ) -> Result<(), Error> {
        if !self.is_connected() {
            return Err(err(ErrorCode::Disconnected, "application is closed"));
        }
        self.inner.book.lock().data_loss = Some(Arc::new(handler));
        Ok(())
    }
    /// Stop communication and fail in-flight requests. Idempotent. `shutdown` does
    /// not force user callbacks to finish; Rust closures are reclaimed when safe.
    pub async fn shutdown(&self) -> Result<(), Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let app = self.clone();
        let handle = match self.inner.pools.io.handle() {
            Ok(h) => h,
            Err(_) if self.inner.closed.load(Ordering::Acquire) => return Ok(()),
            Err(e) => return Err(e),
        };
        match handle
            .spawn(async move { app.shutdown_inner().await })
            .await
        {
            Ok(result) => result,
            Err(e) if e.is_cancelled() && self.inner.closed.load(Ordering::Acquire) => Ok(()),
            Err(_) => Err(err(ErrorCode::Disconnected, "shutdown task stopped")),
        }
    }
    async fn shutdown_inner(&self) -> Result<(), Error> {
        // Only the winning caller may close the IPC streams and stop the I/O
        // pool; concurrent losers must not tear down the transport while Close
        // is still in flight.
        if self.inner.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let client = self.inner.client();
        let result = {
            self.inner.shutdown_tx.send_replace(true);
            self.inner.config.lock().take();
            if self.inner.control_offline() {
                Ok(())
            } else {
                match client.submit(Command::Close) {
                    // Closing either physical IPC stream may win the Close ACK. The
                    // local close still completes; accepted work is failed.
                    Ok(operation) => {
                        match tokio::time::timeout(self.inner.control_timeout, operation)
                            .await
                            .unwrap_or_else(|_| {
                                Err(err(ErrorCode::Timeout, "shutdown deadline elapsed"))
                            }) {
                            Ok(_) => Ok(()),
                            Err(error) if error.code == ErrorCode::Disconnected => Ok(()),
                            Err(error) => Err(error),
                        }
                    }
                    Err(error) if error.code == ErrorCode::Disconnected => Ok(()),
                    Err(error) => Err(error),
                }
            }
        };
        self.finish_close();
        client.inner.info(
            "sdk.session",
            format_args!(
                "state=shutdown error={:?}",
                result.as_ref().err().map(|e| &e.code)
            ),
        );
        flush_file().await;
        // The caller can time out or drop its future while Close is in flight.
        // The shutdown task owns the stop signal even if nobody awaits it.
        self.inner.pools.shutdown_io_and_signal_callbacks();
        result
    }
    /// Blocking convenience wrapper for [`Application::shutdown`]. Safe from any thread.
    pub fn shutdown_blocking(&self) -> Result<(), Error> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        let app = self.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let handle = match self.inner.pools.io.handle() {
            Ok(h) => h,
            Err(_) if self.inner.closed.load(Ordering::Acquire) => return Ok(()),
            Err(e) => return Err(e),
        };
        handle.spawn(async move {
            let _ = tx.try_send(app.shutdown_inner().await);
        });
        use std::sync::mpsc::RecvTimeoutError;
        match rx.recv_timeout(
            self.inner
                .control_timeout
                .saturating_add(Duration::from_secs(1)),
        ) {
            Ok(result) => result,
            Err(RecvTimeoutError::Disconnected) if self.inner.closed.load(Ordering::Acquire) => {
                Ok(())
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(err(ErrorCode::Disconnected, "shutdown task stopped"))
            }
            Err(RecvTimeoutError::Timeout) => {
                Err(err(ErrorCode::Timeout, "shutdown deadline elapsed"))
            }
        }
    }
    fn finish_close(&self) {
        self.inner.close_discovery(None);
        self.inner.direct.shutdown_all();
        self.inner.client().inner.fail();
        let mut book = self.inner.book.lock();
        for token in book.tokens.values() {
            token.0.alive.store(false, Ordering::Release);
        }
        *book = Book::default();
        drop(book);
        self.inner.loss_reservation.lock().take();
        self.inner.changed.notify_all();
    }
    /// Register an exact method or a catch-all over configured ordinary methods.
    /// Exact registrations override Any; Field accessors remain Field-owned.
    pub fn register_request_handler<F, R>(
        &self,
        service: ServiceId,
        method: impl Into<Method>,
        handler: F,
    ) -> Result<(), Error>
    where
        F: Fn(ApplicationRequest) -> R + Send + Sync + 'static,
        R: Into<HandlerResult>,
    {
        let selector = method.into();
        self.register_request_callback(
            service,
            selector,
            Arc::new(move |request, response| {
                handlers::invoke(&handler, request, response);
            }),
        )
        .inspect_err(|e| {
            self.inner.client().inner.warn(
                "sdk.registration",
                format_args!(
                    "action=register svc=0x{:04x} inst=0x{:04x} major={} selector={selector:?} error={:?} reason={}",
                    service.service_id,
                    service.instance_id,
                    service.major,
                    e.code,
                    local_cause(e)
                ),
            )
        })
    }

    fn register_request_callback(
        &self,
        service: ServiceId,
        selector: Method,
        handler: RequestHandler,
    ) -> Result<(), Error> {
        if let Method::Exact(method) = selector {
            validate_method_id(method)?;
        }
        if !self.is_connected() {
            return Err(err(ErrorCode::Disconnected, "daemon control offline"));
        }
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        let methods: Vec<_> = interface
            .methods
            .iter()
            .filter(|method| {
                !interface
                    .fields
                    .iter()
                    .any(|field| field.getter == Some(method.id) || field.setter == Some(method.id))
            })
            .filter(|method| match selector {
                Method::Exact(id) => method.id == id,
                Method::Any => true,
            })
            .map(|method| method.id)
            .collect();
        if matches!(selector, Method::Exact(_)) && methods.is_empty() {
            return Err(err(ErrorCode::InvalidConfig, "method not declared"));
        }
        let book = self.inner.book.lock();
        if book.request_handlers.contains_key(&(service, selector)) {
            return Err(err(
                ErrorCode::Conflict,
                "method handler already registered",
            ));
        }
        let missing: Vec<_> = methods
            .iter()
            .copied()
            .filter(|method| !book.requests.contains_key(&(service, *method)))
            .collect();
        drop(book);
        let client = self.inner.client();
        let mut acquired = Vec::new();
        for method in missing {
            match self.handle(Command::RegisterMethod {
                service: service_key.clone(),
                method,
            }) {
                Ok(handle) => acquired.push((method, handle)),
                Err(error) => {
                    for (_, handle) in acquired {
                        if self.release_handle(handle).is_err() {
                            cleanup_handle(&client, handle);
                        }
                    }
                    return Err(error);
                }
            }
        }
        let mut book = self.inner.book.lock();
        book.request_handlers
            .insert((service, selector), handler.clone());
        for (method, handle) in acquired {
            book.requests
                .insert((service, method), (handle, handler.clone()));
        }
        for method in methods {
            let selected = book
                .request_handlers
                .get(&(service, Method::Exact(method)))
                .or_else(|| book.request_handlers.get(&(service, Method::Any)))
                .unwrap()
                .clone();
            let route = book.requests.get_mut(&(service, method)).unwrap();
            route.1 = selected;
            client.inner.info(
                "sdk.registration",
                format_args!(
                    "action=registered svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} handle={}",
                    service.service_id, service.instance_id, service.major, route.0
                ),
            );
        }
        Ok(())
    }
    pub fn unregister_request_handler(
        &self,
        service: ServiceId,
        method: impl Into<Method>,
    ) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let selector = method.into();
        if let Method::Exact(method) = selector {
            validate_method_id(method)?;
        }
        let book = self.inner.book.lock();
        let handler = book
            .request_handlers
            .get(&(service, selector))
            .ok_or_else(|| err(ErrorCode::StaleHandle, "handler not registered"))?;
        // Registration and installed routes own references too. Only additional
        // references indicate queued/running callbacks or outstanding senders.
        let owned = 1 + book
            .requests
            .values()
            .filter(|(_, h)| Arc::ptr_eq(h, handler))
            .count();
        if Arc::strong_count(handler) > owned {
            return Err(err(ErrorCode::Conflict, "handler has in-flight callbacks"));
        }
        let handler = handler.clone();
        let affected: Vec<_> = book
            .requests
            .iter()
            .filter(|((s, _), (_, h))| *s == service && Arc::ptr_eq(h, &handler))
            .map(|((_, method), _)| *method)
            .collect();
        let mut release = Vec::new();
        let mut fallbacks = Vec::new();
        for method in &affected {
            let fallback = [Method::Exact(*method), Method::Any]
                .into_iter()
                .filter(|candidate| *candidate != selector)
                .find_map(|candidate| book.request_handlers.get(&(service, candidate)).cloned());
            if let Some(fallback) = fallback {
                fallbacks.push((*method, fallback));
            } else {
                release.push((*method, book.requests[&(service, *method)].0));
            }
        }
        drop(book);
        let release_methods: Vec<u16> = release.iter().map(|(m, _)| *m).collect();
        if !release_methods.is_empty() {
            let mut e2e = self.inner.e2e.lock();
            for &m in &release_methods {
                e2e.release_server_member(service, m);
            }
        }
        if !release_methods.is_empty() {
            self.inner
                .direct
                .revoke_provider_methods(service, &release_methods);
        }
        let online = self.is_connected();
        let mut result = Ok(());
        for (method, handle) in release {
            if online {
                match self.release_handle(handle) {
                    Ok(()) => {
                        let mut book = self.inner.book.lock();
                        book.requests.remove(&(service, method));
                    }
                    Err(error) if result.is_ok() => result = Err(error),
                    Err(_) => {}
                }
            } else {
                self.inner.book.lock().requests.remove(&(service, method));
            }
        }
        let mut book = self.inner.book.lock();
        result?;
        // IPC acknowledgement and business callbacks use separate lanes. A new
        // callback may have arrived while Release was waiting; retain the selector
        // until that work finishes rather than free its C context prematurely.
        let owned = 2 + book
            .requests
            .values()
            .filter(|(_, current)| Arc::ptr_eq(current, &handler))
            .count();
        if Arc::strong_count(&handler) > owned {
            return Err(err(ErrorCode::Conflict, "handler has in-flight callbacks"));
        }
        book.request_handlers.remove(&(service, selector));
        self.inner.client().inner.info(
            "sdk.registration",
            format_args!(
                "action=unregistered svc=0x{:04x} inst=0x{:04x} major={} selector={selector:?}",
                service.service_id, service.instance_id, service.major
            ),
        );
        for (method, fallback) in fallbacks {
            if let Some(request) = book.requests.get_mut(&(service, method)) {
                request.1 = fallback;
            }
        }
        drop(book);
        Ok(())
    }
    pub fn offer_service(&self, service: ServiceId) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        let pending_generation = {
            let mut book = self.inner.book.lock();
            if book.offers.contains_key(&service) {
                book.open_local_offer(service);
                return Ok(());
            }
            // Open local admission before `Command::Provide`: the daemon advertises
            // the service and may route an inbound `Event::Invoke` on the data lane
            // before `Reply::Handle` returns on the control lane.
            book.begin_pending_offer(service)
        };
        let handle = match self.handle(Command::Provide {
            service: service_key.clone(),
        }) {
            Ok(handle) => handle,
            Err(error) => {
                self.inner
                    .book
                    .lock()
                    .cancel_pending_offer(service, pending_generation);
                return Err(error);
            }
        };
        let mut book = self.inner.book.lock();
        let session_binding = book.current_session_binding();
        let offer_period = book.open_local_offer(service);
        book.offers.insert(
            service,
            OfferBinding {
                handle,
                session_binding,
                offer_period,
            },
        );
        drop(book);
        self.inner.client().inner.info(
            "sdk.service",
            format_args!(
                "action=offer svc=0x{:04x} inst=0x{:04x} major={} handle={handle}",
                service.service_id, service.instance_id, service.major
            ),
        );
        Ok(())
    }
    pub fn stop_offer_service(&self, service: ServiceId) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let (offer, handles) = {
            let mut book = self.inner.book.lock();
            let is_offered =
                book.local_offers.contains_key(&service) || book.offers.contains_key(&service);
            if !is_offered {
                return Err(err(ErrorCode::StaleHandle, "service is not offered"));
            }
            // Stop local admission immediately before notifying peers or daemon.
            book.local_offers.remove(&service);
            let offer = book.offers.get(&service).map(|b| b.handle);
            let handles: Vec<_> = book
                .publications
                .iter()
                .filter(|((s, _), _)| *s == service)
                .map(|(key, handle)| (*key, *handle))
                .collect();
            (offer, handles)
        };
        self.inner.direct.revoke_provider_service(service);
        self.inner.e2e.lock().release_server_service(service);
        let online = self.is_connected();
        if !online {
            let mut book = self.inner.book.lock();
            book.offers.remove(&service);
            book.publications.retain(|(s, _), _| *s != service);
            drop(book);
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer_offline svc=0x{:04x} inst=0x{:04x} major={}",
                    service.service_id, service.instance_id, service.major
                ),
            );
            return Ok(());
        }
        // Commit each acknowledged removal. If any Release fails, retain the
        // daemon offer and remaining publication handles so stopping can be retried.
        for (key, handle) in handles {
            self.release_handle(handle)?;
            self.inner.book.lock().publications.remove(&key);
        }
        if let Some(offer) = offer {
            self.release_handle(offer)?;
        }
        let mut book = self.inner.book.lock();
        book.offers.remove(&service);
        drop(book);
        if let Some(offer) = offer {
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer svc=0x{:04x} inst=0x{:04x} major={} handle={offer}",
                    service.service_id, service.instance_id, service.major
                ),
            );
        } else {
            self.inner.client().inner.info(
                "sdk.service",
                format_args!(
                    "action=stop_offer svc=0x{:04x} inst=0x{:04x} major={}",
                    service.service_id, service.instance_id, service.major
                ),
            );
        }
        Ok(())
    }
    /// Register continuous discovery without waiting for any service or daemon response.
    /// Available callbacks carry a fresh, daemon-validated token for that availability epoch.
    fn start_discovery_lane(&self, service: ServiceId) -> Result<u64, Error> {
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        static WATCH_IDS: AtomicU64 = AtomicU64::new(1);
        let serial = WATCH_IDS.fetch_add(1, Ordering::Relaxed);
        {
            let mut book = self.inner.book.lock();
            if book.watches.contains_key(&service) {
                return Err(err(
                    ErrorCode::Conflict,
                    "service discovery already registered",
                ));
            }
            book.watches.insert(
                service,
                ServiceWatch {
                    serial,
                    key: service_key.clone(),
                    find: None,
                    usage: None,
                    reported: None,
                    desired: None,
                    revision: 0,
                    wake: 0,
                    token: None,
                },
            );
        }
        let client = self.inner.client();
        let find = match client.submit(Command::Find {
            domain: service_key.domain.clone(),
            service_id: service.service_id,
            instance_id: Some(service.instance_id),
            major: Some(service_key.major),
            minor: None,
        }) {
            Ok(op) => op,
            Err(e) => {
                self.inner.book.lock().watches.remove(&service);
                return Err(e);
            }
        };
        let usage = client.submit(Command::Use {
            service: service_key,
        });
        let weak = Arc::downgrade(&self.inner);
        let find_client = client.clone();
        let timeout = self.inner.control_timeout;
        self.inner.pools.io.handle()?.spawn(async move {
            let result = resource_result(find, find_client.clone(), timeout).await;
            if let Some(inner) = weak.upgrade() {
                inner.watch_handle(service, serial, true, result)
            } else if let Ok(Reply::Handle { handle }) = result {
                cleanup_handle(&find_client, handle);
            }
        });
        match usage {
            Ok(operation) => {
                let weak = Arc::downgrade(&self.inner);
                let usage_client = client.clone();
                let timeout = self.inner.control_timeout;
                self.inner.pools.io.handle()?.spawn(async move {
                    let result = resource_result(operation, usage_client.clone(), timeout).await;
                    if let Some(inner) = weak.upgrade() {
                        inner.watch_handle(service, serial, false, result)
                    } else if let Ok(Reply::Handle { handle }) = result {
                        cleanup_handle(&usage_client, handle);
                    }
                });
                Ok(serial)
            }
            Err(e) => {
                self.stop_discovery_lane(service)?;
                Err(e)
            }
        }
    }
    /// Stop discovery and invalidate/release its automatically issued token and subscriptions.
    fn stop_discovery_lane(&self, service: ServiceId) -> Result<(), Error> {
        let watch = self
            .inner
            .book
            .lock()
            .watches
            .remove(&service)
            .ok_or_else(|| {
                err(
                    ErrorCode::StaleHandle,
                    "service discovery is not registered",
                )
            })?;
        if let Some(token) = watch.token {
            self.inner.retire_token(&token);
        }
        let client = self.inner.client();
        for handle in [watch.find, watch.usage].into_iter().flatten() {
            cleanup_handle(&client, handle);
        }
        Ok(())
    }

    pub fn release_service(&self, token: &ServiceToken) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        if token.0.owner != self.inner.identity {
            return Err(err(ErrorCode::NotOwner, "token owner"));
        }
        if token.0.watched {
            return Err(err(
                ErrorCode::NotOwner,
                "discovery owns this token; use stop_watch_service",
            ));
        }
        let offline = !self.is_connected();
        if token.0.alive.load(Ordering::Acquire) {
            self.inner.forget_token(token);
            self.inner.direct.revoke_token_grants(token.0.handle);
        }
        if !offline && !token.0.daemon_released.load(Ordering::Acquire) {
            // Only release a handle that belongs to the currently online session.
            // If daemon release fails, local access remains closed and retry re-attempts release.
            if token.0.session == self.inner.client().session() {
                self.release_handle(token.0.handle)?;
            }
            token.0.daemon_released.store(true, Ordering::Release);
        }
        Ok(())
    }
    /// Wait for callbacks accepted under an invalidated service token. On success
    /// all associated handler captures can be released, without closing the app.
    pub fn drain_service_callbacks(
        &self,
        token: &ServiceToken,
        timeout: Duration,
    ) -> Result<(), Error> {
        if token.0.owner != self.inner.identity {
            return Err(err(ErrorCode::NotOwner, "token owner"));
        }
        if token.0.alive.load(Ordering::Acquire) {
            return Err(err(
                ErrorCode::Conflict,
                "stop service access before draining",
            ));
        }
        let end = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(err(
                ErrorCode::Disconnected,
                "use app shutdown to drain a closed connection",
            ));
        }
        token.0.callbacks.wait(end)
    }
    pub fn register_method_result_handler(
        &self,
        token: &ServiceToken,
        method: u16,
        handler: impl Fn(MethodResult) + Send + Sync + 'static,
    ) -> Result<(), Error> {
        validate_method_id(method)?;
        let interface = self.token(token)?;
        if !interface.methods.iter().any(|m| m.id == method)
            && !interface
                .fields
                .iter()
                .any(|f| f.getter == Some(method) || f.setter == Some(method))
        {
            return Err(err(
                ErrorCode::InvalidConfig,
                "method/accessor not declared",
            ));
        }
        let mut book = self.inner.book.lock();
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        if book.results.contains_key(&(token.0.local_id, method)) {
            return Err(err(
                ErrorCode::Conflict,
                "result handler already registered",
            ));
        }
        book.results
            .insert((token.0.local_id, method), Arc::new(handler));
        Ok(())
    }
    pub fn unregister_method_result_handler(
        &self,
        token: &ServiceToken,
        method: u16,
    ) -> Result<(), Error> {
        validate_method_id(method)?;
        self.token(token)?;
        let mut book = self.inner.book.lock();
        let handler = book
            .results
            .get(&(token.0.local_id, method))
            .ok_or_else(|| err(ErrorCode::StaleHandle, "result handler missing"))?;
        if Arc::strong_count(handler) > 1 {
            return Err(err(ErrorCode::Conflict, "result handler busy"));
        }
        book.results.remove(&(token.0.local_id, method));
        Ok(())
    }

    /// Submit one call with its own completion, reserving terminal callback capacity.
    pub fn call_with(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        on_result: Option<impl FnOnce(MethodResult) + Send + 'static>,
    ) -> Result<RequestId, Error> {
        self.submit_method(token, method, payload, timeout, context, || {
            let handler: ResultHandler = if let Some(on_result) = on_result {
                let completion = Mutex::new(Some(on_result));
                Arc::new(move |result| {
                    let callback = completion.lock().take();
                    if let Some(callback) = callback {
                        callback(result);
                    }
                })
            } else {
                self.inner
                    .book
                    .lock()
                    .results
                    .get(&(token.0.local_id, method))
                    .cloned()
                    .ok_or_else(|| {
                        err(
                            ErrorCode::InvalidMessage,
                            "call needs a completion or an explicitly registered result handler",
                        )
                    })?
            };
            Ok(MethodCompletion::Callback(handler))
        })
        .inspect_err(|e| self.log_call_rejection(token, method, e))
    }
    fn log_call_rejection(&self, token: &ServiceToken, method: u16, e: &Error) {
        let svc = token.service();
        self.inner.client().inner.warn(
            "sdk.call",
            format_args!(
                "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} handle={} error={:?} reason={}",
                svc.service_id,
                svc.instance_id,
                svc.major,
                token.0.handle,
                e.code,
                local_cause(e)
            ),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_method(
        &self,
        token: &ServiceToken,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        completion: impl FnOnce() -> Result<MethodCompletion, Error>,
    ) -> Result<RequestId, Error> {
        let service = token.service();
        validate_method_id(method)?;
        if token.0.owner != self.inner.identity {
            return Err(err(
                ErrorCode::NotOwner,
                "service token belongs to another application",
            ));
        }
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        let completion = completion()?;
        // O(1) caller direct fast path: zero book lock, zero ServiceKey, zero E2E
        // lookup, zero daemon hop, and no replay after control loss.
        if self.control_state() == ControlState::Online {
            match self.inner.direct.try_submit_call(
                &self.inner,
                token.0.handle,
                token.0.session,
                &token.0.callbacks,
                service,
                &self.inner.interfaces[&token.0.interface],
                method,
                payload,
                timeout,
                context,
                completion,
            ) {
                Ok(id) => return Ok(id),
                Err(direct::DirectMiss::Err(e)) => return Err(e),
                Err(direct::DirectMiss::NoRoute(returned_payload, returned_completion)) => {
                    return self.submit_method_centralized(
                        token,
                        service,
                        method,
                        returned_payload,
                        timeout,
                        context,
                        returned_completion,
                    );
                }
            }
        }
        self.submit_method_centralized(
            token, service, method, payload, timeout, context, completion,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_method_centralized(
        &self,
        token: &ServiceToken,
        service: ServiceId,
        method: u16,
        payload: Payload,
        timeout: Duration,
        context: u64,
        completion: MethodCompletion,
    ) -> Result<RequestId, Error> {
        if self.inner.control_offline() {
            return Err(err(ErrorCode::Disconnected, "daemon control disconnected"));
        }
        self.token(token)?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        let timeout_ms = u64::try_from(timeout.as_millis())
            .map_err(|_| err(ErrorCode::InvalidMessage, "deadline too large"))?;
        let _book = self.inner.book.lock();
        if !token.0.alive.load(Ordering::Acquire) {
            return Err(err(ErrorCode::StaleHandle, "service token was released"));
        }
        let accepted_work = token.0.callbacks.acquire();
        let pool = self.inner.pools.results.clone();
        let reservation = pool.reserve(256)?;
        let interface = &self.inner.interfaces[&token.0.interface];
        let is_ff = interface
            .methods
            .iter()
            .any(|m| m.id == method && m.fire_and_forget);
        let e2e_cfg = self.inner.e2e_configs.get(&(service, method));
        let tx_stream = e2e_cfg
            .map(|cfg| {
                e2e::prepare_tx_stream(
                    &self.inner.e2e,
                    service,
                    cfg,
                    &interface.domain,
                    method,
                    false,
                )
            })
            .transpose()?;
        let mut tx_guard = tx_stream.as_ref().map(|tx| tx.lock());
        let (wire_prefix, protected_payload, reply_check) =
            if let (Some(cfg), Some(guard)) = (e2e_cfg, tx_guard.as_mut()) {
                guard.prepare_request(token.0.handle, service, cfg, method, is_ff, payload)?
            } else {
                (None, payload, None)
            };
        let timeout_check = reply_check.clone();
        let timeout_inner = self.inner.clone();
        let on_timeout = timeout_check.map(|check| -> Box<dyn FnOnce() -> E2eStatus + Send> {
            Box::new(move || timeout_inner.e2e.lock().record_reply_timeout(&check))
        });
        let verify_inner = self.inner.clone();
        let client = self.inner.client();
        let report_client = client.clone();
        let session = client.session();
        client.submit_method(Command::CallWithToken {
            handle: token.0.handle,
            method,
            payload: protected_payload,
            timeout_ms,
            wire_prefix,
        }, deadline, on_timeout, Box::new(move |request_id, result| {
            let (result, response_reservation, limit) = pool.charge_result_bytes(result);
            if let Some(limit) = limit {
                report_client.inner.report_rejection(
                    limit.kind,
                    limit.cause,
                    format_args!(
                        "stage=commit_result_bytes operation={request_id} used={} limit={} requested={}",
                        limit.used, limit.limit, limit.requested
                    ),
                );
            } else if response_reservation.is_some() {
                report_client.inner.maybe_recover(
                    ResourceKind::CallbackResultBytes,
                    ResourceCause::BytesExhausted,
                );
            }
            let mut e2e = None;
            let outcome = match result {
                Ok(Reply::Response {
                    message_type,
                    return_code,
                    payload,
                    wire_prefix,
                }) => match someipx_protocol::call::validate_reply_header(message_type, return_code)
                {
                    Ok(reply_kind) => {
                        let payload = if let Some(check) = &reply_check {
                            let (body, status) = e2e::verify_reply(
                                &verify_inner.e2e,
                                check,
                                service,
                                message_type,
                                return_code,
                                wire_prefix,
                                payload,
                            );
                            e2e = Some(status);
                            body
                        } else {
                            payload
                        };
                        RequestOutcome::Response(MethodResponse {
                            kind: match reply_kind {
                                someipx_protocol::call::ReplyKind::Response => {
                                    ResponseKind::Response
                                }
                                someipx_protocol::call::ReplyKind::Error => ResponseKind::Error,
                            },
                            return_code: ReturnCode::from(return_code),
                            payload,
                        })
                    }
                    Err(_) => {
                        RequestOutcome::Failed(err(ErrorCode::InvalidMessage, "invalid reply type"))
                    }
                },
                Ok(Reply::Accepted) => RequestOutcome::Sent,
                Err(e) => {
                    if e.code == ErrorCode::Timeout {
                        e2e = e.e2e;
                    }
                    RequestOutcome::Failed(e)
                },
                _ => {
                    RequestOutcome::Failed(err(ErrorCode::InvalidMessage, "unexpected call result"))
                }
            };
            static CALL_RESULT_RATE: someipx_observability::KeyedRateLimiter<2> =
                someipx_observability::KeyedRateLimiter::data_path();
            match &outcome {
                RequestOutcome::Failed(e) => {
                    if let Some(suppressed) = CALL_RESULT_RATE.check(0) {
                        app_log::warn(
                            "sdk.call",
                            format_args!(
                                "boot={} session={} operation={request_id} svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} stage=result error={:?} reason={}{}",
                                session.boot,
                                session.id,
                                service.service_id,
                                service.instance_id,
                                service.major,
                                e.code,
                                local_cause(e),
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                }
                RequestOutcome::Response(r) if r.wire_return_code() != 0 => {
                    if let Some(suppressed) = CALL_RESULT_RATE.check(1) {
                        app_log::warn(
                            "sdk.call",
                            format_args!(
                                "boot={} session={} operation={request_id} svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} stage=response rc=0x{:02x}{}",
                                session.boot,
                                session.id,
                                service.service_id,
                                service.instance_id,
                                service.major,
                                r.wire_return_code(),
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                }
                _ => {}
            }
            completion.deliver(
                MethodResult { e2e, request_id, context, outcome },
                &pool, reservation, response_reservation, accepted_work,
            );
        }))
    }
    pub fn cancel(&self, request: RequestId) -> Result<(), Error> {
        if request & super::methods::DIRECT_OP_BIT != 0 {
            return self.inner.direct.cancel(request);
        }
        let client = self.inner.client();
        if !client.method_pending(request) {
            return Err(err(ErrorCode::StaleHandle, "request is not pending"));
        }
        client.submit(Command::Cancel {
            operation: request,
            deadline_elapsed: false,
        })?;
        Ok(())
    }

    /// Atomically register event/state callbacks and enqueue a token-scoped subscription.
    /// This does not wait for SD acknowledgement and is safe in an Available callback.
    pub fn subscribe(
        &self,
        token: &ServiceToken,
        event: u16,
        on_event: impl Fn(EventNotification) + Send + Sync + 'static,
        on_state: impl Fn(SubscriptionStatus) + Send + Sync + 'static,
    ) -> Result<Subscription, Error> {
        self.submit_subscription(token, event, on_event, on_state)
            .inspect_err(|e| {
                let svc = token.service();
                self.inner.client().inner.warn(
                    "sdk.subscription",
                    format_args!(
                        "stage=local_admission svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} token={} error={:?} reason={}",
                        svc.service_id,
                        svc.instance_id,
                        svc.major,
                        token.0.handle,
                        e.code,
                        local_cause(e)
                    ),
                );
            })
    }
    fn submit_subscription(
        &self,
        token: &ServiceToken,
        event: u16,
        on_event: impl Fn(EventNotification) + Send + Sync + 'static,
        on_state: impl Fn(SubscriptionStatus) + Send + Sync + 'static,
    ) -> Result<Subscription, Error> {
        let (state_tx, state) =
            tokio::sync::watch::channel(SubscriptionStatus::State(SubscriptionState::PendingAck));
        let on_state = move |status: SubscriptionStatus| {
            state_tx.send_replace(status.clone());
            on_state(status);
        };
        validate_event_id(event)?;
        let interface = self.token(token)?;
        if self.inner.control_offline() {
            return Err(err(ErrorCode::Disconnected, "daemon control offline"));
        }
        if !interface.events.iter().any(|e| e.id == event) {
            return Err(err(ErrorCode::InvalidConfig, "event not declared"));
        }
        static CREATIONS: AtomicU64 = AtomicU64::new(1);
        let creation = CREATIONS.fetch_add(1, Ordering::Relaxed);
        let owner = token.0.local_id;
        let daemon_token = token.0.handle;
        // Start subscription workers on first subscription before registering or contacting the daemon.
        self.inner.pools.start_subscriptions()?;
        let state_handler: SubscriptionHandler = Arc::new(on_state);
        let creation_work = {
            let mut book = self.inner.book.lock();
            if !token.0.alive.load(Ordering::Acquire) {
                return Err(err(ErrorCode::StaleHandle, "service token was released"));
            }
            if book.events.contains_key(&(owner, event))
                || book.event_subscriptions.contains_key(&(owner, event))
            {
                return Err(err(
                    ErrorCode::Conflict,
                    "event already registered or subscribed",
                ));
            }
            book.events.insert((owner, event), Arc::new(on_event));
            book.subscription_handlers
                .insert((owner, event), state_handler.clone());
            book.event_subscriptions.insert((owner, event), 0);
            book.subscription_creations.insert((owner, event), creation);
            token.0.callbacks.acquire()
        };
        let client = self.inner.client();
        let operation = match client.submit(Command::SubscribeWithToken {
            handle: daemon_token,
            events: vec![event],
        }) {
            Ok(op) => op,
            Err(e) => {
                let mut book = self.inner.book.lock();
                book.events.remove(&(owner, event));
                book.subscription_handlers.remove(&(owner, event));
                book.event_subscriptions.remove(&(owner, event));
                book.subscription_creations.remove(&(owner, event));
                return Err(e);
            }
        };
        let weak = Arc::downgrade(&self.inner);
        let subscription_token = token.clone();
        let token = token.clone();
        let timeout = self.inner.control_timeout;
        self.inner.pools.io.handle()?.spawn(async move {
            let _creation_work = creation_work;
            let result = resource_result(operation, client.clone(), timeout).await;
            let Some(inner) = weak.upgrade() else {
                if let Ok(Reply::Handle { handle }) = result {
                    cleanup_handle(&client, handle);
                }
                return;
            };
            match result {
                Ok(Reply::Handle { handle }) => {
                    let mut book = inner.book.lock();
                    if !token.0.alive.load(Ordering::Acquire)
                        || book.event_subscriptions.get(&(owner, event)) != Some(&0)
                        || book.subscription_creations.get(&(owner, event)) != Some(&creation)
                    {
                        drop(book);
                        cleanup_handle(&client, handle);
                        return;
                    }
                    book.subscription_creations.remove(&(owner, event));
                    book.retired_subscriptions.retain(|&retired| retired != handle);
                    book.event_subscriptions.insert((owner, event), handle);
                    book.subscriptions
                        .entry(handle)
                        .or_insert((owner, SubscriptionState::PendingAck))
                        .0 = owner;
                    let state = book.subscriptions[&handle].1;
                    let early = book.early_notifications.remove(&handle).unwrap_or_default();
                    inner.queue_subscription_status(book, handle, state);
                    for notification in early {
                        inner.dispatch(&client.inner, notification);
                    }
                }
                result => {
                    let error = match result {
                        Err(error) => error,
                        _ => err(ErrorCode::InvalidMessage, "expected subscription handle"),
                    };
                    let mut book = inner.book.lock();
                    if book.subscription_creations.get(&(owner, event)) != Some(&creation) {
                        return;
                    }
                    book.subscription_creations.remove(&(owner, event));
                    let present = book.event_subscriptions.remove(&(owner, event)).is_some();
                    book.events.remove(&(owner, event));
                    book.subscription_handlers.remove(&(owner, event));
                    drop(book);
                    if present {
                        let svc = token.service();
                        client.inner.warn(
                            "sdk.subscription",
                            format_args!(
                                "stage=create svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} token={daemon_token} error={:?}",
                                svc.service_id,
                                svc.instance_id,
                                svc.major,
                                error.code
                            ),
                        );
                        inner.deliver_subscription(
                            state_handler,
                            SubscriptionStatus::Failed(error),
                            token.0.callbacks.acquire(),
                        );
                    }
                }
            }
        });
        Ok(Subscription {
            state,
            token: subscription_token,
            io: self.inner.pools.io.clone(),
        })
    }

    fn remove_subscription(&self, token: &ServiceToken, event: u16, handle: u64) {
        let mut book = self.inner.book.lock();

        book.event_subscriptions.remove(&(token.0.local_id, event));
        book.subscription_creations
            .remove(&(token.0.local_id, event));
        if book
            .subscription_handlers
            .remove(&(token.0.local_id, event))
            .is_some()
        {
            book.events.remove(&(token.0.local_id, event));
        }
        book.subscription_reported.remove(&handle);
        book.subscriptions.remove(&handle);
        book.early_notifications.remove(&handle);
        book.retired_subscriptions.push_back(handle);
        if book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
            book.retired_subscriptions.pop_front();
        }
        drop(book);
        self.inner.e2e.lock().release_subscription(handle);
        if handle != 0 {
            self.inner.direct.revoke_subscription_grants(handle);
            cleanup_handle(&self.inner.client(), handle);
        }
    }
    pub fn unsubscribe(&self, token: &ServiceToken, event: u16) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        validate_event_id(event)?;
        self.token(token)?;
        let handle = self
            .inner
            .book
            .lock()
            .event_subscriptions
            .get(&(token.0.local_id, event))
            .copied()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "event is not subscribed"))?;
        self.remove_subscription(token, event, handle);
        Ok(())
    }

    fn reserve_publication(&self) -> Result<Publish, Error> {
        let pools = &self.inner.pools;
        let reservation = pools.results.reserve(256)?;
        Ok(Publish::new(
            reservation,
            pools.results.clone(),
            pools.io.clone(),
        ))
    }

    fn queue_publication(
        &self,
        publish: Publish,
        bytes: usize,
        action: impl FnOnce(&Application) -> Result<(), Error> + Send + 'static,
    ) -> Result<Publish, Error> {
        let budget = self.inner.pools.business.reserve_incoming(bytes + 256)?;
        let app = self.clone();
        let results = self.inner.pools.results.clone();
        let completion = publish.completion.clone();
        let outcome = Arc::new(Mutex::new(None));
        let write_outcome = outcome.clone();
        let accepted = self.inner.pools.business.enqueue_with_after(
            Arc::as_ptr(&self.inner) as usize,
            budget,
            move || {
                *write_outcome.lock() = Some(action(&app));
            },
            move || {
                let result = outcome.lock().take().unwrap_or_else(|| {
                    Err(err(ErrorCode::Internal, "publication action panicked"))
                });
                Publish::finish(completion, &results, result);
            },
        );
        if !accepted {
            return Err(super::disconnected());
        }
        Ok(publish)
    }
    fn publish_in_generation(
        &self,
        client: Arc<Client>,
        service: ServiceId,
        event: u16,
        payload: Payload,
        expected: OfferBinding,
        pre_protected: Option<(Option<[u8; 8]>, Payload)>,
    ) -> Result<(), Error> {
        let _administration = self.inner.administration.lock();
        if client.is_closed() || !Arc::ptr_eq(&self.inner.client(), &client) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication session disconnected",
            ));
        }
        let (service, interface) = self.interface(service)?;
        let book = self.inner.book.lock();
        if book.offers.get(&service) != Some(&expected) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication incarnation changed",
            ));
        }
        let existing = book.publications.get(&(service, event)).copied();
        drop(book);
        let handle = if let Some(handle) = existing {
            handle
        } else {
            let handle = self.handle_on(
                &client,
                Command::RegisterEvent {
                    service: key(service, interface),
                    event,
                },
            )?;
            let mut book = self.inner.book.lock();
            if client.is_closed()
                || !Arc::ptr_eq(&self.inner.client(), &client)
                || book.offers.get(&service) != Some(&expected)
            {
                drop(book);
                cleanup_handle(&client, handle);
                return Err(err(
                    ErrorCode::StaleHandle,
                    "publication incarnation changed",
                ));
            }
            book.publications.insert((service, event), handle);
            handle
        };
        let (wire_prefix, protected_payload) = match pre_protected {
            Some(pair) => pair,
            None => match self.inner.e2e_configs.get(&(service, event)) {
                Some(cfg) => {
                    e2e::prepare_notification(&self.inner.e2e, service, cfg, event, payload)?
                }
                None => (None, payload),
            },
        };
        if client.is_closed() || !Arc::ptr_eq(&self.inner.client(), &client) {
            return Err(err(
                ErrorCode::StaleHandle,
                "publication session disconnected",
            ));
        }
        if !self.publish_direct(service, event, wire_prefix, &protected_payload, handle)? {
            client
                .submit(Command::Publish {
                    handle,
                    payload: protected_payload,
                    wire_prefix,
                })?
                .wait(self.inner.control_timeout)?;
        }
        Ok(())
    }

    // Caller holds administration. Only an empty delivery list permits a
    // full daemon publish. Never replay a partially delivered notification.
    fn publish_direct(
        &self,
        service: ServiceId,
        event: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        handle: u64,
    ) -> Result<bool, Error> {
        let (delivered, failure) = self.inner.direct.publish_local(
            service,
            event,
            wire_prefix,
            payload,
            self.inner.control_timeout,
        )?;
        if delivered.is_empty() {
            return failure.map_or(Ok(false), Err);
        }
        // Remaining fan-out (remote and non-direct subscribers) is best-effort
        // without a synchronous ACK wait so it never blocks local direct delivery.
        // Daemon rejections are counted and logged on both sides.
        self.inner.client().enqueue(
            Command::PublishRemaining {
                handle,
                payload: payload.clone(),
                delivered,
                wire_prefix,
            },
            None,
        )?;
        failure.map_or(Ok(true), Err)
    }

    pub fn register_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        initial: Option<Payload>,
        setter: Option<Setter>,
    ) -> Result<(), Error> {
        accessors.validate()?;
        let setter = setter.map(|setter| setter.0);
        let _administration = self.inner.administration.lock();
        let (service, interface) = self.interface(service)?;
        let field_id = self.inner.field_index(service, accessors)?;
        if accessors.setter.is_some() != setter.is_some() {
            return Err(err(
                ErrorCode::InvalidConfig,
                "configured setter requires a handler",
            ));
        }
        let book = self.inner.book.lock();
        if book.fields.contains_key(&(service, accessors)) {
            return Err(err(ErrorCode::Conflict, "field already registered"));
        }
        drop(book);
        let (initial_for_daemon, initial_wire_prefix) =
            self.inner
                .prepare_field_initial(service, accessors, initial.as_ref())?;
        let handle = self.handle(Command::RegisterField {
            service: key(service, interface),
            field: field_id,
            getter: accessors.getter,
            setter: accessors.setter,
            notifier: accessors.notifier,
            initial: initial_for_daemon,
            initial_wire_prefix,
        })?;
        let (reg_id, binding_id) = self
            .inner
            .e2e
            .lock()
            .register_field(service, accessors, handle, initial);
        let mut book = self.inner.book.lock();
        book.fields.insert(
            (service, accessors),
            FieldBinding {
                reg_id,
                binding_id,
                handle,
            },
        );
        book.local_fields.insert((service, accessors), reg_id);
        if let Some(getter) = accessors.getter {
            book.field_getters.insert((service, getter), accessors);
        }
        if let (Some(method), Some(setter)) = (accessors.setter, setter) {
            book.requests.insert((service, method), (handle, setter));
            book.field_setters.insert(
                (service, method),
                (accessors, reg_id, binding_id, handle, accessors.notifier),
            );
        }
        Ok(())
    }
    pub fn unregister_field(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Result<(), Error> {
        accessors.validate()?;
        let _administration = self.inner.administration.lock();
        let (service, _) = self.interface(service)?;
        let (handle, has_local) = {
            let book = self.inner.book.lock();
            let handle = book.fields.get(&(service, accessors)).map(|b| b.handle);
            let has_local = book.local_fields.contains_key(&(service, accessors));
            if handle.is_none() && !has_local {
                return Err(err(ErrorCode::StaleHandle, "field is not registered"));
            }
            if let Some(method) = accessors.setter
                && book
                    .requests
                    .get(&(service, method))
                    .is_some_and(|(_, h)| Arc::strong_count(h) > 1)
            {
                return Err(err(ErrorCode::Conflict, "field setter is busy"));
            }
            (handle, has_local)
        };
        if has_local {
            self.inner.direct.revoke_provider_service(service);
            self.inner.e2e.lock().release_server_service(service);
        }
        let online = self.is_connected();
        if online && let Some(handle) = handle {
            self.release_handle(handle)?;
        }
        let mut book = self.inner.book.lock();
        if let Some(method) = accessors.setter
            && book
                .requests
                .get(&(service, method))
                .is_some_and(|(_, handler)| Arc::strong_count(handler) > 1)
        {
            return Err(err(ErrorCode::Conflict, "field setter is busy"));
        }
        book.fields.remove(&(service, accessors));
        book.local_fields.remove(&(service, accessors));
        if let Some(getter) = accessors.getter {
            book.field_getters.remove(&(service, getter));
        }
        if let Some(method) = accessors.setter {
            book.requests.remove(&(service, method));
            book.field_setters.remove(&(service, method));
        }
        drop(book);
        self.inner.e2e.lock().unregister_field(service, accessors);
        Ok(())
    }
}
fn cleanup_handle(client: &Arc<Client>, handle: u64) {
    if handle == 0 {
        return;
    }
    let client = client.clone();
    let deadline = tokio::time::Instant::now() + WAIT;
    let Ok(reactor) = client.io_handle() else {
        client.inner.warn(
            "sdk.session",
            format_args!(
                "stage=cleanup_handle handle={handle} reason=io_pool_unavailable action=disconnect"
            ),
        );
        client.inner.fail();
        return;
    };
    reactor.spawn(cleanup_resource(client, handle, deadline));
}
async fn cleanup_resource(client: Arc<Client>, handle: u64, deadline: tokio::time::Instant) {
    loop {
        if tokio::time::Instant::now() >= deadline {
            client.inner.warn(
                "sdk.session",
                format_args!(
                    "stage=cleanup_resource handle={handle} reason=deadline_elapsed action=disconnect"
                ),
            );
            client.inner.fail();
            return;
        }
        let result = match client.submit(Command::Release { handle }) {
            Ok(operation) => tokio::time::timeout_at(deadline, operation)
                .await
                .unwrap_or_else(|_| {
                    Err(err(ErrorCode::Timeout, "resource cleanup deadline elapsed"))
                }),
            Err(error) => Err(error),
        };
        match result {
            Ok(Reply::Accepted) => return,
            Err(error) if error.code == ErrorCode::AlreadyReleased => return,
            Err(error) if error.code == ErrorCode::Disconnected => {
                client.inner.fail();
                return;
            }
            Err(error)
                if error.code == ErrorCode::ResourceExhausted
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep_until(
                    (tokio::time::Instant::now() + Duration::from_millis(10)).min(deadline),
                )
                .await;
            }
            // An orphan cannot be left owned by a still-live application.
            // Closing only this IPC session releases its daemon resources and
            // completes its pending work with Disconnected, without replay.
            other => {
                let reason = match other {
                    Err(e) => format!("{:?}", e.code),
                    Ok(_) => "unexpected_reply".to_owned(),
                };
                client.inner.warn(
                    "sdk.session",
                    format_args!(
                        "stage=cleanup_resource handle={handle} reason={reason} action=disconnect"
                    ),
                );
                client.inner.fail();
                return;
            }
        }
    }
}
async fn resource_result(
    mut operation: super::Operation,
    client: Arc<Client>,
    timeout: Duration,
) -> Result<Reply, Error> {
    match tokio::time::timeout(timeout, &mut operation).await {
        Ok(result) => result,
        Err(_) => {
            let deadline = tokio::time::Instant::now() + WAIT;
            client.io_handle()?.spawn(async move {
                match tokio::time::timeout_at(deadline, operation).await {
                    Ok(Ok(Reply::Handle { handle })) => {
                        cleanup_resource(client, handle, deadline).await
                    }
                    Ok(Err(_)) => {}
                    // A missing or malformed creation result leaves ownership
                    // unknown. End only this session rather than retain it forever.
                    outcome => {
                        let reason = if outcome.is_err() {
                            "orphan_reap_timeout"
                        } else {
                            "unexpected_creation_reply"
                        };
                        client.inner.warn(
                            "sdk.session",
                            format_args!("stage=resource_result reason={reason} action=disconnect"),
                        );
                        client.inner.fail();
                    }
                }
            });
            Err(err(
                ErrorCode::Timeout,
                "IPC resource creation deadline elapsed",
            ))
        }
    }
}
impl Inner {
    fn field_index(&self, service: ServiceId, accessors: FieldAccessors) -> Result<u16, Error> {
        let interface = self
            .interfaces
            .get(&service)
            .ok_or_else(|| err(ErrorCode::NotOwner, "service not declared by application"))?;
        interface
            .fields
            .iter()
            .position(|f| {
                FieldAccessors {
                    getter: f.getter,
                    setter: f.setter,
                    notifier: f.notifier,
                } == accessors
            })
            .map(|position| (position + 1) as u16)
            .ok_or_else(|| {
                err(
                    ErrorCode::InvalidConfig,
                    "field accessors do not match interface",
                )
            })
    }

    fn prepare_field_initial(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
        initial: Option<&Payload>,
    ) -> Result<(Option<Payload>, Option<[u8; 8]>), Error> {
        match initial {
            Some(business) => {
                if let Some(notifier) = accessors.notifier
                    && let Some(cfg) = self.e2e_configs.get(&(service, notifier))
                {
                    let (prefix, protected) = e2e::prepare_notification(
                        &self.e2e,
                        service,
                        cfg,
                        notifier,
                        business.clone(),
                    )?;
                    Ok((Some(protected), prefix))
                } else {
                    Ok((Some(business.clone()), None))
                }
            }
            None => Ok((None, None)),
        }
    }

    /// Resolve a daemon service key back to the canonical configured `ServiceId`
    /// (recovering the minor the wire key does not carry).
    fn ident(&self, key: &ServiceKey) -> ServiceId {
        self.interfaces
            .iter()
            .find(|(id, config)| {
                id.service_id == key.service_id
                    && id.instance_id == key.instance_id
                    && id.major == key.major
                    && config.domain == key.domain
            })
            .map(|(id, _)| *id)
            .unwrap_or(ServiceId {
                service_id: key.service_id,
                instance_id: key.instance_id,
                major: key.major,
                minor: 0,
            })
    }
    fn connection_closed(self: &Arc<Self>, failed_client: &Arc<Client>, error: Error) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let transition = self.control_transition.lock();
        if !Arc::ptr_eq(&self.client(), failed_client) {
            return;
        }
        match self.control() {
            ControlState::Offline => {}
            ControlState::Reconciling => {
                // The new session died before its reconnect committed. The
                // reconnect loop sees the state change and tries again.
                failed_client.inner.warn(
                    "sdk.session",
                    format_args!(
                        "state=reconcile_disconnected error={:?} reason={}",
                        error.code,
                        local_cause(&error)
                    ),
                );
                self.set_control(&transition, ControlState::Offline);
                self.direct.on_control_disconnect(&error);
                drop(transition);
                failed_client.inner.fail();
                self.changed.notify_all();
            }
            ControlState::Online => {
                self.set_control(&transition, ControlState::Offline);
                drop(transition);
                self.finish_disconnect(failed_client, error);
                self.spawn_reconnect();
            }
        }
    }
    fn finish_disconnect(self: &Arc<Self>, failed_client: &Arc<Client>, error: Error) {
        self.direct.on_control_disconnect(&error);
        failed_client.inner.warn(
            "sdk.session",
            format_args!("state=control_offline error={:?}", error.code),
        );
        let (subscriptions, tokens) = {
            let book = self.book.lock();
            let subscriptions: Vec<_> = book
                .subscription_handlers
                .iter()
                .filter_map(|((owner, _), handler)| {
                    book.tokens
                        .get(owner)
                        .map(|token| (handler.clone(), token.0.callbacks.acquire()))
                })
                .collect();
            (
                subscriptions,
                book.tokens.values().cloned().collect::<Vec<_>>(),
            )
        };
        for token in tokens {
            self.forget_token(&token);
        }
        self.close_discovery(Some(error.clone()));
        let watchers: Vec<_> = self
            .book
            .lock()
            .watches
            .iter()
            .map(|(service, w)| (*service, w.serial))
            .collect();
        for (service, serial) in watchers {
            self.fail_watch(service, serial, error.clone());
        }
        // Clear daemon-boot-specific control handles (retain local registrations)
        // and advance session binding so queued pre-disconnect operations can never
        // match a replacement daemon session even if numeric handles repeat.
        let detached_fields: Vec<(
            ServiceId,
            FieldAccessors,
            someipx_protocol::field::FieldRegistrationId,
        )> = {
            let mut book = self.book.lock();
            book.advance_session_binding();
            book.offers.clear();
            book.publications.clear();
            book.fields.clear();
            book.retired_subscriptions.clear();
            book.early_notifications.clear();
            for (_, _, _, handle, _) in book.field_setters.values_mut() {
                *handle = 0;
            }
            book.local_fields
                .iter()
                .map(|(&(svc, acc), &reg_id)| (svc, acc, reg_id))
                .collect()
        };
        // Previous daemon local session IDs and daemon field handles are invalid
        // after disconnect and may be reused after daemon restart.
        {
            let mut e2e = self.e2e.lock();
            e2e.release_local_server_rx();
            for (svc, acc, reg_id) in detached_fields {
                let _ = e2e.detach_field_handle(svc, acc, reg_id);
            }
        }
        failed_client.inner.fail();
        for (handler, work) in subscriptions {
            self.deliver_subscription(handler, SubscriptionStatus::Failed(error.clone()), work);
        }
        self.changed.notify_all();
    }
    fn spawn_reconnect(self: &Arc<Self>) {
        if self.closed.load(Ordering::Acquire) || self.endpoint.as_os_str().is_empty() {
            return;
        }
        let Ok(runtime) = self.pools.io.handle() else {
            return;
        };
        {
            let mut transition = self.control_transition.lock();
            if transition.reconnecting {
                return;
            }
            transition.reconnecting = true;
        }
        let weak = Arc::downgrade(self);
        let shutdown = self.shutdown_tx.subscribe();
        runtime.spawn(async move {
            let ended = Self::reconnect_loop(weak.clone(), shutdown).await;
            // A committed reconnect already handed loop ownership back under
            // the transition lock; a newer loop may own it by now.
            if !ended.committed
                && let Some(inner) = weak.upgrade()
            {
                inner.control_transition.lock().reconnecting = false;
            }
        });
    }
    async fn reconnect_loop(
        weak: std::sync::Weak<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> ReconnectEnd {
        let stopped = ReconnectEnd { committed: false };
        // A receiver created after shutdown already considers that value seen.
        if *shutdown.borrow() {
            return stopped;
        }
        let mut attempt = 0usize;
        loop {
            let delay = RECONNECT_BACKOFF[attempt.min(RECONNECT_BACKOFF.len() - 1)];
            attempt = attempt.saturating_add(1);
            tokio::select! {
                biased;
                _ = shutdown.changed() => return stopped,
                _ = tokio::time::sleep(delay) => {}
            }
            let Some(inner) = weak.upgrade() else {
                return stopped;
            };
            if inner.closed.load(Ordering::Acquire) {
                return stopped;
            }
            let Some(config) = inner.config.lock().clone() else {
                return stopped;
            };
            let endpoint = inner.endpoint.clone();
            let name = inner.name.clone();
            static RECONNECT_LOG_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if attempt == 1 {
                app_log::info(
                    "sdk.session",
                    format_args!(
                        "app={name:?} endpoint={endpoint:?} state=reconnecting attempt={attempt} backoff_ms={}",
                        delay.as_millis()
                    ),
                );
            } else if let Some(suppressed) = RECONNECT_LOG_RATE.check() {
                app_log::debug(
                    "sdk.session",
                    format_args!(
                        "app={name:?} endpoint={endpoint:?} state=reconnecting attempt={attempt} backoff_ms={}{}",
                        delay.as_millis(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            let connected = tokio::time::timeout(
                inner.control_timeout,
                Client::connect_async(&endpoint, &name, &config, inner.pools.io.clone()),
            )
            .await;
            let new_client = match connected {
                Ok(Ok(c)) => c,
                Ok(Err(_)) => continue,
                Err(_) => {
                    if let Some(suppressed) = RECONNECT_LOG_RATE.check() {
                        app_log::warn(
                            "sdk.session",
                            format_args!(
                                "app={name:?} endpoint={endpoint:?} state=reconnect_timeout attempt={attempt}{}",
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                    continue;
                }
            };
            if inner.closed.load(Ordering::Acquire) {
                return stopped;
            }
            let req_tokens = match new_client.submit(Command::RequireServiceTokens) {
                Ok(op) => tokio::time::timeout(inner.control_timeout, op).await,
                Err(error) => {
                    new_client.inner.warn(
                        "sdk.session",
                        format_args!(
                            "state=reconnect_require_tokens_failed stage=submit error={:?}",
                            error.code
                        ),
                    );
                    continue;
                }
            };
            if !matches!(req_tokens, Ok(Ok(Reply::Accepted))) {
                let reason = match req_tokens {
                    Err(_) => "timeout".to_owned(),
                    Ok(Err(e)) => format!("{:?}", e.code),
                    Ok(Ok(_)) => "unexpected_reply".to_owned(),
                };
                new_client.inner.warn(
                    "sdk.session",
                    format_args!("state=reconnect_require_tokens_failed reason={reason}"),
                );
                continue;
            }
            let new_client = Arc::new(new_client);
            let new_session = new_client.session();
            let previous_session = *inner.last_session.lock();
            inner.begin_reconnect(new_client.clone());
            if Application::attach_client_loop(&inner, new_client.clone()).is_err() {
                inner.abandon_reconnect(&new_client, "attach failed");
                continue;
            }

            // Re-register against the new daemon. A concurrent stop invalidates
            // the snapshot, so discard this session rather than publish stale handles.
            let (methods, fields, offers) = {
                let book = inner.book.lock();
                let methods = book
                    .requests
                    .keys()
                    .filter(|k| !book.field_setters.contains_key(*k))
                    .copied()
                    .collect::<Vec<_>>();
                (
                    methods,
                    book.local_fields.clone(),
                    book.local_offers.clone(),
                )
            };
            let restore = async {
                let mut handles = Vec::new();
                for &(service, method) in &methods {
                    let cmd = Command::RegisterMethod {
                        service: key(service, &inner.interfaces[&service]),
                        method,
                    };
                    let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                        return Err(err(ErrorCode::InvalidMessage, "expected method handle"));
                    };
                    handles.push(((service, method), handle));
                }
                let mut field_handles = Vec::with_capacity(fields.len());
                for (&(service, accessors), &reg_id) in &fields {
                    let field_id = inner.field_index(service, accessors)?;
                    let cached = inner.e2e.lock().get_field_value(service, accessors);
                    let (initial, initial_wire_prefix) =
                        inner.prepare_field_initial(service, accessors, cached.as_ref())?;
                    let cmd = Command::RegisterField {
                        service: key(service, &inner.interfaces[&service]),
                        field: field_id,
                        getter: accessors.getter,
                        setter: accessors.setter,
                        notifier: accessors.notifier,
                        initial,
                        initial_wire_prefix,
                    };
                    let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                        return Err(err(ErrorCode::InvalidMessage, "expected field handle"));
                    };
                    field_handles.push(((service, accessors), reg_id, handle));
                }
                // Refresh setter handles and rebind tracker daemon handles under a
                // fresh `SessionBindingId` before Provide so an immediate incoming
                // setter invocation on the new session gets the new binding while
                // any pre-disconnect token remains permanently invalidated.
                let mut rebound_fields = Vec::with_capacity(field_handles.len());
                {
                    let mut book = inner.book.lock();
                    let mut e2e = inner.e2e.lock();
                    for &((service, accessors), reg_id, handle) in &field_handles {
                        let Some(binding_id) =
                            e2e.rebind_field_handle(service, accessors, reg_id, handle)
                        else {
                            return Err(err(
                                ErrorCode::StaleHandle,
                                "field unregistered during reconnect",
                            ));
                        };
                        rebound_fields.push(((service, accessors), reg_id, binding_id, handle));
                        if let Some(method) = accessors.setter
                            && let Some(entry) = book.field_setters.get_mut(&(service, method))
                            && entry.0 == accessors
                            && entry.1 == reg_id
                        {
                            entry.2 = binding_id;
                            entry.3 = handle;
                        }
                    }
                }
                let mut offered = HashMap::new();
                for &service in offers.keys() {
                    let cmd = Command::Provide {
                        service: key(service, &inner.interfaces[&service]),
                    };
                    let Reply::Handle { handle } = new_client.submit(cmd)?.await? else {
                        return Err(err(ErrorCode::InvalidMessage, "expected offer handle"));
                    };
                    offered.insert(service, handle);
                }
                Ok((handles, rebound_fields, offered))
            };
            let (handles, field_handles, offered) =
                match tokio::time::timeout(inner.control_timeout, restore).await {
                    Ok(Ok(restored)) => restored,
                    Ok(Err(error)) => {
                        new_client.inner.warn(
                            "sdk.session",
                            format_args!("state=reconcile_failed error={:?}", error.code),
                        );
                        inner.abandon_reconnect(&new_client, "registration failed");
                        continue;
                    }
                    Err(_) => {
                        new_client.inner.warn(
                            "sdk.session",
                            format_args!("state=reconcile_failed error=Timeout"),
                        );
                        inner.abandon_reconnect(&new_client, "registration failed");
                        continue;
                    }
                };
            let committed = {
                let mut transition = inner.control_transition.lock();
                let current = !inner.closed.load(Ordering::Acquire)
                    && Arc::ptr_eq(&inner.client(), &new_client)
                    && inner.control() == ControlState::Reconciling
                    && !new_client.is_closed();
                let mut book = inner.book.lock();
                let field_setter_count = field_handles
                    .iter()
                    .filter(|((_, accessors), _, _, _)| accessors.setter.is_some())
                    .count();
                let current = current
                    && book.local_offers == offers
                    && book.local_fields == fields
                    && book.requests.len() == handles.len() + field_setter_count
                    && handles.iter().all(|(k, _)| {
                        book.requests.contains_key(k) && !book.field_setters.contains_key(k)
                    })
                    && field_handles
                        .iter()
                        .all(|((service, accessors), reg_id, _, _)| {
                            accessors.setter.is_none_or(|method| {
                                book.requests.contains_key(&(*service, method))
                                    && book.field_setters.get(&(*service, method)).is_some_and(
                                        |(a, r, _, _, _)| a == accessors && r == reg_id,
                                    )
                            })
                        });
                if current {
                    let session_binding = book.advance_session_binding();
                    for (k, h) in handles {
                        book.requests.get_mut(&k).unwrap().0 = h;
                    }
                    book.fields.clear();
                    for ((service, accessors), reg_id, binding_id, h) in field_handles {
                        book.fields.insert(
                            (service, accessors),
                            FieldBinding {
                                reg_id,
                                binding_id,
                                handle: h,
                            },
                        );
                        if let Some(method) = accessors.setter {
                            book.requests.get_mut(&(service, method)).unwrap().0 = h;
                            let entry = book.field_setters.get_mut(&(service, method)).unwrap();
                            entry.2 = binding_id;
                            entry.3 = h;
                        }
                    }
                    book.offers.clear();
                    for (service, handle) in offered {
                        let offer_period = book.allocate_offer_generation();
                        book.offers.insert(
                            service,
                            OfferBinding {
                                handle,
                                session_binding,
                                offer_period,
                            },
                        );
                    }
                    drop(book);
                    *inner.last_session.lock() = new_session;
                    inner.set_control(&transition, ControlState::Online);
                    transition.reconnecting = false;
                }
                current
            };
            if !committed {
                inner.abandon_reconnect(&new_client, "session ended during reconnect");
                if inner.closed.load(Ordering::Acquire) {
                    return stopped;
                }
                continue;
            }
            inner.changed.notify_all();
            new_client.inner.info(
                "sdk.session",
                format_args!(
                    "state=control_reconnected previous_session={}",
                    previous_session.id
                ),
            );
            return ReconnectEnd { committed: true };
        }
    }
    /// End a reconnect attempt that cannot commit. If a racing disconnect has
    /// not already done so, return to Offline and drop grants that only an
    /// online session may keep.
    fn abandon_reconnect(&self, client: &Arc<Client>, reason: &'static str) {
        client.inner.warn(
            "sdk.session",
            format_args!(
                "state=reconnect_abandoned reason={}",
                reason.replace(' ', "_")
            ),
        );
        {
            let transition = self.control_transition.lock();
            if Arc::ptr_eq(&self.client(), client) && self.control() == ControlState::Reconciling {
                self.set_control(&transition, ControlState::Offline);
                self.direct
                    .on_control_disconnect(&err(ErrorCode::Disconnected, reason));
                let mut book = self.book.lock();
                book.advance_session_binding();
                for (_, _, _, handle, _) in book.field_setters.values_mut() {
                    *handle = 0;
                }
                let detached: Vec<_> = book
                    .local_fields
                    .iter()
                    .map(|(&(svc, acc), &reg_id)| (svc, acc, reg_id))
                    .collect();
                drop(book);
                let mut e2e = self.e2e.lock();
                for (svc, acc, reg_id) in detached {
                    let _ = e2e.detach_field_handle(svc, acc, reg_id);
                }
            }
        }
        client.inner.fail();
        self.changed.notify_all();
    }
    fn retire_token(&self, token: &ServiceToken) {
        let offline = self.control_offline();
        self.forget_token(token);
        self.direct.revoke_token_grants(token.0.handle);
        if !offline {
            cleanup_handle(&self.client(), token.0.handle);
        }
    }
    fn forget_token(&self, token: &ServiceToken) {
        // Admission and invalidation share Book's lock. Callback work belongs to
        // the token, independently of whether its registration still exists.
        let mut book = self.book.lock();
        token.0.alive.store(false, Ordering::Release);
        let owner = token.0.local_id;
        book.tokens.remove(&owner);

        book.results.retain(|(o, _), _| *o != owner);
        book.events.retain(|(o, _), _| *o != owner);
        book.subscription_handlers.retain(|(o, _), _| *o != owner);
        book.subscription_creations.retain(|(o, _), _| *o != owner);
        book.event_subscriptions.retain(|(o, _), _| *o != owner);
        let children: Vec<_> = book
            .subscriptions
            .iter()
            .filter(|(_, (o, _))| *o == owner)
            .map(|(h, _)| *h)
            .collect();
        for handle in &children {
            book.subscriptions.remove(handle);
            book.subscription_reported.remove(handle);
            book.early_notifications.remove(handle);
            book.retired_subscriptions.push_back(*handle);
        }
        while book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
            book.retired_subscriptions.pop_front();
        }
        drop(book);
        let mut e2e = self.e2e.lock();
        e2e.release_token(token.0.handle);
        for handle in children {
            e2e.release_subscription(handle);
        }
    }
    fn deliver_availability(
        self: &Arc<Self>,
        handler: AvailabilityHandler,
        active: Arc<AtomicBool>,
        value: ServiceAvailability,
    ) {
        match &value {
            ServiceAvailability::Available(t) => {
                let s = t.service();
                self.client().inner.info(
                    "sdk.discovery",
                    format_args!(
                        "available svc=0x{:04x} inst=0x{:04x} major={} handle={}",
                        s.service_id, s.instance_id, s.major, t.0.handle
                    ),
                );
            }
            ServiceAvailability::Unavailable(s) => self.client().inner.info(
                "sdk.discovery",
                format_args!(
                    "unavailable svc=0x{:04x} inst=0x{:04x} major={}",
                    s.service_id, s.instance_id, s.major
                ),
            ),
            ServiceAvailability::Failed(e) => self.client().inner.warn(
                "sdk.discovery",
                format_args!("discovery_failed error={:?}", e.code),
            ),
        }
        let weak = Arc::downgrade(self);
        let pool = &self.pools.discovery;
        match pool.reserve_incoming(512) {
            Ok(reservation) => {
                pool.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || {
                        if !active.load(Ordering::Acquire) {
                            return;
                        }
                        if !matches!(&value, ServiceAvailability::Failed(_))
                            && weak
                                .upgrade()
                                .is_none_or(|inner| inner.closed.load(Ordering::Acquire))
                        {
                            return;
                        }
                        if let ServiceAvailability::Available(token) = &value
                            && !token.0.alive.load(Ordering::Acquire)
                        {
                            return;
                        }
                        handler(value);
                    },
                );
            }
            Err(_) => {
                // A discovery observer may hold the registry lock here. Claim the
                // disconnect now, retire observers after this frame releases the lock.
                if let Some(finish) =
                    self.begin_loss(1, format_args!("reason=availability_callback_capacity"))
                    && let Ok(handle) = self.pools.io.handle()
                {
                    handle.spawn(async move { finish() });
                }
            }
        }
    }
    fn deliver_subscription(
        self: &Arc<Self>,
        handler: SubscriptionHandler,
        value: SubscriptionStatus,
        work: CallbackGuard,
    ) {
        let pool = &self.pools.subscriptions;
        match pool.reserve_incoming(512) {
            Ok(reservation) => {
                pool.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || {
                        let _work = work;
                        handler(value)
                    },
                );
            }
            Err(_) => self.report_loss(1, format_args!("reason=subscription_callback_capacity")),
        }
    }
    // Bind the handle / update its state and enqueue the callback under the same
    // lock. Otherwise a late registration reply can enqueue PendingAck after Active.
    fn queue_subscription_status(
        self: &Arc<Self>,
        mut book: parking_lot::MutexGuard<'_, Book>,
        handle: u64,
        state: SubscriptionState,
    ) {
        let handler = {
            if book.subscription_reported.get(&handle) == Some(&state) {
                return;
            }
            let key = book
                .event_subscriptions
                .iter()
                .find(|(_, h)| **h == handle)
                .map(|(key, _)| *key);
            let handler = key.and_then(|key| {
                book.subscription_handlers.get(&key).cloned().zip(
                    book.tokens
                        .get(&key.0)
                        .map(|token| token.0.callbacks.acquire()),
                )
            });
            if handler.is_some() {
                book.subscription_reported.insert(handle, state);
            }
            handler
        };
        if let Some((handler, work)) = handler {
            let pool = &self.pools.subscriptions;
            let weak = Arc::downgrade(self);
            match pool.reserve_incoming(512) {
                Ok(reservation) => {
                    pool.enqueue(
                        Arc::as_ptr(&handler) as *const () as usize,
                        reservation,
                        move || {
                            let _work = work;
                            let valid = weak.upgrade().is_some_and(|inner| {
                                let book = inner.book.lock();
                                book.event_subscriptions.iter().any(|(key, h)| {
                                    *h == handle
                                        && book
                                            .subscription_handlers
                                            .get(key)
                                            .is_some_and(|current| Arc::ptr_eq(current, &handler))
                                })
                            });
                            if valid {
                                handler(SubscriptionStatus::State(state));
                            }
                        },
                    );
                }
                Err(_) => {
                    drop(book);
                    self.report_loss(
                        1,
                        format_args!("reason=subscription_callback_capacity handle={handle}"),
                    );
                }
            }
        }
    }
    fn watch_handle(
        self: &Arc<Self>,
        service: ServiceId,
        serial: u64,
        find: bool,
        result: Result<Reply, Error>,
    ) {
        match result {
            Ok(Reply::Handle { handle }) => {
                let mut book = self.book.lock();
                if let Some(watch) = book
                    .watches
                    .get_mut(&service)
                    .filter(|w| w.serial == serial)
                {
                    if find {
                        watch.find = Some(handle)
                    } else {
                        watch.usage = Some(handle)
                    }
                } else {
                    drop(book);
                    cleanup_handle(&self.client(), handle);
                }
            }
            result => {
                let error = match result {
                    Err(e) => e,
                    _ => err(ErrorCode::InvalidMessage, "expected discovery handle"),
                };
                self.fail_watch(service, serial, error);
            }
        }
    }
    fn fail_watch(self: &Arc<Self>, service: ServiceId, serial: u64, error: Error) {
        let watch = {
            let mut book = self.book.lock();
            if book
                .watches
                .get(&service)
                .is_some_and(|w| w.serial == serial)
            {
                book.watches.remove(&service)
            } else {
                None
            }
        };
        if let Some(watch) = watch {
            let client = self.client();
            client.inner.warn(
                "sdk.discovery",
                format_args!(
                    "svc=0x{:04x} inst=0x{:04x} major={} watch={serial} error={:?}",
                    service.service_id, service.instance_id, service.major, error.code
                ),
            );
            if let Some(token) = watch.token {
                self.retire_token(&token);
            }
            for handle in [watch.find, watch.usage].into_iter().flatten() {
                cleanup_handle(&client, handle);
            }
            self.discovery_changed(service, serial, discovery::DiscoveryNotice::Failed(error));
        }
    }
    fn service_changed(self: &Arc<Self>, service: &ServiceKey, minor: Option<u32>) {
        if !self
            .interfaces
            .iter()
            .any(|(id, config)| key(*id, config) == *service)
        {
            return;
        }
        let minor = minor.filter(|minor| {
            self.interfaces
                .get(&self.ident(service))
                .is_some_and(|interface| *minor >= interface.minor)
        });
        let available = minor.is_some();
        let service_id = self.ident(service);
        {
            let tokens: Vec<_> = self
                .book
                .lock()
                .tokens
                .values()
                .filter(|t| {
                    t.0.interface == service_id && minor != Some(t.0.service.minor) && !t.0.watched
                })
                .cloned()
                .collect();
            for token in tokens {
                self.retire_token(&token);
            }
        }

        let notice = {
            let mut book = self.book.lock();
            let Some(watch) = book
                .watches
                .get_mut(&service_id)
                .filter(|w| w.key == *service)
            else {
                return;
            };
            watch.wake = watch.wake.wrapping_add(1);
            let changed = watch.desired != minor;
            if changed {
                watch.revision = watch.revision.wrapping_add(1);
            }
            watch.desired = minor;
            if available {
                if changed || watch.reported != Some(true) {
                    watch.reported = Some(true);
                    Some((
                        watch.serial,
                        discovery::DiscoveryNotice::Available(ServiceId {
                            minor: minor.unwrap(),
                            ..service_id
                        }),
                    ))
                } else {
                    None
                }
            } else if watch.reported != Some(false) {
                watch.reported = Some(false);
                Some((
                    watch.serial,
                    discovery::DiscoveryNotice::Unavailable(service_id),
                ))
            } else {
                None
            }
        };
        if let Some((serial, notice)) = notice {
            self.discovery_changed(service_id, serial, notice);
        }
    }
    fn report_loss(self: &Arc<Self>, dropped: u64, reason: std::fmt::Arguments<'_>) {
        if let Some(finish) = self.begin_loss(dropped, reason) {
            finish();
        }
    }
    fn begin_loss(
        self: &Arc<Self>,
        dropped: u64,
        reason: std::fmt::Arguments<'_>,
    ) -> Option<impl FnOnce() + Send + 'static + use<>> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return None;
        }
        self.shutdown_tx.send_replace(true);
        let client = self.client();
        client.inner.warn(
            "sdk.loss",
            format_args!("action=disconnect dropped={dropped} {reason}"),
        );
        let app = self.clone();
        let handler = self.book.lock().data_loss.clone();
        let reservation = self.loss_reservation.lock().take();
        let diagnostics = self.pools.diagnostics.clone();
        Some(move || {
            app.direct.shutdown_all();
            app.finish_disconnect(
                &client,
                err(
                    ErrorCode::Disconnected,
                    "application disconnected after data loss",
                ),
            );
            // The callback can query the app immediately; it must see the
            // disconnect and its retired tokens, not race the reporting thread.
            if let (Some(handler), Some(reservation)) = (handler, reservation) {
                diagnostics.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || handler(dropped),
                );
            }
        })
    }
    pub(super) fn dispatch(self: &Arc<Self>, source: &Arc<super::Inner>, event: Event) {
        let client = self.client();
        // Reject stale control/data events delivered by an older daemon session.
        if !Arc::ptr_eq(&client.inner, source) {
            return;
        }
        if matches!(event, Event::Invocation { .. })
            && (self.closed.load(Ordering::Acquire) || client.is_closed())
        {
            return;
        }
        match event {
            #[cfg(unix)]
            Event::DirectAttach { grant, endpoint } => {
                self.direct.attach(self, *grant, endpoint);
            }
            #[cfg(not(unix))]
            Event::DirectAttach { .. } => {}
            Event::DirectDetach {
                key,
                generation,
                reason,
                drain,
            } => {
                self.direct
                    .handle_direct_revoke(key, generation, reason.into(), drain);
            }
            Event::InspectCallback { token } => {
                use handlers::ActiveCallback;
                use someipx_ipc::CallbackState;
                let active = self.book.lock().active_callbacks.get(&token).copied();
                let (state, worker_tid) = match active {
                    Some(ActiveCallback::Queued) => (CallbackState::Queued, None),
                    Some(ActiveCallback::Running(tid)) => (CallbackState::Running, tid),
                    Some(ActiveCallback::Deferred) => (CallbackState::Deferred, None),
                    None => (CallbackState::NotTracked, None),
                };
                if let Some(tid) = worker_tid {
                    client.inner.info(
                        "sdk.callback",
                        format_args!("trace_id={token} observed={state:?} callback_tid={tid}"),
                    );
                } else {
                    client.inner.info(
                        "sdk.callback",
                        format_args!("trace_id={token} observed={state:?}"),
                    );
                }
                // A full report queue must not affect a business session.
                let _ = client.submit(Command::CallbackObservation { token, state });
            }
            Event::Service {
                service,
                discovered,
                minor,
                ..
            } => self.service_changed(&service, minor.filter(|_| discovered)),
            Event::Subscription { handle, state } => {
                client.inner.info(
                    "sdk.subscription",
                    format_args!("handle={handle} state={state:?}"),
                );
                let mut book = self.book.lock();
                if state == SubscriptionState::Closed {
                    book.early_notifications.remove(&handle);
                    book.retired_subscriptions.push_back(handle);
                    if book.retired_subscriptions.len() > RETIRED_SUBSCRIPTIONS {
                        book.retired_subscriptions.pop_front();
                    }
                    if let Some(value) = book.subscriptions.get_mut(&handle) {
                        value.1 = state;
                    }
                } else {
                    book.subscriptions.entry(handle).or_insert((0, state)).1 = state;
                }
                self.queue_subscription_status(book, handle, state);
                self.changed.notify_all();
            }
            Event::Invocation {
                timing_ns,
                context,
                token,
                service,
                method,
                payload,
                fire_and_forget,
                wire_prefix,
            } => {
                // The data reader only admits work. User code runs on the
                // bounded business lane even when the callback could reply inline.
                let service_id = self.ident(&service);
                let (getter_accessors, setter_info) = {
                    let book = self.book.lock();
                    (
                        book.field_getters.get(&(service_id, method)).copied(),
                        book.field_setters.get(&(service_id, method)).copied(),
                    )
                };
                // Verify E2E inside the provider SDK before invoking any handler
                // or reading the local E2E Field cache. Skip locking on non-E2E methods.
                let (payload, e2e, mut reply_protection) = if let Some(cfg) =
                    self.e2e_configs.get(&(service_id, method))
                {
                    let origin = e2e::origin_key(&context.origin);
                    match e2e::verify_request(
                        &self.e2e,
                        service_id,
                        cfg,
                        method,
                        fire_and_forget,
                        origin,
                        wire_prefix,
                        payload,
                    ) {
                        e2e::ServerRxOutcome::Drop => return,
                        e2e::ServerRxOutcome::Reject {
                            message_type,
                            return_code,
                            wire_prefix,
                            payload,
                        } => {
                            if !fire_and_forget
                                && let Err(e) = client.submit(Command::Reply {
                                    confirm: false,
                                    sdk_failure: None,
                                    timing: None,
                                    token,
                                    message_type,
                                    return_code,
                                    payload,
                                    wire_prefix,
                                })
                            {
                                client.inner.warn(
                                        "sdk.reply",
                                        format_args!(
                                            "stage=e2e_reject_reply trace_id={token} error={:?} action=disconnect",
                                            e.code
                                        ),
                                    );
                                client.inner.fail();
                            }
                            return;
                        }
                        e2e::ServerRxOutcome::Deliver {
                            payload,
                            e2e,
                            reply_ctx,
                        } => (payload, e2e, reply_ctx),
                    }
                } else {
                    (payload, None, None)
                };
                // E2E Field Getter: reply directly from the provider SDK's pure
                // business cache without requiring any user callback.
                if let Some(accessors) = getter_accessors {
                    let (mt, rc, reply_prefix, reply_payload) = if !payload.is_empty() {
                        if let Some(rp) = &reply_protection {
                            let p = rp.reject_code(return_code::MALFORMED_MESSAGE);
                            (p.message_type, p.return_code, p.wire_prefix, p.payload)
                        } else {
                            (
                                message_type::ERROR,
                                return_code::MALFORMED_MESSAGE,
                                None,
                                Payload::new(),
                            )
                        }
                    } else if let Some(val) = self.e2e.lock().get_field_value(service_id, accessors)
                    {
                        let resp = MethodResponse::response(ReturnCode::Ok, val);
                        if let Some(rp) = &reply_protection {
                            let p = rp.protect(resp);
                            (p.message_type, p.return_code, p.wire_prefix, p.payload)
                        } else {
                            (message_type::RESPONSE, return_code::OK, None, resp.payload)
                        }
                    } else if let Some(rp) = &reply_protection {
                        let p = rp.reject_code(return_code::NOT_READY);
                        (p.message_type, p.return_code, p.wire_prefix, p.payload)
                    } else {
                        (
                            message_type::ERROR,
                            return_code::NOT_READY,
                            None,
                            Payload::new(),
                        )
                    };
                    if !fire_and_forget
                        && let Err(e) = client.submit(Command::Reply {
                            confirm: false,
                            sdk_failure: None,
                            timing: None,
                            token,
                            message_type: mt,
                            return_code: rc,
                            payload: reply_payload,
                            wire_prefix: reply_prefix,
                        })
                    {
                        client.inner.warn(
                            "sdk.reply",
                            format_args!(
                                "stage=e2e_getter_reply trace_id={token} error={:?} action=disconnect",
                                e.code
                            ),
                        );
                        client.inner.fail();
                    }
                    return;
                }
                let field_commit = setter_info.map(
                    |(accessors, registration_id, binding_id, field_handle, notifier)| {
                        let is_e2e_field = [accessors.getter, accessors.setter, accessors.notifier]
                            .into_iter()
                            .flatten()
                            .any(|id| self.e2e_configs.contains_key(&(service_id, id)));
                        Box::new(e2e::FieldReplyInfo {
                            service: service_id,
                            accessors,
                            registration_id,
                            binding_id,
                            handle: field_handle,
                            notifier,
                            notifier_e2e: notifier
                                .and_then(|n| self.e2e_configs.get(&(service_id, n)).cloned()),
                            is_e2e_field,
                        })
                    },
                );
                if let (Some(rp), Some(info)) = (&mut reply_protection, &field_commit) {
                    rp.field = Some((**info).clone());
                }
                let pool = &self.pools.business;
                let mut book = self.book.lock();
                let handler = book
                    .requests
                    .get(&(service_id, method))
                    .map(|(_, handler)| handler.clone());
                // A request admitted under one Offer belongs to that Offer only.
                let offer_generation = book.admitted_offer_generation(service_id);
                let not_offered = offer_generation.is_none();
                let handler_missing = handler.is_none() || not_offered;
                let admitted = handler.zip(offer_generation).and_then(
                    |(handler, offer_generation)| match pool.reserve_invocation(payload.len()) {
                        Ok((reservation, budget)) => {
                            client.inner.maybe_recover(
                                ResourceKind::CallbackIncomingSlots,
                                ResourceCause::ItemsExhausted,
                            );
                            client.inner.maybe_recover(
                                ResourceKind::CallbackIncomingBytes,
                                ResourceCause::BytesExhausted,
                            );
                            let observation = (!fire_and_forget).then(|| {
                                book.active_callbacks
                                    .insert(token, handlers::ActiveCallback::Queued);
                                handlers::CallbackObservation {
                                    owner: Arc::downgrade(self),
                                    token,
                                }
                            });
                            Some((handler, offer_generation, reservation, budget, observation))
                        }
                        Err(limit) => {
                            client.inner.report_rejection(
                                limit.kind,
                                limit.cause,
                                format_args!(
                                    "stage=admit_callback operation={token} used={} limit={} requested={}",
                                    limit.used, limit.limit, limit.requested
                                ),
                            );
                            None
                        }
                    },
                );
                drop(book);
                if let Some((handler, offer_generation, reservation, budget, observation)) =
                    admitted
                {
                    let reply_client = client.clone();
                    let control_timeout = self.control_timeout;
                    let owner = Arc::downgrade(self);
                    let e2e_owner = owner.clone();
                    pool.enqueue(
                        Arc::as_ptr(&handler) as *const () as usize,
                        reservation,
                        move || {
                            let response = ResponseSender {
                                reply_protection,
                                field_commit,
                                e2e_owner: Some(e2e_owner),
                                observation,
                                timing: None,
                                control_timeout,
                                target: (!fire_and_forget).then_some(
                                    handlers::ReplyTarget::Centralized {
                                        client: reply_client,
                                        token,
                                    },
                                ),
                                _handler: Some(handler.clone()),
                                _budget: Some(budget),
                            };
                            // StopOffer, re-Offer or handler replacement while this
                            // request waited in the queue closes its business entry.
                            // The daemon has already failed the call; the late error
                            // reply is only a local cleanup and cannot complete it twice.
                            let admitted = owner.upgrade().is_some_and(|inner| {
                                inner.book.lock().request_still_admitted(
                                    service_id,
                                    method,
                                    offer_generation,
                                    &handler,
                                )
                            });
                            if !admitted {
                                response.reject_not_ready();
                                return;
                            }
                            let mut response = response;
                            if let Some(o) = &response.observation {
                                o.set(handlers::ActiveCallback::running());
                            }
                            response.timing =
                                timing_ns.map(|sdk_received| someipx_ipc::ReplyTiming {
                                    sdk_received,
                                    callback_started: someipx_ipc::monotonic_ns(),
                                    ..Default::default()
                                });
                            handler(
                                ApplicationRequest {
                                    e2e,
                                    response: None,
                                    context: *context,
                                    service: service_id,
                                    method,
                                    payload,
                                },
                                response,
                            );
                        },
                    );
                } else if !fire_and_forget {
                    if let Err(e) = client.submit(Command::Reply {
                        confirm: true,
                        sdk_failure: Some(if handler_missing {
                            someipx_ipc::SdkReplyFailure::HandlerMissing
                        } else {
                            someipx_ipc::SdkReplyFailure::CallbackCapacity
                        }),
                        timing: None,
                        token,
                        message_type: message_type::ERROR,
                        // PRS_SOMEIP_00191: callback admission failure is not ready;
                        // E_TIMEOUT is an internal code, never a wire response.
                        return_code: return_code::NOT_READY,
                        payload: Payload::new(),
                        wire_prefix: None,
                    }) {
                        client.inner.warn(
                            "sdk.reply",
                            format_args!(
                                "stage=admission_reject_reply trace_id={token} error={:?} action=disconnect",
                                e.code
                            ),
                        );
                        client.inner.fail();
                    }
                } else {
                    let reason = if not_offered {
                        "service_not_offered"
                    } else if handler_missing {
                        "handler_missing"
                    } else {
                        "ff_callback_capacity"
                    };
                    self.report_loss(
                        1,
                        format_args!(
                            "reason={reason} domain={} svc=0x{:04x} inst=0x{:04x} major={} method=0x{method:04x} trace_id={token}",
                            service.domain, service.service_id, service.instance_id, service.major
                        ),
                    );
                }
            }
            Event::Notification {
                service,
                event,
                payload,
                subscription,
                wire_prefix,
            } => {
                let handler = {
                    let mut book = self.book.lock();
                    if subscription.is_some_and(|h| book.retired_subscriptions.contains(&h)) {
                        return;
                    }
                    if let Some(handle) = subscription
                        && book
                            .subscriptions
                            .get(&handle)
                            .is_none_or(|(owner, _)| *owner == 0)
                    {
                        if book
                            .early_notifications
                            .values()
                            .map(Vec::len)
                            .sum::<usize>()
                            >= 8
                        {
                            drop(book);
                            self.report_loss(
                                1,
                                format_args!(
                                    "reason=early_notification_limit subscription={handle} domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                                    service.domain, service.service_id, service.instance_id, service.major
                                ),
                            );
                            return;
                        }
                        book.early_notifications.entry(handle).or_default().push(
                            Event::Notification {
                                service,
                                event,
                                payload,
                                subscription,
                                wire_prefix,
                            },
                        );
                        return;
                    }
                    subscription
                        .and_then(|h| book.subscriptions.get(&h))
                        .and_then(|(owner, _)| {
                            book.events.get(&(*owner, event)).cloned().zip(
                                book.tokens
                                    .get(owner)
                                    .map(|t| (t.0.callbacks.acquire(), t.service())),
                            )
                        })
                };
                if let Some((handler, (work, service_id))) = handler {
                    let pool = &self.pools.business;
                    if let Ok(reservation) =
                        pool.reserve_incoming(payload.len() * 2 + CALLBACK_PAYLOAD_OVERHEAD)
                    {
                        let (payload, e2e) = if let (Some(sub_handle), Some(cfg)) =
                            (subscription, self.e2e_configs.get(&(service_id, event)))
                        {
                            e2e::verify_notification(
                                &self.e2e,
                                sub_handle,
                                service_id,
                                cfg,
                                event,
                                wire_prefix,
                                payload,
                            )
                        } else {
                            (payload, None)
                        };
                        let weak = Arc::downgrade(self);
                        pool.enqueue(
                            Arc::as_ptr(&handler) as *const () as usize,
                            reservation,
                            move || {
                                let _work = work;
                                let valid = weak.upgrade().is_some_and(|inner| {
                                    let book = inner.book.lock();
                                    subscription
                                        .and_then(|h| {
                                            book.subscriptions.get(&h).map(|(owner, _)| (h, *owner))
                                        })
                                        .is_some_and(|(h, owner)| {
                                            book.tokens
                                                .get(&owner)
                                                .is_some_and(|t| t.0.alive.load(Ordering::Acquire))
                                                && book.event_subscriptions.get(&(owner, event))
                                                    == Some(&h)
                                        })
                                });
                                if !valid {
                                    return;
                                }
                                handler(EventNotification {
                                    e2e,
                                    service: service_id,
                                    event,
                                    payload,
                                })
                            },
                        );
                    } else {
                        if let Some(sub) = subscription {
                            self.report_loss(
                                1,
                                format_args!(
                                    "reason=event_callback_capacity subscription={sub} domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                                    service.domain, service.service_id, service.instance_id, service.major
                                ),
                            );
                        } else {
                            self.report_loss(
                                1,
                                format_args!(
                                    "reason=event_callback_capacity domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}",
                                    service.domain, service.service_id, service.instance_id, service.major
                                ),
                            );
                        }
                    }
                }
            }
            Event::Gap { dropped } => self.report_loss(dropped, format_args!("reason=receive_gap")),
            Event::Closed { reason } => self.connection_closed(&client, reason.into()),
            _ => {}
        }
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
        self.direct.shutdown_all();
        self.client().inner.fail();
        self.pools.shutdown();
    }
}

#[cfg(test)]
#[path = "internal_tests/application_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/application_isolation_tests.rs"]
mod isolation_tests;

#[cfg(test)]
#[path = "internal_tests/application_result_budget_tests.rs"]
mod result_budget_tests;

#[path = "direct/mod.rs"]
pub(super) mod direct;

#[path = "operations.rs"]
mod operations;
pub use operations::*;

#[path = "discovery.rs"]
mod discovery;
pub use discovery::Watch;

#[cfg(all(test, unix))]
#[path = "internal_tests/management.rs"]
mod management_tests;

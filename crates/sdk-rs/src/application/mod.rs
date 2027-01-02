//! Ordinary-function business API. Accepted calls deliver one terminal callback.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use super::{
    Client, Command, Error, ErrorCode, Event, Payload, Reply, ServiceKey, SubscriptionState,
    disconnected, io_error, resource_error,
};
use parking_lot::{Condvar, Mutex, RwLock};
#[allow(unused_imports)]
use someipx_config::{ConfigDocument, ServiceContract};
#[allow(unused_imports)]
use someipx_ipc::protocol::{message_type, return_code};
#[allow(unused_imports)]
use someipx_ipc::{ResourceCause, Session};
#[allow(unused_imports)]
use someipx_observability::resource::ResourceKind;
pub use someipx_wire::e2e::{E2eStatus, ProfileCheckStatus, SmState};
#[cfg(test)]
#[allow(unused_imports)]
use std::sync::atomic::AtomicU64;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

#[path = "../config.rs"]
mod config;
pub use config::{Config, ConfigBuilder};

#[path = "../pools/mod.rs"]
mod pools;
pub(super) use pools::*;
pub use pools::{SdkThreadRole, ThreadStartHook, ThreadStartInfo, set_thread_start_hook};

#[path = "../types.rs"]
mod types;
pub use types::*;

mod logging;
pub use logging::*;

#[path = "../e2e/mod.rs"]
mod e2e;

#[path = "../handlers/mod.rs"]
mod handlers;
pub use handlers::{ApplicationRequest, HandlerResult, ResponseSender, Setter};

mod client_api;
mod connect;
mod dispatch;
mod reconnect;
mod service_api;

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
        use std::sync::atomic::AtomicU64;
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

impl Drop for Inner {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
        self.direct.shutdown_all();
        self.client().inner.fail();
        self.pools.shutdown();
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

#[cfg(test)]
#[path = "../internal_tests/application_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../internal_tests/application_isolation_tests.rs"]
mod isolation_tests;

#[cfg(test)]
#[path = "../internal_tests/application_result_budget_tests.rs"]
mod result_budget_tests;

#[path = "../direct/mod.rs"]
pub(super) mod direct;

#[path = "../operations.rs"]
mod operations;
pub use operations::*;

#[path = "../discovery.rs"]
mod discovery;
pub use discovery::Watch;

#[cfg(all(test, unix))]
#[path = "../internal_tests/management/mod.rs"]
mod management_tests;

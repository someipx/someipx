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
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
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

pub(super) fn provider_field_key(
    service: ServiceId,
    accessors: FieldAccessors,
) -> someipx_protocol::field::ProviderFieldKey {
    someipx_protocol::field::ProviderFieldKey {
        service: someipx_protocol::id::ServiceKey {
            service: service.service_id,
            instance: service.instance_id,
            major: service.major,
        },
        getter: accessors.getter,
        setter: accessors.setter,
        notifier: accessors.notifier,
    }
}

struct RegisteredField {
    reg_id: someipx_protocol::field::FieldRegistrationId,
    binding_id: someipx_protocol::id::SessionBindingId,
    /// `None` while the control channel is disconnected (local registration survives reconnect).
    daemon_handle: Option<u64>,
    /// True once registered or committed on reconnect; false during `Reconciling` before commit.
    publishable: bool,
    setter: Option<RequestHandler>,
}

/// Single authoritative provider-side Field registry unifying registration
/// metadata, getter/setter dispatch indices, [`ProviderFieldTracker`] commit
/// sequencing, and pure-business recovery payload storage.
#[derive(Default)]
pub(super) struct FieldRegistry {
    tracker: someipx_protocol::field::ProviderFieldTracker,
    payloads: BTreeMap<someipx_protocol::field::ProviderFieldKey, Payload>,
    entries: HashMap<(ServiceId, FieldAccessors), RegisteredField>,
    getters: HashMap<(ServiceId, u16), FieldAccessors>,
    setters: HashMap<(ServiceId, u16), FieldAccessors>,
}

impl FieldRegistry {
    pub(super) fn contains(&self, service: ServiceId, accessors: FieldAccessors) -> bool {
        self.entries.contains_key(&(service, accessors))
    }

    fn active_publish_binding(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Option<FieldBinding> {
        let entry = self.entries.get(&(service, accessors))?;
        if !entry.publishable {
            return None;
        }
        Some(FieldBinding {
            reg_id: entry.reg_id,
            binding_id: entry.binding_id,
            handle: entry.daemon_handle?,
        })
    }

    pub(super) fn register(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        daemon_handle: u64,
        initial: Option<Payload>,
        setter: Option<RequestHandler>,
    ) -> (
        someipx_protocol::field::FieldRegistrationId,
        someipx_protocol::id::SessionBindingId,
    ) {
        let key = provider_field_key(service, accessors);
        let (reg_id, binding_id) = self.tracker.register(
            key,
            someipx_protocol::id::HandleId(daemon_handle),
            initial.is_some(),
        );
        if let Some(value) = initial {
            self.payloads.insert(key, value);
        } else {
            self.payloads.remove(&key);
        }
        self.entries.insert(
            (service, accessors),
            RegisteredField {
                reg_id,
                binding_id,
                daemon_handle: (daemon_handle != 0).then_some(daemon_handle),
                publishable: daemon_handle != 0,
                setter,
            },
        );
        if let Some(getter) = accessors.getter {
            self.getters.insert((service, getter), accessors);
        }
        if let Some(method) = accessors.setter {
            self.setters.insert((service, method), accessors);
        }
        (reg_id, binding_id)
    }

    pub(super) fn unregister_info(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Option<(Option<u64>, bool)> {
        let entry = self.entries.get(&(service, accessors))?;
        let setter_busy = entry
            .setter
            .as_ref()
            .is_some_and(|h| Arc::strong_count(h) > 1);
        Some((entry.daemon_handle, setter_busy))
    }

    pub(super) fn is_setter_busy(&self, service: ServiceId, accessors: FieldAccessors) -> bool {
        self.entries
            .get(&(service, accessors))
            .and_then(|e| e.setter.as_ref())
            .is_some_and(|h| Arc::strong_count(h) > 1)
    }

    pub(super) fn unregister(&mut self, service: ServiceId, accessors: FieldAccessors) {
        self.entries.remove(&(service, accessors));
        if let Some(getter) = accessors.getter {
            self.getters.remove(&(service, getter));
        }
        if let Some(method) = accessors.setter {
            self.setters.remove(&(service, method));
        }
        let key = provider_field_key(service, accessors);
        self.tracker.unregister(key);
        self.payloads.remove(&key);
    }

    pub(super) fn detach_all(&mut self) {
        for (&(service, accessors), entry) in &mut self.entries {
            let key = provider_field_key(service, accessors);
            if let Some(binding_id) = self.tracker.detach_handle(key, entry.reg_id) {
                entry.binding_id = binding_id;
            }
            entry.daemon_handle = None;
            entry.publishable = false;
        }
    }

    #[cfg(all(test, unix))]
    pub(super) fn detach_handle(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
    ) -> Option<someipx_protocol::id::SessionBindingId> {
        let key = provider_field_key(service, accessors);
        let binding_id = self.tracker.detach_handle(key, registration_id)?;
        if let Some(entry) = self.entries.get_mut(&(service, accessors))
            && entry.reg_id == registration_id
        {
            entry.binding_id = binding_id;
            entry.daemon_handle = None;
            entry.publishable = false;
        }
        Some(binding_id)
    }

    pub(super) fn rebind_handle(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
        new_handle: u64,
    ) -> Option<someipx_protocol::id::SessionBindingId> {
        let key = provider_field_key(service, accessors);
        let binding_id = self.tracker.rebind_handle(
            key,
            registration_id,
            someipx_protocol::id::HandleId(new_handle),
        )?;
        if let Some(entry) = self.entries.get_mut(&(service, accessors))
            && entry.reg_id == registration_id
        {
            entry.binding_id = binding_id;
            entry.daemon_handle = (new_handle != 0).then_some(new_handle);
            entry.publishable = false;
        }
        Some(binding_id)
    }

    pub(super) fn commit_rebound(
        &mut self,
        rebound: &[(
            (ServiceId, FieldAccessors),
            someipx_protocol::field::FieldRegistrationId,
            someipx_protocol::id::SessionBindingId,
            u64,
        )],
    ) {
        for &((service, accessors), reg_id, binding_id, handle) in rebound {
            if let Some(entry) = self.entries.get_mut(&(service, accessors))
                && entry.reg_id == reg_id
                && entry.binding_id == binding_id
                && entry.daemon_handle == Some(handle)
            {
                entry.publishable = true;
            }
        }
    }

    pub(super) fn snapshot(
        &self,
    ) -> HashMap<(ServiceId, FieldAccessors), someipx_protocol::field::FieldRegistrationId> {
        self.entries
            .iter()
            .map(|(&k, entry)| (k, entry.reg_id))
            .collect()
    }

    pub(super) fn matches_snapshot(
        &self,
        snap: &HashMap<(ServiceId, FieldAccessors), someipx_protocol::field::FieldRegistrationId>,
    ) -> bool {
        self.entries.len() == snap.len()
            && snap
                .iter()
                .all(|(k, reg_id)| self.entries.get(k).is_some_and(|e| e.reg_id == *reg_id))
    }

    pub(super) fn getter_accessors(
        &self,
        service: ServiceId,
        method: u16,
    ) -> Option<FieldAccessors> {
        self.getters.get(&(service, method)).copied()
    }

    pub(super) fn setter_dispatch(
        &self,
        service: ServiceId,
        method: u16,
    ) -> Option<(
        FieldAccessors,
        someipx_protocol::field::FieldRegistrationId,
        someipx_protocol::id::SessionBindingId,
        u64,
        RequestHandler,
    )> {
        let accessors = *self.setters.get(&(service, method))?;
        let entry = self.entries.get(&(service, accessors))?;
        let handler = entry.setter.as_ref()?.clone();
        Some((
            accessors,
            entry.reg_id,
            entry.binding_id,
            entry.daemon_handle.unwrap_or(0),
            handler,
        ))
    }

    pub(super) fn setter_handler(
        &self,
        service: ServiceId,
        method: u16,
    ) -> Option<&RequestHandler> {
        let accessors = self.setters.get(&(service, method))?;
        self.entries
            .get(&(service, *accessors))
            .and_then(|e| e.setter.as_ref())
    }

    pub(super) fn begin_commit(
        &mut self,
        service: ServiceId,
        accessors: FieldAccessors,
        registration_id: someipx_protocol::field::FieldRegistrationId,
        binding_id: someipx_protocol::id::SessionBindingId,
        daemon_handle: u64,
    ) -> Option<someipx_protocol::field::FieldCommitToken> {
        let key = provider_field_key(service, accessors);
        self.tracker.begin_commit(
            key,
            registration_id,
            binding_id,
            someipx_protocol::id::HandleId(daemon_handle),
        )
    }

    pub(super) fn record_submitted(
        &mut self,
        token: someipx_protocol::field::FieldCommitToken,
    ) -> bool {
        self.tracker.record_submitted(token)
    }

    pub(super) fn should_emit_setter_update(
        &self,
        token: someipx_protocol::field::FieldCommitToken,
    ) -> bool {
        self.tracker.should_emit_setter_update(token)
    }

    pub(super) fn confirm_value(
        &mut self,
        token: someipx_protocol::field::FieldCommitToken,
        value: Payload,
    ) -> bool {
        if self.tracker.try_confirm(token) {
            self.payloads.insert(token.key, value);
            true
        } else {
            false
        }
    }

    pub(super) fn get_value(
        &self,
        service: ServiceId,
        accessors: FieldAccessors,
    ) -> Option<Payload> {
        let key = provider_field_key(service, accessors);
        self.tracker
            .has_confirmed_value(key)
            .then(|| self.payloads.get(&key).cloned())
            .flatten()
    }
}

/// O(1)-lookup bounded FIFO ring of retired subscription handles.
#[derive(Default)]
struct RetiredSubscriptions {
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl RetiredSubscriptions {
    fn insert(&mut self, handle: u64) {
        if self.set.insert(handle) {
            self.order.push_back(handle);
            while self.order.len() > RETIRED_SUBSCRIPTIONS {
                if let Some(evicted) = self.order.pop_front() {
                    self.set.remove(&evicted);
                }
            }
        }
    }

    #[inline]
    fn contains(&self, handle: u64) -> bool {
        self.set.contains(&handle)
    }

    fn remove(&mut self, handle: u64) {
        if self.set.remove(&handle) {
            self.order.retain(|&h| h != handle);
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }

    #[cfg(all(test, unix))]
    fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Hybrid sync/async mutex for administration operations.
/// User threads call `lock_sync` (safe from OS threads and user Tokio runtimes);
/// the SDK's `pools.io` publication task calls `lock_async` so it never blocks
/// the I/O reactor thread while an administration IPC operation is in flight.
#[derive(Default)]
pub(super) struct AdminLock {
    locked: Mutex<bool>,
    sync_wait: Condvar,
    async_wait: tokio::sync::Notify,
}

pub(super) struct AdminGuard<'a>(&'a AdminLock);

impl Drop for AdminGuard<'_> {
    fn drop(&mut self) {
        *self.0.locked.lock() = false;
        self.0.sync_wait.notify_one();
        self.0.async_wait.notify_one();
    }
}

impl AdminLock {
    pub(super) fn try_lock(&self) -> Option<AdminGuard<'_>> {
        let mut locked = self.locked.lock();
        if *locked {
            return None;
        }
        *locked = true;
        Some(AdminGuard(self))
    }

    pub(super) fn lock_sync(&self) -> AdminGuard<'_> {
        let mut locked = self.locked.lock();
        while *locked {
            self.sync_wait.wait(&mut locked);
        }
        *locked = true;
        AdminGuard(self)
    }

    pub(super) async fn lock_async(&self) -> AdminGuard<'_> {
        loop {
            let notified = self.async_wait.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut locked = self.locked.lock();
                if !*locked {
                    *locked = true;
                    return AdminGuard(self);
                }
            }
            notified.await;
        }
    }
}

type PublicationWork = Pin<Box<dyn Future<Output = Result<(), Error>> + Send>>;

struct QueuedPublication {
    work: PublicationWork,
    completion: Option<Arc<PublishInner>>,
    results: Arc<Callbacks>,
    _slot: BudgetPermit,
    _bytes: BudgetPermit,
}

pub(super) struct PublicationReservation {
    slot: BudgetPermit,
    bytes: BudgetPermit,
}

/// Bounded FIFO async publication queue executed on `pools.io` so queued Event
/// and Field publications never block a `business` OS worker thread waiting for
/// daemon IPC acknowledgements.
pub(super) struct PublicationQueue {
    pub(in crate::engine) slots: Arc<AtomicBudget>,
    bytes: Arc<AtomicBudget>,
    active: Arc<AtomicUsize>,
    tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<QueuedPublication>>>,
}

impl PublicationQueue {
    pub(super) fn new() -> Self {
        Self {
            slots: AtomicBudget::new(CALLBACK_SLOTS),
            bytes: AtomicBudget::new(CALLBACK_INCOMING_BYTES),
            active: Arc::new(AtomicUsize::new(0)),
            tx: Mutex::new(None),
        }
    }

    #[inline]
    pub(super) fn is_busy(&self) -> bool {
        self.active.load(Ordering::Acquire) != 0
    }

    pub(super) fn reserve(&self, payload_bytes: usize) -> Result<PublicationReservation, Error> {
        let slot = self.slots.try_acquire(1).map_err(|_| {
            resource_error(
                ResourceCause::ItemsExhausted,
                "incoming callback slots exhausted",
            )
        })?;
        let requested = payload_bytes.saturating_add(256);
        let bytes = self.bytes.try_acquire(requested).map_err(|_| {
            let cause = if requested > CALLBACK_INCOMING_BYTES {
                ResourceCause::SingleItemTooLarge
            } else {
                ResourceCause::BytesExhausted
            };
            resource_error(cause, "incoming callback bytes exhausted")
        })?;
        Ok(PublicationReservation { slot, bytes })
    }

    fn ensure_sender(
        &self,
        pools: &SdkPools,
        shutdown: &tokio::sync::watch::Sender<bool>,
    ) -> Result<tokio::sync::mpsc::UnboundedSender<QueuedPublication>, Error> {
        let mut tx_slot = self.tx.lock();
        if *shutdown.borrow() {
            return Err(disconnected());
        }
        if let Some(tx) = tx_slot.as_ref()
            && !tx.is_closed()
        {
            return Ok(tx.clone());
        }
        let handle = pools.io.handle()?;
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<QueuedPublication>();
        let mut stop = shutdown.subscribe();
        let active = self.active.clone();
        handle.spawn(async move {
            loop {
                let item = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    item = rx.recv() => match item {
                        Some(item) => item,
                        None => break,
                    },
                };
                let QueuedPublication {
                    work,
                    completion,
                    results,
                    _slot,
                    _bytes,
                } = item;
                let result = tokio::select! {
                    biased;
                    _ = stop.changed() => Err(disconnected()),
                    res = work => res,
                };
                // Drop permits and clear `active` BEFORE waking Publish waiters
                // so a woken caller immediately observes the idle queue and budget.
                drop((_slot, _bytes));
                active.fetch_sub(1, Ordering::AcqRel);
                if let Some(completion) = completion {
                    Publish::finish(completion, &results, result);
                }
                if *stop.borrow() {
                    break;
                }
            }
            rx.close();
            while let Ok(item) = rx.try_recv() {
                drop((item._slot, item._bytes));
                active.fetch_sub(1, Ordering::AcqRel);
                if let Some(completion) = item.completion {
                    Publish::finish(completion, &item.results, Err(disconnected()));
                }
            }
        });
        *tx_slot = Some(tx.clone());
        Ok(tx)
    }

    pub(in crate::engine::application) fn enqueue_reserved(
        &self,
        pools: &SdkPools,
        shutdown: &tokio::sync::watch::Sender<bool>,
        reservation: PublicationReservation,
        publish: Publish,
        work: impl Future<Output = Result<(), Error>> + Send + 'static,
    ) -> Result<Publish, Error> {
        let sender = self.ensure_sender(pools, shutdown)?;
        self.active.fetch_add(1, Ordering::AcqRel);
        let item = QueuedPublication {
            work: Box::pin(work),
            completion: Some(publish.completion.clone()),
            results: pools.results.clone(),
            _slot: reservation.slot,
            _bytes: reservation.bytes,
        };
        if sender.send(item).is_err() {
            self.active.fetch_sub(1, Ordering::AcqRel);
            return Err(disconnected());
        }
        Ok(publish)
    }

    #[cfg(test)]
    pub(in crate::engine::application) fn hold_for_test(
        &self,
        pools: &SdkPools,
        shutdown: &tokio::sync::watch::Sender<bool>,
    ) -> tokio::sync::oneshot::Sender<()> {
        let sender = self.ensure_sender(pools, shutdown).unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let slot = self.slots.try_acquire(0).unwrap();
        let bytes = self.bytes.try_acquire(0).unwrap();
        self.active.fetch_add(1, Ordering::AcqRel);
        sender
            .send(QueuedPublication {
                work: Box::pin(async move {
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                    Ok(())
                }),
                completion: None,
                results: pools.results.clone(),
                _slot: slot,
                _bytes: bytes,
            })
            .unwrap();
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("publication queue test hold did not start");
        release_tx
    }
}

#[derive(Default)]
struct Book {
    active_callbacks: HashMap<u64, handlers::ActiveCallback>,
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
    fields: FieldRegistry,
    tokens: HashMap<u64, ServiceToken>,
    subscriptions: HashMap<u64, (u64, SubscriptionState)>,
    event_subscriptions: HashMap<(u64, u16), u64>,
    subscription_creations: HashMap<(u64, u16), u64>,
    early_notifications: HashMap<u64, Vec<Event>>,
    retired_subscriptions: RetiredSubscriptions,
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
            && (self
                .requests
                .get(&(service, method))
                .is_some_and(|(_, current)| Arc::ptr_eq(current, handler))
                || self
                    .fields
                    .setter_handler(service, method)
                    .is_some_and(|current| Arc::ptr_eq(current, handler)))
    }
}

pub(super) fn build_service_ids(
    interfaces: &HashMap<ServiceId, ServiceContract>,
) -> HashMap<ServiceKey, ServiceId> {
    let mut map = HashMap::with_capacity(interfaces.len());
    for (&id, cfg) in interfaces {
        map.entry(key(id, cfg)).or_insert(id);
    }
    map
}

pub(super) struct Inner {
    discovery: Mutex<discovery::Discovery>,
    control_timeout: Duration,
    endpoint: PathBuf,
    name: String,
    config: Mutex<Option<String>>,
    client: RwLock<Arc<Client>>,
    // Mirrored lock-free flag updated atomically on client swap and when the
    // active client calls `engine::Inner::fail()`, avoiding RwLock::read +
    // Arc<Client> clone on hot-path `control_state()` checks.
    active_client_closed: AtomicBool,
    last_session: Mutex<Session>,
    // Control connection state for lock-free readers. Every change goes through
    // `control_transition`, together with the client swap and the direct
    // manager's online flag, so a disconnect cannot interleave with a reconnect
    // commit and leave the application reporting Online on a dead session.
    control: AtomicU8,
    control_transition: Mutex<ControlTransition>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    pools: Arc<SdkPools>,
    publications: PublicationQueue,
    direct: Arc<direct::DirectManager>,
    interfaces: HashMap<ServiceId, ServiceContract>,
    service_ids: HashMap<ServiceKey, ServiceId>,
    e2e_configs: HashMap<(ServiceId, u16), Arc<someipx_config::E2eConfig>>,
    e2e: Mutex<e2e::E2eState>,
    field_serial: Mutex<()>,
    identity: u64,
    book: Mutex<Book>,
    administration: AdminLock,
    closed: AtomicBool,
}

impl Inner {
    pub(super) fn client(&self) -> Arc<Client> {
        self.client.read().clone()
    }

    pub(in crate::engine) fn note_client_failed(&self, failed: &super::Inner) {
        let current = self.client.read();
        if std::ptr::eq(Arc::as_ptr(&current.inner), failed) {
            self.active_client_closed.store(true, Ordering::Release);
        }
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
        // Drop the replaced Arc<Client> outside `self.client.write()` so
        // `Client::drop -> fail() -> note_client_failed()` cannot re-enter the lock.
        let old = {
            let mut slot = self.client.write();
            let old = std::mem::replace(&mut *slot, client.clone());
            self.active_client_closed
                .store(client.is_closed(), Ordering::Release);
            old
        };
        drop(old);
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
        let service_ids = build_service_ids(&interfaces);
        let e2e_configs = e2e::build_config_map(&interfaces);
        let e2e = Mutex::new(e2e::E2eState::default());
        e2e.lock()
            .set_client_ids(client.local_client_id(), client.e2e_client_ids().clone());
        let closed_now = client.is_closed();
        let inner = Arc::new(Self {
            discovery: Mutex::new(Default::default()),
            control_timeout,
            endpoint: PathBuf::new(),
            name,
            config: Mutex::new(None),
            client: RwLock::new(client.clone()),
            active_client_closed: AtomicBool::new(closed_now),
            last_session: Mutex::new(session),
            control: AtomicU8::new(ControlState::Online as u8),
            control_transition: Mutex::new(ControlTransition::default()),
            shutdown_tx,
            pools,
            publications: PublicationQueue::new(),
            direct,
            interfaces,
            service_ids,
            e2e_configs,
            e2e,
            field_serial: Mutex::new(()),
            identity: TEST_IDS.fetch_add(1, Ordering::Relaxed),
            book: Mutex::new(Book::default()),
            administration: AdminLock::default(),
            closed: AtomicBool::new(false),
        });
        let _ = client.inner.application.set(Arc::downgrade(&inner));
        if client.is_closed() {
            inner.active_client_closed.store(true, Ordering::Release);
        }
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
            .get_key_value(&service)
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
        let mut operation = client.submit(command)?;
        let reply = match operation.wait_borrowed(self.inner.control_timeout) {
            Some(result) => result?,
            None => {
                // Only spawn an async orphan reaper on local timeout; the happy
                // path completes directly on the calling thread with zero spawn.
                spawn_orphan_reaper(operation, client.clone())?;
                return Err(err(
                    ErrorCode::Timeout,
                    "IPC resource creation deadline elapsed",
                ));
            }
        };
        match reply {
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
    pub(super) fn results_semaphores_for_test(&self) -> (&Arc<AtomicBudget>, &Arc<AtomicBudget>) {
        (
            &self.inner.pools.results.slots,
            &self.inner.pools.results.bytes,
        )
    }

    pub fn control_state(&self) -> ControlState {
        if self.inner.closed.load(Ordering::Acquire)
            || self.inner.active_client_closed.load(Ordering::Acquire)
        {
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
    ) -> (&Arc<AtomicBudget>, &Arc<AtomicBudget>) {
        (
            &self.inner.publications.slots,
            &self.inner.pools.results.slots,
        )
    }

    #[cfg(all(test, unix))]
    pub(crate) fn hold_publications_for_test(&self) -> tokio::sync::oneshot::Sender<()> {
        self.inner
            .publications
            .hold_for_test(&self.inner.pools, &self.inner.shutdown_tx)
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

fn spawn_orphan_reaper(operation: super::Operation, client: Arc<Client>) -> Result<(), Error> {
    let deadline = tokio::time::Instant::now() + WAIT;
    let Ok(reactor) = client.io_handle() else {
        client.inner.fail();
        return Err(disconnected());
    };
    reactor.spawn(async move {
        match tokio::time::timeout_at(deadline, operation).await {
            Ok(Ok(Reply::Handle { handle })) => cleanup_resource(client, handle, deadline).await,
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
    Ok(())
}

async fn resource_result(
    mut operation: super::Operation,
    client: Arc<Client>,
    timeout: Duration,
) -> Result<Reply, Error> {
    match tokio::time::timeout(timeout, &mut operation).await {
        Ok(result) => result,
        Err(_) => {
            spawn_orphan_reaper(operation, client)?;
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

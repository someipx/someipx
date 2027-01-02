use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;

#[derive(Clone)]
pub(super) enum DiscoveryNotice {
    Available(ServiceId),
    Unavailable(ServiceId),
    Failed(Error),
}
type ProbeHandler = Arc<dyn Fn(DiscoveryNotice) + Send + Sync>;
enum ObserverMode {
    Watched(AvailabilityHandler),
    Probe(ProbeHandler),
}

#[derive(Default)]
pub(super) struct Discovery {
    next: u64,
    pub(super) lanes: HashMap<ServiceId, Lane>,
    observers: HashMap<u64, Observer>,
}
pub(super) struct Lane {
    pub(super) serial: u64,
    pub(super) key: ServiceKey,
    pub(super) find: Option<u64>,
    pub(super) usage: Option<u64>,
    pub(super) reported: Option<bool>,
    pub(super) desired: Option<u32>,
    observers: HashSet<u64>,
    current: Option<DiscoveryNotice>,
}
struct Observer {
    minor: MinorMatch,
    services: Vec<ServiceId>,
    mode: ObserverMode,
    active: Arc<AtomicBool>,
    tokens: HashMap<ServiceId, ServiceToken>,
    revisions: HashMap<ServiceId, u64>,
}
/// One discovery observer. Explicitly stop it to release its tokens and subscriptions.
pub struct Watch {
    owner: u64,
    id: u64,
}
type ResolveSnapshot = (HashMap<ServiceId, DiscoveryNotice>, Option<Error>);

impl Application {
    pub fn watch_service(
        &self,
        query: ServiceMatch,
        handler: impl Fn(ServiceAvailability) + Send + Sync + 'static,
    ) -> Result<Watch, Error> {
        self.install_watch(&query, ObserverMode::Watched(Arc::new(handler)))
            .inspect_err(|e| {
                let inst_str = match query.instance {
                    Instance::Exact(i) => format!("0x{i:04x}"),
                    Instance::Any => "any".to_owned(),
                };
                self.inner.client().inner.warn(
                    "sdk.discovery",
                    format_args!(
                        "action=watch svc=0x{:04x} inst={inst_str} major={} minor={:?} error={:?} reason={}",
                        query.service_id, query.major, query.minor, e.code, local_cause(e)
                    ),
                );
            })
    }
    fn start_discovery_lane_locked(
        &self,
        discovery: &mut Discovery,
        service: ServiceId,
        observer_id: u64,
    ) -> Result<(), Error> {
        let (service, interface) = self.interface(service)?;
        let service_key = key(service, interface);
        static WATCH_IDS: AtomicU64 = AtomicU64::new(1);
        let serial = WATCH_IDS.fetch_add(1, Ordering::Relaxed);
        let client = self.inner.client();
        let find = client.submit(Command::Find {
            domain: service_key.domain.clone(),
            service_id: service.service_id,
            instance_id: Some(service.instance_id),
            major: Some(service_key.major),
            minor: None,
        })?;
        let usage = client.submit(Command::Use {
            service: service_key.clone(),
        });
        let spawn_handle_wait = |op: super::super::Operation, is_find: bool| -> Result<(), Error> {
            let weak = Arc::downgrade(&self.inner);
            let task_client = client.clone();
            let timeout = self.inner.control_timeout;
            self.inner.pools.io.handle()?.spawn(async move {
                let result = resource_result(op, task_client.clone(), timeout).await;
                if let Some(inner) = weak.upgrade() {
                    inner.watch_handle(service, serial, is_find, result)
                } else if let Ok(Reply::Handle { handle }) = result {
                    cleanup_handle(&task_client, handle);
                }
            });
            Ok(())
        };
        discovery.lanes.insert(
            service,
            Lane {
                serial,
                key: service_key,
                find: None,
                usage: None,
                reported: None,
                desired: None,
                observers: HashSet::from([observer_id]),
                current: None,
            },
        );
        if let Err(e) = spawn_handle_wait(find, true) {
            discovery.lanes.remove(&service);
            return Err(e);
        }
        match usage {
            Ok(operation) => {
                if let Err(e) = spawn_handle_wait(operation, false) {
                    discovery.lanes.remove(&service);
                    return Err(e);
                }
                Ok(())
            }
            Err(e) => {
                discovery.lanes.remove(&service);
                Err(e)
            }
        }
    }

    fn install_watch(&self, query: &ServiceMatch, mode: ObserverMode) -> Result<Watch, Error> {
        if !self.is_connected() {
            return Err(err(ErrorCode::Disconnected, "application closed"));
        }
        let services: Vec<_> = self
            .inner
            .interfaces
            .iter()
            .filter(|(id, cfg)| {
                id.service_id == query.service_id
                    && id.major == query.major
                    && match query.instance {
                        Instance::Any => true,
                        Instance::Exact(n) => id.instance_id == n,
                    }
                    && query.domain.as_ref().is_none_or(|d| d.0 == cfg.domain)
            })
            .map(|(id, _)| *id)
            .collect();
        if services.is_empty() {
            return Err(err(
                ErrorCode::NotOwner,
                "no configured service matches discovery query",
            ));
        }
        let mut discovery = self.inner.discovery.lock();
        if discovery.observers.len() >= 1024 {
            return Err(resource_error(
                ResourceCause::ItemsExhausted,
                "discovery observer capacity",
            ));
        }
        discovery.next = discovery.next.checked_add(1).ok_or_else(|| {
            resource_error(
                ResourceCause::IdSpaceExhausted,
                "watch identities exhausted",
            )
        })?;
        let id = discovery.next;
        discovery.observers.insert(
            id,
            Observer {
                minor: query.minor,
                services: services.clone(),
                mode,
                active: Arc::new(AtomicBool::new(true)),
                tokens: HashMap::new(),
                revisions: HashMap::new(),
            },
        );
        for service in &services {
            if let Some(lane) = discovery.lanes.get_mut(service) {
                lane.observers.insert(id);
                let current = lane.current.clone();
                if let Some(current) = current {
                    let serial = lane.serial;
                    self.inner
                        .discovery_notice(&mut discovery, id, *service, serial, current);
                }
                continue;
            }
            // Install under the same lock that publishes notices. A late grant
            // from a stopped registration cannot update its replacement.
            if let Err(error) = self.start_discovery_lane_locked(&mut discovery, *service, id) {
                drop(discovery);
                let watch = Watch {
                    owner: self.inner.identity,
                    id,
                };
                let _ = self.stop_watch_service(&watch);
                return Err(error);
            }
        }
        Ok(Watch {
            owner: self.inner.identity,
            id,
        })
    }
    pub fn stop_watch_service(&self, watch: &Watch) -> Result<(), Error> {
        if watch.owner != self.inner.identity {
            return Err(err(
                ErrorCode::NotOwner,
                "watch belongs to another application",
            ));
        }
        let mut handles_to_cleanup = Vec::new();
        {
            let mut discovery = self.inner.discovery.lock();
            let Some(observer) = discovery.observers.remove(&watch.id) else {
                return Ok(());
            };
            observer.active.store(false, Ordering::Release);
            for token in observer.tokens.values() {
                self.inner.retire_token(token);
            }
            for service in observer.services {
                if let Some(lane) = discovery.lanes.get_mut(&service) {
                    lane.observers.remove(&watch.id);
                    if lane.observers.is_empty()
                        && let Some(removed) = discovery.lanes.remove(&service)
                    {
                        handles_to_cleanup
                            .extend([removed.find, removed.usage].into_iter().flatten());
                    }
                }
            }
        }
        if !handles_to_cleanup.is_empty() {
            let client = self.inner.client();
            for handle in handles_to_cleanup {
                cleanup_handle(&client, handle);
            }
        }
        Ok(())
    }
    async fn acquire_resolved_token(
        &self,
        found: ServiceId,
        end: tokio::time::Instant,
    ) -> Result<Option<ServiceToken>, Error> {
        let interface_id = self
            .inner
            .interfaces
            .iter()
            .find_map(|(id, _)| {
                (id.service_id == found.service_id
                    && id.instance_id == found.instance_id
                    && id.major == found.major)
                    .then_some(*id)
            })
            .ok_or_else(|| err(ErrorCode::NotOwner, "service not declared by application"))?;
        let (_, interface) = self.interface(interface_id)?;
        let client = self.inner.client();
        let operation = client.submit(Command::AcquireService {
            service: key(found, interface),
            minor: found.minor,
        })?;
        let remaining = end.saturating_duration_since(tokio::time::Instant::now());
        let reply = match resource_result(
            operation,
            client.clone(),
            remaining.min(self.inner.control_timeout),
        )
        .await
        {
            Ok(reply) => reply,
            Err(e) if e.code == ErrorCode::Unavailable => return Ok(None),
            Err(e) => return Err(e),
        };
        let Reply::Handle { handle } = reply else {
            return Err(err(ErrorCode::InvalidMessage, "expected service grant"));
        };
        let local_id = next_token_local_id();
        let granted = ServiceToken(Arc::new(Token {
            callbacks: Arc::new(CallbackTracker::default()),
            watched: false,
            owner: self.inner.identity,
            local_id,
            session: client.session(),
            handle,
            service: found,
            interface: interface_id,
            alive: AtomicBool::new(true),
            daemon_released: AtomicBool::new(false),
        }));
        let mut book = self.inner.book.lock();
        if self.inner.closed.load(Ordering::Acquire) || self.inner.control_offline() {
            cleanup_handle(&client, handle);
            return Err(err(ErrorCode::Disconnected, "application connection ended"));
        }
        book.tokens.insert(local_id, granted.clone());
        Ok(Some(granted))
    }

    fn log_resolve_failure(&self, query: &ServiceMatch, timeout: Duration, e: &Error) {
        let mut msg = format!(
            "action=resolve svc=0x{:04x} major={}",
            query.service_id, query.major
        );
        match query.instance {
            Instance::Exact(inst) => {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" inst=0x{inst:04x}"));
            }
            Instance::Any => msg.push_str(" inst=any"),
        }
        match query.minor {
            MinorMatch::Exact(minor) => {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" minor={minor}"));
            }
            MinorMatch::AtLeast(minor) => {
                let _ = std::fmt::Write::write_fmt(&mut msg, format_args!(" minor>={minor}"));
            }
            MinorMatch::Any => msg.push_str(" minor=any"),
        }
        self.inner.client().inner.warn(
            "sdk.discovery",
            format_args!(
                "{msg} timeout_ms={} error={:?}",
                timeout.as_millis(),
                e.code
            ),
        );
    }

    fn start_resolve(
        &self,
        query: &ServiceMatch,
    ) -> Result<(ResolveGuard, tokio::sync::watch::Receiver<ResolveSnapshot>), Error> {
        let (tx, rx) =
            tokio::sync::watch::channel((HashMap::<ServiceId, DiscoveryNotice>::new(), None));
        // Use a lightweight probe observer so resolve_service issues exactly one
        // AcquireService instead of creating and immediately discarding watched tokens.
        let watch = self.install_watch(
            query,
            ObserverMode::Probe(Arc::new(move |notice| {
                tx.send_modify(|(states, failure)| match &notice {
                    DiscoveryNotice::Available(service) | DiscoveryNotice::Unavailable(service) => {
                        states.insert(*service, notice.clone());
                    }
                    DiscoveryNotice::Failed(error) => {
                        *failure = Some(error.clone());
                    }
                });
            })),
        )?;
        Ok((ResolveGuard(self.clone(), watch), rx))
    }

    async fn drive_resolve(
        app: Application,
        mut rx: tokio::sync::watch::Receiver<ResolveSnapshot>,
        timeout: Duration,
    ) -> Result<ServiceToken, Error> {
        let end = tokio::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| err(ErrorCode::InvalidMessage, "discovery deadline too large"))?;
        loop {
            let (states, failure) = rx.borrow_and_update().clone();
            let notice = states
                .into_values()
                .find(|notice| matches!(notice, DiscoveryNotice::Available(_)))
                .or_else(|| failure.map(DiscoveryNotice::Failed));
            match notice {
                Some(DiscoveryNotice::Available(found)) => {
                    if let Some(granted) = app.acquire_resolved_token(found, end).await? {
                        return Ok(granted);
                    }
                }
                Some(DiscoveryNotice::Failed(e)) => return Err(e),
                Some(DiscoveryNotice::Unavailable(_)) | None => {}
            }
            tokio::time::timeout_at(end, rx.changed())
                .await
                .map_err(|_| err(ErrorCode::Timeout, "service discovery deadline elapsed"))?
                .map_err(|_| err(ErrorCode::Disconnected, "discovery stopped"))?;
        }
    }

    pub async fn resolve_service(
        &self,
        query: ServiceMatch,
        timeout: Duration,
    ) -> Result<ServiceToken, Error> {
        let (guard, rx) = self.start_resolve(&query)?;
        let app = self.clone();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        self.inner.pools.io.handle()?.spawn(async move {
            let result = Self::drive_resolve(app.clone(), rx, timeout).await;
            if let Err(Ok(token)) = result_tx.send(result) {
                app.inner.retire_token(&token);
            }
        });
        let result = result_rx
            .await
            .map_err(|_| err(ErrorCode::Disconnected, "discovery task stopped"))?;
        drop(guard);
        result.inspect_err(|e| self.log_resolve_failure(&query, timeout, e))
    }

    pub fn resolve_service_blocking(
        &self,
        query: ServiceMatch,
        timeout: Duration,
    ) -> Result<ServiceToken, Error> {
        let (guard, rx) = self.start_resolve(&query)?;
        let app = self.clone();
        let (tx, result_rx) = std::sync::mpsc::sync_channel(1);
        self.inner.pools.io.handle()?.spawn(async move {
            let result = Self::drive_resolve(app.clone(), rx, timeout).await;
            if let Err(std::sync::mpsc::SendError(Ok(token))) = tx.send(result) {
                app.inner.retire_token(&token);
            }
        });
        let result = result_rx
            .recv_timeout(timeout.saturating_add(self.inner.control_timeout))
            .map_err(|_| err(ErrorCode::Timeout, "discovery deadline elapsed"))?;
        drop(guard);
        result.inspect_err(|e| self.log_resolve_failure(&query, timeout, e))
    }
}
struct ResolveGuard(Application, Watch);
impl Drop for ResolveGuard {
    fn drop(&mut self) {
        let _ = self.0.stop_watch_service(&self.1);
    }
}
impl Inner {
    pub(super) fn discovery_changed_locked(
        self: &Arc<Self>,
        discovery: &mut Discovery,
        service: ServiceId,
        serial: u64,
        notice: DiscoveryNotice,
    ) {
        let Some(lane) = discovery
            .lanes
            .get_mut(&service)
            .filter(|lane| lane.serial == serial)
        else {
            return;
        };
        lane.current = Some(notice.clone());
        let observers: Vec<_> = lane.observers.iter().copied().collect();
        for id in observers {
            self.discovery_notice(discovery, id, service, serial, notice.clone());
        }
        if matches!(notice, DiscoveryNotice::Failed(_)) {
            discovery.lanes.remove(&service);
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn complete_watched_acquire(
        self: &Arc<Self>,
        client: &Arc<Client>,
        id: u64,
        service: ServiceId,
        lane_serial: u64,
        revision: u64,
        found: ServiceId,
        result: Result<Reply, Error>,
    ) {
        let mut discovery = self.discovery.lock();
        let still_available = discovery.lanes.get(&service).is_some_and(|lane| {
            lane.serial == lane_serial
                && matches!(lane.current, Some(DiscoveryNotice::Available(s)) if s.minor == found.minor)
        });
        let current = discovery.observers.get_mut(&id).filter(|o| {
            o.revisions.get(&service) == Some(&revision)
                && o.active.load(Ordering::Acquire)
                && still_available
                && !self.closed.load(Ordering::Acquire)
                && !self.control_offline()
        });
        let Some(observer) = current else {
            if let Ok(Reply::Handle { handle }) = result {
                cleanup_handle(client, handle);
            }
            return;
        };
        let ObserverMode::Watched(handler) = &observer.mode else {
            if let Ok(Reply::Handle { handle }) = result {
                cleanup_handle(client, handle);
            }
            return;
        };
        let notice = match result {
            Ok(Reply::Handle { handle }) => {
                let local_id = next_token_local_id();
                let token = ServiceToken(Arc::new(Token {
                    callbacks: Arc::new(CallbackTracker::default()),
                    watched: true,
                    owner: self.identity,
                    local_id,
                    session: client.session(),
                    handle,
                    service: found,
                    interface: service,
                    alive: AtomicBool::new(true),
                    daemon_released: AtomicBool::new(false),
                }));
                self.book.lock().tokens.insert(local_id, token.clone());
                observer.tokens.insert(service, token.clone());
                ServiceAvailability::Available(token)
            }
            Err(e) if e.code == ErrorCode::Unavailable => ServiceAvailability::Unavailable(found),
            Err(e) => ServiceAvailability::Failed(e),
            _ => ServiceAvailability::Failed(err(
                ErrorCode::InvalidMessage,
                "expected service grant",
            )),
        };
        self.deliver_availability(handler.clone(), observer.active.clone(), notice);
    }

    fn discovery_notice(
        self: &Arc<Self>,
        discovery: &mut Discovery,
        id: u64,
        service: ServiceId,
        lane_serial: u64,
        notice: DiscoveryNotice,
    ) {
        let Some(observer) = discovery.observers.get_mut(&id) else {
            return;
        };
        let old = observer.tokens.remove(&service);
        if let Some(old) = &old {
            self.retire_token(old);
        }
        let selector = observer.minor;
        let matches = |actual| match selector {
            MinorMatch::Any => true,
            MinorMatch::Exact(n) => actual == n,
            MinorMatch::AtLeast(n) => actual >= n,
        };
        let notice = match notice {
            DiscoveryNotice::Unavailable(observed) => {
                if let Some(old) = &old {
                    DiscoveryNotice::Unavailable(old.service())
                } else if matches(observed.minor) {
                    DiscoveryNotice::Unavailable(observed)
                } else {
                    return;
                }
            }
            notice => notice,
        };
        if let DiscoveryNotice::Available(found) = &notice
            && !matches(found.minor)
        {
            if let (Some(old), ObserverMode::Watched(handler)) = (old, &observer.mode) {
                self.deliver_availability(
                    handler.clone(),
                    observer.active.clone(),
                    ServiceAvailability::Unavailable(old.service()),
                );
            }
            return;
        }
        let revision = observer.revisions.entry(service).or_default();
        *revision += 1;
        let revision = *revision;
        match &observer.mode {
            ObserverMode::Probe(cb) => {
                cb(notice);
            }
            ObserverMode::Watched(handler) => match notice {
                DiscoveryNotice::Available(found) => {
                    let Some(interface) = self.interfaces.get(&service) else {
                        return;
                    };
                    let client = self.client();
                    let operation = match client.submit(Command::AcquireService {
                        service: key(found, interface),
                        minor: found.minor,
                    }) {
                        Ok(op) => op,
                        Err(e) => {
                            self.deliver_availability(
                                handler.clone(),
                                observer.active.clone(),
                                ServiceAvailability::Failed(e),
                            );
                            return;
                        }
                    };
                    let weak = Arc::downgrade(self);
                    let timeout = self.control_timeout;
                    let Ok(handle) = self.pools.io.handle() else {
                        return;
                    };
                    handle.spawn(async move {
                        let result = resource_result(operation, client.clone(), timeout).await;
                        let Some(inner) = weak.upgrade() else {
                            if let Ok(Reply::Handle { handle }) = result {
                                cleanup_handle(&client, handle);
                            }
                            return;
                        };
                        inner.complete_watched_acquire(
                            &client,
                            id,
                            service,
                            lane_serial,
                            revision,
                            found,
                            result,
                        );
                    });
                }
                DiscoveryNotice::Unavailable(s) => self.deliver_availability(
                    handler.clone(),
                    observer.active.clone(),
                    ServiceAvailability::Unavailable(s),
                ),
                DiscoveryNotice::Failed(e) => self.deliver_availability(
                    handler.clone(),
                    observer.active.clone(),
                    ServiceAvailability::Failed(e),
                ),
            },
        }
    }
}
impl Inner {
    pub(super) fn close_discovery(self: &Arc<Self>, failure: Option<Error>) {
        let discovery = std::mem::take(&mut *self.discovery.lock());
        for observer in discovery.observers.into_values() {
            for token in observer.tokens.values() {
                self.retire_token(token);
            }
            if let Some(error) = &failure {
                match observer.mode {
                    ObserverMode::Watched(handler) => {
                        self.deliver_availability(
                            handler,
                            observer.active,
                            ServiceAvailability::Failed(error.clone()),
                        );
                    }
                    ObserverMode::Probe(cb) => {
                        observer.active.store(false, Ordering::Release);
                        cb(DiscoveryNotice::Failed(error.clone()));
                    }
                }
            } else {
                observer.active.store(false, Ordering::Release);
            }
        }
    }
}

impl From<ServiceId> for ServiceMatch {
    fn from(service: ServiceId) -> Self {
        Self {
            service_id: service.service_id,
            instance: Instance::Exact(service.instance_id),
            major: service.major,
            minor: MinorMatch::Exact(service.minor),
            domain: None,
        }
    }
}

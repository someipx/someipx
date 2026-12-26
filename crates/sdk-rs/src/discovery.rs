use super::*;
use std::collections::{HashMap, HashSet};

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
    lanes: HashMap<ServiceId, Lane>,
    observers: HashMap<u64, Observer>,
}
struct Lane {
    serial: u64,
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
            match self.start_discovery_lane(*service) {
                Ok(serial) => {
                    discovery.lanes.insert(
                        *service,
                        Lane {
                            serial,
                            observers: HashSet::from([id]),
                            current: None,
                        },
                    );
                }
                Err(error) => {
                    drop(discovery);
                    let watch = Watch {
                        owner: self.inner.identity,
                        id,
                    };
                    let _ = self.stop_watch_service(&watch);
                    return Err(error);
                }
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
                if lane.observers.is_empty() {
                    discovery.lanes.remove(&service);
                    let _ = self.stop_discovery_lane(service);
                }
            }
        }
        Ok(())
    }
    pub async fn resolve_service(
        &self,
        query: ServiceMatch,
        timeout: Duration,
    ) -> Result<ServiceToken, Error> {
        let (tx, mut rx) =
            tokio::sync::watch::channel((HashMap::<ServiceId, DiscoveryNotice>::new(), None));
        // Use a lightweight probe observer so resolve_service issues exactly one
        // AcquireService instead of creating and immediately discarding watched tokens.
        let watch = self.install_watch(
            &query,
            ObserverMode::Probe(Arc::new(move |notice| {
                tx.send_modify(|(states, failure)| match &notice {
                    DiscoveryNotice::Available(service) => {
                        states.insert(*service, notice.clone());
                    }
                    DiscoveryNotice::Unavailable(service) => {
                        states.insert(*service, notice.clone());
                    }
                    DiscoveryNotice::Failed(error) => {
                        *failure = Some(error.clone());
                    }
                });
            })),
        )?;
        let guard = ResolveGuard(self.clone(), watch);
        let app = self.clone();
        let (result_tx, result_rx) = tokio::sync::oneshot::channel();
        self.inner.pools.io.handle()?.spawn(async move {
            let result = async {
                let end = tokio::time::Instant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| {
                        err(ErrorCode::InvalidMessage, "discovery deadline too large")
                    })?;
                loop {
                    let (states, failure) = rx.borrow_and_update().clone();
                    let notice = states
                        .into_values()
                        .find(|notice| matches!(notice, DiscoveryNotice::Available(_)))
                        .or_else(|| failure.map(DiscoveryNotice::Failed));
                    let Some(notice) = notice else {
                        tokio::time::timeout_at(end, rx.changed())
                            .await
                            .map_err(|_| {
                                err(ErrorCode::Timeout, "service discovery deadline elapsed")
                            })?
                            .map_err(|_| err(ErrorCode::Disconnected, "discovery stopped"))?;
                        continue;
                    };
                    match notice {
                        DiscoveryNotice::Available(found) => {
                            let interface_id = app
                                .inner
                                .interfaces
                                .iter()
                                .find_map(|(id, _)| {
                                    (id.service_id == found.service_id
                                        && id.instance_id == found.instance_id
                                        && id.major == found.major)
                                        .then_some(*id)
                                })
                                .ok_or_else(|| {
                                    err(ErrorCode::NotOwner, "service not declared by application")
                                })?;
                            let (_, interface) = app.interface(interface_id)?;
                            let client = app.inner.client();
                            let operation = client.submit(Command::AcquireService {
                                service: key(found, interface),
                                minor: found.minor,
                            })?;
                            let remaining =
                                end.saturating_duration_since(tokio::time::Instant::now());
                            let reply = match resource_result(
                                operation,
                                client.clone(),
                                remaining.min(app.inner.control_timeout),
                            )
                            .await
                            {
                                Ok(reply) => reply,
                                Err(e) if e.code == ErrorCode::Unavailable => {
                                    tokio::time::timeout_at(end, rx.changed())
                                        .await
                                        .map_err(|_| {
                                            err(
                                                ErrorCode::Timeout,
                                                "service discovery deadline elapsed",
                                            )
                                        })?
                                        .map_err(|_| {
                                            err(ErrorCode::Disconnected, "discovery stopped")
                                        })?;
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            if let Reply::Handle { handle } = reply {
                                let local_id = next_token_local_id();
                                let granted = ServiceToken(Arc::new(Token {
                                    callbacks: Arc::new(CallbackTracker::default()),
                                    watched: false,
                                    owner: app.inner.identity,
                                    local_id,
                                    session: client.session(),
                                    handle,
                                    service: found,
                                    interface: interface_id,
                                    alive: AtomicBool::new(true),
                                    daemon_released: AtomicBool::new(false),
                                }));
                                let mut book = app.inner.book.lock();
                                if app.inner.closed.load(Ordering::Acquire)
                                    || app.inner.control_offline()
                                {
                                    cleanup_handle(&client, handle);
                                    return Err(err(
                                        ErrorCode::Disconnected,
                                        "application connection ended",
                                    ));
                                }
                                book.tokens.insert(local_id, granted.clone());
                                return Ok(granted);
                            }
                            return Err(err(ErrorCode::InvalidMessage, "expected service grant"));
                        }
                        DiscoveryNotice::Failed(e) => return Err(e),
                        DiscoveryNotice::Unavailable(_) => {}
                    }
                    tokio::time::timeout_at(end, rx.changed())
                        .await
                        .map_err(|_| err(ErrorCode::Timeout, "service discovery deadline elapsed"))?
                        .map_err(|_| err(ErrorCode::Disconnected, "discovery stopped"))?;
                }
            }
            .await;
            if let Err(Ok(token)) = result_tx.send(result) {
                app.inner.retire_token(&token);
            }
        });
        let result = result_rx
            .await
            .map_err(|_| err(ErrorCode::Disconnected, "discovery task stopped"))?;
        drop(guard);
        result.inspect_err(|e| {
            let mut msg = format!(
                "action=resolve svc=0x{:04x} major={}",
                query.service_id, query.major
            );
            match query.instance {
                Instance::Exact(inst) => {
                    let _ =
                        std::fmt::Write::write_fmt(&mut msg, format_args!(" inst=0x{inst:04x}"));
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
        })
    }
    pub fn resolve_service_blocking(
        &self,
        query: ServiceMatch,
        timeout: Duration,
    ) -> Result<ServiceToken, Error> {
        let app = self.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.inner.pools.io.handle()?.spawn(async move {
            if let Err(std::sync::mpsc::SendError(Ok(token))) =
                tx.send(app.resolve_service(query, timeout).await)
            {
                app.inner.retire_token(&token);
            }
        });
        rx.recv_timeout(timeout.saturating_add(self.inner.control_timeout))
            .map_err(|_| err(ErrorCode::Timeout, "discovery deadline elapsed"))?
    }
}
struct ResolveGuard(Application, Watch);
impl Drop for ResolveGuard {
    fn drop(&mut self) {
        let _ = self.0.stop_watch_service(&self.1);
    }
}
impl Inner {
    pub(super) fn discovery_changed(
        self: &Arc<Self>,
        service: ServiceId,
        serial: u64,
        notice: DiscoveryNotice,
    ) {
        let mut discovery = self.discovery.lock();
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
            self.discovery_notice(&mut discovery, id, service, serial, notice.clone());
        }
        if matches!(notice, DiscoveryNotice::Failed(_)) {
            discovery.lanes.remove(&service);
        }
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
                        let mut discovery = inner.discovery.lock();
                        let still_available = discovery.lanes.get(&service).is_some_and(|lane| {
                            lane.serial == lane_serial
                                && matches!(lane.current, Some(DiscoveryNotice::Available(s)) if s.minor == found.minor)
                        });
                        let current = discovery.observers.get_mut(&id).filter(|o| {
                            o.revisions.get(&service) == Some(&revision)
                                && o.active.load(Ordering::Acquire)
                                && still_available
                                && !inner.closed.load(Ordering::Acquire)
                                && !inner.control_offline()
                        });
                        let Some(observer) = current else {
                            if let Ok(Reply::Handle { handle }) = result {
                                cleanup_handle(&client, handle);
                            }
                            return;
                        };
                        let ObserverMode::Watched(handler) = &observer.mode else {
                            if let Ok(Reply::Handle { handle }) = result {
                                cleanup_handle(&client, handle);
                            }
                            return;
                        };
                        let notice = match result {
                            Ok(Reply::Handle { handle }) => {
                                let local_id = next_token_local_id();
                                let token = ServiceToken(Arc::new(Token {
                                    callbacks: Arc::new(CallbackTracker::default()),
                                    watched: true,
                                    owner: inner.identity,
                                    local_id,
                                    session: client.session(),
                                    handle,
                                    service: found,
                                    interface: service,
                                    alive: AtomicBool::new(true),
                                    daemon_released: AtomicBool::new(false),


                                }));
                                inner
                                    .book
                                    .lock()
                                    .tokens
                                    .insert(local_id, token.clone());
                                observer.tokens.insert(service, token.clone());
                                ServiceAvailability::Available(token)
                            }
                            Err(e) if e.code == ErrorCode::Unavailable => {
                                ServiceAvailability::Unavailable(found)
                            }
                            Err(e) => ServiceAvailability::Failed(e),
                            _ => ServiceAvailability::Failed(err(
                                ErrorCode::InvalidMessage,
                                "expected service grant",
                            )),
                        };
                        inner.deliver_availability(
                            handler.clone(),
                            observer.active.clone(),
                            notice,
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

//! Per-service proxy registration and calls through shared physical client associations.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.
use someipx_config::{
    ConfigStore, ConsumedServiceConfig, Domain, SecurityProfile, ServiceContract,
    ServiceKey as ConfigKey, Transport,
};
use someipx_ipc::*;
use someipx_runtime::limits::*;
use someipx_runtime::{Runtime, RuntimeReceiver, SessionHandle, runtime_channel};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::Arc,
};
use tokio::{
    sync::watch,
    task::{JoinHandle, JoinSet},
};
/// Runtime endpoints are separate for UDP/DTLS and TCP/TLS. Deployment
/// configuration may use one business address, while an SD Offer can advertise
/// a different address for each transport (AUTOSAR R24-11 SD §5.1.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub interface: ServiceContract,
    pub static_subscription: Option<someipx_config::StaticSubscription>,
    pub udp: Option<std::net::SocketAddr>,
    pub tcp: Option<std::net::SocketAddr>,
}
impl Route {
    pub fn from_config(remote: &ConsumedServiceConfig) -> Option<Self> {
        let address = remote.address?;
        Some(Self {
            interface: remote.contract.clone(),
            static_subscription: remote.static_subscription.clone(),
            udp: remote
                .udp_port
                .map(|port| std::net::SocketAddr::new(address, port)),
            tcp: remote
                .tcp_port
                .map(|port| std::net::SocketAddr::new(address, port)),
        })
    }
    pub fn endpoint(&self, transport: &Transport) -> Option<std::net::SocketAddr> {
        match transport {
            Transport::Udp | Transport::Dtls => self.udp,
            Transport::Tcp | Transport::Tls => self.tcp,
        }
    }
}
struct Binding {
    domain: Domain,
    network: crate::host::NetworkGeneration,
    interest_period: u64,
    profile: Option<SecurityProfile>,
    security: Option<crate::endpoint_pool::SecurityContexts>,
}
impl Binding {
    #[inline]
    fn current(&self) -> bool {
        self.network.is_live()
            && self
                .security
                .as_ref()
                .is_none_or(crate::endpoint_pool::SecurityContexts::current)
    }
}
struct Worker {
    interface: ServiceContract,
    route: watch::Sender<Route>,
    binding: Rc<Binding>,
    stop: watch::Sender<bool>,
    join: JoinHandle<()>,
}
struct Registration {
    runtime: Arc<Runtime>,
    session: SessionHandle,
    service: ServiceKey,
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.runtime
            .set_transport_ready(self.service.clone(), false);
        self.runtime.disconnect(&self.session);
    }
}
const REMOTE_REGISTER_RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(500);

async fn wait_retry_backoff(stop: &mut watch::Receiver<bool>, delay: std::time::Duration) {
    if *stop.borrow() {
        return;
    }
    tokio::select! {
        _ = stop.changed() => {},
        _ = tokio::time::sleep(delay) => {},
    }
}

async fn issue(
    runtime: &Runtime,
    session: &SessionHandle,
    seq: u64,
    command: Command,
    rx: &mut RuntimeReceiver,
) -> Result<(), Option<ErrorCode>> {
    runtime.handle(
        session,
        Request {
            id: seq,
            session: Some(**session),
            command,
        },
    );
    let result = tokio::time::timeout(LOCAL_COMMAND_TIMEOUT, async {
        while let Some(message) = rx.recv().await {
            if let ServerMessage::Result { id, result } = message
                && id == seq
            {
                return result.map(|_| ()).map_err(|err| Some(err.code));
            }
        }
        Err(None)
    })
    .await;
    result.unwrap_or(Err(None))
}
fn ordinary_e2e_methods(interface: &someipx_config::ServiceContract) -> Vec<u16> {
    interface
        .methods
        .iter()
        .filter(|m| {
            m.e2e
                .as_ref()
                .is_some_and(|c| !c.protection.profile.method())
        })
        .map(|m| m.id)
        .chain(
            interface
                .fields
                .iter()
                .filter(|f| {
                    f.e2e
                        .as_ref()
                        .is_some_and(|c| !c.protection.profile.method())
                })
                .flat_map(|f| [f.getter, f.setter].into_iter().flatten()),
        )
        .collect()
}

fn local_error(error: std::io::Error) -> Error {
    Error::new(
        match error.kind() {
            std::io::ErrorKind::TimedOut => ErrorCode::Timeout,
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::OutOfMemory => {
                ErrorCode::ResourceExhausted
            }
            _ => ErrorCode::Transport,
        },
        format!("local transport failed: {error}"),
    )
}
struct ForwardedCall {
    runtime: Arc<Runtime>,
    token: u64,
    completed: bool,
}
impl Drop for ForwardedCall {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        if self.runtime.request_pending(self.token) {
            self.runtime.fail_request(
                self.token,
                Error::new(
                    ErrorCode::Transport,
                    "remote route or invocation owner released",
                ),
            );
        }
    }
}
async fn service_worker(
    ctx: Rc<crate::context::WorkerContext>,
    interface: ServiceContract,
    mut route: watch::Receiver<Route>,
    binding: Rc<Binding>,
    mut stop: watch::Receiver<bool>,
) {
    let runtime = Arc::clone(ctx.runtime());
    let domain = &binding.domain;
    let profile = &binding.profile;
    let interest_period = binding.interest_period;
    let service = ServiceKey {
        domain: interface.domain.clone(),
        service_id: interface.service_id,
        instance_id: interface.instance_id,
        major: interface.major,
    };
    let (tx, mut rx) = runtime_channel(SESSION_QUEUE_ITEMS);
    let declaration = someipx_config::ConfigDocument {
        schema_version: 1,
        logging: None,
        runtime: None,
        domains: vec![domain.clone()],
        services: vec![interface.clone().into()],
        remote_services: Vec::new(),
        security_profiles: profile.clone().into_iter().collect(),
        source: format!("remote-{service:?}"),
    };
    let session = match runtime.attach_remote_proxy(
        format!("remote-{service:?}"),
        tx,
        &declaration,
        interest_period,
    ) {
        Ok(s) => s,
        Err(err) => {
            static PROXY_ATTACH_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = PROXY_ATTACH_RATE.check() {
                log::warn!(
                    target: "runtime.remote",
                    "event=proxy_attach_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={:?} detail={}{}",
                    service.domain,
                    service.service_id,
                    service.instance_id,
                    service.major,
                    err.code,
                    err.message,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            wait_retry_backoff(&mut stop, REMOTE_REGISTER_RETRY_BACKOFF).await;
            return;
        }
    };
    let registration = Registration {
        runtime: Arc::clone(&runtime),
        session: session.clone(),
        service: service.clone(),
    };
    let mut next = 1;
    for method in &interface.methods {
        if let Err(code) = issue(
            &runtime,
            &session,
            next,
            Command::RegisterMethod {
                service: service.clone(),
                method: method.id,
            },
            &mut rx,
        )
        .await
        {
            static PROXY_REG_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = PROXY_REG_RATE.check() {
                log::warn!(
                    target: "runtime.remote",
                    "event=proxy_register_method_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} method=0x{:04x} error={}{}",
                    service.domain,
                    service.service_id,
                    service.instance_id,
                    service.major,
                    method.id,
                    code.map_or_else(|| "timeout_or_closed".to_owned(), |c| format!("{c:?}")),
                    someipx_observability::Suppressed(suppressed)
                );
            }
            drop(registration);
            wait_retry_backoff(&mut stop, REMOTE_REGISTER_RETRY_BACKOFF).await;
            return;
        }
        next += 1;
    }
    if let Err(code) = issue(
        &runtime,
        &session,
        next,
        Command::Provide {
            service: service.clone(),
        },
        &mut rx,
    )
    .await
    {
        static PROXY_PROV_RATE: someipx_observability::RateLimiter =
            someipx_observability::RateLimiter::protocol();
        if let Some(suppressed) = PROXY_PROV_RATE.check() {
            log::warn!(
                target: "runtime.remote",
                "event=proxy_provide_failed domain={} svc=0x{:04x} inst=0x{:04x} major={} error={}{}",
                service.domain,
                service.service_id,
                service.instance_id,
                service.major,
                code.map_or_else(|| "timeout_or_closed".to_owned(), |c| format!("{c:?}")),
                someipx_observability::Suppressed(suppressed)
            );
        }
        drop(registration);
        wait_retry_backoff(&mut stop, REMOTE_REGISTER_RETRY_BACKOFF).await;
        return;
    }
    let _registration = registration;
    next += 1;
    let service = Rc::new(service);
    let policy = crate::host::receive_return_code(domain);
    let sequence = Rc::new(Cell::new(next));
    let last_ready = Rc::new(Cell::new(None::<bool>));
    let mut routed = route.borrow().clone();
    let mut ordinary_methods = ordinary_e2e_methods(&routed.interface);
    let mut transport = crate::outbound::Outbound::new(
        ctx.clone(),
        routed.clone(),
        domain,
        binding.security.clone(),
    );
    let mut calls = JoinSet::new();
    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {biased;
            _=stop.changed()=>break,
            joined=calls.join_next(),if !calls.is_empty()=>{
                if let Some(Err(err)) = joined && err.is_panic() {
                    log::error!(
                        target: "runtime.remote",
                        "event=forwarded_call_panicked domain={} svc=0x{:04x} inst=0x{:04x} major={}",
                        service.domain,
                        service.service_id,
                        service.instance_id,
                        service.major
                    );
                }
            },
            changed=route.changed()=>{
                if changed.is_err() { break; }
                calls.abort_all();
                while calls.join_next().await.is_some() {}
                routed = route.borrow().clone();
                ordinary_methods = ordinary_e2e_methods(&routed.interface);
                last_ready.set(None);
                transport = crate::outbound::Outbound::new(ctx.clone(), routed.clone(), domain, binding.security.clone());
            },
            message=rx.recv()=>{
                let Some(message)=message else{break};
                let ServerMessage::Event(Event::Invocation{token,method,payload,fire_and_forget,wire_prefix,..})=message else{continue};
                if calls.len()>=REMOTE_CONCURRENT_CALLS {runtime.fail_request(token,Error::new(ErrorCode::ResourceExhausted,"remote service concurrent request limit"));continue;}
                let call_session=session.clone();let transport=transport.clone();let service=service.clone();let sequence=sequence.clone();let binding=binding.clone();let last_ready=last_ready.clone();
                let ordinary=!ordinary_methods.is_empty() && ordinary_methods.contains(&method);
                let guard = ForwardedCall { runtime: Arc::clone(&runtime), token, completed: false };
                calls.spawn_local(async move{
                    let mut guard = guard;
                    let Some(remaining)=guard.runtime.request_remaining(token)else{guard.completed = true; return};
                    let result=transport.call(Some((Arc::clone(&guard.runtime),token)),method,payload,wire_prefix,fire_and_forget,remaining).await;
                    // Capture the raw wire prefix BEFORE receive_return_code normalization
                    // so Ordinary Profile tamper detection (e.g. 0xc0 -> 0x00) stays intact.
                    let result=result.map(|reply|reply.map(|message|{
                        let reply_prefix=ordinary.then(||message.protection_prefix());
                        let return_code=policy.normalize(message.return_code,message.service_id,method);
                        (message.message_type,return_code,reply_prefix,Payload::from(message.payload))
                    }));
                    let dispatch = || {
                        let runtime = &guard.runtime;
                        let ok = result.is_ok();
                        if last_ready.get() != Some(ok)
                            && binding.current()
                            && runtime.used_service_period(&service) == Some(interest_period)
                        {
                            runtime.set_transport_ready((*service).clone(), ok);
                            last_ready.set(Some(ok));
                        }
                        if fire_and_forget {
                            runtime.complete_send(token, result.map(|_| ()).map_err(local_error));
                            return;
                        }
                        let (message_type, return_code, wire_prefix, payload) = match result {
                            Ok(Some(message)) => message,
                            Ok(None) => {
                                runtime.fail_request(
                                    token,
                                    Error::new(ErrorCode::Transport, "RR transport returned no response"),
                                );
                                return;
                            }
                            Err(error) => {
                                runtime.fail_request(token, local_error(error));
                                return;
                            }
                        };
                        let id = sequence.get();
                        let Some(next) = id.checked_add(1) else {
                            runtime.fail_request(
                                token,
                                Error::new(ErrorCode::ResourceExhausted, "gateway sequence exhausted"),
                            );
                            return;
                        };
                        sequence.set(next);
                        runtime.handle(
                            &call_session,
                            Request {
                                id,
                                session: Some(*call_session),
                                command: Command::Reply {
                                    // The proxy only consumes invocations after registration.
                                    // The caller still receives the response and failures still propagate.
                                    confirm: false,
                                    sdk_failure: None,
                                    timing: None,
                                    token,
                                    message_type,
                                    return_code,
                                    payload,
                                    wire_prefix,
                                },
                            },
                        );
                    };
                    dispatch();
                    guard.completed = true;
                });
            }
        }
    }
    calls.abort_all();
    while calls.join_next().await.is_some() {}
}
pub fn start(
    ctx: Rc<crate::context::WorkerContext>,
    configs: Rc<RefCell<ConfigStore>>,
    discovered: Rc<RefCell<BTreeMap<ConfigKey, Route>>>,
    mut routes_changes: watch::Receiver<u64>,
    mut config_changes: watch::Receiver<u64>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let runtime = Arc::clone(ctx.runtime());
        let shard = ctx.shard_index();
        let mut workers = BTreeMap::<ConfigKey, Worker>::new();
        let mut control_changes = runtime.control_changes_for_shard(shard);
        let mut host_changes = ctx.host().changes();
        let mut binding_changes = ctx.endpoints().binding_changes();
        let mut pause_changes = runtime.domain_pause_changes_for_shard(shard);
        let mut fallback = tokio::time::interval(std::time::Duration::from_millis(500));
        fallback.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if *shutdown.borrow() {
                break;
            }
            let effective = configs.borrow().effective().clone();
            // A live SD endpoint is authoritative over its deployment template.
            // PRS_SOMEIPSD_00130: required received endpoints must be processed.
            let mut remotes: BTreeMap<_, _> = effective
                .remote_services
                .iter()
                .filter(|(key, _)| {
                    effective
                        .domains
                        .get(&key.domain)
                        .is_some_and(|domain| domain.discovery.is_none())
                })
                .filter_map(|(key, remote)| Some((key.clone(), Route::from_config(remote)?)))
                .collect();
            remotes.extend(discovered.borrow().clone());
            let used: BTreeMap<ConfigKey, u64> = runtime
                .used_services_in_shard(shard)
                .into_iter()
                .map(|(service, period)| {
                    (
                        ConfigKey {
                            domain: service.domain,
                            service_id: service.service_id,
                            instance_id: service.instance_id,
                            major: service.major,
                        },
                        period,
                    )
                })
                .collect();
            remotes.retain(|key, _| {
                used.contains_key(key)
                    && !runtime.is_domain_paused(&key.domain)
                    && effective
                        .domains
                        .get(&key.domain)
                        .is_some_and(|domain| ctx.host().online(domain))
            });
            let removed: Vec<_> = workers
                .iter()
                .filter(|(key, w)| {
                    !remotes.contains_key(*key)
                        || effective.remote_contract(key) != Some(&w.interface)
                        || effective.domains.get(&key.domain) != Some(&w.binding.domain)
                        || !w.binding.current()
                        || used.get(*key) != Some(&w.binding.interest_period)
                        || w.interface
                            .security
                            .as_ref()
                            .and_then(|n| effective.security_profiles.get(n))
                            != w.binding.profile.as_ref()
                        || w.join.is_finished()
                })
                .map(|(key, _)| key.clone())
                .collect();
            for key in removed {
                if let Some(worker) = workers.remove(&key) {
                    let _ = worker.stop.send(true);
                    let _ = worker.join.await;
                }
            }
            for (key, remote) in remotes {
                if let Some(worker) = workers.get(&key) {
                    worker.route.send_if_modified(|current| {
                        if *current == remote {
                            false
                        } else {
                            *current = remote;
                            true
                        }
                    });
                    continue;
                }
                let Some(domain) = effective.domains.get(&key.domain).cloned() else {
                    continue;
                };
                let Some(network) = ctx.host().handle(&domain) else {
                    continue;
                };
                let profile = remote
                    .interface
                    .security
                    .as_ref()
                    .and_then(|n| effective.security_profiles.get(n))
                    .cloned();
                let secure = remote
                    .interface
                    .methods
                    .iter()
                    .map(|member| &member.transport)
                    .chain(
                        remote
                            .interface
                            .events
                            .iter()
                            .map(|member| &member.transport),
                    )
                    .any(|transport| matches!(transport, Transport::Tls | Transport::Dtls));
                let security = if secure {
                    let Some(profile) = profile.as_ref() else {
                        static REMOTE_SEC_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = REMOTE_SEC_RATE.check() {
                            log::warn!(
                                target: "runtime.remote",
                                "event=remote_security_unavailable domain={} svc=0x{:04x} inst=0x{:04x} major={} reason=profile_missing{}",
                                key.domain,
                                key.service_id,
                                key.instance_id,
                                key.major,
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        continue;
                    };
                    match ctx.endpoints().security_profile(profile) {
                        Ok(context) => Some(context),
                        Err(error) => {
                            static REMOTE_SEC_ERR_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::protocol();
                            if let Some(suppressed) = REMOTE_SEC_ERR_RATE.check() {
                                log::warn!(
                                    target: "runtime.remote",
                                    "event=remote_security_unavailable domain={} svc=0x{:04x} inst=0x{:04x} major={} profile={} reason={:?}{}",
                                    key.domain,
                                    key.service_id,
                                    key.instance_id,
                                    key.major,
                                    profile.name,
                                    error.kind(),
                                    someipx_observability::Suppressed(suppressed)
                                );
                            }
                            continue;
                        }
                    }
                } else {
                    None
                };
                let interface = effective
                    .remote_contract(&key)
                    .cloned()
                    .unwrap_or_else(|| remote.interface.clone());
                let interest_period = used[&key];
                let binding = Rc::new(Binding {
                    domain,
                    network,
                    interest_period,
                    profile,
                    security,
                });
                let (route, route_changes) = watch::channel(remote);
                let (stop, receiver) = watch::channel(false);
                let join = tokio::task::spawn_local(service_worker(
                    ctx.clone(),
                    interface.clone(),
                    route_changes,
                    binding.clone(),
                    receiver,
                ));
                workers.insert(
                    key,
                    Worker {
                        interface,
                        route,
                        binding,
                        stop,
                        join,
                    },
                );
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = config_changes.changed() => {},
                _ = control_changes.changed() => {},
                _ = host_changes.changed() => {},
                _ = binding_changes.changed() => {},
                _ = pause_changes.changed() => {},
                _ = routes_changes.changed() => {},
                _ = fallback.tick() => {},
            }
        }
        for worker in workers.values() {
            let _ = worker.stop.send(true);
        }
        for (_, worker) in workers {
            let _ = worker.join.await;
        }
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn remote_proxy_backs_off_on_method_conflict_and_stops_promptly() {
        let doc = someipx_config::ConfigDocument::parse(
            "remote.toml",
            "schema_version = 1\n[[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = 'local'\nservice_id = 0x5555\ninstance_id = 1\nmajor = 1\nminor = 0\naddress = '127.0.0.1'\ntcp_port = 31000\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n",
        )
        .unwrap();
        let service = ServiceKey {
            domain: "local".into(),
            service_id: 0x5555,
            instance_id: 1,
            major: 1,
        };
        let runtime = Arc::new(someipx_runtime::Runtime::new(1));
        let (tx, _rx) = runtime_channel(8);
        let consumer = runtime
            .attach_configured("consumer".into(), tx, &doc)
            .unwrap();
        runtime.handle(
            &consumer,
            Request {
                id: 1,
                session: Some(*consumer),
                command: Command::Use {
                    service: service.clone(),
                },
            },
        );
        let ctx = crate::context::WorkerContext::for_test(Arc::clone(&runtime));
        let interest_period = runtime.used_service_period(&service).unwrap();
        let route = Route::from_config(&doc.remote_services[0]).unwrap();
        let binding = Rc::new(Binding {
            domain: doc.domains[0].clone(),
            network: ctx
                .host()
                .handle(&doc.domains[0])
                .unwrap_or_else(crate::host::NetworkGeneration::inactive),
            interest_period,
            profile: None,
            security: None,
        });
        let (tx, _owner_rx) = runtime_channel(8);
        let owner = runtime.attach("owner".into(), tx).unwrap();
        runtime.handle(
            &owner,
            Request {
                id: 1,
                session: Some(*owner),
                command: Command::RegisterMethod {
                    service: service.clone(),
                    method: 1,
                },
            },
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&rt, async {
            let (_route_tx, route_rx) = watch::channel(route.clone());
            let (stop_tx, stop_rx) = watch::channel(false);
            let started = std::time::Instant::now();
            let join = tokio::task::spawn_local(service_worker(
                ctx.clone(),
                doc.remote_services[0].contract.clone(),
                route_rx,
                binding.clone(),
                stop_rx,
            ));
            // Give the worker time to fail RegisterMethod and release its proxy session.
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            assert!(
                !join.is_finished(),
                "conflicting remote proxy must back off instead of spinning"
            );
            assert!(
                !runtime
                    .offered_services()
                    .iter()
                    .any(|(s, _)| s == &service),
                "conflicting remote proxy must not offer service"
            );
            // Stop signal cancels backoff immediately rather than waiting the full 500ms.
            stop_tx.send(true).unwrap();
            join.await.unwrap();
            assert!(started.elapsed() < REMOTE_REGISTER_RETRY_BACKOFF);
        });
    }
}

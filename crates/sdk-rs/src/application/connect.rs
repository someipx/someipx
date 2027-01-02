//! Application connection, interface parsing, dispatcher startup, and shutdown.
use super::super::{Client, Command, Error, ErrorCode, Event};
use super::{
    Application, Book, Config, ControlState, ControlTransition, Inner, SdkPools, ServiceId, direct,
    e2e, err, flush_file, local_cause,
};
use parking_lot::{Condvar, Mutex, RwLock};
use someipx_config::{ConfigDocument, ServiceContract};
use someipx_observability as app_log;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::Duration,
};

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

    pub(super) fn interfaces(
        name: &str,
        config: &str,
    ) -> Result<(HashMap<ServiceId, ServiceContract>, HashSet<ServiceId>), Error> {
        let doc = ConfigDocument::parse(name, config)
            .map_err(|e| Error::new(ErrorCode::InvalidConfig, e.to_string()))?;
        let mut interfaces = HashMap::new();
        let mut remote_services = HashSet::new();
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
        remote_services: HashSet<ServiceId>,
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

    pub(super) fn attach_client_loop(inner: &Arc<Inner>, client: Arc<Client>) -> Result<(), Error> {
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
}

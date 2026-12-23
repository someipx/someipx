//! Fixed reactor workers. Domain-local actors never migrate between reactors.
use parking_lot::Mutex;
use someipx_runtime::{Runtime, health::TaskState, limits::*};
use std::{
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
thread_local! { static CONNECTIONS: std::cell::RefCell<someipx_runtime::connections::Monitor> = std::cell::RefCell::new(someipx_runtime::connections::Monitor::default()); }
pub fn connection_monitor() -> someipx_runtime::connections::Monitor {
    CONNECTIONS.with(|monitor| monitor.borrow().clone())
}
pub fn connection(
    identity: someipx_runtime::connections::Identity,
) -> someipx_runtime::connections::Connection {
    connection_monitor().register(identity)
}
fn set_connections(state: &SharedState) {
    CONNECTIONS.with(|monitor| *monitor.borrow_mut() = state.borrow().connections());
}
pub fn transport(t: &someipx_config::Transport) -> &'static str {
    match t {
        someipx_config::Transport::Udp => "udp",
        someipx_config::Transport::Tcp => "tcp",
        someipx_config::Transport::Tls => "tls",
        someipx_config::Transport::Dtls => "dtls",
    }
}
#[derive(Default)]
#[repr(align(128))]
struct Counters {
    calls: AtomicU64,
    contended: AtomicU64,
    wait_ns: AtomicU64,
    hold_ns: AtomicU64,
}
struct Metrics {
    slots: [Counters; MAX_REACTORS + 1],
}
impl Default for Metrics {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| Counters::default()),
        }
    }
}
#[derive(Clone)]
pub struct SharedState {
    inner: Arc<parking_lot::Mutex<Runtime>>,
    metrics: Arc<Metrics>,
}
pub struct StateGuard<'a> {
    guard: parking_lot::MutexGuard<'a, Runtime>,
    metrics: &'a Counters,
    acquired: Option<Instant>,
}
impl Deref for StateGuard<'_> {
    type Target = Runtime;
    fn deref(&self) -> &Runtime {
        &self.guard
    }
}
impl DerefMut for StateGuard<'_> {
    fn deref_mut(&mut self) -> &mut Runtime {
        &mut self.guard
    }
}
impl Drop for StateGuard<'_> {
    fn drop(&mut self) {
        if let Some(acquired) = self.acquired {
            self.metrics.hold_ns.fetch_add(
                (acquired.elapsed().as_nanos().min(u64::MAX as u128) as u64).saturating_mul(64),
                Ordering::Relaxed,
            );
        }
    }
}
impl SharedState {
    pub fn new(runtime: Runtime) -> Self {
        CONNECTIONS.with(|monitor| *monitor.borrow_mut() = runtime.connections());
        Self {
            inner: Arc::new(parking_lot::Mutex::new(runtime)),
            metrics: Arc::new(Metrics::default()),
        }
    }
    pub fn borrow(&self) -> StateGuard<'_> {
        let metrics =
            &self.metrics.slots[WORKER_INDEX.with(std::cell::Cell::get).min(MAX_REACTORS)];
        let calls = metrics.calls.fetch_add(1, Ordering::Relaxed);
        let guard = match self.inner.try_lock() {
            Some(guard) => guard,
            None => {
                let started = Instant::now();
                metrics.contended.fetch_add(1, Ordering::Relaxed);
                let guard = self.inner.lock();
                metrics.wait_ns.fetch_add(
                    started.elapsed().as_nanos().min(u64::MAX as u128) as u64,
                    Ordering::Relaxed,
                );
                guard
            }
        };
        StateGuard {
            guard,
            metrics,
            acquired: (calls & 63 == 0).then(Instant::now),
        }
    }
    pub fn borrow_mut(&self) -> StateGuard<'_> {
        self.borrow()
    }
    pub fn metrics(&self) -> serde_json::Value {
        let (mut calls, mut contended, mut wait, mut hold) = (0u64, 0u64, 0u64, 0u64);
        for slot in &self.metrics.slots {
            calls = calls.saturating_add(slot.calls.load(Ordering::Relaxed));
            contended = contended.saturating_add(slot.contended.load(Ordering::Relaxed));
            wait = wait.saturating_add(slot.wait_ns.load(Ordering::Relaxed));
            hold = hold.saturating_add(slot.hold_ns.load(Ordering::Relaxed));
        }
        serde_json::json!({
            "lock_calls": calls,
            "lock_contended": contended,
            "lock_wait_ns": wait,
            "lock_hold_ns": hold,
        })
    }
}
#[cfg(unix)]
static IPC_CONN_REJECTIONS: someipx_observability::resource::RejectionTracker =
    someipx_observability::resource::RejectionTracker::new();
#[cfg(unix)]
pub(crate) struct Admission {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
#[cfg(unix)]
impl Admission {
    pub(crate) fn new(permit: tokio::sync::OwnedSemaphorePermit) -> Self {
        Self {
            permit: Some(permit),
        }
    }
}
#[cfg(unix)]
impl Drop for Admission {
    fn drop(&mut self) {
        // Release the permit before reporting recovery so observers see freed capacity.
        drop(self.permit.take());
        if IPC_CONN_REJECTIONS.has_active() {
            IPC_CONN_REJECTIONS.record_recovered(
                someipx_observability::resource::ResourceKind::DaemonIpcConnections,
                someipx_observability::resource::ResourceReason::ItemsExhausted,
            );
        }
    }
}
#[cfg(unix)]
enum Incoming {
    Raw(std::os::unix::net::UnixStream, Admission),
    Prepared(Box<crate::ipc_session::PreparedSession>),
}
#[cfg(unix)]
pub struct WorkerPool {
    boot: u64,
    senders: Vec<tokio::sync::mpsc::Sender<Incoming>>,
    joins: Vec<std::thread::JoinHandle<()>>,
    next: usize,
    admitted: Arc<tokio::sync::Semaphore>,
}
/// Drives a `!Send` future on a thread-owned `current_thread` Tokio runtime
/// via `Runtime::spawn` instead of `LocalSet::block_on`.
///
/// `LocalSet::block_on` registers `current_thread`'s `block_on` waker
/// (`Handle::wake_by_ref`), which unconditionally writes to the reactor's
/// `eventfd` on every I/O or timer wakeup — even on the same thread — causing
/// two redundant `write(eventfd)` calls and a spurious `epoll_pwait` per
/// request. Running `LocalSet::run_until` inside a spawned task uses
/// `Handle::schedule`, which enqueues directly on the local core with zero
/// `eventfd` traffic when woken from the same thread.
#[cfg(unix)]
struct CurrentThreadLocal<F> {
    owner: std::thread::ThreadId,
    future: F,
}
// SAFETY: Only constructed inside a worker thread that exclusively owns a
// `current_thread` Tokio runtime whose `Handle` is never shared off-thread.
// The runtime polls and drops this future strictly on `owner`, enforced at
// runtime in both `poll` and `Drop`.
#[cfg(unix)]
unsafe impl<F> Send for CurrentThreadLocal<F> {}
#[cfg(unix)]
impl<F: std::future::Future> std::future::Future for CurrentThreadLocal<F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        assert_eq!(
            std::thread::current().id(),
            self.owner,
            "current_thread local task polled off its owner thread"
        );
        // SAFETY: structural pin projection; `future` is never moved out.
        let future = unsafe { self.map_unchecked_mut(|this| &mut this.future) };
        future.poll(cx)
    }
}
#[cfg(unix)]
impl<F> Drop for CurrentThreadLocal<F> {
    fn drop(&mut self) {
        assert_eq!(
            std::thread::current().id(),
            self.owner,
            "current_thread local task dropped off its owner thread"
        );
    }
}

#[cfg(unix)]
impl WorkerPool {
    pub fn start(
        count: usize,
        state: SharedState,
        configuration: crate::Configuration,
        admin_policy: crate::ipc_session::AdminPolicy,
        allow_unconfigured: bool,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<Self> {
        if !(1..=MAX_REACTORS).contains(&count) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid reactor count",
            ));
        }
        let boot = {
            let mut runtime = state.borrow_mut();
            let boot = runtime.boot();
            for index in 0..count {
                runtime.expect_task(index, "reactor", true);
                for name in [
                    "interfaces",
                    "network",
                    "secure_network",
                    "discovery",
                    "remote",
                ] {
                    runtime.expect_task(index, name, false);
                }
            }
            runtime.expect_task(0, "interface_monitor", false);
            boot
        };
        let mut senders = Vec::new();
        let mut joins = Vec::new();
        for index in 0..count {
            let (sender, inbox) = tokio::sync::mpsc::channel::<Incoming>(WORKER_INBOX_ITEMS);
            let state = state.clone();
            let configuration = configuration.clone();
            let admin_policy = admin_policy.clone();
            let stop = stop.clone();
            let reactor = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .max_blocking_threads(1)
                .build()?;
            let thread_name = format!("someipx-io-{index}");
            let name_for_hook = thread_name.clone();
            let join = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || {
                    someipx_runtime::invoke_thread_start_hook(
                        someipx_runtime::DaemonThreadRole::Reactor,
                        index,
                        &name_for_hook,
                    );
                    let _guard = CriticalThread::new(state.clone(), index, "reactor");
                    let owner = std::thread::current().id();
                    let task = reactor.spawn(CurrentThreadLocal {
                        owner,
                        future: async move {
                            let local = tokio::task::LocalSet::new();
                            local
                                .run_until(run_worker(
                                    index,
                                    count,
                                    state,
                                    configuration,
                                    admin_policy,
                                    allow_unconfigured,
                                    stop,
                                    inbox,
                                ))
                                .await;
                        },
                    });
                    if let Err(err) = reactor.block_on(task)
                        && err.is_panic()
                    {
                        std::panic::resume_unwind(err.into_panic());
                    }
                })?;
            senders.push(sender);
            joins.push(join);
        }
        let admitted = Arc::new(tokio::sync::Semaphore::new(MAX_IPC_CONNECTIONS));
        *routers().lock() = Some(Routers {
            senders: senders.clone(),
        });
        publish_runtime_diagnostics(&state, count);
        Ok(Self {
            boot,
            senders,
            joins,
            next: 0,
            admitted,
        })
    }
    /// Return the stream to the listener when regular admission is full, so a
    /// one-shot status query can still use the reserved read-only slots.
    pub fn dispatch(
        &mut self,
        stream: std::os::unix::net::UnixStream,
    ) -> Result<(), std::os::unix::net::UnixStream> {
        let Ok(permit) = self.admitted.clone().try_acquire_owned() else {
            let used = MAX_IPC_CONNECTIONS.saturating_sub(self.admitted.available_permits()) as u64;
            IPC_CONN_REJECTIONS.record_rejection(
                someipx_observability::resource::ResourceKind::DaemonIpcConnections,
                someipx_observability::resource::ResourceReason::ItemsExhausted,
                format_args!(
                    "boot={} stage=accept used={used} limit={MAX_IPC_CONNECTIONS} requested=1",
                    self.boot
                ),
            );
            return Err(stream);
        };
        let incoming = Incoming::Raw(stream, Admission::new(permit));
        let index = self.next;
        self.next = (index + 1) % self.senders.len();
        self.senders[index]
            .try_send(incoming)
            .map_err(|e| match e.into_inner() {
                Incoming::Raw(stream, _) => stream,
                Incoming::Prepared(_) => unreachable!(),
            })
    }
    pub fn join(self) -> std::io::Result<()> {
        // Release routing senders as well as listener admission during teardown.
        *routers().lock() = None;
        let mut failed = false;
        for (index, join) in self.joins.into_iter().enumerate() {
            if join.join().is_err() {
                log::error!("reactor thread panicked worker={index}");
                failed = true;
            }
        }
        if failed {
            Err(std::io::Error::other("reactor thread failed"))
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
pub(crate) fn publish_config_diagnostics(state: &SharedState, store: &someipx_config::ConfigStore) {
    let effective = store.effective();
    let value = serde_json::json!({
        "configuration_revision": effective.revision,
        "domains": effective.domains.values().collect::<Vec<_>>(),
        "services": effective.services.values().collect::<Vec<_>>(),
        "remote_services": effective.remote_services.values().collect::<Vec<_>>(),
        "configuration_sources": effective.sources,
        "security_profiles": effective.security_profiles.keys().collect::<Vec<_>>(),
    });
    state.borrow_mut().update_diagnostics(value);
}

#[cfg(unix)]
pub(crate) fn publish_runtime_diagnostics(state: &SharedState, workers: usize) {
    let value = serde_json::json!({
        "platform": format!("{:?}", someipx_platform::current()),
        "protocol_baseline": "AUTOSAR R24-11",
        "interface_monitor": crate::host::monitor_name(),
        "execution_workers": workers,
        "runtime_lock": state.metrics(),
        "reactor_work": reports().lock().clone(),
    });
    state.borrow_mut().update_diagnostics(value);
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_worker(
    index: usize,
    count: usize,
    state: SharedState,
    configuration: crate::Configuration,
    admin_policy: crate::ipc_session::AdminPolicy,
    allow_unconfigured: bool,
    mut stop: tokio::sync::watch::Receiver<bool>,
    mut inbox: tokio::sync::mpsc::Receiver<Incoming>,
) {
    WORKER_INDEX.with(|worker| worker.set(index));
    set_connections(&state);
    let mut updates = configuration.subscribe();
    let configs = std::rc::Rc::new(std::cell::RefCell::new(
        updates.borrow().partition(index, count),
    ));
    let routes = std::rc::Rc::new(std::cell::RefCell::new(std::collections::BTreeMap::new()));
    let (config_changes, _) = tokio::sync::watch::channel(0u64);
    let (routes_changes, _) = tokio::sync::watch::channel(0u64);
    let mut workers = vec![
        (
            "interfaces",
            crate::host::start(
                state.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
        (
            "network",
            crate::network::start(
                state.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
        (
            "secure_network",
            crate::secure_network::start(
                state.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
        (
            "discovery",
            crate::discovery::start(
                state.clone(),
                configs.clone(),
                routes.clone(),
                routes_changes.clone(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
        (
            "remote",
            crate::remote::start(
                state.clone(),
                configs.clone(),
                routes,
                routes_changes.subscribe(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
    ];
    if index == 0 {
        workers.push((
            "interface_monitor",
            crate::host::monitor(configuration.clone(), stop.clone()),
        ));
    }
    for (name, _) in &workers {
        state
            .borrow_mut()
            .task_state(index, name, TaskState::Running);
    }
    state
        .borrow_mut()
        .task_state(index, "reactor", TaskState::Running);
    log::info!(
        "reactor started worker={index} critical_tasks={}",
        workers.len()
    );
    let mut sessions = tokio::task::JoinSet::new();
    let tick_period = if index == 0 {
        RUNTIME_TICK
    } else {
        std::time::Duration::from_millis(250)
    };
    let mut timer = tokio::time::interval(tick_period);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_diagnostics = Instant::now();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            update = updates.changed() => {
                if update.is_err() { break; }
                *configs.borrow_mut() = updates.borrow_and_update().partition(index, count);
                config_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
            },
            Some(incoming) = inbox.recv() => {
                let state = state.clone();
                let configuration = configuration.clone();
                let admin_policy = admin_policy.clone();
                let stop = stop.clone();
                sessions.spawn_local(async move {
                    match incoming {
                        Incoming::Raw(stream, permit) => {
                            if let Ok(stream) = tokio::net::UnixStream::from_std(stream) {
                                crate::ipc_session::run(stream,permit,state,configuration,admin_policy,allow_unconfigured,stop).await;
                            }
                        }
                        Incoming::Prepared(prepared) => {
                            crate::ipc_session::run_prepared(*prepared,state,configuration,allow_unconfigured,stop).await;
                        }
                    }
                });
            },
            result = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = result {
                    log::warn!("IPC session task failed worker={index} cancelled={}", error.is_cancelled());
                }
            },
            scheduled = timer.tick() => {
                {
                    let mut runtime = state.borrow_mut();
                    runtime.task_state(index, "reactor", TaskState::Running);
                    if index == 0 {
                        runtime.observe_scheduler_lag(tokio::time::Instant::now().saturating_duration_since(scheduled));
                        runtime.expire();
                    }
                }
                let mut position = 0;
                while position < workers.len() {
                    if workers[position].1.is_finished() {
                        let (name, task) = workers.swap_remove(position);
                        observe_task(&state, index, name, task.await, false);
                    } else { position += 1; }
                }
                if last_diagnostics.elapsed() >= DIAGNOSTIC_INTERVAL {
                    report_worker(index);
                    if index == 0 { publish_runtime_diagnostics(&state, count); }
                    last_diagnostics = Instant::now();
                }
            }
        }
    }
    let deadline = tokio::time::Instant::now() + SHUTDOWN_TIMEOUT;
    for (name, task) in workers {
        finish_task(&state, index, name, task, deadline).await;
    }
    if tokio::time::timeout_at(deadline, async {
        while let Some(result) = sessions.join_next().await {
            if result.is_err() {
                log::warn!("IPC task failed during shutdown worker={index}");
            }
        }
    })
    .await
    .is_err()
    {
        log::warn!(
            "IPC drain deadline exceeded worker={index} remaining={}",
            sessions.len()
        );
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
    }
    state
        .borrow_mut()
        .task_state(index, "reactor", TaskState::Stopped);
    log::info!("reactor stopped worker={index}");
}

thread_local! {
    static LOGICAL_SESSIONS:std::cell::Cell<u64>=const { std::cell::Cell::new(0) };
    static WORK: std::cell::RefCell<std::collections::BTreeMap<String, (u64,u64)>> = const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
}
fn reports() -> &'static Mutex<std::collections::BTreeMap<usize, serde_json::Value>> {
    static REPORTS: std::sync::OnceLock<
        Mutex<std::collections::BTreeMap<usize, serde_json::Value>>,
    > = std::sync::OnceLock::new();
    REPORTS.get_or_init(Default::default)
}
/// Counts actual decoded network work on the reactor executing it, not scheduler submissions.
pub fn record_network(domain: &str, payload_bytes: usize) {
    WORK.with(|work| {
        let mut work = work.borrow_mut();
        if let Some(entry) = work.get_mut(domain) {
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(payload_bytes as u64);
        } else {
            work.insert(domain.into(), (1, payload_bytes as u64));
        }
    });
}
pub fn record_session() {
    LOGICAL_SESSIONS.with(|count| count.set(count.get().saturating_add(1)));
}
fn report_worker(index: usize) {
    let domains = WORK.with(|work| {
        work.borrow()
            .iter()
            .map(|(domain, (messages, bytes))| {
                (
                    domain.clone(),
                    serde_json::json!({"decoded_messages":messages,"payload_bytes":bytes}),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    });
    reports().lock().insert(
        index,
        serde_json::json!({"thread":format!("{:?}",std::thread::current().id()),"domains":domains,"logical_sessions_started":LOGICAL_SESSIONS.with(std::cell::Cell::get),"thread_cpu_ns":someipx_platform::thread_cpu_time().ok().map(|time|time.as_nanos() as u64)}),
    );
}

#[cfg(unix)]
struct Routers {
    senders: Vec<tokio::sync::mpsc::Sender<Incoming>>,
}
#[cfg(unix)]
fn routers() -> &'static Mutex<Option<Routers>> {
    static ROUTERS: std::sync::OnceLock<Mutex<Option<Routers>>> = std::sync::OnceLock::new();
    ROUTERS.get_or_init(Default::default)
}
thread_local! { static WORKER_INDEX:std::cell::Cell<usize>=const { std::cell::Cell::new(MAX_REACTORS) }; }
pub fn current_worker() -> usize {
    WORKER_INDEX.with(std::cell::Cell::get)
}
#[cfg(unix)]
pub fn session_worker(domain: Option<&str>) -> usize {
    let workers = routers()
        .lock()
        .as_ref()
        .map_or(1, |pool| pool.senders.len());
    domain.map_or(0, |name| someipx_config::domain_worker(name, workers))
}
#[cfg(unix)]
pub fn handoff(
    prepared: crate::ipc_session::PreparedSession,
    target: usize,
) -> Result<(), Box<crate::ipc_session::PreparedSession>> {
    let pool = routers().lock();
    let Some(pool) = pool.as_ref() else {
        return Err(Box::new(prepared));
    };
    let incoming = Incoming::Prepared(Box::new(prepared));
    match pool.senders[target].try_send(incoming) {
        Ok(()) => Ok(()),
        Err(error) => match error.into_inner() {
            Incoming::Prepared(prepared) => Err(prepared),
            Incoming::Raw(..) => unreachable!(),
        },
    }
}

fn observe_task(
    state: &SharedState,
    worker: usize,
    name: &'static str,
    result: Result<(), tokio::task::JoinError>,
    stopping: bool,
) -> TaskState {
    let mut runtime = state.borrow_mut();
    // A child may consume shutdown before its supervisor's select branch.
    // Classify the exit atomically with the authoritative global stop state.
    let stopping = stopping || runtime.is_stopping();
    let healthy_exit = stopping && result.is_ok();
    let exit_state = if healthy_exit {
        TaskState::Stopped
    } else {
        TaskState::Failed
    };
    runtime.task_state(worker, name, exit_state);
    drop(runtime);
    if !healthy_exit {
        log::error!(
            "critical task exited worker={worker} component={name} stopping={stopping} outcome={}",
            match result {
                Ok(()) => "unexpected_return",
                Err(ref e) if e.is_cancelled() => "cancelled",
                Err(_) => "panic",
            }
        );
    }
    exit_state
}
async fn finish_task(
    state: &SharedState,
    worker: usize,
    name: &'static str,
    mut task: tokio::task::JoinHandle<()>,
    deadline: tokio::time::Instant,
) {
    match tokio::time::timeout_at(deadline, &mut task).await {
        Ok(result) => {
            observe_task(state, worker, name, result, true);
        }
        Err(_) => {
            state
                .borrow_mut()
                .task_state(worker, name, TaskState::Failed);
            log::error!("critical task drain deadline exceeded worker={worker} component={name}");
            task.abort();
            let _ = task.await;
        }
    }
}

/// Reports thread panics without logging panic payloads or configuration contents.
pub(crate) struct CriticalThread {
    state: SharedState,
    worker: usize,
    component: &'static str,
}
impl CriticalThread {
    pub(crate) fn new(state: SharedState, worker: usize, component: &'static str) -> Self {
        state
            .borrow_mut()
            .task_state(worker, component, TaskState::Running);
        Self {
            state,
            worker,
            component,
        }
    }
}
impl Drop for CriticalThread {
    fn drop(&mut self) {
        let failed = std::thread::panicking();
        self.state.borrow_mut().task_state(
            self.worker,
            self.component,
            if failed {
                TaskState::Failed
            } else {
                TaskState::Stopped
            },
        );
        if failed {
            log::error!(
                "critical thread panicked worker={} component={}",
                self.worker,
                self.component
            );
        }
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use someipx_ipc::{Command, Reply, Request, ServerMessage};
    fn status(state: &SharedState) -> serde_json::Value {
        let (tx, mut rx) = someipx_runtime::runtime_channel(8);
        let mut runtime = state.borrow_mut();
        let app = runtime.attach("health-observer".into(), tx).unwrap();
        runtime.handle(
            app.id,
            Request {
                id: 1,
                session: Some(app),
                command: Command::Snapshot,
            },
        );
        let ServerMessage::Result {
            result: Ok(Reply::Snapshot { value }),
            ..
        } = rx.try_recv().unwrap()
        else {
            panic!("snapshot")
        };
        runtime.disconnect(app.id);
        value
    }
    #[tokio::test(flavor = "current_thread")]
    async fn critical_task_panic_and_unexpected_return_clear_readiness() {
        let state = SharedState::new(Runtime::new(1));
        state.borrow_mut().expect_task(0, "network", false);
        state
            .borrow_mut()
            .task_state(0, "network", TaskState::Running);
        assert_eq!(status(&state)["core_ready"], true);
        let task = tokio::spawn(async { panic!("injected task failure") });
        observe_task(&state, 0, "network", task.await, false);
        assert_eq!(status(&state)["alive"], true);
        assert_eq!(status(&state)["core_ready"], false);
        state.borrow_mut().expect_task(0, "network", false);
        observe_task(&state, 0, "network", Ok(()), false);
        assert_eq!(status(&state)["health"]["tasks"][0]["state"], "failed");
    }
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_aborts_and_awaits_stuck_task_at_common_deadline() {
        let state = SharedState::new(Runtime::new(1));
        state.borrow_mut().expect_task(0, "network", false);
        let (dropped, observed) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _dropped = dropped;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        finish_task(&state, 0, "network", task, tokio::time::Instant::now()).await;
        assert!(observed.await.is_err());
        assert_eq!(status(&state)["health"]["tasks"][0]["state"], "failed");
    }
    #[tokio::test(flavor = "current_thread")]
    async fn child_shutdown_before_supervisor_branch_is_a_normal_exit() {
        let state = SharedState::new(Runtime::new(1));
        state.borrow_mut().expect_task(0, "network", false);
        state.borrow_mut().shutdown();
        assert_eq!(
            observe_task(&state, 0, "network", Ok(()), false),
            TaskState::Stopped
        );
        assert!(state.borrow().is_stopping());
    }
}

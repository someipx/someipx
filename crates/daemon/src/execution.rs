//! Fixed reactor workers. Domain-local actors never migrate between reactors.
#[cfg(unix)]
use crate::context::{DaemonContext, WorkerContext};
use someipx_runtime::{Runtime, health::TaskState, limits::*};
#[cfg(unix)]
use std::{sync::Arc, time::Instant};

pub fn transport(t: &someipx_config::Transport) -> &'static str {
    match t {
        someipx_config::Transport::Udp => "udp",
        someipx_config::Transport::Tcp => "tcp",
        someipx_config::Transport::Tls => "tls",
        someipx_config::Transport::Dtls => "dtls",
    }
}

#[cfg(unix)]
pub(crate) struct Admission {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    daemon: Arc<DaemonContext>,
}
#[cfg(unix)]
impl Admission {
    pub(crate) fn new(
        permit: tokio::sync::OwnedSemaphorePermit,
        daemon: Arc<DaemonContext>,
    ) -> Self {
        Self {
            permit: Some(permit),
            daemon,
        }
    }
}
#[cfg(unix)]
impl Drop for Admission {
    fn drop(&mut self) {
        // Release the permit before reporting recovery so observers see freed capacity.
        drop(self.permit.take());
        let rejections = self.daemon.ipc_conn_rejections();
        if rejections.has_active() {
            rejections.record_recovery(
                someipx_observability::resource::ResourceReason::ItemsExhausted,
                someipx_observability::resource::RESOURCE_TARGET,
                format_args!(""),
            );
        }
    }
}

#[cfg(unix)]
pub(crate) enum Incoming {
    Raw(std::os::unix::net::UnixStream, Admission),
    Prepared(Box<crate::ipc_session::PreparedSession>),
    UdpReceiver(Box<crate::outbound::UdpReceiverTask>),
}

#[cfg(unix)]
pub struct WorkerPool {
    boot: u64,
    daemon: Arc<DaemonContext>,
    senders: Vec<tokio::sync::mpsc::Sender<Incoming>>,
    joins: Vec<std::thread::JoinHandle<()>>,
    next: usize,
    max_ipc_connections: usize,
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
fn worker_reactor() -> std::io::Result<tokio::runtime::Runtime> {
    // The outer runtime schedules a LocalSet as one task. A single
    // poll already runs a batch of local tasks. Check socket readiness
    // every few batches so busy UDP readers cannot postpone IPC writable
    // notifications without adding an epoll_pwait on every single tick.
    tokio::runtime::Builder::new_current_thread()
        .event_interval(4)
        .enable_all()
        .max_blocking_threads(1)
        .build()
}

#[cfg(unix)]
impl WorkerPool {
    pub fn start(
        daemon: Arc<DaemonContext>,
        configuration: crate::Configuration,
        admin_policy: crate::ipc_session::AdminPolicy,
        allow_unconfigured: bool,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<Self> {
        // Each reactor owns exactly one domain shard. Runtime construction
        // already validates the count; never configure the two independently.
        let count = daemon.runtime().shard_count();
        let boot = {
            let runtime = daemon.runtime();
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
            let daemon = Arc::clone(&daemon);
            let configuration = configuration.clone();
            let admin_policy = admin_policy.clone();
            let stop = stop.clone();
            let reactor = worker_reactor()?;
            let thread_name = format!("someipx-io-{index}");
            let name_for_hook = thread_name.clone();
            let (bound, ready) = std::sync::mpsc::sync_channel(1);
            let join = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || {
                    someipx_runtime::invoke_thread_start_hook(
                        someipx_runtime::DaemonThreadRole::Reactor,
                        index,
                        &name_for_hook,
                    );
                    let _guard =
                        CriticalThread::new(Arc::clone(daemon.runtime()), index, "reactor");
                    let owner = std::thread::current().id();
                    let task = reactor.spawn(CurrentThreadLocal {
                        owner,
                        future: async move {
                            let local = tokio::task::LocalSet::new();
                            let mut driver = daemon.runtime().bind_shard(index);
                            if bound.send(()).is_err() {
                                return;
                            }
                            let worker = run_worker(
                                index,
                                count,
                                daemon,
                                configuration,
                                admin_policy,
                                allow_unconfigured,
                                stop,
                                inbox,
                            );
                            local
                                .run_until(async move {
                                    tokio::pin!(worker);
                                    loop {
                                        tokio::select! {
                                            _ = &mut worker => break,
                                            _ = driver.step() => {}
                                        }
                                    }
                                })
                                .await;
                        },
                    });
                    if let Err(err) = reactor.block_on(task)
                        && err.is_panic()
                    {
                        std::panic::resume_unwind(err.into_panic());
                    }
                })?;
            ready
                .recv()
                .map_err(|_| std::io::Error::other("reactor failed before binding"))?;
            senders.push(sender);
            joins.push(join);
        }
        let max_ipc_connections = daemon.runtime().max_sessions().saturating_mul(2);
        let admitted = Arc::new(tokio::sync::Semaphore::new(max_ipc_connections));
        daemon.set_routers(Some(senders.clone()));
        publish_runtime_diagnostics(&daemon, count);
        Ok(Self {
            boot,
            daemon,
            senders,
            joins,
            next: 0,
            max_ipc_connections,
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
            let used = self
                .max_ipc_connections
                .saturating_sub(self.admitted.available_permits()) as u64;
            self.daemon.ipc_conn_rejections().record_rejection(
                someipx_observability::resource::ResourceReason::ItemsExhausted,
                someipx_observability::resource::RESOURCE_TARGET,
                format_args!(
                    "boot={} stage=accept used={used} limit={} requested=1",
                    self.boot, self.max_ipc_connections
                ),
            );
            return Err(stream);
        };
        let incoming = Incoming::Raw(stream, Admission::new(permit, Arc::clone(&self.daemon)));
        let index = self.next;
        self.next = (index + 1) % self.senders.len();
        self.senders[index].try_send(incoming).map_err(|e| {
            static INBOX_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            let reason = match &e {
                tokio::sync::mpsc::error::TrySendError::Full(_) => "inbox_full",
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "worker_closed",
            };
            if let Some(suppressed) = INBOX_RATE.check() {
                log::warn!(
                    target: "runtime.lifecycle",
                    "event=worker_dispatch_failed worker={index} reason={reason}{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
            match e.into_inner() {
                Incoming::Raw(stream, _) => stream,
                Incoming::Prepared(_) | Incoming::UdpReceiver(_) => unreachable!(),
            }
        })
    }

    pub fn join(self) -> std::io::Result<()> {
        // Release routing senders as well as listener admission during teardown.
        self.daemon.set_routers(None);
        let mut failed = false;
        for (index, join) in self.joins.into_iter().enumerate() {
            if join.join().is_err() {
                log::error!(target: "runtime.lifecycle", "reactor thread panicked worker={index}");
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
pub(crate) fn publish_config_diagnostics(runtime: &Runtime, store: &someipx_config::ConfigStore) {
    let effective = store.effective();
    if let Err(error) = runtime.sync_effective_event_groups(effective) {
        log::warn!(
            target: "runtime.config",
            "event=effective_event_groups_budget_rejected revision={} error={}",
            effective.revision,
            error.message
        );
    }
    let value = serde_json::json!({
        "configuration_revision": effective.revision,
        "domains": effective.domains.values().collect::<Vec<_>>(),
        "services": effective.services.values().collect::<Vec<_>>(),
        "remote_services": effective.remote_services.values().collect::<Vec<_>>(),
        "configuration_sources": effective.sources,
        "security_profiles": effective.security_profiles.keys().collect::<Vec<_>>(),
    });
    runtime.update_diagnostics(value);
}

#[cfg(unix)]
pub(crate) fn publish_runtime_diagnostics(daemon: &Arc<DaemonContext>, workers: usize) {
    let daemon_for_provider = Arc::clone(daemon);
    daemon.runtime().set_diagnostics_provider(Arc::new(move || {
        serde_json::json!({
            "reactor_work": daemon_for_provider.worker_reports(),
        })
    }));
    let value = serde_json::json!({
        "platform": format!("{:?}", someipx_platform::current()),
        "protocol_baseline": "AUTOSAR R24-11",
        "interface_monitor": daemon.host().monitor_name(),
        "execution_workers": workers,
    });
    daemon.runtime().update_diagnostics(value);
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn run_worker(
    index: usize,
    count: usize,
    daemon: Arc<DaemonContext>,
    configuration: crate::Configuration,
    admin_policy: crate::ipc_session::AdminPolicy,
    allow_unconfigured: bool,
    mut stop: tokio::sync::watch::Receiver<bool>,
    mut inbox: tokio::sync::mpsc::Receiver<Incoming>,
) {
    let ctx = WorkerContext::new(index, Arc::clone(&daemon));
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
                ctx.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
            ),
        ),
        (
            "network",
            crate::async_gateway::start(
                ctx.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
                false,
            ),
        ),
        (
            "secure_network",
            crate::async_gateway::start(
                ctx.clone(),
                configs.clone(),
                config_changes.subscribe(),
                stop.clone(),
                true,
            ),
        ),
        (
            "discovery",
            crate::discovery::start(
                ctx.clone(),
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
                ctx.clone(),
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
            crate::host::monitor(Arc::clone(&daemon), configuration.clone(), stop.clone()),
        ));
    }
    for (name, _) in &workers {
        ctx.runtime().task_state(index, name, TaskState::Running);
    }
    ctx.runtime()
        .task_state(index, "reactor", TaskState::Running);
    log::info!(
        target: "runtime.lifecycle",
        "reactor started worker={index} critical_tasks={}",
        workers.len()
    );
    let mut sessions = tokio::task::JoinSet::new();
    let mut timer = tokio::time::interval(RUNTIME_TICK);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_diagnostics = Instant::now();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            update = updates.changed() => {
                if update.is_err() {
                    if !daemon.runtime().is_stopping() {
                        log::warn!(
                            target: "runtime.lifecycle",
                            "event=config_channel_closed worker={index}"
                        );
                    }
                    break;
                }
                *configs.borrow_mut() = updates.borrow_and_update().partition(index, count);
                config_changes.send_modify(|rev| *rev = rev.wrapping_add(1));
            },
            Some(incoming) = inbox.recv() => {
                let ctx = ctx.clone();
                let configuration = configuration.clone();
                let admin_policy = admin_policy.clone();
                let stop = stop.clone();
                sessions.spawn_local(async move {
                    match incoming {
                        Incoming::Raw(stream, permit) => {
                            match tokio::net::UnixStream::from_std(stream) {
                                Ok(stream) => {
                                    crate::ipc_session::run(
                                        stream,
                                        permit,
                                        ctx,
                                        configuration,
                                        admin_policy,
                                        allow_unconfigured,
                                        stop,
                                    )
                                    .await;
                                }
                                Err(error) => {
                                    static FROM_STD_RATE: someipx_observability::RateLimiter =
                                        someipx_observability::RateLimiter::protocol();
                                    if let Some(suppressed) = FROM_STD_RATE.check() {
                                        log::warn!(
                                            target: "runtime.session",
                                            "event=ipc_stream_from_std_failed worker={index} kind={:?} error={error}{}",
                                            error.kind(),
                                            someipx_observability::Suppressed(suppressed)
                                        );
                                    }
                                }
                            }
                        }
                        Incoming::Prepared(prepared) => {
                            crate::ipc_session::run_prepared(
                                *prepared,
                                ctx,
                                configuration,
                                allow_unconfigured,
                                stop,
                            )
                            .await;
                        }
                        Incoming::UdpReceiver(task) => {
                            crate::outbound::run_udp_receiver(*task, stop).await;
                        }
                    }
                });
            },
            result = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = result {
                    log::warn!(
                        target: "runtime.session",
                        "IPC session task failed worker={index} cancelled={}",
                        error.is_cancelled()
                    );
                }
            },
            scheduled = timer.tick() => {
                {
                    let runtime = ctx.runtime();
                    runtime.reactor_heartbeat(index);
                    runtime.expire_shard(index);
                    runtime.observe_scheduler_lag_on_shard(
                        index,
                        tokio::time::Instant::now().saturating_duration_since(scheduled),
                    );
                    if index == 0 {
                        runtime.drain_failed_sessions();
                    }
                }
                let mut position = 0;
                while position < workers.len() {
                    if workers[position].1.is_finished() {
                        let (name, task) = workers.swap_remove(position);
                        observe_task(daemon.runtime(), index, name, task.await, false);
                    } else { position += 1; }
                }
                if last_diagnostics.elapsed() >= DIAGNOSTIC_INTERVAL {
                    ctx.publish_worker_report();
                    last_diagnostics = Instant::now();
                }
            }
        }
    }
    let deadline = tokio::time::Instant::now() + SHUTDOWN_TIMEOUT;
    for (name, task) in workers {
        finish_task(daemon.runtime(), index, name, task, deadline).await;
    }
    if tokio::time::timeout_at(deadline, async {
        while let Some(result) = sessions.join_next().await {
            if let Err(error) = result {
                log::warn!(
                    target: "runtime.session",
                    "IPC task failed during shutdown worker={index} cancelled={} panicked={}",
                    error.is_cancelled(),
                    error.is_panic()
                );
            }
        }
    })
    .await
    .is_err()
    {
        log::warn!(
            target: "runtime.lifecycle",
            "IPC drain deadline exceeded worker={index} remaining={}",
            sessions.len()
        );
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
    }
    ctx.runtime()
        .task_state(index, "reactor", TaskState::Stopped);
    log::info!(target: "runtime.lifecycle", "reactor stopped worker={index}");
}

#[cfg(any(unix, test))]
fn observe_task(
    runtime: &Runtime,
    worker: usize,
    name: &'static str,
    result: Result<(), tokio::task::JoinError>,
    stopping: bool,
) -> TaskState {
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
    if !healthy_exit {
        log::error!(
            target: "runtime.lifecycle",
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

#[cfg(any(unix, test))]
async fn finish_task(
    runtime: &Runtime,
    worker: usize,
    name: &'static str,
    mut task: tokio::task::JoinHandle<()>,
    deadline: tokio::time::Instant,
) {
    match tokio::time::timeout_at(deadline, &mut task).await {
        Ok(result) => {
            observe_task(runtime, worker, name, result, true);
        }
        Err(_) => {
            runtime.task_state(worker, name, TaskState::Failed);
            log::error!(
                target: "runtime.lifecycle",
                "critical task drain deadline exceeded worker={worker} component={name}"
            );
            task.abort();
            let _ = task.await;
        }
    }
}

/// Reports thread panics without logging panic payloads or configuration contents.
#[cfg(unix)]
pub(crate) struct CriticalThread {
    runtime: Arc<Runtime>,
    worker: usize,
    component: &'static str,
}
#[cfg(unix)]
impl CriticalThread {
    pub(crate) fn new(runtime: Arc<Runtime>, worker: usize, component: &'static str) -> Self {
        runtime.task_state(worker, component, TaskState::Running);
        Self {
            runtime,
            worker,
            component,
        }
    }
}
#[cfg(unix)]
impl Drop for CriticalThread {
    fn drop(&mut self) {
        let failed = std::thread::panicking();
        self.runtime.task_state(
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
                target: "runtime.lifecycle",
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

    #[test]
    fn busy_local_tasks_do_not_starve_ipc_readiness() {
        use std::{cell::Cell, rc::Rc, task::Poll};
        let reactor = worker_reactor().unwrap();
        let task = reactor.spawn(CurrentThreadLocal {
            owner: std::thread::current().id(),
            future: async {
                tokio::task::LocalSet::new()
                    .run_until(async {
                        let (reader, writer) = tokio::net::UnixStream::pair().unwrap();
                        writer.writable().await.unwrap();
                        assert_eq!(writer.try_write(b"x").unwrap(), 1);
                        // Keep local work runnable without timers or additional I/O.
                        // Cap it so a regression fails instead of hanging the test.
                        let polls = Rc::new(Cell::new(0));
                        let work = polls.clone();
                        tokio::task::spawn_local(std::future::poll_fn(move |cx| {
                            work.set(work.get() + 1);
                            if work.get() >= 512 {
                                return Poll::Ready(());
                            }
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }));
                        reader.readable().await.unwrap();
                        assert!(polls.get() < 512, "IPC waited for the entire backlog");
                    })
                    .await
            },
        });
        reactor.block_on(task).unwrap();
    }

    fn status(runtime: &Runtime) -> serde_json::Value {
        let (tx, mut rx) = someipx_runtime::runtime_channel(8);
        let app = runtime.attach("health-observer".into(), tx).unwrap();
        runtime.handle(
            &app,
            Request {
                id: 1,
                session: Some(*app),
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
        runtime.disconnect(&app);
        value
    }
    #[tokio::test(flavor = "current_thread")]
    async fn critical_task_panic_and_unexpected_return_clear_readiness() {
        let runtime = Runtime::new(1);
        runtime.expect_task(0, "network", false);
        runtime.task_state(0, "network", TaskState::Running);
        assert_eq!(status(&runtime)["core_ready"], true);
        let task = tokio::spawn(async { panic!("injected task failure") });
        observe_task(&runtime, 0, "network", task.await, false);
        assert_eq!(status(&runtime)["alive"], true);
        assert_eq!(status(&runtime)["core_ready"], false);
        runtime.expect_task(0, "network", false);
        observe_task(&runtime, 0, "network", Ok(()), false);
        assert_eq!(status(&runtime)["health"]["tasks"][0]["state"], "failed");
    }
    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_aborts_and_awaits_stuck_task_at_common_deadline() {
        let runtime = Runtime::new(1);
        runtime.expect_task(0, "network", false);
        let (dropped, observed) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _dropped = dropped;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        finish_task(&runtime, 0, "network", task, tokio::time::Instant::now()).await;
        assert!(observed.await.is_err());
        assert_eq!(status(&runtime)["health"]["tasks"][0]["state"], "failed");
    }
    #[tokio::test(flavor = "current_thread")]
    async fn child_shutdown_before_supervisor_branch_is_a_normal_exit() {
        let runtime = Runtime::new(1);
        runtime.expect_task(0, "network", false);
        runtime.shutdown();
        assert_eq!(
            observe_task(&runtime, 0, "network", Ok(()), false),
            TaskState::Stopped
        );
        assert!(runtime.is_stopping());
    }
}

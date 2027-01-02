//! Instance-level I/O and callback thread pools with clean shutdown.
//!
//! Each `Application` starts one `IoPool` (default 1 Tokio current-thread worker),
//! one `control_threads` pool (default 2 workers for discovery, results, and
//! diagnostics), and one `business_threads` pool (default 2–4 workers for incoming
//! invocations and notifications), totaling 5–7 threads on connection. The
//! `subscription_threads` pool (default 2 workers for user subscription callbacks)
//! starts on first subscription and stays alive until shutdown (7–9 threads total).
//! Logical callback lanes keep independent slot/byte budgets and serial queues
//! so saturated business or subscription handlers never delay discovery.

use super::{Error, ErrorCode, MethodResult, err, io_error};
use parking_lot::{Condvar, Mutex};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Instant,
};

mod callbacks;
pub(in crate::engine::application) use callbacks::*;

pub(super) const DEFAULT_IO_WORKERS: usize = 1;
pub(super) const DEFAULT_CONTROL_WORKERS: usize = 2;
pub(super) const DEFAULT_SUBSCRIPTION_WORKERS: usize = 2;

/// Role of an SDK-managed background worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum SdkThreadRole {
    Io = 0,
    Control = 1,
    Business = 2,
    Subscription = 3,
}

/// Metadata passed to a thread-start hook when an SDK worker starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadStartInfo<'a> {
    pub role: SdkThreadRole,
    pub index: usize,
    pub name: &'a str,
}

/// Optional callback invoked once on each newly spawned SDK worker thread.
pub type ThreadStartHook = Arc<dyn Fn(ThreadStartInfo<'_>) + Send + Sync + 'static>;

static GLOBAL_THREAD_START_HOOK: Mutex<Option<ThreadStartHook>> = Mutex::new(None);

/// Install or clear the process-wide fallback thread-start hook used by new
/// `Application` instances when no per-`Config` hook is specified.
pub fn set_thread_start_hook(hook: Option<ThreadStartHook>) {
    *GLOBAL_THREAD_START_HOOK.lock() = hook;
}

fn invoke_thread_start_hook(
    hook: Option<&ThreadStartHook>,
    role: SdkThreadRole,
    index: usize,
    name: &str,
) {
    let owned = match hook {
        Some(h) => Some(h.clone()),
        None => GLOBAL_THREAD_START_HOOK.lock().clone(),
    };
    if let Some(h) = owned
        && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            h(ThreadStartInfo { role, index, name });
        }))
        .is_err()
    {
        someipx_observability::warn(
            "sdk.thread",
            format_args!("reason=thread_start_hook_panic role={role:?} index={index}"),
        );
    }
}

pub(super) fn default_business_workers() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WorkerCounts {
    pub io: usize,
    pub control: usize,
    pub business: usize,
    pub subscription: usize,
}

impl Default for WorkerCounts {
    fn default() -> Self {
        Self {
            io: DEFAULT_IO_WORKERS,
            control: DEFAULT_CONTROL_WORKERS,
            business: default_business_workers(),
            subscription: DEFAULT_SUBSCRIPTION_WORKERS,
        }
    }
}

impl WorkerCounts {
    pub(super) fn validate(
        io: usize,
        control: usize,
        business: usize,
        subscription: usize,
    ) -> Result<Self, Error> {
        for (name, count) in [
            ("io_workers", io),
            ("control_workers", control),
            ("business_workers", business),
            ("subscription_workers", subscription),
        ] {
            if !(1..=16).contains(&count) {
                return Err(err(
                    ErrorCode::InvalidConfig,
                    &format!("{name} must be within 1..=16"),
                ));
            }
        }
        Ok(Self {
            io,
            control,
            business,
            subscription,
        })
    }
}

struct IoWorker {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<JoinHandle<()>>,
}

/// Instance-level Tokio current-thread worker pool.
pub(crate) struct IoPool {
    handles: Vec<tokio::runtime::Handle>,
    workers: Mutex<Vec<IoWorker>>,
    next: AtomicUsize,
    closed: AtomicBool,
}

impl IoPool {
    pub(in crate::engine) fn new(
        count: usize,
        hook: Option<ThreadStartHook>,
    ) -> Result<Arc<Self>, Error> {
        let count = count.max(1);
        let mut handles = Vec::with_capacity(count);
        let mut workers = Vec::with_capacity(count);
        for index in 0..count {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(io_error)?;
            let handle = runtime.handle().clone();
            let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
            let thread_name = format!("someipx-sdk-io-{index}");
            let thread_hook = hook.clone();
            let name_for_hook = thread_name.clone();
            let join = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || {
                    invoke_thread_start_hook(
                        thread_hook.as_ref(),
                        SdkThreadRole::Io,
                        index,
                        &name_for_hook,
                    );
                    let _ = runtime.block_on(stop_rx);
                })
                .map_err(io_error)?;
            handles.push(handle);
            workers.push(IoWorker {
                stop: Some(stop_tx),
                join: Some(join),
            });
        }
        Ok(Arc::new(Self {
            handles,
            workers: Mutex::new(workers),
            next: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        }))
    }

    pub(in crate::engine) fn handle(&self) -> Result<tokio::runtime::Handle, Error> {
        if self.closed.load(Ordering::Acquire) {
            return Err(super::disconnected());
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.handles.len();
        Ok(self.handles[idx].clone())
    }

    pub(in crate::engine) fn connection_handle(&self) -> Result<tokio::runtime::Handle, Error> {
        self.handle()
    }

    pub(super) fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let workers = std::mem::take(&mut *self.workers.lock());
        let current = std::thread::current().id();
        let mut joins = Vec::with_capacity(workers.len());
        for mut w in workers {
            drop(w.stop.take());
            if let Some(join) = w.join.take() {
                joins.push(join);
            }
        }
        for join in joins {
            if join.thread().id() != current {
                let _ = join.join();
            }
        }
    }

    #[cfg(test)]
    pub(in crate::engine) fn worker_count(&self) -> usize {
        self.handles.len()
    }
}

impl Drop for IoPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// All threads owned by one `Application` instance.
pub(super) struct SdkPools {
    pub io: Arc<IoPool>,
    pub business_threads: Arc<ThreadCallbacks>,
    pub control_threads: Arc<ThreadCallbacks>,
    pub subscription_threads: Arc<ThreadCallbacks>,
    pub business: Arc<Callbacks>,
    pub discovery: Arc<Callbacks>,
    pub results: Arc<Callbacks>,
    pub subscriptions: Arc<Callbacks>,
}

impl SdkPools {
    pub(super) fn new(
        counts: WorkerCounts,
        hook: Option<ThreadStartHook>,
    ) -> Result<Arc<Self>, Error> {
        let io = IoPool::new(counts.io, hook.clone())?;
        let business_threads = match ThreadCallbacks::new(
            "biz",
            SdkThreadRole::Business,
            counts.business,
            hook.clone(),
        ) {
            Ok(p) => p,
            Err(e) => {
                io.shutdown();
                return Err(e);
            }
        };
        let control_threads =
            match ThreadCallbacks::new("ctl", SdkThreadRole::Control, counts.control, hook.clone())
            {
                Ok(p) => p,
                Err(e) => {
                    business_threads.shutdown();
                    io.shutdown();
                    return Err(e);
                }
            };
        // Keep user subscription callbacks isolated from discovery/results/diagnostics
        // so blocked subscription handlers can never delay service availability notices.
        // Start these workers on first subscription so non-subscribing apps pay zero threads.
        let subscription_threads = ThreadCallbacks::unstarted(
            "sub",
            SdkThreadRole::Subscription,
            counts.subscription,
            hook,
        );
        Ok(Arc::new(Self {
            io,
            business: Callbacks::new(business_threads.clone()),
            discovery: Callbacks::new(control_threads.clone()),
            results: Callbacks::new(control_threads.clone()),
            subscriptions: Callbacks::new(subscription_threads.clone()),
            business_threads,
            control_threads,
            subscription_threads,
        }))
    }

    pub(super) fn start_subscriptions(&self) -> Result<(), Error> {
        self.subscription_threads.start()
    }

    /// Stop I/O threads and signal callback pools to exit without waiting for
    /// currently executing user callbacks (joining callback threads happens in `Drop`).
    pub(super) fn shutdown_io_and_signal_callbacks(&self) {
        self.io.shutdown();
        self.control_threads.request_shutdown();
        self.subscription_threads.request_shutdown();
        self.business_threads.request_shutdown();
    }

    pub(super) fn shutdown(&self) {
        self.io.shutdown();
        self.control_threads.shutdown();
        self.subscription_threads.shutdown();
        self.business_threads.shutdown();
    }

    #[cfg(test)]
    pub(super) fn total_threads(&self) -> usize {
        self.io.worker_count()
            + self.control_threads.worker_count()
            + self.subscription_threads.worker_count()
            + self.business_threads.worker_count()
    }
}

pub(super) type ResultHandler = Arc<dyn Fn(MethodResult) + Send + Sync>;
pub(super) type OneShotResultHandler = Box<dyn FnOnce(MethodResult) + Send>;

pub(super) enum MethodCompletion {
    Callback(ResultHandler),
    OneShot(OneShotResultHandler),
    Awaited(tokio::sync::oneshot::Sender<AwaitedMethodResult>),
}

// An executor can leave a ready Future unpolled. Bound both the number of
// retained results and their payloads until the Future takes or drops them.
pub(super) struct AwaitedMethodResult {
    pub(super) result: MethodResult,
    pub(super) _reservation: CallbackReservation,
    pub(super) _response_bytes: Option<BudgetPermit>,
}

impl MethodCompletion {
    #[inline]
    pub(super) fn needs_callback_guard(&self) -> bool {
        !matches!(self, Self::Awaited(_))
    }

    pub(super) fn deliver(
        self,
        result: MethodResult,
        pool: &Callbacks,
        reservation: CallbackReservation,
        response_bytes: Option<BudgetPermit>,
        accepted_work: CallbackGuard,
    ) {
        match self {
            Self::Callback(handler) => {
                pool.enqueue(
                    Arc::as_ptr(&handler) as *const () as usize,
                    reservation,
                    move || {
                        let _accepted_work = accepted_work;
                        let _response_bytes = response_bytes;
                        handler(result);
                    },
                );
            }
            Self::OneShot(handler) => {
                let serial =
                    &*handler as *const (dyn FnOnce(MethodResult) + Send) as *const () as usize;
                pool.enqueue(serial, reservation, move || {
                    let _accepted_work = accepted_work;
                    let _response_bytes = response_bytes;
                    handler(result);
                });
            }
            Self::Awaited(tx) => {
                // No user callback to drain. Do not tie token retirement to
                // when (or whether) the application next polls its Future.
                drop(accepted_work);
                let _ = tx.send(AwaitedMethodResult {
                    result,
                    _reservation: reservation,
                    _response_bytes: response_bytes,
                });
            }
        }
    }
}

#[derive(Default)]
pub(super) struct CallbackTracker {
    pub(super) count: AtomicUsize,
    pub(super) waiters: AtomicUsize,
    wait_lock: Mutex<()>,
    changed: Condvar,
}

pub(super) struct CallbackGuard(Option<Arc<CallbackTracker>>);

impl CallbackGuard {
    #[inline]
    pub(super) fn noop() -> Self {
        Self(None)
    }
}

impl CallbackTracker {
    #[inline]
    pub(super) fn acquire(self: &Arc<Self>) -> CallbackGuard {
        self.count.fetch_add(1, Ordering::Relaxed);
        CallbackGuard(Some(self.clone()))
    }

    pub(super) fn wait(&self, end: Instant) -> Result<(), Error> {
        if self.count.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        struct WaiterGuard<'a>(&'a AtomicUsize);
        impl Drop for WaiterGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Release);
            }
        }
        let mut guard = self.wait_lock.lock();
        self.waiters.fetch_add(1, Ordering::Relaxed);
        let _waiter = WaiterGuard(&self.waiters);
        // Pair with the SeqCst fence in CallbackGuard::drop so a decrement to
        // zero cannot miss this waiter (Dekker store-buffering invariant).
        std::sync::atomic::fence(Ordering::SeqCst);
        while self.count.load(Ordering::Acquire) != 0 {
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(err(ErrorCode::Timeout, "service callbacks still pending"));
            }
            self.changed.wait_for(&mut guard, remaining);
        }
        Ok(())
    }
}

impl Drop for CallbackGuard {
    #[inline]
    fn drop(&mut self) {
        let Some(tracker) = &self.0 else {
            return;
        };
        if tracker.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            std::sync::atomic::fence(Ordering::SeqCst);
            if tracker.waiters.load(Ordering::Relaxed) != 0 {
                let _guard = tracker.wait_lock.lock();
                tracker.changed.notify_all();
            }
        }
    }
}

pub(super) async fn flush_file() {
    let _ = tokio::task::spawn_blocking(|| {
        someipx_observability::flush(someipx_observability::FLUSH_TIMEOUT)
    })
    .await;
}

#[cfg(test)]
#[path = "../internal_tests/pools_tests.rs"]
mod tests;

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

use super::{
    CALLBACK_INCOMING_BYTES, CALLBACK_PAYLOAD_OVERHEAD, CALLBACK_RESULT_BYTES, CALLBACK_SLOTS,
    Error, ErrorCode, MethodResult, Reply, ResourceCause, ResourceKind, err, io_error,
    resource_error,
};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
    time::Instant,
};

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

pub(super) type CallbackReservation = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);

type SerialQueue = Mutex<HashMap<usize, VecDeque<Job>>>;

pub(super) struct Job {
    serial: usize,
    queue: Weak<SerialQueue>,
    pub(super) action: Box<dyn FnOnce() + Send>,
    pub(super) after: Option<Box<dyn FnOnce() + Send>>,
    _slot: tokio::sync::OwnedSemaphorePermit,
    _bytes: tokio::sync::OwnedSemaphorePermit,
}

fn take_next_serial(serial: &SerialQueue, key: usize) -> Option<Job> {
    let mut map = serial.lock();
    let Entry::Occupied(mut entry) = map.entry(key) else {
        return None;
    };
    let next = entry.get_mut().pop_front();
    if next.is_none() {
        entry.remove();
    }
    next
}

/// Shared worker thread pool backing one or more logical callback lanes.
pub(super) struct ThreadCallbacks {
    state: Mutex<ReadyState>,
    wake: Vec<Condvar>,
    kind: &'static str,
    role: SdkThreadRole,
    hook: Option<ThreadStartHook>,
}

struct ReadyState {
    // Empty until the entire pool starts. Shutdown closes admission before
    // taking the handles, so a later registration cannot restart the pool.
    threads: Vec<JoinHandle<()>>,
    backlog: VecDeque<Job>,
    // A worker enters this stack only after draining the backlog. Reusing the
    // last idle worker keeps a light stream local without tying a handler to it.
    idle: Vec<usize>,
    assigned: Vec<Option<Job>>,
    closed: bool,
}

impl ThreadCallbacks {
    pub(super) fn new(
        kind: &'static str,
        role: SdkThreadRole,
        workers: usize,
        hook: Option<ThreadStartHook>,
    ) -> Result<Arc<Self>, Error> {
        let pool = Self::unstarted(kind, role, workers, hook);
        pool.start()?;
        Ok(pool)
    }

    fn unstarted(
        kind: &'static str,
        role: SdkThreadRole,
        workers: usize,
        hook: Option<ThreadStartHook>,
    ) -> Arc<Self> {
        let workers = workers.max(1);
        Arc::new(Self {
            kind,
            role,
            hook,
            state: Mutex::new(ReadyState {
                threads: Vec::new(),
                backlog: VecDeque::new(),
                idle: Vec::with_capacity(workers),
                assigned: (0..workers).map(|_| None).collect(),
                closed: false,
            }),
            wake: (0..workers).map(|_| Condvar::new()).collect(),
        })
    }

    pub(super) fn start(self: &Arc<Self>) -> Result<(), Error> {
        // First use, admission and shutdown share a lock. No worker touches
        // the queue until every spawn succeeds, so a failed start is retryable.
        let mut state = self.state.lock();
        if state.closed {
            return Err(super::disconnected());
        }
        if !state.threads.is_empty() {
            return Ok(());
        }
        let kind = self.kind;
        let role = self.role;
        let workers = self.wake.len();
        let mut starters = Vec::with_capacity(workers);
        let mut spawned = Vec::with_capacity(workers);
        for index in 0..workers {
            let (start, wait) = std::sync::mpsc::channel();
            let worker_pool = self.clone();
            let thread_name = format!("someipx-cb-{kind}-{index}");
            let thread_hook = self.hook.clone();
            let name_for_hook = thread_name.clone();
            let result = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || {
                    if wait.recv().is_err() {
                        return;
                    }
                    invoke_thread_start_hook(thread_hook.as_ref(), role, index, &name_for_hook);
                    const MAX_SERIAL_BURST: usize = 16;
                    while let Some(mut job) = worker_pool.pop(index) {
                        let mut burst = 0usize;
                        loop {
                            let Job {
                                serial,
                                queue,
                                action,
                                after,
                                _slot,
                                _bytes,
                            } = job;
                            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(action))
                                .is_err()
                            {
                                static CB_PANIC_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = CB_PANIC_RATE.check() {
                                    someipx_observability::error(
                                        "sdk.callback",
                                        format_args!(
                                            "reason=panic stage=action worker={kind}{}",
                                            someipx_observability::Suppressed(suppressed)
                                        ),
                                    );
                                }
                            }
                            drop((_slot, _bytes));
                            burst += 1;
                            let next = queue
                                .upgrade()
                                .and_then(|serial_map| take_next_serial(&serial_map, serial));
                            // Notify waiters only after the job's budget permits are
                            // returned and an idle serial key is cleared so a woken
                            // caller immediately observes the idle lane.
                            if let Some(after) = after
                                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(after))
                                    .is_err()
                            {
                                static CB_AFTER_PANIC_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = CB_AFTER_PANIC_RATE.check() {
                                    someipx_observability::error(
                                        "sdk.callback",
                                        format_args!(
                                            "reason=panic stage=after worker={kind}{}",
                                            someipx_observability::Suppressed(suppressed)
                                        ),
                                    );
                                }
                            }
                            if let Some(next) = next {
                                if burst < MAX_SERIAL_BURST {
                                    job = next;
                                    continue;
                                }
                                worker_pool.requeue_serial(next);
                            }
                            break;
                        }
                    }
                });
            match result {
                Ok(join) => {
                    starters.push(start);
                    spawned.push(join);
                }
                Err(e) => {
                    drop(starters);
                    // Wait for already-spawned threads to observe closed starter
                    // channels and exit instead of detaching them.
                    for join in spawned {
                        if join.thread().id() != std::thread::current().id() {
                            let _ = join.join();
                        }
                    }
                    return Err(io_error(e));
                }
            }
        }
        state.threads = spawned;
        for start in starters {
            let _ = start.send(());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::engine) fn worker_count(&self) -> usize {
        self.state.lock().threads.len()
    }

    // Re-queue an already-admitted serial continuation after MAX_SERIAL_BURST
    // even during shutdown so previously accepted terminal callbacks still drain.
    fn requeue_serial(&self, job: Job) {
        let state = self.state.lock();
        self.push_locked(state, job);
    }

    fn push_locked(&self, mut state: parking_lot::MutexGuard<'_, ReadyState>, job: Job) {
        if let Some(index) = state.idle.pop() {
            state.assigned[index] = Some(job);
            drop(state);
            self.wake[index].notify_one();
        } else {
            state.backlog.push_back(job);
        }
    }

    pub(super) fn pop(&self, index: usize) -> Option<Job> {
        let mut state = self.state.lock();
        loop {
            if let Some(job) = state.backlog.pop_front() {
                return Some(job);
            }
            if state.closed {
                return None;
            }
            state.idle.push(index);
            while state.assigned[index].is_none() && !state.closed {
                self.wake[index].wait(&mut state);
            }
            if let Some(job) = state.assigned[index].take() {
                return Some(job);
            }
            if state.closed {
                return None;
            }
        }
    }

    pub(super) fn request_shutdown(&self) {
        {
            let mut state = self.state.lock();
            state.closed = true;
            // Workers waking on shutdown exit without removing themselves from
            // `idle`; clear it so `requeue_serial` always routes into `backlog`
            // for surviving workers to drain.
            state.idle.clear();
            // Do not clear already-queued jobs: previously admitted terminal
            // callbacks must finish draining before workers exit.
        }
        for cv in &self.wake {
            cv.notify_all();
        }
    }

    pub(super) fn shutdown(&self) {
        self.request_shutdown();
        let threads = std::mem::take(&mut self.state.lock().threads);
        let current = std::thread::current().id();
        for join in threads {
            if join.thread().id() != current {
                let _ = join.join();
            }
        }
    }
}

impl Drop for ThreadCallbacks {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug)]
pub(super) struct IncomingLimit {
    pub(super) kind: ResourceKind,
    pub(super) cause: ResourceCause,
    pub(super) used: u64,
    pub(super) limit: u64,
    pub(super) requested: u64,
}

/// Logical callback lane with independent slot/byte budgets and serial ordering.
pub(super) struct Callbacks {
    serial: Arc<SerialQueue>,
    pub(super) ready: Arc<ThreadCallbacks>,
    slots_limit: usize,
    incoming_bytes_limit: usize,
    result_bytes_limit: usize,
    pub(super) loss_slots: Arc<tokio::sync::Semaphore>,
    pub(super) incoming_slots: Arc<tokio::sync::Semaphore>,
    pub(super) incoming_bytes: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) slots: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) bytes: Arc<tokio::sync::Semaphore>,
}

impl Callbacks {
    pub(super) fn new(ready: Arc<ThreadCallbacks>) -> Arc<Self> {
        Arc::new(Self {
            serial: Arc::new(Mutex::new(HashMap::new())),
            ready,
            slots_limit: CALLBACK_SLOTS,
            incoming_bytes_limit: CALLBACK_INCOMING_BYTES,
            result_bytes_limit: CALLBACK_RESULT_BYTES,
            loss_slots: Arc::new(tokio::sync::Semaphore::new(CALLBACK_SLOTS)),
            incoming_slots: Arc::new(tokio::sync::Semaphore::new(CALLBACK_SLOTS)),
            incoming_bytes: Arc::new(tokio::sync::Semaphore::new(CALLBACK_INCOMING_BYTES)),
            slots: Arc::new(tokio::sync::Semaphore::new(CALLBACK_SLOTS)),
            bytes: Arc::new(tokio::sync::Semaphore::new(CALLBACK_RESULT_BYTES)),
        })
    }

    #[cfg(test)]
    pub(super) fn new_with_limits(
        ready: Arc<ThreadCallbacks>,
        slots: usize,
        bytes: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            serial: Arc::new(Mutex::new(HashMap::new())),
            ready,
            slots_limit: slots,
            incoming_bytes_limit: bytes,
            result_bytes_limit: bytes,
            loss_slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            incoming_slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            incoming_bytes: Arc::new(tokio::sync::Semaphore::new(bytes)),
            slots: Arc::new(tokio::sync::Semaphore::new(slots)),
            bytes: Arc::new(tokio::sync::Semaphore::new(bytes)),
        })
    }

    #[cfg(test)]
    pub(in crate::engine) fn worker_count(&self) -> usize {
        self.ready.worker_count()
    }

    pub(super) fn reserve(&self, bytes: usize) -> Result<CallbackReservation, Error> {
        let slot = self.slots.clone().try_acquire_owned().map_err(|_| {
            resource_error(ResourceCause::ItemsExhausted, "callback capacity exhausted")
        })?;
        let bytes = self
            .bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(bytes).map_err(|_| {
                resource_error(
                    ResourceCause::SingleItemTooLarge,
                    "callback byte budget exhausted",
                )
            })?)
            .map_err(|_| {
                let cause = if bytes > self.result_bytes_limit {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                resource_error(cause, "callback byte budget exhausted")
            })?;
        Ok((slot, bytes))
    }

    pub(super) fn reserve_result_bytes(
        &self,
        response_bytes: usize,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, IncomingLimit> {
        let bytes_u32 = u32::try_from(response_bytes).map_err(|_| IncomingLimit {
            kind: ResourceKind::CallbackResultBytes,
            cause: ResourceCause::SingleItemTooLarge,
            used: self
                .result_bytes_limit
                .saturating_sub(self.bytes.available_permits()) as u64,
            limit: self.result_bytes_limit as u64,
            requested: response_bytes as u64,
        })?;
        self.bytes
            .clone()
            .try_acquire_many_owned(bytes_u32)
            .map_err(|_| {
                let cause = if response_bytes > self.result_bytes_limit {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                IncomingLimit {
                    kind: ResourceKind::CallbackResultBytes,
                    cause,
                    used: self
                        .result_bytes_limit
                        .saturating_sub(self.bytes.available_permits())
                        as u64,
                    limit: self.result_bytes_limit as u64,
                    requested: response_bytes as u64,
                }
            })
    }

    pub(super) fn charge_result_bytes(
        &self,
        result: Result<Reply, Error>,
    ) -> (
        Result<Reply, Error>,
        Option<tokio::sync::OwnedSemaphorePermit>,
        Option<IncomingLimit>,
    ) {
        let response_bytes = match &result {
            Ok(Reply::Response { payload, .. }) => {
                match payload.len().checked_add(CALLBACK_PAYLOAD_OVERHEAD) {
                    Some(total) => total,
                    None => {
                        let limit = IncomingLimit {
                            kind: ResourceKind::CallbackResultBytes,
                            cause: ResourceCause::SingleItemTooLarge,
                            used: self
                                .result_bytes_limit
                                .saturating_sub(self.bytes.available_permits())
                                as u64,
                            limit: self.result_bytes_limit as u64,
                            requested: u64::MAX,
                        };
                        return (
                            Err(resource_error(
                                limit.cause,
                                "result callback byte budget exhausted",
                            )),
                            None,
                            Some(limit),
                        );
                    }
                }
            }
            Err(error) => error.message.capacity(),
            _ => 0,
        };
        match self.reserve_result_bytes(response_bytes) {
            Ok(reservation) => (result, Some(reservation), None),
            Err(limit) => (
                Err(resource_error(
                    limit.cause,
                    "result callback byte budget exhausted",
                )),
                None,
                Some(limit),
            ),
        }
    }

    pub(super) fn reserve_loss(&self) -> Result<CallbackReservation, Error> {
        let slot = self.loss_slots.clone().try_acquire_owned().map_err(|_| {
            resource_error(
                ResourceCause::ItemsExhausted,
                "application diagnostic slots exhausted",
            )
        })?;
        let bytes = self
            .bytes
            .clone()
            .try_acquire_many_owned(256)
            .map_err(|_| {
                resource_error(ResourceCause::BytesExhausted, "diagnostic bytes exhausted")
            })?;
        Ok((slot, bytes))
    }

    pub(super) fn reserve_incoming(&self, bytes: usize) -> Result<CallbackReservation, Error> {
        self.reserve_incoming_slots(1, bytes).map_err(|limit| {
            resource_error(
                limit.cause,
                if limit.cause == ResourceCause::ItemsExhausted {
                    "incoming callback slots exhausted"
                } else {
                    "incoming callback bytes exhausted"
                },
            )
        })
    }

    // A deferred response may outlive the executing callback. Reserve both in
    // one admission decision, then split ownership so either can finish first.
    pub(super) fn reserve_invocation(
        &self,
        payload_len: usize,
    ) -> Result<(CallbackReservation, CallbackReservation), IncomingLimit> {
        let Some(bytes) = payload_len
            .checked_add(CALLBACK_PAYLOAD_OVERHEAD)
            .and_then(|n| n.checked_mul(2))
        else {
            return Err(IncomingLimit {
                kind: ResourceKind::CallbackIncomingBytes,
                cause: ResourceCause::SingleItemTooLarge,
                used: self
                    .incoming_bytes_limit
                    .saturating_sub(self.incoming_bytes.available_permits())
                    as u64,
                limit: self.incoming_bytes_limit as u64,
                requested: u64::MAX,
            });
        };
        let (mut slots, mut bytes) = self.reserve_incoming_slots(2, bytes)?;
        let response = (
            slots.split(1).unwrap(),
            bytes.split(CALLBACK_PAYLOAD_OVERHEAD).unwrap(),
        );
        Ok(((slots, bytes), response))
    }

    fn reserve_incoming_slots(
        &self,
        slots: u32,
        bytes: usize,
    ) -> Result<CallbackReservation, IncomingLimit> {
        let slot = self
            .incoming_slots
            .clone()
            .try_acquire_many_owned(slots)
            .map_err(|_| IncomingLimit {
                kind: ResourceKind::CallbackIncomingSlots,
                cause: ResourceCause::ItemsExhausted,
                used: self
                    .slots_limit
                    .saturating_sub(self.incoming_slots.available_permits())
                    as u64,
                limit: self.slots_limit as u64,
                requested: slots as u64,
            })?;
        let bytes_u32 = u32::try_from(bytes).map_err(|_| IncomingLimit {
            kind: ResourceKind::CallbackIncomingBytes,
            cause: ResourceCause::SingleItemTooLarge,
            used: self
                .incoming_bytes_limit
                .saturating_sub(self.incoming_bytes.available_permits()) as u64,
            limit: self.incoming_bytes_limit as u64,
            requested: bytes as u64,
        })?;
        let bytes = self
            .incoming_bytes
            .clone()
            .try_acquire_many_owned(bytes_u32)
            .map_err(|_| {
                let cause = if bytes > self.incoming_bytes_limit {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                IncomingLimit {
                    kind: ResourceKind::CallbackIncomingBytes,
                    cause,
                    used: self
                        .incoming_bytes_limit
                        .saturating_sub(self.incoming_bytes.available_permits())
                        as u64,
                    limit: self.incoming_bytes_limit as u64,
                    requested: bytes as u64,
                }
            })?;
        Ok((slot, bytes))
    }

    pub(super) fn serial_busy(&self, key: usize) -> bool {
        self.serial.lock().contains_key(&key)
    }

    pub(super) fn enqueue(
        &self,
        serial_key: usize,
        reservation: CallbackReservation,
        action: impl FnOnce() + Send + 'static,
    ) -> bool {
        self.enqueue_job(serial_key, reservation, Box::new(action), None)
    }

    pub(super) fn enqueue_with_after(
        &self,
        serial_key: usize,
        reservation: CallbackReservation,
        action: impl FnOnce() + Send + 'static,
        after: impl FnOnce() + Send + 'static,
    ) -> bool {
        self.enqueue_job(
            serial_key,
            reservation,
            Box::new(action),
            Some(Box::new(after)),
        )
    }

    fn enqueue_job(
        &self,
        serial_key: usize,
        reservation: CallbackReservation,
        action: Box<dyn FnOnce() + Send>,
        after: Option<Box<dyn FnOnce() + Send>>,
    ) -> bool {
        let job = Job {
            serial: serial_key,
            queue: Arc::downgrade(&self.serial),
            action,
            after,
            _slot: reservation.0,
            _bytes: reservation.1,
        };
        // Admit both the first job and continuations under the shutdown lock.
        // A rejected first job must never leave an orphaned serial queue.
        let state = self.ready.state.lock();
        if state.closed || state.threads.is_empty() {
            let reason = if state.closed {
                "pool_closed"
            } else {
                "no_workers"
            };
            drop(state);
            static ENQ_DROP_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = ENQ_DROP_RATE.check() {
                someipx_observability::warn(
                    "sdk.callback",
                    format_args!(
                        "event=callback_job_dropped reason={reason}{}",
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            return false;
        }
        let mut serial = self.serial.lock();
        match serial.entry(serial_key) {
            Entry::Occupied(mut entry) => {
                entry.get_mut().push_back(job);
                return true;
            }
            Entry::Vacant(entry) => {
                entry.insert(VecDeque::new());
            }
        }
        drop(serial);
        self.ready.push_locked(state, job);
        true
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
    pub diagnostics: Arc<Callbacks>,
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
            diagnostics: Callbacks::new(control_threads.clone()),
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

pub(super) enum MethodCompletion {
    Callback(ResultHandler),
    Awaited(tokio::sync::oneshot::Sender<AwaitedMethodResult>),
}

// An executor can leave a ready Future unpolled. Bound both the number of
// retained results and their payloads until the Future takes or drops them.
pub(super) struct AwaitedMethodResult {
    pub(super) result: MethodResult,
    pub(super) _reservation: CallbackReservation,
    pub(super) _response_bytes: Option<tokio::sync::OwnedSemaphorePermit>,
}

impl MethodCompletion {
    pub(super) fn deliver(
        self,
        result: MethodResult,
        pool: &Callbacks,
        reservation: CallbackReservation,
        response_bytes: Option<tokio::sync::OwnedSemaphorePermit>,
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

pub(super) struct CallbackGuard(Arc<CallbackTracker>);

impl CallbackTracker {
    #[inline]
    pub(super) fn acquire(self: &Arc<Self>) -> CallbackGuard {
        self.count.fetch_add(1, Ordering::Relaxed);
        CallbackGuard(self.clone())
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
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            std::sync::atomic::fence(Ordering::SeqCst);
            if self.0.waiters.load(Ordering::Relaxed) != 0 {
                let _guard = self.0.wait_lock.lock();
                self.0.changed.notify_all();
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
mod tests {
    use super::*;

    #[test]
    fn default_pools_stay_compact_and_shutdown_joins_cleanly() {
        let pools = SdkPools::new(WorkerCounts::default(), None).unwrap();
        assert!((5..=7).contains(&pools.total_threads()));
        assert_eq!(pools.subscription_threads.worker_count(), 0);
        let (tx, rx) = std::sync::mpsc::channel();
        pools.io.handle().unwrap().spawn(async move {
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        pools.shutdown();
        assert!(pools.io.handle().is_err());

        // Repeated start/stop works without leaking threads or global state.
        let custom = SdkPools::new(WorkerCounts::validate(1, 2, 2, 1).unwrap(), None).unwrap();
        assert_eq!(custom.total_threads(), 5);
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    custom.start_subscriptions().unwrap();
                });
            }
        });
        assert_eq!(custom.subscription_threads.worker_count(), 1);
        assert_eq!(custom.total_threads(), 6);
        custom.shutdown();
        assert!(custom.start_subscriptions().is_err());
        assert_eq!(custom.subscription_threads.worker_count(), 0);
    }

    #[test]
    fn thread_start_hook_fires_once_for_each_role_and_index() {
        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen_hook = seen.clone();
        let hook: ThreadStartHook = std::sync::Arc::new(move |info| {
            seen_hook.lock().push((info.role, info.index));
        });
        let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), Some(hook)).unwrap();
        pools.start_subscriptions().unwrap();
        pools.shutdown();
        let mut got = seen.lock().clone();
        got.sort_by_key(|(role, idx)| (*role as u32, *idx));
        assert_eq!(
            got,
            vec![
                (SdkThreadRole::Io, 0),
                (SdkThreadRole::Control, 0),
                (SdkThreadRole::Business, 0),
                (SdkThreadRole::Subscription, 0),
            ]
        );
    }

    #[test]
    fn shutdown_cannot_miss_a_concurrent_first_subscription() {
        let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 2).unwrap(), None).unwrap();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                start.wait();
                pools.start_subscriptions()
            });
            start.wait();
            pools.shutdown_io_and_signal_callbacks();
            match first.join().unwrap() {
                Ok(()) => assert_eq!(
                    pools.subscription_threads.worker_count(),
                    DEFAULT_SUBSCRIPTION_WORKERS
                ),
                Err(e) => {
                    assert_eq!(e.code, ErrorCode::Disconnected);
                    assert_eq!(pools.subscription_threads.worker_count(), 0);
                }
            }
            assert!(pools.subscription_threads.state.lock().closed);
        });
        assert!(pools.start_subscriptions().is_err());
        pools.shutdown();
        assert_eq!(pools.subscription_threads.worker_count(), 0);
    }

    #[test]
    fn shutdown_drains_admitted_serial_bursts_and_rejects_late_jobs() {
        let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
        let lane = &pools.results;
        let (release, gate) = std::sync::mpsc::channel();
        let (tx, rx) = std::sync::mpsc::channel();
        lane.enqueue(1, lane.reserve(1).unwrap(), move || gate.recv().unwrap());
        for n in 0..40 {
            let tx = tx.clone();
            lane.enqueue(1, lane.reserve(1).unwrap(), move || tx.send(n).unwrap());
        }
        pools.shutdown_io_and_signal_callbacks();
        for key in [1, 2] {
            let tx = tx.clone();
            lane.enqueue(key, lane.reserve(1).unwrap(), move || tx.send(99).unwrap());
        }
        release.send(()).unwrap();
        pools.shutdown();
        assert!(lane.serial.lock().is_empty());
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            (0..40).collect::<Vec<_>>()
        );
    }

    #[test]
    fn shutdown_io_and_signal_callbacks_does_not_block_on_active_callback() {
        let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        pools
            .business
            .enqueue(1, pools.business.reserve(1).unwrap(), move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let begin = std::time::Instant::now();
        pools.shutdown_io_and_signal_callbacks();
        assert!(begin.elapsed() < std::time::Duration::from_millis(500));
        assert!(pools.io.handle().is_err());
        let _ = release_tx.send(());
        pools.shutdown();
    }

    #[test]
    fn enqueue_with_after_runs_after_releasing_permits_and_idle_serial_key() {
        let pools = SdkPools::new(WorkerCounts::validate(1, 1, 1, 1).unwrap(), None).unwrap();
        let lane = pools.business.clone();
        let initial_slots = lane.incoming_slots.available_permits();
        let (tx, rx) = std::sync::mpsc::channel();
        let lane_in_after = lane.clone();
        assert!(lane.enqueue_with_after(
            7,
            lane.reserve_incoming(64).unwrap(),
            || {},
            move || {
                tx.send((
                    lane_in_after.serial_busy(7),
                    lane_in_after.incoming_slots.available_permits(),
                ))
                .unwrap();
            },
        ));
        let (busy, slots_after) = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
        assert!(!busy);
        assert_eq!(slots_after, initial_slots);
        pools.shutdown();
    }
}

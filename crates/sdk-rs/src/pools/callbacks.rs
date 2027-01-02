//! Bounded callback worker threads, serial ordering queues, and lane byte/slot budgets.
use super::super::{
    CALLBACK_INCOMING_BYTES, CALLBACK_PAYLOAD_OVERHEAD, CALLBACK_RESULT_BYTES, CALLBACK_SLOTS,
    Error, Reply, ResourceCause, ResourceKind, disconnected, io_error, resource_error,
};
use super::{SdkThreadRole, ThreadStartHook, invoke_thread_start_hook};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    sync::{Arc, Weak},
    thread::JoinHandle,
};

pub(in crate::engine::application) type CallbackReservation = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);

type SerialQueue = Mutex<HashMap<usize, VecDeque<Job>>>;

pub(in crate::engine::application) struct Job {
    serial: usize,
    queue: Weak<SerialQueue>,
    pub(in crate::engine::application) action: Box<dyn FnOnce() + Send>,
    pub(in crate::engine::application) after: Option<Box<dyn FnOnce() + Send>>,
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
pub(in crate::engine::application) struct ThreadCallbacks {
    pub(super) state: Mutex<ReadyState>,
    wake: Vec<Condvar>,
    kind: &'static str,
    role: SdkThreadRole,
    hook: Option<ThreadStartHook>,
}

pub(super) struct ReadyState {
    // Empty until the entire pool starts. Shutdown closes admission before
    // taking the handles, so a later registration cannot restart the pool.
    threads: Vec<JoinHandle<()>>,
    backlog: VecDeque<Job>,
    // A worker enters this stack only after draining the backlog. Reusing the
    // last idle worker keeps a light stream local without tying a handler to it.
    idle: Vec<usize>,
    assigned: Vec<Option<Job>>,
    pub(super) closed: bool,
}

fn run_callback_worker(
    worker_pool: Arc<ThreadCallbacks>,
    kind: &'static str,
    role: SdkThreadRole,
    index: usize,
    thread_hook: Option<ThreadStartHook>,
    name_for_hook: String,
    wait: std::sync::mpsc::Receiver<()>,
) {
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
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(action)).is_err() {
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
                && std::panic::catch_unwind(std::panic::AssertUnwindSafe(after)).is_err()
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
}

impl ThreadCallbacks {
    pub(in crate::engine::application) fn new(
        kind: &'static str,
        role: SdkThreadRole,
        workers: usize,
        hook: Option<ThreadStartHook>,
    ) -> Result<Arc<Self>, Error> {
        let pool = Self::unstarted(kind, role, workers, hook);
        pool.start()?;
        Ok(pool)
    }

    pub(super) fn unstarted(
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

    pub(in crate::engine::application) fn start(self: &Arc<Self>) -> Result<(), Error> {
        // First use, admission and shutdown share a lock. No worker touches
        // the queue until every spawn succeeds, so a failed start is retryable.
        let mut state = self.state.lock();
        if state.closed {
            return Err(disconnected());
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
                    run_callback_worker(
                        worker_pool,
                        kind,
                        role,
                        index,
                        thread_hook,
                        name_for_hook,
                        wait,
                    );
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

    pub(in crate::engine::application) fn pop(&self, index: usize) -> Option<Job> {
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

    pub(in crate::engine::application) fn request_shutdown(&self) {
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

    pub(in crate::engine::application) fn shutdown(&self) {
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
pub(in crate::engine::application) struct IncomingLimit {
    pub(in crate::engine::application) kind: ResourceKind,
    pub(in crate::engine::application) cause: ResourceCause,
    pub(in crate::engine::application) used: u64,
    pub(in crate::engine::application) limit: u64,
    pub(in crate::engine::application) requested: u64,
}

/// Logical callback lane with independent slot/byte budgets and serial ordering.
pub(in crate::engine::application) struct Callbacks {
    pub(super) serial: Arc<SerialQueue>,
    pub(in crate::engine::application) ready: Arc<ThreadCallbacks>,
    slots_limit: usize,
    incoming_bytes_limit: usize,
    result_bytes_limit: usize,
    pub(in crate::engine::application) loss_slots: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine::application) incoming_slots: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine::application) incoming_bytes: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) slots: Arc<tokio::sync::Semaphore>,
    pub(in crate::engine) bytes: Arc<tokio::sync::Semaphore>,
}

impl Callbacks {
    pub(in crate::engine::application) fn new(ready: Arc<ThreadCallbacks>) -> Arc<Self> {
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
    pub(in crate::engine::application) fn new_with_limits(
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

    pub(in crate::engine::application) fn reserve(
        &self,
        bytes: usize,
    ) -> Result<CallbackReservation, Error> {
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

    pub(in crate::engine::application) fn reserve_result_bytes(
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

    pub(in crate::engine::application) fn charge_result_bytes(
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

    pub(in crate::engine::application) fn reserve_loss(
        &self,
    ) -> Result<CallbackReservation, Error> {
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

    pub(in crate::engine::application) fn reserve_incoming(
        &self,
        bytes: usize,
    ) -> Result<CallbackReservation, Error> {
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
    pub(in crate::engine::application) fn reserve_invocation(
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

    pub(in crate::engine::application) fn serial_busy(&self, key: usize) -> bool {
        self.serial.lock().contains_key(&key)
    }

    pub(in crate::engine::application) fn enqueue(
        &self,
        serial_key: usize,
        reservation: CallbackReservation,
        action: impl FnOnce() + Send + 'static,
    ) -> bool {
        self.enqueue_job(serial_key, reservation, Box::new(action), None)
    }

    pub(in crate::engine::application) fn enqueue_with_after(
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

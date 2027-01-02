//! Reactor ownership, bounded cross-thread work and independent close acknowledgements.
//! Jobs contain execution-layer objects only. No reactor waits synchronously for another.
use crate::{Runtime, SessionHandle, global::SessionRecord, limits::*};
use someipx_ipc::{Error, ErrorCode, TerminationReason};
use std::{
    marker::PhantomData,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, ThreadId},
    time::Instant,
};
use tokio::sync::{mpsc, oneshot};

type Job = Box<dyn FnOnce(&Runtime) + Send>;
type Cleanup = (SessionHandle, TerminationReason);

pub(crate) struct Mailbox {
    thread: ThreadId,
    jobs: mpsc::Sender<(Instant, Job)>,
    closes: mpsc::Sender<Cleanup>,
    data: Arc<tokio::sync::Semaphore>,
    local: AtomicU64,
    remote: AtomicU64,
    ipc_received: AtomicU64,
    queued_ns: AtomicU64,
    max_ns: AtomicU64,
    cleanup: AtomicU64,
}

impl Mailbox {
    /// Submit a fire-and-forget job onto the shard's standard job lane without
    /// blocking a reactor thread. If the channel is momentarily full, spills to
    /// an async send when inside a Tokio runtime or blocks on a sync thread.
    pub(crate) fn submit_background(&self, job: Job) {
        let entry = (Instant::now(), job);
        match self.jobs.try_send(entry) {
            Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => {}
            Err(mpsc::error::TrySendError::Full(entry)) => {
                let tx = self.jobs.clone();
                let _ = thread::Builder::new()
                    .name("someipx-shard-spill".into())
                    .spawn(move || {
                        let _ = tx.blocking_send(entry);
                    });
            }
        }
    }

    pub(crate) fn local(&self) -> bool {
        self.thread == thread::current().id()
    }

    pub(crate) fn stopped(&self) -> bool {
        self.jobs.is_closed()
    }

    pub(crate) fn metrics(&self) -> serde_json::Value {
        serde_json::json!({
            "inline": self.local.load(Ordering::Relaxed),
            "ipc_received": self.ipc_received.load(Ordering::Relaxed),
            "received": self.remote.load(Ordering::Relaxed),
            "wait_ns": self.queued_ns.load(Ordering::Relaxed),
            "max_wait_ns": self.max_ns.load(Ordering::Relaxed),
            "queued": self.jobs.max_capacity() - self.jobs.capacity(),
            "capacity": self.jobs.max_capacity(),
            "bytes": someipx_ipc::IPC_QUEUE_BYTES - self.data.available_permits(),
            "cleanups": self.cleanup.load(Ordering::Relaxed),
            "closing": self.closes.max_capacity() - self.closes.capacity(),
            "stopped": self.stopped(),
        })
    }
}

/// Created, polled and dropped on the owning reactor only.
pub struct ShardDriver {
    runtime: Arc<Runtime>,
    index: usize,
    jobs: mpsc::Receiver<(Instant, Job)>,
    closes: mpsc::Receiver<Cleanup>,
    _local: PhantomData<Rc<()>>,
}

impl ShardDriver {
    pub async fn step(&mut self) {
        let mailbox = self.runtime.shards[self.index].owner.get().unwrap();
        tokio::select! {
            Some((session, reason)) = self.closes.recv() => {
                self.runtime.clean_one(self.index, &session.0, reason);
            }
            Some((at, job)) = self.jobs.recv() => {
                let wait = at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                mailbox.remote.fetch_add(1, Ordering::Relaxed);
                mailbox.queued_ns.fetch_add(wait, Ordering::Relaxed);
                mailbox.max_ns.fetch_max(wait, Ordering::Relaxed);
                job(&self.runtime);
            }
        }
    }
}

impl Drop for ShardDriver {
    fn drop(&mut self) {
        // A stopped owner never hands partially executed commands to a replacement.
        // Closing wakes blocked submitters. Discard queued jobs (including permits
        // and result senders), finish every accepted close and signal the supervisor.
        self.jobs.close();
        self.closes.close();
        while self.jobs.try_recv().is_ok() {}
        while let Ok((session, reason)) = self.closes.try_recv() {
            self.runtime.clean_one(self.index, &session.0, reason);
        }
        if !self.runtime.is_stopping() {
            self.runtime.worker_failed.notify_one();
        }
    }
}

fn stopped() -> Error {
    Error::new(ErrorCode::Disconnected, "domain worker stopped")
}

impl Runtime {
    pub fn bind_shard(self: &Arc<Self>, index: usize) -> ShardDriver {
        let (tx, jobs) = mpsc::channel(WORKER_INBOX_ITEMS);
        // Each session can own exactly one outstanding close per shard. The
        // session table retains its slot until the last acknowledgement.
        let (close_tx, closes) = mpsc::channel(self.max_sessions() + MAX_NETWORK_SESSIONS);
        let mailbox = Mailbox {
            thread: thread::current().id(),
            jobs: tx,
            closes: close_tx,
            data: Arc::new(tokio::sync::Semaphore::new(someipx_ipc::IPC_QUEUE_BYTES)),
            local: AtomicU64::new(0),
            remote: AtomicU64::new(0),
            ipc_received: AtomicU64::new(0),
            queued_ns: AtomicU64::new(0),
            max_ns: AtomicU64::new(0),
            cleanup: AtomicU64::new(0),
        };
        assert!(
            self.shards[index].owner.set(mailbox).is_ok(),
            "duplicate shard owner"
        );
        ShardDriver {
            runtime: self.clone(),
            index,
            jobs,
            closes,
            _local: PhantomData,
        }
    }

    pub async fn worker_failure(&self) {
        self.worker_failed.notified().await;
    }

    pub(crate) fn remote_owner(&self, index: usize) -> Option<&Mailbox> {
        self.shards[index].owner.get().filter(|m| !m.local())
    }

    // Only the configuration thread, supervisor and bounded diagnostic work
    // outside the reactors may use this synchronous interface.
    pub(crate) fn control<T: Send + 'static>(
        &self,
        index: usize,
        op: impl FnOnce(&Runtime) -> T + Send + 'static,
    ) -> Result<T, Error> {
        let Some(owner) = self.remote_owner(index) else {
            return Ok(op(self));
        };
        assert!(
            !self
                .shards
                .iter()
                .any(|s| s.owner.get().is_some_and(Mailbox::local)),
            "reactor cannot block on another shard"
        );
        let (tx, rx) = oneshot::channel();
        owner
            .jobs
            .blocking_send((
                Instant::now(),
                Box::new(move |rt| {
                    let _ = tx.send(op(rt));
                }),
            ))
            .map_err(|_| stopped())?;
        rx.blocking_recv().map_err(|_| stopped())
    }

    /// Async control dispatch onto shard `index` without blocking any OS thread.
    pub(crate) async fn control_async<T: Send + 'static>(
        &self,
        index: usize,
        op: impl FnOnce(&Runtime) -> T + Send + 'static,
    ) -> Result<T, Error> {
        let Some(owner) = self.remote_owner(index) else {
            return Ok(op(self));
        };
        let (tx, rx) = oneshot::channel();
        owner
            .jobs
            .send((
                Instant::now(),
                Box::new(move |rt| {
                    let _ = tx.send(op(rt));
                }),
            ))
            .await
            .map_err(|_| stopped())?;
        rx.await.map_err(|_| stopped())
    }

    pub(crate) async fn on_owner<T: Send + 'static>(
        &self,
        index: usize,
        weight: usize,
        op: impl FnOnce(&Runtime) -> T + Send + 'static,
    ) -> Result<T, Error> {
        let Some(owner) = self.remote_owner(index) else {
            if let Some(m) = self.shards[index].owner.get() {
                m.local.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(op(self));
        };
        if weight > someipx_ipc::IPC_QUEUE_BYTES {
            return Err(Error::resource_exhausted(
                someipx_ipc::ResourceCause::SingleItemTooLarge,
                "worker byte budget",
            ));
        }
        let bytes = owner
            .data
            .clone()
            .acquire_many_owned(weight as u32)
            .await
            .map_err(|_| stopped())?;
        let permit = owner.jobs.reserve().await.map_err(|_| stopped())?;
        let (tx, rx) = oneshot::channel();
        permit.send((
            Instant::now(),
            Box::new(move |rt| {
                if weight > 0 {
                    rt.shards[index]
                        .owner
                        .get()
                        .unwrap()
                        .ipc_received
                        .fetch_add(1, Ordering::Relaxed);
                }
                let result = op(rt);
                drop(bytes);
                let _ = tx.send(result);
            }),
        ));
        rx.await.map_err(|_| stopped())
    }

    pub fn disconnect_with_reason(&self, session: &SessionHandle, reason: TerminationReason) {
        let record = &session.0;
        if !record.alive.swap(false, Ordering::SeqCst) {
            return;
        }
        let mask = record.touched_shards.load(Ordering::SeqCst);
        record.cleaning.store(mask, Ordering::Release);
        if mask == 0 {
            self.finish_disconnect(record, reason);
            return;
        }
        for index in 0..self.shards.len() {
            if mask & (1 << index) == 0 {
                continue;
            }
            if let Some(owner) = self.remote_owner(index) {
                match owner.closes.try_send((session.clone(), reason)) {
                    Ok(()) => continue,
                    Err(mpsc::error::TrySendError::Closed(_)) => {} // exclusive post-exit reclamation
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        unreachable!("duplicate session close")
                    }
                }
            }
            self.clean_one(index, record, reason);
        }
    }

    fn clean_one(&self, index: usize, record: &Arc<SessionRecord>, reason: TerminationReason) {
        let slot = &self.shards[index];
        slot.lock()
            .cleanup_disconnected_session(&self.global, record, reason);
        if let Some(m) = slot.owner.get() {
            m.cleanup.fetch_add(1, Ordering::Relaxed);
        }
        let bit = 1u16 << index;
        let prev = record.cleaning.fetch_and(!bit, Ordering::AcqRel);
        assert_ne!(prev & bit, 0, "duplicate shard acknowledgement");
        if prev == bit {
            self.finish_disconnect(record, reason);
        }
    }
}

impl SessionHandle {
    pub async fn disconnected(&self) {
        let done = self.0.closed.notified();
        if !self.0.cleaned_up.load(Ordering::Acquire) {
            done.await;
        }
    }
}

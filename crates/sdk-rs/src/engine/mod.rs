//! Async SDK with shared process-wide I/O and callback workers. Explicit blocking waits run
//! only on application threads; submit never waits for socket readiness or capacity.
use parking_lot::{Condvar, Mutex};
#[allow(unused_imports)]
use someipx_ipc::{
    Command, EncodedFrame, Error as IpcError, ErrorCode, Event, Frame, IPC_QUEUE_BYTES, Lane,
    MAX_FRAME, Payload, Reply, Request, ResourceCause, ServerMessage, ServiceKey, Session,
    SubscriptionState, encode_frame, monotonic_ns, read_message_async,
};
#[cfg(all(test, unix))]
#[allow(unused_imports)]
use someipx_ipc::{
    Handle, read_frame, read_frame_async, write_frame, write_frame_async, write_message_async,
};
use someipx_observability as app_log;
use someipx_observability::resource::{RejectionTracker, ResourceKind, ResourceReason};
use someipx_wire::e2e::E2eStatus;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// Public SDK error type. Carries `e2e` status when a protected call fails
/// locally (for example, `NoNewData` on timeout); IPC wire errors do not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub message: String,
    pub resource_cause: Option<ResourceCause>,
    pub e2e: Option<E2eStatus>,
}

impl Error {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            resource_cause: None,
            e2e: None,
        }
    }

    pub fn resource_exhausted(cause: ResourceCause, message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ResourceExhausted,
            message: message.into(),
            resource_cause: Some(cause),
            e2e: None,
        }
    }
}

impl From<IpcError> for Error {
    fn from(error: IpcError) -> Self {
        Self {
            code: error.code,
            message: error.message,
            resource_cause: error.resource_cause,
            e2e: None,
        }
    }
}

impl Error {
    #[cfg(unix)]
    pub(super) fn to_ipc(&self) -> IpcError {
        IpcError {
            code: self.code.clone(),
            message: self.message.clone(),
            resource_cause: self.resource_cause,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

#[path = "../local_transport.rs"]
mod local_transport;

pub(super) fn resource_reason(cause: ResourceCause) -> ResourceReason {
    match cause {
        ResourceCause::ItemsExhausted => ResourceReason::ItemsExhausted,
        ResourceCause::BytesExhausted => ResourceReason::BytesExhausted,
        ResourceCause::SingleItemTooLarge => ResourceReason::SingleItemTooLarge,
        ResourceCause::IdSpaceExhausted => ResourceReason::IdSpaceExhausted,
        ResourceCause::AllocFailed => ResourceReason::AllocFailed,
    }
}

pub(super) fn resource_error(cause: ResourceCause, message: &str) -> Error {
    Error::resource_exhausted(cause, message)
}

fn disconnected() -> Error {
    Error::new(
        ErrorCode::Disconnected,
        "connection ended; no automatic replay",
    )
}

fn timeout() -> Error {
    Error::new(
        ErrorCode::Timeout,
        "local wait expired; remote execution may have occurred",
    )
}

fn io_error(e: std::io::Error) -> Error {
    Error::new(ErrorCode::Transport, e.to_string())
}

struct CompletionState {
    result: Option<Result<Reply, Error>>,
    waker: Option<Waker>,
}

struct Completion {
    state: Mutex<CompletionState>,
    changed: Condvar,
}

impl Completion {
    fn new() -> Self {
        Self {
            state: Mutex::new(CompletionState {
                result: None,
                waker: None,
            }),
            changed: Condvar::new(),
        }
    }

    fn finish(&self, result: Result<Reply, Error>) {
        let wake = {
            let mut s = self.state.lock();
            if s.result.is_some() {
                return;
            }
            s.result = Some(result);
            s.waker.take()
        };
        self.changed.notify_all();
        if let Some(w) = wake {
            w.wake();
        }
    }
}

pub struct Operation {
    pub id: u64,
    completion: Arc<Completion>,
    owner: std::sync::Weak<Inner>,
}

impl Future for Operation {
    type Output = Result<Reply, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = self.completion.state.lock();
        if let Some(result) = state.result.take() {
            Poll::Ready(result)
        } else {
            state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl Operation {
    /// Block until completion or `deadline`. Returns `Some(result)` if completed,
    /// or `None` if `deadline` elapsed (keeping the `Operation` registered so the
    /// caller can hand it to an async orphan reaper).
    pub(super) fn wait_borrowed(&mut self, deadline: Duration) -> Option<Result<Reply, Error>> {
        let end = Instant::now().checked_add(deadline)?;
        let mut s = self.completion.state.lock();
        loop {
            if let Some(result) = s.result.take() {
                return Some(result);
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            self.completion.changed.wait_for(&mut s, remaining);
        }
    }

    pub fn wait(mut self, deadline: Duration) -> Result<Reply, Error> {
        self.wait_borrowed(deadline)
            .unwrap_or_else(|| Err(timeout()))
    }

    #[cfg(all(test, unix))]
    pub async fn wait_async(self, deadline: Duration) -> Result<Reply, Error> {
        tokio::time::timeout(deadline, self)
            .await
            .map_err(|_| timeout())?
    }
}

mod reactor {
    use std::sync::atomic::AtomicUsize;
    pub static CLIENTS: AtomicUsize = AtomicUsize::new(0);
}

#[path = "../methods.rs"]
mod methods;
use methods::{DirectDeadlines, Submission};

struct Queued {
    written: usize,
    sampled_reply: bool,
    frame: EncodedFrame,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Queued {
    fn start_write(&mut self) {
        if self.sampled_reply {
            self.frame.stamp_reply_write(monotonic_ns());
            self.sampled_reply = false;
        }
    }
}

/// Per-lane write serialization lock keeps `try_write_vectored` and channel
/// enqueue ordered without blocking incoming reply handling or timers under
/// `Inner::submit`. `outstanding` covers the writer's active frame so removing
/// a job from the channel cannot allow overtaking.
struct SendLane {
    write_lock: Mutex<()>,
    queue: tokio::sync::mpsc::Sender<Queued>,
    stream: std::sync::Weak<local_transport::Output>,
    outstanding: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    io_thread: Arc<std::sync::OnceLock<std::thread::ThreadId>>,
}

struct SendSlot<'a> {
    slot: tokio::sync::mpsc::Permit<'a, Queued>,
    lane: &'a SendLane,
    _guard: parking_lot::MutexGuard<'a, ()>,
}

impl SendSlot<'_> {
    fn send(self, mut job: Queued, try_direct: bool) -> Result<(), Error> {
        use std::sync::atomic::Ordering;
        if try_direct && self.lane.outstanding.load(Ordering::Acquire) == 0 {
            job.start_write();
            let parts = slices(&job.frame);
            let active = if job.frame.payload.is_empty() {
                &parts[..1]
            } else {
                &parts[..]
            };
            match self
                .lane
                .stream
                .upgrade()
                .ok_or_else(disconnected)?
                .try_write_vectored(active)
            {
                Ok(0) => return Err(io_error(std::io::ErrorKind::WriteZero.into())),
                Ok(n) if n == job.frame.wire_len() => return Ok(()),
                Ok(n) => job.written = n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(io_error(e)),
            }
        }
        self.lane.outstanding.fetch_add(1, Ordering::Release);
        self.slot.send(job);
        Ok(())
    }
}

fn slices(frame: &EncodedFrame) -> [std::io::IoSlice<'_>; 2] {
    [
        std::io::IoSlice::new(frame.head()),
        std::io::IoSlice::new(&frame.payload),
    ]
}

async fn drain_frame(stream: &local_transport::Output, job: &Queued) -> std::io::Result<()> {
    let mut parts = slices(&job.frame);
    let mut left = if job.frame.payload.is_empty() {
        &mut parts[..1]
    } else {
        &mut parts[..]
    };
    std::io::IoSlice::advance_slices(&mut left, job.written);
    let mut deadline: Option<tokio::time::Instant> = None;
    while left.iter().any(|part| !part.is_empty()) {
        match stream.try_write_vectored(left) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => std::io::IoSlice::advance_slices(&mut left, n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let until = *deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(2));
                tokio::time::timeout_at(until, stream.writable())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write deadline")
                    })??;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl SendLane {
    fn new(
        stream: impl Into<local_transport::Output>,
    ) -> (
        Self,
        Arc<local_transport::Output>,
        tokio::sync::mpsc::Receiver<Queued>,
    ) {
        let (queue, rx) = tokio::sync::mpsc::channel(128);
        // Only I/O tasks own the stream. A retained closed Client must not
        // keep the daemon session alive after its I/O tasks exit.
        let stream = Arc::new(stream.into());
        (
            Self {
                write_lock: Mutex::new(()),
                queue,
                stream: Arc::downgrade(&stream),
                outstanding: Arc::new(0.into()),
                #[cfg(test)]
                io_thread: Arc::new(std::sync::OnceLock::new()),
            },
            stream,
            rx,
        )
    }

    // Reserve a continuation slot under this lane's write lock before registering
    // or touching the stream; a short write can never strand a partial IPC frame.
    fn reserve_write(&self) -> Result<SendSlot<'_>, Error> {
        let guard = self.write_lock.lock();
        let slot = self.queue.try_reserve().map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                resource_error(ResourceCause::ItemsExhausted, "SDK lane queue full")
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => disconnected(),
        })?;
        Ok(SendSlot {
            slot,
            lane: self,
            _guard: guard,
        })
    }

    #[cfg(all(test, unix))]
    fn send(&self, job: Queued, try_direct: bool) -> Result<(), Error> {
        self.reserve_write()?.send(job, try_direct)
    }
}

struct Inner {
    session: Session,
    local_client_id: u16,
    e2e_client_ids: std::collections::BTreeMap<String, u16>,
    app_name: String,
    io: Arc<application::IoPool>,
    rejections: RejectionTracker,
    // Installed before Application publishes its first method registration.
    application: std::sync::OnceLock<std::sync::Weak<application::Inner>>,
    submit: Mutex<Submission>,
    direct_deadlines: Mutex<DirectDeadlines>,
    earlier_deadline: tokio::sync::Notify,
    control: SendLane,
    data: SendLane,
    control_budget: Arc<tokio::sync::Semaphore>,
    data_budget: Arc<tokio::sync::Semaphore>,
    control_events: EventSender,
    data_events: EventSender,
    closed: std::sync::atomic::AtomicBool,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Inner {
    pub(super) fn report_rejection(
        &self,
        kind: ResourceKind,
        cause: ResourceCause,
        detail: std::fmt::Arguments<'_>,
    ) {
        self.rejections.record_rejection(
            kind,
            resource_reason(cause),
            format_args!(
                "boot={} session={} app={} path=centralized {detail}",
                self.session.boot, self.session.id, self.app_name
            ),
        );
    }

    #[inline]
    pub(super) fn maybe_recover(&self, kind: ResourceKind, cause: ResourceCause) {
        if self.rejections.has_active() {
            self.rejections
                .record_recovered(kind, resource_reason(cause));
        }
    }

    fn warn(&self, target: &'static str, args: std::fmt::Arguments<'_>) {
        app_log::warn(
            target,
            format_args!(
                "boot={} session={} app={} {args}",
                self.session.boot, self.session.id, self.app_name
            ),
        );
    }

    fn info(&self, target: &'static str, args: std::fmt::Arguments<'_>) {
        app_log::info(
            target,
            format_args!(
                "boot={} session={} app={} {args}",
                self.session.boot, self.session.id, self.app_name
            ),
        );
    }

    fn error(&self, target: &'static str, args: std::fmt::Arguments<'_>) {
        app_log::error(
            target,
            format_args!(
                "boot={} session={} app={} {args}",
                self.session.boot, self.session.id, self.app_name
            ),
        );
    }

    fn fail(&self) {
        use std::sync::atomic::Ordering;
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(app) = self.application.get().and_then(std::sync::Weak::upgrade) {
            app.note_client_failed(self);
        }
        let _ = self.stop.send(true);
        self.direct_deadlines.lock().clear();
        let pending = self.submit.lock().disconnect();
        for (id, c) in pending {
            c.finish_disconnected(id, disconnected());
        }
        let _ = self.control_events.try_send(Event::Closed {
            reason: IpcError::new(
                ErrorCode::Disconnected,
                "connection ended; no automatic replay",
            ),
        });
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        reactor::CLIENTS.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        if let Some(i) = self.owner.upgrade() {
            i.submit.lock().remove(self.id);
        }
    }
}

struct QueuedEvent {
    event: Event,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

struct EventSender {
    tx: tokio::sync::mpsc::Sender<QueuedEvent>,
    budget: Arc<tokio::sync::Semaphore>,
}

fn event_channel(capacity: usize) -> (EventSender, tokio::sync::mpsc::Receiver<QueuedEvent>) {
    let (tx, rx) = tokio::sync::mpsc::channel(capacity);
    (
        EventSender {
            tx,
            budget: Arc::new(tokio::sync::Semaphore::new(IPC_QUEUE_BYTES)),
        },
        rx,
    )
}

impl EventSender {
    fn try_send(
        &self,
        event: Event,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<Box<Event>>> {
        use tokio::sync::mpsc::error::TrySendError;
        // Binary payloads retain their receive-budget owner and up to 64 KiB
        // metadata. This queue additionally accounts queued event data.
        let weight = 256
            + match &event {
                Event::Invocation {
                    service, payload, ..
                }
                | Event::Notification {
                    service, payload, ..
                } => payload.len().saturating_add(64 * 1024) + service.domain.capacity(),
                Event::Discovered { service, .. } | Event::Service { service, .. } => {
                    service.domain.capacity()
                }
                Event::Closed { reason } => reason.message.capacity(),
                _ => 0,
            };
        let Ok(permit) = self
            .budget
            .clone()
            .try_acquire_many_owned(u32::try_from(weight).unwrap_or(u32::MAX))
        else {
            return Err(TrySendError::Full(Box::new(event)));
        };
        self.tx
            .try_send(QueuedEvent {
                event,
                _permit: permit,
            })
            .map_err(|error| match error {
                TrySendError::Full(queued) => TrySendError::Full(Box::new(queued.event)),
                TrySendError::Closed(queued) => TrySendError::Closed(Box::new(queued.event)),
            })
    }
}

struct EventQueues {
    control: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<QueuedEvent>>,
    data: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<QueuedEvent>>,
}

impl EventQueues {
    async fn receive(&self) -> Result<Event, Error> {
        tokio::select! {
            biased;
            event = async { self.control.lock().await.recv().await } => {
                event.map(|queued| queued.event).ok_or_else(disconnected)
            }
            event = async { self.data.lock().await.recv().await } => {
                event.map(|queued| queued.event).ok_or_else(disconnected)
            }
        }
    }
}

pub struct Client {
    inner: Arc<Inner>,
    events: Arc<EventQueues>,
}

mod client;
mod lane;

#[path = "../application/mod.rs"]
pub(crate) mod application;

#[cfg(all(test, unix))]
#[path = "../internal_tests/daemon/mod.rs"]
mod daemon_tests;
#[cfg(test)]
#[path = "../internal_tests/engine_tests.rs"]
mod engine_tests;
#[cfg(all(test, unix))]
#[path = "../internal_tests/reactor.rs"]
mod reactor_tests;
#[cfg(all(test, unix))]
#[path = "../internal_tests/session.rs"]
mod session_tests;
#[cfg(all(test, unix))]
#[path = "../internal_tests/support.rs"]
pub(crate) mod test_support;

//! Async SDK with shared process-wide I/O and callback workers. Explicit blocking waits run
//! only on application threads; submit never waits for socket readiness or capacity.
use someipx_ipc::{
    Command, EncodedFrame, Error as IpcError, ErrorCode, Event, Frame, FrameBurst, IPC_QUEUE_BYTES,
    Lane, MAX_FRAME, Payload, ReceiveBuffers, Reply, Request, ResourceCause, ServerMessage,
    ServiceKey, Session, SubscriptionState, buffered_lane, encode_frame, monotonic_ns,
    read_message_async, read_message_budgeted,
};
#[cfg(all(test, unix))]
use someipx_ipc::{
    Handle, read_frame, read_frame_async, write_frame, write_frame_async, write_message_async,
};
#[cfg(unix)]
use someipx_ipc::{rights, tune_data_socket};
use someipx_wire::e2e::E2eStatus;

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
use someipx_observability as app_log;
use someipx_observability::resource::{RejectionTracker, ResourceKind, ResourceReason};
#[path = "local_transport.rs"]
mod local_transport;
use parking_lot::{Condvar, Mutex};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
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
    pub fn wait(self, deadline: Duration) -> Result<Reply, Error> {
        let end = Instant::now().checked_add(deadline).ok_or_else(timeout)?;
        let mut s = self.completion.state.lock();
        loop {
            if let Some(result) = s.result.take() {
                return result;
            }
            let remaining = end.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(timeout());
            }
            self.completion.changed.wait_for(&mut s, remaining);
        }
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
#[path = "methods.rs"]
mod methods;
use methods::{Pending, Submission};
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
/// The submit lock serializes producers. This count also covers the writer's
/// current frame, so removing a job from the channel cannot allow overtaking.
struct SendLane {
    queue: tokio::sync::mpsc::Sender<Queued>,
    stream: std::sync::Weak<local_transport::Output>,
    outstanding: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    io_thread: Arc<std::sync::OnceLock<std::thread::ThreadId>>,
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
    // Called with the submit lock held. Reserve a continuation slot before
    // touching the stream; a short write can never strand a partial IPC frame.
    fn send(&self, mut job: Queued, try_direct: bool) -> Result<(), Error> {
        use std::sync::atomic::Ordering;
        let slot = self.queue.try_reserve().map_err(|e| match e {
            tokio::sync::mpsc::error::TrySendError::Full(_) => {
                resource_error(ResourceCause::ItemsExhausted, "SDK lane queue full")
            }
            tokio::sync::mpsc::error::TrySendError::Closed(_) => disconnected(),
        })?;
        if try_direct && self.outstanding.load(Ordering::Acquire) == 0 {
            job.start_write();
            let parts = slices(&job.frame);
            let active = if job.frame.payload.is_empty() {
                &parts[..1]
            } else {
                &parts[..]
            };
            match self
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
        self.outstanding.fetch_add(1, Ordering::Release);
        slot.send(job);
        Ok(())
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
        let _ = self.stop.send(true);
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
        tokio::select! {biased;event=async{self.control.lock().await.recv().await}=>event.map(|queued| queued.event).ok_or_else(disconnected),event=async{self.data.lock().await.recv().await}=>event.map(|queued| queued.event).ok_or_else(disconnected)}
    }
}
pub struct Client {
    inner: Arc<Inner>,
    events: Arc<EventQueues>,
}
async fn read_handshake(
    stream: &mut local_transport::Stream,
) -> std::io::Result<Frame<ServerMessage>> {
    #[cfg(unix)]
    let stream = &mut rights::ControlReader::plain(stream);
    read_message_async(stream, MAX_FRAME).await
}
fn start_lane(
    lane: &SendLane,
    stream: Arc<local_transport::Output>,
    inner: &Arc<Inner>,
    mut queue: tokio::sync::mpsc::Receiver<Queued>,
    physical: Lane,
    runtime: &tokio::runtime::Handle,
) -> Result<(), Error> {
    #[cfg(unix)]
    let mut reader =
        (physical != Lane::Control).then(|| buffered_lane(local_transport::Reader(stream.clone())));
    #[cfg(not(unix))]
    let mut reader = Some(buffered_lane(local_transport::Reader(stream.clone())));
    #[cfg(unix)]
    let control_socket = stream.clone();
    let writer = stream;
    let outstanding = lane.outstanding.clone();
    let weak = Arc::downgrade(inner);
    let mut stop = inner.stop.subscribe();
    runtime.spawn(async move {
        loop {
            let mut frame = tokio::select! {
                biased;
                _=stop.changed()=>break,
                job=queue.recv()=>match job { Some(job)=>job,None=>break },
            };
            frame.start_write();
            let sent = tokio::select! {
                biased;
                _=stop.changed()=>break,
                result=drain_frame(&writer,&frame)=>result,
            };
            let failure = sent.err().map(|e| e.kind());
            if let Some(kind) = failure {
                if let Some(i) = weak.upgrade() {
                    i.warn(
                        "sdk.ipc",
                        format_args!("stage=write lane={physical:?} io={kind:?}"),
                    );
                }
                break;
            }
            outstanding.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
        if let Some(inner) = weak.upgrade() {
            inner.fail();
        }
    });
    let weak = Arc::downgrade(inner);
    let mut stop = inner.stop.subscribe();
    let buffers = ReceiveBuffers::new(IPC_QUEUE_BYTES);
    #[cfg(test)]
    let io_thread = lane.io_thread.clone();
    let receive = async move {
        #[cfg(test)]
        let _ = io_thread.set(std::thread::current().id());
        let mut burst = FrameBurst::default();
        loop {
            let read = async {
                #[cfg(unix)]
                if physical == Lane::Control {
                    let socket = &control_socket.0;
                    let mut control = rights::ControlReader::new(socket);
                    let mut received =
                        read_message_budgeted::<ServerMessage>(&mut control, &buffers, physical)
                            .await?;
                    match (&mut received.frame.value, control.finish()) {
                        (ServerMessage::Event(Event::DirectAttach { endpoint, grant }), fd) => {
                            if (grant.channel == grant.generation) != fd.is_some() {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "missing or extra SCM_RIGHTS fd for DirectAttach",
                                ));
                            }
                            *endpoint = fd.map(Arc::new);
                        }
                        (_, Some(_)) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "unexpected SCM_RIGHTS fd on control lane",
                            ));
                        }
                        (_, None) => {}
                    }
                    return Ok(received);
                }
                let Some(reader) = reader.as_mut() else {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                };
                read_message_budgeted::<ServerMessage>(reader, &buffers, physical).await
            };
            let received =
                tokio::select! {biased;_=stop.changed()=>break,result=burst.receive(read)=>result};
            let Some(inner) = weak.upgrade() else { break };
            let frame = match received {
                Ok(received)
                    if received.frame.lane == physical
                        && received.frame.value.expected_lane() == physical =>
                {
                    let mut frame = received.frame;
                    if received.rejected {
                        inner.report_rejection(
                            ResourceKind::SdkReceiveBytes,
                            ResourceCause::BytesExhausted,
                            format_args!("stage=receive limit={IPC_QUEUE_BYTES}"),
                        );
                        frame.value = match frame.value {
                            ServerMessage::Result { id, .. } => ServerMessage::Result {
                                id,
                                result: Err(IpcError::resource_exhausted(
                                    ResourceCause::BytesExhausted,
                                    "SDK receive byte budget",
                                )),
                            },
                            ServerMessage::Event(Event::Notification { .. }) => {
                                ServerMessage::Event(Event::Gap { dropped: 1 })
                            }
                            _ => {
                                inner.warn(
                                    "sdk.ipc",
                                    format_args!(
                                        "stage=receive_budget lane={physical:?} action=disconnect"
                                    ),
                                );
                                inner.fail();
                                break;
                            }
                        };
                    } else {
                        inner.maybe_recover(
                            ResourceKind::SdkReceiveBytes,
                            ResourceCause::BytesExhausted,
                        );
                    }
                    frame
                }
                invalid => {
                    if !inner.closed.load(std::sync::atomic::Ordering::Acquire) {
                        match invalid {
                            Err(e) => inner.warn(
                                "sdk.ipc",
                                format_args!(
                                    "stage=read lane={physical:?} io={:?} detail={e}",
                                    e.kind()
                                ),
                            ),
                            Ok(_) => inner.warn(
                                "sdk.ipc",
                                format_args!("stage=read lane={physical:?} reason=lane_mismatch"),
                            ),
                        }
                    }
                    inner.fail();
                    break;
                }
            };
            match frame.value {
                ServerMessage::Result { id, result } => {
                    static IPC_RESULT_RATE: someipx_observability::KeyedRateLimiter<2> =
                        someipx_observability::KeyedRateLimiter::data_path();
                    if let Err(e) = &result
                        && let Some(suppressed) = IPC_RESULT_RATE.check(0)
                    {
                        inner.warn(
                            "sdk.ipc",
                            format_args!(
                                "stage=result operation={id} lane={physical:?} error={:?}{}",
                                e.code,
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                    // Waking a Future or delivering a callback must never hold the submission lock.
                    let result = result.map_err(Error::from);
                    let was_err = result.as_ref().err().map(|e| e.code.clone());
                    let resolved = inner.submit.lock().complete(id, result, Instant::now());
                    if let Some(c) = resolved {
                        c.deliver(id);
                    } else if let Some(code) = was_err
                        && let Some(suppressed) = IPC_RESULT_RATE.check(1)
                    {
                        inner.warn(
                            "sdk.ipc",
                            format_args!(
                                "stage=unawaited_result operation={id} lane={physical:?} error={code:?}{}",
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                }
                ServerMessage::Event(mut event) => {
                    if let Event::Invocation {
                        timing_ns: Some(t), ..
                    } = &mut event
                    {
                        *t = monotonic_ns();
                    }
                    // Route methods directly from the sole FIFO data reader to
                    // the bounded callback pool. Only admission runs here; user
                    // code always runs on a business worker.
                    if matches!(event, Event::Invocation { .. })
                        && let Some(application) = inner.application.get()
                    {
                        if let Some(app) = application.upgrade() {
                            app.dispatch(&inner, event);
                        }
                        continue;
                    }
                    let target = if matches!(
                        &event,
                        Event::Notification { .. } | Event::Invocation { .. }
                    ) {
                        &inner.data_events
                    } else {
                        &inner.control_events
                    };
                    match target.try_send(event) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(e))
                            if matches!(*e, Event::Notification { .. }) =>
                        {
                            let Event::Notification {
                                service,
                                event,
                                subscription,
                                ..
                            } = *e
                            else {
                                unreachable!()
                            };
                            static LOSS_RATE: someipx_observability::RateLimiter =
                                someipx_observability::RateLimiter::data_path();
                            if let Some(suppressed) = LOSS_RATE.check() {
                                if let Some(sub) = subscription {
                                    inner.warn(
                                        "sdk.loss",
                                        format_args!(
                                            "reason=receive_queue_full domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} subscription={sub}{}",
                                            service.domain,
                                            service.service_id,
                                            service.instance_id,
                                            service.major,
                                            someipx_observability::Suppressed(suppressed)
                                        ),
                                    );
                                } else {
                                    inner.warn(
                                        "sdk.loss",
                                        format_args!(
                                            "reason=receive_queue_full domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}{}",
                                            service.domain,
                                            service.service_id,
                                            service.instance_id,
                                            service.major,
                                            someipx_observability::Suppressed(suppressed)
                                        ),
                                    );
                                }
                            }
                            // Report even if no later event arrives. If the reserved
                            // control queue cannot report loss, terminate explicitly.
                            if inner
                                .control_events
                                .try_send(Event::Gap { dropped: 1 })
                                .is_err()
                            {
                                inner.warn(
                                    "sdk.ipc",
                                    format_args!(
                                        "stage=gap_delivery lane={physical:?} reason=control_queue_full action=disconnect"
                                    ),
                                );
                                inner.fail();
                                break;
                            }
                        }
                        Err(error) => {
                            let reason = match error {
                                tokio::sync::mpsc::error::TrySendError::Full(_) => "queue_full",
                                tokio::sync::mpsc::error::TrySendError::Closed(_) => "queue_closed",
                            };
                            inner.warn("sdk.ipc",format_args!("stage=event_delivery lane={physical:?} reason={reason} action=disconnect"));
                            inner.fail();
                            break;
                        }
                    }
                }
            }
        }
    };
    runtime.spawn(receive);
    Ok(())
}
impl Client {
    pub(super) fn io_handle(&self) -> Result<tokio::runtime::Handle, Error> {
        self.inner.io.handle()
    }
    #[cfg(all(test, unix))]
    pub(super) fn lane_io_threads(
        &self,
    ) -> (Option<std::thread::ThreadId>, Option<std::thread::ThreadId>) {
        (
            self.inner.control.io_thread.get().copied(),
            self.inner.data.io_thread.get().copied(),
        )
    }
    #[cfg(all(test, unix))]
    pub fn reactor_thread_count(&self) -> usize {
        self.inner.io.worker_count()
    }
    #[cfg(all(test, unix))]
    pub fn connect(
        path: impl AsRef<std::path::Path>,
        name: impl Into<String>,
        config: impl Into<String>,
    ) -> Result<Self, Error> {
        let path = path.as_ref().to_owned();
        let name = name.into();
        let config = config.into();
        let io = application::IoPool::new(1, None)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let connect_io = io.clone();
        io.connection_handle()?.spawn(async move {
            let _ = tx.send(Self::connect_internal(path, name, config, connect_io).await);
        });
        rx.recv_timeout(Duration::from_secs(6))
            .map_err(|_| timeout())?
    }
    pub async fn connect_async(
        path: impl AsRef<std::path::Path>,
        name: impl Into<String>,
        config: impl Into<String>,
        io: Arc<application::IoPool>,
    ) -> Result<Self, Error> {
        io.connection_handle()?
            .spawn(Self::connect_internal(
                path.as_ref().to_owned(),
                name.into(),
                config.into(),
                io.clone(),
            ))
            .await
            .map_err(|_| disconnected())?
    }
    async fn connect_internal(
        path: std::path::PathBuf,
        name: String,
        config: String,
        io: Arc<application::IoPool>,
    ) -> Result<Self, Error> {
        use std::sync::atomic::Ordering;
        if reactor::CLIENTS
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                (n < 128).then_some(n + 1)
            })
            .is_err()
        {
            static CLIENT_CAP_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = CLIENT_CAP_RATE.check() {
                app_log::warn(
                    "sdk.connect",
                    format_args!(
                        "app={name:?} endpoint={path:?} stage=client_limit error=ResourceExhausted limit=128{}",
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            return Err(resource_error(
                ResourceCause::ItemsExhausted,
                "SDK client limit (128)",
            ));
        }
        let mut stage = "connect_control";
        let connect = async {
            let mut control = local_transport::connect(&path).await?;
            stage = "attach";
            app_log::info(
                "sdk.connect",
                format_args!("app={name:?} endpoint={path:?} stage={stage}"),
            );
            local_transport::write_message_async(
                &mut control,
                &Request {
                    id: 1,
                    session: None,
                    command: Command::Attach {
                        name: name.clone(),
                        config,
                    },
                },
                Lane::Control,
                MAX_FRAME,
            )
            .await
            .map_err(io_error)?;
            let first = read_handshake(&mut control).await.map_err(io_error)?;
            if first.lane != Lane::Control {
                return Err(Error::new(
                    ErrorCode::InvalidMessage,
                    "attach lane mismatch",
                ));
            }
            let (session, credential) = match first.value {
                ServerMessage::Result {
                    id: 1,
                    result:
                        Ok(Reply::BindRequired {
                            session,
                            credential,
                        }),
                } => (session, credential),
                ServerMessage::Result {
                    result: Err(error), ..
                } => return Err(error.into()),
                _ => {
                    return Err(Error::new(
                        ErrorCode::InvalidMessage,
                        "expected authenticated lane binding",
                    ));
                }
            };
            stage = "connect_data";
            let control_handle = tokio::runtime::Handle::current();
            let data_handle = io.handle()?;
            let data_path = path.clone();
            let data_name = name.clone();
            #[cfg(unix)]
            let control_id = local_transport::peer_identity(&control)?;
            // Connect and bind the data lane inside its target I/O worker so
            // its socket registers with the reactor that will poll it.
            let data = match data_handle
                .spawn(async move {
                    let mut data = local_transport::connect(&data_path)
                        .await
                        .map_err(|e| ("connect_data", e))?;
                    #[cfg(unix)]
                    if let Err(error) = tune_data_socket(&data) {
                        app_log::warn("sdk.ipc", format_args!("stage=data_buffers io={error}"));
                    }
                    app_log::info(
                        "sdk.connect",
                        format_args!("app={data_name:?} endpoint={data_path:?} stage=bind_data"),
                    );
                    #[cfg(unix)]
                    local_transport::verify_peer_identity(&control_id, &data)
                        .map_err(|e| ("bind_data", e))?;
                    local_transport::write_message_async(
                        &mut data,
                        &Request {
                            id: 1,
                            session: Some(session),
                            command: Command::BindData {
                                session,
                                credential,
                            },
                        },
                        Lane::Data,
                        MAX_FRAME,
                    )
                    .await
                    .map_err(|e| ("bind_data", io_error(e)))?;
                    let bound = read_handshake(&mut data)
                        .await
                        .map_err(|e| ("bind_data", io_error(e)))?;
                    if bound.lane != Lane::Data
                        || !matches!(
                            bound.value,
                            ServerMessage::Result {
                                id: 1,
                                result: Ok(Reply::Accepted)
                            }
                        )
                    {
                        return Err((
                            "bind_data",
                            Error::new(ErrorCode::NotOwner, "data lane binding rejected"),
                        ));
                    }
                    Ok(data)
                })
                .await
            {
                Ok(Ok(data)) => data,
                Ok(Err((failed_stage, error))) => {
                    stage = failed_stage;
                    return Err(error);
                }
                Err(_) => return Err(disconnected()),
            };
            stage = "attach_confirmation";
            app_log::info(
                "sdk.connect",
                format_args!("app={name:?} endpoint={path:?} stage={stage}"),
            );
            let ready = read_handshake(&mut control).await.map_err(io_error)?;
            let (local_client_id, e2e_client_ids) = match ready.value {
                ServerMessage::Result {
                    id: 1,
                    result:
                        Ok(Reply::Attached {
                            session: s,
                            local_client_id,
                            e2e_client_ids,
                        }),
                } if ready.lane == Lane::Control && s == session => {
                    (local_client_id, e2e_client_ids)
                }
                _ => {
                    return Err(Error::new(
                        ErrorCode::InvalidMessage,
                        "dual lane attach incomplete",
                    ));
                }
            };
            Ok((
                control,
                control_handle,
                data,
                data_handle,
                session,
                local_client_id,
                e2e_client_ids,
            ))
        };
        let (control, control_handle, data, data_handle, session, local_client_id, e2e_client_ids) =
            match tokio::time::timeout(Duration::from_secs(5), connect)
                .await
                .map_err(|_| timeout())
                .and_then(|r| r)
            {
                Ok(result) => result,
                Err(error) => {
                    reactor::CLIENTS.fetch_sub(1, Ordering::Relaxed);
                    static CONNECT_FAIL_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = CONNECT_FAIL_RATE.check() {
                        app_log::warn(
                            "sdk.connect",
                            format_args!(
                                "app={name:?} endpoint={path:?} stage={stage} error={:?} detail={}{}",
                                error.code,
                                error.message,
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                    return Err(error);
                }
            };
        let (control_tx, control, control_rx) = SendLane::new(control);
        let (data_tx, data, data_rx) = SendLane::new(data);
        let (control_events, control_events_rx) = event_channel(128);
        let (data_events, data_events_rx) = event_channel(256);
        let (stop, _) = tokio::sync::watch::channel(false);
        let inner = Arc::new(Inner {
            session,
            local_client_id,
            e2e_client_ids,
            app_name: name.clone(),
            io,
            rejections: RejectionTracker::new(),
            application: Default::default(),
            submit: Mutex::new(Submission::new()),
            earlier_deadline: tokio::sync::Notify::new(),
            control: control_tx,
            data: data_tx,
            control_budget: Arc::new(tokio::sync::Semaphore::new(IPC_QUEUE_BYTES)),
            data_budget: Arc::new(tokio::sync::Semaphore::new(IPC_QUEUE_BYTES)),
            control_events,
            data_events,
            closed: std::sync::atomic::AtomicBool::new(false),
            stop,
        });
        inner.info(
            "sdk.session",
            format_args!("connected pid={} endpoint={path:?}", std::process::id()),
        );
        start_lane(
            &inner.control,
            control,
            &inner,
            control_rx,
            Lane::Control,
            &control_handle,
        )?;
        start_lane(&inner.data, data, &inner, data_rx, Lane::Data, &data_handle)?;
        Ok(Self {
            inner,
            events: Arc::new(EventQueues {
                control: tokio::sync::Mutex::new(control_events_rx),
                data: tokio::sync::Mutex::new(data_events_rx),
            }),
        })
    }
    pub(super) fn session(&self) -> Session {
        self.inner.session
    }
    pub(super) fn local_client_id(&self) -> u16 {
        self.inner.local_client_id
    }
    pub(super) fn e2e_client_ids(&self) -> &std::collections::BTreeMap<String, u16> {
        &self.inner.e2e_client_ids
    }
    #[cfg(all(test, unix))]
    pub(super) fn app_name(&self) -> &str {
        &self.inner.app_name
    }
    pub(super) fn is_closed(&self) -> bool {
        self.inner.closed.load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn submit(&self, command: Command) -> Result<Operation, Error> {
        let completion = Arc::new(Completion::new());
        let id = self.enqueue(command, Some(Pending::Waiter(completion.clone())))?;
        Ok(Operation {
            id,
            completion,
            owner: Arc::downgrade(&self.inner),
        })
    }
    // Implicit callback replies have no waiter. They still use the same sequence,
    // pending limit, byte budget and ordered writer as acknowledged commands.
    fn enqueue(&self, mut command: Command, completion: Option<Pending>) -> Result<u64, Error> {
        use std::sync::atomic::Ordering;
        if let Command::Reply {
            token,
            sdk_failure,
            return_code,
            ..
        } = &command
            && (*return_code != 0 || sdk_failure.is_some())
        {
            let fallback = match sdk_failure {
                None => "none",
                Some(someipx_ipc::SdkReplyFailure::HandlerMissing) => "handler_missing",
                Some(someipx_ipc::SdkReplyFailure::CallbackCapacity) => "callback_capacity",
                Some(someipx_ipc::SdkReplyFailure::Unanswered) => "unanswered",
                Some(someipx_ipc::SdkReplyFailure::CallbackUnwinding) => "callback_unwinding",
                Some(someipx_ipc::SdkReplyFailure::ReplyCapacity) => "reply_capacity",
                Some(someipx_ipc::SdkReplyFailure::InvalidCallbackReply) => {
                    "invalid_callback_reply"
                }
            };
            static REPLY_ATTEMPT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::data_path();
            if let Some(suppressed) = REPLY_ATTEMPT_RATE.check() {
                self.inner.warn(
                    "sdk.reply",
                    format_args!(
                        "stage=attempt trace_id={token} rc=0x{return_code:02x} fallback={fallback}{}",
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        }
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(disconnected());
        }
        if matches!(command, Command::Attach { .. } | Command::BindData { .. }) {
            return Err(Error::new(
                ErrorCode::InvalidMessage,
                "session already attached",
            ));
        }
        let try_direct = matches!(
            command,
            Command::Reply { .. }
                | Command::CallWithToken { .. }
                | Command::Call { .. }
                | Command::PublishRemaining { .. }
                | Command::Publish { .. }
                | Command::UpdateField { .. }
        );
        let sampled_reply = if let Command::Reply {
            timing: Some(t), ..
        } = &mut command
        {
            t.reply_submitted = monotonic_ns();
            true
        } else {
            false
        };
        let request = Request {
            id: 0,
            session: Some(self.inner.session),
            command,
        };
        let lane = request.expected_lane();
        let (queue, budget) = if lane == Lane::Control {
            (&self.inner.control, &self.inner.control_budget)
        } else {
            (&self.inner.data, &self.inner.data_budget)
        };
        let mut frame = encode_frame(&request, lane, usize::MAX).map_err(io_error)?;
        let mut state = self.inner.submit.lock();
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(disconnected());
        }
        if let Some(pending) = completion.as_ref()
            && let Err((used, limit, requested)) = state.can_admit(pending.weight())
        {
            let cause = if requested > limit {
                ResourceCause::SingleItemTooLarge
            } else {
                ResourceCause::BytesExhausted
            };
            self.inner.report_rejection(
                ResourceKind::SdkPendingRecords,
                cause,
                format_args!(
                    "stage=submit_pending_records used={used} limit={limit} requested={requested}"
                ),
            );
            return Err(resource_error(
                cause,
                "SDK pending record byte budget exhausted",
            ));
        }
        let id = state.next;
        if id >= methods::DIRECT_OP_BIT {
            self.inner.report_rejection(
                ResourceKind::SdkOperationId,
                ResourceCause::IdSpaceExhausted,
                format_args!(
                    "stage=submit_operation_id used={id} limit={}",
                    methods::DIRECT_OP_BIT - 1
                ),
            );
            return Err(resource_error(
                ResourceCause::IdSpaceExhausted,
                "operation ID exhaustion",
            ));
        }
        state.next = state.next.saturating_add(1);
        frame.stamp_request_id(id);
        let weight = frame.wire_len();
        let permit = budget
            .clone()
            .try_acquire_many_owned(u32::try_from(weight).map_err(|_| {
                let used = IPC_QUEUE_BYTES.saturating_sub(budget.available_permits());
                self.inner.report_rejection(
                    ResourceKind::SdkLaneBytes,
                    ResourceCause::SingleItemTooLarge,
                    format_args!("stage=submit_lane_bytes operation={id} used={used} limit={IPC_QUEUE_BYTES} requested={weight}"),
                );
                resource_error(ResourceCause::SingleItemTooLarge, "SDK lane byte budget")
            })?)
            .map_err(|_| {
                let cause = if weight > IPC_QUEUE_BYTES {
                    ResourceCause::SingleItemTooLarge
                } else {
                    ResourceCause::BytesExhausted
                };
                let used = IPC_QUEUE_BYTES.saturating_sub(budget.available_permits());
                self.inner.report_rejection(
                    ResourceKind::SdkLaneBytes,
                    cause,
                    format_args!("stage=submit_lane_bytes operation={id} used={used} limit={IPC_QUEUE_BYTES} requested={weight}"),
                );
                resource_error(cause, "SDK lane byte budget")
            })?;
        if let Err(error) = queue.send(
            Queued {
                written: 0,
                sampled_reply,
                frame,
                _permit: permit,
            },
            try_direct,
        ) {
            drop(state);
            if error.resource_cause == Some(ResourceCause::ItemsExhausted) {
                let used = 128u64.saturating_sub(queue.queue.capacity() as u64);
                self.inner.report_rejection(
                    ResourceKind::SdkSendQueue,
                    ResourceCause::ItemsExhausted,
                    format_args!(
                        "stage=submit_send_queue operation={id} used={used} limit=128 requested=1"
                    ),
                );
            } else {
                self.inner.warn(
                    "sdk.ipc",
                    format_args!(
                        "stage=enqueue lane={lane:?} operation={id} error={:?}",
                        error.code
                    ),
                );
            }
            if error.code == ErrorCode::Transport {
                self.inner.fail();
            }
            return Err(error);
        }
        // A fast reply cannot pass the submit lock before registration.
        let wake = completion.is_some_and(|pending| state.insert(id, pending));
        drop(state);
        self.inner.maybe_recover(
            ResourceKind::SdkPendingRecords,
            ResourceCause::BytesExhausted,
        );
        self.inner
            .maybe_recover(ResourceKind::SdkLaneBytes, ResourceCause::BytesExhausted);
        self.inner
            .maybe_recover(ResourceKind::SdkSendQueue, ResourceCause::ItemsExhausted);
        if wake {
            self.inner.earlier_deadline.notify_one();
        }
        Ok(id)
    }
    pub fn execute(&self, command: Command, timeout: Duration) -> Result<Reply, Error> {
        self.submit(command)?.wait(timeout)
    }
    #[cfg(all(test, unix))]
    pub async fn execute_async(&self, command: Command, timeout: Duration) -> Result<Reply, Error> {
        self.submit(command)?.wait_async(timeout).await
    }
    pub async fn next_event_async(&self, timeout: Duration) -> Result<Event, Error> {
        let mut stop = self.inner.stop.subscribe();
        if self.inner.closed.load(std::sync::atomic::Ordering::Acquire) || *stop.borrow() {
            return Err(disconnected());
        }
        // Session failure must wake observers even if the bounded control event
        // queue had no room for Closed. Subscribing before the state check also
        // covers failure racing with an otherwise idle event wait.
        tokio::time::timeout(timeout, async {
            tokio::select! { biased;
                _ = stop.changed() => Err(disconnected()),
                event = self.events.receive() => event,
            }
        })
        .await
        .map_err(|_| Error::new(ErrorCode::Timeout, "event wait expired"))?
    }
    #[cfg(all(test, unix))]
    pub fn next_event(&self, timeout: Duration) -> Result<Event, Error> {
        let events = self.events.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.inner.io.handle()?.spawn(async move {
            let result = tokio::time::timeout(timeout, events.receive())
                .await
                .map_err(|_| Error::new(ErrorCode::Timeout, "event wait expired"))
                .and_then(|r| r);
            let _ = tx.try_send(result);
        });
        rx.recv_timeout(timeout.saturating_add(Duration::from_secs(1)))
            .map_err(|_| disconnected())?
    }
    #[cfg(all(test, unix))]
    pub fn cancel(&self, operation: u64) -> Result<Reply, Error> {
        self.execute(
            Command::Cancel {
                operation,
                deadline_elapsed: false,
            },
            Duration::from_secs(5),
        )
    }
    #[cfg(all(test, unix))]
    pub fn close(&self) -> Result<(), Error> {
        let result = self.execute(Command::Close, Duration::from_secs(5));
        self.inner.fail();
        result.map(|_| ())
    }
    #[cfg(all(test, unix))]
    pub fn provide(&self, service: ServiceKey) -> Result<Handle, Error> {
        self.handle(Command::Provide { service })
    }
    #[cfg(all(test, unix))]
    pub fn use_service(&self, service: ServiceKey) -> Result<Handle, Error> {
        self.handle(Command::Use { service })
    }
    #[cfg(all(test, unix))]
    pub fn register_method(&self, service: ServiceKey, method: u16) -> Result<Handle, Error> {
        self.handle(Command::RegisterMethod { service, method })
    }
    #[cfg(all(test, unix))]
    pub fn register_event(&self, service: ServiceKey, event: u16) -> Result<Handle, Error> {
        self.handle(Command::RegisterEvent { service, event })
    }
    #[cfg(all(test, unix))]
    pub fn subscribe(&self, service: ServiceKey, events: Vec<u16>) -> Result<Handle, Error> {
        self.handle(Command::Subscribe { service, events })
    }
    #[cfg(all(test, unix))]
    fn handle(&self, command: Command) -> Result<Handle, Error> {
        match self.execute(command, Duration::from_secs(5))? {
            Reply::Handle { handle } => Ok(handle),
            _ => Err(Error::new(
                ErrorCode::InvalidMessage,
                "expected resource handle",
            )),
        }
    }
    #[cfg(all(test, unix))]
    pub fn call(
        &self,
        service: ServiceKey,
        method: u16,
        payload: Vec<u8>,
        timeout: Duration,
    ) -> Result<Reply, Error> {
        let ms = u64::try_from(timeout.as_millis())
            .map_err(|_| Error::new(ErrorCode::InvalidConfig, "timeout overflow"))?;
        self.execute(
            Command::Call {
                service,
                method,
                payload: payload.into(),
                timeout_ms: ms,
                fire_and_forget: false,
                wire_prefix: None,
            },
            timeout.saturating_add(Duration::from_secs(1)),
        )
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        self.inner.fail();
    }
}
#[cfg(test)]
mod event_budget_tests {
    use super::*;
    #[test]
    fn event_byte_budgets_are_independent_and_released_on_receive_or_drop() {
        let (data, mut rx) = event_channel(256);
        let (control, mut control_rx) = event_channel(128);
        let notification = || Event::Notification {
            subscription: None,
            service: ServiceKey {
                domain: "local".into(),
                service_id: 1,
                instance_id: 1,
                major: 1,
            },
            event: 0x8001,
            payload: vec![0; 512 * 1024].into(),
            wire_prefix: None,
        };
        let mut accepted = 0;
        while data.try_send(notification()).is_ok() {
            accepted += 1;
        }
        assert!(
            accepted > 0 && accepted < 16,
            "byte limit must precede item limit"
        );
        assert!(control.try_send(Event::Gap { dropped: 1 }).is_ok());
        drop(rx.try_recv().unwrap());
        assert!(data.try_send(notification()).is_ok());
        drop(rx);
        assert_eq!(data.budget.available_permits(), 8 * 1024 * 1024);
        drop(control_rx.try_recv().unwrap());
        assert_eq!(control.budget.available_permits(), 8 * 1024 * 1024);
        assert!(data.try_send(notification()).is_err());
        assert_eq!(data.budget.available_permits(), 8 * 1024 * 1024);
    }
}

#[path = "application.rs"]
pub(crate) mod application;
#[cfg(all(test, unix))]
#[path = "internal_tests/daemon.rs"]
mod daemon_tests;
#[cfg(all(test, unix))]
#[path = "internal_tests/reactor.rs"]
mod reactor_tests;
#[cfg(all(test, unix))]
#[path = "internal_tests/session.rs"]
mod session_tests;
#[cfg(all(test, unix))]
#[path = "internal_tests/support.rs"]
pub(crate) mod test_support;

#[cfg(all(test, unix))]
mod reply_write_tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    fn job(body: Vec<u8>) -> Queued {
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        Queued {
            sampled_reply: false,
            written: 0,
            frame: EncodedFrame::from_parts([0x11; 16], &[0x22; 5], body.into()),
            _permit: permit,
        }
    }
    #[tokio::test]
    async fn idle_reply_writes_once_and_backpressure_continues_without_interleaving() {
        let (stream, peer) = tokio::net::UnixStream::pair().unwrap();
        stream.writable().await.unwrap();
        check_reply_order(stream.into(), peer).await;
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn data_writer_handles_backpressure_on_tokio_stream() {
        let (stream, peer) = tokio::net::UnixStream::pair().unwrap();
        stream.writable().await.unwrap();
        let output = local_transport::Output::from(stream);
        check_reply_order(output, peer).await;
    }
    async fn check_reply_order(output: local_transport::Output, mut peer: tokio::net::UnixStream) {
        use std::sync::atomic::Ordering;
        let (lane, stream, mut queue) = SendLane::new(output);
        lane.send(job(vec![7; 64]), true).unwrap();
        assert!(queue.try_recv().is_err());
        let mut small = [0; 85];
        peer.read_exact(&mut small).await.unwrap();
        assert_eq!(&small[21..], &[7; 64]);
        let size = 4 * 1024 * 1024;
        lane.send(job(vec![1; size]), true).unwrap();
        let mut first = queue.try_recv().unwrap();
        assert!(first.written > 0 && first.written < size + 21);
        // Dequeued does not mean drained: a later reply must not use the idle shortcut.
        lane.send(job(vec![2; 64]), true).unwrap();
        let next = queue.try_recv().unwrap();
        assert_eq!(next.written, 0);
        let ((), result) = tokio::join!(
            biased;
            async {
                first.start_write();
                drain_frame(&stream, &first).await.unwrap();
                lane.outstanding.fetch_sub(1, Ordering::Release);
                drain_frame(&stream, &next).await.unwrap();
                lane.outstanding.fetch_sub(1, Ordering::Release);
            },
            async {
                let mut actual = vec![0; size + 21 + 85];
                peer.read_exact(&mut actual).await.unwrap();
                actual
            }
        );
        assert_eq!(&result[..16], &[0x11; 16]);
        assert_eq!(&result[16..21], &[0x22; 5]);
        assert!(result[21..21 + size].iter().all(|v| *v == 1));
        assert_eq!(&result[size + 42..], &[2; 64]);
        drop(stream);
        // A lane still held by a closed Client cannot delay peer EOF.
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(matches!(lane.send(job(vec![3]),true),Err(e) if e.code==ErrorCode::Disconnected));
    }
}

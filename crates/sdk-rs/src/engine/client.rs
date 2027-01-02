//! Client connection handshake, command submission/budgeting, and IPC request APIs.
use parking_lot::Mutex;
#[cfg(unix)]
use someipx_ipc::tune_data_socket;
use someipx_ipc::{
    Command, ErrorCode, Event, IPC_QUEUE_BYTES, Lane, MAX_FRAME, Reply, Request, ResourceCause,
    ServerMessage, Session, encode_frame, monotonic_ns,
};
#[cfg(all(test, unix))]
use someipx_ipc::{Handle, ServiceKey};
use someipx_observability as app_log;
use someipx_observability::resource::{RejectionTracker, ResourceKind};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use super::lane::{read_handshake, start_lane};
use super::methods::{DirectDeadlines, Pending, Submission};
use super::{
    Client, Completion, Error, EventQueues, Inner, Operation, Queued, SendLane, application,
    disconnected, event_channel, io_error, local_transport, methods, reactor, resource_error,
    timeout,
};

struct HandshakeOutcome {
    control: local_transport::Stream,
    control_handle: tokio::runtime::Handle,
    data: local_transport::Stream,
    data_handle: tokio::runtime::Handle,
    session: Session,
    local_client_id: u16,
    e2e_client_ids: std::collections::BTreeMap<String, u16>,
}

fn reserve_client_slot(name: &str, path: &std::path::Path) -> Result<(), Error> {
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
    Ok(())
}

async fn bind_data_lane(
    data_handle: &tokio::runtime::Handle,
    data_path: PathBuf,
    data_name: String,
    session: Session,
    credential: String,
    #[cfg(unix)] control_id: local_transport::PeerIdentity,
) -> Result<local_transport::Stream, (&'static str, Error)> {
    // Connect and bind the data lane inside its target I/O worker so
    // its socket registers with the reactor that will poll it.
    match data_handle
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
        Ok(result) => result,
        Err(_) => Err(("connect_data", disconnected())),
    }
}

async fn perform_handshake(
    path: &std::path::Path,
    name: &str,
    config: String,
    io: &Arc<application::IoPool>,
    stage: &mut &'static str,
) -> Result<HandshakeOutcome, Error> {
    let mut control = local_transport::connect(path).await?;
    *stage = "attach";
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
                name: name.to_owned(),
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
    *stage = "connect_data";
    let control_handle = tokio::runtime::Handle::current();
    let data_handle = io.handle()?;
    #[cfg(unix)]
    let control_id = local_transport::peer_identity(&control)?;
    let data = match bind_data_lane(
        &data_handle,
        path.to_owned(),
        name.to_owned(),
        session,
        credential,
        #[cfg(unix)]
        control_id,
    )
    .await
    {
        Ok(data) => data,
        Err((failed_stage, error)) => {
            *stage = failed_stage;
            return Err(error);
        }
    };
    *stage = "attach_confirmation";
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
        } if ready.lane == Lane::Control && s == session => (local_client_id, e2e_client_ids),
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidMessage,
                "dual lane attach incomplete",
            ));
        }
    };
    Ok(HandshakeOutcome {
        control,
        control_handle,
        data,
        data_handle,
        session,
        local_client_id,
        e2e_client_ids,
    })
}

fn log_non_ok_reply_attempt(inner: &Inner, command: &Command) {
    let Command::Reply {
        token,
        sdk_failure,
        return_code,
        ..
    } = command
    else {
        return;
    };
    if *return_code == 0 && sdk_failure.is_none() {
        return;
    }
    let fallback = match sdk_failure {
        None => "none",
        Some(someipx_ipc::SdkReplyFailure::HandlerMissing) => "handler_missing",
        Some(someipx_ipc::SdkReplyFailure::CallbackCapacity) => "callback_capacity",
        Some(someipx_ipc::SdkReplyFailure::Unanswered) => "unanswered",
        Some(someipx_ipc::SdkReplyFailure::CallbackUnwinding) => "callback_unwinding",
        Some(someipx_ipc::SdkReplyFailure::ReplyCapacity) => "reply_capacity",
        Some(someipx_ipc::SdkReplyFailure::InvalidCallbackReply) => "invalid_callback_reply",
    };
    static REPLY_ATTEMPT_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::data_path();
    if let Some(suppressed) = REPLY_ATTEMPT_RATE.check() {
        inner.warn(
            "sdk.reply",
            format_args!(
                "stage=attempt trace_id={token} rc=0x{return_code:02x} fallback={fallback}{}",
                someipx_observability::Suppressed(suppressed)
            ),
        );
    }
}

fn reserve_lane_budget(
    inner: &Inner,
    budget: &Arc<tokio::sync::Semaphore>,
    id: u64,
    weight: usize,
) -> Result<tokio::sync::OwnedSemaphorePermit, Error> {
    let weight_u32 = u32::try_from(weight).map_err(|_| {
        let used = IPC_QUEUE_BYTES.saturating_sub(budget.available_permits());
        inner.report_rejection(
            ResourceKind::SdkLaneBytes,
            ResourceCause::SingleItemTooLarge,
            format_args!(
                "stage=submit_lane_bytes operation={id} used={used} limit={IPC_QUEUE_BYTES} requested={weight}"
            ),
        );
        resource_error(ResourceCause::SingleItemTooLarge, "SDK lane byte budget")
    })?;
    budget
        .clone()
        .try_acquire_many_owned(weight_u32)
        .map_err(|_| {
            let cause = if weight > IPC_QUEUE_BYTES {
                ResourceCause::SingleItemTooLarge
            } else {
                ResourceCause::BytesExhausted
            };
            let used = IPC_QUEUE_BYTES.saturating_sub(budget.available_permits());
            inner.report_rejection(
                ResourceKind::SdkLaneBytes,
                cause,
                format_args!(
                    "stage=submit_lane_bytes operation={id} used={used} limit={IPC_QUEUE_BYTES} requested={weight}"
                ),
            );
            resource_error(cause, "SDK lane byte budget")
        })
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
        path: PathBuf,
        name: String,
        config: String,
        io: Arc<application::IoPool>,
    ) -> Result<Self, Error> {
        reserve_client_slot(&name, &path)?;
        let mut stage = "connect_control";
        let outcome = match tokio::time::timeout(
            Duration::from_secs(5),
            perform_handshake(&path, &name, config, &io, &mut stage),
        )
        .await
        .map_err(|_| timeout())
        .and_then(|r| r)
        {
            Ok(outcome) => outcome,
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
        let (control_tx, control, control_rx) = SendLane::new(outcome.control);
        let (data_tx, data, data_rx) = SendLane::new(outcome.data);
        let (control_events, control_events_rx) = event_channel(128);
        let (data_events, data_events_rx) = event_channel(256);
        let (stop, _) = tokio::sync::watch::channel(false);
        let inner = Arc::new(Inner {
            session: outcome.session,
            local_client_id: outcome.local_client_id,
            e2e_client_ids: outcome.e2e_client_ids,
            app_name: name,
            io,
            rejections: RejectionTracker::new(),
            application: Default::default(),
            submit: Mutex::new(Submission::new()),
            direct_deadlines: Mutex::new(DirectDeadlines::default()),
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
            &outcome.control_handle,
        )?;
        start_lane(
            &inner.data,
            data,
            &inner,
            data_rx,
            Lane::Data,
            &outcome.data_handle,
        )?;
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
        self.inner.closed.load(Ordering::Acquire)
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
    pub(super) fn enqueue(
        &self,
        mut command: Command,
        completion: Option<Pending>,
    ) -> Result<u64, Error> {
        log_non_ok_reply_attempt(&self.inner, &command);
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
        let send_slot = match queue.reserve_write() {
            Ok(slot) => slot,
            Err(error) => {
                if error.resource_cause == Some(ResourceCause::ItemsExhausted) {
                    let used = 128u64.saturating_sub(queue.queue.capacity() as u64);
                    self.inner.report_rejection(
                        ResourceKind::SdkSendQueue,
                        ResourceCause::ItemsExhausted,
                        format_args!("stage=submit_send_queue used={used} limit=128 requested=1"),
                    );
                } else {
                    self.inner.warn(
                        "sdk.ipc",
                        format_args!("stage=enqueue lane={lane:?} error={:?}", error.code),
                    );
                }
                return Err(error);
            }
        };
        let (id, wake, had_method, permit) = {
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
            let permit = reserve_lane_budget(&self.inner, budget, id, frame.wire_len())?;
            state.next = state.next.saturating_add(1);
            frame.stamp_request_id(id);
            let had_method = matches!(completion, Some(Pending::Method(_)));
            // Register before releasing `submit` and writing to the socket so a fast
            // reply cannot race ahead of registration, while `try_write_vectored`
            // never holds `submit` and never blocks incoming reply handling or timers.
            let wake = completion.is_some_and(|pending| state.insert(id, pending));
            (id, wake, had_method, permit)
        };
        if let Err(error) = send_slot.send(
            Queued {
                written: 0,
                sampled_reply,
                frame,
                _permit: permit,
            },
            try_direct,
        ) {
            let rolled_back = self.inner.submit.lock().remove(id);
            self.inner.warn(
                "sdk.ipc",
                format_args!(
                    "stage=enqueue lane={lane:?} operation={id} error={:?}",
                    error.code
                ),
            );
            if error.code == ErrorCode::Transport {
                self.inner.fail();
            }
            // If a racing disconnect or deadline expiry already claimed and
            // delivered the method completion, keep single-delivery semantics.
            if had_method && rolled_back.is_none() {
                return Ok(id);
            }
            return Err(error);
        }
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

    pub async fn next_event_async(&self) -> Result<Event, Error> {
        let mut stop = self.inner.stop.subscribe();
        if self.inner.closed.load(Ordering::Acquire) || *stop.borrow() {
            return Err(disconnected());
        }
        // Session failure must wake observers even if the bounded control event
        // queue had no room for Closed. Subscribing before the state check also
        // covers failure racing with an otherwise idle event wait.
        tokio::select! {
            biased;
            _ = stop.changed() => Err(disconnected()),
            event = self.events.receive() => event,
        }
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
    pub(super) fn handle(&self, command: Command) -> Result<Handle, Error> {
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

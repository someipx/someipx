//! Unified request callbacks and one-shot response ownership.
use super::{
    Client, Command, Error, ErrorCode, Method, MethodResponse, Payload, RequestHandler, ReturnCode,
    ServiceId, err,
};
use parking_lot::Mutex;
use someipx_ipc::protocol::{message_type, return_code};
use std::{
    cell::RefCell,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

static NEXT_REPLY_SLOT: AtomicU64 = AtomicU64::new(1);

enum SlotState {
    Inline {
        id: u64,
        sender: Option<ResponseSender>,
    },
    Shared {
        id: u64,
        slot: Arc<Mutex<Option<ResponseSender>>>,
    },
}

enum ReturnedSlot {
    Inline(Option<ResponseSender>),
    Shared(Arc<Mutex<Option<ResponseSender>>>),
}

thread_local! {
    // Active invoke() frames on this thread, paired with any sender handed back
    // when an un-cloned ApplicationRequest drops at the end of a sync handler.
    static ACTIVE_SLOTS: RefCell<Vec<(u64, Option<ReturnedSlot>)>> = const { RefCell::new(Vec::new()) };
}

struct InvokeSlotGuard(u64);

impl InvokeSlotGuard {
    fn push(id: u64) -> Self {
        ACTIVE_SLOTS.with(|slots| slots.borrow_mut().push((id, None)));
        Self(id)
    }

    fn take_sender(self) -> Option<ResponseSender> {
        let returned = ACTIVE_SLOTS.with(|slots| {
            let mut slots = slots.borrow_mut();
            let pos = slots.iter().rposition(|(id, _)| *id == self.0)?;
            slots.remove(pos).1
        });
        std::mem::forget(self);
        match returned? {
            ReturnedSlot::Inline(sender) => sender,
            ReturnedSlot::Shared(arc) => arc.lock().take(),
        }
    }
}

impl Drop for InvokeSlotGuard {
    fn drop(&mut self) {
        let returned = ACTIVE_SLOTS.with(|slots| {
            let mut slots = slots.borrow_mut();
            let pos = slots.iter().rposition(|(id, _)| *id == self.0)?;
            slots.remove(pos).1
        });
        match returned {
            Some(ReturnedSlot::Inline(sender)) => drop(sender),
            Some(ReturnedSlot::Shared(arc)) => drop(arc.lock().take()),
            None => {}
        }
    }
}

/// One-shot reply capability stored inline for synchronous and in-callback
/// `defer()` paths, promoting to `Arc<Mutex<_>>` only if the request is cloned.
pub(super) struct ResponseCap(Mutex<Option<SlotState>>);

impl ResponseCap {
    fn inline(id: u64, sender: ResponseSender) -> Self {
        Self(Mutex::new(Some(SlotState::Inline {
            id,
            sender: Some(sender),
        })))
    }

    fn take_if_expects_response(&self) -> Option<ResponseSender> {
        let mut guard = self.0.lock();
        match guard.as_mut()? {
            SlotState::Inline { sender, .. } => {
                if sender
                    .as_ref()
                    .is_some_and(ResponseSender::expects_response)
                {
                    sender.take()
                } else {
                    None
                }
            }
            SlotState::Shared { slot, .. } => {
                let mut sender = slot.lock();
                if sender
                    .as_ref()
                    .is_some_and(ResponseSender::expects_response)
                {
                    sender.take()
                } else {
                    None
                }
            }
        }
    }
}

impl Clone for ResponseCap {
    fn clone(&self) -> Self {
        let mut guard = self.0.lock();
        let (id, shared) = match guard.take() {
            Some(SlotState::Shared { id, slot }) => (id, slot),
            Some(SlotState::Inline { id, sender }) => (id, Arc::new(Mutex::new(sender))),
            None => return Self(Mutex::new(None)),
        };
        *guard = Some(SlotState::Shared {
            id,
            slot: shared.clone(),
        });
        Self(Mutex::new(Some(SlotState::Shared { id, slot: shared })))
    }
}

impl Drop for ResponseCap {
    fn drop(&mut self) {
        let state = self.0.get_mut().take();
        let Some(state) = state else { return };
        match state {
            SlotState::Inline { id, sender } => {
                let returned = ACTIVE_SLOTS.with(|slots| {
                    let mut slots = slots.borrow_mut();
                    if let Some((_, entry)) = slots.iter_mut().rev().find(|(s, _)| *s == id) {
                        *entry = Some(ReturnedSlot::Inline(sender));
                        None
                    } else {
                        Some(sender)
                    }
                });
                drop(returned);
            }
            SlotState::Shared { id, slot } => {
                ACTIVE_SLOTS.with(|slots| {
                    let mut slots = slots.borrow_mut();
                    if let Some((_, entry)) = slots.iter_mut().rev().find(|(s, _)| *s == id)
                        && entry.is_none()
                    {
                        *entry = Some(ReturnedSlot::Shared(slot));
                    }
                });
            }
        }
    }
}

impl From<u16> for Method {
    fn from(method: u16) -> Self {
        Self::Exact(method)
    }
}

/// Request metadata and payload. Clones share the same one-shot reply capability.
#[derive(Clone)]
pub struct ApplicationRequest {
    pub e2e: Option<super::E2eStatus>,
    pub service: ServiceId,
    pub method: u16,
    pub payload: Payload,
    pub context: someipx_ipc::RequestContext,
    pub(super) response: Option<ResponseCap>,
}
impl fmt::Debug for ApplicationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicationRequest")
            .field("service", &self.service)
            .field("method", &self.method)
            .field("payload", &self.payload)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}
impl ApplicationRequest {
    /// Transfer reply ownership to a business worker. FF cannot be deferred.
    /// Only one clone of a request may take the sender.
    pub fn defer(&self) -> Result<ResponseSender, Error> {
        let slot = self.response.as_ref().ok_or_else(|| {
            err(
                ErrorCode::InvalidMessage,
                "request has no response capability",
            )
        })?;
        let sender = slot.take_if_expects_response().ok_or_else(|| {
            err(
                ErrorCode::InvalidMessage,
                "request has no response capability",
            )
        })?;
        if let Some(o) = &sender.observation {
            o.set(ActiveCallback::Deferred);
        }
        Ok(sender)
    }
}

/// Unified callback result. Returning `()` after `request.defer()` transfers
/// completion to the sender. Returning `()` without deferring drops the sender
/// and sends NotOk for RR. FF never sends a response.
#[derive(Debug)]
pub enum HandlerResult {
    Response(MethodResponse),
    Deferred,
}
impl From<MethodResponse> for HandlerResult {
    fn from(response: MethodResponse) -> Self {
        Self::Response(response)
    }
}
impl From<()> for HandlerResult {
    fn from(_: ()) -> Self {
        Self::Deferred
    }
}

pub(super) fn invoke<F, R>(handler: &F, mut request: ApplicationRequest, response: ResponseSender)
where
    F: Fn(ApplicationRequest) -> R,
    R: Into<HandlerResult>,
{
    let id = NEXT_REPLY_SLOT.fetch_add(1, Ordering::Relaxed);
    let guard = InvokeSlotGuard::push(id);
    request.response = Some(ResponseCap::inline(id, response));
    let result = handler(request).into();
    let sender = guard.take_sender();
    if let (Some(sender), HandlerResult::Response(response)) = (sender, result) {
        sender.submit(response);
    }
}

/// Adapter for a Field setter using the same immediate/deferred request API.
/// Its response still goes through the daemon Field token: success stores the
/// actual value and notifies; failed or late completion does not alter the value.
#[derive(Clone)]
pub struct Setter(pub(super) RequestHandler);
impl Setter {
    pub fn new<F, R>(handler: F) -> Self
    where
        F: Fn(ApplicationRequest) -> R + Send + Sync + 'static,
        R: Into<HandlerResult>,
    {
        Self(Arc::new(move |request, response| {
            invoke(&handler, request, response)
        }))
    }
}

// Only Running has an executing callback worker. Once deferred, ownership can
// move between business threads without another SDK call.
#[derive(Clone, Copy)]
pub(super) enum ActiveCallback {
    Queued,
    Running(Option<u64>),
    Deferred,
}
impl ActiveCallback {
    pub(super) fn running() -> Self {
        thread_local! {
            static WORKER_TID: Option<u64> = someipx_observability::current_thread_id();
        }
        Self::Running(WORKER_TID.with(|id| *id))
    }
}
// The two existing callback admission permits bound the number of active observations.
// Keep no payload or completed-call history; a probe crossing completion reports NotTracked.
pub(super) struct CallbackObservation {
    pub(super) owner: std::sync::Weak<super::Inner>,
    pub(super) token: u64,
}
impl CallbackObservation {
    pub(super) fn set(&self, state: ActiveCallback) {
        if let Some(inner) = self.owner.upgrade()
            && let Some(v) = inner.book.lock().active_callbacks.get_mut(&self.token)
        {
            *v = state;
        }
    }
}
impl Drop for CallbackObservation {
    fn drop(&mut self) {
        if let Some(inner) = self.owner.upgrade() {
            inner.book.lock().active_callbacks.remove(&self.token);
        }
    }
}

pub(super) enum ReplyTarget {
    Centralized {
        client: Arc<Client>,
        token: u64,
    },
    #[cfg(unix)]
    Direct(super::direct::DirectReplyTarget),
}

/// Move to a business worker for delayed completion. Dropping an unanswered RR
/// sends E_NOT_OK. The daemon rejects replies after timeout/cancel/withdrawal.
/// Not Clone: a request can be completed only once.
pub struct ResponseSender {
    pub(super) reply_protection: Option<Box<super::e2e::ReplyProtection>>,
    pub(super) field_commit: Option<Box<super::e2e::FieldReplyInfo>>,
    pub(super) e2e_owner: Option<std::sync::Weak<super::Inner>>,
    pub(super) observation: Option<CallbackObservation>,
    pub(super) timing: Option<someipx_ipc::ReplyTiming>,
    pub(super) control_timeout: Duration,
    pub(super) target: Option<ReplyTarget>,
    pub(super) _handler: Option<RequestHandler>,
    pub(super) _budget: Option<(
        tokio::sync::OwnedSemaphorePermit,
        tokio::sync::OwnedSemaphorePermit,
    )>,
}
/// Enqueue a Field update strictly non-blockingly under `field_serial` and
/// update the local pure-business cache only once `UpdateField` is acknowledged.
/// Bound strictly to the captured `FieldCommitToken` (registration incarnation,
/// daemon handle, and monotonic submission sequence): never rebinds an old
/// completion to a newer registration or daemon handle, and skips stale updates
/// superseded by a newer `publish_field` or setter submission.
fn commit_field_update(
    inner: &Arc<super::Inner>,
    info: &super::e2e::FieldReplyInfo,
    token: someipx_protocol::field::FieldCommitToken,
    business_value: Payload,
    client: &Arc<Client>,
    control_timeout: Duration,
) -> bool {
    let Some(deadline) = Instant::now().checked_add(control_timeout) else {
        return false;
    };
    let weak = Arc::downgrade(inner);
    let service = info.service;
    let handle = token.daemon_handle.raw();
    let cached_value = business_value.clone();
    let _serial = inner.field_serial.lock();
    if !inner.e2e.lock().should_emit_setter_update(token) {
        return false;
    }
    let (notif_prefix, notif_payload, notify) = if let Some(notifier) = info.notifier {
        if let Some(cfg) = info.notifier_e2e.as_ref() {
            match super::e2e::prepare_notification(
                &inner.e2e,
                info.service,
                cfg,
                notifier,
                business_value.clone(),
            ) {
                Ok((prefix, protected)) => (prefix, protected, true),
                Err(err) => {
                    static FIELD_E2E_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::protocol();
                    if let Some(suppressed) = FIELD_E2E_RATE.check() {
                        someipx_observability::emit(
                            someipx_observability::Level::Warn,
                            "sdk.e2e",
                            format_args!(
                                "event=field_notifier_protect_failed svc=0x{:04x} inst=0x{:04x} major={} event_id=0x{notifier:04x} error={:?}{}",
                                info.service.service_id,
                                info.service.instance_id,
                                info.service.major,
                                err.code,
                                someipx_observability::Suppressed(suppressed)
                            ),
                        );
                    }
                    return false;
                }
            }
        } else {
            (None, business_value, true)
        }
    } else {
        (None, business_value, false)
    };
    match client.submit_method(
        Command::UpdateField {
            handle,
            payload: notif_payload,
            notify,
            wire_prefix: notif_prefix,
        },
        deadline,
        None,
        Box::new(move |_id, res| match res {
            Ok(_) => {
                if let Some(inner) = weak.upgrade() {
                    inner.e2e.lock().confirm_field_value(token, cached_value);
                }
            }
            Err(error) => {
                static FIELD_COMMIT_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = FIELD_COMMIT_RATE.check() {
                    someipx_observability::warn(
                        "sdk.publish",
                        format_args!(
                            "stage=field_setter_commit svc=0x{:04x} inst=0x{:04x} major={} field={handle} error={:?}{}",
                            service.service_id,
                            service.instance_id,
                            service.major,
                            error.code,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
            }
        }),
    ) {
        Ok(_) => {
            inner.e2e.lock().record_field_submitted(token);
            true
        }
        Err(error) => {
            static FIELD_ENQ_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FIELD_ENQ_RATE.check() {
                someipx_observability::warn(
                    "sdk.publish",
                    format_args!(
                        "stage=field_setter_enqueue svc=0x{:04x} inst=0x{:04x} major={} field={handle} error={:?}{}",
                        service.service_id,
                        service.instance_id,
                        service.major,
                        error.code,
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            false
        }
    }
}

impl ResponseSender {
    fn check_length(&self, response: &MethodResponse) -> Result<(), Error> {
        if let Some(rp) = &self.reply_protection {
            rp.check_explicit_length(response)?;
        }
        Ok(())
    }

    fn protect_reply(
        &self,
        response: MethodResponse,
    ) -> (u8, u8, Option<[u8; 8]>, Payload, bool, Option<Payload>) {
        if let Some(rp) = &self.reply_protection {
            let protected = rp.protect(response);
            (
                protected.message_type,
                protected.return_code,
                protected.wire_prefix,
                protected.payload,
                protected.commit_field,
                protected.business_value,
            )
        } else {
            let mt = response.message_type();
            let rc = response.wire_return_code();
            let commit = mt == message_type::RESPONSE && rc == return_code::OK;
            // Non-E2E Setter paired with an E2E Notifier must still check Notifier bounds.
            if commit
                && let Some(field) = self.field_commit.as_ref()
                && let Some(n_cfg) = field.notifier_e2e.as_ref()
                && n_cfg
                    .protection
                    .validate_business_length(response.payload.len())
                    .is_err()
            {
                static SETTER_NOTIF_E2E_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::protocol();
                if let Some(suppressed) = SETTER_NOTIF_E2E_RATE.check() {
                    someipx_observability::warn(
                        "sdk.e2e",
                        format_args!(
                            "event=setter_notifier_length_rejected svc=0x{:04x} inst=0x{:04x} major={} payload_len={} action=reply_e2e_not_available{}",
                            field.service.service_id,
                            field.service.instance_id,
                            field.service.major,
                            response.payload.len(),
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                return (
                    message_type::ERROR,
                    return_code::E2E_NOT_AVAILABLE,
                    None,
                    Payload::new(),
                    false,
                    None,
                );
            }
            let business = commit.then(|| response.payload.clone());
            (mt, rc, None, response.payload, commit, business)
        }
    }

    /// Complete a reply and await local acknowledgement. The SDK reactor owns
    /// the timer; polling this future requires no caller Tokio runtime.
    /// Internal-only return codes are rejected locally with `InvalidMessage`.
    /// Validation or local admission failure leaves this sender available to retry.
    pub async fn respond(&mut self, response: MethodResponse) -> Result<(), Error> {
        response.validate()?;
        self.check_length(&response)?;
        let (msg_type, rc, wire_prefix, payload, commit, business_value) =
            self.protect_reply(response);
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "response already accepted"))?;
        let reactor = match target {
            ReplyTarget::Centralized { client, .. } => client.io_handle()?,
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => direct.io_handle()?,
        };
        let control_timeout = self.control_timeout;
        let task = match target {
            ReplyTarget::Centralized { client, token } => {
                let field_commit = if commit {
                    self.field_commit
                        .clone()
                        .zip(business_value)
                        .zip(self.e2e_owner.clone())
                } else {
                    None
                };
                // Allocate a registration-bound `FieldCommitToken` under `field_serial`
                // alongside FIFO reply enqueue for both plain and E2E field
                // setters so a subsequent `publish_field` or re-registration cannot
                // be regressed or polluted by an older setter confirmation callback.
                let (field_token, operation) = if let Some(((info, _), weak)) = &field_commit
                    && let Some(inner) = weak.upgrade()
                {
                    let _serial = inner.field_serial.lock();
                    let commit_token = inner.e2e.lock().begin_field_commit(
                        info.service,
                        info.accessors,
                        info.registration_id,
                        info.binding_id,
                        info.handle,
                    );
                    let op = client.submit(Command::Reply {
                        confirm: true,
                        sdk_failure: None,
                        timing: self.timing,
                        token: *token,
                        message_type: msg_type,
                        return_code: rc,
                        payload,
                        wire_prefix,
                    })?;
                    if !info.is_e2e_field
                        && let Some(ct) = commit_token
                    {
                        inner.e2e.lock().record_field_submitted(ct);
                    }
                    (commit_token, op)
                } else {
                    (
                        None,
                        client.submit(Command::Reply {
                            confirm: true,
                            sdk_failure: None,
                            timing: self.timing,
                            token: *token,
                            message_type: msg_type,
                            return_code: rc,
                            payload,
                            wire_prefix,
                        })?,
                    )
                };
                let reply_client = client.clone();
                // Hold the reply target alongside budget/handler until ack so
                // dropping the last external Arc<Client> cannot close IPC early.
                let target = self.target.take();
                self.observation.take();
                let budget = self._budget.take();
                let handler = self._handler.take();
                reactor.spawn(async move {
                    let result = tokio::time::timeout(control_timeout, operation)
                        .await
                        .map_err(|_| {
                            err(ErrorCode::Timeout, "reply acknowledgement deadline elapsed")
                        })?
                        .map(|_| ());
                    if result.is_ok()
                        && let Some(((info, business), weak)) = field_commit
                        && let Some(inner) = weak.upgrade()
                        && let Some(ct) = field_token
                    {
                        if info.is_e2e_field {
                            commit_field_update(
                                &inner,
                                &info,
                                ct,
                                business,
                                &reply_client,
                                control_timeout,
                            );
                        } else {
                            inner.e2e.lock().confirm_field_value(ct, business);
                        }
                    }
                    drop((target, budget, handler));
                    result
                })
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => {
                let ack = direct.submit_reply_confirmed(msg_type, rc, wire_prefix, payload)?;
                let target = self.target.take();
                self.observation.take();
                let budget = self._budget.take();
                let handler = self._handler.take();
                reactor.spawn(async move {
                    let result =
                        tokio::time::timeout(control_timeout, ack)
                            .await
                            .map_err(|_| {
                                err(ErrorCode::Timeout, "reply acknowledgement deadline elapsed")
                            })?;
                    drop((target, budget, handler));
                    result
                })
            }
        };
        task.await
            .map_err(|_| err(ErrorCode::Disconnected, "reply task ended"))?
    }
    pub fn expects_response(&self) -> bool {
        self.target.is_some()
    }
    pub fn respond_blocking(&mut self, response: MethodResponse) -> Result<(), Error> {
        response.validate()?;
        self.check_length(&response)?;
        let (msg_type, rc, wire_prefix, payload, commit, business_value) =
            self.protect_reply(response);
        let target = self
            .target
            .as_ref()
            .ok_or_else(|| err(ErrorCode::StaleHandle, "response already accepted"))?;
        let (result, taken_target) = match target {
            ReplyTarget::Centralized { client, token } => {
                let (field_token, operation) = if commit
                    && let Some(info) = &self.field_commit
                    && let Some(inner) = self.e2e_owner.as_ref().and_then(|w| w.upgrade())
                {
                    let _serial = inner.field_serial.lock();
                    let commit_token = inner.e2e.lock().begin_field_commit(
                        info.service,
                        info.accessors,
                        info.registration_id,
                        info.binding_id,
                        info.handle,
                    );
                    let op = client.submit(Command::Reply {
                        confirm: true,
                        sdk_failure: None,
                        timing: self.timing,
                        token: *token,
                        message_type: msg_type,
                        return_code: rc,
                        payload,
                        wire_prefix,
                    })?;
                    if !info.is_e2e_field
                        && let Some(ct) = commit_token
                    {
                        inner.e2e.lock().record_field_submitted(ct);
                    }
                    (commit_token, op)
                } else {
                    (
                        None,
                        client.submit(Command::Reply {
                            confirm: true,
                            sdk_failure: None,
                            timing: self.timing,
                            token: *token,
                            message_type: msg_type,
                            return_code: rc,
                            payload,
                            wire_prefix,
                        })?,
                    )
                };
                let reply_client = client.clone();
                let taken = self.target.take();
                self.observation.take();
                let result = operation.wait(self.control_timeout).map(|_| ());
                if result.is_ok()
                    && commit
                    && let Some(business) = business_value
                    && let Some(info) = &self.field_commit
                    && let Some(inner) = self.e2e_owner.as_ref().and_then(|w| w.upgrade())
                    && let Some(ct) = field_token
                {
                    if info.is_e2e_field {
                        commit_field_update(
                            &inner,
                            info,
                            ct,
                            business,
                            &reply_client,
                            self.control_timeout,
                        );
                    } else {
                        inner.e2e.lock().confirm_field_value(ct, business);
                    }
                }
                (result, taken)
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => {
                let ack = direct.submit_reply_confirmed(msg_type, rc, wire_prefix, payload)?;
                let taken = self.target.take();
                self.observation.take();
                (ack.wait(self.control_timeout), taken)
            }
        };
        drop((taken_target, self._handler.take(), self._budget.take()));
        result
    }
    fn submit_response(
        &self,
        target: ReplyTarget,
        sdk_failure: Option<someipx_ipc::SdkReplyFailure>,
        response: MethodResponse,
    ) -> Result<(), Error> {
        let len_invalid = self.check_length(&response).is_err();
        let (msg_type, rc, wire_prefix, payload, commit, business_value) =
            self.protect_reply(response);
        let sdk_failure = if len_invalid {
            Some(someipx_ipc::SdkReplyFailure::InvalidCallbackReply)
        } else {
            sdk_failure
        };
        match target {
            ReplyTarget::Centralized { client, token } => {
                let field_commit = if commit {
                    self.field_commit
                        .clone()
                        .zip(business_value)
                        .zip(self.e2e_owner.clone())
                } else {
                    None
                };
                let res = if let Some(((info, business), weak)) = field_commit {
                    let deadline = Instant::now()
                        .checked_add(self.control_timeout)
                        .unwrap_or_else(Instant::now);
                    let reply_client = client.clone();
                    let control_timeout = self.control_timeout;
                    let is_e2e_field = info.is_e2e_field;
                    let field_owner = weak.upgrade();
                    let _serial = field_owner.as_ref().map(|inner| inner.field_serial.lock());
                    let field_token = field_owner.as_ref().and_then(|inner| {
                        inner.e2e.lock().begin_field_commit(
                            info.service,
                            info.accessors,
                            info.registration_id,
                            info.binding_id,
                            info.handle,
                        )
                    });
                    let submitted = client.submit_method(
                        Command::Reply {
                            confirm: true,
                            sdk_failure,
                            timing: self.timing,
                            token,
                            message_type: msg_type,
                            return_code: rc,
                            payload,
                            wire_prefix,
                        },
                        deadline,
                        None,
                        Box::new(move |_id, result| match result {
                            Ok(_) => {
                                if let Some(inner) = weak.upgrade()
                                    && let Some(ct) = field_token
                                {
                                    if info.is_e2e_field {
                                        commit_field_update(
                                            &inner,
                                            &info,
                                            ct,
                                            business,
                                            &reply_client,
                                            control_timeout,
                                        );
                                    } else {
                                        inner.e2e.lock().confirm_field_value(ct, business);
                                    }
                                }
                            }
                            Err(error) => {
                                static SETTER_REPLY_RATE: someipx_observability::RateLimiter =
                                    someipx_observability::RateLimiter::protocol();
                                if let Some(suppressed) = SETTER_REPLY_RATE.check() {
                                    someipx_observability::warn(
                                        "sdk.publish",
                                        format_args!(
                                            "stage=field_setter_reply_failed svc=0x{:04x} inst=0x{:04x} major={} field={} error={:?}{}",
                                            info.service.service_id,
                                            info.service.instance_id,
                                            info.service.major,
                                            info.handle,
                                            error.code,
                                            someipx_observability::Suppressed(suppressed)
                                        ),
                                    );
                                }
                            }
                        }),
                    );
                    if submitted.is_ok()
                        && !is_e2e_field
                        && let (Some(inner), Some(ct)) = (field_owner.as_ref(), field_token)
                    {
                        inner.e2e.lock().record_field_submitted(ct);
                    }
                    submitted.map(|_| ())
                } else {
                    client
                        .enqueue(
                            Command::Reply {
                                confirm: false,
                                sdk_failure,
                                timing: self.timing,
                                token,
                                message_type: msg_type,
                                return_code: rc,
                                payload,
                                wire_prefix,
                            },
                            None,
                        )
                        .map(|_| ())
                };
                res.inspect_err(|error| {
                    if error.code == ErrorCode::ResourceExhausted
                        && let Err(fallback_err) = client.enqueue(
                            Command::Reply {
                                confirm: false,
                                sdk_failure: Some(someipx_ipc::SdkReplyFailure::ReplyCapacity),
                                timing: self.timing,
                                token,
                                message_type: message_type::ERROR,
                                return_code: return_code::NOT_READY,
                                payload: Payload::new(),
                                wire_prefix: None,
                            },
                            None,
                        )
                    {
                        // A critical control reply cannot be silently discarded.
                        client.inner.error(
                            "sdk.reply",
                            format_args!(
                                "stage=reply_capacity_fallback trace_id={token} error={:?} action=disconnect",
                                fallback_err.code
                            ),
                        );
                        client.inner.fail();
                    }
                })
            }
            #[cfg(unix)]
            ReplyTarget::Direct(direct) => direct
                .send_reply_unconfirmed(
                    msg_type,
                    rc,
                    sdk_failure.map(|f| f as u8),
                    wire_prefix,
                    payload,
                )
                .inspect_err(|error| {
                    if error.code == ErrorCode::ResourceExhausted
                        && direct
                            .send_reply_unconfirmed(
                                message_type::ERROR,
                                return_code::NOT_READY,
                                Some(someipx_ipc::SdkReplyFailure::ReplyCapacity as u8),
                                None,
                                Payload::new(),
                            )
                            .is_err()
                    {
                        // Fail only the owning direct peer connection, never the daemon session.
                        direct.fail_connection("direct_reply_capacity_fallback_failed");
                    }
                }),
        }
    }
    pub(super) fn submit(mut self, response: MethodResponse) {
        // Report the invalid result locally; send only the documented NOT_OK on the wire.
        if response.validate().is_err() {
            self.fallback(someipx_ipc::SdkReplyFailure::InvalidCallbackReply);
            return;
        }
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(target, None, response);
        }
    }
    #[cfg(all(test, unix))]
    pub(crate) fn reserve_send_budget_for_test(
        &self,
        bytes: u32,
    ) -> tokio::sync::OwnedSemaphorePermit {
        let Some(ReplyTarget::Centralized { client, .. }) = &self.target else {
            panic!("expected centralized reply target");
        };
        client
            .inner
            .data_budget
            .clone()
            .try_acquire_many_owned(bytes)
            .unwrap()
    }
    fn fallback(&mut self, reason: someipx_ipc::SdkReplyFailure) {
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(
                target,
                Some(reason),
                MethodResponse::response(crate::ReturnCode::NotOk, Payload::new()),
            );
        }
    }
    /// Answer a request whose business entry closed while it was queued
    /// (StopOffer, re-Offer or handler change). User code never sees it.
    pub(super) fn reject_not_ready(mut self) {
        if let Some(target) = self.target.take() {
            let _ = self.submit_response(
                target,
                Some(someipx_ipc::SdkReplyFailure::HandlerMissing),
                MethodResponse::error(ReturnCode::NotReady, Payload::new()),
            );
        }
    }
}
impl Drop for ResponseSender {
    fn drop(&mut self) {
        self.fallback(if std::thread::panicking() {
            someipx_ipc::SdkReplyFailure::CallbackUnwinding
        } else {
            someipx_ipc::SdkReplyFailure::Unanswered
        });
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::engine::Client;
    use someipx_ipc::{Reply, Request, RequestContext, RequestOrigin, ServerMessage, Session};
    use std::{
        future::Future,
        os::unix::net::UnixListener,
        pin::pin,
        sync::mpsc,
        task::{Context, Poll, Wake, Waker},
    };

    // A blocking mock IPC peer deliberately avoids running a caller Tokio runtime.
    fn peer(acknowledge: bool) -> (Arc<Client>, mpsc::Receiver<Command>, TestServer) {
        peer_commands(acknowledge, 1)
    }
    struct TestServer {
        stop: Option<mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }
    impl TestServer {
        fn join(mut self) -> std::thread::Result<()> {
            let _ = self.stop.take().unwrap().send(());
            self.thread.take().unwrap().join()
        }
    }
    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
        }
    }
    fn peer_commands(
        acknowledge: bool,
        count: usize,
    ) -> (Arc<Client>, mpsc::Receiver<Command>, TestServer) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sx-handlers-{}-{id}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut stream = crate::engine::test_support::Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 2,
                    generation: 3,
                },
            );
            for _ in 0..count {
                let request: Request = stream.read().unwrap();
                let reply = if matches!(request.command, Command::RegisterMethod { .. }) {
                    Reply::Handle { handle: request.id }
                } else {
                    Reply::Accepted
                };
                tx.send(request.command).unwrap();
                if acknowledge {
                    stream.write(&ServerMessage::Result {
                        id: request.id,
                        result: Ok(reply),
                    });
                } else {
                    // Keep IPC alive past the configured local deadline.
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
            let _ = wait.recv();
        });
        let client = Arc::new(Client::connect(&path, "handler-test", "").unwrap());
        std::fs::remove_file(path).unwrap();
        (
            client,
            rx,
            TestServer {
                stop: Some(release),
                thread: Some(server),
            },
        )
    }

    fn sender(client: Arc<Client>, token: Option<u64>) -> ResponseSender {
        ResponseSender {
            observation: None,
            timing: None,
            target: token.map(|token| ReplyTarget::Centralized { client, token }),
            control_timeout: Duration::from_secs(1),
            _handler: Some(Arc::new(|_, _| {})),
            _budget: None,
            e2e_owner: None,
            field_commit: None,
            reply_protection: None,
        }
    }
    fn request() -> ApplicationRequest {
        ApplicationRequest {
            e2e: None,
            service: ServiceId {
                service_id: 1,
                instance_id: 1,
                major: 1,
                minor: 0,
            },
            method: 7,
            payload: vec![42].into(),
            context: RequestContext {
                origin: RequestOrigin::Unknown,
                daemon_boot: 1,
                trace_id: 2,
                deadline_unix_ms: 0,
                deadline_local: None,
            },
            response: None,
        }
    }
    fn block_on<F: Future>(future: F) -> F::Output {
        struct ThreadWake(std::thread::Thread);
        impl Wake for ThreadWake {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadWake(std::thread::current())));
        let mut context = Context::from_waker(&waker);
        let mut future = pin!(future);
        let end = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if let Poll::Ready(result) = future.as_mut().poll(&mut context) {
                return result;
            }
            assert!(std::time::Instant::now() < end, "future did not finish");
            std::thread::park_timeout(Duration::from_millis(10));
        }
    }
    fn assert_reply(
        rx: mpsc::Receiver<Command>,
        code: u8,
        payload: &[u8],
    ) -> Option<someipx_ipc::SdkReplyFailure> {
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            Command::Reply {
                token,
                message_type,
                return_code,
                payload: actual,
                sdk_failure,
                ..
            } => {
                assert_eq!(token, 9);
                assert_eq!(message_type, 0x80);
                assert_eq!(return_code, code);
                assert_eq!(actual.as_slice(), payload);
                sdk_failure
            }
            command => panic!("unexpected command: {command:?}"),
        }
    }

    #[test]
    fn immediate_and_deferred_callbacks_share_one_reply_capability() {
        let (client, rx, server) = peer(true);
        invoke(
            &|request: ApplicationRequest| {
                MethodResponse::response(crate::ReturnCode::Ok, request.payload)
            },
            request(),
            sender(client.clone(), Some(9)),
        );
        assert_reply(rx, 0, &[42]);
        server.join().unwrap();

        let (client, rx, server) = peer(true);
        let (tx, pending) = mpsc::channel();
        invoke(
            &|request: ApplicationRequest| {
                let copy = request.clone();
                tx.send(request.defer().unwrap()).unwrap();
                assert!(copy.defer().is_err());
                // Even a returned immediate result cannot complete a deferred token twice.
                MethodResponse::response(crate::ReturnCode::Ok, vec![99])
            },
            request(),
            sender(client.clone(), Some(9)),
        );
        pending
            .recv()
            .unwrap()
            .respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![61]))
            .unwrap();
        assert_reply(rx, 0, &[61]);
        server.join().unwrap();
    }

    #[test]
    fn unanswered_and_panicking_callbacks_send_not_ok_even_with_escaped_clone() {
        for panic in [false, true] {
            let (client, rx, server) = peer(true);
            let (tx, escaped) = mpsc::channel();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                invoke(
                    &|request: ApplicationRequest| {
                        tx.send(request.clone()).unwrap();
                        if panic {
                            panic!("business callback panic");
                        }
                    },
                    request(),
                    sender(client.clone(), Some(9)),
                );
            }));
            assert_eq!(outcome.is_err(), panic);
            let copy = escaped.recv().unwrap();
            assert!(copy.defer().is_err());
            assert_eq!(
                assert_reply(rx, 1, &[]),
                Some(if panic {
                    someipx_ipc::SdkReplyFailure::CallbackUnwinding
                } else {
                    someipx_ipc::SdkReplyFailure::Unanswered
                })
            );
            server.join().unwrap();
        }
    }

    #[test]
    fn invalid_response_kind_and_codes_preserve_delayed_sender_until_valid_completion() {
        use crate::{ResponseKind, ReturnCode};
        for invalid in [
            MethodResponse::error(ReturnCode::Ok, vec![]),
            MethodResponse::error(ReturnCode::Reserved(0), vec![]),
            MethodResponse::response(ReturnCode::NotReachable, vec![]),
            MethodResponse::error(ReturnCode::Timeout, vec![]),
            MethodResponse::error(ReturnCode::Reserved(5), vec![]),
            MethodResponse::response(ReturnCode::Reserved(6), vec![]),
        ] {
            for asynchronous in [false, true] {
                let (client, rx, server) = peer(true);
                let mut sender = sender(client, Some(9));
                let error = if asynchronous {
                    block_on(sender.respond(invalid.clone()))
                } else {
                    sender.respond_blocking(invalid.clone())
                }
                .unwrap_err();
                assert_eq!(error.code, ErrorCode::InvalidMessage);
                assert!(sender.expects_response());
                assert!(rx.try_recv().is_err());
                let valid = MethodResponse::response(ReturnCode::NotOk, vec![42]);
                assert_eq!(valid.kind, ResponseKind::Response);
                if asynchronous {
                    block_on(sender.respond(valid)).unwrap();
                } else {
                    sender.respond_blocking(valid).unwrap();
                }
                assert!(!sender.expects_response());
                assert_reply(rx, return_code::NOT_OK, &[42]);
                server.join().unwrap();
            }
            let (client, rx, server) = peer(true);
            sender(client.clone(), Some(9)).submit(invalid);
            assert_reply(rx, return_code::NOT_OK, &[]);
            server.join().unwrap();
        }
    }
    #[test]
    fn rejected_incoming_rr_fails_the_session_if_its_not_ready_reply_cannot_be_queued() {
        use super::super::Inner;
        let (client, commands, server) = peer_commands(true, 0);
        let budget = client.inner.control_budget.clone();
        let reservation = budget
            .clone()
            .try_acquire_many_owned(budget.available_permits() as u32)
            .unwrap();
        let inner = Inner::for_test(client.clone(), Default::default(), Duration::from_secs(1));
        let request = request();
        inner.dispatch(
            &client.inner,
            someipx_ipc::Event::Invocation {
                timing_ns: None,
                context: Box::new(request.context),
                token: 9,
                service: someipx_ipc::ServiceKey {
                    domain: "d".into(),
                    service_id: 1,
                    instance_id: 1,
                    major: 1,
                },
                method: 7,
                payload: vec![42].into(),
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
        assert!(
            client
                .inner
                .closed
                .load(std::sync::atomic::Ordering::Acquire)
        );
        assert!(commands.try_recv().is_err());
        drop(reservation);
        server.join().unwrap();
    }
    #[test]
    fn unanswered_rr_default_reply_uses_control_capacity_when_business_data_is_full() {
        let (client, commands, server) = peer(true);
        let response = sender(client.clone(), Some(9));
        let reservation = response
            .reserve_send_budget_for_test(client.inner.data_budget.available_permits() as u32);
        drop(response);
        assert_reply(commands, return_code::NOT_OK, &[]);
        assert!(
            !client
                .inner
                .closed
                .load(std::sync::atomic::Ordering::Acquire)
        );
        drop(reservation);
        server.join().unwrap();
    }
    #[test]
    fn unanswered_rr_cannot_silently_lose_its_default_reply_when_control_bytes_are_exhausted() {
        let (client, commands, server) = peer_commands(true, 0);
        let response = sender(client.clone(), Some(9));
        let budget = client.inner.control_budget.clone();
        let reservation = budget
            .clone()
            .try_acquire_many_owned(budget.available_permits() as u32)
            .unwrap();
        drop(response);
        assert!(
            client
                .inner
                .closed
                .load(std::sync::atomic::Ordering::Acquire),
            "if neither NOT_OK nor overload reply fits, the owning session must fail explicitly"
        );
        assert!(commands.try_recv().is_err());
        drop(reservation);
        server.join().unwrap();
    }
    #[test]
    fn ff_cannot_defer_or_send_a_reply() {
        let (client, rx, server) = peer(true);
        invoke(
            &|request: ApplicationRequest| {
                assert!(request.defer().is_err());
                MethodResponse::response(crate::ReturnCode::Ok, vec![42])
            },
            request(),
            sender(client.clone(), None),
        );
        client
            .submit(Command::Snapshot)
            .unwrap()
            .wait(Duration::from_secs(1))
            .unwrap();
        assert!(matches!(rx.recv().unwrap(), Command::Snapshot));
        server.join().unwrap();
    }

    #[test]
    fn async_reply_runs_without_caller_runtime_and_honors_control_timeout() {
        let (client, rx, server) = peer(true);
        block_on(
            sender(client.clone(), Some(9))
                .respond(MethodResponse::response(crate::ReturnCode::Ok, vec![42])),
        )
        .unwrap();
        assert_reply(rx, 0, &[42]);
        server.join().unwrap();
        for asynchronous in [false, true] {
            let (client, rx, server) = peer(false);
            let mut response = sender(client.clone(), Some(9));
            response.control_timeout = Duration::from_millis(20);
            let error = if asynchronous {
                block_on(
                    response.respond(MethodResponse::response(crate::ReturnCode::Ok, vec![42])),
                )
            } else {
                response.respond_blocking(MethodResponse::response(crate::ReturnCode::Ok, vec![42]))
            }
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::Timeout);
            assert_reply(rx, 0, &[42]);
            server.join().unwrap();
        }
    }
    #[test]
    fn exact_overrides_any_and_unregister_restores_the_same_daemon_route() {
        use super::super::{Application, Inner};
        let (client, commands, server) = peer_commands(true, 2);
        let mut document = someipx_config::ConfigDocument::parse(
            "handler-test",
            include_str!("../../../examples/sdk-example.toml"),
        )
        .unwrap();
        let mut interface = document.services.remove(0);
        // Keep the Field declarations: Any must not acquire its getter/setter.
        interface.methods.retain(|m| m.id != 4);
        let service = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let app = Application {
            inner: Inner::for_test(
                client,
                [(service, interface.contract)].into_iter().collect(),
                Duration::from_secs(1),
            ),
        };
        app.register_request_handler(service, Method::Any, |r| {
            MethodResponse::response(crate::ReturnCode::Ok, r.payload)
        })
        .unwrap();
        assert!(matches!(
            commands.recv().unwrap(),
            Command::RegisterMethod { method: 1, .. }
        ));
        assert_eq!(app.inner.book.lock().requests.len(), 1);
        assert_eq!(
            app.register_request_handler(service, Method::Any, |_| ())
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        app.register_request_handler(service, Method::Exact(1), |r| {
            MethodResponse::response(crate::ReturnCode::Ok, r.payload)
        })
        .unwrap();
        {
            let book = app.inner.book.lock();
            assert!(Arc::ptr_eq(
                &book.requests[&(service, 1)].1,
                &book.request_handlers[&(service, Method::Exact(1))]
            ));
        }
        app.unregister_request_handler(service, 1).unwrap();
        let in_flight = {
            let book = app.inner.book.lock();
            assert!(Arc::ptr_eq(
                &book.requests[&(service, 1)].1,
                &book.request_handlers[&(service, Method::Any)]
            ));
            book.requests[&(service, 1)].1.clone()
        };
        assert_eq!(
            app.unregister_request_handler(service, Method::Any)
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        drop(in_flight);
        app.unregister_request_handler(service, Method::Any)
            .unwrap();
        assert!(matches!(commands.recv().unwrap(), Command::Release { .. }));
        assert!(app.inner.book.lock().requests.is_empty());
        server.join().unwrap();
    }

    #[test]
    fn cloned_request_shares_one_shot_response_capability() {
        let (sender, mut peer, conn, _manager) = direct_sender(3, 7, Duration::from_secs(1));
        let req = request();
        let (clone_tx, clone_rx) = std::sync::mpsc::channel();
        invoke(
            &move |r: ApplicationRequest| {
                let r2 = r.clone();
                let taken = r2.defer().unwrap();
                clone_tx.send(r.defer().is_err()).unwrap();
                taken.submit(MethodResponse::response(ReturnCode::Ok, vec![7]));
            },
            req,
            sender,
        );
        assert!(clone_rx.recv().unwrap());
        assert!(matches!(
            read_direct_reply(&conn, &mut peer),
            someipx_ipc::direct::DirectMessage::Reply {
                generation: 3,
                operation_id: 7,
                return_code: 0,
                payload,
                ..
            } if payload.as_slice() == [7]
        ));
    }

    fn read_direct_reply(
        conn: &Arc<super::super::direct::DirectConnection>,
        peer: &mut tokio::net::UnixStream,
    ) -> someipx_ipc::direct::DirectMessage {
        let handle = conn.io_handle_for_test();
        let _enter = handle.enter();
        block_on(async {
            tokio::time::timeout(
                Duration::from_secs(2),
                someipx_ipc::direct::read_direct_frame_async(peer, someipx_ipc::IPC_QUEUE_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
        })
    }

    fn direct_sender(
        generation: u64,
        op_id: u64,
        control_timeout: Duration,
    ) -> (
        ResponseSender,
        tokio::net::UnixStream,
        Arc<super::super::direct::DirectConnection>,
        Arc<super::super::direct::DirectManager>,
    ) {
        let (target, peer, conn, manager) =
            super::super::direct::DirectReplyTarget::for_test(generation, op_id);
        let sender = ResponseSender {
            observation: None,
            timing: None,
            control_timeout,
            target: Some(ReplyTarget::Direct(target)),
            _handler: Some(Arc::new(|_, _| {})),
            _budget: None,
            e2e_owner: None,
            field_commit: None,
            reply_protection: None,
        };
        (sender, peer, conn, manager)
    }

    #[test]
    fn direct_inline_reply_skips_confirm_and_sends_once() {
        let (sender, mut peer, conn, _manager) = direct_sender(5, 11, Duration::from_millis(200));
        invoke(
            &|request: ApplicationRequest| {
                MethodResponse::response(ReturnCode::from(0x22), request.payload)
            },
            request(),
            sender,
        );
        match read_direct_reply(&conn, &mut peer) {
            someipx_ipc::direct::DirectMessage::Reply {
                generation,
                operation_id,
                message_type: mt,
                return_code: rc,
                flags,
                failure_cause,
                payload,
                ..
            } => {
                assert_eq!((generation, operation_id), (5, 11));
                assert_eq!(mt, message_type::RESPONSE);
                assert_eq!(rc, 0x22);
                assert_eq!(flags & someipx_ipc::direct::FLAG_CONFIRM, 0);
                assert_eq!(failure_cause, None);
                assert_eq!(payload.as_slice(), &[42]);
            }
            other => panic!("unexpected direct frame: {other:?}"),
        }
        let mut extra = [0u8; 1];
        match peer.try_read(&mut extra) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("expected no bytes or clean EOF after fail_all, got {other:?}"),
        }
    }

    #[test]
    fn direct_deferred_reply_waits_for_ack_and_maps_status() {
        use someipx_ipc::direct::{FLAG_CONFIRM, ReplyAckStatus};
        let cases = [
            (Some(ReplyAckStatus::Accepted), Ok(())),
            (
                Some(ReplyAckStatus::StaleHandle),
                Err(ErrorCode::StaleHandle),
            ),
            (
                Some(ReplyAckStatus::ResourceExhausted),
                Err(ErrorCode::ResourceExhausted),
            ),
            (
                Some(ReplyAckStatus::Rejected),
                Err(ErrorCode::InvalidMessage),
            ),
            (None, Err(ErrorCode::Timeout)),
        ];
        for (ack_status, expected) in cases {
            for asynchronous in [false, true] {
                let timeout = if ack_status.is_some() {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(50)
                };
                let (mut sender, peer, conn, _manager) = direct_sender(7, 19, timeout);
                // Wait for the actual reply frame before delivering the test ack
                // so thread scheduling cannot fire the ack before pending_acks
                // registration (mirrors real peer wire causality).
                let (ack_handle, mut direct_peer) = if let Some(status) = ack_status {
                    let ack_conn = conn.clone();
                    let mut peer = peer;
                    (
                        Some(std::thread::spawn(move || {
                            let frame = read_direct_reply(&ack_conn, &mut peer);
                            ack_conn.deliver_reply_ack_for_test(7, 19, status);
                            (peer, frame)
                        })),
                        None,
                    )
                } else {
                    (None, Some(peer))
                };
                let response = MethodResponse::error(ReturnCode::NotReady, vec![9]);
                let actual = if asynchronous {
                    block_on(sender.respond(response))
                } else {
                    sender.respond_blocking(response)
                };
                match &expected {
                    Ok(()) => actual.unwrap(),
                    Err(code) => assert_eq!(actual.unwrap_err().code, *code),
                }
                assert!(!sender.expects_response());
                let (peer, frame) = if let Some(handle) = ack_handle {
                    handle.join().unwrap()
                } else {
                    let mut peer = direct_peer.take().unwrap();
                    let frame = read_direct_reply(&conn, &mut peer);
                    (peer, frame)
                };
                match frame {
                    someipx_ipc::direct::DirectMessage::Reply {
                        flags,
                        message_type: mt,
                        return_code: rc,
                        payload,
                        ..
                    } => {
                        assert_ne!(flags & FLAG_CONFIRM, 0);
                        assert_eq!(mt, message_type::ERROR);
                        assert_eq!(rc, return_code::NOT_READY);
                        assert_eq!(payload.as_slice(), &[9]);
                    }
                    other => panic!("unexpected direct frame: {other:?}"),
                }
                drop(sender);
                let mut extra = [0u8; 1];
                assert_eq!(
                    peer.try_read(&mut extra).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[test]
    fn direct_unanswered_and_panicking_callbacks_send_not_ok_with_cause() {
        for panic in [false, true] {
            let (sender, mut peer, conn, _manager) =
                direct_sender(9, 23, Duration::from_millis(100));
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                invoke(
                    &|_: ApplicationRequest| {
                        if panic {
                            panic!("direct callback panic");
                        }
                    },
                    request(),
                    sender,
                );
            }));
            assert_eq!(outcome.is_err(), panic);
            match read_direct_reply(&conn, &mut peer) {
                someipx_ipc::direct::DirectMessage::Reply {
                    message_type: mt,
                    return_code: rc,
                    flags,
                    failure_cause,
                    payload,
                    ..
                } => {
                    assert_eq!(mt, message_type::RESPONSE);
                    assert_eq!(rc, return_code::NOT_OK);
                    assert_eq!(flags & someipx_ipc::direct::FLAG_CONFIRM, 0);
                    assert!(payload.is_empty());
                    assert_eq!(
                        failure_cause,
                        Some(if panic {
                            someipx_ipc::SdkReplyFailure::CallbackUnwinding as u8
                        } else {
                            someipx_ipc::SdkReplyFailure::Unanswered as u8
                        })
                    );
                }
                other => panic!("unexpected direct frame: {other:?}"),
            }
        }
    }

    #[test]
    fn direct_reply_capacity_falls_back_to_not_ready_and_fails_only_direct_conn() {
        // Large reply exceeds remaining send budget while small NOT_READY fits.
        let (sender, mut peer, conn, _manager) = direct_sender(2, 31, Duration::from_millis(100));
        let Some(ReplyTarget::Direct(target)) = &sender.target else {
            panic!("expected direct reply target");
        };
        let total = someipx_ipc::IPC_QUEUE_BYTES as u32;
        let held = target.reserve_send_budget_for_test(total - 64);
        sender.submit(MethodResponse::response(ReturnCode::Ok, vec![7; 256]));
        match read_direct_reply(&conn, &mut peer) {
            someipx_ipc::direct::DirectMessage::Reply {
                message_type: mt,
                return_code: rc,
                flags,
                failure_cause,
                payload,
                ..
            } => {
                assert_eq!(mt, message_type::ERROR);
                assert_eq!(rc, return_code::NOT_READY);
                assert_eq!(flags & someipx_ipc::direct::FLAG_CONFIRM, 0);
                assert_eq!(
                    failure_cause,
                    Some(someipx_ipc::SdkReplyFailure::ReplyCapacity as u8)
                );
                assert!(payload.is_empty());
            }
            other => panic!("unexpected direct frame: {other:?}"),
        }
        assert!(!conn.is_closed_for_test());
        drop(held);

        // When even NOT_READY cannot fit, only the direct connection fails;
        // the daemon control session remains connected.
        let (client, _commands, server) = peer_commands(true, 0);
        let (sender, peer, conn, _manager) = direct_sender(2, 32, Duration::from_millis(100));
        let Some(ReplyTarget::Direct(target)) = &sender.target else {
            panic!("expected direct reply target");
        };
        let held = target.reserve_send_budget_for_test(total);
        sender.submit(MethodResponse::response(ReturnCode::Ok, vec![7; 64]));
        assert!(conn.is_closed_for_test());
        assert!(
            !client
                .inner
                .closed
                .load(std::sync::atomic::Ordering::Acquire)
        );
        let mut extra = [0u8; 1];
        match peer.try_read(&mut extra) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("expected no bytes or clean EOF after fail_all, got {other:?}"),
        }
        drop(held);
        server.join().unwrap();
    }

    #[test]
    fn non_e2e_setter_with_e2e_notifier_overflow_converts_to_e2e_not_available() {
        let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
        let doc = someipx_config::ConfigDocument::parse(
            "field.toml",
            &format!(
                "schema_version = 1\n\
                [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
                [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
                [[services.methods]]\nid = 3\ntransport = 'udp'\n\
                [[services.methods]]\nid = 4\ntransport = 'udp'\n\
                [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
                e2e = {{ profile = 'p04', data_id = 5, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n\
                [[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n"
            ),
        )
        .unwrap();
        let svc = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let s = ResponseSender {
            reply_protection: None,
            field_commit: Some(Box::new(super::super::e2e::FieldReplyInfo {
                service: svc,
                accessors: crate::FieldAccessors {
                    getter: Some(3),
                    setter: Some(4),
                    notifier: Some(0x8001),
                },
                registration_id: someipx_protocol::field::FieldRegistrationId(1),
                binding_id: someipx_protocol::id::SessionBindingId(1),
                handle: 1,
                notifier: Some(0x8001),
                notifier_e2e: doc.services[0]
                    .contract
                    .member_e2e(0x8001)
                    .map(|c| Arc::new(c.clone())),
                is_e2e_field: true,
            })),
            e2e_owner: None,
            observation: None,
            timing: None,
            control_timeout: Duration::from_secs(1),
            target: None,
            _handler: None,
            _budget: None,
        };
        let (mt, rc, prefix, payload, commit, business) =
            s.protect_reply(MethodResponse::response(ReturnCode::Ok, vec![1u8, 2u8]));
        assert_eq!(mt, message_type::ERROR);
        assert_eq!(rc, return_code::E2E_NOT_AVAILABLE);
        assert!(prefix.is_none());
        assert!(payload.is_empty());
        assert!(!commit);
        assert!(business.is_none());
    }

    #[test]
    fn field_serial_prevents_concurrent_counter_and_cache_regression() {
        let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
        let doc = someipx_config::ConfigDocument::parse(
            "field-race.toml",
            &format!(
                "schema_version = 1\n\
                [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
                [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
                [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
                e2e = {{ profile = 'p04', data_id = 5, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
            ),
        )
        .unwrap();
        let svc = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let accessors = crate::FieldAccessors {
            getter: None,
            setter: None,
            notifier: Some(0x8001),
        };
        let iface = doc.services[0].contract.clone();
        static NEXT_RACE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT_RACE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sx-field-race-{}-{id}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut stream = crate::engine::test_support::Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 2,
                    generation: 3,
                },
            );
            while let Ok(request) = stream.read() {
                if matches!(request.command, Command::Close) {
                    stream.write(&ServerMessage::Result {
                        id: request.id,
                        result: Ok(Reply::Accepted),
                    });
                    break;
                }
                tx.send(request.command).unwrap();
                stream.write(&ServerMessage::Result {
                    id: request.id,
                    result: Ok(Reply::Accepted),
                });
            }
        });
        let client = Arc::new(Client::connect(&path, "field-race", "").unwrap());
        std::fs::remove_file(path).unwrap();
        let inner = super::super::Inner::for_test(
            client.clone(),
            std::collections::HashMap::from([(svc, iface.clone())]),
            Duration::from_secs(2),
        );
        let (reg_id, bind_id) = inner.e2e.lock().register_field(svc, accessors, 7, None);
        let info = super::super::e2e::FieldReplyInfo {
            service: svc,
            accessors,
            registration_id: reg_id,
            binding_id: bind_id,
            handle: 7,
            notifier: Some(0x8001),
            notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
            is_e2e_field: true,
        };
        // Drive the real `commit_field_update` helper concurrently across 4 threads.
        let emitted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut threads = Vec::new();
        for t in 0u8..4 {
            let inner = inner.clone();
            let info = info.clone();
            let client = client.clone();
            let emitted = emitted.clone();
            threads.push(std::thread::spawn(move || {
                for i in 0u8..25 {
                    let ct = inner
                        .e2e
                        .lock()
                        .begin_field_commit(svc, accessors, reg_id, bind_id, 7)
                        .unwrap();
                    if commit_field_update(
                        &inner,
                        &info,
                        ct,
                        Payload::from([t * 25 + i].as_slice()),
                        &client,
                        Duration::from_secs(2),
                    ) {
                        emitted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
        let emitted_count = emitted.load(std::sync::atomic::Ordering::Relaxed);
        assert!(
            emitted_count >= 25,
            "expected >=25 emitted updates, got {emitted_count}"
        );
        // Every non-superseded UpdateField arrived on IPC in strictly monotonic session_id order.
        let mut last_ses = 0u16;
        for _ in 0..emitted_count {
            let Command::UpdateField { wire_prefix, .. } =
                rx.recv_timeout(Duration::from_secs(2)).unwrap()
            else {
                panic!("expected UpdateField");
            };
            let ses = u16::from_be_bytes([wire_prefix.unwrap()[2], wire_prefix.unwrap()[3]]);
            assert_eq!(ses, last_ses + 1);
            last_ses = ses;
        }
        // Out-of-order cache updates never regress the cached value.
        {
            let mut e2e = inner.e2e.lock();
            let older = e2e
                .begin_field_commit(svc, accessors, reg_id, bind_id, 7)
                .unwrap();
            let newer = e2e
                .begin_field_commit(svc, accessors, reg_id, bind_id, 7)
                .unwrap();
            assert!(e2e.confirm_field_value(newer, Payload::from([20u8].as_slice())));
            assert!(!e2e.confirm_field_value(older, Payload::from([19u8].as_slice())));
            assert_eq!(
                e2e.get_field_value(svc, accessors).unwrap().as_slice(),
                &[20]
            );
        }
        let _ = client
            .submit(Command::Close)
            .unwrap()
            .wait(Duration::from_secs(2));
        server.join().unwrap();
    }

    #[test]
    fn late_setter_reply_stale_handle_does_not_pollute_cache_or_emit_update_field() {
        let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
        let doc = someipx_config::ConfigDocument::parse(
            "late-setter.toml",
            &format!(
                "schema_version = 1\n\
                [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
                [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\ngroups = [1]\n\
                [[services.methods]]\nid = 3\ntransport = 'udp'\n\
                [[services.methods]]\nid = 4\ntransport = 'udp'\n\
                [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
                [[services.fields]]\ngetter = 3\nsetter = 4\nnotifier = 0x8001\n\
                e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
            ),
        )
        .unwrap();
        let svc = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let accessors = crate::FieldAccessors {
            getter: Some(3),
            setter: Some(4),
            notifier: Some(0x8001),
        };
        let iface = doc.services[0].contract.clone();

        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sx-late-setter-{}-{id}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let mut stream = crate::engine::test_support::Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 2,
                    generation: 3,
                },
            );
            // 1) respond_blocking Reply -> StaleHandle (late reply after timeout)
            // 2) submit_response Reply -> StaleHandle (late inline reply after timeout)
            // 3) submit_response Reply -> Accepted (triggers UpdateField)
            // 4) UpdateField -> Accepted (updates field_cache to [88])
            for step in 0..4 {
                let request: Request = stream.read().unwrap();
                tx.send(request.command).unwrap();
                let result = if step < 2 {
                    Err(someipx_ipc::Error::new(
                        ErrorCode::StaleHandle,
                        "late reply",
                    ))
                } else {
                    Ok(Reply::Accepted)
                };
                stream.write(&ServerMessage::Result {
                    id: request.id,
                    result,
                });
            }
            let _ = wait.recv();
        });
        let client = Arc::new(Client::connect(&path, "late-setter", "").unwrap());
        std::fs::remove_file(path).unwrap();
        let inner = super::super::Inner::for_test(
            client.clone(),
            std::collections::HashMap::from([(svc, iface.clone())]),
            Duration::from_secs(2),
        );
        let (reg_id, bind_id) = inner.e2e.lock().register_field(
            svc,
            accessors,
            9,
            Some(Payload::from([19u8].as_slice())),
        );

        let make_sender = |token: u64| ResponseSender {
            reply_protection: None,
            field_commit: Some(Box::new(super::super::e2e::FieldReplyInfo {
                service: svc,
                accessors,
                registration_id: reg_id,
                binding_id: bind_id,
                handle: 9,
                notifier: Some(0x8001),
                notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
                is_e2e_field: true,
            })),
            e2e_owner: Some(Arc::downgrade(&inner)),
            observation: None,
            timing: None,
            control_timeout: Duration::from_secs(2),
            target: Some(ReplyTarget::Centralized {
                client: client.clone(),
                token,
            }),
            _handler: None,
            _budget: None,
        };

        // 1) respond_blocking gets StaleHandle -> no UpdateField, cache stays [19].
        let mut s1 = make_sender(1);
        assert_eq!(
            s1.respond_blocking(MethodResponse::response(ReturnCode::Ok, vec![77u8]))
                .unwrap_err()
                .code,
            ErrorCode::StaleHandle
        );
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Command::Reply { token: 1, .. }
        ));
        assert_eq!(
            inner
                .e2e
                .lock()
                .get_field_value(svc, accessors)
                .unwrap()
                .as_slice(),
            &[19]
        );

        // 2) submit_response (inline) gets StaleHandle -> no UpdateField, cache stays [19].
        let mut s2 = make_sender(2);
        let t2 = s2.target.take().unwrap();
        s2.submit_response(
            t2,
            None,
            MethodResponse::response(ReturnCode::Ok, vec![78u8]),
        )
        .unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Command::Reply { token: 2, .. }
        ));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(
            inner
                .e2e
                .lock()
                .get_field_value(svc, accessors)
                .unwrap()
                .as_slice(),
            &[19]
        );

        // 3) submit_response (inline) gets Accepted -> emits UpdateField and updates cache to [88].
        let mut s3 = make_sender(3);
        let t3 = s3.target.take().unwrap();
        s3.submit_response(
            t3,
            None,
            MethodResponse::response(ReturnCode::Ok, vec![88u8]),
        )
        .unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Command::Reply { token: 3, .. }
        ));
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Command::UpdateField {
                handle: 9,
                notify: true,
                wire_prefix: Some(_),
                ..
            }
        ));
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if inner
                .e2e
                .lock()
                .get_field_value(svc, accessors)
                .unwrap()
                .as_slice()
                == [88]
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            inner
                .e2e
                .lock()
                .get_field_value(svc, accessors)
                .unwrap()
                .as_slice(),
            &[88]
        );
        let _ = release.send(());
        server.join().unwrap();
    }

    #[test]
    fn superseded_e2e_setter_commit_skips_stale_update_field() {
        let sm = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";
        let doc = someipx_config::ConfigDocument::parse(
            "field-superseded.toml",
            &format!(
                "schema_version = 1\n\
                [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
                [[services]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30502\ngroups = [1]\n\
                [[services.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
                e2e = {{ profile = 'p04', data_id = 7, min_data_length = 160, max_data_length = 168, max_delta_counter = 2, {sm} }}\n"
            ),
        )
        .unwrap();
        let svc = ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        };
        let accessors = crate::FieldAccessors {
            getter: None,
            setter: None,
            notifier: Some(0x8001),
        };
        let iface = doc.services[0].contract.clone();
        let (client, rx, server) = peer_commands(true, 1);
        let inner = super::super::Inner::for_test(
            client.clone(),
            std::collections::HashMap::from([(svc, iface.clone())]),
            Duration::from_secs(2),
        );
        let (reg_id, bind_id) = inner.e2e.lock().register_field(svc, accessors, 11, None);
        let info = super::super::e2e::FieldReplyInfo {
            service: svc,
            accessors,
            registration_id: reg_id,
            binding_id: bind_id,
            handle: 11,
            notifier: Some(0x8001),
            notifier_e2e: iface.member_e2e(0x8001).map(|c| Arc::new(c.clone())),
            is_e2e_field: true,
        };
        let older_setter_token = inner
            .e2e
            .lock()
            .begin_field_commit(svc, accessors, reg_id, bind_id, 11)
            .unwrap();
        // A subsequent publish_field commits a newer value before the setter ack runs.
        let newer_token = inner
            .e2e
            .lock()
            .begin_field_commit(svc, accessors, reg_id, bind_id, 11)
            .unwrap();
        inner.e2e.lock().record_field_submitted(newer_token);
        inner
            .e2e
            .lock()
            .confirm_field_value(newer_token, Payload::from([99u8].as_slice()));

        // The delayed setter commit must skip UpdateField and leave the newer cache intact.
        commit_field_update(
            &inner,
            &info,
            older_setter_token,
            Payload::from([11u8].as_slice()),
            &client,
            Duration::from_secs(2),
        );
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(
            inner
                .e2e
                .lock()
                .get_field_value(svc, accessors)
                .unwrap()
                .as_slice(),
            &[99]
        );
        // Unregistering and re-registering the Field with a new daemon handle (initial: None)
        // must prevent an old completion from rebinding to the new handle or polluting its cache!
        inner.e2e.lock().unregister_field(svc, accessors);
        let (reg_id_2, bind_id_2) = inner.e2e.lock().register_field(svc, accessors, 22, None);
        assert_ne!(reg_id_2, reg_id);
        let stale_from_reg1 = someipx_protocol::field::FieldCommitToken {
            key: older_setter_token.key,
            registration_id: reg_id,
            binding_id: bind_id,
            daemon_handle: someipx_protocol::id::HandleId(11),
            seq: someipx_protocol::field::FieldSeq(999),
        };
        commit_field_update(
            &inner,
            &info,
            stale_from_reg1,
            Payload::from([55u8].as_slice()),
            &client,
            Duration::from_secs(2),
        );
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert!(inner.e2e.lock().get_field_value(svc, accessors).is_none());

        // Reconnect handle rebinding keeps reg_id_2 and advances binding_id even if
        // the restarted daemon reuses the EXACT SAME numeric handle 22!
        let pre_reconnect = inner
            .e2e
            .lock()
            .begin_field_commit(svc, accessors, reg_id_2, bind_id_2, 22)
            .unwrap();
        let _detached = inner
            .e2e
            .lock()
            .detach_field_handle(svc, accessors, reg_id_2)
            .unwrap();
        let bind_id_same_handle = inner
            .e2e
            .lock()
            .rebind_field_handle(svc, accessors, reg_id_2, 22)
            .unwrap();
        assert_ne!(bind_id_same_handle, bind_id_2);
        commit_field_update(
            &inner,
            &info,
            pre_reconnect,
            Payload::from([66u8].as_slice()),
            &client,
            Duration::from_secs(2),
        );
        assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
        assert!(inner.e2e.lock().get_field_value(svc, accessors).is_none());

        // Reconnect with a different numeric handle 33 also advances binding_id and accepts fresh token.
        let bind_id_3 = inner
            .e2e
            .lock()
            .rebind_field_handle(svc, accessors, reg_id_2, 33)
            .unwrap();
        let fresh_token = inner
            .e2e
            .lock()
            .begin_field_commit(svc, accessors, reg_id_2, bind_id_3, 33)
            .unwrap();
        commit_field_update(
            &inner,
            &info,
            fresh_token,
            Payload::from([77u8].as_slice()),
            &client,
            Duration::from_secs(2),
        );
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            Command::UpdateField { handle: 33, .. }
        ));
        server.join().unwrap();
    }
}

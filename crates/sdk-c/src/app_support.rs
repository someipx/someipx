//! Internal FFI support types, callback gates, staging budgets, and conversions for the C SDK.
use super::{
    abi::*,
    application::{SxApp, SxResponse, SxServiceToken},
    input,
};
use parking_lot::{Condvar, Mutex};
use someipx_ipc::protocol::return_code;
use someipx_sdk::{
    ApplicationRequest, DomainId, Error, EventNotification, FieldAccessors, HandlerResult,
    Instance, Method, MethodResponse, MethodResult, MinorMatch, Payload, RequestOrigin,
    RequestOutcome, ResponseKind, ReturnCode, ServiceAvailability, ServiceId, ServiceMatch,
    SubscriptionStatus,
};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::c_void,
    ptr, slice,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

thread_local! {
    pub(crate) static IN_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

const CLOSED_BIT: usize = 1usize << (usize::BITS - 1);
const CLOSING_BIT: usize = 1usize << (usize::BITS - 2);
const COUNT_MASK: usize = !(CLOSED_BIT | CLOSING_BIT);

#[derive(Default)]
pub(crate) struct Gate {
    state: AtomicUsize,
    wait_lock: Mutex<usize>,
    changed: Condvar,
}

pub(crate) struct Callback<'a>(&'a Gate, bool);

pub(crate) struct Pending(Arc<Gate>);

impl Pending {
    pub(crate) fn gate(&self) -> &Gate {
        &self.0
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.0.decrement();
    }
}

impl Gate {
    pub(crate) fn enter(&self) -> Option<Callback<'_>> {
        let prev = self.state.fetch_add(1, Ordering::AcqRel);
        if prev & CLOSED_BIT != 0 {
            self.state.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(Callback(self, IN_CALLBACK.replace(true)))
    }

    pub(crate) fn pending(self: &Arc<Self>) -> Pending {
        self.state.fetch_add(1, Ordering::AcqRel);
        Pending(self.clone())
    }

    fn decrement(&self) {
        let prev = self.state.fetch_sub(1, Ordering::AcqRel);
        debug_assert!((prev & COUNT_MASK) >= 1, "gate underflow");
        if (prev & CLOSING_BIT != 0) && ((prev & COUNT_MASK) == 1) {
            // Pair with `close()` holding `wait_lock` while setting `CLOSING_BIT`
            // so a zero transition cannot miss a sleeping waiter.
            let _guard = self.wait_lock.lock();
            self.changed.notify_all();
        }
    }

    fn try_mark_closed(&self, state: usize) -> bool {
        debug_assert!((state & COUNT_MASK) == 0);
        self.state
            .compare_exchange(state, CLOSED_BIT, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(crate) fn close(&self, timeout: Duration) -> bool {
        let Some(end) = Instant::now().checked_add(timeout) else {
            return false;
        };
        let cur = self.state.load(Ordering::Acquire);
        if cur & CLOSED_BIT != 0 {
            return true;
        }
        if cur == 0 && self.try_mark_closed(0) {
            return true;
        }

        let mut waiters = self.wait_lock.lock();
        *waiters += 1;
        self.state.fetch_or(CLOSING_BIT, Ordering::AcqRel);
        let closed = loop {
            let state = self.state.load(Ordering::Acquire);
            if state & CLOSED_BIT != 0 {
                break true;
            }
            if (state & COUNT_MASK) == 0 {
                if self.try_mark_closed(state) {
                    break true;
                }
                continue;
            }
            let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                break false;
            };
            if self.changed.wait_for(&mut waiters, remaining).timed_out() {
                let state = self.state.load(Ordering::Acquire);
                break (state & CLOSED_BIT != 0)
                    || ((state & COUNT_MASK) == 0 && self.try_mark_closed(state));
            }
        };
        *waiters -= 1;
        if *waiters == 0 {
            self.state.fetch_and(!CLOSING_BIT, Ordering::Release);
        } else if closed {
            self.changed.notify_all();
        }
        closed
    }

    #[cfg(test)]
    pub(crate) fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) & CLOSED_BIT != 0
    }
}

impl Drop for Callback<'_> {
    fn drop(&mut self) {
        IN_CALLBACK.set(self.1);
        self.0.decrement();
    }
}

pub(crate) struct TokenRegistry<T> {
    entries: Mutex<HashMap<usize, Arc<T>>>,
}

impl<T> Default for TokenRegistry<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl<T> TokenRegistry<T> {
    pub(crate) fn get(&self, raw: *mut T) -> Result<Arc<T>, i32> {
        if raw.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        self.entries
            .lock()
            .get(&(raw as usize))
            .cloned()
            .ok_or(SX_INVALID_ARGUMENT)
    }

    pub(crate) fn insert(&self, value: T) -> *mut T {
        let entry = Arc::new(value);
        let raw = Arc::as_ptr(&entry) as *mut T;
        self.entries.lock().insert(raw as usize, entry);
        raw
    }

    pub(crate) fn insert_bounded(
        &self,
        limit: usize,
        counted: impl Fn(&T) -> bool,
        value: T,
    ) -> Result<*mut T, T> {
        let mut entries = self.entries.lock();
        if entries.values().filter(|entry| counted(entry)).count() >= limit {
            return Err(value);
        }
        let entry = Arc::new(value);
        let raw = Arc::as_ptr(&entry) as *mut T;
        entries.insert(raw as usize, entry);
        Ok(raw)
    }

    pub(crate) fn remove_raw(&self, raw: *mut T) -> Option<Arc<T>> {
        if raw.is_null() {
            return None;
        }
        self.entries.lock().remove(&(raw as usize))
    }

    pub(crate) fn take_if(
        &self,
        raw: *mut T,
        check: impl FnOnce(&T) -> Result<(), i32>,
    ) -> Result<(usize, Arc<T>), i32> {
        if raw.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        let key = raw as usize;
        let mut entries = self.entries.lock();
        let entry = entries.get(&key).ok_or(SX_INVALID_ARGUMENT)?;
        check(entry)?;
        let removed = entries.remove(&key).unwrap();
        Ok((key, removed))
    }

    pub(crate) fn restore(&self, key: usize, entry: Arc<T>) {
        self.entries.lock().insert(key, entry);
    }
}

pub(crate) struct InputStaging {
    pub(crate) budget: someipx_ipc::ByteBudget,
    rejections: someipx_observability::resource::RejectionTracker,
}

impl InputStaging {
    pub(crate) fn new() -> Self {
        Self {
            budget: someipx_ipc::ByteBudget::new(someipx_ipc::IPC_QUEUE_BYTES),
            rejections: someipx_observability::resource::RejectionTracker::new(),
        }
    }

    pub(crate) unsafe fn payload(&self, p: *const u8, n: usize) -> Result<Payload, i32> {
        if p.is_null() && n != 0 {
            return Err(SX_INVALID_ARGUMENT);
        }
        Ok(if n == 0 {
            Payload::new()
        } else {
            let reservation = self.budget.try_reserve(n).map_err(|rej| {
                use someipx_observability::resource::{ResourceKind, ResourceReason};
                let (reason, cause) = if n > self.budget.capacity() {
                    (
                        ResourceReason::SingleItemTooLarge,
                        someipx_ipc::ResourceCause::SingleItemTooLarge,
                    )
                } else {
                    (
                        ResourceReason::BytesExhausted,
                        someipx_ipc::ResourceCause::BytesExhausted,
                    )
                };
                self.rejections.record_rejection(
                    ResourceKind::CInputStaging,
                    reason,
                    format_args!(
                        "owner=sdk_c used={} limit={} requested={}",
                        rej.used, rej.limit, rej.requested
                    ),
                );
                status(Error::resource_exhausted(
                    cause,
                    "C input staging byte budget",
                ))
            })?;
            if self.rejections.has_active() {
                use someipx_observability::resource::{ResourceKind, ResourceReason};
                self.rejections
                    .record_recovered(ResourceKind::CInputStaging, ResourceReason::BytesExhausted);
            }
            Payload::from(reservation.attach_vec(unsafe { slice::from_raw_parts(p, n) }.to_vec()))
        })
    }
}

impl From<SxServiceId> for ServiceId {
    fn from(service: SxServiceId) -> Self {
        Self {
            service_id: service.service_id,
            instance_id: service.instance_id,
            major: service.major,
            minor: service.minor,
        }
    }
}

impl SxServiceMatch {
    pub(crate) unsafe fn get(self) -> Result<ServiceMatch, i32> {
        if self.instance_is_any > 1 {
            return Err(SX_INVALID_ARGUMENT);
        }
        let minor = match self.minor_match {
            0 => MinorMatch::Exact(self.minor),
            1 => MinorMatch::Any,
            2 => MinorMatch::AtLeast(self.minor),
            _ => return Err(SX_INVALID_ARGUMENT),
        };
        let domain = if self.domain_len == 0 {
            if !self.domain.is_null() {
                return Err(SX_INVALID_ARGUMENT);
            }
            None
        } else {
            Some(DomainId(
                unsafe { input(self.domain, self.domain_len) }
                    .map_err(|_| SX_INVALID_ARGUMENT)?
                    .into(),
            ))
        };
        Ok(ServiceMatch {
            service_id: self.service_id,
            major: self.major,
            instance: if self.instance_is_any == 1 {
                Instance::Any
            } else {
                Instance::Exact(self.instance_id)
            },
            minor,
            domain,
        })
    }
}

impl SxFieldAccessors {
    pub(crate) fn get(self) -> Result<FieldAccessors, i32> {
        if self.has_getter > 1 || self.has_setter > 1 || self.has_notifier > 1 {
            return Err(SX_INVALID_ARGUMENT);
        }
        Ok(FieldAccessors {
            getter: (self.has_getter != 0).then_some(self.getter),
            setter: (self.has_setter != 0).then_some(self.setter),
            notifier: (self.has_notifier != 0).then_some(self.notifier),
        })
    }
}

pub(crate) fn e2e_status(s: Option<someipx_sdk::E2eStatus>) -> SxE2eStatus {
    SxE2eStatus {
        profile: s.map_or(0, |s| s.profile as u32),
        state: s.and_then(|s| s.state).map_or(0, |s| s as u32),
    }
}

pub(crate) fn method_selector(method: u32) -> Result<Method, i32> {
    match method {
        1..=32766 => Ok(Method::Exact(method as u16)),
        65536 => Ok(Method::Any),
        _ => Err(SX_INVALID_ARGUMENT),
    }
}

pub(crate) fn status(e: Error) -> i32 {
    use someipx_sdk::ErrorCode::*;
    match e.code {
        InvalidConfig => SX_INVALID_CONFIG,
        Conflict => SX_CONFLICT,
        NotOwner => SX_NOT_OWNER,
        StaleHandle => SX_STALE_HANDLE,
        AlreadyReleased => SX_ALREADY_RELEASED,
        Unavailable => SX_UNAVAILABLE,
        Timeout => SX_TIMEOUT,
        Cancelled => SX_CANCELLED,
        Disconnected => SX_DISCONNECTED,
        ResourceExhausted => SX_RESOURCE_EXHAUSTED,
        InvalidMessage => SX_INVALID_MESSAGE,
        Unsupported => SX_UNSUPPORTED,
        Transport => SX_TRANSPORT,
        Internal => SX_INTERNAL,
    }
}

pub(crate) fn ffi(operation: &'static str, f: impl FnOnce() -> Result<(), i32>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => 0,
        Ok(Err(status)) => {
            static FFI_ERR_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FFI_ERR_RATE.check() {
                someipx_observability::warn(
                    "sdk.c",
                    format_args!(
                        "operation={operation} status={status}{}",
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            status
        }
        Err(_) => {
            static FFI_PANIC_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = FFI_PANIC_RATE.check() {
                someipx_observability::error(
                    "sdk.c",
                    format_args!(
                        "operation={operation} status={SX_INTERNAL} reason=panic{}",
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
            SX_INTERNAL
        }
    }
}

pub(crate) fn blocking() -> Result<(), i32> {
    if IN_CALLBACK.get() {
        Err(SX_CALLBACK_FORBIDDEN)
    } else {
        Ok(())
    }
}

pub(crate) unsafe fn app<'a>(p: *mut SxApp) -> Result<&'a SxApp, i32> {
    unsafe { p.as_ref() }.ok_or(SX_INVALID_ARGUMENT)
}

pub(crate) fn token(app: &SxApp, p: *mut SxServiceToken) -> Result<Arc<SxServiceToken>, i32> {
    app.tokens.get(p)
}

pub(crate) fn service(s: ServiceId) -> SxServiceId {
    SxServiceId {
        service_id: s.service_id,
        instance_id: s.instance_id,
        major: s.major,
        minor: s.minor,
    }
}

pub(crate) fn response_value(
    kind: u32,
    code: u32,
    payload: Payload,
) -> Result<MethodResponse, i32> {
    let kind = match kind {
        0 => ResponseKind::Response,
        1 => ResponseKind::Error,
        _ => return Err(SX_INVALID_ARGUMENT),
    };
    if code > 255 || matches!(code, 5 | 6) || kind == ResponseKind::Error && code == 0 {
        return Err(SX_INVALID_ARGUMENT);
    }
    Ok(MethodResponse {
        kind,
        return_code: ReturnCode::from(code as u8),
        payload,
    })
}

#[inline]
pub(crate) fn format_peer(peer: std::net::SocketAddr, buf: &mut [u8; 64]) -> &[u8] {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let written = write!(cursor, "{peer}");
    debug_assert!(written.is_ok());
    let len = cursor.position() as usize;
    &buf[..len]
}

pub(crate) fn call_handler(
    gate: &Gate,
    staging: &Arc<InputStaging>,
    handler: RequestHandler,
    user: usize,
    mut request: ApplicationRequest,
) -> HandlerResult {
    // Move payload and origin out before moving `request` into `SxResponse`.
    // That avoids cloning `request` (preserving `ResponseCap`'s inline
    // `ACTIVE_SLOTS` fast path) and keeps buffers borrowed by `SxAppRequest`
    // strictly disjoint from `&mut response`.
    let payload = std::mem::take(&mut request.payload);
    let origin = std::mem::replace(&mut request.context.origin, RequestOrigin::Unknown);
    let e2e = e2e_status(request.e2e);
    let service = service(request.service);
    let method = request.method;
    let daemon_boot = request.context.daemon_boot;
    let trace_id = request.context.trace_id;
    let deadline_unix_ms = request.context.deadline_unix_ms;

    let mut peer_buf = [0u8; 64];
    let (kind, transport, caller, peer, client, session): (u8, u8, &[u8], &[u8], u16, u64) =
        match &origin {
            RequestOrigin::Unknown => (0, 0, &[], &[], 0, 0),
            RequestOrigin::Local {
                application,
                session_id,
            } => (1, 0, application.as_bytes(), &[], 0, *session_id),
            RequestOrigin::Network {
                peer,
                transport,
                client_id,
                session_id,
            } => (
                2,
                *transport as u8,
                &[],
                format_peer(*peer, &mut peer_buf),
                *client_id,
                u64::from(*session_id),
            ),
        };
    let mut response = SxResponse {
        value: None,
        request,
        deferred: false,
        staging: staging.clone(),
    };
    if let Some(_active) = gate.enter() {
        let input = SxAppRequest {
            e2e,
            service,
            method,
            data: payload.as_slice().as_ptr(),
            len: payload.len(),
            context: SxRequestContext {
                daemon_boot,
                trace_id,
                deadline_unix_ms,
                origin_kind: kind,
                transport,
                client_id: client,
                session_id: session,
                caller: caller.as_ptr(),
                caller_len: caller.len(),
                peer: peer.as_ptr(),
                peer_len: peer.len(),
            },
        };
        unsafe { handler(user as *mut c_void, &input, &mut response) };
    }
    match response.value {
        Some(value) if !response.deferred => HandlerResult::Response(value),
        // Without a transferred sender the Rust callback guard reports an unanswered RR.
        _ => HandlerResult::Deferred,
    }
}

pub(crate) fn attach_publish_completion(
    publication: someipx_sdk::Publish,
    pending: Pending,
    completion: CompletionHandler,
    user: usize,
) {
    publication.on_complete(move |result| {
        let pending = pending;
        if let Some(_active) = pending.gate().enter() {
            unsafe { completion(user as *mut c_void, result.err().map_or(0, status)) };
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn submit_call_with(
    a: &SxApp,
    entry: &SxServiceToken,
    method: u16,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    context: u64,
    handler: Option<ResultHandler>,
    user: *mut c_void,
    out: *mut u64,
) -> Result<(), i32> {
    let bytes = unsafe { a.staging.payload(data, len) }?;
    let user = user as usize;
    let id = if let Some(handler) = handler {
        let pending = a.gate.pending();
        a.app
            .call_with(
                &entry.token,
                method,
                bytes,
                Duration::from_millis(timeout_ms),
                context,
                Some(move |result: MethodResult| {
                    let pending = pending;
                    deliver_result(pending.gate(), handler, user, result);
                }),
            )
            .map_err(status)?
    } else {
        a.app
            .call_with(
                &entry.token,
                method,
                bytes,
                Duration::from_millis(timeout_ms),
                context,
                None::<fn(MethodResult)>,
            )
            .map_err(status)?
    };
    unsafe { *out = id };
    Ok(())
}

pub(crate) fn deliver_result(
    gate: &Gate,
    handler: ResultHandler,
    user: usize,
    result: MethodResult,
) {
    if let Some(_active) = gate.enter() {
        let mut c = SxAppResult {
            e2e: e2e_status(result.e2e),
            request_id: result.request_id,
            context: result.context,
            kind: 0,
            response_kind: 0,
            return_code: u32::from(return_code::OK),
            error: 0,
            data: ptr::null(),
            len: 0,
        };
        match &result.outcome {
            RequestOutcome::Sent => {}
            RequestOutcome::Response(response) => {
                c.kind = 1;
                c.response_kind = match response.kind {
                    ResponseKind::Response => 0,
                    ResponseKind::Error => 1,
                };
                c.return_code = u32::from(u8::from(response.return_code));
                c.data = response.payload.as_slice().as_ptr();
                c.len = response.payload.len();
            }
            RequestOutcome::Failed(error) => {
                c.kind = 2;
                c.error = status(error.clone());
            }
        }
        unsafe { handler(user as *mut c_void, &c) };
    }
}

pub(crate) fn deliver_watch_availability(
    gate: &Gate,
    owner: usize,
    fallback: SxServiceId,
    handler: AvailabilityHandler,
    user: usize,
    availability: ServiceAvailability,
) {
    if let Some(_active) = gate.enter() {
        let app = unsafe { &*(owner as *const SxApp) };
        let mut event = SxServiceAvailability {
            kind: 0,
            service: fallback,
            token: ptr::null_mut(),
            error: 0,
        };
        match availability {
            ServiceAvailability::Available(token) => {
                event.service = service(token.service());
                event.token = app.tokens.insert(SxServiceToken {
                    token,
                    release_grant: false,
                    borrowed: true,
                    subscriptions: Arc::new(Mutex::new(HashMap::new())),
                });
            }
            ServiceAvailability::Unavailable(id) => {
                event.kind = 1;
                event.service = service(id);
            }
            ServiceAvailability::Failed(error) => {
                event.kind = 2;
                event.error = status(error);
            }
        }
        unsafe { handler(user as *mut c_void, &event) };
        app.tokens.remove_raw(event.token);
    }
}

pub(crate) fn deliver_event_notification(
    gate: &Gate,
    event_handler: EventHandler,
    user: usize,
    e: EventNotification,
) {
    if let Some(_active) = gate.enter() {
        let e = SxEventNotification {
            e2e: e2e_status(e.e2e),
            service: service(e.service),
            event: e.event,
            data: e.payload.as_slice().as_ptr(),
            len: e.payload.len(),
        };
        unsafe { event_handler(user as *mut c_void, &e) }
    }
}

pub(crate) fn deliver_subscription_status(
    gate: &Gate,
    state_handler: SubscriptionHandler,
    user: usize,
    state: SubscriptionStatus,
) {
    if let Some(_active) = gate.enter() {
        let state = match state {
            SubscriptionStatus::State(state) => SxSubscriptionStatus {
                kind: 0,
                state: state as u8,
                error: 0,
            },
            SubscriptionStatus::Failed(e) => SxSubscriptionStatus {
                kind: 1,
                state: 0,
                error: status(e),
            },
        };
        unsafe { state_handler(user as *mut c_void, &state) }
    }
}

pub(crate) fn deliver_log_record(
    cb: LogHandler,
    user_addr: usize,
    record: &someipx_sdk::LogRecord<'_>,
) {
    struct InCallbackGuard(bool);
    impl Drop for InCallbackGuard {
        fn drop(&mut self) {
            IN_CALLBACK.set(self.0);
        }
    }
    let _in_callback = InCallbackGuard(IN_CALLBACK.replace(true));
    let (thread_name, thread_name_len) = match record.thread_name {
        Some(name) => (name.as_ptr(), name.len()),
        None => (ptr::null(), 0),
    };
    let raw = SxLogRecord {
        level: record.level as u32,
        wall_unix_ms: record.wall_unix_ms,
        mono_ms: record.mono_ms,
        pid: record.pid,
        has_thread_id: u8::from(record.thread_id.is_some()),
        thread_id: record.thread_id.unwrap_or(0),
        truncated: u8::from(record.truncated),
        target: record.target.as_ptr(),
        target_len: record.target.len(),
        thread_name,
        thread_name_len,
        message: record.message.as_ptr(),
        message_len: record.message.len(),
    };
    unsafe { cb(user_addr as *mut c_void, &raw) };
}

pub(crate) fn post_method(
    a: &SxApp,
    entry: &SxServiceToken,
    method: u16,
    payload: Payload,
    timeout_ms: u64,
    completion: Option<CompletionHandler>,
    user: *mut c_void,
) -> Result<u64, i32> {
    if let Some(completion) = completion {
        let pending = a.gate.pending();
        let user = user as usize;
        a.app
            .call_with(
                &entry.token,
                method,
                payload,
                Duration::from_millis(timeout_ms),
                0,
                Some(move |result: MethodResult| {
                    let pending = pending;
                    let result = match result.outcome {
                        RequestOutcome::Sent => 0,
                        RequestOutcome::Failed(e) => status(e),
                        _ => SX_INVALID_MESSAGE,
                    };
                    if let Some(_active) = pending.gate().enter() {
                        unsafe { completion(user as *mut c_void, result) };
                    }
                }),
            )
            .map_err(status)
    } else {
        a.app
            .call_with(
                &entry.token,
                method,
                payload,
                Duration::from_millis(timeout_ms),
                0,
                Some(|_: MethodResult| {}),
            )
            .map_err(status)
    }
}

pub(crate) fn start_watch(
    p: *mut SxApp,
    a: &SxApp,
    query: SxServiceMatch,
    handler: Option<AvailabilityHandler>,
    user: *mut c_void,
) -> Result<u64, i32> {
    let query = unsafe { query.get() }?;
    let handler = handler.ok_or(SX_INVALID_ARGUMENT)?;
    let gate = a.gate.clone();
    let owner = p as usize;
    let user = user as usize;
    let fallback = SxServiceId {
        service_id: query.service_id,
        instance_id: match query.instance {
            Instance::Exact(id) => id,
            Instance::Any => 0,
        },
        major: query.major,
        minor: 0,
    };
    static IDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = IDS
        .try_update(
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
            |n| n.checked_add(1),
        )
        .map_err(|_| SX_RESOURCE_EXHAUSTED)?;
    let watch = a
        .app
        .watch_service(query, move |availability| {
            deliver_watch_availability(&gate, owner, fallback, handler, user, availability);
        })
        .map_err(status)?;
    a.watches.lock().insert(id, watch);
    Ok(id)
}

pub(crate) fn build_thread_start_hook(
    handler: Option<ThreadStartHandler>,
    user: *mut c_void,
) -> Option<someipx_sdk::ThreadStartHook> {
    handler.map(|cb| {
        let user_addr = user as usize;
        let f: someipx_sdk::ThreadStartHook = Arc::new(move |info| {
            let raw = SxThreadStartInfo {
                role: info.role as u32,
                index: info.index,
                name: info.name.as_ptr(),
                name_len: info.name.len(),
            };
            unsafe { cb(user_addr as *mut c_void, &raw) };
        });
        f
    })
}

pub(crate) fn parse_log_level(level: u32) -> Result<someipx_sdk::LogLevel, i32> {
    match level {
        0 => Ok(someipx_sdk::LogLevel::Off),
        1 => Ok(someipx_sdk::LogLevel::Error),
        2 => Ok(someipx_sdk::LogLevel::Warn),
        3 => Ok(someipx_sdk::LogLevel::Info),
        4 => Ok(someipx_sdk::LogLevel::Debug),
        5 => Ok(someipx_sdk::LogLevel::Trace),
        _ => Err(SX_INVALID_ARGUMENT),
    }
}

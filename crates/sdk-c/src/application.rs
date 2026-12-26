//! Typed business C API. Callback inputs are borrowed only for the callback.
use super::{abi::*, input};
use parking_lot::{Condvar, Mutex};
use someipx_ipc::protocol::return_code;
use someipx_sdk::{
    Application, ApplicationRequest, Config, DomainId, Error, EventNotification, FieldAccessors,
    HandlerResult, Instance, Method, MethodResponse, MethodResult, MinorMatch, Payload,
    RequestOrigin, RequestOutcome, ResponseKind, ResponseSender, ReturnCode, ServiceAvailability,
    ServiceId, ServiceMatch, ServiceToken, Setter, Subscription, SubscriptionStatus, Watch,
};
use std::{
    cell::Cell,
    collections::HashMap,
    ffi::c_void,
    ptr, slice,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
thread_local! {static IN_CALLBACK:Cell<bool>=const{Cell::new(false)};}
#[derive(Default)]
struct Counts {
    active: usize,
    pending: usize,
    closed: bool,
}
#[derive(Default)]
struct Gate {
    counts: Mutex<Counts>,
    changed: Condvar,
}
fn e2e_status(s: Option<someipx_sdk::E2eStatus>) -> SxE2eStatus {
    SxE2eStatus {
        profile: s.map_or(0, |s| s.profile as u32),
        state: s.and_then(|s| s.state).map_or(0, |s| s as u32),
    }
}
struct Callback<'a>(&'a Gate, bool);
struct Pending(Arc<Gate>);
impl Pending {
    fn gate(&self) -> &Gate {
        &self.0
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        let mut c = self.0.counts.lock();
        c.pending = c.pending.saturating_sub(1);
        self.0.changed.notify_all();
    }
}
impl Gate {
    fn enter(&self) -> Option<Callback<'_>> {
        let mut c = self.counts.lock();
        if c.closed {
            return None;
        }
        c.active += 1;
        Some(Callback(self, IN_CALLBACK.replace(true)))
    }
    fn pending(self: &Arc<Self>) -> Pending {
        let mut c = self.counts.lock();
        c.pending += 1;
        Pending(self.clone())
    }
    fn close(&self, timeout: Duration) -> bool {
        let Some(end) = Instant::now().checked_add(timeout) else {
            return false;
        };
        let mut c = self.counts.lock();
        while c.pending != 0 || c.active != 0 {
            let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                return false;
            };
            let result = self.changed.wait_for(&mut c, remaining);
            if result.timed_out() && (c.pending != 0 || c.active != 0) {
                return false;
            }
        }
        c.closed = true;
        true
    }
}
impl Drop for Callback<'_> {
    fn drop(&mut self) {
        IN_CALLBACK.set(self.1);
        let mut c = self.0.counts.lock();
        c.active -= 1;
        self.0.changed.notify_all();
    }
}
struct TokenRegistry<T> {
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
    fn get(&self, raw: *mut T) -> Result<Arc<T>, i32> {
        if raw.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        self.entries
            .lock()
            .get(&(raw as usize))
            .cloned()
            .ok_or(SX_INVALID_ARGUMENT)
    }
    fn insert(&self, value: T) -> *mut T {
        let entry = Arc::new(value);
        let raw = Arc::as_ptr(&entry) as *mut T;
        self.entries.lock().insert(raw as usize, entry);
        raw
    }
    fn insert_bounded(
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
    fn remove_raw(&self, raw: *mut T) -> Option<Arc<T>> {
        if raw.is_null() {
            return None;
        }
        self.entries.lock().remove(&(raw as usize))
    }
    fn take_if(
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
    fn restore(&self, key: usize, entry: Arc<T>) {
        self.entries.lock().insert(key, entry);
    }
}
struct InputStaging {
    budget: someipx_ipc::ByteBudget,
    rejections: someipx_observability::resource::RejectionTracker,
}
impl InputStaging {
    fn new() -> Self {
        Self {
            budget: someipx_ipc::ByteBudget::new(someipx_ipc::IPC_QUEUE_BYTES),
            rejections: someipx_observability::resource::RejectionTracker::new(),
        }
    }
    unsafe fn payload(&self, p: *const u8, n: usize) -> Result<Payload, i32> {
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
            Payload::from(
                reservation
                    .attach(Payload::from(unsafe { slice::from_raw_parts(p, n) }).into_bytes()),
            )
        })
    }
}
type StreamingPendingMap = Arc<Mutex<HashMap<u16, Weak<Mutex<Vec<Pending>>>>>>;
pub struct SxApp {
    app: Application,
    control_timeout: Duration,
    watches: Mutex<HashMap<u64, Watch>>,
    gate: Arc<Gate>,
    tokens: TokenRegistry<SxServiceToken>,
    staging: Arc<InputStaging>,
}
pub struct SxServiceToken {
    token: ServiceToken,
    release_grant: bool,
    borrowed: bool,
    subscriptions: Arc<Mutex<HashMap<u16, Arc<Subscription>>>>,
    streaming_pending: StreamingPendingMap,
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
    unsafe fn get(self) -> Result<ServiceMatch, i32> {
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
fn method_selector(method: u32) -> Result<Method, i32> {
    match method {
        1..=32766 => Ok(Method::Exact(method as u16)),
        65536 => Ok(Method::Any),
        _ => Err(SX_INVALID_ARGUMENT),
    }
}

pub struct SxResponse {
    value: Option<MethodResponse>,
    request: ApplicationRequest,
    deferred: bool,
    staging: Arc<InputStaging>,
}
pub struct SxDeferredResponse {
    sender: Option<ResponseSender>,
    staging: Arc<InputStaging>,
}

impl SxFieldAccessors {
    fn get(self) -> Result<FieldAccessors, i32> {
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

fn status(e: Error) -> i32 {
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
fn ffi(operation: &'static str, f: impl FnOnce() -> Result<(), i32>) -> i32 {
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
fn blocking() -> Result<(), i32> {
    if IN_CALLBACK.get() {
        Err(SX_CALLBACK_FORBIDDEN)
    } else {
        Ok(())
    }
}
unsafe fn app<'a>(p: *mut SxApp) -> Result<&'a SxApp, i32> {
    unsafe { p.as_ref() }.ok_or(SX_INVALID_ARGUMENT)
}
fn token(app: &SxApp, p: *mut SxServiceToken) -> Result<Arc<SxServiceToken>, i32> {
    app.tokens.get(p)
}
fn service(s: ServiceId) -> SxServiceId {
    SxServiceId {
        service_id: s.service_id,
        instance_id: s.instance_id,
        major: s.major,
        minor: s.minor,
    }
}
fn call_handler(
    gate: &Gate,
    staging: &Arc<InputStaging>,
    handler: RequestHandler,
    user: usize,
    request: ApplicationRequest,
) -> HandlerResult {
    let (kind, transport, caller, peer, client, session) = match &request.context.origin {
        RequestOrigin::Unknown => (0, 0, String::new(), String::new(), 0, 0),
        RequestOrigin::Local {
            application,
            session_id,
        } => (1, 0, application.clone(), String::new(), 0, *session_id),
        RequestOrigin::Network {
            peer,
            transport,
            client_id,
            session_id,
        } => (
            2,
            *transport as u8,
            String::new(),
            peer.to_string(),
            *client_id,
            u64::from(*session_id),
        ),
    };
    let mut response = SxResponse {
        value: None,
        request: request.clone(),
        deferred: false,
        staging: staging.clone(),
    };
    if let Some(_active) = gate.enter() {
        let input = SxAppRequest {
            e2e: e2e_status(request.e2e),
            service: service(request.service),
            method: request.method,
            data: request.payload.as_slice().as_ptr(),
            len: request.payload.len(),
            context: SxRequestContext {
                daemon_boot: request.context.daemon_boot,
                trace_id: request.context.trace_id,
                deadline_unix_ms: request.context.deadline_unix_ms,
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
/// # Safety
/// All buffers are readable and out is writable. No borrowed buffer is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_connect(
    path: *const u8,
    path_len: usize,
    name: *const u8,
    name_len: usize,
    config: *const u8,
    config_len: usize,
    out: *mut *mut SxApp,
) -> i32 {
    let status = ffi("sx_app_connect", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = ptr::null_mut() };
        blocking()?;
        let p = unsafe { input(path, path_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        let n = unsafe { input(name, name_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        let c = unsafe { input(config, config_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        let config = Config::from_toml(c).map_err(status)?;
        let value = Application::connect_blocking(p, n, config).map_err(status)?;
        let control_timeout = value.control_timeout();
        unsafe {
            *out = Box::into_raw(Box::new(SxApp {
                app: value,
                control_timeout,
                watches: Mutex::new(HashMap::new()),
                gate: Arc::new(Gate::default()),
                tokens: TokenRegistry::default(),
                staging: Arc::new(InputStaging::new()),
            }))
        };
        Ok(())
    });
    if status != 0 && !IN_CALLBACK.get() {
        let _ = someipx_observability::flush(someipx_observability::FLUSH_TIMEOUT);
    }
    status
}
/// # Safety
/// App is live; no other application API may run concurrently. Not callable from a callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_deinit(p: *mut SxApp) -> i32 {
    ffi("sx_app_deinit", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let started = Instant::now();
        a.app.shutdown_blocking().map_err(status)?;
        if !a
            .gate
            .close(a.control_timeout.saturating_sub(started.elapsed()))
        {
            return Err(status(Error::new(
                someipx_sdk::ErrorCode::Timeout,
                "callbacks still active; retain app/context and retry deinit",
            )));
        }
        drop(unsafe { Box::from_raw(p) });
        Ok(())
    })
}
/// # Safety
/// App and callback context remain live through deinit. Callback does not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_register_request_handler(
    p: *mut SxApp,
    s: SxServiceId,
    method: u32,
    handler: Option<RequestHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_register_request_handler", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let handler = handler.ok_or(SX_INVALID_ARGUMENT)?;
        let gate = a.gate.clone();
        let staging = a.staging.clone();
        let user = user as usize;
        a.app
            .register_request_handler(s.into(), method_selector(method)?, move |request| {
                call_handler(&gate, &staging, handler, user, request)
            })
            .map_err(status)
    })
}
/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_response_set(
    response: *mut SxResponse,
    kind: u32,
    return_code: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    ffi("sx_response_set", || {
        if !IN_CALLBACK.get() {
            return Err(SX_CALLBACK_FORBIDDEN);
        }
        let response = unsafe { response.as_mut() }.ok_or(SX_INVALID_ARGUMENT)?;
        let value = response_value(kind, return_code, unsafe {
            response.staging.payload(data, len)
        }?)?;
        if response.deferred {
            return Err(SX_STALE_HANDLE);
        }
        response.value = Some(value);
        Ok(())
    })
}
fn response_value(kind: u32, code: u32, payload: Payload) -> Result<MethodResponse, i32> {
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

/// # Safety
/// Builder is borrowed from this callback; out is writable. Own and release the returned object.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_response_defer(
    response: *mut SxResponse,
    out: *mut *mut SxDeferredResponse,
) -> i32 {
    ffi("sx_response_defer", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = ptr::null_mut() };
        if !IN_CALLBACK.get() {
            return Err(SX_CALLBACK_FORBIDDEN);
        }
        let r = unsafe { response.as_mut() }.ok_or(SX_INVALID_ARGUMENT)?;
        if r.deferred {
            return Err(SX_STALE_HANDLE);
        }
        let sender = r.request.defer().map_err(status)?;
        r.deferred = true;
        unsafe {
            *out = Box::into_raw(Box::new(SxDeferredResponse {
                sender: Some(sender),
                staging: r.staging.clone(),
            }))
        };
        Ok(())
    })
}
/// # Safety
/// Owned response is live and not concurrently used/released; data readable. May run on a business thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_deferred_response_complete(
    response: *mut SxDeferredResponse,
    kind: u32,
    return_code: u32,
    data: *const u8,
    len: usize,
) -> i32 {
    ffi("sx_deferred_response_complete", || {
        blocking()?;
        let response = unsafe { response.as_mut() }.ok_or(SX_INVALID_ARGUMENT)?;
        let value = response_value(kind, return_code, unsafe {
            response.staging.payload(data, len)
        }?)?;
        let sender = response.sender.as_mut().ok_or(SX_STALE_HANDLE)?;
        let result = sender.respond_blocking(value).map_err(status);
        if !sender.expects_response() {
            response.sender.take();
        }
        result
    })
}
/// # Safety
/// Response is an owned, live object, not concurrently used. Release once even after completion failure.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_deferred_response_release(response: *mut SxDeferredResponse) -> i32 {
    ffi("sx_deferred_response_release", || {
        if response.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        drop(unsafe { Box::from_raw(response) });
        Ok(())
    })
}
/// # Safety
/// App and owned token are live; not callable from a callback. Timeout preserves context ownership.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_drain_service_callbacks(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    timeout_ms: u64,
) -> i32 {
    ffi("sx_app_drain_service_callbacks", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        a.app
            .drain_service_callbacks(&entry.token, Duration::from_millis(timeout_ms))
            .map_err(status)
    })
}
fn attach_publish_completion(
    publication: someipx_sdk::Publish,
    pending: Pending,
    completion: Option<CompletionHandler>,
    user: usize,
) {
    publication.on_complete(move |result| {
        let pending = pending;
        if let Some(_active) = pending.gate().enter()
            && let Some(completion) = completion
        {
            unsafe { completion(user as *mut c_void, result.err().map_or(0, status)) };
        }
    });
}
/// # Safety
/// App is live; data readable; completion/user live until completion or successful deinit. Callback-reentrant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_publish_event(
    p: *mut SxApp,
    s: SxServiceId,
    event: u16,
    data: *const u8,
    len: usize,
    completion: Option<CompletionHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_publish_event", || {
        let a = unsafe { app(p) }?;
        let service = s.into();
        let payload = unsafe { a.staging.payload(data, len) }?;
        let pending = a.gate.pending();
        let publication = a
            .app
            .publish_event(service, event, payload)
            .map_err(status)?;
        attach_publish_completion(publication, pending, completion, user as usize);
        Ok(())
    })
}
/// # Safety
/// Same contract as sx_app_publish_event, for a registered Field.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_publish_field(
    p: *mut SxApp,
    s: SxServiceId,
    accessors: SxFieldAccessors,
    data: *const u8,
    len: usize,
    completion: Option<CompletionHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_publish_field", || {
        let a = unsafe { app(p) }?;
        let service = s.into();
        let accessors = accessors.get()?;
        let payload = unsafe { a.staging.payload(data, len) }?;
        let pending = a.gate.pending();
        let publication = a
            .app
            .publish_field(service, accessors, payload)
            .map_err(status)?;
        attach_publish_completion(publication, pending, completion, user as usize);
        Ok(())
    })
}
/// # Safety
/// Live app, no concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_offer_service(p: *mut SxApp, s: SxServiceId) -> i32 {
    ffi("sx_app_offer_service", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        a.app.offer_service(s.into()).map_err(status)
    })
}
/// # Safety
/// Live app, no concurrent destruction; not callable inside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_stop_offer_service(p: *mut SxApp, s: SxServiceId) -> i32 {
    ffi("sx_app_stop_offer_service", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        a.app.stop_offer_service(s.into()).map_err(status)
    })
}
/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_resolve_service(
    p: *mut SxApp,
    query: SxServiceMatch,
    timeout_ms: u64,
    out: *mut *mut SxServiceToken,
) -> i32 {
    ffi("sx_app_resolve_service", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = ptr::null_mut() };
        blocking()?;
        let a = unsafe { app(p) }?;
        let grant = a
            .app
            .resolve_service_blocking(unsafe { query.get() }?, Duration::from_millis(timeout_ms))
            .map_err(status)?;
        let raw = match a.tokens.insert_bounded(
            256,
            |entry| !entry.borrowed,
            SxServiceToken {
                token: grant,
                release_grant: true,
                borrowed: false,
                subscriptions: Arc::new(Mutex::new(HashMap::new())),
                streaming_pending: Arc::new(Mutex::new(HashMap::new())),
            },
        ) {
            Ok(raw) => raw,
            Err(rejected) => {
                let _ = a.app.release_service(&rejected.token);
                return Err(SX_RESOURCE_EXHAUSTED);
            }
        };
        unsafe { *out = raw };
        Ok(())
    })
}

/// # Safety
/// Token belongs to app and is not concurrently in use. Successful release invalidates token.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_release_service(p: *mut SxApp, t: *mut SxServiceToken) -> i32 {
    ffi("sx_app_release_service", || {
        let a = unsafe { app(p) }?;
        let (key, entry) = a.tokens.take_if(t, |entry| {
            if entry.borrowed {
                return Err(SX_INVALID_ARGUMENT);
            }
            if entry.release_grant {
                blocking()?;
            }
            Ok(())
        })?;
        if entry.release_grant
            && let Err(error) = a.app.release_service(&entry.token)
        {
            a.tokens.restore(key, entry);
            return Err(status(error));
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn submit_call_with(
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
        let inflight = entry
            .streaming_pending
            .lock()
            .get(&method)
            .and_then(Weak::upgrade);
        if let Some(inflight) = inflight {
            inflight.lock().push(a.gate.pending());
            match a.app.call_with(
                &entry.token,
                method,
                bytes,
                Duration::from_millis(timeout_ms),
                context,
                None::<fn(MethodResult)>,
            ) {
                Ok(id) => id,
                Err(error) => {
                    inflight.lock().pop();
                    return Err(status(error));
                }
            }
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
        }
    };
    unsafe { *out = id };
    Ok(())
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_call_with(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    context: u64,
    handler: Option<ResultHandler>,
    user: *mut c_void,
    out: *mut u64,
) -> i32 {
    ffi("sx_app_call_with", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        unsafe {
            submit_call_with(
                a, &entry, method, data, len, timeout_ms, context, handler, user, out,
            )
        }
    })
}

/// # Safety
/// Live app. Cancellation stops waiting, not necessarily remote execution.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_cancel_request(p: *mut SxApp, request: u64) -> i32 {
    ffi("sx_app_cancel_request", || {
        unsafe { app(p) }?.app.cancel(request).map_err(status)
    })
}

/// # Safety
/// Live token/app; no concurrent token release or app destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_unsubscribe(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    event: u16,
) -> i32 {
    ffi("sx_app_unsubscribe", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        a.app.unsubscribe(&entry.token, event).map_err(status)?;
        entry.subscriptions.lock().remove(&event);
        Ok(())
    })
}
/// # Safety
/// Live app. Returns error while a request handler is retained by in-flight work.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_unregister_request_handler(
    p: *mut SxApp,
    s: SxServiceId,
    method: u32,
) -> i32 {
    ffi("sx_app_unregister_request_handler", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        a.app
            .unregister_request_handler(s.into(), method_selector(method)?)
            .map_err(status)
    })
}

/// # Safety
/// Live app and callbacks/context; initial readable. Optional setter uses the same response builder contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_register_field(
    p: *mut SxApp,
    s: SxServiceId,
    accessors: SxFieldAccessors,
    has_initial: u8,
    data: *const u8,
    len: usize,
    setter: Option<RequestHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_register_field", || {
        blocking()?;
        if has_initial > 1 || (has_initial == 0 && len != 0) {
            return Err(SX_INVALID_ARGUMENT);
        }
        let a = unsafe { app(p) }?;
        let accessors = accessors.get()?;
        let gate = a.gate.clone();
        let staging = a.staging.clone();
        let user = user as usize;
        let setter = setter.map(|handler| {
            Setter::new(move |request| call_handler(&gate, &staging, handler, user, request))
        });
        let initial = if has_initial != 0 {
            Some(unsafe { a.staging.payload(data, len) }?)
        } else {
            None
        };
        a.app
            .register_field(s.into(), accessors, initial, setter)
            .map_err(status)
    })
}

/// # Safety
/// App must be live; not callable from callbacks. No concurrent destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_unregister_field(
    p: *mut SxApp,
    s: SxServiceId,
    accessors: SxFieldAccessors,
) -> i32 {
    ffi("sx_app_unregister_field", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        a.app
            .unregister_field(s.into(), accessors.get()?)
            .map_err(status)
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_is_connected(p: *mut SxApp, out: *mut i32) -> i32 {
    ffi("sx_app_is_connected", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        let a = unsafe { app(p) }?;
        unsafe { *out = i32::from(a.app.is_connected()) };
        Ok(())
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_control_state(p: *mut SxApp, out: *mut i32) -> i32 {
    ffi("sx_app_control_state", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        let a = unsafe { app(p) }?;
        unsafe { *out = a.app.control_state() as i32 };
        Ok(())
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_method_path(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
    out: *mut SxMethodPathStatus,
) -> i32 {
    ffi("sx_app_method_path", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe {
            *out = SxMethodPathStatus {
                route: someipx_sdk::MethodRoute::Unavailable as u32,
                reason: someipx_sdk::UnavailableReason::AppClosed as u32,
            };
        }
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        let path = a.app.method_path(&entry.token, method);
        unsafe {
            *out = SxMethodPathStatus {
                route: path.route as u32,
                reason: path.reason as u32,
            };
        }
        Ok(())
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_event_path(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    event: u16,
    out: *mut SxEventPathStatus,
) -> i32 {
    ffi("sx_app_event_path", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe {
            *out = SxEventPathStatus {
                route: someipx_sdk::EventRoute::Unavailable as u32,
                reason: someipx_sdk::UnavailableReason::AppClosed as u32,
            };
        }
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        let path = a.app.event_path(&entry.token, event);
        unsafe {
            *out = SxEventPathStatus {
                route: path.route as u32,
                reason: path.reason as u32,
            };
        }
        Ok(())
    })
}

/// # Safety
/// Handler/context remain live until successful app deinit; callback must not unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_set_data_loss_handler(
    p: *mut SxApp,
    handler: Option<DataLossHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_set_data_loss_handler", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let handler = handler.ok_or(SX_INVALID_ARGUMENT)?;
        let gate = a.gate.clone();
        let user = user as usize;
        a.app
            .set_data_loss_handler(move |dropped| {
                if let Some(_active) = gate.enter() {
                    unsafe { handler(user as *mut c_void, dropped) }
                }
            })
            .map_err(status)
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_watch_service(
    p: *mut SxApp,
    query: SxServiceMatch,
    handler: Option<AvailabilityHandler>,
    user: *mut c_void,
    out: *mut u64,
) -> i32 {
    ffi("sx_app_watch_service", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        let a = unsafe { app(p) }?;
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
                                streaming_pending: Arc::new(Mutex::new(HashMap::new())),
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
            })
            .map_err(status)?;
        a.watches.lock().insert(id, watch);
        unsafe { *out = id };
        Ok(())
    })
}

/// # Safety
/// Follow the ownership and buffer contracts in someipx.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_stop_watch_service(p: *mut SxApp, id: u64) -> i32 {
    ffi("sx_app_stop_watch_service", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let mut watches = a.watches.lock();
        let watch = watches.get(&id).ok_or(SX_STALE_HANDLE)?;
        a.app.stop_watch_service(watch).map_err(status)?;
        watches.remove(&id);
        Ok(())
    })
}

/// # Safety
/// App/token are live and out writable. May retain an Available callback token inside that callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_retain_service_token(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    out: *mut *mut SxServiceToken,
) -> i32 {
    ffi("sx_app_retain_service_token", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = ptr::null_mut() };
        let a = unsafe { app(p) }?;
        let source = token(a, t)?;
        let owned = a
            .tokens
            .insert_bounded(
                256,
                |entry| !entry.borrowed,
                SxServiceToken {
                    token: source.token.clone(),
                    release_grant: false,
                    borrowed: false,
                    subscriptions: source.subscriptions.clone(),
                    streaming_pending: source.streaming_pending.clone(),
                },
            )
            .map_err(|_| SX_RESOURCE_EXHAUSTED)?;
        unsafe { *out = owned };
        Ok(())
    })
}
/// # Safety
/// App/token and callbacks remain live. Nonwaiting and callback-reentrant; no subscription handle is exposed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_subscribe(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    event: u16,
    on_event: Option<EventHandler>,
    on_state: Option<SubscriptionHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_subscribe", || {
        let a = unsafe { app(p) }?;
        let event_handler = on_event.ok_or(SX_INVALID_ARGUMENT)?;
        let state_handler = on_state.ok_or(SX_INVALID_ARGUMENT)?;
        let event_gate = a.gate.clone();
        let state_gate = a.gate.clone();
        let user = user as usize;
        let entry = token(a, t)?;
        let mut subscriptions = entry.subscriptions.lock();
        let subscription = a
            .app
            .subscribe(
                &entry.token,
                event,
                move |e: EventNotification| {
                    if let Some(_active) = event_gate.enter() {
                        let e = SxEventNotification {
                            e2e: e2e_status(e.e2e),
                            service: service(e.service),
                            event: e.event,
                            data: e.payload.as_slice().as_ptr(),
                            len: e.payload.len(),
                        };
                        unsafe { event_handler(user as *mut c_void, &e) }
                    }
                },
                move |state| {
                    if let Some(_active) = state_gate.enter() {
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
                },
            )
            .map_err(status)?;
        subscriptions.insert(event, Arc::new(subscription));
        Ok(())
    })
}

fn deliver_result(gate: &Gate, handler: ResultHandler, user: usize, result: MethodResult) {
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
/// # Safety
/// App/token must be live; completion data is borrowed during the callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_call(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    handler: Option<ResultHandler>,
    user: *mut c_void,
    out: *mut u64,
) -> i32 {
    ffi("sx_app_call", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        if handler.is_none() {
            return Err(SX_INVALID_ARGUMENT);
        }
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        a.app
            .check_call_kind(&entry.token, method, false)
            .map_err(status)?;
        unsafe {
            submit_call_with(
                a, &entry, method, data, len, timeout_ms, 0, handler, user, out,
            )
        }
    })
}
/// # Safety
/// FF input is copied before return; completion reports local send, not remote execution.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_post(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
    data: *const u8,
    len: usize,
    timeout_ms: u64,
    completion: Option<CompletionHandler>,
    user: *mut c_void,
    out: *mut u64,
) -> i32 {
    ffi("sx_app_post", || {
        if out.is_null() {
            return Err(SX_INVALID_ARGUMENT);
        }
        unsafe { *out = 0 };
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        a.app
            .check_call_kind(&entry.token, method, true)
            .map_err(status)?;
        let payload = unsafe { a.staging.payload(data, len) }?;
        let pending = a.gate.pending();
        let user = user as usize;
        let id = a
            .app
            .call_with(
                &entry.token,
                method,
                payload,
                Duration::from_millis(timeout_ms),
                0,
                Some(move |result: MethodResult| {
                    let pending = pending;
                    if let Some(completion) = completion {
                        let result = match result.outcome {
                            RequestOutcome::Sent => 0,
                            RequestOutcome::Failed(e) => status(e),
                            _ => SX_INVALID_MESSAGE,
                        };
                        if let Some(_active) = pending.gate().enter() {
                            unsafe { completion(user as *mut c_void, result) };
                        }
                    }
                }),
            )
            .map_err(status)?;
        unsafe { *out = id };
        Ok(())
    })
}
/// # Safety
/// Wait only outside callbacks. The subscription must already have been submitted.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_subscribe_wait_active(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    event: u16,
    timeout_ms: u64,
) -> i32 {
    ffi("sx_app_subscribe_wait_active", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        let subscription = entry
            .subscriptions
            .lock()
            .get(&event)
            .cloned()
            .ok_or(SX_STALE_HANDLE)?;
        subscription
            .wait_active_blocking(Duration::from_millis(timeout_ms))
            .map_err(status)
    })
}

/// # Safety
/// Optional streaming mode. Context remains live until successful unregister or deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_register_method_result_handler(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
    handler: Option<ResultHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_app_register_method_result_handler", || {
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        let handler = handler.ok_or(SX_INVALID_ARGUMENT)?;
        let gate = a.gate.clone();
        let user = user as usize;
        let inflight = Arc::new(Mutex::new(Vec::<Pending>::new()));
        let callback_inflight = inflight.clone();
        let mut streaming = entry.streaming_pending.lock();
        a.app
            .register_method_result_handler(&entry.token, method, move |result| {
                let _pending = callback_inflight.lock().pop();
                deliver_result(&gate, handler, user, result);
            })
            .map_err(status)?;
        streaming.insert(method, Arc::downgrade(&inflight));
        Ok(())
    })
}
/// # Safety
/// Successful unregister guarantees accepted calls no longer retain this handler.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_app_unregister_method_result_handler(
    p: *mut SxApp,
    t: *mut SxServiceToken,
    method: u16,
) -> i32 {
    ffi("sx_app_unregister_method_result_handler", || {
        blocking()?;
        let a = unsafe { app(p) }?;
        let entry = token(a, t)?;
        let mut streaming = entry.streaming_pending.lock();
        a.app
            .unregister_method_result_handler(&entry.token, method)
            .map_err(status)?;
        streaming.remove(&method);
        Ok(())
    })
}

/// # Safety
/// If `handler` is non-NULL, it and `user` must remain valid and thread-safe for
/// the lifetime of any SDK worker thread started while installed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_thread_start_hook(
    handler: Option<ThreadStartHandler>,
    user: *mut c_void,
) -> i32 {
    ffi("sx_set_thread_start_hook", || {
        blocking()?;
        let hook = handler.map(|cb| {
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
        });
        someipx_sdk::set_thread_start_hook(hook);
        Ok(())
    })
}

/// # Safety
/// When non-null, `handler` and `user` must remain valid and thread-safe while
/// installed. Passing `NULL` restores the default `stderr` log destination.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_log_handler(handler: Option<LogHandler>, user: *mut c_void) -> i32 {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        blocking()?;
        let Some(cb) = handler else {
            someipx_sdk::clear_log_handler();
            return Ok(());
        };
        let user_addr = user as usize;
        someipx_sdk::set_log_handler(move |record| {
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
        });
        Ok(())
    }));
    result.map_or(SX_INTERNAL, |r| r.err().unwrap_or(0))
}

/// # Safety
/// `path` must point to `path_len` readable UTF-8 bytes. Not callable from a callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_log_file(
    path: *const u8,
    path_len: usize,
    max_bytes: u64,
    keep_files: u8,
) -> i32 {
    ffi("sx_set_log_file", || {
        blocking()?;
        let path_str = unsafe { input(path, path_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        if path_str.is_empty() {
            return Err(SX_INVALID_ARGUMENT);
        }
        someipx_sdk::set_log_file(path_str, max_bytes, keep_files).map_err(status)
    })
}

/// # Safety
/// `level` must be a valid `sx_log_level` value (`0..=5`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_log_level(level: u32) -> i32 {
    let parsed = match level {
        0 => someipx_sdk::LogLevel::Off,
        1 => someipx_sdk::LogLevel::Error,
        2 => someipx_sdk::LogLevel::Warn,
        3 => someipx_sdk::LogLevel::Info,
        4 => someipx_sdk::LogLevel::Debug,
        5 => someipx_sdk::LogLevel::Trace,
        _ => return SX_INVALID_ARGUMENT,
    };
    someipx_sdk::set_log_level(parsed);
    0
}

/// # Safety
/// `spec` must point to `spec_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_log_filter(spec: *const u8, spec_len: usize) -> i32 {
    ffi("sx_set_log_filter", || {
        let spec_str = unsafe { input(spec, spec_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        someipx_sdk::set_log_filter(spec_str).map_err(status)
    })
}

/// # Safety
/// `spec` must point to `spec_len` readable UTF-8 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sx_set_log_rate_limit(spec: *const u8, spec_len: usize) -> i32 {
    ffi("sx_set_log_rate_limit", || {
        let spec_str = unsafe { input(spec, spec_len) }.map_err(|_| SX_INVALID_ARGUMENT)?;
        someipx_sdk::set_log_rate_limit(spec_str).map_err(status)
    })
}

#[cfg(test)]
#[path = "internal_tests/application_tests.rs"]
mod tests;

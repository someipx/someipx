//! Typed business C API. Callback inputs are borrowed only for the callback.
use super::{abi::*, app_support::*, input};
use parking_lot::Mutex;
#[cfg(test)]
use someipx_ipc::protocol::return_code;
use someipx_sdk::{
    Application, ApplicationRequest, Config, Error, MethodResponse, ResponseSender, ServiceToken,
    Setter, Subscription, Watch,
};
#[cfg(test)]
use someipx_sdk::{Method, Payload, ResponseKind, ReturnCode};
use std::{
    collections::HashMap,
    ffi::c_void,
    ptr,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct SxApp {
    pub(crate) app: Application,
    pub(crate) control_timeout: Duration,
    pub(crate) watches: Mutex<HashMap<u64, Watch>>,
    pub(crate) gate: Arc<Gate>,
    pub(crate) tokens: TokenRegistry<SxServiceToken>,
    pub(crate) staging: Arc<InputStaging>,
}

pub struct SxServiceToken {
    pub(crate) token: ServiceToken,
    pub(crate) release_grant: bool,
    pub(crate) borrowed: bool,
    pub(crate) subscriptions: Arc<Mutex<HashMap<u16, Arc<Subscription>>>>,
}

pub struct SxResponse {
    pub(crate) value: Option<MethodResponse>,
    pub(crate) request: ApplicationRequest,
    pub(crate) deferred: bool,
    pub(crate) staging: Arc<InputStaging>,
}

pub struct SxDeferredResponse {
    pub(crate) sender: Option<ResponseSender>,
    pub(crate) staging: Arc<InputStaging>,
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
        if let Some(completion) = completion {
            let pending = a.gate.pending();
            let publication = a
                .app
                .publish_event(service, event, payload)
                .map_err(status)?;
            attach_publish_completion(publication, pending, completion, user as usize);
        } else {
            let _publication = a
                .app
                .publish_event(service, event, payload)
                .map_err(status)?;
        }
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
        if let Some(completion) = completion {
            let pending = a.gate.pending();
            let publication = a
                .app
                .publish_field(service, accessors, payload)
                .map_err(status)?;
            attach_publish_completion(publication, pending, completion, user as usize);
        } else {
            let _publication = a
                .app
                .publish_field(service, accessors, payload)
                .map_err(status)?;
        }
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
        let id = start_watch(p, a, query, handler, user)?;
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
                move |e| deliver_event_notification(&event_gate, event_handler, user, e),
                move |state| deliver_subscription_status(&state_gate, state_handler, user, state),
            )
            .map_err(status)?;
        subscriptions.insert(event, Arc::new(subscription));
        Ok(())
    })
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
        let id = post_method(a, &entry, method, payload, timeout_ms, completion, user)?;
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
        let user = user as usize;
        // One `Pending` guard owned by the shared handler `Arc` keeps `Gate::close`
        // waiting until both the registration and every in-flight streaming call
        // referencing it have completed or dropped during shutdown.
        let active_registration = a.gate.pending();
        a.app
            .register_method_result_handler(&entry.token, method, move |result| {
                deliver_result(active_registration.gate(), handler, user, result);
            })
            .map_err(status)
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
        a.app
            .unregister_method_result_handler(&entry.token, method)
            .map_err(status)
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
        someipx_sdk::set_thread_start_hook(build_thread_start_hook(handler, user));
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
        someipx_sdk::set_log_handler(move |record| deliver_log_record(cb, user_addr, record));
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
    match parse_log_level(level) {
        Ok(parsed) => {
            someipx_sdk::set_log_level(parsed);
            0
        }
        Err(code) => code,
    }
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

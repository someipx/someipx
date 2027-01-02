//! Unified request callbacks and one-shot response ownership.
#[cfg(all(test, unix))]
#[allow(unused_imports)]
use super::{Command, ReturnCode};
use super::{Error, ErrorCode, Method, MethodResponse, Payload, RequestHandler, ServiceId, err};
use parking_lot::Mutex;
#[cfg(all(test, unix))]
#[allow(unused_imports)]
use someipx_ipc::protocol::{message_type, return_code};
#[cfg(all(test, unix))]
#[allow(unused_imports)]
use std::time::{Duration, Instant};
use std::{
    cell::{Cell, RefCell},
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

// Allocated once per worker thread so thread-local slot IDs never bounce a
// shared cache line yet cannot collide if an ApplicationRequest moves threads.
static NEXT_THREAD_TAG: AtomicU64 = AtomicU64::new(1);

enum SlotState {
    Inline {
        owner_thread: u64,
        id: u64,
        sender: Option<ResponseSender>,
    },
    Shared {
        owner_thread: u64,
        id: u64,
        slot: Arc<Mutex<Option<ResponseSender>>>,
    },
}

enum ReturnedSlot {
    Inline(Option<ResponseSender>),
    Shared(Arc<Mutex<Option<ResponseSender>>>),
}

thread_local! {
    static THREAD_TAG: u64 = NEXT_THREAD_TAG.fetch_add(1, Ordering::Relaxed);
    static NEXT_REPLY_SLOT: Cell<u64> = const { Cell::new(1) };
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
    fn inline(owner_thread: u64, id: u64, sender: ResponseSender) -> Self {
        Self(Mutex::new(Some(SlotState::Inline {
            owner_thread,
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
        let (owner_thread, id, shared) = match guard.take() {
            Some(SlotState::Shared {
                owner_thread,
                id,
                slot,
            }) => (owner_thread, id, slot),
            Some(SlotState::Inline {
                owner_thread,
                id,
                sender,
            }) => (owner_thread, id, Arc::new(Mutex::new(sender))),
            None => return Self(Mutex::new(None)),
        };
        *guard = Some(SlotState::Shared {
            owner_thread,
            id,
            slot: shared.clone(),
        });
        Self(Mutex::new(Some(SlotState::Shared {
            owner_thread,
            id,
            slot: shared,
        })))
    }
}

impl Drop for ResponseCap {
    fn drop(&mut self) {
        let state = self.0.get_mut().take();
        let Some(state) = state else { return };
        let current_thread = THREAD_TAG.with(|&tag| tag);
        match state {
            SlotState::Inline {
                owner_thread,
                id,
                sender,
            } => {
                if owner_thread != current_thread {
                    drop(sender);
                    return;
                }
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
            SlotState::Shared {
                owner_thread,
                id,
                slot,
            } => {
                if owner_thread != current_thread {
                    return;
                }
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
    let owner_thread = THREAD_TAG.with(|&tag| tag);
    let id = NEXT_REPLY_SLOT.with(|next| {
        let id = next.get();
        next.set(id.wrapping_add(1).max(1));
        id
    });
    let guard = InvokeSlotGuard::push(id);
    request.response = Some(ResponseCap::inline(owner_thread, id, response));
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

mod sender;
pub(super) use sender::ReplyTarget;
pub use sender::ResponseSender;
#[cfg(all(test, unix))]
#[allow(unused_imports)]
use sender::{commit_field_update, finalize_confirmed_field_commit};

#[cfg(all(test, unix))]
#[path = "../internal_tests/handlers_tests/mod.rs"]
mod tests;

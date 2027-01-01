//! Bounded control/data IPC channels enforcing shared session byte limits.

use super::{
    Event, IPC_QUEUE_BYTES, Lane, Reply, RequestContext, RequestOrigin, ServerMessage, ServiceKey,
};

pub(super) const SESSION_QUEUE_BYTES: usize = IPC_QUEUE_BYTES;
pub struct QueuedMessage {
    pub message: ServerMessage,
    _permit: tokio::sync::OwnedSemaphorePermit,
    _snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
}
#[derive(Clone)]
pub struct RuntimeSender {
    control: LaneSender,
    pub(super) data: LaneSender,
}
pub(super) const QUEUE_REJECT_ITEMS: u8 = 1;
pub(super) const QUEUE_REJECT_BYTES: u8 = 2;
pub(super) const QUEUE_REJECT_OVERSIZE: u8 = 4;

#[derive(Clone)]
pub(super) struct LaneSender {
    tx: tokio::sync::mpsc::Sender<QueuedMessage>,
    pub(super) budget: std::sync::Arc<tokio::sync::Semaphore>,
    rejected: std::sync::Arc<std::sync::atomic::AtomicU8>,
}
pub struct RuntimeReceiver {
    control: RuntimeLaneReceiver,
    data: RuntimeLaneReceiver,
}
pub struct RuntimeLaneReceiver {
    rx: tokio::sync::mpsc::Receiver<QueuedMessage>,
}
pub(super) fn message_weight(message: &ServerMessage) -> usize {
    fn key(s: &ServiceKey) -> usize {
        128usize.saturating_add(s.domain.capacity())
    }
    fn json(v: &serde_json::Value) -> usize {
        64usize.saturating_add(match v {
            serde_json::Value::String(s) => s.capacity(),
            serde_json::Value::Array(a) => a
                .iter()
                .fold(0usize, |acc, item| acc.saturating_add(json(item))),
            serde_json::Value::Object(m) => m.iter().fold(0usize, |acc, (k, v)| {
                acc.saturating_add(
                    128usize
                        .saturating_add(k.capacity())
                        .saturating_add(json(v)),
                )
            }),
            _ => 0,
        })
    }
    fn origin(context: &RequestContext) -> usize {
        match &context.origin {
            RequestOrigin::Local { application, .. } => application.capacity(),
            RequestOrigin::Network { .. } | RequestOrigin::Unknown => 0,
        }
    }
    256usize.saturating_add(match message {
        ServerMessage::Result {
            result: Ok(Reply::Response { payload, .. }),
            ..
        } => payload.len().saturating_add(256),
        ServerMessage::Result {
            result: Ok(Reply::Snapshot { value }),
            ..
        } => json(value),
        ServerMessage::Result {
            result: Err(error), ..
        } => error.message.capacity(),
        ServerMessage::Event(Event::Notification {
            service, payload, ..
        }) => key(service)
            .saturating_add(payload.len())
            .saturating_add(256),
        ServerMessage::Event(Event::Invocation {
            service,
            payload,
            context,
            ..
        }) => key(service)
            .saturating_add(payload.len())
            .saturating_add(256)
            .saturating_add(origin(context)),
        ServerMessage::Event(
            Event::Service { service, .. } | Event::Discovered { service, .. },
        ) => key(service),
        ServerMessage::Event(Event::Closed { reason }) => reason.message.capacity(),
        _ => 0,
    })
}
pub(super) enum QueueReject {
    Items {
        limit: usize,
    },
    Bytes {
        used: usize,
        limit: usize,
        requested: usize,
    },
    SingleItemTooLarge {
        limit: usize,
        requested: usize,
    },
    Closed,
}
impl LaneSender {
    pub(super) fn try_send_detailed(
        &self,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<u8, (QueueReject, Box<ServerMessage>)> {
        use std::sync::atomic::Ordering::{AcqRel, Relaxed, Release};
        if self.tx.is_closed() {
            return Err((QueueReject::Closed, Box::new(message)));
        }
        let weight = message_weight(&message);
        let Ok(weight_u32) = u32::try_from(weight) else {
            self.rejected.fetch_or(QUEUE_REJECT_OVERSIZE, Release);
            return Err((
                QueueReject::SingleItemTooLarge {
                    limit: SESSION_QUEUE_BYTES,
                    requested: weight,
                },
                Box::new(message),
            ));
        };
        if weight > SESSION_QUEUE_BYTES {
            self.rejected.fetch_or(QUEUE_REJECT_OVERSIZE, Release);
            return Err((
                QueueReject::SingleItemTooLarge {
                    limit: SESSION_QUEUE_BYTES,
                    requested: weight,
                },
                Box::new(message),
            ));
        }
        let permit = match self.budget.clone().try_acquire_many_owned(weight_u32) {
            Ok(p) => p,
            Err(_) => {
                self.rejected.fetch_or(QUEUE_REJECT_BYTES, Release);
                return Err((
                    QueueReject::Bytes {
                        used: self.queued_bytes(),
                        limit: SESSION_QUEUE_BYTES,
                        requested: weight,
                    },
                    Box::new(message),
                ));
            }
        };
        let limit = self.tx.max_capacity();
        match self.tx.try_send(QueuedMessage {
            message,
            _permit: permit,
            _snapshot_permit: snapshot_permit,
        }) {
            Ok(()) => {
                let cleared = if self.rejected.load(Relaxed) != 0 {
                    self.rejected.swap(0, AcqRel)
                } else {
                    0
                };
                Ok(cleared)
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(q)) => {
                self.rejected.fetch_or(QUEUE_REJECT_ITEMS, Release);
                Err((QueueReject::Items { limit }, Box::new(q.message)))
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(q)) => {
                Err((QueueReject::Closed, Box::new(q.message)))
            }
        }
    }
    pub fn try_send(
        &self,
        message: ServerMessage,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<Box<ServerMessage>>> {
        use tokio::sync::mpsc::error::TrySendError;
        self.try_send_detailed(message, None).map(|_| ()).map_err(
            |(reason, message)| match reason {
                QueueReject::Closed => TrySendError::Closed(message),
                QueueReject::Items { .. }
                | QueueReject::Bytes { .. }
                | QueueReject::SingleItemTooLarge { .. } => TrySendError::Full(message),
            },
        )
    }
    pub fn queued_bytes(&self) -> usize {
        SESSION_QUEUE_BYTES - self.budget.available_permits()
    }
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}
impl RuntimeLaneReceiver {
    /// Receive the next message and release its channel byte permit on dequeue.
    /// Used by non-writer consumers (such as the remote proxy worker, which
    /// bounds concurrency via `REMOTE_CONCURRENT_CALLS` and transfers payload
    /// ownership into the outbound transport queue).
    pub async fn recv(&mut self) -> Option<ServerMessage> {
        self.rx.recv().await.map(|q| q.message)
    }
    /// Receive the queued message together with its attached resource permits so
    /// socket writers hold the lane byte budget (and any snapshot permit) until
    /// the write completes, fails, or the task is cancelled. The `mpsc` item
    /// slot is released upon dequeue, so item occupancy is at most `capacity + 1`.
    pub async fn recv_queued(&mut self) -> Option<QueuedMessage> {
        self.rx.recv().await
    }
    pub fn try_recv(&mut self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.rx.try_recv().map(|q| q.message)
    }
}
/// Each lane bounds queued items by its `mpsc` capacity and bounds queued plus
/// actively-writing byte weight by `SESSION_QUEUE_BYTES` when the socket writer
/// consumes via [`RuntimeLaneReceiver::recv_queued`]. Consumers using
/// [`RuntimeLaneReceiver::recv`] release the lane byte permit upon dequeue and
/// enforce their own downstream concurrency/byte bounds.
impl RuntimeSender {
    /// Returns cleared rejection bits that are no longer active on either lane.
    pub(super) fn try_send_detailed(
        &self,
        message: ServerMessage,
        snapshot_permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Result<u8, (QueueReject, Box<ServerMessage>)> {
        let (target, other) = match message.expected_lane() {
            Lane::Control => (&self.control, &self.data),
            Lane::Data => (&self.data, &self.control),
        };
        target
            .try_send_detailed(message, snapshot_permit)
            .map(|cleared| {
                if cleared == 0 {
                    0
                } else {
                    cleared & !other.rejected.load(std::sync::atomic::Ordering::Acquire)
                }
            })
    }
    pub fn try_send(
        &self,
        message: ServerMessage,
    ) -> Result<(), tokio::sync::mpsc::error::TrySendError<Box<ServerMessage>>> {
        match message.expected_lane() {
            Lane::Control => self.control.try_send(message),
            Lane::Data => self.data.try_send(message),
        }
    }
    pub fn queued_bytes(&self) -> usize {
        self.control.queued_bytes() + self.data.queued_bytes()
    }
    pub fn is_closed(&self) -> bool {
        self.control.is_closed() || self.data.is_closed()
    }
}
impl RuntimeReceiver {
    pub fn split(self) -> (RuntimeLaneReceiver, RuntimeLaneReceiver) {
        (self.control, self.data)
    }
    pub async fn recv(&mut self) -> Option<ServerMessage> {
        tokio::select! {
            biased;
            value = self.control.recv() => {
                if value.is_some() { value } else { self.data.recv().await }
            },
            value = self.data.recv() => {
                if value.is_some() { value } else { self.control.recv().await }
            }
        }
    }
    pub fn try_recv(&mut self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        match self.control.try_recv() {
            Ok(v) => Ok(v),
            Err(c) => match self.data.try_recv() {
                Ok(v) => Ok(v),
                Err(d) => {
                    use tokio::sync::mpsc::error::TryRecvError::*;
                    if c == Disconnected && d == Disconnected {
                        Err(Disconnected)
                    } else {
                        Err(Empty)
                    }
                }
            },
        }
    }
    #[cfg(test)]
    pub(super) fn blocking_recv(&mut self) -> Option<ServerMessage> {
        loop {
            match self.try_recv() {
                Ok(v) => return Some(v),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => return None,
                Err(_) => std::thread::yield_now(),
            }
        }
    }
}
pub fn runtime_channel(capacity: usize) -> (RuntimeSender, RuntimeReceiver) {
    fn lane(capacity: usize) -> (LaneSender, RuntimeLaneReceiver) {
        let (tx, rx) = tokio::sync::mpsc::channel(capacity);
        (
            LaneSender {
                tx,
                budget: std::sync::Arc::new(tokio::sync::Semaphore::new(SESSION_QUEUE_BYTES)),
                rejected: std::sync::Arc::new(std::sync::atomic::AtomicU8::new(0)),
            },
            RuntimeLaneReceiver { rx },
        )
    }
    let (control, cr) = lane(capacity);
    let (data, dr) = lane(capacity);
    (
        RuntimeSender { control, data },
        RuntimeReceiver {
            control: cr,
            data: dr,
        },
    )
}

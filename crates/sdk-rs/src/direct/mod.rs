//! Session-scoped local RR, FF and event transport.
//!
//! Direct grants are authorized and installed by the daemon control plane, then
//! run directly over local Unix domain sockets with zero serde, zero daemon hop,
//! zero periodic renewal, and zero per-call diagnostic allocation/locks.
//! Non-Unix targets compile a minimal no-op stub because direct peer-credential
//! socketpair IPC is Unix-only.

#[cfg(not(unix))]
mod stub {
    use super::super::super::Client;
    use super::super::{CallbackTracker, Error, ErrorCode, MethodCompletion, Payload, ServiceId};
    use someipx_ipc::{GrantKey, Session};
    use std::sync::Arc;
    use std::time::Duration;

    pub(in crate::engine) struct DirectConnection;

    impl DirectConnection {
        pub(in crate::engine) fn expire_call(self: &Arc<Self>, _op_id: u64) {}
    }

    pub(in crate::engine::application) enum DirectMiss {
        NoRoute(Payload, MethodCompletion),
        #[allow(dead_code)]
        Err(Error),
    }

    pub(in crate::engine::application) struct DirectManager;

    impl DirectManager {
        pub(in crate::engine::application) fn new(
            _app_name: String,
            _session: Session,
            _pools: Arc<super::super::SdkPools>,
        ) -> Self {
            Self
        }

        pub(in crate::engine::application) fn bind_app(&self, _client: Arc<Client>) {}

        pub(in crate::engine::application) fn route_status(
            &self,
            _token_handle: u64,
            _method: u16,
        ) -> bool {
            false
        }

        pub(in crate::engine::application) fn event_route_status(
            &self,
            _token_handle: u64,
            _subscription_handle: u64,
            _event: u16,
        ) -> bool {
            false
        }

        pub(in crate::engine::application) fn handle_direct_revoke(
            &self,
            _key: GrantKey,
            _generation: u64,
            _reason: Error,
            _drain: bool,
        ) {
        }

        pub(in crate::engine::application) fn on_control_disconnect(&self, _error: &Error) {}

        pub(in crate::engine::application) fn revoke_token_grants(&self, _handle: u64) {}

        pub(in crate::engine::application) fn revoke_subscription_grants(
            &self,
            _subscription: u64,
        ) {
        }

        pub(in crate::engine::application) fn revoke_provider_methods(
            &self,
            _service: ServiceId,
            _methods: &[u16],
        ) {
        }

        pub(in crate::engine::application) fn revoke_provider_service(&self, _service: ServiceId) {}

        pub(in crate::engine::application) fn shutdown_all(&self) {}

        #[allow(clippy::too_many_arguments)]
        pub(in crate::engine::application) fn try_submit_call(
            &self,
            _inner: &Arc<super::super::Inner>,
            _token_handle: u64,
            _session: Session,
            _callbacks: &Arc<CallbackTracker>,
            _service: ServiceId,
            _interface: &someipx_config::ServiceContract,
            _method: u16,
            payload: Payload,
            _timeout: Duration,
            _context: u64,
            completion: MethodCompletion,
        ) -> Result<u64, DirectMiss> {
            Err(DirectMiss::NoRoute(payload, completion))
        }

        pub(in crate::engine::application) fn cancel(&self, _request_id: u64) -> Result<(), Error> {
            Err(Error::new(
                ErrorCode::Unavailable,
                "direct IPC is only supported on Unix platforms",
            ))
        }

        pub(in crate::engine::application) fn publish_local(
            &self,
            _service: ServiceId,
            _event: u16,
            _wire_prefix: Option<[u8; 8]>,
            _payload: &Payload,
            _timeout: Duration,
        ) -> Result<(Vec<u64>, Option<Error>), Error> {
            Ok((Vec::new(), None))
        }
    }
}

#[cfg(not(unix))]
pub(in crate::engine) use stub::DirectConnection;
#[cfg(not(unix))]
pub(super) use stub::{DirectManager, DirectMiss};

#[cfg(unix)]
use super::super::{
    Client, Command, Error, ErrorCode, Payload, io_error, local_transport, methods::DIRECT_OP_BIT,
    resource_error, resource_reason,
};
#[cfg(unix)]
use super::{
    ApplicationRequest, CALLBACK_PAYLOAD_OVERHEAD, CallbackGuard, CallbackReservation,
    CallbackTracker, Callbacks, IncomingLimit, Inner, MethodCompletion, MethodResponse,
    MethodResult, RequestOutcome, ResponseKind, ResponseSender, ReturnCode, ServiceId, err,
    handlers::ReplyTarget,
};
#[cfg(unix)]
use someipx_ipc::direct::{
    DirectHead, DirectMessage, FLAG_CONFIRM, FLAG_ONE_WAY, ReplyAckStatus, encode_direct_frame,
    encode_direct_reply_head, encode_direct_request_head, read_direct_frame_budgeted,
};
#[cfg(unix)]
use someipx_ipc::protocol::{message_type, return_code};
#[cfg(unix)]
use someipx_ipc::{
    DirectGrant, DirectRole, FrameBurst, GrantKey, IPC_QUEUE_BYTES, LocalDeadline, ReceiveBuffers,
    ResourceCause, SdkReplyFailure, Session,
};
#[cfg(unix)]
use someipx_observability as app_log;
#[cfg(unix)]
use someipx_observability::resource::{RejectionTracker, ResourceKind};
#[cfg(unix)]
use someipx_protocol::call::{E2eTimeoutEffect, ReplyKind, TerminalKind};
#[cfg(unix)]
use someipx_protocol::direct::{
    DirectAckStatus, DirectCallerSlot, DirectClaimDecision, DirectClaimedReplyDecision,
    DirectGrantKey, DirectIncomingLookup, DirectProviderAdmit, DirectProviderCore,
    DirectProviderFinalAdmit, DirectQueuedWriteCheck, DirectReplyAckDecision, DirectRouteDecision,
    DirectSubmitCore,
};
#[cfg(unix)]
use someipx_protocol::id::HandleId;
#[cfg(unix)]
use someipx_protocol::time::MonoTime;
#[cfg(unix)]
use someipx_wire::ByteBudgetRejection;
#[cfg(unix)]
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(unix)]
use std::future::Future;
#[cfg(unix)]
use std::io;

#[cfg(unix)]
use parking_lot::{Condvar, Mutex, RwLock};
#[cfg(unix)]
use std::pin::Pin;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Weak};
#[cfg(unix)]
use std::task::{Context, Poll, Waker};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
const DIRECT_SEND_QUEUE_ITEMS: usize = 128;
#[cfg(unix)]
const DIRECT_LANE_BYTES: usize = IPC_QUEUE_BYTES;
#[cfg(unix)]
const DIRECT_PENDING_BYTES: usize = 16 * 1024 * 1024;
#[cfg(unix)]
const DIRECT_PENDING_REQUEST_WEIGHT: usize = 512;
#[cfg(unix)]
const DIRECT_PENDING_ACK_WEIGHT: usize = 256;
/// Maximum caller-side grant drain obligations (active/soft-draining caller
/// grants + deferred + queued + in-flight `GrantDrained` frames) permitted on
/// one shared direct connection. Pre-reserving against this cap at grant
/// attachment bounds `pending_grant_drains` to at most
/// `DIRECT_MAX_PENDING_GRANT_DRAINS * 24` bytes (12 KiB per connection) while
/// ensuring every admitted caller grant delivers its FIFO `GrantDrained`
/// without silent drops or tearing down healthy sibling grants.
#[cfg(unix)]
pub(super) const DIRECT_MAX_PENDING_GRANT_DRAINS: usize = 512;
/// Maximum deduplicated `Command::DirectDetach` retries buffered per session
/// when the control lane is temporarily saturated (includes both queued and
/// currently in-flight batch items so re-enqueue never silently drops admitted
/// obligations).
#[cfg(unix)]
pub(super) const DIRECT_MAX_PENDING_DETACH_RETRIES: usize = 1024;
/// Upper bound on stored `Error::message` bytes per buffered `DirectDetach` retry.
#[cfg(unix)]
pub(super) const DIRECT_DETACH_RETRY_REASON_MAX_BYTES: usize = 256;
/// Shrink idle retry containers once emptied after a burst above this capacity.
#[cfg(unix)]
const DIRECT_DETACH_RETRY_SHRINK_THRESHOLD: usize = 64;
#[cfg(unix)]
#[inline]
pub(super) fn to_proto_grant_key(key: GrantKey) -> DirectGrantKey {
    DirectGrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn from_proto_grant_key(key: DirectGrantKey) -> GrantKey {
    GrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn to_proto_ack_status(status: ReplyAckStatus) -> DirectAckStatus {
    match status {
        ReplyAckStatus::Accepted => DirectAckStatus::Accepted,
        ReplyAckStatus::StaleHandle => DirectAckStatus::StaleHandle,
        ReplyAckStatus::ResourceExhausted => DirectAckStatus::ResourceExhausted,
        ReplyAckStatus::Rejected => DirectAckStatus::Rejected,
    }
}

#[cfg(unix)]
#[inline]
pub(super) fn from_proto_ack_status(status: DirectAckStatus) -> ReplyAckStatus {
    match status {
        DirectAckStatus::Accepted => ReplyAckStatus::Accepted,
        DirectAckStatus::StaleHandle => ReplyAckStatus::StaleHandle,
        DirectAckStatus::ResourceExhausted => ReplyAckStatus::ResourceExhausted,
        DirectAckStatus::Rejected => ReplyAckStatus::Rejected,
    }
}

#[cfg(unix)]
const REJ_LANE_BYTES: u8 = 1 << 0;
#[cfg(unix)]
const REJ_SEND_QUEUE: u8 = 1 << 1;
#[cfg(unix)]
const REJ_PENDING_BYTES: u8 = 1 << 2;
#[cfg(unix)]
const REJ_RECEIVE_BYTES: u8 = 1 << 3;
#[cfg(unix)]
const REJ_RESULT_BYTES: u8 = 1 << 4;
#[cfg(unix)]
const REJ_CALLBACK_SLOTS: u8 = 1 << 5;
#[cfg(unix)]
const REJ_CALLBACK_BYTES: u8 = 1 << 6;
#[cfg(unix)]
const REJ_GRANT_DRAINS: u8 = 1 << 7;

#[cfg(unix)]
static NEXT_DIRECT_OP: AtomicU64 = AtomicU64::new(1);

#[cfg(unix)]
fn next_direct_op_id() -> Result<u64, u64> {
    let seq = NEXT_DIRECT_OP.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        (current < DIRECT_OP_BIT).then_some(current + 1)
    })?;
    Ok(DIRECT_OP_BIT | seq)
}

#[cfg(unix)]
#[inline]
fn maybe_recover_direct(tracker: &RejectionTracker, kind: ResourceKind, cause: ResourceCause) {
    if tracker.has_active() {
        tracker.record_recovered(kind, resource_reason(cause));
    }
}

#[cfg(unix)]
#[derive(Clone)]
struct CallerRoute {
    conn: Arc<DirectConnection>,
    key: GrantKey,
    generation: u64,
}

#[cfg(unix)]
mod calls;
#[cfg(unix)]
mod connection;
#[cfg(unix)]
mod detach;
#[cfg(unix)]
mod io_tasks;
#[cfg(unix)]
mod lifecycle;
#[cfg(unix)]
mod provider;
#[cfg(unix)]
mod reply;

#[cfg(unix)]
use calls::*;
#[cfg(unix)]
pub(in crate::engine) use connection::DirectConnection;
#[cfg(unix)]
use connection::*;
#[cfg(all(test, unix))]
use io_tasks::drain_direct_frame;
#[cfg(unix)]
use provider::*;
#[cfg(unix)]
pub(super) use reply::DirectReplyTarget;

#[cfg(unix)]
struct GrantRecord {
    subscription: Option<u64>,
    role: DirectRole,

    service: ServiceId,
    methods: HashSet<u16>,
    token_handle: u64,
    conn: Arc<DirectConnection>,
}

#[cfg(unix)]
type SharedChannelKey = (DirectRole, ServiceId, u64, Session);

#[cfg(unix)]
struct DirectState {
    grants: HashMap<(GrantKey, u64), GrantRecord>,
    /// Grants removed from active routing (`grants`) that are still draining
    /// (diagnostic soft-drain or caller-departure FF drain) while retaining
    /// full revocation identity so hard authority revocation can override them.
    draining: HashMap<(GrantKey, u64), GrantRecord>,
    /// Open shared direct connections indexed by `(role, service, channel_id, peer_session)`.
    /// Kept until connection teardown (`on_connection_failed`) or control disconnect so
    /// incremental `DirectAttach(fd = None)` still finds the live shared socketpair even
    /// if an earlier grant's in-band `GrantDrained` overtook the control-lane `DirectAttach`
    /// of a sibling grant on the same channel.
    shared_channels: HashMap<SharedChannelKey, Arc<DirectConnection>>,
    /// Provider connections whose grant slot or data socket already closed while
    /// admitted FF tasks are still queued/executing (`active_ff > 0`), keyed by
    /// `(GrantKey, generation)`. Entries are inserted ONLY while `active_ff > 0`
    /// and reaped automatically by `FfWorkGuard::drop` when the last FF task
    /// finishes (or immediately on hard revocation / control disconnect).
    ff_draining_conns: HashMap<(GrantKey, u64), Weak<DirectConnection>>,
    /// Flipped false on control disconnect / shutdown so queued FF tasks whose
    /// peer socket already closed still observe control-plane revocation.
    session_authority_gate: Arc<AtomicBool>,

    daemon_client: Option<Arc<Client>>,
    daemon_online: bool,
    owner_app: String,
    owner_boot: u64,
    owner_session: u64,
    owner_generation: u64,
}

#[cfg(unix)]
impl Default for DirectState {
    fn default() -> Self {
        Self {
            grants: HashMap::new(),
            draining: HashMap::new(),
            shared_channels: HashMap::new(),
            ff_draining_conns: HashMap::new(),
            session_authority_gate: Arc::new(AtomicBool::new(true)),
            daemon_client: None,
            daemon_online: false,
            owner_app: String::new(),
            owner_boot: 0,
            owner_session: 0,
            owner_generation: 0,
        }
    }
}

#[cfg(unix)]
impl DirectState {
    fn current_session(&self) -> Session {
        Session {
            boot: self.owner_boot,
            id: self.owner_session,
            generation: self.owner_generation,
        }
    }

    fn online_client(&self) -> Option<Arc<Client>> {
        self.daemon_online
            .then(|| self.daemon_client.clone())
            .flatten()
    }
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DetachEnqueueOutcome {
    Enqueued { spawn_task: bool },
    Deduplicated,
    QueueFull,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DetachBatchFinish {
    Idle,
    Continue { reset_backoff: bool },
}

/// Bounded, deduplicated per-session queue of `Command::DirectDetach` retries
/// after transient control-lane `ResourceExhausted`. Pumped by at most one
/// background I/O task and cleared immediately on control disconnect or
/// session rebind.
///
/// Tracks `in_flight` keys alongside `pending` so total distinct obligations
/// never exceed `DIRECT_MAX_PENDING_DETACH_RETRIES` and failed items from an
/// active batch can always be re-enqueued without silent loss.
#[cfg(unix)]
#[derive(Default)]
pub(super) struct DetachRetryState {
    pub(super) session_gen: u64,
    pub(super) pending: HashMap<(GrantKey, u64), (Arc<Client>, Error)>,
    pub(super) in_flight: HashSet<(GrantKey, u64)>,
    pub(super) task_running: bool,
}

#[cfg(unix)]
pub(super) type DetachRetryEntry = ((GrantKey, u64), (Arc<Client>, Error));

#[cfg(unix)]
impl DetachRetryState {
    pub(super) fn distinct_obligations(&self) -> usize {
        let in_flight_only = self
            .in_flight
            .iter()
            .filter(|k| !self.pending.contains_key(*k))
            .count();
        self.pending.len() + in_flight_only
    }

    fn truncate_reason(mut reason: Error) -> Error {
        if reason.message.len() > DIRECT_DETACH_RETRY_REASON_MAX_BYTES {
            let mut end = DIRECT_DETACH_RETRY_REASON_MAX_BYTES;
            while end > 0 && !reason.message.is_char_boundary(end) {
                end -= 1;
            }
            reason.message.truncate(end);
        }
        if reason.message.capacity() > DIRECT_DETACH_RETRY_REASON_MAX_BYTES {
            reason.message.shrink_to_fit();
        }
        reason
    }

    fn maybe_shrink_idle(&mut self) {
        if self.pending.is_empty() && self.in_flight.is_empty() {
            if self.pending.capacity() > DIRECT_DETACH_RETRY_SHRINK_THRESHOLD {
                self.pending.shrink_to_fit();
            }
            if self.in_flight.capacity() > DIRECT_DETACH_RETRY_SHRINK_THRESHOLD {
                self.in_flight.shrink_to_fit();
            }
        }
    }

    pub(super) fn clear_for_session_change(&mut self) {
        self.session_gen = self.session_gen.wrapping_add(1);
        self.pending.clear();
        self.in_flight.clear();
        self.maybe_shrink_idle();
    }

    pub(super) fn enqueue_retry(
        &mut self,
        key: GrantKey,
        generation: u64,
        client: Arc<Client>,
        reason: Error,
    ) -> DetachEnqueueOutcome {
        let kg = (key, generation);
        let already_accounted = self.pending.contains_key(&kg) || self.in_flight.contains(&kg);
        if !already_accounted && self.distinct_obligations() >= DIRECT_MAX_PENDING_DETACH_RETRIES {
            return DetachEnqueueOutcome::QueueFull;
        }
        let reason = Self::truncate_reason(reason);
        let was_in_pending = self.pending.insert(kg, (client, reason)).is_some();
        if !self.task_running {
            self.task_running = true;
            DetachEnqueueOutcome::Enqueued { spawn_task: true }
        } else if was_in_pending || self.in_flight.contains(&kg) {
            DetachEnqueueOutcome::Deduplicated
        } else {
            DetachEnqueueOutcome::Enqueued { spawn_task: false }
        }
    }

    pub(super) fn take_batch(&mut self) -> Option<(u64, Vec<DetachRetryEntry>)> {
        if self.pending.is_empty() {
            self.task_running = false;
            self.maybe_shrink_idle();
            return None;
        }
        let batch: Vec<_> = self.pending.drain().collect();
        for &(kg, _) in &batch {
            self.in_flight.insert(kg);
        }
        Some((self.session_gen, batch))
    }

    pub(super) fn finish_batch(
        &mut self,
        batch_gen: u64,
        attempted_keys: &[(GrantKey, u64)],
        requeue: Vec<DetachRetryEntry>,
    ) -> DetachBatchFinish {
        if self.session_gen == batch_gen {
            for kg in attempted_keys {
                self.in_flight.remove(kg);
            }
            for (kg, entry) in requeue {
                // Every key in `requeue` held a reserved slot in `in_flight`, so
                // re-inserting preserves `distinct_obligations <= DIRECT_MAX_PENDING_DETACH_RETRIES`
                // without silently dropping any admitted obligation.
                self.pending.entry(kg).or_insert(entry);
            }
            if self.pending.is_empty() {
                self.task_running = false;
                self.maybe_shrink_idle();
                DetachBatchFinish::Idle
            } else {
                DetachBatchFinish::Continue {
                    reset_backoff: false,
                }
            }
        } else if self.pending.is_empty() {
            self.task_running = false;
            self.maybe_shrink_idle();
            DetachBatchFinish::Idle
        } else {
            DetachBatchFinish::Continue {
                reset_backoff: true,
            }
        }
    }
}

#[cfg(unix)]
pub(super) struct DirectManager {
    routes: RwLock<HashMap<(u64, u16), CallerRoute>>,
    event_routes: RwLock<HashMap<(u64, u64, u16), CallerRoute>>,
    state: Mutex<DirectState>,
    detach_retries: Arc<Mutex<DetachRetryState>>,
    detach_retry_notify: Arc<tokio::sync::Notify>,
    rejections: Arc<RejectionTracker>,
    pub(super) pools: Arc<super::SdkPools>,
}

#[cfg(unix)]
pub(super) enum DirectMiss {
    NoRoute(Payload, MethodCompletion),
    Err(Error),
}

#[cfg(unix)]
impl DirectManager {
    pub(super) fn new(app_name: String, session: Session, pools: Arc<super::SdkPools>) -> Self {
        Self {
            routes: RwLock::new(HashMap::new()),
            event_routes: RwLock::new(HashMap::new()),
            state: Mutex::new(DirectState {
                owner_app: app_name,
                owner_boot: session.boot,
                owner_session: session.id,
                owner_generation: session.generation,
                daemon_online: true,

                ..Default::default()
            }),
            detach_retries: Arc::new(Mutex::new(DetachRetryState::default())),
            detach_retry_notify: Arc::new(tokio::sync::Notify::new()),
            rejections: Arc::new(RejectionTracker::new()),
            pools,
        }
    }

    pub(super) fn bind_app(&self, client: Arc<Client>) {
        {
            let mut state = self.state.lock();
            state.session_authority_gate.store(false, Ordering::Release);
            state.session_authority_gate = Arc::new(AtomicBool::new(true));
            state.owner_boot = client.session().boot;
            state.owner_session = client.session().id;
            state.owner_generation = client.session().generation;
            state.daemon_client = Some(client);
            state.daemon_online = true;
        }
        self.clear_detach_retries();
    }
    pub(super) fn route_status(&self, token_handle: u64, method: u16) -> bool {
        self.routes.read().contains_key(&(token_handle, method))
    }
    pub(super) fn event_route_status(
        &self,
        token_handle: u64,
        subscription_handle: u64,
        event: u16,
    ) -> bool {
        self.event_routes
            .read()
            .contains_key(&(token_handle, subscription_handle, event))
    }
}

#[cfg(all(test, unix))]
impl DirectManager {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_test_caller_grant(
        &self,
        key: GrantKey,
        generation: u64,
        service: ServiceId,
        methods: Vec<u16>,
        token_handle: u64,
        conn: Arc<DirectConnection>,
    ) {
        let method_set: HashSet<u16> = methods.iter().copied().collect();
        let route = CallerRoute {
            conn: conn.clone(),
            key,
            generation,
        };
        {
            let mut state = self.state.lock();
            let mut submit = conn.submit.lock();
            submit.core.install_grant(
                generation,
                Some(DirectCallerSlot {
                    key: to_proto_grant_key(key),
                    token_handle: HandleId(token_handle),
                    methods: method_set.iter().copied().collect(),
                    fire_and_forget: std::collections::BTreeSet::new(),
                    active: true,
                    draining: false,
                }),
            );
            drop(submit);
            state.grants.insert(
                (key, generation),
                GrantRecord {
                    subscription: None,
                    role: DirectRole::Caller,
                    service,
                    methods: method_set,
                    token_handle,
                    conn: conn.clone(),
                },
            );
        }
        let mut routes = self.routes.write();
        for m in methods {
            routes.insert((token_handle, m), route.clone());
        }
    }

    pub(super) fn grant_count(&self) -> usize {
        self.state.lock().grants.len()
    }

    pub(super) fn connection_count(&self) -> usize {
        let mut seen = HashSet::new();
        for g in self.state.lock().grants.values() {
            seen.insert(Arc::as_ptr(&g.conn) as usize);
        }
        seen.len()
    }

    pub(super) fn connection_io_threads(&self) -> Vec<Option<std::thread::ThreadId>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for g in self.state.lock().grants.values() {
            if seen.insert(Arc::as_ptr(&g.conn) as usize) {
                out.push(g.conn.io_thread.get().copied());
            }
        }
        out
    }

    pub(super) fn rejections(&self) -> &Arc<RejectionTracker> {
        &self.rejections
    }
}

#[cfg(all(test, unix))]
impl DirectReplyTarget {
    pub(super) fn for_test(
        generation: u64,
        operation_id: u64,
    ) -> (
        Self,
        tokio::net::UnixStream,
        Arc<DirectConnection>,
        Arc<DirectManager>,
    ) {
        let pools = super::SdkPools::new(super::WorkerCounts::default(), None).unwrap();
        let io = pools.io.handle().unwrap();
        let _enter = io.enter();
        let (a, b) = tokio::net::UnixStream::pair().unwrap();
        let manager = Arc::new(DirectManager::new(
            "provider-test".into(),
            Session {
                boot: 1,
                id: 1,
                generation: 1,
            },
            pools,
        ));
        let (conn, rx) = DirectConnection::new(
            Arc::downgrade(&manager),
            "provider-test".into(),
            1,
            1,
            Session {
                boot: 1,
                id: 2,
                generation: 1,
            },
            "caller-test".into(),
            DirectRole::Provider,
            Arc::new(a.into()),
            manager.rejections.clone(),
            Arc::new(AtomicBool::new(true)),
            None,
        );
        let writer_conn = conn.clone();
        let writer_out = conn.output.clone();
        let mut stop = conn.stop.subscribe();
        let mut queue = rx;
        io.spawn(async move {
            loop {
                let job = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    item = queue.recv() => match item { Some(j) => j, None => break },
                };
                let generation = job.generation;
                let write_res = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    res = drain_direct_frame(&writer_conn, &writer_out, job) => res,
                };
                if write_res.is_err() {
                    break;
                }
                writer_conn.finish_queued_write(generation);
                writer_conn.outstanding.fetch_sub(1, Ordering::Release);
            }
        });
        let target = Self {
            conn: conn.clone(),
            generation,
            operation_id,
        };
        (target, b, conn, manager)
    }

    pub(super) fn reserve_send_budget_for_test(
        &self,
        bytes: u32,
    ) -> tokio::sync::OwnedSemaphorePermit {
        self.conn
            .send_budget
            .clone()
            .try_acquire_many_owned(bytes)
            .unwrap()
    }
}

#[cfg(all(test, unix))]
impl DirectConnection {
    pub(in crate::engine::application) fn io_handle_for_test(&self) -> tokio::runtime::Handle {
        self.manager.upgrade().unwrap().pools.io.handle().unwrap()
    }
    pub(super) fn is_closed_for_test(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(super) fn deliver_reply_ack_for_test(
        &self,
        generation: u64,
        op_id: u64,
        status: ReplyAckStatus,
    ) {
        self.handle_reply_ack(generation, op_id, status);
    }
}

#[cfg(all(test, unix))]
#[path = "../internal_tests/direct/mod.rs"]
mod direct_tests;

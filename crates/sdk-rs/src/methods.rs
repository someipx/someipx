//! Responses, deadline expiry and disconnect compete for the same pending method.
//! All pending-record byte accounting, shared deadline ordering, single-winner
//! termination, and E2E timeout-once decisions are owned by
//! [`someipx_protocol::call::SdkWaitTable`]. The winner takes its delivery handle
//! under the submission lock, then delivers outside the lock.

use super::application::direct::DirectConnection;
use super::{Client, Command, Completion, Error, ErrorCode, Reply};
use someipx_protocol::call::{
    E2eTimeoutEffect, ReplyKind, SdkCompletionDecision, SdkDeadlinePoll, SdkReplyInput,
    SdkWaitTable, TerminalKind,
};
use someipx_protocol::time::MonoTime;
use someipx_wire::e2e::E2eStatus;
use someipx_wire::protocol::message_type;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

type Deliver = Box<dyn FnOnce(u64, Result<Reply, Error>) + Send>;
type OnTimeout = Box<dyn FnOnce() -> E2eStatus + Send>;

pub(super) struct Method {
    deadline: Instant,
    on_timeout: Option<OnTimeout>,
    deliver: Deliver,
}

pub(super) enum Pending {
    Waiter(Arc<Completion>),
    Method(Method),
}

pub(super) const PENDING_RECORDS_BYTES: usize = 16 * 1024 * 1024;
pub(super) const DIRECT_OP_BIT: u64 = 1 << 63;
const WAITER_RECORD_BYTES: usize = 256;
const METHOD_RECORD_BYTES: usize = 512;

impl Pending {
    pub(super) fn weight(&self) -> usize {
        match self {
            Self::Waiter(_) => WAITER_RECORD_BYTES,
            Self::Method(_) => METHOD_RECORD_BYTES,
        }
    }

    pub(super) fn finish_disconnected(self, id: u64, error: Error) {
        match self {
            Self::Waiter(c) => c.finish(Err(error)),
            Self::Method(call) => (call.deliver)(id, Err(error)),
        }
    }
}

pub(super) enum ResolvedPending {
    Waiter(Arc<Completion>, Result<Reply, Error>),
    Method {
        deliver: Deliver,
        result: Result<Reply, Error>,
        step_e2e: Option<OnTimeout>,
    },
}

impl ResolvedPending {
    pub(super) fn deliver(self, id: u64) {
        match self {
            Self::Waiter(c, result) => c.finish(result),
            Self::Method {
                deliver,
                mut result,
                step_e2e,
            } => {
                if let (Err(error), Some(on_timeout)) = (&mut result, step_e2e)
                    && error.e2e.is_none()
                {
                    error.e2e = Some(on_timeout());
                }
                deliver(id, result);
            }
        }
    }
}

fn classify_reply_input(result: &Result<Reply, Error>) -> SdkReplyInput {
    match result {
        Ok(Reply::Response {
            message_type: mt, ..
        }) => {
            if *mt == message_type::ERROR {
                SdkReplyInput::Success(ReplyKind::Error)
            } else {
                SdkReplyInput::Success(ReplyKind::Response)
            }
        }
        Ok(Reply::Accepted) => SdkReplyInput::AcceptedSend,
        Ok(_) => SdkReplyInput::Success(ReplyKind::Response),
        Err(error) => {
            let kind = match error.code {
                ErrorCode::Timeout => TerminalKind::Timeout,
                ErrorCode::Cancelled => TerminalKind::Cancelled,
                ErrorCode::Disconnected => TerminalKind::Disconnected,
                ErrorCode::Unavailable => TerminalKind::Unavailable,
                ErrorCode::InvalidMessage => TerminalKind::InvalidReply,
                ErrorCode::ResourceExhausted => TerminalKind::ResourceExhausted,
                _ => TerminalKind::TransportFailed,
            };
            SdkReplyInput::Error(kind)
        }
    }
}

/// Dedicated lightweight direct-connection deadline table, decoupled from
/// centralized `Client.inner.submit` so direct submits/replies never contend
/// with centralized IPC operations.
#[derive(Default)]
pub(super) struct DirectDeadlines {
    deadlines: BTreeMap<(Instant, u64), Weak<DirectConnection>>,
    armed: Option<Instant>,
}

enum DirectDeadlinePoll {
    Wait(Option<Instant>),
    Expired(u64, Weak<DirectConnection>),
}

impl DirectDeadlines {
    #[cfg(any(unix, test))]
    pub(super) fn add(&mut self, deadline: Instant, id: u64, conn: Weak<DirectConnection>) -> bool {
        self.deadlines.insert((deadline, id), conn);
        self.armed.is_none_or(|armed| deadline < armed)
    }

    #[cfg(unix)]
    pub(super) fn remove(&mut self, deadline: Instant, id: u64) {
        self.deadlines.remove(&(deadline, id));
    }

    pub(super) fn clear(&mut self) {
        self.deadlines.clear();
        self.armed = None;
    }

    fn poll(&mut self, now: Instant) -> DirectDeadlinePoll {
        self.armed = self.deadlines.keys().next().map(|(d, _)| *d);
        let Some(&(deadline, op_id)) = self.deadlines.keys().next() else {
            return DirectDeadlinePoll::Wait(None);
        };
        if deadline > now {
            return DirectDeadlinePoll::Wait(Some(deadline));
        }
        let conn = self
            .deadlines
            .remove(&(deadline, op_id))
            .unwrap_or_default();
        DirectDeadlinePoll::Expired(op_id, conn)
    }
}

pub(super) struct Submission {
    pub(super) next: u64,
    origin: Instant,
    table: SdkWaitTable,
    pub(super) pending: HashMap<u64, Pending>,
}

impl Submission {
    pub(super) fn new() -> Self {
        Self {
            next: 2,
            origin: Instant::now(),
            table: SdkWaitTable::new(PENDING_RECORDS_BYTES),
            pending: HashMap::new(),
        }
    }

    #[inline]
    fn mono_from_instant(&self, at: Instant) -> MonoTime {
        MonoTime::from_micros(
            at.saturating_duration_since(self.origin)
                .as_micros()
                .min(u64::MAX as u128) as u64,
        )
    }

    #[inline]
    fn instant_from_mono(&self, t: MonoTime) -> Instant {
        self.origin + Duration::from_micros(t.as_micros())
    }

    pub(super) fn can_admit(&self, requested: usize) -> Result<(), (usize, usize, usize)> {
        self.table.can_admit(requested)
    }

    pub(super) fn insert(&mut self, id: u64, pending: Pending) -> bool {
        let weight = pending.weight();
        let wake = match &pending {
            Pending::Waiter(_) => self.table.insert_waiter(id, weight),
            Pending::Method(call) => {
                let dl = self.mono_from_instant(call.deadline);
                self.table
                    .insert_method(id, weight, dl, call.on_timeout.is_some())
            }
        };
        self.pending.insert(id, pending);
        wake
    }

    pub(super) fn remove(&mut self, id: u64) -> Option<Pending> {
        self.table.remove(id);
        self.pending.remove(&id)
    }

    /// Resolve a pending centralized operation through [`SdkWaitTable::complete`]
    /// under the submission lock; caller invokes [`ResolvedPending::deliver`]
    /// outside the lock.
    pub(super) fn complete(
        &mut self,
        id: u64,
        result: Result<Reply, Error>,
        now: Instant,
    ) -> Option<ResolvedPending> {
        let input = classify_reply_input(&result);
        let decision = self
            .table
            .complete(id, input, self.mono_from_instant(now))?;
        let pending = self.pending.remove(&id)?;
        match (decision, pending) {
            (SdkCompletionDecision::Waiter, Pending::Waiter(c)) => {
                Some(ResolvedPending::Waiter(c, result))
            }
            (
                SdkCompletionDecision::Method {
                    terminal,
                    e2e_effect,
                },
                Pending::Method(call),
            ) => {
                let final_result = if terminal == TerminalKind::Timeout && result.is_ok() {
                    Err(Error::new(
                        ErrorCode::Timeout,
                        "application request deadline elapsed; execution may have occurred",
                    ))
                } else {
                    result
                };
                let step_e2e = if e2e_effect == E2eTimeoutEffect::StepNoNewDataOnce {
                    call.on_timeout
                } else {
                    None
                };
                Some(ResolvedPending::Method {
                    deliver: call.deliver,
                    result: final_result,
                    step_e2e,
                })
            }
            _ => None,
        }
    }

    pub(super) fn disconnect(&mut self) -> Vec<(u64, Pending)> {
        let ids = self.table.disconnect();
        let mut drained = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(p) = self.pending.remove(&id) {
                drained.push((id, p));
            }
        }
        drained
    }

    fn next_deadline(&mut self, now: Instant) -> Timer {
        match self.table.poll_deadline(self.mono_from_instant(now)) {
            SdkDeadlinePoll::Wait(end) => Timer::Wait(end.map(|t| self.instant_from_mono(t))),
            SdkDeadlinePoll::DirectExpired { .. } => {
                unreachable!("direct deadlines live in DirectDeadlines")
            }
            SdkDeadlinePoll::CentralizedExpired { op_id, e2e_effect } => {
                let Some(Pending::Method(call)) = self.pending.remove(&op_id) else {
                    unreachable!("only pending methods have centralized deadlines")
                };
                let step_e2e = if e2e_effect == E2eTimeoutEffect::StepNoNewDataOnce {
                    call.on_timeout
                } else {
                    None
                };
                Timer::Expired {
                    id: op_id,
                    resolved: ResolvedPending::Method {
                        deliver: call.deliver,
                        result: Err(Error::new(
                            ErrorCode::Timeout,
                            "application request deadline elapsed; execution may have occurred",
                        )),
                        step_e2e,
                    },
                }
            }
        }
    }
}

enum Timer {
    Wait(Option<Instant>),
    Expired { id: u64, resolved: ResolvedPending },
}

impl Client {
    pub(super) fn submit_method(
        &self,
        command: Command,
        deadline: Instant,
        on_timeout: Option<OnTimeout>,
        deliver: Deliver,
    ) -> Result<u64, Error> {
        self.enqueue(
            command,
            Some(Pending::Method(Method {
                deadline,
                on_timeout,
                deliver,
            })),
        )
    }

    pub(super) fn method_pending(&self, id: u64) -> bool {
        self.inner.submit.lock().table.is_method_pending(id)
    }

    // Direct submit uses its own lightweight deadline lock, decoupled from
    // centralized `Client.inner.submit`. The timer drops that lock before
    // entering a connection to expire a call.
    #[cfg(unix)]
    pub(super) fn add_direct_deadline(
        &self,
        deadline: Instant,
        id: u64,
        conn: Weak<DirectConnection>,
    ) {
        if self.inner.direct_deadlines.lock().add(deadline, id, conn) {
            self.inner.earlier_deadline.notify_one();
        }
    }

    #[cfg(unix)]
    pub(super) fn remove_direct_deadline(&self, deadline: Instant, id: u64) {
        self.inner.direct_deadlines.lock().remove(deadline, id);
    }

    pub(super) async fn run_deadlines(self: Arc<Self>) {
        let mut stop = self.inner.stop.subscribe();
        while !*stop.borrow() {
            let now = Instant::now();
            let direct_poll = self.inner.direct_deadlines.lock().poll(now);
            let central_poll = self.inner.submit.lock().next_deadline(now);
            let mut progressed = false;
            let direct_wait = match direct_poll {
                DirectDeadlinePoll::Expired(id, conn) => {
                    if let Some(conn) = conn.upgrade() {
                        conn.expire_call(id);
                    }
                    progressed = true;
                    None
                }
                DirectDeadlinePoll::Wait(end) => end,
            };
            let central_wait = match central_poll {
                Timer::Expired { id, resolved } => {
                    if let Err(e) = self.submit(Command::Cancel {
                        operation: id,
                        deadline_elapsed: true,
                    }) {
                        static CANCEL_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::protocol();
                        if let Some(suppressed) = CANCEL_RATE.check() {
                            self.inner.warn(
                                "sdk.call",
                                format_args!(
                                    "stage=timeout_cancel operation={id} error={:?}{}",
                                    e.code,
                                    someipx_observability::Suppressed(suppressed)
                                ),
                            );
                        }
                    }
                    resolved.deliver(id);
                    progressed = true;
                    None
                }
                Timer::Wait(end) => end,
            };
            if progressed {
                continue;
            }
            let next_end = match (direct_wait, central_wait) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let wait = async move {
                match next_end {
                    Some(end) => tokio::time::sleep_until(end.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = stop.changed() => break,
                _ = self.inner.earlier_deadline.notified() => {},
                _ = wait => {},
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use someipx_wire::e2e::{ProfileCheckStatus, SmState};
    use std::sync::mpsc;

    #[test]
    fn direct_deadlines_share_the_session_timer_and_do_not_hold_connections() {
        let mut direct = DirectDeadlines::default();
        let now = Instant::now();
        let id = DIRECT_OP_BIT | 1;
        assert!(direct.add(now, id, Weak::new()));
        assert!(
            matches!(direct.poll(now), DirectDeadlinePoll::Expired(n, conn) if n == id && conn.upgrade().is_none())
        );
        assert!(matches!(direct.poll(now), DirectDeadlinePoll::Wait(None)));
        assert!(direct.deadlines.is_empty());
    }

    #[test]
    fn protected_expiry_synchronously_reports_no_new_data_without_second_wait() {
        let mut state = Submission::new();
        let now = Instant::now();
        let (send, results) = mpsc::channel();
        for id in 1..=2u64 {
            let send = send.clone();
            state.insert(
                id,
                Pending::Method(Method {
                    deadline: now,
                    on_timeout: Some(Box::new(|| E2eStatus {
                        profile: ProfileCheckStatus::NoNewData,
                        state: Some(SmState::Invalid),
                    })),
                    deliver: Box::new(move |id, result| {
                        send.send((id, result.unwrap_err())).unwrap()
                    }),
                }),
            );
        }
        let Timer::Expired { id: 1, resolved } = state.next_deadline(now) else {
            panic!()
        };
        resolved.deliver(1);
        // A late reply arriving at/after deadline never turns into Ok.
        state
            .complete(2, Ok(Reply::Accepted), now)
            .unwrap()
            .deliver(2);
        assert_eq!(
            state.table.poll_deadline(MonoTime::ZERO),
            SdkDeadlinePoll::Wait(None)
        );
        assert!(state.pending.is_empty());
        for id in 1..=2 {
            let (actual, error) = results.try_recv().unwrap();
            assert_eq!(actual, id);
            assert_eq!(error.code, ErrorCode::Timeout);
            assert_eq!(
                error.e2e,
                Some(E2eStatus {
                    profile: ProfileCheckStatus::NoNewData,
                    state: Some(SmState::Invalid),
                })
            );
        }
        assert!(results.try_recv().is_err());
    }

    #[test]
    fn daemon_timeout_before_local_deadline_steps_sm_once_and_cancel_does_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut state = Submission::new();
        let now = Instant::now();
        let deadline = now + Duration::from_secs(60);
        let timeout_steps = Arc::new(AtomicUsize::new(0));
        let cancel_steps = Arc::new(AtomicUsize::new(0));
        let (send, results) = mpsc::channel();
        {
            let steps = timeout_steps.clone();
            let send = send.clone();
            state.insert(
                1,
                Pending::Method(Method {
                    deadline,
                    on_timeout: Some(Box::new(move || {
                        steps.fetch_add(1, Ordering::SeqCst);
                        E2eStatus {
                            profile: ProfileCheckStatus::NoNewData,
                            state: Some(SmState::Invalid),
                        }
                    })),
                    deliver: Box::new(move |id, result| {
                        send.send((id, result.unwrap_err())).unwrap()
                    }),
                }),
            );
        }
        {
            let steps = cancel_steps.clone();
            let send = send.clone();
            state.insert(
                2,
                Pending::Method(Method {
                    deadline,
                    on_timeout: Some(Box::new(move || {
                        steps.fetch_add(1, Ordering::SeqCst);
                        E2eStatus {
                            profile: ProfileCheckStatus::NoNewData,
                            state: Some(SmState::Invalid),
                        }
                    })),
                    deliver: Box::new(move |id, result| {
                        send.send((id, result.unwrap_err())).unwrap()
                    }),
                }),
            );
        }
        // Daemon returns Timeout strictly before local deadline fires.
        state
            .complete(
                1,
                Err(Error::new(ErrorCode::Timeout, "daemon timeout")),
                now,
            )
            .unwrap()
            .deliver(1);
        // Cancel must never step the E2E state machine.
        state
            .complete(2, Err(Error::new(ErrorCode::Cancelled, "cancelled")), now)
            .unwrap()
            .deliver(2);
        // Advancing past deadline must not trigger a second timeout step.
        assert!(matches!(state.next_deadline(deadline), Timer::Wait(None)));
        assert_eq!(
            state.table.poll_deadline(MonoTime::ZERO),
            SdkDeadlinePoll::Wait(None)
        );
        assert!(state.pending.is_empty());
        let (id1, err1) = results.try_recv().unwrap();
        assert_eq!(id1, 1);
        assert_eq!(err1.code, ErrorCode::Timeout);
        assert_eq!(
            err1.e2e,
            Some(E2eStatus {
                profile: ProfileCheckStatus::NoNewData,
                state: Some(SmState::Invalid),
            })
        );
        let (id2, err2) = results.try_recv().unwrap();
        assert_eq!(id2, 2);
        assert_eq!(err2.code, ErrorCode::Cancelled);
        assert_eq!(err2.e2e, None);
        assert_eq!(timeout_steps.load(Ordering::SeqCst), 1);
        assert_eq!(cancel_steps.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn pending_records_allow_over_1024_and_enforce_byte_bound() {
        let mut state = Submission::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        let max_methods = PENDING_RECORDS_BYTES / METHOD_RECORD_BYTES;
        assert!(max_methods > 1024);
        for id in 1..=2048u64 {
            assert!(state.can_admit(METHOD_RECORD_BYTES).is_ok());
            state.insert(
                id,
                Pending::Method(Method {
                    deadline,
                    on_timeout: None,
                    deliver: Box::new(|_, _| {}),
                }),
            );
        }
        assert_eq!(state.pending.len(), 2048);
        assert_eq!(state.table.pending_bytes(), 2048 * METHOD_RECORD_BYTES);
        for id in 2049..=(max_methods as u64) {
            assert!(state.can_admit(METHOD_RECORD_BYTES).is_ok());
            state.insert(
                id,
                Pending::Method(Method {
                    deadline,
                    on_timeout: None,
                    deliver: Box::new(|_, _| {}),
                }),
            );
        }
        assert_eq!(
            state.can_admit(METHOD_RECORD_BYTES),
            Err((
                max_methods * METHOD_RECORD_BYTES,
                PENDING_RECORDS_BYTES,
                METHOD_RECORD_BYTES
            ))
        );
        // Removing one method releases exact bytes and admits a replacement.
        assert!(state.remove(1).is_some());
        assert_eq!(
            state.table.pending_bytes(),
            (max_methods - 1) * METHOD_RECORD_BYTES
        );
        assert!(state.can_admit(METHOD_RECORD_BYTES).is_ok());
        // Disconnect clears all entries and returns byte usage to zero.
        let drained = state.disconnect();
        assert_eq!(drained.len(), max_methods - 1);
        assert_eq!(state.table.pending_bytes(), 0);
        assert_eq!(
            state.table.poll_deadline(MonoTime::ZERO),
            SdkDeadlinePoll::Wait(None)
        );
    }
}

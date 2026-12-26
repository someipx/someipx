//! Responses, deadline expiry and disconnect compete for the same pending method.
//! The winner takes it under the submission lock, then delivers outside the lock.
use super::application::direct::DirectConnection;
use super::{Client, Command, Completion, Error, ErrorCode, Reply};
use someipx_wire::e2e::E2eStatus;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Weak},
    time::Instant,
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

    pub(super) fn finish(self, id: u64, result: Result<Reply, Error>) {
        match self {
            Self::Waiter(c) => c.finish(result),
            Self::Method(call) => {
                // A reply arriving at or after the local deadline never turns
                // an expired call into a successful one. On timeout, feed
                // NoNewData directly into the SDK's own E2E state machine.
                let result = if result.is_ok() && Instant::now() >= call.deadline {
                    let mut error = Error::new(
                        ErrorCode::Timeout,
                        "application request deadline elapsed; execution may have occurred",
                    );
                    if let Some(on_timeout) = call.on_timeout {
                        error.e2e = Some(on_timeout());
                    }
                    Err(error)
                } else {
                    match result {
                        // A daemon-side Timeout can race ahead of the local deadline timer;
                        // step the client E2E state machine uniformly on any Timeout error.
                        Err(mut error) if error.code == ErrorCode::Timeout => {
                            if error.e2e.is_none()
                                && let Some(on_timeout) = call.on_timeout
                            {
                                error.e2e = Some(on_timeout());
                            }
                            Err(error)
                        }
                        other => other,
                    }
                };
                (call.deliver)(id, result);
            }
        }
    }
}

impl Method {
    fn into_timeout(self) -> (Deliver, Error) {
        let mut error = Error::new(
            ErrorCode::Timeout,
            "application request deadline elapsed; execution may have occurred",
        );
        if let Some(on_timeout) = self.on_timeout {
            error.e2e = Some(on_timeout());
        }
        (self.deliver, error)
    }
}

pub(super) struct Submission {
    pub(super) next: u64,
    pub(super) pending: HashMap<u64, Pending>,
    pub(super) pending_bytes: usize,
    deadlines: BTreeMap<(Instant, u64), Option<Weak<DirectConnection>>>,
    // An early wake after a completed call is harmless. Keeping the timer
    // armed avoids waking the I/O thread for each new, later deadline.
    armed: Option<Instant>,
}

impl Submission {
    pub(super) fn new() -> Self {
        Self {
            next: 2,
            pending: HashMap::new(),
            pending_bytes: 0,
            deadlines: BTreeMap::new(),
            armed: None,
        }
    }

    pub(super) fn can_admit(&self, requested: usize) -> Result<(), (usize, usize, usize)> {
        if self
            .pending_bytes
            .checked_add(requested)
            .is_some_and(|total| total <= PENDING_RECORDS_BYTES)
        {
            Ok(())
        } else {
            Err((self.pending_bytes, PENDING_RECORDS_BYTES, requested))
        }
    }

    pub(super) fn insert(&mut self, id: u64, pending: Pending) -> bool {
        let mut wake = false;
        let weight = pending.weight();
        if let Pending::Method(call) = &pending {
            self.deadlines.insert((call.deadline, id), None);
            wake = self.armed.is_none_or(|armed| call.deadline < armed);
        }
        if let Some(previous) = self.pending.insert(id, pending) {
            self.pending_bytes = self.pending_bytes.saturating_sub(previous.weight());
            if let Pending::Method(old) = previous {
                self.deadlines.remove(&(old.deadline, id));
            }
        }
        self.pending_bytes = self.pending_bytes.saturating_add(weight);
        wake
    }

    pub(super) fn remove(&mut self, id: u64) -> Option<Pending> {
        let pending = self.pending.remove(&id)?;
        self.pending_bytes = self.pending_bytes.saturating_sub(pending.weight());
        if let Pending::Method(call) = &pending {
            self.deadlines.remove(&(call.deadline, id));
        }
        Some(pending)
    }

    pub(super) fn disconnect(&mut self) -> HashMap<u64, Pending> {
        self.deadlines.clear();
        self.pending_bytes = 0;
        std::mem::take(&mut self.pending)
    }

    fn next_deadline(&mut self, now: Instant) -> Timer {
        self.armed = self.deadlines.keys().next().map(|entry| entry.0);
        let Some(&(deadline, id)) = self.deadlines.keys().next() else {
            return Timer::Wait(None);
        };
        if deadline > now {
            return Timer::Wait(Some(deadline));
        }
        if id & DIRECT_OP_BIT != 0 {
            let conn = self
                .deadlines
                .remove(&(deadline, id))
                .flatten()
                .expect("direct deadline has connection");
            return Timer::Direct(id, conn);
        }
        let Some(Pending::Method(call)) = self.remove(id) else {
            unreachable!("only pending methods have deadlines")
        };
        Timer::Expired { id, finish: call }
    }
}

enum Timer {
    Direct(u64, Weak<DirectConnection>),
    Wait(Option<Instant>),
    Expired { id: u64, finish: Method },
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
        matches!(
            self.inner.submit.lock().pending.get(&id),
            Some(Pending::Method(_))
        )
    }

    // Direct submit may enter the session timer lock. The timer must drop
    // that lock before entering a connection to expire a call.
    #[cfg(unix)]
    pub(super) fn add_direct_deadline(
        &self,
        deadline: Instant,
        id: u64,
        conn: Weak<DirectConnection>,
    ) {
        let mut state = self.inner.submit.lock();
        state.deadlines.insert((deadline, id), Some(conn));
        if state.armed.is_none_or(|end| deadline < end) {
            self.inner.earlier_deadline.notify_one();
        }
    }
    #[cfg(unix)]
    pub(super) fn remove_direct_deadline(&self, deadline: Instant, id: u64) {
        self.inner.submit.lock().deadlines.remove(&(deadline, id));
    }
    pub(super) async fn run_deadlines(self: Arc<Self>) {
        let mut stop = self.inner.stop.subscribe();
        while !*stop.borrow() {
            let next = self.inner.submit.lock().next_deadline(Instant::now());
            match next {
                Timer::Direct(id, conn) => {
                    if let Some(conn) = conn.upgrade() {
                        conn.expire_call(id)
                    }
                }
                Timer::Expired { id, finish } => {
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
                    let (deliver, error) = finish.into_timeout();
                    deliver(id, Err(error));
                }
                Timer::Wait(end) => {
                    let wait = async move {
                        match end {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use someipx_wire::e2e::{ProfileCheckStatus, SmState};
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn direct_deadlines_share_the_session_timer_and_do_not_hold_connections() {
        let mut state = Submission::new();
        let now = Instant::now();
        let id = DIRECT_OP_BIT | 1;
        state.deadlines.insert((now, id), Some(Weak::new()));
        assert!(
            matches!(state.next_deadline(now), Timer::Direct(n, conn) if n == id && conn.upgrade().is_none())
        );
        assert!(state.deadlines.is_empty());
    }
    #[test]
    fn protected_expiry_synchronously_reports_no_new_data_without_second_wait() {
        let now = Instant::now();
        let (send, results) = mpsc::channel();
        let mut state = Submission::new();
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
        let Timer::Expired { id: 1, finish } = state.next_deadline(now) else {
            panic!()
        };
        let (deliver, error) = finish.into_timeout();
        deliver(1, Err(error));
        // A late reply arriving at/after deadline never turns into Ok.
        state.remove(2).unwrap().finish(2, Ok(Reply::Accepted));
        assert!(state.deadlines.is_empty());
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
        let deadline = Instant::now() + Duration::from_secs(60);
        let timeout_steps = Arc::new(AtomicUsize::new(0));
        let cancel_steps = Arc::new(AtomicUsize::new(0));
        let (send, results) = mpsc::channel();
        let mut state = Submission::new();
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
            .remove(1)
            .unwrap()
            .finish(1, Err(Error::new(ErrorCode::Timeout, "daemon timeout")));
        // Cancel must never step the E2E state machine.
        state
            .remove(2)
            .unwrap()
            .finish(2, Err(Error::new(ErrorCode::Cancelled, "cancelled")));
        // Advancing past deadline must not trigger a second timeout step.
        assert!(matches!(state.next_deadline(deadline), Timer::Wait(None)));
        assert!(state.deadlines.is_empty());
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
        assert_eq!(state.pending_bytes, 2048 * METHOD_RECORD_BYTES);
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
        assert_eq!(state.pending_bytes, (max_methods - 1) * METHOD_RECORD_BYTES);
        assert!(state.can_admit(METHOD_RECORD_BYTES).is_ok());
        // Disconnect clears all entries and returns byte usage to zero.
        let drained = state.disconnect();
        assert_eq!(drained.len(), max_methods - 1);
        assert_eq!(state.pending_bytes, 0);
        assert!(state.deadlines.is_empty());
    }
}

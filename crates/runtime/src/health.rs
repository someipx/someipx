//! Critical-task health, separate from service discovery and transport readiness.
//!
//! Periodic reactor heartbeats update cache-line-isolated per-worker atomics
//! without locking the task table; only lifecycle state transitions acquire the
//! internal task-table mutex.

use crate::limits::{HEALTH_STALE_AFTER, MAX_REACTORS};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const NO_ATOMIC_HEARTBEAT: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Starting,
    Running,
    Failed,
    Stopped,
}

struct Task {
    state: TaskState,
    heartbeat: Instant,
    /// Only reactor tasks have periodic heartbeats; idle actors may await IO.
    timed: bool,
}

#[repr(align(128))]
struct HeartbeatSlot(AtomicU64);

impl Default for HeartbeatSlot {
    fn default() -> Self {
        Self(AtomicU64::new(NO_ATOMIC_HEARTBEAT))
    }
}

pub struct CoreHealth {
    origin: Instant,
    reactor_heartbeats_ms: [HeartbeatSlot; MAX_REACTORS],
    tasks: Mutex<BTreeMap<(usize, &'static str), Task>>,
}

impl Default for CoreHealth {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            reactor_heartbeats_ms: std::array::from_fn(|_| HeartbeatSlot::default()),
            tasks: Mutex::new(BTreeMap::new()),
        }
    }
}

impl CoreHealth {
    #[inline]
    fn now_ms(&self) -> u64 {
        self.origin
            .elapsed()
            .as_millis()
            .min((NO_ATOMIC_HEARTBEAT - 1) as u128) as u64
    }

    pub fn expect(&self, worker: usize, component: &'static str, timed: bool) {
        assert!(worker <= MAX_REACTORS, "invalid health worker index");
        let now = Instant::now();
        if timed && component == "reactor" && worker < MAX_REACTORS {
            self.reactor_heartbeats_ms[worker]
                .0
                .store(NO_ATOMIC_HEARTBEAT, Ordering::Release);
        }
        self.tasks.lock().insert(
            (worker, component),
            Task {
                state: TaskState::Starting,
                heartbeat: now,
                timed,
            },
        );
    }

    pub fn update(&self, worker: usize, component: &'static str, state: TaskState) {
        let mut tasks = self.tasks.lock();
        if let Some(task) = tasks.get_mut(&(worker, component)) {
            // A failed task cannot be made healthy merely by a later heartbeat.
            if task.state != TaskState::Failed || state == TaskState::Stopped {
                task.state = state;
                task.heartbeat = Instant::now();
                if task.timed && component == "reactor" && worker < MAX_REACTORS {
                    let stamp = if state == TaskState::Running {
                        self.now_ms()
                    } else {
                        NO_ATOMIC_HEARTBEAT
                    };
                    self.reactor_heartbeats_ms[worker]
                        .0
                        .store(stamp, Ordering::Release);
                }
            }
        }
    }

    /// Lock-free 10 ms heartbeat update for reactor worker `worker`.
    #[inline]
    pub fn reactor_heartbeat(&self, worker: usize) {
        if worker < MAX_REACTORS {
            self.reactor_heartbeats_ms[worker]
                .0
                .store(self.now_ms(), Ordering::Release);
        }
    }

    fn effective_heartbeat_age(&self, worker: usize, component: &str, task: &Task) -> Duration {
        let task_age = task.heartbeat.elapsed();
        if task.timed
            && task.state == TaskState::Running
            && component == "reactor"
            && worker < MAX_REACTORS
        {
            let atomic_ms = self.reactor_heartbeats_ms[worker].0.load(Ordering::Acquire);
            if atomic_ms != NO_ATOMIC_HEARTBEAT {
                let atomic_age = Duration::from_millis(self.now_ms().saturating_sub(atomic_ms));
                return task_age.min(atomic_age);
            }
        }
        task_age
    }

    pub fn ready(&self) -> bool {
        let tasks = self.tasks.lock();
        tasks.iter().all(|(&(worker, component), task)| {
            task.state == TaskState::Running
                && (!task.timed
                    || self.effective_heartbeat_age(worker, component, task) < HEALTH_STALE_AFTER)
        })
    }

    pub fn snapshot(&self) -> serde_json::Value {
        let tasks = self.tasks.lock();
        let rows: Vec<_> = tasks
            .iter()
            .map(|(&(worker, component), task)| {
                let age = self.effective_heartbeat_age(worker, component, task);
                serde_json::json!({
                    "worker": worker,
                    "component": component,
                    "state": task.state,
                    "heartbeat_age_ms": age.as_millis(),
                    "stale": task.timed && age >= HEALTH_STALE_AFTER,
                })
            })
            .collect();
        serde_json::json!({
            "tasks": rows,
            "stale_after_ms": HEALTH_STALE_AFTER.as_millis(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_requires_all_tasks_and_fresh_reactors() {
        let health = CoreHealth::default();
        health.expect(0, "reactor", true);
        health.expect(0, "discovery", false);
        assert!(!health.ready());
        health.update(0, "reactor", TaskState::Running);
        health.update(0, "discovery", TaskState::Running);
        assert!(health.ready());
        health
            .tasks
            .lock()
            .get_mut(&(0, "reactor"))
            .unwrap()
            .heartbeat = Instant::now() - HEALTH_STALE_AFTER;
        health.reactor_heartbeats_ms[0]
            .0
            .store(NO_ATOMIC_HEARTBEAT, Ordering::Release);
        assert!(!health.ready());
        assert_eq!(health.snapshot()["tasks"][1]["stale"], true);
        health.reactor_heartbeat(0);
        assert!(health.ready());
        health.update(0, "discovery", TaskState::Failed);
        health.update(0, "discovery", TaskState::Running);
        assert!(!health.ready());
    }
}

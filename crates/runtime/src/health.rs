//! Critical-task health, separate from service discovery and transport readiness.
use crate::limits::{HEALTH_STALE_AFTER, MAX_REACTORS};
use serde::Serialize;
use std::{collections::BTreeMap, time::Instant};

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
#[derive(Default)]
pub struct CoreHealth {
    tasks: BTreeMap<(usize, &'static str), Task>,
}
impl CoreHealth {
    pub fn expect(&mut self, worker: usize, component: &'static str, timed: bool) {
        assert!(worker <= MAX_REACTORS, "invalid health worker index");
        self.tasks.insert(
            (worker, component),
            Task {
                state: TaskState::Starting,
                heartbeat: Instant::now(),
                timed,
            },
        );
    }
    pub fn update(&mut self, worker: usize, component: &'static str, state: TaskState) {
        if let Some(task) = self.tasks.get_mut(&(worker, component)) {
            // A failed task cannot be made healthy merely by a later heartbeat.
            if task.state != TaskState::Failed || state == TaskState::Stopped {
                task.state = state;
                task.heartbeat = Instant::now();
            }
        }
    }
    pub fn ready(&self) -> bool {
        self.tasks.values().all(|task| {
            task.state == TaskState::Running
                && (!task.timed || task.heartbeat.elapsed() < HEALTH_STALE_AFTER)
        })
    }
    pub fn snapshot(&self) -> serde_json::Value {
        let tasks: Vec<_> = self
            .tasks
            .iter()
            .map(|((worker, component), task)| {
                serde_json::json!({"worker":worker,"component":component,"state":task.state,
                "heartbeat_age_ms":task.heartbeat.elapsed().as_millis(),
                "stale":task.timed && task.heartbeat.elapsed() >= HEALTH_STALE_AFTER})
            })
            .collect();
        serde_json::json!({"tasks":tasks,"stale_after_ms":HEALTH_STALE_AFTER.as_millis()})
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readiness_requires_all_tasks_and_fresh_reactors() {
        let mut health = CoreHealth::default();
        health.expect(0, "reactor", true);
        health.expect(0, "discovery", false);
        assert!(!health.ready());
        health.update(0, "reactor", TaskState::Running);
        health.update(0, "discovery", TaskState::Running);
        assert!(health.ready());
        health.tasks.get_mut(&(0, "reactor")).unwrap().heartbeat =
            Instant::now() - HEALTH_STALE_AFTER;
        assert!(!health.ready());
        assert_eq!(health.snapshot()["tasks"][1]["stale"], true);
        health.update(0, "reactor", TaskState::Running);
        assert!(health.ready());
        health.update(0, "discovery", TaskState::Failed);
        health.update(0, "discovery", TaskState::Running);
        assert!(!health.ready());
    }
}

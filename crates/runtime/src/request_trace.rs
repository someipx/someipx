//! A bounded, one-observer capture keyed by daemon-issued request IDs.
use serde_json::{Value, json};
use someipx_ipc::{Error, ErrorCode, ReplyTiming, monotonic_ns};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const LIMIT: usize = 4096;
const STAGES: [&str; 8] = [
    "receive_to_ipc",
    "ipc_to_sdk",
    "sdk_to_callback",
    "callback_to_submit",
    "submit_to_write",
    "write_to_daemon",
    "daemon_to_writer",
    "network_write",
];
#[derive(Clone, Default)]
pub struct RequestTrace(Arc<Shared>);
#[derive(Default)]
struct Shared {
    enabled: AtomicBool,
    capture: Mutex<Option<Capture>>,
}
struct Capture {
    service: u16,
    method: u16,
    start: u64,
    end: u64,
    rows: HashMap<u64, [u64; 9]>,
    local_rows: HashMap<u64, [u64; 9]>,
    local_dropped: u64,
    dropped: u64,
}
/// The diagnostic connection owns the window; cancelling its task disarms the capture.
pub struct TraceWindow(Option<RequestTrace>);
impl TraceWindow {
    pub fn finish(mut self) -> Value {
        self.0.take().unwrap().take_capture().summary()
    }
}
impl Drop for TraceWindow {
    fn drop(&mut self) {
        if let Some(trace) = self.0.take() {
            trace.take_capture();
        }
    }
}
impl RequestTrace {
    pub fn received(&self) -> Option<u64> {
        self.0.enabled.load(Ordering::Acquire).then(monotonic_ns)
    }
    pub fn start(&self, service: u16, method: u16, seconds: u16) -> Result<TraceWindow, Error> {
        if !someipx_config::valid_service_id(service)
            || !someipx_config::valid_method_id(method)
            || !(1..=60).contains(&seconds)
        {
            return Err(Error::new(
                ErrorCode::InvalidConfig,
                "expected service, method and 1..60 seconds",
            ));
        }
        let mut slot = self.0.capture.lock().unwrap();
        if slot.is_some() {
            return Err(Error::new(
                ErrorCode::Conflict,
                "request trace already running",
            ));
        }
        let start = monotonic_ns();
        *slot = Some(Capture {
            service,
            method,
            start,
            end: start + u64::from(seconds) * 1_000_000_000,
            rows: HashMap::new(),
            local_rows: HashMap::new(),
            local_dropped: 0,
            dropped: 0,
        });
        self.0.enabled.store(true, Ordering::Release);
        Ok(TraceWindow(Some(self.clone())))
    }
    pub(crate) fn begin(
        &self,
        service: u16,
        method: u16,
        id: u64,
        received: Option<u64>,
    ) -> Option<u64> {
        self.begin_for(service, method, id, received, false)
    }
    fn begin_for(
        &self,
        service: u16,
        method: u16,
        id: u64,
        received: Option<u64>,
        local: bool,
    ) -> Option<u64> {
        let t = received?;
        let mut slot = self.0.capture.lock().unwrap();
        let c = slot.as_mut()?;
        if c.service != service || c.method != method {
            return None;
        }
        if t < c.start || t >= c.end {
            return None;
        }
        let (rows, dropped) = if local {
            (&mut c.local_rows, &mut c.local_dropped)
        } else {
            (&mut c.rows, &mut c.dropped)
        };
        if rows.len() >= LIMIT {
            *dropped += 1;
            return None;
        }
        let mut row = [0; 9];
        row[0] = t;
        rows.insert(id, row);
        Some(id)
    }
    pub(crate) fn begin_local(
        &self,
        service: u16,
        method: u16,
        id: u64,
        received: Option<u64>,
    ) -> Option<u64> {
        self.begin_for(service, method, id, received, true)
    }

    pub(crate) fn local_result_enqueued(&self, id: u64) {
        if !self.0.enabled.load(Ordering::Acquire) {
            return;
        }
        if let Some(c) = self.0.capture.lock().unwrap().as_mut()
            && let Some(row) = c.local_rows.get_mut(&id)
        {
            let t = monotonic_ns();
            if t <= c.end && row[6] != 0 {
                row[7] = t;
                row[8] = t;
            }
        }
    }

    fn update(&self, id: u64, f: impl FnOnce(&mut [u64; 9], u64)) {
        let mut slot = self.0.capture.lock().unwrap();
        if let Some(c) = slot.as_mut()
            && let Some(row) = c.rows.get_mut(&id).or_else(|| c.local_rows.get_mut(&id))
        {
            let t = monotonic_ns();
            if t <= c.end {
                f(row, t)
            }
        }
    }
    pub fn ipc_dispatch(&self, id: u64) {
        self.update(id, |r, t| r[1] = t);
    }
    pub fn sdk_reply(&self, id: u64, s: ReplyTiming) {
        self.update(id, |r, t| {
            r[2..7].copy_from_slice(&[
                s.sdk_received,
                s.callback_started,
                s.reply_submitted,
                s.write_started,
                t,
            ]);
        });
    }
    pub fn writing(&self, id: u64) {
        self.update(id, |r, t| {
            if r[7] == 0 {
                r[7] = t;
            }
        });
    }
    pub fn sent(&self, id: u64) {
        self.update(id, |r, t| r[8] = t);
    }
    fn take_capture(&self) -> Capture {
        let mut slot = self.0.capture.lock().unwrap();
        self.0.enabled.store(false, Ordering::Release);
        slot.take().expect("only the owner ends the window")
    }
}
impl Capture {
    fn summary(self) -> Value {
        let mut network = self.group_summary(&self.rows, self.dropped, false);
        network["local"] = self.group_summary(&self.local_rows, self.local_dropped, true);
        network
    }
    fn group_summary(&self, rows: &HashMap<u64, [u64; 9]>, dropped: u64, local: bool) -> Value {
        let c = self;
        let mut names = STAGES;
        if local {
            names[0] = "daemon_admission_to_ipc";
            names[6] = "daemon_to_caller_queue";
        }
        let mut series: [Vec<u64>; 9] = Default::default();
        let attempted = rows.len();
        let mut complete_rows = Vec::new();
        for (&id, row) in rows {
            if row[0] == 0 || row.windows(2).any(|p| p[1] < p[0]) {
                continue;
            }
            for (i, p) in row.windows(2).enumerate() {
                series[i].push(p[1] - p[0]);
            }
            series[8].push(row[8] - row[0]);
            complete_rows.push((row[8] - row[0], id, row));
        }
        let complete = series[8].len();
        complete_rows.sort_unstable_by_key(|(total, id, _)| (std::cmp::Reverse(*total), *id));
        let slowest: Vec<_> = complete_rows
            .into_iter()
            .take(8)
            .map(|(total, id, row)| {
                let parts: serde_json::Map<_, _> = names
                    .iter()
                    .take(if local { 7 } else { 8 })
                    .zip(row.windows(2))
                    .map(|(s, p)| ((*s).to_string(), json!((p[1] - p[0]) as f64 / 1000.0)))
                    .collect();
                json!({"trace_id":id,"total_us":total as f64/1000.0,"stages_us":parts})
            })
            .collect();
        let mut stages = serde_json::Map::new();
        for (i, (name, values)) in names
            .into_iter()
            .chain(["total"])
            .zip(&mut series)
            .enumerate()
        {
            if local && i == 7 {
                continue;
            }
            values.sort_unstable();
            let quantile = |p: usize| {
                (!values.is_empty())
                    .then(|| values[(values.len() * p).div_ceil(100) - 1] as f64 / 1000.0)
            };
            stages.insert(
                name.into(),
                json!({"p50":quantile(50),"p95":quantile(95),"p99":quantile(99)}),
            );
        }
        json!({"service_id":c.service,"method_id":c.method,"duration_ms":Duration::from_nanos(c.end-c.start).as_millis() as u64,
            "slowest":slowest,"complete":complete,"incomplete":attempted-complete,"dropped":dropped,"stages_us":stages})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_and_network_measurements_stay_separate() {
        let t = RequestTrace::default();
        let window = t.start(1, 1, 1).unwrap();
        t.begin(1, 1, 1, t.received()).unwrap();
        t.begin_local(1, 1, 2, t.received()).unwrap();
        {
            let mut slot = t.0.capture.lock().unwrap();
            let c = slot.as_mut().unwrap();
            c.rows
                .insert(1, [1, 1001, 2001, 3001, 4001, 5001, 6001, 7001, 8001]);
            c.local_rows
                .insert(2, [1, 1001, 2001, 3001, 4001, 5001, 6001, 7001, 7001]);
        }
        let output = window.finish();
        assert_eq!(output["complete"], 1);
        assert_eq!(output["local"]["complete"], 1);
        assert_eq!(output["local"]["stages_us"]["total"]["p50"], 7.0);
        assert!(output["local"]["stages_us"].get("network_write").is_none());
        assert_eq!(output["stages_us"]["network_write"]["p50"], 1.0);
    }

    #[test]
    fn local_capture_cannot_exhaust_network_capacity() {
        let trace = RequestTrace::default();
        let window = trace.start(1, 1, 60).unwrap();
        for id in 1..=LIMIT as u64 {
            assert_eq!(trace.begin_local(1, 1, id, trace.received()), Some(id));
        }
        let extra = LIMIT as u64 + 1;
        assert_eq!(trace.begin_local(1, 1, extra, trace.received()), None);
        assert_eq!(trace.begin(1, 1, extra, trace.received()), Some(extra));
        let result = window.finish();
        assert_eq!(result["dropped"], 0);
        assert_eq!(result["incomplete"], 1);
        assert_eq!(result["local"]["dropped"], 1);
        assert_eq!(result["local"]["incomplete"], LIMIT);
    }

    #[test]
    fn window_filters_caps_and_keeps_incomplete_samples_out_of_percentiles() {
        let t = RequestTrace::default();
        assert_eq!(t.begin(1, 1, 42, t.received()), None);
        assert!(t.start(1, 1, 61).is_err());
        assert!(t.start(0xfffe, 1, 1).is_err());
        let window = t.start(1, 1, 60).unwrap();
        assert_eq!(t.start(2, 1, 1).err().unwrap().code, ErrorCode::Conflict);
        assert_eq!(t.begin(2, 1, 7, t.received()), None);
        assert_eq!(t.begin(1, 2, 7, t.received()), None);
        for id in 1..=LIMIT as u64 {
            assert_eq!(t.begin(1, 1, id, t.received()), Some(id));
        }
        assert_eq!(t.begin(1, 1, 99999, t.received()), None);
        let mut slot = t.0.capture.lock().unwrap();
        let c = slot.as_mut().unwrap();
        // Synthetic monotonic times exercise exact stage boundaries, including a reversed SDK clock.
        c.rows
            .insert(1, [1, 1001, 2001, 3001, 4001, 5001, 6001, 7001, 8001]);
        c.rows
            .insert(2, [1, 1001, 999, 3001, 4001, 5001, 6001, 7001, 8001]);
        c.end = monotonic_ns();
        drop(slot);
        assert_eq!(t.begin(1, 1, 99998, t.received()), None);
        let out = window.finish();
        assert_eq!(out["slowest"][0]["trace_id"], 1);
        assert_eq!(out["complete"], 1);
        assert_eq!(out["incomplete"], LIMIT - 1);
        assert_eq!(out["dropped"], 1);
        assert_eq!(out["stages_us"]["submit_to_write"]["p99"], 1.0);
        assert_eq!(out["stages_us"]["total"]["p50"], 8.0);
        drop(t.start(1, 2, 1).unwrap());
        assert_eq!(t.received(), None);
        let window = t.start(1, 2, 1).unwrap();
        t.sent(1);
        assert_eq!(window.finish()["stages_us"]["total"]["p50"], Value::Null);
    }
}

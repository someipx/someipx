//! Bounded, zero-disk-I/O in-memory protocol flight recorder.
//!
//! Records high-signal lifecycle, service discovery, subscription, domain,
//! direct-channel, TP reassembly, and security transitions with dual timestamps
//! (`wall_unix_ms` + node-shared `mono_ms`). Payloads, keys, and credentials
//! are never recorded (PR-052).

use parking_lot::Mutex;
use std::collections::VecDeque;

/// Fixed ring-buffer capacity retained per daemon instance.
pub const FLIGHT_RECORDER_CAPACITY: usize = 1024;
/// Maximum UTF-8 bytes retained in one event's `detail` string.
pub const MAX_FLIGHT_DETAIL_BYTES: usize = 160;

/// Allowed event category filter values exposed over diagnostic IPC / CLI.
pub const FLIGHT_CATEGORIES: &[&str] = &[
    "domain",
    "sd",
    "subscription",
    "direct",
    "tp",
    "security",
    "session",
];

pub fn valid_category(category: &str) -> bool {
    FLIGHT_CATEGORIES.contains(&category)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlightEvent {
    pub seq: u64,
    pub wall_unix_ms: u64,
    pub mono_ms: u64,
    pub category: &'static str,
    pub event: &'static str,
    pub domain: Option<String>,
    pub service_id: Option<u16>,
    pub instance_id: Option<u16>,
    pub detail: String,
}

impl FlightEvent {
    fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::with_capacity(9);
        obj.insert("seq".into(), serde_json::json!(self.seq));
        obj.insert("wall_unix_ms".into(), serde_json::json!(self.wall_unix_ms));
        obj.insert("mono_ms".into(), serde_json::json!(self.mono_ms));
        obj.insert("category".into(), serde_json::json!(self.category));
        obj.insert("event".into(), serde_json::json!(self.event));
        if let Some(domain) = &self.domain {
            obj.insert("domain".into(), serde_json::json!(domain));
        }
        if let Some(svc) = self.service_id {
            obj.insert(
                "service_id".into(),
                serde_json::json!(format!("0x{svc:04x}")),
            );
        }
        if let Some(inst) = self.instance_id {
            obj.insert(
                "instance_id".into(),
                serde_json::json!(format!("0x{inst:04x}")),
            );
        }
        if !self.detail.is_empty() {
            obj.insert("detail".into(), serde_json::json!(self.detail));
        }
        serde_json::Value::Object(obj)
    }
}

fn sanitize_detail(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_FLIGHT_DETAIL_BYTES));
    for ch in raw.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > MAX_FLIGHT_DETAIL_BYTES {
            break;
        }
        out.push(safe);
    }
    out
}

struct Ring {
    next_seq: u64,
    evicted: u64,
    events: VecDeque<FlightEvent>,
    capacity: usize,
}

impl Ring {
    fn new(capacity: usize) -> Self {
        Self {
            next_seq: 1,
            evicted: 0,
            events: VecDeque::with_capacity(capacity.min(64)),
            capacity,
        }
    }
}

/// Level-3 leaf-lock ring buffer for recent protocol and lifecycle events.
pub struct FlightRecorder {
    inner: Mutex<Ring>,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::with_capacity(FLIGHT_RECORDER_CAPACITY)
    }
}

impl FlightRecorder {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Ring::new(capacity.max(1))),
        }
    }

    pub fn record(
        &self,
        category: &'static str,
        event: &'static str,
        domain: Option<&str>,
        service_id: Option<u16>,
        instance_id: Option<u16>,
        detail: impl AsRef<str>,
    ) {
        let entry = FlightEvent {
            seq: 0,
            wall_unix_ms: someipx_observability::wall_unix_ms(),
            mono_ms: someipx_observability::monotonic_ms(),
            category,
            event,
            domain: domain.filter(|d| !d.is_empty()).map(str::to_owned),
            service_id,
            instance_id,
            detail: sanitize_detail(detail.as_ref()),
        };
        let mut ring = self.inner.lock();
        let seq = ring.next_seq;
        ring.next_seq = ring.next_seq.saturating_add(1);
        if ring.events.len() == ring.capacity {
            ring.events.pop_front();
            ring.evicted = ring.evicted.saturating_add(1);
        }
        ring.events.push_back(FlightEvent { seq, ..entry });
    }

    /// Export the newest `limit` matching events in chronological order.
    pub fn export(
        &self,
        boot: u64,
        domain: Option<&str>,
        category: Option<&str>,
        limit: usize,
    ) -> serde_json::Value {
        let ring = self.inner.lock();
        let cap = limit.clamp(1, ring.capacity);
        let mut matched: Vec<serde_json::Value> = ring
            .events
            .iter()
            .rev()
            .filter(|e| {
                domain.is_none_or(|d| e.domain.as_deref() == Some(d))
                    && category.is_none_or(|c| e.category == c)
            })
            .take(cap)
            .map(FlightEvent::to_json)
            .collect();
        matched.reverse();
        serde_json::json!({
            "boot": boot,
            "capacity": ring.capacity,
            "total_recorded": ring.next_seq.saturating_sub(1),
            "evicted": ring.evicted,
            "returned": matched.len(),
            "events": matched,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flight_recorder_evicts_oldest_preserves_order_and_filters() {
        let rec = FlightRecorder::with_capacity(4);
        for i in 0..6u16 {
            let domain = if i % 2 == 0 { "dom_a" } else { "dom_b" };
            let cat = if i < 3 { "domain" } else { "sd" };
            rec.record(
                cat,
                "transition",
                Some(domain),
                Some(0x1000 + i),
                Some(1),
                format!("step={i}\nline"),
            );
        }
        let all = rec.export(42, None, None, 10);
        assert_eq!(all["boot"], 42);
        assert_eq!(all["capacity"], 4);
        assert_eq!(all["total_recorded"], 6);
        assert_eq!(all["evicted"], 2);
        assert_eq!(all["returned"], 4);
        let seqs: Vec<u64> = all["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(seqs, vec![3, 4, 5, 6]);
        assert_eq!(all["events"][0]["detail"], "step=2 line");

        let filtered = rec.export(42, Some("dom_b"), Some("sd"), 10);
        assert_eq!(filtered["returned"], 2);
        let dom_b_seqs: Vec<u64> = filtered["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(dom_b_seqs, vec![4, 6]);

        let limited = rec.export(42, None, None, 2);
        let limited_seqs: Vec<u64> = limited["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["seq"].as_u64().unwrap())
            .collect();
        assert_eq!(limited_seqs, vec![5, 6]);
    }

    #[test]
    fn flight_recorder_truncates_multibyte_detail_safely() {
        let rec = FlightRecorder::with_capacity(4);
        let long = "汽车通信".repeat(60);
        rec.record("domain", "test", Some("d"), None, None, &long);
        let out = rec.export(1, None, None, 1);
        let detail = out["events"][0]["detail"].as_str().unwrap();
        assert!(detail.len() <= MAX_FLIGHT_DETAIL_BYTES);
        assert!(detail.is_char_boundary(detail.len()));
    }
}

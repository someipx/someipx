//! Independent TP segment reassembly and TCP connection generation isolation
//! verification for [`IndependentOracle`].

use super::{IndependentOracle, OracleViolation};
use crate::scenario::NodeId;
use someipx_protocol::time::MonoTime;
use std::collections::BTreeMap;
use std::net::SocketAddr;

/// Independent TP reassembly key including the real wire peer `SocketAddr`,
/// destination node, and destination socket port (matching `someipx_wire::tp::Reassembler`
/// per-socket endpoint isolation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OracleTpKey {
    pub dest: NodeId,
    pub dest_port: u16,
    pub source: SocketAddr,
    pub service_id: u16,
    pub method_id: u16,
    pub client_id: u16,
    pub interface_version: u8,
    pub base_type: u8,
}

#[derive(Clone, Debug)]
pub(super) struct OracleTpAssembly {
    pub(super) session_id: u16,
    covered: Vec<(usize, usize)>,
    final_end: Option<usize>,
    last_activity_ms: u64,
    bytes: BTreeMap<usize, u8>,
}

impl OracleTpAssembly {
    fn new(session_id: u16, now_ms: u64) -> Self {
        Self {
            session_id,
            covered: Vec::new(),
            final_end: None,
            last_activity_ms: now_ms,
            bytes: BTreeMap::new(),
        }
    }

    fn record_segment(&mut self, offset: usize, data: &[u8], more: bool, now_ms: u64) {
        let end = offset + data.len();
        self.last_activity_ms = now_ms;
        // Last-arrival-wins overlap per PRS_SOMEIP_00752.
        for (i, &b) in data.iter().enumerate() {
            self.bytes.insert(offset + i, b);
        }
        if !more {
            self.final_end = Some(end);
        }
        self.covered.push((offset, end));
        self.covered.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (s, e) in self.covered.drain(..) {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
            } else {
                merged.push((s, e));
            }
        }
        self.covered = merged;
    }

    fn complete_payload(&self) -> Option<Vec<u8>> {
        let total = self.final_end?;
        if self.covered.len() != 1 || self.covered[0] != (0, total) {
            return None;
        }
        let mut out = Vec::with_capacity(total);
        for idx in 0..total {
            out.push(*self.bytes.get(&idx)?);
        }
        Some(out)
    }

    fn is_inconsistent_boundary(&self, offset: usize, len: usize, more: bool) -> bool {
        let end = offset + len;
        let max_end = self.covered.last().map_or(0, |&(_, e)| e);
        self.final_end
            .is_some_and(|last| end > last || (!more && last != end))
            || (!more && max_end > end)
    }
}

fn tp_identity(key: OracleTpKey, session_id: u16) -> String {
    format!(
        "tp:svc=0x{:04x}:src={}:ses={session_id}",
        key.service_id, key.source
    )
}

impl IndependentOracle {
    /// Record original payload sent as TP segments so independent oracle can cross-check
    /// reassembly without clobbering back-to-back distinct deliveries on the same key.
    pub fn register_tp_original(&mut self, key: OracleTpKey, session_id: u16, payload: Vec<u8>) {
        self.tp_expected_originals
            .entry((key, session_id))
            .or_default()
            .push_back(payload);
    }

    pub(super) fn pop_tp_original(&mut self, key: OracleTpKey, session_id: u16) -> Option<Vec<u8>> {
        let q = self.tp_expected_originals.get_mut(&(key, session_id))?;
        let orig = q.pop_front();
        if q.is_empty() {
            self.tp_expected_originals.remove(&(key, session_id));
        }
        orig
    }

    fn expire_stale_tp_assemblies(&mut self, now_ms: u64, timeout_ms: u64) {
        let mut expired_keys = Vec::new();
        self.tp_assemblies.retain(|&k, a| {
            let keep = now_ms.saturating_sub(a.last_activity_ms) < timeout_ms;
            if !keep {
                expired_keys.push((k, a.session_id));
            }
            keep
        });
        for (ek, eses) in expired_keys {
            self.pop_tp_original(ek, eses);
        }
    }

    /// Feed one wire TP segment observation into the independent interval-coverage model,
    /// verifying non-final alignment (`PRS_SOMEIP_00729`), invalid cancellation (`00754`),
    /// and session-supersede (`00742/00750`).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_tp_segment(
        &mut self,
        step: usize,
        now: MonoTime,
        key: OracleTpKey,
        session_id: u16,
        offset: usize,
        data: &[u8],
        more: bool,
        timeout_ms: u64,
        actual_delivered: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        let now_ms = now.as_millis();
        self.expire_stale_tp_assemblies(now_ms, timeout_ms);

        // Non-final segments must be 16-byte aligned; invalid segments cancel the buffer
        // per PRS_SOMEIP_00754 and must never deliver.
        if more && !data.len().is_multiple_of(16) {
            if let Some(prev) = self.tp_assemblies.remove(&key) {
                self.pop_tp_original(key, prev.session_id);
            }
            if actual_delivered.is_some() {
                return Err(OracleViolation {
                    property: "tp_invalid_segment_rejected",
                    step,
                    time: now,
                    identity: tp_identity(key, session_id),
                    expected: "no delivery on unaligned non-final TP segment".to_owned(),
                    actual: "reassembler delivered message".to_owned(),
                });
            }
            return Ok(());
        }

        let superseded_session = self
            .tp_assemblies
            .get(&key)
            .and_then(|e| (e.session_id != session_id).then_some(e.session_id));
        if let Some(old_ses) = superseded_session {
            self.pop_tp_original(key, old_ses);
            self.tp_assemblies
                .insert(key, OracleTpAssembly::new(session_id, now_ms));
        } else if self
            .tp_assemblies
            .get(&key)
            .is_some_and(|e| e.is_inconsistent_boundary(offset, data.len(), more))
        {
            self.tp_assemblies.remove(&key);
            self.pop_tp_original(key, session_id);
            if actual_delivered.is_some() {
                return Err(OracleViolation {
                    property: "tp_invalid_segment_rejected",
                    step,
                    time: now,
                    identity: tp_identity(key, session_id),
                    expected: "no delivery on inconsistent TP final boundary".to_owned(),
                    actual: "reassembler delivered message".to_owned(),
                });
            }
            return Ok(());
        }

        let entry = self
            .tp_assemblies
            .entry(key)
            .or_insert_with(|| OracleTpAssembly::new(session_id, now_ms));
        entry.record_segment(offset, data, more, now_ms);
        let independent_complete = entry.complete_payload();
        self.verify_tp_completion(
            step,
            now,
            key,
            session_id,
            independent_complete,
            actual_delivered,
        )
    }

    fn verify_tp_completion(
        &mut self,
        step: usize,
        now: MonoTime,
        key: OracleTpKey,
        session_id: u16,
        independent_complete: Option<Vec<u8>>,
        actual_delivered: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        match (independent_complete, actual_delivered) {
            (Some(expected_bytes), Some(actual_bytes)) => {
                if expected_bytes.as_slice() != actual_bytes {
                    return Err(OracleViolation {
                        property: "tp_reassembly_exact_bytes",
                        step,
                        time: now,
                        identity: tp_identity(key, session_id),
                        expected: format!(
                            "len={} first8={:02x?}",
                            expected_bytes.len(),
                            &expected_bytes[..expected_bytes.len().min(8)]
                        ),
                        actual: format!(
                            "len={} first8={:02x?}",
                            actual_bytes.len(),
                            &actual_bytes[..actual_bytes.len().min(8)]
                        ),
                    });
                }
                if let Some(orig) = self.pop_tp_original(key, session_id)
                    && orig.as_slice() != actual_bytes
                {
                    return Err(OracleViolation {
                        property: "tp_matches_original_payload",
                        step,
                        time: now,
                        identity: tp_identity(key, session_id),
                        expected: format!(
                            "original len={} first={:?} last={:?}",
                            orig.len(),
                            orig.first(),
                            orig.last()
                        ),
                        actual: format!(
                            "delivered len={} first={:?} last={:?}",
                            actual_bytes.len(),
                            actual_bytes.first(),
                            actual_bytes.last()
                        ),
                    });
                }
                self.tp_assemblies.remove(&key);
                self.verified_tp_deliveries += 1;
                Ok(())
            }
            (None, Some(actual_bytes)) => Err(OracleViolation {
                property: "tp_no_premature_delivery",
                step,
                time: now,
                identity: tp_identity(key, session_id),
                expected: "no delivery while coverage incomplete or final segment unseen"
                    .to_owned(),
                actual: format!("premature delivery len={}", actual_bytes.len()),
            }),
            (Some(expected_bytes), None) => Err(OracleViolation {
                property: "tp_complete_must_deliver",
                step,
                time: now,
                identity: tp_identity(key, session_id),
                expected: format!("delivery of complete payload len={}", expected_bytes.len()),
                actual: "None".to_owned(),
            }),
            (None, None) => Ok(()),
        }
    }

    /// Record closed TCP connection generation and check that no decoded frame leaks from it.
    pub fn mark_tcp_generation_closed(&mut self, conn_gen: u64) {
        self.tcp_closed_through = self.tcp_closed_through.max(conn_gen);
        self.written_ff
            .retain(|_, generation| *generation != Some(conn_gen));
    }

    pub fn check_tcp_frame_generation(
        &self,
        step: usize,
        now: MonoTime,
        conn_gen: u64,
    ) -> Result<(), OracleViolation> {
        if conn_gen <= self.tcp_closed_through {
            return Err(OracleViolation {
                property: "tcp_closed_generation_isolated",
                step,
                time: now,
                identity: format!("tcp:gen={conn_gen}"),
                expected: "no frame delivered from closed TCP connection generation".to_owned(),
                actual: format!("frame delivered on closed gen={conn_gen}"),
            });
        }
        Ok(())
    }
}

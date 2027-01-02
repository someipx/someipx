//! Causal single-terminal method call history and FF delivery verification for
//! [`IndependentOracle`].

use super::{IndependentOracle, OracleViolation};
use someipx_protocol::time::{FineMonoTime, MonoTime};

/// Terminal outcome recorded by the oracle for one method call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleCallOutcome {
    ResponseOk,
    ResponseError(u8),
    FfSent,
    Timeout,
    Cancelled,
    Disconnected,
    Revoked,
    Rejected,
}

#[derive(Clone, Debug)]
pub(super) struct OracleCallRecord {
    pub(super) op_label: u32,
    pub(super) fire_and_forget: bool,
    pub(super) deadline: MonoTime,
    pub(super) written_at: Option<FineMonoTime>,
    pub(super) expected_rc: Option<u8>,
    pub(super) expected_payload: Option<Vec<u8>>,
    pub(super) terminal: Option<(MonoTime, OracleCallOutcome)>,
}

impl IndependentOracle {
    /// An open reliable stream and a single unlost datagram have an
    /// end-to-end delivery obligation. TP loss or supersession is legal.
    pub(crate) fn expect_written_ff(
        &mut self,
        op: u32,
        generation: Option<u64>,
        datagram_budget: usize,
    ) {
        if generation.is_some()
            || self.calls[&op]
                .expected_payload
                .as_ref()
                .is_some_and(|payload| payload.len() + 16 <= datagram_budget)
        {
            self.written_ff.insert(op, generation);
        }
    }

    pub(crate) fn expect_ff(&mut self, op: u32) {
        self.due_ff.insert(op);
    }

    pub(crate) fn receive_ff(
        &mut self,
        step: usize,
        now: MonoTime,
        op: u32,
        bytes: &[u8],
    ) -> Result<(), OracleViolation> {
        self.written_ff.remove(&op);
        if !self.due_ff.remove(&op)
            || !self.received_ff.insert(op)
            || !self.calls.get(&op).is_some_and(|call| {
                call.fire_and_forget && call.expected_payload.as_deref() == Some(bytes)
            })
        {
            return Err(OracleViolation {
                property: "ff_exact_delivery",
                step,
                time: now,
                identity: format!("ff:{op}"),
                expected: "one copy of the submitted FF payload".into(),
                actual: format!("unexpected FF len={}", bytes.len()),
            });
        }
        Ok(())
    }

    /// Register a newly admitted method call in the causal oracle.
    #[allow(clippy::too_many_arguments)]
    pub fn record_call_admitted(
        &mut self,
        step: usize,
        now: MonoTime,
        op_label: u32,
        fire_and_forget: bool,
        deadline: MonoTime,
        expected_rc: Option<u8>,
        expected_payload: Option<Vec<u8>>,
    ) -> Result<(), OracleViolation> {
        if self.calls.contains_key(&op_label) {
            return Err(OracleViolation {
                property: "call_unique_operation_id",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "fresh op_label".to_owned(),
                actual: "duplicate op_label".to_owned(),
            });
        }
        self.calls.insert(
            op_label,
            OracleCallRecord {
                op_label,
                fire_and_forget,
                deadline,
                written_at: None,
                expected_rc,
                expected_payload,
                terminal: None,
            },
        );
        Ok(())
    }

    pub fn record_call_written(&mut self, op_label: u32, written_at: FineMonoTime) {
        if let Some(rec) = self.calls.get_mut(&op_label) {
            rec.written_at = Some(written_at);
        }
    }

    pub fn call_outcome(&self, op_label: u32) -> Option<OracleCallOutcome> {
        self.calls
            .get(&op_label)
            .and_then(|r| r.terminal.map(|(_, o)| o))
    }

    /// Check and record a single-terminal call completion, enforcing:
    /// - Unique termination (no duplicate terminal event)
    /// - FF never produces a business response
    /// - FF `FfSent` requires `written_at.is_some()` (last byte actually written!)
    /// - Response/Error requires `written_at.is_some()` and `received_at >= written_at` (ns)
    /// - Positive/Error reply requires `now < deadline` (`now >= deadline` forbids late reply)
    /// - Exact `expected_rc` and payload byte matching
    #[allow(clippy::too_many_arguments)]
    pub fn check_call_terminal(
        &mut self,
        step: usize,
        now: MonoTime,
        op_label: u32,
        outcome: OracleCallOutcome,
        received_at: Option<FineMonoTime>,
        reply_payload: Option<&[u8]>,
    ) -> Result<(), OracleViolation> {
        let Some(rec) = self.calls.get_mut(&op_label) else {
            return Err(OracleViolation {
                property: "call_known_operation",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "registered call".to_owned(),
                actual: format!("unknown call completed with {outcome:?}"),
            });
        };
        if let Some((prev_t, prev_out)) = rec.terminal {
            return Err(OracleViolation {
                property: "call_single_terminal",
                step,
                time: now,
                identity: format!("call:op={}", rec.op_label),
                expected: format!("single terminal (already {prev_out:?} at {prev_t})"),
                actual: format!("duplicate terminal {outcome:?} at {now}"),
            });
        }
        if rec.fire_and_forget
            && matches!(
                outcome,
                OracleCallOutcome::ResponseOk | OracleCallOutcome::ResponseError(_)
            )
        {
            return Err(OracleViolation {
                property: "ff_no_business_response",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "FF must never yield business Response/Error".to_owned(),
                actual: format!("{outcome:?}"),
            });
        }
        if outcome == OracleCallOutcome::FfSent && rec.written_at.is_none() {
            return Err(OracleViolation {
                property: "ff_send_before_completion",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: "written_at recorded after final byte written".to_owned(),
                actual: "FfSent committed before wire write finished".to_owned(),
            });
        }
        if matches!(
            outcome,
            OracleCallOutcome::ResponseOk | OracleCallOutcome::ResponseError(_)
        ) {
            validate_response_terminal(
                step,
                now,
                op_label,
                rec,
                outcome,
                received_at,
                reply_payload,
            )?;
        }
        rec.terminal = Some((now, outcome));
        self.verified_call_terminals += 1;
        Ok(())
    }

    /// Verify all admitted calls reached a terminal state by quiescence (no missing termination).
    pub fn check_all_calls_terminated(
        &self,
        step: usize,
        now: MonoTime,
    ) -> Result<(), OracleViolation> {
        for rec in self.calls.values() {
            if rec.terminal.is_none() {
                return Err(OracleViolation {
                    property: "call_no_missing_termination",
                    step,
                    time: now,
                    identity: format!("call:op={}", rec.op_label),
                    expected: "exactly one terminal outcome before quiescence".to_owned(),
                    actual: "call still pending without terminal outcome".to_owned(),
                });
            }
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_response_terminal(
    step: usize,
    now: MonoTime,
    op_label: u32,
    rec: &OracleCallRecord,
    outcome: OracleCallOutcome,
    received_at: Option<FineMonoTime>,
    reply_payload: Option<&[u8]>,
) -> Result<(), OracleViolation> {
    if now >= rec.deadline {
        return Err(OracleViolation {
            property: "call_deadline_boundary",
            step,
            time: now,
            identity: format!("call:op={op_label}"),
            expected: format!("commit strictly before deadline {}", rec.deadline),
            actual: format!("late business reply {outcome:?} at {now}"),
        });
    }
    if let Some(rx_ns) = received_at {
        match rec.written_at {
            None => {
                return Err(OracleViolation {
                    property: "call_send_before_receive",
                    step,
                    time: now,
                    identity: format!("call:op={op_label}"),
                    expected: "written_at recorded before reply delivery".to_owned(),
                    actual: format!("reply received at {rx_ns} before send completed"),
                });
            }
            Some(wr_ns) if rx_ns < wr_ns => {
                return Err(OracleViolation {
                    property: "call_send_before_receive",
                    step,
                    time: now,
                    identity: format!("call:op={op_label}"),
                    expected: format!("received_at >= written_at ({wr_ns})"),
                    actual: format!("early reply received_at={rx_ns} < written_at={wr_ns}"),
                });
            }
            Some(_) => {}
        }
    }
    if let Some(exp_rc) = rec.expected_rc {
        let actual_rc = match outcome {
            OracleCallOutcome::ResponseOk => 0,
            OracleCallOutcome::ResponseError(rc) => rc,
            _ => unreachable!(),
        };
        if actual_rc != exp_rc {
            return Err(OracleViolation {
                property: "call_return_code_exact_match",
                step,
                time: now,
                identity: format!("call:op={op_label}"),
                expected: format!("return_code={exp_rc}"),
                actual: format!("return_code={actual_rc} ({outcome:?})"),
            });
        }
    }
    if outcome == OracleCallOutcome::ResponseOk
        && let (Some(expected), Some(actual)) = (rec.expected_payload.as_deref(), reply_payload)
        && expected != actual
    {
        return Err(OracleViolation {
            property: "call_payload_exact_match",
            step,
            time: now,
            identity: format!("call:op={op_label}"),
            expected: format!("payload len={}", expected.len()),
            actual: format!("payload mismatch len={}", actual.len()),
        });
    }
    Ok(())
}

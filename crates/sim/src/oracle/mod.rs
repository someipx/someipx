//! Independent read-only specification oracle for Stage 5 integrated simulation.
//!
//! Derives allowed outcomes strictly from raw inputs, static eventgroup/service
//! contracts, virtual logical/fine time, wire packets, and observed external
//! facts — never querying production internal decision helpers or duplicating
//! production state machines.
//!
//! Verifies four orthogonal contract families:
//! 1. Set-algebra subscription demand & exact notification recipient sets
//!    (including independent effective-config admission, unadmitted consumer
//!    exclusion, observed-reboot stale isolation, and cross-domain isolation).
//! 2. Causal single-terminal method call history (`FineMonoTime`
//!    `received_at >= written_at`, strict `now < deadline` commit boundary,
//!    exact OK/ERROR return code and payload byte matching, no double/missing
//!    termination, no committed-result rollback, FF silence).
//! 3. Independent TP coverage intervals keyed by real `SocketAddr` peer
//!    endpoint & exact original payload byte matching (plus TCP byte-stream
//!    frame integrity and cross-generation isolation).
//! 4. Independent Field cached true-value verification and paired resource
//!    acquire/release accounting plus complete post-quiescence baseline checks.

mod calls;
mod subscriptions;
mod transport;

pub use self::calls::OracleCallOutcome;
pub use self::subscriptions::effective_groups_for_mode;
pub use self::transport::OracleTpKey;

use self::calls::OracleCallRecord;
use self::subscriptions::{OracleSubscription, PendingSample};
use self::transport::OracleTpAssembly;
use crate::scenario::{EventKind, NodeId};
use someipx_protocol::id::{SdSubscriptionAttempt, SdSubscriptionGeneration};
use someipx_protocol::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Structured invariant violation reported by [`IndependentOracle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleViolation {
    pub property: &'static str,
    pub step: usize,
    pub time: MonoTime,
    pub identity: String,
    pub expected: String,
    pub actual: String,
}

impl std::fmt::Display for OracleViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] step={} t={} id={} expected=({}) actual=({})",
            self.property, self.step, self.time, self.identity, self.expected, self.actual
        )
    }
}

/// Stable root-cause fingerprint used by failure shrinking to guarantee the
/// shrunk scenario reproduces the exact same defect class and subject rather
/// than collapsing into a decode error, different operation, or zero-step failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailureFingerprint {
    pub property: String,
    pub kind_tag: String,
    pub subject: String,
}

impl OracleViolation {
    pub fn fingerprint(&self) -> FailureFingerprint {
        let mut parts = self.identity.splitn(2, ':');
        let kind_tag = parts.next().unwrap_or(&self.identity).to_owned();
        let subject = parts.next().unwrap_or("").to_owned();
        FailureFingerprint {
            property: self.property.to_owned(),
            kind_tag,
            subject,
        }
    }
}

/// Independent resource obligation tracked by acquire/release pairing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceTag {
    pub category: &'static str,
    pub id: String,
}

/// Read-only specification oracle checking every step and quiescence baseline.
#[derive(Clone, Debug, Default)]
pub struct IndependentOracle {
    /// Active raw subscription intent per subscription label.
    subscriptions: BTreeMap<u32, OracleSubscription>,
    /// Current effective mapping from `EventKind` to group IDs (updated only by raw input).
    effective_groups: BTreeMap<EventKind, BTreeSet<u16>>,
    /// Highest provider boot epoch observed by ECU-B through SD reboot detection.
    /// Before ECU-B observes a reboot, pre-restart UDP packets on the still-open
    /// receiver port are wire-indistinguishable; once ECU-B observes reboot, older
    /// boots must never be delivered.
    ecu_b_observed_boot: u64,
    /// Confirmed remote active groups on ECU-B for current observed boot.
    confirmed_remote_groups: BTreeSet<u16>,
    registrations: BTreeMap<u16, SdSubscriptionGeneration>,
    eligible: BTreeMap<u16, (SdSubscriptionGeneration, SdSubscriptionAttempt)>,
    pending: BTreeMap<EventKind, PendingSample>,
    due: BTreeMap<EventKind, PendingSample>,
    received_ff: BTreeSet<u32>,
    due_ff: BTreeSet<u32>,
    written_ff: BTreeMap<u32, Option<u64>>,
    /// Method call history by `op_label`.
    calls: BTreeMap<u32, OracleCallRecord>,
    /// Independent TP reassembly reference model keyed by wire 7-tuple (incl. real `SocketAddr`).
    tp_assemblies: BTreeMap<OracleTpKey, OracleTpAssembly>,
    /// Queued expected original payloads per `(OracleTpKey, session_id)` so back-to-back
    /// complete deliveries never overwrite each other while true mixing is always caught.
    tp_expected_originals: BTreeMap<(OracleTpKey, u16), VecDeque<Vec<u8>>>,
    /// Active paired resource obligations (must return to empty on clean quiescence).
    live_resources: BTreeMap<ResourceTag, usize>,
    /// Closed TCP connection generations (neither node may emit frames on closed gens).
    tcp_closed_through: u64,
    /// Observed Field committed value tag (last confirmed initial or Setter commit on ECU-A).
    committed_field_tag: Option<u8>,
    /// Counts of verified deliveries for coverage assertions.
    pub verified_notifications: usize,
    pub verified_remote_notifications: usize,
    pub verified_tp_deliveries: usize,
    pub verified_call_terminals: usize,
    pub verified_field_commits: usize,
    pub verified_field_gets: usize,
    pub verified_isolated_deliveries: usize,
}

impl IndependentOracle {
    pub fn new() -> Self {
        Self {
            effective_groups: effective_groups_for_mode(0),
            ecu_b_observed_boot: 1,
            ..Self::default()
        }
    }

    /// Record that ECU-A restarted (resets volatile TP reassembly state on ECU-A only;
    /// removes `tp_expected_originals` only for partial assemblies lost in ECU-A's RAM,
    /// keeping originals for completely in-flight wire packets that arrive after restart).
    pub fn on_ecu_a_restart(&mut self) {
        self.committed_field_tag = None;
        let mut lost = Vec::new();
        self.tp_assemblies.retain(|&k, a| {
            if k.dest == NodeId::EcuA {
                lost.push((k, a.session_id));
                false
            } else {
                true
            }
        });
        for (k, ses) in lost {
            self.pop_tp_original(k, ses);
        }
    }

    /// Record that ECU-B observed a peer reboot through SD (`PeerRestarted` / `Unavailable(Rebooted)`).
    pub fn on_ecu_b_observed_reboot(&mut self, new_observed_boot: u64) {
        if new_observed_boot > self.ecu_b_observed_boot {
            self.ecu_b_observed_boot = new_observed_boot;
        }
        self.on_ecu_b_restart();
    }

    /// Retiring both local sockets discards their reassembly contexts and
    /// outstanding originals, including those whose first fragment is in flight.
    pub fn on_ecu_b_restart(&mut self) {
        self.clear_remote_bindings();
        self.tp_assemblies.retain(|k, _| k.dest != NodeId::EcuB);
        self.tp_expected_originals
            .retain(|(k, _), _| k.dest != NodeId::EcuB);
    }

    pub(crate) fn check_dispatch(&self, step: usize, now: MonoTime) -> Result<(), OracleViolation> {
        if !self.due.is_empty() || !self.due_ff.is_empty() {
            return Err(OracleViolation {
                property: "required_delivery_missing",
                step,
                time: now,
                identity: format!("flush={:?} FF={:?}", self.due.keys(), self.due_ff),
                expected: "delivery before dispatch returns".into(),
                actual: "missing".into(),
            });
        }
        Ok(())
    }

    /// Record initial Field value published by ECU-A provider startup.
    pub fn record_field_initial(&mut self, tag: u8) {
        self.committed_field_tag = Some(tag);
    }

    /// Check Field Setter commit decision against registration/offer liveness and
    /// update the independent committed Field truth value.
    #[allow(clippy::too_many_arguments)]
    pub fn check_field_commit(
        &mut self,
        step: usize,
        now: MonoTime,
        registration_live: bool,
        local_offer_complete: bool,
        committed: bool,
        notified: bool,
        new_tag: u8,
    ) -> Result<(), OracleViolation> {
        if !registration_live && committed {
            return Err(OracleViolation {
                property: "field_dead_registration_do_not_commit",
                step,
                time: now,
                identity: format!("field:tag=0x{new_tag:02x}"),
                expected: "DoNotCommit when Field registration ended".to_owned(),
                actual: format!("committed={committed} notified={notified}"),
            });
        }
        if registration_live && !local_offer_complete && notified {
            return Err(OracleViolation {
                property: "field_incomplete_offer_commit_silent",
                step,
                time: now,
                identity: format!("field:tag=0x{new_tag:02x}"),
                expected: "CommitSilent (notified=false) during cooperative offer gap".to_owned(),
                actual: "notified=true during incomplete cooperative offer".to_owned(),
            });
        }
        if committed {
            self.committed_field_tag = Some(new_tag);
            self.verified_field_commits += 1;
        }
        Ok(())
    }

    /// Check a Field Getter or initial-value observation against the independent
    /// committed Field truth value (immediately catching cache corruption).
    pub fn check_field_value(
        &mut self,
        step: usize,
        now: MonoTime,
        source: &'static str,
        actual_tag: Option<u8>,
    ) -> Result<(), OracleViolation> {
        if actual_tag != self.committed_field_tag {
            return Err(OracleViolation {
                property: "field_cached_value_exact_match",
                step,
                time: now,
                identity: format!("field:{source}"),
                expected: format!("{:?}", self.committed_field_tag),
                actual: format!("{actual_tag:?}"),
            });
        }
        if source == "getter" {
            self.verified_field_gets += 1;
        }
        Ok(())
    }

    /// Paired resource acquire / release tracking.
    pub fn acquire_resource(
        &mut self,
        category: &'static str,
        id: impl Into<String>,
        units: usize,
    ) {
        let tag = ResourceTag {
            category,
            id: id.into(),
        };
        *self.live_resources.entry(tag).or_insert(0) += units;
    }

    pub fn release_resource(
        &mut self,
        step: usize,
        now: MonoTime,
        category: &'static str,
        id: impl Into<String>,
        units: usize,
    ) -> Result<(), OracleViolation> {
        let tag = ResourceTag {
            category,
            id: id.into(),
        };
        let Some(held) = self.live_resources.get_mut(&tag) else {
            return Err(OracleViolation {
                property: "resource_no_double_release",
                step,
                time: now,
                identity: format!("res:{}:{}", tag.category, tag.id),
                expected: "held resource before release".to_owned(),
                actual: format!("double/unknown release of {units} units"),
            });
        };
        if *held < units {
            return Err(OracleViolation {
                property: "resource_no_over_release",
                step,
                time: now,
                identity: format!("res:{}:{}", tag.category, tag.id),
                expected: format!("release <= held ({held})"),
                actual: format!("release {units}"),
            });
        }
        *held -= units;
        if *held == 0 {
            self.live_resources.remove(&tag);
        }
        Ok(())
    }

    pub fn live_resource_count(&self) -> usize {
        self.live_resources.len()
    }

    /// Verify post-quiescence resource baseline: every acquired obligation released
    /// and all reported container counts / byte budgets returned to 0.
    pub fn check_quiescent_baseline(
        &self,
        step: usize,
        now: MonoTime,
        container_counts: &[(&str, usize)],
    ) -> Result<(), OracleViolation> {
        self.check_dispatch(step, now)?;
        if !self.written_ff.is_empty() {
            return Err(OracleViolation {
                property: "ff_delivery_after_write",
                step,
                time: now,
                identity: format!("FF={:?}", self.written_ff.keys()),
                expected: "received on intact link".into(),
                actual: "missing after quiescence".into(),
            });
        }
        self.check_all_calls_terminated(step, now)?;
        if !self.live_resources.is_empty() {
            return Err(OracleViolation {
                property: "resource_zero_baseline",
                step,
                time: now,
                identity: "res:paired_ledger".to_owned(),
                expected: "0 leaked paired resource obligations".to_owned(),
                actual: format!("{:?}", self.live_resources),
            });
        }
        for &(name, count) in container_counts {
            if count != 0 {
                return Err(OracleViolation {
                    property: "resource_container_baseline",
                    step,
                    time: now,
                    identity: format!("res:{name}"),
                    expected: "0".to_owned(),
                    actual: count.to_string(),
                });
            }
        }
        Ok(())
    }
}

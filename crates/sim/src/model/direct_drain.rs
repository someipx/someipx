//! Model 4: Direct Drain (2 grant generations, real `check_queued_request_before_write`,
//! partial-write frame vs EOF abort, real `try_complete_soft_drain`, FF gate,
//! sibling generation preservation).

use super::{ModelReport, ModelViolation, TerminalKindReport, run_bfs_prefix};
use someipx_protocol::direct::{
    DirectCallerSlot, DirectClaimDecision, DirectGrantKey, DirectIncomingLookup,
    DirectProviderAdmit, DirectProviderCore, DirectQueuedWriteCheck, DirectRouteDecision,
    DirectSubmitCore,
};
use someipx_protocol::id::HandleId;
use someipx_protocol::time::MonoTime;
use someipx_wire::protocol::{message_type, return_code};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DrainStep {
    PartialStartOrDrop,
    PartialFinishOrAbort,
    ZeroWorkSendOrDrop,
    NormalSoftDrain,
    TryEmitGrantDrained,
    HardRevokeG1,
    HardRevokeOverride,
    Eof,
    Gen2SiblingRr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PartialFramePc {
    QueuedZeroBytes,
    FirstBytesWritten,
    FrameCompleted,
    AbortedByEof,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ZeroWorkPc {
    QueuedZeroBytes,
    SentOnWire,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DrainCtrlPc {
    Active,
    SoftDrainQueued,
    GrantDrainedEmitted,
    HardRevoked,
    EofClosed,
}

struct DirectDrainWorld {
    submit: DirectSubmitCore,
    provider: DirectProviderCore,
    partial_frame: PartialFramePc,
    zero_work: ZeroWorkPc,
    ctrl: DrainCtrlPc,
    gen2_rr_done: bool,
    drain_overtook_write: bool,
    gen2_broken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DirectDrainKey {
    partial_frame: PartialFramePc,
    zero_work: ZeroWorkPc,
    ctrl: DrainCtrlPc,
    gen2_rr_done: bool,
    out_writes_g1: usize,
    out_writes_g2: usize,
    submit_empty: bool,
    provider_empty: bool,
    drain_overtook_write: bool,
    gen2_broken: bool,
}

impl DirectDrainWorld {
    fn new(key1: DirectGrantKey, key2: DirectGrantKey, dl: MonoTime) -> Self {
        let mut submit = DirectSubmitCore::new(16 * 1024, 32, 32);
        submit.install_grant(
            1,
            Some(DirectCallerSlot {
                key: key1,
                token_handle: HandleId(1),
                methods: BTreeSet::from([1, 2]),
                fire_and_forget: BTreeSet::from([2]),
                active: true,
                draining: false,
            }),
        );
        submit.install_grant(
            2,
            Some(DirectCallerSlot {
                key: key2,
                token_handle: HandleId(2),
                methods: BTreeSet::from([1]),
                fire_and_forget: BTreeSet::new(),
                active: true,
                draining: false,
            }),
        );
        submit.admit_call(40, key1, 1, dl, false).unwrap();
        submit.record_write_queued(1);
        assert_eq!(
            submit.check_caller_route(1, key1, 2, false),
            DirectRouteDecision::Admit { is_ff: true }
        );
        submit.record_write_queued(1);

        let mut provider = DirectProviderCore::new();
        provider.install_slot(1, key1, BTreeSet::from([1, 2]));
        provider.install_slot(2, key2, BTreeSet::from([1]));

        Self {
            submit,
            provider,
            partial_frame: PartialFramePc::QueuedZeroBytes,
            zero_work: ZeroWorkPc::QueuedZeroBytes,
            ctrl: DrainCtrlPc::Active,
            gen2_rr_done: false,
            drain_overtook_write: false,
            gen2_broken: false,
        }
    }

    fn apply(&mut self, step: DrainStep, key2: DirectGrantKey, now: MonoTime, dl: MonoTime) {
        match step {
            DrainStep::PartialStartOrDrop => {
                // Invoke REAL `check_queued_request_before_write` at zero-byte boundary!
                match self
                    .submit
                    .check_queued_request_before_write(40, 1, now, false)
                {
                    DirectQueuedWriteCheck::Proceed => {
                        self.partial_frame = PartialFramePc::FirstBytesWritten;
                    }
                    DirectQueuedWriteCheck::DropNotPending
                    | DirectQueuedWriteCheck::ExpireBeforeWrite { .. } => {
                        self.partial_frame = PartialFramePc::DroppedBeforeWire;
                        self.submit.record_write_finished(1);
                    }
                }
            }
            DrainStep::PartialFinishOrAbort => {
                if self.ctrl == DrainCtrlPc::EofClosed {
                    // Connection closed mid-frame: partial write MUST abort, NEVER complete!
                    self.partial_frame = PartialFramePc::AbortedByEof;
                    if self.submit.outstanding_write_count(1) > 0 {
                        self.submit.record_write_finished(1);
                    }
                } else {
                    self.partial_frame = PartialFramePc::FrameCompleted;
                    self.submit.mark_call_sent(40, 1);
                    self.submit.record_write_finished(1);
                    // Complete op=40 reply on gen=1 if still pending (or hard-revoked mid-frame).
                    if matches!(
                        self.submit.claim_reply_waiter(1, 40),
                        DirectClaimDecision::Claimed { .. }
                    ) {
                        let _ = self.submit.complete_claimed_reply(
                            1,
                            40,
                            message_type::RESPONSE,
                            return_code::OK,
                            false,
                            now,
                        );
                        let _ = self.submit.abort_claimed_reply(1, 40, now);
                    }
                }
            }
            DrainStep::ZeroWorkSendOrDrop => {
                // A queued one-way write survives soft detach, but not
                // hard revocation, connection failure or deadline expiry.
                let eligible = !self.submit.is_closed()
                    && now < dl
                    && self.submit.lookup_incoming(1) == DirectIncomingLookup::Active;
                self.zero_work = if eligible
                    && matches!(
                        self.provider
                            .admit_request(1, 50, 2, true, Some(false), false, true),
                        DirectProviderAdmit::Admit { .. }
                    ) {
                    ZeroWorkPc::SentOnWire
                } else {
                    ZeroWorkPc::DroppedBeforeWire
                };
                if !self.submit.is_closed() {
                    self.submit.record_write_finished(1);
                }
            }
            DrainStep::NormalSoftDrain => {
                self.ctrl = DrainCtrlPc::SoftDrainQueued;
                let _ = self.submit.begin_soft_drain(1);
                self.provider.close_peer_detached(1);
            }
            DrainStep::TryEmitGrantDrained => {
                // Guard is NOT pre-assumed: ask REAL `DirectSubmitCore::try_complete_soft_drain(1)`!
                let had_writes = self.submit.outstanding_write_count(1) > 0;
                if self.submit.try_complete_soft_drain(1).is_some() {
                    if had_writes {
                        self.drain_overtook_write = true;
                    }
                    self.ctrl = DrainCtrlPc::GrantDrainedEmitted;
                    self.provider.detach_slot(1, false);
                }
            }
            DrainStep::HardRevokeG1 | DrainStep::HardRevokeOverride => {
                self.ctrl = DrainCtrlPc::HardRevoked;
                let _ = self.submit.detach_grant(1);
                self.provider.detach_slot(1, true);
            }
            DrainStep::Eof => {
                self.ctrl = DrainCtrlPc::EofClosed;
                let _ = self.submit.fail_all();
                self.provider.detach_slot(1, true);
                self.provider.detach_slot(2, true);
                self.gen2_rr_done = true;
            }
            DrainStep::Gen2SiblingRr => {
                let admit = self
                    .provider
                    .admit_request(2, 99, 1, false, Some(false), false, true);
                let ok = self.submit.admit_call(99, key2, 2, dl, false).is_ok();
                if matches!(admit, DirectProviderAdmit::Admit { .. }) && ok {
                    self.submit.mark_call_sent(99, 2);
                    let _ = self.submit.claim_reply_waiter(2, 99);
                    let _ = self.submit.complete_claimed_reply(
                        2,
                        99,
                        message_type::RESPONSE,
                        return_code::OK,
                        false,
                        now,
                    );
                    let _ = self.submit.abort_claimed_reply(2, 99, now);
                } else {
                    self.gen2_broken = true;
                }
                self.gen2_rr_done = true;
            }
        }
    }

    fn key(&self) -> DirectDrainKey {
        DirectDrainKey {
            partial_frame: self.partial_frame,
            zero_work: self.zero_work,
            ctrl: self.ctrl,
            gen2_rr_done: self.gen2_rr_done,
            out_writes_g1: self.submit.outstanding_write_count(1),
            out_writes_g2: self.submit.outstanding_write_count(2),
            submit_empty: self.submit.is_empty(),
            provider_empty: self.provider.is_empty(),
            drain_overtook_write: self.drain_overtook_write,
            gen2_broken: self.gen2_broken,
        }
    }

    fn enabled(&self) -> Vec<(DrainStep, String)> {
        let mut out = Vec::new();
        match self.partial_frame {
            PartialFramePc::QueuedZeroBytes => {
                out.push((
                    DrainStep::PartialStartOrDrop,
                    "partial:start_or_drop".to_owned(),
                ));
            }
            PartialFramePc::FirstBytesWritten => {
                out.push((
                    DrainStep::PartialFinishOrAbort,
                    "partial:finish_or_abort".to_owned(),
                ));
            }
            PartialFramePc::FrameCompleted
            | PartialFramePc::AbortedByEof
            | PartialFramePc::DroppedBeforeWire => {}
        }
        if self.zero_work == ZeroWorkPc::QueuedZeroBytes
            && self.partial_frame != PartialFramePc::FirstBytesWritten
        {
            out.push((
                DrainStep::ZeroWorkSendOrDrop,
                "zero_work:send_or_revoke".to_owned(),
            ));
        }
        match self.ctrl {
            DrainCtrlPc::Active => {
                out.push((
                    DrainStep::NormalSoftDrain,
                    "ctrl:normal_soft_drain".to_owned(),
                ));
                out.push((DrainStep::HardRevokeG1, "ctrl:hard_revoke_g1".to_owned()));
                out.push((DrainStep::Eof, "ctrl:eof".to_owned()));
            }
            DrainCtrlPc::SoftDrainQueued => {
                // Always allow probing `try_complete_soft_drain(1)` (not pre-gated by 0 writes!)
                // while avoiding infinite self-loop once writes are finished.
                if self.partial_frame != PartialFramePc::FirstBytesWritten {
                    out.push((
                        DrainStep::TryEmitGrantDrained,
                        "ctrl:try_emit_grant_drained".to_owned(),
                    ));
                }
                out.push((
                    DrainStep::HardRevokeOverride,
                    "ctrl:hard_overrides_soft".to_owned(),
                ));
                out.push((DrainStep::Eof, "ctrl:eof_during_drain".to_owned()));
            }
            DrainCtrlPc::GrantDrainedEmitted
            | DrainCtrlPc::HardRevoked
            | DrainCtrlPc::EofClosed => {}
        }
        if !self.gen2_rr_done
            && self.ctrl != DrainCtrlPc::EofClosed
            && self.partial_frame != PartialFramePc::FirstBytesWritten
        {
            out.push((DrainStep::Gen2SiblingRr, "gen2:sibling_rr".to_owned()));
        }
        out
    }
}

fn classify_direct_drain_transition(
    before: &DirectDrainWorld,
    step: &DrainStep,
    after: &DirectDrainWorld,
) -> Result<Option<&'static str>, &'static str> {
    // Check the actual edge even if the destination was already visited.
    if *step == DrainStep::PartialFinishOrAbort {
        let expected = if before.ctrl == DrainCtrlPc::EofClosed {
            PartialFramePc::AbortedByEof
        } else {
            PartialFramePc::FrameCompleted
        };
        if before.partial_frame != PartialFramePc::FirstBytesWritten
            || after.partial_frame != expected
        {
            return Err("partial_frame_aborts_on_eof");
        }
    } else if *step != DrainStep::PartialStartOrDrop && before.partial_frame != after.partial_frame
    {
        return Err("partial_frame_changed_without_writer");
    }
    if *step == DrainStep::ZeroWorkSendOrDrop {
        let allowed = matches!(
            before.ctrl,
            DrainCtrlPc::Active | DrainCtrlPc::SoftDrainQueued
        );
        if (after.zero_work == ZeroWorkPc::SentOnWire) != allowed
            || after.zero_work == ZeroWorkPc::QueuedZeroBytes
        {
            return Err("one_way_write_eligibility");
        }
    }
    Ok(match step {
        DrainStep::PartialStartOrDrop => Some(
            if after.partial_frame == PartialFramePc::FirstBytesWritten {
                "partial_started"
            } else {
                "partial_dropped_pre_wire"
            },
        ),
        DrainStep::PartialFinishOrAbort => {
            Some(if after.partial_frame == PartialFramePc::AbortedByEof {
                "partial_aborted_by_eof"
            } else {
                "partial_boundary_preserved"
            })
        }
        DrainStep::ZeroWorkSendOrDrop => Some(if after.zero_work == ZeroWorkPc::SentOnWire {
            "winner_send_over_drain"
        } else {
            "winner_revoke_over_zero_work"
        }),
        DrainStep::NormalSoftDrain => Some("branch_normal_drain"),
        DrainStep::TryEmitGrantDrained => Some(if after.ctrl == DrainCtrlPc::GrantDrainedEmitted {
            "grant_drained_completed"
        } else {
            "grant_drained_waited_for_writes"
        }),
        DrainStep::HardRevokeG1 => Some("branch_hard_revoke"),
        DrainStep::HardRevokeOverride => Some("hard_overrides_soft_drain"),
        DrainStep::Eof => Some("branch_eof"),
        DrainStep::Gen2SiblingRr => Some("sibling_gen2_served"),
    })
}

fn check_direct_drain_state(
    w: &DirectDrainWorld,
    is_terminal: bool,
    path: &[String],
) -> Result<TerminalKindReport, ModelViolation> {
    if w.drain_overtook_write {
        return Err(ModelViolation {
            model: "DirectDrain",
            property: "grant_drained_fifo_order",
            detail: "GrantDrained overtook unfinished same-gen write".to_owned(),
            schedule: path.to_vec(),
        });
    }
    if w.gen2_broken {
        return Err(ModelViolation {
            model: "DirectDrain",
            property: "sibling_generation_preserved",
            detail: "gen=1 drain/revoke broke healthy sibling gen=2".to_owned(),
            schedule: path.to_vec(),
        });
    }
    if !is_terminal {
        return Ok(TerminalKindReport::QuiescentOk);
    }
    if w.ctrl == DrainCtrlPc::EofClosed {
        if w.submit.outstanding_write_count(1) != 0
            || w.submit.pending_bytes() != 0
            || !w.submit.is_empty()
            || !w.provider.is_empty()
        {
            return Err(ModelViolation {
                model: "DirectDrain",
                property: "queue_and_gate_reclamation",
                detail: format!(
                    "unreclaimed EOF state: out_w1={} pending_bytes={} submit_empty={} provider_empty={}",
                    w.submit.outstanding_write_count(1),
                    w.submit.pending_bytes(),
                    w.submit.is_empty(),
                    w.provider.is_empty()
                ),
                schedule: path.to_vec(),
            });
        }
    } else {
        if w.submit.outstanding_write_count(1) != 0
            || w.submit.pending_bytes() != 0
            || w.submit.has_soft_draining()
            || w.submit.lookup_incoming(1) != DirectIncomingLookup::Detached
            || w.submit.lookup_incoming(2) != DirectIncomingLookup::Active
        {
            return Err(ModelViolation {
                model: "DirectDrain",
                property: "queue_and_gate_reclamation",
                detail: format!(
                    "unreclaimed gen=1 or broken gen=2 at terminal: out_w1={} pending_bytes={} soft_draining={} g1={:?} g2={:?}",
                    w.submit.outstanding_write_count(1),
                    w.submit.pending_bytes(),
                    w.submit.has_soft_draining(),
                    w.submit.lookup_incoming(1),
                    w.submit.lookup_incoming(2)
                ),
                schedule: path.to_vec(),
            });
        }
        if !w.gen2_rr_done {
            return Err(ModelViolation {
                model: "DirectDrain",
                property: "sibling_gen2_liveness",
                detail: "sibling gen=2 failed to complete in non-EOF terminal".to_owned(),
                schedule: path.to_vec(),
            });
        }
    }
    Ok(TerminalKindReport::QuiescentOk)
}

/// Exhaustively check shared-connection direct drain across 2 grant generations
/// (`gen=1` draining/revoked, `gen=2` sibling), 1 partial-write RR frame (`op=40`),
/// 1 queued one-way frame, normal drain, hard revocation and EOF.
/// The FF owns one outstanding write and no reply waiter.
pub fn check_direct_drain_model() -> Result<ModelReport, ModelViolation> {
    let key1 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let key2 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 2,
    };
    let now = MonoTime::from_micros(1_000);
    let dl = MonoTime::from_micros(5_000);

    let replay = move |prefix: &[DrainStep]| -> DirectDrainWorld {
        let mut w = DirectDrainWorld::new(key1, key2, dl);
        for &step in prefix {
            w.apply(step, key2, now, dl);
        }
        w
    };

    run_bfs_prefix(
        "DirectDrain",
        "2 grant generations (gen=1, gen=2) on 1 shared direct conn, 1 partial-write frame (op=40) + 1 queued FF (op=50) with write-only ownership and try_complete_soft_drain, hard revoke / EOF; max_depth=12".to_owned(),
        vec![
            ("partial:start_or_drop", "DirectSubmitCore::check_queued_request_before_write(40) + first-bytes write"),
            ("partial:finish_or_abort", "Finish frame boundary on live conn OR abort cleanly on EOF"),
            ("zero_work:send_or_revoke", "one-way deadline and grant gate + DirectProviderCore::admit_request"),
            ("ctrl:normal_drain", "DirectSubmitCore::begin_soft_drain + DirectProviderCore::close_peer_detached"),
            ("ctrl:try_emit_grant_drained", "DirectSubmitCore::try_complete_soft_drain(1) -> FIFO GrantDrained"),
            ("ctrl:hard_revoke", "DirectSubmitCore::detach_grant(1) + DirectProviderCore::detach_slot(1, true)"),
            ("ctrl:eof", "DirectSubmitCore::fail_all + DirectProviderCore::detach_slot"),
        ],
        vec![
            "Non-blocking writer eventually becomes writable or encounters EOF",
            "Single-frame serialization under connection submit lock",
        ],
        vec![
            "Kernel socketpair buffer sizing and OS SCM_RIGHTS FD transfer (verified in `someipx-sdk` `batch_ff_send_eligibility` and `direct_rr.py`)",
        ],
        12,
        65_536,
        false,
        replay,
        DirectDrainWorld::key,
        DirectDrainWorld::enabled,
        classify_direct_drain_transition,
        check_direct_drain_state,
    )
}

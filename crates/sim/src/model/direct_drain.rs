//! Model 4: 1:1 Direct Lifecycle (dedicated 1:1 `socketpair` per grant, real
//! `check_queued_request_before_write`, caller local close waiting for accepted
//! FF flush before FIFO EOF, provider peer-detach FF drain vs hard authority
//! revocation override).

use super::{ModelReport, ModelViolation, TerminalKindReport, run_bfs_prefix};
use someipx_protocol::direct::{
    DirectCallerSlot, DirectGrantKey, DirectProviderAdmit, DirectProviderCore,
    DirectQueuedWriteCheck, DirectRouteDecision, DirectSubmitCore,
};
use someipx_protocol::id::HandleId;
use someipx_protocol::time::MonoTime;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LifecycleStep {
    RrStartOrDrop,
    RrFinishOrAbort,
    FfSendOrDrop,
    CallerLocalClose,
    CompleteLocalCloseOnZeroWrites,
    ProviderPeerDetach,
    HardRevoke,
    PeerEof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RrFramePc {
    QueuedZeroBytes,
    FirstBytesWritten,
    FrameCompleted,
    AbortedByClose,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FfFramePc {
    QueuedZeroBytes,
    SentOnWire,
    DroppedBeforeWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ConnCtrlPc {
    Active,
    CallerLocalClosing,
    ClosedPeerEof,
    ClosedHardRevoked,
}

struct DirectLifecycleWorld {
    submit: DirectSubmitCore,
    provider: DirectProviderCore,
    rr_frame: RrFramePc,
    ff_frame: FfFramePc,
    ctrl: ConnCtrlPc,
    provider_peer_detached: bool,
    provider_authority_revoked: bool,
    closed_before_ff_flushed: bool,
    ff_admitted_after_hard_revoke: bool,
    rr_admitted_after_peer_detach: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DirectLifecycleKey {
    rr_frame: RrFramePc,
    ff_frame: FfFramePc,
    ctrl: ConnCtrlPc,
    provider_peer_detached: bool,
    provider_authority_revoked: bool,
    outstanding_writes: usize,
    submit_closed: bool,
    provider_closed: bool,
    closed_before_ff_flushed: bool,
    ff_admitted_after_hard_revoke: bool,
    rr_admitted_after_peer_detach: bool,
}

impl DirectLifecycleWorld {
    fn new(key1: DirectGrantKey, dl: MonoTime) -> Self {
        let mut submit = DirectSubmitCore::new(16 * 1024, 32, 32);
        assert!(submit.install_grant(
            1,
            Some(DirectCallerSlot {
                key: key1,
                token_handle: HandleId(1),
                methods: BTreeSet::from([1, 2]),
                fire_and_forget: BTreeSet::from([2]),
                active: true,
            }),
        ));
        submit.admit_call(40, key1, 1, dl, false).unwrap();
        submit.record_write_queued();
        assert_eq!(
            submit.check_caller_route(1, key1, 2, false),
            DirectRouteDecision::Admit { is_ff: true }
        );
        submit.record_write_queued();

        let mut provider = DirectProviderCore::new();
        provider.install_slot(1, key1, BTreeSet::from([1, 2]));

        Self {
            submit,
            provider,
            rr_frame: RrFramePc::QueuedZeroBytes,
            ff_frame: FfFramePc::QueuedZeroBytes,
            ctrl: ConnCtrlPc::Active,
            provider_peer_detached: false,
            provider_authority_revoked: false,
            closed_before_ff_flushed: false,
            ff_admitted_after_hard_revoke: false,
            rr_admitted_after_peer_detach: false,
        }
    }

    fn apply(&mut self, step: LifecycleStep, now: MonoTime) {
        match step {
            LifecycleStep::RrStartOrDrop => {
                if self.submit.is_closed() {
                    self.rr_frame = RrFramePc::DroppedBeforeWire;
                    if self.submit.outstanding_writes() > 0 {
                        self.submit.record_write_finished();
                    }
                } else {
                    match self
                        .submit
                        .check_queued_request_before_write(40, 1, now, false)
                    {
                        DirectQueuedWriteCheck::Proceed => {
                            self.rr_frame = RrFramePc::FirstBytesWritten;
                        }
                        DirectQueuedWriteCheck::DropNotPending
                        | DirectQueuedWriteCheck::ExpireBeforeWrite { .. } => {
                            self.rr_frame = RrFramePc::DroppedBeforeWire;
                            self.submit.record_write_finished();
                        }
                    }
                }
            }
            LifecycleStep::RrFinishOrAbort => {
                if matches!(
                    self.ctrl,
                    ConnCtrlPc::ClosedPeerEof | ConnCtrlPc::ClosedHardRevoked
                ) {
                    self.rr_frame = RrFramePc::AbortedByClose;
                    if self.submit.outstanding_writes() > 0 {
                        self.submit.record_write_finished();
                    }
                } else {
                    self.rr_frame = RrFramePc::FrameCompleted;
                    self.submit.mark_call_sent(40, 1);
                    self.submit.record_write_finished();
                    if self.provider_peer_detached
                        && matches!(
                            self.provider
                                .admit_request(1, 40, 1, false, Some(false), false, true),
                            DirectProviderAdmit::Admit { .. }
                        )
                    {
                        self.rr_admitted_after_peer_detach = true;
                    }
                }
            }
            LifecycleStep::FfSendOrDrop => {
                if self.submit.is_closed() {
                    self.ff_frame = FfFramePc::DroppedBeforeWire;
                    if self.submit.outstanding_writes() > 0 {
                        self.submit.record_write_finished();
                    }
                } else {
                    self.ff_frame = FfFramePc::SentOnWire;
                    self.submit.record_write_finished();
                    let admit =
                        self.provider
                            .admit_request(1, 50, 2, true, Some(false), false, true);
                    if self.provider_authority_revoked
                        && matches!(admit, DirectProviderAdmit::Admit { .. })
                    {
                        self.ff_admitted_after_hard_revoke = true;
                    }
                }
            }
            LifecycleStep::CallerLocalClose => {
                let _calls = self.submit.deactivate_caller_slot();
                if self.submit.outstanding_writes() == 0 {
                    let _ = self.submit.fail_all();
                    let _ = self.provider.fail_all(true);
                    self.ctrl = ConnCtrlPc::ClosedPeerEof;
                } else {
                    self.ctrl = ConnCtrlPc::CallerLocalClosing;
                }
            }
            LifecycleStep::CompleteLocalCloseOnZeroWrites => {
                if self.submit.outstanding_writes() > 0 {
                    self.closed_before_ff_flushed = true;
                }
                let _ = self.submit.fail_all();
                let _ = self.provider.fail_all(true);
                self.ctrl = ConnCtrlPc::ClosedPeerEof;
            }
            LifecycleStep::ProviderPeerDetach => {
                self.provider_peer_detached = true;
                let _ = self.submit.drain_acks();
                let _ = self.provider.close_peer_detached(1);
            }
            LifecycleStep::HardRevoke => {
                self.provider_authority_revoked = true;
                let _ = self.submit.fail_all();
                let _ = self.provider.fail_all(false);
                self.ctrl = ConnCtrlPc::ClosedHardRevoked;
            }
            LifecycleStep::PeerEof => {
                let _ = self.submit.fail_all();
                let _ = self.provider.fail_all(true);
                self.ctrl = ConnCtrlPc::ClosedPeerEof;
            }
        }
    }

    fn enabled(&self) -> Vec<(LifecycleStep, String)> {
        let mut out = Vec::new();
        if self.rr_frame == RrFramePc::QueuedZeroBytes {
            out.push((LifecycleStep::RrStartOrDrop, "rr_start_or_drop".to_owned()));
        } else if self.rr_frame == RrFramePc::FirstBytesWritten {
            out.push((
                LifecycleStep::RrFinishOrAbort,
                "rr_finish_or_abort".to_owned(),
            ));
        }
        if self.ff_frame == FfFramePc::QueuedZeroBytes
            && !matches!(self.rr_frame, RrFramePc::FirstBytesWritten)
        {
            out.push((LifecycleStep::FfSendOrDrop, "ff_send_or_drop".to_owned()));
        }
        if self.ctrl == ConnCtrlPc::Active {
            out.push((
                LifecycleStep::CallerLocalClose,
                "caller_local_close".to_owned(),
            ));
            out.push((LifecycleStep::HardRevoke, "hard_revoke".to_owned()));
            out.push((LifecycleStep::PeerEof, "peer_eof".to_owned()));
        }
        if self.ctrl == ConnCtrlPc::CallerLocalClosing {
            if self.submit.outstanding_writes() == 0 {
                out.push((
                    LifecycleStep::CompleteLocalCloseOnZeroWrites,
                    "complete_local_close".to_owned(),
                ));
            }
            out.push((LifecycleStep::HardRevoke, "hard_revoke_override".to_owned()));
            out.push((LifecycleStep::PeerEof, "peer_eof".to_owned()));
        }
        if !self.provider_peer_detached
            && matches!(
                self.ctrl,
                ConnCtrlPc::Active | ConnCtrlPc::CallerLocalClosing
            )
        {
            out.push((
                LifecycleStep::ProviderPeerDetach,
                "provider_peer_detach".to_owned(),
            ));
        }
        out
    }

    fn key(&self) -> DirectLifecycleKey {
        DirectLifecycleKey {
            rr_frame: self.rr_frame,
            ff_frame: self.ff_frame,
            ctrl: self.ctrl,
            provider_peer_detached: self.provider_peer_detached,
            provider_authority_revoked: self.provider_authority_revoked,
            outstanding_writes: self.submit.outstanding_writes(),
            submit_closed: self.submit.is_closed(),
            provider_closed: self.provider.is_closed(),
            closed_before_ff_flushed: self.closed_before_ff_flushed,
            ff_admitted_after_hard_revoke: self.ff_admitted_after_hard_revoke,
            rr_admitted_after_peer_detach: self.rr_admitted_after_peer_detach,
        }
    }

    fn is_quiescent(&self) -> bool {
        let rr_done = matches!(
            self.rr_frame,
            RrFramePc::FrameCompleted | RrFramePc::AbortedByClose | RrFramePc::DroppedBeforeWire
        );
        let ff_done = matches!(
            self.ff_frame,
            FfFramePc::SentOnWire | FfFramePc::DroppedBeforeWire
        );
        let ctrl_done = matches!(
            self.ctrl,
            ConnCtrlPc::ClosedPeerEof | ConnCtrlPc::ClosedHardRevoked
        );
        rr_done
            && ff_done
            && ctrl_done
            && self.submit.is_closed()
            && self.submit.is_empty()
            && self.provider.is_closed()
            && self.provider.is_empty()
    }
}

fn classify_step(
    before: &DirectLifecycleWorld,
    step: &LifecycleStep,
    after: &DirectLifecycleWorld,
) -> Result<Option<&'static str>, &'static str> {
    if after.closed_before_ff_flushed {
        return Err("local_close_before_outstanding_writes_flushed");
    }
    if after.ff_admitted_after_hard_revoke {
        return Err("ff_admitted_after_hard_authority_revoke");
    }
    if after.rr_admitted_after_peer_detach {
        return Err("rr_admitted_after_peer_detach");
    }
    let tag = match step {
        LifecycleStep::RrStartOrDrop => match after.rr_frame {
            RrFramePc::FirstBytesWritten => Some("rr_started"),
            RrFramePc::DroppedBeforeWire => Some("rr_dropped_pre_wire"),
            _ => None,
        },
        LifecycleStep::RrFinishOrAbort => match after.rr_frame {
            RrFramePc::FrameCompleted => Some("rr_completed"),
            RrFramePc::AbortedByClose => Some("rr_aborted_by_close"),
            _ => None,
        },
        LifecycleStep::FfSendOrDrop => match after.ff_frame {
            FfFramePc::SentOnWire => Some("ff_sent_on_wire"),
            FfFramePc::DroppedBeforeWire => Some("ff_dropped_after_close"),
            _ => None,
        },
        LifecycleStep::CallerLocalClose => match after.ctrl {
            ConnCtrlPc::CallerLocalClosing => Some("local_close_waited_for_writes"),
            ConnCtrlPc::ClosedPeerEof => Some("local_close_immediate"),
            _ => None,
        },
        LifecycleStep::CompleteLocalCloseOnZeroWrites => Some("local_close_completed"),
        LifecycleStep::ProviderPeerDetach => Some("provider_peer_detached"),
        LifecycleStep::HardRevoke => {
            if before.ctrl == ConnCtrlPc::CallerLocalClosing {
                Some("hard_overrides_local_close")
            } else {
                Some("branch_hard_revoke")
            }
        }
        LifecycleStep::PeerEof => Some("branch_peer_eof"),
    };
    Ok(tag)
}

fn check_state(
    world: &DirectLifecycleWorld,
    is_terminal: bool,
    schedule: &[String],
) -> Result<TerminalKindReport, ModelViolation> {
    if world.closed_before_ff_flushed {
        return Err(ModelViolation {
            model: "DirectLifecycle",
            property: "local_close_waits_for_accepted_writes",
            detail: "1:1 socket closed on local_detach while accepted writes remained".to_owned(),
            schedule: schedule.to_vec(),
        });
    }
    if world.ff_admitted_after_hard_revoke {
        return Err(ModelViolation {
            model: "DirectLifecycle",
            property: "hard_revoke_blocks_ff",
            detail: "provider admitted FF after hard authority revocation".to_owned(),
            schedule: schedule.to_vec(),
        });
    }
    if world.rr_admitted_after_peer_detach {
        return Err(ModelViolation {
            model: "DirectLifecycle",
            property: "peer_detach_blocks_rr",
            detail: "provider admitted RR after caller peer detach".to_owned(),
            schedule: schedule.to_vec(),
        });
    }
    if is_terminal {
        if world.is_quiescent() {
            Ok(TerminalKindReport::QuiescentOk)
        } else {
            Ok(TerminalKindReport::Deadlock)
        }
    } else {
        Ok(TerminalKindReport::QuiescentOk)
    }
}

/// Exhaustively check 1:1 dedicated-socketpair direct connection lifecycle.
pub fn check_direct_drain_model() -> Result<ModelReport, ModelViolation> {
    let key1 = DirectGrantKey {
        issuer_boot: 1,
        grant_id: 1,
    };
    let now = MonoTime::from_micros(100);
    let dl = MonoTime::from_micros(10_000);

    let symbol_mapping = vec![
        (
            "rr_start_or_drop",
            "DirectSubmitCore::check_queued_request_before_write + non-blocking first bytes",
        ),
        (
            "rr_finish_or_abort",
            "DirectSubmitCore::mark_call_sent + record_write_finished (or close abort)",
        ),
        (
            "ff_send_or_drop",
            "one-way FF write vs closed 1:1 socket drop + DirectProviderCore::admit_request",
        ),
        (
            "caller_local_close",
            "DirectSubmitCore::deactivate_caller_slot + deferred_local_close until writes == 0",
        ),
        (
            "provider_peer_detach",
            "DirectSubmitCore::drain_acks + DirectProviderCore::close_peer_detached (FF until EOF)",
        ),
        (
            "hard_revoke / peer_eof",
            "DirectSubmitCore::fail_all + DirectProviderCore::fail_all(false/true)",
        ),
    ];

    let progress_assumptions = vec![
        "Queued 1:1 writes either complete on the socket or terminate on close/EOF",
        "Caller closes its half of the 1:1 socketpair once accepted writes flush, delivering FIFO EOF",
    ];
    let uncovered_surfaces = vec![
        "Kernel Unix socket buffer backpressure timing and OS wakeup latency",
        "Multi-frame io_uring / writev coalescing (>2 queued frames)",
    ];

    run_bfs_prefix(
        "DirectLifecycle",
        "1 dedicated 1:1 socketpair grant (gen=1), 1 queued RR (op=40) + 1 queued FF (op=50), caller local close flush-before-EOF, provider peer-detach FF drain, hard revoke override, peer EOF; max_depth=10".to_owned(),
        symbol_mapping,
        progress_assumptions,
        uncovered_surfaces,
        10,
        20_000,
        false,
        |prefix| {
            let mut w = DirectLifecycleWorld::new(key1, dl);
            for &step in prefix {
                w.apply(step, now);
            }
            w
        },
        DirectLifecycleWorld::key,
        DirectLifecycleWorld::enabled,
        classify_step,
        check_state,
    )
}

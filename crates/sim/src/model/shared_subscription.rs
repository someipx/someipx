//! Model 3: Shared Subscription (2 consumers, 2 overlapping groups, 1 pre-ACK sample,
//! complete judgment history in dedup key + exact mandatory flush assertion).

use super::{ModelReport, ModelViolation, TerminalKindReport, run_bfs_prefix};
use someipx_protocol::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, ProviderTransport, RemoteInterestPeriod,
    SdSubscriptionAttempt, SdSubscriptionGeneration, SessionId, SubscriptionPeriod,
};
use someipx_protocol::sd::{SdSubscriptionAttemptState, SubscriptionState as SdSubState};
use someipx_protocol::service::{ServiceRegistry, SessionRole, SubscriptionStatus};
use someipx_protocol::subscription::{ConsumerAction, ConsumerGroupLedger, EventMemberSpec};
use someipx_protocol::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SharedSubStep {
    SampleEvB,
    C1Leave,
    C2ReenterH3,
    ReplaceAttemptG1,
    AckG1,
    AckG2,
}

struct SharedSubWorld {
    ledger: ConsumerGroupLedger,
    c1_present: bool,
    c1_left: bool,
    c2_reentered: bool,
    sample_arrived: bool,
    /// True iff `SampleEvB` arrived while neither G1 nor G2 was active yet (so it entered
    /// the pre-ACK buffer under `admitted_g1` and `admitted_g2`).
    sample_buffered_pre_ack: bool,
    sample_admitted_g1: Option<(u64, u64)>,
    sample_admitted_g2: Option<(u64, u64)>,
    sample_flushed: bool,
    attempt_replaced: bool,
    g1_acked: bool,
    g2_acked: bool,
    gen_g1: u64,
    gen_g2: u64,
    dp_g1: EventgroupDemandPeriod,
    dp_g2: EventgroupDemandPeriod,
    attempt_g1: u64,
    pre_ack_admitted_handles: BTreeSet<HandleId>,
    flushed_recipients: BTreeSet<HandleId>,
    live_delivered_recipients: BTreeSet<HandleId>,
    missing_required_flush: bool,
    illegal_transfer: bool,
    missing_active_status: bool,
}

/// Complete state deduplication key containing ALL judgment history read by
/// invariants (`pre_ack_admitted_handles`, admission generations/attempts, flush history, etc.)
/// so no two distinguishable histories are ever merged.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SharedSubKey {
    c1_present: bool,
    c1_left: bool,
    c2_reentered: bool,
    sample_arrived: bool,
    sample_buffered_pre_ack: bool,
    sample_admitted_g1: Option<(u64, u64)>,
    sample_admitted_g2: Option<(u64, u64)>,
    sample_flushed: bool,
    attempt_replaced: bool,
    g1_acked: bool,
    g2_acked: bool,
    gen_g1: u64,
    gen_g2: u64,
    attempt_g1: u64,
    pending_count: usize,
    active_groups: BTreeSet<u16>,
    pre_ack_admitted_handles: BTreeSet<HandleId>,
    flushed_recipients: BTreeSet<HandleId>,
    live_delivered_recipients: BTreeSet<HandleId>,
    missing_required_flush: bool,
    illegal_transfer: bool,
    missing_active_status: bool,
}

fn shared_sub_members() -> Vec<EventMemberSpec> {
    vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Tcp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8003,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8004,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([2]),
            is_field_notifier: false,
        },
    ]
}

fn init_shared_sub(
    dom: &DomainServiceKey,
    members: &[EventMemberSpec],
) -> (ServiceRegistry, SharedSubWorld) {
    let mut reg = ServiceRegistry::new(16);
    reg.ensure_session(
        SessionId(1),
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );
    reg.ensure_session(
        SessionId(2),
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );
    let empty = BTreeSet::new();
    let mut sactions = Vec::new();
    reg.register_subscription(
        HandleId(1),
        SessionId(1),
        dom.clone(),
        BTreeSet::from([0x8001, 0x8002, 0x8003]),
        BTreeSet::from([1, 2]),
        None,
        &empty,
        &empty,
        &mut sactions,
    )
    .unwrap();
    reg.register_subscription(
        HandleId(2),
        SessionId(2),
        dom.clone(),
        BTreeSet::from([0x8002, 0x8004]),
        BTreeSet::from([1, 2]),
        None,
        &empty,
        &empty,
        &mut sactions,
    )
    .unwrap();
    let mut ledger = ConsumerGroupLedger::new(
        RemoteInterestPeriod(1),
        SubscriptionPeriod(1),
        false,
        64 * 1024,
    );
    let mut cactions = Vec::new();
    let dp = reg.service_group_demand_periods(dom);
    ledger.bind_dynamic_group(
        1,
        dp[&1],
        SdSubscriptionGeneration(1),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut cactions,
    );
    ledger.bind_dynamic_group(
        2,
        dp[&2],
        SdSubscriptionGeneration(2),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut cactions,
    );
    ledger.sync_groups_and_events(
        members,
        BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
        &BTreeSet::from([1, 2]),
        &dp,
        &BTreeSet::from([HandleId(1), HandleId(2)]),
        &mut cactions,
    );

    let world = SharedSubWorld {
        ledger,
        c1_present: true,
        c1_left: false,
        c2_reentered: false,
        sample_arrived: false,
        sample_buffered_pre_ack: false,
        sample_admitted_g1: None,
        sample_admitted_g2: None,
        sample_flushed: false,
        attempt_replaced: false,
        g1_acked: false,
        g2_acked: false,
        gen_g1: 1,
        gen_g2: 2,
        dp_g1: dp[&1],
        dp_g2: dp[&2],
        attempt_g1: 1,
        pre_ack_admitted_handles: BTreeSet::new(),
        flushed_recipients: BTreeSet::new(),
        live_delivered_recipients: BTreeSet::new(),
        missing_required_flush: false,
        illegal_transfer: false,
        missing_active_status: false,
    };
    (reg, world)
}

impl SharedSubWorld {
    fn live_handles(&self) -> BTreeSet<HandleId> {
        let mut h = BTreeSet::new();
        if self.c1_present {
            h.insert(HandleId(1));
        }
        h.insert(if self.c2_reentered {
            HandleId(3)
        } else {
            HandleId(2)
        });
        h
    }

    fn all_consumers(&self) -> BTreeMap<HandleId, Vec<u16>> {
        let mut m = BTreeMap::new();
        if self.c1_present {
            m.insert(HandleId(1), vec![0x8001, 0x8002, 0x8003]);
        }
        let h = if self.c2_reentered {
            HandleId(3)
        } else {
            HandleId(2)
        };
        m.insert(h, vec![0x8002, 0x8004]);
        m
    }

    fn apply_step(
        &mut self,
        step: SharedSubStep,
        reg: &mut ServiceRegistry,
        dom: &DomainServiceKey,
        members: &[EventMemberSpec],
        inject_drop_flush: bool,
    ) {
        let now = MonoTime::from_micros(5_000);
        let empty = BTreeSet::new();
        let mut sactions = Vec::new();
        match step {
            SharedSubStep::SampleEvB => self.apply_sample_ev_b(now, members),
            SharedSubStep::C1Leave => {
                self.c1_present = false;
                self.c1_left = true;
                let _ = reg.release(SessionId(1), HandleId(1), &empty, &empty, &mut sactions);
                let dp = reg.service_group_demand_periods(dom);
                let tg: BTreeSet<u16> = dp.keys().copied().collect();
                let live = self.live_handles();
                let mut ca = Vec::new();
                self.ledger.sync_groups_and_events(
                    members,
                    BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
                    &tg,
                    &dp,
                    &live,
                    &mut ca,
                );
            }
            SharedSubStep::C2ReenterH3 => self.apply_c2_reenter(reg, dom, members),
            SharedSubStep::ReplaceAttemptG1 => {
                self.attempt_replaced = true;
                self.attempt_g1 += 1;
                let mut ca = Vec::new();
                self.ledger.sync_group_attempt(
                    1,
                    SdSubscriptionGeneration(self.gen_g1),
                    Some(SdSubscriptionAttemptState {
                        attempt: SdSubscriptionAttempt(self.attempt_g1),
                        pre_ack_eligible: true,
                    }),
                    &mut ca,
                );
            }
            SharedSubStep::AckG1 => {
                self.g1_acked = true;
                self.apply_group_ack(
                    members,
                    1,
                    self.gen_g1,
                    self.attempt_g1,
                    self.sample_admitted_g1,
                    inject_drop_flush,
                );
            }
            SharedSubStep::AckG2 => {
                self.g2_acked = true;
                // Even if G1 attempt was replaced, G2 (gen_g2, attempt=1) STILL covers evB!
                self.apply_group_ack(
                    members,
                    2,
                    self.gen_g2,
                    1,
                    self.sample_admitted_g2,
                    inject_drop_flush,
                );
            }
        }
    }

    fn apply_sample_ev_b(&mut self, now: MonoTime, members: &[EventMemberSpec]) {
        self.sample_arrived = true;
        let consumers = self.all_consumers();
        let live = self.live_handles();
        let mut ca = Vec::new();
        self.ledger
            .on_notification(now, &members[1], 32, &consumers, &mut ca);
        if self.g1_acked || self.g2_acked {
            // Already active on at least one covering group -> MUST deliver live!
            let delivered = ca
                .iter()
                .any(|a| matches!(a, ConsumerAction::DeliverLive { event_id: 0x8002 }));
            if delivered {
                self.live_delivered_recipients = live;
            } else {
                self.missing_required_flush = true;
            }
        } else if self.ledger.pending_sample_count() > 0 {
            self.sample_buffered_pre_ack = true;
            self.sample_admitted_g1 = Some((self.gen_g1, self.attempt_g1));
            self.sample_admitted_g2 = Some((self.gen_g2, 1));
            self.pre_ack_admitted_handles = live;
        } else {
            // Neither group active and both groups pre_ack_eligible -> MUST buffer!
            self.missing_required_flush = true;
        }
    }

    fn apply_c2_reenter(
        &mut self,
        reg: &mut ServiceRegistry,
        dom: &DomainServiceKey,
        members: &[EventMemberSpec],
    ) {
        let empty = BTreeSet::new();
        let mut sactions = Vec::new();
        self.c2_reentered = true;
        let _ = reg.release(SessionId(2), HandleId(2), &empty, &empty, &mut sactions);
        let _ = reg.register_subscription(
            HandleId(3),
            SessionId(2),
            dom.clone(),
            BTreeSet::from([0x8002, 0x8004]),
            BTreeSet::from([1, 2]),
            None,
            &empty,
            &empty,
            &mut sactions,
        );
        let dp = reg.service_group_demand_periods(dom);
        let tg: BTreeSet<u16> = dp.keys().copied().collect();
        let live = self.live_handles();
        let mut ca = Vec::new();
        self.ledger.sync_groups_and_events(
            members,
            BTreeSet::from([0x8001, 0x8002, 0x8003, 0x8004]),
            &tg,
            &dp,
            &live,
            &mut ca,
        );
        // When c1 had already left before h2 released, demand temporarily dropped to 0,
        // advancing EventgroupDemandPeriod. Mirror event_bridge binding the new SD
        // generation for the fresh demand period.
        if dp[&1] != self.dp_g1 {
            self.dp_g1 = dp[&1];
            self.gen_g1 = self.gen_g1.max(self.gen_g2) + 1;
            self.attempt_g1 = 1;
            self.g1_acked = false;
            self.ledger.bind_dynamic_group(
                1,
                self.dp_g1,
                SdSubscriptionGeneration(self.gen_g1),
                Some(SdSubscriptionAttemptState {
                    attempt: SdSubscriptionAttempt(1),
                    pre_ack_eligible: true,
                }),
                &mut ca,
            );
        }
        if dp[&2] != self.dp_g2 {
            self.dp_g2 = dp[&2];
            self.gen_g2 = self.gen_g1.max(self.gen_g2) + 1;
            self.g2_acked = false;
            self.ledger.bind_dynamic_group(
                2,
                self.dp_g2,
                SdSubscriptionGeneration(self.gen_g2),
                Some(SdSubscriptionAttemptState {
                    attempt: SdSubscriptionAttempt(1),
                    pre_ack_eligible: true,
                }),
                &mut ca,
            );
        }
    }

    fn apply_group_ack(
        &mut self,
        members: &[EventMemberSpec],
        group: u16,
        gen_id: u64,
        attempt: u64,
        sample_admitted: Option<(u64, u64)>,
        inject_drop_flush: bool,
    ) {
        let live = self.live_handles();
        let mut ca = Vec::new();
        let applied = self.ledger.on_sd_subscription_state(
            members,
            group,
            SdSubscriptionGeneration(gen_id),
            SdSubscriptionAttempt(attempt),
            SdSubState::Active,
            &live,
            &mut ca,
        );
        if !applied {
            self.missing_active_status = true;
        }
        let actions_iter: Vec<ConsumerAction> = if inject_drop_flush { Vec::new() } else { ca };
        let mut got_active = false;
        let mut actual_flush: BTreeSet<HandleId> = BTreeSet::new();
        for a in actions_iter {
            match a {
                ConsumerAction::SetStatus {
                    state: SubscriptionStatus::Active,
                    ..
                } => got_active = true,
                ConsumerAction::FlushPendingSample { recipients, .. } => {
                    for h in recipients {
                        if !self.pre_ack_admitted_handles.contains(&h) || !live.contains(&h) {
                            self.illegal_transfer = true;
                        }
                        actual_flush.insert(h);
                    }
                }
                _ => {}
            }
        }
        if !got_active && !inject_drop_flush {
            self.missing_active_status = true;
        }
        let expected_flush: BTreeSet<HandleId> = if self.sample_buffered_pre_ack
            && !self.sample_flushed
            && sample_admitted == Some((gen_id, attempt))
        {
            self.pre_ack_admitted_handles
                .intersection(&live)
                .copied()
                .collect()
        } else {
            BTreeSet::new()
        };
        if actual_flush != expected_flush {
            self.missing_required_flush = true;
        }
        if !actual_flush.is_empty() {
            self.sample_flushed = true;
            self.flushed_recipients.extend(actual_flush);
        }
    }

    fn key(&self) -> SharedSubKey {
        SharedSubKey {
            c1_present: self.c1_present,
            c1_left: self.c1_left,
            c2_reentered: self.c2_reentered,
            sample_arrived: self.sample_arrived,
            sample_buffered_pre_ack: self.sample_buffered_pre_ack,
            sample_admitted_g1: self.sample_admitted_g1,
            sample_admitted_g2: self.sample_admitted_g2,
            sample_flushed: self.sample_flushed,
            attempt_replaced: self.attempt_replaced,
            g1_acked: self.g1_acked,
            g2_acked: self.g2_acked,
            gen_g1: self.gen_g1,
            gen_g2: self.gen_g2,
            attempt_g1: self.attempt_g1,
            pending_count: self.ledger.pending_sample_count(),
            active_groups: self.ledger.active_groups().clone(),
            pre_ack_admitted_handles: self.pre_ack_admitted_handles.clone(),
            flushed_recipients: self.flushed_recipients.clone(),
            live_delivered_recipients: self.live_delivered_recipients.clone(),
            missing_required_flush: self.missing_required_flush,
            illegal_transfer: self.illegal_transfer,
            missing_active_status: self.missing_active_status,
        }
    }

    fn enabled(&self) -> Vec<(SharedSubStep, String)> {
        let mut out = Vec::new();
        if !self.sample_arrived {
            out.push((SharedSubStep::SampleEvB, "sample:evB".to_owned()));
        }
        if self.c1_present && !self.c1_left {
            out.push((SharedSubStep::C1Leave, "c1:leave".to_owned()));
        }
        if !self.c2_reentered {
            out.push((SharedSubStep::C2ReenterH3, "c2:reenter_h3".to_owned()));
        }
        if !self.attempt_replaced && !self.g1_acked {
            out.push((
                SharedSubStep::ReplaceAttemptG1,
                "sd:replace_attempt_g1".to_owned(),
            ));
        }
        if !self.g1_acked {
            out.push((SharedSubStep::AckG1, "sd:ack_g1".to_owned()));
        }
        if !self.g2_acked {
            out.push((SharedSubStep::AckG2, "sd:ack_g2".to_owned()));
        }
        out
    }
}

fn classify_shared_sub_transition(
    before: &SharedSubWorld,
    step: &SharedSubStep,
    after: &SharedSubWorld,
) -> Result<Option<&'static str>, &'static str> {
    Ok(match step {
        SharedSubStep::SampleEvB => Some(if after.sample_buffered_pre_ack {
            "sample_buffered_pre_ack"
        } else {
            "sample_delivered_live"
        }),
        SharedSubStep::C1Leave => Some("c1_left"),
        SharedSubStep::C2ReenterH3 => Some("c2_reentered"),
        SharedSubStep::ReplaceAttemptG1 => Some("g1_attempt_replaced"),
        SharedSubStep::AckG1 => Some(if !before.sample_flushed && after.sample_flushed {
            "g1_ack_flushed_sample"
        } else {
            "g1_acked"
        }),
        SharedSubStep::AckG2 => Some(if !before.sample_flushed && after.sample_flushed {
            "g2_ack_flushed_sample"
        } else {
            "g2_acked"
        }),
    })
}

fn check_shared_sub_state(
    w: &SharedSubWorld,
    is_terminal: bool,
    path: &[String],
) -> Result<TerminalKindReport, ModelViolation> {
    if w.illegal_transfer {
        return Err(ModelViolation {
            model: "SharedSubscription",
            property: "no_historical_sample_transfer",
            detail: format!(
                "pre_ack sample delivered outside admitted∩live set: admitted={:?} c1={} c2_reentered={}",
                w.pre_ack_admitted_handles, w.c1_present, w.c2_reentered
            ),
            schedule: path.to_vec(),
        });
    }
    if w.missing_required_flush {
        return Err(ModelViolation {
            model: "SharedSubscription",
            property: "required_pre_ack_flush_delivered",
            detail: format!(
                "expected pre-ACK flush or live delivery missing/mismatched: admitted={:?} flushed={:?}",
                w.pre_ack_admitted_handles, w.flushed_recipients
            ),
            schedule: path.to_vec(),
        });
    }
    if w.missing_active_status {
        return Err(ModelViolation {
            model: "SharedSubscription",
            property: "active_status_projected_on_ack",
            detail: "Active SetStatus missing after valid SD ACK".to_owned(),
            schedule: path.to_vec(),
        });
    }
    if is_terminal && w.ledger.pending_sample_count() != 0 {
        return Err(ModelViolation {
            model: "SharedSubscription",
            property: "no_stale_pending_sample_retained_after_ack",
            detail: format!("pending_sample_count={}", w.ledger.pending_sample_count()),
            schedule: path.to_vec(),
        });
    }
    Ok(TerminalKindReport::QuiescentOk)
}

/// Exhaustively check shared subscription across 2 consumers, 2 overlapping eventgroups
/// (`G1={evA, evB, fieldN}`, `G2={evB, evC}`), and 1 pre-ACK sample interleaved with
/// consumer leave, consumer re-enter, SD ACK, and attempt replacement using REAL
/// `ServiceRegistry` and `ConsumerGroupLedger`.
pub fn check_shared_subscription_model() -> Result<ModelReport, ModelViolation> {
    check_shared_subscription_model_opts(false, false)
}

/// Configurable entry point supporting unpruned equivalence verification
/// (`disable_dedup = true`) and negative self-check (`inject_drop_flush = true`).
pub fn check_shared_subscription_model_opts(
    disable_dedup: bool,
    inject_drop_flush: bool,
) -> Result<ModelReport, ModelViolation> {
    let dom = DomainServiceKey::new("ecu", 0x1234, 1, 1);
    let members = shared_sub_members();

    let replay = move |prefix: &[SharedSubStep]| -> SharedSubWorld {
        let (mut reg, mut w) = init_shared_sub(&dom, &members);
        for &step in prefix {
            w.apply_step(step, &mut reg, &dom, &members, inject_drop_flush);
        }
        w
    };

    run_bfs_prefix(
        "SharedSubscription",
        "2 consumers (c1={evA,evB,fieldN}, c2={evB,evC}), 2 overlapping groups G1/G2, 1 pre-ACK evB sample, c1 leave, c2 leave+re-enter (HandleId 3), G1 attempt replacement, G1/G2 ACKs; max_depth=10".to_owned(),
        vec![
            ("sample:pre_ack_evB", "ConsumerGroupLedger::on_notification"),
            ("c1:leave", "ServiceRegistry::release + ConsumerGroupLedger::sync_groups_and_events"),
            ("c2:replace_h2_with_h3", "ServiceRegistry::release(h2) + register_subscription(h3)"),
            ("sd:replace_attempt_g1", "ConsumerGroupLedger::sync_group_attempt(attempt=2)"),
            ("sd:ack_g1/g2", "ConsumerGroupLedger::on_sd_subscription_state(Active)"),
        ],
        vec![
            "Finite subscription transitions; ACK eventually arrives for live attempts",
            "Demand period computed strictly by ServiceRegistry",
        ],
        vec![
            "32-entry pending buffer overflow (verified in integrated_simulation and dynamic_field_capacity.py)",
            "4-bit SD Counter wraparound across 32+ cycles (verified in integrated_simulation)",
        ],
        10,
        65_536,
        disable_dedup,
        replay,
        SharedSubWorld::key,
        SharedSubWorld::enabled,
        classify_shared_sub_transition,
        check_shared_sub_state,
    )
}

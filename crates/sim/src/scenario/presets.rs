//! Built-in baseline, single-fault control, composite 5-fault, and tie-race
//! scenario presets.

use super::{
    BudgetLimits, ConsumerSlot, DirectGrantMode, EventKind, FaultKind, FaultRule, FaultTarget,
    NodeId, ScenarioStep, SimAction, SimScenario, SimTransport, TopologySpec,
};
use crate::TieOrder;

fn push_steps(scenario: &mut SimScenario, actions: impl IntoIterator<Item = SimAction>) {
    let start_id = scenario.steps.len() as u64 + 1;
    for (action_id, action) in (start_id..).zip(actions) {
        scenario.steps.push(ScenarioStep { action_id, action });
    }
}

fn composite_post_recovery_steps() -> Vec<SimAction> {
    vec![
        SimAction::PublishEvent {
            event: EventKind::EvA,
            payload_len: 48,
            tag: 0x99,
            extra_delay_us: 0,
        },
        SimAction::FieldSetter {
            op_label: 23,
            consumer: ConsumerSlot::RemoteC1,
            tag: 0xA5,
            succeed: true,
            complete_after_us: 5_000,
        },
        SimAction::AdvanceUs { delta_us: 20_000 },
        SimAction::FieldGet {
            op_label: 26,
            consumer: ConsumerSlot::RemoteC1,
            timeout_ms: 500,
        },
        SimAction::CallMethod {
            op_label: 24,
            consumer: ConsumerSlot::RemoteC2,
            transport: SimTransport::Tcp,
            fire_and_forget: true,
            payload_len: 80,
            timeout_ms: 500,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        },
        SimAction::CallMethod {
            op_label: 25,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Tcp,
            fire_and_forget: false,
            payload_len: 140,
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        },
        SimAction::CallMethod {
            op_label: 27,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Udp,
            fire_and_forget: false,
            payload_len: 3_000,
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        },
        SimAction::IsolatedDomainPulse { payload_len: 64 },
        SimAction::AdvanceUs { delta_us: 120_000 },
    ]
}

impl SimScenario {
    /// Fault-free integrated baseline scenario exercising the complete closed loop:
    /// Offer -> Subscribe (overlapping G1/G2 + Field) -> Field initial + Setter ->
    /// UDP RR (incl. 3-segment TP) + TCP RR + FF + local direct + isolated ECU-C.
    pub fn fault_free_baseline(tie_order: TieOrder) -> Self {
        let mut s = Self {
            name: "fault-free-baseline".to_owned(),
            seed: 0x05_0001,
            tie_order,
            topology: TopologySpec::default(),
            budgets: BudgetLimits::default(),
            delay_samples_ms: vec![10, 20, 15, 25],
            faults: Vec::new(),
            steps: Vec::new(),
        };
        push_steps(
            &mut s,
            [
                SimAction::StartProviders { with_p2: true },
                SimAction::AdvanceUs { delta_us: 30_000 },
                SimAction::Subscribe {
                    label: 1,
                    consumer: ConsumerSlot::RemoteC1,
                    events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
                },
                SimAction::Subscribe {
                    label: 2,
                    consumer: ConsumerSlot::RemoteC2,
                    events: vec![EventKind::EvB, EventKind::EvC],
                },
                SimAction::Subscribe {
                    label: 3,
                    consumer: ConsumerSlot::LocalA,
                    events: vec![EventKind::EvA, EventKind::FieldNotifier],
                },
                SimAction::AdvanceUs { delta_us: 150_000 },
                SimAction::PublishEvent {
                    event: EventKind::EvA,
                    payload_len: 48,
                    tag: 0x11,
                    extra_delay_us: 0,
                },
                SimAction::PublishEvent {
                    event: EventKind::EvB,
                    payload_len: 64,
                    tag: 0x22,
                    extra_delay_us: 0,
                },
                SimAction::PublishEvent {
                    event: EventKind::FieldNotifier,
                    payload_len: 3_200,
                    tag: 0x33,
                    extra_delay_us: 0,
                },
                SimAction::PublishEvent {
                    event: EventKind::EvC,
                    payload_len: 32,
                    tag: 0x44,
                    extra_delay_us: 0,
                },
                SimAction::AdvanceUs { delta_us: 50_000 },
                SimAction::FieldSetter {
                    op_label: 10,
                    consumer: ConsumerSlot::RemoteC1,
                    tag: 0x55,
                    succeed: true,
                    complete_after_us: 5_000,
                },
                SimAction::AdvanceUs { delta_us: 20_000 },
                SimAction::FieldGet {
                    op_label: 15,
                    consumer: ConsumerSlot::RemoteC1,
                    timeout_ms: 500,
                },
                SimAction::CallMethod {
                    op_label: 11,
                    consumer: ConsumerSlot::RemoteC1,
                    transport: SimTransport::Udp,
                    fire_and_forget: false,
                    payload_len: 3_600, // 3-segment UDP TP RR
                    timeout_ms: 800,
                    use_direct: false,
                    reply_rc: 0,
                    fine_shift_ns: 0,
                },
                SimAction::CallMethod {
                    op_label: 12,
                    consumer: ConsumerSlot::RemoteC2,
                    transport: SimTransport::Tcp,
                    fire_and_forget: false,
                    payload_len: 512,
                    timeout_ms: 800,
                    use_direct: false,
                    reply_rc: 0,
                    fine_shift_ns: 0,
                },
                SimAction::CallMethod {
                    op_label: 13,
                    consumer: ConsumerSlot::RemoteC2,
                    transport: SimTransport::Tcp,
                    fire_and_forget: true,
                    payload_len: 96,
                    timeout_ms: 500,
                    use_direct: false,
                    reply_rc: 0,
                    fine_shift_ns: 0,
                },
                SimAction::StartDirectProvider {
                    mode: DirectGrantMode::Mixed,
                },
                SimAction::CallDirect {
                    op_label: 14,
                    fire_and_forget: false,
                    payload_len: 128,
                    timeout_ms: 500,
                    reply_rc: 0,
                },
                SimAction::IsolatedDomainPulse { payload_len: 64 },
                SimAction::AdvanceUs { delta_us: 100_000 },
            ],
        );
        s
    }

    /// Required Stage 5 composite fault-injection timeline injecting all 5 mandatory
    /// faults on one timeline:
    /// 1. Dropped Subscribe ACK (triggers SD retry + recovery)
    /// 2. Provider restart (ECU-A reboot while old notification is still in flight)
    /// 3. Late stale notification (pre-restart notification arrives after reboot -> dropped)
    /// 4. TCP short write (TCP RR frame split into 7-byte chunks + WouldBlock)
    /// 5. UDP TP out-of-order (3-segment >1400B UDP TP call & Field notification reordered)
    pub fn composite_fault_timeline(tie_order: TieOrder) -> Self {
        let mut s = Self {
            name: "composite-fault-timeline".to_owned(),
            seed: 0x05_c0de,
            tie_order,
            topology: TopologySpec {
                offer_ttl_secs: 4,
                cyclic_offer_ms: 800,
                sub_ttl_secs: 3,
                retry_delay_ms: 120,
                retry_max: 3,
                allow_local_direct: true,
                dtls_enabled: false,
            },
            budgets: BudgetLimits::default(),
            delay_samples_ms: vec![10, 10, 10, 10],
            faults: vec![
                FaultRule {
                    id: 1,
                    target: FaultTarget::SdSubscribeAck,
                    occurrence: 1,
                    max_hits: 1,
                    kind: FaultKind::DropWire,
                },
                FaultRule {
                    id: 2,
                    target: FaultTarget::TcpStreamFrame,
                    occurrence: 1,
                    max_hits: 2,
                    kind: FaultKind::TcpShortWrite(7),
                },
                FaultRule {
                    id: 3,
                    target: FaultTarget::UdpTpMessage,
                    occurrence: 1,
                    max_hits: 2,
                    kind: FaultKind::ReorderTp,
                },
            ],
            steps: Vec::new(),
        };

        // 1. Start cooperative providers (p1 + p2), discover, subscribe c1 (G1+G2) & c2 (G2) & local-a.
        // 2. TCP short write on RR + UDP TP out-of-order on 3-segment RR & Field notification.
        // 3. Emit an old notification with extra wire delay (120ms), then immediately restart ECU-A.
        push_steps(
            &mut s,
            [
                SimAction::StartProviders { with_p2: true },
                SimAction::AdvanceUs { delta_us: 30_000 },
                SimAction::Subscribe {
                    label: 1,
                    consumer: ConsumerSlot::RemoteC1,
                    events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
                },
                SimAction::Subscribe {
                    label: 2,
                    consumer: ConsumerSlot::RemoteC2,
                    events: vec![EventKind::EvB, EventKind::EvC],
                },
                SimAction::Subscribe {
                    label: 3,
                    consumer: ConsumerSlot::LocalA,
                    events: vec![EventKind::EvA, EventKind::FieldNotifier],
                },
                // Wait past 1st dropped Subscribe ACK + SD retry_delay_ms (120ms) so ACK #2 succeeds!
                SimAction::AdvanceUs { delta_us: 350_000 },
                SimAction::CallMethod {
                    op_label: 20,
                    consumer: ConsumerSlot::RemoteC1,
                    transport: SimTransport::Tcp,
                    fire_and_forget: false,
                    payload_len: 180,
                    timeout_ms: 900,
                    use_direct: false,
                    reply_rc: 0,
                    fine_shift_ns: 0,
                },
                SimAction::CallMethod {
                    op_label: 21,
                    consumer: ConsumerSlot::RemoteC1,
                    transport: SimTransport::Udp,
                    fire_and_forget: false,
                    payload_len: 3_500, // 3 segments (1392 + 1392 + 716) reordered by Fault #3!
                    timeout_ms: 900,
                    use_direct: false,
                    reply_rc: 0,
                    fine_shift_ns: 0,
                },
                SimAction::PublishEvent {
                    event: EventKind::FieldNotifier,
                    payload_len: 3_100, // 3 segments reordered by Fault #3!
                    tag: 0x71,
                    extra_delay_us: 0,
                },
                SimAction::StartDirectProvider {
                    mode: DirectGrantMode::Mixed,
                },
                SimAction::CallDirect {
                    op_label: 22,
                    fire_and_forget: false,
                    payload_len: 64,
                    timeout_ms: 500,
                    reply_rc: 0,
                },
                SimAction::AdvanceUs { delta_us: 100_000 },
                SimAction::PublishEvent {
                    event: EventKind::EvA,
                    payload_len: 40,
                    tag: 0xEE,
                    extra_delay_us: 120_000,
                },
                SimAction::AdvanceUs { delta_us: 10_000 },
                SimAction::RestartNode { node: NodeId::EcuA },
                SimAction::AdvanceUs { delta_us: 20_000 },
                SimAction::StartProviders { with_p2: true },
                SimAction::AdvanceUs { delta_us: 350_000 },
            ],
        );

        // 4. Verify post-recovery delivery of fresh Event, Field Setter + Getter, RR, FF, TP, and isolated ECU-C.
        push_steps(&mut s, composite_post_recovery_steps());
        s
    }

    /// Single-fault isolated control variants so no fault masks another's coverage.
    pub fn single_fault_control(which: &str, tie_order: TieOrder) -> Self {
        let mut base = Self::fault_free_baseline(tie_order);
        base.name = format!("single-fault-{which}");
        match which {
            "drop-ack" => {
                base.topology.retry_delay_ms = 120;
                base.faults.push(FaultRule {
                    id: 1,
                    target: FaultTarget::SdSubscribeAck,
                    occurrence: 1,
                    max_hits: 1,
                    kind: FaultKind::DropWire,
                });
                // Extra time after subscribe for retry ACK to land before publish.
                base.steps[5] = ScenarioStep {
                    action_id: base.steps[5].action_id,
                    action: SimAction::AdvanceUs { delta_us: 350_000 },
                };
            }
            "provider-restart" => {
                push_steps(
                    &mut base,
                    [
                        SimAction::RestartNode { node: NodeId::EcuA },
                        SimAction::StartProviders { with_p2: true },
                        SimAction::AdvanceUs { delta_us: 350_000 },
                        SimAction::PublishEvent {
                            event: EventKind::EvA,
                            payload_len: 40,
                            tag: 0xAB,
                            extra_delay_us: 0,
                        },
                        SimAction::AdvanceUs { delta_us: 50_000 },
                    ],
                );
            }
            "late-stale-notif" => {
                push_steps(
                    &mut base,
                    [
                        SimAction::PublishEvent {
                            event: EventKind::EvA,
                            payload_len: 32,
                            tag: 0xCD,
                            extra_delay_us: 80_000,
                        },
                        SimAction::Unsubscribe { label: 1 },
                        SimAction::AdvanceUs { delta_us: 120_000 },
                    ],
                );
            }
            "tcp-short-write" => {
                base.faults.push(FaultRule {
                    id: 1,
                    target: FaultTarget::TcpStreamFrame,
                    occurrence: 1,
                    max_hits: 2,
                    kind: FaultKind::TcpShortWrite(9),
                });
            }
            "udp-tp-reorder" => {
                base.faults.push(FaultRule {
                    id: 1,
                    target: FaultTarget::UdpTpMessage,
                    occurrence: 1,
                    max_hits: 2,
                    kind: FaultKind::ReorderTp,
                });
            }
            "local-sd-send-fail" => {
                base.faults.push(FaultRule {
                    id: 1,
                    target: FaultTarget::LocalSdSendA,
                    occurrence: 1,
                    max_hits: 1,
                    kind: FaultKind::LocalSendWouldBlock,
                });
                base.faults.push(FaultRule {
                    id: 2,
                    target: FaultTarget::LocalSdSendA,
                    occurrence: 2,
                    max_hits: 1,
                    kind: FaultKind::LocalSendFailed,
                });
            }
            _ => panic!("unknown single fault control '{which}'"),
        }
        base
    }

    /// Scenario with genuine simultaneous causally-independent events at the exact same
    /// `MonoTime` so changing `TieOrder` (`fifo`, `lifo`, `seeded:37`) visits distinct branches.
    pub fn simultaneous_tie_race(tie_order: TieOrder) -> Self {
        let mut s = Self::fault_free_baseline(tie_order);
        s.name = "simultaneous-tie-race".to_owned();
        push_steps(
            &mut s,
            [
                SimAction::SimultaneousRace {
                    op_label: 901,
                    timeout_ms: 50,
                },
                SimAction::AdvanceUs { delta_us: 60_000 },
            ],
        );
        s
    }
}

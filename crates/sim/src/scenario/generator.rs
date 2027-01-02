//! Deterministic PRNG scenario generator and bounded fuzz-byte interpreter.

use super::{
    BudgetLimits, ConsumerSlot, EventKind, FaultKind, FaultRule, FaultTarget, NodeId, ScenarioStep,
    SimAction, SimScenario, SimTransport, TopologySpec,
};
use crate::{Prng, TieOrder};

struct FuzzBuilder {
    scenario: SimScenario,
    next_action_id: u64,
    live_subs: Vec<u32>,
    next_sub_label: u32,
    live_ops: Vec<u32>,
    next_op_label: u32,
}

impl FuzzBuilder {
    fn push(&mut self, action: SimAction) {
        self.scenario.steps.push(ScenarioStep {
            action_id: self.next_action_id,
            action,
        });
        self.next_action_id += 1;
    }

    fn bootstrap(&mut self) {
        self.push(SimAction::StartProviders { with_p2: true });
        self.push(SimAction::AdvanceUs { delta_us: 25_000 });
        let sub1 = self.next_sub_label;
        self.next_sub_label += 1;
        self.live_subs.push(sub1);
        self.push(SimAction::Subscribe {
            label: sub1,
            consumer: ConsumerSlot::RemoteC1,
            events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
        });
        let sub2 = self.next_sub_label;
        self.next_sub_label += 1;
        self.live_subs.push(sub2);
        self.push(SimAction::Subscribe {
            label: sub2,
            consumer: ConsumerSlot::RemoteC2,
            events: vec![EventKind::EvB, EventKind::EvC],
        });
        self.push(SimAction::AdvanceUs { delta_us: 200_000 });
    }

    fn push_decoded_step(&mut self, op: u8, arg1: u8, arg2: u8) {
        match op {
            0 => {
                let ms = u64::from((arg1 % 80) + 1);
                self.push(SimAction::AdvanceUs {
                    delta_us: ms * 1_000,
                });
            }
            1 => self.push_publish_step(arg1, arg2),
            2 | 3 => self.push_call_step(arg1, arg2),
            4 => {
                if !self.live_ops.is_empty() {
                    let idx = usize::from(arg1) % self.live_ops.len();
                    let label = self.live_ops[idx];
                    self.push(SimAction::CancelCall { op_label: label });
                }
            }
            5 => self.push_subscribe_step(arg1, arg2),
            6 => {
                if !self.live_subs.is_empty() {
                    let idx = usize::from(arg1) % self.live_subs.len();
                    let label = self.live_subs.remove(idx);
                    self.push(SimAction::Unsubscribe { label });
                }
            }
            7 => {
                let label = self.next_op_label;
                self.next_op_label += 1;
                self.live_ops.push(label);
                self.push(SimAction::FieldSetter {
                    op_label: label,
                    consumer: if arg1 & 1 == 0 {
                        ConsumerSlot::RemoteC1
                    } else {
                        ConsumerSlot::RemoteC2
                    },
                    tag: arg2,
                    succeed: (arg1 & 2) == 0,
                    complete_after_us: u64::from((arg1 % 5) + 1) * 2_000,
                });
            }
            8 => {
                if (arg1 & 1) == 0 {
                    self.push(SimAction::WithdrawP2);
                } else {
                    self.push(SimAction::RestoreP2);
                }
            }
            9 => self.push(SimAction::SetDomainPaused {
                node: NodeId::EcuA,
                paused: (arg1 & 1) != 0,
            }),
            10 => self.push(SimAction::SetLinkReadiness {
                node: if (arg1 & 1) == 0 {
                    NodeId::EcuB
                } else {
                    NodeId::EcuA
                },
                tcp_ready: (arg2 & 1) == 0,
                udp_ready: (arg2 & 2) == 0,
                sec_ready: (arg2 & 4) == 0,
            }),
            11 => {
                self.push(SimAction::RestartNode { node: NodeId::EcuA });
                self.push(SimAction::StartProviders { with_p2: true });
            }
            12 => self.push(SimAction::IsolatedDomainPulse {
                payload_len: 32 + usize::from(arg1 % 64),
            }),
            13 => {
                let label = self.next_op_label;
                self.next_op_label += 1;
                self.live_ops.push(label);
                self.push(SimAction::SimultaneousRace {
                    op_label: label,
                    timeout_ms: 25,
                });
            }
            14 => self.push(SimAction::UpdateEffectiveGroups {
                mode: arg1 % 3,
                reject_budget: (arg2 & 1) != 0,
            }),
            _ => self.push(SimAction::DirectControl {
                hard_revoke: (arg1 & 1) != 0,
            }),
        }
    }

    fn push_publish_step(&mut self, arg1: u8, arg2: u8) {
        let ev = match arg1 % 4 {
            0 => EventKind::EvA,
            1 => EventKind::EvB,
            2 => EventKind::FieldNotifier,
            _ => EventKind::EvC,
        };
        let payload_len = match arg2 % 5 {
            0 => 24,
            1 => 1399,
            2 => 1400,
            3 => 1401,
            _ => 3_100,
        };
        let extra_delay_us = if (arg2 & 0x80) != 0 { 40_000 } else { 0 };
        self.push(SimAction::PublishEvent {
            event: ev,
            payload_len,
            tag: arg1,
            extra_delay_us,
        });
    }

    fn push_call_step(&mut self, arg1: u8, arg2: u8) {
        let consumer = match arg1 % 4 {
            0 => ConsumerSlot::RemoteC1,
            1 => ConsumerSlot::RemoteC2,
            2 => ConsumerSlot::LocalA,
            _ => ConsumerSlot::RemoteC3,
        };
        let transport = if (arg1 & 4) != 0 {
            SimTransport::Tcp
        } else {
            SimTransport::Udp
        };
        let ff = (arg1 & 8) != 0;
        let use_direct = consumer == ConsumerSlot::LocalA && (arg1 & 16) != 0;
        let payload_len = match arg2 % 5 {
            0 => 32,
            1 => 1399,
            2 => 1400,
            3 => 1401,
            _ => 3_200,
        };
        let reply_rc = if !ff && (arg2 & 0x40) != 0 { 0x01 } else { 0 };
        let fine_shift_ns = if !ff && !use_direct && (arg2 & 0x80) != 0 {
            -1
        } else {
            0
        };
        let label = self.next_op_label;
        self.next_op_label += 1;
        self.live_ops.push(label);
        self.push(SimAction::CallMethod {
            op_label: label,
            consumer,
            transport,
            fire_and_forget: ff,
            payload_len,
            timeout_ms: 40 + u64::from(arg1 % 120) * 5,
            use_direct,
            reply_rc,
            fine_shift_ns,
        });
    }

    fn push_subscribe_step(&mut self, arg1: u8, arg2: u8) {
        let consumer = match arg1 % 4 {
            0 => ConsumerSlot::RemoteC1,
            1 => ConsumerSlot::RemoteC2,
            2 => ConsumerSlot::RemoteC3,
            _ => ConsumerSlot::LocalA,
        };
        let events = match arg2 % 5 {
            0 => vec![EventKind::EvA],
            1 => vec![EventKind::EvB],
            2 => vec![EventKind::EvC],
            3 => vec![EventKind::EvA, EventKind::FieldNotifier],
            _ => vec![EventKind::EvA, EventKind::EvB, EventKind::EvC],
        };
        let label = self.next_sub_label;
        self.next_sub_label += 1;
        self.live_subs.push(label);
        self.push(SimAction::Subscribe {
            label,
            consumer,
            events,
        });
    }
}

fn decode_fuzz_faults(fault_bits: u8) -> Vec<FaultRule> {
    let mut faults = Vec::new();
    let mut fid = 1u32;
    let rules = [
        (1, FaultTarget::SdSubscribeAck, 1, FaultKind::DropWire),
        (2, FaultTarget::UdpTpMessage, 2, FaultKind::ReorderTp),
        (
            4,
            FaultTarget::TcpStreamFrame,
            2,
            FaultKind::TcpShortWrite(11),
        ),
        (8, FaultTarget::UdpNotification, 1, FaultKind::Duplicate),
        (
            16,
            FaultTarget::LocalSdSendA,
            1,
            FaultKind::LocalSendWouldBlock,
        ),
    ];
    for (bit, target, max_hits, kind) in rules {
        if (fault_bits & bit) != 0 {
            faults.push(FaultRule {
                id: fid,
                target,
                occurrence: 1,
                max_hits,
                kind,
            });
            fid += 1;
        }
    }
    faults
}

impl SimScenario {
    /// Deterministic PRNG scenario generator for multi-seed sweeps (`SOMEIPX_SIM_SEEDS` / `STEPS`).
    pub fn generate(seed: u64, steps: usize, tie_order: TieOrder) -> Self {
        let mut rng = Prng::new(seed);
        let mut bytes = Vec::with_capacity(steps.saturating_mul(5).max(32));
        for _ in 0..steps.saturating_mul(5).max(32) {
            bytes.push((rng.next_u64() & 0xff) as u8);
        }
        let mut scenario =
            Self::from_fuzz_bytes_with_limits(&bytes, steps.clamp(16, 512), tie_order);
        scenario.name = format!("seed-0x{seed:016x}");
        scenario.seed = seed;
        scenario
    }

    /// Shared bounded fuzz-byte interpreter used identically by `integrated_stateful`
    /// fuzz target and random sweeps. Always establishes a realistic active baseline
    /// (providers + subscriptions) before executing random mutations so fuzzing spends
    /// coverage in established service, confirmed subscription, in-flight call/TP/TCP,
    /// and direct-channel states rather than stalling in empty states.
    pub fn from_fuzz_bytes(data: &[u8]) -> Self {
        Self::from_fuzz_bytes_with_limits(data, 64, TieOrder::Fifo)
    }

    pub fn from_fuzz_bytes_with_limits(data: &[u8], max_steps: usize, tie_order: TieOrder) -> Self {
        let mut pos = 0usize;
        let read_byte = |p: &mut usize| -> u8 {
            if *p < data.len() {
                let b = data[*p];
                *p += 1;
                b
            } else {
                0
            }
        };

        let dtls_enabled = (read_byte(&mut pos) & 0x07) == 1;
        let fault_bits = read_byte(&mut pos);
        let faults = decode_fuzz_faults(fault_bits);

        let scenario = Self {
            name: "fuzz-interpreted".to_owned(),
            seed: u64::from(fault_bits),
            tie_order,
            topology: TopologySpec {
                offer_ttl_secs: 4,
                cyclic_offer_ms: 800,
                sub_ttl_secs: 3,
                retry_delay_ms: 120,
                retry_max: 2,
                allow_local_direct: true,
                dtls_enabled,
            },
            budgets: BudgetLimits::default(),
            delay_samples_ms: vec![10, 15, 20, 5],
            faults,
            steps: Vec::new(),
        };

        let mut builder = FuzzBuilder {
            scenario,
            next_action_id: 1,
            live_subs: Vec::new(),
            next_sub_label: 1,
            live_ops: Vec::new(),
            next_op_label: 100,
        };

        // Bootstrap realistic active state (cooperative providers + overlapping subscriptions).
        let bootstrap_steps = 5usize;
        builder.bootstrap();

        let budget_steps = max_steps.saturating_sub(bootstrap_steps);
        for _ in 0..budget_steps {
            if pos >= data.len() {
                break;
            }
            let op = read_byte(&mut pos) % 16;
            let arg1 = read_byte(&mut pos);
            let arg2 = read_byte(&mut pos);
            builder.push_decoded_step(op, arg1, arg2);
        }
        builder.scenario
    }
}

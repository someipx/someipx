//! Fault and topology control actions: domain pause, link readiness, node
//! restart, isolated-domain pulse, simultaneous tie-race, and effective-group
//! configuration updates.

use super::IntegratedWorld;
use super::types::{
    ECU_C_SD, ECU_C_UDP_PORT, ISO_SUB_LABEL, MAIN_MINOR, MAIN_SERVICE_ID, METHOD_UDP_RR,
    SESS_ISO_C, SESS_ISO_P, SESS_LOCAL_A, SESS_P1, WorldEvent, WorldFailure, default_event_members,
    ipv4_octets, iso_domain_key, main_domain_key, main_wire_key,
};
use crate::oracle::OracleCallOutcome;
use crate::payload_digest;
use crate::scenario::{ConsumerSlot, EventKind, NodeId};
use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CentralizedCallRecord, SendGate,
};
use someipx_protocol::id::{HandleId, ProviderTransport};
use someipx_protocol::sd::{OfferConfig, OfferTiming};
use someipx_protocol::service::RegistrationKind;
use someipx_protocol::subscription::EventMemberSpec;
use someipx_protocol::time::{FineMonoTime, MonoDuration};
use someipx_wire::sd::OptionValue;
use std::collections::{BTreeMap, BTreeSet};

fn effective_groups_spec_for_mode(
    mode: u8,
) -> (BTreeMap<u16, BTreeSet<u16>>, Vec<EventMemberSpec>) {
    match mode {
        1 => (
            // Add group 3 to EvA (tests effective config expansion + optional budget rejection!).
            BTreeMap::from([
                (EventKind::EvA.event_id(), BTreeSet::from([1, 3])),
                (EventKind::EvB.event_id(), BTreeSet::from([1, 2])),
                (EventKind::FieldNotifier.event_id(), BTreeSet::from([1])),
                (EventKind::EvC.event_id(), BTreeSet::from([2])),
            ]),
            vec![
                EventMemberSpec {
                    id: EventKind::EvA.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([1, 3]),
                    is_field_notifier: false,
                },
                EventMemberSpec {
                    id: EventKind::EvB.event_id(),
                    transport: ProviderTransport::Tcp,
                    groups: BTreeSet::from([1, 2]),
                    is_field_notifier: false,
                },
                EventMemberSpec {
                    id: EventKind::FieldNotifier.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([1]),
                    is_field_notifier: true,
                },
                EventMemberSpec {
                    id: EventKind::EvC.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([2]),
                    is_field_notifier: false,
                },
            ],
        ),
        2 => (
            // Remove group 2 from EvB (tests config shrink while keeping G1 alive!).
            BTreeMap::from([
                (EventKind::EvA.event_id(), BTreeSet::from([1])),
                (EventKind::EvB.event_id(), BTreeSet::from([1])),
                (EventKind::FieldNotifier.event_id(), BTreeSet::from([1])),
                (EventKind::EvC.event_id(), BTreeSet::from([2])),
            ]),
            vec![
                EventMemberSpec {
                    id: EventKind::EvA.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([1]),
                    is_field_notifier: false,
                },
                EventMemberSpec {
                    id: EventKind::EvB.event_id(),
                    transport: ProviderTransport::Tcp,
                    groups: BTreeSet::from([1]),
                    is_field_notifier: false,
                },
                EventMemberSpec {
                    id: EventKind::FieldNotifier.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([1]),
                    is_field_notifier: true,
                },
                EventMemberSpec {
                    id: EventKind::EvC.event_id(),
                    transport: ProviderTransport::Udp,
                    groups: BTreeSet::from([2]),
                    is_field_notifier: false,
                },
            ],
        ),
        _ => (
            BTreeMap::from([
                (EventKind::EvA.event_id(), BTreeSet::from([1])),
                (EventKind::EvB.event_id(), BTreeSet::from([1, 2])),
                (EventKind::FieldNotifier.event_id(), BTreeSet::from([1])),
                (EventKind::EvC.event_id(), BTreeSet::from([2])),
            ]),
            default_event_members(),
        ),
    }
}

impl IntegratedWorld {
    pub(super) fn set_domain_paused(
        &mut self,
        node: NodeId,
        paused: bool,
    ) -> Result<(), WorldFailure> {
        if node == NodeId::EcuA {
            let empty = BTreeSet::new();
            let mut actions = Vec::new();
            if paused {
                self.ecu_a
                    .registry
                    .pause_domain("ecu", &empty, &empty, &mut actions);
                // Hard revoke local direct grants when domain pauses.
                self.revoke_local_direct(true)?;
            } else {
                self.ecu_a.registry.resume_domain("ecu", &mut actions);
            }
            self.record_trace(
                "ecu-a",
                "domain=ecu",
                if paused {
                    "pause_domain"
                } else {
                    "resume_domain"
                },
                format!(
                    "local_avail={}",
                    self.ecu_a.registry.local_available(&main_domain_key())
                ),
            )?;
        }
        Ok(())
    }

    pub(super) fn set_link_readiness(
        &mut self,
        node: NodeId,
        tcp_ready: bool,
        udp_ready: bool,
        sec_ready: bool,
    ) -> Result<(), WorldFailure> {
        match node {
            NodeId::EcuA => {
                if self.ecu_a.tcp_ready && !tcp_ready {
                    self.close_tcp_generation(self.tcp_conn_gen)?;
                }
                self.ecu_a.tcp_ready = tcp_ready;
                self.ecu_a.udp_ready = udp_ready;
                self.ecu_a.sec_ready = sec_ready;
            }
            NodeId::EcuB => {
                let was_tcp = self.ecu_b.tcp_ready;
                self.ecu_b.tcp_ready = tcp_ready;
                self.ecu_b.udp_ready = udp_ready;
                self.ecu_b.sec_ready = sec_ready;
                if was_tcp && !tcp_ready {
                    self.close_tcp_generation(self.tcp_conn_gen)?;
                }
            }
            NodeId::EcuC => {}
        }
        self.record_trace(
            node.as_str(),
            "link",
            "set_readiness",
            format!("tcp={tcp_ready},udp={udp_ready},sec={sec_ready}"),
        )
    }

    pub(super) fn restart_node(&mut self, node: NodeId) -> Result<(), WorldFailure> {
        match node {
            NodeId::EcuA => self.restart_ecu_a(),
            NodeId::EcuB => self.restart_ecu_b(),
            NodeId::EcuC => Ok(()),
        }
    }

    fn restart_ecu_a(&mut self) -> Result<(), WorldFailure> {
        // Node restart resets ONLY ECU-A's volatile state; already-in-flight
        // wire packets remain in `self.queue` and will arrive naturally!
        self.provider_restarts += 1;
        self.close_tcp_generation(self.tcp_conn_gen)?;
        let new_boot = self.ecu_a.boot + 1;

        // Terminate any local direct calls cleanly as Disconnected on restart.
        let pending_direct: Vec<u32> = self.direct_ops.keys().copied().collect();
        for op_label in pending_direct {
            self.direct_ops.remove(&op_label);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Disconnected,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "direct_call_a",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
        }
        let pending_race: Vec<u32> = self.race_ops.keys().copied().collect();
        for op_label in pending_race {
            self.race_ops.remove(&op_label);
            self.ecu_a.adm_local.remove_in_flight(u64::from(op_label));
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Disconnected,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "race_call",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
        }
        let local_sub_labels: Vec<u32> = self.ecu_a.local_subs.keys().copied().collect();
        for lbl in local_sub_labels {
            self.oracle.record_unsubscribe(lbl);
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "sub_a",
                    format!("label={lbl}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
        }

        self.ecu_a = Self::build_ecu_a(new_boot, &self.scenario);
        self.oracle.on_ecu_a_restart();
        self.record_trace(
            "ecu-a",
            format!("boot={new_boot}"),
            "restart_node",
            "volatile_state_reset_wire_preserved",
        )
    }

    fn restart_ecu_b(&mut self) -> Result<(), WorldFailure> {
        let new_boot = self.ecu_b.boot + 1;
        let now = self.now();
        self.invalidate_endpoints(now)?;
        let subs: Vec<u32> = self.ecu_b.subs.keys().copied().collect();
        for lbl in subs {
            self.oracle.record_unsubscribe(lbl);
            self.oracle
                .release_resource(self.step_index, now, "sub_b", format!("label={lbl}"), 1)
                .map_err(WorldFailure::Oracle)?;
        }
        self.ecu_b = Self::build_ecu_b(new_boot, &self.scenario);
        self.oracle.on_ecu_b_restart();
        self.record_trace(
            "ecu-b",
            format!("boot={new_boot}"),
            "restart_node",
            "volatile_state_reset",
        )
    }

    fn ensure_ecu_c_started(&mut self) {
        if self.ecu_c.provider_started {
            return;
        }
        let key = iso_domain_key();
        let wire_key = main_wire_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        self.ecu_c
            .registry
            .register_provide(
                HandleId(1),
                SESS_ISO_P,
                key.clone(),
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_c
            .registry
            .register(
                HandleId(2),
                SESS_ISO_P,
                RegistrationKind::Method {
                    service: key.clone(),
                    method: METHOD_UDP_RR,
                },
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_c
            .registry
            .register(
                HandleId(3),
                SESS_ISO_P,
                RegistrationKind::Event {
                    service: key.clone(),
                    event: EventKind::EvA.event_id(),
                },
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_c
            .registry
            .register_subscription(
                HandleId(4),
                SESS_ISO_C,
                key,
                BTreeSet::from([EventKind::EvA.event_id()]),
                BTreeSet::from([1]),
                None,
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_c.sub_handle = Some(HandleId(4));
        self.oracle
            .record_subscribe(ISO_SUB_LABEL, ConsumerSlot::IsolatedC, &[EventKind::EvA]);
        let offer_ep = vec![OptionValue::ipv4(
            ipv4_octets(ECU_C_SD),
            ECU_C_UDP_PORT,
            false,
            false,
        )];
        let _ = self.ecu_c.sd.provide(
            self.now(),
            wire_key,
            MAIN_MINOR,
            self.scenario.topology.offer_ttl_secs,
            offer_ep,
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 1,
                    cyclic_ms: self.scenario.topology.cyclic_offer_ms,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        );
        self.ecu_c.provider_started = true;
    }

    pub(super) fn isolated_domain_pulse(&mut self, payload_len: usize) -> Result<(), WorldFailure> {
        self.ensure_ecu_c_started();
        // Local publication in "ecu-isolated" must reach ONLY ECU-C (derived strictly from
        // `ecu_c.registry.local_publication_recipients`, never hardcoded!) and never bleed into
        // ECU-A or ECU-B despite identical numeric ServiceKey 0x1234/1/1.
        let key = iso_domain_key();
        let iso_payload: Vec<u8> = (0..payload_len)
            .map(|i| 0xC0u8.wrapping_add((i & 0xff) as u8))
            .collect();
        let recips =
            self.ecu_c
                .registry
                .local_publication_recipients(&key, EventKind::EvA.event_id(), &[]);
        let actual_labels: BTreeSet<u32> = recips
            .iter()
            .filter_map(|r| {
                self.ecu_c
                    .sub_handle
                    .filter(|&h| h == r.handle)
                    .map(|_| ISO_SUB_LABEL)
            })
            .collect();
        self.oracle
            .check_notification_delivery(
                self.step_index,
                self.now(),
                NodeId::EcuC,
                EventKind::EvA,
                0,
                true,
                &actual_labels,
                Some(&iso_payload),
                Some(&iso_payload),
            )
            .map_err(WorldFailure::Oracle)?;
        self.record_trace(
            "ecu-c",
            format!(
                "dom=ecu-isolated svc=0x{:04x} len={payload_len} hash=0x{:016x}",
                MAIN_SERVICE_ID,
                payload_digest(&iso_payload)
            ),
            "isolated_pulse",
            format!("recipients={actual_labels:?}"),
        )
    }

    pub(super) fn trigger_simultaneous_race(
        &mut self,
        op_label: u32,
        timeout_ms: u64,
    ) -> Result<(), WorldFailure> {
        // Schedule a causally independent reply AND cancel at the EXACT same MonoTime!
        // Switching TieOrder (`fifo`, `lifo`, `seeded:37`) changes which event fires first
        // while keeping both outcomes strictly legal single-winner terminations.
        let deadline = self
            .now()
            .saturating_add(MonoDuration::saturating_from_millis(timeout_ms.max(10)));
        let race_at = self.now().saturating_add(MonoDuration::from_micros(5_000));
        let token = self.ecu_a.next_call_token;
        self.ecu_a.next_call_token += 1;
        let op_id = u64::from(op_label);
        if self
            .ecu_a
            .adm_local
            .admit_operation(op_id, true, true, true, Some(0))
            != AdmitOpDecision::Admitted
        {
            return Ok(());
        }
        self.ecu_a.central_calls.insert(CentralizedCallRecord {
            token,
            caller: SESS_LOCAL_A,
            operation: op_id,
            handler: SESS_P1,
            handler_handle: HandleId(2),
            handler_is_remote: false,
            service: main_domain_key(),
            method: METHOD_UDP_RR,
            access_token: None,
            field_handle: None,
            field_e2e: false,
            deadline,
            slot: CallSlotState::new(
                CallMode::RequestResponse,
                SendGate::NotRequired,
                FineMonoTime::from_mono_time(deadline),
                false,
            ),
        });
        self.race_ops.insert(op_label, token);
        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                false,
                deadline,
                None,
                None,
            )
            .map_err(WorldFailure::Oracle)?;
        self.oracle
            .acquire_resource("race_call", format!("op={op_label}"), 1);

        // Schedule BOTH reply and cancel at exact same timestamp `race_at`!
        let ecu_a_boot = self.ecu_a.boot;
        self.schedule_event(
            race_at,
            8,
            WorldEvent::SimRaceReply {
                ecu_a_boot,
                op_label,
                token,
            },
        )?;
        self.schedule_event(
            race_at,
            8,
            WorldEvent::SimRaceCancel {
                ecu_a_boot,
                op_label,
            },
        )?;
        self.record_trace(
            "ecu-a",
            format!("race:op={op_label}"),
            "schedule_simultaneous_reply_and_cancel",
            format!("at={race_at}"),
        )
    }

    pub(super) fn update_effective_groups(
        &mut self,
        mode: u8,
        reject_budget: bool,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let (map, members) = effective_groups_spec_for_mode(mode);

        let mut actions = Vec::new();
        let updates = self
            .ecu_b
            .registry
            .set_effective_event_groups(BTreeMap::from([(dom, map)]), &mut actions);
        self.ecu_b.event_members = members;
        // Independent oracle computes expected group admission / rejection strictly from
        // raw inputs `(mode, reject_budget)` without reading `upd.added_groups` from SUT!
        self.oracle.apply_effective_groups(mode, reject_budget);

        for upd in updates {
            if reject_budget && !upd.added_groups.is_empty() {
                self.ecu_b
                    .registry
                    .reject_subscription_group_expansion(upd.handle, &mut actions);
            } else {
                self.ecu_b.registry.apply_subscription_group_additions(
                    upd.handle,
                    upd.added_groups,
                    &mut actions,
                );
            }
        }
        self.record_trace(
            "ecu-b",
            format!("eff_groups:mode={mode}"),
            "update_effective_groups",
            format!("reject_budget={reject_budget}"),
        )
    }
}

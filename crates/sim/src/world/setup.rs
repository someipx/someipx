//! World construction, per-ECU state initialization, and provider lifecycle
//! (`start_providers`, `restore_p2`, `withdraw_p2`).

use super::IntegratedWorld;
use super::types::{
    ECU_A_SD, ECU_B_NOTIF_UDP_BASE_PORT, ECU_B_SD, ECU_B_TCP_BASE_PORT, ECU_C_SD, ECU_MCAST,
    EcuAState, EcuBState, EcuCState, ExplicitDelaySampler, FIELD_GETTER, FIELD_SETTER, FaultStats,
    ISO_MCAST, MAIN_INSTANCE_ID, MAIN_MAJOR, MAIN_MINOR, MAIN_SERVICE_ID, METHOD_TCP_FF,
    METHOD_TCP_RR, METHOD_UDP_FF, METHOD_UDP_RR, SESS_C1, SESS_C2, SESS_C3, SESS_ISO_C, SESS_ISO_P,
    SESS_LOCAL_A, SESS_P_DIRECT, SESS_P_DIRECT_CO, SESS_P1, SESS_P2, SyntheticSimBug, UdpEndpoint,
    WorldFailure, default_event_members, direct_contract, direct_domain_key, iso_domain_key,
    main_contract, main_domain_key, main_wire_key,
};
use crate::oracle::IndependentOracle;
use crate::scenario::{EventKind, SimScenario};
use crate::{EventQueue, ReplayRecorder, TraceLog, VirtualClock};
use someipx_protocol::call::{CentralizedCallTable, SdkWaitTable, SessionCallAdmission};
use someipx_protocol::direct::{DirectGrantCoordinator, DirectProviderCore, DirectSubmitCore};
use someipx_protocol::field::{ProviderFieldKey, ProviderFieldTracker};
use someipx_protocol::offer::NetworkOfferTracker;
use someipx_protocol::outbound::OutboundAssociationCore;
use someipx_protocol::sd::SdMachine;
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSpec, RegistrationKind, ServiceRegistry, SessionRole,
};
use someipx_protocol::subscription::ProviderInitialTracker;
use someipx_protocol::time::MonoTime;
use someipx_wire::{ByteBudget, Reassembler};
use std::collections::{BTreeMap, BTreeSet};

impl IntegratedWorld {
    pub fn new(scenario: SimScenario) -> Result<Self, WorldFailure> {
        scenario
            .validate_references()
            .map_err(WorldFailure::InvalidScenario)?;

        let mut fault_stats = BTreeMap::new();
        for rule in &scenario.faults {
            fault_stats.insert(
                rule.id,
                FaultStats {
                    planned: rule.max_hits,
                    matched: 0,
                    injected: 0,
                    observed: 0,
                },
            );
        }

        let ecu_a = Self::build_ecu_a(1, &scenario);
        let ecu_b = Self::build_ecu_b(1, &scenario);
        let ecu_c = Self::build_ecu_c(&scenario);

        let clock = VirtualClock::at(MonoTime::from_micros(1_000));
        let queue = EventQueue::new(scenario.tie_order);
        let replay = ReplayRecorder::new(scenario.seed, scenario.tie_order);
        let delays = scenario.delay_samples_ms.clone();

        Ok(Self {
            scenario,
            clock,
            fine_ns_offset: 0,
            queue,
            sampler_a: ExplicitDelaySampler::new(delays.clone()),
            sampler_b: ExplicitDelaySampler::new(delays.clone()),
            sampler_c: ExplicitDelaySampler::new(delays),
            ecu_a,
            ecu_b,
            ecu_c,
            oracle: IndependentOracle::new(),
            trace: TraceLog::new(),
            replay,
            step_index: 0,
            events_processed: 0,
            zero_time_steps: 0,
            in_flight_bytes: 0,
            peak_in_flight_bytes: 0,
            peak_queue_len: 0,
            target_occurrences: BTreeMap::new(),
            fault_stats,
            sd_packets_sent: 0,
            sd_acks_dropped: 0,
            provider_restarts: 0,
            stale_notifications_blocked: 0,
            tcp_short_writes: 0,
            udp_tp_reordered: 0,
            direct_calls_completed: 0,
            cross_ecu_direct_denied: 0,
            cooperative_direct_denied: 0,
            direct_method_not_granted: 0,
            simultaneous_race_winner: None,
            direct_ops: BTreeMap::new(),
            race_ops: BTreeMap::new(),
            udp: UdpEndpoint::new(),
            notif_udp_port: ECU_B_NOTIF_UDP_BASE_PORT,
            tcp_conn_gen: 1,
            tcp_local_port: ECU_B_TCP_BASE_PORT,
            tcp_streams: BTreeMap::new(),
            last_dispatched_tie_key: 0,
            synthetic_bug: None,
        })
    }

    /// Attach a harness-only synthetic defect trigger (for shrinker & oracle verification).
    pub fn with_synthetic_bug(mut self, bug: SyntheticSimBug) -> Self {
        self.synthetic_bug = Some(bug);
        self
    }

    pub(super) fn build_ecu_a(boot: u64, scenario: &SimScenario) -> EcuAState {
        let mut registry = ServiceRegistry::new(64);
        let contract = main_contract();
        let dom_key = main_domain_key();
        let dir_key = direct_domain_key();
        let dir_contract = direct_contract();
        registry.ensure_session(
            SESS_P1,
            SessionRole::Local,
            BTreeMap::from([(dom_key.clone(), contract.clone())]),
            BTreeMap::new(),
        );
        registry.ensure_session(
            SESS_P2,
            SessionRole::Local,
            BTreeMap::from([(dom_key, contract)]),
            BTreeMap::new(),
        );
        registry.ensure_session(
            SESS_LOCAL_A,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        registry.ensure_session(
            SESS_P_DIRECT,
            SessionRole::Local,
            BTreeMap::from([(dir_key.clone(), dir_contract.clone())]),
            BTreeMap::new(),
        );
        registry.ensure_session(
            SESS_P_DIRECT_CO,
            SessionRole::Local,
            BTreeMap::from([(dir_key, dir_contract)]),
            BTreeMap::new(),
        );
        let mut sd = SdMachine::new(ECU_A_SD, ECU_MCAST, 0, 256).unwrap();
        sd.configure_retry(
            scenario.topology.retry_delay_ms,
            scenario.topology.retry_max,
        )
        .unwrap();
        let tp_budget = ByteBudget::new(scenario.budgets.tp_reassembly_bytes);
        let tp_reassembler = Reassembler::with_budget(
            tp_budget.clone(),
            scenario.budgets.tp_max_sessions,
            scenario.budgets.tp_timeout_ms,
        );
        EcuAState {
            boot,
            registry,
            offer_tracker: NetworkOfferTracker::new(),
            sd,
            initial_tracker: ProviderInitialTracker::new(),
            field_tracker: ProviderFieldTracker::new(),
            field_reg_id: None,
            field_binding_id: None,
            field_handle: None,
            field_cached_tag: None,
            p1_handles: Vec::new(),
            p2_handles: Vec::new(),
            direct_provider_handles: Vec::new(),
            direct_coprovider_handles: Vec::new(),
            direct_token_handle: None,
            local_subs: BTreeMap::new(),
            central_calls: CentralizedCallTable::new(),
            adm_local: SessionCallAdmission::new(),
            direct_coord: DirectGrantCoordinator::new(0, 4, 64),
            direct_submit: DirectSubmitCore::new(64 * 1024, 128, 64),
            direct_provider: DirectProviderCore::new(),
            tp_budget,
            tp_reassembler,
            tcp_decoders: BTreeMap::new(),
            tcp_ready: true,
            udp_ready: true,
            sec_ready: true,
            next_handle: 1,
            next_call_token: 1,
            next_notif_session: 1,
            next_direct_op: 1,
        }
    }

    pub(super) fn build_ecu_b(boot: u64, scenario: &SimScenario) -> EcuBState {
        let mut registry = ServiceRegistry::new(64);
        let dom_key = main_domain_key();
        let default_ev_groups: BTreeMap<u16, BTreeSet<u16>> = BTreeMap::from([
            (EventKind::EvA.event_id(), BTreeSet::from([1])),
            (EventKind::EvB.event_id(), BTreeSet::from([1, 2])),
            (EventKind::FieldNotifier.event_id(), BTreeSet::from([1])),
            (EventKind::EvC.event_id(), BTreeSet::from([2])),
        ]);
        let mut actions = Vec::new();
        registry.set_effective_event_groups(
            BTreeMap::from([(dom_key, default_ev_groups)]),
            &mut actions,
        );
        for sess in [SESS_C1, SESS_C2, SESS_C3] {
            registry.ensure_session(sess, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
        }
        let mut sd = SdMachine::new(ECU_B_SD, ECU_MCAST, 0, 256).unwrap();
        sd.configure_retry(
            scenario.topology.retry_delay_ms,
            scenario.topology.retry_max,
        )
        .unwrap();
        let mut init_sampler = ExplicitDelaySampler::new(scenario.delay_samples_ms.clone());
        sd.find(
            MonoTime::from_micros(1_000),
            MAIN_SERVICE_ID,
            MAIN_INSTANCE_ID,
            MAIN_MAJOR,
            MAIN_MINOR,
            &mut init_sampler,
        )
        .unwrap();
        let tp_budget = ByteBudget::new(scenario.budgets.tp_reassembly_bytes);
        let tp_reassembler = Reassembler::with_budget(
            tp_budget.clone(),
            scenario.budgets.tp_max_sessions,
            scenario.budgets.tp_timeout_ms,
        );
        EcuBState {
            boot,
            registry,
            sd,
            ledger: None,
            subs: BTreeMap::new(),
            tcp_outbound: OutboundAssociationCore::new(1, 256, 32),
            sdk_wait: SdkWaitTable::new(1024),
            in_flight_calls: BTreeMap::new(),
            remote_reply_rc: BTreeMap::new(),
            pending_sample_meta: BTreeMap::new(),
            tp_budget,
            tp_reassembler,
            tcp_decoders: BTreeMap::new(),
            tcp_ready: true,
            udp_ready: true,
            sec_ready: true,
            next_handle: 100,
            sub_counter: 0,
            event_members: default_event_members(),
        }
    }

    pub(super) fn build_ecu_c(scenario: &SimScenario) -> EcuCState {
        let mut registry = ServiceRegistry::new(32);
        let key = iso_domain_key();
        let contract = DeclaredServiceContract {
            minor: MAIN_MINOR,
            required_methods: BTreeSet::from([METHOD_UDP_RR]),
            required_fields: BTreeSet::new(),
            has_ordinary_events: true,
            has_any_events: true,
        };
        registry.ensure_session(
            SESS_ISO_P,
            SessionRole::Local,
            BTreeMap::from([(key, contract)]),
            BTreeMap::new(),
        );
        registry.ensure_session(
            SESS_ISO_C,
            SessionRole::Local,
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let mut sd = SdMachine::new(ECU_C_SD, ISO_MCAST, 0, 64).unwrap();
        sd.configure_retry(
            scenario.topology.retry_delay_ms,
            scenario.topology.retry_max,
        )
        .unwrap();
        EcuCState {
            registry,
            sd,
            sub_handle: None,
            provider_started: false,
        }
    }

    pub(super) fn start_providers(&mut self, with_p2: bool) -> Result<(), WorldFailure> {
        let empty = BTreeSet::new();
        let dom = main_domain_key();
        let mut removed = Vec::new();
        let mut actions = Vec::new();

        if self.ecu_a.p1_handles.is_empty() {
            let h_prov = self.alloc_handle_a();
            self.ecu_a
                .registry
                .register_provide(
                    h_prov,
                    SESS_P1,
                    dom.clone(),
                    &empty,
                    &empty,
                    &mut removed,
                    &mut actions,
                )
                .unwrap();
            self.ecu_a.p1_handles.push(h_prov);
            for method in [METHOD_UDP_RR, METHOD_TCP_RR, METHOD_TCP_FF, METHOD_UDP_FF] {
                let h = self.alloc_handle_a();
                self.ecu_a
                    .registry
                    .register(
                        h,
                        SESS_P1,
                        RegistrationKind::Method {
                            service: dom.clone(),
                            method,
                        },
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_a.p1_handles.push(h);
            }
            for ev in [EventKind::EvA, EventKind::EvB] {
                let h = self.alloc_handle_a();
                self.ecu_a
                    .registry
                    .register(
                        h,
                        SESS_P1,
                        RegistrationKind::Event {
                            service: dom.clone(),
                            event: ev.event_id(),
                        },
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_a.p1_handles.push(h);
            }
        }

        if with_p2 {
            self.restore_p2()?;
        }
        self.record_trace(
            "ecu-a",
            format!("boot={}", self.ecu_a.boot),
            "start_providers",
            format!(
                "local_avail={} offer_period={:?}",
                self.ecu_a.registry.local_available(&dom),
                self.ecu_a.registry.local_offer_period(&dom)
            ),
        )?;
        self.reconcile_all()
    }

    pub(super) fn restore_p2(&mut self) -> Result<(), WorldFailure> {
        if !self.ecu_a.p2_handles.is_empty() {
            return Ok(());
        }
        let empty = BTreeSet::new();
        let dom = main_domain_key();
        let mut removed = Vec::new();
        let mut actions = Vec::new();

        let h_prov = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register_provide(
                h_prov,
                SESS_P2,
                dom.clone(),
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.p2_handles.push(h_prov);

        let h_ev_c = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register(
                h_ev_c,
                SESS_P2,
                RegistrationKind::Event {
                    service: dom.clone(),
                    event: EventKind::EvC.event_id(),
                },
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.p2_handles.push(h_ev_c);

        let h_field = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register(
                h_field,
                SESS_P2,
                RegistrationKind::Field {
                    service: dom.clone(),
                    field_id: 1,
                    spec: FieldSpec {
                        getter: Some(FIELD_GETTER),
                        setter: Some(FIELD_SETTER),
                        notifier: Some(EventKind::FieldNotifier.event_id()),
                    },
                    initialized: true,
                    has_e2e: false,
                    active_setter: None,
                },
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.p2_handles.push(h_field);
        self.ecu_a.field_handle = Some(h_field);
        let fkey = ProviderFieldKey {
            service: main_wire_key(),
            getter: Some(FIELD_GETTER),
            setter: Some(FIELD_SETTER),
            notifier: Some(EventKind::FieldNotifier.event_id()),
        };
        let (reg_id, bind_id) = self.ecu_a.field_tracker.register(fkey, h_field, true);
        self.ecu_a.field_reg_id = Some(reg_id);
        self.ecu_a.field_binding_id = Some(bind_id);
        if self.ecu_a.field_cached_tag.is_none() {
            self.ecu_a.field_cached_tag = Some(0x01);
            self.oracle.record_field_initial(0x01);
        }
        self.record_trace(
            "ecu-a",
            format!("boot={}", self.ecu_a.boot),
            "restore_p2",
            format!(
                "local_avail={} offer_period={:?}",
                self.ecu_a.registry.local_available(&dom),
                self.ecu_a.registry.local_offer_period(&dom)
            ),
        )
    }

    pub(super) fn withdraw_p2(&mut self) -> Result<(), WorldFailure> {
        let handles = std::mem::take(&mut self.ecu_a.p2_handles);
        if handles.is_empty() {
            return Ok(());
        }
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        for h in handles {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P2, h, &empty, &empty, &mut actions);
        }
        let fkey = ProviderFieldKey {
            service: main_wire_key(),
            getter: Some(FIELD_GETTER),
            setter: Some(FIELD_SETTER),
            notifier: Some(EventKind::FieldNotifier.event_id()),
        };
        self.ecu_a.field_tracker.unregister(fkey);
        self.ecu_a.field_handle = None;
        self.ecu_a.field_reg_id = None;
        self.ecu_a.field_binding_id = None;
        let dom = main_domain_key();
        self.record_trace(
            "ecu-a",
            format!("boot={}", self.ecu_a.boot),
            "withdraw_p2",
            format!(
                "local_avail={} offer_period={:?}",
                self.ecu_a.registry.local_available(&dom),
                self.ecu_a.registry.local_offer_period(&dom)
            ),
        )
    }
}

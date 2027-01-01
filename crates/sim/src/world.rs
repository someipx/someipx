//! Multi-ECU offline integrated simulation world wiring real `someipx-protocol`
//! and `someipx-wire` state machines together over deterministic virtual time,
//! simulated UDP/TCP links, and controllable fault injection.
//!
//! Zero OS sockets, zero Tokio, zero real clocks, zero OS randomness, and zero
//! reimplemented protocol logic: every Offer, Subscribe, ACK/NACK, route change,
//! Field commit, Method call, TP reassembly, TCP stream decode, and local direct
//! grant is decided exclusively by production state machines.

use crate::oracle::{
    FailureFingerprint, IndependentOracle, OracleCallOutcome, OracleTpKey, OracleViolation,
};
use crate::scenario::{
    ConsumerSlot, DirectGrantMode, EventKind, FaultKind, FaultTarget, NodeId, SimAction,
    SimScenario, SimTransport,
};
use crate::{EventQueue, ReplayRecorder, TraceEntry, TraceLog, VirtualClock, payload_digest};
use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CentralizedCallRecord, CentralizedCallTable,
    SdkDeadlinePoll, SdkReplyInput, SdkWaitTable, SendGate, SessionCallAdmission, TerminalKind,
    validate_reply_header,
};
use someipx_protocol::direct::{
    DIRECT_ATTACH_FD_HOLD_MICROS, DirectCallerSlot, DirectCandidate, DirectDetachCode,
    DirectFinishDecision, DirectGrantCoordinator, DirectGrantMember, DirectPairOutcome,
    DirectProposalInput, DirectProviderAdmit, DirectProviderCore, DirectRecheckFacts,
    DirectResourceRef, DirectRevokeScope, DirectRouteDecision, DirectSubmitCore,
};
use someipx_protocol::field::{FieldRegistrationId, ProviderFieldKey, ProviderFieldTracker};
use someipx_protocol::id::{
    DomainServiceKey, HandleId, ProviderTransport, ServiceKey, SessionBindingId, SessionId,
};
use someipx_protocol::offer::{
    DesiredNetworkOffer, NetworkOfferAction, NetworkOfferSpec, NetworkOfferTimingSpec,
    NetworkOfferTracker,
};
use someipx_protocol::outbound::{
    ClientIdLedger, OutboundAssociationCore, OutboundFfSentDecision, OutboundPendingKey,
    OutboundResponseDecision, OutboundWireHeader,
};
use someipx_protocol::sd::{
    DelaySampler, OfferConfig, OfferTiming, OfferedGroupSpec, SdDatagram, SdError, SdEvent,
    SdMachine, TransmitErrorKind, TransmitOutcome,
};
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSetterCommit, FieldSpec, MethodTargetDecision, RegistrationKind,
    ServiceRegistry, SessionRole,
};
use someipx_protocol::subscription::{
    ConsumerAction, ConsumerGroupLedger, EventMemberSpec, ProviderInitialTracker,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::protocol::{ip_protocol, message_type, return_code};
use someipx_wire::sd::{OptionValue, Packet, entry_type};
use someipx_wire::{ByteBudget, Bytes, Message, Reassembler, TcpDecoder, TpConfig, segment_parts};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub const MAIN_SERVICE_ID: u16 = 0x1234;
pub const MAIN_INSTANCE_ID: u16 = 1;
pub const MAIN_MAJOR: u8 = 1;
pub const MAIN_MINOR: u32 = 0;

/// Dedicated single-provider local service (`0x5678`) eligible for direct IPC
/// (unlike cooperative `MAIN_SERVICE_ID` which has `p1` + `p2` and must be denied
/// direct grants per PR-011 and `crates/runtime/src/direct.rs`).
pub const DIRECT_SERVICE_ID: u16 = 0x5678;

pub const METHOD_UDP_RR: u16 = 1;
pub const METHOD_TCP_RR: u16 = 2;
pub const METHOD_TCP_FF: u16 = 3;
pub const METHOD_UDP_FF: u16 = 4;
pub const FIELD_GETTER: u16 = 0x0010;
pub const FIELD_SETTER: u16 = 0x0011;

const ECU_A_SD: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 30490);
const ECU_B_SD: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 30490);
const ECU_C_SD: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 1)), 30490);
const ECU_MCAST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 50, 1)), 30490);
const ISO_MCAST: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 60, 1)), 30490);

const ECU_A_UDP_PORT: u16 = 31501;
const ECU_A_TCP_PORT: u16 = 31502;
const ECU_B_UDP_BASE_PORT: u16 = 32501;
const ECU_B_TCP_BASE_PORT: u16 = 32601;
const ECU_B_NOTIF_UDP_BASE_PORT: u16 = 33001;
const ECU_C_UDP_PORT: u16 = 33501;
const ISO_SUB_LABEL: u32 = 9_001;
const UDP_RETIRED_LIFETIME_US: u64 = 120_000_000;

const SESS_P1: SessionId = SessionId(1);
const SESS_P2: SessionId = SessionId(2);
const SESS_LOCAL_A: SessionId = SessionId(3);
const SESS_P_DIRECT: SessionId = SessionId(4);
const SESS_P_DIRECT_CO: SessionId = SessionId(5);
const SESS_C1: SessionId = SessionId(11);
const SESS_C2: SessionId = SessionId(12);
const SESS_C3: SessionId = SessionId(13);
const SESS_ISO_P: SessionId = SessionId(21);
const SESS_ISO_C: SessionId = SessionId(22);

fn main_wire_key() -> ServiceKey {
    ServiceKey {
        service: MAIN_SERVICE_ID,
        instance: MAIN_INSTANCE_ID,
        major: MAIN_MAJOR,
    }
}

fn direct_wire_key() -> ServiceKey {
    ServiceKey {
        service: DIRECT_SERVICE_ID,
        instance: MAIN_INSTANCE_ID,
        major: MAIN_MAJOR,
    }
}

fn main_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu".to_owned(),
        service: main_wire_key(),
    }
}

fn direct_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu".to_owned(),
        service: direct_wire_key(),
    }
}

fn direct_contract() -> DeclaredServiceContract {
    DeclaredServiceContract {
        minor: MAIN_MINOR,
        required_methods: BTreeSet::from([METHOD_UDP_RR, METHOD_UDP_FF]),
        required_fields: BTreeSet::new(),
        has_ordinary_events: false,
        has_any_events: false,
    }
}

fn iso_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu-isolated".to_owned(),
        service: main_wire_key(),
    }
}

fn ipv4_octets(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets(),
        IpAddr::V6(_) => unreachable!("IPv4 offline topology"),
    }
}

fn main_contract() -> DeclaredServiceContract {
    DeclaredServiceContract {
        minor: MAIN_MINOR,
        required_methods: BTreeSet::from([
            METHOD_UDP_RR,
            METHOD_TCP_RR,
            METHOD_TCP_FF,
            METHOD_UDP_FF,
        ]),
        required_fields: BTreeSet::from([FieldSpec {
            getter: Some(FIELD_GETTER),
            setter: Some(FIELD_SETTER),
            notifier: Some(EventKind::FieldNotifier.event_id()),
        }]),
        has_ordinary_events: true,
        has_any_events: true,
    }
}

fn default_event_members() -> Vec<EventMemberSpec> {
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
    ]
}

fn event_kind_from_id(id: u16) -> Option<EventKind> {
    match id {
        0x8001 => Some(EventKind::EvA),
        0x8002 => Some(EventKind::EvB),
        0x8003 => Some(EventKind::FieldNotifier),
        0x8004 => Some(EventKind::EvC),
        _ => None,
    }
}

/// Deterministic explicit delay sampler driven solely by `scenario.delay_samples_ms`.
#[derive(Clone, Debug)]
struct ExplicitDelaySampler {
    samples: Vec<u64>,
    cursor: usize,
}

impl ExplicitDelaySampler {
    fn new(samples: Vec<u64>) -> Self {
        Self {
            samples: if samples.is_empty() {
                vec![10]
            } else {
                samples
            },
            cursor: 0,
        }
    }
}

impl DelaySampler for ExplicitDelaySampler {
    fn sample_delay_ms(&mut self, min_ms: u64, max_ms: u64) -> Result<u64, SdError> {
        let raw = self.samples[self.cursor % self.samples.len()];
        self.cursor = self.cursor.wrapping_add(1);
        if max_ms <= min_ms {
            Ok(min_ms)
        } else {
            Ok(min_ms + (raw % (max_ms - min_ms + 1)))
        }
    }
}

/// Per-fault-rule hit accounting required by Stage 5 §3.1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FaultStats {
    pub planned: u32,
    pub matched: u32,
    pub injected: u32,
    pub observed: u32,
}

/// Summary statistics produced by a completed [`IntegratedWorld`] run.
#[derive(Clone, Debug)]
pub struct WorldReport {
    pub scenario_name: String,
    pub seed: u64,
    pub final_time: MonoTime,
    pub events_processed: usize,
    pub zero_time_steps: usize,
    pub peak_in_flight_bytes: usize,
    pub peak_queue_len: usize,
    pub sd_packets_sent: usize,
    pub sd_acks_dropped: usize,
    pub provider_restarts: usize,
    pub stale_notifications_blocked: usize,
    pub tcp_short_writes: usize,
    pub udp_tp_reordered: usize,
    pub direct_calls_completed: usize,
    pub cross_ecu_direct_denied: usize,
    pub cooperative_direct_denied: usize,
    pub direct_method_not_granted: usize,
    pub isolated_domain_deliveries: usize,
    pub simultaneous_race_winner: Option<String>,
    pub fault_stats: BTreeMap<u32, FaultStats>,
    pub verified_notifications: usize,
    pub verified_remote_notifications: usize,
    pub verified_tp_deliveries: usize,
    pub verified_call_terminals: usize,
    pub verified_field_commits: usize,
    pub verified_field_gets: usize,
    pub call_outcomes: BTreeMap<u32, OracleCallOutcome>,
    pub trace: TraceLog,
}

/// Explicit run failure categories (bounds never silently truncate as pass!).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorldFailure {
    Oracle(OracleViolation),
    BoundExceeded {
        bound: &'static str,
        limit: usize,
        actual: usize,
        step: usize,
        time: MonoTime,
    },
    InvalidScenario(String),
}

impl WorldFailure {
    pub fn fingerprint(&self) -> FailureFingerprint {
        match self {
            Self::Oracle(v) => v.fingerprint(),
            Self::BoundExceeded { bound, .. } => FailureFingerprint {
                property: "bound_exceeded".to_owned(),
                kind_tag: (*bound).to_owned(),
                subject: String::new(),
            },
            Self::InvalidScenario(_) => FailureFingerprint {
                property: "invalid_scenario".to_owned(),
                kind_tag: "parse".to_owned(),
                subject: String::new(),
            },
        }
    }

    pub fn format_detailed(&self, scenario: &SimScenario, replay: &ReplayRecorder) -> String {
        let mut out = format!("WorldFailure: {self:?}\n");
        out.push_str(&replay.format_failure(&format!(
            "scenario={} tie={}",
            scenario.name,
            scenario.tie_order.label()
        )));
        out
    }
}

/// Serial per-connection per-direction TCP byte-stream write cursor.
#[derive(Clone, Copy, Debug, Default)]
struct TcpStreamCursor {
    next_write_at: MonoTime,
    next_delivery_at: MonoTime,
    closed: bool,
}

/// Internal wire/timer event carried on the unified logical `EventQueue`.
#[derive(Clone, Debug)]
enum WorldEvent {
    SdDatagramDeliver {
        to: NodeId,
        source: SocketAddr,
        destination: IpAddr,
        bytes: Vec<u8>,
    },
    UdpDataDeliver {
        from: NodeId,
        to: NodeId,
        source: SocketAddr,
        dest_port: u16,
        origin_boot: u64,
        op_label: Option<u32>,
        bytes: Vec<u8>,
        expected_payload: Option<Vec<u8>>,
        fine_rx: FineMonoTime,
    },
    TcpBeginWrite {
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        bytes: Vec<u8>,
        chunk_size: usize,
        eof: bool,
        delay_us: u64,
        expected_payload: Option<Vec<u8>>,
        request: Option<(OutboundPendingKey, u64, bool)>,
    },
    TcpChunkDeliver {
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        chunk: Vec<u8>,
        is_eof: bool,
        expected_payload: Option<Vec<u8>>,
        fine_rx: FineMonoTime,
    },
    SendWriteComplete {
        ecu_b_boot: u64,
        op_label: u32,
        transport: SimTransport,
        conn_gen: Option<u64>,
        key: OutboundPendingKey,
        job_id: u64,
        sdk_op_id: u64,
        fire_and_forget: bool,
        written_at: FineMonoTime,
    },
    FieldSetterFinish {
        ecu_a_boot: u64,
        op_label: u32,
        field_handle: HandleId,
        call_token: u64,
        tag: u8,
        succeed: bool,
    },
    DirectReplyDeliver {
        ecu_a_boot: u64,
        op_label: u32,
        grant_gen: u64,
        direct_op: u64,
        payload: Vec<u8>,
        return_code: u8,
    },
    SimRaceReply {
        ecu_a_boot: u64,
        op_label: u32,
        token: u64,
    },
    SimRaceCancel {
        ecu_a_boot: u64,
        op_label: u32,
    },
}

struct EcuAState {
    boot: u64,
    registry: ServiceRegistry,
    offer_tracker: NetworkOfferTracker,
    sd: SdMachine,
    initial_tracker: ProviderInitialTracker,
    field_tracker: ProviderFieldTracker,
    field_reg_id: Option<FieldRegistrationId>,
    field_binding_id: Option<SessionBindingId>,
    field_handle: Option<HandleId>,
    field_cached_tag: Option<u8>,
    p1_handles: Vec<HandleId>,
    p2_handles: Vec<HandleId>,
    direct_provider_handles: Vec<HandleId>,
    direct_coprovider_handles: Vec<HandleId>,
    direct_token_handle: Option<HandleId>,
    local_subs: BTreeMap<u32, HandleId>,
    central_calls: CentralizedCallTable,
    adm_local: SessionCallAdmission,
    direct_coord: DirectGrantCoordinator,
    direct_submit: DirectSubmitCore,
    direct_provider: DirectProviderCore,
    tp_budget: ByteBudget,
    tp_reassembler: Reassembler<SocketAddr>,
    tcp_decoders: BTreeMap<u64, TcpDecoder>,
    tcp_ready: bool,
    udp_ready: bool,
    sec_ready: bool,
    next_handle: u64,
    next_call_token: u64,
    next_notif_session: u16,
    next_direct_op: u64,
}

struct EcuBState {
    boot: u64,
    registry: ServiceRegistry,
    sd: SdMachine,
    ledger: Option<ConsumerGroupLedger>,
    subs: BTreeMap<u32, (ConsumerSlot, HandleId, Vec<EventKind>)>,
    tcp_outbound: OutboundAssociationCore,
    sdk_wait: SdkWaitTable,
    in_flight_calls: BTreeMap<u32, PendingRemoteCall>,
    remote_reply_rc: BTreeMap<u32, u8>,
    pending_sample_meta: BTreeMap<u16, (u64, Vec<u8>)>,
    tp_budget: ByteBudget,
    tp_reassembler: Reassembler<SocketAddr>,
    tcp_decoders: BTreeMap<u64, TcpDecoder>,
    tcp_ready: bool,
    udp_ready: bool,
    sec_ready: bool,
    next_handle: u64,
    sub_counter: u8,
    event_members: Vec<EventMemberSpec>,
}

#[derive(Clone, Debug)]
struct PendingRemoteCall {
    transport: SimTransport,
    key: OutboundPendingKey,
    job_id: u64,
    sdk_op_id: u64,
    deadline: MonoTime,
    fine_shift_ns: i32,
}

struct EcuCState {
    registry: ServiceRegistry,
    sd: SdMachine,
    sub_handle: Option<HandleId>,
    provider_started: bool,
}

/// Socket identities and the quarantine outlive the application on ECU-B.
/// While rotation is blocked the old lease remains reserved but unusable.
struct UdpEndpoint {
    association: OutboundAssociationCore,
    ids: ClientIdLedger,
    client_id: u16,
    port: u16,
    rotation_pending: bool,
}

impl UdpEndpoint {
    fn new() -> Self {
        let mut ids = ClientIdLedger::new();
        let client_id = ids.allocate_at(0x100, 0x1ff, MonoTime::ZERO).unwrap();
        Self {
            association: OutboundAssociationCore::new(1, 256, 32),
            ids,
            client_id,
            port: ECU_B_UDP_BASE_PORT,
            rotation_pending: false,
        }
    }

    fn reclaim(&mut self, now: MonoTime) {
        let retired = self.association.reclaim_retired(now);
        let released = self.ids.reclaim_expired(now);
        assert_eq!(
            retired.len(),
            released,
            "UDP lease and socket expiry diverged"
        );
    }

    fn rotate(&mut self, now: MonoTime) -> Result<(), &'static str> {
        self.reclaim(now);
        self.rotation_pending = true;
        let next = self
            .ids
            .allocate_at(0x100, 0x1ff, now)
            .map_err(|_| "client_id_exhausted")?;
        let until = now.saturating_add(MonoDuration::from_micros(UDP_RETIRED_LIFETIME_US));
        if self.association.rotate_epoch(true, until).is_err() {
            self.ids.release_at(next, None, now);
            return Err("retired_transport_quota");
        }
        self.ids.release_at(self.client_id, Some(until), now);
        self.client_id = next;
        // Separate port ranges. The number of ports exceeds the retired socket limit.
        self.port = if self.port + 1 == ECU_B_NOTIF_UDP_BASE_PORT {
            ECU_B_UDP_BASE_PORT
        } else {
            self.port + 1
        };
        self.rotation_pending = false;
        Ok(())
    }
}

/// Self-contained offline multi-ECU simulation world.
pub struct IntegratedWorld {
    scenario: SimScenario,
    clock: VirtualClock,
    fine_ns_offset: u128,
    queue: EventQueue<WorldEvent>,
    sampler_a: ExplicitDelaySampler,
    sampler_b: ExplicitDelaySampler,
    sampler_c: ExplicitDelaySampler,
    ecu_a: EcuAState,
    ecu_b: EcuBState,
    ecu_c: EcuCState,
    oracle: IndependentOracle,
    trace: TraceLog,
    replay: ReplayRecorder,
    step_index: usize,
    events_processed: usize,
    zero_time_steps: usize,
    in_flight_bytes: usize,
    peak_in_flight_bytes: usize,
    peak_queue_len: usize,
    target_occurrences: BTreeMap<FaultTarget, u32>,
    fault_stats: BTreeMap<u32, FaultStats>,
    sd_packets_sent: usize,
    sd_acks_dropped: usize,
    provider_restarts: usize,
    stale_notifications_blocked: usize,
    tcp_short_writes: usize,
    udp_tp_reordered: usize,
    direct_calls_completed: usize,
    cross_ecu_direct_denied: usize,
    cooperative_direct_denied: usize,
    direct_method_not_granted: usize,
    simultaneous_race_winner: Option<String>,
    direct_ops: BTreeMap<u32, (u64, u64)>, // op_label -> (grant_gen, direct_op_id)
    race_ops: BTreeMap<u32, u64>,          // op_label -> central_token
    udp: UdpEndpoint,
    notif_udp_port: u16,
    tcp_conn_gen: u64,
    tcp_local_port: u16,
    tcp_streams: BTreeMap<(u64, NodeId), TcpStreamCursor>,
    last_dispatched_tie_key: u64,
    /// Optional synthetic test hook (NEVER in production crates!) used exclusively
    /// by `crates/sim` shrinker self-tests to verify failure detection & shrinking.
    synthetic_bug: Option<SyntheticSimBug>,
}

/// Harness-only synthetic failure trigger for testing the shrinker & replay pipeline.
/// Production crates have zero fault switches; this lives strictly inside `someipx-sim`.
#[derive(Clone, Debug)]
pub enum SyntheticSimBug {
    /// Deliberately feed a bogus duplicate completion to the oracle once at least `min_calls`
    /// calls have terminated and a `PublishEvent { event: EvA }` occurred.
    DuplicateCallAfterEvA,
}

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

    fn build_ecu_a(boot: u64, scenario: &SimScenario) -> EcuAState {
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
            BTreeMap::from([(dom_key.clone(), contract)]),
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

    fn build_ecu_b(boot: u64, scenario: &SimScenario) -> EcuBState {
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

    fn build_ecu_c(scenario: &SimScenario) -> EcuCState {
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

    fn now(&self) -> MonoTime {
        self.clock.now()
    }

    fn fine_now(&mut self) -> FineMonoTime {
        self.fine_ns_offset = (self.fine_ns_offset + 10) % 900;
        FineMonoTime::from_nanos(u128::from(self.now().as_micros()) * 1_000 + self.fine_ns_offset)
    }

    fn tp_config(&self) -> TpConfig {
        TpConfig {
            datagram_budget: if self.scenario.topology.dtls_enabled {
                self.scenario.budgets.dtls_datagram_budget
            } else {
                1416
            },
        }
    }

    fn check_bounds(&self) -> Result<(), WorldFailure> {
        let b = &self.scenario.budgets;
        if self.events_processed > b.max_events {
            return Err(WorldFailure::BoundExceeded {
                bound: "max_events",
                limit: b.max_events,
                actual: self.events_processed,
                step: self.step_index,
                time: self.now(),
            });
        }
        if self.in_flight_bytes > b.max_in_flight_bytes {
            return Err(WorldFailure::BoundExceeded {
                bound: "max_in_flight_bytes",
                limit: b.max_in_flight_bytes,
                actual: self.in_flight_bytes,
                step: self.step_index,
                time: self.now(),
            });
        }
        if self.queue.len() > b.max_queue_len {
            return Err(WorldFailure::BoundExceeded {
                bound: "max_queue_len",
                limit: b.max_queue_len,
                actual: self.queue.len(),
                step: self.step_index,
                time: self.now(),
            });
        }
        if self.zero_time_steps > b.max_zero_time_steps {
            return Err(WorldFailure::BoundExceeded {
                bound: "max_zero_time_steps",
                limit: b.max_zero_time_steps,
                actual: self.zero_time_steps,
                step: self.step_index,
                time: self.now(),
            });
        }
        if self.trace.len() > b.max_trace_entries {
            return Err(WorldFailure::BoundExceeded {
                bound: "max_trace_entries",
                limit: b.max_trace_entries,
                actual: self.trace.len(),
                step: self.step_index,
                time: self.now(),
            });
        }
        Ok(())
    }

    fn record_trace(
        &mut self,
        node: &str,
        identity: impl Into<String>,
        action: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<(), WorldFailure> {
        self.trace.record(TraceEntry {
            step: self.step_index,
            node: node.to_owned(),
            time: self.now(),
            identity: identity.into(),
            action: action.into(),
            outcome: outcome.into(),
            resources: BTreeMap::from([
                ("in_flight_b".to_owned(), self.in_flight_bytes as u64),
                ("queue".to_owned(), self.queue.len() as u64),
                ("tp_a_b".to_owned(), self.ecu_a.tp_budget.used() as u64),
                ("tp_b_b".to_owned(), self.ecu_b.tp_budget.used() as u64),
                (
                    "calls_b".to_owned(),
                    self.ecu_b.in_flight_calls.len() as u64,
                ),
                (
                    "direct_a".to_owned(),
                    self.ecu_a.direct_coord.grant_count() as u64,
                ),
            ]),
        });
        self.check_bounds()
    }

    fn match_fault(&mut self, target: FaultTarget) -> Option<(u32, FaultKind)> {
        let occ = self.target_occurrences.entry(target).or_insert(0);
        *occ += 1;
        let current = *occ;
        for rule in &self.scenario.faults {
            if rule.target != target {
                continue;
            }
            let stats = self.fault_stats.entry(rule.id).or_default();
            let occ_ok = rule.occurrence == 0 || current >= rule.occurrence;
            if occ_ok && stats.injected < rule.max_hits {
                stats.matched += 1;
                stats.injected += 1;
                return Some((rule.id, rule.kind));
            }
        }
        None
    }

    fn mark_fault_observed(&mut self, rule_id: u32) {
        if let Some(stats) = self.fault_stats.get_mut(&rule_id) {
            stats.observed += 1;
        }
    }

    fn schedule_event(
        &mut self,
        at: MonoTime,
        bytes_weight: usize,
        ev: WorldEvent,
    ) -> Result<(), WorldFailure> {
        let stable_key = Self::event_stable_key(&ev);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(bytes_weight);
        self.peak_in_flight_bytes = self.peak_in_flight_bytes.max(self.in_flight_bytes);
        self.queue.schedule_with_key(at, stable_key, ev);
        self.peak_queue_len = self.peak_queue_len.max(self.queue.len());
        self.check_bounds()
    }

    /// Derive a stable event identity key independent of unrelated earlier steps so
    /// `TieOrder::Seeded` remains stable under failure shrinking.
    fn event_stable_key(ev: &WorldEvent) -> u64 {
        match ev {
            WorldEvent::SdDatagramDeliver { to, bytes, .. } => {
                0x0100_0000_0000_0000u64
                    ^ ((*to as u64) << 48)
                    ^ (payload_digest(bytes) & 0x0000_ffff_ffff_ffff)
            }
            WorldEvent::UdpDataDeliver {
                from,
                to,
                dest_port,
                op_label,
                bytes,
                ..
            } => {
                0x0200_0000_0000_0000u64
                    ^ ((*from as u64) << 52)
                    ^ ((*to as u64) << 48)
                    ^ (u64::from(*dest_port) << 32)
                    ^ u64::from(op_label.unwrap_or(0))
                    ^ (payload_digest(bytes) & 0xffff_ffff)
            }
            WorldEvent::TcpBeginWrite {
                bytes, conn_gen, ..
            } => 0x0900_0000_0000_0000 ^ conn_gen ^ payload_digest(bytes),
            WorldEvent::TcpChunkDeliver {
                to,
                conn_gen,
                op_label,
                is_eof,
                chunk,
                ..
            } => {
                0x0300_0000_0000_0000u64
                    ^ ((*to as u64) << 48)
                    ^ (conn_gen.wrapping_mul(0x9e37_79b9) & 0xffff_0000_0000)
                    ^ (u64::from(*is_eof) << 31)
                    ^ u64::from(op_label.unwrap_or(0))
                    ^ (payload_digest(chunk) & 0xffff)
            }
            WorldEvent::SendWriteComplete {
                op_label,
                transport,
                ..
            } => 0x0400_0000_0000_0000u64 ^ ((*transport as u64) << 48) ^ u64::from(*op_label),
            WorldEvent::FieldSetterFinish { op_label, tag, .. } => {
                0x0500_0000_0000_0000u64 ^ (u64::from(*tag) << 32) ^ u64::from(*op_label)
            }
            WorldEvent::DirectReplyDeliver {
                op_label,
                grant_gen,
                ..
            } => 0x0600_0000_0000_0000u64 ^ (grant_gen << 32) ^ u64::from(*op_label),
            WorldEvent::SimRaceReply { op_label, .. } => {
                0x0700_0000_0000_0000u64 ^ u64::from(*op_label)
            }
            WorldEvent::SimRaceCancel { op_label, .. } => {
                0x0800_0000_0000_0000u64 ^ u64::from(*op_label)
            }
        }
    }

    /// Execute all scenario steps, perform protocol-driven quiescence drain, and
    /// verify the post-quiescence resource baseline via [`IndependentOracle`].
    pub fn run_to_completion(mut self) -> Result<WorldReport, WorldFailure> {
        let steps = self.scenario.steps.clone();
        for step in steps {
            self.step_index += 1;
            self.replay
                .push(self.step_index, self.now(), format!("{:?}", step.action));
            self.execute_action(step.action)?;
            self.reconcile_all()?;
            self.pump_due_events()?;
            self.verify_step_invariants()?;
        }
        self.quiesce_and_verify()?;

        let final_time = self.now();
        let mut call_outcomes = BTreeMap::new();
        for step in &self.scenario.steps {
            let maybe_op = match step.action {
                SimAction::CallMethod { op_label, .. }
                | SimAction::CallDirect { op_label, .. }
                | SimAction::SimultaneousRace { op_label, .. } => Some(op_label),
                _ => None,
            };
            if let Some(op) = maybe_op
                && let Some(out) = self.oracle.call_outcome(op)
            {
                call_outcomes.insert(op, out);
            }
        }
        Ok(WorldReport {
            scenario_name: self.scenario.name,
            seed: self.scenario.seed,
            final_time,
            events_processed: self.events_processed,
            zero_time_steps: self.zero_time_steps,
            peak_in_flight_bytes: self.peak_in_flight_bytes,
            peak_queue_len: self.peak_queue_len,
            sd_packets_sent: self.sd_packets_sent,
            sd_acks_dropped: self.sd_acks_dropped,
            provider_restarts: self.provider_restarts,
            stale_notifications_blocked: self.stale_notifications_blocked,
            tcp_short_writes: self.tcp_short_writes,
            udp_tp_reordered: self.udp_tp_reordered,
            direct_calls_completed: self.direct_calls_completed,
            cross_ecu_direct_denied: self.cross_ecu_direct_denied,
            cooperative_direct_denied: self.cooperative_direct_denied,
            direct_method_not_granted: self.direct_method_not_granted,
            isolated_domain_deliveries: self.oracle.verified_isolated_deliveries,
            simultaneous_race_winner: self.simultaneous_race_winner,
            fault_stats: self.fault_stats,
            verified_notifications: self.oracle.verified_notifications,
            verified_remote_notifications: self.oracle.verified_remote_notifications,
            verified_tp_deliveries: self.oracle.verified_tp_deliveries,
            verified_call_terminals: self.oracle.verified_call_terminals,
            verified_field_commits: self.oracle.verified_field_commits,
            verified_field_gets: self.oracle.verified_field_gets,
            call_outcomes,
            trace: self.trace,
        })
    }

    fn execute_action(&mut self, action: SimAction) -> Result<(), WorldFailure> {
        match action {
            SimAction::AdvanceUs { delta_us } => {
                self.advance_by_us(delta_us)?;
            }
            SimAction::StartProviders { with_p2 } => {
                self.start_providers(with_p2)?;
            }
            SimAction::WithdrawP2 => {
                self.withdraw_p2()?;
            }
            SimAction::RestoreP2 => {
                self.restore_p2()?;
            }
            SimAction::SetDomainPaused { node, paused } => {
                self.set_domain_paused(node, paused)?;
            }
            SimAction::SetLinkReadiness {
                node,
                tcp_ready,
                udp_ready,
                sec_ready,
            } => {
                self.set_link_readiness(node, tcp_ready, udp_ready, sec_ready)?;
            }
            SimAction::Subscribe {
                label,
                consumer,
                events,
            } => {
                self.subscribe(label, consumer, events)?;
            }
            SimAction::Unsubscribe { label } => {
                self.unsubscribe(label)?;
            }
            SimAction::PublishEvent {
                event,
                payload_len,
                tag,
                extra_delay_us,
            } => {
                self.publish_event(event, payload_len, tag, extra_delay_us)?;
            }
            SimAction::FieldSetter {
                op_label,
                consumer,
                tag,
                succeed,
                complete_after_us,
            } => {
                self.submit_field_setter(op_label, consumer, tag, succeed, complete_after_us)?;
            }
            SimAction::CallMethod {
                op_label,
                consumer,
                transport,
                fire_and_forget,
                payload_len,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            } => {
                self.submit_call(
                    op_label,
                    consumer,
                    transport,
                    fire_and_forget,
                    payload_len,
                    timeout_ms,
                    use_direct,
                    reply_rc,
                    fine_shift_ns,
                )?;
            }
            SimAction::CancelCall { op_label } => {
                self.cancel_call(op_label)?;
            }
            SimAction::RestartNode { node } => {
                self.restart_node(node)?;
            }
            SimAction::IsolatedDomainPulse { payload_len } => {
                self.isolated_domain_pulse(payload_len)?;
            }
            SimAction::SimultaneousRace {
                op_label,
                timeout_ms,
            } => {
                self.trigger_simultaneous_race(op_label, timeout_ms)?;
            }
            SimAction::UpdateEffectiveGroups {
                mode,
                reject_budget,
            } => {
                self.update_effective_groups(mode, reject_budget)?;
            }
            SimAction::FieldGet {
                op_label,
                consumer,
                timeout_ms,
            } => {
                self.submit_field_get(op_label, consumer, timeout_ms)?;
            }
            SimAction::StartDirectProvider { mode } => {
                self.start_direct_provider(mode)?;
            }
            SimAction::CallDirect {
                op_label,
                fire_and_forget,
                payload_len,
                timeout_ms,
                reply_rc,
            } => {
                self.call_direct(op_label, fire_and_forget, payload_len, timeout_ms, reply_rc)?;
            }
            SimAction::AddDirectCoProvider => {
                self.add_direct_coprovider()?;
            }
            SimAction::DirectControl { hard_revoke } => {
                self.revoke_local_direct(hard_revoke)?;
            }
            SimAction::NoopNoise { tag } => {
                self.record_trace("world", format!("noise={tag}"), "noop", "ok")?;
            }
        }
        Ok(())
    }

    fn advance_by_us(&mut self, delta_us: u64) -> Result<(), WorldFailure> {
        let target = self
            .now()
            .checked_add(MonoDuration::from_micros(delta_us))
            .unwrap_or(MonoTime::MAX);
        // Step through scheduled events AND SdMachine deadlines in exact causal order.
        loop {
            let next_q = self.queue.next_deadline();
            let next_sd_a = self.ecu_a.sd.next_deadline(self.now());
            let next_sd_b = self.ecu_b.sd.next_deadline(self.now());
            let next_sd_c = self.ecu_c.sd.next_deadline(self.now());
            let next_call_b = self
                .ecu_b
                .in_flight_calls
                .values()
                .map(|c| c.deadline)
                .min();
            let earliest = [next_q, next_sd_a, next_sd_b, next_sd_c, next_call_b]
                .into_iter()
                .flatten()
                .min();
            match earliest {
                Some(t) if t <= target => {
                    if t > self.now() {
                        self.clock.advance_to(t);
                        self.zero_time_steps = 0;
                    } else {
                        self.zero_time_steps += 1;
                        self.check_bounds()?;
                    }
                    self.tick_all()?;
                    self.pump_due_events()?;
                    self.reconcile_all()?;
                }
                _ => {
                    if target > self.now() {
                        self.clock.advance_to(target);
                        self.zero_time_steps = 0;
                    }
                    self.tick_all()?;
                    self.pump_due_events()?;
                    self.reconcile_all()?;
                    break;
                }
            }
        }
        Ok(())
    }

    fn start_providers(&mut self, with_p2: bool) -> Result<(), WorldFailure> {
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

    fn restore_p2(&mut self) -> Result<(), WorldFailure> {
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

    fn withdraw_p2(&mut self) -> Result<(), WorldFailure> {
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

    fn set_domain_paused(&mut self, node: NodeId, paused: bool) -> Result<(), WorldFailure> {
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

    fn set_link_readiness(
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

    fn subscribe(
        &mut self,
        label: u32,
        consumer: ConsumerSlot,
        events: Vec<EventKind>,
    ) -> Result<(), WorldFailure> {
        let empty = BTreeSet::new();
        let dom = main_domain_key();
        let mut actions = Vec::new();
        let event_ids: BTreeSet<u16> = events.iter().map(|e| e.event_id()).collect();

        match consumer {
            ConsumerSlot::RemoteC1 | ConsumerSlot::RemoteC2 | ConsumerSlot::RemoteC3 => {
                let sess = match consumer {
                    ConsumerSlot::RemoteC1 => SESS_C1,
                    ConsumerSlot::RemoteC2 => SESS_C2,
                    ConsumerSlot::RemoteC3 => SESS_C3,
                    _ => unreachable!(),
                };
                let handle = self.alloc_handle_b();
                let groups = self
                    .ecu_b
                    .registry
                    .resolve_subscription_groups(sess, &dom, &event_ids);
                let _status = self
                    .ecu_b
                    .registry
                    .register_subscription(
                        handle,
                        sess,
                        dom,
                        event_ids,
                        groups,
                        None,
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_b
                    .subs
                    .insert(label, (consumer, handle, events.clone()));
                self.oracle.record_subscribe(label, consumer, &events);
                self.oracle
                    .acquire_resource("sub_b", format!("label={label}"), 1);
                self.record_trace(
                    "ecu-b",
                    format!("sub={label}:{}", consumer.as_str()),
                    "subscribe",
                    format!(
                        "handle={} events={}",
                        handle.raw(),
                        EventKind::format_set(&events)
                    ),
                )?;
            }
            ConsumerSlot::LocalA => {
                let handle = self.alloc_handle_a();
                let groups: BTreeSet<u16> = events
                    .iter()
                    .flat_map(|e| e.groups().iter().copied())
                    .collect();
                let _ = self
                    .ecu_a
                    .registry
                    .register_subscription(
                        handle,
                        SESS_LOCAL_A,
                        dom,
                        event_ids,
                        groups,
                        None,
                        &empty,
                        &empty,
                        &mut actions,
                    )
                    .unwrap();
                self.ecu_a.local_subs.insert(label, handle);
                self.oracle.record_subscribe(label, consumer, &events);
                self.oracle
                    .acquire_resource("sub_a", format!("label={label}"), 1);
                self.record_trace(
                    "ecu-a",
                    format!("sub={label}:local-a"),
                    "subscribe",
                    format!("handle={}", handle.raw()),
                )?;
            }
            ConsumerSlot::IsolatedC => {}
        }
        Ok(())
    }

    fn unsubscribe(&mut self, label: u32) -> Result<(), WorldFailure> {
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        if let Some((consumer, handle, _)) = self.ecu_b.subs.remove(&label) {
            let sess = match consumer {
                ConsumerSlot::RemoteC1 => SESS_C1,
                ConsumerSlot::RemoteC2 => SESS_C2,
                ConsumerSlot::RemoteC3 => SESS_C3,
                _ => SESS_C1,
            };
            let _ = self
                .ecu_b
                .registry
                .release(sess, handle, &empty, &empty, &mut actions);
            self.oracle.record_unsubscribe(label);
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "sub_b",
                    format!("label={label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-b",
                format!("sub={label}"),
                "unsubscribe",
                format!("handle={}", handle.raw()),
            )?;
        } else if let Some(handle) = self.ecu_a.local_subs.remove(&label) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, handle, &empty, &empty, &mut actions);
            self.oracle.record_unsubscribe(label);
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "sub_a",
                    format!("label={label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-a",
                format!("sub={label}:local-a"),
                "unsubscribe",
                format!("handle={}", handle.raw()),
            )?;
        }
        Ok(())
    }

    fn publish_event(
        &mut self,
        event: EventKind,
        payload_len: usize,
        tag: u8,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        self.publish_event_inner(event, payload_len, tag, extra_delay_us, false)
    }

    fn publish_event_inner(
        &mut self,
        event: EventKind,
        payload_len: usize,
        tag: u8,
        extra_delay_us: u64,
        committed_notification: bool,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        if !self.ecu_a.registry.local_available(&dom) {
            return self.record_trace(
                "ecu-a",
                format!("event={}", event.as_str()),
                "publish_skipped",
                "local_offer_unavailable",
            );
        }
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| tag.wrapping_add((i & 0xff) as u8))
            .collect();

        // 1. Local same-node delivery on ECU-A via real ServiceRegistry::local_publication_recipients.
        let local_recips =
            self.ecu_a
                .registry
                .local_publication_recipients(&dom, event.event_id(), &[]);
        let local_labels: BTreeSet<u32> = local_recips
            .iter()
            .filter_map(|r| {
                self.ecu_a
                    .local_subs
                    .iter()
                    .find_map(|(&lbl, &h)| (h == r.handle).then_some(lbl))
            })
            .collect();
        self.oracle
            .check_notification_delivery(
                self.step_index,
                self.now(),
                NodeId::EcuA,
                event,
                self.ecu_a.boot,
                true,
                &local_labels,
                Some(&payload),
                Some(&payload),
            )
            .map_err(WorldFailure::Oracle)?;
        if committed_notification {
            self.oracle
                .check_field_value(
                    self.step_index,
                    self.now(),
                    "local_notifier",
                    payload.first().copied(),
                )
                .map_err(WorldFailure::Oracle)?;
        }

        // 2. Network delivery to active SD subscribers on ECU-B via real wire encoding + TP/TCP.
        // Extract exact subscribed destination UDP ports from `SdMachine::subscribers`.
        let wire_key = main_wire_key();
        let now = self.now();
        let mut active_groups = Vec::new();
        let mut udp_dest_ports = BTreeSet::new();
        for &g in event.groups() {
            let subs = self.ecu_a.sd.subscribers(now, wire_key, g);
            if !subs.is_empty() {
                active_groups.push(g);
                for (_, opts) in subs {
                    for opt in opts {
                        if let Ok((_, port, proto)) = opt.endpoint()
                            && proto == ip_protocol::UDP
                        {
                            udp_dest_ports.insert(port);
                        }
                    }
                }
            }
        }

        if !active_groups.is_empty() {
            let session_id = self.ecu_a.next_notif_session;
            self.ecu_a.next_notif_session = if session_id == u16::MAX {
                1
            } else {
                session_id + 1
            };
            let msg = Message {
                service_id: MAIN_SERVICE_ID,
                method_id: event.event_id(),
                client_id: 0,
                session_id,
                interface_version: MAIN_MAJOR,
                message_type: message_type::NOTIFICATION,
                return_code: return_code::OK,
                payload: Bytes::from(payload.clone()),
            };
            let origin_boot = self.ecu_a.boot;
            match event.transport() {
                SimTransport::Udp => {
                    if self.ecu_a.udp_ready && self.ecu_a.sec_ready {
                        for dest_port in udp_dest_ports {
                            self.send_udp_message(
                                NodeId::EcuA,
                                NodeId::EcuB,
                                SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                                dest_port,
                                origin_boot,
                                None,
                                &msg,
                                Some(payload.clone()),
                                extra_delay_us,
                                true,
                            )?;
                        }
                    }
                }
                SimTransport::Tcp => {
                    if self.ecu_b.tcp_ready && self.ecu_a.tcp_ready {
                        self.send_tcp_message(
                            NodeId::EcuA,
                            NodeId::EcuB,
                            self.tcp_conn_gen,
                            origin_boot,
                            None,
                            &msg,
                            Some(payload.clone()),
                            extra_delay_us,
                        )?;
                    }
                }
            }
        }

        // Harness-only synthetic shrinker self-test trigger (inactive in normal runs).
        if matches!(
            self.synthetic_bug,
            Some(SyntheticSimBug::DuplicateCallAfterEvA)
        ) && event == EventKind::EvA
            && self.oracle.verified_call_terminals >= 1
        {
            let target_op = self
                .scenario
                .steps
                .iter()
                .find_map(|s| match s.action {
                    SimAction::CallMethod { op_label, .. } => Some(op_label),
                    _ => None,
                })
                .unwrap_or(11);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    target_op,
                    OracleCallOutcome::ResponseOk,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
        }

        let digest = payload_digest(&payload);
        self.record_trace(
            "ecu-a",
            format!(
                "event={} len={payload_len} hash=0x{digest:016x}",
                event.as_str()
            ),
            "publish",
            format!(
                "tag=0x{tag:02x} local_recips={} net_groups={active_groups:?}",
                local_labels.len()
            ),
        )
    }

    fn submit_field_get(
        &mut self,
        op_label: u32,
        consumer: ConsumerSlot,
        _timeout_ms: u64,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let token = self.ecu_a.next_call_token;
        self.ecu_a.next_call_token += 1;
        let target =
            self.ecu_a
                .registry
                .resolve_method_target(&dom, FIELD_GETTER, false, true, token);
        match target {
            Ok(MethodTargetDecision::FieldGetter { .. }) => {
                let actual_tag = self.ecu_a.field_cached_tag;
                self.oracle
                    .check_field_value(self.step_index, self.now(), "getter", actual_tag)
                    .map_err(WorldFailure::Oracle)?;
                self.record_trace(
                    "ecu-a",
                    format!("getter:op={op_label}:{}", consumer.as_str()),
                    "field_getter_ok",
                    format!("tag={actual_tag:?}"),
                )
            }
            Err(err) => self.record_trace(
                "ecu-a",
                format!("getter:op={op_label}:{}", consumer.as_str()),
                "field_getter_rejected",
                format!("{err:?}"),
            ),
            Ok(_) => Ok(()),
        }
    }

    fn submit_field_setter(
        &mut self,
        op_label: u32,
        _consumer: ConsumerSlot,
        tag: u8,
        succeed: bool,
        complete_after_us: u64,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let token = self.ecu_a.next_call_token;
        self.ecu_a.next_call_token += 1;
        let target =
            self.ecu_a
                .registry
                .resolve_method_target(&dom, FIELD_SETTER, false, false, token);
        match target {
            Ok(MethodTargetDecision::FieldSetter(start)) => {
                let at = self
                    .now()
                    .saturating_add(MonoDuration::from_micros(complete_after_us.max(100)));
                self.schedule_event(
                    at,
                    16,
                    WorldEvent::FieldSetterFinish {
                        ecu_a_boot: self.ecu_a.boot,
                        op_label,
                        field_handle: start.field_handle,
                        call_token: token,
                        tag,
                        succeed,
                    },
                )?;
                self.record_trace(
                    "ecu-a",
                    format!("setter:op={op_label}"),
                    "field_setter_start",
                    format!("handle={} token={token}", start.field_handle.raw()),
                )
            }
            Err(err) => self.record_trace(
                "ecu-a",
                format!("setter:op={op_label}"),
                "field_setter_rejected",
                format!("{err:?}"),
            ),
            Ok(_) => Ok(()),
        }
    }

    fn record_rejected_call(
        &mut self,
        op_label: u32,
        fire_and_forget: bool,
        deadline: MonoTime,
    ) -> Result<(), WorldFailure> {
        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                None,
                None,
            )
            .map_err(WorldFailure::Oracle)?;
        self.oracle
            .check_call_terminal(
                self.step_index,
                self.now(),
                op_label,
                OracleCallOutcome::Rejected,
                None,
                None,
            )
            .map_err(WorldFailure::Oracle)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_call(
        &mut self,
        op_label: u32,
        consumer: ConsumerSlot,
        transport: SimTransport,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        use_direct: bool,
        reply_rc: u8,
        fine_shift_ns: i32,
    ) -> Result<(), WorldFailure> {
        let deadline = self
            .now()
            .saturating_add(MonoDuration::saturating_from_millis(timeout_ms.max(1)));
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| (op_label as u8).wrapping_add((i & 0xff) as u8))
            .collect();

        // Cross-ECU direct is STRICTLY forbidden per Stage 5 §2.1.
        if use_direct && consumer.node() != NodeId::EcuA {
            self.cross_ecu_direct_denied += 1;
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            self.record_trace(
                consumer.node().as_str(),
                format!("call:op={op_label}"),
                "direct_denied_cross_ecu",
                "forbidden",
            )?;
            return Ok(());
        }

        // Same-node local call against MAIN_SERVICE_ID (`0x1234`):
        // Check real sole-provider eligibility on `ecu_a.registry` (PR-011 / runtime/src/direct.rs:200-224).
        // When MAIN_SERVICE_ID is cooperatively provided (`p1` + `p2`), direct grant MUST be denied!
        if use_direct
            && consumer == ConsumerSlot::LocalA
            && self.scenario.topology.allow_local_direct
        {
            let dom = main_domain_key();
            let owners: BTreeSet<SessionId> = self
                .ecu_a
                .registry
                .local_provide_handles(&dom)
                .into_iter()
                .map(|(sess, _)| sess)
                .collect();
            if owners.len() != 1 {
                self.cooperative_direct_denied += 1;
                return self.record_trace(
                    "ecu-a",
                    format!("call:op={op_label}"),
                    "direct_denied_cooperative",
                    format!("owners={}", owners.len()),
                );
            }
            // Even with a single provider on MAIN_SERVICE_ID (if P2 withdrawn), MAIN_SERVICE_ID
            // is incomplete (`local_available == false`), so direct is also denied.
            if !self.ecu_a.registry.local_available(&dom) {
                return self.record_trace(
                    "ecu-a",
                    format!("call:op={op_label}"),
                    "direct_denied_unavailable",
                    "local_offer_incomplete",
                );
            }
        }

        // Remote call from ECU-B to ECU-A over real UDP (incl. TP) or TCP!
        if consumer.node() != NodeId::EcuB {
            return Ok(());
        }
        let wire_key = main_wire_key();
        if self.ecu_b.sd.remote_service(self.now(), wire_key).is_none() {
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_skipped",
                "remote_service_unavailable",
            );
        }
        // Enforce real link & security readiness on ECU-B BEFORE admitting/sending!
        match transport {
            SimTransport::Udp => {
                if !self.ecu_b.udp_ready || !self.ecu_b.sec_ready {
                    self.record_rejected_call(op_label, fire_and_forget, deadline)?;
                    return self.record_trace(
                        "ecu-b",
                        format!("call:op={op_label}"),
                        "call_rejected_link_down",
                        format!(
                            "udp_ready={} sec_ready={}",
                            self.ecu_b.udp_ready, self.ecu_b.sec_ready
                        ),
                    );
                }
            }
            SimTransport::Tcp => {
                if !self.ecu_b.tcp_ready || !self.ecu_a.tcp_ready || !self.ecu_b.sec_ready {
                    self.record_rejected_call(op_label, fire_and_forget, deadline)?;
                    return self.record_trace(
                        "ecu-b",
                        format!("call:op={op_label}"),
                        "call_rejected_link_down",
                        format!(
                            "tcp_b={} tcp_a={} sec_b={}",
                            self.ecu_b.tcp_ready, self.ecu_a.tcp_ready, self.ecu_b.sec_ready
                        ),
                    );
                }
            }
        }

        if transport == SimTransport::Udp
            && self.udp.rotation_pending
            && let Err(reason) = self.udp.rotate(self.now())
        {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                reason,
            );
        }
        if transport == SimTransport::Tcp
            && self
                .tcp_streams
                .get(&(self.tcp_conn_gen, NodeId::EcuB))
                .is_some_and(|c| c.closed)
        {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "stream_closing",
            );
        }

        const WAIT_WEIGHT: usize = 64;
        if self.ecu_b.sdk_wait.can_admit(WAIT_WEIGHT).is_err() {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "sdk_wait_budget",
            );
        }

        // Check pre-admission TCP `ResourceReject` fault BEFORE mutating outbound/wait state!
        let tcp_fault = if transport == SimTransport::Tcp {
            self.match_fault(FaultTarget::TcpStreamFrame)
        } else {
            None
        };
        if let Some((rid, FaultKind::ResourceReject)) = tcp_fault {
            self.mark_fault_observed(rid);
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_resource_rejected",
                format!("fault_id={rid}"),
            );
        }

        let method_id = match (transport, fire_and_forget) {
            (SimTransport::Udp, false) => METHOD_UDP_RR,
            (SimTransport::Tcp, false) => METHOD_TCP_RR,
            (SimTransport::Tcp, true) => METHOD_TCP_FF,
            (SimTransport::Udp, true) => METHOD_UDP_FF,
        };

        let (cid, assoc) = match transport {
            SimTransport::Udp => (self.udp.client_id, &mut self.udp.association),
            SimTransport::Tcp => (0x0200, &mut self.ecu_b.tcp_outbound),
        };
        let Ok((pending_key, job_id)) =
            assoc.allocate_request_ids(MAIN_SERVICE_ID, method_id, cid, None)
        else {
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "call_rejected",
                "outbound_id_exhausted",
            );
        };

        let fine_deadline = FineMonoTime::from_mono_time(deadline);
        assoc.insert_pending(
            pending_key,
            job_id,
            MAIN_MAJOR,
            fire_and_forget,
            fine_deadline,
            None,
        );
        let sdk_op_id = u64::from(op_label);
        let _ = self
            .ecu_b
            .sdk_wait
            .insert_method(sdk_op_id, WAIT_WEIGHT, deadline, false);
        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                (!fire_and_forget).then_some(reply_rc),
                (fire_and_forget || reply_rc == 0).then(|| payload.clone()),
            )
            .map_err(WorldFailure::Oracle)?;
        self.oracle
            .acquire_resource("call_b", format!("op={op_label}"), 1);

        self.ecu_b.in_flight_calls.insert(
            op_label,
            PendingRemoteCall {
                transport,
                key: pending_key,
                job_id,
                sdk_op_id,
                deadline,
                fine_shift_ns,
            },
        );
        if !fire_and_forget {
            self.ecu_b.remote_reply_rc.insert(op_label, reply_rc);
        }

        let payload_hash = payload_digest(&payload);
        let req_msg = Message {
            service_id: MAIN_SERVICE_ID,
            method_id,
            client_id: pending_key.client_id,
            session_id: pending_key.session_id,
            interface_version: MAIN_MAJOR,
            message_type: if fire_and_forget {
                message_type::REQUEST_NO_RETURN
            } else {
                message_type::REQUEST
            },
            return_code: return_code::OK,
            payload: Bytes::from(payload),
        };

        // Schedule actual wire transmission and defer `SendWriteComplete` until the
        // LAST segment / LAST byte has actually been written to the wire!
        match transport {
            SimTransport::Udp => {
                let src = SocketAddr::new(ECU_B_SD.ip(), self.udp.port);
                let last_write_at = self.send_udp_message(
                    NodeId::EcuB,
                    NodeId::EcuA,
                    src,
                    ECU_A_UDP_PORT,
                    self.ecu_b.boot,
                    Some(op_label),
                    &req_msg,
                    None,
                    0,
                    false,
                )?;
                let written_at =
                    FineMonoTime::from_nanos(u128::from(last_write_at.as_micros()) * 1_000 + 100);
                self.schedule_event(
                    last_write_at,
                    0,
                    WorldEvent::SendWriteComplete {
                        ecu_b_boot: self.ecu_b.boot,
                        op_label,
                        transport: SimTransport::Udp,
                        conn_gen: None,
                        key: pending_key,
                        job_id,
                        sdk_op_id,
                        fire_and_forget,
                        written_at,
                    },
                )?;
            }
            SimTransport::Tcp => {
                self.queue_tcp_frame(
                    NodeId::EcuB,
                    NodeId::EcuA,
                    self.tcp_conn_gen,
                    self.ecu_b.boot,
                    Some(op_label),
                    &req_msg,
                    None,
                    0,
                    tcp_fault,
                    Some((pending_key, job_id, fire_and_forget)),
                )?;
            }
        }
        self.record_trace(
            "ecu-b",
            format!("call:op={op_label} ses={}", pending_key.session_id),
            "call_submit",
            format!(
                "transport={} ff={fire_and_forget} len={payload_len} rc={reply_rc} hash=0x{payload_hash:016x}",
                transport.as_str()
            ),
        )
    }

    fn start_direct_provider(&mut self, mode: DirectGrantMode) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();

        // Tear down any previous grant & provider handles cleanly before re-configuring mode.
        self.revoke_local_direct(true)?;
        for h in std::mem::take(&mut self.ecu_a.direct_coprovider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT_CO, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_provider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT, h, &empty, &empty, &mut actions);
        }
        if let Some(tok) = self.ecu_a.direct_token_handle.take() {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, tok, &empty, &empty, &mut actions);
        }

        // Register sole local provider SESS_P_DIRECT for DIRECT_SERVICE_ID (`0x5678`).
        let h_prov = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register_provide(
                h_prov,
                SESS_P_DIRECT,
                dir_dom.clone(),
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.direct_provider_handles.push(h_prov);
        for m in [METHOD_UDP_RR, METHOD_UDP_FF] {
            let h = self.alloc_handle_a();
            self.ecu_a
                .registry
                .register(
                    h,
                    SESS_P_DIRECT,
                    RegistrationKind::Method {
                        service: dir_dom.clone(),
                        method: m,
                    },
                    &empty,
                    &empty,
                    &mut actions,
                )
                .unwrap();
            self.ecu_a.direct_provider_handles.push(h);
        }
        // Register real Use + AccessToken on SESS_LOCAL_A via ServiceRegistry!
        let h_tok = self.alloc_handle_a();
        let _ = self
            .ecu_a
            .registry
            .acquire_service_token(
                h_tok,
                SESS_LOCAL_A,
                dir_dom.clone(),
                &empty,
                &empty,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.direct_token_handle = Some(h_tok);
        if self.scenario.topology.allow_local_direct {
            self.establish_direct_grant_for_service(mode)?;
        }
        self.record_trace(
            "ecu-a",
            format!("direct_svc:0x{:04x}", DIRECT_SERVICE_ID),
            "start_direct_provider",
            format!(
                "mode={} granted={:?}",
                mode.as_str(),
                self.ecu_a.direct_submit.caller_grant_keys()
            ),
        )
    }

    fn add_direct_coprovider(&mut self) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        let h_prov = self.alloc_handle_a();
        self.ecu_a
            .registry
            .register_provide(
                h_prov,
                SESS_P_DIRECT_CO,
                dir_dom,
                &empty,
                &empty,
                &mut removed,
                &mut actions,
            )
            .unwrap();
        self.ecu_a.direct_coprovider_handles.push(h_prov);
        // Second provider breaks sole-provider invariant -> hard revoke existing direct grant!
        self.revoke_local_direct(true)?;
        self.record_trace(
            "ecu-a",
            format!("direct_svc:0x{:04x}", DIRECT_SERVICE_ID),
            "direct_coprovider_revoked_grant",
            format!(
                "owners=2 grant_count={}",
                self.ecu_a.direct_coord.grant_count()
            ),
        )
    }

    fn establish_direct_grant_for_service(
        &mut self,
        mode: DirectGrantMode,
    ) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        // Compute sole local provider strictly from ServiceRegistry (matching runtime/src/direct.rs:200-224).
        let providers = self.ecu_a.registry.local_provide_handles(&dir_dom);
        let unique_owners: BTreeSet<SessionId> = providers.iter().map(|(s, _)| *s).collect();
        if unique_owners.len() != 1 {
            self.cooperative_direct_denied += 1;
            return Ok(());
        }
        let (provider_sess, provider_handle) = providers[0];
        let Some(token_handle) = self.ecu_a.direct_token_handle else {
            return Ok(());
        };
        let token_valid = self.ecu_a.registry.registration(token_handle).is_some();
        if !token_valid {
            return Ok(());
        }

        let mut candidates = Vec::new();
        if matches!(mode, DirectGrantMode::RrOnly | DirectGrantMode::Mixed) {
            candidates.push(DirectCandidate {
                member: DirectGrantMember::Method {
                    id: METHOD_UDP_RR,
                    fire_and_forget: false,
                },
                policy_allowed: true,
            });
        }
        if matches!(mode, DirectGrantMode::FfOnly | DirectGrantMode::Mixed) {
            candidates.push(DirectCandidate {
                member: DirectGrantMember::Method {
                    id: METHOD_UDP_FF,
                    fire_and_forget: true,
                },
                policy_allowed: true,
            });
        }

        let plans = self
            .ecu_a
            .direct_coord
            .propose_for_token(DirectProposalInput {
                issuer_boot: self.ecu_a.boot,
                auth_gen: 1,
                platform_supports_direct: true,
                stopping: false,
                domain_offline: self.ecu_a.registry.domain_effectively_offline("ecu"),
                local_available: self.ecu_a.registry.local_available(&dir_dom),
                method_paused: false,
                caller: SESS_LOCAL_A,
                provider: provider_sess,
                caller_is_local_alive: true,
                provider_is_sole_local_alive: unique_owners.len() == 1,
                both_have_peer_identity: true,
                service: dir_dom.clone(),
                minor: MAIN_MINOR,
                token_resource: DirectResourceRef {
                    session_boot: self.ecu_a.boot,
                    session_id: SESS_LOCAL_A,
                    session_generation: 1,
                    handle: token_handle,
                },
                provider_resource: DirectResourceRef {
                    session_boot: self.ecu_a.boot,
                    session_id: provider_sess,
                    session_generation: 1,
                    handle: provider_handle,
                },
                candidates,
            });
        let hold = MonoDuration::from_micros(DIRECT_ATTACH_FD_HOLD_MICROS);
        let recheck = DirectRecheckFacts {
            stopping: false,
            current_auth_gen: 1,
            method_paused: false,
            domain_offline: self.ecu_a.registry.domain_effectively_offline("ecu"),
            caller_alive: true,
            provider_alive: true,
            local_available: self.ecu_a.registry.local_available(&dir_dom),
            sole_provider_valid: unique_owners.len() == 1,
            token_valid,
            member_valid: true,
        };
        for plan in plans {
            let dec = self.ecu_a.direct_coord.finish_attachment(
                plan.key,
                plan.generation,
                1,
                recheck,
                if plan.needs_socket_pair {
                    DirectPairOutcome::Created
                } else {
                    DirectPairOutcome::NotNeeded
                },
                self.now(),
                hold,
            );
            if let DirectFinishDecision::Deliver {
                key,
                generation,
                send_fds,
                ..
            } = dec
            {
                if send_fds {
                    let provider =
                        self.ecu_a
                            .direct_coord
                            .handle_attach_ack(provider_sess, key, generation);
                    let caller =
                        self.ecu_a
                            .direct_coord
                            .handle_attach_ack(SESS_LOCAL_A, key, generation);
                    if !provider.release_provider_fd || !caller.release_caller_fd {
                        self.ecu_a.direct_coord.on_attach_delivery_failed(
                            key,
                            generation,
                            provider.release_provider_fd.then_some(provider_sess),
                        );
                        return Err(WorldFailure::InvalidScenario(
                            "direct attachment was not acknowledged".into(),
                        ));
                    }
                }
                let DirectGrantMember::Method {
                    id,
                    fire_and_forget,
                } = plan.member
                else {
                    return Err(WorldFailure::InvalidScenario(
                        "expected a direct method".into(),
                    ));
                };
                let methods = BTreeSet::from([id]);
                if !self.ecu_a.direct_submit.install_grant(
                    generation,
                    Some(DirectCallerSlot {
                        key,
                        token_handle,
                        methods: methods.clone(),
                        fire_and_forget: fire_and_forget.then_some(id).into_iter().collect(),
                        active: true,
                        draining: false,
                    }),
                ) {
                    self.ecu_a.direct_coord.on_attach_delivery_failed(
                        key,
                        generation,
                        Some(provider_sess),
                    );
                    return Err(WorldFailure::InvalidScenario(
                        "direct caller slot rejected".into(),
                    ));
                }
                self.ecu_a
                    .direct_provider
                    .install_slot(generation, key, methods);
                self.record_trace(
                    "ecu-a",
                    format!("direct_grant:gen={generation}"),
                    "direct_attached",
                    format!("send_fds={send_fds} method={id}"),
                )?;
            }
        }
        Ok(())
    }

    fn call_direct(
        &mut self,
        op_label: u32,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        reply_rc: u8,
    ) -> Result<(), WorldFailure> {
        let dir_dom = direct_domain_key();
        let deadline = self
            .now()
            .saturating_add(MonoDuration::saturating_from_millis(timeout_ms.max(1)));
        let payload: Vec<u8> = (0..payload_len)
            .map(|i| (op_label as u8).wrapping_add((i & 0xff) as u8))
            .collect();
        if !self.ecu_a.registry.local_available(&dir_dom) {
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_skipped",
                "service_unavailable",
            );
        }
        let method = if fire_and_forget {
            METHOD_UDP_FF
        } else {
            METHOD_UDP_RR
        };
        let grants = self.ecu_a.direct_submit.caller_grant_keys();
        let route = grants.iter().copied().find(|&(generation, key)| {
            self.ecu_a
                .direct_submit
                .check_caller_route(generation, key, method, false)
                == DirectRouteDecision::Admit {
                    is_ff: fire_and_forget,
                }
        });
        let Some((grant_gen, grant_key)) = route else {
            // CallDirect explicitly asks for a direct route. Report the denial
            // rather than silently submitting on a different transport.
            let action = if grants.is_empty() || self.ecu_a.direct_submit.has_soft_draining() {
                self.cooperative_direct_denied += 1;
                "direct_denied_no_grant"
            } else {
                self.direct_method_not_granted += 1;
                "direct_method_not_granted"
            };
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                action,
                format!("method={method}"),
            );
        };
        let direct_op = self.ecu_a.next_direct_op;
        self.ecu_a.next_direct_op += 1;

        if !fire_and_forget
            && self
                .ecu_a
                .direct_submit
                .admit_call(direct_op, grant_key, grant_gen, deadline, false)
                .is_err()
        {
            self.record_rejected_call(op_label, false, deadline)?;
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_rejected",
                "submit_budget",
            );
        }
        let provider_admit = self.ecu_a.direct_provider.admit_request(
            grant_gen,
            direct_op,
            method,
            fire_and_forget,
            Some(false),
            false,
            true,
        );
        if !matches!(provider_admit, DirectProviderAdmit::Admit { .. }) {
            if !fire_and_forget {
                self.ecu_a.direct_submit.cancel_call(direct_op, self.now());
            }
            self.record_rejected_call(op_label, fire_and_forget, deadline)?;
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_provider_rejected",
                format!("{provider_admit:?}"),
            );
        }

        self.oracle
            .record_call_admitted(
                self.step_index,
                self.now(),
                op_label,
                fire_and_forget,
                deadline,
                (!fire_and_forget).then_some(reply_rc),
                (!fire_and_forget && reply_rc == 0).then(|| payload.clone()),
            )
            .map_err(WorldFailure::Oracle)?;

        let written_at = self.fine_now();
        self.oracle.record_call_written(op_label, written_at);

        if fire_and_forget {
            self.ecu_a.direct_submit.record_write_queued(grant_gen);
            self.ecu_a.direct_submit.record_write_finished(grant_gen);
            self.direct_calls_completed += 1;
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::FfSent,
                    Some(written_at),
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            return self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}"),
                "direct_ff_sent",
                format!("gen={grant_gen}"),
            );
        }

        self.ecu_a
            .direct_submit
            .mark_call_sent(direct_op, grant_gen);
        self.direct_ops.insert(op_label, (grant_gen, direct_op));
        self.oracle
            .acquire_resource("direct_call_a", format!("op={op_label}"), 1);

        let deliver_at = self.now().saturating_add(MonoDuration::from_micros(500));
        let len = payload.len();
        self.schedule_event(
            deliver_at,
            len,
            WorldEvent::DirectReplyDeliver {
                ecu_a_boot: self.ecu_a.boot,
                op_label,
                grant_gen,
                direct_op,
                payload,
                return_code: reply_rc,
            },
        )?;
        self.record_trace(
            "ecu-a",
            format!("direct:op={op_label}"),
            "direct_rr_submit",
            format!("gen={grant_gen} direct_op={direct_op} rc={reply_rc}"),
        )
    }

    fn revoke_local_direct(&mut self, hard_revoke: bool) -> Result<(), WorldFailure> {
        let (_cnt, _actions) = self.ecu_a.direct_coord.revoke_scope(
            DirectRevokeScope::All,
            DirectDetachCode::Cancelled,
            !hard_revoke,
        );
        for (gen_id, key) in self.ecu_a.direct_submit.caller_grant_keys() {
            if hard_revoke {
                let (_empty, calls, _acks) = self.ecu_a.direct_submit.detach_grant(gen_id);
                self.ecu_a.direct_provider.detach_slot(gen_id, true);
                for direct_op in calls {
                    if let Some((&op_label, _)) = self
                        .direct_ops
                        .iter()
                        .find(|&(_, &(g, d))| g == gen_id && d == direct_op)
                    {
                        self.direct_ops.remove(&op_label);
                        self.oracle
                            .check_call_terminal(
                                self.step_index,
                                self.now(),
                                op_label,
                                OracleCallOutcome::Revoked,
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
                }
            } else {
                let _ = self.ecu_a.direct_submit.begin_soft_drain(gen_id);
                let _ = self.ecu_a.direct_provider.close_peer_detached(gen_id);
            }
            self.record_trace(
                "ecu-a",
                format!("direct_grant:key={}:gen={gen_id}", key.grant_id),
                if hard_revoke {
                    "direct_hard_revoke"
                } else {
                    "direct_soft_drain"
                },
                "ok",
            )?;
            self.finish_direct_drain(gen_id);
        }
        Ok(())
    }

    fn finish_direct_drain(&mut self, generation: u64) {
        if self
            .ecu_a
            .direct_submit
            .try_complete_soft_drain(generation)
            .is_some()
        {
            self.ecu_a.direct_provider.detach_slot(generation, false);
        }
    }

    fn cancel_call(&mut self, op_label: u32) -> Result<(), WorldFailure> {
        if let Some(call) = self.ecu_b.in_flight_calls.remove(&op_label) {
            self.ecu_b.remote_reply_rc.remove(&op_label);
            let _ = self.ecu_b.sdk_wait.remove(call.sdk_op_id);
            let now_fine = self.fine_now();
            match call.transport {
                SimTransport::Udp => {
                    let _ = self.udp.association.expire_pending(now_fine, &[call.key]);
                }
                SimTransport::Tcp => {
                    let _ = self
                        .ecu_b
                        .tcp_outbound
                        .expire_pending(now_fine, &[call.key]);
                }
            }
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Cancelled,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(
                    self.step_index,
                    self.now(),
                    "call_b",
                    format!("op={op_label}"),
                    1,
                )
                .map_err(WorldFailure::Oracle)?;
            self.record_trace(
                "ecu-b",
                format!("call:op={op_label}"),
                "cancel_call",
                "cancelled",
            )?;
        } else if let Some((gen_id, direct_op)) = self.direct_ops.remove(&op_label) {
            let _ = self.ecu_a.direct_submit.cancel_call(direct_op, self.now());
            self.finish_direct_drain(gen_id);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    self.now(),
                    op_label,
                    OracleCallOutcome::Cancelled,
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
            self.record_trace(
                "ecu-a",
                format!("direct:op={op_label}:gen={gen_id}"),
                "cancel_direct",
                "cancelled",
            )?;
        }
        Ok(())
    }

    fn restart_node(&mut self, node: NodeId) -> Result<(), WorldFailure> {
        match node {
            NodeId::EcuA => {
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
                )?;
            }
            NodeId::EcuB => {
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
                )?;
            }
            NodeId::EcuC => {}
        }
        Ok(())
    }

    fn isolated_domain_pulse(&mut self, payload_len: usize) -> Result<(), WorldFailure> {
        let key = iso_domain_key();
        let wire_key = main_wire_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut actions = Vec::new();
        if !self.ecu_c.provider_started {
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
                    key.clone(),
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
        // Local publication in "ecu-isolated" must reach ONLY ECU-C (derived strictly from
        // `ecu_c.registry.local_publication_recipients`, never hardcoded!) and never bleed into
        // ECU-A or ECU-B despite identical numeric ServiceKey 0x1234/1/1.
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

    fn trigger_simultaneous_race(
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

    fn update_effective_groups(
        &mut self,
        mode: u8,
        reject_budget: bool,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let (map, members) = match mode {
            1 => {
                // Add group 3 to EvA (tests effective config expansion + optional budget rejection!).
                (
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
                )
            }
            2 => {
                // Remove group 2 from EvB (tests config shrink while keeping G1 alive!).
                (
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
                )
            }
            _ => (
                BTreeMap::from([
                    (EventKind::EvA.event_id(), BTreeSet::from([1])),
                    (EventKind::EvB.event_id(), BTreeSet::from([1, 2])),
                    (EventKind::FieldNotifier.event_id(), BTreeSet::from([1])),
                    (EventKind::EvC.event_id(), BTreeSet::from([2])),
                ]),
                default_event_members(),
            ),
        };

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

    #[allow(clippy::too_many_arguments)]
    fn send_udp_message(
        &mut self,
        from: NodeId,
        to: NodeId,
        source: SocketAddr,
        dest_port: u16,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
        is_notification: bool,
    ) -> Result<MonoTime, WorldFailure> {
        let cfg = self.tp_config();
        let parts: Vec<_> = segment_parts(msg, &cfg).unwrap().collect();
        let is_tp = parts.len() > 1;
        let tp_key = is_tp.then_some(OracleTpKey {
            dest: to,
            dest_port,
            source,
            service_id: msg.service_id,
            method_id: msg.method_id,
            client_id: msg.client_id,
            interface_version: msg.interface_version,
            base_type: msg.message_type & !message_type::TP_FLAG,
        });

        let mut encoded_segments: Vec<Vec<u8>> = parts.iter().map(|s| s.encode()).collect();

        // Check fault rules on TP or UDP notifications.
        let mut reorder_hit = None;
        if is_tp
            && let Some((rid, FaultKind::ReorderTp)) = self.match_fault(FaultTarget::UdpTpMessage)
        {
            encoded_segments.reverse();
            reorder_hit = Some(rid);
            self.udp_tp_reordered += 1;
        }

        let mut dup_hit = None;
        if is_notification && let Some((rid, kind)) = self.match_fault(FaultTarget::UdpNotification)
        {
            match kind {
                FaultKind::DropWire => {
                    self.mark_fault_observed(rid);
                    self.record_trace(
                        from.as_str(),
                        format!("udp:mid=0x{:04x}", msg.method_id),
                        "udp_notif_dropped_wire",
                        format!("fault_id={rid}"),
                    )?;
                    return Ok(self.now());
                }
                FaultKind::Duplicate => {
                    dup_hit = Some(rid);
                }
                _ => {}
            }
        }

        if let Some(key) = tp_key {
            self.oracle
                .register_tp_original(key, msg.session_id, msg.payload.to_vec());
            if dup_hit.is_some() {
                self.oracle
                    .register_tp_original(key, msg.session_id, msg.payload.to_vec());
            }
        }

        let now = self.now();
        let transit_delay = 1_000u64.saturating_add(extra_delay_us);
        let mut last_write_at = now;
        for (idx, seg_bytes) in encoded_segments.into_iter().enumerate() {
            let write_at = now.saturating_add(MonoDuration::from_micros((idx as u64) * 200));
            last_write_at = write_at;
            let deliver_at = write_at.saturating_add(MonoDuration::from_micros(transit_delay));
            let fine_rx = FineMonoTime::from_nanos(
                u128::from(deliver_at.as_micros()) * 1_000 + 250 + (idx as u128) * 10,
            );
            let len = seg_bytes.len();
            self.schedule_event(
                deliver_at,
                len,
                WorldEvent::UdpDataDeliver {
                    from,
                    to,
                    source,
                    dest_port,
                    origin_boot,
                    op_label,
                    bytes: seg_bytes.clone(),
                    expected_payload: expected_payload.clone(),
                    fine_rx,
                },
            )?;
            if let Some(rid) = dup_hit {
                let dup_at = deliver_at.saturating_add(MonoDuration::from_micros(300));
                let dup_fine =
                    FineMonoTime::from_nanos(u128::from(dup_at.as_micros()) * 1_000 + 300);
                self.schedule_event(
                    dup_at,
                    len,
                    WorldEvent::UdpDataDeliver {
                        from,
                        to,
                        source,
                        dest_port,
                        origin_boot,
                        op_label,
                        bytes: seg_bytes,
                        expected_payload: expected_payload.clone(),
                        fine_rx: dup_fine,
                    },
                )?;
                self.mark_fault_observed(rid);
            }
        }
        if let Some(rid) = reorder_hit {
            self.mark_fault_observed(rid);
        }
        Ok(last_write_at)
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_message(
        &mut self,
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        let fault = self.match_fault(FaultTarget::TcpStreamFrame);
        self.queue_tcp_frame(
            from,
            to,
            conn_gen,
            origin_boot,
            op_label,
            msg,
            expected_payload,
            extra_delay_us,
            fault,
            None,
        )
    }

    /// Reserve serial writer time, without committing any bytes before the
    /// writer wakes. A cancelled zero-byte job cannot become a receive event.
    #[allow(clippy::too_many_arguments)]
    fn queue_tcp_frame(
        &mut self,
        from: NodeId,
        to: NodeId,
        conn_gen: u64,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: &Message,
        expected_payload: Option<Vec<u8>>,
        extra_delay_us: u64,
        fault: Option<(u32, FaultKind)>,
        request: Option<(OutboundPendingKey, u64, bool)>,
    ) -> Result<(), WorldFailure> {
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        let mut bytes = msg.encode().unwrap();
        let mut chunk_size = bytes.len();
        let mut eof = false;
        let mut pause = 0;
        if let Some((rid, kind)) = fault {
            match kind {
                FaultKind::ResourceReject => {
                    self.mark_fault_observed(rid);
                    return Ok(());
                }
                FaultKind::TcpShortWrite(n) => {
                    self.tcp_short_writes += 1;
                    chunk_size = n.max(1);
                }
                FaultKind::TcpWouldBlock => pause = 10_000,
                FaultKind::TcpHalfFrameEof => {
                    bytes.truncate(bytes.len() / 2);
                    eof = true;
                }
                _ => return Err(WorldFailure::InvalidScenario("invalid TCP fault".into())),
            }
            self.mark_fault_observed(rid);
        }
        let now = self.now();
        let stream = self.tcp_streams.entry((conn_gen, from)).or_default();
        if stream.closed {
            return Ok(());
        }
        let start = stream
            .next_write_at
            .max(now)
            .saturating_add(MonoDuration::from_micros(pause));
        stream.next_write_at = start.saturating_add(MonoDuration::from_micros(
            bytes.len().div_ceil(chunk_size) as u64 * 50,
        ));
        stream.closed = eof;
        self.schedule_event(
            start,
            bytes.len(),
            WorldEvent::TcpBeginWrite {
                from,
                to,
                conn_gen,
                origin_boot,
                op_label,
                bytes,
                chunk_size,
                eof,
                delay_us: 1_000u64.saturating_add(extra_delay_us),
                expected_payload,
                request,
            },
        )
    }

    fn close_tcp_generation(&mut self, conn_gen: u64) -> Result<(), WorldFailure> {
        let now = self.now();
        if conn_gen != self.tcp_conn_gen {
            return Ok(());
        }
        self.oracle.mark_tcp_generation_closed(conn_gen);
        self.ecu_a.tcp_decoders.remove(&conn_gen);
        self.ecu_b.tcp_decoders.remove(&conn_gen);
        self.tcp_streams.clear();
        self.fail_ecu_b_transport(false, Some(conn_gen), now)?;
        self.ecu_b
            .tcp_outbound
            .rotate_epoch(false, now)
            .expect("TCP uses no retired datagram slots");
        self.tcp_conn_gen += 1;
        self.tcp_local_port = if self.tcp_local_port >= 60_000 {
            ECU_B_TCP_BASE_PORT
        } else {
            self.tcp_local_port + 1
        };
        Ok(())
    }

    /// Process EVERY pending call drained from real `OutboundAssociationCore::on_transport_failed`,
    /// completing its `SdkWaitTable` entry and verifying return value (never dropping real state).
    fn fail_ecu_b_transport(
        &mut self,
        fail_udp: bool,
        fail_tcp_gen: Option<u64>,
        now: MonoTime,
    ) -> Result<(), WorldFailure> {
        let fine_now = FineMonoTime::from_mono_time(now);
        let mut drained: Vec<(SimTransport, OutboundPendingKey, u64)> = Vec::new();
        if fail_udp {
            for (key, job_id) in self.udp.association.on_transport_failed(fine_now) {
                drained.push((SimTransport::Udp, key, job_id));
            }
        }
        if fail_tcp_gen.is_some() {
            for (key, job_id) in self.ecu_b.tcp_outbound.on_transport_failed(fine_now) {
                drained.push((SimTransport::Tcp, key, job_id));
            }
        }
        for (transport, key, job_id) in drained {
            let matched_op = self.ecu_b.in_flight_calls.iter().find_map(|(&op, c)| {
                (c.transport == transport && c.key == key && c.job_id == job_id).then_some(op)
            });
            if let Some(op) = matched_op
                && let Some(call) = self.ecu_b.in_flight_calls.remove(&op)
            {
                self.ecu_b.remote_reply_rc.remove(&op);
                let sdk_dec = self.ecu_b.sdk_wait.complete(
                    call.sdk_op_id,
                    SdkReplyInput::Error(TerminalKind::Disconnected),
                    now,
                );
                if sdk_dec.is_none() {
                    return Err(WorldFailure::Oracle(OracleViolation {
                        property: "sdk_wait_completion_matched",
                        step: self.step_index,
                        time: now,
                        identity: format!("call:op={op}"),
                        expected: format!("SdkWaitTable entry for op={}", call.sdk_op_id),
                        actual: "None (missed SDK wait cleanup)".to_owned(),
                    }));
                }
                self.oracle
                    .check_call_terminal(
                        self.step_index,
                        now,
                        op,
                        OracleCallOutcome::Disconnected,
                        None,
                        None,
                    )
                    .map_err(WorldFailure::Oracle)?;
                self.oracle
                    .release_resource(self.step_index, now, "call_b", format!("op={op}"), 1)
                    .map_err(WorldFailure::Oracle)?;
            }
        }
        Ok(())
    }

    fn invalidate_endpoints(&mut self, now: MonoTime) -> Result<(), WorldFailure> {
        self.ecu_b.ledger = None;
        self.ecu_b.pending_sample_meta.clear();
        self.close_tcp_generation(self.tcp_conn_gen)?;
        self.fail_ecu_b_transport(true, None, now)?;
        // Both UDP receivers have been removed. No old partial assembly may
        // survive, even when acquiring the next outgoing lease must wait.
        self.ecu_b.tp_reassembler = Reassembler::with_budget(
            self.ecu_b.tp_budget.clone(),
            self.scenario.budgets.tp_max_sessions,
            self.scenario.budgets.tp_timeout_ms,
        );
        if let Err(reason) = self.udp.rotate(now) {
            self.record_trace("ecu-b", "udp", "rotation_blocked", reason)?;
        }
        self.notif_udp_port = if self.notif_udp_port >= 60_000 {
            ECU_B_NOTIF_UDP_BASE_PORT
        } else {
            self.notif_udp_port + 1
        };
        Ok(())
    }

    fn tick_all(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        let _ = self.ecu_a.sd.tick(now, &mut self.sampler_a);
        let _ = self.ecu_b.sd.tick(now, &mut self.sampler_b);
        let _ = self.ecu_c.sd.tick(now, &mut self.sampler_c);
        self.ecu_a.tp_reassembler.expire(now.as_millis());
        self.ecu_b.tp_reassembler.expire(now.as_millis());
        let _ = self.ecu_a.direct_coord.expire_unacked_fds(now);
        self.udp.reclaim(now);

        // Expire timed-out centralized race calls on ECU-A and release SessionCallAdmission!
        for expired in self.ecu_a.central_calls.expire_at(now) {
            let op_label = expired.record.operation as u32;
            self.ecu_a
                .adm_local
                .remove_in_flight(expired.record.operation);
            if self.race_ops.remove(&op_label).is_some() {
                self.oracle
                    .check_call_terminal(
                        self.step_index,
                        now,
                        op_label,
                        OracleCallOutcome::Timeout,
                        None,
                        None,
                    )
                    .map_err(WorldFailure::Oracle)?;
                self.oracle
                    .release_resource(
                        self.step_index,
                        now,
                        "race_call",
                        format!("op={op_label}"),
                        1,
                    )
                    .map_err(WorldFailure::Oracle)?;
            }
        }

        // Expire timed-out calls on ECU-B via real SdkWaitTable + OutboundAssociationCore.
        let fine_now = FineMonoTime::from_mono_time(now);
        let mut expired_udp = self.udp.association.expire_pending(fine_now, &[]);
        let mut expired_tcp = self.ecu_b.tcp_outbound.expire_pending(fine_now, &[]);
        while let SdkDeadlinePoll::CentralizedExpired { op_id, .. } =
            self.ecu_b.sdk_wait.poll_deadline(now)
        {
            let op = u32::try_from(op_id).expect("SDK operation label");
            let call = self
                .ecu_b
                .in_flight_calls
                .remove(&op)
                .expect("SDK deadline owns an active call");
            self.ecu_b.remote_reply_rc.remove(&op);
            let expired = match call.transport {
                SimTransport::Udp => &mut expired_udp,
                SimTransport::Tcp => &mut expired_tcp,
            };
            let pos = expired
                .iter()
                .position(|pair| *pair == (call.key, call.job_id))
                .expect("SDK and transport must expire the same call");
            expired.swap_remove(pos);
            self.oracle
                .check_call_terminal(
                    self.step_index,
                    now,
                    op,
                    OracleCallOutcome::Timeout,
                    None,
                    None,
                )
                .map_err(WorldFailure::Oracle)?;
            self.oracle
                .release_resource(self.step_index, now, "call_b", format!("op={op}"), 1)
                .map_err(WorldFailure::Oracle)?;
            self.record_trace("ecu-b", format!("call:op={op}"), "call_timeout", "timeout")?;
        }
        assert!(
            expired_udp.is_empty() && expired_tcp.is_empty(),
            "transport expiry without an SDK deadline"
        );
        Ok(())
    }

    fn reconcile_all(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        let dom = main_domain_key();
        let wire_key = main_wire_key();

        // 1. ECU-A: reconcile ServiceRegistry -> NetworkOfferTracker::plan -> SdMachine::provide/withdraw!
        let mut desired = BTreeMap::new();
        let domain_online = !self.ecu_a.registry.domain_effectively_offline("ecu");
        if let Some(period) = self.ecu_a.registry.local_offer_period(&dom) {
            let spec = NetworkOfferSpec {
                minor: MAIN_MINOR,
                ttl_seconds: self.scenario.topology.offer_ttl_secs,
                udp_port: Some(ECU_A_UDP_PORT),
                tcp_port: Some(ECU_A_TCP_PORT),
                groups: BTreeSet::from([1, 2]),
                event_transports: BTreeMap::from([
                    (
                        EventKind::EvA.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([1])),
                    ),
                    (
                        EventKind::EvB.event_id(),
                        (ProviderTransport::Tcp, BTreeSet::from([1, 2])),
                    ),
                    (
                        EventKind::FieldNotifier.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([1])),
                    ),
                    (
                        EventKind::EvC.event_id(),
                        (ProviderTransport::Udp, BTreeSet::from([2])),
                    ),
                ]),
                field_notifiers: BTreeSet::from([EventKind::FieldNotifier.event_id()]),
                multicast_groups: Vec::new(),
                offer_timing: NetworkOfferTimingSpec {
                    initial_delay_min_ms: 0,
                    initial_delay_max_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 1,
                    cyclic_offer_ms: self.scenario.topology.cyclic_offer_ms,
                    request_response_min_ms: 0,
                    request_response_max_ms: 0,
                },
            };
            desired.insert(
                wire_key,
                DesiredNetworkOffer {
                    local_offer_period: period,
                    spec,
                    udp_ready: self.ecu_a.udp_ready && self.ecu_a.sec_ready,
                },
            );
        }

        self.ecu_a
            .sd
            .set_service_udp_ready(wire_key, self.ecu_a.udp_ready && self.ecu_a.sec_ready);
        self.ecu_a.sd.set_offered_group_specs(
            wire_key,
            BTreeMap::from([
                (
                    1u16,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: true,
                    },
                ),
                (
                    2u16,
                    OfferedGroupSpec {
                        transports: BTreeSet::from([
                            ProviderTransport::Udp,
                            ProviderTransport::Tcp,
                        ]),
                        has_udp_field: false,
                    },
                ),
            ]),
        );

        let offer_actions = self.ecu_a.offer_tracker.plan(domain_online, &desired);
        for act in offer_actions {
            match act {
                NetworkOfferAction::Withdraw(k) => {
                    if self.ecu_a.sd.withdraw(k).is_ok() {
                        self.ecu_a.offer_tracker.commit_withdraw_accepted(k);
                    }
                }
                NetworkOfferAction::Offer {
                    key,
                    local_offer_period,
                } => {
                    let want = &desired[&key];
                    let eps = vec![
                        OptionValue::ipv4(ipv4_octets(ECU_A_SD), ECU_A_UDP_PORT, false, false),
                        OptionValue::ipv4(ipv4_octets(ECU_A_SD), ECU_A_TCP_PORT, true, false),
                    ];
                    let cfg = OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 0,
                            repetition_base_ms: 100,
                            repetitions: 1,
                            cyclic_ms: self.scenario.topology.cyclic_offer_ms,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    };
                    if self
                        .ecu_a
                        .sd
                        .provide(
                            now,
                            key,
                            MAIN_MINOR,
                            want.spec.ttl_seconds,
                            eps,
                            vec![1, 2],
                            cfg,
                        )
                        .is_ok()
                    {
                        self.ecu_a.offer_tracker.commit_offer_accepted(
                            key,
                            local_offer_period,
                            want.spec.clone(),
                        );
                    }
                }
            }
        }

        // 2. Drain SD events on ECU-A and ECU-B.
        self.drain_sd_events()?;

        // 3. ECU-B: reconcile demanded eventgroups from ServiceRegistry::subscription_intents()
        //    (matching production event_bridge.rs: unadmitted events are excluded from
        //    subscription_intents) -> SdMachine::subscribe/unsubscribe and ConsumerGroupLedger!
        let demand_periods = self.ecu_b.registry.service_group_demand_periods(&dom);
        let intents = self.ecu_b.registry.subscription_intents();
        let selected_events: BTreeSet<u16> = intents
            .iter()
            .filter(|i| i.service == dom)
            .flat_map(|i| i.events.iter().copied())
            .collect();
        let demanded_groups: BTreeSet<u16> =
            someipx_protocol::subscription::selected_groups_and_transports(
                &self.ecu_b.event_members,
                &selected_events,
            )
            .into_keys()
            .collect();
        // Verify exact set-algebra demand against independent oracle at EVERY reconcile!
        self.oracle
            .check_remote_demand(self.step_index, now, &demanded_groups)
            .map_err(WorldFailure::Oracle)?;

        let remote_avail = self.ecu_b.sd.remote_service(now, wire_key).is_some();
        let link_ready = self.ecu_b.udp_ready && self.ecu_b.tcp_ready && self.ecu_b.sec_ready;

        // Unsubscribe groups no longer demanded or whose demand period changed.
        for g in [1u16, 2, 3] {
            if self.ecu_b.sd.has_subscription(wire_key, g) {
                let period_changed = self
                    .ecu_b
                    .ledger
                    .as_ref()
                    .and_then(|l| l.group_binding(g))
                    .is_some_and(|b| demand_periods.get(&g) != Some(&b.demand_period));
                if !demanded_groups.contains(&g) || period_changed {
                    let _ = self.ecu_b.sd.unsubscribe(now, wire_key, g);
                    self.oracle.unregister_group(g);
                }
            }
        }

        if let Some(ledger) = &mut self.ecu_b.ledger {
            let live_consumers: BTreeSet<HandleId> =
                self.ecu_b.subs.values().map(|&(_, h, _)| h).collect();
            let supported: BTreeSet<u16> = self.ecu_b.event_members.iter().map(|m| m.id).collect();
            let mut cactions = Vec::new();
            self.oracle.refresh_attempts(&self.ecu_b.sd, wire_key);
            ledger.sync_groups_and_events(
                &self.ecu_b.event_members,
                supported,
                &demanded_groups,
                &demand_periods,
                &live_consumers,
                &mut cactions,
            );
            for (&g, &period) in &demand_periods {
                if let Some(binding) = ledger.group_binding(g)
                    && binding.demand_period == period
                {
                    let st = self.ecu_b.sd.subscription_attempt_state(
                        wire_key,
                        g,
                        binding.sd_generation,
                    );
                    ledger.sync_group_attempt(g, binding.sd_generation, st, &mut cactions);
                }
            }
            let consumers_map: BTreeMap<HandleId, Vec<u16>> = intents
                .iter()
                .filter(|i| i.service == dom)
                .map(|i| (i.handle, i.events.to_vec()))
                .collect();
            ledger.project_consumers(&self.ecu_b.event_members, &consumers_map, &mut cactions);
            // Drive dynamic Field initial-value requests on already-bound groups (matching event_bridge.rs:1042).
            for &g in &demanded_groups {
                let sd_has_sub = self.ecu_b.sd.has_subscription(wire_key, g);
                if let Some((field_consumers, added, retry)) = ledger
                    .check_dynamic_group_initial_need(
                        now,
                        g,
                        ProviderTransport::Udp,
                        &self.ecu_b.event_members,
                        &consumers_map,
                        sd_has_sub,
                    )
                {
                    let ok = if added.is_empty() {
                        true
                    } else {
                        self.ecu_b
                            .sd
                            .request_initial_value(now, wire_key, g)
                            .is_ok()
                    };
                    ledger.commit_dynamic_group_initial_request(
                        now,
                        g,
                        field_consumers,
                        added,
                        retry,
                        ok,
                    );
                }
            }
            self.apply_consumer_actions(now, cactions)?;
        }

        // Subscribe newly demanded groups when remote service is discovered & link is ready.
        if remote_avail && link_ready {
            if self.ecu_b.ledger.is_none() {
                let interest = self
                    .ecu_b
                    .registry
                    .used_service_period(&dom, false)
                    .unwrap_or(someipx_protocol::id::RemoteInterestPeriod(1));
                let sub_p = self
                    .ecu_b
                    .registry
                    .service_subscription_period(&dom)
                    .unwrap_or(someipx_protocol::id::SubscriptionPeriod(1));
                self.ecu_b.ledger =
                    Some(ConsumerGroupLedger::new(interest, sub_p, false, 64 * 1024));
            }
            for &g in &demanded_groups {
                let Some(&demand_period) = demand_periods.get(&g) else {
                    continue;
                };
                if !self.ecu_b.sd.has_subscription(wire_key, g)
                    && !self.ecu_b.sd.is_unsubscribing(wire_key, g)
                {
                    let counter = self.ecu_b.sub_counter & 0x0f;
                    self.ecu_b.sub_counter = self.ecu_b.sub_counter.wrapping_add(1) & 0x0f;
                    let eps = vec![
                        OptionValue::ipv4(ipv4_octets(ECU_B_SD), self.notif_udp_port, false, false),
                        OptionValue::ipv4(ipv4_octets(ECU_B_SD), self.tcp_local_port, true, false),
                    ];
                    if let Ok(sd_gen) = self.ecu_b.sd.subscribe(
                        now,
                        wire_key,
                        g,
                        counter,
                        self.scenario.topology.sub_ttl_secs,
                        eps,
                        false,
                        &mut self.sampler_b,
                    ) {
                        let st = self
                            .ecu_b
                            .sd
                            .subscription_attempt_state(wire_key, g, sd_gen);
                        let mut cactions = Vec::new();
                        if let Some(ledger) = &mut self.ecu_b.ledger {
                            self.oracle.register_group(g, sd_gen);
                            self.oracle.refresh_attempts(&self.ecu_b.sd, wire_key);
                            ledger.bind_dynamic_group(g, demand_period, sd_gen, st, &mut cactions);
                        }
                        self.apply_consumer_actions(now, cactions)?;
                    }
                }
            }
        }

        // 4. Tick SD state machines at `now` and flush outbound SD packets on all 3 nodes
        //    via prepare_transmit / complete_transmit!
        let _ = self.ecu_a.sd.tick(now, &mut self.sampler_a);
        let _ = self.ecu_b.sd.tick(now, &mut self.sampler_b);
        let _ = self.ecu_c.sd.tick(now, &mut self.sampler_c);
        self.flush_sd_node(NodeId::EcuA)?;
        self.flush_sd_node(NodeId::EcuB)?;
        self.flush_sd_node(NodeId::EcuC)?;
        Ok(())
    }

    fn flush_sd_node(&mut self, node: NodeId) -> Result<(), WorldFailure> {
        let now = self.now();
        loop {
            let attempt = match node {
                NodeId::EcuA => self.ecu_a.sd.prepare_transmit(now),
                NodeId::EcuB => self.ecu_b.sd.prepare_transmit(now),
                NodeId::EcuC => self.ecu_c.sd.prepare_transmit(now),
            };
            let Ok(Some(att)) = attempt else {
                break;
            };

            // Check pre-wire local send failure on ECU-A (distinct from post-send wire drop!).
            if node == NodeId::EcuA
                && let Some((rid, kind)) = self.match_fault(FaultTarget::LocalSdSendA)
            {
                match kind {
                    FaultKind::LocalSendWouldBlock => {
                        let _ = self.ecu_a.sd.complete_transmit(
                            att.id,
                            TransmitOutcome::WouldBlock,
                            now,
                        );
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            "ecu-a",
                            format!("sd_tx:id={}", att.id.raw()),
                            "sd_local_would_block",
                            format!("fault_id={rid}"),
                        )?;
                        break;
                    }
                    FaultKind::LocalSendFailed => {
                        let _ = self.ecu_a.sd.complete_transmit(
                            att.id,
                            TransmitOutcome::Failed(TransmitErrorKind::Other),
                            now,
                        );
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            "ecu-a",
                            format!("sd_tx:id={}", att.id.raw()),
                            "sd_local_send_failed",
                            format!("fault_id={rid}"),
                        )?;
                        continue;
                    }
                    _ => {}
                }
            }

            // Local send succeeds -> commit Sent BEFORE wire transit faults!
            let _ = match node {
                NodeId::EcuA => self
                    .ecu_a
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
                NodeId::EcuB => self
                    .ecu_b
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
                NodeId::EcuC => self
                    .ecu_c
                    .sd
                    .complete_transmit(att.id, TransmitOutcome::Sent, now),
            };
            self.sd_packets_sent += 1;

            // Inspect decoded real SD packet entries to match wire fault targets accurately.
            let target_kind = classify_sd_packet(&att.bytes);
            if let Some(ft) = target_kind
                && let Some((rid, fkind)) = self.match_fault(ft)
            {
                match fkind {
                    FaultKind::DropWire => {
                        if ft == FaultTarget::SdSubscribeAck {
                            self.sd_acks_dropped += 1;
                        }
                        self.mark_fault_observed(rid);
                        self.record_trace(
                            node.as_str(),
                            format!("sd_wire:target={}", ft.as_str()),
                            "sd_dropped_wire",
                            format!("fault_id={rid} bytes={}", att.bytes.len()),
                        )?;
                        continue;
                    }
                    FaultKind::DelayUs(extra) => {
                        self.mark_fault_observed(rid);
                        self.route_sd_datagram(node, att.target, att.bytes, extra)?;
                        continue;
                    }
                    _ => {}
                }
            }

            self.route_sd_datagram(node, att.target, att.bytes, 0)?;
        }
        Ok(())
    }

    fn route_sd_datagram(
        &mut self,
        from: NodeId,
        target: SocketAddr,
        bytes: Vec<u8>,
        extra_delay_us: u64,
    ) -> Result<(), WorldFailure> {
        let at = self
            .now()
            .saturating_add(MonoDuration::from_micros(500 + extra_delay_us));
        let (src, dest_node) = match from {
            NodeId::EcuA => (ECU_A_SD, NodeId::EcuB),
            NodeId::EcuB => (ECU_B_SD, NodeId::EcuA),
            // ECU-C is on isolated multicast/subnet — never delivered to ECU-A or ECU-B!
            NodeId::EcuC => return Ok(()),
        };
        let len = bytes.len();
        self.schedule_event(
            at,
            len,
            WorldEvent::SdDatagramDeliver {
                to: dest_node,
                source: src,
                destination: target.ip(),
                bytes,
            },
        )
    }

    fn drain_sd_events(&mut self) -> Result<(), WorldFailure> {
        let now = self.now();
        let dom = main_domain_key();
        let empty = BTreeSet::new();
        let mut removed = Vec::new();
        let mut sactions = Vec::new();

        // ECU-A SD events (provider side: subscriber registration / initial value requests).
        while let Some(ev) = self.ecu_a.sd.next_event() {
            let initial_reg = match ev {
                SdEvent::Subscribed {
                    registration,
                    initial: true,
                    ..
                } => Some((registration, false)),
                SdEvent::InitialValueRetry { registration, .. } => Some((registration, true)),
                _ => None,
            };
            if let Some((registration, retry)) = initial_reg {
                let planned = self.ecu_a.initial_tracker.take_dynamic_plan(
                    registration.key,
                    registration,
                    &[EventKind::FieldNotifier.event_id()],
                    retry,
                );
                if planned.is_empty() {
                    continue;
                }
                // Find the subscriber's actual advertised UDP port from `ecu_a.sd.subscribers`.
                let dest_port = self
                    .ecu_a
                    .sd
                    .subscribers(now, registration.key, registration.group)
                    .into_iter()
                    .find(|(r, _)| *r == registration)
                    .and_then(|(_, opts)| {
                        opts.into_iter().find_map(|o| {
                            o.endpoint().ok().and_then(|(_, port, proto)| {
                                (proto == ip_protocol::UDP).then_some(port)
                            })
                        })
                    })
                    .unwrap_or(self.notif_udp_port);

                // Immediately send Field initial value using current cached tag!
                if let Some(tag) = self.ecu_a.field_cached_tag
                    && self.ecu_a.registry.local_available(&dom)
                    && self.ecu_a.udp_ready
                    && self.ecu_a.sec_ready
                {
                    // The value is fixed at publication. A later Setter may
                    // commit while the initial sample is still in transit.
                    self.oracle
                        .check_field_value(self.step_index, now, "initial_at_send", Some(tag))
                        .map_err(WorldFailure::Oracle)?;
                    let init_payload = vec![tag; 24];
                    let msg = Message {
                        service_id: MAIN_SERVICE_ID,
                        method_id: EventKind::FieldNotifier.event_id(),
                        client_id: 0,
                        session_id: self.ecu_a.next_notif_session,
                        interface_version: MAIN_MAJOR,
                        message_type: message_type::NOTIFICATION,
                        return_code: return_code::OK,
                        payload: Bytes::from(init_payload.clone()),
                    };
                    self.ecu_a.next_notif_session = if self.ecu_a.next_notif_session == u16::MAX {
                        1
                    } else {
                        self.ecu_a.next_notif_session + 1
                    };
                    self.send_udp_message(
                        NodeId::EcuA,
                        NodeId::EcuB,
                        SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                        dest_port,
                        self.ecu_a.boot,
                        None,
                        &msg,
                        Some(init_payload),
                        0,
                        true,
                    )?;
                }
            }
        }

        // ECU-B SD events (consumer side: service availability, reboot, subscription state).
        while let Some(ev) = self.ecu_b.sd.next_event() {
            match ev {
                SdEvent::PeerRestarted(peer) => {
                    if peer != ECU_A_SD {
                        continue;
                    }
                    self.invalidate_endpoints(now)?;
                    self.oracle.on_ecu_b_observed_reboot(self.ecu_a.boot);
                    let new_gen = self.tcp_conn_gen;
                    self.record_trace(
                        "ecu-b",
                        format!("peer={peer}"),
                        "sd_peer_restarted",
                        format!(
                            "new_tcp_gen={new_gen} udp_port={} notif_port={}",
                            self.udp.port, self.notif_udp_port
                        ),
                    )?;
                }
                SdEvent::Available(remote) => {
                    let _ = self.ecu_b.registry.discovered(
                        dom.clone(),
                        remote.minor,
                        true,
                        true,
                        &empty,
                        &empty,
                        &mut removed,
                        &mut sactions,
                    );
                    self.record_trace(
                        "ecu-b",
                        format!("svc=0x{:04x}", MAIN_SERVICE_ID),
                        "sd_service_available",
                        format!("minor={}", remote.minor),
                    )?;
                }
                SdEvent::Unavailable { cause, .. } => {
                    // PeerRestarted owns transport invalidation. This per-service
                    // event must never charge another socket for the same reboot.
                    self.ecu_b.ledger = None;
                    self.ecu_b.pending_sample_meta.clear();
                    self.oracle.clear_remote_bindings();
                    let _ = self.ecu_b.registry.discovered(
                        dom.clone(),
                        MAIN_MINOR,
                        false,
                        true,
                        &empty,
                        &empty,
                        &mut removed,
                        &mut sactions,
                    );
                    self.record_trace(
                        "ecu-b",
                        format!("svc=0x{:04x}", MAIN_SERVICE_ID),
                        "sd_service_unavailable",
                        format!("{cause:?}"),
                    )?;
                }
                SdEvent::Subscription {
                    group,
                    generation,
                    attempt,
                    state,
                    ..
                } => {
                    self.oracle
                        .observe_subscription(group, generation, attempt, &state);
                    let live_handles: BTreeSet<HandleId> =
                        self.ecu_b.subs.values().map(|&(_, h, _)| h).collect();
                    let mut cactions = Vec::new();
                    if let Some(ledger) = &mut self.ecu_b.ledger {
                        let applied = ledger.on_sd_subscription_state(
                            &self.ecu_b.event_members,
                            group,
                            generation,
                            attempt,
                            state.clone(),
                            &live_handles,
                            &mut cactions,
                        );
                        if applied {
                            self.apply_consumer_actions(now, cactions)?;
                        }
                    }
                    self.oracle
                        .check_dispatch(self.step_index, now)
                        .map_err(WorldFailure::Oracle)?;
                    self.record_trace(
                        "ecu-b",
                        format!(
                            "sd_sub:g={group}:gen={}:att={}",
                            generation.raw(),
                            attempt.raw()
                        ),
                        "sd_subscription_event",
                        format!("{state:?}"),
                    )?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn apply_consumer_actions(
        &mut self,
        now: MonoTime,
        cactions: Vec<ConsumerAction>,
    ) -> Result<(), WorldFailure> {
        let dom = main_domain_key();
        let mut sactions = Vec::new();
        for ca in cactions {
            match ca {
                ConsumerAction::SetStatus {
                    events,
                    state: sub_st,
                    recipients,
                } => {
                    self.ecu_b.registry.network_subscription_status(
                        &dom,
                        &events,
                        sub_st,
                        recipients.as_ref(),
                        &mut sactions,
                    );
                }
                ConsumerAction::DropPendingSamples { event_ids } => {
                    for ev_id in event_ids {
                        self.ecu_b.pending_sample_meta.remove(&ev_id);
                    }
                }
                ConsumerAction::FlushPendingSample {
                    event_id,
                    recipients,
                    cache_field: _,
                } => {
                    let meta = self.ecu_b.pending_sample_meta.remove(&event_id);
                    if let Some(ek) = event_kind_from_id(event_id) {
                        let labels: BTreeSet<u32> = self
                            .ecu_b
                            .subs
                            .iter()
                            .filter(|(_, (_, h, _))| recipients.contains(h))
                            .map(|(&l, _)| l)
                            .collect();
                        self.oracle
                            .check_flush(self.step_index, now, ek, &labels, meta.as_ref())
                            .map_err(WorldFailure::Oracle)?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn pump_due_events(&mut self) -> Result<(), WorldFailure> {
        while let Some(ev) = self.queue.pop_due(self.now()) {
            self.events_processed += 1;
            self.last_dispatched_tie_key = ev.tie_key;
            self.check_bounds()?;
            self.handle_world_event(ev.payload)?;
            self.oracle
                .check_dispatch(self.step_index, self.now())
                .map_err(WorldFailure::Oracle)?;
            self.drain_sd_events()?;
        }
        Ok(())
    }

    fn handle_world_event(&mut self, event: WorldEvent) -> Result<(), WorldFailure> {
        let now = self.now();
        match event {
            WorldEvent::SdDatagramDeliver {
                to,
                source,
                destination,
                bytes,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes.len());
                let dg = SdDatagram {
                    bytes,
                    source,
                    destination,
                    interface: 0,
                };
                match to {
                    NodeId::EcuA => {
                        // Ensure TCP provider association is registered on ECU-A when ECU-B's TCP is ready.
                        if self.ecu_a.tcp_ready && self.ecu_b.tcp_ready {
                            self.ecu_a.sd.set_provider_association(
                                someipx_protocol::id::AssociationKey {
                                    service: main_wire_key(),
                                    peer: SocketAddr::new(ECU_B_SD.ip(), self.tcp_local_port),
                                    transport: ProviderTransport::Tcp,
                                },
                                Some(someipx_protocol::id::AssociationGeneration(
                                    self.tcp_conn_gen,
                                )),
                            );
                        }
                        let parsed = self.ecu_a.sd.parse_datagram(&dg);
                        for item in parsed.into_iter().flatten() {
                            let _ = self.ecu_a.sd.apply_message(now, item, &mut self.sampler_a);
                        }
                    }
                    NodeId::EcuB => {
                        let parsed = self.ecu_b.sd.parse_datagram(&dg);
                        for item in parsed.into_iter().flatten() {
                            let _ = self.ecu_b.sd.apply_message(now, item, &mut self.sampler_b);
                        }
                    }
                    NodeId::EcuC => {}
                }
            }
            WorldEvent::TcpBeginWrite {
                from,
                to,
                conn_gen,
                origin_boot,
                op_label,
                bytes,
                chunk_size,
                eof,
                delay_us,
                expected_payload,
                request,
            } => {
                self.in_flight_bytes -= bytes.len();
                if conn_gen != self.tcp_conn_gen {
                    return Ok(());
                }
                if let Some((key, job_id, _)) = request {
                    let eligible = op_label
                        .and_then(|op| self.ecu_b.in_flight_calls.get(&op))
                        .is_some_and(|c| {
                            c.transport == SimTransport::Tcp
                                && c.key == key
                                && c.job_id == job_id
                                && now < c.deadline
                        });
                    if !eligible {
                        if eof {
                            self.tcp_streams.entry((conn_gen, from)).or_default().closed = false;
                        }
                        return Ok(());
                    }
                }
                // Once writing starts, finish the frame or close the generation.
                // Ordered arrival is distinct from writer availability.
                let mut written = now;
                let count = bytes.len().div_ceil(chunk_size);
                for (index, chunk) in bytes.chunks(chunk_size).enumerate() {
                    written = now.saturating_add(MonoDuration::from_micros(index as u64 * 50));
                    let stream = self.tcp_streams.entry((conn_gen, from)).or_default();
                    let at = written
                        .saturating_add(MonoDuration::from_micros(delay_us))
                        .max(stream.next_delivery_at);
                    stream.next_delivery_at = at.saturating_add(MonoDuration::from_micros(1));
                    let last = index + 1 == count;
                    self.schedule_event(
                        at,
                        chunk.len(),
                        WorldEvent::TcpChunkDeliver {
                            to,
                            conn_gen,
                            origin_boot,
                            op_label,
                            chunk: chunk.to_vec(),
                            is_eof: eof && last,
                            expected_payload: if last { expected_payload.clone() } else { None },
                            fine_rx: FineMonoTime::from_nanos(
                                u128::from(at.as_micros()) * 1000 + 250,
                            ),
                        },
                    )?;
                }
                if !eof && let Some((key, job_id, fire_and_forget)) = request {
                    let op_label = op_label.expect("request operation");
                    self.schedule_event(
                        written,
                        0,
                        WorldEvent::SendWriteComplete {
                            ecu_b_boot: origin_boot,
                            op_label,
                            transport: SimTransport::Tcp,
                            conn_gen: Some(conn_gen),
                            key,
                            job_id,
                            sdk_op_id: u64::from(op_label),
                            fire_and_forget,
                            written_at: FineMonoTime::from_nanos(
                                u128::from(written.as_micros()) * 1000 + 100,
                            ),
                        },
                    )?;
                }
            }
            WorldEvent::SendWriteComplete {
                ecu_b_boot,
                op_label,
                transport,
                conn_gen,
                key,
                job_id,
                sdk_op_id,
                fire_and_forget,
                written_at,
            } => {
                if ecu_b_boot != self.ecu_b.boot {
                    return Ok(());
                }
                if let Some(cg) = conn_gen
                    && cg != self.tcp_conn_gen
                {
                    return Ok(());
                }
                if !self
                    .ecu_b
                    .in_flight_calls
                    .get(&op_label)
                    .is_some_and(|c| c.key == key && c.job_id == job_id && c.transport == transport)
                {
                    return Ok(());
                }
                self.oracle.record_call_written(op_label, written_at);
                let assoc = match transport {
                    SimTransport::Udp => &mut self.udp.association,
                    SimTransport::Tcp => &mut self.ecu_b.tcp_outbound,
                };
                if fire_and_forget {
                    let dec = assoc.on_ff_sent(key, job_id, written_at);
                    if matches!(dec, OutboundFfSentDecision::Completed { .. }) {
                        self.oracle.expect_written_ff(
                            op_label,
                            conn_gen,
                            self.tp_config().datagram_budget,
                        );
                        self.ecu_b.in_flight_calls.remove(&op_label);
                        let sdk_dec = self.ecu_b.sdk_wait.complete(
                            sdk_op_id,
                            SdkReplyInput::AcceptedSend,
                            now,
                        );
                        if sdk_dec.is_none() {
                            return Err(WorldFailure::Oracle(OracleViolation {
                                property: "sdk_wait_completion_matched",
                                step: self.step_index,
                                time: now,
                                identity: format!("call:op={op_label}"),
                                expected: format!("SdkWaitTable entry for op={sdk_op_id}"),
                                actual: "None on FF send completion".to_owned(),
                            }));
                        }
                        self.oracle
                            .check_call_terminal(
                                self.step_index,
                                now,
                                op_label,
                                OracleCallOutcome::FfSent,
                                Some(written_at),
                                None,
                            )
                            .map_err(WorldFailure::Oracle)?;
                        self.oracle
                            .release_resource(
                                self.step_index,
                                now,
                                "call_b",
                                format!("op={op_label}"),
                                1,
                            )
                            .map_err(WorldFailure::Oracle)?;
                        self.record_trace(
                            "ecu-b",
                            format!("call:op={op_label}"),
                            "ff_send_complete",
                            format!(
                                "written_ns={} tie={}",
                                written_at.as_nanos(),
                                self.last_dispatched_tie_key
                            ),
                        )?;
                    }
                } else {
                    let _ = assoc.mark_send_completed(key, job_id, written_at);
                    self.record_trace(
                        "ecu-b",
                        format!("call:op={op_label}"),
                        "rr_send_complete",
                        format!(
                            "written_ns={} tie={}",
                            written_at.as_nanos(),
                            self.last_dispatched_tie_key
                        ),
                    )?;
                }
            }
            WorldEvent::UdpDataDeliver {
                from: _,
                to,
                source,
                dest_port,
                origin_boot,
                op_label,
                bytes,
                expected_payload,
                fine_rx,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(bytes.len());
                // Demultiplex by the bound local socket, never by a scenario label.
                if to == NodeId::EcuB
                    && dest_port != self.notif_udp_port
                    && (self.udp.rotation_pending || dest_port != self.udp.port)
                {
                    if dest_port >= ECU_B_NOTIF_UDP_BASE_PORT {
                        self.stale_notifications_blocked += 1;
                    }
                    self.record_trace(
                        "ecu-b",
                        format!("udp_rx:port={dest_port}"),
                        "closed_receiver_port_drop",
                        format!(
                            "udp_port={} notif_port={}",
                            self.udp.port, self.notif_udp_port
                        ),
                    )?;
                    return Ok(());
                }
                let decoded_list = someipx_wire::decode_datagram(&bytes, 65536, Default::default());
                for item in decoded_list {
                    let Ok(msg) = item else {
                        continue;
                    };
                    let is_tp = (msg.message_type & message_type::TP_FLAG) != 0;
                    let tp_obs = if is_tp && msg.payload.len() > 4 {
                        let h = u32::from_be_bytes(msg.payload[..4].try_into().unwrap());
                        let offset = (h & !15) as usize;
                        let more = (h & 1) != 0;
                        let data = msg.payload[4..].to_vec();
                        let key = OracleTpKey {
                            dest: to,
                            dest_port,
                            source,
                            service_id: msg.service_id,
                            method_id: msg.method_id,
                            client_id: msg.client_id,
                            interface_version: msg.interface_version,
                            base_type: msg.message_type & !message_type::TP_FLAG,
                        };
                        Some((key, msg.session_id, offset, data, more))
                    } else {
                        None
                    };

                    let assembled = match to {
                        NodeId::EcuA => self
                            .ecu_a
                            .tp_reassembler
                            .push(source, msg, now.as_millis())
                            .unwrap_or(None),
                        NodeId::EcuB => self
                            .ecu_b
                            .tp_reassembler
                            .push(source, msg, now.as_millis())
                            .unwrap_or(None),
                        NodeId::EcuC => None,
                    };

                    if let Some((tp_key, ses, offset, data, more)) = tp_obs {
                        self.oracle
                            .observe_tp_segment(
                                self.step_index,
                                now,
                                tp_key,
                                ses,
                                offset,
                                &data,
                                more,
                                self.scenario.budgets.tp_timeout_ms,
                                assembled.as_ref().map(|m| m.payload.as_ref()),
                            )
                            .map_err(WorldFailure::Oracle)?;
                    }

                    if let Some(complete) = assembled {
                        self.deliver_assembled_message(
                            to,
                            SimTransport::Udp,
                            Some(source),
                            None,
                            origin_boot,
                            op_label,
                            complete,
                            expected_payload.as_deref(),
                            fine_rx,
                        )?;
                    }
                }
            }
            WorldEvent::TcpChunkDeliver {
                to,
                conn_gen,
                origin_boot,
                op_label,
                chunk,
                is_eof,
                expected_payload,
                fine_rx,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(chunk.len());
                // Closed TCP connection generation: NEVER recreate decoders on EITHER node!
                if conn_gen != self.tcp_conn_gen {
                    return Ok(());
                }
                let decoders = match to {
                    NodeId::EcuA => &mut self.ecu_a.tcp_decoders,
                    NodeId::EcuB => &mut self.ecu_b.tcp_decoders,
                    NodeId::EcuC => return Ok(()),
                };
                let dec = decoders.entry(conn_gen).or_insert_with(|| {
                    TcpDecoder::new(self.scenario.budgets.tcp_decoder_bytes, Default::default())
                });
                let frames = match dec.push(&chunk) {
                    Ok(f) => f,
                    Err(_) => {
                        // Never silently swallow TCP decode errors: close generation and fail pending!
                        self.close_tcp_generation(conn_gen)?;
                        self.record_trace(
                            to.as_str(),
                            format!("tcp:gen={conn_gen}"),
                            "tcp_decode_error_closed",
                            format!("chunk_len={}", chunk.len()),
                        )?;
                        return Ok(());
                    }
                };
                if is_eof {
                    let _ = dec.finish();
                    self.close_tcp_generation(conn_gen)?;
                    self.record_trace(
                        to.as_str(),
                        format!("tcp:gen={conn_gen}"),
                        "tcp_eof_closed",
                        format!("frames={}", frames.len()),
                    )?;
                }
                for frame in frames {
                    if to == NodeId::EcuB {
                        self.oracle
                            .check_tcp_frame_generation(self.step_index, now, conn_gen)
                            .map_err(WorldFailure::Oracle)?;
                    }
                    self.deliver_assembled_message(
                        to,
                        SimTransport::Tcp,
                        None,
                        Some(conn_gen),
                        origin_boot,
                        op_label,
                        frame,
                        expected_payload.as_deref(),
                        fine_rx,
                    )?;
                }
            }
            WorldEvent::FieldSetterFinish {
                ecu_a_boot,
                op_label,
                field_handle,
                call_token,
                tag,
                succeed,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(16);
                if ecu_a_boot != self.ecu_a.boot {
                    return Ok(());
                }
                let reg_live = self.ecu_a.registry.registration(field_handle).is_some();
                let offer_complete = self.ecu_a.registry.local_available(&main_domain_key());
                let rc = if succeed {
                    return_code::OK
                } else {
                    return_code::NOT_OK
                };
                let decision = self.ecu_a.registry.complete_field_setter(
                    field_handle,
                    call_token,
                    SESS_P2,
                    rc,
                    false,
                );
                let (committed, notified) = match decision {
                    FieldSetterCommit::CommitAndNotify { .. } => (true, true),
                    FieldSetterCommit::CommitSilent => (true, false),
                    FieldSetterCommit::DoNotCommit => (false, false),
                };
                self.oracle
                    .check_field_commit(
                        self.step_index,
                        now,
                        reg_live,
                        offer_complete,
                        committed,
                        notified,
                        tag,
                    )
                    .map_err(WorldFailure::Oracle)?;
                if committed {
                    self.ecu_a.field_cached_tag = Some(tag);
                    self.oracle
                        .check_field_value(
                            self.step_index,
                            now,
                            "setter_commit",
                            self.ecu_a.field_cached_tag,
                        )
                        .map_err(WorldFailure::Oracle)?;
                    if let (Some(reg_id), Some(bind_id)) =
                        (self.ecu_a.field_reg_id, self.ecu_a.field_binding_id)
                    {
                        let fkey = ProviderFieldKey {
                            service: main_wire_key(),
                            getter: Some(FIELD_GETTER),
                            setter: Some(FIELD_SETTER),
                            notifier: Some(EventKind::FieldNotifier.event_id()),
                        };
                        if let Some(tok) = self.ecu_a.field_tracker.begin_commit(
                            fkey,
                            reg_id,
                            bind_id,
                            field_handle,
                        ) {
                            assert!(self.ecu_a.field_tracker.record_submitted(tok));
                            let _ = self.ecu_a.field_tracker.try_confirm(tok);
                        }
                    }
                    if notified {
                        let cached = self.ecu_a.field_cached_tag.expect("committed Field value");
                        self.publish_event_inner(EventKind::FieldNotifier, 32, cached, 0, true)?;
                    }
                }
                self.record_trace(
                    "ecu-a",
                    format!("setter:op={op_label}"),
                    "field_setter_commit",
                    format!("{decision:?}"),
                )?;
            }
            WorldEvent::DirectReplyDeliver {
                ecu_a_boot,
                op_label,
                grant_gen,
                direct_op,
                payload,
                return_code: rc,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(payload.len());
                if ecu_a_boot != self.ecu_a.boot {
                    return Ok(());
                }
                let claim = self
                    .ecu_a
                    .direct_submit
                    .claim_reply_waiter(grant_gen, direct_op);
                if matches!(
                    claim,
                    someipx_protocol::direct::DirectClaimDecision::Claimed { .. }
                ) {
                    let msg_type = if rc == 0 {
                        message_type::RESPONSE
                    } else {
                        message_type::ERROR
                    };
                    let complete = self
                        .ecu_a
                        .direct_submit
                        .complete_claimed_reply(grant_gen, direct_op, msg_type, rc, false, now);
                    self.ecu_a
                        .direct_submit
                        .abort_claimed_reply(grant_gen, direct_op, now);
                    self.finish_direct_drain(grant_gen);
                    if matches!(
                        complete,
                        someipx_protocol::direct::DirectClaimedReplyDecision::ReadyToCommit { .. }
                    ) {
                        self.direct_ops.remove(&op_label);
                        self.direct_calls_completed += 1;
                        let out = if rc == 0 {
                            OracleCallOutcome::ResponseOk
                        } else {
                            OracleCallOutcome::ResponseError(rc)
                        };
                        self.oracle
                            .check_call_terminal(
                                self.step_index,
                                now,
                                op_label,
                                out,
                                None,
                                Some(&payload),
                            )
                            .map_err(WorldFailure::Oracle)?;
                        self.oracle
                            .release_resource(
                                self.step_index,
                                now,
                                "direct_call_a",
                                format!("op={op_label}"),
                                1,
                            )
                            .map_err(WorldFailure::Oracle)?;
                        self.record_trace(
                            "ecu-a",
                            format!("direct:op={op_label}"),
                            "direct_rr_complete",
                            format!("{out:?}"),
                        )?;
                    }
                }
            }
            WorldEvent::SimRaceReply {
                ecu_a_boot,
                op_label,
                token,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(8);
                if ecu_a_boot != self.ecu_a.boot {
                    return Ok(());
                }
                if let Some(term) = self.ecu_a.central_calls.complete_reply(
                    token,
                    SESS_P1,
                    someipx_protocol::call::ReplyKind::Response,
                    now,
                ) {
                    let _ = term;
                    self.ecu_a.adm_local.remove_in_flight(u64::from(op_label));
                    self.race_ops.remove(&op_label);
                    self.simultaneous_race_winner = Some("reply".to_owned());
                    self.oracle
                        .check_call_terminal(
                            self.step_index,
                            now,
                            op_label,
                            OracleCallOutcome::ResponseOk,
                            None,
                            None,
                        )
                        .map_err(WorldFailure::Oracle)?;
                    self.oracle
                        .release_resource(
                            self.step_index,
                            now,
                            "race_call",
                            format!("op={op_label}"),
                            1,
                        )
                        .map_err(WorldFailure::Oracle)?;
                    self.record_trace(
                        "ecu-a",
                        format!("race:op={op_label}"),
                        "sim_race_winner",
                        format!("reply tie={}", self.last_dispatched_tie_key),
                    )?;
                }
            }
            WorldEvent::SimRaceCancel {
                ecu_a_boot,
                op_label,
            } => {
                self.in_flight_bytes = self.in_flight_bytes.saturating_sub(8);
                if ecu_a_boot != self.ecu_a.boot {
                    return Ok(());
                }
                if self
                    .ecu_a
                    .central_calls
                    .cancel_by_caller_op(SESS_LOCAL_A, u64::from(op_label), false, now)
                    .is_some()
                {
                    self.ecu_a.adm_local.remove_in_flight(u64::from(op_label));
                    self.race_ops.remove(&op_label);
                    self.simultaneous_race_winner = Some("cancel".to_owned());
                    self.oracle
                        .check_call_terminal(
                            self.step_index,
                            now,
                            op_label,
                            OracleCallOutcome::Cancelled,
                            None,
                            None,
                        )
                        .map_err(WorldFailure::Oracle)?;
                    self.oracle
                        .release_resource(
                            self.step_index,
                            now,
                            "race_call",
                            format!("op={op_label}"),
                            1,
                        )
                        .map_err(WorldFailure::Oracle)?;
                    self.record_trace(
                        "ecu-a",
                        format!("race:op={op_label}"),
                        "sim_race_winner",
                        format!("cancel tie={}", self.last_dispatched_tie_key),
                    )?;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn deliver_assembled_message(
        &mut self,
        to: NodeId,
        transport: SimTransport,
        udp_source: Option<SocketAddr>,
        conn_gen: Option<u64>,
        origin_boot: u64,
        op_label: Option<u32>,
        msg: Message,
        expected_payload: Option<&[u8]>,
        fine_rx: FineMonoTime,
    ) -> Result<(), WorldFailure> {
        let now = self.now();
        if to == NodeId::EcuA && msg.message_type == message_type::REQUEST_NO_RETURN {
            self.oracle.expect_ff(op_label.expect("remote FF label"));
        }
        match (to, msg.message_type) {
            // ECU-A receives remote Method Request (RR or FF) from ECU-B -> reply if RR!
            (NodeId::EcuA, message_type::REQUEST) => {
                let dom = main_domain_key();
                if !self.ecu_a.registry.local_available(&dom) {
                    return Ok(());
                }
                let reply_rc = op_label
                    .and_then(|op| self.ecu_b.remote_reply_rc.remove(&op))
                    .unwrap_or(0);
                let (reply_type, reply_code, reply_payload) = if reply_rc == 0 {
                    (message_type::RESPONSE, return_code::OK, msg.payload)
                } else {
                    (message_type::ERROR, reply_rc, Bytes::new())
                };
                let reply = Message {
                    service_id: msg.service_id,
                    method_id: msg.method_id,
                    client_id: msg.client_id,
                    session_id: msg.session_id,
                    interface_version: msg.interface_version,
                    message_type: reply_type,
                    return_code: reply_code,
                    payload: reply_payload,
                };
                match transport {
                    SimTransport::Udp => {
                        if self.ecu_a.udp_ready && self.ecu_a.sec_ready {
                            let _ = self.send_udp_message(
                                NodeId::EcuA,
                                NodeId::EcuB,
                                SocketAddr::new(ECU_A_SD.ip(), ECU_A_UDP_PORT),
                                udp_source.expect("UDP request source").port(),
                                self.ecu_a.boot,
                                op_label,
                                &reply,
                                None,
                                0,
                                false,
                            )?;
                        }
                    }
                    SimTransport::Tcp => {
                        if let Some(cg) = conn_gen
                            && self.ecu_b.tcp_ready
                            && self.ecu_a.tcp_ready
                        {
                            self.send_tcp_message(
                                NodeId::EcuA,
                                NodeId::EcuB,
                                cg,
                                self.ecu_a.boot,
                                op_label,
                                &reply,
                                None,
                                0,
                            )?;
                        }
                    }
                }
            }
            (NodeId::EcuA, message_type::REQUEST_NO_RETURN) => {
                // FF request received on provider: MUST NOT emit any reply!
                self.oracle
                    .receive_ff(
                        self.step_index,
                        now,
                        op_label.expect("remote FF label"),
                        &msg.payload,
                    )
                    .map_err(WorldFailure::Oracle)?;
                let digest = payload_digest(&msg.payload);
                self.record_trace(
                    "ecu-a",
                    format!("ff:mid=0x{:04x}:ses={}", msg.method_id, msg.session_id),
                    "ff_received",
                    format!("len={} hash=0x{digest:016x}", msg.payload.len()),
                )?;
            }
            // ECU-B receives Method Response / Error from ECU-A -> correlate via real OutboundAssociationCore!
            (NodeId::EcuB, message_type::RESPONSE | message_type::ERROR) => {
                let hdr = OutboundWireHeader {
                    service_id: msg.service_id,
                    method_id: msg.method_id,
                    client_id: msg.client_id,
                    session_id: msg.session_id,
                    interface_version: msg.interface_version,
                    message_type: msg.message_type,
                    return_code: msg.return_code,
                };
                // Apply optional sub-microsecond negative shift to test FineMonoTime rejection!
                let effective_rx = if let Some(lbl) = op_label
                    && let Some(call) = self.ecu_b.in_flight_calls.get(&lbl)
                    && call.fine_shift_ns < 0
                {
                    let shift = (-call.fine_shift_ns) as u128;
                    FineMonoTime::from_nanos(fine_rx.as_nanos().saturating_sub(shift))
                } else {
                    fine_rx
                };
                let fine_now = self.fine_now();
                let assoc = match transport {
                    SimTransport::Udp => &mut self.udp.association,
                    SimTransport::Tcp => &mut self.ecu_b.tcp_outbound,
                };
                match assoc.on_response(&hdr, effective_rx, fine_now) {
                    OutboundResponseDecision::Complete { key, job_id, .. } => {
                        let matched_lbl = self.ecu_b.in_flight_calls.iter().find_map(|(&l, c)| {
                            (c.transport == transport && c.key == key && c.job_id == job_id)
                                .then_some(l)
                        });
                        if let Some(lbl) = matched_lbl
                            && let Some(call) = self.ecu_b.in_flight_calls.remove(&lbl)
                        {
                            let valid =
                                validate_reply_header(msg.message_type, msg.return_code).unwrap();
                            let sdk_dec = self.ecu_b.sdk_wait.complete(
                                call.sdk_op_id,
                                SdkReplyInput::Success(valid),
                                now,
                            );
                            if sdk_dec.is_none() {
                                return Err(WorldFailure::Oracle(OracleViolation {
                                    property: "sdk_wait_completion_matched",
                                    step: self.step_index,
                                    time: now,
                                    identity: format!("call:op={lbl}"),
                                    expected: format!(
                                        "SdkWaitTable completion for op={}",
                                        call.sdk_op_id
                                    ),
                                    actual: "None (SDK wait entry missing or wrong ID)".to_owned(),
                                }));
                            }
                            let out = if msg.message_type == message_type::RESPONSE {
                                OracleCallOutcome::ResponseOk
                            } else {
                                OracleCallOutcome::ResponseError(msg.return_code)
                            };
                            self.oracle
                                .check_call_terminal(
                                    self.step_index,
                                    now,
                                    lbl,
                                    out,
                                    Some(effective_rx),
                                    Some(&msg.payload),
                                )
                                .map_err(WorldFailure::Oracle)?;
                            self.oracle
                                .release_resource(
                                    self.step_index,
                                    now,
                                    "call_b",
                                    format!("op={lbl}"),
                                    1,
                                )
                                .map_err(WorldFailure::Oracle)?;
                            let digest = payload_digest(&msg.payload);
                            self.record_trace(
                                "ecu-b",
                                format!("call:op={lbl}"),
                                "remote_rr_complete",
                                format!(
                                    "type={} rc={} len={} hash=0x{digest:016x} rx_ns={} tie={}",
                                    msg.message_type,
                                    msg.return_code,
                                    msg.payload.len(),
                                    effective_rx.as_nanos(),
                                    self.last_dispatched_tie_key
                                ),
                            )?;
                        }
                    }
                    OutboundResponseDecision::Ignored(reason) => {
                        self.record_trace(
                            "ecu-b",
                            format!("rx_resp:ses={}", msg.session_id),
                            "remote_reply_ignored",
                            format!("{reason:?} rx_ns={}", effective_rx.as_nanos()),
                        )?;
                    }
                }
            }
            // ECU-B receives Network Notification from ECU-A -> filter strictly via observable
            // receiver port (already checked above), real `ConsumerGroupLedger`, and `ServiceRegistry`!
            // Zero omniscient `origin_boot` bypassing.
            (NodeId::EcuB, message_type::NOTIFICATION) => {
                let Some(event_kind) = event_kind_from_id(msg.method_id) else {
                    return Ok(());
                };
                let all_consumers: BTreeMap<HandleId, Vec<u16>> = self
                    .ecu_b
                    .subs
                    .values()
                    .map(|(_, h, evs)| (*h, evs.iter().map(|e| e.event_id()).collect()))
                    .collect();
                let member = self
                    .ecu_b
                    .event_members
                    .iter()
                    .find(|m| m.id == msg.method_id)
                    .cloned();
                let mut delivered_labels = BTreeSet::new();
                let require_exact_match = self.oracle.observe_sample(
                    event_kind,
                    origin_boot,
                    expected_payload.ok_or_else(|| {
                        WorldFailure::InvalidScenario("missing original notification".into())
                    })?,
                );
                if let (Some(ledger), Some(member)) = (&mut self.ecu_b.ledger, member) {
                    let mut cactions = Vec::new();
                    ledger.on_notification(
                        now,
                        &member,
                        msg.payload.len(),
                        &all_consumers,
                        &mut cactions,
                    );
                    for ca in cactions {
                        match ca {
                            ConsumerAction::DeliverLive { event_id } => {
                                let recips = self.ecu_b.registry.network_notification_recipients(
                                    &main_domain_key(),
                                    event_id,
                                    None,
                                );
                                for r in recips {
                                    if let Some(&lbl) =
                                        self.ecu_b.subs.iter().find_map(|(l, &(_, h, _))| {
                                            (h == r.handle).then_some(l)
                                        })
                                    {
                                        delivered_labels.insert(lbl);
                                    }
                                }
                            }
                            ConsumerAction::StorePendingSample { event_id } => {
                                self.ecu_b
                                    .pending_sample_meta
                                    .insert(event_id, (origin_boot, msg.payload.to_vec()));
                            }
                            ConsumerAction::DropPendingSamples { event_ids } => {
                                for ev_id in event_ids {
                                    self.ecu_b.pending_sample_meta.remove(&ev_id);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                self.oracle
                    .check_notification_delivery(
                        self.step_index,
                        now,
                        NodeId::EcuB,
                        event_kind,
                        origin_boot,
                        require_exact_match,
                        &delivered_labels,
                        expected_payload,
                        Some(&msg.payload),
                    )
                    .map_err(WorldFailure::Oracle)?;
                let digest = payload_digest(&msg.payload);
                self.record_trace(
                    "ecu-b",
                    format!(
                        "notif:ev={} len={} hash=0x{digest:016x}",
                        event_kind.as_str(),
                        msg.payload.len()
                    ),
                    "network_notification",
                    format!("recipients={delivered_labels:?} origin_boot={origin_boot}"),
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn verify_step_invariants(&self) -> Result<(), WorldFailure> {
        self.ecu_a.direct_coord.check_invariants().map_err(|msg| {
            WorldFailure::Oracle(OracleViolation {
                property: "direct_coord_invariants",
                step: self.step_index,
                time: self.now(),
                identity: "ecu-a:direct_coord".to_owned(),
                expected: "valid invariants".to_owned(),
                actual: msg.to_owned(),
            })
        })?;
        Ok(())
    }

    /// Protocol-driven quiescence drain (never forcefully clears containers or jumps to MonoTime::MAX!):
    /// 1. Stop new work, unsubscribe all consumers, withdraw providers & local direct grants per protocol.
    /// 2. Advance virtual clock in bounded steps to drive all pending SD StopSubscribe/StopOffer,
    ///    in-flight wire packets, call deadlines, TP inactivity timeouts, and FD holds to completion.
    /// 3. Verify oracle zero-leak baseline across EVERY production state owner.
    fn quiesce_and_verify(&mut self) -> Result<(), WorldFailure> {
        // 1. Unsubscribe all remaining remote and local subscriptions per protocol.
        let sub_labels: Vec<u32> = self
            .ecu_b
            .subs
            .keys()
            .chain(self.ecu_a.local_subs.keys())
            .copied()
            .collect();
        for lbl in sub_labels {
            self.unsubscribe(lbl)?;
        }
        // 2. Hard revoke local direct grants & withdraw providers per protocol.
        self.revoke_local_direct(true)?;
        self.withdraw_p2()?;
        let empty = BTreeSet::new();
        let mut actions = Vec::new();
        for h in std::mem::take(&mut self.ecu_a.p1_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P1, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_coprovider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT_CO, h, &empty, &empty, &mut actions);
        }
        for h in std::mem::take(&mut self.ecu_a.direct_provider_handles) {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_P_DIRECT, h, &empty, &empty, &mut actions);
        }
        if let Some(tok) = self.ecu_a.direct_token_handle.take() {
            let _ = self
                .ecu_a
                .registry
                .release(SESS_LOCAL_A, tok, &empty, &empty, &mut actions);
        }
        self.reconcile_all()?;

        // 3. Drive remaining wire events, call deadlines, TP timeouts, and SD StopOffer/StopSubscribe
        //    in concrete bounded increments until all pending calls & TP assemblies drain naturally.
        for _ in 0..48 {
            let done = self.queue.is_empty()
                && self.ecu_b.in_flight_calls.is_empty()
                && self.ecu_b.sdk_wait.is_empty()
                && self.udp.association.pending_len() == 0
                && self.ecu_b.tcp_outbound.pending_len() == 0
                && self.ecu_a.central_calls.is_empty()
                && self.ecu_a.adm_local.in_flight_count() == 0
                && self.direct_ops.is_empty()
                && self.race_ops.is_empty()
                && self.ecu_a.tp_reassembler.is_empty()
                && self.ecu_b.tp_reassembler.is_empty()
                && self.ecu_a.direct_coord.unacked_fd_count() == 0;
            if done {
                break;
            }
            self.advance_by_us(250_000)?;
        }

        // 4. Verify zero-leak resource baseline across EVERY production state owner and byte budget.
        let container_counts = [
            ("ecu_a.adm_local", self.ecu_a.adm_local.in_flight_count()),
            ("ecu_a.central_calls", self.ecu_a.central_calls.len()),
            ("ecu_b.sdk_wait", self.ecu_b.sdk_wait.len()),
            ("ecu_b.sdk_bytes", self.ecu_b.sdk_wait.pending_bytes()),
            ("udp.association", self.udp.association.pending_len()),
            ("ecu_b.tcp_outbound", self.ecu_b.tcp_outbound.pending_len()),
            ("ecu_b.in_flight_calls", self.ecu_b.in_flight_calls.len()),
            ("ecu_a.tp_entries", self.ecu_a.tp_reassembler.usage().0),
            ("ecu_a.tp_bytes", self.ecu_a.tp_budget.used()),
            ("ecu_b.tp_entries", self.ecu_b.tp_reassembler.usage().0),
            ("ecu_b.tp_bytes", self.ecu_b.tp_budget.used()),
            ("ecu_a.direct_grants", self.ecu_a.direct_coord.grant_count()),
            (
                "ecu_a.direct_unacked_fds",
                self.ecu_a.direct_coord.unacked_fd_count(),
            ),
            (
                "ecu_a.direct_pending_bytes",
                self.ecu_a.direct_submit.pending_bytes(),
            ),
            (
                "ecu_a.direct_submit_nonempty",
                usize::from(!self.ecu_a.direct_submit.is_empty()),
            ),
            (
                "ecu_a.direct_provider_nonempty",
                usize::from(!self.ecu_a.direct_provider.is_empty()),
            ),
            (
                "tcp.incomplete_frames",
                self.ecu_a
                    .tcp_decoders
                    .values()
                    .chain(self.ecu_b.tcp_decoders.values())
                    .filter(|d| d.finish().is_err())
                    .count(),
            ),
            (
                "tcp.stale_streams",
                self.tcp_streams
                    .keys()
                    .filter(|(gen_id, _)| *gen_id != self.tcp_conn_gen)
                    .count(),
            ),
            (
                "udp.retired_over_limit",
                self.udp.association.retired_count().saturating_sub(32),
            ),
            ("ecu_b.reply_plans", self.ecu_b.remote_reply_rc.len()),
            (
                "ecu_b.pending_samples",
                self.ecu_b.pending_sample_meta.len(),
            ),
            (
                "ecu_a.direct_writes",
                usize::from(self.ecu_a.direct_submit.has_any_outstanding_writes()),
            ),
            ("wire.in_flight_bytes", self.in_flight_bytes),
        ];
        self.oracle
            .check_quiescent_baseline(self.step_index, self.now(), &container_counts)
            .map_err(WorldFailure::Oracle)?;

        self.verify_step_invariants()
    }

    fn alloc_handle_a(&mut self) -> HandleId {
        let h = HandleId(self.ecu_a.next_handle);
        self.ecu_a.next_handle += 1;
        h
    }

    fn alloc_handle_b(&mut self) -> HandleId {
        let h = HandleId(self.ecu_b.next_handle);
        self.ecu_b.next_handle += 1;
        h
    }
}

fn classify_sd_packet(raw: &[u8]) -> Option<FaultTarget> {
    let msg = Message::decode(raw, raw.len().max(1400), Default::default()).ok()?;
    let pkt = Packet::decode(&msg, 256, 256).ok()?;
    for e in &pkt.entries {
        if e.ttl == 0 {
            continue;
        }
        match e.kind {
            entry_type::SUBSCRIBE_EVENTGROUP_ACK => return Some(FaultTarget::SdSubscribeAck),
            entry_type::SUBSCRIBE_EVENTGROUP => return Some(FaultTarget::SdSubscribe),
            entry_type::OFFER_SERVICE => return Some(FaultTarget::SdOffer),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod endpoint_tests {
    use super::*;

    #[test]
    fn rotation_is_atomic_until_quarantine_expires() {
        let mut endpoint = UdpEndpoint::new();
        let start = MonoTime::from_micros(1);
        let expiry = start.saturating_add(MonoDuration::from_micros(UDP_RETIRED_LIFETIME_US));
        for _ in 0..32 {
            endpoint.rotate(start).unwrap();
        }
        let lease = (endpoint.port, endpoint.client_id);
        assert_eq!(endpoint.association.retired_count(), 32);
        assert_eq!(
            endpoint.rotate(MonoTime::from_micros(expiry.as_micros() - 1)),
            Err("retired_transport_quota")
        );
        assert!(endpoint.rotation_pending);
        assert_eq!((endpoint.port, endpoint.client_id), lease);
        assert!(endpoint.ids.allocate_at(lease.1, lease.1, start).is_err());
        endpoint.rotate(expiry).unwrap();
        assert!(!endpoint.rotation_pending);
        assert_eq!(endpoint.client_id, 0x100);
        assert_eq!(endpoint.association.retired_count(), 1);
        endpoint.reclaim(expiry.saturating_add(MonoDuration::from_micros(UDP_RETIRED_LIFETIME_US)));
        assert_eq!(endpoint.association.retired_count(), 0);
    }

    #[test]
    fn id_exhaustion_keeps_old_lease_reserved_without_retiring_it_twice() {
        let now = MonoTime::ZERO;
        let mut endpoint = UdpEndpoint::new();
        for id in 0x101..=0x1ff {
            assert_eq!(endpoint.ids.allocate_at(id, id, now), Ok(id));
        }
        for _ in 0..2 {
            assert_eq!(endpoint.rotate(now), Err("client_id_exhausted"));
            assert!(endpoint.rotation_pending);
            assert_eq!(endpoint.association.retired_count(), 0);
            assert!(endpoint.ids.allocate_at(0x100, 0x100, now).is_err());
        }
        endpoint.ids.release_at(0x1ff, None, now);
        endpoint.rotate(now).unwrap();
        assert_eq!(endpoint.client_id, 0x1ff);
        assert_eq!(endpoint.association.retired_count(), 1);
    }
}

//! Constants, topology keys/contracts, state structs, and report/failure types
//! for [`super::IntegratedWorld`].

use crate::oracle::{FailureFingerprint, OracleCallOutcome, OracleViolation};
use crate::scenario::{ConsumerSlot, EventKind, NodeId, SimScenario, SimTransport};
use crate::{ReplayRecorder, TraceLog};
use someipx_protocol::call::{CentralizedCallTable, SdkWaitTable, SessionCallAdmission};
use someipx_protocol::direct::{DirectGrantCoordinator, DirectProviderCore, DirectSubmitCore};
use someipx_protocol::field::{FieldRegistrationId, ProviderFieldTracker};
use someipx_protocol::id::{
    DomainServiceKey, HandleId, ProviderTransport, ServiceKey, SessionBindingId, SessionId,
};
use someipx_protocol::offer::NetworkOfferTracker;
use someipx_protocol::outbound::{ClientIdLedger, OutboundAssociationCore, OutboundPendingKey};
use someipx_protocol::sd::{DelaySampler, SdError, SdMachine};
use someipx_protocol::service::{DeclaredServiceContract, FieldSpec, ServiceRegistry};
use someipx_protocol::subscription::{
    ConsumerGroupLedger, EventMemberSpec, ProviderInitialTracker,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_wire::{ByteBudget, Reassembler, TcpDecoder};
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

pub(super) const ECU_A_SD: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)), 30490);
pub(super) const ECU_B_SD: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)), 30490);
pub(super) const ECU_C_SD: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 1)), 30490);
pub(super) const ECU_MCAST: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 50, 1)), 30490);
pub(super) const ISO_MCAST: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 60, 1)), 30490);

pub(super) const ECU_A_UDP_PORT: u16 = 31501;
pub(super) const ECU_A_TCP_PORT: u16 = 31502;
pub(super) const ECU_B_UDP_BASE_PORT: u16 = 32501;
pub(super) const ECU_B_TCP_BASE_PORT: u16 = 32601;
pub(super) const ECU_B_NOTIF_UDP_BASE_PORT: u16 = 33001;
pub(super) const ECU_C_UDP_PORT: u16 = 33501;
pub(super) const ISO_SUB_LABEL: u32 = 9_001;
pub(super) const UDP_RETIRED_LIFETIME_US: u64 = 120_000_000;

pub(super) const SESS_P1: SessionId = SessionId(1);
pub(super) const SESS_P2: SessionId = SessionId(2);
pub(super) const SESS_LOCAL_A: SessionId = SessionId(3);
pub(super) const SESS_P_DIRECT: SessionId = SessionId(4);
pub(super) const SESS_P_DIRECT_CO: SessionId = SessionId(5);
pub(super) const SESS_C1: SessionId = SessionId(11);
pub(super) const SESS_C2: SessionId = SessionId(12);
pub(super) const SESS_C3: SessionId = SessionId(13);
pub(super) const SESS_ISO_P: SessionId = SessionId(21);
pub(super) const SESS_ISO_C: SessionId = SessionId(22);

pub(super) fn main_wire_key() -> ServiceKey {
    ServiceKey {
        service: MAIN_SERVICE_ID,
        instance: MAIN_INSTANCE_ID,
        major: MAIN_MAJOR,
    }
}

pub(super) fn direct_wire_key() -> ServiceKey {
    ServiceKey {
        service: DIRECT_SERVICE_ID,
        instance: MAIN_INSTANCE_ID,
        major: MAIN_MAJOR,
    }
}

pub(super) fn main_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu".to_owned(),
        service: main_wire_key(),
    }
}

pub(super) fn direct_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu".to_owned(),
        service: direct_wire_key(),
    }
}

pub(super) fn direct_contract() -> DeclaredServiceContract {
    DeclaredServiceContract {
        minor: MAIN_MINOR,
        required_methods: BTreeSet::from([METHOD_UDP_RR, METHOD_UDP_FF]),
        required_fields: BTreeSet::new(),
        has_ordinary_events: false,
        has_any_events: false,
    }
}

pub(super) fn iso_domain_key() -> DomainServiceKey {
    DomainServiceKey {
        domain: "ecu-isolated".to_owned(),
        service: main_wire_key(),
    }
}

pub(super) fn ipv4_octets(addr: SocketAddr) -> [u8; 4] {
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets(),
        IpAddr::V6(_) => unreachable!("IPv4 offline topology"),
    }
}

pub(super) fn main_contract() -> DeclaredServiceContract {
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

pub(super) fn default_event_members() -> Vec<EventMemberSpec> {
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

pub(super) fn event_kind_from_id(id: u16) -> Option<EventKind> {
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
pub(super) struct ExplicitDelaySampler {
    samples: Vec<u64>,
    cursor: usize,
}

impl ExplicitDelaySampler {
    pub(super) fn new(samples: Vec<u64>) -> Self {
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

/// Summary statistics produced by a completed [`super::IntegratedWorld`] run.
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

/// Harness-only synthetic failure trigger for testing the shrinker & replay pipeline.
/// Production crates have zero fault switches; this lives strictly inside `someipx-sim`.
#[derive(Clone, Debug)]
pub enum SyntheticSimBug {
    /// Deliberately feed a bogus duplicate completion to the oracle once at least `min_calls`
    /// calls have terminated and a `PublishEvent { event: EvA }` occurred.
    DuplicateCallAfterEvA,
}

/// Serial per-connection per-direction TCP byte-stream write cursor.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TcpStreamCursor {
    pub(super) next_write_at: MonoTime,
    pub(super) next_delivery_at: MonoTime,
    pub(super) closed: bool,
}

/// Internal wire/timer event carried on the unified logical `EventQueue`.
#[derive(Clone, Debug)]
pub(super) enum WorldEvent {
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

pub(super) struct EcuAState {
    pub(super) boot: u64,
    pub(super) registry: ServiceRegistry,
    pub(super) offer_tracker: NetworkOfferTracker,
    pub(super) sd: SdMachine,
    pub(super) initial_tracker: ProviderInitialTracker,
    pub(super) field_tracker: ProviderFieldTracker,
    pub(super) field_reg_id: Option<FieldRegistrationId>,
    pub(super) field_binding_id: Option<SessionBindingId>,
    pub(super) field_handle: Option<HandleId>,
    pub(super) field_cached_tag: Option<u8>,
    pub(super) p1_handles: Vec<HandleId>,
    pub(super) p2_handles: Vec<HandleId>,
    pub(super) direct_provider_handles: Vec<HandleId>,
    pub(super) direct_coprovider_handles: Vec<HandleId>,
    pub(super) direct_token_handle: Option<HandleId>,
    pub(super) local_subs: BTreeMap<u32, HandleId>,
    pub(super) central_calls: CentralizedCallTable,
    pub(super) adm_local: SessionCallAdmission,
    pub(super) direct_coord: DirectGrantCoordinator,
    pub(super) direct_submit: DirectSubmitCore,
    pub(super) direct_provider: DirectProviderCore,
    pub(super) tp_budget: ByteBudget,
    pub(super) tp_reassembler: Reassembler<SocketAddr>,
    pub(super) tcp_decoders: BTreeMap<u64, TcpDecoder>,
    pub(super) tcp_ready: bool,
    pub(super) udp_ready: bool,
    pub(super) sec_ready: bool,
    pub(super) next_handle: u64,
    pub(super) next_call_token: u64,
    pub(super) next_notif_session: u16,
    pub(super) next_direct_op: u64,
}

pub(super) struct EcuBState {
    pub(super) boot: u64,
    pub(super) registry: ServiceRegistry,
    pub(super) sd: SdMachine,
    pub(super) ledger: Option<ConsumerGroupLedger>,
    pub(super) subs: BTreeMap<u32, (ConsumerSlot, HandleId, Vec<EventKind>)>,
    pub(super) tcp_outbound: OutboundAssociationCore,
    pub(super) sdk_wait: SdkWaitTable,
    pub(super) in_flight_calls: BTreeMap<u32, PendingRemoteCall>,
    pub(super) remote_reply_rc: BTreeMap<u32, u8>,
    pub(super) pending_sample_meta: BTreeMap<u16, (u64, Vec<u8>)>,
    pub(super) tp_budget: ByteBudget,
    pub(super) tp_reassembler: Reassembler<SocketAddr>,
    pub(super) tcp_decoders: BTreeMap<u64, TcpDecoder>,
    pub(super) tcp_ready: bool,
    pub(super) udp_ready: bool,
    pub(super) sec_ready: bool,
    pub(super) next_handle: u64,
    pub(super) sub_counter: u8,
    pub(super) event_members: Vec<EventMemberSpec>,
}

#[derive(Clone, Debug)]
pub(super) struct PendingRemoteCall {
    pub(super) transport: SimTransport,
    pub(super) key: OutboundPendingKey,
    pub(super) job_id: u64,
    pub(super) sdk_op_id: u64,
    pub(super) deadline: MonoTime,
    pub(super) fine_shift_ns: i32,
}

pub(super) struct EcuCState {
    pub(super) registry: ServiceRegistry,
    pub(super) sd: SdMachine,
    pub(super) sub_handle: Option<HandleId>,
    pub(super) provider_started: bool,
}

/// Socket identities and the quarantine outlive the application on ECU-B.
/// While rotation is blocked the old lease remains reserved but unusable.
pub(super) struct UdpEndpoint {
    pub(super) association: OutboundAssociationCore,
    pub(super) ids: ClientIdLedger,
    pub(super) client_id: u16,
    pub(super) port: u16,
    pub(super) rotation_pending: bool,
}

impl UdpEndpoint {
    pub(super) fn new() -> Self {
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

    pub(super) fn reclaim(&mut self, now: MonoTime) {
        let retired = self.association.reclaim_retired(now);
        let released = self.ids.reclaim_expired(now);
        assert_eq!(
            retired.len(),
            released,
            "UDP lease and socket expiry diverged"
        );
    }

    pub(super) fn rotate(&mut self, now: MonoTime) -> Result<(), &'static str> {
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

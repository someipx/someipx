//! Canonical scenario representation, deterministic generator, fuzz byte
//! interpreter, and plain-text replay serialization (`SOMEIPX_SIM_REPLAY_FILE`).
//!
//! Every action carries a stable relative identity (`action_id`) and refers to
//! participants, subscriptions, calls, and direct grants by stable logical
//! labels rather than queue indices, so deleting or simplifying steps during
//! failure shrinking keeps remaining causal references valid.

use crate::{Prng, TieOrder, parse_seed};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Logical node in the multi-ECU offline simulation topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeId {
    /// ECU-A: cooperative local providers (`p1`, `p2`) + same-node local consumer (`local_c`).
    EcuA,
    /// ECU-B: remote independent consumers (`c1`, `c2`, `c3`) on domain `"ecu"`.
    EcuB,
    /// ECU-C: isolated peer / alternate domain (`"ecu-isolated"`) with same numeric service IDs.
    EcuC,
}

impl NodeId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EcuA => "ecu-a",
            Self::EcuB => "ecu-b",
            Self::EcuC => "ecu-c",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "ecu-a" => Ok(Self::EcuA),
            "ecu-b" => Ok(Self::EcuB),
            "ecu-c" => Ok(Self::EcuC),
            _ => Err(format!("unknown node '{s}'")),
        }
    }
}

/// Logical consumer slot in the integrated topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumerSlot {
    /// Remote consumer 1 on ECU-B (`domain = "ecu"`).
    RemoteC1,
    /// Remote consumer 2 on ECU-B (`domain = "ecu"`).
    RemoteC2,
    /// Remote consumer 3 on ECU-B (`domain = "ecu"`, used for replacement/handle reuse).
    RemoteC3,
    /// Same-node local consumer on ECU-A (`domain = "ecu"`, eligible for local direct IPC).
    LocalA,
    /// Isolated domain consumer on ECU-C (`domain = "ecu-isolated"`).
    IsolatedC,
}

impl ConsumerSlot {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RemoteC1 => "c1",
            Self::RemoteC2 => "c2",
            Self::RemoteC3 => "c3",
            Self::LocalA => "local-a",
            Self::IsolatedC => "iso-c",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "c1" => Ok(Self::RemoteC1),
            "c2" => Ok(Self::RemoteC2),
            "c3" => Ok(Self::RemoteC3),
            "local-a" => Ok(Self::LocalA),
            "iso-c" => Ok(Self::IsolatedC),
            _ => Err(format!("unknown consumer '{s}'")),
        }
    }

    pub fn node(self) -> NodeId {
        match self {
            Self::RemoteC1 | Self::RemoteC2 | Self::RemoteC3 => NodeId::EcuB,
            Self::LocalA => NodeId::EcuA,
            Self::IsolatedC => NodeId::EcuC,
        }
    }
}

/// Wire transport kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SimTransport {
    Udp,
    Tcp,
}

impl SimTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "udp" => Ok(Self::Udp),
            "tcp" => Ok(Self::Tcp),
            _ => Err(format!("unknown transport '{s}'")),
        }
    }
}

/// Event/Field member in the standard overlapping-eventgroup topology:
/// - `EvA` (`0x8001`, UDP): strictly in `G1` only
/// - `EvB` (`0x8002`, TCP): in both `G1` and `G2`
/// - `FieldNotifier` (`0x8003`, UDP): Field 1 notifier, in `G1` only
/// - `EvC` (`0x8004`, UDP): strictly in `G2` only
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventKind {
    EvA,
    EvB,
    FieldNotifier,
    EvC,
}

impl EventKind {
    pub const fn event_id(self) -> u16 {
        match self {
            Self::EvA => 0x8001,
            Self::EvB => 0x8002,
            Self::FieldNotifier => 0x8003,
            Self::EvC => 0x8004,
        }
    }

    pub const fn transport(self) -> SimTransport {
        match self {
            Self::EvB => SimTransport::Tcp,
            Self::EvA | Self::FieldNotifier | Self::EvC => SimTransport::Udp,
        }
    }

    pub const fn is_field(self) -> bool {
        matches!(self, Self::FieldNotifier)
    }

    pub fn groups(self) -> &'static [u16] {
        match self {
            Self::EvA | Self::FieldNotifier => &[1],
            Self::EvB => &[1, 2],
            Self::EvC => &[2],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EvA => "evA",
            Self::EvB => "evB",
            Self::FieldNotifier => "fieldN",
            Self::EvC => "evC",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "evA" => Ok(Self::EvA),
            "evB" => Ok(Self::EvB),
            "fieldN" => Ok(Self::FieldNotifier),
            "evC" => Ok(Self::EvC),
            _ => Err(format!("unknown event '{s}'")),
        }
    }

    pub fn parse_set(spec: &str) -> Result<Vec<Self>, String> {
        if spec.is_empty() || spec == "none" {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for tok in spec.split('+') {
            out.push(Self::parse(tok)?);
        }
        Ok(out)
    }

    pub fn format_set(events: &[Self]) -> String {
        if events.is_empty() {
            return "none".to_owned();
        }
        events
            .iter()
            .map(|e| e.as_str())
            .collect::<Vec<_>>()
            .join("+")
    }
}

/// Fault target selector matching a specific traffic/control identity and action occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultTarget {
    /// SD `SubscribeEventgroupAck` sent from ECU-A to ECU-B.
    SdSubscribeAck,
    /// SD `OfferService` sent from ECU-A.
    SdOffer,
    /// SD `SubscribeEventgroup` sent from ECU-B to ECU-A.
    SdSubscribe,
    /// Any UDP TP segmented message on the wire.
    UdpTpMessage,
    /// Any TCP stream frame (RR / notification).
    TcpStreamFrame,
    /// Any UDP notification datagram.
    UdpNotification,
    /// Local SD transmit attempt on ECU-A (pre-wire local send failure / WouldBlock).
    LocalSdSendA,
}

impl FaultTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SdSubscribeAck => "sd_ack",
            Self::SdOffer => "sd_offer",
            Self::SdSubscribe => "sd_sub",
            Self::UdpTpMessage => "udp_tp",
            Self::TcpStreamFrame => "tcp_frame",
            Self::UdpNotification => "udp_notif",
            Self::LocalSdSendA => "local_sd_send_a",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "sd_ack" => Ok(Self::SdSubscribeAck),
            "sd_offer" => Ok(Self::SdOffer),
            "sd_sub" => Ok(Self::SdSubscribe),
            "udp_tp" => Ok(Self::UdpTpMessage),
            "tcp_frame" => Ok(Self::TcpStreamFrame),
            "udp_notif" => Ok(Self::UdpNotification),
            "local_sd_send_a" => Ok(Self::LocalSdSendA),
            _ => Err(format!("unknown fault target '{s}'")),
        }
    }
}

/// Authorized method set for the dedicated single-provider local direct service (`0x5678`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DirectGrantMode {
    /// Only Request-Response method authorized on the direct channel.
    RrOnly,
    /// Only Fire-and-Forget method authorized on the direct channel.
    FfOnly,
    /// Both Request-Response and Fire-and-Forget methods authorized.
    Mixed,
}

impl DirectGrantMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RrOnly => "rr_only",
            Self::FfOnly => "ff_only",
            Self::Mixed => "mixed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "rr_only" => Ok(Self::RrOnly),
            "ff_only" => Ok(Self::FfOnly),
            "mixed" => Ok(Self::Mixed),
            _ => Err(format!("unknown direct grant mode '{s}'")),
        }
    }
}

/// Fault action injected at a matched target and occurrence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FaultKind {
    /// Drop the packet after local send succeeded (post-send wire loss).
    DropWire,
    /// Delay packet delivery by `delay_us` microseconds.
    DelayUs(u64),
    /// Deliver the packet twice (duplicate wire datagram).
    Duplicate,
    /// Reorder UDP TP segments (reverse/interleave non-final + final segments).
    ReorderTp,
    /// Split a TCP frame into short partial writes (`chunk_bytes`) + transient WouldBlock.
    TcpShortWrite(usize),
    /// Pause the serial TCP writer with transient `WouldBlock` without dropping bytes.
    TcpWouldBlock,
    /// Inject a half-frame TCP EOF / disconnect.
    TcpHalfFrameEof,
    /// Fail local send before bytes reach the wire (`WouldBlock` or hard `Failed`).
    LocalSendWouldBlock,
    /// Hard local send error (distinct from post-send wire drop!).
    LocalSendFailed,
    /// Reject resource admission on the matched action.
    ResourceReject,
}

impl FaultKind {
    pub fn encode(self) -> String {
        match self {
            Self::DropWire => "drop_wire".to_owned(),
            Self::DelayUs(us) => format!("delay_us:{us}"),
            Self::Duplicate => "duplicate".to_owned(),
            Self::ReorderTp => "reorder_tp".to_owned(),
            Self::TcpShortWrite(n) => format!("tcp_short_write:{n}"),
            Self::TcpWouldBlock => "tcp_would_block".to_owned(),
            Self::TcpHalfFrameEof => "tcp_half_eof".to_owned(),
            Self::LocalSendWouldBlock => "local_would_block".to_owned(),
            Self::LocalSendFailed => "local_send_failed".to_owned(),
            Self::ResourceReject => "resource_reject".to_owned(),
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        if s == "drop_wire" {
            Ok(Self::DropWire)
        } else if let Some(rest) = s.strip_prefix("delay_us:") {
            rest.parse::<u64>()
                .map(Self::DelayUs)
                .map_err(|e| format!("bad delay_us '{rest}': {e}"))
        } else if s == "duplicate" {
            Ok(Self::Duplicate)
        } else if s == "reorder_tp" {
            Ok(Self::ReorderTp)
        } else if let Some(rest) = s.strip_prefix("tcp_short_write:") {
            let n = rest
                .parse::<usize>()
                .map_err(|e| format!("bad tcp_short_write '{rest}': {e}"))?;
            if n == 0 {
                return Err("tcp_short_write chunk size must be > 0".to_owned());
            }
            Ok(Self::TcpShortWrite(n))
        } else if s == "tcp_would_block" {
            Ok(Self::TcpWouldBlock)
        } else if s == "tcp_half_eof" {
            Ok(Self::TcpHalfFrameEof)
        } else if s == "local_would_block" {
            Ok(Self::LocalSendWouldBlock)
        } else if s == "local_send_failed" {
            Ok(Self::LocalSendFailed)
        } else if s == "resource_reject" {
            Ok(Self::ResourceReject)
        } else {
            Err(format!("unknown fault kind '{s}'"))
        }
    }
}

/// One deterministic fault-injection rule bound to a target and 1-based occurrence ordinal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultRule {
    pub id: u32,
    pub target: FaultTarget,
    /// 1-based occurrence index to match (`0` matches every occurrence up to `max_hits`).
    pub occurrence: u32,
    pub max_hits: u32,
    pub kind: FaultKind,
}

impl FaultRule {
    /// Reject semantically invalid `(target, kind)` fault combinations before execution.
    pub fn validate(&self) -> Result<(), String> {
        let legal = matches!(
            (self.target, self.kind),
            (
                FaultTarget::SdSubscribeAck | FaultTarget::SdOffer | FaultTarget::SdSubscribe,
                FaultKind::DropWire | FaultKind::DelayUs(_) | FaultKind::Duplicate,
            ) | (
                FaultTarget::UdpTpMessage,
                FaultKind::ReorderTp
                    | FaultKind::DropWire
                    | FaultKind::Duplicate
                    | FaultKind::DelayUs(_),
            ) | (
                FaultTarget::UdpNotification,
                FaultKind::DropWire | FaultKind::Duplicate | FaultKind::DelayUs(_),
            ) | (
                FaultTarget::TcpStreamFrame,
                FaultKind::TcpShortWrite(_)
                    | FaultKind::TcpWouldBlock
                    | FaultKind::TcpHalfFrameEof
                    | FaultKind::ResourceReject,
            ) | (
                FaultTarget::LocalSdSendA,
                FaultKind::LocalSendWouldBlock | FaultKind::LocalSendFailed,
            )
        );
        if !legal {
            return Err(format!(
                "invalid fault rule id={}: target '{}' cannot use kind '{}'",
                self.id,
                self.target.as_str(),
                self.kind.encode()
            ));
        }
        if matches!(self.kind, FaultKind::TcpShortWrite(0)) {
            return Err(format!(
                "invalid fault rule id={}: tcp_short_write chunk size must be > 0",
                self.id
            ));
        }
        Ok(())
    }
}

/// Hard execution budgets preventing runaway loops or silent truncation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetLimits {
    pub max_events: usize,
    pub max_in_flight_bytes: usize,
    pub max_queue_len: usize,
    pub max_zero_time_steps: usize,
    pub max_trace_entries: usize,
    pub tp_reassembly_bytes: usize,
    pub tp_max_sessions: usize,
    pub tp_timeout_ms: u64,
    pub tcp_decoder_bytes: usize,
    pub dtls_datagram_budget: usize,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            max_events: 8_192,
            max_in_flight_bytes: 2 * 1024 * 1024,
            max_queue_len: 1_024,
            max_zero_time_steps: 256,
            max_trace_entries: 16_384,
            tp_reassembly_bytes: 256 * 1024,
            tp_max_sessions: 16,
            tp_timeout_ms: 1_000,
            tcp_decoder_bytes: 128 * 1024,
            dtls_datagram_budget: 1_360,
        }
    }
}

/// External topology & timing parameters for one simulation run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopologySpec {
    pub offer_ttl_secs: u32,
    pub cyclic_offer_ms: u64,
    pub sub_ttl_secs: u32,
    pub retry_delay_ms: u64,
    pub retry_max: u32,
    pub allow_local_direct: bool,
    pub dtls_enabled: bool,
}

impl Default for TopologySpec {
    fn default() -> Self {
        Self {
            offer_ttl_secs: 4,
            cyclic_offer_ms: 1_000,
            sub_ttl_secs: 3,
            retry_delay_ms: 200,
            retry_max: 3,
            allow_local_direct: true,
            dtls_enabled: false,
        }
    }
}

/// One concrete, replayable external input action in [`SimScenario`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SimAction {
    /// Advance virtual clock by `delta_us` microseconds and process all due events.
    AdvanceUs { delta_us: u64 },
    /// Bring cooperative providers `p1` & `p2` online on ECU-A (methods, events, Field initial).
    StartProviders { with_p2: bool },
    /// Withdraw cooperative provider `p2` (causing temporary cooperative Offer loss while p1 stays).
    WithdrawP2,
    /// Restore cooperative provider `p2` (restoring complete LocalOfferPeriod & re-offering).
    RestoreP2,
    /// Toggle ECU-A domain pause/resume (`paused = true` withdraws network Offer cleanly).
    SetDomainPaused { node: NodeId, paused: bool },
    /// Toggle transport/security association readiness on a node.
    SetLinkReadiness {
        node: NodeId,
        tcp_ready: bool,
        udp_ready: bool,
        sec_ready: bool,
    },
    /// Consumer registers a subscription (label is stable across step deletions).
    Subscribe {
        label: u32,
        consumer: ConsumerSlot,
        events: Vec<EventKind>,
    },
    /// Consumer releases a previously created subscription by stable `label`.
    Unsubscribe { label: u32 },
    /// Provider publishes an event or Field notification of `payload_len` bytes.
    PublishEvent {
        event: EventKind,
        payload_len: usize,
        tag: u8,
        /// Optional extra wire delay (us) to create late stale notifications deterministically.
        extra_delay_us: u64,
    },
    /// Submit a Field Setter from `consumer` with new value byte `tag`, optionally completing
    /// synchronously or after delay (`complete_after_us`) to interleave with P2 withdrawal/unregister.
    FieldSetter {
        op_label: u32,
        consumer: ConsumerSlot,
        tag: u8,
        succeed: bool,
        complete_after_us: u64,
    },
    /// Submit a Method call (RR or FF) over UDP, TCP, or local direct channel.
    CallMethod {
        op_label: u32,
        consumer: ConsumerSlot,
        transport: SimTransport,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        /// If true, attempt local direct channel (only valid for `ConsumerSlot::LocalA`).
        use_direct: bool,
        /// Optional reply error return code (`0` = normal RESPONSE OK, nonzero = ERROR).
        reply_rc: u8,
        /// Sub-microsecond fine-time shift (`-1` = inject early reply before written_at, `0` = normal).
        fine_shift_ns: i32,
    },
    /// Cancel an in-flight call identified by stable `op_label`.
    CancelCall { op_label: u32 },
    /// Restart `node` (increments boot cycle, resets volatile state, keeps wire-in-flight bytes!).
    RestartNode { node: NodeId },
    /// Toggle isolated domain ECU-C provider & consumer activity (verifying cross-domain isolation).
    IsolatedDomainPulse { payload_len: usize },
    /// Trigger an explicit simultaneous-event race at the current `MonoTime` (testing TieOrder).
    SimultaneousRace { op_label: u32, timeout_ms: u64 },
    /// Update effective eventgroup mapping on ECU-B (testing late/replaced/removed effective config).
    UpdateEffectiveGroups {
        /// `0` = default {evA->[1], evB->[1,2], fieldN->[1], evC->[2]},
        /// `1` = add group 3 to evA (budget expansion test),
        /// `2` = remove group 2 from evB (shrink test).
        mode: u8,
        reject_budget: bool,
    },
    /// Read the cached Field value via Field Getter (verifying exact committed value).
    FieldGet {
        op_label: u32,
        consumer: ConsumerSlot,
        timeout_ms: u64,
    },
    /// Bring the dedicated single-provider local service (`0x5678`) online on ECU-A
    /// and establish a real direct grant restricted to `mode`.
    StartDirectProvider { mode: DirectGrantMode },
    /// Submit a call against the dedicated single-provider direct service (`0x5678`).
    CallDirect {
        op_label: u32,
        fire_and_forget: bool,
        payload_len: usize,
        timeout_ms: u64,
        reply_rc: u8,
    },
    /// Register a second provider on `0x5678` (cooperative takeover), triggering hard
    /// direct-grant revocation per PR-011.
    AddDirectCoProvider,
    /// Trigger local direct soft-drain or hard revoke on ECU-A.
    DirectControl { hard_revoke: bool },
    /// No-op noise action (used in shrinker tests to verify noise removal & 1-minimality).
    NoopNoise { tag: u32 },
}

/// One indexed step in a [`SimScenario`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScenarioStep {
    pub action_id: u64,
    pub action: SimAction,
}

/// Complete, self-contained, seed-independent simulation input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimScenario {
    pub name: String,
    pub seed: u64,
    pub tie_order: TieOrder,
    pub topology: TopologySpec,
    pub budgets: BudgetLimits,
    /// Explicit delay samples consumed by `SdMachine` `DelaySampler` (cycled if needed).
    pub delay_samples_ms: Vec<u64>,
    pub faults: Vec<FaultRule>,
    pub steps: Vec<ScenarioStep>,
}

impl SimScenario {
    /// Validate that all relative references and fault rules are causally and
    /// semantically well-formed (no dangling `Unsubscribe`/`CancelCall`, no invalid
    /// `(target, kind)` fault combinations).
    pub fn validate_references(&self) -> Result<(), String> {
        for f in &self.faults {
            f.validate()?;
        }
        let mut live_subs = BTreeSet::new();
        let mut seen_ops = BTreeSet::new();
        let mut seen_action_ids = BTreeSet::new();
        for step in &self.steps {
            if !seen_action_ids.insert(step.action_id) {
                return Err(format!("duplicate action_id {}", step.action_id));
            }
            match &step.action {
                SimAction::Subscribe { label, .. } => {
                    live_subs.insert(*label);
                }
                SimAction::Unsubscribe { label } => {
                    if !live_subs.remove(label) {
                        return Err(format!(
                            "dangling Unsubscribe(label={label}) at action_id={}",
                            step.action_id
                        ));
                    }
                }
                SimAction::CallMethod { op_label, .. }
                | SimAction::CallDirect { op_label, .. }
                | SimAction::FieldSetter { op_label, .. }
                | SimAction::FieldGet { op_label, .. }
                | SimAction::SimultaneousRace { op_label, .. } => {
                    if !seen_ops.insert(*op_label) {
                        return Err(format!(
                            "duplicate op_label={op_label} at action_id={}",
                            step.action_id
                        ));
                    }
                }
                SimAction::CancelCall { op_label } if !seen_ops.contains(op_label) => {
                    return Err(format!(
                        "dangling CancelCall(op_label={op_label}) at action_id={}",
                        step.action_id
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Serialize to canonical plain-text format suitable for `SOMEIPX_SIM_REPLAY_FILE`.
    pub fn to_replay_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "SOMEIPX_SIM_SCENARIO_V1");
        let _ = writeln!(&mut out, "name {}", self.name);
        let _ = writeln!(&mut out, "seed 0x{:016x}", self.seed);
        let _ = writeln!(&mut out, "tie_order {}", self.tie_order.label());
        let _ = writeln!(
            &mut out,
            "topology offer_ttl={} cyclic_ms={} sub_ttl={} retry_ms={} retry_max={} direct={} dtls={}",
            self.topology.offer_ttl_secs,
            self.topology.cyclic_offer_ms,
            self.topology.sub_ttl_secs,
            self.topology.retry_delay_ms,
            self.topology.retry_max,
            self.topology.allow_local_direct,
            self.topology.dtls_enabled,
        );
        let _ = writeln!(
            &mut out,
            "budgets events={} inflight={} queue={} zero_steps={} trace={} tp_bytes={} tp_sess={} tp_ms={} tcp_bytes={} dtls_budget={}",
            self.budgets.max_events,
            self.budgets.max_in_flight_bytes,
            self.budgets.max_queue_len,
            self.budgets.max_zero_time_steps,
            self.budgets.max_trace_entries,
            self.budgets.tp_reassembly_bytes,
            self.budgets.tp_max_sessions,
            self.budgets.tp_timeout_ms,
            self.budgets.tcp_decoder_bytes,
            self.budgets.dtls_datagram_budget,
        );
        let delays = self
            .delay_samples_ms
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = writeln!(&mut out, "delays {delays}");
        for f in &self.faults {
            let _ = writeln!(
                &mut out,
                "fault id={} target={} occ={} max_hits={} kind={}",
                f.id,
                f.target.as_str(),
                f.occurrence,
                f.max_hits,
                f.kind.encode()
            );
        }
        for step in &self.steps {
            let _ = write!(&mut out, "step id={} ", step.action_id);
            match &step.action {
                SimAction::AdvanceUs { delta_us } => {
                    let _ = writeln!(&mut out, "advance_us {delta_us}");
                }
                SimAction::StartProviders { with_p2 } => {
                    let _ = writeln!(&mut out, "start_providers with_p2={with_p2}");
                }
                SimAction::WithdrawP2 => {
                    let _ = writeln!(&mut out, "withdraw_p2");
                }
                SimAction::RestoreP2 => {
                    let _ = writeln!(&mut out, "restore_p2");
                }
                SimAction::SetDomainPaused { node, paused } => {
                    let _ = writeln!(
                        &mut out,
                        "set_domain_paused node={} paused={paused}",
                        node.as_str()
                    );
                }
                SimAction::SetLinkReadiness {
                    node,
                    tcp_ready,
                    udp_ready,
                    sec_ready,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "set_link_readiness node={} tcp={tcp_ready} udp={udp_ready} sec={sec_ready}",
                        node.as_str()
                    );
                }
                SimAction::Subscribe {
                    label,
                    consumer,
                    events,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "subscribe label={label} consumer={} events={}",
                        consumer.as_str(),
                        EventKind::format_set(events)
                    );
                }
                SimAction::Unsubscribe { label } => {
                    let _ = writeln!(&mut out, "unsubscribe label={label}");
                }
                SimAction::PublishEvent {
                    event,
                    payload_len,
                    tag,
                    extra_delay_us,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "publish event={} len={payload_len} tag={tag} delay_us={extra_delay_us}",
                        event.as_str()
                    );
                }
                SimAction::FieldSetter {
                    op_label,
                    consumer,
                    tag,
                    succeed,
                    complete_after_us,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "field_setter op={op_label} consumer={} tag={tag} ok={succeed} after_us={complete_after_us}",
                        consumer.as_str()
                    );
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
                    let _ = writeln!(
                        &mut out,
                        "call op={op_label} consumer={} transport={} ff={fire_and_forget} len={payload_len} timeout_ms={timeout_ms} direct={use_direct} rc={reply_rc} fine_shift={fine_shift_ns}",
                        consumer.as_str(),
                        transport.as_str()
                    );
                }
                SimAction::CancelCall { op_label } => {
                    let _ = writeln!(&mut out, "cancel_call op={op_label}");
                }
                SimAction::RestartNode { node } => {
                    let _ = writeln!(&mut out, "restart node={}", node.as_str());
                }
                SimAction::IsolatedDomainPulse { payload_len } => {
                    let _ = writeln!(&mut out, "isolated_pulse len={payload_len}");
                }
                SimAction::SimultaneousRace {
                    op_label,
                    timeout_ms,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "simultaneous_race op={op_label} timeout_ms={timeout_ms}"
                    );
                }
                SimAction::UpdateEffectiveGroups {
                    mode,
                    reject_budget,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "update_effective_groups mode={mode} reject={reject_budget}"
                    );
                }
                SimAction::FieldGet {
                    op_label,
                    consumer,
                    timeout_ms,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "field_get op={op_label} consumer={} timeout_ms={timeout_ms}",
                        consumer.as_str()
                    );
                }
                SimAction::StartDirectProvider { mode } => {
                    let _ = writeln!(&mut out, "start_direct_provider mode={}", mode.as_str());
                }
                SimAction::CallDirect {
                    op_label,
                    fire_and_forget,
                    payload_len,
                    timeout_ms,
                    reply_rc,
                } => {
                    let _ = writeln!(
                        &mut out,
                        "call_direct op={op_label} ff={fire_and_forget} len={payload_len} timeout_ms={timeout_ms} rc={reply_rc}"
                    );
                }
                SimAction::AddDirectCoProvider => {
                    let _ = writeln!(&mut out, "add_direct_coprovider");
                }
                SimAction::DirectControl { hard_revoke } => {
                    let _ = writeln!(&mut out, "direct_control hard={hard_revoke}");
                }
                SimAction::NoopNoise { tag } => {
                    let _ = writeln!(&mut out, "noop tag={tag}");
                }
            }
        }
        out
    }

    /// Parse a concrete scenario from canonical replay text, rejecting syntax errors
    /// and dangling relative references.
    pub fn from_replay_text(text: &str) -> Result<Self, String> {
        let mut lines = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'));
        let header = lines
            .next()
            .ok_or_else(|| "empty replay scenario file".to_owned())?;
        if header != "SOMEIPX_SIM_SCENARIO_V1" {
            return Err(format!("invalid scenario header '{header}'"));
        }

        let mut scenario = Self {
            name: "replay".to_owned(),
            seed: 0,
            tie_order: TieOrder::Fifo,
            topology: TopologySpec::default(),
            budgets: BudgetLimits::default(),
            delay_samples_ms: vec![10],
            faults: Vec::new(),
            steps: Vec::new(),
        };

        for (line_idx, line) in lines.enumerate() {
            let line_no = line_idx + 2;
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.is_empty() {
                continue;
            }
            match tokens[0] {
                "name" => {
                    scenario.name = tokens
                        .get(1)
                        .ok_or_else(|| format!("line {line_no}: missing name"))?
                        .to_string();
                }
                "seed" => {
                    let raw = tokens
                        .get(1)
                        .ok_or_else(|| format!("line {line_no}: missing seed"))?;
                    scenario.seed = parse_seed(raw)?;
                }
                "tie_order" => {
                    let raw = tokens
                        .get(1)
                        .ok_or_else(|| format!("line {line_no}: missing tie_order"))?;
                    scenario.tie_order = TieOrder::parse(raw)?;
                }
                "topology" => {
                    for kv in &tokens[1..] {
                        let (k, v) = split_kv(kv, line_no)?;
                        match k {
                            "offer_ttl" => scenario.topology.offer_ttl_secs = parse_num(v, k)?,
                            "cyclic_ms" => scenario.topology.cyclic_offer_ms = parse_num(v, k)?,
                            "sub_ttl" => scenario.topology.sub_ttl_secs = parse_num(v, k)?,
                            "retry_ms" => scenario.topology.retry_delay_ms = parse_num(v, k)?,
                            "retry_max" => scenario.topology.retry_max = parse_num(v, k)?,
                            "direct" => scenario.topology.allow_local_direct = parse_bool(v, k)?,
                            "dtls" => scenario.topology.dtls_enabled = parse_bool(v, k)?,
                            _ => return Err(format!("line {line_no}: unknown topology key '{k}'")),
                        }
                    }
                }
                "budgets" => {
                    for kv in &tokens[1..] {
                        let (k, v) = split_kv(kv, line_no)?;
                        match k {
                            "events" => scenario.budgets.max_events = parse_num(v, k)?,
                            "inflight" => scenario.budgets.max_in_flight_bytes = parse_num(v, k)?,
                            "queue" => scenario.budgets.max_queue_len = parse_num(v, k)?,
                            "zero_steps" => scenario.budgets.max_zero_time_steps = parse_num(v, k)?,
                            "trace" => scenario.budgets.max_trace_entries = parse_num(v, k)?,
                            "tp_bytes" => scenario.budgets.tp_reassembly_bytes = parse_num(v, k)?,
                            "tp_sess" => scenario.budgets.tp_max_sessions = parse_num(v, k)?,
                            "tp_ms" => scenario.budgets.tp_timeout_ms = parse_num(v, k)?,
                            "tcp_bytes" => scenario.budgets.tcp_decoder_bytes = parse_num(v, k)?,
                            "dtls_budget" => {
                                scenario.budgets.dtls_datagram_budget = parse_num(v, k)?
                            }
                            _ => return Err(format!("line {line_no}: unknown budget key '{k}'")),
                        }
                    }
                }
                "delays" => {
                    scenario.delay_samples_ms.clear();
                    if let Some(raw) = tokens.get(1) {
                        for part in raw.split(',').filter(|p| !p.is_empty()) {
                            scenario
                                .delay_samples_ms
                                .push(parse_num(part, "delay_sample")?);
                        }
                    }
                    if scenario.delay_samples_ms.is_empty() {
                        scenario.delay_samples_ms.push(10);
                    }
                }
                "fault" => {
                    let mut id = 0u32;
                    let mut target = None;
                    let mut occurrence = 1u32;
                    let mut max_hits = 1u32;
                    let mut kind = None;
                    for kv in &tokens[1..] {
                        let (k, v) = split_kv(kv, line_no)?;
                        match k {
                            "id" => id = parse_num(v, k)?,
                            "target" => target = Some(FaultTarget::parse(v)?),
                            "occ" => occurrence = parse_num(v, k)?,
                            "max_hits" => max_hits = parse_num(v, k)?,
                            "kind" => kind = Some(FaultKind::parse(v)?),
                            _ => return Err(format!("line {line_no}: unknown fault key '{k}'")),
                        }
                    }
                    scenario.faults.push(FaultRule {
                        id,
                        target: target
                            .ok_or_else(|| format!("line {line_no}: missing fault target"))?,
                        occurrence,
                        max_hits,
                        kind: kind.ok_or_else(|| format!("line {line_no}: missing fault kind"))?,
                    });
                }
                "step" => {
                    if tokens.len() < 3 {
                        return Err(format!("line {line_no}: truncated step"));
                    }
                    let (id_k, id_v) = split_kv(tokens[1], line_no)?;
                    if id_k != "id" {
                        return Err(format!("line {line_no}: expected id=..."));
                    }
                    let action_id: u64 = parse_num(id_v, "id")?;
                    let action = parse_action(tokens[2], &tokens[3..], line_no)?;
                    scenario.steps.push(ScenarioStep { action_id, action });
                }
                other => return Err(format!("line {line_no}: unknown directive '{other}'")),
            }
        }
        scenario.validate_references()?;
        Ok(scenario)
    }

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
        let mut next_id = 1u64;
        let mut push = |action: SimAction| {
            s.steps.push(ScenarioStep {
                action_id: next_id,
                action,
            });
            next_id += 1;
        };

        push(SimAction::StartProviders { with_p2: true });
        push(SimAction::AdvanceUs { delta_us: 30_000 });
        push(SimAction::Subscribe {
            label: 1,
            consumer: ConsumerSlot::RemoteC1,
            events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
        });
        push(SimAction::Subscribe {
            label: 2,
            consumer: ConsumerSlot::RemoteC2,
            events: vec![EventKind::EvB, EventKind::EvC],
        });
        push(SimAction::Subscribe {
            label: 3,
            consumer: ConsumerSlot::LocalA,
            events: vec![EventKind::EvA, EventKind::FieldNotifier],
        });
        push(SimAction::AdvanceUs { delta_us: 150_000 });
        push(SimAction::PublishEvent {
            event: EventKind::EvA,
            payload_len: 48,
            tag: 0x11,
            extra_delay_us: 0,
        });
        push(SimAction::PublishEvent {
            event: EventKind::EvB,
            payload_len: 64,
            tag: 0x22,
            extra_delay_us: 0,
        });
        push(SimAction::PublishEvent {
            event: EventKind::FieldNotifier,
            payload_len: 3_200,
            tag: 0x33,
            extra_delay_us: 0,
        });
        push(SimAction::PublishEvent {
            event: EventKind::EvC,
            payload_len: 32,
            tag: 0x44,
            extra_delay_us: 0,
        });
        push(SimAction::AdvanceUs { delta_us: 50_000 });
        push(SimAction::FieldSetter {
            op_label: 10,
            consumer: ConsumerSlot::RemoteC1,
            tag: 0x55,
            succeed: true,
            complete_after_us: 5_000,
        });
        push(SimAction::AdvanceUs { delta_us: 20_000 });
        push(SimAction::FieldGet {
            op_label: 15,
            consumer: ConsumerSlot::RemoteC1,
            timeout_ms: 500,
        });
        push(SimAction::CallMethod {
            op_label: 11,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Udp,
            fire_and_forget: false,
            payload_len: 3_600, // 3-segment UDP TP RR
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::CallMethod {
            op_label: 12,
            consumer: ConsumerSlot::RemoteC2,
            transport: SimTransport::Tcp,
            fire_and_forget: false,
            payload_len: 512,
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::CallMethod {
            op_label: 13,
            consumer: ConsumerSlot::RemoteC2,
            transport: SimTransport::Tcp,
            fire_and_forget: true,
            payload_len: 96,
            timeout_ms: 500,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::StartDirectProvider {
            mode: DirectGrantMode::Mixed,
        });
        push(SimAction::CallDirect {
            op_label: 14,
            fire_and_forget: false,
            payload_len: 128,
            timeout_ms: 500,
            reply_rc: 0,
        });
        push(SimAction::IsolatedDomainPulse { payload_len: 64 });
        push(SimAction::AdvanceUs { delta_us: 100_000 });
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
        let mut next_id = 1u64;
        let mut push = |action: SimAction| {
            s.steps.push(ScenarioStep {
                action_id: next_id,
                action,
            });
            next_id += 1;
        };

        // 1. Start cooperative providers (p1 + p2), discover, subscribe c1 (G1+G2) & c2 (G2) & local-a.
        push(SimAction::StartProviders { with_p2: true });
        push(SimAction::AdvanceUs { delta_us: 30_000 });
        push(SimAction::Subscribe {
            label: 1,
            consumer: ConsumerSlot::RemoteC1,
            events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
        });
        push(SimAction::Subscribe {
            label: 2,
            consumer: ConsumerSlot::RemoteC2,
            events: vec![EventKind::EvB, EventKind::EvC],
        });
        push(SimAction::Subscribe {
            label: 3,
            consumer: ConsumerSlot::LocalA,
            events: vec![EventKind::EvA, EventKind::FieldNotifier],
        });
        // Wait past 1st dropped Subscribe ACK + SD retry_delay_ms (120ms) so ACK #2 succeeds!
        push(SimAction::AdvanceUs { delta_us: 350_000 });

        // 2. TCP short write on RR + UDP TP out-of-order on 3-segment RR & Field notification.
        push(SimAction::CallMethod {
            op_label: 20,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Tcp,
            fire_and_forget: false,
            payload_len: 180,
            timeout_ms: 900,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::CallMethod {
            op_label: 21,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Udp,
            fire_and_forget: false,
            payload_len: 3_500, // 3 segments (1392 + 1392 + 716) reordered by Fault #3!
            timeout_ms: 900,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::PublishEvent {
            event: EventKind::FieldNotifier,
            payload_len: 3_100, // 3 segments reordered by Fault #3!
            tag: 0x71,
            extra_delay_us: 0,
        });
        push(SimAction::StartDirectProvider {
            mode: DirectGrantMode::Mixed,
        });
        push(SimAction::CallDirect {
            op_label: 22,
            fire_and_forget: false,
            payload_len: 64,
            timeout_ms: 500,
            reply_rc: 0,
        });
        push(SimAction::AdvanceUs { delta_us: 100_000 });

        // 3. Emit an old notification with extra wire delay (120ms), then immediately restart
        // ECU-A at +10ms so the old notification arrives AFTER ECU-A rebooted (late stale notif!).
        push(SimAction::PublishEvent {
            event: EventKind::EvA,
            payload_len: 40,
            tag: 0xEE,
            extra_delay_us: 120_000,
        });
        push(SimAction::AdvanceUs { delta_us: 10_000 });
        push(SimAction::RestartNode { node: NodeId::EcuA });
        // Re-register cooperative providers on ECU-A after restart; ECU-A sends fresh Offer
        // with Reboot=1/Session=1, ECU-B detects reboot, retires old receiver socket & outbound
        // association, re-subscribes on new port, and recovers!
        push(SimAction::AdvanceUs { delta_us: 20_000 });
        push(SimAction::StartProviders { with_p2: true });
        push(SimAction::AdvanceUs { delta_us: 350_000 });

        // 4. Verify post-recovery delivery of fresh Event, Field Setter + Getter, RR, FF, TP, and isolated ECU-C.
        push(SimAction::PublishEvent {
            event: EventKind::EvA,
            payload_len: 48,
            tag: 0x99,
            extra_delay_us: 0,
        });
        push(SimAction::FieldSetter {
            op_label: 23,
            consumer: ConsumerSlot::RemoteC1,
            tag: 0xA5,
            succeed: true,
            complete_after_us: 5_000,
        });
        push(SimAction::AdvanceUs { delta_us: 20_000 });
        push(SimAction::FieldGet {
            op_label: 26,
            consumer: ConsumerSlot::RemoteC1,
            timeout_ms: 500,
        });
        push(SimAction::CallMethod {
            op_label: 24,
            consumer: ConsumerSlot::RemoteC2,
            transport: SimTransport::Tcp,
            fire_and_forget: true,
            payload_len: 80,
            timeout_ms: 500,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::CallMethod {
            op_label: 25,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Tcp,
            fire_and_forget: false,
            payload_len: 140,
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::CallMethod {
            op_label: 27,
            consumer: ConsumerSlot::RemoteC1,
            transport: SimTransport::Udp,
            fire_and_forget: false,
            payload_len: 3_000,
            timeout_ms: 800,
            use_direct: false,
            reply_rc: 0,
            fine_shift_ns: 0,
        });
        push(SimAction::IsolatedDomainPulse { payload_len: 64 });
        push(SimAction::AdvanceUs { delta_us: 120_000 });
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
                let next_id = base.steps.len() as u64 + 1;
                base.steps.push(ScenarioStep {
                    action_id: next_id,
                    action: SimAction::RestartNode { node: NodeId::EcuA },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 1,
                    action: SimAction::StartProviders { with_p2: true },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 2,
                    action: SimAction::AdvanceUs { delta_us: 350_000 },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 3,
                    action: SimAction::PublishEvent {
                        event: EventKind::EvA,
                        payload_len: 40,
                        tag: 0xAB,
                        extra_delay_us: 0,
                    },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 4,
                    action: SimAction::AdvanceUs { delta_us: 50_000 },
                });
            }
            "late-stale-notif" => {
                let next_id = base.steps.len() as u64 + 1;
                base.steps.push(ScenarioStep {
                    action_id: next_id,
                    action: SimAction::PublishEvent {
                        event: EventKind::EvA,
                        payload_len: 32,
                        tag: 0xCD,
                        extra_delay_us: 80_000,
                    },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 1,
                    action: SimAction::Unsubscribe { label: 1 },
                });
                base.steps.push(ScenarioStep {
                    action_id: next_id + 2,
                    action: SimAction::AdvanceUs { delta_us: 120_000 },
                });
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
        let next = s.steps.len() as u64 + 1;
        s.steps.push(ScenarioStep {
            action_id: next,
            action: SimAction::SimultaneousRace {
                op_label: 901,
                timeout_ms: 50,
            },
        });
        s.steps.push(ScenarioStep {
            action_id: next + 1,
            action: SimAction::AdvanceUs { delta_us: 60_000 },
        });
        s
    }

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
        let mut faults = Vec::new();
        let fault_bits = read_byte(&mut pos);
        let mut fid = 1u32;
        if (fault_bits & 1) != 0 {
            faults.push(FaultRule {
                id: fid,
                target: FaultTarget::SdSubscribeAck,
                occurrence: 1,
                max_hits: 1,
                kind: FaultKind::DropWire,
            });
            fid += 1;
        }
        if (fault_bits & 2) != 0 {
            faults.push(FaultRule {
                id: fid,
                target: FaultTarget::UdpTpMessage,
                occurrence: 1,
                max_hits: 2,
                kind: FaultKind::ReorderTp,
            });
            fid += 1;
        }
        if (fault_bits & 4) != 0 {
            faults.push(FaultRule {
                id: fid,
                target: FaultTarget::TcpStreamFrame,
                occurrence: 1,
                max_hits: 2,
                kind: FaultKind::TcpShortWrite(11),
            });
            fid += 1;
        }
        if (fault_bits & 8) != 0 {
            faults.push(FaultRule {
                id: fid,
                target: FaultTarget::UdpNotification,
                occurrence: 1,
                max_hits: 1,
                kind: FaultKind::Duplicate,
            });
            fid += 1;
        }
        if (fault_bits & 16) != 0 {
            faults.push(FaultRule {
                id: fid,
                target: FaultTarget::LocalSdSendA,
                occurrence: 1,
                max_hits: 1,
                kind: FaultKind::LocalSendWouldBlock,
            });
        }

        let mut scenario = Self {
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

        let mut next_action_id = 1u64;
        let mut live_subs: Vec<u32> = Vec::new();
        let mut next_sub_label = 1u32;
        let mut live_ops: Vec<u32> = Vec::new();
        let mut next_op_label = 100u32;

        let mut push = |action: SimAction| {
            scenario.steps.push(ScenarioStep {
                action_id: next_action_id,
                action,
            });
            next_action_id += 1;
        };

        // Bootstrap realistic active state (cooperative providers + overlapping subscriptions).
        let bootstrap_steps = 5usize;
        push(SimAction::StartProviders { with_p2: true });
        push(SimAction::AdvanceUs { delta_us: 25_000 });
        push(SimAction::Subscribe {
            label: next_sub_label,
            consumer: ConsumerSlot::RemoteC1,
            events: vec![EventKind::EvA, EventKind::EvB, EventKind::FieldNotifier],
        });
        live_subs.push(next_sub_label);
        next_sub_label += 1;
        push(SimAction::Subscribe {
            label: next_sub_label,
            consumer: ConsumerSlot::RemoteC2,
            events: vec![EventKind::EvB, EventKind::EvC],
        });
        live_subs.push(next_sub_label);
        next_sub_label += 1;
        push(SimAction::AdvanceUs { delta_us: 200_000 });

        let budget_steps = max_steps.saturating_sub(bootstrap_steps);
        for _ in 0..budget_steps {
            if pos >= data.len() {
                break;
            }
            let op = read_byte(&mut pos) % 16;
            let arg1 = read_byte(&mut pos);
            let arg2 = read_byte(&mut pos);
            match op {
                0 => {
                    let ms = u64::from((arg1 % 80) + 1);
                    push(SimAction::AdvanceUs {
                        delta_us: ms * 1_000,
                    });
                }
                1 => {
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
                    push(SimAction::PublishEvent {
                        event: ev,
                        payload_len,
                        tag: arg1,
                        extra_delay_us,
                    });
                }
                2 | 3 => {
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
                    let label = next_op_label;
                    next_op_label += 1;
                    live_ops.push(label);
                    push(SimAction::CallMethod {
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
                4 => {
                    if !live_ops.is_empty() {
                        let idx = usize::from(arg1) % live_ops.len();
                        let label = live_ops[idx];
                        push(SimAction::CancelCall { op_label: label });
                    }
                }
                5 => {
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
                    let label = next_sub_label;
                    next_sub_label += 1;
                    live_subs.push(label);
                    push(SimAction::Subscribe {
                        label,
                        consumer,
                        events,
                    });
                }
                6 => {
                    if !live_subs.is_empty() {
                        let idx = usize::from(arg1) % live_subs.len();
                        let label = live_subs.remove(idx);
                        push(SimAction::Unsubscribe { label });
                    }
                }
                7 => {
                    let label = next_op_label;
                    next_op_label += 1;
                    live_ops.push(label);
                    push(SimAction::FieldSetter {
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
                        push(SimAction::WithdrawP2);
                    } else {
                        push(SimAction::RestoreP2);
                    }
                }
                9 => {
                    push(SimAction::SetDomainPaused {
                        node: NodeId::EcuA,
                        paused: (arg1 & 1) != 0,
                    });
                }
                10 => {
                    push(SimAction::SetLinkReadiness {
                        node: if (arg1 & 1) == 0 {
                            NodeId::EcuB
                        } else {
                            NodeId::EcuA
                        },
                        tcp_ready: (arg2 & 1) == 0,
                        udp_ready: (arg2 & 2) == 0,
                        sec_ready: (arg2 & 4) == 0,
                    });
                }
                11 => {
                    push(SimAction::RestartNode { node: NodeId::EcuA });
                    push(SimAction::StartProviders { with_p2: true });
                }
                12 => {
                    push(SimAction::IsolatedDomainPulse {
                        payload_len: 32 + usize::from(arg1 % 64),
                    });
                }
                13 => {
                    let label = next_op_label;
                    next_op_label += 1;
                    live_ops.push(label);
                    push(SimAction::SimultaneousRace {
                        op_label: label,
                        timeout_ms: 25,
                    });
                }
                14 => {
                    push(SimAction::UpdateEffectiveGroups {
                        mode: arg1 % 3,
                        reject_budget: (arg2 & 1) != 0,
                    });
                }
                _ => {
                    push(SimAction::DirectControl {
                        hard_revoke: (arg1 & 1) != 0,
                    });
                }
            }
        }
        scenario
    }
}

fn split_kv(token: &str, line_no: usize) -> Result<(&str, &str), String> {
    token
        .split_once('=')
        .ok_or_else(|| format!("line {line_no}: expected key=value, got '{token}'"))
}

fn parse_num<T: std::str::FromStr>(v: &str, name: &str) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    v.parse::<T>()
        .map_err(|e| format!("invalid {name} '{v}': {e}"))
}

fn parse_bool(v: &str, name: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("invalid bool {name}='{v}'")),
    }
}

fn parse_action(kind: &str, args: &[&str], line_no: usize) -> Result<SimAction, String> {
    match kind {
        "advance_us" => {
            let v = args
                .first()
                .ok_or_else(|| format!("line {line_no}: missing advance_us delta"))?;
            Ok(SimAction::AdvanceUs {
                delta_us: parse_num(v, "delta_us")?,
            })
        }
        "start_providers" => {
            let mut with_p2 = true;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "with_p2" {
                    with_p2 = parse_bool(v, k)?;
                } else {
                    return Err(format!("line {line_no}: unknown start_providers key '{k}'"));
                }
            }
            Ok(SimAction::StartProviders { with_p2 })
        }
        "withdraw_p2" => Ok(SimAction::WithdrawP2),
        "restore_p2" => Ok(SimAction::RestoreP2),
        "set_domain_paused" => {
            let mut node = NodeId::EcuA;
            let mut paused = false;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "node" => node = NodeId::parse(v)?,
                    "paused" => paused = parse_bool(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown key '{k}'")),
                }
            }
            Ok(SimAction::SetDomainPaused { node, paused })
        }
        "set_link_readiness" => {
            let mut node = NodeId::EcuB;
            let mut tcp_ready = true;
            let mut udp_ready = true;
            let mut sec_ready = true;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "node" => node = NodeId::parse(v)?,
                    "tcp" => tcp_ready = parse_bool(v, k)?,
                    "udp" => udp_ready = parse_bool(v, k)?,
                    "sec" => sec_ready = parse_bool(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown key '{k}'")),
                }
            }
            Ok(SimAction::SetLinkReadiness {
                node,
                tcp_ready,
                udp_ready,
                sec_ready,
            })
        }
        "subscribe" => {
            let mut label = None;
            let mut consumer = None;
            let mut events = Vec::new();
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "label" => label = Some(parse_num(v, k)?),
                    "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
                    "events" => events = EventKind::parse_set(v)?,
                    _ => return Err(format!("line {line_no}: unknown subscribe key '{k}'")),
                }
            }
            Ok(SimAction::Subscribe {
                label: label.ok_or_else(|| format!("line {line_no}: missing label"))?,
                consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
                events,
            })
        }
        "unsubscribe" => {
            let (k, v) = split_kv(
                args.first()
                    .ok_or_else(|| format!("line {line_no}: missing unsubscribe label"))?,
                line_no,
            )?;
            if k != "label" {
                return Err(format!("line {line_no}: expected label=..."));
            }
            Ok(SimAction::Unsubscribe {
                label: parse_num(v, k)?,
            })
        }
        "publish" => {
            let mut event = None;
            let mut payload_len = 0usize;
            let mut tag = 0u8;
            let mut extra_delay_us = 0u64;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "event" => event = Some(EventKind::parse(v)?),
                    "len" => payload_len = parse_num(v, k)?,
                    "tag" => tag = parse_num(v, k)?,
                    "delay_us" => extra_delay_us = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown publish key '{k}'")),
                }
            }
            Ok(SimAction::PublishEvent {
                event: event.ok_or_else(|| format!("line {line_no}: missing event"))?,
                payload_len,
                tag,
                extra_delay_us,
            })
        }
        "field_setter" => {
            let mut op_label = None;
            let mut consumer = None;
            let mut tag = 0u8;
            let mut succeed = true;
            let mut complete_after_us = 0u64;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "op" => op_label = Some(parse_num(v, k)?),
                    "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
                    "tag" => tag = parse_num(v, k)?,
                    "ok" => succeed = parse_bool(v, k)?,
                    "after_us" => complete_after_us = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown field_setter key '{k}'")),
                }
            }
            Ok(SimAction::FieldSetter {
                op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
                consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
                tag,
                succeed,
                complete_after_us,
            })
        }
        "call" => {
            let mut op_label = None;
            let mut consumer = None;
            let mut transport = SimTransport::Udp;
            let mut fire_and_forget = false;
            let mut payload_len = 0usize;
            let mut timeout_ms = 500u64;
            let mut use_direct = false;
            let mut reply_rc = 0u8;
            let mut fine_shift_ns = 0i32;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "op" => op_label = Some(parse_num(v, k)?),
                    "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
                    "transport" => transport = SimTransport::parse(v)?,
                    "ff" => fire_and_forget = parse_bool(v, k)?,
                    "len" => payload_len = parse_num(v, k)?,
                    "timeout_ms" => timeout_ms = parse_num(v, k)?,
                    "direct" => use_direct = parse_bool(v, k)?,
                    "rc" => reply_rc = parse_num(v, k)?,
                    "fine_shift" => fine_shift_ns = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown call key '{k}'")),
                }
            }
            Ok(SimAction::CallMethod {
                op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
                consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
                transport,
                fire_and_forget,
                payload_len,
                timeout_ms,
                use_direct,
                reply_rc,
                fine_shift_ns,
            })
        }
        "cancel_call" => {
            let (k, v) = split_kv(
                args.first()
                    .ok_or_else(|| format!("line {line_no}: missing cancel_call op"))?,
                line_no,
            )?;
            if k != "op" {
                return Err(format!("line {line_no}: expected op=..."));
            }
            Ok(SimAction::CancelCall {
                op_label: parse_num(v, k)?,
            })
        }
        "restart" => {
            let (k, v) = split_kv(
                args.first()
                    .ok_or_else(|| format!("line {line_no}: missing restart node"))?,
                line_no,
            )?;
            if k != "node" {
                return Err(format!("line {line_no}: expected node=..."));
            }
            Ok(SimAction::RestartNode {
                node: NodeId::parse(v)?,
            })
        }
        "isolated_pulse" => {
            let (k, v) = split_kv(
                args.first()
                    .ok_or_else(|| format!("line {line_no}: missing isolated_pulse len"))?,
                line_no,
            )?;
            if k != "len" {
                return Err(format!("line {line_no}: expected len=..."));
            }
            Ok(SimAction::IsolatedDomainPulse {
                payload_len: parse_num(v, k)?,
            })
        }
        "simultaneous_race" => {
            let mut op_label = None;
            let mut timeout_ms = 50u64;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "op" => op_label = Some(parse_num(v, k)?),
                    "timeout_ms" => timeout_ms = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown key '{k}'")),
                }
            }
            Ok(SimAction::SimultaneousRace {
                op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
                timeout_ms,
            })
        }
        "update_effective_groups" => {
            let mut mode = 0u8;
            let mut reject_budget = false;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "mode" => mode = parse_num(v, k)?,
                    "reject" => reject_budget = parse_bool(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown key '{k}'")),
                }
            }
            Ok(SimAction::UpdateEffectiveGroups {
                mode,
                reject_budget,
            })
        }
        "field_get" => {
            let mut op_label = None;
            let mut consumer = None;
            let mut timeout_ms = 500u64;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "op" => op_label = Some(parse_num(v, k)?),
                    "consumer" => consumer = Some(ConsumerSlot::parse(v)?),
                    "timeout_ms" => timeout_ms = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown field_get key '{k}'")),
                }
            }
            Ok(SimAction::FieldGet {
                op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
                consumer: consumer.ok_or_else(|| format!("line {line_no}: missing consumer"))?,
                timeout_ms,
            })
        }
        "start_direct_provider" => {
            let mut mode = DirectGrantMode::Mixed;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "mode" {
                    mode = DirectGrantMode::parse(v)?;
                } else {
                    return Err(format!(
                        "line {line_no}: unknown start_direct_provider key '{k}'"
                    ));
                }
            }
            Ok(SimAction::StartDirectProvider { mode })
        }
        "call_direct" => {
            let mut op_label = None;
            let mut fire_and_forget = false;
            let mut payload_len = 0usize;
            let mut timeout_ms = 500u64;
            let mut reply_rc = 0u8;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                match k {
                    "op" => op_label = Some(parse_num(v, k)?),
                    "ff" => fire_and_forget = parse_bool(v, k)?,
                    "len" => payload_len = parse_num(v, k)?,
                    "timeout_ms" => timeout_ms = parse_num(v, k)?,
                    "rc" => reply_rc = parse_num(v, k)?,
                    _ => return Err(format!("line {line_no}: unknown call_direct key '{k}'")),
                }
            }
            Ok(SimAction::CallDirect {
                op_label: op_label.ok_or_else(|| format!("line {line_no}: missing op"))?,
                fire_and_forget,
                payload_len,
                timeout_ms,
                reply_rc,
            })
        }
        "add_direct_coprovider" => Ok(SimAction::AddDirectCoProvider),
        "direct_control" => {
            let mut hard_revoke = false;
            for kv in args {
                let (k, v) = split_kv(kv, line_no)?;
                if k == "hard" {
                    hard_revoke = parse_bool(v, k)?;
                } else {
                    return Err(format!("line {line_no}: unknown key '{k}'"));
                }
            }
            Ok(SimAction::DirectControl { hard_revoke })
        }
        "noop" => {
            let (k, v) = split_kv(
                args.first()
                    .ok_or_else(|| format!("line {line_no}: missing noop tag"))?,
                line_no,
            )?;
            if k != "tag" {
                return Err(format!("line {line_no}: expected tag=..."));
            }
            Ok(SimAction::NoopNoise {
                tag: parse_num(v, k)?,
            })
        }
        other => Err(format!("line {line_no}: unknown step action '{other}'")),
    }
}

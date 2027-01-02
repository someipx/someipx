//! Canonical scenario representation, deterministic generator, fuzz byte
//! interpreter, and plain-text replay serialization (`SOMEIPX_SIM_REPLAY_FILE`).
//!
//! Every action carries a stable relative identity (`action_id`) and refers to
//! participants, subscriptions, calls, and direct grants by stable logical
//! labels rather than queue indices, so deleting or simplifying steps during
//! failure shrinking keeps remaining causal references valid.

mod generator;
mod presets;
mod replay;

use crate::TieOrder;
use std::collections::BTreeSet;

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
    /// Trigger local direct trace revocation or hard policy revoke on ECU-A.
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
}

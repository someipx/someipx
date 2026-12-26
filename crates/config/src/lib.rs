//! Deterministic, transactional SDK configuration (PR-004..007).
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol and SOME/IP Service Discovery Protocol.
use serde::{Deserialize, Serialize};
/// Internal UDP packet policy: SOME/IP header plus 1400 business bytes.
/// The DTLS backend further reduces the available plaintext budget.
pub const UDP_DATAGRAM_BUDGET: usize = 16 + 1400;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};
/// Maximum raw UTF-8 bytes in one configuration document, before parsing.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Maximum submitted documents for one daemon or application owner.
pub const MAX_OWNER_DOCUMENTS: usize = 64;
/// Read a bounded ordinary file through one opened descriptor. Unix opens
/// nonblocking first, then checks the descriptor, so FIFOs cannot block open
/// and a path replacement cannot turn the checked object into a stream.
pub fn read_bounded_regular_file(
    path: impl AsRef<std::path::Path>,
    limit: usize,
) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let path = path.as_ref();
    let read_limit = limit.checked_add(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file input limit overflow",
        )
    })?;
    let locate = |error: std::io::Error| {
        std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(locate)?;
    let metadata = file.metadata().map_err(locate)?;
    if !metadata.is_file() {
        return Err(locate(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ordinary file required",
        )));
    }
    let too_large = || {
        let allowance = if limit.is_multiple_of(1024 * 1024) {
            format!("{} MiB", limit / (1024 * 1024))
        } else {
            format!("{limit} bytes")
        };
        locate(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds {allowance} input budget"),
        ))
    };
    if metadata.len() > limit as u64 {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    file.take(read_limit as u64)
        .read_to_end(&mut bytes)
        .map_err(locate)?;
    if bytes.len() > limit {
        return Err(too_large());
    }
    Ok(bytes)
}
/// Read one bounded UTF-8 configuration. Symlinks to ordinary files are valid;
/// directories, devices and streams are rejected without waiting for input.
pub fn read_config_file(path: impl AsRef<std::path::Path>) -> std::io::Result<String> {
    let path = path.as_ref();
    let bytes = read_bounded_regular_file(path, MAX_DOCUMENT_BYTES)?;
    String::from_utf8(bytes).map_err(|error| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: invalid UTF-8 configuration: {error}", path.display()),
        )
    })
}
/// Keep schema expectations and byte locations, never the offending input
/// value or TOML source line. Serde's expectation suffix is supplied by the
/// requested configuration type; the preceding value/variant/field is input.
pub fn safe_parse_reason(error: &toml::de::Error) -> String {
    let message = error.message();
    if matches!(
        message,
        "invalid IP address syntax" | "invalid socket address syntax"
    ) {
        return message.into();
    }
    let category = if message.starts_with("invalid type:") {
        "invalid configuration type"
    } else if message.starts_with("invalid value:") {
        "invalid configuration value"
    } else if message.starts_with("unknown variant ") {
        "unsupported configuration value"
    } else if message.starts_with("unknown field ") {
        "unknown configuration field"
    } else if message.starts_with("missing field ") {
        // Missing names are static schema fields, not received input values.
        return message.to_owned();
    } else if message.starts_with("duplicate field ") || message.starts_with("duplicate key") {
        return "duplicate configuration field".into();
    } else {
        return "invalid TOML syntax".into();
    };
    if let Some((_, expected)) = message.rsplit_once(", expected ") {
        format!("{category}; expected {expected}")
    } else {
        category.into()
    }
}
fn unicast_business_address(address: IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(ip) if ip.is_broadcast())
}
/// Service IDs reserved by the protocol cannot identify a configured business service.
pub fn valid_service_id(id: u16) -> bool {
    (1..=0xfffd).contains(&id)
}
/// Business method IDs exclude the reserved boundaries (R24-11 SD 00517).
pub fn valid_method_id(id: u16) -> bool {
    (1..=0x7ffe).contains(&id)
}
/// Business Event/Field notifier IDs; special protocol messages are not business registrations.
pub fn valid_event_id(id: u16) -> bool {
    (0x8001..=0xfffe).contains(&id)
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
pub struct ServiceKey {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
}
/// Most-significant Client ID bits fixed by deployment (PRS_SOMEIP_00532).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIdPrefix {
    pub value: u16,
    pub bits: u8,
}
impl ClientIdPrefix {
    /// The nonzero 16-bit identifier range selected by this prefix.
    pub fn bounds(self) -> Option<(u16, u16)> {
        if self.bits > 15 || u32::from(self.value) >= (1u32 << self.bits) {
            return None;
        }
        let first = u32::from(self.value) << (16 - self.bits);
        let last = first + (1u32 << (16 - self.bits)) - 1;
        Some((first.max(1) as u16, last as u16))
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindWithoutUnicastFlag {
    Ignore,
    #[default]
    MulticastReply,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveReturnCode {
    FullByte,
    #[serde(rename = "low_6_bits")]
    #[default]
    Low6Bits,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtocolOptions {
    pub find_without_unicast_flag: FindWithoutUnicastFlag,
    pub someip_receive_return_code: ReceiveReturnCode,
}
pub const UDP_SOCKET_BUFFER_DEFAULT_BYTES: u32 = 1024 * 1024;

/// Kernel buffer sizes to request when creating a business socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketBufferSizes {
    pub receive: Option<u32>,
    pub send: Option<u32>,
}

/// Optional socket QoS marking for Ethernet/IP traffic classification.
/// `dscp` maps to IPv4 `IP_TOS` / IPv6 `IPV6_TCLASS` (`dscp << 2`).
/// `so_priority` maps to Linux `SO_PRIORITY` (used for 802.1Q VLAN PCP egress mapping).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SocketQos {
    pub dscp: Option<u8>,
    pub so_priority: Option<u32>,
}
impl SocketQos {
    /// Override fields present in `other` while preserving unset fields from `self`.
    pub fn merge_override(self, other: Self) -> Self {
        Self {
            dscp: other.dscp.or(self.dscp),
            so_priority: other.so_priority.or(self.so_priority),
        }
    }
    pub fn is_empty(self) -> bool {
        self.dscp.is_none() && self.so_priority.is_none()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.dscp.is_some_and(|v| v > 63) {
            return Err("dscp must be in 0..=63");
        }
        if self.so_priority.is_some_and(|v| v > i32::MAX as u32) {
            return Err("so_priority must be in 0..=2147483647");
        }
        Ok(())
    }
}

/// Per-domain QoS defaults for SD control plane and business transport planes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DomainQos {
    pub discovery: SocketQos,
    pub transport: SocketQos,
    pub udp: SocketQos,
    pub tcp: SocketQos,
}
impl DomainQos {
    pub fn discovery(self) -> SocketQos {
        self.discovery
    }
    pub fn udp(self) -> SocketQos {
        self.transport.merge_override(self.udp)
    }
    pub fn tcp(self) -> SocketQos {
        self.transport.merge_override(self.tcp)
    }
    pub fn for_transport(self, transport: &Transport) -> SocketQos {
        match transport {
            Transport::Udp | Transport::Dtls => self.udp(),
            Transport::Tcp | Transport::Tls => self.tcp(),
        }
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        self.discovery.validate()?;
        self.transport.validate()?;
        self.udp.validate()?;
        self.tcp.validate()?;
        Ok(())
    }
}

/// Per-domain TCP keepalive and dead-peer timeout policy for inbound and
/// outbound TCP/TLS associations. Helps reclaim half-open sockets when a peer
/// ECU loses power or enters sleep without transmitting TCP FIN/RST.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpKeepalive {
    pub enabled: bool,
    pub idle_secs: Option<u32>,
    pub interval_secs: Option<u32>,
    pub probes: Option<u32>,
    /// Linux `TCP_USER_TIMEOUT` in milliseconds for unacknowledged sent data.
    pub user_timeout_ms: Option<u32>,
}
impl TcpKeepalive {
    pub fn is_empty(self) -> bool {
        !self.enabled && self.user_timeout_ms.is_none()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.enabled
            && (self.idle_secs.is_some() || self.interval_secs.is_some() || self.probes.is_some())
        {
            return Err("idle_secs, interval_secs, and probes require enabled = true");
        }
        if self.idle_secs.is_some_and(|v| !(1..=86_400).contains(&v)) {
            return Err("idle_secs must be in 1..=86400 seconds");
        }
        if self
            .interval_secs
            .is_some_and(|v| !(1..=86_400).contains(&v))
        {
            return Err("interval_secs must be in 1..=86400 seconds");
        }
        if self.probes.is_some_and(|v| !(1..=127).contains(&v)) {
            return Err("probes must be in 1..=127");
        }
        if self
            .user_timeout_ms
            .is_some_and(|v| !(1..=86_400_000).contains(&v))
        {
            return Err("user_timeout_ms must be in 1..=86400000 milliseconds");
        }
        Ok(())
    }
}

/// Combined kernel socket buffer, QoS, keepalive, and multicast hop settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketTuning {
    pub buffers: SocketBufferSizes,
    pub qos: SocketQos,
    pub tcp_keepalive: TcpKeepalive,
    pub multicast_ttl: Option<u8>,
}
impl SocketTuning {
    pub fn new(buffers: SocketBufferSizes, qos: SocketQos) -> Self {
        Self {
            buffers,
            qos,
            tcp_keepalive: TcpKeepalive::default(),
            multicast_ttl: None,
        }
    }
    pub fn with_tcp_keepalive(mut self, tcp_keepalive: TcpKeepalive) -> Self {
        self.tcp_keepalive = tcp_keepalive;
        self
    }
    pub fn with_multicast_ttl(mut self, multicast_ttl: Option<u8>) -> Self {
        self.multicast_ttl = multicast_ttl;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SocketBuffers {
    pub udp_receive_bytes: u32,
    pub udp_send_bytes: u32,
    pub tcp_receive_bytes: Option<u32>,
    pub tcp_send_bytes: Option<u32>,
}
impl Default for SocketBuffers {
    fn default() -> Self {
        Self {
            // Short TP bursts can exceed the kernel's default UDP queues.
            udp_receive_bytes: UDP_SOCKET_BUFFER_DEFAULT_BYTES,
            udp_send_bytes: UDP_SOCKET_BUFFER_DEFAULT_BYTES,
            tcp_receive_bytes: None,
            tcp_send_bytes: None,
        }
    }
}
impl SocketBuffers {
    pub fn udp(self) -> SocketBufferSizes {
        SocketBufferSizes {
            receive: Some(self.udp_receive_bytes),
            send: Some(self.udp_send_bytes),
        }
    }
    pub fn tcp(self) -> SocketBufferSizes {
        SocketBufferSizes {
            receive: self.tcp_receive_bytes,
            send: self.tcp_send_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Domain {
    #[serde(default)]
    pub protocol: ProtocolOptions,
    pub name: String,
    pub interface: String,
    pub address: IpAddr,
    #[serde(default)]
    pub client_id_prefix: ClientIdPrefix,
    #[serde(default)]
    pub discovery: Option<Discovery>,
    #[serde(default)]
    pub socket_buffers: SocketBuffers,
    #[serde(default)]
    pub qos: DomainQos,
    #[serde(default)]
    pub tcp_keepalive: TcpKeepalive,
    /// Optional IPv4 `IP_MULTICAST_TTL` / IPv6 `IPV6_MULTICAST_HOPS` (1..=255)
    /// for routed multi-hop automotive Ethernet topologies.
    #[serde(default)]
    pub multicast_ttl: Option<u8>,
    /// UDP/DTLS inactivity timeout, shared by all TP receive roles in this domain.
    #[serde(default = "default_tp_reassembly_timeout_ms")]
    pub tp_reassembly_timeout_ms: u64,
    /// Minimum spacing in microseconds between consecutive outbound SOME/IP-TP
    /// segments (`PRS_SOMEIP_00731`, 0 = full-rate batch transmission).
    #[serde(default)]
    pub tp_separation_time_us: u32,
}
impl Domain {
    pub fn sd_port_warning(&self) -> Option<String> {
        let sd = self.discovery.as_ref()?;
        (sd.bind_port() != sd.target.port()).then(|| format!(
            "domain {}: non-standard SD port configuration: local UDP port {} differs from multicast destination {}; use for testing",
            self.name, sd.bind_port(), sd.target))
    }
}
fn default_tp_reassembly_timeout_ms() -> u64 {
    // PRS_SOMEIP_00378: deployment supplies a TP reception inactivity timer.
    1000
}
/// Per-domain SD network binding and default policies for each protocol role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// Additional event destinations permitted for incoming Subscribe endpoints.
    #[serde(default)]
    pub allowed_subscriber_addresses: BTreeSet<IpAddr>,
    pub local_port: Option<u16>,
    pub target: std::net::SocketAddr,
    #[serde(default)]
    pub offer: OfferTiming,
    #[serde(default)]
    pub find: Option<FindTiming>,
    #[serde(default)]
    pub subscription: SubscriptionTiming,
}
impl Discovery {
    /// UDP source and receive port; normally the domain's multicast port.
    pub fn bind_port(&self) -> u16 {
        self.local_port.unwrap_or(self.target.port())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OfferTiming {
    pub initial_delay_min_ms: u64,
    pub initial_delay_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
    pub cyclic_offer_ms: u64,
    pub request_response_min_ms: u64,
    pub request_response_max_ms: u64,
}
/// Only explicitly specified service values replace the domain Offer policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OfferTimingOverride {
    pub initial_delay_min_ms: Option<u64>,
    pub initial_delay_max_ms: Option<u64>,
    pub repetition_base_ms: Option<u64>,
    pub repetitions: Option<u8>,
    pub cyclic_offer_ms: Option<u64>,
    pub request_response_min_ms: Option<u64>,
    pub request_response_max_ms: Option<u64>,
}
impl OfferTimingOverride {
    fn resolve(&self, base: OfferTiming) -> Result<OfferTiming, &'static str> {
        let timing = OfferTiming {
            initial_delay_min_ms: self
                .initial_delay_min_ms
                .unwrap_or(base.initial_delay_min_ms),
            initial_delay_max_ms: self
                .initial_delay_max_ms
                .unwrap_or(base.initial_delay_max_ms),
            repetition_base_ms: self.repetition_base_ms.unwrap_or(base.repetition_base_ms),
            repetitions: self.repetitions.unwrap_or(base.repetitions),
            cyclic_offer_ms: self.cyclic_offer_ms.unwrap_or(base.cyclic_offer_ms),
            request_response_min_ms: self
                .request_response_min_ms
                .unwrap_or(base.request_response_min_ms),
            request_response_max_ms: self
                .request_response_max_ms
                .unwrap_or(base.request_response_max_ms),
        };
        if !timing.valid() {
            return Err(
                "invalid effective Offer timing: check delay ranges, repetitions and cyclic interval",
            );
        }
        Ok(timing)
    }
}
impl Default for OfferTiming {
    fn default() -> Self {
        Self {
            initial_delay_min_ms: 0,
            initial_delay_max_ms: initial_max(),
            repetition_base_ms: sd_base(),
            repetitions: sd_repetitions(),
            cyclic_offer_ms: sd_cycle(),
            request_response_min_ms: 0,
            request_response_max_ms: response_max(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FindTiming {
    pub initial_delay_min_ms: u64,
    pub initial_delay_max_ms: u64,
    pub repetition_base_ms: u64,
    pub repetitions: u8,
}
impl Default for FindTiming {
    fn default() -> Self {
        Self {
            initial_delay_min_ms: 0,
            initial_delay_max_ms: initial_max(),
            repetition_base_ms: sd_base(),
            repetitions: sd_repetitions(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubscriptionTiming {
    pub request_response_min_ms: u64,
    pub request_response_max_ms: u64,
    pub retry_delay_ms: u64,
    /// PRS_SOMEIPSD_00808: finite retransmissions, excluding the initial send;
    /// zero disables timed retries. PRS_SOMEIPSD_00809's optional INF is not selected.
    pub retry_max: u32,
}
impl Default for SubscriptionTiming {
    fn default() -> Self {
        Self {
            request_response_min_ms: 0,
            // PRS_SOMEIPSD_00502: without a configured response delay the
            // consumer subscribes immediately on receiving an Offer.
            request_response_max_ms: 0,
            retry_delay_ms: sd_retry_delay(),
            retry_max: sd_retry_count(),
        }
    }
}
impl OfferTiming {
    fn valid(&self) -> bool {
        // PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422: cyclic_offer_ms = 0 disables
        // periodic multicast Offers in Main Phase (passive Find responder only).
        valid_repetition(
            self.initial_delay_min_ms,
            self.initial_delay_max_ms,
            self.repetition_base_ms,
            self.repetitions,
        ) && self.cyclic_offer_ms <= 86_400_000
            && valid_delay(self.request_response_min_ms, self.request_response_max_ms)
    }
}
impl FindTiming {
    fn valid(&self) -> bool {
        valid_repetition(
            self.initial_delay_min_ms,
            self.initial_delay_max_ms,
            self.repetition_base_ms,
            self.repetitions,
        )
    }
}
impl SubscriptionTiming {
    fn valid(&self) -> bool {
        valid_delay(self.request_response_min_ms, self.request_response_max_ms)
            && (1..=86_400_000).contains(&self.retry_delay_ms)
    }
}
fn valid_delay(min: u64, max: u64) -> bool {
    min <= max && max <= 60_000
}
fn valid_repetition(min: u64, max: u64, base: u64, repetitions: u8) -> bool {
    valid_delay(min, max) && (1..=60_000).contains(&base) && repetitions <= 16
}
fn initial_max() -> u64 {
    100
}
fn response_max() -> u64 {
    50
}
fn sd_base() -> u64 {
    100
}
fn sd_repetitions() -> u8 {
    3
}
fn sd_cycle() -> u64 {
    1000
}
fn sd_retry_delay() -> u64 {
    500
}
fn sd_retry_count() -> u32 {
    3
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Udp,
    Tcp,
    Tls,
    Dtls,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Method {
    pub e2e: Option<Box<E2eConfig>>,
    pub id: u16,
    pub transport: Transport,
    #[serde(default)]
    pub fire_and_forget: bool,
    /// Optional member-level SOME/IP-TP inter-segment separation time in microseconds
    /// (`PRS_SOMEIP_00731`, UDP/DTLS only; overrides service and domain defaults).
    #[serde(default)]
    pub tp_separation_time_us: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub e2e: Option<Box<E2eConfig>>,
    pub id: u16,
    pub transport: Transport,
    pub groups: Vec<u16>,
    /// Optional member-level SOME/IP-TP inter-segment separation time in microseconds
    /// (`PRS_SOMEIP_00731`, UDP/DTLS only; overrides service and domain defaults).
    #[serde(default)]
    pub tp_separation_time_us: Option<u32>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub e2e: Option<Box<E2eConfig>>,
    pub name: Option<String>,
    pub getter: Option<u16>,
    pub setter: Option<u16>,
    pub notifier: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MulticastGroup {
    pub group: u16,
    pub endpoint: std::net::SocketAddr,
    #[serde(default = "multicast_threshold")]
    pub threshold: u32,
}
fn multicast_threshold() -> u32 {
    1
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticSubscriber {
    pub group: u16,
    pub endpoint: std::net::SocketAddr,
    pub sd_peer: Option<std::net::SocketAddr>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticSubscription {
    pub groups: Vec<u16>,
    pub local_endpoint: std::net::SocketAddr,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvidedServiceConfig<T = Option<OfferTimingOverride>> {
    #[serde(flatten, deserialize_with = "service_contract")]
    pub contract: ServiceContract,
    #[serde(default)]
    pub static_subscribers: Vec<StaticSubscriber>,
    #[serde(default)]
    pub offer_timing: T,
    #[serde(default)]
    pub multicast_groups: Vec<MulticastGroup>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceContract {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub major: u8,
    #[serde(default)]
    pub minor: u32,
    pub udp_port: Option<u16>,
    pub tcp_port: Option<u16>,
    #[serde(default)]
    pub methods: Vec<Method>,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub groups: Option<Vec<u16>>,
    #[serde(default = "ttl")]
    pub ttl_seconds: u32,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub qos: SocketQos,
    /// Optional service-level SOME/IP-TP inter-segment separation time in microseconds
    /// (`PRS_SOMEIP_00731`, UDP/DTLS services only; overrides domain default).
    #[serde(default)]
    pub tp_separation_time_us: Option<u32>,
}
/// Default lease for OfferService and SubscribeEventgroup, in seconds.
pub const DEFAULT_SERVICE_TTL_SECONDS: u32 = 3;
fn ttl() -> u32 {
    DEFAULT_SERVICE_TTL_SECONDS
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumedServiceConfig {
    #[serde(flatten, deserialize_with = "service_contract")]
    pub contract: ServiceContract,
    pub address: Option<IpAddr>,
    pub static_subscription: Option<StaticSubscription>,
}

// The role has consumed its own fields. Pass *all* remaining entries to
// the strict contract decoder, including typos and fields for the wrong role.
// Ordinary serde flatten only forwards the inner struct's recognized names.
fn service_contract<'de, D: serde::Deserializer<'de>>(de: D) -> Result<ServiceContract, D::Error> {
    struct ContractFields;
    impl<'de> serde::de::Visitor<'de> for ContractFields {
        type Value = ServiceContract;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("service contract fields")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            ServiceContract::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    de.deserialize_map(ContractFields)
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct E2eConfig {
    #[serde(flatten)]
    pub protection: someipx_wire::e2e::ProfileConfig,
    pub source_id: Option<u32>,
    pub state_machine: Option<someipx_wire::e2e::SmConfig>,
    #[serde(default)]
    pub on_error: E2eErrorPolicy,
}
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eErrorPolicy {
    #[default]
    Reply,
    Deliver,
}

impl E2eConfig {
    fn validate(&self, event: bool, consumer: bool) -> Result<(), &'static str> {
        if !self.protection.profile.method() && self.protection.offset < 64 {
            return Err("ordinary SOME/IP E2E offset must be at least 64 bits");
        }
        self.protection.validate()?;
        if let Some(sm) = &self.state_machine {
            sm.validate()?;
        }
        let method = self.protection.profile.method();
        if method && event {
            return Err("method E2E profile cannot protect a notification");
        }
        if self.source_id.is_some_and(|id| id > 0x0fff_ffff)
            || self.source_id.is_some() && !method
            || method && consumer && self.source_id.is_none()
        {
            return Err(
                "method E2E client requires a 28-bit source_id; ordinary profiles have no source_id",
            );
        }
        Ok(())
    }
}
impl ServiceContract {
    /// Effective SOME/IP-TP inter-segment separation time in microseconds for a
    /// member (`PRS_SOMEIP_00731`): member override > service override > domain default.
    pub fn effective_tp_separation_time_us(&self, member_id: u16, domain_default: u32) -> u32 {
        self.methods
            .iter()
            .find(|m| m.id == member_id)
            .and_then(|m| m.tp_separation_time_us)
            .or_else(|| {
                self.events
                    .iter()
                    .find(|e| e.id == member_id)
                    .and_then(|e| e.tp_separation_time_us)
            })
            .or(self.tp_separation_time_us)
            .unwrap_or(domain_default)
    }

    pub fn member_e2e(&self, id: u16) -> Option<&E2eConfig> {
        self.methods
            .iter()
            .find(|m| m.id == id)
            .and_then(|m| m.e2e.as_deref())
            .or_else(|| {
                self.events
                    .iter()
                    .find(|e| e.id == id)
                    .and_then(|e| e.e2e.as_deref())
            })
            .or_else(|| {
                self.fields
                    .iter()
                    .find(|f| [f.getter, f.setter, f.notifier].contains(&Some(id)))
                    .and_then(|f| f.e2e.as_deref())
            })
    }
    // Source IDs belong to individual sending applications, not the shared route.
    fn remove_application_source_ids(&mut self) {
        for e in self
            .methods
            .iter_mut()
            .filter_map(|m| m.e2e.as_mut())
            .chain(self.fields.iter_mut().filter_map(|f| f.e2e.as_mut()))
        {
            e.source_id = None;
        }
    }

    /// Minor is an offered version or a consumer minimum, not a routing key.
    pub fn key(&self) -> ServiceKey {
        ServiceKey {
            domain: self.domain.clone(),
            service_id: self.service_id,
            instance_id: self.instance_id,
            major: self.major,
        }
    }

    /// Resolve implicit eventgroups and order members for definition comparisons.
    pub fn normalize(&mut self) {
        self.methods.sort_by_key(|m| m.id);
        self.events.sort_by_key(|e| e.id);
        for event in &mut self.events {
            event.groups.sort_unstable();
        }
        self.fields.sort_by(|a, b| {
            (&a.name, a.getter, a.setter, a.notifier)
                .cmp(&(&b.name, b.getter, b.setter, b.notifier))
        });
        self.groups
            .get_or_insert_with(|| {
                self.events
                    .iter()
                    .flat_map(|e| e.groups.iter().copied())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect()
            })
            .sort_unstable();
    }
}
impl std::ops::Deref for ConsumedServiceConfig {
    type Target = ServiceContract;
    fn deref(&self) -> &ServiceContract {
        &self.contract
    }
}
impl std::ops::DerefMut for ConsumedServiceConfig {
    fn deref_mut(&mut self) -> &mut ServiceContract {
        &mut self.contract
    }
}
impl<T> std::ops::Deref for ProvidedServiceConfig<T> {
    type Target = ServiceContract;
    fn deref(&self) -> &ServiceContract {
        &self.contract
    }
}
impl<T> std::ops::DerefMut for ProvidedServiceConfig<T> {
    fn deref_mut(&mut self) -> &mut ServiceContract {
        &mut self.contract
    }
}
impl<T: Default> From<ServiceContract> for ProvidedServiceConfig<T> {
    fn from(contract: ServiceContract) -> Self {
        Self {
            contract,
            static_subscribers: Vec::new(),
            multicast_groups: Vec::new(),
            offer_timing: T::default(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityProfile {
    pub name: String,
    pub trust_file: String,
    pub crl_file: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    pub certificate_file: Option<String>,
    pub private_key_file: Option<String>,
    #[serde(default)]
    pub private_key_uri: Option<String>,
    #[serde(default)]
    pub openssl_providers: Vec<String>,
    #[serde(default)]
    pub openssl_property_query: Option<String>,
    #[serde(default)]
    pub require_client_auth: bool,
    #[serde(default)]
    pub allowed_client_names: Vec<String>,
    #[serde(default = "handshake")]
    pub handshake_timeout_ms: u64,
}
fn handshake() -> u64 {
    5000
}
/// Process logging configuration embedded in the unified deployment TOML
/// (`[logging]` for `someipxd`; `[sdk.logging]` for applications).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub filters: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep_files: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<String>,
}

impl LoggingConfig {
    pub fn validate(&self, source: &str) -> Result<(), ConfigError> {
        let err = |field: &str, reason: String| ConfigError {
            source_name: source.to_owned(),
            field: field.to_owned(),
            reason,
            other: String::new(),
        };
        let mut filter = someipx_observability::FilterConfig::default();
        if let Some(level) = &self.level {
            filter.level = someipx_observability::parse_level_filter(level)
                .map_err(|e| err("logging.level", e.to_string()))?;
        }
        for (target, level) in &self.filters {
            let parsed = someipx_observability::parse_level_filter(level)
                .map_err(|e| err("logging.filters", e.to_string()))?;
            filter.target_levels.insert(target.clone(), parsed);
        }
        filter
            .validate()
            .map_err(|e| err("logging.filters", e.to_string()))?;

        match &self.file {
            Some(path) if path.trim().is_empty() => {
                return Err(err("logging.file", "file path cannot be empty".into()));
            }
            None if self.max_bytes.is_some() || self.keep_files.is_some() => {
                return Err(err(
                    "logging",
                    "max_bytes and keep_files require logging.file".into(),
                ));
            }
            _ => {}
        }
        if let Some(max_bytes) = self.max_bytes
            && max_bytes < someipx_observability::MIN_MAX_FILE_BYTES
        {
            return Err(err(
                "logging.max_bytes",
                format!(
                    "expected at least {} bytes",
                    someipx_observability::MIN_MAX_FILE_BYTES
                ),
            ));
        }
        if let Some(keep_files) = self.keep_files
            && !(1..=someipx_observability::MAX_KEEP_FILES).contains(&keep_files)
        {
            return Err(err(
                "logging.keep_files",
                format!("expected 1..={}", someipx_observability::MAX_KEEP_FILES),
            ));
        }
        if let Some(rate_limit) = &self.rate_limit {
            someipx_observability::RateLimitConfig::parse_spec(rate_limit)
                .map_err(|e| err("logging.rate_limit", e.to_string()))?;
        }
        Ok(())
    }

    pub fn to_filter_config(&self) -> std::io::Result<someipx_observability::FilterConfig> {
        let mut filter = someipx_observability::FilterConfig::default();
        if let Some(level) = &self.level {
            filter.level = someipx_observability::parse_level_filter(level)?;
        }
        for (target, level) in &self.filters {
            filter.target_levels.insert(
                target.clone(),
                someipx_observability::parse_level_filter(level)?,
            );
        }
        filter.validate()?;
        Ok(filter)
    }

    pub fn to_rate_limit_config(&self) -> std::io::Result<someipx_observability::RateLimitConfig> {
        match &self.rate_limit {
            Some(spec) => someipx_observability::RateLimitConfig::parse_spec(spec),
            None => Ok(someipx_observability::RateLimitConfig::default()),
        }
    }
}

pub const DEFAULT_MAX_SESSIONS: usize = 128;
pub const MAX_CONFIGURABLE_SESSIONS: usize = 1024;
pub const DEFAULT_CENTRALIZED_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_CENTRALIZED_MEMORY_BYTES: usize = 64 * 1024;
pub const MAX_CENTRALIZED_MEMORY_BYTES: usize = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_SESSION_MEMORY_BYTES: usize = 8 * 1024 * 1024;
pub const MIN_SESSION_MEMORY_BYTES: usize = 4 * 1024;
pub const DEFAULT_MAX_SESSION_PENDING_CALLS: usize = 4096;
pub const MAX_CONFIGURABLE_SESSION_PENDING_CALLS: usize = 65_536;

/// Deployment-only `[runtime]` admission and anti-noisy-neighbor quotas for `someipxd`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuntimeLimitsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub centralized_memory_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_memory_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_session_pending_calls: Option<usize>,
}

/// Resolved daemon runtime resource ceilings applied at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRuntimeLimits {
    pub max_sessions: usize,
    pub centralized_memory_bytes: usize,
    pub max_session_memory_bytes: usize,
    pub max_session_pending_calls: usize,
}

impl Default for EffectiveRuntimeLimits {
    fn default() -> Self {
        Self {
            max_sessions: DEFAULT_MAX_SESSIONS,
            centralized_memory_bytes: DEFAULT_CENTRALIZED_MEMORY_BYTES,
            max_session_memory_bytes: DEFAULT_MAX_SESSION_MEMORY_BYTES,
            max_session_pending_calls: DEFAULT_MAX_SESSION_PENDING_CALLS,
        }
    }
}

impl EffectiveRuntimeLimits {
    pub fn validate(&self, source: &str) -> Result<(), ConfigError> {
        let err = |field: &str, reason: String| ConfigError {
            source_name: source.to_owned(),
            field: field.to_owned(),
            reason,
            other: String::new(),
        };
        if !(1..=MAX_CONFIGURABLE_SESSIONS).contains(&self.max_sessions) {
            return Err(err(
                "runtime.max_sessions",
                format!("expected 1..={MAX_CONFIGURABLE_SESSIONS} sessions"),
            ));
        }
        if !(MIN_CENTRALIZED_MEMORY_BYTES..=MAX_CENTRALIZED_MEMORY_BYTES)
            .contains(&self.centralized_memory_bytes)
        {
            return Err(err(
                "runtime.centralized_memory_bytes",
                format!(
                    "expected {MIN_CENTRALIZED_MEMORY_BYTES}..={MAX_CENTRALIZED_MEMORY_BYTES} bytes"
                ),
            ));
        }
        if self.max_session_memory_bytes < MIN_SESSION_MEMORY_BYTES
            || self.max_session_memory_bytes > self.centralized_memory_bytes
        {
            return Err(err(
                "runtime.max_session_memory_bytes",
                format!(
                    "expected {MIN_SESSION_MEMORY_BYTES}..={} bytes (must not exceed centralized_memory_bytes)",
                    self.centralized_memory_bytes
                ),
            ));
        }
        if !(1..=MAX_CONFIGURABLE_SESSION_PENDING_CALLS).contains(&self.max_session_pending_calls) {
            return Err(err(
                "runtime.max_session_pending_calls",
                format!(
                    "expected 1..={MAX_CONFIGURABLE_SESSION_PENDING_CALLS} pending calls per session"
                ),
            ));
        }
        Ok(())
    }
}

impl RuntimeLimitsConfig {
    pub fn resolve(&self, source: &str) -> Result<EffectiveRuntimeLimits, ConfigError> {
        let centralized_memory_bytes = self
            .centralized_memory_bytes
            .unwrap_or(DEFAULT_CENTRALIZED_MEMORY_BYTES);
        let max_session_memory_bytes = self
            .max_session_memory_bytes
            .unwrap_or_else(|| DEFAULT_MAX_SESSION_MEMORY_BYTES.min(centralized_memory_bytes));
        let limits = EffectiveRuntimeLimits {
            max_sessions: self.max_sessions.unwrap_or(DEFAULT_MAX_SESSIONS),
            centralized_memory_bytes,
            max_session_memory_bytes,
            max_session_pending_calls: self
                .max_session_pending_calls
                .unwrap_or(DEFAULT_MAX_SESSION_PENDING_CALLS),
        };
        limits.validate(source)?;
        Ok(limits)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigDocument {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logging: Option<LoggingConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeLimitsConfig>,
    #[serde(default)]
    pub domains: Vec<Domain>,
    #[serde(default)]
    pub services: Vec<ProvidedServiceConfig>,
    #[serde(default)]
    pub remote_services: Vec<ConsumedServiceConfig>,
    #[serde(default)]
    pub security_profiles: Vec<SecurityProfile>,
    #[serde(skip)]
    pub source: String,
}
#[derive(Debug, Clone, thiserror::Error)]
#[error("{source_name}:{field}: {reason}{other}")]
pub struct ConfigError {
    pub source_name: String,
    pub field: String,
    pub reason: String,
    pub other: String,
}
impl ConfigDocument {
    pub fn contracts(&self) -> impl Iterator<Item = &ServiceContract> {
        self.services
            .iter()
            .map(|s| &s.contract)
            .chain(self.remote_services.iter().map(|s| &s.contract))
    }
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Self, ConfigError> {
        let source = source.into();
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(ConfigError {
                source_name: source,
                field: "document".into(),
                reason: "configuration exceeds 1 MiB input budget".into(),
                other: String::new(),
            });
        }
        let mut doc: Self = toml::from_str(text).map_err(|e: toml::de::Error| ConfigError {
            source_name: source.clone(),
            field: e
                .span()
                .map(|s| format!("byte {}", s.start))
                .unwrap_or_default(),
            reason: safe_parse_reason(&e),
            other: String::new(),
        })?;
        doc.source = source;
        Ok(doc)
    }
    fn error(&self, field: impl Into<String>, reason: impl Into<String>) -> ConfigError {
        ConfigError {
            source_name: self.source.clone(),
            field: field.into(),
            reason: reason.into(),
            other: String::new(),
        }
    }
}
/// Compiled provider: the scheduler and offline diagnostics read the same resolved policy.
pub type EffectiveProvidedService = ProvidedServiceConfig<OfferTiming>;

#[derive(Debug, Clone, Default, Serialize)]
pub struct EffectiveConfig {
    pub revision: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logging: Option<LoggingConfig>,
    pub runtime: EffectiveRuntimeLimits,
    pub domains: BTreeMap<String, Domain>,
    pub services: BTreeMap<ServiceKey, EffectiveProvidedService>,
    pub remote_services: BTreeMap<ServiceKey, ConsumedServiceConfig>,
    pub security_profiles: BTreeMap<String, SecurityProfile>,
    pub sources: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub e2e_clients: BTreeMap<(ServiceKey, u16, u32), String>,
    #[serde(skip)]
    pub deployment_e2e_clients: BTreeMap<(ServiceKey, u16, u32), String>,
    // Current declared rows only. Surviving unrelated commits preserve the
    // generation; removing then recreating a row starts a new relationship.
    #[serde(skip)]
    pub static_subscriber_generations: BTreeMap<ServiceKey, BTreeMap<StaticSubscriber, u64>>,
}
impl EffectiveConfig {
    pub fn remote_contract(&self, key: &ServiceKey) -> Option<&ServiceContract> {
        self.remote_services
            .get(key)
            .map(|s| &s.contract)
            .or_else(|| self.services.get(key).map(|s| &s.contract))
    }
}
/// Stable domain affinity, shared by network actors and IPC application sessions.
pub fn domain_worker(name: &str, workers: usize) -> usize {
    assert!(workers > 0);
    let hash = name.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    });
    hash as usize % workers
}
/// Deployment documents describe routes but do not themselves send requests.
pub enum ConfigOwner {
    Application(String),
    Deployment,
}
impl<T: Into<String>> From<T> for ConfigOwner {
    fn from(name: T) -> Self {
        Self::Application(name.into())
    }
}
/// A configuration document paired with its charged byte size.
/// Parsed documents retain their raw UTF-8 source byte length so `ConfigStore`
/// can enforce the total byte budget without re-serializing to TOML.
#[derive(Debug, Clone)]
pub struct AttachedDocument {
    pub document: ConfigDocument,
    pub bytes: usize,
}
impl AttachedDocument {
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            document: ConfigDocument::parse(source, text)?,
            bytes: text.len(),
        })
    }
    pub fn from_document(document: ConfigDocument) -> Self {
        let bytes = estimate_document_bytes(&document);
        Self { document, bytes }
    }
}
impl From<ConfigDocument> for AttachedDocument {
    fn from(document: ConfigDocument) -> Self {
        Self::from_document(document)
    }
}
fn estimate_service_bytes(contract: &ServiceContract) -> usize {
    let mut total = 128 + contract.domain.len() + contract.security.as_ref().map_or(0, String::len);
    total = total.saturating_add(contract.methods.len().saturating_mul(64));
    for event in &contract.events {
        total = total.saturating_add(48 + event.groups.len().saturating_mul(8));
    }
    for field in &contract.fields {
        total = total.saturating_add(80 + field.name.as_ref().map_or(0, String::len));
    }
    if let Some(groups) = &contract.groups {
        total = total.saturating_add(groups.len().saturating_mul(8));
    }
    total
}
fn estimate_document_bytes(doc: &ConfigDocument) -> usize {
    let mut total = 32usize.saturating_add(doc.source.len());
    for domain in &doc.domains {
        total = total.saturating_add(128 + domain.name.len() + domain.interface.len());
        if let Some(sd) = &domain.discovery {
            total = total
                .saturating_add(128 + sd.allowed_subscriber_addresses.len().saturating_mul(40));
        }
    }
    for service in &doc.services {
        total = total.saturating_add(estimate_service_bytes(&service.contract));
        total = total.saturating_add(service.static_subscribers.len().saturating_mul(64));
        total = total.saturating_add(service.multicast_groups.len().saturating_mul(48));
    }
    for remote in &doc.remote_services {
        total = total.saturating_add(estimate_service_bytes(&remote.contract));
        if let Some(static_sub) = &remote.static_subscription {
            total = total.saturating_add(48 + static_sub.groups.len().saturating_mul(8));
        }
    }
    for profile in &doc.security_profiles {
        total = total.saturating_add(
            128 + profile.name.len()
                + profile.trust_file.len()
                + profile.crl_file.as_ref().map_or(0, String::len)
                + profile.server_name.as_ref().map_or(0, String::len)
                + profile.certificate_file.as_ref().map_or(0, String::len)
                + profile.private_key_file.as_ref().map_or(0, String::len)
                + profile.private_key_uri.as_ref().map_or(0, String::len)
                + profile
                    .openssl_property_query
                    .as_ref()
                    .map_or(0, String::len)
                + profile
                    .openssl_providers
                    .iter()
                    .map(|s| 16 + s.len())
                    .sum::<usize>()
                + profile
                    .allowed_client_names
                    .iter()
                    .map(|s| 16 + s.len())
                    .sum::<usize>(),
        );
    }
    total
}
/// Error returned by [`ConfigStore::attach_validated`].
#[derive(Debug)]
pub enum ConfigAttachError<E> {
    Config(ConfigError),
    Validation(E),
}
#[derive(Clone)]
struct OwnerConfiguration {
    deployment: bool,
    documents: Vec<ConfigDocument>,
    // Accepted references bind these definitions to the dependent owner, not
    // the lifetime of the application that originally declared them.
    dependencies: Vec<ConfigDocument>,
    charged_bytes: usize,
}
impl OwnerConfiguration {
    fn documents(&self) -> impl Iterator<Item = &ConfigDocument> {
        self.documents.iter().chain(&self.dependencies)
    }
    fn document_count(&self) -> usize {
        self.documents.len() + self.dependencies.len()
    }
    fn new(
        owner: &str,
        deployment: bool,
        attached: Vec<AttachedDocument>,
        effective: &EffectiveConfig,
    ) -> Self {
        let mut documents = Vec::with_capacity(attached.len());
        let mut charged_bytes = 0usize;
        for entry in attached {
            charged_bytes = charged_bytes.saturating_add(entry.bytes);
            documents.push(entry.document);
        }
        let declared_domains: BTreeSet<_> = documents
            .iter()
            .flat_map(|d| &d.domains)
            .map(|d| &d.name)
            .collect();
        let declared_profiles: BTreeSet<_> = documents
            .iter()
            .flat_map(|d| &d.security_profiles)
            .map(|p| &p.name)
            .collect();
        let services = || documents.iter().flat_map(ConfigDocument::contracts);
        let domains: BTreeSet<_> = services().map(|s| &s.domain).collect();
        let profiles: BTreeSet<_> = services().filter_map(|s| s.security.as_ref()).collect();
        let mut domains = domains
            .into_iter()
            .filter(|name| !declared_domains.contains(name))
            .filter_map(|name| effective.domains.get(name).cloned());
        let mut profiles = profiles
            .into_iter()
            .filter(|name| !declared_profiles.contains(name))
            .filter_map(|name| effective.security_profiles.get(name).cloned());
        let mut dependencies = Vec::new();
        loop {
            // Keep the same per-document row limits and count dependency
            // documents/bytes against the central store's existing limits.
            let domains: Vec<_> = domains.by_ref().take(64).collect();
            let security_profiles: Vec<_> = profiles.by_ref().take(128).collect();
            if domains.is_empty() && security_profiles.is_empty() {
                break;
            }
            let dependency = ConfigDocument {
                schema_version: 1,
                logging: None,
                runtime: None,
                domains,
                security_profiles,
                services: Vec::new(),
                remote_services: Vec::new(),
                source: format!("{owner} (shared definitions)"),
            };
            charged_bytes = charged_bytes.saturating_add(estimate_document_bytes(&dependency));
            dependencies.push(dependency);
        }
        drop(domains);
        drop(profiles);
        Self {
            deployment,
            documents,
            dependencies,
            charged_bytes,
        }
    }
}
#[derive(Clone, Default)]
pub struct ConfigStore {
    owners: BTreeMap<String, OwnerConfiguration>,
    effective: EffectiveConfig,
    total_documents: usize,
    total_bytes: usize,
    platform_config_locked: bool,
}
impl ConfigStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_platform_config_locked(&mut self, locked: bool) {
        self.platform_config_locked = locked;
    }
    pub fn platform_config_locked(&self) -> bool {
        self.platform_config_locked
    }
    pub fn effective(&self) -> &EffectiveConfig {
        &self.effective
    }
    /// Read-only view containing only the compiled effective configuration (no owner table).
    pub fn effective_view(&self) -> Self {
        Self {
            owners: BTreeMap::new(),
            effective: self.effective.clone(),
            total_documents: 0,
            total_bytes: 0,
            platform_config_locked: self.platform_config_locked,
        }
    }
    /// Read-only execution view. Ownership and validation remain in the central store.
    pub fn partition(&self, worker: usize, workers: usize) -> Self {
        assert!(workers > 0 && worker < workers);
        let mut result = Self {
            owners: BTreeMap::new(),
            effective: self.effective.clone(),
            total_documents: 0,
            total_bytes: 0,
            platform_config_locked: self.platform_config_locked,
        };
        result
            .effective
            .domains
            .retain(|name, _| domain_worker(name, workers) == worker);
        result
            .effective
            .services
            .retain(|key, _| result.effective.domains.contains_key(&key.domain));
        result
            .effective
            .remote_services
            .retain(|key, _| result.effective.domains.contains_key(&key.domain));
        result
            .effective
            .static_subscriber_generations
            .retain(|key, _| result.effective.services.contains_key(key));
        result
    }
    fn preserve_static_subscriber_generations(&self, next: &mut EffectiveConfig) {
        for (service, config) in &next.services {
            if config.static_subscribers.is_empty() {
                continue;
            }
            let rows = next
                .static_subscriber_generations
                .entry(service.clone())
                .or_default();
            for subscriber in &config.static_subscribers {
                let generation = self
                    .effective
                    .static_subscriber_generations
                    .get(service)
                    .and_then(|rows| rows.get(subscriber))
                    .copied()
                    .unwrap_or(next.revision);
                rows.insert(subscriber.clone(), generation);
            }
        }
    }
    pub fn attach<D: Into<AttachedDocument>>(
        &mut self,
        owner: impl Into<ConfigOwner>,
        documents: Vec<D>,
    ) -> Result<u64, ConfigError> {
        match self.attach_validated(owner, documents, |_| Ok::<(), std::convert::Infallible>(())) {
            Ok(revision) => Ok(revision),
            Err(ConfigAttachError::Config(error)) => Err(error),
            Err(ConfigAttachError::Validation(never)) => match never {},
        }
    }
    /// Transactionally attach documents and run a post-compile validation hook
    /// (such as endpoint preparation) without cloning the owner table.
    /// Empty document sets register the owner without recompiling or running `validate`.
    pub fn attach_validated<D: Into<AttachedDocument>, E>(
        &mut self,
        owner: impl Into<ConfigOwner>,
        documents: Vec<D>,
        validate: impl FnOnce(&EffectiveConfig) -> Result<(), E>,
    ) -> Result<u64, ConfigAttachError<E>> {
        let (owner, deployment) = match owner.into() {
            ConfigOwner::Application(name) => (name, false),
            ConfigOwner::Deployment => ("daemon".into(), true),
        };
        if self.owners.contains_key(&owner) {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "owner".into(),
                reason: "already attached".into(),
                other: String::new(),
            }));
        }
        if owner.len() > 4096 || documents.len() > MAX_OWNER_DOCUMENTS || self.owners.len() >= 1024
        {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "capacity".into(),
                reason: "configuration owner/document budget exhausted".into(),
                other: String::new(),
            }));
        }
        if documents.is_empty() {
            self.owners.insert(
                owner,
                OwnerConfiguration {
                    deployment,
                    documents: Vec::new(),
                    dependencies: Vec::new(),
                    charged_bytes: 0,
                },
            );
            return Ok(self.effective.revision);
        }
        let attached: Vec<AttachedDocument> = documents.into_iter().map(Into::into).collect();
        if self.platform_config_locked && !deployment {
            for entry in &attached {
                if !entry.document.domains.is_empty() {
                    return Err(ConfigAttachError::Config(entry.document.error(
                        "domains",
                        "platform configuration is locked; applications may only reference preloaded domains",
                    )));
                }
                if !entry.document.security_profiles.is_empty() {
                    return Err(ConfigAttachError::Config(entry.document.error(
                        "security_profiles",
                        "platform configuration is locked; applications may only reference preloaded security_profiles",
                    )));
                }
            }
        }
        let configuration = OwnerConfiguration::new(&owner, deployment, attached, &self.effective);
        let added_documents = configuration.document_count();
        let added_bytes = configuration.charged_bytes;
        let next_documents = self.total_documents.saturating_add(added_documents);
        let next_bytes = self.total_bytes.saturating_add(added_bytes);
        if next_documents > 256 || next_bytes > 16 * 1024 * 1024 {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "capacity".into(),
                reason: "configuration owner/document budget exhausted".into(),
                other: String::new(),
            }));
        }
        self.owners.insert(owner.clone(), configuration);
        let mut effective = match compile(&self.owners) {
            Ok(effective) => effective,
            Err(error) => {
                self.owners.remove(&owner);
                return Err(ConfigAttachError::Config(error));
            }
        };
        effective.revision = self
            .effective
            .revision
            .checked_add(1)
            .expect("configuration revision exhausted");
        self.preserve_static_subscriber_generations(&mut effective);
        if let Err(error) = validate(&effective) {
            self.owners.remove(&owner);
            return Err(ConfigAttachError::Validation(error));
        }
        self.total_documents = next_documents;
        self.total_bytes = next_bytes;
        self.effective = effective;
        Ok(self.effective.revision)
    }
    pub fn detach(&mut self, owner: &str) -> Result<bool, ConfigError> {
        let Some(removed) = self.owners.remove(owner) else {
            return Ok(false);
        };
        let removed_documents = removed.document_count();
        let removed_bytes = removed.charged_bytes;
        if removed_documents == 0 {
            return Ok(true);
        }
        let mut effective = match compile(&self.owners) {
            Ok(effective) => effective,
            Err(error) => {
                self.owners.insert(owner.into(), removed);
                return Err(error);
            }
        };
        effective.revision = self.effective.revision + 1;
        self.preserve_static_subscriber_generations(&mut effective);
        self.total_documents = self.total_documents.saturating_sub(removed_documents);
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        self.effective = effective;
        Ok(true)
    }
}
fn compile(owners: &BTreeMap<String, OwnerConfiguration>) -> Result<EffectiveConfig, ConfigError> {
    let mut out = EffectiveConfig::default();
    let mut docs: Vec<_> = owners
        .values()
        .flat_map(|owner| owner.documents().map(move |d| (d, owner.deployment)))
        .collect();
    docs.sort_by(|(a, _), (b, _)| a.source.cmp(&b.source));
    let mut logging_source: Option<&str> = None;
    let mut runtime_source: Option<&str> = None;
    let mut resolved_runtime: Option<EffectiveRuntimeLimits> = None;
    for &(d, deployment) in &docs {
        if d.schema_version != 1 {
            return Err(d.error("schema_version", "supported version is 1"));
        }
        if let Some(runtime_cfg) = &d.runtime {
            if !deployment {
                return Err(d.error(
                    "runtime",
                    "[runtime] is a daemon deployment-only configuration section and cannot be declared by attaching applications",
                ));
            }
            let effective = runtime_cfg.resolve(&d.source)?;
            match resolved_runtime {
                None => {
                    resolved_runtime = Some(effective);
                    runtime_source = Some(&d.source);
                }
                Some(existing) if existing != effective => {
                    return Err(ConfigError {
                        source_name: d.source.clone(),
                        field: "runtime".into(),
                        reason: "conflicting [runtime] configuration".into(),
                        other: format!(
                            " (conflicts with {})",
                            runtime_source.unwrap_or("another file")
                        ),
                    });
                }
                Some(_) => {}
            }
        }
        if let Some(logging) = &d.logging {
            logging.validate(&d.source)?;
            // Only daemon deployment files govern daemon-wide logging; applications
            // sharing a deployment TOML cannot alter daemon log targets or paths.
            if deployment {
                match &out.logging {
                    None => {
                        out.logging = Some(logging.clone());
                        logging_source = Some(&d.source);
                    }
                    Some(existing) if existing != logging => {
                        return Err(ConfigError {
                            source_name: d.source.clone(),
                            field: "logging".into(),
                            reason: "conflicting [logging] configuration".into(),
                            other: format!(
                                " (conflicts with {})",
                                logging_source.unwrap_or("another file")
                            ),
                        });
                    }
                    Some(_) => {}
                }
            }
        }
        if d.domains.len() > 64
            || d.services.len() > 1024
            || d.remote_services.len() > 1024
            || d.security_profiles.len() > 128
        {
            return Err(d.error("capacity", "document collection budget exceeded"));
        }
        for domain in &d.domains {
            if domain.client_id_prefix.bounds().is_none() {
                return Err(d.error(
                    "domains.client_id_prefix",
                    "bits must be 0..=15 and value must fit those bits; bits=0 requires value=0",
                ));
            }
            if !(1..=86_400_000).contains(&domain.tp_reassembly_timeout_ms) {
                return Err(d.error(
                    "domains.tp_reassembly_timeout_ms",
                    "expected 1..=86400000 milliseconds",
                ));
            }
            if domain.tp_separation_time_us > 1_000_000 {
                return Err(d.error(
                    "domains.tp_separation_time_us",
                    "expected 0..=1000000 microseconds",
                ));
            }
            if domain.multicast_ttl == Some(0) {
                return Err(d.error("domains.multicast_ttl", "expected 1..=255 hops"));
            }
            if let Err(reason) = domain.tcp_keepalive.validate() {
                return Err(d.error("domains.tcp_keepalive", reason));
            }
            let buffers = domain.socket_buffers;
            for (field, size) in [
                ("udp_receive_bytes", Some(buffers.udp_receive_bytes)),
                ("udp_send_bytes", Some(buffers.udp_send_bytes)),
                ("tcp_receive_bytes", buffers.tcp_receive_bytes),
                ("tcp_send_bytes", buffers.tcp_send_bytes),
            ] {
                if size.is_some_and(|size| !(1..=i32::MAX as u32).contains(&size)) {
                    return Err(d.error(
                        format!("domains.socket_buffers.{field}"),
                        "expected 1..=2147483647 bytes",
                    ));
                }
            }
            for (field, qos) in [
                ("discovery", &domain.qos.discovery),
                ("transport", &domain.qos.transport),
                ("udp", &domain.qos.udp),
                ("tcp", &domain.qos.tcp),
            ] {
                if let Err(reason) = qos.validate() {
                    return Err(d.error(format!("domains.qos.{field}"), reason));
                }
            }
            if let Some(sd) = &domain.discovery
                && sd.allowed_subscriber_addresses.iter().any(|ip| {
                    (!unicast_business_address(*ip) && !ip.is_multicast())
                        || ip.is_ipv4() != domain.address.is_ipv4()
                        || *ip == domain.address
                })
            {
                return Err(d.error("domains.discovery.allowed_subscriber_addresses",
                    "expected same-family unicast or multicast addresses, excluding the provider, unspecified and broadcast addresses"));
            }
            if let Some(sd) = &domain.discovery
                && (sd.bind_port() == 0
                    || sd.target.port() == 0
                    || !sd.target.ip().is_multicast()
                    || sd.target.is_ipv4() != domain.address.is_ipv4()
                    || !sd.offer.valid()
                    || sd.find.as_ref().is_some_and(|timing| !timing.valid())
                    || !sd.subscription.valid())
            {
                return Err(d.error(
                    "domains.discovery",
                    "SD target must be same-family multicast with nonzero ports; invalid endpoint or timing budget",
                ));
            }
            if domain.name.is_empty()
                || domain.name.len() > 128
                || domain.interface.len() > 64
                || domain.interface.is_empty()
                || !unicast_business_address(domain.address)
            {
                return Err(d.error("domains", "invalid interface or unicast source address"));
            }
            let mut domain = domain.clone();
            if let Some(sd) = &mut domain.discovery {
                sd.local_port = Some(sd.bind_port());
            }
            merge(
                &mut out.domains,
                domain.name.clone(),
                domain,
                d,
                "domain",
                &mut out.sources,
            )?;
        }
        for p in &d.security_profiles {
            if p.name.is_empty()
                || p.name.len() > 128
                || p.trust_file.len() > 4096
                || p.crl_file
                    .as_ref()
                    .is_some_and(|s| s.is_empty() || s.len() > 4096)
                || p.server_name.as_ref().is_some_and(|v| v.len() > 253)
                || p.certificate_file.as_ref().is_some_and(|v| v.len() > 4096)
                || p.private_key_file.as_ref().is_some_and(|v| v.len() > 4096)
                || p.trust_file.is_empty()
                || p.handshake_timeout_ms == 0
                || (p.private_key_file.is_some() && p.private_key_uri.is_some())
                || p.certificate_file.is_some()
                    != (p.private_key_file.is_some() || p.private_key_uri.is_some())
            {
                return Err(d.error("security_profiles", "invalid trust, identity or timeout"));
            }
            if let Some(uri) = &p.private_key_uri {
                let valid_scheme = uri.split_once(':').is_some_and(|(scheme, rest)| {
                    !scheme.is_empty()
                        && !rest.is_empty()
                        && scheme
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                });
                if uri.is_empty()
                    || uri.len() > 4096
                    || uri.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
                    || !valid_scheme
                {
                    return Err(d.error("security_profiles", "invalid private_key_uri"));
                }
            }
            if p.openssl_providers.len() > 16
                || p.openssl_providers.iter().any(|name| {
                    name.is_empty()
                        || name.len() > 128
                        || name.bytes().any(|b| b == 0 || b <= 0x20 || b == 0x7f)
                })
            {
                return Err(d.error("security_profiles", "invalid openssl_providers"));
            }
            if p.openssl_property_query.as_ref().is_some_and(|q| {
                q.is_empty() || q.len() > 256 || q.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            }) {
                return Err(d.error("security_profiles", "invalid openssl_property_query"));
            }
            if !p.require_client_auth && !p.allowed_client_names.is_empty() {
                return Err(d.error(
                    "security_profiles",
                    "allowed_client_names requires require_client_auth = true",
                ));
            }
            if p.require_client_auth && p.certificate_file.is_none() {
                return Err(d.error(
                    "security_profiles",
                    "require_client_auth requires certificate_file and private_key_file or private_key_uri",
                ));
            }
            if p.allowed_client_names.len() > 256
                || p.allowed_client_names.iter().any(|name| {
                    name.is_empty()
                        || name.len() > 253
                        || name.bytes().any(|b| b == 0 || b <= 0x20 || b == 0x7f)
                })
            {
                return Err(d.error("security_profiles", "invalid allowed_client_names"));
            }
            let mut normalized = p.clone();
            // Deduplicate providers while preserving load order.
            let mut seen_providers = BTreeSet::new();
            normalized
                .openssl_providers
                .retain(|name| seen_providers.insert(name.clone()));
            normalized.allowed_client_names.sort();
            normalized.allowed_client_names.dedup();
            merge(
                &mut out.security_profiles,
                normalized.name.clone(),
                normalized,
                d,
                "security",
                &mut out.sources,
            )?;
        }
    }
    if let Some(runtime_limits) = resolved_runtime {
        out.runtime = runtime_limits;
    }
    for &(d, _) in &docs {
        for s in &d.services {
            let mut s = s.clone();
            s.contract.normalize();
            validate_service(&s, &out, d, false, "services")?;
            let domain = &out.domains[&s.domain];
            validate_provider(&s, domain, d)?;
            s.contract.remove_application_source_ids();
            let timing = s
                .offer_timing
                .take()
                .unwrap_or_default()
                .resolve(
                    domain
                        .discovery
                        .as_ref()
                        .map(|sd| sd.offer.clone())
                        .unwrap_or_default(),
                )
                .map_err(|reason| {
                    d.error(format!("services.{:?}.offer_timing", s.key()), reason)
                })?;
            s.multicast_groups.sort_by_key(|g| g.group);
            s.static_subscribers.sort_by_key(|s| (s.group, s.endpoint));
            // PRS_SOMEIPSD_00356 / PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422:
            // when cyclic_offer_ms == 0 (no periodic Offers in Main Phase),
            // Offer TTL must be infinite (0xFFFFFF) so consumer leases do not
            // silently expire. Otherwise finite Offer TTL must cover at least
            // one cyclic Offer interval.
            if domain.discovery.is_some() {
                if timing.cyclic_offer_ms == 0 {
                    if s.ttl_seconds != someipx_wire::sd::MAX_TTL {
                        return Err(d.error(
                            format!("services.{:?}.ttl_seconds", s.key()),
                            "cyclic_offer_ms = 0 requires infinite Offer TTL (ttl_seconds = 16777215 / 0xFFFFFF)",
                        ));
                    }
                } else if s.ttl_seconds != someipx_wire::sd::MAX_TTL
                    && u64::from(s.ttl_seconds) * 1000 < timing.cyclic_offer_ms
                {
                    return Err(d.error(
                        format!("services.{:?}.ttl_seconds", s.key()),
                        "Offer TTL must be greater than or equal to its cyclic Offer interval",
                    ));
                }
            }
            merge(
                &mut out.services,
                s.key(),
                EffectiveProvidedService {
                    contract: s.contract,
                    offer_timing: timing,
                    multicast_groups: s.multicast_groups,
                    static_subscribers: s.static_subscribers,
                },
                d,
                "service",
                &mut out.sources,
            )?;
        }
    }
    for &(d, deployment) in &docs {
        for remote in &d.remote_services {
            let mut remote = remote.clone();
            remote.contract.normalize();
            let domain = out.domains.get(&remote.domain).ok_or_else(|| {
                d.error(
                    format!("remote_services.{:?}.domain", remote.key()),
                    "unknown domain",
                )
            })?;
            match remote.address {
                None if domain.discovery.is_none() => {
                    return Err(d.error(
                        "remote_services.address",
                        "a static address is required when discovery is disabled",
                    ));
                }
                Some(ip)
                    if !unicast_business_address(ip)
                        || ip.is_ipv4() != domain.address.is_ipv4() =>
                {
                    return Err(
                        d.error("remote_services.address", "invalid remote service address")
                    );
                }
                _ => {}
            }
            validate_service(
                &remote,
                &out,
                d,
                domain.discovery.is_some(),
                "remote_services",
            )?;
            validate_consumer(&remote, domain, d)?;
            let ids = if deployment {
                &mut out.deployment_e2e_clients
            } else {
                &mut out.e2e_clients
            };
            for id in remote.methods.iter().map(|m| m.id) {
                if let Some(source) = remote.member_e2e(id).and_then(|c| c.source_id)
                    && let Some(previous) = ids.insert((remote.key(), id, source), d.source.clone())
                {
                    let mut error = d.error(
                        "remote_services.methods.e2e.source_id",
                        "duplicate E2E client source ID",
                    );
                    error.other = format!("; conflicts with {previous:?}");
                    return Err(error);
                }
            }
            remote.contract.remove_application_source_ids();
            if let Some(sub) = &mut remote.static_subscription {
                sub.groups.sort_unstable();
            }
            merge(
                &mut out.remote_services,
                remote.key(),
                remote,
                d,
                "remote_service",
                &mut out.sources,
            )?;
        }
    }
    for (key, remote) in &out.remote_services {
        if let Some(provider) = out.services.get(key) {
            for id in remote
                .methods
                .iter()
                .map(|m| m.id)
                .chain(remote.events.iter().map(|e| e.id))
            {
                let a = provider.member_e2e(id).map(|cfg| &cfg.protection);
                let b = remote.member_e2e(id).map(|cfg| &cfg.protection);
                // Delta thresholds are local receiver policy, not part of the transmitted format.
                let same = match (a, b) {
                    (Some(a), Some(b)) => {
                        let mut a = a.clone();
                        a.max_delta_counter = b.max_delta_counter;
                        a == *b
                    }
                    (None, None) => true,
                    _ => false,
                };
                if !same {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("remote_service:{key:?}")].join(", "),
                        field: format!("member {id} e2e"),
                        reason: "inconsistent E2E wire configuration".into(),
                        other: format!(
                            "; conflicts with {:?}",
                            out.sources[&format!("service:{key:?}")]
                        ),
                    });
                }
            }
        }
    }
    let mut static_receivers = BTreeMap::new();
    for (key, remote) in &out.remote_services {
        if let Some(sub) = &remote.static_subscription
            && let Some(previous) = static_receivers.insert(sub.local_endpoint, key)
        {
            return Err(ConfigError {
                source_name: out.sources[&format!("remote_service:{key:?}")].join(", "),
                field: "static_subscription.local_endpoint".into(),
                reason: "static receiver endpoint shared by distinct services is not supported"
                    .into(),
                other: format!(
                    "; conflicts with {previous:?} in sources {:?}",
                    out.sources[&format!("remote_service:{previous:?}")]
                ),
            });
        }
    }
    // FO PRS_SOMEIP_00163 applies to this ECU, not one IP family or domain.
    // Distinct server instances of a service use distinct ports per protocol.
    let services: Vec<_> = out.services.values().collect();
    for (i, a) in services.iter().enumerate() {
        for b in &services[i + 1..] {
            if a.service_id == b.service_id
                && a.instance_id != b.instance_id
                && ((a.udp_port.is_some() && a.udp_port == b.udp_port)
                    || (a.tcp_port.is_some() && a.tcp_port == b.tcp_port))
            {
                return Err(ConfigError {
                    source_name: out.sources[&format!("service:{:?}", a.key())].join(", "),
                    field: format!("services.{:?}.ports", a.key()),
                    reason: "distinct provided instances share a port".into(),
                    other: format!(
                        "; conflicts with {:?} in sources {:?}",
                        b.key(),
                        out.sources[&format!("service:{:?}", b.key())]
                    ),
                });
            }
        }
    }
    // Distinct provided services in one domain sharing a UDP/DTLS or TCP/TLS
    // endpoint must agree on its effective socket QoS.
    for (i, a) in services.iter().enumerate() {
        let domain_a = &out.domains[&a.domain];
        for b in &services[i + 1..] {
            if a.domain != b.domain {
                continue;
            }
            if a.udp_port.is_some() && a.udp_port == b.udp_port {
                let qa = domain_a.qos.udp().merge_override(a.qos);
                let qb = domain_a.qos.udp().merge_override(b.qos);
                if qa != qb {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("service:{:?}", a.key())].join(", "),
                        field: format!("services.{:?}.qos", a.key()),
                        reason: "shared UDP/DTLS endpoint requires identical effective QoS".into(),
                        other: format!(
                            "; conflicts with {:?} in sources {:?}",
                            b.key(),
                            out.sources[&format!("service:{:?}", b.key())]
                        ),
                    });
                }
            }
            if a.tcp_port.is_some() && a.tcp_port == b.tcp_port {
                let qa = domain_a.qos.tcp().merge_override(a.qos);
                let qb = domain_a.qos.tcp().merge_override(b.qos);
                if qa != qb {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("service:{:?}", a.key())].join(", "),
                        field: format!("services.{:?}.qos", a.key()),
                        reason: "shared TCP/TLS endpoint requires identical effective QoS".into(),
                        other: format!(
                            "; conflicts with {:?} in sources {:?}",
                            b.key(),
                            out.sources[&format!("service:{:?}", b.key())]
                        ),
                    });
                }
            }
        }
    }
    Ok(out)
}
fn merge<K: Ord + Clone + std::fmt::Debug, V: PartialEq>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    d: &ConfigDocument,
    kind: &str,
    sources: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), ConfigError> {
    let source_key = format!("{kind}:{key:?}");
    if let Some(old) = map.get(&key) {
        if old != &value {
            let mut e = d.error(&source_key, "conflicting definition");
            e.other = format!("; previous sources {:?}", sources.get(&source_key));
            return Err(e);
        }
    } else {
        map.insert(key, value);
    }
    sources
        .entry(source_key)
        .or_default()
        .push(d.source.clone());
    Ok(())
}
fn validate_service(
    s: &ServiceContract,
    c: &EffectiveConfig,
    d: &ConfigDocument,
    discovered_ports: bool,
    collection: &str,
) -> Result<(), ConfigError> {
    if s.domain.len() > 128 || s.security.as_ref().is_some_and(|v| v.len() > 128) {
        return Err(d.error(
            format!("{collection}.domain"),
            "service reference string budget exceeded",
        ));
    }
    let err = |reason| d.error(format!("{collection}.{:?}", s.key()), reason);
    s.qos
        .validate()
        .map_err(|reason| d.error(format!("{collection}.{:?}.qos", s.key()), reason))?;
    if s.methods.len() > 4096
        || s.events.len() > 4096
        || s.fields.len() > 1024
        || s.groups.as_deref().unwrap_or_default().len() > 1024
    {
        return Err(err("service collection budget exceeded"));
    }
    c.domains
        .get(&s.domain)
        .ok_or_else(|| err("unknown domain"))?;
    if !valid_service_id(s.service_id)
        || s.instance_id == 0
        || s.instance_id == 65535
        || s.major == 255
        || s.ttl_seconds == 0
        || s.ttl_seconds > 0xffffff
        || s.udp_port == Some(0)
        || s.tcp_port == Some(0)
    {
        return Err(err("reserved identifier, invalid port or TTL"));
    }
    let security = s
        .security
        .as_ref()
        .map(|name| {
            c.security_profiles
                .get(name)
                .ok_or_else(|| err("unknown security profile"))
        })
        .transpose()?;
    // A single endpoint cannot ambiguously accept plaintext and secure records.
    let transports: Vec<_> = s
        .methods
        .iter()
        .map(|m| &m.transport)
        .chain(s.events.iter().map(|e| &e.transport))
        .collect();
    if (transports.contains(&&Transport::Udp) && transports.contains(&&Transport::Dtls))
        || (transports.contains(&&Transport::Tcp) && transports.contains(&&Transport::Tls))
    {
        return Err(err(
            "plaintext and secure members cannot share a transport endpoint",
        ));
    }
    let groups: BTreeSet<_> = s.groups.iter().flatten().copied().collect();
    if groups.len() != s.groups.as_deref().unwrap_or_default().len()
        || groups.contains(&0)
        || groups.contains(&65535)
    {
        return Err(err("invalid or duplicate eventgroup"));
    }
    if let Some(us) = s.tp_separation_time_us {
        if us > 1_000_000 {
            return Err(d.error(
                format!("{collection}.{:?}.tp_separation_time_us", s.key()),
                "expected 0..=1000000 microseconds",
            ));
        }
        let has_datagram_member = s
            .methods
            .iter()
            .any(|m| matches!(m.transport, Transport::Udp | Transport::Dtls))
            || s.events
                .iter()
                .any(|e| matches!(e.transport, Transport::Udp | Transport::Dtls));
        let has_any_member = !s.methods.is_empty() || !s.events.is_empty();
        if !has_datagram_member && (has_any_member || s.udp_port.is_none()) {
            return Err(d.error(
                format!("{collection}.{:?}.tp_separation_time_us", s.key()),
                "tp_separation_time_us is only valid for services with UDP/DTLS members (PRS_SOMEIP_00731)",
            ));
        }
    }
    let mut ids = BTreeSet::new();
    for m in &s.methods {
        if !valid_method_id(m.id) || !ids.insert(m.id) {
            return Err(err("invalid or duplicate method ID"));
        }
        if let Some(us) = m.tp_separation_time_us {
            if us > 1_000_000 {
                return Err(d.error(
                    format!(
                        "{collection}.{:?}.methods.{}.tp_separation_time_us",
                        s.key(),
                        m.id
                    ),
                    "expected 0..=1000000 microseconds",
                ));
            }
            if !matches!(m.transport, Transport::Udp | Transport::Dtls) {
                return Err(d.error(
                    format!(
                        "{collection}.{:?}.methods.{}.tp_separation_time_us",
                        s.key(),
                        m.id
                    ),
                    "tp_separation_time_us is only valid for UDP/DTLS members (PRS_SOMEIP_00731)",
                ));
            }
        }
        if let Some(e) = &m.e2e {
            e.validate(false, collection == "remote_services")
                .map_err(err)?;
        }
        validate_transport(&m.transport, s, security, discovered_ports).map_err(err)?;
    }
    for e in &s.events {
        if !valid_event_id(e.id)
            || !ids.insert(e.id)
            || e.groups.is_empty()
            || e.groups.len() > 1024
            || e.groups.iter().any(|g| !groups.contains(g))
            || e.groups.iter().copied().collect::<BTreeSet<_>>().len() != e.groups.len()
        {
            return Err(err("invalid event ID or eventgroup reference"));
        }
        if let Some(us) = e.tp_separation_time_us {
            if us > 1_000_000 {
                return Err(d.error(
                    format!(
                        "{collection}.{:?}.events.{}.tp_separation_time_us",
                        s.key(),
                        e.id
                    ),
                    "expected 0..=1000000 microseconds",
                ));
            }
            if !matches!(e.transport, Transport::Udp | Transport::Dtls) {
                return Err(d.error(
                    format!(
                        "{collection}.{:?}.events.{}.tp_separation_time_us",
                        s.key(),
                        e.id
                    ),
                    "tp_separation_time_us is only valid for UDP/DTLS members (PRS_SOMEIP_00731)",
                ));
            }
        }
        if let Some(c) = &e.e2e {
            c.validate(true, collection == "remote_services")
                .map_err(err)?;
        }
        validate_transport(&e.transport, s, security, discovered_ports).map_err(err)?;
    }
    let mut field_names = BTreeSet::new();
    let mut field_ids = BTreeSet::new();
    for f in &s.fields {
        if let Some(c) = &f.e2e {
            c.validate(f.notifier.is_some(), collection == "remote_services")
                .map_err(err)?;
            if s.methods
                .iter()
                .any(|m| [f.getter, f.setter].contains(&Some(m.id)) && m.e2e.is_some())
                || s.events
                    .iter()
                    .any(|e| Some(e.id) == f.notifier && e.e2e.is_some())
            {
                return Err(err(
                    "declare Field E2E either on the Field or on its members",
                ));
            }
        }
        if f.name
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.len() > 128 || !field_names.insert(name))
            || [f.getter, f.setter, f.notifier].iter().all(Option::is_none)
        {
            return Err(err("invalid Field definition"));
        }
        for id in [f.getter, f.setter].into_iter().flatten() {
            if !field_ids.insert(id) || !s.methods.iter().any(|m| m.id == id && !m.fire_and_forget)
            {
                return Err(err("Field accessor must reference a unique RR method"));
            }
        }
        if let Some(id) = f.notifier
            && (!field_ids.insert(id) || !s.events.iter().any(|e| e.id == id))
        {
            return Err(err("Field notifier must reference a unique event"));
        }
    }
    // PRS_SOMEIP_00365: a Field notifier is itself a declared event.
    let referenced: BTreeSet<_> = s
        .events
        .iter()
        .flat_map(|e| e.groups.iter().copied())
        .collect();
    if let Some(empty) = groups.difference(&referenced).next() {
        return Err(d.error(
            format!("{collection}.{:?}.groups", s.key()),
            format!("eventgroup {empty} must contain at least one event or Field notifier"),
        ));
    }
    Ok(())
}
fn validate_provider(
    s: &ProvidedServiceConfig,
    domain: &Domain,
    d: &ConfigDocument,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("services.{:?}", s.key()), reason);
    let groups = s.groups.as_deref().unwrap_or_default();
    if s.static_subscribers.len() > 4096 || s.multicast_groups.len() > 1024 {
        return Err(err("service collection budget exceeded"));
    }
    let mut static_targets = BTreeSet::new();
    let mut static_peers = BTreeSet::new();
    for subscriber in &s.static_subscribers {
        if !groups.contains(&subscriber.group)
            || !static_targets.insert((subscriber.group, subscriber.endpoint))
            || subscriber.sd_peer.is_some_and(|peer| {
                !static_peers.insert((subscriber.group, peer))
                    || peer.port() == 0
                    || peer.is_ipv4() != domain.address.is_ipv4()
                    || !unicast_business_address(peer.ip())
            })
            || subscriber.endpoint.port() == 0
            || subscriber.endpoint.is_ipv4() != domain.address.is_ipv4()
            || subscriber.endpoint.ip().is_unspecified()
            || s.events
                .iter()
                .filter(|e| e.groups.contains(&subscriber.group))
                .any(|e| e.transport != Transport::Udp)
        {
            return Err(err(
                "static subscribers require known UDP group, concrete same-family target, and unique same-family unicast SD peer with nonzero port",
            ));
        }
    }
    let mut multicast_ids = BTreeSet::new();
    for m in &s.multicast_groups {
        if !groups.contains(&m.group)
            || !s
                .events
                .iter()
                .any(|e| e.groups.contains(&m.group) && e.transport == Transport::Udp)
            || !multicast_ids.insert(m.group)
            || m.endpoint.is_ipv4() != domain.address.is_ipv4()
            || !m.endpoint.ip().is_multicast()
            || m.endpoint.port() == 0
            || s.events
                .iter()
                .filter(|e| e.groups.contains(&m.group))
                .any(|e| e.transport == Transport::Dtls)
        {
            return Err(err(
                "invalid multicast eventgroup: requires unique known group, multicast endpoint matching the domain address family, UDP members",
            ));
        }
    }
    Ok(())
}
fn validate_consumer(
    s: &ConsumedServiceConfig,
    domain: &Domain,
    d: &ConfigDocument,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("remote_services.{:?}", s.key()), reason);
    let groups = s.groups.as_deref().unwrap_or_default();
    if s.address.is_none() && s.static_subscription.is_some() {
        return Err(err("static subscription requires the provider address"));
    }
    if s.static_subscription.is_some() && s.udp_port.is_none() {
        return Err(err("static subscription requires the provider UDP port"));
    }
    if let Some(subscription) = &s.static_subscription
        && (subscription.groups.is_empty()
            || subscription
                .groups
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len()
                != subscription.groups.len()
            || (!subscription.local_endpoint.ip().is_multicast()
                && subscription.local_endpoint.ip() != domain.address)
            || subscription.local_endpoint.port() == 0
            || subscription.local_endpoint.is_ipv4() != domain.address.is_ipv4()
            || subscription.local_endpoint.ip().is_unspecified()
            || subscription.groups.iter().any(|g| !groups.contains(g))
            || s.events
                .iter()
                .filter(|e| e.groups.iter().any(|g| subscription.groups.contains(g)))
                .any(|e| e.transport != Transport::Udp))
    {
        return Err(err(
            "static subscription requires UDP groups and concrete local endpoint matching the domain address family",
        ));
    }
    Ok(())
}
fn validate_transport(
    t: &Transport,
    s: &ServiceContract,
    sec: Option<&SecurityProfile>,
    discovered_ports: bool,
) -> Result<(), &'static str> {
    let udp = matches!(t, Transport::Udp | Transport::Dtls);
    if !discovered_ports && ((udp && s.udp_port.is_none()) || (!udp && s.tcp_port.is_none())) {
        return Err("missing transport port");
    }
    if matches!(t, Transport::Tls | Transport::Dtls) && sec.is_none() {
        return Err("secure transport requires security profile");
    }
    Ok(())
}

#[cfg(test)]
#[path = "internal_tests/config_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/config_timing_review_tests.rs"]
mod timing_review_tests;

#[cfg(test)]
#[path = "internal_tests/config_discovery_role_tests.rs"]
mod discovery_role_tests;

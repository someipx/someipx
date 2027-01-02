//! Domain, service contract, member, E2E, and security profile configuration types.

use crate::{
    socket::{DomainQos, SocketBuffers, SocketQos, TcpKeepalive},
    timing::{Discovery, OfferTiming, OfferTimingOverride},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::IpAddr};

pub(crate) fn unicast_business_address(address: IpAddr) -> bool {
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
    pub(crate) fn validate(&self, event: bool, consumer: bool) -> Result<(), &'static str> {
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
    pub(crate) fn remove_application_source_ids(&mut self) {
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

/// Compiled provider: the scheduler and offline diagnostics read the same resolved policy.
pub type EffectiveProvidedService = ProvidedServiceConfig<OfferTiming>;

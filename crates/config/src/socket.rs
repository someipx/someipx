//! Socket buffer, QoS, keepalive, and tuning configuration types.

use crate::service::Transport;
use serde::{Deserialize, Serialize};

/// Internal UDP packet policy: SOME/IP header plus 1400 business bytes.
/// The DTLS backend further reduces the available plaintext budget.
pub const UDP_DATAGRAM_BUDGET: usize = 16 + 1400;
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

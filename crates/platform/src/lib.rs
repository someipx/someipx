//! Platform boundary: domain-scoped UDP/TCP sockets, multicast membership and
//! interface enumeration, route-change notifications, thread CPU time, and OpenSSL
//! TLS/DTLS backends.

#[cfg(unix)]
pub mod async_dtls;
pub mod async_security;
pub mod interface_events;
mod multicast;
pub mod security;
pub mod security_material;
mod socket;
pub mod udp_diagnostics;

pub use multicast::{
    bind_multicast_udp, bind_reusable_udp, join_multicast_group, set_multicast_interface,
};
#[cfg(unix)]
pub use socket::socket_dscp;
pub use socket::{
    InterfaceAddress, Platform, bind_async_tcp_client, bind_domain_tcp, bind_domain_udp,
    configure_async_tcp_stream, configure_multicast_ttl, configure_socket_qos,
    configure_tcp_keepalive, current, interface_index, interfaces, scope_socket_addr,
    shutdown_async_tcp_write, socket_multicast_ttl, socket_tcp_keepalive_enabled, thread_cpu_time,
};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use socket::{
    bind_linux_interface, bind_linux_interface_index, disable_linux_multicast_all, socket_priority,
};
#[cfg(target_os = "macos")]
pub use socket::{bind_macos_interface, bind_macos_interface_index, macos_bound_interface};

#[cfg(test)]
#[path = "internal_tests/socket_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "internal_tests/tls_tests.rs"]
mod tls_tests;

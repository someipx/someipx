//! Platform boundary: domain-scoped UDP/TCP sockets, multicast membership and
//! interface enumeration, route-change notifications, thread CPU time, and OpenSSL
//! TLS/DTLS backends.
pub mod interface_events;
pub mod udp_diagnostics;
use someipx_config::{SocketBufferSizes, SocketQos, SocketTuning, TcpKeepalive};
use std::{
    io,
    net::{IpAddr, SocketAddr, TcpListener, UdpSocket},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    Android,
    MacOs,
    Windows,
    Qnx,
    Other,
}
pub fn current() -> Platform {
    if cfg!(target_os = "linux") {
        Platform::Linux
    } else if cfg!(target_os = "android") {
        Platform::Android
    } else if cfg!(target_os = "macos") {
        Platform::MacOs
    } else if cfg!(target_os = "windows") {
        Platform::Windows
    } else if cfg!(target_os = "nto") {
        Platform::Qnx
    } else {
        Platform::Other
    }
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterfaceAddress {
    pub interface: String,
    pub address: IpAddr,
    pub up: bool,
    pub index: u32,
}
#[cfg(unix)]
pub fn interfaces() -> io::Result<Vec<InterfaceAddress>> {
    unsafe {
        let mut head = std::ptr::null_mut();
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error());
        }
        struct Guard(*mut libc::ifaddrs);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe { libc::freeifaddrs(self.0) }
            }
        }
        let _guard = Guard(head);
        let mut result = Vec::new();
        let mut p = head;
        while !p.is_null() {
            let item = &*p;
            if !item.ifa_addr.is_null() && !item.ifa_name.is_null() {
                let name = std::ffi::CStr::from_ptr(item.ifa_name)
                    .to_string_lossy()
                    .into_owned();
                let family = (*item.ifa_addr).sa_family as i32;
                let address = if family == libc::AF_INET {
                    let a = &*(item.ifa_addr as *const libc::sockaddr_in);
                    Some(IpAddr::V4(std::net::Ipv4Addr::from(
                        a.sin_addr.s_addr.to_ne_bytes(),
                    )))
                } else if family == libc::AF_INET6 {
                    let a = &*(item.ifa_addr as *const libc::sockaddr_in6);
                    Some(IpAddr::V6(std::net::Ipv6Addr::from(a.sin6_addr.s6_addr)))
                } else {
                    None
                };
                if let Some(address) = address {
                    result.push(InterfaceAddress {
                        interface: name,
                        address,
                        up: item.ifa_flags & libc::IFF_UP as u32 != 0
                            && item.ifa_flags & libc::IFF_RUNNING as u32 != 0,
                        index: libc::if_nametoindex(item.ifa_name),
                    });
                }
            }
            p = item.ifa_next;
        }
        result.sort();
        result.dedup();
        Ok(result)
    }
}
#[cfg(not(unix))]
pub fn interfaces() -> io::Result<Vec<InterfaceAddress>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "platform interface enumeration not implemented",
    ))
}
/// Restrict a macOS socket to the configured interface index, before bind/connect.
/// Source-address binding and IPv6 scope alone do not constrain scoped routing.
#[cfg(target_os = "macos")]
pub fn bind_macos_interface_index(
    socket: &impl std::os::fd::AsFd,
    local: SocketAddr,
    index: u32,
) -> io::Result<()> {
    let index = std::num::NonZeroU32::new(index).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "network interface unavailable",
        )
    })?;
    let socket = socket2::SockRef::from(socket);
    if local.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}
/// Restrict a macOS socket to the configured interface, before bind/connect.
/// Source-address binding and IPv6 scope alone do not constrain scoped routing.
#[cfg(target_os = "macos")]
pub fn bind_macos_interface(
    socket: &impl std::os::fd::AsFd,
    local: SocketAddr,
    interface: &str,
) -> io::Result<()> {
    bind_macos_interface_index(socket, local, interface_index(interface)?)
}
/// Bind a Linux socket to the configured network interface via `SO_BINDTODEVICE`.
/// This isolates both unicast traffic (preventing weak-host cross-NIC delivery)
/// and IPv4/IPv6 multicast delivery (including non-link-local IPv6 multicast
/// groups shared across VLANs, where `IPV6_MULTICAST_ALL=0` alone is not
/// sufficient). Loopback (`"lo"`) is skipped because loopback does not span
/// multiple NICs/VLANs and some virtualized Linux network stacks deliver
/// `127.0.0.1` via an OS alias loopback device whose ifindex differs from `lo`.
/// Unprivileged callers have been allowed to use `SO_BINDTODEVICE` since
/// Linux 5.7; on older unprivileged kernels `EPERM` is ignored so IP binding
/// and `IP_MULTICAST_ALL=0` remain active.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_linux_interface(socket: &impl std::os::fd::AsFd, interface: &str) -> io::Result<()> {
    if interface.is_empty() || interface == "lo" {
        return Ok(());
    }
    match socket2::SockRef::from(socket).bind_device(Some(interface.as_bytes())) {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => Ok(()),
        Err(error) => Err(error),
    }
}
/// Bind a Linux/Android socket by interface index (`ifindex`) via `SO_BINDTODEVICE`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind_linux_interface_index(socket: &impl std::os::fd::AsFd, index: u32) -> io::Result<()> {
    if index == 0 {
        return Ok(());
    }
    let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
    // SAFETY: `name` has length `IF_NAMESIZE` as required by POSIX `if_indextoname`.
    let ptr = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `if_indextoname` NUL-terminates `name` on success.
    let interface = unsafe { std::ffi::CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 interface name"))?;
    bind_linux_interface(socket, interface)
}
/// Restrict Linux/Android multicast delivery to memberships explicitly joined on this
/// socket, preventing cross-VLAN leaks when two domains share a group and port.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn disable_linux_multicast_all(
    socket: &impl std::os::fd::AsFd,
    local: SocketAddr,
) -> io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    if local.is_ipv4() {
        socket.set_multicast_all_v4(false)
    } else {
        match socket.set_multicast_all_v6(false) {
            Ok(()) => Ok(()),
            // Linux added IPV6_MULTICAST_ALL in 4.20; ignore ENOPROTOOPT on older kernels.
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
/// Read the kernel's actual macOS interface binding, including cloned sockets.
#[cfg(target_os = "macos")]
pub fn macos_bound_interface(
    socket: &impl std::os::fd::AsFd,
    local: SocketAddr,
) -> io::Result<Option<std::num::NonZeroU32>> {
    let socket = socket2::SockRef::from(socket);
    if local.is_ipv4() {
        socket.device_index_v4()
    } else {
        socket.device_index_v6()
    }
}
fn configure_socket_buffers(
    socket: &socket2::Socket,
    buffers: SocketBufferSizes,
) -> io::Result<()> {
    let invalid_size = |name, size, error: io::Error| {
        io::Error::new(error.kind(), format!("{name} ({size} bytes): {error}"))
    };
    if let Some(size) = buffers.receive {
        socket
            .set_recv_buffer_size(size as usize)
            .map_err(|error| invalid_size("SO_RCVBUF", size, error))?;
    }
    if let Some(size) = buffers.send {
        socket
            .set_send_buffer_size(size as usize)
            .map_err(|error| invalid_size("SO_SNDBUF", size, error))?;
    }
    Ok(())
}

/// Apply configured DSCP (`IP_TOS` / `IPV6_TCLASS`) and Linux `SO_PRIORITY`.
/// Returns `ErrorKind::Unsupported` on non-Linux hosts when `so_priority` is set
/// so unsupported QoS settings are never silently ignored.
pub fn configure_socket_qos(
    #[cfg(unix)] socket: &impl std::os::fd::AsFd,
    #[cfg(windows)] socket: &impl std::os::windows::io::AsSocket,
    local: SocketAddr,
    qos: SocketQos,
) -> io::Result<()> {
    qos.validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let fd = socket.as_fd().as_raw_fd();
        if let Some(dscp) = qos.dscp {
            let value: libc::c_int = i32::from(dscp) << 2;
            let (level, option, name) = if local.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_TOS, "IP_TOS")
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS, "IPV6_TCLASS")
            };
            // SAFETY: `value` is a valid `c_int` living through `setsockopt`.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    option,
                    std::ptr::addr_of!(value).cast(),
                    std::mem::size_of_val(&value) as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                return Err(io::Error::new(
                    err.kind(),
                    format!("{name} (dscp={dscp}): {err}"),
                ));
            }
        }
        if let Some(priority) = qos.so_priority {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let value = priority as libc::c_int;
                // SAFETY: `value` is a valid `c_int` living through `setsockopt`.
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_PRIORITY,
                        std::ptr::addr_of!(value).cast(),
                        std::mem::size_of_val(&value) as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    return Err(io::Error::new(
                        err.kind(),
                        format!("SO_PRIORITY ({priority}): {err}"),
                    ));
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                let _ = priority;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "SO_PRIORITY is only supported on Linux/Android",
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (socket, local);
        if qos.is_empty() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "socket QoS configuration is not implemented on this platform",
            ))
        }
    }
}

/// Read the kernel-effective DSCP value (`(tos_or_tclass >> 2) & 0x3f`).
#[cfg(unix)]
pub fn socket_dscp(socket: &impl std::os::fd::AsFd, local: SocketAddr) -> io::Result<u8> {
    use std::os::fd::AsRawFd;
    let fd = socket.as_fd().as_raw_fd();
    let (level, option) = if local.is_ipv4() {
        (libc::IPPROTO_IP, libc::IP_TOS)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    };
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: `value` and `len` are valid and writable for `getsockopt`.
    if unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            std::ptr::addr_of_mut!(value).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(((value >> 2) & 0x3f) as u8)
}

/// Read the kernel-effective Linux/Android `SO_PRIORITY` value.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn socket_priority(socket: &impl std::os::fd::AsFd) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: `value` and `len` are valid and writable for `getsockopt`.
    if unsafe {
        libc::getsockopt(
            socket.as_fd().as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PRIORITY,
            std::ptr::addr_of_mut!(value).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(value as u32)
}

/// Apply optional IPv4 `IP_MULTICAST_TTL` / IPv6 `IPV6_MULTICAST_HOPS` (1..=255)
/// for routed multi-hop Ethernet topologies.
pub fn configure_multicast_ttl(
    #[cfg(unix)] socket: &impl std::os::fd::AsFd,
    #[cfg(windows)] socket: &impl std::os::windows::io::AsSocket,
    local: SocketAddr,
    ttl: Option<u8>,
) -> io::Result<()> {
    let Some(ttl) = ttl else {
        return Ok(());
    };
    if ttl == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multicast_ttl must be in 1..=255",
        ));
    }
    let sock = socket2::SockRef::from(socket);
    if local.is_ipv4() {
        sock.set_multicast_ttl_v4(u32::from(ttl))
    } else {
        sock.set_multicast_hops_v6(u32::from(ttl))
    }
}

/// Read the kernel-effective IPv4 multicast TTL or IPv6 multicast hop limit.
pub fn socket_multicast_ttl(
    #[cfg(unix)] socket: &impl std::os::fd::AsFd,
    #[cfg(windows)] socket: &impl std::os::windows::io::AsSocket,
    local: SocketAddr,
) -> io::Result<u32> {
    let sock = socket2::SockRef::from(socket);
    if local.is_ipv4() {
        sock.multicast_ttl_v4()
    } else {
        sock.multicast_hops_v6()
    }
}

/// Apply TCP keepalive probes and optional Linux `TCP_USER_TIMEOUT`.
/// Returns `ErrorKind::Unsupported` on non-Linux hosts when `user_timeout_ms` is set.
pub fn configure_tcp_keepalive(
    #[cfg(unix)] socket: &impl std::os::fd::AsFd,
    #[cfg(windows)] socket: &impl std::os::windows::io::AsSocket,
    keepalive: TcpKeepalive,
) -> io::Result<()> {
    keepalive
        .validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let sock = socket2::SockRef::from(socket);
    if keepalive.enabled {
        sock.set_keepalive(true)?;
        let has_params = keepalive.idle_secs.is_some()
            || keepalive.interval_secs.is_some()
            || keepalive.probes.is_some();
        if has_params {
            let mut ka = socket2::TcpKeepalive::new();
            if let Some(idle) = keepalive.idle_secs {
                ka = ka.with_time(std::time::Duration::from_secs(u64::from(idle)));
            }
            #[cfg(not(target_os = "nto"))]
            if let Some(interval) = keepalive.interval_secs {
                ka = ka.with_interval(std::time::Duration::from_secs(u64::from(interval)));
            }
            #[cfg(not(target_os = "nto"))]
            if let Some(probes) = keepalive.probes {
                ka = ka.with_retries(probes);
            }
            sock.set_tcp_keepalive(&ka)?;
        }
    }
    if let Some(user_timeout_ms) = keepalive.user_timeout_ms {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let value = user_timeout_ms as libc::c_uint;
            // SAFETY: `value` is a valid `c_uint` living through `setsockopt`.
            let rc = unsafe {
                libc::setsockopt(
                    socket.as_fd().as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    std::ptr::addr_of!(value).cast(),
                    std::mem::size_of_val(&value) as libc::socklen_t,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                return Err(io::Error::new(
                    err.kind(),
                    format!("TCP_USER_TIMEOUT ({user_timeout_ms}ms): {err}"),
                ));
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = user_timeout_ms;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "TCP_USER_TIMEOUT is only supported on Linux/Android",
            ));
        }
    }
    Ok(())
}

/// Read whether `SO_KEEPALIVE` is enabled on a TCP socket.
pub fn socket_tcp_keepalive_enabled(
    #[cfg(unix)] socket: &impl std::os::fd::AsFd,
    #[cfg(windows)] socket: &impl std::os::windows::io::AsSocket,
) -> io::Result<bool> {
    socket2::SockRef::from(socket).keepalive()
}

fn configure_socket_tuning(
    socket: &socket2::Socket,
    local: SocketAddr,
    tuning: SocketTuning,
) -> io::Result<()> {
    configure_socket_buffers(socket, tuning.buffers)?;
    configure_socket_qos(socket, local, tuning.qos)
}

/// Create a domain's unicast UDP endpoint bound to the configured interface on
/// macOS (`IP_BOUND_IF`/`IPV6_BOUND_IF`) and Linux (`SO_BINDTODEVICE`,
/// falling back gracefully on pre-5.7 unprivileged kernels).
pub fn bind_domain_udp(
    address: SocketAddr,
    interface: &str,
    tuning: SocketTuning,
) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        if address.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    configure_socket_tuning(&socket, address, tuning)?;
    configure_multicast_ttl(&socket, address, tuning.multicast_ttl)?;
    #[cfg(target_os = "macos")]
    bind_macos_interface(&socket, address, interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    bind_linux_interface(&socket, interface)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let _ = interface;
    socket.bind(&address.into())?;
    Ok(socket.into())
}
/// Prepare a service listener with the same domain binding as its clients.
pub fn bind_domain_tcp(
    address: SocketAddr,
    interface: &str,
    tuning: SocketTuning,
) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        if address.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    // Apply before listen so TCP window negotiation can use the requested size.
    configure_socket_tuning(&socket, address, tuning)?;
    configure_tcp_keepalive(&socket, tuning.tcp_keepalive)?;
    #[cfg(target_os = "macos")]
    bind_macos_interface(&socket, address, interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    bind_linux_interface(&socket, interface)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let _ = interface;
    // Match std::net::TcpListener's Unix rebind behavior after connections
    // close, without permitting simultaneous listeners on the same endpoint.
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(128)?;
    Ok(socket.into())
}
pub fn bind_async_tcp_client(
    local: SocketAddr,
    interface: &str,
    tuning: SocketTuning,
) -> io::Result<tokio::net::TcpSocket> {
    let socket = if local.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    configure_socket_tuning(&socket2::SockRef::from(&socket), local, tuning)?;
    configure_tcp_keepalive(&socket, tuning.tcp_keepalive)?;
    #[cfg(target_os = "macos")]
    bind_macos_interface(&socket, local, interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    bind_linux_interface(&socket, interface)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let _ = interface;
    socket.bind(local)?;
    Ok(socket)
}
pub fn configure_async_tcp_stream(
    stream: &tokio::net::TcpStream,
    tuning: SocketTuning,
) -> io::Result<()> {
    // macOS can resize both queues during the TCP handshake, even if the
    // client and listener requested explicit sizes before connect/listen.
    #[cfg(target_os = "macos")]
    configure_socket_buffers(&socket2::SockRef::from(stream), tuning.buffers)?;
    #[cfg(not(target_os = "macos"))]
    let _ = tuning.buffers;
    if !tuning.qos.is_empty() {
        let local = stream.local_addr()?;
        configure_socket_qos(stream, local, tuning.qos)?;
    }
    configure_tcp_keepalive(stream, tuning.tcp_keepalive)?;
    // R24-11 FO §4.2.1.2 recommends disabling Nagle on both sides.
    stream.set_nodelay(true)
}
pub fn shutdown_async_tcp_write(stream: &tokio::net::TcpStream) -> io::Result<()> {
    socket2::SockRef::from(stream).shutdown(std::net::Shutdown::Write)
}
/// Add the configured domain interface to IPv6 addresses whose zone is local
/// to this host. SD Endpoint Options carry the address, not its interface zone.
/// An explicit peer zone is validated rather than silently replaced.
pub fn scope_socket_addr(mut address: SocketAddr, interface: &str) -> io::Result<SocketAddr> {
    if let SocketAddr::V6(v6) = &mut address
        && (v6.ip().is_unicast_link_local() || v6.ip().is_multicast() || v6.scope_id() != 0)
    {
        let index = interface_index(interface)?;
        if v6.scope_id() != 0 && v6.scope_id() != index {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 zone differs from network domain interface",
            ));
        }
        v6.set_scope_id(index);
    }
    Ok(address)
}
#[cfg(unix)]
pub fn interface_index(interface: &str) -> io::Result<u32> {
    let name = std::ffi::CString::new(interface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "network domain interface unavailable",
        ));
    }
    Ok(index)
}
#[cfg(not(unix))]
pub fn interface_index(_interface: &str) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "platform interface lookup not implemented",
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    use someipx_config::SocketBuffers;
    use std::time::Duration;

    pub(super) fn buffer_sizes(socket: &socket2::Socket) -> (usize, usize) {
        (
            socket.recv_buffer_size().unwrap(),
            socket.send_buffer_size().unwrap(),
        )
    }

    #[test]
    fn configured_udp_buffers_apply_to_unicast_and_multicast_sockets() {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let buffers = SocketBuffers {
            udp_receive_bytes: 48 * 1024,
            udp_send_bytes: 80 * 1024,
            ..Default::default()
        };
        let reference = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        reference
            .set_recv_buffer_size(buffers.udp_receive_bytes as usize)
            .unwrap();
        reference
            .set_send_buffer_size(buffers.udp_send_bytes as usize)
            .unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        for socket in [
            bind_domain_udp(
                local,
                interface,
                SocketTuning::new(buffers.udp(), SocketQos::default()),
            )
            .unwrap(),
            bind_reusable_udp(
                local,
                interface,
                SocketTuning::new(buffers.udp(), SocketQos::default()),
            )
            .unwrap(),
            bind_multicast_udp(
                "239.254.114.1:0".parse().unwrap(),
                interface,
                SocketTuning::new(buffers.udp(), SocketQos::default()),
            )
            .unwrap(),
        ] {
            assert_eq!(
                buffer_sizes(&socket2::SockRef::from(&socket)),
                buffer_sizes(&reference)
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tcp_clients_and_accepted_streams_use_configured_buffers() {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let local = "127.0.0.1:0".parse().unwrap();
        for buffers in [
            SocketBufferSizes {
                receive: Some(48 * 1024),
                send: None,
            },
            SocketBufferSizes {
                receive: Some(48 * 1024),
                send: Some(80 * 1024),
            },
        ] {
            let reference = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .unwrap();
            reference.set_recv_buffer_size(48 * 1024).unwrap();
            if let Some(bytes) = buffers.send {
                reference.set_send_buffer_size(bytes as usize).unwrap();
            }
            let tuning = SocketTuning::new(buffers, SocketQos::default());
            let listener = bind_domain_tcp(local, interface, tuning).unwrap();
            let client = bind_async_tcp_client(local, interface, tuning).unwrap();
            for socket in [
                socket2::SockRef::from(&listener),
                socket2::SockRef::from(&client),
            ] {
                assert_eq!(buffer_sizes(&socket), buffer_sizes(&reference));
            }
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let client = client
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            configure_async_tcp_stream(&client, tuning).unwrap();
            configure_async_tcp_stream(&accepted, tuning).unwrap();
            for socket in [
                socket2::SockRef::from(&client),
                socket2::SockRef::from(&accepted),
            ] {
                assert_eq!(
                    socket.recv_buffer_size().unwrap(),
                    reference.recv_buffer_size().unwrap()
                );
                if buffers.send.is_some() {
                    assert_eq!(
                        socket.send_buffer_size().unwrap(),
                        reference.send_buffer_size().unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn domain_udp_queues_retain_a_bounded_tp_burst_before_the_reader_runs() {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let buffers = SocketBuffers::default();
        for reusable in [false, true] {
            let address = "127.0.0.1:0".parse().unwrap();
            let receiver = if reusable {
                bind_reusable_udp(
                    address,
                    interface,
                    SocketTuning::new(buffers.udp(), SocketQos::default()),
                )
            } else {
                bind_domain_udp(
                    address,
                    interface,
                    SocketTuning::new(buffers.udp(), SocketQos::default()),
                )
            }
            .unwrap();
            let reference = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )
            .unwrap();
            reference
                .set_recv_buffer_size(buffers.udp_receive_bytes as usize)
                .unwrap();
            reference
                .set_send_buffer_size(buffers.udp_send_bytes as usize)
                .unwrap();
            let actual = socket2::SockRef::from(&receiver);
            assert_eq!(
                actual.recv_buffer_size().unwrap(),
                reference.recv_buffer_size().unwrap()
            );
            assert_eq!(
                actual.send_buffer_size().unwrap(),
                reference.send_buffer_size().unwrap()
            );
            receiver
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            let target = receiver.local_addr().unwrap();
            let mut payload = [0u8; 1392];
            for sequence in 0u32..160 {
                payload[..4].copy_from_slice(&sequence.to_be_bytes());
                sender.send_to(&payload, target).unwrap();
            }
            for sequence in 0u32..160 {
                assert_eq!(receiver.recv(&mut payload).unwrap(), payload.len());
                assert_eq!(&payload[..4], &sequence.to_be_bytes());
            }
        }
    }
    #[cfg(target_os = "macos")]
    pub(super) fn assert_bound(socket: &impl std::os::fd::AsFd, local: SocketAddr) {
        let socket = socket2::SockRef::from(socket);
        let actual = if local.is_ipv4() {
            socket.device_index_v4()
        } else {
            socket.device_index_v6()
        }
        .unwrap();
        assert_eq!(
            actual.map(std::num::NonZeroU32::get),
            Some(interface_index("lo0").unwrap())
        );
    }
    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "current_thread")]
    async fn macos_domain_sockets_bind_before_connect_and_accepted_sockets_inherit() {
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = local.parse().unwrap();
            let udp = bind_domain_udp(
                local,
                "lo0",
                SocketTuning::new(
                    someipx_config::SocketBuffers::default().udp(),
                    SocketQos::default(),
                ),
            )
            .unwrap();
            assert_bound(&udp, local);
            udp.connect(udp.local_addr().unwrap()).unwrap();
            assert_bound(&udp, local);
            let listener = bind_domain_tcp(
                local,
                "lo0",
                SocketTuning::new(
                    someipx_config::SocketBuffers::default().tcp(),
                    SocketQos::default(),
                ),
            )
            .unwrap();
            assert_bound(&listener, local);
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let socket = if local.is_ipv4() {
                tokio::net::TcpSocket::new_v4()
            } else {
                tokio::net::TcpSocket::new_v6()
            }
            .unwrap();
            bind_macos_interface(&socket, local, "lo0").unwrap();
            assert_bound(&socket, local);
            socket.bind(local).unwrap();
            let client = socket
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            assert_bound(&client, local);
            let (accepted, _) = listener.accept().await.unwrap();
            assert_bound(&accepted, local);
            let reusable = bind_reusable_udp(
                local,
                "lo0",
                SocketTuning::new(
                    someipx_config::SocketBuffers::default().udp(),
                    SocketQos::default(),
                ),
            )
            .unwrap();
            assert_bound(&reusable, local);
            let group = SocketAddr::new(
                if local.is_ipv4() {
                    "239.254.114.1".parse().unwrap()
                } else {
                    "ff01::114".parse().unwrap()
                },
                0,
            );
            let multicast = bind_multicast_udp(
                group,
                "lo0",
                SocketTuning::new(
                    someipx_config::SocketBuffers::default().udp(),
                    SocketQos::default(),
                ),
            )
            .unwrap();
            join_multicast_group(
                &multicast,
                group.ip(),
                scope_socket_addr(local, "lo0").unwrap(),
            )
            .unwrap();
            assert_bound(&multicast, local);
            set_multicast_interface(&multicast, local).unwrap();
            use std::os::fd::AsRawFd;
            let mut selected = 0u32;
            let mut length = std::mem::size_of_val(&selected) as libc::socklen_t;
            let (level, option) = if local.is_ipv4() {
                (libc::IPPROTO_IP, 66 /* IP_MULTICAST_IFINDEX */)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF)
            };
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        multicast.as_raw_fd(),
                        level,
                        option,
                        std::ptr::addr_of_mut!(selected).cast(),
                        &mut length,
                    )
                },
                0
            );
            assert_eq!(
                selected,
                interface_index("lo0").unwrap(),
                "multicast routing cannot override the domain binding"
            );
        }
        let socket =
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
        assert!(
            bind_macos_interface(
                &socket,
                "127.0.0.1:0".parse().unwrap(),
                "someipx-invalid-interface"
            )
            .is_err()
        );
    }
    #[cfg(unix)]
    #[test]
    fn scoped_endpoints_use_the_named_interface_and_reject_conflicting_zones() {
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let index = interface_index(name).unwrap();
        let address = scope_socket_addr("[fe80::1]:30500".parse().unwrap(), name).unwrap();
        assert!(matches!(address, SocketAddr::V6(v) if v.scope_id() == index));
        let explicit = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            30500,
            0,
            index,
        ));
        assert_eq!(scope_socket_addr(explicit, name).unwrap(), address);
        let conflict = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            30500,
            0,
            index + 1,
        ));
        assert_eq!(
            scope_socket_addr(conflict, name).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(scope_socket_addr(address, "someipx-no-such-interface").is_err());
        let global = "[2001:db8::1]:30500".parse().unwrap();
        assert_eq!(scope_socket_addr(global, name).unwrap(), global);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_link_local_enumeration_and_scoped_udp_roundtrip() {
        let local = scope_socket_addr("[fe80::1]:0".parse().unwrap(), "lo0").unwrap();
        assert!(interfaces().unwrap().iter().any(|i| i.interface == "lo0"
            && i.address == local.ip()
            && i.index == interface_index("lo0").unwrap()));
        let buffers = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default());
        let receiver = bind_domain_udp(local, "lo0", buffers).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = bind_domain_udp(local, "lo0", buffers).unwrap();
        sender
            .send_to(b"scoped", receiver.local_addr().unwrap())
            .unwrap();
        let mut bytes = [0u8; 32];
        let (n, peer) = receiver.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], b"scoped");
        assert_eq!(peer, sender.local_addr().unwrap());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_multicast_receive_socket_disables_multicast_all() {
        let buffers = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default());
        let v4 = bind_multicast_udp("239.254.114.1:0".parse().unwrap(), "lo", buffers).unwrap();
        assert!(
            !socket2::SockRef::from(&v4).multicast_all_v4().unwrap(),
            "Linux IPv4 multicast receiver must disable IP_MULTICAST_ALL"
        );
        // Loopback skips SO_BINDTODEVICE (some virtualized stacks route loopback
        // via an OS alias device); non-loopback interfaces bind via SO_BINDTODEVICE.
        assert_eq!(socket2::SockRef::from(&v4).device().unwrap(), None);
        if let Some(non_lo) = interfaces()
            .unwrap()
            .into_iter()
            .find(|entry| entry.interface != "lo" && entry.address.is_ipv4())
        {
            let bound = bind_domain_udp(
                SocketAddr::new(non_lo.address, 0),
                &non_lo.interface,
                buffers,
            )
            .unwrap();
            if let Ok(Some(dev)) = socket2::SockRef::from(&bound).device() {
                assert_eq!(dev, non_lo.interface.as_bytes());
            }
        }
        if let Ok(group_v6) = scope_socket_addr("[ff02::114]:0".parse().unwrap(), "lo")
            && let Ok(v6) = bind_multicast_udp(group_v6, "lo", buffers)
        {
            match socket2::SockRef::from(&v6).multicast_all_v6() {
                Ok(all) => assert!(
                    !all,
                    "Linux IPv6 multicast receiver must disable IPV6_MULTICAST_ALL"
                ),
                Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {}
                Err(error) => panic!("unexpected IPV6_MULTICAST_ALL getsockopt error: {error}"),
            }
        }
    }
    #[test]
    #[cfg(unix)]
    fn interface_snapshot_contains_loopback() {
        assert!(
            interfaces()
                .unwrap()
                .iter()
                .any(|i| i.address.is_loopback())
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn qos_dscp_applies_to_ipv4_ipv6_udp_tcp_and_reports_so_priority_support() {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let dscp = 46u8; // EF
        let qos = SocketQos {
            dscp: Some(dscp),
            so_priority: None,
        };
        let udp_tuning = SocketTuning::new(SocketBuffers::default().udp(), qos);
        let tcp_tuning = SocketTuning::new(SocketBuffers::default().tcp(), qos);
        for local_str in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = local_str.parse().unwrap();
            let udp = bind_domain_udp(local, interface, udp_tuning).unwrap();
            assert_eq!(socket_dscp(&udp, local).unwrap(), dscp, "{local}");
            let group: SocketAddr = if local.is_ipv4() {
                "239.254.114.2:0"
            } else {
                "[ff02::114]:0"
            }
            .parse()
            .unwrap();
            if let Ok(mcast) = bind_multicast_udp(group, interface, udp_tuning) {
                assert_eq!(socket_dscp(&mcast, group).unwrap(), dscp, "{group}");
            }
            let listener = bind_domain_tcp(local, interface, tcp_tuning).unwrap();
            assert_eq!(socket_dscp(&listener, local).unwrap(), dscp, "{local}");
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let client_sock = bind_async_tcp_client(local, interface, tcp_tuning).unwrap();
            assert_eq!(socket_dscp(&client_sock, local).unwrap(), dscp, "{local}");
            let client = client_sock
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            configure_async_tcp_stream(&client, tcp_tuning).unwrap();
            configure_async_tcp_stream(&accepted, tcp_tuning).unwrap();
            assert_eq!(socket_dscp(&client, local).unwrap(), dscp, "{local}");
            assert_eq!(socket_dscp(&accepted, local).unwrap(), dscp, "{local}");
        }
        let bad_qos = SocketQos {
            dscp: Some(64),
            so_priority: None,
        };
        let sock = bind_domain_udp(
            "127.0.0.1:0".parse().unwrap(),
            interface,
            SocketTuning::default(),
        )
        .unwrap();
        assert_eq!(
            configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), bad_qos)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let prio_qos = SocketQos {
            dscp: None,
            so_priority: Some(5),
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), prio_qos).unwrap();
            assert_eq!(socket_priority(&sock).unwrap(), 5);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            assert_eq!(
                configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), prio_qos)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Unsupported
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn tcp_keepalive_and_multicast_ttl_apply_and_report_user_timeout_support() {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let keepalive = TcpKeepalive {
            enabled: true,
            idle_secs: Some(15),
            interval_secs: Some(5),
            probes: Some(3),
            user_timeout_ms: None,
        };
        let udp_tuning = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default())
            .with_multicast_ttl(Some(12));
        let tcp_tuning = SocketTuning::new(SocketBuffers::default().tcp(), SocketQos::default())
            .with_tcp_keepalive(keepalive);
        for local_str in ["127.0.0.1:0", "[::1]:0"] {
            let local: SocketAddr = local_str.parse().unwrap();
            let udp = bind_domain_udp(local, interface, udp_tuning).unwrap();
            assert_eq!(socket_multicast_ttl(&udp, local).unwrap(), 12, "{local}");
            let listener = bind_domain_tcp(local, interface, tcp_tuning).unwrap();
            assert!(socket_tcp_keepalive_enabled(&listener).unwrap(), "{local}");
            listener.set_nonblocking(true).unwrap();
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let client_sock = bind_async_tcp_client(local, interface, tcp_tuning).unwrap();
            let client = client_sock
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            configure_async_tcp_stream(&client, tcp_tuning).unwrap();
            configure_async_tcp_stream(&accepted, tcp_tuning).unwrap();
            assert!(socket_tcp_keepalive_enabled(&client).unwrap(), "{local}");
            assert!(socket_tcp_keepalive_enabled(&accepted).unwrap(), "{local}");
        }
        let with_timeout = TcpKeepalive {
            user_timeout_ms: Some(5_000),
            ..Default::default()
        };
        let res = bind_domain_tcp(
            "127.0.0.1:0".parse().unwrap(),
            interface,
            SocketTuning::default().with_tcp_keepalive(with_timeout),
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::fd::AsRawFd;
            let listener = res.expect("Linux TCP_USER_TIMEOUT bind must succeed");
            let mut value: libc::c_uint = 0;
            let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    listener.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    std::ptr::addr_of_mut!(value).cast(),
                    &mut len,
                )
            };
            assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) failed");
            assert_eq!(value, 5_000, "kernel TCP_USER_TIMEOUT mismatch");
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Unsupported);
    }
}

/// TLS server acceptor construction (TLS 1.2+ with Mozilla Intermediate ciphers).
/// Async TLS/DTLS connections use `async_security` and `async_dtls`.
pub mod security_material;
pub mod security {
    use openssl::ssl::{SslAcceptor, SslMethod, SslMode, SslVersion};
    use std::io;
    fn error(e: impl std::fmt::Display) -> io::Error {
        io::Error::other(e.to_string())
    }
    pub fn tls_acceptor(
        identity: &super::security_material::IdentityMaterial,
        client_auth: Option<super::security_material::ServerAuthPolicy<'_>>,
    ) -> io::Result<SslAcceptor> {
        let mut acceptor =
            SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).map_err(error)?;
        acceptor
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(error)?;
        acceptor.set_mode(
            SslMode::AUTO_RETRY
                | SslMode::ACCEPT_MOVING_WRITE_BUFFER
                | SslMode::ENABLE_PARTIAL_WRITE,
        );
        super::security_material::install_identity(&mut acceptor, identity)?;
        if let Some(policy) = client_auth {
            super::security_material::install_server_client_auth(&mut acceptor, &policy)?;
        }
        Ok(acceptor.build())
    }
}
#[cfg(test)]
mod tls_tests {
    use super::security::*;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{
            X509, X509NameBuilder,
            extension::{BasicConstraints, SubjectAlternativeName},
        },
    };
    use someipx_config::{SocketQos, SocketTuning};
    use std::time::Duration;
    #[cfg(target_os = "macos")]
    fn verify_macos_async_bound_security(cert: &X509, key: &PKey<openssl::pkey::Private>) {
        use std::os::fd::{AsRawFd, BorrowedFd};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let identity = super::security_material::IdentityMaterial::from_pem(
            &cert.to_pem().unwrap(),
            &key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let trust =
            super::security_material::TrustMaterial::from_pem(&cert.to_pem().unwrap(), None)
                .unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let buffers = someipx_config::SocketBuffers {
                    udp_receive_bytes: 192 * 1024,
                    udp_send_bytes: 96 * 1024,
                    tcp_receive_bytes: Some(48 * 1024),
                    tcp_send_bytes: Some(80 * 1024),
                };
                use super::tests::buffer_sizes;
                for text in ["127.0.0.1:0", "[::1]:0"] {
                    let local = text.parse().unwrap();
                    let listener = super::bind_domain_tcp(
                        local,
                        "lo0",
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                    )
                    .unwrap();
                    let (_, tcp_send) = buffer_sizes(&socket2::SockRef::from(&listener));
                    super::tests::assert_bound(&listener, local);
                    listener.set_nonblocking(true).unwrap();
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let target = listener.local_addr().unwrap();
                    let acceptor = super::security::tls_acceptor(&identity, None).unwrap();
                    let context = super::async_security::client_context(&trust, None).unwrap();
                    let server = async {
                        let (stream, _) = listener.accept().await.unwrap();
                        super::tests::assert_bound(&stream, local);
                        let mut tls = super::async_security::tls_accept(
                            &acceptor,
                            stream,
                            SocketTuning::new(buffers.tcp(), SocketQos::default()),
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        super::tests::assert_bound(tls.get_ref(), local);
                        // TLS handshake traffic can trigger kernel receive
                        // autotuning. The plain TCP test reads it before I/O.
                        assert_eq!(
                            socket2::SockRef::from(tls.get_ref())
                                .send_buffer_size()
                                .unwrap(),
                            tcp_send
                        );
                        let mut byte = [0];
                        tls.read_exact(&mut byte).await.unwrap();
                        tls.write_all(&byte).await.unwrap();
                    };
                    let client = async {
                        let mut tls = super::async_security::tls_connect_bound_with_context(
                            local,
                            "lo0",
                            SocketTuning::new(buffers.tcp(), SocketQos::default()),
                            target,
                            "localhost",
                            &context,
                            Duration::from_secs(2),
                        )
                        .await
                        .unwrap();
                        super::tests::assert_bound(tls.get_ref(), local);
                        assert_eq!(
                            socket2::SockRef::from(tls.get_ref())
                                .send_buffer_size()
                                .unwrap(),
                            tcp_send
                        );
                        tls.write_all(&[7]).await.unwrap();
                        let mut byte = [0];
                        tls.read_exact(&mut byte).await.unwrap();
                        assert_eq!(byte, [7]);
                    };
                    tokio::join!(server, client);
                    let socket = super::bind_reusable_udp(
                        local,
                        "lo0",
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let udp_buffers = buffer_sizes(&socket2::SockRef::from(&socket));
                    super::tests::assert_bound(&socket, local);
                    socket.set_nonblocking(true).unwrap();
                    let target = socket.local_addr().unwrap();
                    let listener = tokio::net::UdpSocket::from_std(socket).unwrap();
                    let server_context =
                        super::async_dtls::server_context(&identity, None).unwrap();
                    let client_context = super::async_dtls::client_context(&trust, None).unwrap();
                    let server = async {
                        let mut peek = [0; 2048];
                        let (_, peer) = listener.peek_from(&mut peek).await.unwrap();
                        let socket = listener.into_std().unwrap();
                        let fd = socket.as_raw_fd();
                        let dtls = super::async_dtls::Session::accept_with_context(
                            socket,
                            peer,
                            &server_context,
                            Duration::from_secs(2),
                            1416,
                        )
                        .await
                        .unwrap();
                        // Session owns this descriptor until after the assertion.
                        let socket = unsafe { BorrowedFd::borrow_raw(fd) };
                        super::tests::assert_bound(&socket, local);
                        assert_eq!(buffer_sizes(&socket2::SockRef::from(&socket)), udp_buffers);
                        let bytes = dtls.receive(Duration::from_secs(2)).await.unwrap();
                        dtls.send(&bytes, Duration::from_secs(2)).await.unwrap();
                    };
                    let client = async {
                        let socket = super::bind_domain_udp(
                            local,
                            "lo0",
                            SocketTuning::new(buffers.udp(), SocketQos::default()),
                        )
                        .unwrap();
                        let fd = socket.as_raw_fd();
                        let dtls = super::async_dtls::Session::connect_with_context(
                            socket,
                            target,
                            "localhost",
                            &client_context,
                            Duration::from_secs(2),
                            1416,
                        )
                        .await
                        .unwrap();
                        let socket = unsafe { BorrowedFd::borrow_raw(fd) };
                        super::tests::assert_bound(&socket, local);
                        assert_eq!(buffer_sizes(&socket2::SockRef::from(&socket)), udp_buffers);
                        dtls.send(&[9], Duration::from_secs(2)).await.unwrap();
                        assert_eq!(dtls.receive(Duration::from_secs(2)).await.unwrap(), [9]);
                    };
                    tokio::join!(server, client);
                }
            });
    }
    #[test]
    fn verified_tls_and_dtls_roundtrip_and_hostname_rejection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
        cert.set_serial_number(&serial).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        #[cfg(target_os = "macos")]
        verify_macos_async_bound_security(&cert, &key);
        let identity = super::security_material::IdentityMaterial::from_pem(
            &cert.to_pem().unwrap(),
            &key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let trust =
            super::security_material::TrustMaterial::from_pem(&cert.to_pem().unwrap(), None)
                .unwrap();
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let buffers = someipx_config::SocketBuffers::default();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let acceptor = tls_acceptor(&identity, None).unwrap();
                let client_ctx = super::async_security::client_context(&trust, None).unwrap();
                let listener = super::bind_domain_tcp(
                    local,
                    interface,
                    SocketTuning::new(buffers.tcp(), SocketQos::default()),
                )
                .unwrap();
                listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let addr = listener.local_addr().unwrap();
                let server = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    let mut tls = super::async_security::tls_accept(
                        &acceptor,
                        stream,
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    let mut bytes = [0; 4];
                    tls.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(&bytes, b"test");
                    tls.write_all(b"okay").await.unwrap();
                };
                let client = async {
                    let mut tls = super::async_security::tls_connect_bound_with_context(
                        local,
                        interface,
                        SocketTuning::new(buffers.tcp(), SocketQos::default()),
                        addr,
                        "localhost",
                        &client_ctx,
                        Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    tls.write_all(b"test").await.unwrap();
                    let mut response = [0; 4];
                    tls.read_exact(&mut response).await.unwrap();
                    assert_eq!(&response, b"okay");
                };
                tokio::join!(server, client);

                let bad_server = async {
                    let (stream, _) = listener.accept().await.unwrap();
                    assert!(
                        super::async_security::tls_accept(
                            &acceptor,
                            stream,
                            SocketTuning::new(buffers.tcp(), SocketQos::default()),
                            Duration::from_secs(2),
                        )
                        .await
                        .is_err()
                    );
                };
                let bad_client = async {
                    assert!(
                        super::async_security::tls_connect_bound_with_context(
                            local,
                            interface,
                            SocketTuning::new(buffers.tcp(), SocketQos::default()),
                            addr,
                            "wrong-host.invalid",
                            &client_ctx,
                            Duration::from_secs(2),
                        )
                        .await
                        .is_err()
                    );
                };
                tokio::join!(bad_server, bad_client);

                #[cfg(unix)]
                {
                    let raw = super::bind_reusable_udp(
                        local,
                        interface,
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    raw.set_nonblocking(true).unwrap();
                    let target = raw.local_addr().unwrap();
                    let listener = tokio::net::UdpSocket::from_std(raw).unwrap();
                    let server_ctx = super::async_dtls::server_context(&identity, None).unwrap();
                    let client_ctx = super::async_dtls::client_context(&trust, None).unwrap();
                    let dtls_server = async {
                        let mut first = [0; 2048];
                        let (_, peer) = listener.peek_from(&mut first).await.unwrap();
                        let association = super::async_dtls::Session::accept_with_context(
                            listener.into_std().unwrap(),
                            peer,
                            &server_ctx,
                            Duration::from_secs(3),
                            1400,
                        )
                        .await
                        .unwrap();
                        assert_eq!(
                            association.receive(Duration::from_secs(2)).await.unwrap(),
                            b"datagram"
                        );
                        association
                            .send(b"secure", Duration::from_secs(2))
                            .await
                            .unwrap();
                    };
                    let dtls_client = async {
                        let udp = super::bind_domain_udp(
                            local,
                            interface,
                            SocketTuning::new(buffers.udp(), SocketQos::default()),
                        )
                        .unwrap();
                        let association = super::async_dtls::Session::connect_with_context(
                            udp,
                            target,
                            "localhost",
                            &client_ctx,
                            Duration::from_secs(3),
                            1400,
                        )
                        .await
                        .unwrap();
                        assert!(association.plaintext_budget() > 1000);
                        association
                            .send(b"datagram", Duration::from_secs(2))
                            .await
                            .unwrap();
                        assert_eq!(
                            association.receive(Duration::from_secs(2)).await.unwrap(),
                            b"secure"
                        );
                    };
                    tokio::join!(dtls_server, dtls_client);

                    // Verify stateless DTLSv1_listen cookie verification ignores
                    // unverified/garbage datagrams without yielding peers, then
                    // accepts a legitimate client via Session::accept_verified.
                    let listen_raw = super::bind_reusable_udp(
                        local,
                        interface,
                        SocketTuning::new(buffers.udp(), SocketQos::default()),
                    )
                    .unwrap();
                    let listen_addr = listen_raw.local_addr().unwrap();
                    let mut dtls_listener =
                        super::async_dtls::Listener::new(listen_raw, server_ctx.clone()).unwrap();
                    let spoof_task = async {
                        for _ in 0..48 {
                            let s = std::net::UdpSocket::bind(local).unwrap();
                            // Send malformed record and truncated ClientHello without completing cookie.
                            let _ = s.send_to(
                                &[
                                    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00,
                                ],
                                listen_addr,
                            );
                        }
                        let client_udp = super::bind_domain_udp(
                            local,
                            interface,
                            SocketTuning::new(buffers.udp(), SocketQos::default()),
                        )
                        .unwrap();
                        let client = super::async_dtls::Session::connect_with_context(
                            client_udp,
                            listen_addr,
                            "localhost",
                            &client_ctx,
                            Duration::from_secs(3),
                            1400,
                        )
                        .await
                        .unwrap();
                        client
                            .send(b"cookie-ok", Duration::from_secs(2))
                            .await
                            .unwrap();
                        assert_eq!(
                            client.receive(Duration::from_secs(2)).await.unwrap(),
                            b"verified"
                        );
                    };
                    let listen_task = async {
                        let (verified, raw_peer) = tokio::time::timeout(
                            Duration::from_secs(3),
                            dtls_listener.listen_verified(),
                        )
                        .await
                        .expect("verified DTLS client timed out")
                        .unwrap();
                        let peer = super::scope_socket_addr(raw_peer, interface).unwrap();
                        let peer_sock = super::bind_reusable_udp(
                            listen_addr,
                            interface,
                            SocketTuning::new(buffers.udp(), SocketQos::default()),
                        )
                        .unwrap();
                        let server = super::async_dtls::Session::accept_verified(
                            verified,
                            peer_sock,
                            peer,
                            Duration::from_secs(3),
                            1400,
                        )
                        .await
                        .unwrap();
                        assert_eq!(
                            server.receive(Duration::from_secs(2)).await.unwrap(),
                            b"cookie-ok"
                        );
                        server
                            .send(b"verified", Duration::from_secs(2))
                            .await
                            .unwrap();
                    };
                    tokio::join!(listen_task, spoof_task);
                }
            });
    }

    #[test]
    fn mtls_tls_and_dtls_enforce_client_cert_ca_expiry_crl_and_allowed_names() {
        use openssl::{
            asn1::Asn1Time,
            bn::BigNum,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            x509::{
                X509, X509NameBuilder,
                extension::{BasicConstraints, SubjectAlternativeName},
            },
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        fn make_ca(cn: &str) -> (X509, PKey<openssl::pkey::Private>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();
            let mut cert = X509::builder().unwrap();
            cert.set_version(2).unwrap();
            cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            cert.set_subject_name(&name).unwrap();
            cert.set_issuer_name(&name).unwrap();
            cert.set_pubkey(&key).unwrap();
            cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
                .unwrap();
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            cert.sign(&key, MessageDigest::sha256()).unwrap();
            (cert.build(), key)
        }

        fn sign_leaf(
            ca: &X509,
            ca_key: &PKey<openssl::pkey::Private>,
            cn: &str,
            serial: u32,
            dns_san: Option<&str>,
            ip_san: Option<&str>,
            expired: bool,
        ) -> (X509, PKey<openssl::pkey::Private>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();
            let mut cert = X509::builder().unwrap();
            cert.set_version(2).unwrap();
            cert.set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            cert.set_subject_name(&name).unwrap();
            cert.set_issuer_name(ca.subject_name()).unwrap();
            cert.set_pubkey(&key).unwrap();
            if expired {
                let before = Asn1Time::from_unix(1_577_836_800).unwrap(); // 2020-01-01
                let after = Asn1Time::from_unix(1_577_923_200).unwrap(); // 2020-01-02
                cert.set_not_before(&before).unwrap();
                cert.set_not_after(&after).unwrap();
            } else {
                cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                    .unwrap();
                cert.set_not_after(&Asn1Time::days_from_now(10).unwrap())
                    .unwrap();
            }
            if dns_san.is_some() || ip_san.is_some() {
                let mut san = SubjectAlternativeName::new();
                if let Some(dns) = dns_san {
                    san.dns(dns);
                }
                if let Some(ip) = ip_san {
                    san.ip(ip);
                }
                let ext = san.build(&cert.x509v3_context(Some(ca), None)).unwrap();
                cert.append_extension(ext).unwrap();
            }
            cert.sign(ca_key, MessageDigest::sha256()).unwrap();
            (cert.build(), key)
        }

        // Build CRL revoking serial 12 via openssl CLI (OpenSSL 3/4 safe).
        let (ca, ca_key) = make_ca("mtls-ca");
        let (rogue_ca, rogue_ca_key) = make_ca("rogue-ca");
        let (server_cert, server_key) = sign_leaf(
            &ca,
            &ca_key,
            "localhost",
            10,
            Some("localhost"),
            None,
            false,
        );
        let (client_ok, client_ok_key) = sign_leaf(
            &ca,
            &ca_key,
            "client-ok.local",
            11,
            Some("client-ok.local"),
            None,
            false,
        );
        let (client_ip, client_ip_key) = sign_leaf(
            &ca,
            &ca_key,
            "client-ip",
            13,
            None,
            Some("127.0.0.1"),
            false,
        );
        let (client_revoked, client_revoked_key) = sign_leaf(
            &ca,
            &ca_key,
            "client-ok.local",
            12,
            Some("client-ok.local"),
            None,
            false,
        );
        let (client_wrong_name, client_wrong_name_key) = sign_leaf(
            &ca,
            &ca_key,
            "client-other.local",
            14,
            Some("client-other.local"),
            None,
            false,
        );
        let (client_expired, client_expired_key) = sign_leaf(
            &ca,
            &ca_key,
            "client-ok.local",
            15,
            Some("client-ok.local"),
            None,
            true,
        );
        let (client_rogue, client_rogue_key) = sign_leaf(
            &rogue_ca,
            &rogue_ca_key,
            "client-ok.local",
            16,
            Some("client-ok.local"),
            None,
            false,
        );

        let crl_pem = {
            let dir = std::env::temp_dir().join(format!(
                "sx-mtls-crl-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&dir).unwrap();
            let ca_path = dir.join("ca.pem");
            let ca_key_path = dir.join("ca.key");
            let rev_path = dir.join("revoked.pem");
            let crl_path = dir.join("crl.pem");
            let db_path = dir.join("index.txt");
            let serial_path = dir.join("crlnumber");
            let cnf_path = dir.join("openssl.cnf");
            std::fs::write(&ca_path, ca.to_pem().unwrap()).unwrap();
            std::fs::write(&ca_key_path, ca_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            std::fs::write(&rev_path, client_revoked.to_pem().unwrap()).unwrap();
            std::fs::write(&db_path, b"").unwrap();
            std::fs::write(&serial_path, b"01\n").unwrap();
            std::fs::write(
                &cnf_path,
                format!(
                    "[ca]\ndefault_ca = CA_default\n[CA_default]\ndatabase = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 10\ncertificate = {}\nprivate_key = {}\n",
                    db_path.display(),
                    serial_path.display(),
                    ca_path.display(),
                    ca_key_path.display(),
                ),
            )
            .unwrap();
            let openssl = if cfg!(target_os = "macos")
                && std::path::Path::new("/opt/homebrew/opt/openssl@4/bin/openssl").exists()
            {
                "/opt/homebrew/opt/openssl@4/bin/openssl"
            } else if cfg!(target_os = "macos")
                && std::path::Path::new("/opt/homebrew/opt/openssl@3/bin/openssl").exists()
            {
                "/opt/homebrew/opt/openssl@3/bin/openssl"
            } else {
                "openssl"
            };
            let status = std::process::Command::new(openssl)
                .args(["ca", "-config"])
                .arg(&cnf_path)
                .args(["-revoke"])
                .arg(&rev_path)
                .status()
                .unwrap();
            assert!(status.success(), "openssl ca -revoke failed");
            let status = std::process::Command::new(openssl)
                .args(["ca", "-config"])
                .arg(&cnf_path)
                .args(["-gencrl", "-out"])
                .arg(&crl_path)
                .status()
                .unwrap();
            assert!(status.success(), "openssl ca -gencrl failed");
            let bytes = std::fs::read(&crl_path).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            bytes
        };

        let ca_pem = ca.to_pem().unwrap();
        let server_trust =
            super::security_material::TrustMaterial::from_pem(&ca_pem, Some(&crl_pem)).unwrap();
        let client_trust =
            super::security_material::TrustMaterial::from_pem(&ca_pem, None).unwrap();
        let server_id = super::security_material::IdentityMaterial::from_pem(
            &server_cert.to_pem().unwrap(),
            &server_key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        let mk_id = |c: &X509, k: &PKey<openssl::pkey::Private>| {
            super::security_material::IdentityMaterial::from_pem(
                &c.to_pem().unwrap(),
                &k.private_key_to_pem_pkcs8().unwrap(),
            )
            .unwrap()
        };
        let allowed = vec!["client-ok.local".to_owned(), "127.0.0.1".to_owned()];
        let policy = super::security_material::ServerAuthPolicy {
            trust: &server_trust,
            allowed_client_names: &allowed,
        };
        let tls_acceptor = tls_acceptor(&server_id, Some(policy)).unwrap();
        #[cfg(unix)]
        let dtls_server_ctx = super::async_dtls::server_context(
            &server_id,
            Some(super::security_material::ServerAuthPolicy {
                trust: &server_trust,
                allowed_client_names: &allowed,
            }),
        )
        .unwrap();

        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let local: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
        let buffers = someipx_config::SocketBuffers::default();
        let tcp_tuning = SocketTuning::new(buffers.tcp(), SocketQos::default());
        #[cfg(unix)]
        let udp_tuning = SocketTuning::new(buffers.udp(), SocketQos::default());

        let cases = [
            ("valid_dns", Some(mk_id(&client_ok, &client_ok_key)), true),
            ("valid_ip", Some(mk_id(&client_ip, &client_ip_key)), true),
            ("missing_client_cert", None, false),
            (
                "untrusted_ca",
                Some(mk_id(&client_rogue, &client_rogue_key)),
                false,
            ),
            (
                "expired_cert",
                Some(mk_id(&client_expired, &client_expired_key)),
                false,
            ),
            (
                "crl_revoked",
                Some(mk_id(&client_revoked, &client_revoked_key)),
                false,
            ),
            (
                "wrong_allowed_name",
                Some(mk_id(&client_wrong_name, &client_wrong_name_key)),
                false,
            ),
        ];

        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let listener = super::bind_domain_tcp(local, interface, tcp_tuning).unwrap();
                listener.set_nonblocking(true).unwrap();
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let tls_addr = listener.local_addr().unwrap();

                for (label, client_id, expect_ok) in &cases {
                    let client_ctx =
                        super::async_security::client_context(&client_trust, client_id.as_ref())
                            .unwrap();
                    let srv = async {
                        let (stream, _) = listener.accept().await.unwrap();
                        super::async_security::tls_accept(
                            &tls_acceptor,
                            stream,
                            tcp_tuning,
                            Duration::from_secs(2),
                        )
                        .await
                    };
                    let cli = async {
                        super::async_security::tls_connect_bound_with_context(
                            local,
                            interface,
                            tcp_tuning,
                            tls_addr,
                            "localhost",
                            &client_ctx,
                            Duration::from_secs(2),
                        )
                        .await
                    };
                    let (sr, cr) = tokio::join!(srv, cli);
                    if *expect_ok {
                        let (mut s, mut c) = (sr.expect(label), cr.expect(label));
                        c.write_all(b"hi").await.unwrap();
                        let mut buf = [0u8; 2];
                        s.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, b"hi", "tls {label}");
                    } else {
                        assert!(sr.is_err(), "tls server should reject {label}");
                    }

                    #[cfg(unix)]
                    {
                        let raw = super::bind_reusable_udp(local, interface, udp_tuning).unwrap();
                        raw.set_nonblocking(true).unwrap();
                        let dtls_addr = raw.local_addr().unwrap();
                        let dlistener = tokio::net::UdpSocket::from_std(raw).unwrap();
                        let dtls_cli_ctx =
                            super::async_dtls::client_context(&client_trust, client_id.as_ref())
                                .unwrap();
                        let dsrv = async {
                            let mut peek = [0u8; 2048];
                            let (_, peer) = dlistener.peek_from(&mut peek).await.unwrap();
                            super::async_dtls::Session::accept_with_context(
                                dlistener.into_std().unwrap(),
                                peer,
                                &dtls_server_ctx,
                                Duration::from_secs(2),
                                1400,
                            )
                            .await
                        };
                        let dcli = async {
                            let udp = super::bind_domain_udp(local, interface, udp_tuning).unwrap();
                            super::async_dtls::Session::connect_with_context(
                                udp,
                                dtls_addr,
                                "localhost",
                                &dtls_cli_ctx,
                                Duration::from_secs(2),
                                1400,
                            )
                            .await
                        };
                        let (dsr, dcr) = tokio::join!(dsrv, dcli);
                        if *expect_ok {
                            let (s, c) = (dsr.expect(label), dcr.expect(label));
                            c.send(b"ok", Duration::from_secs(2)).await.unwrap();
                            assert_eq!(
                                s.receive(Duration::from_secs(2)).await.unwrap(),
                                b"ok",
                                "dtls {label}"
                            );
                        } else {
                            assert!(dsr.is_err(), "dtls server should reject {label}");
                        }
                    }
                }
            });
    }
}
/// Bind a UDP socket with address reuse enabled before binding.
/// When binding a multicast destination on Linux, `IP_MULTICAST_ALL` (and
/// `IPV6_MULTICAST_ALL` where supported) is disabled before bind so only
/// memberships explicitly joined on this socket deliver.
pub fn bind_reusable_udp(
    address: SocketAddr,
    interface: &str,
    tuning: SocketTuning,
) -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        if address.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    configure_socket_tuning(&socket, address, tuning)?;
    configure_multicast_ttl(&socket, address, tuning.multicast_ttl)?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    #[cfg(target_os = "macos")]
    bind_macos_interface(&socket, address, interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    bind_linux_interface(&socket, interface)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let _ = interface;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if address.ip().is_multicast() {
        disable_linux_multicast_all(&socket, address)?;
    }
    socket.bind(&address.into())?;
    Ok(socket.into())
}

/// Bind only the multicast destination, never a wildcard that can steal
/// unicast packets intended for another address on the same interface.
/// On macOS the socket is bound to the domain interface; on Linux
/// `IP_MULTICAST_ALL` (and `IPV6_MULTICAST_ALL` where supported) is disabled so
/// only memberships explicitly joined on the domain interface deliver.
pub fn bind_multicast_udp(
    local: SocketAddr,
    interface: &str,
    tuning: SocketTuning,
) -> io::Result<UdpSocket> {
    if !local.ip().is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multicast destination required",
        ));
    }
    bind_reusable_udp(local, interface, tuning)
}

/// Join a group using the local interface address, for either IP family.
pub fn join_multicast_group(
    socket: &UdpSocket,
    group: IpAddr,
    interface: SocketAddr,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let index = macos_bound_interface(socket, interface)?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "multicast socket requires an interface binding",
                )
            })?
            .get();
        match (group, interface.ip()) {
            (IpAddr::V4(group), IpAddr::V4(_)) => {
                use std::os::fd::AsRawFd;
                // macOS netinet/in.h uses 4-byte packing for RFC 3678 group_req.
                #[repr(C, packed(4))]
                struct GroupRequest {
                    gr_interface: u32,
                    gr_group: libc::sockaddr_storage,
                }
                let mut request: GroupRequest = unsafe { std::mem::zeroed() };
                request.gr_interface = index;
                let group = socket2::SockAddr::from(SocketAddr::new(group.into(), 0));
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        group.as_ptr().cast::<u8>(),
                        std::ptr::addr_of_mut!(request.gr_group).cast::<u8>(),
                        group.len() as usize,
                    );
                }
                if unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::IPPROTO_IP,
                        80, // MCAST_JOIN_GROUP, macOS netinet/in.h
                        std::ptr::addr_of!(request).cast(),
                        std::mem::size_of_val(&request) as _,
                    )
                } < 0
                {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            }
            (IpAddr::V6(group), IpAddr::V6(_)) => socket.join_multicast_v6(&group, index),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "multicast address family mismatch",
            )),
        }
    }
    #[cfg(not(target_os = "macos"))]
    match (group, interface.ip()) {
        (IpAddr::V4(group), IpAddr::V4(interface)) => socket.join_multicast_v4(&group, &interface),
        (IpAddr::V6(group), IpAddr::V6(_)) => {
            socket.join_multicast_v6(&group, multicast_interface_index(interface)?)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "multicast address family mismatch",
        )),
    }
}
#[cfg(not(target_os = "macos"))]
fn multicast_interface_index(address: SocketAddr) -> io::Result<u32> {
    if let SocketAddr::V6(v6) = address
        && v6.scope_id() != 0
    {
        return Ok(v6.scope_id());
    }
    interfaces()?
        .into_iter()
        .find(|interface| interface.address == address.ip())
        .map(|interface| interface.index)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "multicast domain interface unavailable",
            )
        })
}
/// Select the configured network domain for outbound multicast packets.
pub fn set_multicast_interface(socket: &UdpSocket, address: SocketAddr) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let index = macos_bound_interface(socket, address)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "multicast socket requires an interface binding",
            )
        })?;
        if address.is_ipv6() {
            return socket2::SockRef::from(socket).set_multicast_if_v6(index.get());
        }
        use std::os::fd::AsRawFd;
        let request = libc::ip_mreqn {
            imr_multiaddr: libc::in_addr { s_addr: 0 },
            imr_address: libc::in_addr { s_addr: 0 },
            imr_ifindex: index.get() as _,
        };
        if unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                std::ptr::addr_of!(request).cast(),
                std::mem::size_of_val(&request) as _,
            )
        } < 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(target_os = "macos"))]
    let socket = socket2::SockRef::from(socket);
    #[cfg(not(target_os = "macos"))]
    match address.ip() {
        IpAddr::V4(address) => socket.set_multicast_if_v4(&address),
        IpAddr::V6(_) => {
            let index = multicast_interface_index(address)?;
            socket.set_multicast_if_v6(index)
        }
    }
}
#[cfg(unix)]
pub mod async_dtls;
pub mod async_security;

/// Cumulative CPU time of the calling reactor thread, excluding network wait.
#[cfg(unix)]
pub fn thread_cpu_time() -> io::Result<std::time::Duration> {
    let mut value = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: value is writable and clock_gettime writes exactly one timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(std::time::Duration::new(
        value.tv_sec as u64,
        value.tv_nsec as u32,
    ))
}
#[cfg(not(unix))]
pub fn thread_cpu_time() -> io::Result<std::time::Duration> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "thread CPU clock backend unavailable",
    ))
}

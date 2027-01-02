//! Platform identification, interface lookup, socket options, QoS, keepalive,
//! domain-bound UDP/TCP socket creation, and thread CPU timing.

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

pub(crate) fn configure_socket_buffers(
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

pub(crate) fn configure_socket_tuning(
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

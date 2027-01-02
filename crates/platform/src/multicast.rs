//! Reusable and multicast UDP socket binding, group membership, and outbound interface selection.

#[cfg(not(target_os = "macos"))]
use crate::socket::interfaces;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::socket::{bind_linux_interface, disable_linux_multicast_all};
#[cfg(target_os = "macos")]
use crate::socket::{bind_macos_interface, macos_bound_interface};
use crate::socket::{configure_multicast_ttl, configure_socket_tuning};
use someipx_config::SocketTuning;
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
};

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

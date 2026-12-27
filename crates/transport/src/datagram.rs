//! UDP destination metadata prevents merging SD unicast and multicast histories.
use crate::Error;
#[cfg(unix)]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    time::Duration,
};
#[derive(Debug)]
pub struct Datagram {
    pub bytes: Vec<u8>,
    pub source: SocketAddr,
    pub destination: IpAddr,
    pub interface: u32,
}
pub struct DatagramSocket {
    socket: UdpSocket,
    multicast: Option<UdpSocket>,
    group: Option<IpAddr>,
    local: SocketAddr,
    interface: u32,
    #[cfg(unix)]
    next_multicast: std::cell::Cell<bool>,
}
impl DatagramSocket {
    pub fn bind(local: SocketAddr, group: Option<IpAddr>) -> Result<Self, Error> {
        Self::prepare(
            local,
            group,
            match local {
                SocketAddr::V6(address) if address.scope_id() != 0 => address.scope_id(),
                _ => someipx_platform::interfaces()
                    .ok()
                    .and_then(|list| list.into_iter().find(|item| item.address == local.ip()))
                    .map(|item| item.index)
                    .unwrap_or(0),
            },
            someipx_config::SocketQos::default(),
            None,
        )
    }
    /// Reserve the concrete source/unicast descriptor and the group-only receive
    /// descriptor together, before a domain configuration is published.
    pub fn prepare(
        local: SocketAddr,
        group: Option<IpAddr>,
        interface: u32,
        qos: someipx_config::SocketQos,
        multicast_ttl: Option<u8>,
    ) -> Result<Self, Error> {
        if local.ip().is_unspecified() || local.ip().is_multicast() {
            return Err(Error::Wire(someipx_wire::Error::Configuration));
        }
        if let SocketAddr::V6(address) = local
            && address.scope_id() != 0
            && address.scope_id() != interface
        {
            return Err(Error::Wire(someipx_wire::Error::Configuration));
        }
        let socket = prepared_socket(local, interface, qos, multicast_ttl)?;
        let mut local = local;
        local.set_port(socket.local_addr()?.port());
        let multicast = prepare_multicast(&socket, local, group, interface, qos)?;
        Ok(Self {
            socket,
            multicast,
            group,
            local,
            interface,
            #[cfg(unix)]
            next_multicast: std::cell::Cell::new(false),
        })
    }
    /// A configuration-only group change shares the one existing unicast socket,
    /// but reserves a new receiver/membership. Only the domain actor reads it.
    pub fn with_group(
        &self,
        group: Option<IpAddr>,
        qos: someipx_config::SocketQos,
    ) -> Result<Self, Error> {
        let socket = self.socket.try_clone()?;
        let multicast = prepare_multicast(&socket, self.local, group, self.interface, qos)?;
        Ok(Self {
            socket,
            multicast,
            group,
            local: self.local,
            interface: self.interface,
            #[cfg(unix)]
            next_multicast: std::cell::Cell::new(false),
        })
    }
    pub fn try_clone(&self) -> Result<Self, Error> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            multicast: self
                .multicast
                .as_ref()
                .map(UdpSocket::try_clone)
                .transpose()?,
            group: self.group,
            local: self.local,
            interface: self.interface,
            #[cfg(unix)]
            next_multicast: std::cell::Cell::new(false),
        })
    }
    pub fn group(&self) -> Option<IpAddr> {
        self.group
    }
    #[cfg(target_os = "macos")]
    pub fn bound_to_interface(&self, index: u32) -> Result<bool, Error> {
        for socket in std::iter::once(&self.socket).chain(self.multicast.iter()) {
            let actual = someipx_platform::macos_bound_interface(socket, self.local)?;
            if actual.map(std::num::NonZeroU32::get) != Some(index) {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub fn interface_index(&self) -> u32 {
        self.interface
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub fn send_to(&self, bytes: &[u8], target: SocketAddr) -> Result<(), Error> {
        let target = match target {
            SocketAddr::V6(mut address)
                if address.scope_id() == 0
                    && (address.ip().is_multicast() || address.ip().is_unicast_link_local()) =>
            {
                address.set_scope_id(self.interface);
                SocketAddr::V6(address)
            }
            address => address,
        };
        #[cfg(target_os = "macos")]
        if let (IpAddr::V4(source), SocketAddr::V4(_)) = (self.local.ip(), target) {
            use std::os::fd::AsRawFd;
            let info = libc::in_pktinfo {
                ipi_ifindex: self.interface,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from_ne_bytes(source.octets()),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            let destination = socket2::SockAddr::from(target);
            let mut control = [0usize; 8];
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
            header.msg_name = destination.as_ptr().cast_mut().cast();
            header.msg_namelen = destination.len();
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of_val(&info) as u32) } as _;
            let sent = unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&header);
                (*cmsg).cmsg_level = libc::IPPROTO_IP;
                (*cmsg).cmsg_type = libc::IP_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&info) as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::in_pktinfo>(), info);
                libc::sendmsg(self.socket.as_raw_fd(), &header, 0)
            };
            if sent < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            return if sent as usize == bytes.len() {
                Ok(())
            } else {
                Err(Error::Closed)
            };
        }
        #[cfg(unix)]
        if let (IpAddr::V6(source), SocketAddr::V6(_)) = (self.local.ip(), target) {
            use std::os::fd::AsRawFd;
            // Explicit packet information keeps the configured source and
            // interface on the concrete sending descriptor.
            // The SD domain's configured address must remain the sender.
            #[repr(C)]
            struct Info {
                address: [u8; 16],
                index: u32,
            }
            let info = Info {
                address: source.octets(),
                index: self.interface,
            };
            let destination = socket2::SockAddr::from(target);
            let mut control = [0usize; 8];
            let mut iov = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
            header.msg_name = destination.as_ptr().cast_mut().cast();
            header.msg_namelen = destination.len();
            header.msg_iov = &mut iov;
            header.msg_iovlen = 1;
            header.msg_control = control.as_mut_ptr().cast();
            header.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<Info>() as u32) } as _;
            let sent = unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&header);
                (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
                (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<Info>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<Info>(), info);
                libc::sendmsg(self.socket.as_raw_fd(), &header, 0)
            };
            if sent < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            return if sent as usize == bytes.len() {
                Ok(())
            } else {
                Err(Error::Closed)
            };
        }
        if self.socket.send_to(bytes, target)? != bytes.len() {
            return Err(Error::Closed);
        }
        Ok(())
    }
    #[cfg(any(unix, test))]
    pub(crate) fn nonblocking_descriptors(&self) -> Result<(UdpSocket, Option<UdpSocket>), Error> {
        for socket in std::iter::once(&self.socket).chain(self.multicast.iter()) {
            socket.set_read_timeout(None)?;
            socket.set_nonblocking(true)?;
        }
        Ok((
            self.socket.try_clone()?,
            self.multicast
                .as_ref()
                .map(UdpSocket::try_clone)
                .transpose()?,
        ))
    }
    #[cfg(unix)]
    pub fn recv(&self, timeout: Duration) -> Result<Datagram, Error> {
        use std::os::fd::AsRawFd;
        let until = std::time::Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "receive timeout too large",
                )
            })?;
        loop {
            match self.try_recv() {
                Err(Error::Timeout) => {}
                result => return result,
            }
            let mut descriptors: Vec<_> = std::iter::once(&self.socket)
                .chain(self.multicast.iter())
                .map(|socket| libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();
            let remaining = until.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let millis = remaining
                .as_millis()
                .saturating_add(u128::from(remaining.subsec_nanos() % 1_000_000 != 0))
                .min(i32::MAX as u128) as i32;
            let ready =
                unsafe { libc::poll(descriptors.as_mut_ptr(), descriptors.len() as _, millis) };
            if ready == 0 {
                return Err(Error::Timeout);
            }
            if ready < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error.into());
            }
        }
    }
    #[cfg(unix)]
    pub fn try_recv(&self) -> Result<Datagram, Error> {
        let multicast = self.next_multicast.get();
        let first = if multicast {
            self.multicast.as_ref().unwrap_or(&self.socket)
        } else {
            &self.socket
        };
        let second = if multicast {
            Some(&self.socket)
        } else {
            self.multicast.as_ref()
        };
        match self.receive_raw(first) {
            Ok(datagram) => {
                self.next_multicast.set(!multicast);
                Ok(datagram)
            }
            Err(Error::Timeout) => {
                if let Some(second) = second {
                    let result = self.receive_raw(second);
                    if result.is_ok() {
                        self.next_multicast.set(multicast);
                    }
                    result
                } else {
                    Err(Error::Timeout)
                }
            }
            result => result,
        }
    }
    #[cfg(not(unix))]
    pub fn try_recv(&self) -> Result<Datagram, Error> {
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "datagram metadata backend",
        )))
    }
    #[cfg(unix)]
    fn receive_raw(&self, socket: &UdpSocket) -> Result<Datagram, Error> {
        use std::os::fd::AsRawFd;
        let mut bytes = vec![0u8; 65535];
        let mut source: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut control = [0usize; 32];
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_name = (&mut source as *mut libc::sockaddr_storage).cast();
        header.msg_namelen = std::mem::size_of_val(&source) as libc::socklen_t;
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast();
        header.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut header, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(Error::Wire(someipx_wire::Error::Truncated));
        }
        bytes.truncate(n as usize);
        let source = unsafe {
            match source.ss_family as libc::c_int {
                libc::AF_INET => {
                    let a = std::ptr::read_unaligned(
                        (&source as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                    );
                    SocketAddr::new(
                        Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes()).into(),
                        u16::from_be(a.sin_port),
                    )
                }
                libc::AF_INET6 => {
                    let a = std::ptr::read_unaligned(
                        (&source as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                    );
                    SocketAddr::V6(std::net::SocketAddrV6::new(
                        Ipv6Addr::from(a.sin6_addr.s6_addr),
                        u16::from_be(a.sin6_port),
                        a.sin6_flowinfo,
                        a.sin6_scope_id,
                    ))
                }
                _ => return Err(Error::Wire(someipx_wire::Error::InvalidOption)),
            }
        };
        let mut destination = None;
        let mut interface = 0;
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&header);
            while !c.is_null() {
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
                if (*c).cmsg_level == libc::IPPROTO_IP
                    && (*c).cmsg_type == libc::IP_RECVDSTADDR
                    && (*c).cmsg_len as usize >= libc::CMSG_LEN(4) as usize
                {
                    let a = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in_addr>());
                    destination = Some(Ipv4Addr::from(a.s_addr.to_ne_bytes()).into());
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                if (*c).cmsg_level == libc::IPPROTO_IP
                    && (*c).cmsg_type == libc::IP_PKTINFO
                    && (*c).cmsg_len as usize
                        >= libc::CMSG_LEN(std::mem::size_of::<libc::in_pktinfo>() as u32) as usize
                {
                    let a = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::in_pktinfo>());
                    destination = Some(Ipv4Addr::from(a.ipi_addr.s_addr.to_ne_bytes()).into());
                    interface = a.ipi_ifindex as u32;
                }
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
                if (*c).cmsg_level == libc::IPPROTO_IP
                    && (*c).cmsg_type == libc::IP_RECVIF
                    && (*c).cmsg_len as usize >= libc::CMSG_LEN(4) as usize
                {
                    // sockaddr_dl begins len:u8, family:u8, index:u16; no alignment assumption.
                    interface =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c).add(2).cast::<u16>()) as u32;
                }
                if (*c).cmsg_level == libc::IPPROTO_IPV6
                    && (*c).cmsg_type == libc::IPV6_PKTINFO
                    && (*c).cmsg_len as usize >= libc::CMSG_LEN(20) as usize
                {
                    #[repr(C)]
                    struct Info {
                        address: [u8; 16],
                        index: u32,
                    }
                    let a = std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<Info>());
                    destination = Some(Ipv6Addr::from(a.address).into());
                    interface = a.index;
                }
                c = libc::CMSG_NXTHDR(&header, c);
            }
        }
        Ok(Datagram {
            bytes,
            source,
            destination: destination
                .ok_or_else(|| Error::Io(std::io::Error::other("destination metadata missing")))?,
            interface,
        })
    }
    #[cfg(not(unix))]
    pub fn recv(&self, _timeout: Duration) -> Result<Datagram, Error> {
        Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "destination metadata backend",
        )))
    }
}

/// Non-blocking UDP descriptor capable of Linux `sendmmsg(2)` batch writes.
#[cfg(target_os = "linux")]
pub trait NonblockingUdpFd: std::os::fd::AsRawFd {
    fn try_write_io<R>(&self, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R>;
}

#[cfg(target_os = "linux")]
impl NonblockingUdpFd for tokio::net::UdpSocket {
    fn try_write_io<R>(&self, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R> {
        self.try_io(tokio::io::Interest::WRITABLE, f)
    }
}

#[cfg(target_os = "linux")]
impl NonblockingUdpFd for std::net::UdpSocket {
    fn try_write_io<R>(&self, f: impl FnOnce() -> std::io::Result<R>) -> std::io::Result<R> {
        f()
    }
}

/// Batch-send TP segments on Linux using `sendmmsg` with two scatter-gather
/// segments per datagram (SOME/IP header + payload). Pass `target = None` for
/// a connected UDP socket.
#[cfg(target_os = "linux")]
pub fn try_send_segments<S: NonblockingUdpFd>(
    socket: &S,
    target: Option<SocketAddr>,
    segments: &[someipx_wire::Segment],
    session: Option<u16>,
) -> Option<std::io::Result<usize>> {
    const MAX_BATCH: usize = 24;
    if segments.len() <= 1 {
        return None;
    }
    let count = segments.len().min(MAX_BATCH);
    let destination = target.map(socket2::SockAddr::from);
    let mut headers = [[0u8; 20]; MAX_BATCH];
    let mut iovs = [[libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 2]; MAX_BATCH];
    let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    let mut expected_lengths = [0usize; MAX_BATCH];
    for (idx, segment) in segments[..count].iter().enumerate() {
        let header = segment.header();
        let hlen = header.len();
        headers[idx][..hlen].copy_from_slice(header);
        if let Some(sid) = session {
            headers[idx][10..12].copy_from_slice(&sid.to_be_bytes());
        }
        iovs[idx][0] = libc::iovec {
            iov_base: headers[idx].as_mut_ptr().cast(),
            iov_len: hlen,
        };
        iovs[idx][1] = libc::iovec {
            iov_base: segment.payload.as_ptr().cast_mut().cast(),
            iov_len: segment.payload.len(),
        };
        if let Some(destination) = &destination {
            msgs[idx].msg_hdr.msg_name = destination.as_ptr().cast_mut().cast();
            msgs[idx].msg_hdr.msg_namelen = destination.len();
        }
        msgs[idx].msg_hdr.msg_iov = iovs[idx].as_mut_ptr();
        msgs[idx].msg_hdr.msg_iovlen = 2 as _;
        expected_lengths[idx] = hlen + segment.payload.len();
    }
    Some(socket.try_write_io(|| {
        let sent = loop {
            let sent = unsafe {
                libc::sendmmsg(
                    socket.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    count as _,
                    libc::MSG_DONTWAIT,
                )
            };
            if sent < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            break sent as usize;
        };
        for (idx, msg) in msgs[..sent].iter().enumerate() {
            if msg.msg_len as usize != expected_lengths[idx] {
                return if idx == 0 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "partial datagram send",
                    ))
                } else {
                    Ok(idx)
                };
            }
        }
        Ok(sent)
    }))
}
#[cfg(target_os = "linux")]
fn sockaddr_into_storage(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                std::ptr::write((&mut storage as *mut libc::sockaddr_storage).cast(), sin6);
            }
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}
#[cfg(target_os = "linux")]
fn sockaddr_from_storage(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET if (len as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin = unsafe {
                std::ptr::read(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in>(),
                )
            };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(std::net::SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6 = unsafe {
                std::ptr::read(
                    (storage as *const libc::sockaddr_storage).cast::<libc::sockaddr_in6>(),
                )
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}
/// Batch-send one single-datagram notification payload to multiple UDP targets
/// (each with its own stamped Session ID) in a single Linux `sendmmsg(2)` call.
#[cfg(target_os = "linux")]
pub fn try_send_to_many(
    socket: &tokio::net::UdpSocket,
    base_header: [u8; 16],
    payload: &[u8],
    targets: &[(SocketAddr, Option<u16>)],
) -> Option<std::io::Result<usize>> {
    use std::os::fd::AsRawFd;
    const MAX_BATCH: usize = 24;
    if targets.len() <= 1 {
        return None;
    }
    let count = targets.len().min(MAX_BATCH);
    let mut headers = [[0u8; 16]; MAX_BATCH];
    let mut storages: [libc::sockaddr_storage; MAX_BATCH] = unsafe { std::mem::zeroed() };
    let mut iovs = [[libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 2]; MAX_BATCH];
    let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
    let expected_len = 16 + payload.len();
    for (idx, &(target, session)) in targets[..count].iter().enumerate() {
        headers[idx] = base_header;
        if let Some(sid) = session {
            headers[idx][10..12].copy_from_slice(&sid.to_be_bytes());
        }
        let (storage, storage_len) = sockaddr_into_storage(target);
        storages[idx] = storage;
        iovs[idx][0] = libc::iovec {
            iov_base: headers[idx].as_mut_ptr().cast(),
            iov_len: 16,
        };
        iovs[idx][1] = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        msgs[idx].msg_hdr.msg_name = (&mut storages[idx] as *mut libc::sockaddr_storage).cast();
        msgs[idx].msg_hdr.msg_namelen = storage_len;
        msgs[idx].msg_hdr.msg_iov = iovs[idx].as_mut_ptr();
        msgs[idx].msg_hdr.msg_iovlen = if payload.is_empty() { 1 } else { 2 } as _;
    }
    Some(socket.try_io(tokio::io::Interest::WRITABLE, || {
        let sent = unsafe { libc::sendmmsg(socket.as_raw_fd(), msgs.as_mut_ptr(), count as _, 0) };
        if sent < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let sent = sent as usize;
        for (idx, msg) in msgs.iter().take(sent).enumerate() {
            if msg.msg_len as usize != expected_len {
                return if idx == 0 {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "partial datagram send",
                    ))
                } else {
                    Ok(idx)
                };
            }
        }
        Ok(sent)
    }))
}
#[cfg(target_os = "linux")]
const RECV_BATCH_SLOTS: usize = 16;
#[cfg(not(target_os = "linux"))]
const RECV_BATCH_SLOTS: usize = 1;
const RECV_SLOT_BYTES: usize = 65536;
#[cfg(target_os = "linux")]
struct LinuxBatchState {
    // Reused heap storage for `recvmmsg(2)` so hot receive calls do not zero
    // ~3 KiB of `sockaddr_storage` + `mmsghdr` arrays on the stack. Pointer
    // fields inside `msgs` are re-derived from `&mut self` on every syscall
    // and never dereferenced across calls.
    storages: Box<[libc::sockaddr_storage; RECV_BATCH_SLOTS]>,
    msgs: Box<[libc::mmsghdr; RECV_BATCH_SLOTS]>,
}
// SAFETY: `LinuxBatchState` exclusively owns its heap allocations, and no raw
// pointer stored inside `msgs` is ever read across calls; every `recvmmsg`
// call populates fresh pointers derived from the active `&mut self` borrow.
#[cfg(target_os = "linux")]
unsafe impl Send for LinuxBatchState {}
/// Reusable UDP receive batch buffer. Uses Linux `recvmmsg(2)` to drain up to
/// 16 datagrams per syscall without truncating large loopback datagrams.
pub struct UdpRecvBatch {
    buf: Vec<u8>,
    lens: [usize; RECV_BATCH_SLOTS],
    addrs: [Option<SocketAddr>; RECV_BATCH_SLOTS],
    #[cfg(target_os = "linux")]
    linux: LinuxBatchState,
    last_was_short: bool,
}
impl Default for UdpRecvBatch {
    fn default() -> Self {
        Self::new()
    }
}
impl UdpRecvBatch {
    pub fn new() -> Self {
        Self {
            buf: vec![0u8; RECV_BATCH_SLOTS * RECV_SLOT_BYTES],
            lens: [0; RECV_BATCH_SLOTS],
            addrs: [None; RECV_BATCH_SLOTS],
            #[cfg(target_os = "linux")]
            linux: LinuxBatchState {
                storages: Box::new(unsafe { std::mem::zeroed() }),
                msgs: Box::new(unsafe { std::mem::zeroed() }),
            },
            last_was_short: false,
        }
    }
    /// True when the previous `recvmmsg(count > 1)` returned fewer than `count`
    /// datagrams, meaning the kernel already encountered `EAGAIN` inside that call.
    pub fn last_was_short(&self) -> bool {
        self.last_was_short
    }
    pub fn clear_short(&mut self) {
        self.last_was_short = false;
    }
    pub fn slot(&self, idx: usize) -> (&[u8], Option<SocketAddr>) {
        let start = idx * RECV_SLOT_BYTES;
        (&self.buf[start..start + self.lens[idx]], self.addrs[idx])
    }
    pub fn try_recv_from_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
    ) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let count = max.clamp(1, RECV_BATCH_SLOTS);
            let mut iovs = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; RECV_BATCH_SLOTS];
            let buf_ptr = self.buf.as_mut_ptr();
            for idx in 0..count {
                iovs[idx] = libc::iovec {
                    iov_base: unsafe { buf_ptr.add(idx * RECV_SLOT_BYTES) }.cast(),
                    iov_len: RECV_SLOT_BYTES,
                };
                let hdr = &mut self.linux.msgs[idx].msg_hdr;
                hdr.msg_name =
                    (&mut self.linux.storages[idx] as *mut libc::sockaddr_storage).cast();
                hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
                hdr.msg_iov = &mut iovs[idx];
                hdr.msg_iovlen = 1 as _;
                hdr.msg_flags = 0;
            }
            let received = socket.try_io(tokio::io::Interest::READABLE, || {
                let n = unsafe {
                    libc::recvmmsg(
                        socket.as_raw_fd(),
                        self.linux.msgs.as_mut_ptr(),
                        count as _,
                        libc::MSG_DONTWAIT,
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(n as usize)
            })?;
            self.last_was_short = count > 1 && received < count;
            for idx in 0..received {
                self.lens[idx] = (self.linux.msgs[idx].msg_len as usize).min(RECV_SLOT_BYTES);
                self.addrs[idx] = sockaddr_from_storage(
                    &self.linux.storages[idx],
                    self.linux.msgs[idx].msg_hdr.msg_namelen,
                );
            }
            Ok(received)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max;
            let (n, peer) = socket.try_recv_from(&mut self.buf[..RECV_SLOT_BYTES])?;
            self.lens[0] = n;
            self.addrs[0] = Some(peer);
            self.last_was_short = false;
            Ok(1)
        }
    }
    pub fn try_recv_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
    ) -> std::io::Result<usize> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let count = max.clamp(1, RECV_BATCH_SLOTS);
            let mut iovs = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; RECV_BATCH_SLOTS];
            let buf_ptr = self.buf.as_mut_ptr();
            for idx in 0..count {
                iovs[idx] = libc::iovec {
                    iov_base: unsafe { buf_ptr.add(idx * RECV_SLOT_BYTES) }.cast(),
                    iov_len: RECV_SLOT_BYTES,
                };
                let hdr = &mut self.linux.msgs[idx].msg_hdr;
                hdr.msg_name = std::ptr::null_mut();
                hdr.msg_namelen = 0;
                hdr.msg_iov = &mut iovs[idx];
                hdr.msg_iovlen = 1 as _;
                hdr.msg_flags = 0;
            }
            let received = socket.try_io(tokio::io::Interest::READABLE, || {
                let n = unsafe {
                    libc::recvmmsg(
                        socket.as_raw_fd(),
                        self.linux.msgs.as_mut_ptr(),
                        count as _,
                        libc::MSG_DONTWAIT,
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(n as usize)
            })?;
            self.last_was_short = count > 1 && received < count;
            for ((len, addr), msg) in self
                .lens
                .iter_mut()
                .zip(&mut self.addrs)
                .zip(&self.linux.msgs[..received])
            {
                *len = (msg.msg_len as usize).min(RECV_SLOT_BYTES);
                *addr = None;
            }
            Ok(received)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = max;
            let n = socket.try_recv(&mut self.buf[..RECV_SLOT_BYTES])?;
            self.lens[0] = n;
            self.addrs[0] = None;
            self.last_was_short = false;
            Ok(1)
        }
    }
    pub async fn recv_from_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
    ) -> std::io::Result<usize> {
        loop {
            if self.last_was_short {
                self.last_was_short = false;
                match socket.try_recv_from(&mut self.buf[..RECV_SLOT_BYTES]) {
                    Ok((n, peer)) => {
                        self.lens[0] = n;
                        self.addrs[0] = Some(peer);
                        return Ok(1);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        socket.readable().await?;
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            match self.try_recv_from_batch(socket, max) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    socket.readable().await?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
    pub async fn recv_batch(
        &mut self,
        socket: &tokio::net::UdpSocket,
        max: usize,
    ) -> std::io::Result<usize> {
        loop {
            if self.last_was_short {
                self.last_was_short = false;
                match socket.try_recv(&mut self.buf[..RECV_SLOT_BYTES]) {
                    Ok(n) => {
                        self.lens[0] = n;
                        self.addrs[0] = None;
                        return Ok(1);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        socket.readable().await?;
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            match self.try_recv_batch(socket, max) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    socket.readable().await?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}
fn prepare_multicast(
    source: &UdpSocket,
    local: SocketAddr,
    group: Option<IpAddr>,
    interface: u32,
    qos: someipx_config::SocketQos,
) -> Result<Option<UdpSocket>, Error> {
    let Some(group) = group else {
        return Ok(None);
    };
    if !group.is_multicast() || group.is_ipv4() != local.is_ipv4() {
        return Err(Error::Wire(someipx_wire::Error::Configuration));
    }
    if local.is_ipv6() && interface == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "multicast interface unavailable",
        )
        .into());
    }
    let address = match group {
        IpAddr::V4(ip) => SocketAddr::new(ip.into(), local.port()),
        IpAddr::V6(ip) => {
            SocketAddr::V6(std::net::SocketAddrV6::new(ip, local.port(), 0, interface))
        }
    };
    let receiver = prepared_socket(address, interface, qos, None)?;
    let interface_addr = match local {
        SocketAddr::V4(_) => local,
        SocketAddr::V6(mut v6) => {
            if v6.scope_id() == 0 {
                v6.set_scope_id(interface);
            }
            SocketAddr::V6(v6)
        }
    };
    someipx_platform::join_multicast_group(&receiver, group, interface_addr)?;
    someipx_platform::set_multicast_interface(source, interface_addr)?;
    let source = socket2::SockRef::from(source);
    if local.is_ipv4() {
        source.set_multicast_loop_v4(true)?;
    } else {
        source.set_multicast_loop_v6(true)?;
    }
    Ok(Some(receiver))
}
/// Prepare destination ancillary data before binding, so even packets queued
/// before reactor adoption retain their unicast/multicast/interface context.
/// interface is the configured domain's ifindex, required on macOS.
fn prepared_socket(
    local: SocketAddr,
    interface: u32,
    qos: someipx_config::SocketQos,
    multicast_ttl: Option<u8>,
) -> Result<UdpSocket, Error> {
    let s = socket2::Socket::new(
        if local.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if local.ip().is_multicast() {
        s.set_reuse_address(true)?;
        #[cfg(unix)]
        s.set_reuse_port(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        someipx_platform::disable_linux_multicast_all(&s, local)?;
    }
    someipx_platform::configure_socket_qos(&s, local, qos)?;
    someipx_platform::configure_multicast_ttl(&s, local, multicast_ttl)?;
    enable_destination_metadata(&s, local)?;
    #[cfg(target_os = "macos")]
    someipx_platform::bind_macos_interface_index(&s, local, interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    someipx_platform::bind_linux_interface_index(&s, interface)?;
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    let _ = interface;
    s.bind(&local.into())?;
    let socket: UdpSocket = s.into();
    Ok(socket)
}
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "android"
))]
pub fn enable_destination_metadata<S: std::os::fd::AsRawFd>(
    socket: &S,
    local: SocketAddr,
) -> Result<(), Error> {
    let yes: libc::c_int = 1;
    let (level, name) = if local.is_ipv4() {
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        let option = libc::IP_RECVDSTADDR;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let option = libc::IP_PKTINFO;
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "linux",
            target_os = "android"
        )))]
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "destination metadata backend",
        )));
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "linux",
            target_os = "android"
        ))]
        (libc::IPPROTO_IP, option)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
    };
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&yes as *const libc::c_int).cast(),
            std::mem::size_of_val(&yes) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    if local.is_ipv4() {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVIF,
                (&yes as *const libc::c_int).cast(),
                std::mem::size_of_val(&yes) as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "linux",
    target_os = "android"
)))]
pub fn enable_destination_metadata<S>(_socket: &S, _local: SocketAddr) -> Result<(), Error> {
    Err(Error::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "destination metadata backend",
    )))
}

#[cfg(all(test, unix))]
#[path = "internal_tests/datagram_tests.rs"]
mod tests;

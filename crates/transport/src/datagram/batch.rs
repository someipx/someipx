//! Linux `sendmmsg`/`recvmmsg` batch UDP I/O and cross-platform [`UdpRecvBatch`].

use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};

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
                loop {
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
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    return Ok(n as usize);
                }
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
            let (n, peer) = loop {
                match socket.try_recv_from(&mut self.buf[..RECV_SLOT_BYTES]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    other => break other?,
                }
            };
            self.lens[0] = n;
            self.addrs[0] = Some(peer);
            self.last_was_short = false;
            Ok(1)
        }
    }

    /// Receive one datagram with peer address into slot 0 without holding
    /// `&mut self` across an `.await`. Useful after a short batch read when
    /// one [`UdpRecvBatch`] is shared across multiple sockets on a worker.
    pub fn try_recv_from_single(
        &mut self,
        socket: &tokio::net::UdpSocket,
    ) -> std::io::Result<usize> {
        let (n, peer) = loop {
            match socket.try_recv_from(&mut self.buf[..RECV_SLOT_BYTES]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other?,
            }
        };
        self.lens[0] = n;
        self.addrs[0] = Some(peer);
        self.last_was_short = false;
        Ok(1)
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
                loop {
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
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return Err(err);
                    }
                    return Ok(n as usize);
                }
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
            let n = loop {
                match socket.try_recv(&mut self.buf[..RECV_SLOT_BYTES]) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    other => break other?,
                }
            };
            self.lens[0] = n;
            self.addrs[0] = None;
            self.last_was_short = false;
            Ok(1)
        }
    }

    /// Receive one datagram on a connected socket into slot 0 without holding
    /// `&mut self` across an `.await`.
    pub fn try_recv_single(&mut self, socket: &tokio::net::UdpSocket) -> std::io::Result<usize> {
        let n = loop {
            match socket.try_recv(&mut self.buf[..RECV_SLOT_BYTES]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other?,
            }
        };
        self.lens[0] = n;
        self.addrs[0] = None;
        self.last_was_short = false;
        Ok(1)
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

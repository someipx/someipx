//! Route notifications are wakeups, not truth: enumerate addresses after a
//! change or receive-buffer overflow. A periodic check covers missed events.
use std::io;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
use {
    socket2::{Domain, Socket, Type},
    std::os::fd::AsRawFd,
    tokio::io::{Interest, unix::AsyncFd},
};

pub struct InterfaceEvents {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    socket: AsyncFd<Socket>,
}
impl InterfaceEvents {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    pub fn open() -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        let socket = Socket::new(Domain::from(libc::PF_ROUTE), Type::RAW, None)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let socket = {
            let s = Socket::new(
                Domain::from(libc::AF_NETLINK),
                Type::RAW,
                Some(socket2::Protocol::from(libc::NETLINK_ROUTE)),
            )?;
            // The kernel chooses the port id; subscribe only to link/address groups.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as _;
            addr.nl_groups =
                (libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as _;
            if unsafe {
                libc::bind(
                    s.as_raw_fd(),
                    (&raw const addr).cast(),
                    std::mem::size_of_val(&addr) as _,
                )
            } == -1
            {
                return Err(io::Error::last_os_error());
            }
            s
        };
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: AsyncFd::new(socket)?,
        })
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "android"))]
    pub async fn changed(&self) -> io::Result<()> {
        loop {
            let relevant = self
                .socket
                .async_io(Interest::READABLE, |s| {
                    let mut header = [0u8; 16];
                    // SOCK_RAW preserves message boundaries; the body is intentionally
                    // discarded. We never derive an address or flags from partial data.
                    let n = unsafe {
                        libc::recv(s.as_raw_fd(), header.as_mut_ptr().cast(), header.len(), 0)
                    };
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::ENOBUFS) {
                            return Ok(true);
                        }
                        return Err(err);
                    }
                    if n == 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    #[cfg(target_os = "macos")]
                    return Ok(n < 4
                        || matches!(
                            i32::from(header[3]),
                            libc::RTM_NEWADDR
                                | libc::RTM_DELADDR
                                | libc::RTM_IFINFO
                                | libc::RTM_IFINFO2
                        ));
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    Ok(true)
                })
                .await?;
            if relevant {
                return Ok(());
            }
            tokio::task::yield_now().await;
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    pub fn open() -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
    pub async fn changed(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

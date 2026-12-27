//! UDP queue diagnostics sampled without holding a socket open.
use std::{io, net::UdpSocket};

pub fn udp_buffer_sizes(socket: &UdpSocket) -> io::Result<(usize, usize)> {
    let socket = socket2::SockRef::from(socket);
    Ok((socket.recv_buffer_size()?, socket.send_buffer_size()?))
}

/// Linux returns twice the accepted request, including kernel bookkeeping.
pub fn udp_buffer_limited(request: u32, actual: usize) -> bool {
    let scale = if cfg!(any(target_os = "linux", target_os = "android")) {
        2
    } else {
        1
    };
    actual / scale < request as usize
}

#[cfg(not(target_os = "linux"))]
pub fn udp_drop_counter(_: &UdpSocket) -> impl Fn() -> Option<u32> + Send + Sync + 'static {
    || None
}

#[cfg(target_os = "linux")]
pub fn udp_drop_counter(socket: &UdpSocket) -> impl Fn() -> Option<u32> + Send + Sync + 'static {
    use std::os::fd::{AsRawFd, RawFd};
    // linux/sock_diag.h, enum SK_MEMINFO_* (the pinned libc lacks these indices).
    const SK_MEMINFO_DROPS: usize = 8;
    fn read_option(fd: RawFd, option: libc::c_int, output: &mut [u8]) -> bool {
        let mut len = output.len() as libc::socklen_t;
        // SAFETY: output spans len writable bytes. The syscall accepts a closed
        // fd (EBADF). Never construct a BorrowedFd from this non-owning number.
        let result = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                option,
                output.as_mut_ptr().cast(),
                &mut len,
            )
        };
        result == 0 && len as usize == output.len()
    }
    let fd = socket.as_raw_fd();
    let cookie = move || {
        let mut bytes = [0; 8];
        read_option(fd, libc::SO_COOKIE, &mut bytes).then_some(bytes)
    };
    let original = cookie();
    move || {
        // Connection history can outlive the socket. Never attribute another
        // socket's drops to this connection after descriptor reuse.
        let expected = original?;
        if cookie()? != expected {
            return None;
        }
        let mut info = [0; (SK_MEMINFO_DROPS + 1) * 4];
        if !read_option(fd, libc::SO_MEMINFO, &mut info) || cookie()? != expected {
            return None;
        }
        Some(u32::from_ne_bytes(
            info[SK_MEMINFO_DROPS * 4..].try_into().unwrap(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_match_kernel_and_compare_in_request_units() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let reference = socket2::SockRef::from(&socket);
        reference.set_recv_buffer_size(65536).unwrap();
        reference.set_send_buffer_size(32768).unwrap();
        assert_eq!(
            udp_buffer_sizes(&socket).unwrap(),
            (
                reference.recv_buffer_size().unwrap(),
                reference.send_buffer_size().unwrap()
            )
        );
        let expected = if cfg!(any(target_os = "linux", target_os = "android")) {
            131072
        } else {
            65536
        };
        assert!(!udp_buffer_limited(65536, expected));
        assert!(udp_buffer_limited(65536, expected - 1));
        assert!(!udp_buffer_limited(65536, expected + 1));
        #[cfg(not(target_os = "linux"))]
        assert_eq!(udp_drop_counter(&socket)(), None);
    }
}

use socket2::SockRef;
use std::{
    io,
    os::fd::AsFd,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{io::AsyncWrite, net::UnixStream};

// A 64 KiB payload also carries framing and metadata. Small Unix stream
// defaults force repeated short writes and readiness notifications.
const DATA_BUFFER: usize = 512 * 1024;

/// Best effort. The kernel may clamp either request. Keep larger OS defaults
/// and leave the independent control channel and byte limits untouched.
pub fn tune_data_socket(stream: &impl AsFd) -> io::Result<()> {
    let socket = SockRef::from(stream);
    if socket.send_buffer_size()? < DATA_BUFFER {
        socket.set_send_buffer_size(DATA_BUFFER)?;
    }
    if socket.recv_buffer_size()? < DATA_BUFFER {
        socket.set_recv_buffer_size(DATA_BUFFER)?;
    }
    Ok(())
}

/// Disable per-socket `SIGPIPE` on BSD/macOS targets where `SO_NOSIGPIPE` is
/// available. On Linux this is a no-op because `SIGPIPE` is suppressed per send
/// via `MSG_NOSIGNAL` in [`try_write_vectored_nosigpipe`].
pub fn disable_sigpipe(stream: &impl AsFd) -> io::Result<()> {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        use std::os::fd::AsRawFd;
        let on: libc::c_int = 1;
        // SAFETY: `stream` owns a live socket descriptor; `on` is a valid `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                stream.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast(),
                std::mem::size_of_val(&on) as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = stream;
    }
    Ok(())
}

/// Non-blocking vectored write on a Unix stream without triggering `SIGPIPE`.
///
/// C applications linking `libsomeipx_sdk_c` do not run Rust's startup
/// `SIGPIPE` ignore handler. Calling `sendmsg(..., MSG_NOSIGNAL)` on Linux
/// avoids terminating the host process during peer-disconnect races without
/// mutating process-global signal dispositions.
pub fn try_write_vectored_nosigpipe(
    stream: &UnixStream,
    parts: &[io::IoSlice<'_>],
) -> io::Result<usize> {
    if parts.is_empty() {
        return Ok(0);
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        stream.try_write_vectored(parts)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        use std::os::fd::AsRawFd;
        const MAX_IOV: usize = 1024;
        let count = parts.len().min(MAX_IOV);
        stream.try_io(tokio::io::Interest::WRITABLE, || {
            // SAFETY: `std::io::IoSlice` is guaranteed ABI-compatible with
            // `libc::iovec` on Unix; `stream` owns a live fd; `parts[..count]`
            // remains valid for the duration of `sendmsg`.
            unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_iov = parts.as_ptr().cast_mut().cast::<libc::iovec>();
                msg.msg_iovlen = count as _;
                let n = libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }
        })
    }
}

/// `AsyncWrite` adapter for `tokio::net::UnixStream` that suppresses `SIGPIPE`.
pub struct NoSigpipeWriter<'a>(pub &'a UnixStream);

impl AsyncWrite for NoSigpipeWriter<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            std::task::ready!(self.0.poll_write_ready(cx))?;
            match try_write_vectored_nosigpipe(self.0, bufs) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn data_buffers_grow_without_shrinking_larger_defaults() {
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let socket = SockRef::from(&stream);
        socket.set_send_buffer_size(4096).unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let sizes = || {
            (
                socket.send_buffer_size().unwrap(),
                socket.recv_buffer_size().unwrap(),
            )
        };
        let small = sizes();
        tune_data_socket(&stream).unwrap();
        let raised = sizes();
        assert!(raised.0 > small.0 && raised.1 > small.1);
        tune_data_socket(&stream).unwrap();
        assert_eq!(sizes(), raised);
    }

    #[tokio::test]
    async fn nosigpipe_vectored_write_delivers_and_reports_broken_pipe() {
        let (tx, mut rx) = UnixStream::pair().unwrap();
        disable_sigpipe(&tx).unwrap();
        tx.writable().await.unwrap();
        let parts = [io::IoSlice::new(b"hello "), io::IoSlice::new(b"world")];
        let written = try_write_vectored_nosigpipe(&tx, &parts).unwrap();
        assert_eq!(written, 11);
        let mut buf = [0u8; 11];
        rx.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello world");

        let mut writer = NoSigpipeWriter(&tx);
        writer.write_all(b"async").await.unwrap();
        let mut buf2 = [0u8; 5];
        rx.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"async");

        drop(rx);
        tx.writable().await.unwrap();
        let err = try_write_vectored_nosigpipe(&tx, &[io::IoSlice::new(b"x")]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let err2 = NoSigpipeWriter(&tx).write_all(b"y").await.unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::BrokenPipe);
    }
}

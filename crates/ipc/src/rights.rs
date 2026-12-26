//! Control streams must never read ahead into the next frame. The binary
//! decoder reads the first byte separately, so only that byte may carry rights.
use std::{
    io,
    os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, Interest, ReadBuf},
    net::UnixStream,
};

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid IPC descriptor attachment",
    )
}

fn receive(socket: &UnixStream, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
    // The kernel constructs the ancillary headers. Adopt every visible fd
    // before rejecting truncated or duplicate rights, including on macOS.
    unsafe {
        let mut storage = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = storage.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&storage) as _;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0;
        let n = libc::recvmsg(socket.as_raw_fd(), &mut msg, flags);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut bad = msg.msg_flags & libc::MSG_CTRUNC != 0;
        let mut right = None;
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let len = ((*c).cmsg_len as usize)
                    .checked_sub(libc::CMSG_LEN(0) as usize)
                    .ok_or_else(invalid)?;
                bad |= len != size_of::<i32>();
                for i in 0..len / size_of::<i32>() {
                    let raw = libc::CMSG_DATA(c).cast::<i32>().add(i).read_unaligned();
                    bad |= right.replace(OwnedFd::from_raw_fd(raw)).is_some();
                }
            } else {
                bad = true
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        if bad {
            return Err(invalid());
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        if let Some(fd) = &right {
            crate::local_auth::ensure_cloexec(fd)?;
        }
        Ok((n as usize, right))
    }
}

pub struct ControlReader<'a> {
    socket: &'a UnixStream,
    started: bool,
    right: Option<OwnedFd>,
}
impl<'a> ControlReader<'a> {
    pub fn new(socket: &'a UnixStream) -> Self {
        Self {
            socket,
            started: false,
            right: None,
        }
    }
    /// Reject all descriptors on handshakes and on client-to-daemon requests.
    pub fn plain(socket: &'a UnixStream) -> Self {
        Self {
            socket,
            started: true,
            right: None,
        }
    }
    pub fn finish(&mut self) -> Option<OwnedFd> {
        self.started = false;
        self.right.take()
    }
}
impl AsyncRead for ControlReader<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            std::task::ready!(self.socket.poll_read_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || {
                receive(self.socket, buf.initialize_unfilled())
            }) {
                Ok((n, right)) => {
                    if let Some(fd) = &right {
                        if self.started || n != 1 {
                            return Poll::Ready(Err(invalid()));
                        }
                        // O_NONBLOCK is shared with the sender. Reject unrelated fds first.
                        let socket = socket2::SockRef::from(fd);
                        if socket.r#type()? != socket2::Type::STREAM
                            || !socket.local_addr()?.is_unix()
                        {
                            return Poll::Ready(Err(invalid()));
                        }
                        socket.set_nonblocking(true)?;
                        self.right = right;
                    }
                    self.started = true;
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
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
}

fn send(socket: &UnixStream, bytes: &[u8], fds: &[i32]) -> io::Result<usize> {
    unsafe {
        let mut storage = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        let len = std::mem::size_of_val(fds) as u32;
        let space = libc::CMSG_SPACE(len) as usize;
        if space > std::mem::size_of_val(&storage) {
            return Err(invalid());
        }
        msg.msg_control = storage.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_len = libc::CMSG_LEN(len) as _;
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), len as usize);
        let n = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL);
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// The caller serializes writes and closes the stream on cancellation or error.
pub async fn write_attached(
    socket: &UnixStream,
    frame: &crate::EncodedFrame,
    fd: BorrowedFd<'_>,
) -> io::Result<()> {
    let mut first = true;
    for mut bytes in [frame.head(), &frame.payload[..]] {
        while !bytes.is_empty() {
            socket.writable().await?;
            let result = if first {
                socket.try_io(Interest::WRITABLE, || {
                    send(socket, bytes, &[fd.as_raw_fd()])
                })
            } else {
                crate::try_write_vectored_nosigpipe(socket, &[io::IoSlice::new(bytes)])
            };
            match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    first = false;
                    bytes = &bytes[n..]
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn rights_frame_boundaries() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let (a, mut b) = UnixStream::pair().unwrap();
        let frame = crate::EncodedFrame::from_parts([7; 16], &[], vec![5; 512 * 1024].into());
        let mut reader = ControlReader::new(&rx);
        let writer = async {
            tx.write_all(b"x").await.unwrap();
            write_attached(&tx, &frame, a.as_fd()).await.unwrap();
            drop(a);
            tx.write_all(b"y").await.unwrap();
        };
        let read = async {
            assert_eq!(reader.read_u8().await.unwrap(), b'x');
            assert!(reader.finish().is_none());
            assert_eq!(reader.read_u8().await.unwrap(), 7);
            let mut rest = vec![0; 15 + 512 * 1024];
            reader.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest[15..], &frame.payload[..]);
            let fd = reader.finish().unwrap();
            assert_ne!(
                unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                0
            );
            let mut endpoint = UnixStream::from_std(fd.into()).unwrap();
            endpoint.write_all(b"r").await.unwrap();
            assert_eq!(b.read_u8().await.unwrap(), b'r');
            drop(endpoint);
            assert_eq!(reader.read_u8().await.unwrap(), b'y');
            assert!(reader.finish().is_none());
            assert_eq!(b.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(writer, read);
    }
    #[tokio::test]
    async fn rights_closed_peer_is_endpoint_eof_not_control_failure() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let (a, b) = UnixStream::pair().unwrap();
        send(&tx, b"a", &[a.as_raw_fd()]).unwrap();
        drop((a, b));
        tx.write_all(b"b").await.unwrap();
        let mut reader = ControlReader::new(&rx);
        assert_eq!(reader.read_u8().await.unwrap(), b'a');
        let mut data = UnixStream::from_std(reader.finish().unwrap().into()).unwrap();
        assert_eq!(data.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(reader.read_u8().await.unwrap(), b'b');
        assert!(reader.finish().is_none());
    }
    #[tokio::test]
    async fn rights_reject_duplicate_and_mid_frame() {
        for duplicate in [true, false] {
            let (mut tx, rx) = UnixStream::pair().unwrap();
            let (a, mut b) = UnixStream::pair().unwrap();
            let mut reader = ControlReader::new(&rx);
            if !duplicate {
                tx.write_all(b"x").await.unwrap();
                reader.read_u8().await.unwrap();
            }
            let fds = [a.as_raw_fd(); 2];
            send(&tx, b"x", &fds[..if duplicate { 2 } else { 1 }]).unwrap();
            drop(a);
            assert_eq!(
                reader.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(b.read(&mut [0]).await.unwrap(), 0);
        }
    }
}

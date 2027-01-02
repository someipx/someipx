//! Native local IPC boundary. The Application API is identical on all targets.
use super::{Error, ErrorCode};
use std::path::Path;

#[cfg(unix)]
pub type Stream = tokio::net::UnixStream;
#[cfg(windows)]
pub type Stream = tokio::net::windows::named_pipe::NamedPipeClient;

#[cfg(unix)]
pub use someipx_ipc::local_auth::PeerIdentity;

#[cfg(unix)]
pub async fn connect(path: &Path) -> Result<Stream, Error> {
    let stream = Stream::connect(path)
        .await
        .inspect_err(|e| {
            static IPC_CONNECT_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = IPC_CONNECT_RATE.check() {
                someipx_observability::warn(
                    "sdk.ipc",
                    format_args!(
                        "stage=connect endpoint={path:?} io={:?}{}",
                        e.kind(),
                        someipx_observability::Suppressed(suppressed)
                    ),
                );
            }
        })
        .map_err(super::io_error)?;
    someipx_ipc::local_auth::ensure_cloexec(&stream).map_err(super::io_error)?;
    someipx_ipc::disable_sigpipe(&stream).map_err(super::io_error)?;
    Ok(stream)
}
#[cfg(windows)]
pub async fn connect(_path: &Path) -> Result<Stream, Error> {
    Err(Error::new(
        ErrorCode::Unsupported,
        "Windows Named Pipe IPC backend is not implemented",
    ))
}
#[cfg(unix)]
pub fn peer_identity(stream: &Stream) -> Result<PeerIdentity, Error> {
    someipx_ipc::local_auth::peer_identity(stream).map_err(super::io_error)
}
#[cfg(unix)]
pub fn verify_peer_identity(control: &PeerIdentity, data: &Stream) -> Result<(), Error> {
    let data_id = peer_identity(data)?;
    if !someipx_ipc::local_auth::verify_peer_identity(control, &data_id) {
        return Err(Error::new(
            ErrorCode::NotOwner,
            "IPC peer identity mismatch",
        ));
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unavailable_backend_rejects_connect_without_hiding_application_api() {
        use crate::{Application, Config};
        let config = Config::from_toml("schema_version=1").unwrap();
        let result = Application::connect("someipx", "observer", config).await;
        assert!(matches!(result,Err(error) if error.code == ErrorCode::Unsupported));
    }
}

#[cfg(unix)]
pub(super) async fn write_message_async<T: someipx_ipc::BinaryMessage>(
    stream: &mut Stream,
    value: &T,
    lane: someipx_ipc::Lane,
    max: usize,
) -> std::io::Result<()> {
    let mut writer = someipx_ipc::NoSigpipeWriter(stream);
    someipx_ipc::write_message_async(&mut writer, value, lane, max).await
}
#[cfg(windows)]
pub(super) async fn write_message_async<T: someipx_ipc::BinaryMessage>(
    stream: &mut Stream,
    value: &T,
    lane: someipx_ipc::Lane,
    max: usize,
) -> std::io::Result<()> {
    someipx_ipc::write_message_async(stream, value, lane, max).await
}

/// Async local IPC socket owned by the Tokio executor.
pub(super) struct Output(pub(super) Stream);
impl From<Stream> for Output {
    fn from(s: Stream) -> Self {
        Self(s)
    }
}
impl Output {
    #[cfg(unix)]
    pub(super) fn from_std_unix(socket: std::os::unix::net::UnixStream) -> Result<Self, Error> {
        someipx_ipc::disable_sigpipe(&socket).map_err(super::io_error)?;
        socket.set_nonblocking(true).map_err(super::io_error)?;
        Stream::from_std(socket).map(Self).map_err(super::io_error)
    }
    #[cfg(unix)]
    pub(super) fn shutdown_both(&self) {
        use std::os::fd::AsRawFd;
        // SAFETY: `self.0` owns a live socket descriptor; `shutdown` is thread-safe.
        unsafe {
            let _ = libc::shutdown(self.0.as_raw_fd(), libc::SHUT_RDWR);
        }
    }
    pub(super) async fn writable(&self) -> std::io::Result<()> {
        self.0.writable().await
    }
    #[cfg(unix)]
    pub(super) async fn wait_eof(&self) -> std::io::Result<()> {
        let mut byte = [0u8; 1];
        loop {
            self.0.readable().await?;
            match self.0.try_read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected bytes on unidirectional event socket",
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }
    pub(super) fn try_write_vectored(
        &self,
        parts: &[std::io::IoSlice<'_>],
    ) -> std::io::Result<usize> {
        #[cfg(unix)]
        {
            someipx_ipc::try_write_vectored_nosigpipe(&self.0, parts)
        }
        #[cfg(windows)]
        {
            self.0.try_write_vectored(parts)
        }
    }
}
pub(super) struct Reader(pub(super) std::sync::Arc<Output>);
impl tokio::io::AsyncRead for Reader {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            std::task::ready!(self.0.0.poll_read_ready(cx))?;
            match self.0.0.try_read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

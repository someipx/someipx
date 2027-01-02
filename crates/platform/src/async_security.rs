//! Reactor-driven TLS; no blocking socket waits and no blocking-pool adapters.
use openssl::ssl::{self, ErrorCode, ShutdownResult, Ssl, SslAcceptor, SslContext, SslRef};
use std::{
    cell::RefCell,
    future,
    io::{self, IoSlice, Read, Write},
    net::SocketAddr,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub type ClientContext = SslContext;
pub type ServerContext = SslAcceptor;

/// Maximum plaintext chunk passed to a single `SSL_write_ex` call so OpenSSL
/// emits at most one TLS record (~16.4 KiB ciphertext) into `AsyncBio.outbound`.
const MAX_TLS_PLAIN_CHUNK: usize = 16 * 1024;

fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[derive(Debug)]
struct AsyncBio {
    stream: tokio::net::TcpStream,
    context: usize,
    /// When `true` (active data-plane split mode), `Write::write` buffers one
    /// complete encrypted TLS record in `outbound` instead of returning
    /// `WouldBlock` mid-record into OpenSSL. That guarantees `SSL_write_ex`
    /// never leaves `SSL` in `SSL_ERROR_WANT_WRITE`, allowing concurrent
    /// `SSL_read_ex` calls to drain `SO_RCVBUF` without violating OpenSSL's
    /// `SSL_get_error(3)` state-machine contract or deadlocking full-duplex TCP.
    buffer_writes: bool,
    outbound: Vec<u8>,
    outbound_pos: usize,
    polled_read: bool,
    polled_write: bool,
}

impl AsyncBio {
    fn new(stream: tokio::net::TcpStream) -> Self {
        Self {
            stream,
            context: 0,
            buffer_writes: false,
            outbound: Vec::new(),
            outbound_pos: 0,
            polled_read: false,
            polled_write: false,
        }
    }

    fn has_pending_outbound(&self) -> bool {
        self.outbound_pos < self.outbound.len()
    }

    fn clear_outbound(&mut self) {
        self.outbound.clear();
        self.outbound_pos = 0;
        if self.outbound.capacity() > 32 * 1024 {
            self.outbound.shrink_to(18 * 1024);
        }
    }

    fn poll_flush_outbound(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.outbound_pos < self.outbound.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.stream).poll_write(cx, &self.outbound[self.outbound_pos..])
            )?;
            if n == 0 {
                self.clear_outbound();
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TLS socket write returned zero",
                )));
            }
            self.outbound_pos += n;
        }
        self.clear_outbound();
        Poll::Ready(Ok(()))
    }

    /// Opportunistically drain any control/alert bytes emitted during `SSL_read_ex`
    /// without touching `TcpStream`'s registered async write waker.
    fn try_flush_outbound_nonblocking(&mut self) -> io::Result<bool> {
        while self.outbound_pos < self.outbound.len() {
            match self.stream.try_write(&self.outbound[self.outbound_pos..]) {
                Ok(0) => {
                    self.clear_outbound();
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS socket write returned zero",
                    ));
                }
                Ok(n) => self.outbound_pos += n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.clear_outbound();
                    return Err(e);
                }
            }
        }
        self.clear_outbound();
        Ok(true)
    }

    /// # Safety
    ///
    /// Must only be called while `self.context` points to a live `Context<'_>`
    /// installed by `with_stream_context` on the current stack frame.
    unsafe fn parts(&mut self) -> (Pin<&mut tokio::net::TcpStream>, &mut Context<'_>) {
        debug_assert_ne!(self.context, 0);
        let stream = Pin::new(&mut self.stream);
        let cx = unsafe { &mut *(self.context as *mut Context<'_>) };
        (stream, cx)
    }
}

impl Read for AsyncBio {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.polled_read = true;
        let (stream, cx) = unsafe { self.parts() };
        let mut read_buf = ReadBuf::new(buf);
        match stream.poll_read(cx, &mut read_buf)? {
            Poll::Ready(()) => Ok(read_buf.filled().len()),
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}

impl Write for AsyncBio {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.buffer_writes {
            self.outbound.extend_from_slice(buf);
            return Ok(buf.len());
        }
        self.polled_write = true;
        let (stream, cx) = unsafe { self.parts() };
        match stream.poll_write(cx, buf) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buffer_writes {
            return Ok(());
        }
        self.polled_write = true;
        let (stream, cx) = unsafe { self.parts() };
        match stream.poll_flush(cx) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }
}

struct ContextReset(*mut usize);
impl Drop for ContextReset {
    fn drop(&mut self) {
        // SAFETY: `self.0` points to `AsyncBio.context` for the duration of `with_stream_context`.
        unsafe {
            *self.0 = 0;
            openssl_sys::ERR_clear_error();
        }
    }
}

fn with_stream_context<R>(
    ssl: &mut ssl::SslStream<AsyncBio>,
    cx: &mut Context<'_>,
    f: impl FnOnce(&mut ssl::SslStream<AsyncBio>) -> R,
) -> (R, bool, bool) {
    // OpenSSL's `SSL_get_error(3)` inspects the current OS thread's error queue
    // before checking BIO retry flags; clear any stale error left by unrelated
    // crypto/DTLS calls on the same reactor thread so `WouldBlock` never turns
    // into a bogus `SSL_ERROR_SSL`.
    unsafe {
        openssl_sys::ERR_clear_error();
    }
    {
        let bio = ssl.get_mut();
        bio.polled_read = false;
        bio.polled_write = false;
        bio.context = std::ptr::from_mut(cx) as usize;
    }
    let _reset = ContextReset(&raw mut ssl.get_mut().context);
    let out = f(ssl);
    let bio = ssl.get_ref();
    (out, bio.polled_read, bio.polled_write)
}

fn poll_handshake<T>(res: Result<T, ssl::Error>) -> Poll<Result<T, ssl::Error>> {
    match res {
        Ok(v) => Poll::Ready(Ok(v)),
        Err(e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

fn ssl_to_io_error(e: ssl::Error) -> io::Error {
    e.into_io_error().unwrap_or_else(io::Error::other)
}

#[derive(Debug)]
pub struct TlsStream(ssl::SslStream<AsyncBio>);

impl TlsStream {
    fn new(ssl: Ssl, socket: tokio::net::TcpStream) -> io::Result<Self> {
        ssl::SslStream::new(ssl, AsyncBio::new(socket))
            .map(Self)
            .map_err(error)
    }

    pub fn ssl(&self) -> &SslRef {
        self.0.ssl()
    }

    pub fn get_ref(&self) -> &tokio::net::TcpStream {
        &self.0.get_ref().stream
    }

    async fn connect(&mut self) -> Result<(), ssl::Error> {
        future::poll_fn(|cx| {
            with_stream_context(&mut self.0, cx, |s| poll_handshake(s.connect())).0
        })
        .await
    }

    async fn accept(&mut self) -> Result<(), ssl::Error> {
        future::poll_fn(|cx| with_stream_context(&mut self.0, cx, |s| poll_handshake(s.accept())).0)
            .await
    }
}

struct SharedTls<G> {
    // Field order matters: `ssl` drops before `_guard` so any `ClientId` lease
    // outlives the underlying TCP socket and TLS state.
    ssl: ssl::SslStream<AsyncBio>,
    /// Reusable plaintext coalescing buffer for `poll_write_vectored`, capped
    /// at `MAX_TLS_PLAIN_CHUNK` so multiple `IoSlice`s encrypt into one record.
    plain_staging: Vec<u8>,
    /// Plaintext byte count already encrypted into `AsyncBio.outbound` by the
    /// current `poll_write` / `poll_write_vectored` operation and waiting for
    /// `outbound` to finish flushing to `TcpStream`.
    pending_accepted: usize,
    /// Set only if `SSL_write_ex` yielded `WANT_READ` (rare post-handshake read).
    write_waiting_on_read: bool,
    shutdown_sent: bool,
    reader_waker: Option<Waker>,
    writer_waker: Option<Waker>,
    _guard: G,
}

pub struct TlsReadHalf<G = ()> {
    shared: Rc<RefCell<SharedTls<G>>>,
}

pub struct TlsWriteHalf<G = ()> {
    shared: Rc<RefCell<SharedTls<G>>>,
}

/// Split an established `TlsStream` into concurrent reader and writer halves
/// sharing a single-reactor-thread `Rc<RefCell<_>>`.
///
/// Outbound TLS records are encrypted atomically one `<= 16 KiB` record at a
/// time into `AsyncBio.outbound` and flushed directly to `TcpStream`, so
/// `SSL_write_ex` never stalls in `SSL_ERROR_WANT_WRITE`. That prevents both
/// OpenSSL state-machine corruption (`SSL_read_ex` called during `WANT_WRITE`)
/// and full-duplex TCP socket-buffer deadlocks under saturation.
pub fn split_tls<G>(mut stream: TlsStream, guard: G) -> (TlsReadHalf<G>, TlsWriteHalf<G>) {
    stream.0.get_mut().buffer_writes = true;
    let shared = Rc::new(RefCell::new(SharedTls {
        ssl: stream.0,
        plain_staging: Vec::new(),
        pending_accepted: 0,
        write_waiting_on_read: false,
        shutdown_sent: false,
        reader_waker: None,
        writer_waker: None,
        _guard: guard,
    }));
    (
        TlsReadHalf {
            shared: Rc::clone(&shared),
        },
        TlsWriteHalf { shared },
    )
}

impl<G> Drop for TlsReadHalf<G> {
    fn drop(&mut self) {
        let wake = self.shared.borrow_mut().writer_waker.take();
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl<G> Drop for TlsWriteHalf<G> {
    fn drop(&mut self) {
        let wake = {
            let mut state = self.shared.borrow_mut();
            state.write_waiting_on_read = false;
            state.reader_waker.take()
        };
        if let Some(waker) = wake {
            waker.wake();
        }
    }
}

impl<G> AsyncRead for TlsReadHalf<G> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.shared.borrow_mut();
        if state.write_waiting_on_read {
            state.reader_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let result = with_stream_context(&mut state.ssl, cx, |s| {
            loop {
                unsafe { openssl_sys::ERR_clear_error() };
                // SAFETY: `ssl_read_uninit` does not de-initialize `buf` and initializes `0..n`.
                match s.ssl_read_uninit(unsafe { buf.unfilled_mut() }) {
                    Ok(n) => {
                        unsafe { buf.assume_init(n) };
                        buf.advance(n);
                        return Poll::Ready(Ok(()));
                    }
                    Err(ref e)
                        if e.code() == ErrorCode::ZERO_RETURN
                            || (e.code() == ErrorCode::SYSCALL && e.io_error().is_none()) =>
                    {
                        return Poll::Ready(Ok(()));
                    }
                    Err(ref e) if e.code() == ErrorCode::WANT_READ && e.io_error().is_none() => {}
                    Err(ref e)
                        if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) =>
                    {
                        return Poll::Pending;
                    }
                    Err(e) => return Poll::Ready(Err(ssl_to_io_error(e))),
                }
            }
        })
        .0;

        // If `SSL_read_ex` queued any control/alert bytes into `outbound` while
        // no writer flush is in flight, try a non-blocking drain without
        // clobbering `TcpStream`'s write waker.
        let mut wake_writer = None;
        if state.pending_accepted == 0 && state.ssl.get_ref().has_pending_outbound() {
            match state.ssl.get_mut().try_flush_outbound_nonblocking() {
                Ok(true) => {}
                Ok(false) => wake_writer = state.writer_waker.take(),
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        if result.is_pending() {
            state.reader_waker = Some(cx.waker().clone());
        } else {
            state.reader_waker = None;
        }
        drop(state);
        if let Some(waker) = wake_writer {
            waker.wake();
        }
        result
    }
}

impl<G> AsyncWrite for TlsWriteHalf<G> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.poll_write_vectored(cx, &[IoSlice::new(buf)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut non_empty = bufs.iter().map(|s| &**s).filter(|s| !s.is_empty());
        let Some(first) = non_empty.next() else {
            return Poll::Ready(Ok(0));
        };
        let second = non_empty.next();

        let mut state_guard = self.shared.borrow_mut();
        let mut wake_reader = None;
        let outcome = loop {
            let state = &mut *state_guard;
            if state.ssl.get_ref().has_pending_outbound() {
                match state.ssl.get_mut().poll_flush_outbound(cx) {
                    Poll::Pending => {
                        state.writer_waker = Some(cx.waker().clone());
                        break Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        state.pending_accepted = 0;
                        state.writer_waker = None;
                        break Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
            if state.pending_accepted > 0 {
                let accepted = std::mem::replace(&mut state.pending_accepted, 0);
                state.writer_waker = None;
                break Poll::Ready(Ok(accepted));
            }

            // Zero-copy when a single non-empty slice or a full-record first slice
            // is provided; otherwise coalesce consecutive slices up to one TLS
            // record into `plain_staging` so header+payload share a single record.
            let chunk: &[u8] = match second {
                None => &first[..first.len().min(MAX_TLS_PLAIN_CHUNK)],
                Some(_) if first.len() >= MAX_TLS_PLAIN_CHUNK => &first[..MAX_TLS_PLAIN_CHUNK],
                Some(second_slice) => {
                    let mut target = first
                        .len()
                        .saturating_add(second_slice.len())
                        .min(MAX_TLS_PLAIN_CHUNK);
                    if target < MAX_TLS_PLAIN_CHUNK {
                        for slice in non_empty.clone() {
                            target = target.saturating_add(slice.len()).min(MAX_TLS_PLAIN_CHUNK);
                            if target == MAX_TLS_PLAIN_CHUNK {
                                break;
                            }
                        }
                    }
                    state.plain_staging.clear();
                    state.plain_staging.reserve(target);
                    state.plain_staging.extend_from_slice(first);
                    let mut remaining = MAX_TLS_PLAIN_CHUNK - first.len();
                    for slice in std::iter::once(second_slice).chain(non_empty.clone()) {
                        let take = slice.len().min(remaining);
                        state.plain_staging.extend_from_slice(&slice[..take]);
                        remaining -= take;
                        if remaining == 0 {
                            break;
                        }
                    }
                    &state.plain_staging
                }
            };

            let (write_res, polled_read, _) = with_stream_context(&mut state.ssl, cx, |s| {
                loop {
                    unsafe { openssl_sys::ERR_clear_error() };
                    match s.ssl_write(chunk) {
                        Ok(n) => return Poll::Ready(Ok(n)),
                        Err(ref e)
                            if e.code() == ErrorCode::WANT_READ && e.io_error().is_none() => {}
                        Err(ref e)
                            if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) =>
                        {
                            return Poll::Pending;
                        }
                        Err(e) => return Poll::Ready(Err(ssl_to_io_error(e))),
                    }
                }
            });

            match write_res {
                Poll::Ready(Ok(n)) => {
                    let was_waiting_read =
                        std::mem::replace(&mut state.write_waiting_on_read, false);
                    state.pending_accepted = n;
                    if was_waiting_read || polled_read {
                        wake_reader = state.reader_waker.take().or(wake_reader);
                    }
                    // Loop to immediately flush `outbound` to `TcpStream` before returning `Ok(n)`.
                }
                Poll::Ready(Err(e)) => {
                    let was_waiting_read =
                        std::mem::replace(&mut state.write_waiting_on_read, false);
                    state.writer_waker = None;
                    if was_waiting_read || polled_read {
                        wake_reader = state.reader_waker.take().or(wake_reader);
                    }
                    break Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    state.write_waiting_on_read = true;
                    state.writer_waker = Some(cx.waker().clone());
                    break Poll::Pending;
                }
            }
        };
        drop(state_guard);
        if let Some(waker) = wake_reader {
            waker.wake();
        }
        outcome
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.borrow_mut();
        match state.ssl.get_mut().poll_flush_outbound(cx) {
            Poll::Pending => {
                state.writer_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(res) => {
                state.writer_waker = None;
                Poll::Ready(res)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.shared.borrow_mut();
        let mut wake_reader = None;
        if state.ssl.get_ref().has_pending_outbound() {
            match state.ssl.get_mut().poll_flush_outbound(cx) {
                Poll::Pending => {
                    state.writer_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if !state.shutdown_sent {
            let (res, polled_read, _) = with_stream_context(&mut state.ssl, cx, |s| s.shutdown());
            match res {
                Ok(ShutdownResult::Sent | ShutdownResult::Received) => {
                    state.shutdown_sent = true;
                }
                Err(ref e)
                    if e.code() == ErrorCode::ZERO_RETURN
                        || (e.code() == ErrorCode::SYSCALL && e.io_error().is_none()) =>
                {
                    state.shutdown_sent = true;
                }
                Err(ref e) if matches!(e.code(), ErrorCode::WANT_READ | ErrorCode::WANT_WRITE) => {
                    // With `buffer_writes = true`, the `close_notify` alert was already
                    // buffered into `outbound` even if OpenSSL returned `WANT_READ`
                    // waiting for the peer's reciprocal `close_notify`.
                    if state.ssl.get_ref().has_pending_outbound() {
                        state.shutdown_sent = true;
                    } else {
                        state.write_waiting_on_read = true;
                        state.writer_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                }
                Err(e) => {
                    state.write_waiting_on_read = false;
                    if polled_read {
                        wake_reader = state.reader_waker.take();
                    }
                    drop(state);
                    if let Some(waker) = wake_reader {
                        waker.wake();
                    }
                    return Poll::Ready(Err(ssl_to_io_error(e)));
                }
            }
            state.write_waiting_on_read = false;
            if polled_read {
                wake_reader = state.reader_waker.take();
            }
            if state.ssl.get_ref().has_pending_outbound() {
                match state.ssl.get_mut().poll_flush_outbound(cx) {
                    Poll::Pending => {
                        state.writer_waker = Some(cx.waker().clone());
                        drop(state);
                        if let Some(waker) = wake_reader {
                            waker.wake();
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        drop(state);
                        if let Some(waker) = wake_reader {
                            waker.wake();
                        }
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {}
                }
            }
        }
        state.writer_waker = None;
        let res = Pin::new(&mut state.ssl.get_mut().stream).poll_shutdown(cx);
        drop(state);
        if let Some(waker) = wake_reader {
            waker.wake();
        }
        res
    }
}

fn handshake_error(stream: &TlsStream, e: impl std::fmt::Display) -> io::Error {
    match crate::security_material::format_verify_error(stream.ssl().verify_result()) {
        Some(verify) => io::Error::other(format!("{e} (verify={verify})")),
        None => io::Error::other(e.to_string()),
    }
}

pub fn client_context(
    trust: &crate::security_material::TrustMaterial,
    identity: Option<&crate::security_material::IdentityMaterial>,
) -> io::Result<ClientContext> {
    crate::security_material::tls_client_context(trust, identity)
}

pub async fn tls_connect_bound_with_context(
    local: SocketAddr,
    interface: &str,
    tuning: someipx_config::SocketTuning,
    addr: SocketAddr,
    server_name: &str,
    context: &ClientContext,
    timeout: Duration,
) -> io::Result<TlsStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let ssl = crate::security_material::verified_client_ssl(context, server_name)?;
    let socket = crate::bind_async_tcp_client(local, interface, tuning)?;
    let socket = tokio::time::timeout_at(deadline, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS connect deadline"))??;
    crate::configure_async_tcp_stream(&socket, tuning)?;
    let mut stream = TlsStream::new(ssl, socket)?;
    let connect_result = tokio::time::timeout_at(deadline, stream.connect())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake deadline"))?;
    if let Err(e) = connect_result {
        return Err(handshake_error(&stream, e));
    }
    Ok(stream)
}

pub async fn tls_accept(
    acceptor: &SslAcceptor,
    socket: tokio::net::TcpStream,
    tuning: someipx_config::SocketTuning,
    timeout: Duration,
) -> io::Result<TlsStream> {
    crate::configure_async_tcp_stream(&socket, tuning)?;
    let ssl = Ssl::new(acceptor.context()).map_err(error)?;
    let mut stream = TlsStream::new(ssl, socket)?;
    let accept_result = tokio::time::timeout(timeout, stream.accept())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake deadline"))?;
    if let Err(e) = accept_result {
        return Err(handshake_error(&stream, e));
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_material::{IdentityMaterial, TrustMaterial, tls_acceptor};
    use foreign_types::ForeignType;
    use openssl::{
        asn1::Asn1Time,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
    };
    use someipx_config::{SocketBufferSizes, SocketQos, SocketTuning};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "current_thread")]
    async fn split_tls_preserves_full_duplex_framing_under_backpressure() {
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else if cfg!(target_os = "linux") {
            "lo"
        } else {
            return;
        };
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert_pem = builder.build().to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();

        let trust = TrustMaterial::from_pem(&cert_pem, None).unwrap();
        let id = IdentityMaterial::from_pem(&cert_pem, &key_pem).unwrap();
        let client_ctx = client_context(&trust, Some(&id)).unwrap();
        let server_ctx = tls_acceptor(&id, None).unwrap();

        let small_tuning = SocketTuning::new(
            SocketBufferSizes {
                receive: Some(4096),
                send: Some(4096),
            },
            SocketQos::default(),
        );
        let raw_listener =
            crate::bind_domain_tcp("127.0.0.1:0".parse().unwrap(), iface, small_tuning).unwrap();
        raw_listener.set_nonblocking(true).unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let listener = tokio::net::TcpListener::from_std(raw_listener).unwrap();

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let server_accept = async {
                    let (sock, _) = listener.accept().await.unwrap();
                    tls_accept(&server_ctx, sock, small_tuning, Duration::from_secs(3))
                        .await
                        .unwrap()
                };
                let client_connect = tls_connect_bound_with_context(
                    "127.0.0.1:0".parse().unwrap(),
                    iface,
                    small_tuning,
                    addr,
                    "localhost",
                    &client_ctx,
                    Duration::from_secs(3),
                );
                let (s_tls, c_tls) = tokio::join!(server_accept, client_connect);
                let c_tls = c_tls.unwrap();

                let (mut c_rd, mut c_wr) = split_tls(c_tls, ());
                let (mut s_rd, mut s_wr) = split_tls(s_tls, ());

                // Poison the current thread's OpenSSL error queue (simulating an
                // aborted handshake `SSL_shutdown` on another socket sharing the
                // reactor thread) and verify an idle `TlsReadHalf::poll_read`
                // still yields `Poll::Pending` rather than `SSL_ERROR_SSL`.
                unsafe extern "C" {
                    fn ERR_peek_error() -> libc::c_ulong;
                }
                let unstarted = Ssl::new(&client_ctx).unwrap();
                unsafe {
                    let rc = openssl_sys::SSL_shutdown(unstarted.as_ptr());
                    assert!(rc < 0);
                    assert_ne!(ERR_peek_error(), 0);
                }
                future::poll_fn(|cx| {
                    let mut probe = [0u8; 16];
                    let mut rb = ReadBuf::new(&mut probe);
                    assert!(Pin::new(&mut s_rd).poll_read(cx, &mut rb).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(unsafe { openssl_sys::ERR_get_error() }, 0);

                let rounds = 96usize;
                let frame_len = 8192usize;
                let c_send = tokio::task::spawn_local(async move {
                    for i in 0..rounds {
                        let data = vec![(i & 0xff) as u8; frame_len];
                        c_wr.write_all(&data).await.unwrap();
                    }
                    c_wr.shutdown().await.unwrap();
                });
                let s_send = tokio::task::spawn_local(async move {
                    for i in 0..rounds {
                        let data = vec![((i ^ 0x5a) & 0xff) as u8; frame_len];
                        s_wr.write_all(&data).await.unwrap();
                    }
                    s_wr.shutdown().await.unwrap();
                });
                let c_recv = tokio::task::spawn_local(async move {
                    let mut buf = vec![0u8; frame_len];
                    for i in 0..rounds {
                        c_rd.read_exact(&mut buf).await.unwrap();
                        assert!(buf.iter().all(|&b| b == ((i ^ 0x5a) & 0xff) as u8));
                    }
                    let mut eof = [0u8; 1];
                    assert_eq!(c_rd.read(&mut eof).await.unwrap(), 0);
                });
                let s_recv = tokio::task::spawn_local(async move {
                    let mut buf = vec![0u8; frame_len];
                    for i in 0..rounds {
                        s_rd.read_exact(&mut buf).await.unwrap();
                        assert!(buf.iter().all(|&b| b == (i & 0xff) as u8));
                    }
                    let mut eof = [0u8; 1];
                    assert_eq!(s_rd.read(&mut eof).await.unwrap(), 0);
                });
                let (a, b, c, d) = tokio::join!(c_send, s_send, c_recv, s_recv);
                a.unwrap();
                b.unwrap();
                c.unwrap();
                d.unwrap();
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn split_tls_write_vectored_coalesces_and_preserves_exact_byte_accounting() {
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else if cfg!(target_os = "linux") {
            "lo"
        } else {
            return;
        };
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .dns("localhost")
            .ip("127.0.0.1")
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(san).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert_pem = builder.build().to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();

        let trust = TrustMaterial::from_pem(&cert_pem, None).unwrap();
        let id = IdentityMaterial::from_pem(&cert_pem, &key_pem).unwrap();
        let client_ctx = client_context(&trust, Some(&id)).unwrap();
        let server_ctx = tls_acceptor(&id, None).unwrap();

        let small_tuning = SocketTuning::new(
            SocketBufferSizes {
                receive: Some(4096),
                send: Some(4096),
            },
            SocketQos::default(),
        );
        let raw_listener =
            crate::bind_domain_tcp("127.0.0.1:0".parse().unwrap(), iface, small_tuning).unwrap();
        raw_listener.set_nonblocking(true).unwrap();
        let addr = raw_listener.local_addr().unwrap();
        let listener = tokio::net::TcpListener::from_std(raw_listener).unwrap();

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let server_accept = async {
                    let (sock, _) = listener.accept().await.unwrap();
                    tls_accept(&server_ctx, sock, small_tuning, Duration::from_secs(3))
                        .await
                        .unwrap()
                };
                let client_connect = tls_connect_bound_with_context(
                    "127.0.0.1:0".parse().unwrap(),
                    iface,
                    small_tuning,
                    addr,
                    "localhost",
                    &client_ctx,
                    Duration::from_secs(3),
                );
                let (s_tls, c_tls) = tokio::join!(server_accept, client_connect);
                let (_c_rd, mut c_wr) = split_tls(c_tls.unwrap(), ());
                let (mut s_rd, _s_wr) = split_tls(s_tls, ());

                assert!(c_wr.is_write_vectored());
                // Empty slices return 0 without staging.
                assert_eq!(c_wr.write_vectored(&[]).await.unwrap(), 0);
                assert_eq!(
                    c_wr.write_vectored(&[IoSlice::new(&[]), IoSlice::new(&[])])
                        .await
                        .unwrap(),
                    0
                );

                // Build a deterministic stream exercising:
                // 1) coalesced header + payload with interspersed empty slices (< 16 KiB)
                // 2) coalesced slices spanning past MAX_TLS_PLAIN_CHUNK (16 KiB + 4 KiB)
                // 3) single slice >= MAX_TLS_PLAIN_CHUNK (zero-copy direct pass)
                let hdr = [0x11u8; 16];
                let mid = [0x22u8; 100];
                let tail = [0x33u8; 50];
                let big_part = vec![0x44u8; MAX_TLS_PLAIN_CHUNK + 4096];
                let huge_single = vec![0x55u8; MAX_TLS_PLAIN_CHUNK + 512];

                let mut expected = Vec::new();
                expected.extend_from_slice(&hdr);
                expected.extend_from_slice(&mid);
                expected.extend_from_slice(&tail);
                expected.extend_from_slice(&hdr);
                expected.extend_from_slice(&big_part);
                expected.extend_from_slice(&huge_single);
                let expected_len = expected.len();

                let writer = tokio::task::spawn_local(async move {
                    // 1) Coalesced small slices -> exact total 166 bytes in one call.
                    let n = c_wr
                        .write_vectored(&[
                            IoSlice::new(&[]),
                            IoSlice::new(&hdr),
                            IoSlice::new(&[]),
                            IoSlice::new(&mid),
                            IoSlice::new(&tail),
                        ])
                        .await
                        .unwrap();
                    assert_eq!(n, hdr.len() + mid.len() + tail.len());

                    // 2) Coalesced slices exceeding MAX_TLS_PLAIN_CHUNK under backpressure.
                    let mut slices = [IoSlice::new(&hdr), IoSlice::new(&big_part)];
                    let mut rem: &mut [IoSlice<'_>] = &mut slices;
                    let mut sent = 0usize;
                    while !rem.is_empty() {
                        let n = c_wr.write_vectored(rem).await.unwrap();
                        assert!(n > 0 && n <= MAX_TLS_PLAIN_CHUNK);
                        sent += n;
                        IoSlice::advance_slices(&mut rem, n);
                    }
                    assert_eq!(sent, hdr.len() + big_part.len());

                    // 3) Single slice >= MAX_TLS_PLAIN_CHUNK (zero-copy direct chunking).
                    let mut off = 0usize;
                    while off < huge_single.len() {
                        let n = c_wr
                            .write_vectored(&[IoSlice::new(&huge_single[off..])])
                            .await
                            .unwrap();
                        assert!(n > 0 && n <= MAX_TLS_PLAIN_CHUNK);
                        off += n;
                    }
                    c_wr.shutdown().await.unwrap();
                });

                let reader = tokio::task::spawn_local(async move {
                    let mut received = vec![0u8; expected_len];
                    s_rd.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, expected);
                    let mut eof = [0u8; 1];
                    assert_eq!(s_rd.read(&mut eof).await.unwrap(), 0);
                });

                let (w, r) = tokio::join!(writer, reader);
                w.unwrap();
                r.unwrap();
            })
            .await;
    }
}

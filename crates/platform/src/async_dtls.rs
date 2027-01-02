//! Native DTLS datagram BIO driven by Tokio readiness, RFC 6347 stateless
//! cookie exchange (`DTLSv1_listen`), and OpenSSL retransmit deadlines.
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    error::ErrorStack,
    hash::MessageDigest,
    memcmp,
    pkey::PKey,
    rand::rand_bytes,
    sign::Signer,
    ssl::{Ssl, SslContext, SslMethod, SslOptions, SslRef, SslVerifyMode, SslVersion},
};
use openssl_sys as ffi;
use std::{
    cell::{Cell, RefCell},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::{Instant, sleep_until},
};
const BIO_CTRL_DGRAM_SET_CONNECTED: libc::c_int = 32;
const BIO_CTRL_DGRAM_GET_PEER: libc::c_int = 46;
const BIO_FLAGS_WRITE: libc::c_int = 0x02;
const BIO_FLAGS_SHOULD_RETRY: libc::c_int = 0x08;
const DTLS_CTRL_GET_TIMEOUT: libc::c_int = 73;
const DTLS_CTRL_HANDLE_TIMEOUT: libc::c_int = 74;
const COOKIE_EPOCH_SECONDS: u64 = 60;
const COOKIE_LEN: usize = 32;
const LISTEN_BURST_LIMIT: usize = 16;

#[repr(C)]
struct BioAddr {
    _private: [u8; 0],
}

unsafe extern "C" {
    fn BIO_new_dgram(fd: libc::c_int, close_flag: libc::c_int) -> *mut ffi::BIO;
    fn BIO_test_flags(b: *const ffi::BIO, flags: libc::c_int) -> libc::c_int;
    fn BIO_ADDR_new() -> *mut BioAddr;
    fn BIO_ADDR_free(ap: *mut BioAddr);
    fn BIO_ADDR_family(ap: *const BioAddr) -> libc::c_int;
    fn BIO_ADDR_rawaddress(ap: *const BioAddr, p: *mut libc::c_void, l: *mut usize) -> libc::c_int;
    fn BIO_ADDR_rawport(ap: *const BioAddr) -> libc::c_ushort;
    fn DTLSv1_listen(s: *mut ffi::SSL, client: *mut BioAddr) -> libc::c_int;
    fn DTLS_get_data_mtu(ssl: *const ffi::SSL) -> usize;
}
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Extract an underlying OS I/O error when OpenSSL reported a syscall failure
/// with an empty crypto error stack; otherwise return the crypto `ErrorStack`.
fn dtls_syscall_error() -> Result<io::Error, ErrorStack> {
    let os_err = io::Error::last_os_error();
    let stack = ErrorStack::get();
    if stack.errors().is_empty() && os_err.raw_os_error().is_some_and(|raw| raw != 0) {
        Ok(os_err)
    } else {
        Err(stack)
    }
}

struct BioAddrGuard(*mut BioAddr);
impl BioAddrGuard {
    fn new() -> io::Result<Self> {
        let ptr = unsafe { BIO_ADDR_new() };
        if ptr.is_null() {
            return Err(error(ErrorStack::get()));
        }
        Ok(Self(ptr))
    }
    fn as_mut_ptr(&mut self) -> *mut BioAddr {
        self.0
    }
    fn to_socket_addr(&self) -> io::Result<SocketAddr> {
        let family = unsafe { BIO_ADDR_family(self.0) };
        let port = u16::from_be(unsafe { BIO_ADDR_rawport(self.0) });
        if family == libc::AF_INET {
            let mut raw = [0u8; 4];
            let mut len = raw.len();
            let ok = unsafe { BIO_ADDR_rawaddress(self.0, raw.as_mut_ptr().cast(), &mut len) };
            if ok != 1 || len != 4 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid IPv4 DTLS peer address",
                ));
            }
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(raw)), port))
        } else if family == libc::AF_INET6 {
            let mut raw = [0u8; 16];
            let mut len = raw.len();
            let ok = unsafe { BIO_ADDR_rawaddress(self.0, raw.as_mut_ptr().cast(), &mut len) };
            if ok != 1 || len != 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid IPv6 DTLS peer address",
                ));
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(raw)), port))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported DTLS peer address family {family}"),
            ))
        }
    }
}
impl Drop for BioAddrGuard {
    fn drop(&mut self) {
        unsafe { BIO_ADDR_free(self.0) };
    }
}

struct CookieSecret {
    secret: [u8; 32],
    origin: StdInstant,
}
impl CookieSecret {
    fn new() -> io::Result<Self> {
        let mut secret = [0u8; 32];
        rand_bytes(&mut secret).map_err(error)?;
        Ok(Self {
            secret,
            origin: StdInstant::now(),
        })
    }
    fn current_epoch(&self) -> u64 {
        self.origin.elapsed().as_secs() / COOKIE_EPOCH_SECONDS
    }
    fn compute_mac(&self, epoch: u64, peer: SocketAddr) -> Result<[u8; 32], ErrorStack> {
        let key = PKey::hmac(&self.secret)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        signer.update(&epoch.to_be_bytes())?;
        match peer {
            SocketAddr::V4(v4) => {
                signer.update(&[4])?;
                signer.update(&v4.ip().octets())?;
                signer.update(&v4.port().to_be_bytes())?;
            }
            SocketAddr::V6(v6) => {
                signer.update(&[6])?;
                signer.update(&v6.ip().octets())?;
                signer.update(&v6.port().to_be_bytes())?;
            }
        }
        let mac = signer.sign_to_vec()?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&mac[..32]);
        Ok(out)
    }
    fn generate(&self, peer: SocketAddr, buf: &mut [u8]) -> Result<usize, ErrorStack> {
        if buf.len() < COOKIE_LEN {
            return Err(ErrorStack::get());
        }
        let epoch = self.current_epoch();
        let mac = self.compute_mac(epoch, peer)?;
        buf[..8].copy_from_slice(&epoch.to_be_bytes());
        buf[8..COOKIE_LEN].copy_from_slice(&mac[..COOKIE_LEN - 8]);
        Ok(COOKIE_LEN)
    }
    fn verify(&self, peer: SocketAddr, cookie: &[u8]) -> bool {
        if cookie.len() != COOKIE_LEN {
            return false;
        }
        let cookie_epoch = u64::from_be_bytes(cookie[..8].try_into().unwrap());
        let now_epoch = self.current_epoch();
        // Accept current and immediately preceding 60 s window to survive epoch boundaries.
        if cookie_epoch > now_epoch || now_epoch - cookie_epoch > 1 {
            return false;
        }
        let Ok(mac) = self.compute_mac(cookie_epoch, peer) else {
            let _ = ErrorStack::get();
            return false;
        };
        memcmp::eq(&cookie[8..COOKIE_LEN], &mac[..COOKIE_LEN - 8])
    }
}

fn peer_from_ssl_bio(ssl: &SslRef) -> Option<SocketAddr> {
    let bio = unsafe { ffi::SSL_get_rbio(ssl.as_ptr()) };
    if bio.is_null() {
        return None;
    }
    let mut addr = BioAddrGuard::new().ok()?;
    let rc = unsafe { ffi::BIO_ctrl(bio, BIO_CTRL_DGRAM_GET_PEER, 0, addr.as_mut_ptr().cast()) };
    if rc <= 0 {
        return None;
    }
    addr.to_socket_addr().ok()
}

/// A client that has passed RFC 6347 stateless cookie verification via
/// `Listener::listen_verified` and is ready to finish the DTLS handshake on a
/// connected per-peer UDP socket.
pub struct VerifiedClient {
    ssl: Ssl,
}

/// Stateless DTLS listener driving `DTLSv1_listen` on an unconnected UDP socket.
/// Invalid datagrams and initial ClientHellos without a valid cookie are handled
/// in-place without allocating per-peer sockets or session slots.
pub struct Listener {
    socket: AsyncFd<UdpSocket>,
    context: Context,
    ssl: Ssl,
}

impl Listener {
    fn make_listen_ssl(context: &Context, fd: libc::c_int) -> io::Result<Ssl> {
        let mut ssl = Ssl::new(context).map_err(error)?;
        ssl.set_accept_state();
        // SAFETY: `fd` is owned by `Listener::socket` and outlives the listen BIO;
        // `BIO_NOCLOSE` (0) ensures freeing the BIO never closes the listener socket.
        unsafe {
            let bio = BIO_new_dgram(fd, 0);
            if bio.is_null() {
                return Err(error(ErrorStack::get()));
            }
            ffi::SSL_set_bio(ssl.as_ptr(), bio, bio);
        }
        Ok(ssl)
    }

    pub fn new(socket: UdpSocket, context: Context) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let fd = socket.as_raw_fd();
        let ssl = Self::make_listen_ssl(&context, fd)?;
        Ok(Self {
            socket: AsyncFd::new(socket)?,
            context,
            ssl,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.get_ref().local_addr()
    }

    /// Wait for a client to complete stateless cookie verification.
    pub async fn listen_verified(&mut self) -> io::Result<(VerifiedClient, SocketAddr)> {
        let mut peer_addr = BioAddrGuard::new()?;
        loop {
            let mut guard = self.socket.readable().await?;
            let mut burst = 0usize;
            loop {
                unsafe { ffi::ERR_clear_error() };
                let rc = unsafe { DTLSv1_listen(self.ssl.as_ptr(), peer_addr.as_mut_ptr()) };
                if rc > 0 {
                    let peer = peer_addr.to_socket_addr()?;
                    let replacement =
                        Self::make_listen_ssl(&self.context, self.socket.as_raw_fd())?;
                    let verified = std::mem::replace(&mut self.ssl, replacement);
                    return Ok((VerifiedClient { ssl: verified }, peer));
                }
                let rbio = unsafe { ffi::SSL_get_rbio(self.ssl.as_ptr()) };
                let wbio = unsafe { ffi::SSL_get_wbio(self.ssl.as_ptr()) };
                let read_retry =
                    !rbio.is_null() && unsafe { BIO_test_flags(rbio, BIO_FLAGS_SHOULD_RETRY) } != 0;
                let write_retry = !wbio.is_null()
                    && unsafe { BIO_test_flags(wbio, BIO_FLAGS_SHOULD_RETRY | BIO_FLAGS_WRITE) }
                        == (BIO_FLAGS_SHOULD_RETRY | BIO_FLAGS_WRITE);
                if rc == 0 {
                    let _ = ErrorStack::get();
                    if write_retry {
                        drop(guard);
                        self.socket.writable().await?.clear_ready();
                        break;
                    }
                    if read_retry {
                        guard.clear_ready();
                        break;
                    }
                    // A datagram was consumed (HelloVerifyRequest sent or invalid
                    // packet ignored). Bound per-wakeup work so a flood cannot
                    // starve other tasks sharing the reactor thread.
                    burst += 1;
                    if burst >= LISTEN_BURST_LIMIT {
                        drop(guard);
                        tokio::task::yield_now().await;
                        break;
                    }
                    continue;
                }
                let code = unsafe { ffi::SSL_get_error(self.ssl.as_ptr(), rc) };
                if code == ffi::SSL_ERROR_WANT_READ || read_retry {
                    unsafe { ffi::ERR_clear_error() };
                    guard.clear_ready();
                    break;
                }
                if code == ffi::SSL_ERROR_WANT_WRITE || write_retry {
                    unsafe { ffi::ERR_clear_error() };
                    drop(guard);
                    self.socket.writable().await?.clear_ready();
                    break;
                }
                if code == ffi::SSL_ERROR_SYSCALL {
                    if let Ok(os_err) = dtls_syscall_error()
                        && matches!(
                            os_err.raw_os_error(),
                            Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL)
                        )
                    {
                        return Err(os_err);
                    }
                } else {
                    unsafe { ffi::ERR_clear_error() };
                }
                // Reset the reusable listen SSL after a fatal/decode error so one
                // malformed peer packet can never poison subsequent handshakes.
                self.ssl = Self::make_listen_ssl(&self.context, self.socket.as_raw_fd())?;
                break;
            }
        }
    }
}

pub type Context = SslContext;
struct Inner {
    ssl: RefCell<Ssl>,
    socket: AsyncFd<UdpSocket>,
    write_gate: tokio::sync::Semaphore,
    failed: Cell<bool>,
    plaintext_budget: usize,
}
/// One shared native SSL association. Each SSL operation borrows only until it
/// returns WANT_READ/WANT_WRITE; no RefCell guard survives an await.
#[derive(Clone)]
pub struct Session {
    inner: Rc<Inner>,
}
impl Session {
    pub async fn connect_with_context(
        socket: UdpSocket,
        peer: SocketAddr,
        server_name: &str,
        context: &Context,
        timeout: Duration,
        mtu: u32,
    ) -> io::Result<Self> {
        let ssl = crate::security_material::verified_client_ssl(context, server_name)?;
        Self::start(ssl, socket, peer, timeout, mtu).await
    }
    pub async fn accept_with_context(
        socket: UdpSocket,
        peer: SocketAddr,
        context: &Context,
        timeout: Duration,
        mtu: u32,
    ) -> io::Result<Self> {
        let mut ssl = Ssl::new(context).map_err(error)?;
        ssl.set_accept_state();
        Self::start(ssl, socket, peer, timeout, mtu).await
    }
    /// Complete a server handshake for a client that already passed stateless
    /// cookie verification in `Listener::listen_verified`, migrating its SSL
    /// state onto a dedicated connected UDP socket.
    pub async fn accept_verified(
        verified: VerifiedClient,
        socket: UdpSocket,
        peer: SocketAddr,
        timeout: Duration,
        mtu: u32,
    ) -> io::Result<Self> {
        Self::start(verified.ssl, socket, peer, timeout, mtu).await
    }
    async fn start(
        mut ssl: Ssl,
        socket: UdpSocket,
        peer: SocketAddr,
        timeout: Duration,
        mtu: u32,
    ) -> io::Result<Self> {
        if timeout.is_zero() || mtu < 256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "positive timeout and MTU >= 256 required",
            ));
        }
        // The caller configures the socket before binding it to the domain.
        socket.connect(peer)?;
        socket.set_nonblocking(true)?;
        // SAFETY: fd is kept alive by socket; BIO_NOCLOSE prevents double-close. SSL
        // takes ownership of the single BIO for both directions and frees it once.
        unsafe {
            let bio = BIO_new_dgram(socket.as_raw_fd(), 0);
            if bio.is_null() {
                return Err(error(ErrorStack::get()));
            }
            let address = socket2::SockAddr::from(peer);
            if ffi::BIO_ctrl(
                bio,
                BIO_CTRL_DGRAM_SET_CONNECTED,
                0,
                address.as_ptr() as *mut _,
            ) <= 0
            {
                ffi::BIO_free_all(bio);
                return Err(error("cannot bind connected datagram BIO"));
            }
            ffi::SSL_set_bio(ssl.as_ptr(), bio, bio);
        }
        ssl.set_mtu(mtu).map_err(error)?;
        let mut session = Self {
            inner: Rc::new(Inner {
                ssl: RefCell::new(ssl),
                socket: AsyncFd::new(socket)?,
                write_gate: tokio::sync::Semaphore::new(1),
                failed: Cell::new(false),
                plaintext_budget: 0,
            }),
        };
        if let Err(err) = session
            .perform(timeout, |ssl| unsafe { ffi::SSL_do_handshake(ssl) })
            .await
        {
            let verify = session.inner.ssl.borrow().verify_result();
            if let Some(reason) = crate::security_material::format_verify_error(verify) {
                return Err(io::Error::new(
                    err.kind(),
                    format!("{err} (verify={reason})"),
                ));
            }
            return Err(err);
        }
        let budget = unsafe { DTLS_get_data_mtu(session.inner.ssl.borrow().as_ptr()) };
        Rc::get_mut(&mut session.inner)
            .expect("unique DTLS session during handshake")
            .plaintext_budget = budget;
        Ok(session)
    }
    async fn perform(
        &self,
        timeout: Duration,
        mut operation: impl FnMut(*mut ffi::SSL) -> i32,
    ) -> io::Result<usize> {
        let mut deadline: Option<Instant> = None;
        loop {
            if self.inner.failed.get() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "DTLS association interrupted during write",
                ));
            }
            let (code, timer) = {
                let ssl = self.inner.ssl.borrow_mut();
                let pointer = ssl.as_ptr();
                unsafe {
                    ffi::ERR_clear_error();
                }
                let result = operation(pointer);
                if result > 0 {
                    return Ok(result as usize);
                }
                let code = unsafe { ffi::SSL_get_error(pointer, result) };
                let timer = if code == ffi::SSL_ERROR_WANT_READ || code == ffi::SSL_ERROR_WANT_WRITE
                {
                    let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
                    if unsafe {
                        ffi::SSL_ctrl(
                            pointer,
                            DTLS_CTRL_GET_TIMEOUT,
                            0,
                            (&mut tv as *mut libc::timeval).cast(),
                        )
                    } > 0
                    {
                        Some(
                            Duration::from_secs(tv.tv_sec.max(0) as u64)
                                + Duration::from_micros(tv.tv_usec.max(0) as u64),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };
                (code, timer)
            };
            if code == ffi::SSL_ERROR_ZERO_RETURN {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DTLS closed"));
            }
            if code != ffi::SSL_ERROR_WANT_READ && code != ffi::SSL_ERROR_WANT_WRITE {
                if code == ffi::SSL_ERROR_SYSCALL {
                    match dtls_syscall_error() {
                        Ok(os_err) => {
                            return Err(io::Error::new(
                                os_err.kind(),
                                format!("DTLS syscall error: {os_err}"),
                            ));
                        }
                        Err(stack) => return Err(error(format!("DTLS failure {code}: {stack}"))),
                    }
                }
                return Err(error(format!("DTLS failure {code}: {}", ErrorStack::get())));
            }
            unsafe {
                ffi::ERR_clear_error();
            }
            let now = Instant::now();
            let deadline = match deadline {
                Some(d) => d,
                None => {
                    let d = now.checked_add(timeout).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "DTLS deadline overflow")
                    })?;
                    deadline = Some(d);
                    d
                }
            };
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DTLS operation deadline",
                ));
            }
            let wake = timer
                .map(|d| (now + d.max(Duration::from_micros(1))).min(deadline))
                .unwrap_or(deadline);
            let interest = if code == ffi::SSL_ERROR_WANT_READ {
                Interest::READABLE
            } else {
                Interest::WRITABLE
            };
            // Clear only after SSL itself returned WANT_*. The next loop retries
            // the very same operation; readable SSL-buffered records are tried
            // before waiting. Clearing a possibly stale reactor bit is safe:
            // AsyncFd rearms the level condition and the retry detects readiness.
            tokio::select! {
                ready=self.inner.socket.ready(interest)=>{ready?.clear_ready();}
                _=sleep_until(wake)=>{
                    if Instant::now()>=deadline{return Err(io::Error::new(io::ErrorKind::TimedOut,"DTLS operation deadline"));}
                    let ssl=self.inner.ssl.borrow_mut();
                    if unsafe{ffi::SSL_ctrl(ssl.as_ptr(),DTLS_CTRL_HANDLE_TIMEOUT,0,std::ptr::null_mut())}<0{
                        return Err(match dtls_syscall_error() {
                            Ok(os_err) => io::Error::new(
                                os_err.kind(),
                                format!("DTLS timeout retransmit failed: {os_err}"),
                            ),
                            Err(stack) => error(stack),
                        });
                    }
                    unsafe { ffi::ERR_clear_error() };
                }
            }
        }
    }
    pub fn plaintext_budget(&self) -> usize {
        self.inner.plaintext_budget
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.get_ref().local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.get_ref().peer_addr()
    }
    pub fn is_failed(&self) -> bool {
        self.inner.failed.get()
    }
    pub async fn send(&self, bytes: &[u8], timeout: Duration) -> io::Result<usize> {
        if bytes.is_empty()
            || bytes.len() > self.plaintext_budget()
            || bytes.len() > i32::MAX as usize
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS record budget",
            ));
        }
        // A single writer retains the original bytes pointer and length across
        // every WANT retry. Reads may make protocol progress between retries;
        // they cannot substitute another SSL_write or its arguments.
        let (_permit, remaining_timeout) = match self.inner.write_gate.try_acquire() {
            Ok(permit) => (permit, timeout),
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "DTLS deadline overflow")
                })?;
                let permit = tokio::time::timeout_at(deadline, self.inner.write_gate.acquire())
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS writer deadline"))?
                    .map_err(error)?;
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .filter(|d| !d.is_zero())
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::TimedOut, "DTLS writer deadline")
                    })?;
                (permit, remaining)
            }
            Err(e) => return Err(error(e)),
        };
        struct WriteGuard<'a> {
            failed: &'a Cell<bool>,
            complete: bool,
        }
        impl Drop for WriteGuard<'_> {
            fn drop(&mut self) {
                if !self.complete {
                    self.failed.set(true);
                }
            }
        }
        let mut guard = WriteGuard {
            failed: &self.inner.failed,
            complete: false,
        };
        let result = self
            .perform(remaining_timeout, |ssl| unsafe {
                ffi::SSL_write(ssl, bytes.as_ptr().cast(), bytes.len() as i32)
            })
            .await;
        guard.complete = result.is_ok();
        result
    }

    pub async fn receive_into(&self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DTLS receive buffer must be non-empty",
            ));
        }
        let len = buf.len().min(i32::MAX as usize) as i32;
        self.perform(timeout, |ssl| unsafe {
            ffi::SSL_read(ssl, buf.as_mut_ptr().cast(), len)
        })
        .await
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        unsafe {
            let ptr = self.ssl.get_mut().as_ptr();
            // Never call `SSL_shutdown` on an unfinished handshake: OpenSSL
            // rejects it with `SSL_R_SHUTDOWN_WHILE_IN_INIT` on the thread-local
            // error queue, which would poison subsequent `SSL_get_error` calls
            // on other TLS/DTLS streams sharing this reactor thread.
            if ffi::SSL_is_init_finished(ptr) != 0 {
                ffi::ERR_clear_error();
                ffi::SSL_shutdown(ptr);
            }
            ffi::ERR_clear_error();
        }
    }
}

fn context(method: SslMethod) -> io::Result<openssl::ssl::SslContextBuilder> {
    let mut c = SslContext::builder(method).map_err(error)?;
    c.set_options(SslOptions::NO_QUERY_MTU);
    c.set_min_proto_version(Some(SslVersion::DTLS1_2))
        .map_err(error)?;
    c.set_max_proto_version(Some(SslVersion::DTLS1_2))
        .map_err(error)?;
    crate::security_material::apply_cipher_policy(&mut c)?;
    Ok(c)
}
pub fn client_context(
    trust: &crate::security_material::TrustMaterial,
    identity: Option<&crate::security_material::IdentityMaterial>,
) -> io::Result<Context> {
    let mut c = context(SslMethod::dtls_client())?;
    crate::security_material::install_trust(&mut c, trust)?;
    if let Some(identity) = identity {
        crate::security_material::install_identity(&mut c, identity)?;
    }
    c.set_verify(SslVerifyMode::PEER);
    Ok(c.build())
}
pub fn server_context(
    identity: &crate::security_material::IdentityMaterial,
    client_auth: Option<crate::security_material::ServerAuthPolicy<'_>>,
) -> io::Result<Context> {
    let mut c = context(SslMethod::dtls_server())?;
    let secret = Arc::new(CookieSecret::new()?);
    let gen_secret = Arc::clone(&secret);
    let ver_secret = Arc::clone(&secret);
    c.set_options(SslOptions::COOKIE_EXCHANGE);
    c.set_cookie_generate_cb(move |ssl, buf| {
        let peer = peer_from_ssl_bio(ssl).ok_or_else(ErrorStack::get)?;
        gen_secret.generate(peer, buf)
    });
    c.set_cookie_verify_cb(move |ssl, cookie| {
        peer_from_ssl_bio(ssl).is_some_and(|peer| ver_secret.verify(peer, cookie))
    });
    crate::security_material::install_identity(&mut c, identity)?;
    if let Some(policy) = client_auth {
        crate::security_material::install_server_client_auth(&mut c, &policy)?;
    }
    Ok(c.build())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dtls_contexts_apply_hardened_cipher_policy() {
        unsafe extern "C" {
            fn SSL_get_cipher_list(s: *const ffi::SSL, n: libc::c_int) -> *const libc::c_char;
        }
        for method in [SslMethod::dtls_client(), SslMethod::dtls_server()] {
            let ctx = context(method).unwrap().build();
            let ssl = Ssl::new(&ctx).unwrap();
            let mut ciphers = Vec::new();
            let mut idx = 0;
            loop {
                let raw = unsafe { SSL_get_cipher_list(ssl.as_ptr(), idx) };
                if raw.is_null() {
                    break;
                }
                ciphers.push(
                    unsafe { std::ffi::CStr::from_ptr(raw) }
                        .to_string_lossy()
                        .into_owned(),
                );
                idx += 1;
            }
            assert!(!ciphers.is_empty(), "DTLS cipher list must not be empty");
            for name in &ciphers {
                for forbidden in [
                    "NULL", "ADH", "AECDH", "MD5", "3DES", "DES-", "RC4", "IDEA", "SEED", "DSS",
                    "SRP", "PSK",
                ] {
                    assert!(
                        !name.contains(forbidden),
                        "disallowed cipher {name} present in DTLS context"
                    );
                }
            }
        }
    }
    #[test]
    fn stateless_cookie_binds_peer_and_rejects_tampering() {
        let secret = CookieSecret::new().unwrap();
        let peer_a: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let peer_b: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let peer_v6: SocketAddr = "[::1]:41001".parse().unwrap();
        let mut cookie = [0u8; 64];
        let len = secret.generate(peer_a, &mut cookie).unwrap();
        assert_eq!(len, COOKIE_LEN);
        assert!(secret.verify(peer_a, &cookie[..len]));
        assert!(!secret.verify(peer_b, &cookie[..len]));
        assert!(!secret.verify(peer_v6, &cookie[..len]));
        let mut tampered = cookie[..len].to_vec();
        tampered[len - 1] ^= 0x01;
        assert!(!secret.verify(peer_a, &tampered));
        assert!(!secret.verify(peer_a, &cookie[..len - 1]));
        let mut future_epoch = cookie[..len].to_vec();
        future_epoch[..8].copy_from_slice(&999u64.to_be_bytes());
        assert!(!secret.verify(peer_a, &future_epoch));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handshake_blackhole_does_not_block_reactor_timers() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let blackhole = UdpSocket::bind("127.0.0.1:0").unwrap();
                let local = UdpSocket::bind("127.0.0.1:0").unwrap();
                let ctx = context(SslMethod::dtls_client()).unwrap().build();
                let timer = tokio::task::spawn_local(async {
                    let start = Instant::now();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    assert!(
                        start.elapsed() < Duration::from_millis(40),
                        "DTLS handshake blocked the reactor"
                    );
                });
                let result = Session::connect_with_context(
                    local,
                    blackhole.local_addr().unwrap(),
                    "localhost",
                    &ctx,
                    Duration::from_millis(80),
                    1472,
                )
                .await;
                assert_eq!(result.err().unwrap().kind(), io::ErrorKind::TimedOut);
                assert_eq!(
                    unsafe { ffi::ERR_get_error() },
                    0,
                    "aborted DTLS handshake left stale error on thread-local OpenSSL queue"
                );
                timer.await.unwrap();
            })
            .await;
    }
}

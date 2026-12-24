//! Native DTLS datagram BIO driven by Tokio readiness and OpenSSL retransmit deadlines.
use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    ssl::{Ssl, SslContext, SslMethod, SslOptions, SslVerifyMode, SslVersion},
};
use openssl_sys as ffi;
use std::{
    cell::{Cell, RefCell},
    io,
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    rc::Rc,
    time::Duration,
};
use tokio::{
    io::{Interest, unix::AsyncFd},
    time::{Instant, sleep_until},
};
unsafe extern "C" {
    fn BIO_new_dgram(fd: libc::c_int, close_flag: libc::c_int) -> *mut ffi::BIO;
    fn DTLS_get_data_mtu(ssl: *const ffi::SSL) -> usize;
}
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

pub type Context = SslContext;
struct Inner {
    ssl: RefCell<Ssl>,
    socket: AsyncFd<UdpSocket>,
    write_gate: tokio::sync::Semaphore,
    failed: Cell<bool>,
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
            if ffi::BIO_ctrl(bio, 32, 0, address.as_ptr() as *mut _) <= 0 {
                ffi::BIO_free_all(bio);
                return Err(error("cannot bind connected datagram BIO"));
            }
            ffi::SSL_set_bio(ssl.as_ptr(), bio, bio);
        }
        ssl.set_mtu(mtu).map_err(error)?;
        let session = Self {
            inner: Rc::new(Inner {
                ssl: RefCell::new(ssl),
                socket: AsyncFd::new(socket)?,
                write_gate: tokio::sync::Semaphore::new(1),
                failed: Cell::new(false),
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
        Ok(session)
    }
    async fn perform(
        &self,
        timeout: Duration,
        mut operation: impl FnMut(*mut ffi::SSL) -> i32,
    ) -> io::Result<usize> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DTLS deadline overflow"))?;
        loop {
            if self.inner.failed.get() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "DTLS association interrupted during write",
                ));
            }
            let (result, code, timer) = {
                let ssl = self.inner.ssl.borrow_mut();
                let pointer = ssl.as_ptr();
                unsafe {
                    ffi::ERR_clear_error();
                }
                let result = operation(pointer);
                let code = if result > 0 {
                    0
                } else {
                    unsafe { ffi::SSL_get_error(pointer, result) }
                };
                let mut tv: libc::timeval = unsafe { std::mem::zeroed() };
                let timer = if unsafe {
                    ffi::SSL_ctrl(pointer, 73, 0, (&mut tv as *mut libc::timeval).cast())
                } > 0
                {
                    Some(
                        Duration::from_secs(tv.tv_sec.max(0) as u64)
                            + Duration::from_micros(tv.tv_usec.max(0) as u64),
                    )
                } else {
                    None
                };
                (result, code, timer)
            };
            if result > 0 {
                return Ok(result as usize);
            }
            if code == ffi::SSL_ERROR_ZERO_RETURN {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "DTLS closed"));
            }
            if code != ffi::SSL_ERROR_WANT_READ && code != ffi::SSL_ERROR_WANT_WRITE {
                return Err(error(format!("DTLS failure {code}: {}", ErrorStack::get())));
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DTLS operation deadline",
                ));
            }
            let wake = timer
                .map(|d| (Instant::now() + d.max(Duration::from_micros(1))).min(deadline))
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
                    if unsafe{ffi::SSL_ctrl(ssl.as_ptr(),74,0,std::ptr::null_mut())}<0{return Err(error(ErrorStack::get()));}
                }
            }
        }
    }
    pub fn plaintext_budget(&self) -> usize {
        unsafe { DTLS_get_data_mtu(self.inner.ssl.borrow().as_ptr()) }
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.get_ref().local_addr()
    }
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.socket.get_ref().peer_addr()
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
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DTLS deadline overflow"))?;
        let _permit = tokio::time::timeout_at(deadline, self.inner.write_gate.acquire())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DTLS writer deadline"))?
            .map_err(error)?;
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "DTLS writer deadline"))?;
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
            .perform(timeout, |ssl| unsafe {
                ffi::SSL_write(ssl, bytes.as_ptr().cast(), bytes.len() as i32)
            })
            .await;
        guard.complete = result.is_ok();
        result
    }

    pub async fn receive(&self, timeout: Duration) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; 16384];
        let n = self
            .perform(timeout, |ssl| unsafe {
                ffi::SSL_read(ssl, bytes.as_mut_ptr().cast(), bytes.len() as i32)
            })
            .await?;
        Ok(exact_received_buffer(bytes, n))
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        unsafe {
            ffi::SSL_shutdown(self.ssl.get_mut().as_ptr());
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
    crate::security_material::install_identity(&mut c, identity)?;
    if let Some(policy) = client_auth {
        crate::security_material::install_server_client_auth(&mut c, &policy)?;
    }
    Ok(c.build())
}

// A datagram may survive as a shared Bytes slice inside TP reassembly.
// Preserve only received bytes, not the 16 KiB SSL scratch allocation.
fn exact_received_buffer(mut bytes: Vec<u8>, received: usize) -> Vec<u8> {
    bytes.truncate(received);
    bytes.into_boxed_slice().into_vec()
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
    fn received_datagrams_do_not_retain_ssl_scratch_capacity() {
        for n in [0, 1, 1400, 16384] {
            let exact = exact_received_buffer(vec![7; 16384], n);
            assert_eq!(exact.len(), n);
            assert_eq!(exact.capacity(), n);
            assert!(exact.iter().all(|byte| *byte == 7));
        }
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
                timer.await.unwrap();
            })
            .await;
    }
}

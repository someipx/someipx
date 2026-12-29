//! UDP destination-metadata sockets, Linux batch UDP I/O, and the real-socket SOME/IP-SD driver.
use someipx_protocol::sd::SdError;
use someipx_wire::Error as WireError;
use std::io;
pub mod datagram;
pub mod discovery;

#[cfg(all(test, unix))]
mod test_network {
    use std::net::SocketAddr;

    /// Run the test in a private Linux namespace. Re-enter in a fresh process,
    /// before the test runtime creates threads. Other tests cannot claim a port
    /// while this one checks failed reservations or releases a descriptor.
    pub(super) fn enter() -> bool {
        #[cfg(target_os = "linux")]
        if std::env::var_os("SOMEIPX_TEST_IPV6_INTERFACE").is_none() {
            let thread = std::thread::current();
            let name = thread.name().expect("named test harness thread");
            let status = std::process::Command::new("sh")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../scripts/with-ipv6-test-network.sh"
                ))
                .arg(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture"])
                .status()
                .expect("launch socket test network");
            assert!(status.success(), "socket test network failed: {status}");
            return false;
        }
        true
    }

    pub(super) fn ipv6_address() -> SocketAddr {
        if cfg!(target_os = "linux") {
            "[fd42::1]:0"
        } else {
            "[::1]:0"
        }
        .parse()
        .unwrap()
    }
}
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Wire(WireError),
    Timeout,
    Closed,
    ResourceExhausted,
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ) {
            Self::Timeout
        } else {
            Self::Io(e)
        }
    }
}
impl From<WireError> for Error {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<SdError> for Error {
    fn from(e: SdError) -> Self {
        match e {
            SdError::Wire(w) => Self::Wire(w),
            SdError::ResourceExhausted => Self::ResourceExhausted,
            SdError::SamplerFailed => Self::Io(io::Error::other("OS randomness unavailable")),
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

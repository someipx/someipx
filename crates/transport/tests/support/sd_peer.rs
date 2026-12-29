use super::*;
use std::time::Instant;
/// A raw peer has a real unicast control endpoint and a separate observer
/// of the configured multicast SD_PORT. Neither address is fabricated.
pub(super) struct Peer {
    control: UdpSocket,
    multicast: UdpSocket,
    nonblocking: Cell<bool>,
    timeout: Cell<Option<Duration>>,
}
pub(super) trait Receive {
    fn receive(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}
impl Receive for UdpSocket {
    fn receive(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(bytes)
    }
}
impl Receive for Peer {
    fn receive(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_from(bytes)
    }
}
impl std::ops::Deref for Peer {
    type Target = UdpSocket;
    fn deref(&self) -> &UdpSocket {
        &self.control
    }
}
impl Peer {
    pub(super) fn driver(control: UdpSocket, max: usize) -> (DiscoveryDriver, Self) {
        Self::driver_at(control, max, 0)
    }
    #[allow(dead_code)]
    pub(super) fn into_multicast(self) -> UdpSocket {
        self.multicast
    }
    pub(super) fn driver_at(control: UdpSocket, max: usize, port: u16) -> (DiscoveryDriver, Self) {
        let group = std::net::Ipv4Addr::new(239, 255, 43, 91);
        let prepared =
            DatagramSocket::bind(SocketAddr::from(([127, 0, 0, 1], port)), None).unwrap();
        let port = prepared.local_addr().port();
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        socket.set_reuse_address(true).unwrap();
        #[cfg(unix)]
        socket.set_reuse_port(true).unwrap();
        socket
            .bind(&SocketAddr::from((group, port)).into())
            .unwrap();
        let multicast: UdpSocket = socket.into();
        multicast
            .join_multicast_v4(&group, &std::net::Ipv4Addr::LOCALHOST)
            .unwrap();
        let port = multicast.local_addr().unwrap().port();
        let timeout = Cell::new(control.read_timeout().unwrap());
        control.set_nonblocking(true).unwrap();
        multicast.set_nonblocking(true).unwrap();
        let driver = DiscoveryDriver::with_datagram(
            prepared
                .with_group(Some(group.into()), someipx_config::SocketQos::default())
                .unwrap(),
            SocketAddr::from((group, port)),
            max,
        )
        .unwrap();
        (
            driver,
            Self {
                control,
                multicast,
                nonblocking: Cell::new(false),
                timeout,
            },
        )
    }
    #[allow(dead_code)]
    pub(super) fn set_nonblocking(&self, value: bool) -> io::Result<()> {
        self.nonblocking.set(value);
        Ok(())
    }
    #[allow(dead_code)]
    pub(super) fn set_read_timeout(&self, value: Option<Duration>) -> io::Result<()> {
        self.timeout.set(value);
        Ok(())
    }
    pub(super) fn recv_from(&self, bytes: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let deadline = self.timeout.get().map(|timeout| Instant::now() + timeout);
        loop {
            for socket in [&self.multicast, &self.control] {
                match socket.recv_from(bytes) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    result => return result,
                }
            }
            if self.nonblocking.get() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let mut wait = Duration::from_millis(1);
            if let Some(deadline) = deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                wait = wait.min(remaining);
            }
            std::thread::sleep(wait);
        }
    }
}

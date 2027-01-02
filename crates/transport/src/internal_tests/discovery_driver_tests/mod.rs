//! Real-socket, async readiness, kernel-buffer, fault-injection, and validity-handle
//! tests for [`DiscoveryDriver`].
//!
//! Pure SOME/IP-SD state-machine tests live in `someipx-protocol`; this suite
//! verifies the OS-socket driver boundary, `FaultSocket` error injection without
//! production `#[cfg(test)]` fields, kernel queue backpressure, `DriverSync`
//! hooks, and driver-side `SubscriptionValidity` lifetimes.

pub(super) use super::test_peer;
use super::*;
pub(super) use someipx_protocol::id::ProviderTransport;
pub(super) use someipx_protocol::sd::{
    DATAGRAM_REPLY_ENTRIES, OfferTiming, REPLY_BYTES_CAPACITY, REPLY_ENTRIES_CAPACITY, ReplyUsage,
};
pub(super) use someipx_wire::Message;
pub(super) use someipx_wire::protocol::ip_protocol;
pub(super) use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
pub(super) use std::collections::VecDeque;
pub(super) use std::io;

pub(super) struct FaultSocket {
    inner: DatagramSocket,
    send_failures: Rc<RefCell<VecDeque<io::ErrorKind>>>,
}

impl FaultSocket {
    pub(super) fn wrap(inner: DatagramSocket) -> (Self, Rc<RefCell<VecDeque<io::ErrorKind>>>) {
        let failures = Rc::new(RefCell::new(VecDeque::new()));
        (
            Self {
                inner,
                send_failures: Rc::clone(&failures),
            },
            failures,
        )
    }
}

impl SdSocket for FaultSocket {
    fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    fn interface_index(&self) -> u32 {
        self.inner.interface_index()
    }

    fn send_to(&self, bytes: &[u8], target: SocketAddr) -> Result<(), Error> {
        if let Some(kind) = self.send_failures.borrow_mut().pop_front() {
            return Err(Error::from(io::Error::from(kind)));
        }
        self.inner.send_to(bytes, target)
    }

    fn recv(&self, timeout: Duration) -> Result<Datagram, Error> {
        self.inner.recv(timeout)
    }

    fn try_recv(&self) -> Result<Datagram, Error> {
        self.inner.try_recv()
    }

    fn nonblocking_descriptors(&self) -> Result<(UdpSocket, Option<UdpSocket>), Error> {
        self.inner.nonblocking_descriptors()
    }
}

pub(super) fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}

pub(super) fn subscribe() -> Packet {
    let mut entry =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    entry.first_count = 1;
    Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options: vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
    }
}

pub(super) fn response(peer: &impl super::test_peer::Receive) -> (Message, Packet) {
    let mut bytes = [0; 1500];
    let (length, _) = peer.receive(&mut bytes).unwrap();
    let message = Message::decode(&bytes[..length], 1500, Default::default()).unwrap();
    let packet = Packet::decode(&message, 128, 128).unwrap();
    (message, packet)
}

pub(super) fn fault_driver_empty(
    max_objects: usize,
) -> (
    DiscoveryDriver<FaultSocket>,
    Rc<RefCell<VecDeque<io::ErrorKind>>>,
    super::test_peer::Peer,
) {
    let control = UdpSocket::bind("127.0.0.1:0").unwrap();
    control
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let (driver, peer) = super::test_peer::Peer::driver(control, max_objects);
    let target = driver.machine.target_addr();
    let socket = driver.socket.try_clone().unwrap();
    drop(driver);
    let (wrapped, failures) = FaultSocket::wrap(socket);
    let fault_drv = DiscoveryDriver::with_socket(wrapped, target, max_objects).unwrap();
    (fault_drv, failures, peer)
}

pub(super) fn fault_driver(
    max_objects: usize,
) -> (
    DiscoveryDriver<FaultSocket>,
    Rc<RefCell<VecDeque<io::ErrorKind>>>,
    super::test_peer::Peer,
) {
    let (mut fault_drv, failures, peer) = fault_driver_empty(max_objects);
    fault_drv
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 1000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    (fault_drv, failures, peer)
}

pub(super) async fn wait_for_queued_unicast<S: SdSocket>(driver: &DiscoveryDriver<S>) {
    let (unicast, _) = driver.socket.nonblocking_descriptors().unwrap();
    let observer = tokio::net::UdpSocket::from_std(unicast).unwrap();
    tokio::time::timeout(Duration::from_secs(1), observer.peek_from(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap();
}

mod lifecycle_and_backpressure;
mod protocol_and_sockets;

//! Real-socket, async readiness, kernel-buffer, fault-injection, and validity-handle
//! tests for [`DiscoveryDriver`].
//!
//! Pure SOME/IP-SD state-machine tests live in `someipx-protocol`; this suite
//! verifies the OS-socket driver boundary, `FaultSocket` error injection without
//! production `#[cfg(test)]` fields, kernel queue backpressure, `DriverSync`
//! hooks, and driver-side `SubscriptionValidity` lifetimes.

use super::*;
use someipx_protocol::id::ProviderTransport;
use someipx_protocol::sd::{
    DATAGRAM_REPLY_ENTRIES, OfferTiming, REPLY_BYTES_CAPACITY, REPLY_ENTRIES_CAPACITY, ReplyUsage,
};
use someipx_wire::Message;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::VecDeque;

struct FaultSocket {
    inner: DatagramSocket,
    send_failures: Rc<RefCell<VecDeque<io::ErrorKind>>>,
}

impl FaultSocket {
    fn wrap(inner: DatagramSocket) -> (Self, Rc<RefCell<VecDeque<io::ErrorKind>>>) {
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

    #[cfg(unix)]
    fn nonblocking_descriptors(&self) -> Result<(UdpSocket, Option<UdpSocket>), Error> {
        self.inner.nonblocking_descriptors()
    }
}

fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}

fn subscribe() -> Packet {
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

fn response(peer: &impl super::test_peer::Receive) -> (Message, Packet) {
    let mut bytes = [0; 1500];
    let (length, _) = peer.receive(&mut bytes).unwrap();
    let message = Message::decode(&bytes[..length], 1500, Default::default()).unwrap();
    let packet = Packet::decode(&message, 128, 128).unwrap();
    (message, packet)
}

fn fault_driver_empty(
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

fn fault_driver(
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

#[cfg(unix)]
async fn wait_for_queued_unicast<S: SdSocket>(driver: &DiscoveryDriver<S>) {
    let (unicast, _) = driver.socket.nonblocking_descriptors().unwrap();
    let observer = tokio::net::UdpSocket::from_std(unicast).unwrap();
    tokio::time::timeout(Duration::from_secs(1), observer.peek_from(&mut [0; 1]))
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn captured_write_validity_follows_renewal_and_every_registration_end_including_driver_drop() {
    for cause in 0..5 {
        let control = UdpSocket::bind("127.0.0.1:0").unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (mut driver, peer) = super::test_peer::Peer::driver(control, 32);
        driver
            .provide(
                key(),
                0,
                3,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
                vec![1],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 60_000,
                        repetition_base_ms: 100,
                        repetitions: 0,
                        cyclic_ms: 3000,
                    },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
        let bytes1 = subscribe().encode(1).unwrap().encode().unwrap();
        peer.send_to(&bytes1, driver.local_addr()).unwrap();
        driver.poll(Duration::from_secs(1)).unwrap();
        response(&peer);
        let Some(SdEvent::Subscribed { registration, .. }) = driver.next_event() else {
            panic!("expected Subscribed event");
        };
        let validity = driver.provider_subscription_validity(registration).unwrap();
        assert!(validity.is_valid());

        // Renewal keeps the same Rc handle and updates its lease.
        let bytes2 = subscribe().encode(2).unwrap().encode().unwrap();
        peer.send_to(&bytes2, driver.local_addr()).unwrap();
        driver.poll(Duration::from_secs(1)).unwrap();
        response(&peer);
        assert!(Rc::ptr_eq(
            &validity.0,
            &driver
                .provider_subscription_validity(registration)
                .unwrap()
                .0
        ));
        match cause {
            0 => {
                let mut stop = subscribe();
                stop.entries[0].ttl = 0;
                peer.send_to(
                    &stop.encode(3).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
                driver.poll(Duration::from_secs(1)).unwrap();
            }
            1 => {
                // Force expiry on the driver's monotonic origin.
                driver.origin -= Duration::from_secs(5);
                validity.0.lease.set(Lease::Until(MonoTime::ZERO));
            }
            2 => {
                let reboot = Packet {
                    reboot: true,
                    unicast: true,
                    entries: vec![],
                    options: vec![],
                };
                peer.send_to(
                    &reboot.encode(1).unwrap().encode().unwrap(),
                    driver.local_addr(),
                )
                .unwrap();
                driver.poll(Duration::from_secs(1)).unwrap();
            }
            3 => driver.withdraw(key()).unwrap(),
            _ => drop(driver),
        }
        assert!(
            !validity.is_valid(),
            "queued target must be invalid after end cause {cause}"
        );
    }
}

#[test]
fn asynchronous_target_failure_revokes_only_the_captured_registration_not_its_replacement_or_other_peer()
 {
    let control = UdpSocket::bind("127.0.0.1:0").unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let (mut driver, peer) = super::test_peer::Peer::driver(control, 32);
    driver
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 3000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    peer.send_to(
        &subscribe().encode(1).unwrap().encode().unwrap(),
        driver.local_addr(),
    )
    .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    response(&peer);
    let Some(SdEvent::Subscribed {
        registration: old, ..
    }) = driver.next_event()
    else {
        panic!("expected old Subscribed");
    };
    let old_failure = driver.provider_subscription_validity(old).unwrap();

    let mut replacement = subscribe();
    let mut stop = replacement.entries[0].clone();
    stop.ttl = 0;
    replacement.entries.insert(0, stop);
    peer.send_to(
        &replacement.encode(2).unwrap().encode().unwrap(),
        driver.local_addr(),
    )
    .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    response(&peer);
    let mut current = None;
    while let Some(ev) = driver.next_event() {
        if let SdEvent::Subscribed { registration, .. } = ev {
            current = Some(registration);
        }
    }
    let current = current.unwrap();
    let current_failure = driver.provider_subscription_validity(current).unwrap();

    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    other
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    other
        .send_to(
            &subscribe().encode(1).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    response(&other);
    let Some(SdEvent::Subscribed {
        registration: unrelated,
        ..
    }) = driver.next_event()
    else {
        panic!("expected unrelated Subscribed");
    };

    old_failure.fail();
    assert!(!old_failure.is_valid());
    assert!(driver.provider_subscription_active(current));
    assert!(driver.provider_subscription_active(unrelated));
    current_failure.fail();
    assert!(!driver.provider_subscription_active(current));
    assert!(driver.provider_subscription_active(unrelated));
    assert_eq!(
        driver
            .subscribers(key(), 1)
            .iter()
            .map(|(registration, _)| *registration)
            .collect::<Vec<_>>(),
        vec![unrelated]
    );
    driver.poll(Duration::from_millis(5)).unwrap();
    assert!(driver.provider_subscription_active(unrelated));
    assert!(!driver.provider_subscription_active(current));
}

#[tokio::test(flavor = "current_thread")]
async fn closing_flush_retries_failed_stop_within_the_deadline() {
    let (mut driver, failures, peer) = fault_driver(32);
    driver.enable_async().unwrap();
    driver.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
    offer.first_count = 1;
    let offer_pkt = Packet {
        reboot: true,
        unicast: true,
        entries: vec![offer],
        options: vec![OptionValue::ipv4(
            [127, 0, 0, 1],
            peer.local_addr().unwrap().port(),
            false,
            false,
        )],
    };
    peer.send_to(
        &offer_pkt.encode(1).unwrap().encode().unwrap(),
        driver.local_addr(),
    )
    .unwrap();
    wait_for_queued_unicast(&driver).await;
    driver.poll_step().unwrap();
    while driver.next_event().is_some() {}
    driver
        .subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            true,
        )
        .unwrap();
    driver.poll_step().unwrap();
    let mut bytes = [0; 2048];
    let _ = peer.recv_from(&mut bytes);
    let _ = peer.recv_from(&mut bytes);

    failures.borrow_mut().extend([
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::PermissionDenied,
    ]);
    driver
        .close_async(Duration::from_millis(500))
        .await
        .unwrap();
    assert!(driver.machine().shutdown_complete());
    let mut saw_stop_sub = false;
    let mut saw_stop_offer = false;
    for _ in 0..4 {
        if let Ok((n, _)) = peer.recv_from(&mut bytes) {
            let msg = Message::decode(&bytes[..n], 1400, Default::default()).unwrap();
            let pkt = Packet::decode(&msg, 16, 16).unwrap();
            for entry in pkt.entries {
                if entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl == 0 {
                    saw_stop_sub = true;
                }
                if entry.kind == entry_type::OFFER_SERVICE && entry.ttl == 0 {
                    saw_stop_offer = true;
                }
            }
        }
    }
    assert!(saw_stop_sub && saw_stop_offer);
}

#[tokio::test]
async fn would_block_preserves_all_replies_and_does_not_consume_ids() {
    let (mut driver, failures, peer) = fault_driver_empty(32);
    driver.enable_async().unwrap();
    let address = driver.local_addr();
    for session in [1, 2] {
        let bytes = subscribe().encode(session).unwrap().encode().unwrap();
        peer.send_to(&bytes, address).unwrap();
    }
    wait_for_queued_unicast(&driver).await;
    failures.borrow_mut().extend([io::ErrorKind::WouldBlock; 3]);
    driver.poll_step().unwrap();
    assert_eq!(driver.status().pending_replies, 1);
    assert_eq!(
        driver
            .machine()
            .outbound_session(peer.local_addr().unwrap()),
        Some((1, true))
    );
    driver.poll_step().unwrap();
    assert_eq!(driver.status().send_errors, 0);
    driver.poll_step().unwrap();
    let (message, packet) = response(&peer);
    assert_eq!(message.session_id, 1);
    assert!(packet.reboot);
    assert_eq!(packet.entries.len(), 2);
    assert!(packet.entries.iter().all(|entry| entry.ttl == 0));
    assert_eq!(driver.status().pending_replies, 0);
    assert_eq!(driver.status().queued_packets, 0);
}

#[tokio::test]
async fn coalesced_large_inputs_pause_before_the_next_whole_reply_window_and_recover() {
    let (mut driver, failures, peer) = fault_driver_empty(1024);
    driver.enable_async().unwrap();
    socket2::SockRef::from(&*peer)
        .set_send_buffer_size(131072)
        .unwrap();
    let request = Packet {
        reboot: true,
        unicast: true,
        entries: vec![subscribe().entries[0].clone(); 2048],
        options: subscribe().options,
    };
    for session in 1..=3 {
        peer.send_to(
            &request.encode(session).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    }
    wait_for_queued_unicast(&driver).await;
    failures.borrow_mut().push_back(io::ErrorKind::WouldBlock);
    driver.poll_step().unwrap();
    let usage = driver.machine().reply_usage();
    assert_eq!(usage.entries, 4096);
    assert!(usage.packets < 64);
    assert_eq!(driver.status().pending_replies, usage.packets);
    assert!(driver.status().receive_paused);
    assert!(REPLY_ENTRIES_CAPACITY - usage.entries < DATAGRAM_REPLY_ENTRIES);
    assert!(usage.bytes <= REPLY_BYTES_CAPACITY);
    let (peek, _) = driver.socket.nonblocking_descriptors().unwrap();
    let mut header = [0; 16];
    let (_, source) = peek.peek_from(&mut header).unwrap();
    assert_eq!(source, peer.local_addr().unwrap());
    assert_eq!(
        u16::from_be_bytes([header[10], header[11]]),
        3,
        "third datagram must remain unread in kernel queue while receive_paused"
    );
    failures
        .borrow_mut()
        .push_back(io::ErrorKind::NetworkUnreachable);
    assert!(driver.flush_outbound().is_err());
    assert_eq!(driver.machine().reply_usage(), usage);
    driver.origin -= Duration::from_millis(51);
    while driver.status().queued_packets > 0 {
        driver.flush_outbound().unwrap();
    }
    assert_eq!(driver.machine().reply_usage(), ReplyUsage::default());
    assert!(!driver.status().receive_paused);
    driver.poll_step().unwrap();
    assert_eq!(driver.machine().reply_usage(), ReplyUsage::default());
    let mut replies = 0;
    let mut session = 1;
    while replies < 6144 {
        let (message, packet) = response(&peer);
        assert_eq!(message.session_id, session);
        session += 1;
        assert!(
            packet
                .entries
                .iter()
                .all(|e| e.kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK && e.ttl == 0)
        );
        replies += packet.entries.len();
    }
    assert_eq!(replies, 6144);
}

#[test]
fn one_native_sd_message_beyond_persistent_entry_or_option_capacity_gets_every_nack() {
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let (mut driver, peer) = super::test_peer::Peer::driver(raw, 1024);
    let control: &UdpSocket = &peer;
    socket2::SockRef::from(control)
        .set_send_buffer_size(131072)
        .unwrap();
    UdpSocket::set_nonblocking(control, false).unwrap();
    driver
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 3000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    let admit = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![],
    };
    control
        .send_to(
            &admit.encode(1).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    assert_eq!(driver.status().peers, 1);

    let mut expected_session = 1;
    for (session, entry_count, option_count) in [(2, 1025, 1), (3, 1, 1025)] {
        let endpoint = OptionValue::ipv4(
            [127, 0, 0, 1],
            control.local_addr().unwrap().port(),
            false,
            false,
        );
        let mut options = vec![endpoint];
        options.resize(
            option_count,
            OptionValue {
                kind: option_type::CONFIGURATION,
                data: vec![0, 0],
            },
        );
        let entries: Vec<_> = (0..entry_count)
            .map(|index| {
                let mut entry = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP,
                    key().service,
                    1,
                    1,
                    index as u16 + 2,
                    3,
                    3,
                )
                .unwrap();
                entry.first_count = 1;
                entry
            })
            .collect();
        let bytes = Packet {
            reboot: true,
            unicast: true,
            entries,
            options,
        }
        .encode(session)
        .unwrap()
        .encode()
        .unwrap();
        assert!(bytes.len() < 65507);
        control.send_to(&bytes, driver.local_addr()).unwrap();
        driver.poll(Duration::from_secs(1)).unwrap();
        while driver.status().queued_packets > 0 {
            driver.flush_outbound().unwrap();
        }
        let mut confirmed = Vec::new();
        while confirmed.len() < entry_count {
            let (message, reply) = response(control);
            assert_eq!(message.session_id, expected_session);
            expected_session += 1;
            for entry in reply.entries {
                assert_eq!(entry.kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
                assert_eq!(entry.ttl, 0);
                confirmed.push(entry.group());
            }
        }
        assert_eq!(confirmed, (2..entry_count as u16 + 2).collect::<Vec<_>>());
    }
}

#[test]
fn native_self_source_uses_valid_sd_identity_before_loop_filtering() {
    let control = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut driver, peer) = super::test_peer::Peer::driver(control, 32);
    UdpSocket::set_nonblocking(&peer, false).unwrap();
    UdpSocket::set_read_timeout(&peer, Some(Duration::from_secs(1))).unwrap();
    driver
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 3000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    let local = driver.local_addr();
    let logical = peer.local_addr().unwrap();
    let mut endpoint = OptionValue::ip(logical.ip(), logical.port(), false, false);
    endpoint.kind = option_type::IPV4_SD_ENDPOINT;
    let mut request = subscribe();
    request.entries[0].first_option = 1;
    request.options.insert(0, endpoint.clone());

    let input = |driver: &mut DiscoveryDriver, packet: &Packet, session, multicast| {
        let target = if multicast {
            driver.machine().target_addr()
        } else {
            local
        };
        driver
            .socket
            .send_to(&packet.encode(session).unwrap().encode().unwrap(), target)
            .unwrap();
        let datagram = driver.socket.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(datagram.source, local);
        assert_eq!(datagram.destination, target.ip());
        driver.process_datagram(datagram, &mut NoopSync).unwrap();
    };
    input(&mut driver, &request, 100, false);
    let (_, ack) = response(&*peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(driver.status().peers, 1);
    assert!(driver.machine().has_peer(logical));
    assert!(!driver.machine().has_peer(local));
    let Some(SdEvent::Subscribed {
        registration: original,
        ..
    }) = driver.next_event()
    else {
        panic!("expected Subscribed");
    };
    let header_only = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![endpoint],
    };
    input(&mut driver, &header_only, 50, true);
    input(&mut driver, &header_only, 101, false);
    assert_eq!(driver.status().peers, 1);
    assert!(driver.next_event().is_none());
    assert!(driver.provider_subscription_active(original));
    input(&mut driver, &request, 1, false);
    let (_, ack) = response(&*peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert!(!driver.provider_subscription_active(original));
    assert!(
        std::iter::from_fn(|| driver.next_event())
            .any(|event| matches!(event, SdEvent::PeerRestarted(found) if found == logical))
    );
}

#[test]
fn native_ipv6_self_source_honours_the_first_ipv6_sd_endpoint() {
    let peer = UdpSocket::bind("[::1]:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let reservation = UdpSocket::bind("[::1]:0").unwrap();
    let local = reservation.local_addr().unwrap();
    drop(reservation);
    let target = SocketAddr::new("ff02::114".parse().unwrap(), local.port());
    let mut driver = DiscoveryDriver::bind(local, target, 8).unwrap();
    driver
        .provide(
            key(),
            0,
            3,
            vec![OptionValue::ip(local.ip(), 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 60_000,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 3000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    let logical = peer.local_addr().unwrap();
    let mut endpoint = OptionValue::ip(logical.ip(), logical.port(), false, false);
    endpoint.kind = option_type::IPV6_SD_ENDPOINT;
    let mut request = subscribe();
    request.entries[0].first_option = 1;
    request.options = vec![
        endpoint,
        OptionValue::ip(logical.ip(), logical.port(), false, false),
    ];
    driver
        .socket
        .send_to(&request.encode(1).unwrap().encode().unwrap(), local)
        .unwrap();
    let datagram = driver.socket.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(datagram.source, local);
    assert_eq!(datagram.destination, local.ip());
    driver.process_datagram(datagram, &mut NoopSync).unwrap();
    let (_, ack) = response(&peer);
    assert_eq!(ack.entries[0].ttl, 3);
    assert_eq!(driver.status().peers, 1);
    assert!(driver.machine().has_peer(logical));
    assert!(!driver.machine().has_peer(local));
}

#[test]
fn native_self_source_keeps_ignoring_missing_invalid_late_cross_family_and_self_options() {
    let control = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut driver, peer) = super::test_peer::Peer::driver(control, 32);
    let local = driver.local_addr();
    let mut endpoint = OptionValue::ip(
        peer.local_addr().unwrap().ip(),
        peer.local_addr().unwrap().port(),
        false,
        false,
    );
    endpoint.kind = option_type::IPV4_SD_ENDPOINT;
    let mut invalid = endpoint.clone();
    invalid.data.pop();
    let mut cross_family = OptionValue::ip(
        "::1".parse().unwrap(),
        peer.local_addr().unwrap().port(),
        false,
        false,
    );
    cross_family.kind = option_type::IPV6_SD_ENDPOINT;
    let mut own = OptionValue::ip(local.ip(), local.port(), false, false);
    own.kind = option_type::IPV4_SD_ENDPOINT;
    let mut wrong_protocol = endpoint.clone();
    wrong_protocol.data[6] = ip_protocol::TCP;
    for options in [
        vec![],
        vec![invalid],
        vec![
            OptionValue {
                kind: 0x7e,
                data: vec![0x80],
            },
            endpoint,
        ],
        vec![cross_family],
        vec![own],
        vec![wrong_protocol],
    ] {
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![],
            options,
        };
        for target in [local, driver.machine().target_addr()] {
            driver
                .socket
                .send_to(&packet.encode(1).unwrap().encode().unwrap(), target)
                .unwrap();
            let datagram = driver.socket.recv(Duration::from_secs(1)).unwrap();
            assert_eq!(datagram.source, local);
            assert_eq!(datagram.destination, target.ip());
            assert_eq!(datagram.interface, driver.socket.interface_index());
            driver.process_datagram(datagram, &mut NoopSync).unwrap();
            assert_eq!(driver.status().peers, 0);
            assert_eq!(driver.status().queued_packets, 0);
            assert!(driver.next_event().is_none());
        }
    }
}

#[test]
fn multicast_offer_and_find_use_the_source_sd_port_while_find_reply_is_unicast() {
    let control = UdpSocket::bind("127.0.0.1:0").unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let (mut driver, peer) = super::test_peer::Peer::driver(control, 32);
    driver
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
    driver.poll(Duration::from_millis(5)).unwrap();
    let mut bytes = [0; 1500];
    let (length, source) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(source, driver.local_addr());
    assert_eq!(source.port(), driver.machine().target_addr().port());
    let packet = Packet::decode(
        &Message::decode(&bytes[..length], 1500, Default::default()).unwrap(),
        32,
        32,
    )
    .unwrap();
    assert_eq!(packet.entries[0].kind, entry_type::OFFER_SERVICE);
    driver
        .configure_find(Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 0,
        }))
        .unwrap();
    driver.find(0x4321, 1, 1, 0).unwrap();
    driver.poll(Duration::from_millis(5)).unwrap();
    let (length, source) = peer.recv_from(&mut bytes).unwrap();
    assert_eq!(source.port(), driver.machine().target_addr().port());
    let packet = Packet::decode(
        &Message::decode(&bytes[..length], 1500, Default::default()).unwrap(),
        32,
        32,
    )
    .unwrap();
    assert_eq!(packet.entries[0].kind, entry_type::FIND_SERVICE);
    let find = Entry::service(entry_type::FIND_SERVICE, key().service, 1, 1, 0, 1);
    peer.send_to(
        &Packet {
            reboot: true,
            unicast: true,
            entries: vec![find],
            options: vec![],
        }
        .encode(1)
        .unwrap()
        .encode()
        .unwrap(),
        driver.local_addr(),
    )
    .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    let (_, packet) = response(&peer);
    assert_eq!(packet.entries[0].kind, entry_type::OFFER_SERVICE);
    assert_eq!(
        driver
            .machine()
            .outbound_session(peer.local_addr().unwrap()),
        Some((2, true))
    );
    assert_eq!(
        driver
            .machine()
            .outbound_session(driver.machine().target_addr()),
        Some((3, true))
    );
}

#[tokio::test]
async fn driver_sync_hook_drains_and_downgrades_queued_ack_on_association_loss() {
    let (mut driver, failures, peer) = fault_driver(32);
    driver.enable_async().unwrap();
    driver.set_offered_group_specs(
        key(),
        BTreeMap::from([(
            1,
            OfferedGroupSpec {
                transports: BTreeSet::from([ProviderTransport::Tcp]),
                has_udp_field: false,
            },
        )]),
    );
    let assoc_peer: SocketAddr = "127.0.0.1:30501".parse().unwrap();
    let assoc_key = AssociationKey {
        service: key(),
        peer: assoc_peer,
        transport: ProviderTransport::Tcp,
    };

    struct TestSync {
        assoc_key: AssociationKey,
        alive: bool,
        applied: usize,
    }
    impl DriverSync for TestSync {
        fn sync_before_apply(&mut self, machine: &mut SdMachine, message: &DecodedSdMessage) {
            if !message.subscribe_services().is_empty() {
                self.applied += 1;
                machine.set_provider_association(
                    self.assoc_key,
                    self.alive.then_some(AssociationGeneration(1)),
                );
            }
        }
        fn sync_before_transmit(&mut self, machine: &mut SdMachine) {
            machine.set_provider_association(
                self.assoc_key,
                self.alive.then_some(AssociationGeneration(1)),
            );
        }
    }

    let mut tcp_sub = subscribe();
    tcp_sub.options = vec![OptionValue::ipv4([127, 0, 0, 1], 30501, true, false)];
    peer.send_to(
        &tcp_sub.encode(1).unwrap().encode().unwrap(),
        driver.local_addr(),
    )
    .unwrap();
    wait_for_queued_unicast(&driver).await;
    // Block initial Offer + queued ACK so we can drop association before actual send!
    failures
        .borrow_mut()
        .extend([io::ErrorKind::WouldBlock, io::ErrorKind::WouldBlock]);
    let mut sync = TestSync {
        assoc_key,
        alive: true,
        applied: 0,
    };
    driver.poll_step_with(&mut sync).unwrap();
    assert_eq!(sync.applied, 1);
    assert_eq!(driver.status().pending_replies, 1);

    // Association drops before transmit -> sync_before_transmit downgrades ACK to NACK!
    sync.alive = false;
    driver.flush_outbound_with(&mut sync).unwrap();
    let mut saw_nack = false;
    for _ in 0..3 {
        let (_, pkt) = response(&peer);
        if pkt.entries[0].kind == entry_type::SUBSCRIBE_EVENTGROUP_ACK {
            assert_eq!(pkt.entries[0].ttl, 0);
            saw_nack = true;
            break;
        }
    }
    assert!(saw_nack);
    assert!(driver.next_event().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn link_local_ipv6_real_socket_interface_index_and_peer_history() {
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    let local = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        0,
        0,
        index,
    ));
    let peer_socket = UdpSocket::bind(local).unwrap();
    let peer = peer_socket.local_addr().unwrap();
    let mut driver = DiscoveryDriver::bind(local, peer, 32).unwrap();
    let mut endpoint = OptionValue::ip(peer.ip(), peer.port(), false, false);
    endpoint.kind = option_type::IPV6_SD_ENDPOINT;
    let with_option = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![endpoint],
    };
    let empty = Packet {
        reboot: true,
        unicast: true,
        entries: vec![],
        options: vec![],
    };
    peer_socket
        .send_to(
            &empty.encode(1).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    peer_socket
        .send_to(
            &with_option.encode(2).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    peer_socket
        .send_to(
            &empty.encode(3).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    assert_eq!(driver.status().peers, 1);
    assert!(driver.next_event().is_none());
    peer_socket
        .send_to(
            &with_option.encode(2).unwrap().encode().unwrap(),
            driver.local_addr(),
        )
        .unwrap();
    driver.poll(Duration::from_secs(1)).unwrap();
    assert!(matches!(driver.next_event(), Some(SdEvent::PeerRestarted(p)) if p == peer));
}

//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol and SOME/IP Service Discovery Protocol.
use someipx_protocol::id::ServiceKey;
use someipx_protocol::sd::{FindTiming, OfferConfig, OfferTiming, SdEvent};
use someipx_transport::datagram::{DatagramSocket, UdpRecvBatch};
use someipx_transport::discovery::DiscoveryDriver;
use someipx_transport::*;
use std::{
    cell::Cell,
    io,
    net::{SocketAddr, UdpSocket},
    time::Duration,
};
#[allow(dead_code)]
#[path = "support/sd_peer.rs"]
mod sd_peer;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::sd::entry_type;
use someipx_wire::{Message, Reassembler, TpConfig, decode_datagram};
fn message(n: usize) -> Message {
    Message {
        service_id: 0x1234,
        method_id: 1,
        client_id: 2,
        session_id: 3,
        interface_version: 1,
        message_type: message_type::REQUEST,
        return_code: return_code::OK,
        payload: vec![0xa5; n].into(),
    }
}
#[test]
fn udp_independent_golden_peer() {
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ep = DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let encoded = message(1).encode().unwrap();
    ep.send_to(&encoded, raw.local_addr().unwrap()).unwrap();
    let mut b = [0; 32];
    let (n, peer) = raw.recv_from(&mut b).unwrap();
    assert_eq!(
        &b[..n],
        &[0x12, 0x34, 0, 1, 0, 0, 0, 9, 0, 2, 0, 3, 1, 1, 0, 0, 0xa5]
    );
    let reply = [
        0x12, 0x34, 0, 1, 0, 0, 0, 9, 0, 2, 0, 3, 1, 1, 0x80, 0, 0x42,
    ];
    raw.send_to(&reply, peer).unwrap();
    let datagram = ep.recv(Duration::from_secs(2)).unwrap();
    let m = Message::decode(&datagram.bytes, usize::MAX, Default::default()).unwrap();
    assert_eq!(m.message_type, 0x80);
    assert_eq!(&m.payload[..], [0x42]);
}
#[tokio::test(flavor = "current_thread")]
async fn udp_tp_real_socket() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = receiver.local_addr().unwrap();
    let original = message(16000);
    let parts: Vec<_> = someipx_wire::segment_parts(
        &original,
        &TpConfig {
            datagram_budget: 1472,
        },
    )
    .unwrap()
    .map(|part| part.encode())
    .collect();
    let send = async {
        for bytes in &parts {
            sender.send_to(bytes, address).await.unwrap();
        }
    };
    let receive = async {
        let mut batch = UdpRecvBatch::new();
        let mut reassembler = Reassembler::<SocketAddr>::new(8 * 1024 * 1024, 128, 1000);
        loop {
            let n =
                tokio::time::timeout(Duration::from_secs(3), batch.recv_from_batch(&receiver, 16))
                    .await
                    .unwrap()
                    .unwrap();
            for idx in 0..n {
                let (bytes, peer) = batch.slot(idx);
                let peer = peer.unwrap();
                for item in decode_datagram(bytes, usize::MAX, Default::default()) {
                    if let Some(full) = reassembler.push(peer, item.unwrap(), 0).unwrap() {
                        return full;
                    }
                }
            }
        }
    };
    let (_, actual) = tokio::join!(send, receive);
    assert_eq!(actual, original);
}
#[tokio::test(flavor = "current_thread")]
async fn tp_same_message_and_source_port_are_isolated_by_source_ip() {
    // PRS_SOMEIP_00740: same Message/Client/Session IDs and source port,
    // but distinct source IPs. Both senders stay on loopback; no alias or
    // physical interface change is needed for this dual-stack listener.
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let std_receiver: UdpSocket = socket.into();
    std_receiver.set_nonblocking(true).unwrap();
    let receiver = tokio::net::UdpSocket::from_std(std_receiver).unwrap();
    let port = receiver.local_addr().unwrap().port();
    let ipv4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ipv6 = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    ipv6.set_only_v6(true).unwrap();
    ipv6.bind(
        &SocketAddr::new(
            std::net::Ipv6Addr::LOCALHOST.into(),
            ipv4.local_addr().unwrap().port(),
        )
        .into(),
    )
    .unwrap();
    let ipv6: UdpSocket = ipv6.into();
    let first = message(2000);
    let second = Message {
        payload: vec![0x42; 2000].into(),
        ..first.clone()
    };
    let parts = [first.clone(), second.clone()].map(|message| {
        someipx_wire::segment_parts(
            &message,
            &TpConfig {
                datagram_budget: 1416,
            },
        )
        .unwrap()
        .map(|part| part.encode())
        .collect::<Vec<_>>()
    });
    let v4_target = SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), port);
    let v6_target = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), port);
    let mut batch = UdpRecvBatch::new();
    let mut reassembler = Reassembler::<SocketAddr>::new(8 * 1024 * 1024, 128, 1000);
    ipv4.send_to(&parts[0][0], v4_target).unwrap();
    ipv6.send_to(&parts[1][0], v6_target).unwrap();
    // Consume both first segments before either final segment can arrive.
    let mut first_segments = 0;
    while first_segments < 2 {
        let n = tokio::time::timeout(Duration::from_secs(1), batch.recv_from_batch(&receiver, 16))
            .await
            .unwrap()
            .unwrap();
        for idx in 0..n {
            let (bytes, peer) = batch.slot(idx);
            let msg = Message::decode(bytes, usize::MAX, Default::default()).unwrap();
            assert!(reassembler.push(peer.unwrap(), msg, 0).unwrap().is_none());
            first_segments += 1;
        }
    }
    assert_eq!(reassembler.usage().0, 2);
    ipv6.send_to(&parts[1][1], v6_target).unwrap();
    let n = tokio::time::timeout(Duration::from_secs(1), batch.recv_from_batch(&receiver, 16))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
    let (bytes, source) = batch.slot(0);
    let source = source.unwrap();
    let actual = reassembler
        .push(
            source,
            Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
            0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(actual, second);
    assert_eq!(
        source.ip(),
        std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    );
    drop(actual);
    ipv4.send_to(&parts[0][1], v4_target).unwrap();
    let n = tokio::time::timeout(Duration::from_secs(1), batch.recv_from_batch(&receiver, 16))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 1);
    let (bytes, source) = batch.slot(0);
    let source = source.unwrap();
    let actual = reassembler
        .push(
            source,
            Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
            0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(actual, first);
    assert_eq!(source.port(), ipv6.local_addr().unwrap().port());
    assert_eq!(
        source.ip(),
        std::net::IpAddr::V6(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped())
    );
    drop(actual);
    assert_eq!(reassembler.usage(), (0, 0));
}
#[test]
fn udp_timeout_bounded() {
    let e = DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let start = std::time::Instant::now();
    assert!(matches!(
        e.recv(Duration::from_millis(10)),
        Err(Error::Timeout)
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
}
#[test]
fn udp_message_errors_preserve_valid_prefix_and_suffix_in_order() {
    let receiver = DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let prefix = message(1);
    let suffix = Message {
        payload: vec![0x42; 2].into(),
        ..prefix.clone()
    };
    let mut reassembler = Reassembler::<SocketAddr>::new(8 * 1024 * 1024, 128, 1000);
    for bad in [
        {
            let mut bad = prefix.encode().unwrap();
            bad[14] = 3; // Unknown type, but the next message boundary is known.
            bad
        },
        Message {
            message_type: message_type::TP_FLAG,
            payload: vec![0, 0, 0, 17, 7].into(), // Misaligned nonfinal TP.
            ..prefix.clone()
        }
        .encode()
        .unwrap(),
    ] {
        let datagram = [prefix.encode().unwrap(), bad, suffix.encode().unwrap()].concat();
        sender.send_to(&datagram, receiver.local_addr()).unwrap();
        let received = receiver.recv(Duration::from_secs(1)).unwrap();
        let results: Vec<_> = decode_datagram(&received.bytes, usize::MAX, Default::default())
            .into_iter()
            .map(|item| {
                let message = item?;
                reassembler.push(received.source, message, 0)
            })
            .collect();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].as_ref().unwrap().as_ref().unwrap(), &prefix);
        assert!(results[1].is_err());
        assert_eq!(results[2].as_ref().unwrap().as_ref().unwrap(), &suffix);
    }
}
#[test]
fn sd_independent_find_and_offer() {
    use someipx_wire::sd::OptionValue;
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut engine, peer) = sd_peer::Peer::driver(peer, 16);
    engine
        .provide(
            ServiceKey {
                service: 0x1234,
                instance: 1,
                major: 1,
            },
            0,
            60,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 0,
                    repetition_base_ms: 100,
                    repetitions: 0,
                    cyclic_ms: 60_000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    // Enter Main and drain the initial Offer; Find must not bypass Initial Wait.
    engine.poll(Duration::from_millis(1)).unwrap();
    peer.recv_from(&mut [0; 512]).unwrap();
    // Independent FindService frame: SOME/IP header + SD header + one 16-byte service entry.
    let find = [
        0xff, 0xff, 0x81, 0, 0, 0, 0, 36, 0, 0, 0, 1, 1, 1, 2, 0, 0xc0, 0, 0, 0, 0, 0, 0, 16, 0, 0,
        0, 0, 0x12, 0x34, 0xff, 0xff, 0xff, 0, 0, 3, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
    ];
    // Find TTL carries no lease: zero, ordinary and all-ones are equivalent.
    for (sequence, ttl) in [(2u16, 0u32), (3, 3), (4, 0xffffff)] {
        let mut packet = find;
        packet[10..12].copy_from_slice(&sequence.to_be_bytes());
        packet[33..36].copy_from_slice(&ttl.to_be_bytes()[1..]);
        peer.send_to(&packet, engine.local_addr()).unwrap();
        engine.poll(Duration::from_secs(1)).unwrap();
        let mut b = [0; 512];
        let (n, _) = peer.recv_from(&mut b).unwrap();
        assert_eq!(n, 56);
        assert_eq!(&b[24..28], &[1, 0, 0, 0x10]);
        assert_eq!(&b[33..36], &[0, 0, 60]);
        assert_eq!(&b[44..n], &[0, 9, 4, 0, 127, 0, 0, 1, 0, 17, 0x77, 0x24]);
    }
}
#[cfg(unix)]
#[test]
fn destination_metadata_distinguishes_multicast_and_unicast() {
    use someipx_transport::datagram::DatagramSocket;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let group: Ipv4Addr = "239.255.67.89".parse().unwrap();
    let receiver =
        DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), Some(IpAddr::V4(group))).unwrap();
    let source = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    source
        .bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    source.set_multicast_if_v4(&Ipv4Addr::LOCALHOST).unwrap();
    source.set_multicast_loop_v4(true).unwrap();
    let source: UdpSocket = source.into();
    source
        .send_to(
            b"multicast",
            SocketAddr::new(group.into(), receiver.local_addr().port()),
        )
        .unwrap();
    let d = receiver.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(d.destination, IpAddr::V4(group));
    assert_eq!(d.bytes, b"multicast");
    source.send_to(b"unicast", receiver.local_addr()).unwrap();
    let d = receiver.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(d.destination, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(d.bytes, b"unicast");
}
#[test]
fn sd_subscription_ack_counter_and_initial_rules() {
    use someipx_wire::sd::{Entry, OptionValue, Packet};
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (mut engine, peer) = sd_peer::Peer::driver(peer, 16);
    let key = ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    };
    engine
        .provide(
            key,
            0,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
            vec![1],
            OfferConfig {
                schedule: OfferTiming {
                    initial_ms: 1000,
                    repetition_base_ms: 100,
                    repetitions: 1,
                    cyclic_ms: 1000,
                },
                response_min_ms: 0,
                response_max_ms: 0,
            },
        )
        .unwrap();
    let mut entry = Entry::eventgroup(
        entry_type::SUBSCRIBE_EVENTGROUP,
        key.service,
        key.instance,
        key.major,
        1,
        3,
        3,
    )
    .unwrap();
    entry.first_count = 1;
    let options = vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)];
    let mut buffer = [0; 512];
    for (session, initial) in [(1, true), (2, false)] {
        let p = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry.clone()],
            options: options.clone(),
        }
        .encode(session)
        .unwrap()
        .encode()
        .unwrap();
        peer.send_to(&p, engine.local_addr()).unwrap();
        engine.poll(Duration::from_secs(1)).unwrap();
        let (n, _) = peer.recv_from(&mut buffer).unwrap();
        let ack = Message::decode(&buffer[..n], 1400, Default::default()).unwrap();
        let ack = Packet::decode(&ack, 10, 10).unwrap();
        assert_eq!(ack.entries[0].kind, 7);
        assert_eq!(ack.entries[0].counter(), 3);
        assert_eq!(ack.entries[0].ttl, 3);
        match engine.next_event().unwrap() {
            SdEvent::Subscribed { initial: i, .. } => assert_eq!(i, initial),
            other => panic!("{other:?}"),
        }
    }
    let mut stop = entry.clone();
    stop.ttl = 0;
    let p = Packet {
        reboot: true,
        unicast: true,
        entries: vec![stop, entry],
        options,
    }
    .encode(3)
    .unwrap()
    .encode()
    .unwrap();
    peer.send_to(&p, engine.local_addr()).unwrap();
    engine.poll(Duration::from_secs(1)).unwrap();
    peer.recv_from(&mut buffer).unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(SdEvent::Unsubscribed { .. })
    ));
    assert!(matches!(
        engine.next_event(),
        Some(SdEvent::Subscribed { initial: true, .. })
    ));
}

#[test]
fn domain_find_policy_schedules_queries_independently() {
    fn poll_for(engine: &mut DiscoveryDriver, duration: Duration) {
        let deadline = std::time::Instant::now() + duration;
        while std::time::Instant::now() < deadline {
            engine
                .poll(deadline.saturating_duration_since(std::time::Instant::now()))
                .unwrap();
        }
    }
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_millis(10)))
        .unwrap();
    let (mut engine, raw) = sd_peer::Peer::driver(raw, 16);
    engine
        .configure_find(Some(FindTiming {
            initial_min_ms: 100,
            initial_max_ms: 100,
            repetition_base_ms: 10,
            repetitions: 0,
        }))
        .unwrap();
    engine.find(0x1111, 1, 1, 0).unwrap();
    poll_for(&mut engine, Duration::from_millis(50));
    engine.find(0x2222, 1, 1, 0).unwrap();
    let mut bytes = [0; 256];
    assert!(raw.recv_from(&mut bytes).is_err());
    poll_for(&mut engine, Duration::from_millis(50));
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    assert_eq!(n, 44);
    assert_eq!(&bytes[28..30], &[0x11, 0x11]);
    assert!(raw.recv_from(&mut bytes).is_err());
    poll_for(&mut engine, Duration::from_millis(60));
    raw.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[28..30], &[0x22, 0x22]);
}

#[test]
fn stop_offer_is_passive_but_ttl_expiry_restarts_the_domain_find_policy() {
    use someipx_wire::sd::{Entry, Packet};
    let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
    raw.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let (mut engine, raw) = sd_peer::Peer::driver(raw, 16);
    engine
        .configure_find(Some(FindTiming {
            initial_min_ms: 120,
            initial_max_ms: 120,
            repetition_base_ms: 70,
            repetitions: 0,
        }))
        .unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    for (session, ttl) in [(1, 3), (2, 0)] {
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, ttl);
        entry.first_count = 1;
        let packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![entry],
            options: vec![someipx_wire::sd::OptionValue::ipv4(
                [127, 0, 0, 1],
                raw.local_addr().unwrap().port(),
                false,
                false,
            )],
        };
        raw.send_to(
            &packet.encode(session).unwrap().encode().unwrap(),
            engine.local_addr(),
        )
        .unwrap();
        engine.poll(Duration::from_millis(5)).unwrap();
        let event = engine
            .next_event()
            .expect("valid Offer/StopOffer must change discovery");
        assert!(matches!(
            (ttl, event),
            (3, SdEvent::Available(_)) | (0, SdEvent::Unavailable { .. })
        ));
    }
    // PRS_SOMEIPSD_00430: StopOffer enters Stopped, retaining passive interest.
    engine.poll(Duration::from_millis(150)).unwrap();
    let mut bytes = [0; 256];
    assert!(raw.recv_from(&mut bytes).is_err());
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 1);
    offer.first_count = 1;
    raw.send_to(
        &Packet {
            reboot: true,
            unicast: true,
            entries: vec![offer],
            options: vec![someipx_wire::sd::OptionValue::ipv4(
                [127, 0, 0, 1],
                raw.local_addr().unwrap().port(),
                false,
                false,
            )],
        }
        .encode(3)
        .unwrap()
        .encode()
        .unwrap(),
        engine.local_addr(),
    )
    .unwrap();
    engine.poll(Duration::from_millis(5)).unwrap();
    assert!(matches!(engine.next_event(), Some(SdEvent::Available(_))));
    // Unlike StopOffer, TTL expiry starts the configured 120 ms Initial Wait.
    engine.poll(Duration::from_millis(1050)).unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(SdEvent::Unavailable { .. })
    ));
    assert!(raw.recv_from(&mut bytes).is_err());
    engine.poll(Duration::from_millis(150)).unwrap();
    let (n, _) = raw.recv_from(&mut bytes).unwrap();
    assert_eq!(n, 44);
    assert_eq!(&bytes[24..30], &[0, 0, 0, 0, 0x12, 0x34]);
}

#[tokio::test(flavor = "current_thread")]
async fn reactor_sd_timers_continue_while_peer_is_idle() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let raw = UdpSocket::bind("127.0.0.1:0").unwrap();
            let (mut engine, peer) = sd_peer::Peer::driver(raw, 32);
            let receiver = tokio::net::UdpSocket::from_std(peer.into_multicast()).unwrap();
            engine.enable_async().unwrap();
            engine
                .provide(
                    ServiceKey {
                        service: 0x1234,
                        instance: 1,
                        major: 1,
                    },
                    0,
                    3,
                    vec![someipx_wire::sd::OptionValue::ipv4(
                        [127, 0, 0, 1],
                        receiver.local_addr().unwrap().port(),
                        false,
                        false,
                    )],
                    vec![],
                    OfferConfig {
                        schedule: OfferTiming {
                            initial_ms: 0,
                            repetition_base_ms: 5,
                            repetitions: 0,
                            cyclic_ms: 15,
                        },
                        response_min_ms: 0,
                        response_max_ms: 0,
                    },
                )
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_idle_server, _) = listener.accept().await.unwrap();
            let idle = tokio::task::spawn_local(async move { client.readable().await });
            let engine_task = tokio::task::spawn_local(async move {
                loop {
                    engine.poll_step().unwrap();
                    engine.wait_ready(Duration::from_millis(20)).await.unwrap();
                }
            });
            let mut bytes = [0; 256];
            for _ in 0..5 {
                let (n, _) = tokio::time::timeout(
                    Duration::from_millis(100),
                    receiver.recv_from(&mut bytes),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(n, 56);
                assert_eq!(bytes[24], 1);
            }
            assert!(!idle.is_finished());
            engine_task.abort();
            idle.abort();
            let _ = engine_task.await;
            let _ = idle.await;
        })
        .await;
}

#[test]
fn destination_metadata_survives_prequeued_startup_packet() {
    use someipx_transport::datagram::DatagramSocket;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let prepared = DatagramSocket::bind(address.parse().unwrap(), None).unwrap();
        let local = prepared.local_addr();
        let sender = UdpSocket::bind(address).unwrap();
        sender.send_to(b"before-reactor", local).unwrap();
        // The aggregate handoff duplicates both prepared descriptors, never rebinds.
        let adopted = prepared.try_clone().unwrap();
        drop(prepared);
        let received = adopted.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(received.bytes, b"before-reactor");
        assert_eq!(received.destination, local.ip());
        assert_ne!(received.interface, 0);
    }
}

/// Independent SD encoding: Entry arrays share an Option array; no codec under test.
fn sd_frame(entries: &[[u8; 16]], options: &[u8], session: u16) -> Vec<u8> {
    let mut payload = vec![0xc0, 0, 0, 0];
    payload.extend_from_slice(&((entries.len() * 16) as u32).to_be_bytes());
    for entry in entries {
        payload.extend_from_slice(entry);
    }
    payload.extend_from_slice(&(options.len() as u32).to_be_bytes());
    payload.extend_from_slice(options);
    let mut frame = vec![0xff, 0xff, 0x81, 0];
    frame.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
    frame.extend_from_slice(&[0, 0]);
    frame.extend_from_slice(&session.to_be_bytes());
    frame.extend_from_slice(&[1, 1, 2, 0]);
    frame.extend_from_slice(&payload);
    frame
}
fn sd_offer_entry(service: u16, ttl: u32, option: u8) -> [u8; 16] {
    let mut entry = [0; 16];
    entry[0] = 1;
    entry[1] = option;
    entry[3] = 0x10;
    entry[4..6].copy_from_slice(&service.to_be_bytes());
    entry[6..8].copy_from_slice(&1u16.to_be_bytes());
    entry[8] = 1;
    entry[9..12].copy_from_slice(&ttl.to_be_bytes()[1..]);
    entry
}
#[test]
fn sd_receives_many_entries_shared_options_and_concatenated_messages() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (mut engine, peer) = sd_peer::Peer::driver(peer, 256);
    engine
        .configure_find(Some(FindTiming {
            initial_min_ms: 60_000,
            initial_max_ms: 60_000,
            repetition_base_ms: 100,
            repetitions: 0,
        }))
        .unwrap();
    let entries: Vec<_> = (1..=100)
        .map(|service| {
            engine.find(service, 1, 1, 0).unwrap();
            sd_offer_entry(service, 7, u8::from(service > 50))
        })
        .collect();
    let options = [
        0, 9, 4, 0, 127, 0, 0, 1, 0, 17, 0x75, 0x30, 0, 9, 4, 0, 127, 0, 0, 1, 0, 17, 0x75, 0x31,
    ];
    let frame = sd_frame(&entries, &options, 1);
    assert!(frame.len() > 1400);
    peer.send_to(&frame, engine.local_addr()).unwrap();
    engine.poll(Duration::from_millis(10)).unwrap();
    let mut found = std::collections::BTreeSet::new();
    while let Some(event) = engine.next_event() {
        if let SdEvent::Available(remote) = event {
            let (_, port, _) = remote.endpoints[0].endpoint().unwrap();
            assert_eq!(
                port,
                if remote.key.service <= 50 {
                    30000
                } else {
                    30001
                }
            );
            assert!(found.insert(remote.key.service));
        }
    }
    assert_eq!(found.len(), 100);
    // Mixed StopOffer and Offer in one Entry array; independent following
    // SOME/IP-SD message in the same UDP datagram must also be processed.
    engine.find(101, 1, 1, 0).unwrap();
    engine.find(102, 1, 1, 0).unwrap();
    let mut mixed = sd_frame(
        &[sd_offer_entry(1, 0, 0), sd_offer_entry(101, 7, 0)],
        &options[..12],
        2,
    );
    mixed.extend(sd_frame(&[sd_offer_entry(102, 7, 0)], &options[..12], 3));
    peer.send_to(&mixed, engine.local_addr()).unwrap();
    engine.poll(Duration::from_millis(10)).unwrap();
    let mut available = std::collections::BTreeSet::new();
    let mut stopped = false;
    while let Some(event) = engine.next_event() {
        match event {
            SdEvent::Available(r) => {
                available.insert(r.key.service);
            }
            SdEvent::Unavailable { key: k, .. } if k.service == 1 => stopped = true,
            _ => {}
        }
    }
    assert_eq!(available, std::collections::BTreeSet::from([101, 102]));
    assert!(stopped);
    // Invalid SD semantic header with a trustworthy SOME/IP length boundary:
    // report it, without suppressing a later valid message in the datagram.
    engine.find(103, 1, 1, 0).unwrap();
    let mut invalid = sd_frame(&[], &[], 4);
    invalid[15] = 1;
    invalid.extend(sd_frame(&[sd_offer_entry(103, 7, 0)], &options[..12], 5));
    peer.send_to(&invalid, engine.local_addr()).unwrap();
    assert!(engine.poll(Duration::from_millis(10)).is_err());
    assert!(matches!(engine.next_event(), Some(SdEvent::Available(r)) if r.key.service == 103));
}

#[tokio::test(flavor = "current_thread")]
async fn sd_batches_find_offer_and_shutdown_with_shared_options_and_bounded_size() {
    use someipx_wire::sd::{FIND_TTL_PLACEHOLDER, MAX_PAYLOAD_BYTES, OptionValue, Packet};
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let capture_port: u16 = std::env::var("SOMEIPX_SD_CAPTURE_PORT")
        .map(|value| value.parse().unwrap())
        .unwrap_or(0);
    let (mut engine, peer) = sd_peer::Peer::driver_at(peer, 256, capture_port);
    engine.enable_async().unwrap();
    engine
        .configure_find(Some(FindTiming {
            initial_min_ms: 0,
            initial_max_ms: 0,
            repetition_base_ms: 100,
            repetitions: 0,
        }))
        .unwrap();
    engine.find(1001, 1, 1, 0).unwrap();
    engine.find(1002, 1, 1, 0).unwrap();
    for service in 1..=100 {
        engine
            .provide(
                ServiceKey {
                    service,
                    instance: 1,
                    major: 1,
                },
                0,
                60,
                vec![OptionValue::ipv4([127, 0, 0, 1], 30571, false, false)],
                vec![],
                OfferConfig {
                    schedule: OfferTiming {
                        initial_ms: 0,
                        repetition_base_ms: 100,
                        repetitions: 0,
                        cyclic_ms: 60_000,
                    },
                    response_min_ms: 0,
                    response_max_ms: 0,
                },
            )
            .unwrap();
    }
    engine.poll_step().unwrap();
    let mut bytes = [0; 2048];
    let mut offered = std::collections::BTreeSet::new();
    let mut finds = 0;
    for session in 1..=2 {
        let (size, _) = peer.recv_from(&mut bytes).unwrap();
        assert!(size <= 16 + MAX_PAYLOAD_BYTES);
        let message =
            Message::decode(&bytes[..size], MAX_PAYLOAD_BYTES, Default::default()).unwrap();
        assert_eq!(message.session_id, session);
        let packet = Packet::decode(&message, 256, 256).unwrap();
        assert_eq!(packet.options.len(), 1);
        for entry in packet.entries {
            if entry.kind == entry_type::FIND_SERVICE {
                assert_eq!(entry.ttl, FIND_TTL_PLACEHOLDER);
                finds += 1;
            } else {
                assert_eq!(entry.kind, entry_type::OFFER_SERVICE);
                assert_eq!(entry.ttl, 60);
                assert_eq!((entry.first_option, entry.first_count), (0, 1));
                assert!(offered.insert(entry.service));
            }
        }
    }
    assert_eq!(finds, 2);
    assert_eq!(offered.len(), 100);
    for service in 1..=100 {
        engine
            .withdraw(ServiceKey {
                service,
                instance: 1,
                major: 1,
            })
            .unwrap();
    }
    engine.close_async(Duration::from_secs(2)).await.unwrap();
    let mut stopped = std::collections::BTreeSet::new();
    for session in 3..=4 {
        let (size, _) = peer.recv_from(&mut bytes).unwrap();
        assert!(size <= 16 + MAX_PAYLOAD_BYTES);
        let message =
            Message::decode(&bytes[..size], MAX_PAYLOAD_BYTES, Default::default()).unwrap();
        assert_eq!(message.session_id, session);
        let packet = Packet::decode(&message, 256, 256).unwrap();
        assert_eq!(packet.options.len(), 1);
        for entry in packet.entries {
            assert_eq!(entry.ttl, 0);
            assert!(stopped.insert(entry.service));
        }
    }
    assert_eq!(offered, stopped);
}

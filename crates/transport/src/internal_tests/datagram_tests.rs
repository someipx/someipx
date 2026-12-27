use super::*;
#[test]
fn prepared_queue_clone_and_failed_group_reservation_release_all_descriptors() {
    if !crate::test_network::enter() {
        return;
    }
    let prepared = DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), None).unwrap();
    let local = prepared.local_addr();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"queued", local).unwrap();
    prepared
        .socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    assert_eq!(prepared.socket.peek_from(&mut [0; 16]).unwrap().0, 6);
    let adopted = prepared.try_clone().unwrap();
    drop(prepared);
    assert_eq!(
        adopted.recv(Duration::from_secs(1)).unwrap().bytes,
        b"queued"
    );
    assert!(
        DatagramSocket::bind(local, None).is_err(),
        "one reader per concrete identity"
    );
    drop(adopted);
    let group: IpAddr = "239.255.43.93".parse().unwrap();
    let blocker = UdpSocket::bind(SocketAddr::new(group, local.port())).unwrap();
    assert!(DatagramSocket::bind(local, Some(group)).is_err());
    let source = DatagramSocket::bind(local, None).unwrap();
    drop(blocker);
    let joined = source
        .with_group(Some(group), someipx_config::SocketQos::default())
        .unwrap();
    assert_eq!(joined.local_addr(), source.local_addr());
    drop(source);
    drop(joined);
    UdpSocket::bind(local).unwrap();
    UdpSocket::bind(SocketAddr::new(group, local.port())).unwrap();
}
#[cfg(target_os = "macos")]
#[test]
fn dual_ipv6_sources_share_multicast_without_stealing_unicast_and_receive_fairly() {
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    let group: IpAddr = "ff02::116".parse().unwrap();
    let first = DatagramSocket::bind("[::1]:0".parse().unwrap(), Some(group)).unwrap();
    let second = DatagramSocket::prepare(
        SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            first.local_addr().port(),
            0,
            index,
        )),
        Some(group),
        index,
        someipx_config::SocketQos::default(),
        None,
    )
    .unwrap();
    assert!(first.bound_to_interface(index).unwrap());
    assert!(second.bound_to_interface(index).unwrap());
    let sender = DatagramSocket::bind("[::1]:0".parse().unwrap(), None).unwrap();
    for sequence in 0..32u8 {
        sender.send_to(&[0, sequence], first.local_addr()).unwrap();
        sender.send_to(&[1, sequence], second.local_addr()).unwrap();
    }
    sender
        .send_to(b"shared", SocketAddr::new(group, first.local_addr().port()))
        .unwrap();
    for (receiver, tag) in [(&first, 0), (&second, 1)] {
        // Confirm both queues contain data before testing round-robin order;
        // multicast loopback delivery itself may be scheduled asynchronously.
        receiver
            .multicast
            .as_ref()
            .unwrap()
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(
            receiver
                .multicast
                .as_ref()
                .unwrap()
                .peek_from(&mut [0; 32])
                .unwrap()
                .0,
            6
        );
        let a = receiver.recv(Duration::from_secs(1)).unwrap();
        let b = receiver.recv(Duration::from_secs(1)).unwrap();
        assert_eq!(a.bytes, vec![tag, 0]);
        assert_eq!(a.destination, receiver.local_addr().ip());
        assert_eq!(b.bytes, b"shared");
        assert_eq!(b.destination, group);
        for sequence in 1..32u8 {
            assert_eq!(
                receiver.recv(Duration::from_secs(1)).unwrap().bytes,
                vec![tag, sequence]
            );
        }
        receiver.send_to(&[tag], sender.local_addr()).unwrap();
        assert_eq!(
            sender.recv(Duration::from_secs(1)).unwrap().source,
            receiver.local_addr()
        );
        assert!(matches!(receiver.try_recv(), Err(Error::Timeout)));
    }
    let changed = first
        .with_group(
            Some("ff02::117".parse().unwrap()),
            someipx_config::SocketQos::default(),
        )
        .unwrap();
    drop(first);
    sender
        .send_to(b"old", SocketAddr::new(group, second.local_addr().port()))
        .unwrap();
    assert_eq!(second.recv(Duration::from_secs(1)).unwrap().bytes, b"old");
    assert!(matches!(
        changed.recv(Duration::from_millis(20)),
        Err(Error::Timeout)
    ));
    sender
        .send_to(
            b"new",
            SocketAddr::new(changed.group().unwrap(), changed.local_addr().port()),
        )
        .unwrap();
    assert_eq!(changed.recv(Duration::from_secs(1)).unwrap().bytes, b"new");
    assert!(matches!(
        second.recv(Duration::from_millis(20)),
        Err(Error::Timeout)
    ));
}
#[cfg(target_os = "macos")]
#[test]
fn ipv6_link_local_multicast_retains_explicit_domain_zone() {
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert_ne!(index, 0);
    let local = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        0,
        0,
        index,
    ));
    let group = "ff02::115".parse().unwrap();
    let receiver = DatagramSocket::bind(local, Some(group)).unwrap();
    let sender = DatagramSocket::bind(local, None).unwrap();
    assert_eq!(receiver.interface_index(), index);
    sender
        .send_to(
            b"scoped multicast",
            SocketAddr::new(group, receiver.local_addr().port()),
        )
        .unwrap();
    let packet = receiver.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(packet.bytes, b"scoped multicast");
    assert_eq!(packet.source, sender.local_addr());
    assert_eq!(packet.destination, group);
    assert_eq!(packet.interface, index);
    receiver
        .send_to(b"scoped reply", sender.local_addr())
        .unwrap();
    let packet = sender.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(packet.source, receiver.local_addr());
    assert_eq!(packet.bytes, b"scoped reply");
}
#[test]
fn ipv6_multicast_keeps_configured_source_and_destination_metadata() {
    if !crate::test_network::enter() {
        return;
    }
    let bind_address = crate::test_network::ipv6_address();
    let group: IpAddr = "ff02::114".parse().unwrap();
    let receiver = DatagramSocket::bind(bind_address, Some(group)).unwrap();
    let sender = DatagramSocket::bind(bind_address, None).unwrap();
    sender
        .send_to(
            b"multicast",
            SocketAddr::new(group, receiver.local_addr().port()),
        )
        .unwrap();
    let packet = receiver.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(packet.bytes, b"multicast");
    assert_eq!(packet.source, sender.local_addr());
    assert_eq!(packet.destination, group);
    assert_eq!(packet.interface, receiver.interface_index());
    // The group-only receiver is separate. Its reply must still
    // originate from the configured address, not a kernel-selected fe80 address.
    receiver.send_to(b"reply", sender.local_addr()).unwrap();
    let packet = sender.recv(Duration::from_secs(1)).unwrap();
    assert_eq!(packet.source, receiver.local_addr());
    assert_eq!(packet.bytes, b"reply");
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_try_send_segments_batches_tp_fragments_and_patches_session_id() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = receiver.local_addr().unwrap();
    let payload: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
    let message = someipx_wire::Message {
        service_id: 0x6a61,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: someipx_wire::protocol::message_type::NOTIFICATION,
        return_code: 0,
        payload: payload.clone().into(),
    };
    let segments: Vec<_> = someipx_wire::segment_parts(
        &message,
        &someipx_wire::TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap()
    .collect();
    assert!(segments.len() > 24);
    assert!(try_send_segments(&sender, Some(dst), &segments[..1], Some(42)).is_none());

    sender.writable().await.unwrap();
    let mut sent = 0;
    let mut batches = 0;
    while sent < segments.len() {
        if let Some(result) = try_send_segments(&sender, Some(dst), &segments[sent..], Some(42)) {
            match result {
                Ok(n) => {
                    assert!((1..=24).contains(&n));
                    sent += n;
                    batches += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    sender.writable().await.unwrap();
                }
                Err(e) => panic!("unexpected batch send error: {e}"),
            }
        } else {
            let mut buf = Vec::new();
            segments[sent].encode_notification_into(Some(42), &mut buf);
            sender.send_to(&buf, dst).await.unwrap();
            sent += 1;
        }
    }
    assert!(batches >= 2);

    let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 4, 1000);
    let mut buf = [0u8; 2048];
    let mut completed = None;
    for _ in 0..segments.len() {
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        let part =
            someipx_wire::Message::decode(&buf[..len], usize::MAX, Default::default()).unwrap();
        assert_eq!(part.session_id, 42);
        if let Some(full) = reassembler.push(peer, part, 0).unwrap() {
            completed = Some(full);
        }
    }
    let full = completed.expect("reassembled notification");
    assert_eq!(full.session_id, 42);
    assert_eq!(full.payload.as_ref(), payload.as_slice());
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_try_send_segments_batches_connected_std_udp_socket() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dst = receiver.local_addr().unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.set_nonblocking(true).unwrap();
    sender.connect(dst).unwrap();
    let payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
    let message = someipx_wire::Message {
        service_id: 0x6a61,
        method_id: 1,
        client_id: 7,
        session_id: 9,
        interface_version: 1,
        message_type: someipx_wire::protocol::message_type::REQUEST,
        return_code: 0,
        payload: payload.clone().into(),
    };
    let segments: Vec<_> = someipx_wire::segment_parts(
        &message,
        &someipx_wire::TpConfig {
            datagram_budget: 1416,
        },
    )
    .unwrap()
    .collect();
    assert_eq!(segments.len(), 48);
    assert!(try_send_segments(&sender, None, &segments[..1], None).is_none());

    let mut sent = 0;
    let mut batches = 0;
    while sent < segments.len() {
        if let Some(result) = try_send_segments(&sender, None, &segments[sent..], None) {
            match result {
                Ok(n) => {
                    assert!((1..=24).contains(&n));
                    sent += n;
                    batches += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::task::yield_now().await;
                }
                Err(e) => panic!("unexpected connected std batch send error: {e}"),
            }
        } else {
            let mut buf = Vec::new();
            segments[sent].encode_into(&mut buf);
            sender.send(&buf).unwrap();
            sent += 1;
        }
    }
    assert!(batches >= 2);

    let mut reassembler = someipx_wire::Reassembler::new(128 * 1024, 4, 1000);
    let mut buf = [0u8; 2048];
    let mut completed = None;
    for _ in 0..segments.len() {
        let (len, peer) =
            tokio::time::timeout(Duration::from_secs(2), receiver.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        let part =
            someipx_wire::Message::decode(&buf[..len], usize::MAX, Default::default()).unwrap();
        if let Some(full) = reassembler.push(peer, part, 0).unwrap() {
            completed = Some(full);
        }
    }
    let full = completed.expect("reassembled request");
    assert_eq!(full.session_id, 9);
    assert_eq!(full.payload.as_ref(), payload.as_slice());
}
#[cfg(target_os = "linux")]
#[test]
fn linux_datagram_multicast_socket_disables_multicast_all() {
    let group: IpAddr = "239.255.67.91".parse().unwrap();
    let socket = DatagramSocket::bind("127.0.0.1:0".parse().unwrap(), Some(group)).unwrap();
    let multicast = socket.multicast.as_ref().expect("multicast receiver");
    assert!(
        !socket2::SockRef::from(multicast)
            .multicast_all_v4()
            .unwrap(),
        "Linux DatagramSocket multicast receiver must disable IP_MULTICAST_ALL"
    );
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_try_send_to_many_and_recv_batch_roundtrip() {
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut receivers = Vec::new();
    let mut targets = Vec::new();
    for idx in 0..4u16 {
        let rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        targets.push((rx.local_addr().unwrap(), Some(idx + 10)));
        receivers.push(rx);
    }
    let message = someipx_wire::Message {
        service_id: 0x6a61,
        method_id: 0x8001,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: someipx_wire::protocol::message_type::NOTIFICATION,
        return_code: 0,
        payload: vec![0xAB; 64].into(),
    };
    let header = message.encode_header().unwrap();
    sender.writable().await.unwrap();
    let sent = try_send_to_many(&sender, header, &message.payload, &targets)
        .expect("multi-target batch")
        .unwrap();
    assert_eq!(sent, 4);
    let mut batch = UdpRecvBatch::new();
    for (idx, rx) in receivers.iter().enumerate() {
        let n = tokio::time::timeout(Duration::from_secs(2), batch.recv_from_batch(rx, 16))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 1);
        let (slice, peer) = batch.slot(0);
        assert_eq!(peer, Some(sender.local_addr().unwrap()));
        let (decoded, payload) =
            someipx_wire::Message::decode_borrowed(slice, usize::MAX, Default::default()).unwrap();
        assert_eq!(decoded.session_id, idx as u16 + 10);
        assert_eq!(payload, &[0xAB; 64]);
    }
}

#[test]
fn datagram_socket_prepare_applies_qos_dscp_and_reports_so_priority_support() {
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let index = someipx_platform::interface_index(iface).unwrap();
    let dscp_qos = someipx_config::SocketQos {
        dscp: Some(48), // CS6
        so_priority: None,
    };
    for (local, group) in [
        (
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            "239.255.43.94".parse::<IpAddr>().unwrap(),
        ),
        (
            "[::1]:0".parse::<SocketAddr>().unwrap(),
            "ff02::118".parse::<IpAddr>().unwrap(),
        ),
    ] {
        let prepared =
            DatagramSocket::prepare(local, Some(group), index, dscp_qos, Some(8)).unwrap();
        assert_eq!(
            someipx_platform::socket_dscp(&prepared.socket, local).unwrap(),
            48
        );
        assert_eq!(
            someipx_platform::socket_multicast_ttl(&prepared.socket, local).unwrap(),
            8
        );
        if let Some(mcast) = &prepared.multicast {
            assert_eq!(someipx_platform::socket_dscp(mcast, local).unwrap(), 48);
        }
    }
    let prio_qos = someipx_config::SocketQos {
        dscp: None,
        so_priority: Some(6),
    };
    let res = DatagramSocket::prepare("127.0.0.1:0".parse().unwrap(), None, index, prio_qos, None);
    #[cfg(target_os = "linux")]
    {
        let sock = res.unwrap();
        assert_eq!(someipx_platform::socket_priority(&sock.socket).unwrap(), 6);
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(matches!(
            res,
            Err(Error::Io(ref e)) if e.kind() == std::io::ErrorKind::Unsupported
        ));
    }
}

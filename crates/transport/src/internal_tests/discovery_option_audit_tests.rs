use super::*;
fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}
fn packet(entries: Vec<Entry>, options: Vec<OptionValue>) -> Packet {
    Packet {
        reboot: true,
        unicast: true,
        entries,
        options,
    }
}
#[test]
fn invalid_ack_has_no_active_lease_or_endpoint_and_fresh_offer_recovers() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = socket.local_addr().unwrap();
    let mut engine = DiscoveryEngine::bind("127.0.0.1:0".parse().unwrap(), peer, 32).unwrap();
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 3);
    offer.first_count = 1;
    let offer = packet(
        vec![offer],
        vec![OptionValue::ipv4([127, 0, 0, 1], peer.port(), false, false)],
    );
    engine.receive(offer.clone(), peer, 1, false).unwrap();
    assert!(matches!(engine.next_event(), Some(Event::Available(_))));
    engine
        .subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
        .unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Pending,
            ..
        })
    ));
    let mut ack =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP_ACK, 0x1234, 1, 1, 1, 3, 3).unwrap();
    ack.first_count = 1;
    engine
        .receive(
            packet(
                vec![ack.clone()],
                vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, true)],
            ),
            peer,
            2,
            false,
        )
        .unwrap();
    let wanted = &engine.wanted[&(key(), 1)];
    assert_eq!(
        wanted.state,
        SubscriptionState::Rejected(SubscriptionRejection::InvalidAck)
    );
    assert_eq!(wanted.lease, Lease::Expired);
    assert!(!wanted.awaiting_ack);
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Rejected(SubscriptionRejection::InvalidAck),
            ..
        })
    ));
    assert!(
        engine.next_event().is_none(),
        "no invalid multicast endpoint is published"
    );
    engine.receive(offer, peer, 3, false).unwrap();
    assert!(engine.wanted[&(key(), 1)].awaiting_ack);
    ack.first_count = 0;
    engine
        .receive(packet(vec![ack], vec![]), peer, 4, false)
        .unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert!(engine.wanted[&(key(), 1)].lease.valid(engine.now()));
}
#[cfg(target_os = "macos")]
#[test]
fn link_local_sd_endpoint_option_preserves_one_peer_and_session_history() {
    let index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    let local = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        0,
        0,
        index,
    ));
    let peer_socket = UdpSocket::bind(local).unwrap();
    let peer = peer_socket.local_addr().unwrap();
    let mut engine = DiscoveryEngine::bind(local, peer, 32).unwrap();
    let mut endpoint = OptionValue::ip(peer.ip(), peer.port(), false, false);
    endpoint.kind = option_type::IPV6_SD_ENDPOINT;
    let with_option = packet(vec![], vec![endpoint]);
    engine
        .receive(packet(vec![], vec![]), peer, 1, false)
        .unwrap();
    engine.peers.get_mut(&peer).unwrap().send.sent();
    engine.receive(with_option.clone(), peer, 2, false).unwrap();
    engine
        .receive(packet(vec![], vec![]), peer, 3, false)
        .unwrap();
    assert_eq!(engine.peers.len(), 1);
    assert_eq!(engine.peers[&peer].send.next, 2);
    assert!(engine.next_event().is_none());
    // A lower Session ID is detected across the Option/no-Option boundary.
    engine.receive(with_option, peer, 2, false).unwrap();
    assert!(matches!(engine.next_event(), Some(Event::PeerRestarted(p)) if p == peer));
    assert_eq!(engine.peers.len(), 1);
    for ip in ["::1", "2001:db8::1"] {
        let mut endpoint = OptionValue::ip(ip.parse().unwrap(), peer.port(), false, false);
        endpoint.kind = option_type::IPV6_SD_ENDPOINT;
        let sender = DiscoveryEngine::sender(&packet(vec![], vec![endpoint]), peer, index);
        assert!(matches!(sender, SocketAddr::V6(v) if v.scope_id() == 0));
    }
}
#[test]
fn sd_endpoint_selects_reply_and_reboot_identity_without_becoming_business_option() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let actual = socket.local_addr().unwrap();
    let logical: SocketAddr = "127.0.0.1:30555".parse().unwrap();
    let mut engine = DiscoveryEngine::bind("127.0.0.1:0".parse().unwrap(), actual, 32).unwrap();
    let mut sd = OptionValue::ipv4([127, 0, 0, 1], logical.port(), false, false);
    sd.kind = option_type::IPV4_SD_ENDPOINT;
    let p = packet(vec![], vec![sd.clone()]);
    engine.receive(p.clone(), actual, 1, false).unwrap();
    engine
        .receive(p.clone(), "127.0.0.1:30556".parse().unwrap(), 2, false)
        .unwrap();
    assert_eq!(engine.peers.len(), 1);
    assert!(engine.peers.contains_key(&logical));
    engine.receive(p, actual, 1, false).unwrap();
    assert!(matches!(engine.next_event(),Some(Event::PeerRestarted(peer)) if peer==logical));
    let mut e = Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 1);
    e.first_count = 1;
    assert!(
        DiscoveryEngine::entry_options(&packet(vec![], vec![sd.clone()]), &e)
            .unwrap()
            .is_empty()
    );
    let misplaced = packet(
        vec![],
        vec![
            OptionValue {
                kind: 0x7e,
                data: vec![0x80],
            },
            sd,
        ],
    );
    assert_eq!(DiscoveryEngine::sender(&misplaced, actual, 0), actual);
    let mut ipv6 = OptionValue::ip("::1".parse().unwrap(), 30555, false, false);
    ipv6.kind = option_type::IPV6_SD_ENDPOINT;
    assert_eq!(
        DiscoveryEngine::sender(&packet(vec![], vec![ipv6]), actual, 0),
        actual
    );
}

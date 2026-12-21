use super::*;
fn key() -> ServiceKey {
    ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    }
}
fn packet(entry: Entry, options: Vec<OptionValue>) -> Packet {
    Packet {
        reboot: true,
        unicast: true,
        entries: vec![entry],
        options,
    }
}
fn setup(ttl: u32) -> (DiscoveryEngine, super::test_peer::Peer) {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let (mut engine, peer) = super::test_peer::Peer::engine(peer, 32);
    engine.find(0x1234, 1, 1, 0).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, ttl);
    offer.first_count = 1;
    engine
        .receive(
            packet(
                offer,
                vec![OptionValue::ipv4(
                    [127, 0, 0, 1],
                    peer.local_addr().unwrap().port(),
                    false,
                    false,
                )],
            ),
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    engine
        .subscribe(
            key(),
            1,
            3,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
        .unwrap();
    while engine.next_event().is_some() {}
    (engine, peer)
}
fn ack(ttl: u32) -> Packet {
    packet(
        Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP_ACK,
            0x1234,
            1,
            1,
            1,
            3,
            ttl,
        )
        .unwrap(),
        vec![],
    )
}
#[test]
fn unsubscribe_retries_queue_write_and_notification_failures_without_reviving_intent() {
    let (mut engine, peer) = setup(30);
    let mut bytes = [0; 2048];
    peer.recv_from(&mut bytes).unwrap();
    engine.nonblocking = true;
    engine.max_objects = 1;
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        engine.unsubscribe(key(), 1),
        Err(Error::ResourceExhausted)
    ));
    assert!(!engine.has_subscription(key(), 1));
    assert!(!engine.wanted[&(key(), 1)].awaiting_ack);
    assert!(!engine.wanted[&(key(), 1)].lease.valid(engine.now()));
    assert!(matches!(
        engine.subscribe(
            key(),
            1,
            4,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)]
        ),
        Err(Error::Wire(WireError::Configuration))
    ));
    engine.flush_outbound().unwrap();
    peer.recv_from(&mut bytes).unwrap();
    engine.tick().unwrap();
    engine.unsubscribe(key(), 1).unwrap();
    assert_eq!(engine.outbound[0].packet.entries.len(), 1);
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.flush_outbound().unwrap();
    engine
        .send_failures
        .push_back(io::ErrorKind::PermissionDenied);
    assert!(engine.flush_outbound().is_err());
    engine.origin -= Duration::from_millis(100);
    engine.tick().unwrap();
    engine.emit(lost_event(key())).unwrap();
    engine.flush_outbound().unwrap();
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let stop = Packet::decode(
        &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(
        stop.entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![0]
    );
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert!(engine.outbound.is_empty());
    engine.next_event().unwrap();
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Closed,
            ..
        })
    ));
    assert!(!engine.wanted.contains_key(&(key(), 1)));
    engine.unsubscribe(key(), 1).unwrap();
    engine.tick().unwrap();
    assert!(engine.outbound.is_empty());
    engine
        .subscribe(
            key(),
            1,
            4,
            3,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30501, false, false)],
        )
        .unwrap();
    assert!(engine.has_subscription(key(), 1));
}
#[tokio::test(flavor = "current_thread")]
async fn closing_flush_retries_a_full_queue_and_failed_stop_within_the_deadline() {
    let (mut engine, peer) = setup(30);
    let mut bytes = [0; 2048];
    peer.recv_from(&mut bytes).unwrap();
    engine.enable_async().unwrap();
    engine.max_objects = 1;
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    engine
        .send_failures
        .push_back(io::ErrorKind::PermissionDenied);
    engine
        .send_failures
        .push_back(io::ErrorKind::PermissionDenied);
    // A full event queue must not block the final wire flush: the stopped
    // domain's caller projects its local loss instead of consuming events.
    engine.emit(lost_event(key())).unwrap();
    engine
        .close_async(Duration::from_millis(500))
        .await
        .unwrap();
    assert!(engine.wanted.is_empty());
    assert!(engine.outbound.is_empty());
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let packet = Packet::decode(
        &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        16,
        16,
    )
    .unwrap();
    assert_eq!(packet.entries.len(), 1);
    assert_eq!(packet.entries[0].ttl, 0);
}
#[test]
fn a_unicast_ack_explicitly_clears_the_previous_multicast_endpoint() {
    let (mut engine, peer) = setup(30);
    let mut multicast = ack(3);
    multicast.entries[0].first_count = 1;
    multicast.options = vec![OptionValue::ipv4([239, 1, 2, 3], 30505, false, true)];
    engine
        .receive(multicast, peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::MulticastEndpoint {
            endpoint: Some(_),
            ..
        })
    ));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    engine.request_initial_value(key(), 1).unwrap();
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 3, false)
        .unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::MulticastEndpoint { endpoint: None, .. })
    ));
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Active,
            ..
        })
    ));
    assert_eq!(engine.wanted[&(key(), 1)].multicast_endpoint, None);
}
#[test]
fn client_expiry_notification_survives_event_queue_pressure() {
    let (mut engine, peer) = setup(30);
    engine
        .receive(ack(1), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    while engine.next_event().is_some() {}
    engine.max_objects = 1;
    engine.emit(lost_event(key())).unwrap();
    engine.origin -= Duration::from_millis(1001);
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert!(!engine.wanted[&(key(), 1)].lease.valid(engine.now()));
    engine.next_event().unwrap();
    engine.tick().unwrap();
    assert!(matches!(
        engine.next_event(),
        Some(Event::Subscription {
            state: SubscriptionState::Expired,
            ..
        })
    ));
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Expired);
    engine.tick().unwrap();
    assert!(engine.next_event().is_none());
}
#[test]
fn multicast_recovery_pairs_start_only_after_an_actual_send_including_active_renewal() {
    let (mut engine, peer) = setup(30);
    let mut bytes = [0; 1024];
    peer.recv_from(&mut bytes).unwrap();
    engine.nonblocking = true;
    let offer = || {
        let mut entry = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
        entry.first_count = 1;
        packet(
            entry,
            vec![OptionValue::ipv4([127, 0, 0, 1], 30500, false, false)],
        )
    };
    let receive_ttls = |peer: &super::test_peer::Peer| {
        let mut bytes = [0; 1024];
        let (n, _) = peer.recv_from(&mut bytes).unwrap();
        Packet::decode(
            &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
            16,
            16,
        )
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.ttl)
        .collect::<Vec<_>>()
    };
    engine
        .receive(offer(), peer.local_addr().unwrap(), 1, true)
        .unwrap();
    assert!(!engine.wanted[&(key(), 1)].sent_once);
    assert_eq!(engine.wanted[&(key(), 1)].next_retry, None);
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    // Another multicast Offer cannot claim the still blocked first
    // subscription was sent and lost, nor consume a retry.
    engine
        .receive(offer(), peer.local_addr().unwrap(), 2, true)
        .unwrap();
    assert_eq!(
        engine.outbound[0]
            .packet
            .entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![3]
    );
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.flush_outbound().unwrap();
    assert!(!engine.wanted[&(key(), 1)].sent_once);
    assert_eq!(engine.wanted[&(key(), 1)].retries, 0);
    engine.flush_outbound().unwrap();
    assert_eq!(receive_ttls(&peer), vec![3]);
    assert!(engine.wanted[&(key(), 1)].sent_once);
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    engine.flush_outbound().unwrap();
    assert_eq!(receive_ttls(&peer), vec![0, 3]);
    assert_eq!(engine.wanted[&(key(), 1)].retries, 1);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Active);
    engine
        .receive(offer(), peer.local_addr().unwrap(), 3, true)
        .unwrap();
    engine.flush_outbound().unwrap();
    assert_eq!(
        receive_ttls(&peer),
        vec![3],
        "acknowledged renewal needs no Stop"
    );
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    engine.flush_outbound().unwrap();
    assert_eq!(
        receive_ttls(&peer),
        vec![0, 3],
        "loss during Active renewal still requires the recovery pair"
    );
}
#[test]
fn retry_count_and_timeout_start_at_actual_send_and_late_ack_cancels_unsent_retry() {
    let (mut engine, peer) = setup(30);
    engine.nonblocking = true;
    engine.max_objects = 1;
    engine.retry_max = 2;
    engine.wanted.get_mut(&(key(), 1)).unwrap().next_retry = Some(0);
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    assert!(matches!(engine.tick(), Err(Error::ResourceExhausted)));
    assert_eq!(engine.wanted[&(key(), 1)].retries, 0);
    assert_eq!(engine.wanted[&(key(), 1)].next_retry, Some(0));
    engine.flush_outbound().unwrap();
    engine.tick().unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].next_retry, None);
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    assert_eq!(
        engine
            .outbound
            .iter()
            .map(|pending| pending.packet.entries.len())
            .sum::<usize>(),
        1
    );
    engine.send_failures.push_back(io::ErrorKind::WouldBlock);
    engine.flush_outbound().unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].retries, 0);
    engine
        .send_failures
        .push_back(io::ErrorKind::PermissionDenied);
    assert!(engine.flush_outbound().is_err());
    assert_eq!(engine.wanted[&(key(), 1)].retries, 0);
    assert!(engine.wanted[&(key(), 1)].next_retry.unwrap() > engine.now());
    engine.origin -= Duration::from_millis(100);
    engine.tick().unwrap();
    let before = engine.now();
    engine.flush_outbound().unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].retries, 1);
    assert!(engine.wanted[&(key(), 1)].next_retry.unwrap() >= before + engine.retry_delay_ms);
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].retries, 1);
    assert!(!engine.outbound.is_empty());
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(engine.outbound.is_empty());
    assert_eq!(engine.wanted[&(key(), 1)].retries, 1);
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Active);
    assert_eq!(engine.wanted[&(key(), 1)].next_retry, None);
}
#[test]
fn rejected_initial_request_preserves_the_active_subscription_and_can_be_retried() {
    let (mut engine, peer) = setup(30);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    engine.nonblocking = true;
    engine.max_objects = 1;
    engine
        .send(
            vec![Entry::service(entry_type::FIND_SERVICE, 7, 1, 1, 0, 1); 86],
            vec![],
            peer.local_addr().unwrap(),
        )
        .unwrap();
    assert!(matches!(
        engine.request_initial_value(key(), 1),
        Err(Error::ResourceExhausted)
    ));
    let wanted = &engine.wanted[&(key(), 1)];
    assert_eq!(wanted.state, SubscriptionState::Active);
    assert!(wanted.lease.valid(engine.now()));
    assert!(!wanted.awaiting_ack);
    assert!(!wanted.initial_requested);
    assert!(wanted.sent_once);
    engine.flush_outbound().unwrap();
    engine.request_initial_value(key(), 1).unwrap();
    assert!(engine.wanted[&(key(), 1)].awaiting_ack);
    assert!(engine.wanted[&(key(), 1)].initial_requested);
    assert!(!engine.wanted[&(key(), 1)].sent_once);
    engine.flush_outbound().unwrap();
    assert!(engine.wanted[&(key(), 1)].sent_once);
}
#[test]
fn explicit_initial_exchange_waits_for_send_and_retries_the_stop_subscribe_pair() {
    let (mut engine, peer) = setup(30);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    engine.nonblocking = true;
    engine.request_initial_value(key(), 1).unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].next_retry, None);
    assert!(!engine.wanted[&(key(), 1)].sent_once);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 3, false)
        .unwrap();
    assert!(
        engine.wanted[&(key(), 1)].awaiting_ack,
        "old ACK cannot confirm an unsent initial request"
    );
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    assert_eq!(
        engine.outbound[0]
            .packet
            .entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    engine.flush_outbound().unwrap();
    engine.origin -= Duration::from_millis(1000);
    engine.tick().unwrap();
    assert_eq!(
        engine.outbound[0]
            .packet
            .entries
            .iter()
            .map(|entry| entry.ttl)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 4, false)
        .unwrap();
    assert!(
        engine.outbound.is_empty(),
        "ACK removes the entire unsent retry, including its Stop marker"
    );
    assert!(!engine.wanted[&(key(), 1)].awaiting_ack);
}
#[test]
fn reboot_offer_waits_for_new_receive_endpoint_before_subscribing() {
    let (mut engine, peer) = setup(30);
    let mut bytes = [0; 2048];
    peer.recv_from(&mut bytes).unwrap();
    let mut offer = Entry::service(entry_type::OFFER_SERVICE, 0x1234, 1, 1, 0, 30);
    offer.first_count = 1;
    engine
        .receive(
            packet(
                offer,
                vec![OptionValue::ipv4([127, 0, 0, 1], 31002, false, false)],
            ),
            peer.local_addr().unwrap(),
            1,
            false,
        )
        .unwrap();
    assert!(engine.remote_service(key()).is_some());
    assert!(!engine.has_subscription(key(), 1));
    assert!(
        peer.recv_from(&mut bytes).is_err(),
        "advertised an old receive port after peer reboot"
    );
    let endpoint = OptionValue::ipv4([127, 0, 0, 1], 30666, false, false);
    engine
        .subscribe(key(), 1, 4, 3, vec![endpoint.clone()])
        .unwrap();
    let (n, _) = peer.recv_from(&mut bytes).unwrap();
    let sub = Packet::decode(
        &someipx_wire::Message::decode(&bytes[..n], 1400, Default::default()).unwrap(),
        2,
        2,
    )
    .unwrap();
    assert_eq!(sub.entries[0].counter(), 4);
    assert_eq!(sub.options, [endpoint]);
}
#[test]
fn expired_offer_cannot_be_reactivated_by_late_ack() {
    let (mut engine, peer) = setup(1);
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert_eq!(
        engine.wanted[&(key(), 1)].state,
        SubscriptionState::Recovering
    );
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert_eq!(
        engine.wanted[&(key(), 1)].state,
        SubscriptionState::Recovering
    );
    assert_eq!(engine.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(!engine.wanted[&(key(), 1)].awaiting_ack);
}
#[test]
fn ack_checks_offer_deadline_before_the_expiry_tick() {
    let (mut engine, peer) = setup(1);
    engine.origin -= Duration::from_millis(1001);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Pending);
    assert_eq!(engine.wanted[&(key(), 1)].lease, Lease::Expired);
    assert!(
        engine.next_event().is_none(),
        "an expired Offer cannot authorize ACK before cleanup"
    );
    engine.tick().unwrap();
    assert_eq!(
        engine.wanted[&(key(), 1)].state,
        SubscriptionState::Recovering
    );
}
#[test]
fn explicit_field_initial_request_tracks_its_ack_and_new_lease() {
    let (mut engine, peer) = setup(3);
    engine
        .receive(ack(1), peer.local_addr().unwrap(), 2, false)
        .unwrap();
    assert!(!engine.wanted[&(key(), 1)].awaiting_ack);
    engine.request_initial_value(key(), 1).unwrap();
    assert!(engine.wanted[&(key(), 1)].awaiting_ack);
    engine
        .receive(ack(3), peer.local_addr().unwrap(), 3, false)
        .unwrap();
    engine.origin -= Duration::from_millis(1001);
    engine.tick().unwrap();
    assert_eq!(engine.wanted[&(key(), 1)].state, SubscriptionState::Active);
}
#[test]
fn stop_marker_is_consumed_before_a_second_valid_renewal() {
    let (mut engine, peer) = setup(3);
    engine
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
    let mut subscribe =
        Entry::eventgroup(entry_type::SUBSCRIBE_EVENTGROUP, 0x1234, 1, 1, 1, 3, 3).unwrap();
    subscribe.first_count = 1;
    let options = vec![OptionValue::ipv4(
        [127, 0, 0, 1],
        peer.local_addr().unwrap().port(),
        false,
        false,
    )];
    engine
        .receive(
            packet(subscribe.clone(), options.clone()),
            peer.local_addr().unwrap(),
            2,
            false,
        )
        .unwrap();
    while engine.next_event().is_some() {}
    let mut stop = subscribe.clone();
    stop.ttl = 0;
    engine
        .receive(
            Packet {
                reboot: true,
                unicast: true,
                entries: vec![stop, subscribe.clone(), subscribe],
                options,
            },
            peer.local_addr().unwrap(),
            3,
            false,
        )
        .unwrap();
    let mut initials = vec![];
    while let Some(event) = engine.next_event() {
        if let Event::Subscribed { initial, .. } = event {
            initials.push(initial);
        }
    }
    assert_eq!(initials, vec![true, false]);
}

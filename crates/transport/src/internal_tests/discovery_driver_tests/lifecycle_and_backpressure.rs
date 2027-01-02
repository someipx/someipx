use super::*;
use crate::discovery::*;

#[test]
fn captured_write_validity_follows_renewal_and_every_registration_end_including_driver_drop() {
    for cause in 0..5 {
        let control = UdpSocket::bind("127.0.0.1:0").unwrap();
        control
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (mut driver, peer) = test_peer::Peer::driver(control, 32);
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
    let (mut driver, peer) = test_peer::Peer::driver(control, 32);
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

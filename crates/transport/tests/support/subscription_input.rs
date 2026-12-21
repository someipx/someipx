//! SD conformance at the datagram-to-reply-queue boundary. No test input is
//! transmitted. A missing reply, a negative reply and admission are distinct.
use super::recheck61_tests::{engine, subscribe};
use super::*;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Reply {
    None,
    Nack,
    Ack,
}

fn word(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

fn check(condition: &str, mutate: impl FnOnce(&mut Vec<u8>), expected: Reply) {
    let (mut sd, peer) = engine();
    sd.nonblocking = true; // Inspect the production send queue without flushing the socket.
    let mut bytes = subscribe().encode(1).unwrap().encode().unwrap();
    mutate(&mut bytes);
    let source = peer.local_addr().unwrap();
    let received = sd.receive_datagram(crate::datagram::Datagram {
        bytes,
        source,
        destination: sd.udp.local_addr().ip(),
        interface: 0,
    });
    let replies: Vec<_> = sd
        .outbound
        .iter()
        .filter(|item| item.reply)
        .flat_map(|item| {
            assert_eq!(item.target, source);
            &item.packet.entries
        })
        .collect();
    let actual = match replies.as_slice() {
        [] => Reply::None,
        [entry] => {
            assert_eq!(entry.kind, entry_type::SUBSCRIBE_EVENTGROUP_ACK);
            assert_eq!(
                (
                    entry.service,
                    entry.instance,
                    entry.major,
                    entry.group(),
                    entry.counter()
                ),
                (0x1234, 1, 1, 1, 3)
            );
            match entry.ttl {
                0 => Reply::Nack,
                3 => Reply::Ack,
                ttl => panic!("unexpected TTL {ttl}"),
            }
        }
        _ => panic!("{condition}: extra replies"),
    };
    assert_eq!(actual, expected, "{condition}: {received:?}");
    assert_eq!(
        sd.provided.len(),
        usize::from(actual == Reply::Ack),
        "{condition}: admission"
    );
}

#[test]
fn subscription_framing_controls_reply_and_admission() {
    use Reply::*;
    // SOME/IP header: 16 bytes; flags + EntriesLength: 8; one Entry: 16.
    // The four-byte OptionsLength is followed by a twelve-byte IPv4 option.
    check("unspecified endpoint", |b| b[48..52].fill(0), Nack);
    check(
        "empty option",
        |b| {
            b.truncate(47);
            word(b, 4, 39);
            word(b, 40, 3);
            b[44..46].fill(0);
        },
        Nack,
    );
    check(
        "extra entry outside declared array",
        |b| {
            let second = b[24..40].to_vec();
            b.splice(40..40, second);
            word(b, 4, 64);
        },
        Nack,
    );
    check("missing referenced option", |b| b[27] = 0x20, Nack);
    check("unknown endpoint type", |b| b[46] = 0x77, Nack);
    check(
        "two UDP endpoint ports",
        |b| {
            let second = b[44..].to_vec();
            b.extend(second);
            b[67] ^= 1;
            word(b, 4, 60);
            word(b, 40, 24);
            b[27] = 0x20;
        },
        Nack,
    );
    check("unsupported transport", |b| b[53] = 1, Nack);
    for (case, length) in [
        ("entry array overrun", 64),
        ("long entry array overrun", 80),
        ("empty entry array", 0),
    ] {
        check(case, |b| word(b, 20, length), None);
    }
    check(
        "second option outside declared message",
        |b| {
            let second = b[44..].to_vec();
            b.extend(second);
            b[27] = 0x20;
        },
        Nack,
    );
    check("unavailable option bytes", |b| b[45] = 14, Nack);
    check(
        "short IPv4 endpoint",
        |b| {
            b.truncate(51);
            b[45] = 4;
            word(b, 4, 43);
            word(b, 40, 7);
        },
        Nack,
    );
    check(
        "wrong TCP and UDP option sizes",
        |b| {
            let mut udp = b[44..51].to_vec();
            udp[1] = 4;
            b[53] = 6;
            b[45] = 14;
            b.extend([0; 5]);
            b.extend(udp);
            word(b, 4, 60);
            word(b, 40, 24);
            b[27] = 0x20;
        },
        Nack,
    );
    check(
        "declared array overruns message after complete option",
        |b| word(b, 40, 13),
        None,
    );
    check(
        "referenced option crosses declared array",
        |b| word(b, 40, 11),
        Nack,
    );
    check(
        "frame ends inside referenced option",
        |b| word(b, 4, 47),
        Nack,
    );
    check("incomplete SOME/IP frame", |b| word(b, 4, 49), None);
    // Bytes outside the encoded message are a separate, incomplete frame;
    // bytes after the Options Array inside the frame do not extend the array.
    check(
        "trailing data inside message",
        |b| {
            b.extend(b"00:01");
            word(b, 4, 53);
        },
        Ack,
    );
    check("trailing data after message", |b| b.extend(b"00:01"), Ack);
    check("padding outside complete frame", |b| b.push(0), Ack);
    check("wrong SD method", |b| b[3] ^= 1, None);
}

#[test]
fn incomplete_options_do_not_reset_an_active_subscription() {
    let (mut sd, peer) = engine();
    sd.nonblocking = true;
    let source = peer.local_addr().unwrap();
    let destination = sd.udp.local_addr().ip();
    let deliver = |sd: &mut DiscoveryEngine, bytes| {
        sd.receive_datagram(crate::datagram::Datagram {
            bytes,
            source,
            destination,
            interface: 0,
        })
        .unwrap();
    };
    let request = subscribe().encode(1).unwrap().encode().unwrap();
    deliver(&mut sd, request.clone());
    let active = sd.provided.values().next().unwrap().registration;
    // Replay the same reboot/session header with a broken option. This can
    // identify a negative reply, but cannot establish a new peer boot.
    let mut broken = request;
    word(&mut broken, 40, 2);
    deliver(&mut sd, broken);
    assert_eq!(sd.provided.values().next().unwrap().registration, active);
    let ttls: Vec<_> = sd
        .outbound
        .iter()
        .filter(|p| p.reply)
        .flat_map(|p| p.packet.entries.iter().map(|e| e.ttl))
        .collect();
    assert_eq!(ttls, [3, 0]);
}

#[test]
fn subscribe_uses_datagram_source_not_the_sd_reply_address() {
    let source = SocketAddr::from(([127, 0, 0, 2], 30490));
    let alternate: IpAddr = "127.0.0.3".parse().unwrap();
    let mut packet = subscribe();
    let mut control = OptionValue::ip(alternate, 30490, false, false);
    control.kind = option_type::IPV4_SD_ENDPOINT;
    packet.options = vec![control, OptionValue::ip(alternate, 30501, false, false)];
    packet.entries[0].first_option = 1;
    for trusted in [false, true] {
        let (mut sd, _peer) = engine();
        sd.nonblocking = true;
        if trusted {
            sd.set_allowed_subscriber_addresses(BTreeSet::from([alternate]));
        }
        sd.receive(packet.clone(), source, 1, false).unwrap();
        let reply = sd.outbound.iter().find(|p| p.reply).unwrap();
        assert_eq!(reply.target, SocketAddr::new(alternate, 30490));
        assert_eq!(reply.packet.entries[0].ttl, if trusted { 3 } else { 0 });
        assert_eq!(sd.provided.len(), usize::from(trusted));
    }
}

#[test]
fn find_response_session_wrap_clears_reboot_flag() {
    let (mut sd, peer) = engine();
    sd.tick().unwrap(); // Leave Initial Wait.
    let mut buf = [0; 512];
    peer.recv_from(&mut buf).unwrap(); // Scheduled multicast Offer.
    let source = peer.local_addr().unwrap();
    let find = Packet {
        reboot: true,
        unicast: true,
        entries: vec![Entry::service(entry_type::FIND_SERVICE, 0x1234, 1, 1, 0, 3)],
        options: vec![],
    };
    let response = |sd: &mut DiscoveryEngine, seq, buf: &mut [u8]| {
        sd.receive(find.clone(), source, seq, false).unwrap();
        let (n, _) = peer.recv_from(buf).unwrap();
        let msg = Message::decode(&buf[..n], 1400, Default::default()).unwrap();
        let reply = Packet::decode(&msg, 1, 2).unwrap();
        assert_eq!(reply.entries[0].kind, entry_type::OFFER_SERVICE);
        (msg.session_id, reply.reboot)
    };
    assert_eq!(response(&mut sd, 1, &mut buf), (1, true));
    // Advance the real sender's successful-write counter in memory. No burst
    // or artificial counter limit is needed to exercise the two wire replies.
    let session = &mut sd.peers.get_mut(&source).unwrap().send;
    for expected in 2..u16::MAX {
        assert_eq!(session.next, expected);
        session.sent();
    }
    assert_eq!(response(&mut sd, 2, &mut buf), (u16::MAX, true));
    assert_eq!(response(&mut sd, 3, &mut buf), (1, false));
}

use super::*;
fn key() -> ServiceKey {
    ServiceKey {
        domain: "demo".into(),
        service_id: 1,
        instance_id: 2,
        major: 3,
    }
}
fn session() -> Session {
    Session {
        boot: 1,
        id: 2,
        generation: 3,
    }
}
fn check<T: BinaryMessage + Serialize + std::fmt::Debug>(value: T) {
    let f = encode_frame(&value, value.expected_lane(), MAX_FRAME).unwrap();
    let mut raw = f.metadata().to_vec();
    raw.extend_from_slice(&f.payload);
    let body = Bytes::from(raw);
    let decoded = decode_frame::<T>(f.header(), body.clone(), MAX_FRAME).unwrap();
    assert_eq!(
        serde_json::to_value(value).unwrap(),
        serde_json::to_value(decoded.value).unwrap()
    );
    for end in 0..body.len() {
        assert!(decode_frame::<T>(f.header(), body.slice(..end), MAX_FRAME).is_err())
    }
    for end in 0..f.metadata().len() {
        assert!(T::from_binary(&f.metadata()[..end], f.payload.clone()).is_err())
    }
    let mut trailing = f.metadata().to_vec();
    trailing.push(0);
    assert!(T::from_binary(&trailing, f.payload).is_err());
}
#[test]
fn request_context_binary_preserves_origins_and_rejects_bad_tags_or_truncation() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let mut origins = vec![
        RequestOrigin::Unknown,
        RequestOrigin::Local {
            application: "应用".into(),
            session_id: u64::MAX,
        },
    ];
    for peer in [
        "192.0.2.1:9".parse().unwrap(),
        SocketAddrV6::new(Ipv6Addr::LOCALHOST, 65535, 0x1234, 7).into(),
    ] {
        for transport in [
            RequestTransport::Local,
            RequestTransport::Udp,
            RequestTransport::Tcp,
            RequestTransport::Tls,
            RequestTransport::Dtls,
        ] {
            origins.push(RequestOrigin::Network {
                peer,
                transport,
                client_id: 42,
                session_id: 65535,
            });
        }
    }
    for origin in origins {
        let context = RequestContext {
            origin,
            daemon_boot: u64::MAX,
            trace_id: 2,
            deadline_unix_ms: 3,
            deadline_local: Some(LocalDeadline {
                kind: LocalClockKind::Monotonic,
                deadline_ns: 99,
            }),
        };
        let mut e = encoder(Lane::Data);
        e.request_context(&context);
        let (head, payload) = e.finish().unwrap();
        let meta = &head.as_slice()[16..];
        let mut d = decoder(meta, payload.clone());
        assert_eq!(d.request_context().unwrap(), context);
        finish(&d).unwrap();
        for end in 0..meta.len() {
            assert!(
                decoder(&meta[..end], payload.clone())
                    .request_context()
                    .is_err()
            );
        }
        let mut raw = meta.to_vec();
        raw[24] = 255;
        assert!(decoder(&raw, payload.clone()).request_context().is_err());
        if matches!(context.origin, RequestOrigin::Network { .. }) {
            let mut raw = meta.to_vec();
            raw[meta.len() - 5] = 255;
            assert!(decoder(&raw, payload).request_context().is_err());
        }
    }
}
#[test]
fn fallback_reasons_roundtrip_with_and_without_reply_timing() {
    for cause in [
        SdkReplyFailure::HandlerMissing,
        SdkReplyFailure::CallbackCapacity,
        SdkReplyFailure::Unanswered,
        SdkReplyFailure::CallbackUnwinding,
        SdkReplyFailure::ReplyCapacity,
        SdkReplyFailure::InvalidCallbackReply,
    ] {
        for timing in [None, Some(ReplyTiming::default())] {
            check(Request {
                id: 7,
                session: Some(session()),
                command: Command::Reply {
                    token: 19,
                    message_type: message_type::ERROR,
                    return_code: return_code::NOT_READY,
                    confirm: true,
                    sdk_failure: Some(cause),
                    timing,
                    payload: Payload::new(),
                    wire_prefix: None,
                },
            });
        }
    }
}
#[test]
fn every_variant_roundtrip_and_truncation() {
    for command in [
        Command::AcquireService {
            service: key(),
            minor: 0,
        },
        Command::CallWithToken {
            handle: 19,
            method: 2,
            payload: Bytes::from_static(b"token-data").into(),
            timeout_ms: 123,
            wire_prefix: None,
        },
        Command::CallWithToken {
            handle: 20,
            method: 3,
            payload: Bytes::from_static(b"e2e-token-data").into(),
            timeout_ms: 123,
            wire_prefix: Some([1, 2, 3, 4, 1, 1, 0, 0]),
        },
        Command::SubscribeWithToken {
            handle: 19,
            events: vec![0x8001],
        },
        Command::RequireServiceTokens,
    ] {
        check(Request {
            id: 77,
            session: Some(session()),
            command,
        });
    }
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Attach {
            name: "demo".into(),
            config: "demo".into(),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Close,
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Find {
            domain: "demo".into(),
            service_id: 1,
            instance_id: Some(1),
            major: Some(1),
            minor: Some(1),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Provide { service: key() },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Use { service: key() },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Release { handle: 1 },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::RegisterMethod {
            service: key(),
            method: 1,
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::RegisterEvent {
            service: key(),
            event: 1,
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::RegisterField {
            service: key(),
            field: 1,
            getter: Some(1),
            setter: Some(1),
            notifier: Some(1),
            initial: Some(Bytes::from_static(b"initial").into()),
            initial_wire_prefix: Some([0, 0, 0, 1, 1, 1, 2, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Subscribe {
            service: key(),
            events: vec![1, 2],
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Publish {
            handle: 1,
            payload: Bytes::from_static(b"business").into(),
            wire_prefix: Some([0, 0, 0, 2, 1, 1, 2, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::PublishRemaining {
            handle: 1,
            delivered: vec![9, 21],
            payload: Bytes::from_static(b"business").into(),
            wire_prefix: Some([0, 0, 0, 3, 1, 1, 2, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::UpdateField {
            handle: 1,
            payload: Bytes::from_static(b"business").into(),
            notify: true,
            wire_prefix: Some([0, 0, 0, 4, 1, 1, 2, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Call {
            service: key(),
            method: 1,
            payload: Bytes::from_static(b"business").into(),
            timeout_ms: 1,
            fire_and_forget: true,
            wire_prefix: Some([0, 5, 0, 6, 1, 1, 1, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token: 1,
            message_type: message_type::REQUEST_NO_RETURN,
            return_code: 1,
            payload: Bytes::from_static(b"business").into(),
            wire_prefix: Some([0, 5, 0, 6, 1, 1, 0x80, 0]),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Cancel {
            operation: 1,
            deadline_elapsed: false,
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Snapshot,
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::Attach {
            name: "demo".into(),
            config: "demo".into(),
        },
    });
    check(Request {
        id: 7,
        session: Some(session()),
        command: Command::BindData {
            session: session(),
            credential: "demo".into(),
        },
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Attached {
            session: session(),
            local_client_id: 1,
            e2e_client_ids: std::collections::BTreeMap::from([("demo".into(), 0x1234)]),
        }),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Handle { handle: 1 }),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Accepted),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Response {
            message_type: message_type::REQUEST_NO_RETURN,
            return_code: 1,
            payload: Bytes::from_static(b"business").into(),
            wire_prefix: Some([0, 5, 0, 6, 1, 1, 0x80, 0]),
        }),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: 0,
            payload: Bytes::from_static(b"plain").into(),
            wire_prefix: None,
        }),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::Snapshot {
            value: serde_json::json!({"diagnostic":true}),
        }),
    });
    check(ServerMessage::Result {
        id: 7,
        result: Ok(Reply::BindRequired {
            session: session(),
            credential: "demo".into(),
        }),
    });
    check(ServerMessage::Event(Event::Discovered {
        service: key(),
        minor: 1,
        available: true,
    }));
    check(ServerMessage::Event(Event::Service {
        service: key(),
        minor: Some(0),
        discovered: true,
        transport_ready: true,
    }));
    check(ServerMessage::Event(Event::Subscription {
        handle: 1,
        state: SubscriptionState::Active,
    }));
    check(ServerMessage::Event(Event::Notification {
        subscription: Some(19),
        service: key(),
        event: 0x8001,
        payload: Bytes::from_static(b"scoped").into(),
        wire_prefix: Some([0, 0, 0, 7, 1, 1, 2, 0]),
    }));
    check(ServerMessage::Event(Event::Notification {
        subscription: None,
        service: key(),
        event: 1,
        payload: Bytes::from_static(b"business").into(),
        wire_prefix: None,
    }));
    check(ServerMessage::Event(Event::Invocation {
        timing_ns: None,
        context: Box::new(RequestContext {
            origin: RequestOrigin::Network {
                peer: "[::1]:30500".parse().unwrap(),
                transport: RequestTransport::Tls,
                client_id: 7,
                session_id: 9,
            },
            daemon_boot: 23,
            trace_id: 15,
            deadline_unix_ms: 123456789,
            deadline_local: Some(LocalDeadline {
                kind: LocalClockKind::BootTime,
                deadline_ns: 456789,
            }),
        }),
        token: 1,
        service: key(),
        method: 1,
        payload: Bytes::from_static(b"business").into(),
        fire_and_forget: true,
        wire_prefix: Some([0, 7, 0, 9, 1, 1, 1, 0]),
    }));
    check(ServerMessage::Event(Event::Gap { dropped: 1 }));
    check(ServerMessage::Event(Event::Closed {
        reason: Error::new(ErrorCode::Internal, "test"),
    }));
    check(Request {
        id: 7,
        session: None,
        command: Command::RegisterField {
            service: key(),
            field: 1,
            getter: None,
            setter: None,
            notifier: None,
            initial: None,
            initial_wire_prefix: None,
        },
    });
    check(ServerMessage::Result {
        id: 7,
        result: Err(Error::new(ErrorCode::Cancelled, "cancelled")),
    });
    for cause in [
        ResourceCause::ItemsExhausted,
        ResourceCause::BytesExhausted,
        ResourceCause::SingleItemTooLarge,
        ResourceCause::IdSpaceExhausted,
        ResourceCause::AllocFailed,
    ] {
        check(ServerMessage::Result {
            id: 7,
            result: Err(Error::resource_exhausted(cause, "exhausted")),
        });
    }
    let grant_key = GrantKey {
        issuer_boot: 5,
        grant_id: 99,
    };
    let peer = DirectPeerRef {
        session: session(),
        application: "peer-app".into(),
    };
    let provider_resource = ControlResourceRef {
        session: Session {
            boot: 1,
            id: 9,
            generation: 4,
        },
        handle: 11,
    };
    let token_resource = ControlResourceRef {
        session: session(),
        handle: 12,
    };
    let grant = DirectGrant {
        channel: grant_key.grant_id,
        key: grant_key,
        generation: 2,
        role: DirectRole::Caller,
        service: key(),
        minor: 3,
        methods: vec![1, 2, 0x0042],
        fire_and_forget: vec![2],
        subscription: None,
        provider_resource,
        token_resource,
        peer,
    };
    check(Request {
        id: 87,
        session: Some(session()),
        command: Command::DirectAttachAck {
            key: grant_key,
            generation: 2,
        },
    });
    check(Request {
        id: 88,
        session: Some(session()),
        command: Command::DirectDetach {
            key: grant_key,
            generation: 2,
            reason: Error::new(ErrorCode::NotOwner, "peer mismatch"),
        },
    });
    for (id, command) in [
        (89, Command::ReloadSecurity),
        (
            90,
            Command::PauseDomain {
                domain: "dom_a".into(),
            },
        ),
        (
            91,
            Command::ResumeDomain {
                domain: "dom_a".into(),
            },
        ),
        (
            92,
            Command::SetLogFilter {
                spec: Some("warn,network.sd=debug".into()),
                rate_limit: None,
                duration_secs: Some(60),
            },
        ),
        (
            93,
            Command::TraceRequests {
                service_id: 0x1234,
                method: 1,
                seconds: 5,
                include_direct: false,
            },
        ),
        (
            94,
            Command::TraceRequests {
                service_id: 0x1234,
                method: 1,
                seconds: 5,
                include_direct: true,
            },
        ),
        (
            93,
            Command::SetLogFilter {
                spec: None,
                rate_limit: Some("off".into()),
                duration_secs: Some(30),
            },
        ),
        (
            94,
            Command::SetLogFilter {
                spec: None,
                rate_limit: None,
                duration_secs: None,
            },
        ),
        (
            95,
            Command::FlightEvents {
                domain: Some("dom_a".into()),
                category: Some("sd".into()),
                limit: 64,
            },
        ),
        (
            96,
            Command::FlightEvents {
                domain: None,
                category: None,
                limit: 0,
            },
        ),
    ] {
        check(Request {
            id,
            session: None,
            command,
        });
    }
    for event in [
        Event::DirectAttach {
            grant: Box::new(grant),
            endpoint: None,
        },
        Event::DirectDetach {
            key: grant_key,
            generation: 2,
            reason: Error::new(ErrorCode::Unavailable, "revoked"),
            drain: false,
        },
        Event::DirectDetach {
            key: grant_key,
            generation: 3,
            reason: Error::new(ErrorCode::Cancelled, "trace --include-direct"),
            drain: true,
        },
    ] {
        check(ServerMessage::Event(event));
    }
}
#[test]
fn payload_tail_is_shared_and_header_has_independent_golden_bytes() {
    let payload = Bytes::from_static(b"abc");
    let request = Request {
        id: 7,
        session: None,
        command: Command::Publish {
            handle: 9,
            payload: payload.clone().into(),
            wire_prefix: None,
        },
    };
    let f = encode_frame(&request, Lane::Data, MAX_FRAME).unwrap();
    assert_eq!(f.payload.as_ptr(), payload.as_ptr());
    assert_eq!(
        f.header(),
        [83, 88, 73, 80, 0, 2, 0, 1, 0, 0, 0, 21, 0, 0, 0, 18]
    );
    assert_eq!(
        f.metadata(),
        &[0, 0, 0, 0, 0, 0, 0, 7, 0, 11, 0, 0, 0, 0, 0, 0, 0, 9]
    );
    let mut joined = f.metadata().to_vec();
    joined.extend_from_slice(&payload);
    let body = Bytes::from(joined);
    let pointer = body[18..].as_ptr();
    let decoded = decode_frame::<Request>(f.header(), body, MAX_FRAME).unwrap();
    match decoded.value.command {
        Command::Publish { payload, .. } => assert_eq!(payload.as_slice().as_ptr(), pointer),
        _ => panic!(),
    }
}
#[test]
fn malformed_metadata_lengths_and_noncanonical_flags_rejected() {
    let r = Request {
        id: 7,
        session: None,
        command: Command::Close,
    };
    let f = encode_frame(&r, Lane::Control, MAX_FRAME).unwrap();
    for (offset, value) in [(4, 9), (6, 1), (12, 255), (8, 255)] {
        let mut h = f.header();
        h[offset] = value;
        assert!(
            decode_frame::<Request>(h, Bytes::copy_from_slice(f.metadata()), MAX_FRAME).is_err()
        )
    }
    let mut m = f.metadata().to_vec();
    m[8] = 2;
    assert!(Request::from_binary(&m, Bytes::new()).is_err());
    assert!(Request::from_binary(f.metadata(), Bytes::from_static(b"unexpected")).is_err());
    let large = Request {
        id: 1,
        session: None,
        command: Command::Publish {
            handle: 1,
            payload: vec![0; 5 * 1024 * 1024].into(),
            wire_prefix: None,
        },
    };
    let frame = encode_frame(&large, Lane::Data, usize::MAX).unwrap();
    assert!(frame.payload.len() > MAX_FRAME);
    assert!(encode_frame(&large, Lane::Data, 1024).is_err());
}
#[test]
fn lane_and_data_metadata_budget_are_enforced() {
    let request = Request {
        id: 1,
        session: None,
        command: Command::Close,
    };
    assert!(encode_frame(&request, Lane::Data, MAX_FRAME).is_err());
    let encoded = encode_frame(&request, Lane::Control, MAX_FRAME).unwrap();
    let mut h = encoded.header();
    h[7] = 1;
    assert!(
        decode_frame::<Request>(h, Bytes::copy_from_slice(encoded.metadata()), MAX_FRAME).is_err()
    );
    let request = Request {
        id: 1,
        session: None,
        command: Command::Call {
            service: ServiceKey {
                domain: "x".repeat(65536),
                service_id: 1,
                instance_id: 1,
                major: 1,
            },
            method: 1,
            payload: Bytes::new().into(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: None,
        },
    };
    assert!(encode_frame(&request, Lane::Data, MAX_FRAME).is_err());
    let mut h = [0; 16];
    h[..4].copy_from_slice(b"SXIP");
    h[5] = 2;
    h[7] = 1;
    h[8..12].copy_from_slice(&65537u32.to_be_bytes());
    h[12..].copy_from_slice(&65537u32.to_be_bytes());
    assert!(header_info(&h, MAX_FRAME).is_err());
}
#[test]
fn error_and_subscription_tags_and_empty_initial_are_stable() {
    for code in [
        ErrorCode::InvalidConfig,
        ErrorCode::Conflict,
        ErrorCode::NotOwner,
        ErrorCode::StaleHandle,
        ErrorCode::AlreadyReleased,
        ErrorCode::Unavailable,
        ErrorCode::Timeout,
        ErrorCode::Cancelled,
        ErrorCode::Disconnected,
        ErrorCode::ResourceExhausted,
        ErrorCode::InvalidMessage,
        ErrorCode::Unsupported,
        ErrorCode::Transport,
        ErrorCode::Internal,
    ] {
        check(ServerMessage::Result {
            id: 1,
            result: Err(Error::new(code, "error")),
        });
    }
    for state in [
        SubscriptionState::WaitingService,
        SubscriptionState::WaitingTransport,
        SubscriptionState::PendingAck,
        SubscriptionState::Active,
        SubscriptionState::Rejected,
        SubscriptionState::Expired,
        SubscriptionState::Recovering,
        SubscriptionState::Closed,
    ] {
        check(ServerMessage::Event(Event::Subscription {
            handle: 1,
            state,
        }));
    }
    check(Request {
        id: 7,
        session: None,
        command: Command::RegisterField {
            service: key(),
            field: 1,
            getter: None,
            setter: None,
            notifier: None,
            initial: Some(Bytes::new().into()),
            initial_wire_prefix: None,
        },
    });
    let request = Request {
        id: 1,
        session: None,
        command: Command::Publish {
            handle: 1,
            payload: Bytes::from_static(&[0, 128, 255]).into(),
            wire_prefix: None,
        },
    };
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(
        value["command"]["Publish"]["payload"],
        serde_json::json!([0, 128, 255])
    );
}
#[tokio::test]
async fn async_vectored_partial_writes_preserve_binary_frames() {
    let r = Request {
        id: 7,
        session: None,
        command: Command::Publish {
            handle: 1,
            payload: vec![3; 4096].into(),
            wire_prefix: None,
        },
    };
    {
        let (mut w, mut read) = tokio::io::duplex(17);
        let (a, b) = tokio::join!(
            write_message_async(&mut w, &r, Lane::Data, MAX_FRAME),
            read_message_async::<Request>(&mut read, MAX_FRAME)
        );
        a.unwrap();
        let decoded = b.unwrap();
        assert_eq!(decoded.lane, Lane::Data);
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            serde_json::to_value(decoded.value).unwrap()
        );
    }
}

#[test]
fn reply_attached_rejects_duplicate_e2e_client_id_domains() {
    let mut raw = Vec::new();
    raw.push(1); // Reply::Attached
    for v in [1u64, 2, 3] {
        raw.extend_from_slice(&v.to_be_bytes());
    }
    raw.extend_from_slice(&7u16.to_be_bytes()); // local_client_id
    raw.extend_from_slice(&2u32.to_be_bytes()); // map len
    for (domain, cid) in [("dup", 0x1001u16), ("dup", 0x1002u16)] {
        raw.extend_from_slice(&(domain.len() as u32).to_be_bytes());
        raw.extend_from_slice(domain.as_bytes());
        raw.extend_from_slice(&cid.to_be_bytes());
    }
    let mut d = Decoder {
        bytes: &raw,
        pos: 0,
        payload: Some(Bytes::new()),
    };
    assert!(decode_reply(&mut d).is_err());
}

#[test]
fn stamp_reply_write_preserves_wire_prefix_and_updates_write_started() {
    let prefix = [0x11, 0x22, 0x33, 0x44, 0x01, 0x02, 0x80, 0x00];
    let initial_timing = ReplyTiming {
        sdk_received: 100,
        callback_started: 200,
        reply_submitted: 300,
        write_started: 0,
    };
    let stamped_ns = 0xdead_beef_cafe_babe;

    for (payload_bytes, wire_prefix) in [
        (Bytes::from_static(b"e2e-protected-reply"), Some(prefix)),
        (Bytes::new(), Some(prefix)),
        (Bytes::from_static(b"plain-reply"), None),
    ] {
        let req = Request {
            id: 42,
            session: Some(session()),
            command: Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: Some(initial_timing),
                token: 99,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: payload_bytes.clone().into(),
                wire_prefix,
            },
        };
        check(Request {
            id: req.id,
            session: req.session,
            command: Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: Some(initial_timing),
                token: 99,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: payload_bytes.clone().into(),
                wire_prefix,
            },
        });

        let mut frame = encode_frame(&req, req.expected_lane(), MAX_FRAME).unwrap();
        frame.stamp_reply_write(stamped_ns);

        let mut body = frame.metadata().to_vec();
        body.extend_from_slice(&frame.payload);
        let decoded = decode_frame::<Request>(frame.header(), Bytes::from(body), MAX_FRAME)
            .unwrap()
            .value;

        let Command::Reply {
            timing,
            wire_prefix: decoded_prefix,
            payload,
            ..
        } = decoded.command
        else {
            panic!("expected Command::Reply");
        };
        assert_eq!(decoded_prefix, wire_prefix);
        assert_eq!(
            timing,
            Some(ReplyTiming {
                write_started: stamped_ns,
                ..initial_timing
            })
        );
        assert_eq!(payload.as_slice(), payload_bytes.as_ref());
    }
}

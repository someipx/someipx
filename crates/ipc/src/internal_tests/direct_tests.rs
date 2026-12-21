use super::*;
use crate::MAX_FRAME;

fn sample_deadline() -> LocalDeadline {
    LocalDeadline {
        kind: LocalClockKind::Monotonic,
        deadline_ns: 123_456_789_000,
    }
}

fn all_messages() -> Vec<DirectMessage> {
    vec![
        DirectMessage::Request {
            generation: 3,
            operation_id: 1001,
            method: 0x0042,
            flags: 0,
            deadline: sample_deadline(),
            wire_prefix: None,
            payload: Bytes::from_static(b"hello").into(),
        },
        DirectMessage::Request {
            generation: 3,
            operation_id: 1002,
            method: 0x0043,
            flags: FLAG_WIRE_PREFIX,
            deadline: sample_deadline(),
            wire_prefix: Some([1, 2, 3, 4, 1, 1, 0, 0]),
            payload: Bytes::from_static(b"e2e-req").into(),
        },
        DirectMessage::Reply {
            generation: 3,
            operation_id: 1001,
            message_type: 0x80,
            return_code: 0,
            flags: 0,
            failure_cause: None,
            wire_prefix: None,
            payload: Bytes::from_static(b"world").into(),
        },
        DirectMessage::Reply {
            generation: 3,
            operation_id: 1002,
            message_type: 0x80,
            return_code: 0,
            flags: FLAG_WIRE_PREFIX,
            failure_cause: None,
            wire_prefix: Some([1, 2, 3, 4, 1, 1, 0x80, 0]),
            payload: Bytes::from_static(b"e2e-rep").into(),
        },
        DirectMessage::Reply {
            generation: 3,
            operation_id: 1001,
            message_type: 0x81,
            return_code: 0x02,
            flags: FLAG_CONFIRM | FLAG_FAILURE_CAUSE,
            failure_cause: Some(5),
            wire_prefix: None,
            payload: Payload::new(),
        },
        DirectMessage::Reply {
            generation: 3,
            operation_id: 1003,
            message_type: 0x81,
            return_code: 0x0d,
            flags: FLAG_CONFIRM | FLAG_FAILURE_CAUSE | FLAG_WIRE_PREFIX,
            failure_cause: Some(6),
            wire_prefix: Some([0, 9, 0, 10, 1, 1, 0x81, 0x0d]),
            payload: Payload::new(),
        },
        DirectMessage::ReplyAck {
            generation: 3,
            operation_id: 1001,
            status: ReplyAckStatus::StaleHandle,
        },
        DirectMessage::ReplyAck {
            generation: 3,
            operation_id: 1002,
            status: ReplyAckStatus::ResourceExhausted,
        },
        DirectMessage::Cancel {
            generation: 3,
            operation_id: 1001,
            deadline_elapsed: true,
        },
    ]
}

#[test]
fn roundtrip_wire_sizes() {
    for msg in all_messages() {
        let (head, payload) = encode_direct_frame(&msg, MAX_FRAME).unwrap();
        let raw_head = head.as_slice();
        let hdr: [u8; 16] = raw_head[..16].try_into().unwrap();
        let decoded_hdr = decode_direct_header(&hdr, MAX_FRAME).unwrap();
        let decoded = decode_direct_frame(decoded_hdr, &raw_head[16..], payload.clone()).unwrap();
        assert_eq!(decoded, msg);

        match &msg {
            DirectMessage::Request {
                wire_prefix: None, ..
            } => assert_eq!(raw_head.len(), 44),
            DirectMessage::Request {
                wire_prefix: Some(_),
                ..
            } => assert_eq!(raw_head.len(), 52),
            DirectMessage::Reply {
                failure_cause: None,
                wire_prefix: None,
                ..
            } => assert_eq!(raw_head.len(), 36),
            DirectMessage::Reply {
                failure_cause: None,
                wire_prefix: Some(_),
                ..
            } => assert_eq!(raw_head.len(), 44),
            DirectMessage::Reply {
                failure_cause: Some(_),
                wire_prefix: None,
                ..
            } => assert_eq!(raw_head.len(), 37),
            DirectMessage::Reply {
                failure_cause: Some(_),
                wire_prefix: Some(_),
                ..
            } => assert_eq!(raw_head.len(), 45),
            _ => {}
        }
    }
}

#[test]
fn stack_head_encoder_matches_frame_encoder_and_rejects_bad_headers() {
    let mut buf = [0u8; 64];
    let req_len =
        encode_direct_request_head(2, 3, 4, 0, sample_deadline(), None, 10, &mut buf).unwrap();
    assert_eq!(req_len, 44);
    assert!(
        encode_direct_request_head(
            2,
            3,
            4,
            0,
            LocalDeadline {
                kind: LocalClockKind::Unavailable,
                deadline_ns: 1,
            },
            None,
            10,
            &mut buf,
        )
        .is_err()
    );
    let rep_len = encode_direct_reply_head(2, 3, 0x80, 0, 0, None, None, 10, &mut buf).unwrap();
    assert_eq!(rep_len, 36);

    // Reject invalid deadline clock kind, non-zero reserved byte, and invalid ACK/revoke codes.
    let mut req_body = [0u8; REQUEST_BODY_LEN];
    req_body[18] = 99;
    let req_hdr = DirectHeader {
        kind: KIND_REQUEST,
        flags: 0,
        body_len: REQUEST_BODY_LEN,
        payload_len: 0,
    };
    assert!(decode_direct_frame(req_hdr, &req_body, Bytes::new()).is_err());
    req_body[18] = LocalClockKind::Monotonic as u8;
    req_body[19] = 1;
    assert!(decode_direct_frame(req_hdr, &req_body, Bytes::new()).is_err());

    let mut ack_body = [0u8; REPLY_ACK_BODY_LEN];
    ack_body[16] = 99;
    let ack_hdr = DirectHeader {
        kind: KIND_REPLY_ACK,
        flags: 0,
        body_len: REPLY_ACK_BODY_LEN,
        payload_len: 0,
    };
    assert!(decode_direct_frame(ack_hdr, &ack_body, Bytes::new()).is_err());

    let mut bad_hdr = [0u8; 16];
    write_header(
        &mut bad_hdr,
        KIND_REQUEST,
        0,
        REQUEST_BODY_LEN,
        MAX_FRAME + 1,
    );
    assert!(decode_direct_header(&bad_hdr, MAX_FRAME).is_err());
    write_header(&mut bad_hdr, KIND_REQUEST, 0, REQUEST_BODY_LEN, 1);
    assert!(decode_direct_header(&bad_hdr, MAX_FRAME).is_ok());
    bad_hdr[4] ^= 1;
    assert!(decode_direct_header(&bad_hdr, MAX_FRAME).is_err());
    write_header(&mut bad_hdr, 99, 0, REQUEST_BODY_LEN, 1);
    assert!(decode_direct_header(&bad_hdr, MAX_FRAME).is_err());
    bad_hdr[12..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(decode_direct_header(&bad_hdr, MAX_FRAME).is_err());

    // Direct data payloads between MAX_FRAME (4 MiB) and IPC_QUEUE_BYTES (8 MiB) must be accepted.
    let five_mib = 5 * 1024 * 1024;
    write_header(&mut bad_hdr, KIND_REPLY, 0, REPLY_BODY_LEN, five_mib);
    assert!(decode_direct_header(&bad_hdr, crate::IPC_QUEUE_BYTES).is_ok());
    write_header(
        &mut bad_hdr,
        KIND_REPLY,
        0,
        REPLY_BODY_LEN,
        crate::IPC_QUEUE_BYTES + 1,
    );
    assert!(decode_direct_header(&bad_hdr, crate::IPC_QUEUE_BYTES).is_err());
}

#[tokio::test]
async fn budgeted_reader_drains_oversize_payload_without_blocking_control_frames() {
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    let buffers = ReceiveBuffers::new(1024);
    let big = DirectMessage::Request {
        generation: 1,
        operation_id: 1,
        method: 1,
        flags: 0,
        deadline: sample_deadline(),
        wire_prefix: None,
        payload: vec![7u8; 2048].into(),
    };
    let cancel = DirectMessage::Cancel {
        generation: 1,
        operation_id: 1,
        deadline_elapsed: false,
    };
    let write = async {
        write_direct_frame_async(&mut writer, &big, MAX_FRAME)
            .await
            .unwrap();
        write_direct_frame_async(&mut writer, &cancel, MAX_FRAME)
            .await
            .unwrap();
    };
    let read = async {
        let first = read_direct_frame_budgeted(&mut reader, &buffers, MAX_FRAME, |_, _| ())
            .await
            .unwrap();
        assert_eq!(first.reply_mark, None);
        assert_eq!(
            first.rejection,
            Some(ByteBudgetRejection {
                used: 0,
                limit: 1024,
                requested: 2048,
            }),
        );
        assert_eq!(first.payload_len, 2048);
        assert_eq!(buffers.used(), 0);
        let second = read_direct_frame_budgeted(&mut reader, &buffers, MAX_FRAME, |_, _| ())
            .await
            .unwrap();
        assert!(second.rejection.is_none());
        assert_eq!(second.message, cancel);
    };
    tokio::join!(write, read);
}

#[tokio::test]
async fn budgeted_reply_preserves_the_usage_before_draining() {
    use std::{future::Future, task::Poll};
    use tokio::io::AsyncWriteExt;

    let buffers = ReceiveBuffers::new(1024);
    let retained = buffers
        .read(&mut &[0; 768][..], 768)
        .await
        .unwrap()
        .unwrap();
    let reply = DirectMessage::Reply {
        generation: 1,
        operation_id: 1,
        message_type: crate::protocol::message_type::RESPONSE,
        return_code: crate::protocol::return_code::OK,
        flags: FLAG_CONFIRM,
        failure_cause: None,
        wire_prefix: None,
        payload: vec![7; 512].into(),
    };
    let (head, payload) = encode_direct_frame(&reply, MAX_FRAME).unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(4096);
    writer.write_all(head.as_slice()).await.unwrap();
    // The full metadata is available, so this poll captures reply_mark and
    // reaches the byte budget check before the missing payload arrives.
    let hook_seen = std::cell::Cell::new(None);
    let first = {
        let mut frame = std::pin::pin!(read_direct_frame_budgeted(
            &mut reader,
            &buffers,
            MAX_FRAME,
            |generation, op| {
                hook_seen.set(Some((generation, op)));
                false
            },
        ));
        std::future::poll_fn(|cx| {
            assert!(frame.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(hook_seen.get(), Some((1, 1)));
        drop(retained);
        assert_eq!(buffers.used(), 0);
        writer.write_all(&payload).await.unwrap();
        frame.await.unwrap()
    };
    assert_eq!(first.reply_mark, Some(false));
    assert_eq!(
        first.rejection,
        Some(ByteBudgetRejection {
            used: 768,
            limit: 1024,
            requested: 512,
        }),
    );
    assert!(matches!(first.message, DirectMessage::Reply { payload, .. } if payload.is_empty()));
    assert_eq!(buffers.used(), 0);

    // The same frame can be admitted now, at the right stream boundary.
    write_direct_frame_async(&mut writer, &reply, MAX_FRAME)
        .await
        .unwrap();
    let next = read_direct_frame_budgeted(&mut reader, &buffers, MAX_FRAME, |_, _| true)
        .await
        .unwrap();
    assert_eq!(next.reply_mark, Some(true));
    assert!(next.rejection.is_none());
    assert_eq!(next.message, reply);
    assert_eq!(buffers.used(), 512);
    drop(next);
    assert_eq!(buffers.used(), 0);
}

#[tokio::test]
async fn payload_is_shared_zero_copy_on_encode_and_decode() {
    let payload = Bytes::from_static(b"zero-copy");
    let msg = DirectMessage::Request {
        generation: 1,
        operation_id: 9,
        method: 2,
        flags: 0,
        deadline: sample_deadline(),
        wire_prefix: None,
        payload: payload.clone().into(),
    };
    let (head, out_payload) = encode_direct_frame(&msg, MAX_FRAME).unwrap();
    assert_eq!(out_payload.as_ptr(), payload.as_ptr());
    let hdr = decode_direct_header(&head.as_slice()[..16].try_into().unwrap(), MAX_FRAME).unwrap();
    let decoded = decode_direct_frame(hdr, &head.as_slice()[16..], payload.clone()).unwrap();
    let DirectMessage::Request {
        payload: decoded_payload,
        ..
    } = decoded
    else {
        panic!()
    };
    assert_eq!(decoded_payload.as_slice().as_ptr(), payload.as_ptr());
}

#[test]
fn request_flag_one_way_roundtrips_and_rejects_unknown_bits() {
    let mut buf = [0u8; 64];
    let len =
        encode_direct_request_head(7, 9, 2, FLAG_ONE_WAY, sample_deadline(), None, 0, &mut buf)
            .unwrap();
    let hdr = decode_direct_header(&buf[..16].try_into().unwrap(), MAX_FRAME).unwrap();
    let decoded = decode_direct_frame(hdr, &buf[16..len], Bytes::new()).unwrap();
    assert!(matches!(
        decoded,
        DirectMessage::Request {
            generation: 7,
            operation_id: 9,
            method: 2,
            flags,
            wire_prefix: None,
            ..
        } if flags == FLAG_ONE_WAY
    ));
    assert!(
        encode_direct_request_head(7, 9, 2, FLAG_CONFIRM, sample_deadline(), None, 0, &mut buf,)
            .is_err()
    );
}

#[test]
fn budgeted_direct_read_future_stays_compact_without_inline_discard_buffer() {
    let mut reader = tokio::io::empty();
    let budget = ReceiveBuffers::new(1024);
    let fut = read_direct_frame_budgeted(&mut reader, &budget, MAX_FRAME, |_, _| ());
    assert!(
        std::mem::size_of_val(&fut) < 2048,
        "read_direct_frame_budgeted future unexpectedly large: {} bytes",
        std::mem::size_of_val(&fut)
    );
}

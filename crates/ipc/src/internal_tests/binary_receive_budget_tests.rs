use super::*;
#[tokio::test]
async fn one_read_can_supply_two_small_frames_without_losing_the_second_header() {
    let mut wire = Vec::new();
    for id in [7, 8] {
        write_frame(
            &mut wire,
            &Request {
                id,
                session: None,
                command: Command::Snapshot,
            },
            MAX_FRAME,
        )
        .unwrap();
    }
    let mut reader = buffered_lane(wire.as_slice());
    let budget = ReceiveBuffers::new(1024);
    let first = read_message_budgeted::<Request>(&mut reader, &budget, Lane::Control)
        .await
        .unwrap();
    assert_eq!(first.frame.value.id, 7);
    assert!(reader.get_ref().is_empty()); // read-ahead already holds the second frame
    assert_eq!(
        read_message_budgeted::<Request>(&mut reader, &budget, Lane::Control)
            .await
            .unwrap()
            .frame
            .value
            .id,
        8
    );
}
#[tokio::test(start_paused = true)]
async fn buffered_lane_waits_for_first_byte_but_bounds_a_partial_frame() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, read) = tokio::io::duplex(64);
    let task = tokio::spawn(async move {
        let mut reader = buffered_lane(read);
        read_message_budgeted::<Request>(&mut reader, &ReceiveBuffers::new(1024), Lane::Control)
            .await
            .err()
            .unwrap()
            .kind()
    });
    tokio::task::yield_now().await;
    tokio::time::advance(std::time::Duration::from_secs(10)).await;
    assert!(!task.is_finished());
    peer.write_all(b"S").await.unwrap();
    assert_eq!(task.await.unwrap(), io::ErrorKind::TimedOut);
}
#[tokio::test]
async fn large_binary_frames_are_admitted_by_shared_bytes_and_rejected_frames_are_drained() {
    let (mut writer, reader) = tokio::io::duplex(8192);
    let mut reader = buffered_lane(reader);
    let budget = ReceiveBuffers::new(6 * 1024 * 1024);
    let make = |id, size| Request {
        id,
        session: None,
        command: Command::Publish {
            handle: 1,
            payload: vec![7; size].into(),
            wire_prefix: None,
        },
    };
    let requests = [
        make(1, 5 * 1024 * 1024),
        Request {
            id: 2,
            session: None,
            command: Command::Reply {
                confirm: true,
                sdk_failure: None,
                timing: None,
                token: 7,
                message_type: message_type::RESPONSE,
                return_code: return_code::OK,
                payload: vec![7; 2 * 1024 * 1024].into(),
                wire_prefix: None,
            },
        },
        make(3, 2 * 1024 * 1024),
    ];
    let write = async {
        for request in requests {
            write_message_async(&mut writer, &request, Lane::Data, usize::MAX)
                .await
                .unwrap();
        }
    };
    let read = async {
        let first = read_message_budgeted::<Request>(&mut reader, &budget, Lane::Data)
            .await
            .unwrap();
        assert!(!first.rejected);
        assert!(budget.used() > MAX_FRAME);
        let second = read_message_budgeted::<Request>(&mut reader, &budget, Lane::Data)
            .await
            .unwrap();
        assert!(second.rejected);
        assert_eq!(second.frame.value.id, 2);
        assert_eq!(second.frame.lane, Lane::Data);
        assert_eq!(second.frame.value.expected_lane(), Lane::Control);
        let Command::Reply { payload, .. } = second.frame.value.command else {
            panic!()
        };
        assert!(payload.is_empty()); // Rejection is explicit; never dispatch this shell.
        drop(first);
        assert_eq!(budget.used(), 0);
        let third = read_message_budgeted::<Request>(&mut reader, &budget, Lane::Data)
            .await
            .unwrap();
        assert!(!third.rejected);
        assert_eq!(third.frame.value.id, 3);
        drop(third);
        assert_eq!(budget.used(), 0);
    };
    tokio::join!(write, read);
}

#[test]
fn budgeted_read_future_stays_compact_without_inline_discard_buffer() {
    let mut reader = tokio::io::empty();
    let budget = ReceiveBuffers::new(1024);
    let fut = read_message_budgeted::<Request>(&mut reader, &budget, Lane::Data);
    assert!(
        std::mem::size_of_val(&fut) < 2048,
        "read_message_budgeted future unexpectedly large: {} bytes",
        std::mem::size_of_val(&fut)
    );
}

use super::*;

#[test]
fn event_byte_budgets_are_independent_and_released_on_receive_or_drop() {
    let (data, mut rx) = event_channel(256);
    let (control, mut control_rx) = event_channel(128);
    let notification = || Event::Notification {
        subscription: None,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 1,
            instance_id: 1,
            major: 1,
        },
        event: 0x8001,
        payload: vec![0; 512 * 1024].into(),
        wire_prefix: None,
    };
    let mut accepted = 0;
    while data.try_send(notification()).is_ok() {
        accepted += 1;
    }
    assert!(
        accepted > 0 && accepted < 16,
        "byte limit must precede item limit"
    );
    assert!(control.try_send(Event::Gap { dropped: 1 }).is_ok());
    drop(rx.try_recv().unwrap());
    assert!(data.try_send(notification()).is_ok());
    drop(rx);
    assert_eq!(data.budget.available_permits(), 8 * 1024 * 1024);
    drop(control_rx.try_recv().unwrap());
    assert_eq!(control.budget.available_permits(), 8 * 1024 * 1024);
    assert!(data.try_send(notification()).is_err());
    assert_eq!(data.budget.available_permits(), 8 * 1024 * 1024);
}

#[cfg(unix)]
mod reply_write_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn job(body: Vec<u8>) -> Queued {
        let permit = Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap();
        Queued {
            sampled_reply: false,
            written: 0,
            frame: EncodedFrame::from_parts([0x11; 16], &[0x22; 5], body.into()),
            _permit: permit,
        }
    }

    #[tokio::test]
    async fn idle_reply_writes_once_and_backpressure_continues_without_interleaving() {
        let (stream, peer) = tokio::net::UnixStream::pair().unwrap();
        stream.writable().await.unwrap();
        check_reply_order(stream.into(), peer).await;
    }

    #[tokio::test]
    async fn data_writer_handles_backpressure_on_tokio_stream() {
        let (stream, peer) = tokio::net::UnixStream::pair().unwrap();
        stream.writable().await.unwrap();
        let output = local_transport::Output::from(stream);
        check_reply_order(output, peer).await;
    }

    async fn check_reply_order(output: local_transport::Output, mut peer: tokio::net::UnixStream) {
        use std::sync::atomic::Ordering;
        let (lane, stream, mut queue) = SendLane::new(output);
        lane.send(job(vec![7; 64]), true).unwrap();
        assert!(queue.try_recv().is_err());
        let mut small = [0; 85];
        peer.read_exact(&mut small).await.unwrap();
        assert_eq!(&small[21..], &[7; 64]);
        let size = 4 * 1024 * 1024;
        lane.send(job(vec![1; size]), true).unwrap();
        let mut first = queue.try_recv().unwrap();
        assert!(first.written > 0 && first.written < size + 21);
        // Dequeued does not mean drained: a later reply must not use the idle shortcut.
        lane.send(job(vec![2; 64]), true).unwrap();
        let next = queue.try_recv().unwrap();
        assert_eq!(next.written, 0);
        let ((), result) = tokio::join!(
            biased;
            async {
                first.start_write();
                drain_frame(&stream, &first).await.unwrap();
                lane.outstanding.fetch_sub(1, Ordering::Release);
                drain_frame(&stream, &next).await.unwrap();
                lane.outstanding.fetch_sub(1, Ordering::Release);
            },
            async {
                let mut actual = vec![0; size + 21 + 85];
                peer.read_exact(&mut actual).await.unwrap();
                actual
            }
        );
        assert_eq!(&result[..16], &[0x11; 16]);
        assert_eq!(&result[16..21], &[0x22; 5]);
        assert!(result[21..21 + size].iter().all(|v| *v == 1));
        assert_eq!(&result[size + 42..], &[2; 64]);
        drop(stream);
        // A lane still held by a closed Client cannot delay peer EOF.
        assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
        assert!(matches!(
            lane.send(job(vec![3]), true),
            Err(e) if e.code == ErrorCode::Disconnected
        ));
    }
}

use super::*;
use someipx_ipc::protocol::{message_type, return_code};
use someipx_runtime::limits::SESSION_QUEUE_ITEMS;

fn response_msg(id: u64, payload_len: usize) -> ServerMessage {
    ServerMessage::Result {
        id,
        result: Ok(Reply::Response {
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![0x5a; payload_len].into(),
            wire_prefix: None,
        }),
    }
}

async fn read_one_frame(reader: &mut (impl tokio::io::AsyncRead + Unpin)) -> Frame<ServerMessage> {
    read_message_async::<ServerMessage>(reader, usize::MAX)
        .await
        .expect("expected valid IPC frame")
}

#[tokio::test]
async fn lane_writer_holds_data_permit_through_partial_write_recovers_and_isolates_control() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let runtime = Arc::new(Runtime::new(1));
            let daemon = DaemonContext::new(Arc::clone(&runtime));
            let worker = WorkerContext::new(0, Arc::clone(&daemon));
            let (tx, rx) = runtime_channel(2);
            let session = runtime.attach("slow-writer".into(), tx.clone()).unwrap();
            let (mut control_rx, mut data_rx) = rx.split();

            // Exact single-message Reply::Response ceiling: payload + 512 == 8 MiB.
            let exact_max_payload = IPC_QUEUE_BYTES - 512;
            assert_eq!(exact_max_payload, 8_388_096);
            assert!(tx.try_send(response_msg(1, exact_max_payload + 1)).is_err());
            assert_eq!(tx.queued_bytes(), 0);

            // Small duplex buffer forces `send()` to block mid-write on the 8,388,096 B frame.
            let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
            let trace = runtime.request_trace().clone();
            let writer_ctx = Rc::clone(&worker);
            let writer_session = session.clone();
            let writer_task = tokio::task::spawn_local(async move {
                lane_writer(
                    &mut writer_half,
                    &mut data_rx,
                    &writer_ctx,
                    &writer_session,
                    &trace,
                    Lane::Data,
                )
                .await
            });

            // Enqueue exact-capacity Reply::Response (8,388,096 B payload + 512 B = 8 MiB).
            tx.try_send(response_msg(2, exact_max_payload)).unwrap();
            // Wait until `lane_writer` has dequeued the frame and partially written into duplex.
            let mut hdr = [0u8; 16];
            use tokio::io::AsyncReadExt;
            peer_read.read_exact(&mut hdr).await.unwrap();

            // While stalled in partial write, the Data byte permit MUST still be held!
            assert_eq!(tx.queued_bytes(), IPC_QUEUE_BYTES);
            // A small 1 KiB response that easily fits alone MUST be rejected by cumulative bytes.
            assert!(
                tx.try_send(response_msg(3, 1024)).is_err(),
                "in-flight write must keep byte budget occupied until socket write finishes"
            );
            // Control lane remains completely independent while Data lane is stalled!
            tx.try_send(ServerMessage::Result {
                id: 99,
                result: Ok(Reply::Accepted),
            })
            .unwrap();
            assert!(matches!(
                control_rx.recv_queued().await.unwrap().message,
                ServerMessage::Result {
                    id: 99,
                    result: Ok(Reply::Accepted)
                }
            ));

            // Drain the remaining bytes of frame 2 so the write completes.
            let body_len = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
            let mut remaining = body_len;
            let mut scratch = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let take = remaining.min(scratch.len());
                let n = peer_read.read(&mut scratch[..take]).await.unwrap();
                assert!(n > 0);
                remaining -= n;
            }

            // Wait for writer loop to drop `queued` and return to `recv_queued()`.
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while tx.queued_bytes() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("data lane byte budget must recover to 0 after write completes");

            // Item-slot bound: with mpsc capacity 2 + 1 actively writing, 3 small frames fit and 4th fails.
            tx.try_send(response_msg(10, 8192)).unwrap();
            // Reading frame 10's 16-byte header proves `lane_writer` dequeued frame 10 and is
            // now stalled writing the rest of its 8 KiB body into the 4 KiB duplex buffer.
            let mut hdr10 = [0u8; 16];
            peer_read.read_exact(&mut hdr10).await.unwrap();
            tx.try_send(response_msg(11, 64)).unwrap();
            tx.try_send(response_msg(12, 64)).unwrap();
            // Channel holds 11 + 12 (capacity 2) while 10 is actively writing -> 13 hits item cap.
            assert!(tx.try_send(response_msg(13, 64)).is_err());

            // Finish draining frame 10's remaining body, then verify frames 11 and 12 arrive in order.
            let body10_len = u32::from_be_bytes(hdr10[8..12].try_into().unwrap()) as usize;
            let mut body10 = vec![0u8; body10_len];
            peer_read.read_exact(&mut body10).await.unwrap();
            let frame10 = decode_frame::<ServerMessage>(hdr10, body10.into(), usize::MAX).unwrap();
            assert!(matches!(
                frame10.value,
                ServerMessage::Result {
                    id: 10,
                    result: Ok(Reply::Response { payload, .. })
                } if payload.len() == 8192
            ));
            for expected_id in [11u64, 12] {
                let frame = read_one_frame(&mut peer_read).await;
                assert!(matches!(
                    frame.value,
                    ServerMessage::Result { id, result: Ok(Reply::Response { .. }) } if id == expected_id
                ));
            }
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while tx.queued_bytes() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();

            runtime.disconnect(&session);
            drop(tx);
            writer_task.await.unwrap().unwrap();
        })
        .await;
}

#[tokio::test]
async fn lane_writer_releases_in_flight_permit_on_disconnect_timeout_and_cancel() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let runtime = Arc::new(Runtime::new(2));
            let daemon = DaemonContext::new(Arc::clone(&runtime));
            let worker = WorkerContext::new(0, Arc::clone(&daemon));

            // Case 1: Peer disconnect (BrokenPipe) mid-write releases permit immediately.
            {
                let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
                let session = runtime
                    .attach("writer-disconnect".into(), tx.clone())
                    .unwrap();
                let (_crx, mut data_rx) = rx.split();
                let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                let trace = runtime.request_trace().clone();
                let writer_ctx = Rc::clone(&worker);
                let writer_session = session.clone();
                let task = tokio::task::spawn_local(async move {
                    lane_writer(
                        &mut writer_half,
                        &mut data_rx,
                        &writer_ctx,
                        &writer_session,
                        &trace,
                        Lane::Data,
                    )
                    .await
                });
                tx.try_send(response_msg(1, 64 * 1024)).unwrap();
                let mut byte = [0u8; 1];
                use tokio::io::AsyncReadExt;
                peer_read.read_exact(&mut byte).await.unwrap();
                assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
                drop(peer_read);
                assert!(task.await.unwrap().is_err());
                assert_eq!(tx.queued_bytes(), 0);
                runtime.disconnect(&session);
            }

            // Case 2: Task cancellation (abort) mid-write releases permit immediately.
            {
                let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
                let session = runtime.attach("writer-cancel".into(), tx.clone()).unwrap();
                let (_crx, mut data_rx) = rx.split();
                let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
                let trace = runtime.request_trace().clone();
                let writer_ctx = Rc::clone(&worker);
                let writer_session = session.clone();
                let task = tokio::task::spawn_local(async move {
                    lane_writer(
                        &mut writer_half,
                        &mut data_rx,
                        &writer_ctx,
                        &writer_session,
                        &trace,
                        Lane::Data,
                    )
                    .await
                });
                tx.try_send(response_msg(1, 64 * 1024)).unwrap();
                let mut byte = [0u8; 1];
                use tokio::io::AsyncReadExt;
                peer_read.read_exact(&mut byte).await.unwrap();
                assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
                task.abort();
                let _ = task.await;
                assert_eq!(tx.queued_bytes(), 0);
                drop(peer_read);
                runtime.disconnect(&session);
            }
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn lane_writer_releases_in_flight_permit_on_write_timeout() {
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async {
            let runtime = Arc::new(Runtime::new(3));
            let daemon = DaemonContext::new(Arc::clone(&runtime));
            let worker = WorkerContext::new(0, Arc::clone(&daemon));
            let (tx, rx) = runtime_channel(SESSION_QUEUE_ITEMS);
            let session = runtime.attach("writer-timeout".into(), tx.clone()).unwrap();
            let (_crx, mut data_rx) = rx.split();
            let (mut writer_half, mut peer_read) = tokio::io::duplex(4096);
            let trace = runtime.request_trace().clone();
            let writer_ctx = Rc::clone(&worker);
            let writer_session = session.clone();
            let task = tokio::task::spawn_local(async move {
                lane_writer(
                    &mut writer_half,
                    &mut data_rx,
                    &writer_ctx,
                    &writer_session,
                    &trace,
                    Lane::Data,
                )
                .await
            });
            tx.try_send(response_msg(1, 64 * 1024)).unwrap();
            let mut byte = [0u8; 1];
            use tokio::io::AsyncReadExt;
            peer_read.read_exact(&mut byte).await.unwrap();
            assert_eq!(tx.queued_bytes(), 64 * 1024 + 512);
            tokio::time::advance(std::time::Duration::from_secs(3)).await;
            let err = task.await.unwrap().unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            assert_eq!(tx.queued_bytes(), 0);
            drop(peer_read);
            runtime.disconnect(&session);
        })
        .await;
}

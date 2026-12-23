#![cfg(unix)]
use crate::engine::*;
use someipx_ipc::protocol::{message_type, return_code};
use std::{
    os::unix::net::UnixListener,
    sync::Arc,
    time::{Duration, Instant},
};
fn threads() -> usize {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_dir("/proc/self/task").unwrap().count()
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("ps")
            .args(["-M", &std::process::id().to_string()])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().lines().count() - 1
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Client::reactor_thread_count()
    }
}
#[test]
fn many_clients_share_one_reactor_and_slow_peer_never_blocks_submit() {
    // This assertion measures OS threads, so isolate it from unrelated test
    // harness workers and other Application fixtures in this same lib binary.
    const ISOLATED: &str = "SOMEIPX_REACTOR_THREAD_TEST_CHILD";
    if std::env::var_os(ISOLATED).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "engine::reactor_tests::many_clients_share_one_reactor_and_slow_peer_never_blocks_submit", "--test-threads=1", "--nocapture"])
            .env(ISOLATED, "1")
            .output().unwrap();
        assert!(
            output.status.success(),
            "isolated reactor test failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let path = std::path::PathBuf::from(format!("/tmp/sx-reactor-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (release, wait) = tokio::sync::oneshot::channel();
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::UnixListener::from_std(listener).unwrap();
            let mut tasks = tokio::task::JoinSet::new();
            for id in 1..=17 {
                let (mut s, data) = crate::engine::test_support::accept_async(
                    &listener,
                    Session {
                        boot: 1,
                        id,
                        generation: id,
                    },
                )
                .await;
                tasks.spawn(async move {
                    let _data = data;
                    if id <= 2 {
                        let _held = s;
                        std::future::pending::<()>().await;
                        return;
                    }
                    while let Ok(request) = read_frame_async::<Request>(&mut s, MAX_FRAME).await {
                        if write_frame_async(
                            &mut s,
                            &ServerMessage::Result {
                                id: request.id,
                                result: Ok(Reply::Accepted),
                            },
                            MAX_FRAME,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                });
            }
            let _ = wait.await;
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });
    });
    let io = super::application::IoPool::new(2, None).unwrap();
    let connector = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let first = connector
        .block_on(Client::connect_async(&path, "first", "", io.clone()))
        .unwrap();
    drop(connector);
    let mut clients = vec![Arc::new(first)];
    let baseline = threads();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for i in 1..17 {
        clients.push(Arc::new(
            rt.block_on(Client::connect_async(
                &path,
                format!("client-{i}"),
                "",
                io.clone(),
            ))
            .unwrap(),
        ));
    }
    drop(rt);
    assert_eq!(clients[0].reactor_thread_count(), 2);
    assert_eq!(
        threads(),
        baseline,
        "client count must not create OS threads"
    );
    let mut operations = Vec::new();
    let start = Instant::now();
    let mut exhausted = false;
    for _ in 0..512 {
        match clients[0].submit(Command::Reply {
            confirm: true,
            sdk_failure: None,
            timing: None,
            token: 1,
            message_type: message_type::RESPONSE,
            return_code: return_code::OK,
            payload: vec![0x55; 65536].into(),
            wire_prefix: None,
        }) {
            Ok(operation) => operations.push(operation),
            Err(e) => {
                assert_eq!(e.code, ErrorCode::ResourceExhausted);
                exhausted = true;
                break;
            }
        }
    }
    assert!(exhausted);
    let enqueue_us = start.elapsed().as_micros();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "submit waited on slow daemon/socket"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async{
    // Blocking wrappers bridge to the shared reactor even inside a caller runtime.
    // This deliberately silent peer still obeys the operation deadline.
    assert_eq!(clients[1].execute(Command::Snapshot,Duration::from_millis(20)).unwrap_err().code,ErrorCode::Timeout);
    assert_eq!(clients[1].execute_async(Command::Snapshot,Duration::from_millis(20)).await.unwrap_err().code,ErrorCode::Timeout);
    // Real UDS request/response concurrency while client 0's writer cannot progress.
    let mut jobs=tokio::task::JoinSet::new();let begin=Instant::now();
    for client in clients.iter().skip(2).take(8){let client=client.clone();jobs.spawn(async move{let mut durations=Vec::new();for _ in 0..64{let start=Instant::now();assert!(matches!(client.execute_async(Command::Snapshot,Duration::from_secs(1)).await.unwrap(),Reply::Accepted));durations.push(start.elapsed().as_micros());}durations});}
    let mut latencies=Vec::new();while let Some(result)=jobs.join_next().await{latencies.extend(result.unwrap());}latencies.sort_unstable();let elapsed=begin.elapsed();
    assert_eq!(latencies.len(),512);assert!(elapsed<Duration::from_secs(3));assert!(latencies[506]<500_000,"slow client affected healthy-client tail latency");
    println!("{{\"scenario\":\"SDK one reactor, real UDS synthetic peer, blocked writer plus 8x64 healthy calls\",\"clients\":17,\"sdk_reactor_threads\":{},\"process_threads\":{},\"slow_enqueue_us\":{},\"samples\":512,\"elapsed_us\":{},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{}}}",clients[0].reactor_thread_count(),threads(),enqueue_us,elapsed.as_micros(),latencies[256],latencies[486],latencies[506]);
 });
    release.send(()).unwrap();
    server.join().unwrap();
    drop(operations);
    drop(clients);
    std::fs::remove_file(path).unwrap();
}

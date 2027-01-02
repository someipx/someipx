#![allow(unused_imports)]
static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);
use super::super::{Application, CallbackTracker, Config, ControlState, RequestHandler};
use super::*;
use crate::engine::test_support::Peer;
use someipx_ipc::direct::read_direct_frame_async;
use someipx_ipc::{GrantKey, MAX_FRAME, Reply, ServerMessage};
use std::sync::mpsc;

fn test_service() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn test_service_2() -> ServiceId {
    ServiceId {
        service_id: 0x5678,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn test_grant_key(grant_id: u64) -> GrantKey {
    GrantKey {
        issuer_boot: 1,
        grant_id,
    }
}

fn local_deadline(d: Duration) -> LocalDeadline {
    LocalDeadline::from_timeout(d).expect("cross-process clock available on macOS/Linux")
}

fn test_pools() -> Arc<super::super::SdkPools> {
    super::super::SdkPools::new(
        super::super::WorkerCounts::validate(1, 1, 1, 1).unwrap(),
        None,
    )
    .unwrap()
}

fn make_pair_on_reactor(
    manager: &Arc<DirectManager>,
    role: DirectRole,
    peer_session: Session,
    peer_app: &str,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let (conn, rx) = DirectConnection::new(
        Arc::downgrade(manager),
        "test-app".into(),
        1,
        1,
        peer_session,
        peer_app.into(),
        role,
        Arc::new(a.into()),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
        None,
    );
    let path = std::env::temp_dir().join(format!(
        "sx-direct-dummy-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 99,
                generation: 1,
            },
        );
        while peer.read().is_ok() {}
    });
    let client = Arc::new(Client::connect(&path, "test-app", "").unwrap());
    let _ = std::fs::remove_file(&path);
    drop(server);
    let app = Inner::for_test(client, HashMap::new(), Duration::from_secs(1));
    let writer_conn = conn.clone();
    let writer_out = conn.output.clone();
    let mut stop = conn.stop.subscribe();
    let mut queue = rx;
    manager.pools.io.handle().unwrap().spawn(async move {
        loop {
            let job = tokio::select! {
                biased;
                _ = stop.changed() => break,
                item = queue.recv() => match item { Some(j) => j, None => break },
            };
            let generation = job.generation;
            if drain_direct_frame(&writer_conn, &writer_out, job)
                .await
                .is_err()
            {
                break;
            }
            writer_conn.finish_queued_write(generation);
            writer_conn.outstanding.fetch_sub(1, Ordering::Release);
        }
    });
    (conn, b, app)
}

/// Run the production reader and writer to observe peer replies and EOF.
fn make_live_pair_on_reactor(
    manager: &Arc<DirectManager>,
    role: DirectRole,
    peer_session: Session,
    peer_app: &str,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    let (dummy, b, app) = make_pair_on_reactor(manager, role, peer_session, peer_app);
    drop(b);
    dummy.fail_all("test_replaced", DirectConnection::disconnected_err());
    let io = manager.pools.io.handle().unwrap();
    let _enter = io.enter();
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let output = local_transport::Output::from(a);
    let (conn, rx) = DirectConnection::new(
        Arc::downgrade(manager),
        "test-app".into(),
        1,
        1,
        peer_session,
        peer_app.into(),
        role,
        Arc::new(output),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
        None,
    );
    conn.spawn_tasks(&app, rx, &io).unwrap();
    (conn, b, app)
}

mod batch_ff;
mod bounded_drain_and_retry;
mod claimed_reply;
mod e2e_and_post_eof;
mod fire_and_forget;
mod framing_and_admission;
mod grant_drain;
mod retry_state_and_epipe;
mod routing_and_events;
mod shared_channel_churn;

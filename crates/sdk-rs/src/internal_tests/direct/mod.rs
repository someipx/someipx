#![allow(unused_imports)]
static NEXT_LISTENER_ID: AtomicU64 = AtomicU64::new(1);
use super::super::{Application, CallbackTracker, Config, ControlState, RequestHandler};
use super::*;
use crate::engine::test_support::Peer;
use someipx_ipc::{
    ControlResourceRef, DirectPeerRef, GrantKey, MAX_FRAME, Reply, ServerMessage, ServiceKey,
};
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

async fn read_direct_frame_test(
    stream: &mut tokio::net::UnixStream,
    max: usize,
) -> io::Result<DirectMessage> {
    let buffers = ReceiveBuffers::new(max);
    let frame = read_direct_frame_budgeted(stream, &buffers, max).await?;
    Ok(frame.message)
}

fn default_test_grant(role: DirectRole, peer_session: Session, peer_app: &str) -> DirectGrant {
    let owner_session = Session {
        boot: 1,
        id: 1,
        generation: 1,
    };
    let (provider_session, caller_session) = match role {
        DirectRole::Provider => (owner_session, peer_session),
        DirectRole::Caller => (peer_session, owner_session),
    };
    DirectGrant {
        key: test_grant_key(1),
        role,
        service: ServiceKey {
            domain: "local".into(),
            service_id: 0x1234,
            instance_id: 1,
            major: 1,
        },
        minor: 0,
        methods: vec![1, 2, 4],
        fire_and_forget: vec![2, 4],
        subscription: None,
        provider_resource: ControlResourceRef {
            session: provider_session,
            handle: 10,
        },
        token_resource: ControlResourceRef {
            session: caller_session,
            handle: 20,
        },
        peer: DirectPeerRef {
            session: peer_session,
            application: peer_app.into(),
        },
    }
}

fn make_pair_with_grant_on_reactor(
    manager: &Arc<DirectManager>,
    grant: DirectGrant,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    let _enter = manager.pools.io.handle().unwrap().enter();
    let (a, b) = tokio::net::UnixStream::pair().unwrap();
    let (conn, rx) = DirectConnection::new(
        Arc::downgrade(manager),
        "test-app".into(),
        1,
        1,
        grant,
        Arc::new(a.into()),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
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
            if drain_direct_frame(&writer_conn, &writer_out, job)
                .await
                .is_err()
            {
                break;
            }
            writer_conn.finish_queued_write();
            writer_conn.outstanding.fetch_sub(1, Ordering::Release);
        }
    });
    (conn, b, app)
}

fn make_pair_on_reactor(
    manager: &Arc<DirectManager>,
    role: DirectRole,
    peer_session: Session,
    peer_app: &str,
) -> (Arc<DirectConnection>, tokio::net::UnixStream, Arc<Inner>) {
    make_pair_with_grant_on_reactor(manager, default_test_grant(role, peer_session, peer_app))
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
        default_test_grant(role, peer_session, peer_app),
        Arc::new(output),
        manager.rejections.clone(),
        Arc::new(AtomicBool::new(true)),
    );
    conn.spawn_tasks(&app, rx, &io).unwrap();
    (conn, b, app)
}

mod batch_ff;
mod claimed_reply;
mod e2e_and_post_eof;
mod fire_and_forget;
mod framing_and_admission;
mod retry_state_and_epipe;
mod routing_and_events;

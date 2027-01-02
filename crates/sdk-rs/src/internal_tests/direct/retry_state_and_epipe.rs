#[allow(unused_imports)]
use super::super::*;
#[allow(unused_imports)]
use super::*;

#[test]
fn provider_write_epipe_preserves_ff_authority_gate_until_hard_revoke() {
    use crate::engine::test_support::Peer;
    use crate::engine::{Reply, ServerMessage};
    use crate::{Application, Config};
    use someipx_ipc::{ControlResourceRef, DirectPeerRef, ServiceKey};

    let path = std::env::temp_dir().join(format!(
        "sx-ff-epipe-{}-{}.sock",
        std::process::id(),
        NEXT_LISTENER_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let srv = std::thread::spawn(move || {
        let mut peer = Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 801,
                generation: 1,
            },
        );
        loop {
            let req = match peer.read() {
                Ok(req) => req,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => break,
            };
            if peer
                .try_write(&ServerMessage::Result {
                    id: req.id,
                    result: Ok(Reply::Accepted),
                })
                .is_err()
            {
                break;
            }
        }
    });
    let cfg = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml")).unwrap();
    let prov = Application::connect_blocking(&path, "prov-epipe", cfg).unwrap();
    let _ = std::fs::remove_file(&path);

    let prov_sess = prov.inner.client().session();
    let svc_key = ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    };
    let (_caller_fd, prov_fd) = std::os::unix::net::UnixStream::pair().unwrap();
    prov.inner.direct.attach(
        &prov.inner,
        DirectGrant {
            key: test_grant_key(1),
            role: DirectRole::Provider,
            service: svc_key,
            minor: 0,
            methods: vec![4],
            fire_and_forget: vec![4],
            subscription: None,
            provider_resource: ControlResourceRef {
                session: prov_sess,
                handle: 10,
            },
            token_resource: ControlResourceRef {
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
                handle: 42,
            },
            peer: DirectPeerRef {
                application: "caller-epipe".into(),
                session: Session {
                    boot: 1,
                    id: 802,
                    generation: 1,
                },
            },
        },
        Some(Arc::new(prov_fd.into())),
    );
    let conn = prov
        .inner
        .direct
        .state
        .lock()
        .grants
        .get(&test_grant_key(1))
        .unwrap()
        .conn
        .clone();

    let auth_gate = conn
        .provider
        .as_deref()
        .unwrap()
        .lock()
        .authority_gate
        .clone();

    // Peer EOF and write EPIPE/ECONNRESET must NOT revoke the FF authority gate.
    conn.fail_all("read_error", err(ErrorCode::Disconnected, "peer eof"));
    assert!(
        auth_gate.load(Ordering::Acquire),
        "read_error must preserve active FF authority gate"
    );
    for peer_write_stage in [
        "one_way_write",
        "writer_error",
        "reply_write_error",
        "provider_error_reply",
    ] {
        conn.fail_all(peer_write_stage, err(ErrorCode::Transport, "Broken pipe"));
        assert!(
            auth_gate.load(Ordering::Acquire),
            "{peer_write_stage} must not revoke FF authority gate"
        );
    }

    // Explicit hard authority revocation MUST still flip the FF gate false.
    conn.fail_all("daemon_detach", err(ErrorCode::Cancelled, "policy denied"));
    assert!(
        !auth_gate.load(Ordering::Acquire),
        "hard daemon_detach must revoke FF authority gate"
    );

    drop(prov);
    let _ = srv.join();
}

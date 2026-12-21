#![cfg(unix)]
use crate::engine::*;
use std::{os::unix::net::UnixListener, time::Duration};
#[test]
fn disconnect_ends_pending_without_replay() {
    let path = std::env::temp_dir().join(format!("sx-sdk-test-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut peer = crate::engine::test_support::Peer::accept(
            &listener,
            Session {
                boot: 1,
                id: 2,
                generation: 3,
            },
        );
        let request: Request = peer.read().unwrap();
        assert_eq!(request.session.unwrap().generation, 3);
    });
    let client = Client::connect(&path, "test", "").unwrap();
    let result = client.execute(Command::Snapshot, Duration::from_secs(2));
    assert_eq!(result.unwrap_err().code, ErrorCode::Disconnected);
    server.join().unwrap();
    assert!(client.submit(Command::Snapshot).is_err());
    let _ = std::fs::remove_file(path);
}
#[test]
fn frames_correlate_out_of_order() {
    let path = std::env::temp_dir().join(format!("sx-sdk-order-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let (release, wait) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let mut peer = crate::engine::test_support::Peer::accept(
            &listener,
            Session {
                boot: 4,
                id: 5,
                generation: 6,
            },
        );
        let a: Request = peer.read().unwrap();
        let b: Request = peer.read().unwrap();
        for r in [b, a] {
            peer.write(&ServerMessage::Result {
                id: r.id,
                result: Ok(Reply::Handle { handle: r.id }),
            });
        }
        let _ = wait.recv();
    });
    let client = Client::connect(&path, "test", "").unwrap();
    let a = client.submit(Command::Snapshot).unwrap();
    let b = client.submit(Command::Snapshot).unwrap();
    let ai = a.id;
    let bi = b.id;
    assert!(matches!(a.wait(Duration::from_secs(2)).unwrap(),Reply::Handle{handle} if handle==ai));
    assert!(matches!(b.wait(Duration::from_secs(2)).unwrap(),Reply::Handle{handle} if handle==bi));
    release.send(()).unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(path);
}

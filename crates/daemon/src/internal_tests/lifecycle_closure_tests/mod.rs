//! Daemon lifecycle closure tests covering:
//! - PR-010: Daemon-restart exclusive Method ownership race & late pre-restart reply isolation
//! - PR-011: Simultaneous local `socketpair` direct + centralized + remote UDP/TCP E2E event fan-out & revocation
//! - PR-012: `DaemonBuilder` + `Authorizer` policy tightening fail-closed reconciliation & dual-side recovery orders

use crate::DaemonBuilder;
use someipx_ipc::{Command, Error as IpcError, ErrorCode as IpcErrorCode};
use someipx_runtime::{AuthorizationContext, Authorizer, DirectGrantContext};
use someipx_sdk::{
    Application, Config, ControlState, ErrorCode, EventNotification, EventPathStatus, EventRoute,
    FieldAccessors, Instance, MethodResponse, MethodResult, MethodRoute, MinorMatch,
    ProfileCheckStatus, RequestOutcome, ReturnCode, ServiceAvailability, ServiceId, ServiceMatch,
    ServiceToken, Setter, SmState, UnavailableReason,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Barrier, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(5);

fn loopback_iface() -> &'static str {
    if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    }
}

fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn unique_test_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "sx-{prefix}-{}-{n}-{}",
        std::process::id(),
        nanos & 0xffff_ffff
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn exact_match(svc: ServiceId) -> ServiceMatch {
    ServiceMatch {
        service_id: svc.service_id,
        instance: Instance::Exact(svc.instance_id),
        major: svc.major,
        minor: MinorMatch::Exact(svc.minor),
        domain: None,
    }
}

fn call_rr(app: &Application, tok: &ServiceToken, method: u16, payload: &[u8]) -> MethodResult {
    let (tx, rx) = mpsc::channel();
    app.call_with(
        tok,
        method,
        payload.into(),
        Duration::from_secs(3),
        u64::from(method),
        Some(move |res: MethodResult| {
            let _ = tx.send(res);
        }),
    )
    .unwrap();
    rx.recv_timeout(WAIT).unwrap()
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool, msg: &str) {
    let deadline = Instant::now() + timeout;
    while !pred() {
        assert!(Instant::now() < deadline, "timed out: {msg}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

mod hybrid_fanout;
mod policy_and_recovery;
mod restart_and_ownership;

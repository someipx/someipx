#![cfg(unix)]
#![allow(unused_imports)]
use crate::engine::application::*;
use crate::engine::*;
use someipx_ipc::protocol::{message_type, return_code};
use std::{
    process::{Child, Command as Process},
    sync::Arc,
    time::{Duration, Instant},
};
const WAIT: Duration = Duration::from_secs(3);
static NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn unique_path(prefix: &str, extension: &str) -> std::path::PathBuf {
    loop {
        let nonce = NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::path::PathBuf::from(format!(
            "/tmp/{prefix}-{}-{stamp}-{nonce}.{extension}",
            std::process::id()
        ));
        if !path.exists() {
            return path;
        }
    }
}
struct Daemon {
    child: Child,
    path: std::path::PathBuf,
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.path);
    }
}
fn daemon() -> Daemon {
    daemon_mode(true)
}
fn daemon_mode(dev: bool) -> Daemon {
    let exe = std::env::var_os("SOMEIPXD")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/someipxd")
        });
    assert!(exe.exists(), "build first: cargo build -p someipx-daemon");
    let path = unique_path("sx-e2e", "sock");
    let mut process = Process::new(exe);
    process.args(["--socket", path.to_str().unwrap()]);
    if dev {
        process.arg("--allow-unconfigured");
    }
    let child = process.spawn().unwrap();
    let mut d = Daemon { child, path };
    let start = Instant::now();
    while !d.path.exists() {
        assert!(
            d.child.try_wait().unwrap().is_none(),
            "daemon exited before socket ready"
        );
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        d.child.try_wait().unwrap().is_none(),
        "daemon exited after socket creation"
    );
    d
}
fn service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}
fn token(c: &Client) -> u64 {
    loop {
        if let Event::Invocation { token, .. } = c.next_event(WAIT).unwrap() {
            return token;
        }
    }
}
fn notification(c: &Client, event: u16) -> Payload {
    loop {
        if let Event::Notification {
            event: id, payload, ..
        } = c.next_event(WAIT).unwrap()
            && id == event
        {
            return payload;
        }
    }
}
fn handle(r: Reply) -> u64 {
    if let Reply::Handle { handle } = r {
        handle
    } else {
        panic!("expected handle")
    }
}

fn subset_config(text: &str, methods: &[u16], events: &[u16]) -> String {
    let mut doc = someipx_config::ConfigDocument::parse("test subset", text).unwrap();
    for service in &mut doc.services {
        service.methods.retain(|m| methods.contains(&m.id));
        service.events.retain(|e| events.contains(&e.id));
        service.groups = None;
        service.fields.clear();
    }
    toml::to_string(&doc).unwrap()
}
static APPLICATION_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn daemon_spawn(path: &std::path::Path) -> Daemon {
    let exe = std::env::var_os("SOMEIPXD")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/someipxd")
        });
    assert!(exe.exists(), "build first: cargo build -p someipx-daemon");
    let mut process = Process::new(exe);
    process.args(["--socket", path.to_str().unwrap()]);
    let child = process.spawn().unwrap();
    let mut d = Daemon {
        child,
        path: path.to_path_buf(),
    };
    let start = Instant::now();
    while !d.path.exists() {
        assert!(
            d.child.try_wait().unwrap().is_none(),
            "daemon exited before socket ready"
        );
        assert!(start.elapsed() < WAIT);
        std::thread::sleep(Duration::from_millis(10));
    }
    d
}

mod application_callbacks;
mod deadlines_and_discovery;
mod direct_and_reconnect;
mod e2e_and_generations;
mod ipc_and_transport;

#[path = "../review_boundaries/mod.rs"]
mod review_boundaries;

#[path = "../payload_budgets/mod.rs"]
mod payload_budgets;

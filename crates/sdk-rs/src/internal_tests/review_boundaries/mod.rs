#![allow(unused_imports)]
use super::*;
use std::sync::{Condvar, Mutex, mpsc};

fn fixture(methods: &[u16]) -> (Daemon, Application, Application, ServiceId) {
    fixture_selection(methods, &[32769])
}
fn fixture_selection(
    methods: &[u16],
    events: &[u16],
) -> (Daemon, Application, Application, ServiceId) {
    fixture_workers(methods, events, None)
}
fn fixture_workers(
    methods: &[u16],
    events: &[u16],
    business_workers: Option<usize>,
) -> (Daemon, Application, Application, ServiceId) {
    let daemon = daemon_mode(false);
    let reserve = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = subset_config(
        include_str!("../../../../../examples/sdk-example.toml"),
        methods,
        events,
    )
    .replace("30401", &reserve.local_addr().unwrap().port().to_string())
    .replace(
        "lo0",
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        },
    );
    drop(reserve);
    let build_cfg = || {
        let cfg = Config::from_toml(config.clone()).unwrap();
        match business_workers {
            Some(workers) => cfg.with_worker_counts(1, 2, workers, 2).unwrap(),
            None => cfg,
        }
    };
    let provider =
        Application::connect_blocking(&daemon.path, "boundary-provider", build_cfg()).unwrap();
    let consumer =
        Application::connect_blocking(&daemon.path, "boundary-consumer", build_cfg()).unwrap();
    (
        daemon,
        provider,
        consumer,
        ServiceId {
            service_id: 4660,
            instance_id: 1,
            major: 1,
            minor: 0,
        },
    )
}
struct Gate(Arc<(Mutex<bool>, Condvar)>);
impl Gate {
    fn new() -> Self {
        Self(Arc::new((Mutex::new(false), Condvar::new())))
    }
    fn release(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}
impl Drop for Gate {
    fn drop(&mut self) {
        self.release();
    }
}
// Callbacks capture the Arc directly; only the owning test's Gate releases it.
fn block(gate: &Arc<(Mutex<bool>, Condvar)>) {
    let mut open = gate.0.lock().unwrap();
    while !*open {
        open = gate.1.wait(open).unwrap();
    }
}

mod lifecycle_and_fields;
mod responses_and_discovery;

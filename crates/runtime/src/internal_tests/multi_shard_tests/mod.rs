use super::*;
use crate::global::QUOTA_CHUNK_BYTES;
use std::collections::HashSet;
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct SyncReceiver(std::sync::Mutex<RuntimeReceiver>);
impl SyncReceiver {
    fn recv(&self) -> Option<ServerMessage> {
        self.0.lock().unwrap().blocking_recv()
    }
    fn try_recv(&self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.0.lock().unwrap().try_recv()
    }
}

fn channel(n: usize) -> (RuntimeSender, SyncReceiver) {
    let (tx, rx) = runtime_channel(n);
    (tx, SyncReceiver(std::sync::Mutex::new(rx)))
}

fn distinct_shard_domains(shards: usize) -> Vec<String> {
    let mut chosen = vec![None; shards];
    for i in 0..10_000 {
        let candidate = format!("shard-dom-{i}");
        let idx = someipx_config::domain_worker(&candidate, shards);
        if chosen[idx].is_none() {
            chosen[idx] = Some(candidate);
            if chosen.iter().all(Option::is_some) {
                return chosen.into_iter().map(Option::unwrap).collect();
            }
        }
    }
    panic!("could not find distinct domain names for {shards} shards");
}

fn svc(domain: &str, service_id: u16) -> ServiceKey {
    ServiceKey {
        domain: domain.to_owned(),
        service_id,
        instance_id: 1,
        major: 1,
    }
}

fn send_cmd(r: &Runtime, s: &SessionHandle, id: u64, command: Command) {
    let plans = r.handle(
        s,
        Request {
            id,
            session: Some(**s),
            command,
        },
    );
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
}

fn cmd_ok(r: &Runtime, s: &SessionHandle, rx: &SyncReceiver, id: u64, command: Command) -> Reply {
    send_cmd(r, s, id, command);
    loop {
        match rx.recv().expect("expected ServerMessage::Result") {
            ServerMessage::Result { id: actual, result } if actual == id => {
                return result.expect("command must succeed");
            }
            _ => {}
        }
    }
}

fn publisher(runtime: &Runtime, domain: &str, id: u16) -> (SessionHandle, SyncReceiver, u64) {
    let (tx, rx) = channel(4096);
    let app = runtime.attach(domain.to_owned(), tx).unwrap();
    let service = svc(domain, id);
    let Reply::Handle { handle } = cmd_ok(
        runtime,
        &app,
        &rx,
        1,
        Command::RegisterEvent {
            service: service.clone(),
            event: 0x8001,
        },
    ) else {
        panic!("event handle expected")
    };
    cmd_ok(runtime, &app, &rx, 2, Command::Provide { service });
    while rx.try_recv().is_ok() {}
    (app, rx, handle)
}

fn publish_bytes(runtime: &Runtime, app: &SessionHandle, id: u64, handle: u64, len: usize) {
    send_cmd(
        runtime,
        app,
        id,
        Command::Publish {
            handle,
            payload: Payload::from(vec![1; len]),
            wire_prefix: None,
        },
    );
}

fn gaps(rx: &SyncReceiver) -> u64 {
    std::iter::from_fn(|| rx.try_recv().ok())
        .map(|msg| match msg {
            ServerMessage::Event(Event::Gap { dropped }) => dropped,
            ServerMessage::Result {
                result: Err(err), ..
            } => panic!("{err:?}"),
            _ => 0,
        })
        .sum()
}

mod concurrency;
mod publication_isolation;
mod quotas_and_workload;

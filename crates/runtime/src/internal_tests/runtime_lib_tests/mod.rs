use super::*;
use crate::registry::{from_proto_service, to_proto_service};
use someipx_protocol::id::HandleId;
use someipx_protocol::service::{RegistrationKind, SubscriptionStatus};
use std::collections::{BTreeSet, HashMap};
struct Receiver(std::sync::Mutex<RuntimeReceiver>);
impl Receiver {
    fn recv(&self) -> Option<ServerMessage> {
        self.0.lock().unwrap().blocking_recv()
    }
    fn try_recv(&self) -> Result<ServerMessage, tokio::sync::mpsc::error::TryRecvError> {
        self.0.lock().unwrap().try_recv()
    }
}
fn sync_channel(n: usize) -> (RuntimeSender, Receiver) {
    let (tx, rx) = runtime_channel(n);
    (tx, Receiver(std::sync::Mutex::new(rx)))
}
fn service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}
fn app(r: &Runtime, n: &str) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    (r.attach(n.into(), tx).unwrap(), rx)
}
fn app_configured(
    r: &Runtime,
    n: &str,
    doc: &someipx_config::ConfigDocument,
) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    (r.attach_configured(n.into(), tx, doc).unwrap(), rx)
}

fn proxy(r: &Runtime, name: &str) -> (SessionHandle, Receiver) {
    let (tx, rx) = sync_channel(32);
    let interest = r.attach(format!("{name}-interest"), tx.clone()).unwrap();
    r.alloc_kind(
        interest.id,
        RegistrationKind::Use(to_proto_service(&service())),
        None,
    )
    .unwrap();
    let period = r
        .used_services()
        .into_iter()
        .find(|(key, _)| key == &service())
        .unwrap()
        .1;
    let session = r
        .global
        .attach_session(
            name.into(),
            tx,
            AppRole::RemoteProxy,
            None,
            Some((service(), period)),
        )
        .unwrap();
    (session, rx)
}
fn invoke(r: &Runtime, s: &SessionHandle, id: u64, c: Command) {
    let plans = r.handle(
        s,
        Request {
            id,
            session: Some(**s),
            command: c,
        },
    );
    for plan in plans {
        let pair = plan.socket_pair();
        r.finish_direct_attachment(plan, pair);
    }
}
fn public_reply(
    runtime: &Runtime,
    session: &SessionHandle,
    operation: u64,
    command: Command,
    replies: &Receiver,
) -> Reply {
    invoke(runtime, session, operation, command);
    while let Ok(message) = replies.try_recv() {
        if let ServerMessage::Result { id, result } = message
            && id == operation
        {
            return result.expect("public command must succeed");
        }
    }
    panic!("public command must complete immediately");
}
fn token_doc() -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "tokens",
        r#"schema_version=1
[[domains]]
name="local"
interface="lo0"
address="127.0.0.1"
[[services]]
udp_port=30001
domain="local"
service_id=4660
instance_id=1
major=1
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="udp"
fire_and_forget=true
[[services.events]]
id=32769
transport="udp"
groups=[]
"#,
    )
    .unwrap()
}
fn handle(reply: Option<Reply>) -> u64 {
    match reply.unwrap() {
        Reply::Handle { handle } => handle,
        _ => panic!("expected handle"),
    }
}
fn acquire(r: &Runtime, app: &SessionHandle) -> u64 {
    handle(
        r.execute(
            app.id,
            1,
            Command::AcquireService {
                service: service(),
                minor: 0,
            },
        )
        .unwrap(),
    )
}

fn service_events(rx: &Receiver) -> Vec<(bool, bool)> {
    let mut states = Vec::new();
    while let Ok(message) = rx.try_recv() {
        if let ServerMessage::Event(Event::Service {
            discovered,
            transport_ready,
            ..
        }) = message
        {
            states.push((discovered, transport_ready));
        }
    }
    states
}

mod calls_and_cooperative_offers;
mod discovery_and_queues;
mod discovery_and_quotas;
mod effective_config_budgets;
mod field_and_subscription_budgets;
mod lifecycle_and_e2e;
mod offers_and_subscriptions;
mod policy_and_deadlines;
mod publications_and_fields;
mod session_and_global_quotas;
mod sessions_and_domains;
mod tokens_and_interest;

use super::*;
use someipx_ipc::{Command, Error, Event, Reply, ServerMessage, TerminationReason};
use std::time::Instant;

fn sample_service() -> ServiceKey {
    ServiceKey {
        domain: "local".into(),
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
    }
}

fn test_peer() -> someipx_ipc::local_auth::PeerIdentity {
    let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
    someipx_ipc::local_auth::unix_peer_identity(&a).unwrap()
}

fn rr_config(domain: &str) -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "rr.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{domain}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = '{domain}'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[services.methods]]\nid = 1\ntransport = 'tcp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n"
        ),
    )
    .unwrap()
}

fn consumer_config(domain: &str) -> someipx_config::ConfigDocument {
    someipx_config::ConfigDocument::parse(
        "consumer.toml",
        &format!(
            "schema_version = 1\n[[domains]]\nname = '{domain}'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[remote_services]]\ndomain = '{domain}'\nservice_id = 0x1234\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups=[1]\n[[remote_services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\n[[remote_services.methods]]\nid = 1\ntransport = 'tcp'\n[[remote_services.methods]]\nid = 2\ntransport = 'tcp'\nfire_and_forget = true\n"
        ),
    )
    .unwrap()
}

fn setup_direct_runtime() -> (
    Runtime,
    crate::SessionHandle,
    crate::RuntimeReceiver,
    crate::SessionHandle,
    crate::RuntimeReceiver,
    u64,
    u64,
) {
    let r = Runtime::new(77);
    let (ptx, prx) = crate::runtime_channel(32);
    let (ctx, crx) = crate::runtime_channel(32);
    let provider = r
        .attach_configured("provider".into(), ptx, &rr_config("local"))
        .unwrap();
    let caller = r
        .attach_configured("caller".into(), ctx, &consumer_config("local"))
        .unwrap();
    r.set_peer_identity(&provider, test_peer());
    r.set_peer_identity(&caller, test_peer());
    let service = sample_service();
    let Reply::Handle { handle: _ } = r
        .execute(
            provider.id,
            1,
            Command::RegisterMethod {
                service: service.clone(),
                method: 1,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("handle");
    };
    let Reply::Handle { handle: _ } = r
        .execute(
            provider.id,
            2,
            Command::RegisterMethod {
                service: service.clone(),
                method: 2,
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("handle");
    };
    let Reply::Handle {
        handle: provider_handle,
    } = r
        .execute(
            provider.id,
            3,
            Command::Provide {
                service: service.clone(),
            },
        )
        .unwrap()
        .unwrap()
    else {
        panic!("provide handle");
    };
    let Reply::Handle {
        handle: token_handle,
    } = r
        .execute(caller.id, 1, Command::AcquireService { service, minor: 0 })
        .unwrap()
        .unwrap()
    else {
        panic!("token handle");
    };
    (r, provider, prx, caller, crx, provider_handle, token_handle)
}

fn drain_events(rx: &mut crate::RuntimeReceiver) -> Vec<Event> {
    let mut out = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        if let someipx_ipc::ServerMessage::Event(ev) = msg {
            out.push(ev);
        }
    }
    out
}

mod lifecycle;
mod policy_and_clock;
mod trace_and_drain;

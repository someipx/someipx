use super::*;

fn template(udp: bool, tcp: bool) -> someipx_config::ServiceContract {
    let methods: Vec<_> = [(udp, 1, "udp"), (tcp, 2, "tcp")]
        .into_iter()
        .filter(|(required, _, _)| *required)
        .map(|(_, id, transport)| serde_json::json!({"id": id, "transport":transport}))
        .collect();
    serde_json::from_value(serde_json::json!({
        "methods": methods, "domain": "test", "service_id": 4660, "instance_id": 1, "major": 1,
        "udp_port": udp.then_some(30500),
        "tcp_port": tcp.then_some(30501)
    }))
    .unwrap()
}

mod route_and_static;
mod worker_and_recovery;

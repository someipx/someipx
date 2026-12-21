//! TLS/DTLS endpoints share the bounded local-reactor gateway.
use crate::network::{Configs, State, gateway};
use someipx_ipc::ServiceKey;
use someipx_wire::Message;
use std::io;
pub fn send_notification(
    s: &ServiceKey,
    m: &Message,
    fixed_session: bool,
    t: &[gateway::NotificationTarget],
    validity: &someipx_runtime::PublicationValidity,
) -> io::Result<()> {
    gateway::notify(fixed_session, s, m, t, None, validity)
}

pub fn start(
    s: State,
    c: Configs,
    config_changes: tokio::sync::watch::Receiver<u64>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    gateway::start(s, c, config_changes, shutdown, true)
}

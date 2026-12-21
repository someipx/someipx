//! Plain endpoints on the daemon's single-thread local reactor.
#[path = "async_gateway.rs"]
pub(crate) mod gateway;
pub use gateway::{Configs, State};
use someipx_config::Transport;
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
    gateway::notify(fixed_session, s, m, t, Some(Transport::Udp), validity)
}
pub fn send_tcp_notification(
    s: &ServiceKey,
    m: &Message,
    fixed_session: bool,
    t: &[gateway::NotificationTarget],
    validity: &someipx_runtime::PublicationValidity,
) -> io::Result<()> {
    gateway::notify(fixed_session, s, m, t, Some(Transport::Tcp), validity)
}

pub fn udp_notification_ready(s: &ServiceKey) -> bool {
    gateway::udp_ready(s)
}
pub fn start(
    s: State,
    c: Configs,
    config_changes: tokio::sync::watch::Receiver<u64>,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    gateway::start(s, c, config_changes, shutdown, false)
}

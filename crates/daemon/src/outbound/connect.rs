//! Outbound transport connection establishment (UDP, TCP, TLS, DTLS).

#[cfg(unix)]
use super::dtls::dtls;
use super::stream::{plain_tcp, stream_halves};
use super::udp::datagram;
use super::{
    ClientId, Connection, Definition, Shared, SharedMembers, allocate_client_id, failure, remaining,
};
use someipx_config::Transport;
use std::{io, rc::Rc, time::Duration};
#[cfg(unix)]
use std::{rc::Weak, sync::Weak as SyncWeak};
use tokio::time::Instant;

async fn connect_udp(
    d: &Definition,
    #[cfg_attr(not(unix), allow(unused_variables))] deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    members: SharedMembers,
    #[cfg_attr(not(unix), allow(unused_variables))] has_notifications: bool,
) -> io::Result<Connection> {
    let raw = if d.local.port() != 0 {
        d.ctx.endpoints().static_receiver(d.local)?
    } else {
        someipx_platform::bind_domain_udp(
            d.local,
            &d.network_interface,
            someipx_config::SocketTuning::new(d.socket_buffers.udp(), d.socket_qos)
                .with_multicast_ttl(d.multicast_ttl),
        )?
    };
    crate::udp_diagnostics::observe(&diagnostic, &raw, d.socket_buffers);
    raw.set_nonblocking(true)?;
    raw.connect(d.target)?;
    #[cfg(unix)]
    let offload = {
        let workers = d.ctx.daemon().worker_count();
        let active_udp = d
            .ctx
            .outbound()
            .associations
            .borrow()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|a| a.definition.transport == Transport::Udp)
            .count();
        // Scope UDP receive offloading strictly to associations that carry UDP
        // notifications/events so pure RR-only associations stay on the domain
        // reactor for minimum round-trip latency.
        let carries_udp_events = has_notifications
            || d.interface
                .events
                .iter()
                .any(|event| event.transport == Transport::Udp)
            || members
                .read()
                .iter()
                .filter_map(SyncWeak::upgrade)
                .any(|s| {
                    s.events
                        .iter()
                        .any(|event| event.transport == Transport::Udp)
                });
        if workers > 1 && active_udp > 1 && carries_udp_events {
            let slot = d.ctx.next_udp_receiver_slot();
            // Keep the first outbound UDP association local for single-service
            // RR latency and spread additional event-carrying UDP/TP receivers
            // across peer workers so high-fanout reception does not contend
            // with domain IPC writers.
            let target_worker = (d.ctx.worker_index() + 1 + (slot % (workers - 1))) % workers;
            Some((d.ctx.daemon().as_ref(), target_worker, deadline))
        } else {
            None
        }
    };
    datagram(
        d.ctx.clone(),
        raw,
        d.budget,
        members,
        d.tp_timeout_ms,
        d.receive_return_code,
        diagnostic,
        #[cfg(unix)]
        offload,
    )
    .await
}

async fn connect_tcp(
    d: &Definition,
    deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    client_id: Rc<ClientId>,
) -> io::Result<Connection> {
    let tuning = someipx_config::SocketTuning::new(d.socket_buffers.tcp(), d.socket_qos)
        .with_tcp_keepalive(d.tcp_keepalive);
    let socket = someipx_platform::bind_async_tcp_client(d.local, &d.network_interface, tuning)?;
    let socket = tokio::time::timeout_at(deadline, socket.connect(d.target))
        .await
        .map_err(|_| failure(io::ErrorKind::TimedOut, "TCP connect deadline"))??;
    someipx_platform::configure_async_tcp_stream(&socket, tuning)?;
    let local = socket.local_addr()?;
    Ok(plain_tcp(
        socket,
        client_id,
        diagnostic,
        Some(local),
        d.receive_return_code,
    )
    .await)
}

async fn connect_tls(
    d: &Definition,
    deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    client_id: Rc<ClientId>,
) -> io::Result<Connection> {
    let context = d
        .security
        .as_ref()
        .ok_or_else(|| failure(io::ErrorKind::PermissionDenied, "TLS profile"))?;
    let profile = &context.definition;
    let name = profile
        .server_name
        .clone()
        .unwrap_or_else(|| d.target.ip().to_string());
    let socket = someipx_platform::async_security::tls_connect_bound_with_context(
        d.local,
        &d.network_interface,
        someipx_config::SocketTuning::new(d.socket_buffers.tcp(), d.socket_qos)
            .with_tcp_keepalive(d.tcp_keepalive),
        d.target,
        &name,
        &context.tls_client,
        remaining(deadline)?.min(Duration::from_millis(profile.handshake_timeout_ms)),
    )
    .await?;
    let local = socket.get_ref().local_addr()?;
    let (read, write) = someipx_platform::async_security::split_tls(socket, client_id);
    Ok(stream_halves(read, write, diagnostic, Some(local), d.receive_return_code).await)
}

#[cfg(unix)]
async fn connect_dtls(
    d: &Definition,
    deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    members: SharedMembers,
) -> io::Result<Connection> {
    let context = d
        .security
        .as_ref()
        .ok_or_else(|| failure(io::ErrorKind::PermissionDenied, "DTLS profile"))?;
    let profile = &context.definition;
    let name = profile
        .server_name
        .clone()
        .unwrap_or_else(|| d.target.ip().to_string());
    let raw = someipx_platform::bind_domain_udp(
        d.local,
        &d.network_interface,
        someipx_config::SocketTuning::new(d.socket_buffers.udp(), d.socket_qos)
            .with_multicast_ttl(d.multicast_ttl),
    )?;
    crate::udp_diagnostics::observe(&diagnostic, &raw, d.socket_buffers);
    let session = someipx_platform::async_dtls::Session::connect_with_context(
        raw,
        d.target,
        &name,
        &context.dtls_client,
        remaining(deadline)?.min(Duration::from_millis(profile.handshake_timeout_ms)),
        d.budget as u32,
    )
    .await?;
    Ok(dtls(
        session,
        members,
        d.tp_timeout_ms,
        d.receive_return_code,
        diagnostic,
    )
    .await)
}

async fn connect_work(
    d: &Definition,
    deadline: Instant,
    diagnostic: someipx_runtime::connections::Connection,
    members: SharedMembers,
    has_notifications: bool,
    client_id: Rc<ClientId>,
) -> io::Result<Connection> {
    match d.transport {
        Transport::Udp => connect_udp(d, deadline, diagnostic, members, has_notifications).await,
        Transport::Tcp => connect_tcp(d, deadline, diagnostic, client_id).await,
        Transport::Tls => connect_tls(d, deadline, diagnostic, client_id).await,
        Transport::Dtls => {
            #[cfg(unix)]
            {
                connect_dtls(d, deadline, diagnostic, members).await
            }
            #[cfg(not(unix))]
            {
                Err(failure(
                    io::ErrorKind::Unsupported,
                    "DTLS backend unavailable",
                ))
            }
        }
    }
}

pub(super) async fn connect(
    d: &Definition,
    deadline: Instant,
    shared: &Shared,
) -> io::Result<Connection> {
    if !d.binding_current() {
        return Err(failure(
            io::ErrorKind::NotConnected,
            "association binding changed",
        ));
    }

    let client_id = match shared.reserved_client.take() {
        Some(reserved) => reserved,
        None => allocate_client_id(&d.ctx, d.client_id_prefix, &d.transport, d.tp_timeout_ms)?,
    };
    let lease = client_id.clone();
    shared.client_id.set(client_id.value);
    if let Some(previous) = shared.diagnostic.borrow().as_ref() {
        previous.services(shared.service_keys());
    }
    let diagnostic = d.ctx.connection(someipx_runtime::connections::Identity {
        domain: d.interface.domain.clone(),
        services: shared.service_keys(),
        role: "outbound",
        transport: crate::execution::transport(&d.transport),
        local: Some(d.local),
        peer: Some(d.target),
        recoverable: true,
    });
    if matches!(d.transport, Transport::Tls | Transport::Dtls) {
        diagnostic.handshaking();
    }
    *shared.diagnostic.borrow_mut() = Some(diagnostic.clone());
    let has_notifications = !shared.notifications.borrow().is_empty();
    let result = connect_work(
        d,
        deadline,
        diagnostic.clone(),
        shared.members.clone(),
        has_notifications,
        client_id,
    )
    .await
    .and_then(|mut connection| {
        if !d.binding_current() {
            return Err(failure(
                io::ErrorKind::NotConnected,
                "association binding changed during connection setup",
            ));
        }
        connection.client = Some(lease);
        #[cfg(test)]
        {
            *shared.last_udp.borrow_mut() = connection.udp.clone();
        }
        diagnostic.ready(connection.readiness.local.get(), Some(d.target));
        Ok(connection)
    });
    if let Err(error) = &result {
        diagnostic.failed(error.kind());
        if matches!(d.transport, Transport::Tls | Transport::Dtls) {
            d.ctx.runtime().record_flight_event(
                "security",
                "outbound_handshake_failed",
                Some(&d.interface.domain),
                None,
                None,
                format!(
                    "transport={} peer={} kind={:?}",
                    crate::execution::transport(&d.transport),
                    d.target,
                    error.kind()
                ),
            );
        }
        static CONNECT_ERR_RATE: someipx_observability::KeyedRateLimiter<4> =
            someipx_observability::KeyedRateLimiter::protocol();
        let slot = match d.transport {
            Transport::Udp => 0,
            Transport::Tcp => 1,
            Transport::Tls => 2,
            Transport::Dtls => 3,
        };
        if let Some(suppressed) = CONNECT_ERR_RATE.check(slot) {
            log::warn!(
                target: "network.connection",
                "event=connect_failed role=outbound domain={} transport={} peer={} kind={:?} detail={error}{}",
                d.interface.domain,
                crate::execution::transport(&d.transport),
                d.target,
                error.kind(),
                someipx_observability::Suppressed(suppressed)
            );
        }
    }
    result
}

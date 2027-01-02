//! SOME/IP error classification, wire encoding, and idle direct-response fast paths.

use super::invalid;
use super::writer::{WriteBody, WriteScope, Writer};
use super::writer_datagram::{DatagramWrite, continue_after_datagram_error};
use someipx_config::{EffectiveProvidedService, Transport};
use someipx_runtime::limits::*;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{Message, TpConfig, segment_parts};
use std::{io, net::SocketAddr, rc::Rc, time::Duration};

pub(super) fn header(m: &Message) -> Message {
    Message {
        service_id: m.service_id,
        method_id: m.method_id,
        client_id: m.client_id,
        session_id: m.session_id,
        interface_version: m.interface_version,
        message_type: m.message_type,
        return_code: m.return_code,
        payload: Default::default(),
    }
}

pub(super) fn error(m: &Message, code: u8) -> Option<Message> {
    if m.message_type != message_type::REQUEST {
        return None;
    }
    Some(Message {
        message_type: message_type::ERROR,
        return_code: code,
        ..header(m)
    })
}

// PRS_SOMEIP_00181, PRS_SOMEIP_00191: preserve the reason of a
// rejected request. Internal timeout/reachability errors never go on the wire.
pub(super) fn runtime_error_code(code: someipx_ipc::ErrorCode) -> u8 {
    use someipx_ipc::ErrorCode;
    match code {
        ErrorCode::InvalidMessage => return_code::MALFORMED_MESSAGE,
        ErrorCode::ResourceExhausted | ErrorCode::Unavailable => return_code::NOT_READY,
        _ => return_code::NOT_OK,
    }
}

// PRS_SOMEIP_00537: configured Event/FF remains silent even with a forged type.
pub(super) fn configured_silent(service: Option<&EffectiveProvidedService>, method: u16) -> bool {
    service.is_some_and(|s| {
        s.events.iter().any(|e| e.id == method)
            || s.methods
                .iter()
                .any(|m| m.id == method && m.fire_and_forget)
    })
}

pub(super) static INGRESS_RATE: someipx_observability::KeyedRateLimiter<13> =
    someipx_observability::KeyedRateLimiter::data_path();
pub(super) const INGRESS_RATE_LOOKUP: usize = 10;
pub(super) const INGRESS_RATE_PEER_CAP: usize = 11;
pub(super) const INGRESS_RATE_ROUTE_CAP: usize = 12;

fn decode_error_slot(error: &someipx_wire::Error) -> usize {
    match error {
        someipx_wire::Error::Truncated => 0,
        someipx_wire::Error::Length => 1,
        someipx_wire::Error::TooLarge => 2,
        someipx_wire::Error::Version => 3,
        someipx_wire::Error::MessageType => 4,
        someipx_wire::Error::ReturnCode => 5,
        someipx_wire::Error::Configuration => 6,
        someipx_wire::Error::ResourceExhausted => 7,
        someipx_wire::Error::InvalidSegment => 8,
        someipx_wire::Error::InvalidOption => 9,
    }
}

pub(super) fn log_decode_error(
    transport: &Transport,
    peer: SocketAddr,
    header: &[u8],
    error: &someipx_wire::Error,
) {
    let Some(suppressed) = INGRESS_RATE.check(decode_error_slot(error)) else {
        return;
    };
    let transport = crate::execution::transport(transport);
    if header.len() < 16 {
        log::warn!(
            target: "network.ingress",
            "stage=decode transport={transport} peer={peer} reason={error:?} complete_header=false{}",
            someipx_observability::Suppressed(suppressed)
        );
        return;
    }
    let word = |at| u16::from_be_bytes([header[at], header[at + 1]]);
    log::warn!(
        target: "network.ingress",
        "stage=decode transport={transport} peer={peer} reason={error:?} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x}{}",
        word(0),
        word(2),
        word(8),
        word(10),
        someipx_observability::Suppressed(suppressed)
    );
}

pub(super) fn reply_allowed_for_raw(services: &[EffectiveProvidedService], raw: &[u8]) -> bool {
    if raw.len() < 16 {
        return false;
    }
    let u = |at| u16::from_be_bytes([raw[at], raw[at + 1]]);
    let m = Message {
        service_id: u(0),
        method_id: u(2),
        client_id: u(8),
        session_id: u(10),
        interface_version: raw[13],
        message_type: raw[14],
        return_code: raw[15],
        payload: Default::default(),
    };
    let service = selected(services, &m);
    // PRS_SOMEIP_00195 Figure 4.12: protocol/length failures precede
    // service/method lookup. Unknown identities do not imply configured FF.
    !configured_silent(service, m.method_id)
}

pub(super) fn selected<'a>(
    services: &'a [EffectiveProvidedService],
    m: &Message,
) -> Option<&'a EffectiveProvidedService> {
    services
        .iter()
        .find(|s| s.service_id == m.service_id && s.major == m.interface_version)
        .or_else(|| services.iter().find(|s| s.service_id == m.service_id))
}

pub(super) fn datagram_wire_bytes(parts: usize, payload_len: usize) -> io::Result<usize> {
    let headers = parts.checked_mul(if parts == 1 { 16 } else { 20 });
    headers
        .and_then(|n| n.checked_add(payload_len))
        .ok_or_else(|| invalid("datagram byte count overflow"))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_send(
    writer: &Writer,
    message: &Message,
    peer: SocketAddr,
    cfg: &TpConfig,
    datagram: bool,
    fixed_session: bool,
    tp_separation: Duration,
    scope: WriteScope,
) -> io::Result<()> {
    if !datagram {
        return writer.send_message(message, peer, scope, fixed_session);
    }
    let parts = segment_parts(message, cfg).map_err(|e| invalid(&e.to_string()))?;
    // Reserve exact wire bytes and a queue slot before building segment metadata.
    // Datagram buffers are encoded on the writer task into reusable scratch space.
    let bytes = datagram_wire_bytes(parts.len(), message.payload.len())?;
    writer.enqueue(
        bytes,
        || WriteBody::Segments(parts.collect()),
        message.message_type == message_type::NOTIFICATION && !fixed_session,
        None,
        peer,
        tp_separation,
        scope,
    )
}

/// Attempt one atomic response on the endpoint's own worker. Never pass a
/// queued item (including a flush), an in-flight write or a binding change.
/// Ok(false) leaves the entire datagram to normal bounded admission.
pub(super) fn try_idle_udp_response(
    socket: &impl DatagramWrite,
    writer: &Writer,
    message: &Message,
    target: SocketAddr,
    config: &TpConfig,
    scope: &WriteScope,
) -> io::Result<bool> {
    if writer.bytes.get() != 0
        || writer.tx.capacity() != writer.tx.max_capacity()
        || !writer.ready()
        || message.payload.len() > 1400
        || message.payload.len() + 16 > config.datagram_budget
    {
        return Ok(false);
    }
    let header = message
        .encode_header()
        .map_err(|e| invalid(&e.to_string()))?;
    let packet = crate::stream_send::SmallDatagramBuf::encode(&header, &message.payload);
    let wire = packet.as_slice();
    let n = wire.len();
    scope.writing();
    let send_result = loop {
        match socket.try_send(wire, target) {
            Some(Err(ref e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => break other,
        }
    };
    match send_result {
        None => Ok(false),
        Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Some(Ok(sent)) if sent == n => {
            scope.sent();
            Ok(true)
        }
        Some(Ok(_)) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial UDP response",
        )),
        Some(Err(e)) => {
            if continue_after_datagram_error(target, &e) {
                Ok(true)
            } else {
                Err(e)
            }
        }
    }
}

/// Attempt an idle plain-TCP response directly on the connection's worker.
/// Never overtake queued frames; any short write enqueues its exact tail bytes
/// before returning, preserving stream framing.
pub(super) fn try_idle_tcp_response(
    stream: &tokio::net::TcpStream,
    writer: &Writer,
    message: &Message,
    target: SocketAddr,
    scope: WriteScope,
) -> io::Result<Option<WriteScope>> {
    let total = 16usize.saturating_add(message.payload.len());
    if writer.bytes.get() != 0
        || writer.tx.capacity() != writer.tx.max_capacity()
        || !writer.ready()
        || total > NETWORK_QUEUE_BYTES
    {
        return Ok(Some(scope));
    }
    let header = message
        .encode_header()
        .map_err(|e| invalid(&e.to_string()))?;
    let parts = [
        io::IoSlice::new(&header),
        io::IoSlice::new(&message.payload),
    ];
    let active = if message.payload.is_empty() {
        &parts[..1]
    } else {
        &parts[..]
    };
    scope.writing();
    let write_result = loop {
        match stream.try_write_vectored(active) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => break other,
        }
    };
    match write_result {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Some(scope)),
        Err(e) => Err(e),
        Ok(0) => Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial TCP response",
        )),
        Ok(n) if n == total => {
            scope.sent();
            Ok(None)
        }
        Ok(n) => {
            let mut rest = Vec::with_capacity(total - n);
            if n < 16 {
                rest.extend_from_slice(&header[n..]);
                rest.extend_from_slice(&message.payload);
            } else {
                rest.extend_from_slice(&message.payload[n - 16..]);
            }
            writer.send(vec![rest], target, scope)?;
            Ok(None)
        }
    }
}

#[derive(Clone)]
pub(super) enum DirectResponder {
    None,
    Udp(Rc<tokio::net::UdpSocket>),
    Tcp(Rc<tokio::net::TcpStream>),
}

//! Inbound SOME/IP message validation, TP reassembly, and response-route dispatch.

use super::codec_reply::{
    INGRESS_RATE, INGRESS_RATE_LOOKUP, INGRESS_RATE_PEER_CAP, INGRESS_RATE_ROUTE_CAP,
    configured_silent, error, header, log_decode_error, reply_allowed_for_raw,
};
use super::connection::{Reader, Received, ResponseRoute, RouteMap};
use super::key;
use super::writer::{WriteScope, Writer};
use crate::context::WorkerContext;
use someipx_config::{EffectiveProvidedService, Transport};
use someipx_ipc::{Command, Request};
use someipx_runtime::limits::*;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{Message, Reassembler, TcpDecoder, TpConfig, decode_datagram_owned};
use std::{collections::HashMap, io, net::SocketAddr, rc::Rc, sync::Arc, time::Duration};

pub(super) struct InboundDispatcher {
    pub(super) ctx: Rc<WorkerContext>,
    pub(super) runtime: Arc<someipx_runtime::Runtime>,
    pub(super) session: someipx_runtime::SessionHandle,
    pub(super) writer: Writer,
    pub(super) transport: Transport,
    pub(super) datagram: bool,
    pub(super) budget: usize,
    pub(super) tp_timeout_ms: u64,
    pub(super) domain_tp_separation_time_us: u32,
    pub(super) receive_return_code: someipx_wire::ReceiveReturnCode,
    pub(super) diagnostic: someipx_runtime::connections::Connection,
    pub(super) trace: someipx_runtime::request_trace::RequestTrace,
    pub(super) started: tokio::time::Instant,
    pub(super) routes: RouteMap,
    pub(super) reassembly: Reassembler<SocketAddr>,
    pub(super) peers: HashMap<SocketAddr, u64, someipx_runtime::FastBuildHasher>,
    pub(super) operation: u64,
}

impl InboundDispatcher {
    pub(super) fn expire_state(&mut self) {
        let now = self.started.elapsed().as_millis() as u64;
        self.reassembly.expire(now);
        self.peers
            .retain(|_, seen| now.saturating_sub(*seen) < self.tp_timeout_ms);
    }

    fn send_malformed_reply(
        &self,
        services: &[EffectiveProvidedService],
        raw: &[u8],
        source: SocketAddr,
        err: &someipx_wire::Error,
    ) {
        log_decode_error(&self.transport, source, raw, err);
        let reply_allowed = reply_allowed_for_raw(services, raw);
        if let Some(m) = someipx_wire::malformed_request_response(
            raw,
            err,
            reply_allowed,
            self.receive_return_code,
        ) {
            let _ = self.writer.send(
                vec![m.encode().unwrap_or_default()],
                source,
                WriteScope::Protocol,
            );
        }
    }

    fn send_protocol_error(
        &self,
        req: Message,
        borrowed_payload: Option<&[u8]>,
        source: SocketAddr,
        code: u8,
    ) {
        let rejected_req = if let Some(slice) = borrowed_payload {
            Message {
                payload: bytes::Bytes::copy_from_slice(slice),
                ..req
            }
        } else {
            req
        };
        if let Some(response) = error(&rejected_req, code) {
            let _ = self.writer.send(
                vec![response.encode().unwrap_or_default()],
                source,
                WriteScope::Protocol,
            );
        }
    }

    fn lookup_service_and_method<'a>(
        &self,
        services: &'a [EffectiveProvidedService],
        m: &Message,
        source: SocketAddr,
    ) -> Result<(&'a EffectiveProvidedService, bool), (Option<&'a EffectiveProvidedService>, u8)>
    {
        let service = super::codec_reply::selected(services, m);
        let member = service.and_then(|s| {
            s.methods
                .iter()
                .find(|x| x.id == m.method_id && x.transport == self.transport)
        });
        let code = match (service, member) {
            (None, _) => Some(return_code::UNKNOWN_SERVICE),
            (Some(service), _) if service.major != m.interface_version => {
                Some(return_code::WRONG_INTERFACE_VERSION)
            }
            (_, None) => Some(return_code::UNKNOWN_METHOD),
            (_, Some(member))
                if m.message_type & !message_type::TP_FLAG
                    != if member.fire_and_forget {
                        message_type::REQUEST_NO_RETURN
                    } else {
                        message_type::REQUEST
                    } =>
            {
                Some(return_code::WRONG_MESSAGE_TYPE)
            }
            _ => None,
        };
        if let Some(code) = code {
            if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_LOOKUP) {
                let dom = services.first().map_or("-", |s| s.domain.as_str());
                log::warn!(
                    target: "network.ingress",
                    "stage=lookup domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} iface_ver={} rc=0x{code:02x}{}",
                    crate::execution::transport(&self.transport),
                    m.service_id,
                    m.method_id,
                    m.client_id,
                    m.session_id,
                    m.interface_version,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            return Err((service, code));
        }
        let service = service.expect("service validated above");
        let ordinary = service
            .member_e2e(m.method_id)
            .is_some_and(|c| !c.protection.profile.method());
        Ok((service, ordinary))
    }

    fn admit_peer_and_reassemble(
        &mut self,
        services: &[EffectiveProvidedService],
        m: Message,
        borrowed_payload: Option<&[u8]>,
        source: SocketAddr,
        now: u64,
    ) -> Option<Message> {
        if !self.peers.contains_key(&source) && self.peers.len() >= UDP_PEERS {
            self.peers
                .retain(|_, seen| now.saturating_sub(*seen) < self.tp_timeout_ms);
            if self.peers.len() >= UDP_PEERS {
                if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_PEER_CAP) {
                    let dom = services.first().map_or("-", |s| s.domain.as_str());
                    log::warn!(
                        target: "network.ingress",
                        "stage=peer_capacity domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} limit={UDP_PEERS}{}",
                        crate::execution::transport(&self.transport),
                        m.service_id,
                        m.method_id,
                        m.client_id,
                        m.session_id,
                        someipx_observability::Suppressed(suppressed)
                    );
                }
                self.send_protocol_error(m, borrowed_payload, source, return_code::NOT_READY);
                return None;
            }
        }
        self.peers.insert(source, now);
        if !self.datagram {
            return Some(m);
        }
        let is_tp = m.message_type & message_type::TP_FLAG != 0;
        let (svc, method, cli, ses) = (m.service_id, m.method_id, m.client_id, m.session_id);
        let res = match borrowed_payload {
            Some(slice) => self.reassembly.push_borrowed(source, m, slice, now),
            None => self.reassembly.push(source, m, now),
        };
        match res {
            Ok(Some(m)) => Some(m),
            Ok(None) => None,
            Err(err) => {
                if !is_tp {
                    static BUDGET_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = BUDGET_RATE.check() {
                        let dom = services.first().map_or("-", |s| s.domain.as_str());
                        log::warn!(
                            target: "network.ingress",
                            "stage=receive_budget domain={dom} transport={} peer={source} svc=0x{svc:04x} method=0x{method:04x} cli=0x{cli:04x} ses=0x{ses:04x} error={err:?}{}",
                            crate::execution::transport(&self.transport),
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
                None
            }
        }
    }

    fn dispatch_message(
        &mut self,
        services: &[EffectiveProvidedService],
        m: Message,
        borrowed_payload: Option<&[u8]>,
        source: SocketAddr,
        received: Option<u64>,
        received_ms: u64,
    ) {
        let payload_len = borrowed_payload.map_or(m.payload.len(), <[u8]>::len);
        if let Some(service) = super::codec_reply::selected(services, &m) {
            self.ctx.record_network(&service.domain, payload_len);
        }
        // PRS_SOMEIP_00191: early-reject errors are standard unprotected SOME/IP ERROR frames.
        let (service, ordinary) = match self.lookup_service_and_method(services, &m, source) {
            Ok(found) => found,
            Err((service, code)) => {
                if !configured_silent(service, m.method_id) {
                    self.send_protocol_error(m, borrowed_payload, source, code);
                }
                return;
            }
        };
        let Some(m) =
            self.admit_peer_and_reassemble(services, m, borrowed_payload, source, received_ms)
        else {
            return;
        };
        if m.message_type == message_type::REQUEST
            && self.routes.borrow().len() >= UDP_PENDING_ROUTES
        {
            if let Some(suppressed) = INGRESS_RATE.check(INGRESS_RATE_ROUTE_CAP) {
                let dom = services.first().map_or("-", |s| s.domain.as_str());
                log::warn!(
                    target: "network.ingress",
                    "stage=route_capacity domain={dom} transport={} peer={source} svc=0x{:04x} method=0x{:04x} cli=0x{:04x} ses=0x{:04x} limit={UDP_PENDING_ROUTES}{}",
                    crate::execution::transport(&self.transport),
                    m.service_id,
                    m.method_id,
                    m.client_id,
                    m.session_id,
                    someipx_observability::Suppressed(suppressed)
                );
            }
            self.send_protocol_error(m, None, source, return_code::NOT_READY);
            return;
        }
        let cfg = TpConfig {
            datagram_budget: self.budget,
        };
        let wire_prefix = ordinary.then(|| m.protection_prefix());
        let payload = m.payload.clone().into();
        self.operation += 1;
        let op = self.operation;
        if m.message_type == message_type::REQUEST {
            let original = header(&m);
            let tp_separation = if self.datagram {
                Duration::from_micros(u64::from(service.effective_tp_separation_time_us(
                    m.method_id,
                    self.domain_tp_separation_time_us,
                )))
            } else {
                Duration::ZERO
            };
            self.routes.borrow_mut().insert(
                op,
                ResponseRoute {
                    original,
                    target: source,
                    cfg,
                    tp_separation,
                    sample: None,
                },
            );
        }
        let sample = self.runtime.handle_inbound(
            &self.session,
            Request {
                id: op,
                session: Some(*self.session),
                command: Command::Call {
                    service: key(service),
                    method: m.method_id,
                    payload,
                    timeout_ms: 5000,
                    fire_and_forget: m.message_type == message_type::REQUEST_NO_RETURN,
                    wire_prefix,
                },
            },
            someipx_ipc::RequestOrigin::Network {
                peer: source,
                transport: match self.transport {
                    Transport::Udp => someipx_ipc::RequestTransport::Udp,
                    Transport::Tcp => someipx_ipc::RequestTransport::Tcp,
                    Transport::Tls => someipx_ipc::RequestTransport::Tls,
                    Transport::Dtls => someipx_ipc::RequestTransport::Dtls,
                },
                client_id: m.client_id,
                session_id: m.session_id,
            },
            received,
        );
        if let Some(sample) = sample
            && let Some(entry) = self.routes.borrow_mut().get_mut(&op)
        {
            entry.sample = Some(sample);
        }
    }

    pub(super) fn handle_udp_batch(
        &mut self,
        services: &[EffectiveProvidedService],
        incoming: &Reader,
        udp_batch: &mut Option<someipx_transport::datagram::UdpRecvBatch>,
        mut batch_len: usize,
    ) -> bool {
        let mut udp_burst = 0usize;
        let mut saw_tp = false;
        loop {
            let received = self.trace.received();
            let received_ms = self.started.elapsed().as_millis() as u64;
            for slot_idx in 0..batch_len {
                let (raw_slice, source) = udp_batch
                    .as_ref()
                    .expect("UDP batch allocated")
                    .slot(slot_idx);
                let Some(source) = source else {
                    continue;
                };
                let single_frame = raw_slice.len() >= 16
                    && (u32::from_be_bytes(raw_slice[4..8].try_into().unwrap()) as usize)
                        .checked_add(8)
                        == Some(raw_slice.len());
                if single_frame {
                    match Message::decode_borrowed(raw_slice, usize::MAX, self.receive_return_code)
                    {
                        Ok((m, payload_slice)) => {
                            if m.message_type & message_type::TP_FLAG != 0 {
                                saw_tp = true;
                            }
                            self.dispatch_message(
                                services,
                                m,
                                Some(payload_slice),
                                source,
                                received,
                                received_ms,
                            );
                        }
                        Err(e) => self.send_malformed_reply(services, raw_slice, source, &e),
                    }
                } else {
                    let mut offset = 0;
                    let bytes = bytes::Bytes::copy_from_slice(raw_slice);
                    for item in
                        decode_datagram_owned(bytes.clone(), usize::MAX, self.receive_return_code)
                    {
                        let raw = &bytes[offset..];
                        offset += if raw.len() >= 8 {
                            (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize)
                                .saturating_add(8)
                                .min(raw.len())
                        } else {
                            raw.len()
                        };
                        match item {
                            Ok(m) => {
                                if m.message_type & message_type::TP_FLAG != 0 {
                                    saw_tp = true;
                                }
                                self.dispatch_message(
                                    services,
                                    m,
                                    None,
                                    source,
                                    received,
                                    received_ms,
                                );
                            }
                            Err(e) => self.send_malformed_reply(services, raw, source, &e),
                        }
                    }
                }
                udp_burst += 1;
            }
            let limit = if saw_tp { NETWORK_DATAGRAM_BURST } else { 16 };
            let short_batch = udp_batch
                .as_ref()
                .is_some_and(someipx_transport::datagram::UdpRecvBatch::last_was_short);
            if short_batch || udp_burst >= limit {
                return false;
            }
            let Reader::Udp(socket) = incoming else {
                return false;
            };
            match udp_batch
                .as_mut()
                .expect("UDP batch allocated")
                .try_recv_from_batch(socket, (limit - udp_burst).min(16))
            {
                Ok(next_len) => batch_len = next_len,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(error) => {
                    if error.kind() != io::ErrorKind::UnexpectedEof {
                        self.diagnostic.failed(error.kind());
                    }
                    return true;
                }
            }
        }
    }

    pub(super) async fn handle_single_chunk(
        &mut self,
        services: &[EffectiveProvidedService],
        decoder: &mut TcpDecoder,
        received_data: Received<'_>,
        source: SocketAddr,
    ) -> bool {
        let received = self.trace.received();
        let received_ms = self.started.elapsed().as_millis() as u64;
        let mut failure = None;
        let mut multi_messages: Vec<Message> = Vec::new();
        if self.datagram {
            let mut offset = 0;
            let bytes: bytes::Bytes = received_data.into_bytes();
            for item in decode_datagram_owned(bytes.clone(), usize::MAX, self.receive_return_code) {
                let raw = &bytes[offset..];
                offset += if raw.len() >= 8 {
                    (u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize)
                        .saturating_add(8)
                        .min(raw.len())
                } else {
                    raw.len()
                };
                match item {
                    Ok(m) => multi_messages.push(m),
                    Err(e) => self.send_malformed_reply(services, raw, source, &e),
                }
            }
        } else {
            multi_messages = match decoder.push(received_data.as_slice()) {
                Ok(v) => v,
                Err(e) => {
                    failure = Some(e);
                    decoder.take_valid_prefix()
                }
            };
        }
        for (index, m) in multi_messages.into_iter().enumerate() {
            if !self.datagram && index % 32 == 31 {
                tokio::task::yield_now().await;
            }
            self.dispatch_message(services, m, None, source, received, received_ms);
        }
        if let Some(error) = failure {
            self.diagnostic.failed(io::ErrorKind::InvalidData);
            log_decode_error(
                &self.transport,
                source,
                decoder.failure_header().unwrap_or_default(),
                &error,
            );
            if let Some(raw) = decoder.failure_header() {
                let reply_allowed = reply_allowed_for_raw(services, raw);
                if let Some(m) = someipx_wire::malformed_request_response(
                    raw,
                    &error,
                    reply_allowed,
                    self.receive_return_code,
                ) {
                    let _ = self.writer.send(
                        vec![m.encode().unwrap_or_default()],
                        source,
                        WriteScope::Protocol,
                    );
                }
            }
            return true;
        }
        false
    }
}

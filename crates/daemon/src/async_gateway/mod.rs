//! Single-reactor network gateway with direct reads and independent bounded writers.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.

mod codec_reply;
mod connection;
mod connection_ingress;
mod endpoint;
mod reconcile;
mod registry;
#[cfg(test)]
mod test_support;
mod writer;
mod writer_datagram;

pub use reconcile::start;
pub(crate) use registry::GatewayRegistry;
#[cfg(test)]
pub(crate) use test_support::{
    GatedDatagramSocket, flush_datagram_job_for_test, flush_datagram_job_with_gate_for_test,
    flush_stream_job_for_test,
};
#[cfg(test)]
use writer::{
    AssociationGuard, Binding, SupersededKey, WriteBody, WriteScope, stream_writer,
    write_stream_job,
};
#[cfg(test)]
pub(crate) use writer::{
    MAX_SUPERSEDED_DOMAIN_BYTES, MAX_WRITER_SUPERSEDED_KEYS, WriteJob, Writer,
};

#[cfg(test)]
use crate::{context::WorkerContext, endpoint_pool::EndpointPool, stream_send::RcTcpWrite};
#[cfg(test)]
use codec_reply::{
    encode_send, error, runtime_error_code, try_idle_tcp_response, try_idle_udp_response,
};
#[cfg(test)]
use connection::{ConnectionContext, Reader, connection};
#[cfg(test)]
use endpoint::{AcceptErrorAction, EndpointConfig, classify_accept_error, endpoint};
#[cfg(test)]
use writer_datagram::{DatagramWrite, datagram_writer, write_datagram_job};

#[cfg(test)]
use someipx_config::Transport;
use someipx_config::{ConfigStore, EffectiveProvidedService};
use someipx_ipc::ServiceKey;
#[cfg(test)]
use someipx_ipc::{Command, Reply, Request, ServerMessage};
#[cfg(test)]
use someipx_runtime::{limits::*, runtime_channel};
#[cfg(test)]
use someipx_wire::protocol::{message_type, return_code};
#[cfg(test)]
use someipx_wire::{Message, Reassembler, TpConfig};
use std::{
    cell::{Cell, RefCell},
    io,
    net::SocketAddr,
    rc::Rc,
};
#[cfg(test)]
use std::{collections::BTreeMap, sync::Arc, time::Duration};
#[cfg(test)]
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
};

pub type Configs = Rc<RefCell<ConfigStore>>;
pub(super) type Table = Rc<RefCell<Rc<Vec<EffectiveProvidedService>>>>;

pub(super) fn key(s: &EffectiveProvidedService) -> ServiceKey {
    ServiceKey {
        domain: s.domain.clone(),
        service_id: s.service_id,
        instance_id: s.instance_id,
        major: s.major,
    }
}

pub(super) fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}

pub(super) struct Reservation {
    pub(super) bytes: Rc<Cell<usize>>,
    pub(super) size: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let cur = self.bytes.get();
        debug_assert!(cur >= self.size, "writer byte reservation underflow");
        if let Some(next) = cur.checked_sub(self.size) {
            self.bytes.set(next);
        }
    }
}

/// Synchronous liveness flag paired with an async cancellation signal.
///
/// Clearing the flag immediately invalidates synchronous `valid()` checks and
/// wakes any parked async writer awaiting `WriteScope::invalidated()`.
#[derive(Clone)]
pub(crate) struct LivenessFlag {
    alive: Rc<Cell<bool>>,
    notify: Rc<tokio::sync::Notify>,
}

impl LivenessFlag {
    pub(super) fn new() -> Self {
        Self {
            alive: Rc::new(Cell::new(true)),
            notify: Rc::new(tokio::sync::Notify::new()),
        }
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.get()
    }

    pub(crate) fn revoke(&self) {
        if self.alive.replace(false) {
            self.notify.notify_waiters();
        }
    }

    pub(super) fn ptr_eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.alive, &other.alive)
    }

    pub(crate) fn notifier(&self) -> Rc<tokio::sync::Notify> {
        Rc::clone(&self.notify)
    }
}

/// Failures belong to the precise SD registration periods participating in this
/// target's transmission. A queued old job never looks up a replacement period.
#[derive(Clone)]
pub struct NotificationFailure {
    pub valid: Rc<dyn Fn() -> bool>,
    pub fail: Rc<dyn Fn()>,
    pub signals: Vec<Rc<tokio::sync::Notify>>,
}

pub struct NotificationTarget {
    pub address: SocketAddr,
    pub failures: Vec<NotificationFailure>,
}

pub(super) fn peer_unreachable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::ConnectionRefused
    )
}

#[cfg(test)]
#[path = "../internal_tests/async_gateway_tests/mod.rs"]
mod error_tests;

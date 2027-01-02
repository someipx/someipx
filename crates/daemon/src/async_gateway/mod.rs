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
use writer::{AssociationGuard, Binding, WriteBody, WriteScope, stream_writer, write_stream_job};
#[cfg(test)]
pub(crate) use writer::{WriteJob, Writer};

#[cfg(test)]
use crate::{context::WorkerContext, endpoint_pool::EndpointPool, stream_send::RcTcpStream};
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

/// Synchronous liveness flag paired with an async cancellation signal and
/// optional gateway readiness revision counter.
///
/// Clearing the flag immediately invalidates synchronous `is_alive()` checks,
/// bumps any attached `GatewayRegistry` readiness revision, and wakes any
/// parked async writer awaiting `WriteScope::invalidated()`.
#[derive(Clone)]
pub(crate) struct LivenessFlag {
    alive: Rc<Cell<bool>>,
    notify: Rc<tokio::sync::Notify>,
    revision: Rc<std::cell::OnceCell<Rc<Cell<u64>>>>,
}

impl LivenessFlag {
    pub(super) fn new() -> Self {
        Self {
            alive: Rc::new(Cell::new(true)),
            notify: Rc::new(tokio::sync::Notify::new()),
            revision: Rc::new(std::cell::OnceCell::new()),
        }
    }

    pub(super) fn attach_revision(&self, revision: &Rc<Cell<u64>>) {
        let _ = self.revision.set(Rc::clone(revision));
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.alive.get()
    }

    pub(crate) fn revoke(&self) {
        if self.alive.replace(false) {
            if let Some(revision) = self.revision.get() {
                revision.set(revision.get().wrapping_add(1));
            }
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

/// Concrete participant representing one SD registration period or static
/// subscriber participating in a target's notification transmission.
/// A queued old job stays pinned to its exact registration rather than looking
/// up a replacement period.
#[derive(Clone)]
pub enum NotificationParticipant {
    Static,
    Dynamic {
        validity: someipx_transport::discovery::SubscriptionValidity,
        liveness: Vec<LivenessFlag>,
    },
    #[cfg(test)]
    Test {
        flag: Option<LivenessFlag>,
        fail_count: Rc<Cell<usize>>,
    },
}

impl NotificationParticipant {
    #[inline]
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Static => true,
            Self::Dynamic { validity, liveness } => {
                validity.is_valid() && liveness.iter().all(LivenessFlag::is_alive)
            }
            #[cfg(test)]
            Self::Test { flag, fail_count } => flag
                .as_ref()
                .map_or_else(|| fail_count.get() == 0, LivenessFlag::is_alive),
        }
    }

    #[inline]
    pub fn fail(&self) {
        match self {
            Self::Static => {}
            Self::Dynamic { validity, .. } => validity.fail(),
            #[cfg(test)]
            Self::Test { fail_count, .. } => fail_count.set(fail_count.get() + 1),
        }
    }

    pub(super) fn for_each_notifier<'a>(&'a self, mut f: impl FnMut(&'a tokio::sync::Notify)) {
        match self {
            Self::Static => {}
            Self::Dynamic { liveness, .. } => {
                for flag in liveness {
                    f(&flag.notify);
                }
            }
            #[cfg(test)]
            Self::Test { flag, .. } => {
                if let Some(flag) = flag {
                    f(&flag.notify);
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct NotificationTarget {
    pub address: SocketAddr,
    pub participants: Vec<NotificationParticipant>,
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

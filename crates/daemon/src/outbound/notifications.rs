//! Shared outbound notification receiver bound to a physical client association.

use super::{
    Association, Definition, NotificationSink, Readiness, acquire, failure, local_binding,
};
use crate::context::WorkerContext;
use someipx_config::{SecurityProfile, ServiceContract, Transport};
use someipx_wire::Message;
use std::{cell::Cell, io, net::SocketAddr, rc::Rc, sync::Arc};
use tokio::sync::mpsc;

pub struct Notifications {
    pub(super) association: Rc<Association>,
    _service: Arc<ServiceContract>,
    token: Rc<()>,
    key: (u16, u8),
    messages: mpsc::Receiver<Message>,
    observed: Cell<Option<usize>>,
}

impl Drop for Notifications {
    fn drop(&mut self) {
        let mut sinks = self.association.shared.notifications.borrow_mut();
        if sinks
            .get(&self.key)
            .is_some_and(|sink| Rc::ptr_eq(&sink.token, &self.token))
        {
            sinks.remove(&self.key);
        }
        self.association.shared.wake.notify_one();
    }
}

impl Notifications {
    pub fn connect(
        ctx: Rc<WorkerContext>,
        domain: &someipx_config::Domain,
        route: &crate::remote::Route,
        security: Option<SecurityProfile>,
        transport: Transport,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        let security = if matches!(transport, Transport::Tls | Transport::Dtls) {
            Some(
                ctx.endpoints()
                    .security_profile(security.as_ref().ok_or_else(|| {
                        failure(
                            io::ErrorKind::PermissionDenied,
                            "notification security profile missing",
                        )
                    })?)?,
            )
        } else {
            None
        };
        let network_generation = ctx.host().generation(domain).ok_or_else(|| {
            failure(
                io::ErrorKind::NotConnected,
                "notification network is offline",
            )
        })?;
        let definition = Definition {
            ctx,
            socket_buffers: domain.socket_buffers,
            socket_qos: domain
                .qos
                .for_transport(&transport)
                .merge_override(route.interface.qos),
            tcp_keepalive: domain.tcp_keepalive,
            multicast_ttl: domain.multicast_ttl,
            network_interface: domain.interface.clone(),
            network_generation,
            network_address: domain.address,
            client_id_prefix: domain.client_id_prefix,
            interface: route.interface.clone(),
            target: someipx_platform::scope_socket_addr(
                route.endpoint(&transport).ok_or_else(|| {
                    failure(io::ErrorKind::NotConnected, "notification endpoint missing")
                })?,
                &domain.interface,
            )?,
            local: someipx_platform::scope_socket_addr(
                local_binding(route, domain, &transport),
                &domain.interface,
            )?,
            tp_timeout_ms: domain.tp_reassembly_timeout_ms,
            receive_return_code: crate::host::receive_return_code(domain),
            budget: someipx_config::UDP_DATAGRAM_BUDGET,
            security,
            transport,
        };
        let service = Arc::new(route.interface.clone());
        let association = acquire(definition, service.clone())?;
        if association
            .shared
            .readiness
            .borrow()
            .failure
            .borrow()
            .is_some()
        {
            *association.shared.readiness.borrow_mut() = Readiness::new();
        }
        let key = (service.service_id, service.major);
        let token = Rc::new(());
        let (sender, messages) = mpsc::channel(2);
        if association.shared.notifications.borrow().contains_key(&key) {
            return Err(failure(
                io::ErrorKind::AlreadyExists,
                "notification receiver already registered",
            ));
        }
        association.shared.notifications.borrow_mut().insert(
            key,
            NotificationSink {
                token: token.clone(),
                sender,
                wake,
            },
        );
        association.shared.wake.notify_one();
        Ok(Self {
            association,
            _service: service,
            token,
            key,
            messages,
            observed: Cell::new(None),
        })
    }

    pub fn readiness(&self) -> Readiness {
        if !self.association.definition.binding_current() {
            self.association.shared.readiness.borrow().fail(
                io::ErrorKind::ConnectionAborted,
                "association binding changed",
            );
            self.association.shared.wake.notify_one();
        }

        self.association.shared.readiness.borrow().clone()
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if !self.association.definition.binding_current() {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "notification association binding changed",
            ));
        }

        let readiness = self.readiness();
        let identity = Rc::as_ptr(&readiness.active) as usize;
        if self
            .observed
            .get()
            .is_some_and(|previous| previous != identity)
        {
            return Err(failure(
                io::ErrorKind::ConnectionAborted,
                "notification association replaced",
            ));
        }
        if let Some((kind, message)) = &*readiness.failure.borrow() {
            return Err(failure(*kind, message.clone()));
        }
        let local = readiness.local_addr().ok_or_else(|| {
            failure(
                io::ErrorKind::WouldBlock,
                "notification association connecting",
            )
        })?;
        self.observed.set(Some(identity));
        Ok(local)
    }

    pub fn has_messages(&self) -> bool {
        !self.messages.is_empty()
    }

    pub fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        if let Err(error) = self.local_addr() {
            return Err(
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) {
                    error
                } else {
                    failure(io::ErrorKind::ConnectionAborted, error.to_string())
                },
            );
        }
        self.messages
            .try_recv()
            .map(|message| (message, self.association.definition.target))
            .map_err(|e| {
                failure(
                    if matches!(e, mpsc::error::TryRecvError::Empty) {
                        io::ErrorKind::WouldBlock
                    } else {
                        io::ErrorKind::ConnectionAborted
                    },
                    "notification inbox unavailable",
                )
            })
    }

    pub fn abandon(&self) {
        self.association.shared.wake.notify_one();
    }
}

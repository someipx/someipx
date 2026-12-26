//! Notification leases on shared client associations and independent UDP multicast receivers.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Protocol.
use crate::outbound::Readiness;
use crate::remote::Route;
use someipx_config::Domain;
use someipx_runtime::limits::*;
#[cfg(test)]
use someipx_wire::protocol::message_type;
use someipx_wire::{Message, Reassembler, decode_datagram};
use std::{
    cell::{Cell, RefCell},
    io,
    net::{SocketAddr, UdpSocket},
    rc::Rc,
};
use tokio::{sync::mpsc, task::JoinHandle};
fn identity(
    domain: &Domain,
    remote: &Route,
    source: SocketAddr,
) -> io::Result<someipx_runtime::connections::Identity> {
    let k = &remote.interface.key();
    Ok(someipx_runtime::connections::Identity {
        domain: domain.name.clone(),
        services: vec![someipx_ipc::ServiceKey {
            domain: k.domain.clone(),
            service_id: k.service_id,
            instance_id: k.instance_id,
            major: k.major,
        }],
        role: "event_multicast",
        transport: "udp",
        local: Some(someipx_platform::scope_socket_addr(
            SocketAddr::new(domain.address, 0),
            &domain.interface,
        )?),
        peer: Some(source),
        recoverable: true,
    })
}
type Failure = Rc<RefCell<Option<(io::ErrorKind, String)>>>;
struct AssociationGuard(Readiness);
impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.0.active.set(false);
    }
}
#[derive(Clone)]
struct EventSender {
    tx: mpsc::Sender<Message>,
    wake: Rc<tokio::sync::Notify>,
    diagnostic: someipx_runtime::connections::Connection,
    readiness: Readiness,
    source: SocketAddr,
}
impl EventSender {
    async fn send(&self, message: Message) -> Result<(), mpsc::error::SendError<Message>> {
        self.diagnostic
            .queue(self.tx.max_capacity() - self.tx.capacity(), None);
        self.tx.send(message).await?;
        self.wake.notify_one();
        Ok(())
    }
    fn wake(&self) {
        self.readiness.active.set(true);
        self.diagnostic
            .ready(self.readiness.local.get(), Some(self.source));
        self.wake.notify_one();
    }
}
pub struct DatagramReceiver {
    diagnostic: someipx_runtime::connections::Connection,
    readiness: Readiness,
    failure: Failure,
    source: SocketAddr,
    messages: mpsc::Receiver<Message>,
    task: JoinHandle<()>,
}
impl Drop for DatagramReceiver {
    fn drop(&mut self) {
        self.readiness.active.set(false);
        self.task.abort();
    }
}
impl DatagramReceiver {
    pub fn abandon(&self) {
        self.diagnostic.abandon();
    }
    fn launch<F, Fut>(
        connections: &someipx_runtime::connections::Monitor,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
        identity: someipx_runtime::connections::Identity,
        work: F,
    ) -> Self
    where
        F: FnOnce(Rc<Cell<Option<SocketAddr>>>, EventSender) -> Fut + 'static,
        Fut: std::future::Future<Output = io::Result<()>> + 'static,
    {
        let diagnostic = connections.register(identity);
        let readiness = Readiness::new();
        let local = readiness.local.clone();
        let failure: Failure = Rc::new(RefCell::new(None));
        let (tx, messages) = mpsc::channel(2);
        let task_local = local.clone();
        let task_failure = failure.clone();
        let tx = EventSender {
            tx,
            wake: wake.clone(),
            diagnostic: diagnostic.clone(),
            readiness: readiness.clone(),
            source,
        };
        let task_readiness = readiness.clone();
        let task_diagnostic = diagnostic.clone();
        let task = tokio::task::spawn_local(async move {
            let _association = AssociationGuard(task_readiness);
            if let Err(error) = work(task_local, tx).await {
                task_diagnostic.failed(error.kind());
                *task_failure.borrow_mut() = Some((error.kind(), error.to_string()));
                wake.notify_one();
            }
        });
        Self {
            diagnostic,
            readiness,
            failure,
            source,
            messages,
            task,
        }
    }
    pub fn from_multicast_socket(
        ctx: &Rc<crate::context::WorkerContext>,
        socket: UdpSocket,
        group: SocketAddr,
        source: SocketAddr,
        domain: &Domain,
        remote: &Route,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        if !group.ip().is_multicast() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "dedicated receiver requires a multicast group",
            ));
        }
        let source = someipx_platform::scope_socket_addr(source, &domain.interface)?;
        let tp_timeout_ms = domain.tp_reassembly_timeout_ms;
        let mut identity = identity(domain, remote, source)?;
        identity.local = Some(socket.local_addr()?);
        socket.set_nonblocking(true)?;
        socket.set_read_timeout(None)?;
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self::launch(
            ctx.connections(),
            source,
            wake,
            identity,
            move |local, tx| async move {
                local.set(Some(socket.local_addr()?));
                tx.wake();
                let origin = tokio::time::Instant::now();
                let receiver = tx.diagnostic.clone();
                let receive_budget = someipx_wire::ByteBudget::new(EVENT_TP_BYTES);
                receiver.observe_datagram_budget(&receive_budget);
                let mut reassembly =
                    Reassembler::with_budget(receive_budget, EVENT_TP_SESSIONS, tp_timeout_ms)
                        .observe_failures(move |_, id, failure| {
                            receiver.reassembly_failure(Some(source), id, failure)
                        });
                let mut bytes = vec![0; 65535];
                let mut expiry = tokio::time::interval(NETWORK_RECONCILE);
                loop {
                    let (n, peer) = tokio::select! {
                        _ = expiry.tick(), if !reassembly.is_empty() => { reassembly.expire(origin.elapsed().as_millis() as u64); continue; },
                        received = socket.recv_from(&mut bytes) => received?,
                    };
                    if peer != source {
                        static MCAST_SRC_RATE: someipx_observability::RateLimiter =
                            someipx_observability::RateLimiter::data_path();
                        if let Some(suppressed) = MCAST_SRC_RATE.check() {
                            log::debug!(
                                target: "network.event",
                                "event=multicast_source_mismatch expected={source} actual={peer}{}",
                                someipx_observability::Suppressed(suppressed)
                            );
                        }
                        continue;
                    }
                    enqueue_datagram(&bytes[..n], &mut reassembly, origin, &mut expiry, &tx)
                        .await?;
                }
            },
        ))
    }
    pub fn multicast(
        ctx: &Rc<crate::context::WorkerContext>,
        group: SocketAddr,
        domain: &Domain,
        remote: &Route,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        let group = someipx_platform::scope_socket_addr(group, &domain.interface)?;
        let socket = someipx_platform::bind_multicast_udp(
            group,
            &domain.interface,
            someipx_config::SocketTuning::new(
                domain.socket_buffers.udp(),
                domain.qos.udp().merge_override(remote.interface.qos),
            ),
        )?;
        someipx_platform::join_multicast_group(
            &socket,
            group.ip(),
            someipx_platform::scope_socket_addr(
                SocketAddr::new(domain.address, 0),
                &domain.interface,
            )?,
        )?;
        Self::from_multicast_socket(ctx, socket, group, source, domain, remote, wake)
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        if let Some((kind, message)) = &*self.failure.borrow() {
            return Err(io::Error::new(*kind, message.clone()));
        }
        self.readiness.local_addr().ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "event association connecting")
        })
    }
    pub fn readiness(&self) -> Readiness {
        self.readiness.clone()
    }
    pub fn has_messages(&self) -> bool {
        !self.messages.is_empty()
    }
    pub fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        match self.messages.try_recv() {
            Ok(message) => Ok((message, self.source)),
            Err(mpsc::error::TryRecvError::Empty) => Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "event inbox empty",
            )),
            Err(mpsc::error::TryRecvError::Disconnected) => {
                let failure = self.failure.borrow();
                let (kind, message) = failure.as_ref().cloned().unwrap_or((
                    io::ErrorKind::UnexpectedEof,
                    "event association closed".into(),
                ));
                Err(io::Error::new(kind, message))
            }
        }
    }
}
/// Unicast uses the shared method/notification owner. Only multicast reception
/// has an independent socket and decoder.
pub enum Receiver {
    Unicast(crate::outbound::Notifications),
    Datagram(DatagramReceiver),
}
impl Receiver {
    pub fn unicast(
        ctx: Rc<crate::context::WorkerContext>,
        domain: &Domain,
        route: &Route,
        security: Option<someipx_config::SecurityProfile>,
        transport: someipx_config::Transport,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        crate::outbound::Notifications::connect(ctx, domain, route, security, transport, wake)
            .map(Self::Unicast)
    }
    pub fn from_multicast_socket(
        ctx: &Rc<crate::context::WorkerContext>,
        socket: UdpSocket,
        group: SocketAddr,
        source: SocketAddr,
        domain: &Domain,
        remote: &Route,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        DatagramReceiver::from_multicast_socket(ctx, socket, group, source, domain, remote, wake)
            .map(Self::Datagram)
    }
    pub fn multicast(
        ctx: &Rc<crate::context::WorkerContext>,
        group: SocketAddr,
        domain: &Domain,
        remote: &Route,
        source: SocketAddr,
        wake: Rc<tokio::sync::Notify>,
    ) -> io::Result<Self> {
        DatagramReceiver::multicast(ctx, group, domain, remote, source, wake).map(Self::Datagram)
    }
    pub fn abandon(&self) {
        match self {
            Self::Unicast(r) => r.abandon(),
            Self::Datagram(r) => r.abandon(),
        }
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Unicast(r) => r.local_addr(),
            Self::Datagram(r) => r.local_addr(),
        }
    }
    pub fn readiness(&self) -> Readiness {
        match self {
            Self::Unicast(r) => r.readiness(),
            Self::Datagram(r) => r.readiness(),
        }
    }
    pub fn has_messages(&self) -> bool {
        match self {
            Self::Unicast(r) => r.has_messages(),
            Self::Datagram(r) => r.has_messages(),
        }
    }
    pub fn try_recv(&mut self) -> io::Result<(Message, SocketAddr)> {
        match self {
            Self::Unicast(r) => r.try_recv(),
            Self::Datagram(r) => r.try_recv(),
        }
    }
}
async fn enqueue_datagram(
    bytes: &[u8],
    reassembly: &mut Reassembler,
    origin: tokio::time::Instant,
    expiry: &mut tokio::time::Interval,
    tx: &EventSender,
) -> io::Result<()> {
    let received_ms = origin.elapsed().as_millis() as u64;
    reassembly.expire(received_ms);
    // Complete this bounded datagram before awaiting the consumer: its tail
    // arrived with its prefix, even when an earlier message fills the queue.
    let mut messages = Vec::new();
    for decoded in decode_datagram(bytes, usize::MAX, Default::default()) {
        let message = match decoded {
            Ok(message) => message,
            Err(error) => {
                tx.diagnostic.decode_failure(&error);
                continue;
            }
        };
        let is_tp = message.message_type & someipx_wire::protocol::message_type::TP_FLAG != 0;
        let (svc, method, cli, ses) = (
            message.service_id,
            message.method_id,
            message.client_id,
            message.session_id,
        );
        match reassembly.push(1, message, received_ms) {
            Ok(Some(complete)) => messages.push(complete),
            Ok(None) => {}
            Err(error) => {
                if !is_tp {
                    static MCAST_BUDGET_RATE: someipx_observability::RateLimiter =
                        someipx_observability::RateLimiter::data_path();
                    if let Some(suppressed) = MCAST_BUDGET_RATE.check() {
                        log::warn!(
                            target: "network.event",
                            "event=multicast_receive_budget_dropped svc=0x{svc:04x} event_id=0x{method:04x} cli=0x{cli:04x} ses=0x{ses:04x} error={error:?}{}",
                            someipx_observability::Suppressed(suppressed)
                        );
                    }
                }
            }
        }
    }
    for message in messages {
        let send = tx.send(message);
        tokio::pin!(send);
        loop {
            tokio::select! {
                result = &mut send => {
                    result.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "event consumer closed"))?;
                    break;
                }
                // PRS_SOMEIP_00379: waiting for a slow event consumer must
                // not suspend unrelated incomplete TP assemblies' expiry.
                // Keep this one complete message until its bounded slot is
                // available; advancing the timer must not cancel its send.
                _ = expiry.tick() => reassembly.expire(origin.elapsed().as_millis() as u64),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    use std::time::Duration;
    fn identity() -> someipx_runtime::connections::Identity {
        someipx_runtime::connections::Identity {
            domain: "association-test".into(),
            services: Vec::new(),
            role: "event_multicast",
            transport: "udp",
            local: None,
            peer: Some("127.0.0.1:30500".parse().unwrap()),
            recoverable: true,
        }
    }
    #[tokio::test(flavor = "current_thread")]
    async fn blocked_event_delivery_does_not_suspend_tp_expiry_or_drop_complete_messages() {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget.clone(), 4, 40);
        let origin = tokio::time::Instant::now();
        let mut expiry = tokio::time::interval(Duration::from_millis(5));
        let (sender, mut receiver) = mpsc::channel(2);
        let connections = someipx_runtime::connections::Monitor::default();
        let tx = EventSender {
            tx: sender,
            wake: Rc::new(tokio::sync::Notify::new()),
            diagnostic: connections.register(identity()),
            readiness: Readiness::new(),
            source: "127.0.0.1:30500".parse().unwrap(),
        };
        let notification = |value| Message {
            service_id: 4660,
            method_id: 32770,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: vec![value].into(),
        };
        let partial = Message {
            method_id: 32769,
            message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
            payload: [1u32.to_be_bytes().as_slice(), &[9; 16]].concat().into(),
            ..notification(0)
        }
        .encode()
        .unwrap();
        enqueue_datagram(&partial, &mut reassembly, origin, &mut expiry, &tx)
            .await
            .unwrap();
        assert_eq!(reassembly.usage().0, 1);
        for value in [1, 2] {
            enqueue_datagram(
                &notification(value).encode().unwrap(),
                &mut reassembly,
                origin,
                &mut expiry,
                &tx,
            )
            .await
            .unwrap();
        }
        assert_eq!(receiver.len(), 2);
        let bytes = notification(3).encode().unwrap();
        {
            let waiting = enqueue_datagram(&bytes, &mut reassembly, origin, &mut expiry, &tx);
            tokio::pin!(waiting);
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut waiting)
                    .await
                    .is_err()
            );
            assert_eq!(receiver.len(), 2, "the consumer has not resumed");
            assert_eq!(
                budget.used(),
                3,
                "only the two queued messages and one blocked complete message may remain; the TP assembly must expire independently"
            );
            let first = receiver.recv().await.unwrap();
            assert_eq!(first.payload.as_ref(), &[1]);
            drop(first);
            tokio::time::timeout(Duration::from_secs(1), &mut waiting)
                .await
                .unwrap()
                .unwrap();
        }
        assert_eq!(reassembly.usage().0, 0);
        for value in [2, 3] {
            let message = receiver.recv().await.unwrap();
            assert_eq!(
                message.payload.as_ref(),
                &[value],
                "full messages retain order across backpressure"
            );
        }
        assert!(receiver.try_recv().is_err());
        assert_eq!(budget.used(), 0);
    }
    #[tokio::test(flavor = "current_thread")]
    async fn blocked_datagram_prefix_does_not_retime_its_partial_tp_tail() {
        let budget = someipx_wire::ByteBudget::new(1024);
        let mut reassembly = Reassembler::with_budget(budget.clone(), 4, 40);
        let origin = tokio::time::Instant::now();
        let mut expiry = tokio::time::interval(Duration::from_millis(5));
        let (sender, mut receiver) = mpsc::channel(2);
        let connections = someipx_runtime::connections::Monitor::default();
        let tx = EventSender {
            tx: sender,
            wake: Rc::new(tokio::sync::Notify::new()),
            diagnostic: connections.register(identity()),
            readiness: Readiness::new(),
            source: "127.0.0.1:30500".parse().unwrap(),
        };
        let message = Message {
            service_id: 4660,
            method_id: 32769,
            client_id: 0,
            session_id: 1,
            interface_version: 1,
            message_type: message_type::NOTIFICATION,
            return_code: 0,
            payload: vec![1].into(),
        };
        let mut bytes = Vec::new();
        for value in [1, 2, 3] {
            bytes.extend(
                Message {
                    payload: vec![value].into(),
                    ..message.clone()
                }
                .encode()
                .unwrap(),
            );
        }
        bytes.extend(
            Message {
                message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
                payload: [1u32.to_be_bytes().as_slice(), &[9; 16]].concat().into(),
                ..message.clone()
            }
            .encode()
            .unwrap(),
        );
        {
            let send = enqueue_datagram(&bytes, &mut reassembly, origin, &mut expiry, &tx);
            tokio::pin!(send);
            assert!(
                tokio::time::timeout(Duration::from_millis(80), &mut send)
                    .await
                    .is_err()
            );
            assert_eq!(
                budget.used(),
                3,
                "the tail assembly must expire even before the prefix is consumed"
            );
            assert_eq!(receiver.recv().await.unwrap().payload.as_ref(), &[1]);
            send.await.unwrap();
        }
        assert_eq!(reassembly.usage().0, 0);
        for value in [2, 3] {
            assert_eq!(receiver.recv().await.unwrap().payload.as_ref(), &[value]);
        }
        let last = Message {
            message_type: message_type::NOTIFICATION | message_type::TP_FLAG,
            payload: [16u32.to_be_bytes().as_slice(), &[8]].concat().into(),
            ..message
        }
        .encode()
        .unwrap();
        enqueue_datagram(&last, &mut reassembly, origin, &mut expiry, &tx)
            .await
            .unwrap();
        assert!(
            receiver.try_recv().is_err(),
            "the expired first segment cannot complete"
        );
    }
    #[tokio::test(flavor = "current_thread")]
    async fn readiness_waits_for_setup_and_is_revoked_before_receiver_cleanup() {
        tokio::task::LocalSet::new()
            .run_until(async {
                let address: SocketAddr = "127.0.0.1:30501".parse().unwrap();
                let (connected, connection) = tokio::sync::oneshot::channel();
                let (started, start) = tokio::sync::oneshot::channel();
                let (closed, close) = tokio::sync::oneshot::channel();
                let connections = someipx_runtime::connections::Monitor::default();
                let mut receiver = DatagramReceiver::launch(
                    &connections,
                    address,
                    Rc::new(tokio::sync::Notify::new()),
                    identity(),
                    move |local, tx| async move {
                        connection.await.unwrap();
                        local.set(Some(address));
                        tx.wake();
                        started.send(()).unwrap();
                        close.await.unwrap();
                        Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "closed after multicast setup",
                        ))
                    },
                );
                let readiness = receiver.readiness();
                assert!(
                    readiness.local_addr().is_none(),
                    "multicast setup must not advertise a usable endpoint"
                );
                connected.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(1), start)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(readiness.local_addr(), Some(address));
                closed.send(()).unwrap();
                tokio::time::timeout(Duration::from_secs(1), &mut receiver.task)
                    .await
                    .unwrap()
                    .unwrap();
                assert!(
                    readiness.local_addr().is_none(),
                    "ACK validation must see failure while Receiver is still retained"
                );
                assert!(receiver.local_addr().is_err());
                let (started, start) = tokio::sync::oneshot::channel();
                let receiver = DatagramReceiver::launch(
                    &connections,
                    address,
                    Rc::new(tokio::sync::Notify::new()),
                    identity(),
                    move |local, tx| async move {
                        local.set(Some(address));
                        tx.wake();
                        started.send(()).unwrap();
                        std::future::pending::<io::Result<()>>().await
                    },
                );
                let readiness = receiver.readiness();
                tokio::time::timeout(Duration::from_secs(1), start)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(readiness.local_addr(), Some(address));
                drop(receiver);
                assert!(
                    readiness.local_addr().is_none(),
                    "ownership removal revokes readiness before cancellation is polled"
                );
            })
            .await;
    }
}

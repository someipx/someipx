//! Explicit process-shared (`DaemonContext`) and reactor-local (`WorkerContext`)
//! state containers replacing process-global singletons and thread-local caches.
use crate::{
    async_gateway::GatewayRegistry, endpoint_pool::EndpointPool, host::HostMonitor,
    outbound::OutboundRegistry,
};
use parking_lot::Mutex;
#[cfg(unix)]
use someipx_ipc::Session;
use someipx_runtime::{Runtime, limits::MAX_REACTORS};
#[cfg(unix)]
use std::collections::HashMap;
#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Shared daemon resources owned explicitly by the daemon instance (or a single
/// isolated unit test) rather than process-wide static singletons.
pub struct DaemonContext {
    runtime: Arc<Runtime>,
    connections: someipx_runtime::connections::Monitor,
    client_ids: Arc<someipx_runtime::ClientIdPool>,
    host: Arc<HostMonitor>,
    endpoints: Arc<EndpointPool>,
    #[cfg(unix)]
    ipc_conn_rejections: someipx_observability::resource::KindRejectionTracker,
    worker_reports: Mutex<BTreeMap<usize, serde_json::Value>>,
    #[cfg(unix)]
    routers: Mutex<Option<Vec<tokio::sync::mpsc::Sender<crate::execution::Incoming>>>>,
    #[cfg(unix)]
    bindings: Mutex<HashMap<Session, crate::ipc_session::Binding>>,
    #[cfg(unix)]
    next_source: AtomicU64,
    #[cfg(unix)]
    next_multidomain_worker: AtomicUsize,
    next_gateway_generation: AtomicU64,
}

impl DaemonContext {
    pub fn new(runtime: Arc<Runtime>) -> Arc<Self> {
        let host = Arc::new(HostMonitor::new());
        let endpoints = Arc::new(EndpointPool::new(Arc::clone(&host)));
        Self::with_host_and_endpoints(runtime, host, endpoints)
    }

    pub fn with_host_and_endpoints(
        runtime: Arc<Runtime>,
        host: Arc<HostMonitor>,
        endpoints: Arc<EndpointPool>,
    ) -> Arc<Self> {
        let connections = runtime.connections();
        let client_ids = runtime.client_id_pool();
        Arc::new(Self {
            runtime,
            connections,
            client_ids,
            host,
            endpoints,
            #[cfg(unix)]
            ipc_conn_rejections: someipx_observability::resource::KindRejectionTracker::new(
                someipx_observability::resource::ResourceKind::DaemonIpcConnections,
            ),
            worker_reports: Mutex::new(BTreeMap::new()),
            #[cfg(unix)]
            routers: Mutex::new(None),
            #[cfg(unix)]
            bindings: Mutex::new(HashMap::new()),
            #[cfg(unix)]
            next_source: AtomicU64::new(1),
            #[cfg(unix)]
            next_multidomain_worker: AtomicUsize::new(0),
            next_gateway_generation: AtomicU64::new(1),
        })
    }

    #[inline]
    pub fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    pub fn connections(&self) -> &someipx_runtime::connections::Monitor {
        &self.connections
    }

    pub fn connection(
        &self,
        identity: someipx_runtime::connections::Identity,
    ) -> someipx_runtime::connections::Connection {
        self.connections.register(identity)
    }

    pub fn client_ids(&self) -> &Arc<someipx_runtime::ClientIdPool> {
        &self.client_ids
    }

    pub fn host(&self) -> &Arc<HostMonitor> {
        &self.host
    }

    pub fn endpoints(&self) -> &Arc<EndpointPool> {
        &self.endpoints
    }

    pub(crate) fn next_gateway_generation(&self) -> u64 {
        self.next_gateway_generation.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn report_worker(&self, index: usize, value: serde_json::Value) {
        self.worker_reports.lock().insert(index, value);
    }

    pub(crate) fn worker_reports(&self) -> BTreeMap<usize, serde_json::Value> {
        self.worker_reports.lock().clone()
    }

    #[cfg(unix)]
    pub(crate) fn ipc_conn_rejections(
        &self,
    ) -> &someipx_observability::resource::KindRejectionTracker {
        &self.ipc_conn_rejections
    }

    #[cfg(unix)]
    pub(crate) fn set_routers(
        &self,
        senders: Option<Vec<tokio::sync::mpsc::Sender<crate::execution::Incoming>>>,
    ) {
        *self.routers.lock() = senders;
    }

    #[cfg(unix)]
    pub(crate) fn worker_count(&self) -> usize {
        self.routers.lock().as_ref().map_or(1, Vec::len)
    }

    #[cfg(unix)]
    pub(crate) fn session_worker(&self, domain: Option<&str>) -> usize {
        let workers = self.worker_count();
        domain.map_or_else(
            || self.next_multidomain_worker.fetch_add(1, Ordering::Relaxed) % workers.max(1),
            |name| someipx_config::domain_worker(name, workers),
        )
    }

    #[cfg(unix)]
    pub(crate) fn handoff(
        &self,
        prepared: crate::ipc_session::PreparedSession,
        target: usize,
    ) -> Result<(), Box<crate::ipc_session::PreparedSession>> {
        let pool = self.routers.lock();
        let Some(senders) = pool.as_ref() else {
            return Err(Box::new(prepared));
        };
        let incoming = crate::execution::Incoming::Prepared(Box::new(prepared));
        match senders[target].try_send(incoming) {
            Ok(()) => Ok(()),
            Err(error) => match error.into_inner() {
                crate::execution::Incoming::Prepared(prepared) => Err(prepared),
                crate::execution::Incoming::Raw(..)
                | crate::execution::Incoming::UdpReceiver(_) => {
                    unreachable!()
                }
            },
        }
    }

    #[cfg(unix)]
    pub(crate) fn spawn_udp_receiver(
        &self,
        target: usize,
        task: crate::outbound::UdpReceiverTask,
    ) -> Result<(), Box<crate::outbound::UdpReceiverTask>> {
        let pool = self.routers.lock();
        let Some(senders) = pool.as_ref() else {
            return Err(Box::new(task));
        };
        let Some(sender) = senders.get(target) else {
            return Err(Box::new(task));
        };
        let incoming = crate::execution::Incoming::UdpReceiver(Box::new(task));
        match sender.try_send(incoming) {
            Ok(()) => Ok(()),
            Err(error) => match error.into_inner() {
                crate::execution::Incoming::UdpReceiver(task) => Err(task),
                crate::execution::Incoming::Raw(..) | crate::execution::Incoming::Prepared(_) => {
                    unreachable!()
                }
            },
        }
    }

    #[cfg(unix)]
    pub(crate) fn bindings(&self) -> &Mutex<HashMap<Session, crate::ipc_session::Binding>> {
        &self.bindings
    }

    #[cfg(unix)]
    pub(crate) fn next_source(&self) -> u64 {
        self.next_source.fetch_add(1, Ordering::Relaxed)
    }
}

#[derive(Default)]
struct WorkerTelemetry {
    logical_sessions: Cell<u64>,
    work: RefCell<BTreeMap<String, (u64, u64)>>,
}

/// Per-worker `!Send` execution context pinned to a single reactor `LocalSet`.
pub struct WorkerContext {
    worker_index: usize,
    daemon: Arc<DaemonContext>,
    outbound: OutboundRegistry,
    gateway: GatewayRegistry,
    udp_recv_batch: RefCell<Option<someipx_transport::datagram::UdpRecvBatch>>,
    telemetry: WorkerTelemetry,
    #[cfg(unix)]
    next_udp_receiver: Cell<usize>,
    #[cfg(all(test, unix))]
    latency_probe: Option<Rc<crate::host::latency::LatencyProbe>>,
}

impl WorkerContext {
    pub fn new(worker_index: usize, daemon: Arc<DaemonContext>) -> Rc<Self> {
        Rc::new(Self {
            worker_index: worker_index.min(MAX_REACTORS),
            daemon,
            outbound: OutboundRegistry::default(),
            gateway: GatewayRegistry::default(),
            udp_recv_batch: RefCell::new(None),
            telemetry: WorkerTelemetry::default(),
            #[cfg(unix)]
            next_udp_receiver: Cell::new(0),
            #[cfg(all(test, unix))]
            latency_probe: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(runtime: Arc<Runtime>) -> Rc<Self> {
        Self::new(0, DaemonContext::new(runtime))
    }

    #[cfg(all(test, unix))]
    pub(crate) fn for_test_with_latency_probe(
        daemon: Arc<DaemonContext>,
        probe: Rc<crate::host::latency::LatencyProbe>,
    ) -> Rc<Self> {
        Rc::new(Self {
            worker_index: 0,
            daemon,
            outbound: OutboundRegistry::default(),
            gateway: GatewayRegistry::default(),
            udp_recv_batch: RefCell::new(None),
            telemetry: WorkerTelemetry::default(),
            next_udp_receiver: Cell::new(0),
            latency_probe: Some(probe),
        })
    }

    #[cfg(unix)]
    pub(crate) fn next_udp_receiver_slot(&self) -> usize {
        let slot = self.next_udp_receiver.get();
        self.next_udp_receiver.set(slot.wrapping_add(1));
        slot
    }

    pub fn worker_index(&self) -> usize {
        self.worker_index
    }

    #[inline]
    pub fn shard_index(&self) -> usize {
        self.worker_index
            .min(self.daemon.runtime().shard_count().saturating_sub(1))
    }

    pub fn daemon(&self) -> &Arc<DaemonContext> {
        &self.daemon
    }

    #[inline]
    pub fn runtime(&self) -> &Arc<Runtime> {
        self.daemon.runtime()
    }

    pub fn host(&self) -> &Arc<HostMonitor> {
        self.daemon.host()
    }

    pub fn endpoints(&self) -> &Arc<EndpointPool> {
        self.daemon.endpoints()
    }

    pub fn connections(&self) -> &someipx_runtime::connections::Monitor {
        self.daemon.connections()
    }

    pub fn connection(
        &self,
        identity: someipx_runtime::connections::Identity,
    ) -> someipx_runtime::connections::Connection {
        self.daemon.connection(identity)
    }

    pub fn client_ids(&self) -> &Arc<someipx_runtime::ClientIdPool> {
        self.daemon.client_ids()
    }

    pub(crate) fn outbound(&self) -> &OutboundRegistry {
        &self.outbound
    }

    pub(crate) fn gateway(&self) -> &GatewayRegistry {
        &self.gateway
    }

    pub(crate) fn udp_recv_batch_cell(
        &self,
    ) -> &RefCell<Option<someipx_transport::datagram::UdpRecvBatch>> {
        &self.udp_recv_batch
    }

    /// Borrow the per-worker shared [`UdpRecvBatch`] for one synchronous
    /// receive/decode step. Using a closure guarantees the `RefMut` is never
    /// held across an `.await`.
    pub(crate) fn with_udp_recv_batch<R>(
        &self,
        f: impl FnOnce(&mut someipx_transport::datagram::UdpRecvBatch) -> R,
    ) -> R {
        let mut slot = self.udp_recv_batch.borrow_mut();
        let batch = slot.get_or_insert_with(someipx_transport::datagram::UdpRecvBatch::new);
        f(batch)
    }

    /// Counts actual decoded network work on the reactor executing it, not scheduler submissions.
    pub fn record_network(&self, domain: &str, payload_bytes: usize) {
        let mut work = self.telemetry.work.borrow_mut();
        if let Some(entry) = work.get_mut(domain) {
            entry.0 = entry.0.saturating_add(1);
            entry.1 = entry.1.saturating_add(payload_bytes as u64);
        } else {
            work.insert(domain.into(), (1, payload_bytes as u64));
        }
    }

    pub fn record_session(&self) {
        self.telemetry
            .logical_sessions
            .set(self.telemetry.logical_sessions.get().saturating_add(1));
    }

    pub fn publish_worker_report(&self) {
        let domains = self
            .telemetry
            .work
            .borrow()
            .iter()
            .map(|(domain, (messages, bytes))| {
                (
                    domain.clone(),
                    serde_json::json!({"decoded_messages": messages, "payload_bytes": bytes}),
                )
            })
            .collect::<BTreeMap<_, _>>();
        self.daemon.report_worker(
            self.worker_index,
            serde_json::json!({
                "thread": format!("{:?}", std::thread::current().id()),
                "domains": domains,
                "logical_sessions_started": self.telemetry.logical_sessions.get(),
                "thread_cpu_ns": someipx_platform::thread_cpu_time().ok().map(|time| time.as_nanos() as u64),
            }),
        );
    }

    #[cfg(all(test, unix))]
    pub(crate) fn record_latency_applied(&self) {
        if let Some(probe) = &self.latency_probe {
            probe.record_applied();
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn record_latency_writing(&self, message: &someipx_ipc::ServerMessage) {
        if let Some(probe) = &self.latency_probe {
            probe.record_writing(message);
        }
    }
}

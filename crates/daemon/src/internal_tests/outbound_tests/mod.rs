use super::*;
use std::{pin::Pin, task::Context};
fn test_ctx() -> Rc<WorkerContext> {
    let ctx = WorkerContext::for_test(std::sync::Arc::new(someipx_runtime::Runtime::new(1)));
    ctx.host().sample_interfaces().unwrap();
    ctx
}
fn definition(ctx: &Rc<WorkerContext>, port: u16) -> Definition {
    let text = format!(
        "schema_version=1\n[[domains]]\nname='d'\ninterface='test'\naddress='127.0.0.1'\n[[services]]\nudp_port={port}\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='udp'\n"
    );
    let doc = someipx_config::ConfigDocument::parse("test", &text).unwrap();
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    Definition {
        ctx: ctx.clone(),
        socket_buffers: doc.domains[0].socket_buffers,
        socket_qos: doc.domains[0].qos.udp(),
        tcp_keepalive: doc.domains[0].tcp_keepalive,
        multicast_ttl: doc.domains[0].multicast_ttl,
        network_interface: iface.into(),
        network_handle: ctx
            .host()
            .network_handle(iface, "127.0.0.1".parse().unwrap())
            .unwrap(),
        client_id_prefix: Default::default(),
        interface: doc.services[0].contract.clone(),
        target: SocketAddr::from(([127, 0, 0, 1], port)),
        local: "127.0.0.1:0".parse().unwrap(),
        tp_timeout_ms: doc.domains[0].tp_reassembly_timeout_ms,
        receive_return_code: crate::host::receive_return_code(&doc.domains[0]),
        budget: someipx_config::UDP_DATAGRAM_BUDGET,
        security: None,
        transport: Transport::Udp,
    }
}
fn client(ctx: &Rc<WorkerContext>, definition: Definition, next: u32) -> Outbound {
    let outbound = Outbound::new(
        ctx.clone(),
        crate::remote::Route::from_config(&someipx_config::ConsumedServiceConfig {
            static_subscription: None,
            contract: definition.interface.clone(),
            address: Some(definition.target.ip()),
        })
        .unwrap(),
        &someipx_config::Domain {
            socket_buffers: definition.socket_buffers,
            qos: Default::default(),
            tcp_keepalive: Default::default(),
            multicast_ttl: None,
            tp_separation_time_us: 0,
            protocol: Default::default(),
            name: "d".into(),
            interface: if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            }
            .into(),
            address: definition.local.ip(),

            client_id_prefix: Default::default(),
            discovery: None,
            tp_reassembly_timeout_ms: definition.tp_timeout_ms,
        },
        None,
    );
    let association = new_association(definition, next).unwrap();
    association
        .shared
        .members
        .write()
        .push(Arc::downgrade(&outbound.inner.service));
    outbound
        .inner
        .actors
        .borrow_mut()
        .insert(Transport::Udp, association);
    outbound
}

#[cfg(unix)]
struct OffloadTestHarness {
    ctx: Rc<WorkerContext>,
    stop_tx: tokio::sync::watch::Sender<bool>,
    pool: Option<crate::execution::WorkerPool>,
    configuration: Option<crate::Configuration>,
    config_worker: Option<crate::ConfigWorker>,
}

#[cfg(unix)]
impl OffloadTestHarness {
    fn start(workers: usize) -> Self {
        let runtime = std::sync::Arc::new(someipx_runtime::Runtime::with_shards(1, workers));
        let daemon = crate::context::DaemonContext::new(std::sync::Arc::clone(&runtime));
        let (configuration, config_worker) = crate::Configuration::new(
            someipx_config::ConfigStore::new(),
            std::sync::Arc::clone(&daemon),
        )
        .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let pool = crate::execution::WorkerPool::start(
            std::sync::Arc::clone(&daemon),
            configuration.clone(),
            crate::ipc_session::AdminPolicy::for_current_user(),
            true,
            stop_rx,
        )
        .unwrap();
        let ctx = crate::context::WorkerContext::new(0, std::sync::Arc::clone(&daemon));
        ctx.host().sample_interfaces().unwrap();
        Self {
            ctx,
            stop_tx,
            pool: Some(pool),
            configuration: Some(configuration),
            config_worker: Some(config_worker),
        }
    }

    fn outbound_for(&self, service_id: u16, port: u16, tp_separation_m1_us: u32) -> Outbound {
        self.outbound_with_events(service_id, port, tp_separation_m1_us, true)
    }

    fn outbound_rr_only(&self, service_id: u16, port: u16) -> Outbound {
        self.outbound_with_events(service_id, port, 0, false)
    }

    fn outbound_with_events(
        &self,
        service_id: u16,
        port: u16,
        tp_separation_m1_us: u32,
        with_udp_event: bool,
    ) -> Outbound {
        let iface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let events_section = if with_udp_event {
            "groups = [1]\n[[remote_services.events]]\nid = 32769\ntransport = \"udp\"\ngroups = [1]\n"
        } else {
            ""
        };
        let text = format!(
            r#"
schema_version = 1
[[domains]]
name = "d"
interface = "{iface}"
address = "127.0.0.1"
[[remote_services]]
domain = "d"
service_id = {service_id}
instance_id = 1
major = 1
address = "127.0.0.1"
udp_port = {port}
{events_section}[[remote_services.methods]]
id = 1
transport = "udp"
tp_separation_time_us = {tp_separation_m1_us}
[[remote_services.methods]]
id = 2
transport = "udp"
fire_and_forget = true
tp_separation_time_us = {tp_separation_m1_us}
[[remote_services.methods]]
id = 3
transport = "udp"
fire_and_forget = true
tp_separation_time_us = 0
"#
        );
        let doc = someipx_config::ConfigDocument::parse("offload-test", &text).unwrap();
        let domain = &doc.domains[0];
        let route = crate::remote::Route::from_config(&doc.remote_services[0]).unwrap();
        Outbound::new(self.ctx.clone(), route, domain, None)
    }

    fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(pool) = self.pool.take() {
            pool.join().unwrap();
        }
        drop(self.configuration.take());
        if let Some(worker) = self.config_worker.take() {
            worker.join().unwrap();
        }
    }
}

#[cfg(unix)]
fn udp_handle_of(outbound: &Outbound) -> UdpSocketHandle {
    outbound.inner.actors.borrow()[&Transport::Udp]
        .shared
        .last_udp
        .borrow()
        .clone()
        .expect("UDP handle recorded after connect")
}

#[cfg(unix)]
fn spawn_udp_echo_thread(
    socket: std::net::UdpSocket,
) -> (
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicUsize>,
    std::thread::JoinHandle<()>,
) {
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let count_bg = Arc::clone(&count);
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while !stop_bg.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok((n, from)) = socket.recv_from(&mut buf)
                && n >= 16
            {
                count_bg.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if buf[14] == message_type::REQUEST {
                    buf[14] = message_type::RESPONSE;
                    buf[15] = return_code::OK;
                    let _ = socket.send_to(&buf[..n], from);
                }
            }
        }
    });
    (stop, count, handle)
}

use ordinary_e2e::ordinary_prefix;

mod datagram_and_cancellation;
mod lifecycle_and_tls;
mod offload_direct_send;
mod offload_recovery_and_isolation;
mod ordinary_e2e;
mod tp_batch_and_pacing;

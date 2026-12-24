//! Inject an address observation, never a change on the host. Everything after
//! publication (worker, runtime, two IPC streams, real SDK callback) is live.
use super::*;
use someipx_sdk::{
    Application, Config, Instance, MethodResponse, MinorMatch, ReturnCode, ServiceAvailability,
    ServiceId, ServiceMatch,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
// Each measurement runs its daemon actors on one LocalSet. Other domains and
// test workers must never contribute timestamps to the current round.
#[derive(Default)]
pub(crate) struct LatencyProbe {
    applied: std::cell::Cell<Option<Instant>>,
    writing: std::cell::Cell<Option<Instant>>,
}
impl LatencyProbe {
    pub(crate) fn reset(&self) {
        self.applied.set(None);
        self.writing.set(None);
    }
    pub(crate) fn record_applied(&self) {
        self.applied.set(Some(Instant::now()));
    }
    pub(crate) fn record_writing(&self, message: &someipx_ipc::ServerMessage) {
        if matches!(message, someipx_ipc::ServerMessage::Event(someipx_ipc::Event::Service {
            service, discovered: false, ..
        }) if service.domain == "q04")
            && self.writing.get().is_none()
        {
            self.writing.set(Some(Instant::now()));
        }
    }
    pub(crate) fn applied(&self) -> Option<Instant> {
        self.applied.get()
    }
    pub(crate) fn writing(&self) -> Option<Instant> {
        self.writing.get()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn controlled_interface_loss_to_sdk_callback() {
    tokio::task::LocalSet::new().run_until(measure(false)).await;
}

#[tokio::test(flavor = "current_thread")]
async fn interface_loss_while_subscription_callbacks_are_busy() {
    tokio::task::LocalSet::new().run_until(measure(true)).await;
}

// Only user subscription callbacks wait here. The daemon, IPC reader, and
// measured discovery handler all run normally.
type CallbackGate = Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>;

async fn occupy_subscription_workers(
    app: &Application,
    token: &someipx_sdk::ServiceToken,
) -> CallbackGate {
    let gate: CallbackGate = Default::default();
    let (entered, mut entries) = mpsc::unbounded_channel();
    for event in [32769, 32770] {
        let (gate, entered, app, token) =
            (gate.clone(), entered.clone(), app.clone(), token.clone());
        tokio::task::spawn_blocking(move || {
            app.subscribe(
                &token,
                event,
                |_| {},
                move |_| {
                    let (lock, cv) = &*gate;
                    entered.send(event).ok();
                    drop(
                        cv.wait_timeout_while(
                            lock.lock().unwrap(),
                            Duration::from_secs(3),
                            |released| !*released,
                        )
                        .unwrap(),
                    );
                },
            )
        })
        .await
        .unwrap()
        .unwrap();
    }
    let mut active = std::collections::BTreeSet::new();
    tokio::time::timeout(Duration::from_secs(2), async {
        while active.len() < 2 {
            active.insert(entries.recv().await.unwrap());
        }
    })
    .await
    .expect("two subscription callbacks must be running before injection");
    gate
}

async fn measure(busy: bool) {
    let runtime = Arc::new(someipx_runtime::Runtime::new(123));
    let daemon_ctx = crate::context::DaemonContext::new(runtime);
    let probe = Rc::new(LatencyProbe::default());
    let ctx = crate::context::WorkerContext::for_test_with_latency_probe(
        Arc::clone(&daemon_ctx),
        Rc::clone(&probe),
    );
    let original = daemon_ctx.host().sample_interfaces().unwrap().interfaces;
    let iface = original
        .iter()
        .find(|i| i.address == std::net::Ipv4Addr::LOCALHOST && i.up)
        .unwrap();
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let groups = if busy { "groups=[1]\n" } else { "" };
    let mut config = format!(
        "schema_version=1\n[[domains]]\nname='q04'\ninterface='{}'\naddress='127.0.0.1'\n[[services]]\ndomain='q04'\nservice_id=300\ninstance_id=1\nmajor=1\n{groups}udp_port={port}\n[[services.methods]]\nid=1\ntransport='udp'\n",
        iface.interface
    );
    if busy {
        for event in [32769, 32770] {
            config.push_str(&format!(
                "[[services.events]]\nid={event}\ntransport='udp'\ngroups=[1]\n"
            ));
        }
    }
    let mut store = ConfigStore::new();
    store
        .attach(
            "test",
            vec![someipx_config::ConfigDocument::parse("q04", &config).unwrap()],
        )
        .unwrap();
    let (manager, config_worker) =
        crate::Configuration::new(store.clone(), Arc::clone(&daemon_ctx)).unwrap();
    let (stop, rx) = watch::channel(false);
    let (_cfg_tx, cfg_rx) = watch::channel(0u64);
    let actor = start(
        ctx.clone(),
        Rc::new(RefCell::new(store)),
        cfg_rx,
        rx.clone(),
    );
    let path = std::env::temp_dir().join(format!(
        "sx-q04-{}-{}.sock",
        std::process::id(),
        if busy { "busy" } else { "idle" }
    ));
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let _cleanup = crate::BoundSocketPath::capture(&path).unwrap();
    let accept_daemon = Arc::clone(&daemon_ctx);
    let accept_ctx = ctx.clone();
    let accept = tokio::task::spawn_local(async move {
        let mut listening = rx.clone();
        let mut sessions = tokio::task::JoinSet::new();
        let permits = Arc::new(tokio::sync::Semaphore::new(8));
        loop {
            let (socket, _) = tokio::select! {
                _ = listening.changed() => break,
                incoming = listener.accept() => incoming.unwrap(),
            };
            let permit = permits.clone().try_acquire_owned().unwrap();
            sessions.spawn_local(crate::ipc_session::run(
                socket,
                crate::execution::Admission::new(permit, Arc::clone(&accept_daemon)),
                accept_ctx.clone(),
                manager.clone(),
                crate::ipc_session::AdminPolicy::for_current_user(),
                false,
                rx.clone(),
            ));
        }
        while let Some(task) = sessions.join_next().await {
            task.unwrap();
        }
    });
    let app = Application::connect(&path, "q04", Config::from_toml(config).unwrap())
        .await
        .unwrap();
    let (send, mut notices) = mpsc::unbounded_channel();
    let service = ServiceId {
        service_id: 300,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let (app, watch) = tokio::task::spawn_blocking(move || {
        app.register_request_handler(service, 1, |r| {
            MethodResponse::response(ReturnCode::Ok, r.payload)
        })
        .unwrap();
        app.offer_service(service).unwrap();
        let watch = app
            .watch_service(
                ServiceMatch {
                    service_id: 300,
                    instance: Instance::Exact(1),
                    major: 1,
                    minor: MinorMatch::Exact(0),
                    domain: None,
                },
                move |notice| {
                    let at = Instant::now();
                    let _ = send.send((notice, at));
                },
            )
            .unwrap();
        (app, watch)
    })
    .await
    .unwrap();
    async fn next(
        rx: &mut mpsc::UnboundedReceiver<(ServiceAvailability, Instant)>,
        online: bool,
    ) -> (ServiceAvailability, Instant) {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let (notice, at) = rx.recv().await.unwrap();
                match notice {
                    ServiceAvailability::Failed(e) => panic!("watch failed: {e}"),
                    ServiceAvailability::Available(_) if online => return (notice, at),
                    ServiceAvailability::Unavailable(_) if !online => return (notice, at),
                    _ => {}
                }
            }
        })
        .await
        .expect("SDK callback deadline")
    }
    let (ServiceAvailability::Available(token), _) = next(&mut notices, true).await else {
        unreachable!()
    };
    let gate = if busy {
        Some(occupy_subscription_workers(&app, &token).await)
    } else {
        None
    };
    let mut down = original.clone();
    down.retain(|i| !(i.interface == iface.interface && i.address == iface.address));
    let (mut daemon, mut sdk) = (vec![], vec![]);
    let mut samples = Vec::new();
    for _ in 0..if busy { 1 } else { 100 } {
        probe.reset();
        let observation = down.clone();
        let start = Instant::now();
        let release = gate.as_ref().map(|gate| {
            let gate = gate.clone();
            tokio::spawn(async move {
                tokio::time::sleep_until((start + Duration::from_millis(350)).into()).await;
                let (lock, cv) = &*gate;
                *lock.lock().unwrap() = true;
                cv.notify_all();
            })
        });
        daemon_ctx.host().observe_for_test(observation);
        let (_, notified) = next(&mut notices, false).await;
        let applied = probe.applied().unwrap();
        let writing = probe.writing().unwrap();
        samples.push((
            (applied - start).as_micros(),
            (writing - applied).as_micros(),
            (notified - writing).as_micros(),
        ));
        daemon.push((applied - start).as_micros());
        sdk.push((notified - start).as_micros());
        if let Some(release) = release {
            release.await.unwrap();
        }
        daemon_ctx.host().observe_for_test(original.clone());
        next(&mut notices, true).await;
    }
    let peak = sdk
        .iter()
        .enumerate()
        .max_by_key(|(_, total)| *total)
        .unwrap()
        .0;
    let (apply, queue, delivery) = samples[peak];
    println!(
        "Q04 worst round={} apply_us={apply} writer_wait_us={queue} write_to_callback_us={delivery} total_us={}",
        peak + 1,
        sdk[peak]
    );
    if !busy {
        for (label, v) in [("daemon", &mut daemon), ("sdk", &mut sdk)] {
            v.sort_unstable();
            println!(
                "Q04 {label}: samples=100 p50_us={} p95_us={} p99_us={} max_us={}",
                v[49], v[94], v[98], v[99]
            );
            assert!(v[99] < 200_000, "controlled {label} exceeded 200 ms");
        }
    } else {
        assert!(
            sdk[0] < 200_000,
            "two subscription callbacks delayed discovery: {} us",
            sdk[0]
        );
    }
    app.stop_watch_service(&watch).unwrap();
    app.shutdown().await.unwrap();
    stop.send(true).unwrap();
    actor.await.unwrap();
    accept.await.unwrap();
    config_worker.join().unwrap();
    daemon_ctx.endpoints().prepare(&Default::default()).unwrap();
}

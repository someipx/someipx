#![allow(unused_imports)]
use super::*;
use crate::engine::test_support::Peer;
use someipx_ipc::{Request, ServerMessage, Session};
use std::{collections::HashMap, os::unix::net::UnixListener};

const TEST_WAIT: Duration = Duration::from_secs(3);

fn service() -> ServiceId {
    ServiceId {
        service_id: 4660,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}
fn field() -> FieldAccessors {
    FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(32770),
    }
}
fn register_field(app: &Application) -> Result<(), Error> {
    app.register_field(
        service(),
        field(),
        Some(vec![42].into()),
        Some(Setter::new(|request| {
            MethodResponse::response(crate::ReturnCode::Ok, request.payload)
        })),
    )
}
fn respond(peer: &mut Peer, id: u64, result: Result<Reply, Error>) {
    peer.write(&ServerMessage::Result {
        id,
        result: result.map_err(|e| e.to_ipc()),
    });
}
struct Mock {
    app: Application,
    path: PathBuf,
    join: Option<std::thread::JoinHandle<()>>,
}
impl Mock {
    fn start(
        timeout: Duration,
        mut action: impl FnMut(&mut Peer, Request) + Send + 'static,
    ) -> Self {
        static IDS: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "sx-management-{}-{}.sock",
            std::process::id(),
            IDS.fetch_add(1, Ordering::Relaxed)
        ));
        let listener = UnixListener::bind(&path).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
        let join = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            let mut peer = Peer::accept(
                &listener,
                Session {
                    boot: 1,
                    id: 2,
                    generation: 3,
                },
            );
            while let Ok(request) = peer.read() {
                if matches!(
                    request.command,
                    Command::Close | Command::RequireServiceTokens
                ) {
                    let close = matches!(request.command, Command::Close);
                    respond(&mut peer, request.id, Ok(Reply::Accepted));
                    if close {
                        break;
                    }
                } else {
                    action(&mut peer, request);
                }
            }
        });
        ready_rx.recv_timeout(TEST_WAIT).unwrap();
        let config = Config::from_toml(include_str!("../../../../../examples/sdk-example.toml"))
            .unwrap()
            .with_control_timeout(timeout)
            .unwrap();
        let app = Application::connect_blocking(&path, "management-test", config).unwrap();
        Self {
            app,
            path,
            join: Some(join),
        }
    }
}
impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.app.shutdown_blocking();
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
        std::fs::remove_file(&self.path).unwrap();
    }
}
#[derive(Default)]
struct Registry {
    next: u64,
    live: HashMap<u64, String>,
    releases: Vec<u64>,
}
impl Registry {
    fn execute(&mut self, command: &Command) -> Result<Reply, Error> {
        let kind = match command {
            Command::RegisterField { .. } => Some("field".to_owned()),
            Command::RegisterMethod { method, .. } => Some(format!("method-{method}")),
            Command::RegisterEvent { event, .. } => Some(format!("event-{event}")),
            Command::Provide { .. } => Some("offer".to_owned()),
            Command::AcquireService { .. } => Some("token".to_owned()),
            Command::SubscribeWithToken { .. } => Some("subscription".to_owned()),
            _ => None,
        };
        if let Some(kind) = kind {
            if kind != "offer" && self.live.values().any(|existing| *existing == kind) {
                return Err(err(ErrorCode::Conflict, "resource still owned"));
            }
            self.next += 1;
            self.live.insert(self.next, kind);
            return Ok(Reply::Handle { handle: self.next });
        }
        if let Command::Release { handle } = command {
            self.releases.push(*handle);
            if self.live.remove(handle).is_none() {
                return Err(err(ErrorCode::AlreadyReleased, "resource already removed"));
            }
        }
        Ok(Reply::Accepted)
    }
}
fn eventually(mut condition: impl FnMut() -> bool) {
    let end = Instant::now() + TEST_WAIT;
    while !condition() {
        assert!(Instant::now() < end, "condition did not become true");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn manual_token(app: &Application) -> ServiceToken {
    let interface = app.interface(service()).unwrap().1;
    let handle = app
        .handle(Command::AcquireService {
            service: key(service(), interface),
            minor: 0,
        })
        .unwrap();
    let local_id = next_token_local_id();
    let token = ServiceToken(Arc::new(Token {
        callbacks: Arc::new(CallbackTracker::default()),
        watched: false,
        owner: app.inner.identity,
        local_id,
        session: app.inner.client().session(),
        handle,
        service: service(),
        interface: service(),
        alive: AtomicBool::new(true),
        daemon_released: AtomicBool::new(false),
    }));
    app.inner.book.lock().tokens.insert(local_id, token.clone());
    token
}

mod resource_lifecycle;
mod subscriptions_and_shutdown;

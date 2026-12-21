// The ETS client has a discovery interest while active, and a second, timed
// interest while subscribed. Withdrawing an Offer invalidates the old token;
// the SDK supplies a fresh token to the same observer on the next Offer.
use super::*;
use std::sync::{
    Mutex,
    mpsc::{Receiver, RecvTimeoutError, SyncSender},
};

enum Control {
    Mode(bool, u8),
    Subscribe(u32, u32),
    Close,
}

#[derive(Clone)]
pub(super) struct Client {
    tx: SyncSender<Control>,
    value: Arc<Mutex<(u64, [u8; 3])>>,
}

impl Client {
    pub(super) fn start(app: Application, event: u16) -> (Self, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::sync_channel(8);
        let value = Arc::new(Mutex::new((0, [0; 3])));
        let worker_value = value.clone();
        let worker = std::thread::spawn(move || run(app, event, worker_value, rx));
        (Self { tx, value }, worker)
    }
    pub(super) fn close(&self) {
        self.tx.send(Control::Close).unwrap();
    }
    pub(super) fn handle(&self, id: u16, raw: &[u8]) -> MethodResponse {
        let command = match (id, raw) {
            (47 | 48, [delay]) if *delay <= 3 => Control::Mode(id == 47, *delay),
            (50, bytes) if bytes.len() == 8 => {
                let delay = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                let duration = u32::from_be_bytes(bytes[4..].try_into().unwrap());
                if delay > 3 || duration > 30 {
                    return MethodResponse::error(ReturnCode::NotOk, Vec::new());
                }
                Control::Subscribe(delay, duration)
            }
            (59..=61, []) => {
                return MethodResponse::response(
                    ReturnCode::Ok,
                    vec![self.value.lock().unwrap().1[usize::from(id - 59)]],
                );
            }
            _ => return MethodResponse::error(ReturnCode::MalformedMessage, Vec::new()),
        };
        if self.tx.try_send(command).is_err() {
            return MethodResponse::error(ReturnCode::NotReady, Vec::new());
        }
        MethodResponse::response(ReturnCode::Ok, Vec::new())
    }
}
fn query() -> ServiceMatch {
    ServiceMatch {
        service_id: 0x0101,
        instance: Instance::Exact(244),
        major: 1,
        minor: MinorMatch::Exact(0),
        domain: None,
    }
}
fn run(app: Application, event: u16, value: Arc<Mutex<(u64, [u8; 3])>>, rx: Receiver<Control>) {
    let mut mode = None;
    let mut subscribed: Option<(someipx_sdk::Watch, Instant)> = None;
    let stop_subscription = |w: &mut Option<(someipx_sdk::Watch, Instant)>| {
        if let Some((watch, _)) = w.take() {
            value.lock().unwrap().0 += 1;
            app.stop_watch_service(&watch).unwrap();
        }
    };
    loop {
        let command = if let Some((_, end)) = &subscribed {
            match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok(c) => c,
                Err(RecvTimeoutError::Timeout) => {
                    stop_subscription(&mut subscribed);
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => Control::Close,
            }
        } else {
            rx.recv().unwrap_or(Control::Close)
        };
        match command {
            Control::Mode(true, delay) => {
                std::thread::sleep(Duration::from_secs(delay.into()));
                if mode.is_none() {
                    mode = Some(app.watch_service(query(), |_| {}).unwrap());
                }
            }
            Control::Mode(false, delay) => {
                std::thread::sleep(Duration::from_secs(delay.into()));
                stop_subscription(&mut subscribed);
                if let Some(w) = mode.take() {
                    app.stop_watch_service(&w).unwrap();
                }
            }
            Control::Subscribe(delay, duration) if mode.is_some() => {
                std::thread::sleep(Duration::from_secs(delay.into()));
                stop_subscription(&mut subscribed);
                if duration == 0 {
                    continue;
                }
                let generation = value.lock().unwrap().0;
                let client = app.clone();
                let received = value.clone();
                let watch = app
                    .watch_service(query(), move |availability| {
                        if let ServiceAvailability::Available(token) = availability {
                            let state = received.clone();
                            client
                                .subscribe(
                                    &token,
                                    event,
                                    move |notification| {
                                        let mut state = state.lock().unwrap();
                                        if state.0 == generation {
                                            let [byte] = notification.payload.as_slice() else {
                                                panic!("ETS event width")
                                            };
                                            state.1[match event {
                                                0x8003 => 0,
                                                0x8001 => 1,
                                                0x800b => 2,
                                                _ => unreachable!(),
                                            }] = *byte;
                                        }
                                    },
                                    |_| {},
                                )
                                .unwrap();
                        }
                    })
                    .unwrap();
                subscribed = Some((watch, Instant::now() + Duration::from_secs(duration.into())));
            }
            Control::Subscribe(..) => {}
            Control::Close => {
                stop_subscription(&mut subscribed);
                if let Some(w) = mode.take() {
                    app.stop_watch_service(&w).unwrap();
                }
                break;
            }
        }
    }
}

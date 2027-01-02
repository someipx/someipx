use super::*;
use someipx_ipc::ErrorCode;
fn command(
    runtime: &someipx_runtime::Runtime,
    session: &someipx_runtime::SessionHandle,
    sequence: &mut u64,
    command: Command,
    replies: &mut someipx_runtime::RuntimeReceiver,
) -> Reply {
    *sequence += 1;
    runtime.handle(
        session,
        Request {
            id: *sequence,
            session: Some(**session),
            command,
        },
    );
    loop {
        match replies.try_recv().expect("command result") {
            ServerMessage::Result { id, result } if id == *sequence => return result.unwrap(),
            _ => {}
        }
    }
}
fn notification(payload: Vec<u8>) -> Message {
    Message {
        service_id: 4660,
        method_id: 32769,
        client_id: 0,
        session_id: 1,
        interface_version: 1,
        message_type: message_type::NOTIFICATION,
        return_code: 0,
        payload: payload.into(),
    }
}
fn publication_fixture(
    service: ServiceKey,
) -> (
    someipx_runtime::Runtime,
    someipx_runtime::SessionHandle,
    u64,
    u64,
    someipx_runtime::PublicationValidity,
) {
    let runtime = someipx_runtime::Runtime::new(1);
    let (tx, mut replies) = runtime_channel(64);
    let session = runtime.attach("publication-owner".into(), tx).unwrap();
    let mut sequence = 0;
    let Reply::Handle { handle: publisher } = command(
        &runtime,
        &session,
        &mut sequence,
        Command::RegisterEvent {
            service: service.clone(),
            event: 32769,
        },
        &mut replies,
    ) else {
        panic!()
    };
    let Reply::Handle { handle: offer } = command(
        &runtime,
        &session,
        &mut sequence,
        Command::Provide {
            service: service.clone(),
        },
        &mut replies,
    ) else {
        panic!()
    };
    command(
        &runtime,
        &session,
        &mut sequence,
        Command::Publish {
            handle: publisher,
            payload: vec![7].into(),
            wire_prefix: None,
        },
        &mut replies,
    );
    let publication = runtime
        .take_network_publications(&service.domain, usize::MAX, usize::MAX)
        .0
        .pop()
        .unwrap();
    (runtime, session, publisher, offer, publication.validity)
}
fn enqueue_publication(writer: &Writer, publication: someipx_runtime::NetworkPublication) {
    writer
        .send(
            vec![publication.payload.as_slice().to_vec()],
            "127.0.0.1:1".parse().unwrap(),
            WriteScope::Publication(publication.validity, Vec::new()),
        )
        .unwrap();
}
struct RecordedDatagrams {
    messages: RefCell<Vec<Message>>,
    limit: usize,
}
impl DatagramWrite for RecordedDatagrams {
    async fn send(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
        if self.messages.borrow().len() >= self.limit {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected send failure",
            ));
        }
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Ok(bytes.len())
    }
}
struct TargetedDatagrams {
    first_error: Cell<Option<io::ErrorKind>>,
    sent: RefCell<Vec<(SocketAddr, Message)>>,
}
impl DatagramWrite for TargetedDatagrams {
    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        if let Some(kind) = self.first_error.take() {
            return Err(io::Error::new(kind, "injected OS send_to result"));
        }
        self.sent.borrow_mut().push((
            target,
            Message::decode(bytes, usize::MAX, Default::default()).unwrap(),
        ));
        Ok(bytes.len())
    }
}
fn counted_failure(count: &Rc<Cell<usize>>) -> NotificationFailure {
    let live = count.clone();
    let count = count.clone();
    NotificationFailure {
        valid: Rc::new(move || live.get() == 0),
        fail: Rc::new(move || count.set(count.get() + 1)),
        signals: Vec::new(),
    }
}
struct FastDatagrams {
    messages: RefCell<Vec<Message>>,
    attempts: Cell<usize>,
    block_at: Option<usize>,
    waits: Cell<usize>,
    resumed: tokio::sync::Notify,
}
impl DatagramWrite for FastDatagrams {
    fn try_send(&self, bytes: &[u8], _: SocketAddr) -> Option<io::Result<usize>> {
        let attempt = self.attempts.get();
        self.attempts.set(attempt + 1);
        if self.block_at == Some(attempt) {
            return Some(Err(io::ErrorKind::WouldBlock.into()));
        }
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Some(Ok(bytes.len()))
    }
    async fn send(&self, bytes: &[u8], _: SocketAddr) -> io::Result<usize> {
        self.waits.set(self.waits.get() + 1);
        self.resumed.notified().await;
        self.messages
            .borrow_mut()
            .push(Message::decode(bytes, usize::MAX, Default::default()).unwrap());
        Ok(bytes.len())
    }
}

mod fanout_and_protocol;
mod ingress_and_pacing;
mod withdrawal_and_tls;
mod writer_and_session;

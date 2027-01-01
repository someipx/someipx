//! Canonical authenticated peers for SDK transport tests.
use crate::engine::*;
use std::{
    io::{Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    time::{Duration, Instant},
};
pub(crate) struct Peer {
    pub control: UnixStream,
    pub data: UnixStream,
}
impl Peer {
    pub fn accept(listener: &UnixListener, session: Session) -> Self {
        let (mut control, _) = listener.accept().unwrap();
        let request: Request = read_frame(&mut control, MAX_FRAME).unwrap();
        assert!(matches!(request.command, Command::Attach { .. }));
        write_frame(
            &mut control,
            &ServerMessage::Result {
                id: request.id,
                result: Ok(Reply::BindRequired {
                    session,
                    credential: "test-binding".into(),
                }),
            },
            MAX_FRAME,
        )
        .unwrap();
        let (mut data, _) = listener.accept().unwrap();
        let binding: Request = read_frame(&mut data, MAX_FRAME).unwrap();
        assert!(
            matches!(binding.command, Command::BindData { session: s, ref credential } if s == session && credential == "test-binding")
        );
        let frame = encode_frame(
            &ServerMessage::Result {
                id: binding.id,
                result: Ok(Reply::Accepted),
            },
            Lane::Data,
            MAX_FRAME,
        )
        .unwrap();
        for bytes in [frame.head(), &frame.payload[..]] {
            data.write_all(bytes).unwrap();
        }
        write_frame(
            &mut control,
            &ServerMessage::Result {
                id: request.id,
                result: Ok(Reply::Attached {
                    session,
                    e2e_client_ids: Default::default(),
                    local_client_id: 0,
                }),
            },
            MAX_FRAME,
        )
        .unwrap();
        Self { control, data }
    }
    pub fn read(&mut self) -> std::io::Result<Request> {
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            for stream in [&mut self.control, &mut self.data] {
                stream.set_nonblocking(true)?;
                let mut first = [0];
                match stream.read(&mut first) {
                    Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
                    Ok(_) => {
                        stream.set_nonblocking(false)?;
                        stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                        return read_frame(&mut (&first[..]).chain(stream), MAX_FRAME);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
            }
            if Instant::now() >= end {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    pub fn try_write(&mut self, message: &ServerMessage) -> std::io::Result<()> {
        let stream = if message.expected_lane() == Lane::Data {
            &mut self.data
        } else {
            &mut self.control
        };
        stream.set_nonblocking(false)?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        write_frame(stream, message, MAX_FRAME)
    }
    pub fn write(&mut self, message: &ServerMessage) {
        self.try_write(message).unwrap();
    }
}
pub(crate) async fn accept_async(
    listener: &tokio::net::UnixListener,
    session: Session,
) -> (tokio::net::UnixStream, tokio::net::UnixStream) {
    let (mut control, _) = listener.accept().await.unwrap();
    let request: Request = read_frame_async(&mut control, MAX_FRAME).await.unwrap();
    write_frame_async(
        &mut control,
        &ServerMessage::Result {
            id: request.id,
            result: Ok(Reply::BindRequired {
                session,
                credential: "test-binding".into(),
            }),
        },
        MAX_FRAME,
    )
    .await
    .unwrap();
    let (mut data, _) = listener.accept().await.unwrap();
    let binding: Request = read_frame_async(&mut data, MAX_FRAME).await.unwrap();
    assert!(matches!(binding.command, Command::BindData { session: s, .. } if s == session));
    write_message_async(
        &mut data,
        &ServerMessage::Result {
            id: binding.id,
            result: Ok(Reply::Accepted),
        },
        Lane::Data,
        MAX_FRAME,
    )
    .await
    .unwrap();
    write_frame_async(
        &mut control,
        &ServerMessage::Result {
            id: request.id,
            result: Ok(Reply::Attached {
                session,
                e2e_client_ids: Default::default(),
                local_client_id: 0,
            }),
        },
        MAX_FRAME,
    )
    .await
    .unwrap();
    (control, data)
}

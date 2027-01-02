//! Test-only datagram socket gate and direct job flush helpers for gateway unit tests.

use super::writer::{WriteJob, write_stream_job};
use super::writer_datagram::{DatagramWrite, write_datagram_job};
use std::{cell::Cell, io, net::SocketAddr, rc::Rc};
use tokio::io::AsyncWrite;

#[derive(Clone)]
pub(crate) struct GatedDatagramSocket {
    socket: Rc<tokio::net::UdpSocket>,
    pass_immediate: Rc<Cell<usize>>,
    released: Rc<Cell<bool>>,
    release_notify: Rc<tokio::sync::Notify>,
    entered_send: Rc<Cell<usize>>,
    retire_on_cancel: bool,
}

impl GatedDatagramSocket {
    pub(crate) async fn bind_gated(
        pass_immediate: usize,
        retire_on_cancel: bool,
    ) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        if pass_immediate > 0 {
            socket.writable().await?;
        }
        Ok(Self {
            socket: Rc::new(socket),
            pass_immediate: Rc::new(Cell::new(pass_immediate)),
            released: Rc::new(Cell::new(false)),
            release_notify: Rc::new(tokio::sync::Notify::new()),
            entered_send: Rc::new(Cell::new(0)),
            retire_on_cancel,
        })
    }

    pub(crate) fn entered_send(&self) -> usize {
        self.entered_send.get()
    }

    pub(crate) fn release(&self) {
        self.released.set(true);
        self.release_notify.notify_waiters();
    }
}

impl DatagramWrite for GatedDatagramSocket {
    fn try_send(&self, bytes: &[u8], target: SocketAddr) -> Option<io::Result<usize>> {
        let remaining = self.pass_immediate.get();
        if remaining > 0 {
            self.pass_immediate.set(remaining - 1);
            return Some(self.socket.try_send_to(bytes, target));
        }
        if !self.released.get() {
            return Some(Err(io::Error::from(io::ErrorKind::WouldBlock)));
        }
        Some(self.socket.try_send_to(bytes, target))
    }

    async fn send(&self, bytes: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.entered_send.set(self.entered_send.get() + 1);
        while !self.released.get() {
            self.release_notify.notified().await;
        }
        self.socket.send_to(bytes, target).await
    }

    fn cancellation_retires(&self) -> bool {
        self.retire_on_cancel
    }
}

pub(crate) async fn flush_datagram_job_for_test(mut job: WriteJob) -> io::Result<()> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    write_datagram_job(&socket, &mut job, &mut Vec::new()).await
}

pub(crate) async fn flush_datagram_job_with_gate_for_test(
    mut job: WriteJob,
    socket: &GatedDatagramSocket,
) -> io::Result<()> {
    write_datagram_job(socket, &mut job, &mut Vec::new()).await
}

pub(crate) async fn flush_stream_job_for_test<W: AsyncWrite + Unpin>(
    write: &mut W,
    mut job: WriteJob,
) -> io::Result<()> {
    write_stream_job(write, &mut job, false).await
}

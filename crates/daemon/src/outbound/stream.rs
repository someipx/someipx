//! Outbound plain-TCP and TLS stream reader/writer tasks.

use super::{
    ClientId, Connection, Event, Readiness, SendJob, failure, pending_key_of, protocol, while_bound,
};
use crate::stream_send::{RcTcpStream, write_frame_from};
use someipx_runtime::limits::*;
use someipx_wire::TcpDecoder;
use std::{cell::Cell, io, net::SocketAddr, rc::Rc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    task::JoinSet,
    time::Instant,
};

async fn decode_and_forward_stream_chunk(
    decoder: &mut TcpDecoder,
    chunk: &[u8],
    reader_tx: &mpsc::Sender<Event>,
    reader_diagnostic: &someipx_runtime::connections::Connection,
    reader_readiness: &Readiness,
) -> bool {
    let received_at = Instant::now();
    match decoder.push(chunk) {
        Ok(messages) => {
            for message in messages {
                let event = Event::Message(message, received_at);
                match reader_tx.try_send(event) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(event)) => {
                        if reader_tx.send(event).await.is_err() {
                            return false;
                        }
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return false,
                }
            }
            true
        }
        Err(e) => {
            for message in decoder.take_valid_prefix() {
                if reader_tx
                    .send(Event::Message(message, received_at))
                    .await
                    .is_err()
                {
                    return false;
                }
            }
            reader_diagnostic.decode_failure(&e);
            reader_readiness.fail(io::ErrorKind::InvalidData, &e.to_string());
            let _ = reader_tx.send(Event::Failed(protocol(e))).await;
            false
        }
    }
}

async fn write_stream_job<W: AsyncWrite + Unpin>(
    write: &mut W,
    tcp_direct: Option<&tokio::net::TcpStream>,
    job: &SendJob,
) -> io::Result<()> {
    let header = job.message.encode_header().map_err(protocol)?;
    let total = 16 + job.message.payload.len();
    let mut offset = job.stream_offset;
    if let Some(tcp) = tcp_direct
        && offset < total
        && job.binding.binding_current()
    {
        let parts = if offset < 16 {
            [
                io::IoSlice::new(&header[offset..]),
                io::IoSlice::new(&job.message.payload),
            ]
        } else {
            [
                io::IoSlice::new(&[]),
                io::IoSlice::new(&job.message.payload[offset - 16..]),
            ]
        };
        let active = if offset < 16 && !job.message.payload.is_empty() {
            &parts[..]
        } else if offset < 16 {
            &parts[..1]
        } else {
            &parts[1..]
        };
        loop {
            match tcp.try_write_vectored(active) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial stream write",
                    ));
                }
                Ok(n) => {
                    offset += n;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
    }
    if offset >= total {
        return Ok(());
    }
    tokio::time::timeout_at(
        job.deadline,
        while_bound(
            &job.binding,
            write_frame_from(write, &header, &job.message.payload, offset),
        ),
    )
    .await
    .map_err(|_| failure(io::ErrorKind::TimedOut, "stream send deadline"))
    .and_then(|v| v)
}

async fn stream_halves_inner<R: AsyncRead + Unpin + 'static, W: AsyncWrite + Unpin + 'static>(
    mut read: R,
    mut write: W,
    tcp_direct: Option<Rc<tokio::net::TcpStream>>,
    hold_client: Option<Rc<ClientId>>,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let readiness = Readiness::new();
    readiness.local.set(local);
    readiness.active.set(true);
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, mut jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    let reader_tx = tx.clone();
    let reader_readiness = readiness.clone();
    let reader_diagnostic = diagnostic.clone();
    let reader_client = hold_client.clone();
    tasks.spawn_local(async move {
        let _hold_client = reader_client;
        let mut bytes = vec![0u8; TCP_READ_BYTES];
        let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
        loop {
            match read.read(&mut bytes).await {
                Ok(0) => {
                    reader_readiness.fail(io::ErrorKind::UnexpectedEof, "remote stream closed");
                    let _ = reader_tx
                        .send(Event::Failed(failure(
                            io::ErrorKind::UnexpectedEof,
                            "remote stream closed",
                        )))
                        .await;
                    break;
                }
                Ok(n) => {
                    if !decode_and_forward_stream_chunk(
                        &mut decoder,
                        &bytes[..n],
                        &reader_tx,
                        &reader_diagnostic,
                        &reader_readiness,
                    )
                    .await
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    reader_readiness.fail(e.kind(), &e.to_string());
                    let _ = reader_tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
    });
    let busy = writer_busy.clone();
    let writer_readiness = readiness.clone();
    let writer_tcp = tcp_direct.clone();
    tasks.spawn_local(async move {
        let _hold_client = hold_client;
        while let Some(job) = jobs.recv().await {
            if job.stream_offset == 0 && (job.cancelled.get() || Instant::now() >= job.deadline) {
                continue;
            }
            busy.set(true);
            let result = write_stream_job(&mut write, writer_tcp.as_deref(), &job).await;
            busy.set(false);
            match result {
                Ok(()) => {
                    // PRS_SOMEIP_00928: commit the fact before awaiting the
                    // event queue; the reader may enqueue a response first.
                    job.mark_written();
                    if job.ff
                        && tx
                            .send(Event::Sent(pending_key_of(&job.message), job.job_id))
                            .await
                            .is_err()
                    {
                        break;
                    }
                }
                Err(e) => {
                    writer_readiness.fail(e.kind(), &e.to_string());
                    let _ = tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
        let _ = write.shutdown().await;
    });
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: tcp_direct,
        client: None,
        budget: usize::MAX,
        diagnostic,
        readiness,
    }
}

pub(super) async fn plain_tcp(
    socket: tokio::net::TcpStream,
    client: Rc<ClientId>,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let stream = Rc::new(socket);
    stream_halves_inner(
        RcTcpStream(stream.clone()),
        RcTcpStream(stream.clone()),
        Some(stream),
        Some(client),
        diagnostic,
        local,
        receive_return_code,
    )
    .await
}

#[cfg(test)]
pub(super) async fn stream<S: AsyncRead + AsyncWrite + Unpin + 'static>(
    socket: S,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let (read, write) = tokio::io::split(socket);
    stream_halves(read, write, diagnostic, local, receive_return_code).await
}

pub(super) async fn stream_halves<
    R: AsyncRead + Unpin + 'static,
    W: AsyncWrite + Unpin + 'static,
>(
    read: R,
    write: W,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    stream_halves_inner(
        read,
        write,
        None,
        None,
        diagnostic,
        local,
        receive_return_code,
    )
    .await
}

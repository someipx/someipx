//! Outbound plain-TCP and TLS stream reader/writer tasks.

use super::{
    ClientId, Connection, Event, Readiness, SendJob, failure, pending_key_of, protocol, while_bound,
};
use crate::stream_send::RcTcpWrite;
use someipx_runtime::limits::*;
use someipx_wire::TcpDecoder;
use std::{cell::Cell, io, net::SocketAddr, rc::Rc};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    task::JoinSet,
    time::Instant,
};

async fn write_stream_from<W: AsyncWrite + Unpin>(
    write: &mut W,
    header: &[u8; 16],
    payload: &[u8],
    offset: usize,
) -> io::Result<()> {
    if offset == 0 {
        return crate::stream_send::write_frame(write, header, payload).await;
    }
    if offset < 16 {
        let mut h = offset;
        let mut p = 0usize;
        while h < 16 || p < payload.len() {
            let written = if h < 16 && p < payload.len() {
                write
                    .write_vectored(&[
                        io::IoSlice::new(&header[h..]),
                        io::IoSlice::new(&payload[p..]),
                    ])
                    .await?
            } else if h < 16 {
                write.write(&header[h..]).await?
            } else {
                write.write(&payload[p..]).await?
            };
            if written == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial stream write",
                ));
            }
            let take = written.min(16 - h);
            h += take;
            p += written - take;
        }
        return Ok(());
    }
    let tail = &payload[offset - 16..];
    if !tail.is_empty() {
        write.write_all(tail).await?;
    }
    Ok(())
}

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

async fn run_plain_tcp_reader(
    read_stream: Rc<tokio::net::TcpStream>,
    _client: Rc<ClientId>,
    reader_tx: mpsc::Sender<Event>,
    reader_readiness: Readiness,
    reader_diagnostic: someipx_runtime::connections::Connection,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) {
    let mut bytes = vec![0u8; TCP_READ_BYTES];
    let mut decoder = TcpDecoder::new(someipx_ipc::IPC_QUEUE_BYTES, receive_return_code);
    loop {
        let read_result = loop {
            match read_stream.try_read(&mut bytes) {
                Ok(n) => break Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(e) = read_stream.readable().await {
                        break Err(e);
                    }
                }
                Err(e) => break Err(e),
            }
        };
        match read_result {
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
            Err(e) => {
                reader_readiness.fail(e.kind(), &e.to_string());
                let _ = reader_tx.send(Event::Failed(e)).await;
                break;
            }
        }
    }
}

async fn write_plain_tcp_job(write: &mut RcTcpWrite, job: &SendJob) -> io::Result<()> {
    let header = job.message.encode_header().map_err(protocol)?;
    let total = 16 + job.message.payload.len();
    let mut offset = job.stream_offset;
    let mut immediate = Ok(());
    if offset < total && job.binding.binding_current() {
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
        match write.0.try_write_vectored(active) {
            Ok(0) => {
                immediate = Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial stream write",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => immediate = Err(e),
        }
    }
    match immediate {
        Ok(()) if offset >= total => Ok(()),
        Ok(()) => tokio::time::timeout_at(
            job.deadline,
            while_bound(
                &job.binding,
                write_stream_from(write, &header, &job.message.payload, offset),
            ),
        )
        .await
        .map_err(|_| failure(io::ErrorKind::TimedOut, "stream send deadline"))
        .and_then(|v| v),
        Err(e) => Err(e),
    }
}

async fn run_plain_tcp_writer(
    write_stream: Rc<tokio::net::TcpStream>,
    _client: Rc<ClientId>,
    mut jobs: mpsc::Receiver<SendJob>,
    busy: Rc<Cell<bool>>,
    tx: mpsc::Sender<Event>,
    writer_readiness: Readiness,
) {
    let mut write = RcTcpWrite(write_stream);
    while let Some(job) = jobs.recv().await {
        if job.stream_offset == 0 && (job.cancelled.get() || Instant::now() >= job.deadline) {
            continue;
        }
        busy.set(true);
        let result = write_plain_tcp_job(&mut write, &job).await;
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
}

pub(super) async fn plain_tcp(
    socket: tokio::net::TcpStream,
    client: Rc<ClientId>,
    diagnostic: someipx_runtime::connections::Connection,
    local: Option<SocketAddr>,
    receive_return_code: someipx_wire::ReceiveReturnCode,
) -> Connection {
    let readiness = Readiness::new();
    readiness.local.set(local);
    readiness.active.set(true);
    let stream = Rc::new(socket);
    let (tx, events) = mpsc::channel(OUTBOUND_QUEUE_ITEMS);
    let (writer, jobs) = mpsc::channel::<SendJob>(OUTBOUND_QUEUE_ITEMS);
    let writer_busy = Rc::new(Cell::new(false));
    let mut tasks = JoinSet::new();
    tasks.spawn_local(run_plain_tcp_reader(
        stream.clone(),
        client.clone(),
        tx.clone(),
        readiness.clone(),
        diagnostic.clone(),
        receive_return_code,
    ));
    tasks.spawn_local(run_plain_tcp_writer(
        stream.clone(),
        client,
        jobs,
        writer_busy.clone(),
        tx,
        readiness.clone(),
    ));
    Connection {
        writer,
        writer_busy,
        events,
        tasks,
        udp: None,
        tcp: Some(stream),
        client: None,
        budget: usize::MAX,
        diagnostic,
        readiness,
    }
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
    mut read: R,
    mut write: W,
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
    let writer_readiness = readiness.clone();
    tasks.spawn_local(async move {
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
                Err(e) => {
                    reader_readiness.fail(e.kind(), &e.to_string());
                    let _ = reader_tx.send(Event::Failed(e)).await;
                    break;
                }
            }
        }
    });
    let busy = writer_busy.clone();
    tasks.spawn_local(async move {
        while let Some(job) = jobs.recv().await {
            if job.cancelled.get() || Instant::now() >= job.deadline {
                continue;
            }
            busy.set(true);
            let result = match job.message.encode_header() {
                Ok(header) => tokio::time::timeout_at(
                    job.deadline,
                    while_bound(
                        &job.binding,
                        crate::stream_send::write_frame(&mut write, &header, &job.message.payload),
                    ),
                )
                .await
                .map_err(|_| failure(io::ErrorKind::TimedOut, "stream send deadline"))
                .and_then(|v| v),
                Err(e) => Err(protocol(e)),
            };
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
        tcp: None,
        client: None,
        budget: usize::MAX,
        diagnostic,
        readiness,
    }
}

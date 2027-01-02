//! Binary IPC framing. All integers are big endian; strings use u32 byte lengths.
//! Business bytes occupy the frame tail and are shared on decode.

mod codec;
mod decode;
mod encode;

pub use codec::EncodedFrame;

use super::*;
#[cfg(test)]
use crate::protocol::message_type;
#[cfg(test)]
use crate::protocol::return_code;
use bytes::Bytes;
use codec::{Decoder, Encoder, FrameHead, bad};
use decode::{decode_command, decode_event, decode_reply};
use encode::{encode_command, encode_event, encode_reply};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Control,
    Data,
}

#[derive(Debug)]
pub struct Frame<T> {
    pub lane: Lane,
    pub value: T,
}

pub trait BinaryMessage: Sized {
    fn expected_lane(&self) -> Lane;
    fn accepts_lane(&self, lane: Lane) -> bool {
        lane == self.expected_lane()
    }
    fn accepts_rejected_lane(&self, lane: Lane, _original_payload_len: usize) -> bool {
        self.accepts_lane(lane)
    }
    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame>;
    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self>;
}

fn encoder(lane: Lane) -> Encoder {
    Encoder {
        head: FrameHead::new(),
        payload: Bytes::new(),
        overflow: false,
        limit: if lane == Lane::Data {
            64 * 1024
        } else {
            MAX_FRAME
        },
    }
}

fn decoder(metadata: &[u8], payload: Bytes) -> Decoder<'_> {
    Decoder {
        bytes: metadata,
        pos: 0,
        payload: Some(payload),
    }
}

fn finish(d: &Decoder<'_>) -> io::Result<()> {
    if d.pos != d.bytes.len() || d.payload.as_ref().is_some_and(|p| !p.is_empty()) {
        Err(bad())
    } else {
        Ok(())
    }
}

impl Request {
    pub fn expected_lane(&self) -> Lane {
        match &self.command {
            Command::Reply { payload, .. } if payload.is_empty() => Lane::Control,
            Command::Call { .. }
            | Command::CallWithToken { .. }
            | Command::Reply { .. }
            | Command::PublishRemaining { .. }
            | Command::Publish { .. }
            | Command::UpdateField { .. }
            | Command::RegisterField {
                initial: Some(_), ..
            }
            | Command::BindData { .. } => Lane::Data,
            _ => Lane::Control,
        }
    }
}

impl ServerMessage {
    pub fn expected_lane(&self) -> Lane {
        match self {
            Self::Result {
                result: Ok(Reply::Response { .. }),
                ..
            }
            | Self::Event(Event::Invocation { .. } | Event::Notification { .. }) => Lane::Data,
            _ => Lane::Control,
        }
    }
}

impl BinaryMessage for Request {
    fn expected_lane(&self) -> Lane {
        self.expected_lane()
    }

    fn accepts_rejected_lane(&self, lane: Lane, original_payload_len: usize) -> bool {
        if matches!(self.command, Command::Reply { .. }) && original_payload_len != 0 {
            lane == Lane::Data
        } else {
            self.accepts_lane(lane)
        }
    }

    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame> {
        let mut e = encoder(lane);
        e.u64(&self.id);
        e.bool(&self.session.is_some());
        if let Some(s) = &self.session {
            e.session(s)
        }
        encode_command(&self.command, &mut e);
        let (head, payload) = e.finish()?;
        Ok(EncodedFrame { head, payload })
    }

    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self> {
        let mut d = decoder(metadata, payload);
        let id = d.u64()?;
        let session = if d.bool()? { Some(d.session()?) } else { None };
        let command = decode_command(&mut d)?;
        finish(&d)?;
        Ok(Self {
            id,
            session,
            command,
        })
    }
}

impl BinaryMessage for ServerMessage {
    fn accepts_lane(&self, lane: Lane) -> bool {
        // The one-time BindData acknowledgement is carried on the data socket.
        matches!(
            self,
            Self::Result {
                result: Ok(Reply::Accepted),
                ..
            }
        ) || lane == self.expected_lane()
    }

    fn expected_lane(&self) -> Lane {
        self.expected_lane()
    }

    fn encode_into(&self, lane: Lane) -> io::Result<EncodedFrame> {
        let mut e = encoder(lane);
        match self {
            Self::Result { id, result } => {
                e.u8(&1);
                e.u64(id);
                match result {
                    Ok(v) => {
                        e.bool(&true);
                        encode_reply(v, &mut e)
                    }
                    Err(v) => {
                        e.bool(&false);
                        e.error(v)
                    }
                }
            }
            Self::Event(v) => {
                e.u8(&2);
                encode_event(v, &mut e)
            }
        }
        let (head, payload) = e.finish()?;
        Ok(EncodedFrame { head, payload })
    }

    fn from_binary(metadata: &[u8], payload: Bytes) -> io::Result<Self> {
        let mut d = decoder(metadata, payload);
        let result = match d.u8()? {
            1 => {
                let id = d.u64()?;
                let result = if d.bool()? {
                    Ok(decode_reply(&mut d)?)
                } else {
                    Err(d.error()?)
                };
                Self::Result { id, result }
            }
            2 => Self::Event(decode_event(&mut d)?),
            _ => return Err(bad()),
        };
        finish(&d)?;
        Ok(result)
    }
}

pub fn encode_frame<T: BinaryMessage>(
    value: &T,
    lane: Lane,
    max: usize,
) -> io::Result<EncodedFrame> {
    if !value.accepts_lane(lane) {
        return Err(bad());
    }
    let mut frame = value.encode_into(lane)?;
    let meta_len = frame.metadata().len();
    let n = meta_len.checked_add(frame.payload.len()).ok_or_else(bad)?;
    if n == 0
        || n > max
        || n > u32::MAX as usize
        || meta_len > MAX_FRAME
        || (lane == Lane::Data && meta_len > 64 * 1024)
    {
        return Err(bad());
    }
    let header = &mut frame.head.as_mut_slice()[..16];
    write_header(header, u16::from(lane == Lane::Data), n, meta_len);
    Ok(frame)
}

pub(crate) fn write_header(header: &mut [u8], tag: u16, n: usize, meta_len: usize) {
    header[..4].copy_from_slice(b"SXIP");
    header[4..6].copy_from_slice(&VERSION.to_be_bytes());
    header[6..8].copy_from_slice(&tag.to_be_bytes());
    header[8..12].copy_from_slice(&(n as u32).to_be_bytes());
    header[12..16].copy_from_slice(&(meta_len as u32).to_be_bytes());
}

pub(crate) fn parse_header(h: &[u8; 16], max: usize) -> io::Result<(u16, usize, usize)> {
    let version = u16::from_be_bytes(h[4..6].try_into().unwrap());
    let lane = u16::from_be_bytes(h[6..8].try_into().unwrap());
    let n = u32::from_be_bytes(h[8..12].try_into().unwrap()) as usize;
    let m = u32::from_be_bytes(h[12..].try_into().unwrap()) as usize;
    if &h[..4] != b"SXIP"
        || version != VERSION
        || n == 0
        || n > max
        || m == 0
        || m > n
        || m > MAX_FRAME
        || (lane == 1 && m > 64 * 1024)
    {
        return Err(bad());
    }
    Ok((lane, n, m))
}

fn header_info(h: &[u8; 16], max: usize) -> io::Result<(Lane, usize, usize)> {
    let (lane, n, m) = parse_header(h, max)?;
    if lane > 1 {
        return Err(bad());
    }
    Ok((if lane == 1 { Lane::Data } else { Lane::Control }, n, m))
}

pub fn decode_frame<T: BinaryMessage>(
    header: [u8; 16],
    body: Bytes,
    max: usize,
) -> io::Result<Frame<T>> {
    let (lane, n, m) = header_info(&header, max)?;
    if body.len() != n {
        return Err(bad());
    }
    let payload = if m == n {
        Bytes::new()
    } else {
        body.slice(m..)
    };
    let value = T::from_binary(&body[..m], payload)?;
    if !value.accepts_lane(lane) {
        return Err(bad());
    }
    Ok(Frame { lane, value })
}

/// Run an I/O future without touching the timer wheel unless it actually yields
/// `Pending`. Once a wait occurs, the deadline is absolute for the whole future.
pub(crate) async fn with_lazy_deadline<F, T>(
    duration: std::time::Duration,
    message: &'static str,
    future: F,
) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    let mut future = std::pin::pin!(future);
    let mut deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(result) = future.as_mut().poll(cx) {
            return std::task::Poll::Ready(result);
        }
        let sleep = deadline.get_or_insert_with(|| Box::pin(tokio::time::sleep(duration)));
        if sleep.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, message)));
        }
        std::task::Poll::Pending
    })
    .await
}

// Header and body of small IPC frames (and short bursts) usually arrive together.
// Keep read-ahead on the physical lane, never across connections. Large reads
// bypass BufReader's per-lane buffer and retain the normal byte budget.
pub fn buffered_lane<R: tokio::io::AsyncRead>(reader: R) -> tokio::io::BufReader<R> {
    tokio::io::BufReader::with_capacity(8192, reader)
}

pub async fn read_message_async<T: BinaryMessage>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    max: usize,
) -> io::Result<Frame<T>> {
    use tokio::io::AsyncReadExt;
    let mut h = [0; 16];
    reader.read_exact(&mut h[..1]).await?;
    with_lazy_deadline(
        std::time::Duration::from_secs(5),
        "IPC partial-frame deadline",
        async {
            reader.read_exact(&mut h[1..]).await?;
            let (_, n, _) = header_info(&h, max)?;
            let mut body = vec![0; n];
            reader.read_exact(&mut body).await?;
            decode_frame(h, body.into(), max)
        },
    )
    .await
}

/// A drained data frame may be rejected without losing framing or dispatching an
/// empty replacement payload. Callers must inspect `rejected` before dispatch.
pub struct BudgetedFrame<T> {
    /// Decoded frame storage charged to a cross-worker handoff (drained bytes excluded).
    pub retained_bytes: usize,
    pub frame: Frame<T>,
    pub rejected: bool,
}

pub async fn read_message_budgeted<T: BinaryMessage>(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    buffers: &ReceiveBuffers,
    physical_lane: Lane,
) -> io::Result<BudgetedFrame<T>> {
    use tokio::io::AsyncReadExt;
    let mut h = [0; 16];
    reader.read_exact(&mut h[..1]).await?;
    with_lazy_deadline(
        std::time::Duration::from_secs(5),
        "IPC partial-frame deadline",
        async {
            reader.read_exact(&mut h[1..]).await?;
            let (lane, n, metadata_len) = header_info(&h, usize::MAX)?;
            if physical_lane != lane {
                return Err(bad());
            }
            if let Ok(body) = buffers.read(reader, n).await? {
                let frame = decode_frame(h, body, usize::MAX)?;
                return Ok(BudgetedFrame {
                    frame,
                    retained_bytes: n,
                    rejected: false,
                });
            }
            if lane != Lane::Data {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "IPC receive byte budget",
                ));
            }
            // Metadata is bounded to 64 KiB. Never allocate the rejected business
            // payload: drain with a fixed scratch buffer and preserve stream alignment.
            let mut metadata = vec![0; metadata_len];
            reader.read_exact(&mut metadata).await?;
            let value = T::from_binary(&metadata, Bytes::new())?;
            if !value.accepts_rejected_lane(lane, n - metadata_len) {
                return Err(bad());
            }
            let remaining = n - metadata_len;
            drain_discard(reader, remaining).await?;
            Ok(BudgetedFrame {
                frame: Frame { lane, value },
                retained_bytes: metadata_len,
                rejected: true,
            })
        },
    )
    .await
}

#[cold]
async fn drain_discard(
    reader: &mut (impl tokio::io::AsyncRead + Unpin),
    mut remaining: usize,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    // Keep the 8 KiB discard buffer off the inline async state machine so
    // happy-path IPC reads do not copy 8 KiB futures on every frame.
    let mut scratch = vec![0u8; remaining.min(8192)];
    while remaining != 0 {
        let take = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

pub async fn write_message_async<T: BinaryMessage>(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    value: &T,
    lane: Lane,
    max: usize,
) -> io::Result<()> {
    let f = encode_frame(value, lane, max)?;
    use tokio::io::AsyncWriteExt;
    with_lazy_deadline(
        std::time::Duration::from_secs(2),
        "IPC write deadline",
        async {
            let mut slices = [io::IoSlice::new(f.head()), io::IoSlice::new(&f.payload)];
            let mut rest = if f.payload.is_empty() {
                &mut slices[..1]
            } else {
                &mut slices[..]
            };
            while rest.iter().any(|part| !part.is_empty()) {
                let n = writer.write_vectored(rest).await?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                io::IoSlice::advance_slices(&mut rest, n);
            }
            Ok(())
        },
    )
    .await
}

pub(super) fn frame_body_len(header: &[u8; 16], max: usize) -> io::Result<usize> {
    Ok(header_info(header, max)?.1)
}

#[cfg(test)]
#[path = "../internal_tests/binary_tests.rs"]
mod binary_tests;

#[cfg(test)]
#[path = "../internal_tests/binary_receive_budget_tests.rs"]
mod receive_budget_tests;

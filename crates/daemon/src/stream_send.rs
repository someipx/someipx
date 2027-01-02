//! Scatter/gather stream frames, shared single-reactor TCP I/O adapter,
//! stack-uninitialized datagram encoding, and shared paced TP datagram queue.
use std::{
    collections::{HashMap, VecDeque},
    hash::Hash,
    io::{self, IoSlice},
    mem::MaybeUninit,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::Instant;

/// Single-reactor shared `Rc<TcpStream>` adapter implementing both `AsyncRead`
/// and `AsyncWrite` without splitting or Arc overhead.
#[derive(Clone)]
pub(crate) struct RcTcpStream(pub(crate) Rc<tokio::net::TcpStream>);

impl AsyncRead for RcTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let unfilled = buf.initialize_unfilled();
            match self.0.try_read(unfilled) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.0.poll_read_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for RcTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.0.try_write(buf) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.0.poll_write_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.0.try_write_vectored(bufs) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::task::ready!(self.0.poll_write_ready(cx))?;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(someipx_platform::shutdown_async_tcp_write(&self.0))
    }
}

/// Write a SOME/IP stream frame (`header` + `payload`) starting at byte `offset`
/// using vectored writes without assembling an intermediate buffer.
pub async fn write_frame_from<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8; 16],
    payload: &[u8],
    offset: usize,
) -> io::Result<()> {
    let mut parts = if offset < 16 {
        [IoSlice::new(&header[offset..]), IoSlice::new(payload)]
    } else {
        let tail = payload.get(offset - 16..).unwrap_or(&[]);
        [IoSlice::new(&[]), IoSlice::new(tail)]
    };
    let mut remaining: &mut [IoSlice<'_>] = if offset >= 16 {
        &mut parts[1..]
    } else if payload.is_empty() {
        &mut parts[..1]
    } else {
        &mut parts[..]
    };
    while !remaining.is_empty() && !remaining.iter().all(|s| s.is_empty()) {
        let written = writer.write_vectored(remaining).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "stream frame write returned zero",
            ));
        }
        IoSlice::advance_slices(&mut remaining, written);
    }
    Ok(())
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    header: &[u8; 16],
    payload: &[u8],
) -> io::Result<()> {
    write_frame_from(writer, header, payload, 0).await
}

/// Uninitialized 1416-byte stack buffer for single-datagram SOME/IP frames.
/// Copies only `16 + payload.len()` bytes instead of zeroing the full 1416-byte
/// array on every direct UDP send.
pub(crate) struct SmallDatagramBuf {
    buf: [MaybeUninit<u8>; 1416],
    len: usize,
}

impl SmallDatagramBuf {
    #[inline]
    pub(crate) fn encode(header: &[u8; 16], payload: &[u8]) -> Self {
        debug_assert!(payload.len() <= 1400);
        let mut buf = [MaybeUninit::uninit(); 1416];
        let total = 16 + payload.len();
        // SAFETY: `header` (16 bytes) and `payload` (<= 1400 bytes) are disjoint
        // from `buf` and fully initialize `buf[..total]`.
        unsafe {
            std::ptr::copy_nonoverlapping(header.as_ptr(), buf.as_mut_ptr().cast::<u8>(), 16);
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    buf.as_mut_ptr().cast::<u8>().add(16),
                    payload.len(),
                );
            }
        }
        Self { buf, len: total }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        // SAFETY: `encode` fully initialized `buf[..self.len]`.
        unsafe { std::slice::from_raw_parts(self.buf.as_ptr().cast::<u8>(), self.len) }
    }

    #[inline]
    pub(crate) fn set_session_id(&mut self, session_id: u16) {
        let bytes = session_id.to_be_bytes();
        // SAFETY: `encode` initialized at least the 16-byte header (`len >= 16`).
        unsafe {
            let ptr = self.buf.as_mut_ptr().cast::<u8>();
            *ptr.add(10) = bytes[0];
            *ptr.add(11) = bytes[1];
        }
    }
}

/// Active paced TP datagram entry tracked by [`PacedScheduler`].
pub(crate) struct PacedEntry<K, P> {
    pub(crate) stream_key: Option<K>,
    pub(crate) next_send: Instant,
    pub(crate) state: P,
}

/// Shared per-stream FIFO scheduler for paced multi-segment SOME/IP-TP datagram
/// writers (`PRS_SOMEIP_00731` + `PRS_SOMEIP_00742` / `PRS_SOMEIP_00750`).
///
/// Distinct logical streams proceed without head-of-line delay while messages on
/// the same logical stream serialize strictly in FIFO order so TP sessions never
/// interleave or overtake each other on the wire.
pub(crate) struct PacedScheduler<K, P, D> {
    pub(crate) paced: Vec<PacedEntry<K, P>>,
    pub(crate) deferred: HashMap<K, VecDeque<D>>,
}

impl<K: Eq + Hash, P, D> PacedScheduler<K, P, D> {
    pub(crate) fn new() -> Self {
        Self {
            paced: Vec::new(),
            deferred: HashMap::new(),
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.paced.is_empty() && self.deferred.is_empty()
    }

    pub(crate) fn has_active_stream(&self, key: &K) -> bool {
        self.paced
            .iter()
            .any(|entry| entry.stream_key.as_ref() == Some(key))
    }

    pub(crate) fn defer(&mut self, key: K, item: D) {
        self.deferred.entry(key).or_default().push_back(item);
    }

    pub(crate) fn push_paced(&mut self, stream_key: Option<K>, next_send: Instant, state: P) {
        self.paced.push(PacedEntry {
            stream_key,
            next_send,
            state,
        });
    }

    pub(crate) fn pop_deferred(&mut self, key: &K) -> Option<D> {
        let item = self.deferred.get_mut(key).and_then(VecDeque::pop_front);
        if self.deferred.get(key).is_some_and(VecDeque::is_empty) {
            self.deferred.remove(key);
        }
        item
    }

    pub(crate) fn earliest_deadline(&self) -> Option<Instant> {
        self.paced.iter().map(|entry| entry.next_send).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test(flavor = "current_thread")]
    async fn partial_vectored_writes_preserve_header_and_payload() {
        let (mut writer, mut reader) = tokio::io::duplex(7);
        let header = [0x5a; 16];
        let payload = vec![0xa5; 65536];
        let send = async {
            write_frame(&mut writer, &header, &payload).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let receive = async {
            let mut all = Vec::new();
            reader.read_to_end(&mut all).await.unwrap();
            assert_eq!(&all[..16], &header);
            assert_eq!(&all[16..], &payload);
        };
        tokio::join!(send, receive);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn write_frame_from_resumes_at_header_and_payload_offsets() {
        let header: [u8; 16] = std::array::from_fn(|i| i as u8);
        let payload: Vec<u8> = (16..48u8).collect();
        let expected: Vec<u8> = (0..48u8).collect();
        for offset in [0, 5, 15, 16, 20, 47, 48] {
            let (mut writer, mut reader) = tokio::io::duplex(5);
            let h = header;
            let p = payload.clone();
            let send = async move {
                write_frame_from(&mut writer, &h, &p, offset).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let receive = async {
                let mut got = Vec::new();
                reader.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, expected[offset..], "offset={offset}");
            };
            tokio::join!(send, receive);
        }
    }
}

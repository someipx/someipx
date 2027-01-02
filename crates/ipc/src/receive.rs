//! Receive storage belongs to one physical connection. A payload can outlive
//! that connection or leave the reader thread, so recycle only on last drop.
use bytes::{BufMut, Bytes};
use someipx_wire::{ByteBudget, ByteBudgetRejection, Reservation};
use std::{
    io,
    sync::{Arc, Mutex, Weak},
};

const MAX_SPARE_BUFFERS: usize = 8;
const MAX_SPARE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct SparePool {
    buffers: Vec<Vec<u8>>,
    bytes: usize,
}

type Spare = Mutex<SparePool>;

pub struct ReceiveBuffers {
    budget: ByteBudget,
    spare: Arc<Spare>,
}

struct Body {
    data: Vec<u8>,
    _reservation: Reservation,
    spare: Weak<Spare>,
}

impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        if let Some(spare) = self.spare.upgrade() {
            let data = std::mem::take(&mut self.data);
            let cap = data.capacity();
            if cap == 0 {
                return;
            }
            let mut pool = spare.lock().unwrap();
            if pool.buffers.len() < MAX_SPARE_BUFFERS
                && pool.bytes.saturating_add(cap) <= MAX_SPARE_BYTES
            {
                pool.bytes += cap;
                pool.buffers.push(data);
            }
        }
    }
}

impl ReceiveBuffers {
    pub fn new(limit: usize) -> Self {
        Self {
            budget: ByteBudget::new(limit),
            spare: Arc::default(),
        }
    }

    pub(crate) async fn read(
        &self,
        reader: &mut (impl tokio::io::AsyncRead + Unpin),
        size: usize,
    ) -> io::Result<Result<Bytes, ByteBudgetRejection>> {
        use tokio::io::AsyncReadExt;
        let reservation = match self.budget.try_reserve(size) {
            Ok(reservation) => reservation,
            Err(rejection) => return Ok(Err(rejection)),
        };
        // Reuse exact sizes for frames >= 1 KiB (above glibc's 1032-byte tcache
        // ceiling). Tiny frames stay on the allocator's lock-free thread-local
        // slabs, and exact-size matching prevents retained slices from pinning
        // oversized buffers.
        let cache = (1024..=1024 * 1024).contains(&size);
        let mut data = Vec::new();
        if cache {
            let mut pool = self.spare.lock().unwrap();
            if let Some(index) = pool.buffers.iter().position(|buf| buf.len() == size) {
                data = pool.buffers.swap_remove(index);
                pool.bytes = pool.bytes.saturating_sub(data.capacity());
                data.clear();
            }
        }
        if data.capacity() < size {
            data.try_reserve_exact(size).map_err(|_| {
                io::Error::new(io::ErrorKind::OutOfMemory, "IPC receive allocation")
            })?;
        }
        // Read directly into uninitialized spare capacity without zero-filling;
        // limit each call to the exact remaining frame length so excess Vec
        // capacity never consumes bytes from a following frame. A cancelled or
        // truncated read drops `data` without publishing or recycling it.
        while data.len() < size {
            let remaining = size - data.len();
            let mut limited = (&mut data).limit(remaining);
            if reader.read_buf(&mut limited).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "IPC receive EOF",
                ));
            }
        }
        Ok(Ok(Bytes::from_owner(Body {
            data,
            _reservation: reservation,
            spare: if cache {
                Arc::downgrade(&self.spare)
            } else {
                Weak::new()
            },
        })))
    }

    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.budget.used()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retained_slices_prevent_reuse_and_truncated_reads_release_capacity() {
        let pool = ReceiveBuffers::new(8192);
        let original = pool.read(&mut &[1; 8192][..], 8192).await.unwrap().unwrap();
        let ptr = original.as_ptr();
        let retained = original.slice(..1);
        drop(original);
        assert!(pool.spare.lock().unwrap().buffers.is_empty());
        assert_eq!(
            pool.read(&mut &[2; 8192][..], 8192)
                .await
                .unwrap()
                .unwrap_err(),
            ByteBudgetRejection {
                used: 8192,
                limit: 8192,
                requested: 8192,
            },
        );
        assert_eq!(&retained[..], &[1]);
        std::thread::spawn(move || drop(retained)).join().unwrap();
        let next = pool.read(&mut &[3; 8192][..], 8192).await.unwrap().unwrap();
        assert_eq!(ptr, next.as_ptr());
        assert_eq!(next.as_ref(), &[3; 8192]);
        drop(next);
        assert_eq!(
            pool.read(&mut &[4; 8191][..], 8192)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(pool.used(), 0);
        assert!(pool.spare.lock().unwrap().buffers.is_empty());
    }

    #[tokio::test]
    async fn concurrent_large_buffers_are_reused_within_bounds() {
        let pool = ReceiveBuffers::new(64 * 1024);
        let small = pool.read(&mut &[7; 120][..], 120).await.unwrap().unwrap();
        drop(small);
        assert!(pool.spare.lock().unwrap().buffers.is_empty());

        let batch: Vec<_> = futures_for_batch(&pool).await;
        let ptrs: Vec<_> = batch.iter().map(|b| b.as_ptr()).collect();
        drop(batch);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), 4);
        let second = pool.read(&mut &[5; 4096][..], 4096).await.unwrap().unwrap();
        assert!(ptrs.contains(&second.as_ptr()));
    }

    async fn futures_for_batch(pool: &ReceiveBuffers) -> Vec<Bytes> {
        let mut out = Vec::new();
        for i in 0..4u8 {
            out.push(pool.read(&mut &[i; 4096][..], 4096).await.unwrap().unwrap());
        }
        out
    }

    #[tokio::test]
    async fn spare_pool_bounds_1kib_to_1mib_8_buffers_2mib_cancel_and_post_close_slice() {
        // Lower boundary: 1023 B stays off the spare pool; 1024 B (1 KiB) reuses exact size.
        let pool = ReceiveBuffers::new(8 * 1024 * 1024);
        let below = pool
            .read(&mut &[1u8; 1023][..], 1023)
            .await
            .unwrap()
            .unwrap();
        drop(below);
        assert!(pool.spare.lock().unwrap().buffers.is_empty());
        assert_eq!(pool.used(), 0);

        let at_min = pool
            .read(&mut &[2u8; 1024][..], 1024)
            .await
            .unwrap()
            .unwrap();
        let min_ptr = at_min.as_ptr();
        drop(at_min);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), 1);
        assert_eq!(pool.spare.lock().unwrap().bytes, 1024);
        let reused_min = pool
            .read(&mut &[3u8; 1024][..], 1024)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reused_min.as_ptr(), min_ptr);
        assert_eq!(reused_min.as_ref(), &[3u8; 1024]);
        drop(reused_min);
        pool.spare.lock().unwrap().buffers.clear();
        pool.spare.lock().unwrap().bytes = 0;

        // Upper boundary: 1 MiB reuses; 1 MiB + 1 bypasses the spare pool.
        let one_mib = 1024 * 1024;
        let at_max = pool
            .read(&mut vec![4u8; one_mib].as_slice(), one_mib)
            .await
            .unwrap()
            .unwrap();
        let max_ptr = at_max.as_ptr();
        drop(at_max);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), 1);
        assert_eq!(pool.spare.lock().unwrap().bytes, one_mib);
        let reused_max = pool
            .read(&mut vec![5u8; one_mib].as_slice(), one_mib)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reused_max.as_ptr(), max_ptr);
        drop(reused_max);

        let above_max = pool
            .read(&mut vec![6u8; one_mib + 1].as_slice(), one_mib + 1)
            .await
            .unwrap()
            .unwrap();
        drop(above_max);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), 1);
        assert_eq!(pool.spare.lock().unwrap().bytes, one_mib);

        // 2 MiB total spare byte cap: 3 concurrent 1 MiB buffers drop -> only 2 retained (2 MiB).
        pool.spare.lock().unwrap().buffers.clear();
        pool.spare.lock().unwrap().bytes = 0;
        let mut big = Vec::new();
        for i in 0..3u8 {
            big.push(
                pool.read(&mut vec![i; one_mib].as_slice(), one_mib)
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        assert_eq!(pool.used(), 3 * one_mib);
        drop(big);
        assert_eq!(pool.used(), 0);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), 2);
        assert_eq!(pool.spare.lock().unwrap().bytes, MAX_SPARE_BYTES);

        // 8-buffer count cap: 10 concurrent 4 KiB buffers drop -> only 8 retained.
        pool.spare.lock().unwrap().buffers.clear();
        pool.spare.lock().unwrap().bytes = 0;
        let mut ten = Vec::new();
        for i in 0..10u8 {
            ten.push(pool.read(&mut &[i; 4096][..], 4096).await.unwrap().unwrap());
        }
        assert_eq!(pool.used(), 10 * 4096);
        drop(ten);
        assert_eq!(pool.used(), 0);
        assert_eq!(pool.spare.lock().unwrap().buffers.len(), MAX_SPARE_BUFFERS);
        assert_eq!(pool.spare.lock().unwrap().bytes, MAX_SPARE_BUFFERS * 4096);

        // Mid-read cancellation releases reservation immediately without entering spare pool.
        pool.spare.lock().unwrap().buffers.clear();
        pool.spare.lock().unwrap().bytes = 0;
        let (mut tx, mut rx) = tokio::io::duplex(64);
        use tokio::io::AsyncWriteExt;
        tx.write_all(&[9u8; 16]).await.unwrap();
        {
            let mut fut = std::pin::pin!(pool.read(&mut rx, 4096));
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            assert!(fut.as_mut().poll(&mut cx).is_pending());
            assert_eq!(pool.used(), 4096);
        }
        assert_eq!(pool.used(), 0);
        assert!(pool.spare.lock().unwrap().buffers.is_empty());

        // Connection closed while a slice is retained: budget stays charged until final slice drops,
        // and the buffer is not pushed back into the dropped connection's spare pool.
        let budget = pool.budget.clone();
        let spare_weak = Arc::downgrade(&pool.spare);
        let body = pool
            .read(&mut &[7u8; 4096][..], 4096)
            .await
            .unwrap()
            .unwrap();
        let slice = body.slice(10..20);
        drop(body);
        drop(pool);
        assert!(spare_weak.upgrade().is_none());
        assert_eq!(budget.used(), 4096);
        assert_eq!(slice.as_ref(), &[7u8; 10]);
        drop(slice);
        assert_eq!(budget.used(), 0);
    }

    #[tokio::test]
    async fn read_buf_handles_zero_chunked_and_back_to_back_without_overread() {
        use tokio::io::AsyncWriteExt;

        let pool = ReceiveBuffers::new(32 * 1024);

        // Zero-length frame allocates nothing and leaves the stream untouched.
        let mut stream = &b"next"[..];
        let empty = pool.read(&mut stream, 0).await.unwrap().unwrap();
        assert!(empty.is_empty());
        assert_eq!(stream, b"next");
        drop(empty);

        // Back-to-back reads with non-power-of-two size and reused spare buffer
        // must never consume bytes belonging to the following frame.
        let size = 1500;
        let mut wire = Vec::with_capacity(size * 2);
        wire.extend(std::iter::repeat_n(0xAAu8, size));
        wire.extend(std::iter::repeat_n(0xBBu8, size));
        let mut cursor = wire.as_slice();

        let first = pool.read(&mut cursor, size).await.unwrap().unwrap();
        let first_ptr = first.as_ptr();
        assert_eq!(first.as_ref(), &vec![0xAAu8; size][..]);
        assert_eq!(cursor.len(), size);
        drop(first);

        let second = pool.read(&mut cursor, size).await.unwrap().unwrap();
        assert_eq!(second.as_ptr(), first_ptr);
        assert_eq!(second.as_ref(), &vec![0xBBu8; size][..]);
        assert!(cursor.is_empty());
        drop(second);

        // Chunked multi-poll read across a tiny duplex pipe fills exact length.
        let (mut tx, mut rx) = tokio::io::duplex(37);
        let expected: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
        let send_buf = expected.clone();
        let writer = tokio::spawn(async move {
            tx.write_all(&send_buf).await.unwrap();
        });
        let got = pool.read(&mut rx, expected.len()).await.unwrap().unwrap();
        writer.await.unwrap();
        assert_eq!(got.as_ref(), expected.as_slice());
        drop(got);
        assert_eq!(pool.used(), 0);
    }
}

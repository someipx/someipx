//! Receive storage belongs to one physical connection. A payload can outlive
//! that connection or leave the reader thread, so recycle only on last drop.
use bytes::Bytes;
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
            }
        }
        if data.is_empty() {
            data.try_reserve_exact(size).map_err(|_| {
                io::Error::new(io::ErrorKind::OutOfMemory, "IPC receive allocation")
            })?;
            data.resize(size, 0);
        }
        // A cancelled or truncated read never publishes a partially overwritten frame.
        reader.read_exact(&mut data).await?;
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
}

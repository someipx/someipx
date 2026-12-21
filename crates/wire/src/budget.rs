//! Shared byte accounting. Reservations follow retained buffers, including clones/slices.
use bytes::Bytes;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
#[derive(Debug, Clone)]
pub struct ByteBudget(Arc<Inner>);
#[derive(Debug)]
struct Inner {
    capacity: usize,
    used: AtomicUsize,
}
#[derive(Debug)]
pub struct Reservation {
    budget: ByteBudget,
    bytes: usize,
}
/// Byte charge refused by the budget. `used` is the value that failed the
/// admission check, not an observation made after the caller handles the error.
/// When `data.len() + overhead` overflows `usize`, `requested` is saturated to
/// `usize::MAX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteBudgetRejection {
    pub used: usize,
    pub limit: usize,
    pub requested: usize,
}

impl ByteBudget {
    pub fn new(capacity: usize) -> Self {
        Self(Arc::new(Inner {
            capacity,
            used: AtomicUsize::new(0),
        }))
    }
    pub fn capacity(&self) -> usize {
        self.0.capacity
    }
    pub fn used(&self) -> usize {
        self.0.used.load(Ordering::Acquire)
    }
    pub fn try_reserve(&self, bytes: usize) -> Result<Reservation, ByteBudgetRejection> {
        if bytes != 0 {
            self.0
                .used
                .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    used.checked_add(bytes).filter(|n| *n <= self.0.capacity)
                })
                .map_err(|used| ByteBudgetRejection {
                    used,
                    limit: self.0.capacity,
                    requested: bytes,
                })?;
        }
        Ok(Reservation {
            budget: self.clone(),
            bytes,
        })
    }
    pub fn retain(&self, data: Bytes, overhead: usize) -> Result<Bytes, ByteBudgetRejection> {
        let len = data.len();
        if len == 0 && overhead == 0 {
            return Ok(Bytes::new());
        }
        let Some(total) = len.checked_add(overhead) else {
            return Err(ByteBudgetRejection {
                used: self.used(),
                limit: self.0.capacity,
                requested: usize::MAX,
            });
        };
        Ok(self.try_reserve(total)?.attach(data))
    }
}
impl Reservation {
    pub fn try_grow(&mut self, delta: usize) -> Result<(), ByteBudgetRejection> {
        if delta == 0 {
            return Ok(());
        }
        self.budget
            .0
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(delta)
                    .filter(|n| *n <= self.budget.0.capacity)
            })
            .map_err(|used| ByteBudgetRejection {
                used,
                limit: self.budget.0.capacity,
                requested: delta,
            })?;
        self.bytes += delta;
        Ok(())
    }
    pub fn shrink_to(&mut self, target: usize) {
        debug_assert!(target <= self.bytes);
        if target < self.bytes {
            let release = self.bytes - target;
            self.bytes = target;
            self.budget.0.used.fetch_sub(release, Ordering::AcqRel);
        }
    }
    pub fn attach(self, data: Bytes) -> Bytes {
        struct Owner {
            data: Bytes,
            _reservation: Reservation,
        }
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        Bytes::from_owner(Owner {
            data,
            _reservation: self,
        })
    }
    pub fn attach_vec(self, data: Vec<u8>) -> Bytes {
        struct VecOwner {
            data: Vec<u8>,
            _reservation: Reservation,
        }
        impl AsRef<[u8]> for VecOwner {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        Bytes::from_owner(VecOwner {
            data,
            _reservation: self,
        })
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if self.bytes != 0 {
            self.budget.0.used.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aggregate_budget_tracks_slices_and_recovers_without_a_message_ceiling() {
        let budget = ByteBudget::new(2 * 1024 * 1024);
        let data = budget.retain(vec![7; 1024 * 1024].into(), 0).unwrap();
        let slice = data.slice(..1);
        let other = budget.try_reserve(1024 * 1024).unwrap();
        let rejection = budget.try_reserve(1).unwrap_err();
        let oversized = budget.try_reserve(usize::MAX).unwrap_err();
        drop(data);
        assert_eq!(budget.used(), budget.capacity());
        drop(slice);
        drop(other);
        assert_eq!(budget.used(), 0);
        assert_eq!(
            rejection,
            ByteBudgetRejection {
                used: 2 * 1024 * 1024,
                limit: 2 * 1024 * 1024,
                requested: 1,
            },
        );
        assert_eq!(oversized.used, rejection.used);
        assert_eq!(oversized.requested, usize::MAX);
        assert!(budget.try_reserve(budget.capacity()).is_ok());
    }

    #[test]
    fn retain_and_grow_report_exact_decision_values_and_roll_back_cleanly() {
        let budget = ByteBudget::new(256);
        let empty = budget.retain(Bytes::new(), 0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(budget.used(), 0);

        let retained = budget.retain(Bytes::from_static(&[1; 100]), 128).unwrap();
        assert_eq!(budget.used(), 228);

        let retain_err = budget.retain(Bytes::from_static(&[2; 16]), 16).unwrap_err();
        assert_eq!(
            retain_err,
            ByteBudgetRejection {
                used: 228,
                limit: 256,
                requested: 32,
            }
        );

        let overflow_err = budget
            .retain(Bytes::from_static(&[3; 1]), usize::MAX)
            .unwrap_err();
        assert_eq!(
            overflow_err,
            ByteBudgetRejection {
                used: 228,
                limit: 256,
                requested: usize::MAX,
            }
        );
        assert_eq!(budget.used(), 228);

        let mut growable = budget.try_reserve(20).unwrap();
        assert_eq!(budget.used(), 248);
        assert_eq!(
            growable.try_grow(9),
            Err(ByteBudgetRejection {
                used: 248,
                limit: 256,
                requested: 9,
            })
        );
        assert_eq!(
            growable.try_grow(usize::MAX),
            Err(ByteBudgetRejection {
                used: 248,
                limit: 256,
                requested: usize::MAX,
            })
        );
        assert_eq!(budget.used(), 248);
        growable.try_grow(8).unwrap();
        assert_eq!(budget.used(), 256);
        // Zero-byte reservation succeeds even at capacity without changing usage.
        let zero = budget.try_reserve(0).unwrap();
        assert_eq!(budget.used(), 256);
        drop(zero);
        assert_eq!(budget.used(), 256);

        growable.shrink_to(10);
        assert_eq!(budget.used(), 238);
        drop(growable);
        assert_eq!(budget.used(), 228);
        drop(retained);
        assert_eq!(budget.used(), 0);
    }
}

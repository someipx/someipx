//! Deterministic, OS-independent protocol state machines for `someipx`.
//!
//! This crate depends only on pure protocol data and `someipx-wire`. It holds
//! no sockets, file descriptors, async runtimes, system clocks, OS randomness,
//! logging backends, or external-state closures.

pub mod id;
pub mod sd;
pub mod time;

//! Deterministic, OS-independent protocol state machines for `someipx`.
//!
//! This crate depends only on pure protocol data and `someipx-wire`. It holds
//! no sockets, file descriptors, async runtimes, system clocks, OS randomness,
//! logging backends, or external-state closures.

pub mod call;
pub mod direct;
pub mod field;
pub mod id;
pub mod offer;
pub mod outbound;
pub mod sd;
pub mod service;
pub mod subscription;
pub mod time;

//! Configured Application SDK: service discovery callbacks, token-scoped business
//! calls, events and Fields. Internal framing and transport operations are private.
//!
//! Business payloads are complete messages. Admission uses aggregate byte and
//! concurrency budgets; there is no uniform fixed business-message size ceiling.
//! UDP payloads above 1400 bytes use TP automatically; DTLS uses its plaintext budget.
//! No payload-size, MTU or TP switch is required in application configuration.
//!
//! Low-level wire operations are deliberately not part of the SDK surface:
//! ```compile_fail
//! use someipx_sdk::{Client, Command, Reply, Operation};
//! ```
pub use someipx_ipc::{
    ErrorCode, Payload, RequestContext, RequestOrigin, RequestTransport, SubscriptionState,
};
mod engine;
pub use engine::Error;
pub use engine::application::*;

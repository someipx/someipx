//! Authenticated dual-lane IPC sessions.

mod admin;
mod handshake;
mod lanes;

pub use admin::{AdminPolicy, LogControl, serve_admin, serve_reserved};
pub(crate) use handshake::{PreparedSession, run, run_prepared};

#[cfg(test)]
use crate::context::{DaemonContext, WorkerContext};
#[cfg(test)]
use lanes::lane_writer;
#[cfg(test)]
use someipx_ipc::*;
#[cfg(test)]
use someipx_runtime::{Runtime, runtime_channel};
#[cfg(test)]
use std::{rc::Rc, sync::Arc};

use crate::execution::Admission;
use someipx_ipc::{Error, ErrorCode, Lane, ServerMessage, Session, TerminationReason};
use someipx_runtime::SessionHandle;
use tokio::sync::oneshot;

pub(crate) struct Binding {
    pub(super) session: Session,
    pub(super) expected_peer: someipx_ipc::local_auth::PeerIdentity,
    pub(super) credential: String,
    pub(super) sender: oneshot::Sender<(
        std::os::unix::net::UnixStream,
        Admission,
        someipx_runtime::connections::Connection,
    )>,
}

struct BoundSession {
    daemon: std::sync::Arc<crate::context::DaemonContext>,
    session: SessionHandle,
    reason: TerminationReason,
}

impl Drop for BoundSession {
    fn drop(&mut self) {
        self.daemon.bindings().lock().remove(&*self.session);
        self.daemon
            .runtime()
            .disconnect_with_reason(&self.session, self.reason);
    }
}

fn error(code: ErrorCode, text: &str) -> Error {
    Error::new(code, text)
}

async fn send(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    message: &ServerMessage,
    lane: Lane,
) -> std::io::Result<()> {
    // write_message_async enforces the same 2-second write deadline lazily on backpressure.
    someipx_ipc::write_message_async(stream, message, lane, usize::MAX).await
}

#[cfg(test)]
#[path = "../internal_tests/ipc_session_tests.rs"]
mod lane_writer_budget_tests;

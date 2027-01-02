//! Automatic 1:1 local direct-IPC grant execution boundary per `DomainShard`.
//!
//! All direct grant eligibility (`1 ServiceToken -> 1 method socketpair`,
//! `1 Subscribe -> 1 event socketpair`), delivery order, unacked FD expiry, and
//! revocation decisions are owned exclusively by
//! [`someipx_protocol::direct::DirectGrantCoordinator`]. This module handles
//! execution-layer concerns: external `Authorizer::authorize_direct` evaluation,
//! inline non-blocking Unix `socketpair` creation, IPC `DirectAttach`/`DirectDetach`
//! and `DirectEventFanout` delivery, and holding/dropping OS file descriptors.

mod lifecycle;
mod propose;

use crate::global::SessionRecord;
use crate::{DirectGrantInfo, Runtime};
use someipx_ipc::{ControlResourceRef, DirectPeerRef, ErrorCode, GrantKey, ServiceKey};
use someipx_protocol::direct::{
    DirectDetachCode, DirectGrantKey, DirectResourceRef, DirectRevokeScope,
};
use someipx_protocol::id::{HandleId, SessionId};
use std::sync::Arc;
#[cfg(all(test, unix))]
use std::time::Duration;

/// Upper bound for holding a sent SCM_RIGHTS endpoint open in the daemon while
/// waiting for the target SDK to acknowledge `recvmsg` via `DirectAttachAck`.
#[cfg(all(test, unix))]
pub(crate) const DIRECT_ATTACH_FD_HOLD: Duration =
    Duration::from_micros(someipx_protocol::direct::DIRECT_ATTACH_FD_HOLD_MICROS);

#[inline]
pub(crate) fn to_proto_grant_key(key: GrantKey) -> DirectGrantKey {
    DirectGrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[inline]
pub(crate) fn from_proto_grant_key(key: DirectGrantKey) -> GrantKey {
    GrantKey {
        issuer_boot: key.issuer_boot,
        grant_id: key.grant_id,
    }
}

#[inline]
pub(crate) fn to_proto_resource_ref(r: ControlResourceRef) -> DirectResourceRef {
    DirectResourceRef {
        session_boot: r.session.boot,
        session_id: SessionId(r.session.id),
        session_generation: r.session.generation,
        handle: HandleId(r.handle),
    }
}

#[inline]
pub(super) fn to_proto_detach_code(code: &ErrorCode) -> DirectDetachCode {
    match code {
        ErrorCode::StaleHandle => DirectDetachCode::StaleHandle,
        ErrorCode::Disconnected => DirectDetachCode::Disconnected,
        _ => DirectDetachCode::Cancelled,
    }
}

#[inline]
pub(super) fn from_proto_detach_code(code: DirectDetachCode) -> ErrorCode {
    match code {
        DirectDetachCode::Cancelled => ErrorCode::Cancelled,
        DirectDetachCode::StaleHandle => ErrorCode::StaleHandle,
        DirectDetachCode::Disconnected => ErrorCode::Disconnected,
    }
}

/// Execution-layer session handles and unacknowledged Unix descriptors for one
/// direct grant, indexed by the same [`DirectGrantKey`] owned by `DomainShard::direct`.
pub(crate) struct DirectGrantEndpoints {
    pub(crate) caller: Arc<SessionRecord>,
    pub(crate) provider: Arc<SessionRecord>,
    pub(crate) service: ServiceKey,
    #[cfg(unix)]
    pub(crate) provider_fd: Option<someipx_ipc::DirectEndpoint>,
    #[cfg(unix)]
    pub(crate) caller_fd: Option<someipx_ipc::DirectEndpoint>,
}

pub(super) fn peer_ref_and_identity(
    app: &SessionRecord,
) -> Option<(DirectPeerRef, someipx_ipc::local_auth::PeerIdentity)> {
    let identity = app.peer_identity.read().clone()?;
    identity.instance_token?;
    Some((
        DirectPeerRef {
            session: app.session,
            application: app.name.to_string(),
        },
        identity,
    ))
}

impl Runtime {
    // Policy changes originate outside the reactors. Each owner completes
    // its revocations before the caller reports the number of affected grants.
    fn update_grants(
        &self,
        op: impl Fn(&Runtime, usize) -> usize + Send + Sync + 'static,
    ) -> usize {
        let op = Arc::new(op);
        let mut total = 0;
        for index in 0..self.shards.len() {
            let op = op.clone();
            match self.control(index, move |rt| op(rt, index)) {
                Ok(count) => total += count,
                Err(e) => log::error!("grant update on stopped shard {index}: {e:?}"),
            }
        }
        total
    }

    pub fn revoke_direct_grants(
        &self,
        predicate: impl Fn(&DirectGrantInfo<'_>) -> bool + Send + Sync + 'static,
        reason: &str,
    ) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index]
                .lock()
                .revoke_direct_grants(&rt.global, &predicate, &reason)
        })
    }

    pub fn revalidate_direct_grants(&self, reason: &str) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index]
                .lock()
                .revalidate_direct_grants(&rt.global, &reason)
        })
    }

    pub fn revoke_all_direct_grants(&self, reason: &str) -> usize {
        let reason = reason.to_owned();
        self.update_grants(move |rt, index| {
            rt.shards[index].lock().revoke_direct_scope(
                &rt.global,
                DirectRevokeScope::All,
                ErrorCode::Cancelled,
                &reason,
            )
        })
    }
}

#[cfg(all(test, unix))]
#[path = "../internal_tests/direct_tests/mod.rs"]
mod tests;

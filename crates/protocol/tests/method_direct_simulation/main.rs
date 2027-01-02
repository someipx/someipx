//! Pure offline deterministic simulation for Stage 4 protocol state machines:
//! - [`someipx_protocol::call`] (`CentralizedCallTable`, `SessionCallAdmission`, `SdkWaitTable`,
//!   `CallSlotState`, `validate_reply_header`, `SeenWindow`)
//! - [`someipx_protocol::outbound`] (`OutboundAssociationCore`, `ClientIdLedger`)
//! - [`someipx_protocol::direct`] (`DirectGrantCoordinator`, `DirectSubmitCore`, `DirectProviderCore`,
//!   `DetachedGrants`)
//! - Stage 3/4 Field Setter commit boundary ([`someipx_protocol::service::ServiceRegistry`])
//!
//! Zero OS sockets, zero Tokio, zero sleeps, zero wall-clock reads, and zero OS randomness.
//! Supports `SOMEIPX_SIM_SEEDS`, `SOMEIPX_SIM_STEPS`, `SOMEIPX_SIM_REPLAY_SEED`, and
//! `SOMEIPX_SIM_TIE_ORDER` (`fifo`, `lifo`, `seeded:<seed>`).

mod call_and_causality_tests;
mod direct_lifecycle_tests;
mod seeded_simulation;

use someipx_protocol::call::{
    AdmitOpDecision, CallMode, CallSlotState, CancelRecordDecision, CentralizedCallRecord,
    CentralizedCallTable, CentralizedCleanupScope, E2eTimeoutEffect, OPERATION_REORDER_WINDOW,
    ReplyHeaderError, ReplyKind, SdkDeadlinePoll, SdkReplyInput, SdkWaitTable, SendGate,
    SessionCallAdmission, TerminalKind, validate_reply_header,
};
use someipx_protocol::direct::{
    DEFAULT_MAX_DIRECT_GRANTS, DETACHED_GRANTS_CAPACITY, DIRECT_ATTACH_FD_HOLD_MICROS,
    DetachedGrants, DirectAckRelease, DirectAckStatus, DirectCallerSlot, DirectCandidate,
    DirectClaimDecision, DirectClaimedReplyDecision, DirectCoordAction, DirectDetachCode,
    DirectExpiredFd, DirectFinishDecision, DirectGrantCoordinator, DirectGrantKey,
    DirectGrantMember, DirectPairOutcome, DirectPeerRole, DirectProposalInput, DirectProviderAdmit,
    DirectProviderCore, DirectProviderFinalAdmit, DirectRecheckFacts, DirectReplyAckDecision,
    DirectResourceRef, DirectRevokeScope, DirectRouteDecision, DirectSubmitCore,
};
use someipx_protocol::field::{ProviderFieldKey, ProviderFieldTracker};
use someipx_protocol::id::{DomainServiceKey, HandleId, ServiceKey, SessionId};
use someipx_protocol::outbound::{
    ClientIdError, ClientIdLedger, OrdinaryE2eStreamKey, OutboundAssociationCore,
    OutboundFfSentDecision, OutboundIncomingDecision, OutboundPendingKey, OutboundRejectedDecision,
    OutboundResponseDecision, OutboundSubmitError, OutboundWireHeader, ResponseMismatch,
};
use someipx_protocol::service::{
    DeclaredServiceContract, FieldSetterCommit, FieldSpec, RegistrationKind, ServiceRegistry,
    SessionRole,
};
use someipx_protocol::time::{FineMonoTime, MonoDuration, MonoTime};
use someipx_sim::{
    EventQueue, Prng, ReplayRecorder, SimConfig, TieOrder, TraceEntry, TraceLog, VirtualClock,
};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet};

fn svc(domain: &str, service_id: u16, instance_id: u16) -> DomainServiceKey {
    DomainServiceKey {
        domain: domain.to_owned(),
        service: ServiceKey {
            service: service_id,
            instance: instance_id,
            major: 1,
        },
    }
}

fn res_ref(session: u64, handle: u64) -> DirectResourceRef {
    DirectResourceRef {
        session_boot: 1,
        session_id: SessionId(session),
        session_generation: 1,
        handle: HandleId(handle),
    }
}

fn make_central_record(
    token: u64,
    caller: SessionId,
    operation: u64,
    handler: SessionId,
    deadline: MonoTime,
    mode: CallMode,
) -> CentralizedCallRecord {
    CentralizedCallRecord {
        token,
        caller,
        operation,
        handler,
        handler_handle: HandleId(2),
        handler_is_remote: false,
        service: svc("ecu", 0x1000, 1),
        method: 1,
        access_token: Some(HandleId(1)),
        field_handle: None,
        field_e2e: false,
        deadline,
        slot: CallSlotState::new(
            mode,
            SendGate::NotRequired,
            FineMonoTime::from_mono_time(deadline),
            false,
        ),
    }
}

fn wire_hdr(key: OutboundPendingKey, msg_type: u8, rc: u8) -> OutboundWireHeader {
    OutboundWireHeader {
        service_id: key.service_id,
        method_id: key.method_id,
        client_id: key.client_id,
        session_id: key.session_id,
        interface_version: 1,
        message_type: msg_type,
        return_code: rc,
    }
}

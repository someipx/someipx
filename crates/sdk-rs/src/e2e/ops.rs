//! Per-stream TX request/notification protection and lock-free RX verification.
use super::super::{Payload, ServiceId};
use super::{
    E2eState, OriginKey, PendingReplyCheck, PreparedRequest, RATE_CLIENT_EVENT_CHECK,
    RATE_CLIENT_REPLY_CHECK, RATE_SERVER_RX_CHECK, ReplyProtection, ServerRxOutcome,
    TxCounterState, TxStream, log_e2e_failure, make_prefix, reply::protect_error_reply,
    strip_header, strip_header_best_effort, validate_ordinary_prefix,
};
use parking_lot::Mutex;
use someipx_config::{E2eConfig, E2eErrorPolicy};
use someipx_ipc::ErrorCode;
use someipx_ipc::protocol::{message_type, return_code};
use someipx_wire::e2e::{E2eStatus, MethodHeader, MethodKind, ProfileCheckStatus, Stamp};
use std::sync::Arc;

/// Resolved per-`(ServiceId, method)` TX stream handle and client identity.
/// Calling `lock()` acquires the per-stream mutex so callers can keep counter
/// allocation, CRC protection, and non-blocking FIFO enqueue ordered without
/// holding global `Mutex<E2eState>` or `conn.submit` during CRC computation.
pub(in crate::engine::application) struct PreparedTx {
    stream: Arc<TxStream>,
    client_id: Option<u16>,
}

pub(in crate::engine::application) struct TxStreamGuard<'a> {
    state: parking_lot::MutexGuard<'a, TxCounterState>,
    client_id: Option<u16>,
}

impl PreparedTx {
    pub(in crate::engine::application) fn lock(&self) -> TxStreamGuard<'_> {
        TxStreamGuard {
            state: self.stream.state.lock(),
            client_id: self.client_id,
        }
    }
}

impl TxStreamGuard<'_> {
    /// Allocate the next counter (and session ID for ordinary profiles) and
    /// protect `payload` under this stream's lock. Keeps the guard locked until
    /// the caller drops it after enqueueing the protected frame.
    pub(in crate::engine::application) fn prepare_request(
        &mut self,
        token_handle: u64,
        service: ServiceId,
        cfg: &Arc<E2eConfig>,
        method: u16,
        ff: bool,
        payload: Payload,
    ) -> Result<PreparedRequest, super::super::Error> {
        cfg.protection
            .validate_business_length(payload.len())
            .map_err(|_| {
                super::super::err(
                    ErrorCode::InvalidMessage,
                    "payload outside configured E2E length",
                )
            })?;
        let (wire_prefix, stamp) = if cfg.protection.profile.method() {
            let source_id = cfg.source_id.ok_or_else(|| {
                super::super::err(
                    ErrorCode::InvalidConfig,
                    "method E2E caller needs source_id",
                )
            })?;
            let counter = self.state.next_counter(&cfg.protection);
            (
                None,
                Stamp {
                    counter,
                    method: Some(MethodHeader {
                        kind: MethodKind::Request,
                        source_id,
                    }),
                },
            )
        } else {
            let client_id = self.client_id.ok_or_else(|| {
                super::super::err(
                    ErrorCode::InvalidConfig,
                    "missing E2E Client ID lease for remote domain",
                )
            })?;
            let msg_type = if ff {
                message_type::REQUEST_NO_RETURN
            } else {
                message_type::REQUEST
            };
            let counter = self.state.next_counter(&cfg.protection);
            let session_id = self.state.next_session();
            (
                Some(make_prefix(
                    client_id,
                    session_id,
                    service.major,
                    msg_type,
                    return_code::OK,
                )),
                Stamp::ordinary(counter),
            )
        };
        let out = cfg
            .protection
            .protect_with_prefix(wire_prefix.as_ref(), payload.as_slice(), stamp)
            .map_err(|_| {
                super::super::err(
                    ErrorCode::InvalidMessage,
                    "payload outside configured E2E length",
                )
            })?;
        let check = (!ff).then(|| PendingReplyCheck {
            token_handle,
            method,
            cfg: Arc::clone(cfg),
            request_stamp: stamp,
        });
        Ok((wire_prefix, Payload::from(out), check))
    }

    /// Protect an outbound Event or Field Notifier notification under this
    /// stream's lock so counter allocation and downstream enqueue stay ordered.
    pub(in crate::engine::application) fn prepare_notification(
        &mut self,
        service: ServiceId,
        cfg: &E2eConfig,
        payload: Payload,
    ) -> Result<(Option<[u8; 8]>, Payload), super::super::Error> {
        cfg.protection
            .validate_business_length(payload.len())
            .map_err(|_| {
                super::super::err(
                    ErrorCode::InvalidMessage,
                    "payload outside configured E2E length",
                )
            })?;
        let counter = self.state.next_counter(&cfg.protection);
        let session_id = self.state.next_session();
        let wire_prefix = make_prefix(
            0,
            session_id,
            service.major,
            message_type::NOTIFICATION,
            return_code::OK,
        );
        let out = cfg
            .protection
            .protect_with_prefix(
                Some(&wire_prefix),
                payload.as_slice(),
                Stamp::ordinary(counter),
            )
            .map_err(|_| {
                super::super::err(
                    ErrorCode::InvalidMessage,
                    "payload outside configured E2E length",
                )
            })?;
        Ok((Some(wire_prefix), Payload::from(out)))
    }
}

/// Resolve the per-stream TX handle for an Event or Field Notifier under a
/// brief `E2eState` lock without advancing any counter.
pub(in crate::engine::application) fn prepare_notification_tx(
    state: &Mutex<E2eState>,
    service: ServiceId,
    event: u16,
) -> PreparedTx {
    PreparedTx {
        stream: state.lock().tx_stream(service, event),
        client_id: None,
    }
}

/// Resolve the per-stream TX handle and client identity under a brief `E2eState`
/// lock without advancing any counter.
pub(in crate::engine::application) fn prepare_tx_stream(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &E2eConfig,
    domain: &str,
    method: u16,
    is_direct: bool,
) -> Result<PreparedTx, super::super::Error> {
    if cfg.protection.profile.method() {
        if cfg.source_id.is_none() {
            return Err(super::super::err(
                ErrorCode::InvalidConfig,
                "method E2E caller needs source_id",
            ));
        }
        let stream = state.lock().tx_stream(service, method);
        Ok(PreparedTx {
            stream,
            client_id: None,
        })
    } else {
        let mut e2e = state.lock();
        let client_id = e2e.client_id_for(service, domain, is_direct)?;
        let stream = e2e.tx_stream(service, method);
        Ok(PreparedTx {
            stream,
            client_id: Some(client_id),
        })
    }
}

/// Protect an outbound client request (RR or FF) in a single call. Used by unit
/// tests that inspect protected payloads directly without an enqueue step.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(in crate::engine::application) fn prepare_request(
    state: &Mutex<E2eState>,
    token_handle: u64,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    domain: &str,
    method: u16,
    ff: bool,
    is_direct: bool,
    payload: Payload,
) -> Result<PreparedRequest, super::super::Error> {
    cfg.protection
        .validate_business_length(payload.len())
        .map_err(|_| {
            super::super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            )
        })?;
    let tx = prepare_tx_stream(state, service, cfg, domain, method, is_direct)?;
    tx.lock()
        .prepare_request(token_handle, service, cfg, method, ff, payload)
}

/// Pure, lock-free E2E reply header/CRC/sequence inspection. Does not acquire
/// `Mutex<E2eState>` or advance the reply state machine, so callers can verify
/// the payload outside locks and step the state machine via
/// [`finish_reply_check`] only at the atomic commit point.
pub(in crate::engine::application) fn inspect_reply(
    check: &PendingReplyCheck,
    service: ServiceId,
    msg_type: u8,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, ProfileCheckStatus) {
    let is_method = check.cfg.protection.profile.method();
    let prefix = if is_method {
        None
    } else {
        let Some(p) = validate_ordinary_prefix(wire_prefix, service.major, msg_type) else {
            log_e2e_failure(
                RATE_CLIENT_REPLY_CHECK,
                "reply_check_failed",
                service,
                format_args!(
                    "reason=invalid_prefix method=0x{:04x} profile={:?}",
                    check.method, check.cfg.protection.profile
                ),
            );
            return (Payload::new(), ProfileCheckStatus::Error);
        };
        Some(p)
    };
    let expected = if is_method {
        match msg_type {
            message_type::RESPONSE => Some(MethodKind::Response),
            message_type::ERROR => Some(MethodKind::ErrorResponse),
            _ => None,
        }
    } else {
        None
    };
    let (body, stamp) = match check.cfg.protection.inspect_with_prefix(
        prefix.as_ref(),
        payload.as_slice(),
        expected,
    ) {
        Ok((at, end, s)) => (strip_header(&payload, at, end), Ok(s)),
        Err(e) => (strip_header_best_effort(&check.cfg, &payload), Err(e)),
    };
    let profile = match stamp {
        Ok(s) if s.matches_request(check.request_stamp) => ProfileCheckStatus::Ok,
        Ok(s) if s.source_id() == check.request_stamp.source_id() => {
            ProfileCheckStatus::WrongSequence
        }
        _ => ProfileCheckStatus::Error,
    };
    if profile != ProfileCheckStatus::Ok {
        log_e2e_failure(
            RATE_CLIENT_REPLY_CHECK,
            "reply_check_failed",
            service,
            format_args!(
                "method=0x{:04x} profile={:?} check={profile:?}",
                check.method, check.cfg.protection.profile
            ),
        );
    }
    (body, profile)
}

/// Step the E2E reply state machine once for a verified reply that has reached
/// its atomic commit point.
pub(in crate::engine::application) fn finish_reply_check(
    state: &mut E2eState,
    check: &PendingReplyCheck,
    service: ServiceId,
    profile: ProfileCheckStatus,
) -> E2eStatus {
    let sm_state = state.step_reply_sm(
        Some(service),
        check.token_handle,
        check.method,
        &check.cfg,
        profile,
    );
    E2eStatus {
        profile,
        state: sm_state,
    }
}

pub(in crate::engine::application) fn verify_reply(
    state: &Mutex<E2eState>,
    check: &PendingReplyCheck,
    service: ServiceId,
    msg_type: u8,
    _normalized_rc: u8,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, E2eStatus) {
    let (body, profile) = inspect_reply(check, service, msg_type, wire_prefix, payload);
    let status = finish_reply_check(&mut state.lock(), check, service, profile);
    (body, status)
}

/// Verify an incoming server request (RR or FF). CRC verification, `source_hint`,
/// zero-copy stripping, and any error-reply protection run 100% outside `Mutex<E2eState>`.
#[allow(clippy::too_many_arguments)]
pub(in crate::engine::application) fn verify_request(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    method: u16,
    ff: bool,
    origin: OriginKey,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> ServerRxOutcome {
    let default_type = if ff {
        message_type::REQUEST_NO_RETURN
    } else {
        message_type::REQUEST
    };
    let is_method = cfg.protection.profile.method();
    let (prefix, invalid_prefix) = if is_method {
        (None, false)
    } else {
        match validate_ordinary_prefix(wire_prefix, service.major, default_type) {
            Some(p) => (Some(p), false),
            None => (None, true),
        }
    };
    let (body, stamp, profile, sm_state) = if invalid_prefix {
        (Payload::new(), None, ProfileCheckStatus::Error, None)
    } else {
        let expected = is_method.then_some(MethodKind::Request);
        let (body, stamp) =
            match cfg
                .protection
                .inspect_with_prefix(prefix.as_ref(), payload.as_slice(), expected)
            {
                Ok((at, end, s)) => (strip_header(&payload, at, end), Some(s)),
                Err(_) => (strip_header_best_effort(cfg, &payload), None),
            };
        let source_hint = if stamp.is_none() {
            cfg.protection.source_hint(payload.as_slice())
        } else {
            None
        };
        let (profile, sm_state) =
            state
                .lock()
                .check_server_rx(service, method, origin, cfg, stamp, source_hint);
        (body, stamp, profile, sm_state)
    };
    if !profile.accepted() {
        let action = if cfg.on_error == E2eErrorPolicy::Reply {
            if ff { "drop" } else { "reject" }
        } else {
            "deliver"
        };
        if invalid_prefix {
            log_e2e_failure(
                RATE_SERVER_RX_CHECK,
                "request_check_failed",
                service,
                format_args!(
                    "reason=invalid_prefix method=0x{method:04x} ff={ff} profile={:?} action={action}",
                    cfg.protection.profile
                ),
            );
        } else {
            log_e2e_failure(
                RATE_SERVER_RX_CHECK,
                "request_check_failed",
                service,
                format_args!(
                    "method=0x{method:04x} ff={ff} profile={:?} check={profile:?} action={action}",
                    cfg.protection.profile
                ),
            );
        }
    }
    if cfg.on_error == E2eErrorPolicy::Reply && !profile.accepted() {
        if ff {
            return ServerRxOutcome::Drop;
        }
        if invalid_prefix {
            return ServerRxOutcome::Reject {
                message_type: message_type::ERROR,
                return_code: return_code::E2E,
                wire_prefix: None,
                payload: Payload::new(),
            };
        }
        let code = match profile {
            ProfileCheckStatus::Repeated => return_code::E2E_REPEATED,
            ProfileCheckStatus::WrongSequence => return_code::E2E_WRONG_SEQUENCE,
            ProfileCheckStatus::NoNewData => return_code::E2E_NO_NEW_DATA,
            _ => return_code::E2E,
        };
        let (mt, rc, reply_prefix, reply_payload) =
            protect_error_reply(cfg, service, stamp, prefix, code);
        return ServerRxOutcome::Reject {
            message_type: mt,
            return_code: rc,
            wire_prefix: reply_prefix,
            payload: reply_payload,
        };
    }
    ServerRxOutcome::Deliver {
        payload: body,
        e2e: Some(E2eStatus {
            profile,
            state: sm_state,
        }),
        reply_ctx: Some(Box::new(ReplyProtection {
            cfg: Arc::clone(cfg),
            service,
            req_stamp: stamp,
            req_prefix: prefix,
            commit_allowed: stamp.is_some(),
            field: None,
        })),
    }
}

/// Protect an outbound Event or Field Notifier notification once for all subscribers.
/// CRC runs under the per-stream `TxStream` lock, not the global `Mutex<E2eState>`.
pub(in crate::engine::application) fn prepare_notification(
    state: &Mutex<E2eState>,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    event: u16,
    payload: Payload,
) -> Result<(Option<[u8; 8]>, Payload), super::super::Error> {
    prepare_notification_tx(state, service, event)
        .lock()
        .prepare_notification(service, cfg, payload)
}

/// Verify an incoming Event or Field Notifier notification for one subscription:
/// scatter-gather CRC and zero-copy header stripping run 100% outside `Mutex<E2eState>`.
pub(in crate::engine::application) fn verify_notification(
    state: &Mutex<E2eState>,
    subscription_handle: u64,
    service: ServiceId,
    cfg: &Arc<E2eConfig>,
    event: u16,
    wire_prefix: Option<[u8; 8]>,
    payload: Payload,
) -> (Payload, Option<E2eStatus>) {
    let is_method = cfg.protection.profile.method();
    let prefix = if is_method {
        None
    } else {
        let Some(p) =
            validate_ordinary_prefix(wire_prefix, service.major, message_type::NOTIFICATION)
        else {
            log_e2e_failure(
                RATE_CLIENT_EVENT_CHECK,
                "notification_check_failed",
                service,
                format_args!(
                    "reason=invalid_prefix event_id=0x{event:04x} sub={subscription_handle} profile={:?}",
                    cfg.protection.profile
                ),
            );
            let status = state.lock().step_event_rx(
                service,
                subscription_handle,
                event,
                cfg,
                Err(ProfileCheckStatus::Error),
            );
            return (Payload::new(), Some(status));
        };
        Some(p)
    };
    let (body, stamp_res) =
        match cfg
            .protection
            .inspect_with_prefix(prefix.as_ref(), payload.as_slice(), None)
        {
            Ok((at, end, s)) => (strip_header(&payload, at, end), Ok(s)),
            Err(e) => (strip_header_best_effort(cfg, &payload), Err(e)),
        };
    let status = state
        .lock()
        .step_event_rx(service, subscription_handle, event, cfg, stamp_res);
    if !status.profile.accepted() {
        log_e2e_failure(
            RATE_CLIENT_EVENT_CHECK,
            "notification_check_failed",
            service,
            format_args!(
                "event_id=0x{event:04x} sub={subscription_handle} profile={:?} check={:?}",
                cfg.protection.profile, status.profile
            ),
        );
    }
    (body, Some(status))
}

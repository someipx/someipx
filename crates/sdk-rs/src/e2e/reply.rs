//! Stateless server-side E2E reply protection and error-reply fallback.
use super::super::{MethodResponse, Payload, ResponseKind, ServiceId};
use super::{E2E_RATE, ProtectedReply, RATE_REPLY_PROTECT, ReplyProtection};
use someipx_config::E2eConfig;
use someipx_ipc::ErrorCode;
use someipx_ipc::protocol::{message_type, return_code};
use someipx_observability::{self as app_log, Level, Suppressed};
use someipx_wire::e2e::Stamp;

pub(super) fn protect_error_reply(
    cfg: &E2eConfig,
    service: ServiceId,
    req_stamp: Option<Stamp>,
    req_prefix: Option<[u8; 8]>,
    code: u8,
) -> (u8, u8, Option<[u8; 8]>, Payload) {
    let error_code = if req_stamp.is_some() {
        code
    } else {
        return_code::E2E
    };
    let is_method = cfg.protection.profile.method();
    if let Some(stamp) = req_stamp {
        let reply_prefix = (!is_method).then(|| {
            let p = req_prefix.unwrap_or([
                0,
                0,
                0,
                0,
                someipx_wire::protocol::PROTOCOL_VERSION,
                service.major,
                0,
                0,
            ]);
            [
                p[0],
                p[1],
                p[2],
                p[3],
                p[4],
                p[5],
                message_type::ERROR,
                error_code,
            ]
        });
        let reply_stamp = stamp.reply(true);
        if let Ok(out) = cfg
            .protection
            .protect_with_prefix(reply_prefix.as_ref(), &[], reply_stamp)
        {
            return (
                message_type::ERROR,
                error_code,
                reply_prefix,
                Payload::from(out),
            );
        }
        let final_code =
            if (return_code::E2E_REPEATED..=return_code::E2E_NO_NEW_DATA).contains(&error_code) {
                error_code
            } else {
                return_code::E2E_NOT_AVAILABLE
            };
        return (
            message_type::ERROR,
            final_code,
            reply_prefix,
            Payload::new(),
        );
    }
    let reply_prefix = (!is_method).then(|| {
        let p = req_prefix.unwrap_or([
            0,
            0,
            0,
            0,
            someipx_wire::protocol::PROTOCOL_VERSION,
            service.major,
            0,
            0,
        ]);
        [
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            message_type::ERROR,
            return_code::E2E,
        ]
    });
    (
        message_type::ERROR,
        return_code::E2E,
        reply_prefix,
        Payload::new(),
    )
}

impl ReplyProtection {
    fn reject_invalid_reply_length(
        &self,
        response: &MethodResponse,
        rc: u8,
    ) -> Option<ProtectedReply> {
        // Check BOTH Setter reply business length AND Field Notifier E2E business
        // length before protecting. Any violation converts OK into ERROR +
        // E2E_NOT_AVAILABLE and blocks both cache update and broadcast.
        let setter_len_invalid = response.kind == ResponseKind::Response
            && rc == return_code::OK
            && self
                .cfg
                .protection
                .validate_business_length(response.payload.len())
                .is_err();
        let notifier_len_invalid = response.kind == ResponseKind::Response
            && rc == return_code::OK
            && self.commit_allowed
            && self
                .field
                .as_ref()
                .and_then(|f| f.notifier_e2e.as_ref())
                .is_some_and(|n_cfg| {
                    n_cfg
                        .protection
                        .validate_business_length(response.payload.len())
                        .is_err()
                });
        if !setter_len_invalid && !notifier_len_invalid {
            return None;
        }
        if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
            app_log::emit(
                Level::Warn,
                "sdk.e2e",
                format_args!(
                    "event=reply_protect_failed reason=invalid_length svc=0x{:04x} inst=0x{:04x} major={} len={} setter_invalid={setter_len_invalid} notifier_invalid={notifier_len_invalid} fallback_rc=0x{:02x}{}",
                    self.service.service_id,
                    self.service.instance_id,
                    self.service.major,
                    response.payload.len(),
                    return_code::E2E_NOT_AVAILABLE,
                    Suppressed(suppressed)
                ),
            );
        }
        Some(self.reject_code(return_code::E2E_NOT_AVAILABLE))
    }

    fn build_reply_prefix(&self, msg_type: u8, rc: u8) -> Option<[u8; 8]> {
        (!self.cfg.protection.profile.method()).then(|| {
            let p = self.req_prefix.unwrap_or([
                0,
                0,
                0,
                0,
                someipx_wire::protocol::PROTOCOL_VERSION,
                self.service.major,
                0,
                0,
            ]);
            [p[0], p[1], p[2], p[3], p[4], p[5], msg_type, rc]
        })
    }

    /// Statelessly protect a server reply completely outside `Mutex<E2eState>`.
    pub(in crate::engine::application) fn protect(
        &self,
        response: MethodResponse,
    ) -> ProtectedReply {
        let msg_type = response.message_type();
        let rc = response.wire_return_code();
        if let Some(rejected) = self.reject_invalid_reply_length(&response, rc) {
            return rejected;
        }
        let Some(req_stamp) = self.req_stamp else {
            if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
                app_log::emit(
                    Level::Warn,
                    "sdk.e2e",
                    format_args!(
                        "event=reply_protect_failed reason=missing_request_stamp svc=0x{:04x} inst=0x{:04x} major={} fallback_rc=0x{:02x}{}",
                        self.service.service_id,
                        self.service.instance_id,
                        self.service.major,
                        return_code::E2E,
                        Suppressed(suppressed)
                    ),
                );
            }
            return self.reject_code(return_code::E2E);
        };
        let business =
            (self.commit_allowed && msg_type == message_type::RESPONSE && rc == return_code::OK)
                .then(|| response.payload.clone());
        let reply_prefix = self.build_reply_prefix(msg_type, rc);
        let reply_stamp = req_stamp.reply(msg_type == message_type::ERROR);
        if let Ok(out) = self.cfg.protection.protect_with_prefix(
            reply_prefix.as_ref(),
            response.payload.as_slice(),
            reply_stamp,
        ) {
            return ProtectedReply {
                message_type: msg_type,
                return_code: rc,
                wire_prefix: reply_prefix,
                payload: Payload::from(out),
                commit_field: business.is_some(),
                business_value: business,
            };
        }
        let fallback_code =
            if (return_code::E2E_REPEATED..=return_code::E2E_NO_NEW_DATA).contains(&rc) {
                rc
            } else {
                return_code::E2E_NOT_AVAILABLE
            };
        if let Some(suppressed) = E2E_RATE.check(RATE_REPLY_PROTECT) {
            app_log::emit(
                Level::Warn,
                "sdk.e2e",
                format_args!(
                    "event=reply_protect_failed reason=protect_error svc=0x{:04x} inst=0x{:04x} major={} len={} fallback_rc=0x{fallback_code:02x}{}",
                    self.service.service_id,
                    self.service.instance_id,
                    self.service.major,
                    response.payload.len(),
                    Suppressed(suppressed)
                ),
            );
        }
        self.reject_code(fallback_code)
    }

    pub(in crate::engine::application) fn reject_code(&self, code: u8) -> ProtectedReply {
        let (mt, final_code, wire_prefix, payload) = protect_error_reply(
            &self.cfg,
            self.service,
            self.req_stamp,
            self.req_prefix,
            code,
        );
        ProtectedReply {
            message_type: mt,
            return_code: final_code,
            wire_prefix,
            payload,
            commit_field: false,
            business_value: None,
        }
    }

    pub(in crate::engine::application) fn check_explicit_length(
        &self,
        response: &MethodResponse,
    ) -> Result<(), super::super::Error> {
        if self
            .cfg
            .protection
            .validate_business_length(response.payload.len())
            .is_err()
        {
            return Err(super::super::err(
                ErrorCode::InvalidMessage,
                "payload outside configured E2E length",
            ));
        }
        Ok(())
    }
}

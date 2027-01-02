use super::*;
use crate::time::FineMonoTime;
use someipx_wire::protocol::{message_type, return_code};

#[test]
fn validate_reply_header_enforces_rfc_and_autosar_rules() {
    assert_eq!(
        validate_reply_header(message_type::RESPONSE, return_code::OK),
        Ok(ReplyKind::Response)
    );
    assert_eq!(
        validate_reply_header(message_type::RESPONSE, return_code::NOT_OK),
        Ok(ReplyKind::Response)
    );
    assert_eq!(
        validate_reply_header(message_type::ERROR, return_code::NOT_OK),
        Ok(ReplyKind::Error)
    );
    assert_eq!(
        validate_reply_header(message_type::ERROR, return_code::OK),
        Err(ReplyHeaderError::ErrorWithOkCode)
    );
    assert_eq!(
        validate_reply_header(message_type::RESPONSE, return_code::TIMEOUT),
        Err(ReplyHeaderError::InternalOnlyReturnCode)
    );
    assert_eq!(
        validate_reply_header(message_type::ERROR, return_code::NOT_REACHABLE),
        Err(ReplyHeaderError::InternalOnlyReturnCode)
    );
    assert_eq!(
        validate_reply_header(message_type::REQUEST, return_code::OK),
        Err(ReplyHeaderError::InvalidMessageType)
    );
}

#[test]
fn call_slot_state_same_microsecond_fine_ordering_and_deadline_boundaries() {
    let deadline = FineMonoTime::from_nanos(2_000_000);
    let mut slot = CallSlotState::new(
        CallMode::RequestResponse,
        SendGate::RequireTimestampOrder,
        deadline,
        true,
    );
    // Reply before send completes -> rejected without consuming slot.
    assert_eq!(
        slot.decide_reply(
            ReplyKind::Response,
            Some(FineMonoTime::from_nanos(1_000_001)),
            FineMonoTime::from_nanos(1_000_001),
        ),
        Err(CallEventReject::BeforeSendCompleted)
    );
    assert!(slot.is_waiting());

    // Write completes at 1_000_002ns (same microsecond as 1_000_001ns).
    slot.record_send_progress(SendProgress::Complete(Some(FineMonoTime::from_nanos(
        1_000_002,
    ))));
    // Early reply captured at 1_000_001ns but processed late still rejected!
    assert_eq!(
        slot.decide_reply(
            ReplyKind::Response,
            Some(FineMonoTime::from_nanos(1_000_001)),
            FineMonoTime::from_nanos(1_500_000),
        ),
        Err(CallEventReject::BeforeSendCompleted)
    );
    assert!(slot.is_waiting());

    // Exact equal timestamp (written_at == received_at) strictly before deadline succeeds.
    assert_eq!(
        slot.decide_reply(
            ReplyKind::Response,
            Some(FineMonoTime::from_nanos(1_000_002)),
            FineMonoTime::from_nanos(1_999_999),
        ),
        Ok((
            TerminalKind::Response(ReplyKind::Response),
            E2eTimeoutEffect::None
        ))
    );
    // Subsequent timeout cannot overwrite decided slot.
    assert_eq!(
        slot.decide_terminal(TerminalKind::Timeout, deadline, false),
        Err(CallEventReject::AlreadyDecided)
    );

    // Reply arriving AT exact deadline turns into Timeout and steps E2E once.
    let mut at_deadline = CallSlotState::new(
        CallMode::RequestResponse,
        SendGate::NotRequired,
        deadline,
        true,
    );
    assert_eq!(
        at_deadline.decide_reply(ReplyKind::Response, None, deadline),
        Ok((TerminalKind::Timeout, E2eTimeoutEffect::StepNoNewDataOnce))
    );
    assert_eq!(
        at_deadline.decide_terminal(TerminalKind::Timeout, deadline, false),
        Err(CallEventReject::AlreadyDecided)
    );
}

#[test]
fn session_admission_early_cancel_window_bounds_and_cleanup() {
    let mut adm = SessionCallAdmission::new();
    assert_eq!(
        adm.record_cancel(5, true),
        CancelRecordDecision::RecordedEarly
    );
    assert_eq!(
        adm.admit_operation(5, true, true, true, Some(0)),
        AdmitOpDecision::CancelledBeforeDispatch {
            deadline_elapsed: true
        }
    );
    // Duplicate of op 5 is rejected.
    assert_eq!(
        adm.admit_operation(5, true, true, true, Some(0)),
        AdmitOpDecision::StaleOrDuplicate
    );
    // Cancel outside forward window is rejected cleanly.
    assert_eq!(
        adm.record_cancel(5 + OPERATION_REORDER_WINDOW + 1, false),
        CancelRecordDecision::OutsideWindow
    );
}

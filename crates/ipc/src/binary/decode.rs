//! Binary IPC decoding for [`Command`], [`Reply`], and [`Event`].

use super::codec::{Decoder, WIRE_PREFIX_FLAG, bad, decode_client_id_map, decode_prefix_tail};
use crate::{CallbackState, Command, Event, Reply, ReplyTiming, SdkReplyFailure};
use std::io;

pub(super) fn decode_command(d: &mut Decoder<'_>) -> io::Result<Command> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && !matches!(tag, 9 | 11 | 12 | 13 | 14 | 20 | 28) {
        return Err(bad());
    }
    match tag {
        1..=10 | 18 | 19 | 21 | 22 => decode_session_and_service_command(d, tag, has_prefix),
        11..=15 | 20 | 28 => decode_data_plane_command(d, tag, has_prefix),
        16 | 23 | 24 | 27 | 29..=34 => decode_control_and_direct_command(d, tag),
        _ => Err(bad()),
    }
}

fn decode_session_and_service_command(
    d: &mut Decoder<'_>,
    tag: u8,
    has_prefix: bool,
) -> io::Result<Command> {
    Ok(match tag {
        1 => Command::Attach {
            name: d.str()?,
            config: d.str()?,
        },
        2 => Command::Close,
        3 => Command::Find {
            domain: d.str()?,
            service_id: d.u16()?,
            instance_id: d.o16()?,
            major: d.o8()?,
            minor: d.o32()?,
        },
        4 => Command::Provide { service: d.key()? },
        5 => Command::Use { service: d.key()? },
        6 => Command::Release { handle: d.u64()? },
        7 => Command::RegisterMethod {
            service: d.key()?,
            method: d.u16()?,
        },
        8 => Command::RegisterEvent {
            service: d.key()?,
            event: d.u16()?,
        },
        9 => Command::RegisterField {
            service: d.key()?,
            field: d.u16()?,
            getter: d.o16()?,
            setter: d.o16()?,
            notifier: d.o16()?,
            initial: d.initial()?,
            initial_wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        10 => Command::Subscribe {
            service: d.key()?,
            events: d.events()?,
        },
        18 => Command::BindData {
            session: d.session()?,
            credential: d.str()?,
        },
        19 => Command::AcquireService {
            service: d.key()?,
            minor: d.u32()?,
        },
        21 => Command::SubscribeWithToken {
            handle: d.u64()?,
            events: d.events()?,
        },
        22 => Command::RequireServiceTokens,
        _ => unreachable!("dispatched by decode_command"),
    })
}

fn decode_data_plane_command(
    d: &mut Decoder<'_>,
    tag: u8,
    has_prefix: bool,
) -> io::Result<Command> {
    Ok(match tag {
        28 => {
            let handle = d.u64()?;
            let count = d.u32()? as usize;
            if count == 0 || count > 1024 {
                return Err(bad());
            }
            let delivered = (0..count)
                .map(|_| d.u64())
                .collect::<io::Result<Vec<_>>>()?;
            let payload = d.payload()?;
            let wire_prefix = decode_prefix_tail(d, has_prefix)?;
            Command::PublishRemaining {
                handle,
                delivered,
                payload,
                wire_prefix,
            }
        }
        11 => Command::Publish {
            handle: d.u64()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        12 => Command::UpdateField {
            handle: d.u64()?,
            payload: d.payload()?,
            notify: d.bool()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        13 => Command::Call {
            service: d.key()?,
            method: d.u16()?,
            payload: d.payload()?,
            timeout_ms: d.u64()?,
            fire_and_forget: d.bool()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        14 => Command::Reply {
            confirm: d.bool()?,
            token: d.u64()?,
            message_type: d.u8()?,
            return_code: d.u8()?,
            payload: d.payload()?,
            sdk_failure: match d.u8()? {
                0 => None,
                1 => Some(SdkReplyFailure::HandlerMissing),
                2 => Some(SdkReplyFailure::CallbackCapacity),
                3 => Some(SdkReplyFailure::Unanswered),
                4 => Some(SdkReplyFailure::CallbackUnwinding),
                5 => Some(SdkReplyFailure::ReplyCapacity),
                6 => Some(SdkReplyFailure::InvalidCallbackReply),
                _ => return Err(bad()),
            },
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
            timing: if d.bool()? {
                Some(ReplyTiming {
                    sdk_received: d.u64()?,
                    callback_started: d.u64()?,
                    reply_submitted: d.u64()?,
                    write_started: d.u64()?,
                })
            } else {
                None
            },
        },
        15 => Command::Cancel {
            operation: d.u64()?,
            deadline_elapsed: d.bool()?,
        },
        20 => Command::CallWithToken {
            handle: d.u64()?,
            method: d.u16()?,
            payload: d.payload()?,
            timeout_ms: d.u64()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        _ => unreachable!("dispatched by decode_command"),
    })
}

fn decode_control_and_direct_command(d: &mut Decoder<'_>, tag: u8) -> io::Result<Command> {
    Ok(match tag {
        16 => Command::Snapshot,
        23 => Command::TraceRequests {
            service_id: d.u16()?,
            method: d.u16()?,
            seconds: d.u16()?,
            include_direct: d.bool()?,
        },
        24 => Command::CallbackObservation {
            token: d.u64()?,
            state: match d.u8()? {
                0 => CallbackState::NotTracked,
                1 => CallbackState::Queued,
                2 => CallbackState::Running,
                3 => CallbackState::Deferred,
                _ => return Err(bad()),
            },
        },
        27 => Command::DirectDetach {
            key: d.grant_key()?,
            generation: d.u64()?,
            reason: d.error()?,
        },
        29 => Command::DirectAttachAck {
            key: d.grant_key()?,
            generation: d.u64()?,
        },
        30 => Command::ReloadSecurity,
        31 => Command::PauseDomain { domain: d.str()? },
        32 => Command::ResumeDomain { domain: d.str()? },
        33 => {
            let spec = if d.bool()? { Some(d.str()?) } else { None };
            let rate_limit = if d.bool()? { Some(d.str()?) } else { None };
            let duration_secs = if d.bool()? { Some(d.u32()?) } else { None };
            Command::SetLogFilter {
                spec,
                rate_limit,
                duration_secs,
            }
        }
        34 => {
            let domain = if d.bool()? { Some(d.str()?) } else { None };
            let category = if d.bool()? { Some(d.str()?) } else { None };
            let limit = d.u16()?;
            Command::FlightEvents {
                domain,
                category,
                limit,
            }
        }
        _ => unreachable!("dispatched by decode_command"),
    })
}

pub(super) fn decode_reply(d: &mut Decoder<'_>) -> io::Result<Reply> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && tag != 4 {
        return Err(bad());
    }
    Ok(match tag {
        1 => Reply::Attached {
            session: d.session()?,
            local_client_id: d.u16()?,
            e2e_client_ids: decode_client_id_map(d)?,
        },
        2 => Reply::Handle { handle: d.u64()? },
        3 => Reply::Accepted,
        4 => Reply::Response {
            message_type: d.u8()?,
            return_code: d.u8()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        5 => Reply::Snapshot { value: d.json()? },
        6 => Reply::BindRequired {
            session: d.session()?,
            credential: d.str()?,
        },
        _ => return Err(bad()),
    })
}

pub(super) fn decode_event(d: &mut Decoder<'_>) -> io::Result<Event> {
    let raw_tag = d.u8()?;
    let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
    let tag = raw_tag & !WIRE_PREFIX_FLAG;
    if has_prefix && !matches!(tag, 4 | 8 | 9) {
        return Err(bad());
    }
    Ok(match tag {
        1 => Event::Discovered {
            service: d.key()?,
            minor: d.u32()?,
            available: d.bool()?,
        },
        2 => Event::Service {
            service: d.key()?,
            minor: d.o32()?,
            discovered: d.bool()?,
            transport_ready: d.bool()?,
        },
        3 => Event::Subscription {
            handle: d.u64()?,
            state: d.state()?,
        },
        4 => Event::Notification {
            subscription: None,
            service: d.key()?,
            event: d.u16()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        8 => Event::Notification {
            subscription: Some(d.u64()?),
            service: d.key()?,
            event: d.u16()?,
            payload: d.payload()?,
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        9 => Event::Invocation {
            timing_ns: d.bool()?.then_some(0),
            token: d.u64()?,
            service: d.key()?,
            method: d.u16()?,
            payload: d.payload()?,
            fire_and_forget: d.bool()?,
            context: Box::new(d.request_context()?),
            wire_prefix: decode_prefix_tail(d, has_prefix)?,
        },
        10 => Event::InspectCallback { token: d.u64()? },
        6 => Event::Gap { dropped: d.u64()? },
        7 => Event::Closed { reason: d.error()? },
        11 => Event::DirectAttach {
            grant: Box::new(d.direct_grant()?),
            endpoint: None,
        },
        13 => Event::DirectDetach {
            key: d.grant_key()?,
            generation: d.u64()?,
            reason: d.error()?,
            drain: d.bool()?,
        },
        _ => return Err(bad()),
    })
}

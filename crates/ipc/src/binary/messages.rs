//! Declarative binary IPC codecs for [`Command`], [`Reply`], and [`Event`].
//! Each variant's wire tag and field order are declared once so encode and
//! decode stay in lockstep; hot data-plane frames inline into `FrameHead`
//! with zero-copy `Payload` slices.

use super::codec::{
    BinCodec, Decoder, Encoder, OptByteEnum, WIRE_PREFIX_FLAG, bad, decode_prefix_tail,
    encode_prefix_tail, encode_tag,
};
use crate::{Command, DirectEndpoint, Event, Handle, Reply, SdkReplyFailure};
use std::io;

fn enc_delivered(v: &[Handle], e: &mut Encoder) {
    (v.len() as u32).enc(e);
    for h in v {
        h.enc(e);
    }
}

fn dec_delivered(d: &mut Decoder<'_>) -> io::Result<Vec<Handle>> {
    let count = u32::dec(d)? as usize;
    if count == 0 || count > 1024 || count > d.remaining() / 8 {
        return Err(bad());
    }
    (0..count).map(|_| u64::dec(d)).collect()
}

#[inline]
fn enc_timing_flag(v: &Option<u64>, e: &mut Encoder) {
    v.is_some().enc(e);
}

#[inline]
fn dec_timing_flag(d: &mut Decoder<'_>) -> io::Result<Option<u64>> {
    Ok(bool::dec(d)?.then_some(0))
}

#[inline]
fn enc_skip(_: &Option<DirectEndpoint>, _: &mut Encoder) {}

#[inline]
fn dec_none(_: &mut Decoder<'_>) -> io::Result<Option<DirectEndpoint>> {
    Ok(None)
}

macro_rules! bin_tagged_enum {
    (@enc $val:expr, $e:ident,) => { BinCodec::enc($val, $e) };
    (@enc $val:expr, $e:ident, ($enc:path, $_dec:path)) => { $enc($val, $e) };
    (@dec $d:ident,) => { BinCodec::dec($d)? };
    (@dec $d:ident, ($_enc:path, $dec:path)) => { $dec($d)? };
    (
        $enc_fn:ident, $dec_fn:ident, $ty:ident {
            unit { $($u_tag:literal => $u_var:ident,)* }
            plain {
                $($p_tag:literal => $p_var:ident { $($pf:ident $(: ($pe:path, $pd:path))?),+ $(,)? },)*
            }
            prefix {
                $($x_tag:literal => $x_var:ident ($x_pre:ident) { $($xf:ident $(: ($xe:path, $xd:path))?),+ $(,)? },)*
            }
            $(
                custom($e:ident, $d:ident) {
                    encode { $($enc_pat:pat => $enc_expr:expr,)* }
                    decode { $($dec_pat:pat => $dec_expr:expr,)* }
                }
            )?
        }
    ) => {
        pub(super) fn $enc_fn(v: &$ty, e: &mut Encoder) {
            match v {
                $(
                    $ty::$u_var => ($u_tag as u8).enc(e),
                )*
                $(
                    $ty::$p_var { $($pf),+ } => {
                        ($p_tag as u8).enc(e);
                        $(bin_tagged_enum!(@enc $pf, e, $(($pe, $pd))?);)+
                    }
                )*
                $(
                    $ty::$x_var { $($xf,)+ $x_pre } => {
                        encode_tag(e, $x_tag, $x_pre);
                        $(bin_tagged_enum!(@enc $xf, e, $(($xe, $xd))?);)+
                        encode_prefix_tail(e, $x_pre);
                    }
                )*
                $(
                    $(
                        $enc_pat => {
                            let $e = e;
                            $enc_expr
                        }
                    )*
                )?
            }
        }

        pub(super) fn $dec_fn(d: &mut Decoder<'_>) -> io::Result<$ty> {
            let raw_tag = u8::dec(d)?;
            let has_prefix = (raw_tag & WIRE_PREFIX_FLAG) != 0;
            let tag = raw_tag & !WIRE_PREFIX_FLAG;
            Ok(match (tag, has_prefix) {
                $(
                    ($u_tag, false) => $ty::$u_var,
                )*
                $(
                    ($p_tag, false) => $ty::$p_var {
                        $($pf: bin_tagged_enum!(@dec d, $(($pe, $pd))?),)+
                    },
                )*
                $(
                    ($x_tag, has_prefix) => $ty::$x_var {
                        $($xf: bin_tagged_enum!(@dec d, $(($xe, $xd))?),)+
                        $x_pre: decode_prefix_tail(d, has_prefix)?,
                    },
                )*
                $(
                    $(
                        $dec_pat => {
                            let $d = d;
                            $dec_expr
                        }
                    )*
                )?
                _ => return Err(bad()),
            })
        }
    };
}

bin_tagged_enum!(encode_command, decode_command, Command {
    unit {
        2 => Close,
        16 => Snapshot,
        22 => RequireServiceTokens,
        30 => ReloadSecurity,
    }
    plain {
        1 => Attach { name, config },
        3 => Find { domain, service_id, instance_id, major, minor },
        4 => Provide { service },
        5 => Use { service },
        6 => Release { handle },
        7 => RegisterMethod { service, method },
        8 => RegisterEvent { service, event },
        10 => Subscribe { service, events },
        15 => Cancel { operation, deadline_elapsed },
        18 => BindData { session, credential },
        19 => AcquireService { service, minor },
        21 => SubscribeWithToken { handle, events },
        23 => TraceRequests { service_id, method, seconds, include_direct },
        24 => CallbackObservation { token, state },
        27 => DirectDetach { key, reason },
        29 => DirectAttachAck { key },
        31 => PauseDomain { domain },
        32 => ResumeDomain { domain },
        33 => SetLogFilter { spec, rate_limit, duration_secs },
        34 => FlightEvents { domain, category, limit },
    }
    prefix {
        9 => RegisterField (initial_wire_prefix) { service, field, getter, setter, notifier, initial },
        11 => Publish (wire_prefix) { handle, payload },
        12 => UpdateField (wire_prefix) { handle, payload, notify },
        13 => Call (wire_prefix) { service, method, payload, timeout_ms, fire_and_forget },
        20 => CallWithToken (wire_prefix) { handle, method, payload, timeout_ms },
        28 => PublishRemaining (wire_prefix) { handle, delivered: (enc_delivered, dec_delivered), payload },
    }
    custom(e, d) {
        encode {
            Command::Reply {
                confirm, sdk_failure, timing, token,
                message_type, return_code, payload, wire_prefix,
            } => {
                encode_tag(e, 14, wire_prefix);
                confirm.enc(e);
                token.enc(e);
                message_type.enc(e);
                return_code.enc(e);
                payload.enc(e);
                SdkReplyFailure::enc_opt(sdk_failure, e);
                encode_prefix_tail(e, wire_prefix);
                // Keep `timing` (ending with `write_started`) as the final bytes of
                // the metadata head so `EncodedFrame::stamp_reply_write` stamps it
                // without overwriting `wire_prefix`.
                timing.enc(e);
            },
        }
        decode {
            (14, has_prefix) => Command::Reply {
                confirm: BinCodec::dec(d)?,
                token: BinCodec::dec(d)?,
                message_type: BinCodec::dec(d)?,
                return_code: BinCodec::dec(d)?,
                payload: BinCodec::dec(d)?,
                sdk_failure: SdkReplyFailure::dec_opt(d)?,
                wire_prefix: decode_prefix_tail(d, has_prefix)?,
                timing: BinCodec::dec(d)?,
            },
        }
    }
});

bin_tagged_enum!(encode_reply, decode_reply, Reply {
    unit {
        3 => Accepted,
    }
    plain {
        1 => Attached { session, local_client_id, e2e_client_ids },
        2 => Handle { handle },
        5 => Snapshot { value },
        6 => BindRequired { session, credential },
    }
    prefix {
        4 => Response (wire_prefix) { message_type, return_code, payload },
    }
});

bin_tagged_enum!(encode_event, decode_event, Event {
    unit {}
    plain {
        1 => Discovered { service, minor, available },
        2 => Service { service, minor, discovered, transport_ready },
        3 => Subscription { handle, state },
        6 => Gap { dropped },
        7 => Closed { reason },
        10 => InspectCallback { token },
        11 => DirectAttach { grant, endpoint: (enc_skip, dec_none) },
        13 => DirectDetach { key, reason },
        14 => DirectEventFanout { service, event, has_non_direct },
    }
    prefix {
        9 => Invocation (wire_prefix) {
            timing_ns: (enc_timing_flag, dec_timing_flag),
            token, service, method, payload, fire_and_forget, context,
        },
    }
    custom(e, d) {
        encode {
            Event::Notification { subscription, service, event, payload, wire_prefix } => {
                if let Some(handle) = subscription {
                    encode_tag(e, 8, wire_prefix);
                    handle.enc(e);
                } else {
                    encode_tag(e, 4, wire_prefix);
                }
                service.enc(e);
                event.enc(e);
                payload.enc(e);
                encode_prefix_tail(e, wire_prefix);
            },
        }
        decode {
            (tag @ (4 | 8), has_prefix) => Event::Notification {
                subscription: if tag == 8 { Some(BinCodec::dec(d)?) } else { None },
                service: BinCodec::dec(d)?,
                event: BinCodec::dec(d)?,
                payload: BinCodec::dec(d)?,
                wire_prefix: decode_prefix_tail(d, has_prefix)?,
            },
        }
    }
});

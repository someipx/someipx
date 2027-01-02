//! Binary IPC encoding for [`Command`], [`Reply`], and [`Event`].

use super::codec::{Encoder, encode_client_id_map, encode_prefix_tail, encode_tag};
use crate::{Command, Event, Reply};

pub(super) fn encode_command(v: &Command, e: &mut Encoder) {
    match v {
        Command::Attach { .. }
        | Command::Close
        | Command::Find { .. }
        | Command::Provide { .. }
        | Command::Use { .. }
        | Command::Release { .. }
        | Command::RegisterMethod { .. }
        | Command::RegisterEvent { .. }
        | Command::RegisterField { .. }
        | Command::Subscribe { .. }
        | Command::AcquireService { .. }
        | Command::SubscribeWithToken { .. }
        | Command::RequireServiceTokens
        | Command::BindData { .. } => encode_session_and_service_command(v, e),
        Command::PublishRemaining { .. }
        | Command::Publish { .. }
        | Command::UpdateField { .. }
        | Command::Call { .. }
        | Command::Reply { .. }
        | Command::Cancel { .. }
        | Command::CallWithToken { .. } => encode_data_plane_command(v, e),
        Command::TraceRequests { .. }
        | Command::CallbackObservation { .. }
        | Command::DirectAttachAck { .. }
        | Command::DirectDetach { .. }
        | Command::Snapshot
        | Command::ReloadSecurity
        | Command::PauseDomain { .. }
        | Command::ResumeDomain { .. }
        | Command::SetLogFilter { .. }
        | Command::FlightEvents { .. } => encode_control_and_direct_command(v, e),
    }
}

fn encode_session_and_service_command(v: &Command, e: &mut Encoder) {
    match v {
        Command::Attach { name, config } => {
            e.u8(&1);
            e.str(name);
            e.str(config);
        }
        Command::Close => e.u8(&2),
        Command::Find {
            domain,
            service_id,
            instance_id,
            major,
            minor,
        } => {
            e.u8(&3);
            e.str(domain);
            e.u16(service_id);
            e.o16(instance_id);
            e.o8(major);
            e.o32(minor);
        }
        Command::Provide { service } => {
            e.u8(&4);
            e.key(service);
        }
        Command::Use { service } => {
            e.u8(&5);
            e.key(service);
        }
        Command::Release { handle } => {
            e.u8(&6);
            e.u64(handle);
        }
        Command::RegisterMethod { service, method } => {
            e.u8(&7);
            e.key(service);
            e.u16(method);
        }
        Command::RegisterEvent { service, event } => {
            e.u8(&8);
            e.key(service);
            e.u16(event);
        }
        Command::RegisterField {
            service,
            field,
            getter,
            setter,
            notifier,
            initial,
            initial_wire_prefix,
        } => {
            encode_tag(e, 9, initial_wire_prefix);
            e.key(service);
            e.u16(field);
            e.o16(getter);
            e.o16(setter);
            e.o16(notifier);
            e.initial(initial);
            encode_prefix_tail(e, initial_wire_prefix);
        }
        Command::Subscribe { service, events } => {
            e.u8(&10);
            e.key(service);
            e.events(events);
        }
        Command::AcquireService { service, minor } => {
            e.u8(&19);
            e.key(service);
            e.u32(minor);
        }
        Command::SubscribeWithToken { handle, events } => {
            e.u8(&21);
            e.u64(handle);
            e.events(events);
        }
        Command::RequireServiceTokens => e.u8(&22),
        Command::BindData {
            session,
            credential,
        } => {
            e.u8(&18);
            e.session(session);
            e.str(credential);
        }
        _ => unreachable!("dispatched by encode_command"),
    }
}

fn encode_data_plane_command(v: &Command, e: &mut Encoder) {
    match v {
        Command::PublishRemaining {
            handle,
            delivered,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 28, wire_prefix);
            e.u64(handle);
            e.u32(&(delivered.len() as u32));
            for h in delivered {
                e.u64(h);
            }
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Publish {
            handle,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 11, wire_prefix);
            e.u64(handle);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::UpdateField {
            handle,
            payload,
            notify,
            wire_prefix,
        } => {
            encode_tag(e, 12, wire_prefix);
            e.u64(handle);
            e.payload(payload);
            e.bool(notify);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Call {
            service,
            method,
            payload,
            timeout_ms,
            fire_and_forget,
            wire_prefix,
        } => {
            encode_tag(e, 13, wire_prefix);
            e.key(service);
            e.u16(method);
            e.payload(payload);
            e.u64(timeout_ms);
            e.bool(fire_and_forget);
            encode_prefix_tail(e, wire_prefix);
        }
        Command::Reply {
            confirm,
            sdk_failure,
            timing,
            token,
            message_type,
            return_code,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 14, wire_prefix);
            e.bool(confirm);
            e.u64(token);
            e.u8(message_type);
            e.u8(return_code);
            e.payload(payload);
            e.u8(&sdk_failure.map_or(0, |cause| cause as u8));
            encode_prefix_tail(e, wire_prefix);
            // Keep `timing` (ending with `write_started`) as the final bytes of
            // the metadata head so `EncodedFrame::stamp_reply_write` stamps it
            // without overwriting `wire_prefix`.
            e.bool(&timing.is_some());
            if let Some(t) = timing {
                for n in [
                    t.sdk_received,
                    t.callback_started,
                    t.reply_submitted,
                    t.write_started,
                ] {
                    e.u64(&n);
                }
            }
        }
        Command::Cancel {
            operation,
            deadline_elapsed,
        } => {
            e.u8(&15);
            e.u64(operation);
            e.bool(deadline_elapsed);
        }
        Command::CallWithToken {
            handle,
            method,
            payload,
            timeout_ms,
            wire_prefix,
        } => {
            encode_tag(e, 20, wire_prefix);
            e.u64(handle);
            e.u16(method);
            e.payload(payload);
            e.u64(timeout_ms);
            encode_prefix_tail(e, wire_prefix);
        }
        _ => unreachable!("dispatched by encode_command"),
    }
}

fn encode_control_and_direct_command(v: &Command, e: &mut Encoder) {
    match v {
        Command::TraceRequests {
            service_id,
            method,
            seconds,
            include_direct,
        } => {
            e.u8(&23);
            e.u16(service_id);
            e.u16(method);
            e.u16(seconds);
            e.bool(include_direct);
        }
        Command::CallbackObservation { token, state } => {
            e.u8(&24);
            e.u64(token);
            e.u8(&(*state as u8));
        }
        Command::DirectAttachAck { key, generation } => {
            e.u8(&29);
            e.grant_key(key);
            e.u64(generation);
        }
        Command::DirectDetach {
            key,
            generation,
            reason,
        } => {
            e.u8(&27);
            e.grant_key(key);
            e.u64(generation);
            e.error(reason);
        }
        Command::Snapshot => e.u8(&16),
        Command::ReloadSecurity => e.u8(&30),
        Command::PauseDomain { domain } => {
            e.u8(&31);
            e.str(domain);
        }
        Command::ResumeDomain { domain } => {
            e.u8(&32);
            e.str(domain);
        }
        Command::SetLogFilter {
            spec,
            rate_limit,
            duration_secs,
        } => {
            e.u8(&33);
            if let Some(spec) = spec {
                e.bool(&true);
                e.str(spec);
            } else {
                e.bool(&false);
            }
            if let Some(rate_limit) = rate_limit {
                e.bool(&true);
                e.str(rate_limit);
            } else {
                e.bool(&false);
            }
            if let Some(secs) = duration_secs {
                e.bool(&true);
                e.u32(secs);
            } else {
                e.bool(&false);
            }
        }
        Command::FlightEvents {
            domain,
            category,
            limit,
        } => {
            e.u8(&34);
            if let Some(domain) = domain {
                e.bool(&true);
                e.str(domain);
            } else {
                e.bool(&false);
            }
            if let Some(category) = category {
                e.bool(&true);
                e.str(category);
            } else {
                e.bool(&false);
            }
            e.u16(limit);
        }
        _ => unreachable!("dispatched by encode_command"),
    }
}

pub(super) fn encode_reply(v: &Reply, e: &mut Encoder) {
    match v {
        Reply::Attached {
            session,
            local_client_id,
            e2e_client_ids,
        } => {
            e.u8(&1);
            e.session(session);
            e.u16(local_client_id);
            encode_client_id_map(e, e2e_client_ids);
        }
        Reply::Handle { handle } => {
            e.u8(&2);
            e.u64(handle);
        }
        Reply::Accepted => e.u8(&3),
        Reply::Response {
            message_type,
            return_code,
            payload,
            wire_prefix,
        } => {
            encode_tag(e, 4, wire_prefix);
            e.u8(message_type);
            e.u8(return_code);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Reply::Snapshot { value } => {
            e.u8(&5);
            e.json(value);
        }
        Reply::BindRequired {
            session,
            credential,
        } => {
            e.u8(&6);
            e.session(session);
            e.str(credential);
        }
    }
}

pub(super) fn encode_event(v: &Event, e: &mut Encoder) {
    match v {
        Event::Discovered {
            service,
            minor,
            available,
        } => {
            e.u8(&1);
            e.key(service);
            e.u32(minor);
            e.bool(available);
        }
        Event::Service {
            service,
            minor,
            discovered,
            transport_ready,
        } => {
            e.u8(&2);
            e.key(service);
            e.o32(minor);
            e.bool(discovered);
            e.bool(transport_ready);
        }
        Event::Subscription { handle, state } => {
            e.u8(&3);
            e.u64(handle);
            e.state(state);
        }
        Event::Notification {
            subscription,
            service,
            event,
            payload,
            wire_prefix,
        } => {
            if let Some(handle) = subscription {
                encode_tag(e, 8, wire_prefix);
                e.u64(handle);
            } else {
                encode_tag(e, 4, wire_prefix);
            }
            e.key(service);
            e.u16(event);
            e.payload(payload);
            encode_prefix_tail(e, wire_prefix);
        }
        Event::Invocation {
            timing_ns,
            context,
            token,
            service,
            method,
            payload,
            fire_and_forget,
            wire_prefix,
        } => {
            encode_tag(e, 9, wire_prefix);
            e.bool(&timing_ns.is_some());
            e.u64(token);
            e.key(service);
            e.u16(method);
            e.payload(payload);
            e.bool(fire_and_forget);
            e.request_context(context);
            encode_prefix_tail(e, wire_prefix);
        }
        Event::InspectCallback { token } => {
            e.u8(&10);
            e.u64(token);
        }
        Event::Gap { dropped } => {
            e.u8(&6);
            e.u64(dropped);
        }
        Event::Closed { reason } => {
            e.u8(&7);
            e.error(reason);
        }
        Event::DirectAttach { grant, .. } => {
            e.u8(&11);
            e.direct_grant(grant);
        }
        Event::DirectDetach {
            key,
            generation,
            reason,
            drain,
        } => {
            e.u8(&13);
            e.grant_key(key);
            e.u64(generation);
            e.error(reason);
            e.bool(drain);
        }
    }
}

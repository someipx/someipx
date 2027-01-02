//! Physical control/data IPC lane reader and writer tasks.
#[cfg(unix)]
use someipx_ipc::rights;
use someipx_ipc::{
    Error as IpcError, Event, Frame, FrameBurst, IPC_QUEUE_BYTES, Lane, MAX_FRAME, ReceiveBuffers,
    ResourceCause, ServerMessage, buffered_lane, monotonic_ns, read_message_async,
    read_message_budgeted,
};
use someipx_observability::resource::ResourceKind;
use std::{sync::Arc, time::Instant};

use super::{Error, Inner, Queued, SendLane, drain_frame, local_transport};

pub(super) async fn read_handshake(
    stream: &mut local_transport::Stream,
) -> std::io::Result<Frame<ServerMessage>> {
    #[cfg(unix)]
    let stream = &mut rights::ControlReader::plain(stream);
    read_message_async(stream, MAX_FRAME).await
}

fn spawn_lane_writer(
    lane: &SendLane,
    writer: Arc<local_transport::Output>,
    inner: &Arc<Inner>,
    mut queue: tokio::sync::mpsc::Receiver<Queued>,
    physical: Lane,
    runtime: &tokio::runtime::Handle,
) {
    let outstanding = lane.outstanding.clone();
    let weak = Arc::downgrade(inner);
    let mut stop = inner.stop.subscribe();
    runtime.spawn(async move {
        loop {
            let mut frame = tokio::select! {
                biased;
                _ = stop.changed() => break,
                job = queue.recv() => match job { Some(job) => job, None => break },
            };
            frame.start_write();
            let sent = tokio::select! {
                biased;
                _ = stop.changed() => break,
                result = drain_frame(&writer, &frame) => result,
            };
            if let Some(kind) = sent.err().map(|e| e.kind()) {
                if let Some(i) = weak.upgrade() {
                    i.warn(
                        "sdk.ipc",
                        format_args!("stage=write lane={physical:?} io={kind:?}"),
                    );
                }
                break;
            }
            outstanding.fetch_sub(1, std::sync::atomic::Ordering::Release);
        }
        if let Some(inner) = weak.upgrade() {
            inner.fail();
        }
    });
}

fn apply_receive_budget(
    inner: &Inner,
    physical: Lane,
    mut frame: Frame<ServerMessage>,
    rejected: bool,
) -> Option<Frame<ServerMessage>> {
    if !rejected {
        inner.maybe_recover(ResourceKind::SdkReceiveBytes, ResourceCause::BytesExhausted);
        return Some(frame);
    }
    inner.report_rejection(
        ResourceKind::SdkReceiveBytes,
        ResourceCause::BytesExhausted,
        format_args!("stage=receive limit={IPC_QUEUE_BYTES}"),
    );
    frame.value = match frame.value {
        ServerMessage::Result { id, .. } => ServerMessage::Result {
            id,
            result: Err(IpcError::resource_exhausted(
                ResourceCause::BytesExhausted,
                "SDK receive byte budget",
            )),
        },
        ServerMessage::Event(Event::Notification { .. }) => {
            ServerMessage::Event(Event::Gap { dropped: 1 })
        }
        _ => {
            inner.warn(
                "sdk.ipc",
                format_args!("stage=receive_budget lane={physical:?} action=disconnect"),
            );
            inner.fail();
            return None;
        }
    };
    Some(frame)
}

fn handle_server_result(
    inner: &Inner,
    physical: Lane,
    id: u64,
    result: Result<someipx_ipc::Reply, IpcError>,
) {
    static IPC_RESULT_RATE: someipx_observability::KeyedRateLimiter<2> =
        someipx_observability::KeyedRateLimiter::data_path();
    if let Err(e) = &result
        && let Some(suppressed) = IPC_RESULT_RATE.check(0)
    {
        inner.warn(
            "sdk.ipc",
            format_args!(
                "stage=result operation={id} lane={physical:?} error={:?}{}",
                e.code,
                someipx_observability::Suppressed(suppressed)
            ),
        );
    }
    // Waking a Future or delivering a callback must never hold the submission lock.
    let result = result.map_err(Error::from);
    let was_err = result.as_ref().err().map(|e| e.code.clone());
    let resolved = inner.submit.lock().complete(id, result, Instant::now());
    if let Some(c) = resolved {
        c.deliver(id);
    } else if let Some(code) = was_err
        && let Some(suppressed) = IPC_RESULT_RATE.check(1)
    {
        inner.warn(
            "sdk.ipc",
            format_args!(
                "stage=unawaited_result operation={id} lane={physical:?} error={code:?}{}",
                someipx_observability::Suppressed(suppressed)
            ),
        );
    }
}

fn handle_notification_overflow(inner: &Inner, physical: Lane, event: Event) -> bool {
    let Event::Notification {
        service,
        event,
        subscription,
        ..
    } = event
    else {
        unreachable!()
    };
    static LOSS_RATE: someipx_observability::RateLimiter =
        someipx_observability::RateLimiter::data_path();
    if let Some(suppressed) = LOSS_RATE.check() {
        if let Some(sub) = subscription {
            inner.warn(
                "sdk.loss",
                format_args!(
                    "reason=receive_queue_full domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x} subscription={sub}{}",
                    service.domain,
                    service.service_id,
                    service.instance_id,
                    service.major,
                    someipx_observability::Suppressed(suppressed)
                ),
            );
        } else {
            inner.warn(
                "sdk.loss",
                format_args!(
                    "reason=receive_queue_full domain={} svc=0x{:04x} inst=0x{:04x} major={} event=0x{event:04x}{}",
                    service.domain,
                    service.service_id,
                    service.instance_id,
                    service.major,
                    someipx_observability::Suppressed(suppressed)
                ),
            );
        }
    }
    // Report even if no later event arrives. If the reserved
    // control queue cannot report loss, terminate explicitly.
    if inner
        .control_events
        .try_send(Event::Gap { dropped: 1 })
        .is_err()
    {
        inner.warn(
            "sdk.ipc",
            format_args!(
                "stage=gap_delivery lane={physical:?} reason=control_queue_full action=disconnect"
            ),
        );
        inner.fail();
        return false;
    }
    true
}

fn handle_server_event(inner: &Arc<Inner>, physical: Lane, mut event: Event) -> bool {
    if let Event::Invocation {
        timing_ns: Some(t), ..
    } = &mut event
    {
        *t = monotonic_ns();
    }
    // Route methods and notifications directly from the sole FIFO data reader to
    // the bounded callback pool. Only admission runs here; user code always runs
    // on a business worker.
    if matches!(event, Event::Invocation { .. } | Event::Notification { .. })
        && let Some(application) = inner.application.get()
    {
        if let Some(app) = application.upgrade() {
            app.dispatch(inner, event);
        }
        return true;
    }
    let target = if matches!(
        &event,
        Event::Notification { .. } | Event::Invocation { .. }
    ) {
        &inner.data_events
    } else {
        &inner.control_events
    };
    match target.try_send(event) {
        Ok(()) => true,
        Err(tokio::sync::mpsc::error::TrySendError::Full(e))
            if matches!(*e, Event::Notification { .. }) =>
        {
            handle_notification_overflow(inner, physical, *e)
        }
        Err(error) => {
            let reason = match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => "queue_full",
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "queue_closed",
            };
            inner.warn(
                "sdk.ipc",
                format_args!(
                    "stage=event_delivery lane={physical:?} reason={reason} action=disconnect"
                ),
            );
            inner.fail();
            false
        }
    }
}

pub(super) fn start_lane(
    lane: &SendLane,
    stream: Arc<local_transport::Output>,
    inner: &Arc<Inner>,
    queue: tokio::sync::mpsc::Receiver<Queued>,
    physical: Lane,
    runtime: &tokio::runtime::Handle,
) -> Result<(), Error> {
    #[cfg(unix)]
    let mut reader =
        (physical != Lane::Control).then(|| buffered_lane(local_transport::Reader(stream.clone())));
    #[cfg(not(unix))]
    let mut reader = Some(buffered_lane(local_transport::Reader(stream.clone())));
    #[cfg(unix)]
    let control_socket = stream.clone();
    spawn_lane_writer(lane, stream, inner, queue, physical, runtime);

    let weak = Arc::downgrade(inner);
    let mut stop = inner.stop.subscribe();
    let buffers = ReceiveBuffers::new(IPC_QUEUE_BYTES);
    #[cfg(test)]
    let io_thread = lane.io_thread.clone();
    let receive = async move {
        #[cfg(test)]
        let _ = io_thread.set(std::thread::current().id());
        let mut burst = FrameBurst::default();
        loop {
            let read = async {
                #[cfg(unix)]
                if physical == Lane::Control {
                    let socket = &control_socket.0;
                    let mut control = rights::ControlReader::new(socket);
                    let mut received =
                        read_message_budgeted::<ServerMessage>(&mut control, &buffers, physical)
                            .await?;
                    match (&mut received.frame.value, control.finish()) {
                        (ServerMessage::Event(Event::DirectAttach { endpoint, .. }), fd) => {
                            let Some(fd) = fd else {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "missing SCM_RIGHTS fd for DirectAttach",
                                ));
                            };
                            *endpoint = Some(Arc::new(fd));
                        }
                        (_, Some(_)) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "unexpected SCM_RIGHTS fd on control lane",
                            ));
                        }
                        (_, None) => {}
                    }
                    return Ok(received);
                }
                let Some(reader) = reader.as_mut() else {
                    return Err(std::io::ErrorKind::InvalidInput.into());
                };
                read_message_budgeted::<ServerMessage>(reader, &buffers, physical).await
            };
            let received = tokio::select! {
                biased;
                _ = stop.changed() => break,
                result = burst.receive(read) => result,
            };
            let Some(inner) = weak.upgrade() else { break };
            let frame = match received {
                Ok(received)
                    if received.frame.lane == physical
                        && received.frame.value.expected_lane() == physical =>
                {
                    let Some(frame) =
                        apply_receive_budget(&inner, physical, received.frame, received.rejected)
                    else {
                        break;
                    };
                    frame
                }
                invalid => {
                    if !inner.closed.load(std::sync::atomic::Ordering::Acquire) {
                        match invalid {
                            Err(e) => inner.warn(
                                "sdk.ipc",
                                format_args!(
                                    "stage=read lane={physical:?} io={:?} detail={e}",
                                    e.kind()
                                ),
                            ),
                            Ok(_) => inner.warn(
                                "sdk.ipc",
                                format_args!("stage=read lane={physical:?} reason=lane_mismatch"),
                            ),
                        }
                    }
                    inner.fail();
                    break;
                }
            };
            match frame.value {
                ServerMessage::Result { id, result } => {
                    handle_server_result(&inner, physical, id, result);
                }
                ServerMessage::Event(event) => {
                    if !handle_server_event(&inner, physical, event) {
                        break;
                    }
                }
            }
        }
    };
    runtime.spawn(receive);
    Ok(())
}

//! Direct socket reader/writer background tasks and frame draining helpers.

use super::*;

enum ChannelLookup {
    Grant(Arc<DirectGrant>),
    Detached,
    Missing { evicted: bool },
}

enum ChannelRequestResolution {
    Break,
    Continue,
    Dispatch { ff: bool },
}

impl DirectConnection {
    pub(super) fn spawn_tasks(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        queue: tokio::sync::mpsc::Receiver<DirectQueued>,
        io: &tokio::runtime::Handle,
    ) -> Result<(), Error> {
        self.spawn_writer_task(queue, io);
        self.spawn_reader_task(app, io);
        Ok(())
    }

    fn spawn_writer_task(
        self: &Arc<Self>,
        mut queue: tokio::sync::mpsc::Receiver<DirectQueued>,
        io: &tokio::runtime::Handle,
    ) {
        let weak_conn = Arc::downgrade(self);
        let mut stop = self.stop.subscribe();
        let writer_output = self.output.clone();
        io.spawn(async move {
            loop {
                if *stop.borrow() {
                    break;
                }
                let Some(conn) = weak_conn.upgrade() else {
                    break;
                };
                // Drain ready in-band `GrantDrained` frames whenever the wire
                // is at a clean frame boundary (not mid-partial-write).
                if let Some((generation, written)) = conn.pop_pending_grant_drain() {
                    let write_res = tokio::select! {
                        biased;
                        _ = stop.changed() => break,
                        res = drain_grant_drained(&writer_output, generation, written) => res,
                    };
                    if let Err(e) = write_res {
                        conn.fail_all(
                            "writer_error",
                            Error::new(ErrorCode::Transport, e.to_string()),
                        );
                        break;
                    }
                    conn.finish_grant_drain_write();
                    continue;
                }
                let notified = conn.control_drain_notify.notified();
                if conn.has_ready_grant_drain() {
                    continue;
                }
                enum WriterWork {
                    ControlDrain,
                    Frame(DirectQueued),
                }
                let work = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    _ = notified => WriterWork::ControlDrain,
                    job = queue.recv() => match job { Some(job) => WriterWork::Frame(job), None => break },
                };
                let WriterWork::Frame(frame) = work else {
                    continue;
                };
                if frame.written > 0 {
                    conn.submit.lock().partial_frame_in_queue = false;
                }
                let write_res = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    res = async {
                        if frame.one_way() && !queue.is_empty() {
                            drain_backlog(&conn, &writer_output, frame, &mut queue).await
                        } else {
                            let generation = frame.generation;
                            drain_direct_frame(&conn, &writer_output, frame).await?;
                            conn.finish_queued_write(generation);
                            Ok(())
                        }
                    } => res,
                };
                if let Err(e) = write_res {
                    conn.fail_all(
                        "writer_error",
                        Error::new(ErrorCode::Transport, e.to_string()),
                    );
                    break;
                }
                conn.outstanding.fetch_sub(1, Ordering::AcqRel);
            }
        });
    }

    async fn resolve_incoming_channel_grant(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        stop: &mut tokio::sync::watch::Receiver<bool>,
        generation: u64,
        one_way: bool,
    ) -> Option<ChannelLookup> {
        let lookup = || {
            let submit = self.submit.lock();
            match submit.core.lookup_incoming(generation) {
                DirectIncomingLookup::Active => submit
                    .grants
                    .get(&generation)
                    .cloned()
                    .map_or(ChannelLookup::Detached, ChannelLookup::Grant),
                DirectIncomingLookup::Detached => ChannelLookup::Detached,
                DirectIncomingLookup::Missing { evicted } => ChannelLookup::Missing { evicted },
            }
        };
        match lookup() {
            ChannelLookup::Missing { evicted: true } if one_way => {
                Some(ChannelLookup::Missing { evicted: true })
            }
            ChannelLookup::Missing { .. } => {
                // A shared socket can overtake DirectAttach on the other
                // control stream. Hold at most this one budgeted frame.
                let wait = async {
                    loop {
                        let notified = self.attached.notified();
                        match lookup() {
                            ChannelLookup::Missing { evicted: false } => notified.await,
                            found => return found,
                        }
                    }
                };
                // Use a short grace window for unattached one-way frames so an
                // unknown/stale FF or Event cannot stall healthy RR traffic on
                // the shared socket for the full control timeout.
                let grace = if one_way {
                    app.control_timeout.min(Duration::from_millis(75))
                } else {
                    app.control_timeout
                };
                tokio::select! {
                    biased;
                    _ = stop.changed() => None,
                    result = tokio::time::timeout(grace, wait) => {
                        Some(result.unwrap_or(ChannelLookup::Missing { evicted: false }))
                    }
                }
            }
            found => Some(found),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_channel_request(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        stop: &mut tokio::sync::watch::Receiver<bool>,
        generation: u64,
        operation_id: u64,
        method: u16,
        one_way: bool,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        rejection: Option<ByteBudgetRejection>,
    ) -> ChannelRequestResolution {
        let Some(resolved) = self
            .resolve_incoming_channel_grant(app, stop, generation, one_way)
            .await
        else {
            return ChannelRequestResolution::Break;
        };
        let grant = match resolved {
            ChannelLookup::Grant(g) => g,
            ChannelLookup::Detached => {
                if self.role == DirectRole::Provider && !one_way {
                    self.send_provider_error(
                        false,
                        generation,
                        operation_id,
                        return_code::NOT_READY,
                        SdkReplyFailure::HandlerMissing,
                    );
                }
                return ChannelRequestResolution::Continue;
            }
            ChannelLookup::Missing { .. } if one_way => {
                static UNKNOWN_OW_RATE: someipx_observability::RateLimiter =
                    someipx_observability::RateLimiter::data_path();
                if let Some(suppressed) = UNKNOWN_OW_RATE.check() {
                    app_log::warn(
                        "sdk.direct",
                        format_args!(
                            "boot={} session={} app={} peer={} generation={generation} member=0x{method:04x} stage=drop_unknown_one_way{}",
                            self.owner_boot,
                            self.owner_session,
                            self.owner_app,
                            self.peer_app,
                            someipx_observability::Suppressed(suppressed)
                        ),
                    );
                }
                return ChannelRequestResolution::Continue;
            }
            ChannelLookup::Missing { .. } => {
                self.fail_all(
                    "unknown_generation",
                    err(ErrorCode::NotOwner, "grant not attached on channel"),
                );
                return ChannelRequestResolution::Break;
            }
        };
        let ff = grant.fire_and_forget.contains(&method);
        if grant.generation != generation || !grant.methods.contains(&method) {
            self.fail_all(
                "invalid_member",
                err(ErrorCode::NotOwner, "member outside grant"),
            );
            return ChannelRequestResolution::Break;
        }
        if let Some(handle) = grant.subscription {
            let client = app.client();
            if self.role != DirectRole::Caller
                || client.inner.session != grant.token_resource.session
                || self.closed.load(Ordering::Acquire)
            {
                self.fail_all("event_session", Self::disconnected_err());
                return ChannelRequestResolution::Break;
            }
            if let Some(rej) = rejection {
                self.record_rejection(
                    ResourceKind::DirectReceiveBytes,
                    ResourceCause::BytesExhausted,
                    "direct_event_receive",
                    rej.used as u64,
                    rej.limit as u64,
                    rej.requested as u64,
                );
                app.report_loss(
                    1,
                    format_args!("reason=direct_event_capacity subscription={handle}"),
                );
            } else {
                app.dispatch(
                    &client.inner,
                    someipx_ipc::Event::Notification {
                        service: grant.service.clone(),
                        event: method,
                        payload: payload.clone(),
                        subscription: Some(handle),
                        wire_prefix,
                    },
                );
            }
            return ChannelRequestResolution::Continue;
        }
        if self.role != DirectRole::Provider {
            self.fail_all("request_direction", Self::disconnected_err());
            return ChannelRequestResolution::Break;
        }
        ChannelRequestResolution::Dispatch { ff }
    }

    fn spawn_reader_task(self: &Arc<Self>, app: &Arc<Inner>, io: &tokio::runtime::Handle) {
        let weak_conn = Arc::downgrade(self);
        let weak_app = Arc::downgrade(app);
        let mut stop = self.stop.subscribe();
        let mut reader = someipx_ipc::buffered_lane(local_transport::Reader(self.output.clone()));
        let buffers = ReceiveBuffers::new(IPC_QUEUE_BYTES);
        io.spawn(async move {
            #[cfg(test)]
            if let Some(conn) = weak_conn.upgrade() {
                let _ = conn.io_thread.set(std::thread::current().id());
            }
            let mut burst = FrameBurst::default();
            loop {
                if *stop.borrow() {
                    break;
                }
                let Some(hook_conn) = weak_conn.upgrade() else {
                    break;
                };
                let received = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    result = burst.receive(read_direct_frame_budgeted(
                        &mut reader,
                        &buffers,
                        IPC_QUEUE_BYTES,
                        |generation, op_id| hook_conn.claim_reply_waiter(generation, op_id),
                    )) => result,
                };
                drop(hook_conn);
                let Some(conn) = weak_conn.upgrade() else {
                    break;
                };
                let frame = match received {
                    Ok(frame) => frame,
                    Err(e) => {
                        let reason = if e.kind() == io::ErrorKind::UnexpectedEof {
                            Self::disconnected_err()
                        } else {
                            Error::new(ErrorCode::Transport, e.to_string())
                        };
                        conn.fail_all("read_error", reason);
                        break;
                    }
                };
                match frame.message {
                    DirectMessage::Reply {
                        generation,
                        operation_id,
                        message_type,
                        return_code,
                        flags,
                        failure_cause,
                        wire_prefix,
                        payload,
                    } => {
                        conn.handle_reply(
                            generation,
                            operation_id,
                            message_type,
                            return_code,
                            flags,
                            failure_cause,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                            frame.reply_mark.unwrap_or(ClaimedReply::Missing),
                        );
                    }
                    DirectMessage::ReplyAck {
                        generation,
                        operation_id,
                        status,
                    } => conn.handle_reply_ack(generation, operation_id, status),
                    DirectMessage::Request {
                        generation,
                        operation_id,
                        method,
                        flags,
                        deadline,
                        wire_prefix,
                        payload,
                    } => {
                        let Some(app) = weak_app.upgrade() else {
                            break;
                        };
                        let one_way =
                            (flags & FLAG_ONE_WAY) != 0 || conn.role == DirectRole::Caller;
                        let ff = if conn.channel.is_some() {
                            match conn
                                .resolve_channel_request(
                                    &app,
                                    &mut stop,
                                    generation,
                                    operation_id,
                                    method,
                                    one_way,
                                    wire_prefix,
                                    &payload,
                                    frame.rejection,
                                )
                                .await
                            {
                                ChannelRequestResolution::Break => break,
                                ChannelRequestResolution::Continue => continue,
                                ChannelRequestResolution::Dispatch { ff } => ff,
                            }
                        } else {
                            false
                        };
                        conn.handle_request(
                            ff,
                            &app,
                            generation,
                            operation_id,
                            method,
                            deadline,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                        );
                    }
                    DirectMessage::Cancel {
                        generation,
                        operation_id,
                        ..
                    } => conn.handle_cancel(generation, operation_id),
                    DirectMessage::GrantDrained { generation } => {
                        conn.handle_peer_grant_drained(generation)
                    }
                }
            }
        });
    }
}

/// Write one fixed-size in-band `DirectMessage::GrantDrained` control frame
/// completely to `output`, retrying on `WouldBlock` and partial writes.
async fn drain_grant_drained(
    output: &local_transport::Output,
    generation: u64,
    mut written: usize,
) -> io::Result<()> {
    let (head, _) =
        encode_direct_frame(&DirectMessage::GrantDrained { generation }, IPC_QUEUE_BYTES)?;
    let bytes = head.as_slice();
    let mut write_deadline: Option<tokio::time::Instant> = None;
    while written < bytes.len() {
        match output.try_write_vectored(&[io::IoSlice::new(&bytes[written..])]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let until = *write_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(2));
                tokio::time::timeout_at(until, output.writable())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct control write deadline")
                    })??;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Unified final send-eligibility check for a queued one-way (FF/Event) frame
/// whose first byte has not yet left the process (`written == 0`). Must run
/// under `conn.submit.lock()` atomically with the non-blocking write attempt so
/// hard revocation and deadline expiry share one serialization point with
/// first-byte transmission.
fn check_one_way_send_eligible(submit: &DirectSubmit, job: &DirectQueued) -> Result<(), Error> {
    if let Some(revoke_err) = submit.hard_revoked_writes.get(&job.generation) {
        return Err(revoke_err.clone());
    }
    if job.deadline.is_some_and(|d| d.is_expired() != Some(false)) {
        return Err(err(
            ErrorCode::Timeout,
            "application request deadline elapsed before send",
        ));
    }
    Ok(())
}

// Never wait to fill a batch. Stop at the first RR/control frame so its
// cancellation and sent transition still run under the submit lock.
async fn drain_backlog(
    conn: &Arc<DirectConnection>,
    output: &local_transport::Output,
    first: DirectQueued,
    queue: &mut tokio::sync::mpsc::Receiver<DirectQueued>,
) -> io::Result<()> {
    let mut jobs = Vec::with_capacity(8);
    jobs.push(first);
    while jobs.len() < 8 && jobs.last().is_some_and(DirectQueued::one_way) {
        let Ok(next) = queue.try_recv() else { break };
        jobs.push(next);
    }
    let extra = jobs.len() - 1;
    let one_way_prefix = jobs.iter().take_while(|j| j.one_way()).count();

    enum BatchEntry {
        Skipped { job: DirectQueued, error: Error },
        Eligible(DirectQueued),
        Trailing(DirectQueued),
    }

    let mut entries = Vec::with_capacity(jobs.len());
    let mut written = 0usize;
    let mut write_err: Option<io::Error> = None;
    {
        // Hold `conn.submit` across the per-job final eligibility check and
        // the single non-blocking `try_write_vectored`, matching
        // `drain_direct_frame`. Never hold the lock across `.await`,
        // `writable()`, or callback delivery.
        let submit = conn.submit.lock();
        let mut parts = Vec::with_capacity(one_way_prefix * 2);
        for (idx, job) in jobs.into_iter().enumerate() {
            if idx >= one_way_prefix {
                entries.push(BatchEntry::Trailing(job));
                continue;
            }
            if job.written == 0
                && let Err(reject_err) = check_one_way_send_eligible(&submit, &job)
            {
                entries.push(BatchEntry::Skipped {
                    job,
                    error: reject_err,
                });
                continue;
            }
            entries.push(BatchEntry::Eligible(job));
        }
        for entry in &entries {
            if let BatchEntry::Eligible(job) = entry {
                let head = job.head.as_slice();
                if job.written < head.len() {
                    parts.push(io::IoSlice::new(&head[job.written..]));
                }
                let body = &job.payload.as_slice()[job.written.saturating_sub(head.len())..];
                if !body.is_empty() {
                    parts.push(io::IoSlice::new(body));
                }
            }
        }
        if !parts.is_empty() {
            match output.try_write_vectored(&parts) {
                Ok(0) => write_err = Some(io::ErrorKind::WriteZero.into()),
                Ok(n) => written = n,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => write_err = Some(e),
            }
        }
    }
    if let Some(err) = write_err {
        return Err(err);
    }

    for entry in entries {
        match entry {
            BatchEntry::Skipped { mut job, error } => {
                let generation = job.generation;
                if let QueuedOp::OneWay(committer) = &mut job.op {
                    committer.commit_error(error);
                }
                drop(job);
                conn.finish_queued_write(generation);
            }
            BatchEntry::Eligible(mut job) => {
                let generation = job.generation;
                let n = written.min(job.total_len() - job.written);
                written -= n;
                job.written += n;
                if job.written < job.total_len() {
                    drain_direct_frame(conn, output, job).await?;
                } else {
                    if let QueuedOp::OneWay(committer) = &mut job.op {
                        committer.commit_sent();
                    }
                    drop(job);
                }
                conn.finish_queued_write(generation);
            }
            BatchEntry::Trailing(job) => {
                let generation = job.generation;
                drain_direct_frame(conn, output, job).await?;
                conn.finish_queued_write(generation);
            }
        }
    }
    debug_assert_eq!(written, 0);
    conn.outstanding.fetch_sub(extra, Ordering::Release);
    Ok(())
}

enum PreWriteAction {
    Proceed,
    DropSilent,
    ExpireCall {
        op_id: u64,
        generation: u64,
        e2e_effect: E2eTimeoutEffect,
        call: PendingDirectCall,
    },
    FailOneWay(Error),
}

fn check_zero_byte_before_write(submit: &mut DirectSubmit, job: &DirectQueued) -> PreWriteAction {
    match &job.op {
        QueuedOp::Request(op_id) => {
            let op_id = *op_id;
            let now = submit.mono_now();
            let local_expired = job.deadline.is_some_and(|d| d.is_expired() != Some(false));
            match submit.core.check_queued_request_before_write(
                op_id,
                job.generation,
                now,
                local_expired,
            ) {
                DirectQueuedWriteCheck::DropNotPending => PreWriteAction::DropSilent,
                DirectQueuedWriteCheck::ExpireBeforeWrite {
                    generation,
                    e2e_effect,
                } => {
                    if let Some(call) = submit.pending_deliveries.remove(&op_id) {
                        if let Some(client) = submit.client.upgrade() {
                            client.remove_direct_deadline(call.deadline, op_id);
                        }
                        PreWriteAction::ExpireCall {
                            op_id,
                            generation,
                            e2e_effect,
                            call,
                        }
                    } else {
                        PreWriteAction::DropSilent
                    }
                }
                DirectQueuedWriteCheck::Proceed => PreWriteAction::Proceed,
            }
        }
        QueuedOp::OneWay(_) => match check_one_way_send_eligible(submit, job) {
            Ok(()) => PreWriteAction::Proceed,
            Err(err) => PreWriteAction::FailOneWay(err),
        },
        QueuedOp::ReplyAck(op_id) => {
            if submit.core.is_ack_pending(*op_id, job.generation) {
                PreWriteAction::Proceed
            } else {
                PreWriteAction::DropSilent
            }
        }
        QueuedOp::None => {
            if job.one_way() && check_one_way_send_eligible(submit, job).is_err() {
                PreWriteAction::DropSilent
            } else {
                PreWriteAction::Proceed
            }
        }
    }
}

/// Drain a queued direct frame while keeping `conn.submit` locked ONLY around
/// each non-blocking `try_write_vectored` + `sent = true` transition. Zero-byte
/// cancelled or expired requests are dropped before touching the socket; partial
/// writes complete to preserve framing or return an error closing the link.
pub(super) async fn drain_direct_frame(
    conn: &Arc<DirectConnection>,
    output: &local_transport::Output,
    mut job: DirectQueued,
) -> io::Result<()> {
    let total = job.total_len();
    let mut written = job.written;
    let mut write_deadline: Option<tokio::time::Instant> = None;
    loop {
        if written >= total {
            if let QueuedOp::OneWay(committer) = &mut job.op {
                committer.commit_sent();
            }
            return Ok(());
        }
        enum Attempt {
            Done,
            Wait,
        }
        let attempt = {
            let mut submit = conn.submit.lock();
            if written == 0 {
                match check_zero_byte_before_write(&mut submit, &job) {
                    PreWriteAction::Proceed => {}
                    PreWriteAction::DropSilent => return Ok(()),
                    PreWriteAction::ExpireCall {
                        op_id,
                        generation,
                        e2e_effect,
                        call,
                    } => {
                        drop(submit);
                        let timeout = call.timeout_error_with_effect(
                            "application request deadline elapsed before send",
                            e2e_effect,
                        );
                        call.deliver.commit_error(op_id, timeout);
                        conn.try_complete_soft_drain(generation);
                        return Ok(());
                    }
                    PreWriteAction::FailOneWay(reject_err) => {
                        drop(submit);
                        if let QueuedOp::OneWay(committer) = &mut job.op {
                            committer.commit_error(reject_err);
                        }
                        return Ok(());
                    }
                }
            }
            let mut parts = [
                io::IoSlice::new(job.head.as_slice()),
                io::IoSlice::new(job.payload.as_slice()),
            ];
            let mut left = if job.payload.is_empty() {
                &mut parts[..1]
            } else {
                &mut parts[..]
            };
            io::IoSlice::advance_slices(&mut left, written);
            match output.try_write_vectored(left) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(n) => {
                    written += n;
                    if written >= total {
                        match &job.op {
                            QueuedOp::Request(op_id) => {
                                submit.core.mark_call_sent(*op_id, job.generation);
                            }
                            QueuedOp::ReplyAck(op_id) => {
                                submit.core.mark_ack_sent(*op_id, job.generation);
                            }
                            QueuedOp::OneWay(_) | QueuedOp::None => {}
                        }
                        Attempt::Done
                    } else {
                        Attempt::Wait
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Attempt::Wait,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        };
        match attempt {
            Attempt::Done => {
                if let QueuedOp::OneWay(committer) = &mut job.op {
                    committer.commit_sent();
                }
                return Ok(());
            }
            Attempt::Wait => {
                let until = *write_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(2));
                tokio::time::timeout_at(until, output.writable())
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "direct write deadline")
                    })??;
            }
        }
    }
}

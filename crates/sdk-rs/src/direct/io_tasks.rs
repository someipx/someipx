//! 1:1 direct socket reader/writer background tasks and frame draining helpers.

use super::*;

enum RequestResolution {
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
                let frame = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    job = queue.recv() => match job { Some(job) => job, None => break },
                };
                let write_res = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    res = async {
                        if frame.one_way() && !queue.is_empty() {
                            drain_backlog(&conn, &writer_output, frame, &mut queue).await
                        } else {
                            drain_direct_frame(&conn, &writer_output, frame).await?;
                            conn.finish_queued_write();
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

    #[allow(clippy::too_many_arguments)]
    fn resolve_incoming_request(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        generation: u64,
        method: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        rejection: Option<ByteBudgetRejection>,
    ) -> RequestResolution {
        let Some(grant) = self.submit.lock().grant.clone() else {
            return RequestResolution::Break;
        };
        if grant.generation != generation || !grant.methods.contains(&method) {
            self.fail_all(
                "invalid_member",
                err(ErrorCode::NotOwner, "member outside grant"),
            );
            return RequestResolution::Break;
        }
        if let Some(handle) = grant.subscription {
            let client = app.client();
            if self.role != DirectRole::Caller
                || client.inner.session != grant.token_resource.session
                || self.closed.load(Ordering::Acquire)
            {
                self.fail_all("event_session", Self::disconnected_err());
                return RequestResolution::Break;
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
            return RequestResolution::Continue;
        }
        if self.role != DirectRole::Provider {
            self.fail_all("request_direction", Self::disconnected_err());
            return RequestResolution::Break;
        }
        RequestResolution::Dispatch {
            ff: grant.fire_and_forget.contains(&method),
        }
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
                        flags: _,
                        deadline,
                        wire_prefix,
                        payload,
                    } => {
                        let Some(app) = weak_app.upgrade() else {
                            break;
                        };
                        let ff = match conn.resolve_incoming_request(
                            &app,
                            generation,
                            method,
                            wire_prefix,
                            &payload,
                            frame.rejection,
                        ) {
                            RequestResolution::Break => break,
                            RequestResolution::Continue => continue,
                            RequestResolution::Dispatch { ff } => ff,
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
                }
            }
        });
    }
}

/// Unified final send-eligibility check for a queued one-way (FF/Event) frame
/// whose first byte has not yet left the process (`written == 0`).
fn check_one_way_send_eligible(submit: &DirectSubmit, job: &DirectQueued) -> Result<(), Error> {
    if submit.core.is_closed() {
        return Err(DirectConnection::disconnected_err());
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
                if let QueuedOp::OneWay(committer) = &mut job.op {
                    committer.commit_error(error);
                }
                drop(job);
                conn.finish_queued_write();
            }
            BatchEntry::Eligible(mut job) => {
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
                conn.finish_queued_write();
            }
            BatchEntry::Trailing(job) => {
                drain_direct_frame(conn, output, job).await?;
                conn.finish_queued_write();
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
                DirectQueuedWriteCheck::ExpireBeforeWrite { e2e_effect, .. } => {
                    if let Some(call) = submit.pending_deliveries.remove(&op_id) {
                        if let Some(client) = submit.client.upgrade() {
                            client.remove_direct_deadline(call.deadline, op_id);
                        }
                        PreWriteAction::ExpireCall {
                            op_id,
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
/// cancelled or expired requests are dropped before touching the socket; errors
/// close the 1:1 link directly.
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
                        e2e_effect,
                        call,
                    } => {
                        drop(submit);
                        let timeout = call.timeout_error_with_effect(
                            "application request deadline elapsed before send",
                            e2e_effect,
                        );
                        call.deliver.commit_error(op_id, timeout);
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

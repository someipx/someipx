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
        if self.grant.subscription.is_some() {
            // Unidirectional Event 1:1 socketpair:
            // - Caller only receives notifications (no writer task).
            // - Provider only sends notifications + watches peer EOF without
            //   allocating a buffered frame reader or ReceiveBuffers.
            match self.grant.role {
                DirectRole::Caller => {
                    drop(queue);
                    self.spawn_reader_task(app, io);
                }
                DirectRole::Provider => {
                    self.spawn_writer_task(queue, io);
                    self.spawn_eof_watcher(io);
                }
            }
        } else {
            self.spawn_writer_task(queue, io);
            self.spawn_reader_task(app, io);
        }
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
                    res = drain_direct_frame(&conn, &writer_output, frame) => res,
                };
                if let Err(e) = write_res {
                    conn.fail_all(
                        "writer_error",
                        Error::new(ErrorCode::Transport, e.to_string()),
                    );
                    break;
                }
                conn.finish_queued_write();
                conn.outstanding.fetch_sub(1, Ordering::AcqRel);
            }
        });
    }

    fn spawn_eof_watcher(self: &Arc<Self>, io: &tokio::runtime::Handle) {
        let weak_conn = Arc::downgrade(self);
        let mut stop = self.stop.subscribe();
        let output = self.output.clone();
        io.spawn(async move {
            #[cfg(test)]
            if let Some(conn) = weak_conn.upgrade() {
                let _ = conn.io_thread.set(std::thread::current().id());
            }
            if *stop.borrow() {
                return;
            }
            let eof_res = tokio::select! {
                biased;
                _ = stop.changed() => return,
                res = output.wait_eof() => res,
            };
            let Some(conn) = weak_conn.upgrade() else {
                return;
            };
            let reason = match eof_res {
                Ok(()) => Self::disconnected_err(),
                Err(e) => Error::new(ErrorCode::Transport, e.to_string()),
            };
            conn.fail_all("read_error", reason);
        });
    }

    fn resolve_incoming_request(
        self: &Arc<Self>,
        app: &Arc<Inner>,
        method: u16,
        wire_prefix: Option<[u8; 8]>,
        payload: &Payload,
        rejection: Option<ByteBudgetRejection>,
    ) -> RequestResolution {
        if !self.grant.methods.contains(&method) {
            self.fail_all(
                "invalid_member",
                err(ErrorCode::NotOwner, "member outside grant"),
            );
            return RequestResolution::Break;
        }
        if let Some(handle) = self.grant.subscription {
            let client = app.client();
            if self.grant.role != DirectRole::Caller
                || client.inner.session != self.grant.token_resource.session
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
                        service: self.grant.service.clone(),
                        event: method,
                        payload: payload.clone(),
                        subscription: Some(handle),
                        wire_prefix,
                    },
                );
            }
            return RequestResolution::Continue;
        }
        if self.grant.role != DirectRole::Provider {
            self.fail_all("request_direction", Self::disconnected_err());
            return RequestResolution::Break;
        }
        RequestResolution::Dispatch {
            ff: self.grant.fire_and_forget.contains(&method),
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
                let received = tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    result = burst.receive(read_direct_frame_budgeted(
                        &mut reader,
                        &buffers,
                        IPC_QUEUE_BYTES,
                    )) => result,
                };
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
                        operation_id,
                        message_type,
                        return_code,
                        flags: _,
                        failure_cause,
                        wire_prefix,
                        payload,
                    } => {
                        conn.handle_reply(
                            operation_id,
                            message_type,
                            return_code,
                            failure_cause,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                        );
                    }
                    DirectMessage::Request {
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
                            operation_id,
                            method,
                            deadline,
                            wire_prefix,
                            payload,
                            frame.rejection,
                            frame.payload_len,
                        );
                    }
                    DirectMessage::Cancel { operation_id, .. } => conn.handle_cancel(operation_id),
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
            match submit
                .core
                .check_queued_request_before_write(op_id, now, local_expired)
            {
                DirectQueuedWriteCheck::DropNotPending => PreWriteAction::DropSilent,
                DirectQueuedWriteCheck::ExpireBeforeWrite { e2e_effect } => {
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
                        if let QueuedOp::Request(op_id) = &job.op {
                            submit.core.mark_call_sent(*op_id);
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

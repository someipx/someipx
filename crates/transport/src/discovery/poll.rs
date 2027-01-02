//! Outbound flush, inbound datagram dispatch, blocking/non-blocking polling,
//! async readiness waiting, and graceful SD shutdown.

use super::{DiscoveryDriver, DriverSync, NoopSync, SdSocket, duration_to_mono, mono_to_duration};
use crate::Error;
use crate::datagram::Datagram;
use someipx_protocol::sd::{SdDatagram, TransmitErrorKind, TransmitOutcome};
use std::io;
use std::time::{Duration, Instant};

const FLUSH_BATCH_LIMIT: usize = 32;
const RECEIVE_BATCH_LIMIT: usize = 16;

fn classify_io_error(error: &io::Error) -> TransmitErrorKind {
    match error.kind() {
        io::ErrorKind::NetworkUnreachable => TransmitErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable => TransmitErrorKind::HostUnreachable,
        io::ErrorKind::PermissionDenied => TransmitErrorKind::PermissionDenied,
        _ => TransmitErrorKind::Other,
    }
}

impl<S: SdSocket> DiscoveryDriver<S> {
    pub fn flush_outbound(&mut self) -> Result<(), Error> {
        self.flush_outbound_with(&mut NoopSync)
    }

    pub fn flush_outbound_with(&mut self, sync: &mut impl DriverSync) -> Result<(), Error> {
        self.drain_failed_handles();
        sync.sync_before_transmit(&mut self.machine);
        self.sync_handles();
        let mut first_error: Option<Error> = None;
        for _ in 0..FLUSH_BATCH_LIMIT {
            let now = self.now();
            let Some(attempt) = self.machine.prepare_transmit(now)? else {
                break;
            };
            match self.socket.send_to(&attempt.bytes, attempt.target) {
                Ok(()) => {
                    let _ = self.machine.complete_transmit(
                        attempt.id,
                        TransmitOutcome::Sent,
                        self.now(),
                    )?;
                }
                Err(Error::Timeout) => {
                    let _ = self.machine.complete_transmit(
                        attempt.id,
                        TransmitOutcome::WouldBlock,
                        self.now(),
                    )?;
                    break;
                }
                Err(Error::Io(io_err)) if io_err.kind() == io::ErrorKind::WouldBlock => {
                    let _ = self.machine.complete_transmit(
                        attempt.id,
                        TransmitOutcome::WouldBlock,
                        self.now(),
                    )?;
                    break;
                }
                Err(error) => {
                    let kind = match &error {
                        Error::Io(io_err) => classify_io_error(io_err),
                        _ => TransmitErrorKind::Other,
                    };
                    let _ = self.machine.complete_transmit(
                        attempt.id,
                        TransmitOutcome::Failed(kind),
                        self.now(),
                    )?;
                    first_error.get_or_insert(error);
                }
            }
        }
        self.sync_handles();
        self.emit_diagnostics();
        first_error.map_or(Ok(()), Err)
    }

    pub(super) fn process_datagram(
        &mut self,
        datagram: Datagram,
        sync: &mut impl DriverSync,
    ) -> Result<(), Error> {
        let parsed = self.machine.parse_datagram(&SdDatagram {
            bytes: datagram.bytes,
            source: datagram.source,
            destination: datagram.destination,
            interface: datagram.interface,
        });
        let mut first_error: Option<Error> = None;
        for item in parsed {
            match item {
                Err(error) => {
                    first_error.get_or_insert(Error::from(error));
                }
                Ok(message) => {
                    if message.prefers_outbound_flush_before_apply()
                        && let Err(error) = self.flush_outbound_with(sync)
                    {
                        first_error.get_or_insert(error);
                    }
                    sync.sync_before_apply(&mut self.machine, &message);
                    self.sync_handles();
                    let now = self.now();
                    if let Err(error) = self.machine.apply_message(now, message, &mut self.sampler)
                    {
                        first_error.get_or_insert(Error::from(error));
                    }
                    self.sync_handles();
                }
            }
        }
        if !self.nonblocking
            && let Err(error) = self.flush_outbound_with(sync)
        {
            first_error.get_or_insert(error);
        }
        self.emit_diagnostics();
        first_error.map_or(Ok(()), Err)
    }

    /// Blocking single-step poll (drives timers, flushes outbound, receives at most one datagram).
    pub fn poll(&mut self, timeout: Duration) -> Result<(), Error> {
        self.poll_with(timeout, &mut NoopSync)
    }

    pub fn poll_with(
        &mut self,
        timeout: Duration,
        sync: &mut impl DriverSync,
    ) -> Result<(), Error> {
        self.flush_outbound_with(sync)?;
        let timer_error = self
            .machine
            .tick(self.now(), &mut self.sampler)
            .map_err(Error::from)
            .err();
        self.sync_handles();
        let flush_error = self.flush_outbound_with(sync).err();
        if self.machine.status().receive_paused {
            return timer_error.or(flush_error).map_or(Ok(()), Err);
        }
        let wait = mono_to_duration(
            self.machine
                .next_delay(self.now(), duration_to_mono(timeout)),
        );
        let receive_error = match self.socket.recv(wait) {
            Ok(datagram) => self.process_datagram(datagram, sync).err(),
            Err(Error::Timeout) => None,
            Err(error) => Some(error),
        };
        let post_tick = self
            .machine
            .tick(self.now(), &mut self.sampler)
            .map_err(Error::from)
            .err();
        self.sync_handles();
        let post_flush = self.flush_outbound_with(sync).err();
        self.emit_diagnostics();
        timer_error
            .or(flush_error)
            .or(receive_error)
            .or(post_tick)
            .or(post_flush)
            .map_or(Ok(()), Err)
    }

    /// Non-blocking single-step poll for the async domain reactor.
    pub fn poll_step(&mut self) -> Result<(), Error> {
        self.poll_step_with(&mut NoopSync)
    }

    pub fn poll_step_with(&mut self, sync: &mut impl DriverSync) -> Result<(), Error> {
        let mut first_error = self.flush_outbound_with(sync).err();
        if let Err(error) = self.machine.tick(self.now(), &mut self.sampler) {
            first_error.get_or_insert(Error::from(error));
        }
        self.sync_handles();
        if let Err(error) = self.flush_outbound_with(sync) {
            first_error.get_or_insert(error);
        }
        let mut exhausted = false;
        for _ in 0..RECEIVE_BATCH_LIMIT {
            if self.machine.status().receive_paused {
                break;
            }
            match self.socket.try_recv() {
                Ok(datagram) => {
                    if let Err(error) = self.process_datagram(datagram, sync) {
                        first_error.get_or_insert(error);
                    }
                }
                Err(Error::Timeout) => {
                    exhausted = true;
                    break;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                    exhausted = true;
                    break;
                }
            }
        }
        self.has_more_inbound = !exhausted && !self.machine.status().receive_paused;
        if let Err(error) = self.machine.tick(self.now(), &mut self.sampler) {
            first_error.get_or_insert(Error::from(error));
        }
        self.sync_handles();
        if let Err(error) = self.flush_outbound_with(sync) {
            first_error.get_or_insert(error);
        }
        self.emit_diagnostics();
        first_error.map_or(Ok(()), Err)
    }

    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), Error> {
        let now = self.now();
        let paused = self.machine.status().receive_paused;
        if self.has_more_inbound && !paused {
            return Ok(());
        }
        let delay = if paused {
            mono_to_duration(
                self.machine
                    .send_retry_delay(now, duration_to_mono(timeout)),
            )
        } else {
            mono_to_duration(self.machine.wait_timeout(now, duration_to_mono(timeout)))
        };
        #[cfg(unix)]
        if let Some(readiness) = &self.readiness {
            let writable_needed = self.machine.has_ready_transmit(now);
            let sleep = tokio::time::sleep(delay);
            tokio::pin!(sleep);
            tokio::select! {
                ready = readiness.unicast.readable(), if !paused => {
                    ready?.clear_ready();
                    return Ok(());
                }
                ready = async {
                    match &readiness.multicast {
                        Some(socket) => socket.readable().await,
                        None => std::future::pending().await,
                    }
                }, if !paused => {
                    ready?.clear_ready();
                    return Ok(());
                }
                ready = readiness.unicast.writable(), if writable_needed => {
                    ready?.clear_ready();
                    return Ok(());
                }
                _ = &mut sleep => return Ok(()),
            }
        }
        tokio::time::sleep(delay).await;
        Ok(())
    }

    pub async fn close_async(&mut self, timeout: Duration) -> Result<(), Error> {
        self.close_async_with(timeout, &mut NoopSync).await
    }

    pub async fn close_async_with(
        &mut self,
        timeout: Duration,
        sync: &mut impl DriverSync,
    ) -> Result<(), Error> {
        self.drain_failed_handles();
        self.machine.begin_shutdown();
        self.sync_handles();
        let deadline = Instant::now() + timeout;
        loop {
            self.machine.step_shutdown(self.now());
            let _ = self.flush_outbound_with(sync);
            if self.machine.shutdown_complete() {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout);
            }
            let wait = mono_to_duration(
                self.machine
                    .send_retry_delay(self.now(), duration_to_mono(remaining)),
            )
            .min(remaining);
            #[cfg(unix)]
            if let Some(readiness) = &self.readiness {
                let writable_needed = self.machine.has_ready_transmit(self.now());
                let sleep = tokio::time::sleep(wait);
                tokio::pin!(sleep);
                tokio::select! {
                    ready = readiness.unicast.writable(), if writable_needed => {
                        ready?.clear_ready();
                    }
                    _ = &mut sleep => {}
                }
                continue;
            }
            tokio::time::sleep(wait).await;
        }
    }
}

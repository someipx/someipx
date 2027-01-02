use super::*;
use crate::{Config, Logger, Sink};
use log::Level;
use std::{
    io,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

struct Capture(Arc<Mutex<Vec<String>>>);
impl Sink for Capture {
    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap()
            .push(std::str::from_utf8(line).unwrap().to_owned());
        Ok(())
    }
}

struct BlockedThenCapture {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    lines: Arc<Mutex<Vec<String>>>,
    blocked_once: bool,
}
impl Sink for BlockedThenCapture {
    fn write(&mut self, line: &[u8]) -> io::Result<()> {
        if !self.blocked_once {
            self.blocked_once = true;
            let _ = self.entered.send(());
            let _ = self.release.recv();
        }
        self.lines
            .lock()
            .unwrap()
            .push(std::str::from_utf8(line).unwrap().to_owned());
        Ok(())
    }
}

fn emit_rejection_to(
    tracker: &RejectionTracker,
    logger: &Logger,
    kind: ResourceKind,
    reason: ResourceReason,
    now_ms: u64,
) -> bool {
    let Some(suppressed) = tracker.gate_rejection(kind, reason, now_ms) else {
        return false;
    };
    logger.emit_priority(
        Level::Warn,
        RESOURCE_TARGET,
        format_args!(
            "resource_rejected resource={} reason={} used=4096 limit=4096 requested=128 suppressed={suppressed}",
            kind.as_str(),
            reason.as_str(),
        ),
    );
    true
}

fn emit_recovery_to(
    tracker: &RejectionTracker,
    logger: &Logger,
    kind: ResourceKind,
    reason: ResourceReason,
) -> bool {
    let Some(suppressed) = tracker.take_recovery(kind, reason) else {
        return false;
    };
    logger.emit_priority(
        Level::Info,
        RESOURCE_TARGET,
        format_args!(
            "resource_recovered resource={} reason={} suppressed={suppressed}",
            kind.as_str(),
            reason.as_str(),
        ),
    );
    true
}

#[test]
fn first_rejection_rate_limit_and_recovery_emit_on_priority_channel() {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let logger = Logger::new(Config::default(), Box::new(Capture(lines.clone()))).unwrap();
    let tracker = RejectionTracker::new();
    let t0 = 1_000u64;

    assert!(!tracker.has_active());
    assert!(emit_rejection_to(
        &tracker,
        &logger,
        ResourceKind::DirectLaneBytes,
        ResourceReason::BytesExhausted,
        t0,
    ));
    assert!(tracker.has_active());
    for i in 1..=100 {
        assert!(!emit_rejection_to(
            &tracker,
            &logger,
            ResourceKind::DirectLaneBytes,
            ResourceReason::BytesExhausted,
            t0 + i * 5,
        ));
    }
    assert!(emit_rejection_to(
        &tracker,
        &logger,
        ResourceKind::DirectLaneBytes,
        ResourceReason::BytesExhausted,
        t0 + 1_000,
    ));
    assert!(!emit_rejection_to(
        &tracker,
        &logger,
        ResourceKind::DirectLaneBytes,
        ResourceReason::BytesExhausted,
        t0 + 1_200,
    ));
    assert!(emit_recovery_to(
        &tracker,
        &logger,
        ResourceKind::DirectLaneBytes,
        ResourceReason::BytesExhausted,
    ));
    assert!(!tracker.has_active());
    assert!(!emit_recovery_to(
        &tracker,
        &logger,
        ResourceKind::DirectLaneBytes,
        ResourceReason::BytesExhausted,
    ));

    logger.flush(Duration::from_secs(2));
    let captured = lines.lock().unwrap();
    assert_eq!(captured.len(), 3, "{captured:?}");
    assert!(
        captured[0]
            .contains("resource_rejected resource=direct_lane_bytes reason=bytes_exhausted ")
    );
    assert!(captured[0].contains("suppressed=0"));
    assert!(captured[1].contains("suppressed=100"));
    assert!(captured[2].contains(
        "resource_recovered resource=direct_lane_bytes reason=bytes_exhausted suppressed=1"
    ));
}

#[test]
fn independent_reasons_on_same_resource_do_not_mask_each_other() {
    let tracker = RejectionTracker::new();
    let t0 = 1_000u64;
    assert!(
        tracker
            .gate_rejection(
                ResourceKind::DaemonSessionQueue,
                ResourceReason::ItemsExhausted,
                t0
            )
            .is_some()
    );
    assert!(
        tracker
            .gate_rejection(
                ResourceKind::DaemonSessionQueue,
                ResourceReason::BytesExhausted,
                t0
            )
            .is_some()
    );
    assert!(
        tracker
            .take_recovery(
                ResourceKind::DaemonSessionQueue,
                ResourceReason::ItemsExhausted
            )
            .is_some()
    );
    // BytesExhausted is still active on the same ResourceKind bit.
    assert!(tracker.has_active());
    assert!(
        tracker
            .take_recovery(
                ResourceKind::DaemonSessionQueue,
                ResourceReason::BytesExhausted
            )
            .is_some()
    );
    assert!(!tracker.has_active());
}

#[test]
fn priority_channel_survives_normal_log_flood() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let logger = Logger::new(
        Config {
            capacity: 4,
            ..Config::default()
        },
        Box::new(BlockedThenCapture {
            entered: entered_tx,
            release: release_rx,
            lines: lines.clone(),
            blocked_once: false,
        }),
    )
    .unwrap();
    logger.emit(Level::Info, "normal.flood", format_args!("first"));
    entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    for i in 0..32 {
        logger.emit(Level::Info, "normal.flood", format_args!("flood-{i}"));
    }
    let tracker = RejectionTracker::new();
    assert!(emit_rejection_to(
        &tracker,
        &logger,
        ResourceKind::CallbackIncomingSlots,
        ResourceReason::ItemsExhausted,
        crate::record::monotonic_ms(),
    ));
    release_tx.send(()).unwrap();
    logger.flush(Duration::from_secs(2));
    let captured = lines.lock().unwrap();
    assert!(
        captured
            .iter()
            .any(|l| l.contains("resource_rejected resource=callback_incoming_slots")),
        "{captured:?}"
    );
}

#[test]
fn kind_rejection_tracker_is_compact_and_tracks_independent_reasons() {
    assert_eq!(std::mem::size_of::<KindRejectionTracker>(), 88);
    let tracker = KindRejectionTracker::new(ResourceKind::DaemonSessionQueue);
    assert!(!tracker.has_active());

    let t0 = 5_000u64;
    assert_eq!(
        tracker.gate_rejection(ResourceReason::ItemsExhausted, t0),
        Some(0)
    );
    assert!(tracker.has_active());
    for i in 1..=10 {
        assert_eq!(
            tracker.gate_rejection(ResourceReason::ItemsExhausted, t0 + i * 50),
            None
        );
    }
    assert_eq!(
        tracker.gate_rejection(ResourceReason::BytesExhausted, t0 + 100),
        Some(0)
    );
    assert_eq!(
        tracker.gate_rejection(ResourceReason::ItemsExhausted, t0 + 1_000),
        Some(10)
    );
    assert_eq!(
        tracker.gate_recovery(ResourceReason::ItemsExhausted),
        Some(0)
    );
    // BytesExhausted is still active.
    assert!(tracker.has_active());
    assert_eq!(tracker.gate_recovery(ResourceReason::ItemsExhausted), None);
    assert_eq!(
        tracker.gate_recovery(ResourceReason::BytesExhausted),
        Some(0)
    );
    assert!(!tracker.has_active());
}

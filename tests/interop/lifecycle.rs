//! Sustained communication and explicit recovery through the public Application API.
use super::*;
use someipx_sdk::ServiceToken;
use std::{collections::BTreeMap, sync::Mutex};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const EVENTS: [u16; 4] = [UDP_EVENT, 0x8002, TCP_EVENT, MULTICAST_EVENT];
const CALL_TIMEOUT: Duration = Duration::from_secs(2);

fn stamp(size: usize, generation: u64, sequence: u64) -> Vec<u8> {
    let mut bytes = pattern(size);
    bytes[..8].copy_from_slice(&generation.to_be_bytes());
    bytes[8..16].copy_from_slice(&sequence.to_be_bytes());
    bytes
}
fn write_status(path: &Path, value: &serde_json::Value) -> Result<()> {
    let temporary = path.with_extension("writing");
    std::fs::write(&temporary, serde_json::to_vec(value)?)?;
    std::fs::rename(temporary, path.with_extension("status"))?;
    Ok(())
}
#[derive(Default)]
struct Received {
    counts: BTreeMap<u16, u64>,
    generations: BTreeMap<u16, u64>,
    sequences: BTreeMap<u16, u64>,
    duplicates: u64,
    reordered: u64,
    gaps: u64,
    error: Option<String>,
}
impl Received {
    fn event(&mut self, event: u16, bytes: &[u8]) {
        if event == 0x8002 {
            if bytes != [7] && bytes != [42] {
                self.error = Some("invalid Field value".into());
            }
        } else {
            let size = if event == TCP_EVENT { 4096 } else { 65536 };
            if bytes.len() != size {
                self.error = Some("invalid event length".into());
                return;
            }
            let generation = u64::from_be_bytes(bytes[..8].try_into().unwrap());
            let sequence = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
            if bytes != stamp(size, generation, sequence) {
                self.error = Some("event payload mismatch".into());
            }
            if self.generations.get(&event) == Some(&generation) {
                let old = self.sequences[&event];
                if sequence == old {
                    self.duplicates += 1;
                } else if sequence < old {
                    self.reordered += 1;
                } else {
                    self.gaps += sequence - old - 1;
                }
            }
            self.generations.insert(event, generation);
            self.sequences.insert(event, sequence);
        }
        *self.counts.entry(event).or_default() += 1;
    }
}
async fn exercise(app: &Application, token: &ServiceToken, sequence: u64) -> Result<()> {
    for method in [UDP_RR, TCP_RR] {
        for size in [64, 65536] {
            let bytes = stamp(size, method.into(), sequence);
            let response = app
                .call(token, method, bytes.clone().into(), CALL_TIMEOUT)
                .await?;
            if response.return_code != ReturnCode::Ok {
                return Err(someipx_sdk::Error::new(
                    ErrorCode::Unavailable,
                    "remote RR failed during lifecycle transition",
                )
                .into());
            }
            if response.payload.as_slice() != bytes {
                return Err("RR payload mismatch".into());
            }
        }
    }
    app.post(token, UDP_FF, stamp(64, 3, sequence).into(), CALL_TIMEOUT)
        .await?;
    let value = if sequence.is_multiple_of(2) { 7 } else { 42 };
    let response = app.call(token, 5, vec![value].into(), CALL_TIMEOUT).await?;
    if response.return_code != ReturnCode::Ok {
        return Err(someipx_sdk::Error::new(
            ErrorCode::Unavailable,
            "remote Setter failed during lifecycle transition",
        )
        .into());
    }
    if response.payload.as_slice() != [value] {
        return Err("Setter response mismatch".into());
    }
    let response = app.call(token, 4, Payload::new(), CALL_TIMEOUT).await?;
    if response.return_code != ReturnCode::Ok {
        return Err(someipx_sdk::Error::new(
            ErrorCode::Unavailable,
            "remote Getter failed during lifecycle transition",
        )
        .into());
    }
    if response.payload.as_slice() != [value] {
        return Err("Getter response mismatch".into());
    }
    Ok(())
}
pub(super) async fn run(
    app: &Application,
    role: &str,
    result: &Path,
    stop: &Path,
    generation: u64,
) -> Result<serde_json::Value> {
    if role == "provider" {
        let (rr, ff) = register_provider(app)?;
        app.offer_service(SERVICE)?;
        let mut sequence = 0u64;
        while !stop.exists() {
            sequence += 1;
            for (event, size) in [
                (UDP_EVENT, 65536),
                (TCP_EVENT, 4096),
                (MULTICAST_EVENT, 65536),
            ] {
                app.publish_event(SERVICE, event, stamp(size, generation, sequence).into())?
                    .await?;
            }
            write_status(
                result,
                &serde_json::json!({"generation":generation,"sequence":sequence,"rr_received":rr.load(Ordering::Relaxed)}),
            )?;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        app.stop_offer_service(SERVICE)?;
        return Ok(
            serde_json::json!({"rr_received":rr.load(Ordering::Relaxed),"ff_received":ff.load(Ordering::Relaxed),"sequence":sequence}),
        );
    }
    if role != "consumer" {
        return Err("unknown role".into());
    }
    let received = Arc::new(Mutex::new(Received::default()));
    let (changes, observations) = mpsc::channel();
    let watch = app.watch_service(
        ServiceMatch {
            service_id: SERVICE.service_id,
            instance: Instance::Exact(1),
            major: 1,
            minor: MinorMatch::Exact(0),
            domain: None,
        },
        move |value| {
            let _ = changes.send(value);
        },
    )?;
    let mut token = None;
    let mut retired = None;
    let mut subscriptions = Vec::new();
    let mut cycles = 0u64;
    let mut errors = 0u64;
    let mut discoveries = 0u64;
    let mut stale_rejections = 0u64;
    let mut checkpoint = 0u64;
    let mut command = (0u64, 0u64);
    let mut baseline = BTreeMap::new();
    let mut command_cycles = 0;
    let mut max_cycle_ms = 0u128;
    while !stop.exists() {
        if !app.is_connected() {
            return Err(
                "daemon session disconnected; explicit Application reconnect required".into(),
            );
        }
        while let Ok(change) = observations.try_recv() {
            match change {
                ServiceAvailability::Failed(error) => return Err(error.into()),
                ServiceAvailability::Unavailable(_) => {
                    if token.is_some() {
                        retired = token.take();
                    }
                    subscriptions.clear();
                }
                ServiceAvailability::Available(current) => {
                    if let Some(previous) = retired.take() {
                        let error = app
                            .call(&previous, UDP_RR, Payload::new(), CALL_TIMEOUT)
                            .await
                            .unwrap_err();
                        if error.code != ErrorCode::StaleHandle {
                            return Err(error.into());
                        }
                        stale_rejections += 1;
                    }
                    token = Some(current.clone());
                    discoveries += 1;
                    for event in EVENTS {
                        let received = received.clone();
                        let subscription = app.subscribe(
                            &current,
                            event,
                            move |message| {
                                received
                                    .lock()
                                    .unwrap()
                                    .event(event, message.payload.as_slice());
                            },
                            move |state| eprintln!("SUBSCRIPTION event={event:04x} {state:?}"),
                        )?;
                        subscriptions.push(subscription);
                    }
                }
            }
        }
        if let Ok(text) = std::fs::read_to_string(result.with_extension("command")) {
            let values: Vec<u64> = text
                .split_whitespace()
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()?;
            if values.len() != 2 {
                return Err("invalid checkpoint command".into());
            }
            if values[0] != command.0 {
                command = (values[0], values[1]);
                command_cycles = cycles;
                baseline = received.lock().unwrap().counts.clone();
            }
        }
        if let Some(current) = &token {
            let start = Instant::now();
            match exercise(app, current, cycles + errors + 1).await {
                Ok(()) => {
                    cycles += 1;
                    max_cycle_ms = max_cycle_ms.max(start.elapsed().as_millis());
                }
                Err(error) => {
                    // Only transport/state errors can be explained by fault injection.
                    // Corrupt data and invalid return codes always fail immediately.
                    if error.downcast_ref::<someipx_sdk::Error>().is_none() {
                        return Err(error);
                    }
                    eprintln!("CALL_FAILED cycle={} error={error}", cycles + errors + 1);
                    errors += 1;
                }
            }
        }
        {
            let received = received.lock().unwrap();
            if let Some(error) = &received.error {
                return Err(error.clone().into());
            }
            if token.is_some()
                && command.0 > checkpoint
                && cycles > command_cycles
                && EVENTS.iter().all(|event| {
                    received.counts.get(event).copied().unwrap_or(0)
                        > baseline.get(event).copied().unwrap_or(0)
                        && (*event == 0x8002 || received.generations.get(event) == Some(&command.1))
                })
            {
                checkpoint = command.0;
            }
            write_status(
                result,
                &serde_json::json!({"generation":generation,"checkpoint":checkpoint,
                "cycles":cycles,"errors":errors,"discoveries":discoveries,"stale_rejections":stale_rejections,
                "events":received.counts,"event_generations":received.generations,"event_sequences":received.sequences,
                "duplicates":received.duplicates,"reordered":received.reordered,"gaps":received.gaps,"max_cycle_ms":max_cycle_ms}),
            )?;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    if let Some(current) = &token {
        for event in EVENTS {
            app.unsubscribe(current, event)?;
        }
    }
    app.stop_watch_service(&watch)?;
    Ok(
        serde_json::json!({"cycles":cycles,"errors":errors,"discoveries":discoveries,"stale_rejections":stale_rejections}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stamped_events_separate_restarts_and_detect_corruption() {
        let mut received = Received::default();
        received.event(UDP_EVENT, &stamp(65536, 1, 1));
        received.event(UDP_EVENT, &stamp(65536, 1, 3));
        assert_eq!(received.gaps, 1);
        received.event(UDP_EVENT, &stamp(65536, 2, 1));
        assert_eq!(received.generations[&UDP_EVENT], 2);
        assert_eq!(received.sequences[&UDP_EVENT], 1);
        assert_eq!(received.reordered, 0);
        let mut corrupted = stamp(65536, 2, 2);
        corrupted[5000] ^= 1;
        received.event(UDP_EVENT, &corrupted);
        assert!(received.error.is_some());
    }
    #[test]
    fn field_initial_is_the_current_value_not_a_fixed_startup_literal() {
        let mut received = Received::default();
        received.event(0x8002, &[42]);
        assert!(received.error.is_none());
        assert_eq!(received.counts[&0x8002], 1);
    }
}

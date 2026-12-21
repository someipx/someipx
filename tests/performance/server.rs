//! Cross-host performance provider and SDK consumer through the public SDK.
use someipx_sdk::{Application, Config, MethodResponse, Payload, ReturnCode, ServiceId};
use std::{
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const EVENT_ID: u16 = 32769;

fn service(instance_id: u16) -> ServiceId {
    ServiceId {
        service_id: 0x6a61,
        instance_id,
        major: 1,
        minor: 0,
    }
}

#[derive(Default)]
struct SubscriberState {
    seen: Vec<bool>,
    received: usize,
    duplicates: usize,
    errors: usize,
}

#[derive(Default)]
struct DeliveryTiming {
    first: Option<Instant>,
    last: Option<Instant>,
}

fn consume(
    app: &Application,
    args: &[String],
    config: &Config,
) -> Result<(), Box<dyn std::error::Error>> {
    let instances: u16 = args[4].parse()?;
    let count: usize = args[5].parse()?;
    let size: usize = args[6].parse()?;
    let timeout_ms: u64 = args[7].parse()?;
    let out = Path::new(&args[8]);
    let session_count = usize::from(instances).div_ceil(4).max(1);
    let mut apps = vec![app.clone()];
    for idx in 1..session_count {
        apps.push(Application::connect_blocking(
            &args[1],
            format!("performance-consumer-{idx}"),
            config.clone(),
        )?);
    }
    let target = usize::from(instances) * count;
    let expected_tail: Arc<Vec<u8>> = Arc::new((8..size).map(|i| (i % 251) as u8).collect());
    let total = Arc::new(AtomicUsize::new(0));
    let done = Arc::new((Mutex::new(()), Condvar::new()));
    let timing = Arc::new(Mutex::new(DeliveryTiming::default()));
    let mut states = Vec::with_capacity(usize::from(instances));
    let mut subscriptions = Vec::with_capacity(usize::from(instances));
    let setup_result: Result<(), Box<dyn std::error::Error>> = (|| {
        for instance in 1..=instances {
            let owner = &apps[usize::from(instance - 1) / 4];
            let token = owner
                .resolve_service_blocking(service(instance).into(), Duration::from_secs(15))?;
            let sub_state = Arc::new(Mutex::new(SubscriberState {
                seen: vec![false; count],
                ..SubscriberState::default()
            }));
            states.push(Arc::clone(&sub_state));
            let expected_tail = Arc::clone(&expected_tail);
            let total = Arc::clone(&total);
            let done = Arc::clone(&done);
            let timing = Arc::clone(&timing);
            let subscription = owner.subscribe(
                &token,
                EVENT_ID,
                move |event| {
                    let bytes = event.payload.as_slice();
                    let mut guard = sub_state.lock().unwrap();
                    if event.event != EVENT_ID
                        || bytes.len() != size
                        || bytes.len() < 8
                        || bytes[8..] != expected_tail[..]
                    {
                        guard.errors += 1;
                        return;
                    }
                    let seq = u64::from_be_bytes(bytes[..8].try_into().unwrap()) as usize;
                    if seq >= count {
                        guard.errors += 1;
                        return;
                    }
                    if guard.seen[seq] {
                        guard.duplicates += 1;
                        return;
                    }
                    guard.seen[seq] = true;
                    guard.received += 1;
                    drop(guard);
                    let now = Instant::now();
                    {
                        let mut span = timing.lock().unwrap();
                        span.first.get_or_insert(now);
                        span.last = Some(now);
                    }
                    if total.fetch_add(1, Ordering::AcqRel) + 1 >= target {
                        done.1.notify_all();
                    }
                },
                |_| {},
            )?;
            subscriptions.push((token, subscription));
        }
        for (_, subscription) in &subscriptions {
            subscription.wait_active_blocking(Duration::from_secs(15))?;
        }
        std::fs::write(out.with_extension("ready"), b"ready")?;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let (lock, signal) = &*done;
        let mut guard = lock.lock().unwrap();
        while total.load(Ordering::Acquire) < target {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let (next, _) = signal.wait_timeout(guard, wait).unwrap();
            guard = next;
        }
        drop(guard);
        drop(subscriptions);
        Ok(())
    })();
    for extra in apps.into_iter().skip(1) {
        let _ = extra.shutdown_blocking();
    }
    setup_result?;
    let mut received_per_subscriber = Vec::with_capacity(states.len());
    let mut duplicates = 0usize;
    let mut errors = 0usize;
    for state in &states {
        let guard = state.lock().unwrap();
        received_per_subscriber.push(guard.received);
        duplicates += guard.duplicates;
        errors += guard.errors;
    }
    let received: usize = received_per_subscriber.iter().sum();
    let span = timing.lock().unwrap();
    let elapsed = match (span.first, span.last) {
        (Some(first), Some(last)) => last
            .saturating_duration_since(first)
            .as_secs_f64()
            .max(1e-9),
        _ => 0.0,
    };
    std::fs::write(
        out,
        serde_json::to_vec(&serde_json::json!({
            "mode": "sdk_consumer",
            "subscribers": instances,
            "bytes": size,
            "sent_per_subscriber": count,
            "received": received,
            "received_per_subscriber": received_per_subscriber,
            "lost": target.saturating_sub(received),
            "duplicates": duplicates,
            "errors": errors,
            "receive_span_seconds": elapsed,
            "deliveries_per_second": if elapsed > 0.0 { received as f64 / elapsed } else { 0.0 },
        }))?,
    )?;
    Ok(())
}

fn serve(
    app: &Application,
    args: &[String],
    config: &Config,
) -> Result<(), Box<dyn std::error::Error>> {
    let instances: u16 = args
        .get(4)
        .map(|value| value.parse())
        .transpose()?
        .unwrap_or(1);
    let session_count = usize::from(instances).div_ceil(4).max(1);
    let mut apps = vec![app.clone()];
    for idx in 1..session_count {
        apps.push(Application::connect_blocking(
            &args[1],
            format!("performance-provider-{idx}"),
            config.clone(),
        )?);
    }
    let primary = service(1);
    for method in [1, 2] {
        app.register_request_handler(primary, method, |r| {
            MethodResponse::response(ReturnCode::Ok, r.payload)
        })?;
    }
    let publisher = app.clone();
    app.register_request_handler(primary, 3, move |request| {
        let input = request.payload.as_slice();
        if input.len() != 16 {
            return MethodResponse::response(ReturnCode::NotOk, Payload::new());
        }
        let size = u64::from_be_bytes(input[8..16].try_into().unwrap()) as usize;
        if !(8..=1048576).contains(&size) {
            return MethodResponse::response(ReturnCode::NotOk, Payload::new());
        }
        let mut body: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        body[..8].copy_from_slice(&input[..8]);
        let outcome = publisher
            .publish_event(primary, EVENT_ID, body.into())
            .and_then(|operation| operation.wait_blocking(Duration::from_secs(5)));
        MethodResponse::response(
            if outcome.is_ok() {
                ReturnCode::Ok
            } else {
                ReturnCode::NotOk
            },
            request.payload,
        )
    })?;
    for instance in 1..=instances {
        let owner = &apps[usize::from(instance - 1) / 4];
        owner.offer_service(service(instance))?;
    }
    let control = Path::new(&args[3]);
    std::fs::write(control.with_extension("ready"), b"ready")?;
    let mut previous = String::new();
    let loop_result: Result<(), Box<dyn std::error::Error>> = (|| {
        loop {
            if let Ok(command) = std::fs::read_to_string(control)
                && command != previous
            {
                previous = command.clone();
                let words: Vec<_> = command.split_whitespace().collect();
                if words.first() == Some(&"stop") {
                    break;
                }
                if words.first() == Some(&"notify") {
                    let size: usize = words[2].parse()?;
                    let count: usize = words[3].parse()?;
                    let interval: u64 = words[4].parse()?;
                    let template: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
                    let (
                        unix_started,
                        first_enqueue_us,
                        last_enqueue_us,
                        max_lateness_us,
                        loop_elapsed_us,
                    ) = std::thread::scope(|scope| {
                        let mut job_txs = Vec::new();
                        let mut done_rxs = Vec::new();
                        if apps.len() > 1 {
                            for (idx, owner) in apps.iter().enumerate() {
                                let start = idx as u16 * 4 + 1;
                                let end = (start + 3).min(instances);
                                let (job_tx, job_rx) =
                                    std::sync::mpsc::sync_channel::<Option<Payload>>(1);
                                let (done_tx, done_rx) =
                                    std::sync::mpsc::sync_channel::<Result<(), String>>(1);
                                job_txs.push(job_tx);
                                done_rxs.push(done_rx);
                                scope.spawn(move || {
                                    let _ = done_tx.send(Ok(()));
                                    while let Ok(Some(payload)) = job_rx.recv() {
                                        let res = (|| -> Result<(), String> {
                                            let mut ops = Vec::with_capacity(4);
                                            for instance in start..=end {
                                                ops.push(
                                                    owner
                                                        .publish_event(
                                                            service(instance),
                                                            EVENT_ID,
                                                            payload.clone(),
                                                        )
                                                        .map_err(|e| e.to_string())?,
                                                );
                                            }
                                            for op in ops {
                                                op.wait_blocking(Duration::from_secs(5))
                                                    .map_err(|e| e.to_string())?;
                                            }
                                            Ok(())
                                        })();
                                        if done_tx.send(res).is_err() {
                                            break;
                                        }
                                    }
                                });
                            }
                            for done_rx in &done_rxs {
                                done_rx.recv().unwrap().map_err(std::io::Error::other)?;
                            }
                        }
                        let started = Instant::now();
                        let unix_started = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_secs_f64();
                        let mut first_enqueue_us = None;
                        let mut last_enqueue_us = 0;
                        let mut max_lateness_us = 0;
                        for sequence in 0..count {
                            let mut body = template.clone();
                            body[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
                            let payload = Payload::from(body);
                            if apps.len() == 1 {
                                apps[0]
                                    .publish_event(service(1), EVENT_ID, payload)?
                                    .wait_blocking(Duration::from_secs(5))?;
                            } else {
                                for job_tx in &job_txs {
                                    job_tx.send(Some(payload.clone())).map_err(|_| {
                                        std::io::Error::other("publish worker ended")
                                    })?;
                                }
                                for done_rx in &done_rxs {
                                    done_rx
                                        .recv()
                                        .map_err(|_| std::io::Error::other("publish worker ended"))?
                                        .map_err(std::io::Error::other)?;
                                }
                            }
                            let admitted = started.elapsed().as_micros();
                            first_enqueue_us.get_or_insert(admitted);
                            last_enqueue_us = admitted;
                            max_lateness_us = max_lateness_us.max(
                                admitted.saturating_sub(u128::from(interval) * sequence as u128),
                            );
                            let deadline = started
                                + Duration::from_micros(
                                    interval.saturating_mul((sequence + 1) as u64),
                                );
                            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                        }
                        for job_tx in job_txs {
                            let _ = job_tx.send(None);
                        }
                        Ok::<_, Box<dyn std::error::Error>>((
                            unix_started,
                            first_enqueue_us,
                            last_enqueue_us,
                            max_lateness_us,
                            started.elapsed().as_micros(),
                        ))
                    })?;
                    std::fs::write(
                        control.with_extension("done"),
                        serde_json::to_vec(
                            &serde_json::json!({"command":command,"accepted":count,"bytes":size,"interval_us":interval,"unix_started":unix_started,"first_enqueue_us":first_enqueue_us,"last_enqueue_us":last_enqueue_us,"max_lateness_us":max_lateness_us,"loop_elapsed_us":loop_elapsed_us}),
                        )?,
                    )?;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    })();
    for extra in apps.into_iter().skip(1) {
        let _ = extra.shutdown_blocking();
    }
    loop_result
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let app_name = if args.get(3).map(String::as_str) == Some("consume") {
        "performance-consumer"
    } else {
        "performance-provider"
    };
    let config = Config::from_toml(std::fs::read_to_string(&args[2])?)?;
    let app = Application::connect_blocking(&args[1], app_name, config.clone())?;
    let result = if args.get(3).map(String::as_str) == Some("consume") {
        consume(&app, &args, &config)
    } else {
        serve(&app, &args, &config)
    };
    let shutdown = app.shutdown_blocking();
    result?;
    shutdown?;
    Ok(())
}

//! Public-API peer for physical-network acceptance; no static remote routes or raw IPC.
use someipx_sdk::{
    Application, Config, ErrorCode, FieldAccessors, Instance, MethodResponse, MinorMatch, Payload,
    ReturnCode, ServiceAvailability, ServiceId, ServiceMatch, Setter,
};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
#[path = "../interop/lifecycle.rs"]
mod lifecycle;

const SERVICE: ServiceId = ServiceId {
    service_id: 0x6a61,
    instance_id: 1,
    major: 1,
    minor: 0,
};
const UDP_RR: u16 = 1;
const TCP_RR: u16 = 2;
const UDP_FF: u16 = 3;
const FIELD: FieldAccessors = FieldAccessors {
    getter: Some(4),
    setter: Some(5),
    notifier: Some(0x8002),
};
const UDP_EVENT: u16 = 0x8001;
const TCP_EVENT: u16 = 0x8003;
const MULTICAST_EVENT: u16 = 0x8004;
const DEADLINE: Duration = Duration::from_secs(15);
fn pattern(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index % 251) as u8).collect()
}
fn register_provider(
    app: &Application,
) -> Result<(Arc<AtomicUsize>, Arc<AtomicUsize>), Box<dyn std::error::Error>> {
    let rr = Arc::new(AtomicUsize::new(0));
    let ff = Arc::new(AtomicUsize::new(0));
    for method in [UDP_RR, TCP_RR] {
        let count = rr.clone();
        app.register_request_handler(SERVICE, method, move |request| {
            count.fetch_add(1, Ordering::Relaxed);
            MethodResponse::response(someipx_sdk::ReturnCode::Ok, request.payload)
        })?;
    }
    let count = ff.clone();
    app.register_request_handler(SERVICE, UDP_FF, move |request| {
        let bytes = request.payload.as_slice();
        if bytes.len() == 64 {
            assert_eq!(&bytes[..8], &3u64.to_be_bytes());
            assert_eq!(&bytes[16..], &pattern(64)[16..]);
        } else {
            assert_eq!(bytes, b"ff-accepted-on-peer");
        }
        count.fetch_add(1, Ordering::Relaxed);
        MethodResponse::response(someipx_sdk::ReturnCode::Ok, Payload::new())
    })?;
    app.register_field(
        SERVICE,
        FIELD,
        Some(vec![7].into()),
        Some(Setter::new(|request| {
            MethodResponse::response(someipx_sdk::ReturnCode::Ok, request.payload)
        })),
    )?;
    Ok((rr, ff))
}
fn provider(
    app: &Application,
    stop: &Path,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let (rr, ff) = register_provider(app)?;
    app.offer_service(SERVICE)?;
    println!("PROVIDER_READY");
    let start = Instant::now();
    while !stop.exists() && start.elapsed() < Duration::from_secs(120) {
        // Fault injection pauses the daemon, not the SDK contract. Quiesce
        // application submissions first so this tests SD lease expiry rather
        // than deliberately timing out a partially written IPC data frame.
        let suspended = stop.with_extension("suspend");
        let quiesced = stop.with_extension("quiesced");
        if suspended.exists() {
            std::fs::write(&quiesced, b"no application operations in flight")?;
            while suspended.exists() && !stop.exists() && start.elapsed() < Duration::from_secs(120)
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            std::fs::remove_file(quiesced)?;
            continue;
        }
        app.publish_event(SERVICE, UDP_EVENT, pattern(65536).into())?
            .wait_blocking(DEADLINE)?;
        app.publish_event(SERVICE, TCP_EVENT, pattern(4096).into())?
            .wait_blocking(DEADLINE)?;
        app.publish_event(SERVICE, MULTICAST_EVENT, pattern(65536).into())?
            .wait_blocking(DEADLINE)?;
        std::thread::sleep(Duration::from_millis(200));
    }
    app.stop_offer_service(SERVICE)?;
    Ok(
        serde_json::json!({"role":"provider","rr_received":rr.load(Ordering::Relaxed),"ff_received":ff.load(Ordering::Relaxed)}),
    )
}
async fn consumer(
    app: &Application,
    result: &Path,
    lifecycle_only: bool,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let token = app
        .resolve_service(
            ServiceMatch {
                service_id: SERVICE.service_id,
                instance: Instance::Exact(1),
                major: 1,
                minor: MinorMatch::Exact(0),
                domain: None,
            },
            DEADLINE,
        )
        .await?;
    println!("DISCOVERED");
    let mut responses = Vec::new();
    if !lifecycle_only {
        let (udp_tx, udp_rx) = mpsc::sync_channel(16);
        let (tcp_tx, tcp_rx) = mpsc::sync_channel(16);
        let (field_tx, field_rx) = mpsc::sync_channel(16);
        let (multicast_tx, multicast_rx) = mpsc::sync_channel(16);
        let udp = app.subscribe(
            &token,
            UDP_EVENT,
            move |event| {
                let _ = udp_tx.try_send(event.payload);
            },
            |_| {},
        )?;
        let tcp = app.subscribe(
            &token,
            TCP_EVENT,
            move |event| {
                let _ = tcp_tx.try_send(event.payload);
            },
            |_| {},
        )?;
        let field = app.subscribe(
            &token,
            0x8002,
            move |event| {
                let _ = field_tx.try_send(event.payload);
            },
            |_| {},
        )?;
        let multicast = app.subscribe(
            &token,
            MULTICAST_EVENT,
            move |event| {
                let _ = multicast_tx.try_send(event.payload);
            },
            |_| {},
        )?;
        udp.wait_active(DEADLINE).await?;
        tcp.wait_active(DEADLINE).await?;
        field.wait_active(DEADLINE).await?;
        multicast.wait_active(DEADLINE).await?;
        assert_eq!(field_rx.recv_timeout(DEADLINE)?.as_slice(), &[7]);
        println!("SUBSCRIPTIONS_ACTIVE initial_field=7");
        for method in [UDP_RR, TCP_RR] {
            for size in [0, 64, 1400, 1401, 65536] {
                println!(
                    "CALL transport={} bytes={size}",
                    if method == UDP_RR { "udp" } else { "tcp" }
                );
                let payload = pattern(size);
                let start = Instant::now();
                let response = app
                    .call(&token, method, payload.clone().into(), DEADLINE)
                    .await?;
                assert_eq!(response.return_code, ReturnCode::Ok);
                assert_eq!(response.payload.as_slice(), payload);
                responses.push(serde_json::json!({"transport":if method==UDP_RR {"udp"}else{"tcp"},"bytes":size,"rtt_us":start.elapsed().as_micros()}));
            }
        }
        println!("RR_COMPLETE");
        app.post(
            &token,
            UDP_FF,
            b"ff-accepted-on-peer".as_slice().into(),
            DEADLINE,
        )
        .await?;
        let response = app.call(&token, 5, vec![42].into(), DEADLINE).await?;
        assert_eq!(response.return_code, ReturnCode::Ok);
        assert_eq!(response.payload.as_slice(), &[42]);
        let response = app.call(&token, 4, Payload::new(), DEADLINE).await?;
        assert_eq!(response.payload.as_slice(), &[42]);
        let until = Instant::now() + DEADLINE;
        loop {
            let value = field_rx.recv_timeout(until.saturating_duration_since(Instant::now()))?;
            if value.as_slice() == [42] {
                break;
            }
        }
        assert_eq!(udp_rx.recv_timeout(DEADLINE)?.as_slice(), pattern(65536));
        assert_eq!(tcp_rx.recv_timeout(DEADLINE)?.as_slice(), pattern(4096));
        assert_eq!(
            multicast_rx.recv_timeout(DEADLINE)?.as_slice(),
            pattern(65536)
        );
        for event in [UDP_EVENT, TCP_EVENT, 0x8002, MULTICAST_EVENT] {
            app.unsubscribe(&token, event)?;
        }
    }
    // Overlap the two uses: dropping the last token before installing the
    // watch can retire the route locally, independently of the Offer TTL.
    let (changes, observations) = mpsc::sync_channel(16);
    let watch = app.watch_service(
        ServiceMatch {
            service_id: SERVICE.service_id,
            instance: Instance::Exact(1),
            major: 1,
            minor: MinorMatch::Exact(0),
            domain: None,
        },
        move |state| {
            let _ = changes.try_send(state);
        },
    )?;
    let old_token = loop {
        if let ServiceAvailability::Available(token) = observations.recv_timeout(DEADLINE)? {
            break token;
        }
    };
    app.release_service(&token)?;
    println!("LEASE_WATCH_READY");
    std::fs::write(result.with_extension("ready"), b"ready for lease expiry")?;
    let expired_at = loop {
        match observations.recv_timeout(DEADLINE)? {
            ServiceAvailability::Unavailable(_) => {
                break std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_millis();
            }
            ServiceAvailability::Failed(error) => return Err(error.into()),
            ServiceAvailability::Available(_) => {}
        }
    };
    println!("LEASE_EXPIRED unix_ms={expired_at}");
    std::fs::write(result.with_extension("expired"), expired_at.to_string())?;
    let restored = loop {
        match observations.recv_timeout(DEADLINE)? {
            ServiceAvailability::Available(token) => break token,
            ServiceAvailability::Failed(error) => return Err(error.into()),
            ServiceAvailability::Unavailable(_) => {}
        }
    };
    assert_eq!(
        app.call(&old_token, UDP_RR, Payload::new(), DEADLINE)
            .await
            .unwrap_err()
            .code,
        ErrorCode::StaleHandle
    );
    let recovery = app
        .call(
            &restored,
            UDP_RR,
            b"after-lease-recovery".as_slice().into(),
            DEADLINE,
        )
        .await?;
    assert_eq!(recovery.return_code, ReturnCode::Ok);
    assert_eq!(recovery.payload.as_slice(), b"after-lease-recovery");
    app.stop_watch_service(&watch)?;
    Ok(
        serde_json::json!({"role":"consumer","scenario":if lifecycle_only {"lifecycle"} else {"full"},"discovery":"multicast SD, no static remote routes","responses":responses,"business_matrix_executed":!lifecycle_only,"multicast_tp_event":!lifecycle_only,"lease_expired_at_unix_ms":expired_at,"lease_expiry_and_recovery":true,"old_token_rejected":true}),
    )
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 7 && args.len() != 8 {
        return Err(
            "usage: network_acceptance provider|consumer SOCKET CONFIG RESULT STOP_FILE full|lifecycle|sustained [GENERATION]".into(),
        );
    }
    let app = Application::connect(
        &args[2],
        format!("acceptance-{}", args[1]),
        Config::from_file(&args[3])?.with_control_timeout(Duration::from_secs(30))?,
    )
    .await?;
    let result = if args[6] == "sustained" {
        let generation: u64 = args
            .get(7)
            .ok_or("sustained requires a generation")?
            .parse()?;
        lifecycle::run(
            &app,
            &args[1],
            Path::new(&args[4]),
            Path::new(&args[5]),
            generation,
        )
        .await?
    } else {
        match args[1].as_str() {
            "provider" => provider(&app, Path::new(&args[5]))?,
            "consumer" => consumer(&app, Path::new(&args[4]), args[6] == "lifecycle").await?,
            _ => return Err("unknown role".into()),
        }
    };
    app.shutdown().await?;
    std::fs::write(&args[4], serde_json::to_vec_pretty(&result)?)?;
    println!("ACCEPTANCE_PASS");
    Ok(())
}

//! Local public-SDK scaling inside the same VM; not a cross-stack wire benchmark.
use someipx_sdk::{
    Application, Config, MethodResponse, MethodResult, RequestOutcome, ReturnCode, ServiceId,
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};
const WAIT: Duration = Duration::from_secs(5);
fn id(index: usize) -> ServiceId {
    ServiceId {
        service_id: 0x6b00 + index as u16,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}
fn configuration(first: usize, count: usize) -> String {
    let mut text="schema_version=1\n[[domains]]\nname='capacity'\ninterface='enp0s1'\naddress='192.168.64.2'\n".to_string();
    for index in first..first + count {
        text.push_str(&format!("[[services]]\ndomain='capacity'\nservice_id={}\ninstance_id=1\nmajor=1\nudp_port={}\n[[services.methods]]\nid=1\ntransport='udp'\n",id(index).service_id,32000+index));
    }
    text
}
fn health(app: &Application, service: ServiceId) -> Result<f64, String> {
    let began = Instant::now();
    let token = app
        .resolve_service_blocking(service.into(), WAIT)
        .map_err(|e| format!("resolve: {e:?}"))?;
    let (tx, rx) = mpsc::channel();
    app.call_with(
        &token,
        1,
        vec![9; 64].into(),
        WAIT,
        0,
        Some(move |result: MethodResult| {
            let _ = tx.send(result);
        }),
    )
    .map_err(|e| format!("call: {e:?}"))?;
    let result = rx.recv_timeout(WAIT).map_err(|e| e.to_string())?;
    match result.outcome {
        RequestOutcome::Response(response)
            if response.return_code == ReturnCode::Ok && response.payload.as_slice() == [9; 64] => {
        }
        other => return Err(format!("response: {other:?}")),
    }
    app.release_service(&token)
        .map_err(|e| format!("release: {e:?}"))?;
    Ok(began.elapsed().as_secs_f64() * 1e6)
}
fn connect(path: &str, name: &str, first: usize, count: usize) -> Result<Application, String> {
    let config =
        Config::from_toml(configuration(first, count)).map_err(|e| format!("config: {e:?}"))?;
    let app =
        Application::connect_blocking(path, name, config).map_err(|e| format!("connect: {e:?}"))?;
    for index in first..first + count {
        app.register_request_handler(id(index), 1, |r| {
            MethodResponse::response(ReturnCode::Ok, r.payload)
        })
        .map_err(|e| format!("register: {e:?}"))?;
        app.offer_service(id(index))
            .map_err(|e| format!("offer: {e:?}"))?;
    }
    Ok(app)
}
fn report(mut value: serde_json::Value) {
    value["unix_seconds"] = serde_json::json!(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64()
    );
    println!("{value}");
}
fn snapshot(path: &str) -> serde_json::Value {
    let exe = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join("someipxctl");
    let output = std::process::Command::new(exe)
        .args(["--socket", path, "status"])
        .output()
        .unwrap();
    if !output.status.success() {
        return serde_json::json!({"unavailable":true,"stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr)});
    }
    serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["Ok"]["Snapshot"]["value"]
        .clone()
}
fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    let path = &args[1];
    let mut apps = Vec::new();
    for target in [1, 4, 16, 32] {
        let mut failure = None;
        let began = Instant::now();
        while apps.len() < target {
            let index = apps.len();
            match connect(path, &format!("capacity-{index}"), index, 1) {
                Ok(app) => apps.push(app),
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        let healthy = health(&apps[0], id(0));
        report(
            serde_json::json!({"topic":"applications","requested":target,"accepted":apps.len(),"error":failure,"healthy_call":healthy,"setup_seconds":began.elapsed().as_secs_f64(),"snapshot":snapshot(path)}),
        );
        std::thread::sleep(Duration::from_millis(200));
        if failure.is_some() {
            break;
        }
    }
    for app in apps {
        app.shutdown_blocking()
            .map_err(|e| format!("shutdown: {e:?}"))?;
    }
    // Each point starts from no application/service records, so cleanup and a
    // subsequent large allocation are exercised instead of accumulating rows.
    for count in [1, 16, 64, 128] {
        let began = Instant::now();
        match connect(path, "capacity-services", 0, count) {
            Ok(app) => {
                // Keep the provider and consumer lifecycles separate so both
                // visibility and release can be checked at each service count.
                let consumer = match Application::connect_blocking(
                    path,
                    "capacity-consumer",
                    Config::from_toml(configuration(0, count))
                        .map_err(|e| format!("consumer config: {e:?}"))?,
                ) {
                    Ok(consumer) => consumer,
                    Err(error) => {
                        report(
                            serde_json::json!({"topic":"services","requested":count,"accepted":count,"consumer_rejected":format!("{error:?}"),"snapshot":snapshot(path)}),
                        );
                        app.shutdown_blocking()
                            .map_err(|e| format!("provider shutdown: {e:?}"))?;
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                };
                let first = health(&consumer, id(0));
                let last = health(&consumer, id(count - 1));
                report(
                    serde_json::json!({"topic":"services","requested":count,"accepted":count,"first":first,"last":last,"setup_seconds":began.elapsed().as_secs_f64(),"snapshot":snapshot(path)}),
                );
                std::thread::sleep(Duration::from_millis(200));
                consumer
                    .shutdown_blocking()
                    .map_err(|e| format!("consumer shutdown: {e:?}"))?;
                app.shutdown_blocking()
                    .map_err(|e| format!("shutdown: {e:?}"))?;
            }
            Err(error) => {
                report(serde_json::json!({"topic":"services","requested":count,"error":error}));
                break;
            }
        }
    }
    let recovery = connect(path, "capacity-recovery", 0, 1)?;
    report(
        serde_json::json!({"topic":"recovery","call":health(&recovery,id(0)),"snapshot":snapshot(path)}),
    );
    std::thread::sleep(Duration::from_millis(200));
    recovery
        .shutdown_blocking()
        .map_err(|e| format!("shutdown: {e:?}"))?;
    Ok(())
}

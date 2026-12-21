use someipx_sdk::{Application, Config, FieldAccessors, MethodResponse, ServiceId, Setter};
use std::time::Duration;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let config = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "examples/sdk-example.toml".into());
    let app =
        Application::connect_blocking(socket, "business-provider", Config::from_file(config)?)?;
    let service = ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    app.set_data_loss_handler(|count| {
        eprintln!("delivery gap: {count}; application disconnected")
    })?;
    app.register_request_handler(service, 1, |request| {
        MethodResponse::response(someipx_sdk::ReturnCode::Ok, request.payload)
    })?;
    app.register_request_handler(service, 4, |request| {
        println!("FF: {} bytes", request.payload.len());
        MethodResponse::response(someipx_sdk::ReturnCode::Ok, Vec::new())
    })?;
    let field = FieldAccessors {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8002),
    };
    app.register_field(
        service,
        field,
        Some(vec![7].into()),
        Some(Setter::new(|request| {
            MethodResponse::response(someipx_sdk::ReturnCode::Ok, request.payload)
        })),
    )?;
    app.offer_service(service)?;
    println!("business provider ready");
    while app.is_connected() {
        app.publish_event(service, 0x8001, b"heartbeat".into())?
            .wait_blocking(Duration::from_secs(2))?;
        if let Err(error) = app
            .publish_field(service, field, vec![7].into())?
            .wait_blocking(Duration::from_secs(2))
            && error.code != someipx_sdk::ErrorCode::Conflict
        {
            return Err(error.into());
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    app.shutdown_blocking()?;
    Ok(())
}

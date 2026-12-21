//! TC8 application fixture: all network protocol behavior belongs to someipxd.
use someipx_sdk::{
    Application, Config, FieldAccessors, MethodResponse, ReturnCode, ServiceId, Setter,
};
use std::{
    io::{self, Write},
    path::Path,
    time::Duration,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().collect();
    let id: u16 = args[3].parse()?;
    let instances: u16 = args[4].parse()?;
    let app = Application::connect_blocking(
        &args[1],
        format!("tc8-server-{id}"),
        Config::from_file(&args[2])?,
    )?;
    let mut services = Vec::new();
    for instance_id in 1..=instances {
        let service = ServiceId {
            service_id: id,
            instance_id,
            major: 1,
            minor: 0,
        };
        let method = if id == 0x1234 { 1 } else { 2 };
        app.register_request_handler(service, method, |request| {
            MethodResponse::response(ReturnCode::Ok, request.payload)
        })?;
        let notifier = if id == 0x1234 { 0x8001 } else { 0x8003 };
        let field = FieldAccessors {
            getter: Some(3),
            setter: Some(4),
            notifier: Some(notifier),
        };
        app.register_field(
            service,
            field,
            Some(vec![0xaa, 0xbb].into()),
            Some(Setter::new(|request| {
                MethodResponse::response(ReturnCode::Ok, request.payload)
            })),
        )?;
        if id == 0x1234 {
            app.register_request_handler(service, 5, |_| {
                MethodResponse::response(ReturnCode::Ok, Vec::new())
            })?;
        }
        app.offer_service(service)?;
        services.push((service, notifier + 1));
    }
    println!("READY");
    io::stdout().flush()?;
    while !Path::new(&args[5]).exists() && app.is_connected() {
        for (service, event) in &services {
            app.publish_event(*service, *event, vec![0x01, 0x02].into())?
                .wait_blocking(Duration::from_secs(2))?;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    for (service, _) in services {
        app.stop_offer_service(service)?;
    }
    app.shutdown_blocking()?;
    Ok(())
}

use someipx_sdk::{
    Application, Config, Instance, MethodResult, MinorMatch, RequestOutcome, ServiceAvailability,
    ServiceMatch,
};
use std::time::Duration;
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let config = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "examples/sdk-example.toml".into());
    let app =
        Application::connect_blocking(socket, "business-consumer", Config::from_file(config)?)?;
    let query = ServiceMatch {
        service_id: 0x1234,
        instance: Instance::Exact(1),
        major: 1,
        minor: MinorMatch::Exact(0),
        domain: None,
    };
    let callback_app = app.clone();
    let watch = app.watch_service(query, move |availability| match availability {
        ServiceAvailability::Unavailable(service) => {
            println!("service {service:?} offline; application stays running")
        }
        ServiceAvailability::Failed(error) => eprintln!("discovery failed: {error}"),
        ServiceAvailability::Available(token) => {
            let setup = || -> Result<(), someipx_sdk::Error> {
                callback_app.subscribe(
                    &token,
                    0x8002,
                    |event| println!("field value: {:?}", event.payload),
                    |status| println!("subscription: {status:?}"),
                )?;
                // These are new application decisions for this availability callback. The SDK
                // never replays a previously submitted request after reconnection.
                for (method, payload) in [
                    (1, b"hello".to_vec()),
                    (4, b"FF".to_vec()),
                    (3, vec![42]),
                    (2, vec![]),
                ] {
                    let request = callback_app.call_with(
                        &token,
                        method,
                        payload.into(),
                        Duration::from_secs(2),
                        method as u64,
                        Some(|result: MethodResult| match result.outcome {
                            RequestOutcome::Response(response) => println!(
                                "request {} context {} response {:?}",
                                result.request_id, result.context, response.payload
                            ),
                            RequestOutcome::Sent => {
                                println!("request {} sent (FF)", result.request_id)
                            }
                            RequestOutcome::Failed(error) => eprintln!("request failed: {error}"),
                        }),
                    )?;
                    println!("submitted request {request}");
                }
                Ok(())
            };
            if let Err(error) = setup() {
                eprintln!("service setup failed: {error}");
            }
        }
    })?;
    println!("consumer started; press Enter to stop");
    // Keep this demo process alive while unrelated application work could run.
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    app.stop_watch_service(&watch)?;
    app.shutdown_blocking()?;
    Ok(())
}

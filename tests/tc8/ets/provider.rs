use someipx_sdk::{
    Application, Config, FieldAccessors, Instance, MethodResponse, MinorMatch, ReturnCode,
    ServiceAvailability, ServiceId, ServiceMatch, Setter,
};
use someipx_wire::codec::{CodecError, CodecReader, SomeipDecode};
use std::{
    io::{Read, Write},
    sync::{Arc, mpsc},
    time::{Duration, Instant},
};
#[allow(dead_code)]
mod types {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/idl/generated/ets.rs"
    ));
}
use types::*;
#[path = "client_role.rs"]
mod client_role;

const METHODS: &[u16] = &[
    1, 2, 3, 4, 5, 6, 11, 47, 48, 50, 58, 59, 60, 61, 8, 9, 10, 14, 18, 19, 20, 21, 22, 23, 25, 31,
    35, 52, 53, 54, 55, 62, 63, 65,
];

fn encode_reply(method: u16, raw: &[u8]) -> Result<Vec<u8>, CodecError> {
    match method {
        8 | 10 | 11 | 39 | 43 => ByteValue::decode(raw)?.encode(),
        // The sole echoUINT8Array argument ends at its own length prefix.
        9 => ByteArray::decode_from(&mut CodecReader::new(raw))?.encode(),
        41 => ByteArray::decode(raw)?.encode(),
        14 => SignedByte::decode(raw)?.encode(),
        18 => RealValue::decode(raw)?.encode(),
        19 => FixedEight::decode(raw)?.encode(),
        20 => FixedSixteen::decode(raw)?.encode(),
        21 => UtfEight::decode(raw)?.encode(),
        22 => UtfSixteen::decode(raw)?.encode(),
        23 => Mode::decode(raw)?.encode(),
        25 => Choice::decode(raw)?.encode(),
        52 => WideSigned::decode(raw)?.encode(),
        53 => Matrix::decode(raw)?.encode(),
        54 => StaticArray::decode(raw)?.encode(),
        55 => LimitedArray::decode(raw)?.encode(),
        62 => ShortArray::decode(raw)?.encode(),
        63 => MediumArray::decode(raw)?.encode(),
        31 => {
            let v = Summands::decode(raw)?;
            Sum {
                value: u32::from(v.first) + u32::from(v.second),
            }
            .encode()
        }
        65 => {
            let v = EtsBitfields::decode(raw)?;
            EtsBitfields {
                first: v.first.reverse_bits(),
                second: v.second.reverse_bits(),
                third: v.third.reverse_bits(),
            }
            .encode()
        }
        35 => {
            let v = CommonDatatypes::decode(raw)?;
            CommonDatatypesReply {
                boolean: v.boolean,
                u8_value: v.u8_value,
                u16_value: v.u16_value,
                u32_value: v.u32_value,
                i8_value: v.i8_value,
                i16_value: v.i16_value,
                i32_value: v.i32_value,
                f32_value: v.f32_value,
                f64_value: v.f64_value,
            }
            .encode()
        }
        _ => unreachable!(),
    }
}
fn respond(method: u16, raw: &[u8]) -> MethodResponse {
    match encode_reply(method, raw) {
        Ok(bytes) => MethodResponse::response(ReturnCode::Ok, bytes),
        Err(_) => MethodResponse::error(ReturnCode::MalformedMessage, Vec::new()),
    }
}

// Getter, optional Setter, notifier, initial serialized value.
const FIELDS: &[(u16, Option<u16>, u16, &[u8])] = &[
    (37, None, 0x8005, &[1]),
    (38, Some(39), 0x8006, &[7]),
    (40, Some(41), 0x8007, &[0, 0, 0, 2, 1, 2]),
    (42, Some(43), 0x8008, &[9]),
];

fn install_fields(app: &Application, service: ServiceId, reset: bool) {
    for &(getter, setter, notifier, initial) in FIELDS {
        let accessors = FieldAccessors {
            getter: Some(getter),
            setter,
            notifier: Some(notifier),
        };
        if reset {
            app.unregister_field(service, accessors).unwrap();
        }
        app.register_field(
            service,
            accessors,
            Some(initial.to_vec().into()),
            setter.map(|id| Setter::new(move |req| respond(id, req.payload.as_slice()))),
        )
        .unwrap();
    }
}

fn deploy(
    socket: &str,
    cfg: String,
    event: u16,
    name: String,
) -> (
    Application,
    client_role::Client,
    std::thread::JoinHandle<()>,
) {
    let app = Application::connect_blocking(socket, name, Config::from_toml(cfg).unwrap()).unwrap();
    let service = ServiceId {
        service_id: 0x101,
        instance_id: 1,
        major: 1,
        minor: 0,
    };
    let (role, worker) = client_role::Client::start(app.clone(), event);
    for &id in METHODS {
        let client = role.clone();
        let publisher = app.clone();
        app.register_request_handler(service, id, move |req| {
            if matches!(id, 47 | 48 | 50 | 59..=61) {
                return client.handle(id, req.payload.as_slice());
            }
            if matches!(id, 1 | 2) {
                let (delay, duration) = match (id, req.payload.as_slice()) {
                    (1, []) => (0, 1),
                    (2, bytes) if bytes.len() == 8 => (
                        u32::from_be_bytes(bytes[..4].try_into().unwrap()),
                        u32::from_be_bytes(bytes[4..].try_into().unwrap()),
                    ),
                    _ => {
                        return MethodResponse::error(ReturnCode::MalformedMessage, Vec::new());
                    }
                };
                if delay > 3 || duration > 5 {
                    return MethodResponse::error(ReturnCode::NotOk, Vec::new());
                }
                std::thread::sleep(Duration::from_secs(delay.into()));
                publisher.stop_offer_service(service).unwrap();
                install_fields(&publisher, service, true);
                std::thread::sleep(Duration::from_secs(duration.into()));
                publisher.offer_service(service).unwrap();
                return MethodResponse::response(ReturnCode::Ok, Vec::new());
            }
            if !matches!(id, 3..=6 | 58) {
                return respond(id, req.payload.as_slice());
            }
            let Ok(timing) = TriggerTiming::decode(req.payload.as_slice()) else {
                return MethodResponse::error(ReturnCode::MalformedMessage, Vec::new());
            };
            if timing.delay > 3 || timing.duration > 5 || timing.interval == 0 {
                return MethodResponse::error(ReturnCode::NotOk, Vec::new());
            }
            std::thread::sleep(Duration::from_secs(timing.delay.into()));
            let event = match id {
                3 => 0x8001,
                4 => 0x8002,
                5 => 0x8003,
                6 => 0x8004,
                _ => 0x800b,
            };
            for elapsed in (0..timing.duration).step_by(timing.interval as usize) {
                if elapsed != 0 {
                    std::thread::sleep(Duration::from_secs(timing.interval.into()));
                }
                let value = 42 + elapsed as u8;
                let raw = if id == 4 {
                    ByteArray {
                        value: vec![value, 255],
                    }
                    .encode()
                } else {
                    ByteValue { value }.encode()
                }
                .unwrap();
                publisher
                    .publish_event(service, event, raw.into())
                    .unwrap()
                    .wait_blocking(Duration::from_secs(3))
                    .unwrap();
            }
            MethodResponse::response(ReturnCode::Ok, Vec::new())
        })
        .unwrap();
    }
    install_fields(&app, service, false);
    app.offer_service(service).unwrap();
    (app, role, worker)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let socket = args.next().unwrap();
    let mut deployments = Vec::new();
    while let Some(cfg) = args.next() {
        let event = args.next().unwrap().parse().unwrap();
        deployments.push(deploy(&socket, cfg, event, args.next().unwrap()));
    }
    assert!(!deployments.is_empty());
    println!("READY");
    std::io::stdout().flush().unwrap();
    assert_eq!(std::io::stdin().read(&mut [0]).unwrap(), 0);
    for (app, role, worker) in deployments {
        role.close();
        worker.join().unwrap();
        app.shutdown_blocking().unwrap();
    }
}

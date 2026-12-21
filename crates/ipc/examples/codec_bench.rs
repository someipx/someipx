//! Deterministic binary codec microbenchmark; no socket or scheduler claims.
use someipx_ipc::*;
use std::{hint::black_box, time::Instant};
fn main() {
    for size in [8, 1024, 65536, 512 * 1024] {
        let iterations = if size > 65536 {
            100
        } else if size > 1024 {
            500
        } else {
            5000
        };
        let payload: Payload = (0..size)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>()
            .into();
        let request = Request {
            id: 1,
            session: Some(Session {
                boot: 1,
                id: 1,
                generation: 1,
            }),
            command: Command::Call {
                service: ServiceKey {
                    domain: "local".into(),
                    service_id: 4660,
                    instance_id: 1,
                    major: 1,
                },
                method: 1,
                payload: payload.clone(),
                timeout_ms: 1000,
                fire_and_forget: false,
                wire_prefix: None,
            },
        };
        let frame = encode_frame(&request, Lane::Data, MAX_FRAME).unwrap();
        assert_eq!(frame.payload.as_ptr(), payload.as_slice().as_ptr());
        let mut body = frame.metadata().to_vec();
        body.extend_from_slice(&frame.payload);
        let body: bytes::Bytes = body.into();
        let begin = Instant::now();
        for _ in 0..iterations {
            black_box(encode_frame(black_box(&request), Lane::Data, MAX_FRAME).unwrap());
        }
        let encode_ns = begin.elapsed().as_nanos() / iterations;
        let begin = Instant::now();
        for _ in 0..iterations {
            black_box(decode_frame::<Request>(frame.header(), body.clone(), MAX_FRAME).unwrap());
        }
        let decode_ns = begin.elapsed().as_nanos() / iterations;
        println!(
            "{}",
            serde_json::json!({"payload_bytes": size, "iterations": iterations,
            "frame_bytes": frame.wire_len(), "encode_parts_ns": encode_ns,
            "decode_owned_ns": decode_ns, "payload_copies": 0})
        );
    }
}

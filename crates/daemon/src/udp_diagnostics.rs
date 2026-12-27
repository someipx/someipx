use someipx_config::SocketBuffers;
use someipx_platform::udp_diagnostics::{udp_buffer_limited, udp_buffer_sizes, udp_drop_counter};
use someipx_runtime::connections::{Connection, UdpBuffers};
use std::net::UdpSocket;

pub(crate) fn observe(connection: &Connection, socket: &UdpSocket, buffers: SocketBuffers) {
    static RATE: someipx_observability::KeyedRateLimiter<2> =
        someipx_observability::KeyedRateLimiter::data_path();
    let local = || {
        socket.local_addr().map_or_else(
            |e| format!("unavailable({})", e.kind()),
            |addr| addr.to_string(),
        )
    };
    let receive = buffers.udp_receive_bytes;
    let send = buffers.udp_send_bytes;
    let sizes = match udp_buffer_sizes(socket) {
        Ok((rx, tx)) => {
            let receive_limited = udp_buffer_limited(receive, rx);
            let send_limited = udp_buffer_limited(send, tx);
            if (receive_limited || send_limited)
                && let Some(suppressed) = RATE.check(0)
            {
                log::warn!(target: "network.udp",
                    "event=buffer_limited local={} receive_requested={receive} receive_actual={rx} send_requested={send} send_actual={tx} receive_limited={receive_limited} send_limited={send_limited}{}",
                    local(), someipx_observability::Suppressed(suppressed));
            }
            Some(UdpBuffers {
                receive_requested_bytes: receive,
                send_requested_bytes: send,
                receive_actual_bytes: rx,
                send_actual_bytes: tx,
                receive_limited,
                send_limited,
            })
        }
        Err(error) => {
            if let Some(suppressed) = RATE.check(1) {
                log::warn!(target: "network.udp", "event=buffer_read_failed local={} error={error}{}",
                    local(), someipx_observability::Suppressed(suppressed));
            }
            None
        }
    };
    connection.observe_udp(sizes, udp_drop_counter(socket));
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use someipx_config::{SocketQos, SocketTuning};
    use someipx_runtime::connections::{Identity, Monitor};

    #[test]
    fn udp_snapshot_tracks_clamping_overflow_and_socket_replacement() {
        let buffers = SocketBuffers {
            udp_receive_bytes: 4096,
            // Linux limits the doubled value to a signed int even with large wmem_max.
            udp_send_bytes: i32::MAX as u32,
            ..SocketBuffers::default()
        };
        let receiver = someipx_platform::bind_domain_udp(
            "127.0.0.1:0".parse().unwrap(),
            "lo",
            SocketTuning::new(buffers.udp(), SocketQos::default()),
        )
        .unwrap();
        let addr = receiver.local_addr().unwrap();
        let monitor = Monitor::default();
        let connection = monitor.register(Identity {
            domain: "loopback".into(),
            services: vec![],
            role: "listener",
            transport: "udp",
            local: Some(addr),
            peer: None,
            recoverable: true,
        });
        observe(&connection, &receiver, buffers);
        connection.ready(Some(addr), None);
        let snapshot = || monitor.snapshot()["active"][0].clone();
        let before = snapshot();
        assert_eq!(before["udp_buffers"]["send_limited"], true);
        assert_eq!(before["udp_buffers"]["receive_requested_bytes"], 4096);
        assert_eq!(before["udp_socket_drops"], 0);

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for _ in 0..128 {
            sender.send_to(&[0; 1024], addr).unwrap();
        }
        // No receive or follow-up packet should be needed to see drops.
        assert!(snapshot()["udp_socket_drops"].as_u64().unwrap() > 0);
        drop(receiver);
        let replacement = UdpSocket::bind(addr).unwrap();
        assert_eq!(snapshot()["udp_socket_drops"], serde_json::Value::Null);
        assert_eq!(udp_drop_counter(&replacement)(), Some(0));
    }
}

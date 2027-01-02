use super::*;
use someipx_config::SocketBuffers;
use someipx_config::{SocketBufferSizes, SocketQos, SocketTuning, TcpKeepalive};
use std::time::Duration;
use std::{
    io,
    net::{SocketAddr, UdpSocket},
};

pub(super) fn buffer_sizes(socket: &socket2::Socket) -> (usize, usize) {
    (
        socket.recv_buffer_size().unwrap(),
        socket.send_buffer_size().unwrap(),
    )
}

#[test]
fn configured_udp_buffers_apply_to_unicast_and_multicast_sockets() {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let buffers = SocketBuffers {
        udp_receive_bytes: 48 * 1024,
        udp_send_bytes: 80 * 1024,
        ..Default::default()
    };
    let reference = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    reference
        .set_recv_buffer_size(buffers.udp_receive_bytes as usize)
        .unwrap();
    reference
        .set_send_buffer_size(buffers.udp_send_bytes as usize)
        .unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    for socket in [
        bind_domain_udp(
            local,
            interface,
            SocketTuning::new(buffers.udp(), SocketQos::default()),
        )
        .unwrap(),
        bind_reusable_udp(
            local,
            interface,
            SocketTuning::new(buffers.udp(), SocketQos::default()),
        )
        .unwrap(),
        bind_multicast_udp(
            "239.254.114.1:0".parse().unwrap(),
            interface,
            SocketTuning::new(buffers.udp(), SocketQos::default()),
        )
        .unwrap(),
    ] {
        assert_eq!(
            buffer_sizes(&socket2::SockRef::from(&socket)),
            buffer_sizes(&reference)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_clients_and_accepted_streams_use_configured_buffers() {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let local = "127.0.0.1:0".parse().unwrap();
    for buffers in [
        SocketBufferSizes {
            receive: Some(48 * 1024),
            send: None,
        },
        SocketBufferSizes {
            receive: Some(48 * 1024),
            send: Some(80 * 1024),
        },
    ] {
        let reference = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        reference.set_recv_buffer_size(48 * 1024).unwrap();
        if let Some(bytes) = buffers.send {
            reference.set_send_buffer_size(bytes as usize).unwrap();
        }
        let tuning = SocketTuning::new(buffers, SocketQos::default());
        let listener = bind_domain_tcp(local, interface, tuning).unwrap();
        let client = bind_async_tcp_client(local, interface, tuning).unwrap();
        for socket in [
            socket2::SockRef::from(&listener),
            socket2::SockRef::from(&client),
        ] {
            assert_eq!(buffer_sizes(&socket), buffer_sizes(&reference));
        }
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let client = client
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        configure_async_tcp_stream(&client, tuning).unwrap();
        configure_async_tcp_stream(&accepted, tuning).unwrap();
        for socket in [
            socket2::SockRef::from(&client),
            socket2::SockRef::from(&accepted),
        ] {
            assert_eq!(
                socket.recv_buffer_size().unwrap(),
                reference.recv_buffer_size().unwrap()
            );
            if buffers.send.is_some() {
                assert_eq!(
                    socket.send_buffer_size().unwrap(),
                    reference.send_buffer_size().unwrap()
                );
            }
        }
    }
}

#[test]
fn domain_udp_queues_retain_a_bounded_tp_burst_before_the_reader_runs() {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let buffers = SocketBuffers::default();
    for reusable in [false, true] {
        let address = "127.0.0.1:0".parse().unwrap();
        let receiver = if reusable {
            bind_reusable_udp(
                address,
                interface,
                SocketTuning::new(buffers.udp(), SocketQos::default()),
            )
        } else {
            bind_domain_udp(
                address,
                interface,
                SocketTuning::new(buffers.udp(), SocketQos::default()),
            )
        }
        .unwrap();
        let reference = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        reference
            .set_recv_buffer_size(buffers.udp_receive_bytes as usize)
            .unwrap();
        reference
            .set_send_buffer_size(buffers.udp_send_bytes as usize)
            .unwrap();
        let actual = socket2::SockRef::from(&receiver);
        assert_eq!(
            actual.recv_buffer_size().unwrap(),
            reference.recv_buffer_size().unwrap()
        );
        assert_eq!(
            actual.send_buffer_size().unwrap(),
            reference.send_buffer_size().unwrap()
        );
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = receiver.local_addr().unwrap();
        let mut payload = [0u8; 1392];
        for sequence in 0u32..160 {
            payload[..4].copy_from_slice(&sequence.to_be_bytes());
            sender.send_to(&payload, target).unwrap();
        }
        for sequence in 0u32..160 {
            assert_eq!(receiver.recv(&mut payload).unwrap(), payload.len());
            assert_eq!(&payload[..4], &sequence.to_be_bytes());
        }
    }
}
#[cfg(target_os = "macos")]
pub(super) fn assert_bound(socket: &impl std::os::fd::AsFd, local: SocketAddr) {
    let socket = socket2::SockRef::from(socket);
    let actual = if local.is_ipv4() {
        socket.device_index_v4()
    } else {
        socket.device_index_v6()
    }
    .unwrap();
    assert_eq!(
        actual.map(std::num::NonZeroU32::get),
        Some(interface_index("lo0").unwrap())
    );
}
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "current_thread")]
async fn macos_domain_sockets_bind_before_connect_and_accepted_sockets_inherit() {
    for local in ["127.0.0.1:0", "[::1]:0"] {
        let local: SocketAddr = local.parse().unwrap();
        let udp = bind_domain_udp(
            local,
            "lo0",
            SocketTuning::new(
                someipx_config::SocketBuffers::default().udp(),
                SocketQos::default(),
            ),
        )
        .unwrap();
        assert_bound(&udp, local);
        udp.connect(udp.local_addr().unwrap()).unwrap();
        assert_bound(&udp, local);
        let listener = bind_domain_tcp(
            local,
            "lo0",
            SocketTuning::new(
                someipx_config::SocketBuffers::default().tcp(),
                SocketQos::default(),
            ),
        )
        .unwrap();
        assert_bound(&listener, local);
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let socket = if local.is_ipv4() {
            tokio::net::TcpSocket::new_v4()
        } else {
            tokio::net::TcpSocket::new_v6()
        }
        .unwrap();
        bind_macos_interface(&socket, local, "lo0").unwrap();
        assert_bound(&socket, local);
        socket.bind(local).unwrap();
        let client = socket
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert_bound(&client, local);
        let (accepted, _) = listener.accept().await.unwrap();
        assert_bound(&accepted, local);
        let reusable = bind_reusable_udp(
            local,
            "lo0",
            SocketTuning::new(
                someipx_config::SocketBuffers::default().udp(),
                SocketQos::default(),
            ),
        )
        .unwrap();
        assert_bound(&reusable, local);
        let group = SocketAddr::new(
            if local.is_ipv4() {
                "239.254.114.1".parse().unwrap()
            } else {
                "ff01::114".parse().unwrap()
            },
            0,
        );
        let multicast = bind_multicast_udp(
            group,
            "lo0",
            SocketTuning::new(
                someipx_config::SocketBuffers::default().udp(),
                SocketQos::default(),
            ),
        )
        .unwrap();
        join_multicast_group(
            &multicast,
            group.ip(),
            scope_socket_addr(local, "lo0").unwrap(),
        )
        .unwrap();
        assert_bound(&multicast, local);
        set_multicast_interface(&multicast, local).unwrap();
        use std::os::fd::AsRawFd;
        let mut selected = 0u32;
        let mut length = std::mem::size_of_val(&selected) as libc::socklen_t;
        let (level, option) = if local.is_ipv4() {
            (libc::IPPROTO_IP, 66 /* IP_MULTICAST_IFINDEX */)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF)
        };
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    multicast.as_raw_fd(),
                    level,
                    option,
                    std::ptr::addr_of_mut!(selected).cast(),
                    &mut length,
                )
            },
            0
        );
        assert_eq!(
            selected,
            interface_index("lo0").unwrap(),
            "multicast routing cannot override the domain binding"
        );
    }
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    assert!(
        bind_macos_interface(
            &socket,
            "127.0.0.1:0".parse().unwrap(),
            "someipx-invalid-interface"
        )
        .is_err()
    );
}
#[cfg(unix)]
#[test]
fn scoped_endpoints_use_the_named_interface_and_reject_conflicting_zones() {
    let name = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let index = interface_index(name).unwrap();
    let address = scope_socket_addr("[fe80::1]:30500".parse().unwrap(), name).unwrap();
    assert!(matches!(address, SocketAddr::V6(v) if v.scope_id() == index));
    let explicit = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        30500,
        0,
        index,
    ));
    assert_eq!(scope_socket_addr(explicit, name).unwrap(), address);
    let conflict = SocketAddr::V6(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        30500,
        0,
        index + 1,
    ));
    assert_eq!(
        scope_socket_addr(conflict, name).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert!(scope_socket_addr(address, "someipx-no-such-interface").is_err());
    let global = "[2001:db8::1]:30500".parse().unwrap();
    assert_eq!(scope_socket_addr(global, name).unwrap(), global);
}
#[cfg(target_os = "macos")]
#[test]
fn macos_link_local_enumeration_and_scoped_udp_roundtrip() {
    let local = scope_socket_addr("[fe80::1]:0".parse().unwrap(), "lo0").unwrap();
    assert!(interfaces().unwrap().iter().any(|i| i.interface == "lo0"
        && i.address == local.ip()
        && i.index == interface_index("lo0").unwrap()));
    let buffers = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default());
    let receiver = bind_domain_udp(local, "lo0", buffers).unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let sender = bind_domain_udp(local, "lo0", buffers).unwrap();
    sender
        .send_to(b"scoped", receiver.local_addr().unwrap())
        .unwrap();
    let mut bytes = [0u8; 32];
    let (n, peer) = receiver.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"scoped");
    assert_eq!(peer, sender.local_addr().unwrap());
}
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn linux_multicast_receive_socket_disables_multicast_all() {
    let buffers = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default());
    let v4 = bind_multicast_udp("239.254.114.1:0".parse().unwrap(), "lo", buffers).unwrap();
    assert!(
        !socket2::SockRef::from(&v4).multicast_all_v4().unwrap(),
        "Linux IPv4 multicast receiver must disable IP_MULTICAST_ALL"
    );
    // Loopback skips SO_BINDTODEVICE (some virtualized stacks route loopback
    // via an OS alias device); non-loopback interfaces bind via SO_BINDTODEVICE.
    assert_eq!(socket2::SockRef::from(&v4).device().unwrap(), None);
    if let Some(non_lo) = interfaces()
        .unwrap()
        .into_iter()
        .find(|entry| entry.interface != "lo" && entry.address.is_ipv4())
    {
        let bound = bind_domain_udp(
            SocketAddr::new(non_lo.address, 0),
            &non_lo.interface,
            buffers,
        )
        .unwrap();
        if let Ok(Some(dev)) = socket2::SockRef::from(&bound).device() {
            assert_eq!(dev, non_lo.interface.as_bytes());
        }
    }
    if let Ok(group_v6) = scope_socket_addr("[ff02::114]:0".parse().unwrap(), "lo")
        && let Ok(v6) = bind_multicast_udp(group_v6, "lo", buffers)
    {
        match socket2::SockRef::from(&v6).multicast_all_v6() {
            Ok(all) => assert!(
                !all,
                "Linux IPv6 multicast receiver must disable IPV6_MULTICAST_ALL"
            ),
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {}
            Err(error) => panic!("unexpected IPV6_MULTICAST_ALL getsockopt error: {error}"),
        }
    }
}
#[test]
#[cfg(unix)]
fn interface_snapshot_contains_loopback() {
    assert!(
        interfaces()
            .unwrap()
            .iter()
            .any(|i| i.address.is_loopback())
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn qos_dscp_applies_to_ipv4_ipv6_udp_tcp_and_reports_so_priority_support() {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let dscp = 46u8; // EF
    let qos = SocketQos {
        dscp: Some(dscp),
        so_priority: None,
    };
    let udp_tuning = SocketTuning::new(SocketBuffers::default().udp(), qos);
    let tcp_tuning = SocketTuning::new(SocketBuffers::default().tcp(), qos);
    for local_str in ["127.0.0.1:0", "[::1]:0"] {
        let local: SocketAddr = local_str.parse().unwrap();
        let udp = bind_domain_udp(local, interface, udp_tuning).unwrap();
        assert_eq!(socket_dscp(&udp, local).unwrap(), dscp, "{local}");
        let group: SocketAddr = if local.is_ipv4() {
            "239.254.114.2:0"
        } else {
            "[ff02::114]:0"
        }
        .parse()
        .unwrap();
        if let Ok(mcast) = bind_multicast_udp(group, interface, udp_tuning) {
            assert_eq!(socket_dscp(&mcast, group).unwrap(), dscp, "{group}");
        }
        let listener = bind_domain_tcp(local, interface, tcp_tuning).unwrap();
        assert_eq!(socket_dscp(&listener, local).unwrap(), dscp, "{local}");
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let client_sock = bind_async_tcp_client(local, interface, tcp_tuning).unwrap();
        assert_eq!(socket_dscp(&client_sock, local).unwrap(), dscp, "{local}");
        let client = client_sock
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        configure_async_tcp_stream(&client, tcp_tuning).unwrap();
        configure_async_tcp_stream(&accepted, tcp_tuning).unwrap();
        assert_eq!(socket_dscp(&client, local).unwrap(), dscp, "{local}");
        assert_eq!(socket_dscp(&accepted, local).unwrap(), dscp, "{local}");
    }
    let bad_qos = SocketQos {
        dscp: Some(64),
        so_priority: None,
    };
    let sock = bind_domain_udp(
        "127.0.0.1:0".parse().unwrap(),
        interface,
        SocketTuning::default(),
    )
    .unwrap();
    assert_eq!(
        configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), bad_qos)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let prio_qos = SocketQos {
        dscp: None,
        so_priority: Some(5),
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), prio_qos).unwrap();
        assert_eq!(socket_priority(&sock).unwrap(), 5);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        assert_eq!(
            configure_socket_qos(&sock, "127.0.0.1:0".parse().unwrap(), prio_qos)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn tcp_keepalive_and_multicast_ttl_apply_and_report_user_timeout_support() {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let keepalive = TcpKeepalive {
        enabled: true,
        idle_secs: Some(15),
        interval_secs: Some(5),
        probes: Some(3),
        user_timeout_ms: None,
    };
    let udp_tuning = SocketTuning::new(SocketBuffers::default().udp(), SocketQos::default())
        .with_multicast_ttl(Some(12));
    let tcp_tuning = SocketTuning::new(SocketBuffers::default().tcp(), SocketQos::default())
        .with_tcp_keepalive(keepalive);
    for local_str in ["127.0.0.1:0", "[::1]:0"] {
        let local: SocketAddr = local_str.parse().unwrap();
        let udp = bind_domain_udp(local, interface, udp_tuning).unwrap();
        assert_eq!(socket_multicast_ttl(&udp, local).unwrap(), 12, "{local}");
        let listener = bind_domain_tcp(local, interface, tcp_tuning).unwrap();
        assert!(socket_tcp_keepalive_enabled(&listener).unwrap(), "{local}");
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let client_sock = bind_async_tcp_client(local, interface, tcp_tuning).unwrap();
        let client = client_sock
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        configure_async_tcp_stream(&client, tcp_tuning).unwrap();
        configure_async_tcp_stream(&accepted, tcp_tuning).unwrap();
        assert!(socket_tcp_keepalive_enabled(&client).unwrap(), "{local}");
        assert!(socket_tcp_keepalive_enabled(&accepted).unwrap(), "{local}");
    }
    let with_timeout = TcpKeepalive {
        user_timeout_ms: Some(5_000),
        ..Default::default()
    };
    let res = bind_domain_tcp(
        "127.0.0.1:0".parse().unwrap(),
        interface,
        SocketTuning::default().with_tcp_keepalive(with_timeout),
    );
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let listener = res.expect("Linux TCP_USER_TIMEOUT bind must succeed");
        let mut value: libc::c_uint = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                std::ptr::addr_of_mut!(value).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) failed");
        assert_eq!(value, 5_000, "kernel TCP_USER_TIMEOUT mismatch");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    assert_eq!(res.unwrap_err().kind(), io::ErrorKind::Unsupported);
}

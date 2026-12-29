use super::*;
#[tokio::test(flavor = "current_thread")]
async fn asynchronous_readiness_observes_both_prepared_receive_descriptors() {
    if !crate::test_network::enter() {
        return;
    }
    let bind_address = crate::test_network::ipv6_address();
    let group = "ff02::118".parse().unwrap();
    let receiver = crate::datagram::DatagramSocket::bind(bind_address, Some(group)).unwrap();
    let local = receiver.local_addr();
    let mut driver =
        DiscoveryDriver::with_datagram(receiver, SocketAddr::new(group, local.port()), 16).unwrap();
    driver.enable_async().unwrap();
    let sender = crate::datagram::DatagramSocket::bind(bind_address, None).unwrap();
    for destination in [SocketAddr::new(group, local.port()), local] {
        sender.send_to(b"readiness", destination).unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            driver.wait_ready(Duration::from_secs(10)),
        )
        .await
        .unwrap()
        .unwrap();
        let packet = driver.socket.try_recv().unwrap();
        assert_eq!(packet.bytes, b"readiness");
        assert_eq!(packet.destination, destination.ip());
        // Clearing readiness after draining one descriptor must not prevent
        // the other descriptor from waking the next wait.
    }
}

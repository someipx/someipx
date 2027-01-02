use super::*;
use std::io::{Read, Write};
fn new_pool() -> (Arc<HostMonitor>, EndpointPool) {
    let host = Arc::new(HostMonitor::new());
    let endpoints = EndpointPool::new(Arc::clone(&host));
    (host, endpoints)
}
#[test]
fn security_context_identity_tracks_real_reload_and_preserves_unrelated_cached_context() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::SslContextRef,
        stack::Stack,
        x509::{X509, X509NameBuilder, X509StoreContext, extension::BasicConstraints},
    };
    fn certificate(name: &str) -> X509 {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        cert.build()
    }
    fn trusts(context: &SslContextRef, certificate: &X509) -> bool {
        X509StoreContext::new()
            .unwrap()
            .init(
                context.cert_store(),
                certificate,
                &Stack::new().unwrap(),
                |context| context.verify_cert(),
            )
            .unwrap()
    }
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let (_host, endpoints) = new_pool();
    let directory = Directory(std::env::temp_dir().join(format!(
            "someipx-context-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    std::fs::create_dir(&directory.0).unwrap();
    let a = certificate("context-a");
    let b = certificate("context-b");
    let a_bytes = a.to_pem().unwrap();
    let b_bytes = b.to_pem().unwrap();
    let a_path = directory.0.join("a.pem");
    let b_path = directory.0.join("b.pem");
    std::fs::write(&a_path, &a_bytes).unwrap();
    std::fs::write(&b_path, &b_bytes).unwrap();
    let profile = |name: &str, path: &std::path::Path| {
        serde_json::from_value::<someipx_config::SecurityProfile>(
            serde_json::json!({"name":name,"trust_file":path}),
        )
        .unwrap()
    };
    let pa = profile("a", &a_path);
    let pb = profile("b", &b_path);
    let mut config = EffectiveConfig::default();
    config.security_profiles.insert(pa.name.clone(), pa.clone());
    config.security_profiles.insert(pb.name.clone(), pb.clone());
    endpoints.prepare(&config).unwrap();
    let first = endpoints.security_profile(&pa).unwrap();
    let sibling = endpoints.security_profile(&pb).unwrap();
    assert!(trusts(&first.tls_client, &a));
    assert!(!trusts(&first.tls_client, &b));
    std::fs::write(&a_path, b"not a certificate").unwrap();
    endpoints.prepare(&config).unwrap();
    let cached = endpoints.security_profile(&pa).unwrap();
    assert_eq!(cached.context_generation, first.context_generation);
    assert_eq!(cached.input_bytes, a_bytes.len());
    assert_eq!(cached.certificate_count, 1);
    struct Woken(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        fn wake_by_ref(self: &std::sync::Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
    use std::future::Future;
    let woken = std::sync::Arc::new(Woken(std::sync::atomic::AtomicBool::new(false)));
    let waker = std::task::Waker::from(woken.clone());
    let mut cx = std::task::Context::from_waker(&waker);
    let interrupted = endpoints.wait_invalidated(|| first.current());
    let unaffected = endpoints.wait_invalidated(|| sibling.current());
    let mut interrupted = std::pin::pin!(interrupted);
    let mut unaffected = std::pin::pin!(unaffected);
    assert!(interrupted.as_mut().poll(&mut cx).is_pending());
    assert!(unaffected.as_mut().poll(&mut cx).is_pending());
    endpoints.prepare(&config).unwrap();
    assert!(
        !woken.0.load(std::sync::atomic::Ordering::SeqCst),
        "unchanged material must not wake associations"
    );
    config.security_profiles.remove("a");
    endpoints.prepare(&config).unwrap();
    assert!(woken.0.load(std::sync::atomic::Ordering::SeqCst));
    assert!(interrupted.as_mut().poll(&mut cx).is_ready());
    assert!(unaffected.as_mut().poll(&mut cx).is_pending());
    assert!(!first.current());
    assert!(sibling.current());
    std::fs::write(&a_path, &b_bytes).unwrap();
    config.security_profiles.insert(pa.name.clone(), pa.clone());
    endpoints.prepare(&config).unwrap();
    let fresh = endpoints.security_profile(&pa).unwrap();
    assert_eq!(fresh.definition, first.definition);
    assert_ne!(fresh.context_generation, first.context_generation);
    assert!(fresh.current());
    assert!(!first.current());
    assert!(trusts(&fresh.tls_client, &b));
    assert!(!trusts(&fresh.tls_client, &a));
    #[cfg(unix)]
    assert!(trusts(&fresh.dtls_client, &b));
    let preserved = endpoints.security_profile(&pb).unwrap();
    assert_eq!(preserved.context_generation, sibling.context_generation);
    assert_eq!(preserved.input_bytes, sibling.input_bytes);
    assert_eq!(preserved.certificate_count, sibling.certificate_count);
    assert!(sibling.current());
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
fn configured_tcp(address: SocketAddr) -> someipx_config::ConfigStore {
    let interface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let text = format!(
        "schema_version=1\n[[domains]]\nname='d'\ninterface='{interface}'\naddress='{}'\n[[services]]\ntcp_port={}\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='tcp'\n",
        address.ip(),
        address.port()
    );
    let mut store = someipx_config::ConfigStore::new();
    store
        .attach(
            "offline",
            vec![someipx_config::ConfigDocument::parse("offline", &text).unwrap()],
        )
        .unwrap();
    store
}
#[test]
fn changed_buffer_settings_do_not_mutate_a_prepared_listener() {
    let (_host, endpoints) = new_pool();
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let store = configured_tcp(address);
    let mut config = (**store.effective()).clone();
    config
        .domains
        .get_mut("d")
        .unwrap()
        .socket_buffers
        .tcp_receive_bytes = Some(48 * 1024);
    endpoints.prepare(&config).unwrap();
    let epoch = endpoints.generation(address, false, false).unwrap();
    endpoints.prepare(&config).unwrap();
    assert_eq!(endpoints.generation(address, false, false), Some(epoch));

    config
        .domains
        .get_mut("d")
        .unwrap()
        .socket_buffers
        .tcp_receive_bytes = Some(80 * 1024);
    let error = endpoints.prepare(&config).unwrap_err();
    assert!(error.to_string().contains("active endpoint socket buffers"));
    assert_eq!(endpoints.generation(address, false, false), Some(epoch));
    let _peer = std::net::TcpStream::connect(address).unwrap();
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[test]
fn a_missed_down_up_snapshot_retires_old_fds_without_restarting_another_network() {
    let (host, endpoints) = new_pool();
    let addresses = [
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap(),
        TcpListener::bind("[::1]:0").unwrap().local_addr().unwrap(),
    ];
    let mut store = configured_tcp(addresses[0]);
    let sibling = configured_tcp(addresses[1]);
    let mut domain = sibling.effective().domains["d"].clone();
    domain.name = "other".into();
    let mut service = sibling
        .effective()
        .services
        .values()
        .next()
        .unwrap()
        .clone();
    service.domain = domain.name.clone();
    store
        .attach(
            "sibling",
            vec![someipx_config::ConfigDocument {
                schema_version: 1,
                logging: None,
                runtime: None,
                domains: vec![domain],
                services: vec![service.contract.into()],
                remote_services: Vec::new(),
                security_profiles: Vec::new(),
                source: "sibling".into(),
            }],
        )
        .unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let first = host.interface_snapshot();
    let previous = endpoints.generation(addresses[0], false, false).unwrap();
    let sibling_epoch = endpoints.generation(addresses[1], false, false).unwrap();
    let held = endpoints.tcp(addresses[0], false).unwrap();
    let sibling = endpoints.tcp(addresses[1], false).unwrap();
    let mut down = first.interfaces.clone();
    for address in &mut down {
        if address.address == addresses[0].ip() {
            address.up = false;
        }
    }
    host.observe_for_test(down);
    // The configuration thread sees neither intermediate snapshot. Its
    // revision, and each descriptor's generation, still expose the change.
    let final_snapshot = host.observe_for_test(first.interfaces.clone());
    assert_eq!(final_snapshot.interfaces, first.interfaces);
    assert_ne!(final_snapshot.revision, first.revision);
    assert_eq!(endpoints.generation(addresses[0], false, false), None);
    assert_eq!(
        endpoints.tcp(addresses[0], false).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        endpoints.generation(addresses[1], false, false),
        Some(sibling_epoch)
    );
    assert_eq!(
        endpoints
            .refresh(store.effective(), &final_snapshot)
            .unwrap(),
        vec![(addresses[0], io::ErrorKind::AddrInUse)]
    );
    let client = std::net::TcpStream::connect(addresses[1]).unwrap();
    let (accepted, _) = sibling.accept().unwrap();
    drop(accepted);
    drop(client);
    drop(held);
    assert!(
        endpoints
            .refresh(store.effective(), &final_snapshot)
            .unwrap()
            .is_empty()
    );
    assert_ne!(
        endpoints.generation(addresses[0], false, false),
        Some(previous)
    );
    assert_eq!(
        endpoints.generation(addresses[1], false, false),
        Some(sibling_epoch)
    );
    let fresh = endpoints.tcp(addresses[0], false).unwrap();
    #[cfg(target_os = "macos")]
    assert_eq!(
        someipx_platform::macos_bound_interface(&fresh, addresses[0])
            .unwrap()
            .unwrap()
            .get(),
        someipx_platform::interface_index("lo0").unwrap()
    );
    drop(fresh);
    drop(sibling);
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[test]
fn recovering_domain_failure_does_not_block_other_domains_withdrawal_or_rebind() {
    let (host, endpoints) = new_pool();
    let leases = [
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("[::1]:0").unwrap(),
        TcpListener::bind("[::1]:0").unwrap(),
    ];
    let addresses: Vec<_> = leases
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    drop(leases);
    let mut documents = Vec::new();
    for (name, address) in ["a", "b", "c"].into_iter().zip(&addresses) {
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        documents.push(someipx_config::ConfigDocument::parse(name, &format!(
            "schema_version=1\n[[domains]]\nname='{name}'\ninterface='{interface}'\naddress='{}'\n[[services]]\ntcp_port={}\ndomain='{name}'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='tcp'\n", address.ip(), address.port()
        )).unwrap());
    }
    let mut store = someipx_config::ConfigStore::new();
    store.attach("domains", documents).unwrap();
    let interfaces = someipx_platform::interfaces().unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let old_c = endpoints.generation(addresses[2], false, false);
    let held_b = endpoints.tcp(addresses[1], false).unwrap();
    let v4: Vec<_> = interfaces
        .iter()
        .filter(|i| i.address.is_ipv4())
        .cloned()
        .collect();
    assert!(
        endpoints
            .refresh(store.effective(), &host.observe_for_test(v4.clone()))
            .unwrap()
            .is_empty()
    );
    let v6: Vec<_> = interfaces
        .iter()
        .filter(|i| i.address.is_ipv6())
        .cloned()
        .collect();
    assert_eq!(
        endpoints
            .refresh(store.effective(), &host.observe_for_test(v6.clone()))
            .unwrap(),
        vec![(addresses[1], io::ErrorKind::AddrInUse)]
    );
    assert_eq!(endpoints.generation(addresses[0], false, false), None);
    assert_eq!(endpoints.generation(addresses[1], false, false), None);
    let recovered_c = endpoints.generation(addresses[2], false, false);
    assert!(recovered_c.is_some() && recovered_c != old_c);
    let client = std::net::TcpStream::connect(addresses[2]).unwrap();
    let listener = endpoints.tcp(addresses[2], false).unwrap();
    let (server, _) = listener.accept().unwrap();
    drop(server);
    drop(client);
    drop(listener);
    drop(held_b);
    assert!(
        endpoints
            .refresh(store.effective(), &host.observe_for_test(v6.clone()))
            .unwrap()
            .is_empty()
    );
    assert!(endpoints.generation(addresses[1], false, false).is_some());
    assert_eq!(
        endpoints.generation(addresses[2], false, false),
        recovered_c
    );
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[cfg(target_os = "macos")]
#[test]
fn refresh_retires_a_socket_with_the_wrong_kernel_interface_before_rebinding() {
    let (host, endpoints) = new_pool();
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
    let old = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = old.local_addr().unwrap();
    assert_eq!(
        someipx_platform::macos_bound_interface(&old, address).unwrap(),
        None
    );
    let store = configured_tcp(address);
    endpoints.sockets.lock().insert(
        (address, Kind::Tcp),
        Prepared {
            endpoint: Endpoint::Tcp(old.try_clone().unwrap()),
            tuning: SocketTuning::new(SocketBuffers::default().tcp(), SocketQos::default()),
            interface: "lo0".into(),
            address: address.ip(),
            network: host.network_handle("lo0", address.ip()).unwrap(),
            epoch: u64::MAX,
            live: Arc::new(AtomicBool::new(true)),
        },
    );
    assert_eq!(
        endpoints
            .refresh(
                store.effective(),
                &host.observe_for_test(someipx_platform::interfaces().unwrap())
            )
            .unwrap(),
        vec![(address, io::ErrorKind::AddrInUse)]
    );
    assert_eq!(endpoints.generation(address, false, false), None);
    drop(old);
    assert!(
        endpoints
            .refresh(
                store.effective(),
                &host.observe_for_test(someipx_platform::interfaces().unwrap())
            )
            .unwrap()
            .is_empty()
    );
    let listener = endpoints.tcp(address, false).unwrap();
    assert_eq!(
        someipx_platform::macos_bound_interface(&listener, address)
            .unwrap()
            .unwrap()
            .get(),
        someipx_platform::interface_index("lo0").unwrap()
    );
    assert_ne!(endpoints.generation(address, false, false), Some(u64::MAX));
    drop(listener);
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[cfg(target_os = "macos")]
#[test]
fn prepared_business_discovery_and_static_multicast_sockets_have_real_interface_binding() {
    let (_host, endpoints) = new_pool();
    let port = || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };
    let udp = port();
    let sd = port();
    let static_port = port();
    let tcp = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let text = format!(
        "schema_version=1\n[[domains]]\nname='bound'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.discovery]\nlocal_port={sd}\ntarget='239.255.114.1:{sd}'\n[[services]]\ndomain='bound'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port={udp}\ntcp_port={tcp}\n[[services.methods]]\nid=1\ntransport='udp'\n[[services.methods]]\nid=2\ntransport='tcp'\n[[remote_services]]\naddress='127.0.0.1'\ndomain='bound'\nservice_id=2\ninstance_id=1\nmajor=1\nudp_port=30491\ngroups=[1]\nstatic_subscription={{groups=[1],local_endpoint='239.254.114.1:{static_port}'}}\n[[remote_services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n"
    );
    let mut store = someipx_config::ConfigStore::new();
    store
        .attach(
            "bound",
            vec![someipx_config::ConfigDocument::parse("bound", &text).unwrap()],
        )
        .unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let current = endpoints.sockets.lock();
    assert_eq!(current.len(), 4);
    for ((address, _), endpoint) in current.iter() {
        assert!(endpoint.matches_interface(*address, "lo0"));
    }
    drop(current);
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[cfg(target_os = "macos")]
#[test]
fn discovery_group_replacement_is_transactional_and_retires_only_old_membership() {
    let (_host, endpoints) = new_pool();
    let address = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let config = |group: &str| {
        let text = format!(
            "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.discovery]\nlocal_port={}\ntarget='{}:{}'\n",
            address.port(),
            group,
            address.port()
        );
        let mut store = someipx_config::ConfigStore::new();
        store
            .attach(
                "d",
                vec![someipx_config::ConfigDocument::parse("d", &text).unwrap()],
            )
            .unwrap();
        store
    };
    let a = config("239.255.114.2");
    endpoints.prepare(a.effective()).unwrap();
    let old = endpoints.discovery(address).unwrap();
    let epoch = endpoints.sockets.lock()[&(address, Kind::Discovery)].epoch;
    let blocker = UdpSocket::bind(SocketAddr::new(
        "239.255.114.3".parse().unwrap(),
        address.port(),
    ))
    .unwrap();
    let b = config("239.255.114.3");
    assert!(
        endpoints.prepare(b.effective()).is_err(),
        "second descriptor failure must reject preparation"
    );
    assert_eq!(
        Some(endpoints.sockets.lock()[&(address, Kind::Discovery)].epoch),
        Some(epoch)
    );
    assert_eq!(endpoints.discovery(address).unwrap().group(), old.group());
    drop(blocker);
    endpoints.prepare(b.effective()).unwrap();
    assert_ne!(
        Some(endpoints.sockets.lock()[&(address, Kind::Discovery)].epoch),
        Some(epoch)
    );
    let new = endpoints.discovery(address).unwrap();
    assert_ne!(new.group(), old.group());
    let sender = someipx_transport::datagram::DatagramSocket::bind(
        "127.0.0.1:0".parse().unwrap(),
        old.group(),
    )
    .unwrap();
    sender
        .send_to(
            b"old",
            SocketAddr::new(old.group().unwrap(), address.port()),
        )
        .unwrap();
    assert_eq!(
        old.recv(std::time::Duration::from_secs(1)).unwrap().bytes,
        b"old"
    );
    assert!(matches!(
        new.recv(std::time::Duration::from_millis(10)),
        Err(someipx_transport::Error::Timeout)
    ));
    drop(old);
    sender
        .send_to(
            b"new",
            SocketAddr::new(new.group().unwrap(), address.port()),
        )
        .unwrap();
    assert_eq!(
        new.recv(std::time::Duration::from_secs(1)).unwrap().bytes,
        b"new"
    );
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
    drop(new);
    UdpSocket::bind(address).unwrap();
    UdpSocket::bind(SocketAddr::new(
        "239.255.114.2".parse().unwrap(),
        address.port(),
    ))
    .unwrap();
    UdpSocket::bind(SocketAddr::new(
        "239.255.114.3".parse().unwrap(),
        address.port(),
    ))
    .unwrap();
}
#[test]
fn unavailable_local_address_keeps_configuration_without_a_socket() {
    let (_host, endpoints) = new_pool();
    let address: SocketAddr = "192.0.2.1:30401".parse().unwrap();
    assert!(
        !someipx_platform::interfaces()
            .unwrap()
            .iter()
            .any(|i| i.address == address.ip()),
        "fixture address must not be assigned"
    );
    let store = configured_tcp(address);
    endpoints.prepare(store.effective()).unwrap();
    assert!(store.effective().services.len() == 1);
    assert_eq!(endpoints.generation(address, false, false), None);
    assert_eq!(
        endpoints.tcp(address, false).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[test]
fn offline_online_refresh_rebinds_after_old_owner_releases_without_config_change() {
    let (host, endpoints) = new_pool();
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let store = configured_tcp(address);
    let revision = store.effective().revision;
    let interfaces = someipx_platform::interfaces().unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let old_epoch = endpoints.generation(address, false, false).unwrap();
    let old_listener = endpoints.tcp(address, false).unwrap();
    endpoints
        .refresh(store.effective(), &host.observe_for_test(Vec::new()))
        .unwrap();
    assert_eq!(endpoints.generation(address, false, false), None);
    assert_eq!(
        endpoints
            .refresh(
                store.effective(),
                &host.observe_for_test(interfaces.clone())
            )
            .unwrap(),
        vec![(address, io::ErrorKind::AddrInUse)]
    );
    drop(old_listener);
    assert!(
        endpoints
            .refresh(
                store.effective(),
                &host.observe_for_test(interfaces.clone())
            )
            .unwrap()
            .is_empty()
    );
    assert_ne!(endpoints.generation(address, false, false), Some(old_epoch));
    assert_eq!(store.effective().revision, revision);
    let mut client = std::net::TcpStream::connect(address).unwrap();
    client.write_all(b"resumed").unwrap();
    let listener = endpoints.tcp(address, false).unwrap();
    let (mut server, _) = listener.accept().unwrap();
    let mut bytes = [0; 7];
    server.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"resumed");
    drop(server);
    drop(client);
    drop(listener);
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}
#[cfg(unix)]
#[test]
fn link_local_domain_cannot_bind_another_interfaces_address() {
    let (_host, endpoints) = new_pool();
    let mut config = EffectiveConfig::default();
    config.domains.insert(
        "d".into(),
        someipx_config::Domain {
            socket_buffers: Default::default(),
            qos: Default::default(),
            tcp_keepalive: Default::default(),
            multicast_ttl: None,
            tp_separation_time_us: 0,
            protocol: Default::default(),
            name: "d".into(),
            interface: "someipx-no-such-interface".into(),
            address: "fe80::1".parse().unwrap(),

            client_id_prefix: Default::default(),
            discovery: None,
            tp_reassembly_timeout_ms: 1000,
        },
    );
    assert_eq!(
        endpoints.prepare(&config).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
#[test]
fn rebind_epoch_preserves_a_connection_queued_before_worker_start() {
    let (_host, endpoints) = new_pool();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let text = format!(
        "schema_version=1\n[[domains]]\nname='d'\ninterface='{}'\naddress='127.0.0.1'\n[[services]]\ntcp_port={}\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='tcp'\n",
        if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        },
        address.port()
    );
    let mut store = someipx_config::ConfigStore::new();
    store
        .attach(
            "test",
            vec![someipx_config::ConfigDocument::parse("epoch", &text).unwrap()],
        )
        .unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let first = endpoints.generation(address, false, false).unwrap();
    endpoints.prepare(store.effective()).unwrap();
    assert_eq!(endpoints.generation(address, false, false), Some(first));
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
    endpoints.prepare(store.effective()).unwrap();
    let second = endpoints.generation(address, false, false).unwrap();
    assert_ne!(first, second);
    // No worker has been started: this is a deterministic queued connection,
    // not a timing-dependent sleep. A fresh epoch must never drain it.
    let mut client = std::net::TcpStream::connect(address).unwrap();
    client.write_all(b"fresh").unwrap();
    let listener = endpoints.tcp(address, false).unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    let mut bytes = [0u8; 5];
    accepted.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"fresh");
    drop(accepted);
    drop(client);
    drop(listener);
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}

#[test]
fn reload_security_bumps_generation_and_rolls_back_atomically_on_corrupted_file() {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509, X509NameBuilder, extension::BasicConstraints},
    };
    fn make_cert(cn: &str) -> (Vec<u8>, Vec<u8>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", cn).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (
            cert.build().to_pem().unwrap(),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
    }
    struct Dir(std::path::PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let (_host, endpoints) = new_pool();
    let dir = Dir(std::env::temp_dir().join(format!(
        "sx-reload-sec-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&dir.0).unwrap();
    let (cert, key) = make_cert("reload-test");
    let cert_path = dir.0.join("cert.pem");
    let key_path = dir.0.join("key.pem");
    std::fs::write(&cert_path, &cert).unwrap();
    std::fs::write(&key_path, &key).unwrap();
    let profile: someipx_config::SecurityProfile = serde_json::from_value(serde_json::json!({
        "name": "reload-prof",
        "trust_file": cert_path,
        "certificate_file": cert_path,
        "private_key_file": key_path,
        "require_client_auth": true,
        "allowed_client_names": ["client.local"],
    }))
    .unwrap();
    let mut config = EffectiveConfig::default();
    config
        .security_profiles
        .insert(profile.name.clone(), profile.clone());
    endpoints.prepare(&config).unwrap();
    let first = endpoints.security_profile(&profile).unwrap();
    assert!(first.current());

    // Valid reload bumps context_generation and invalidates old handle.
    let mut watch = endpoints.binding_changes();
    let gens = endpoints.reload_security(&config).unwrap();
    let second = endpoints.security_profile(&profile).unwrap();
    assert_eq!(gens["reload-prof"], second.context_generation);
    assert_ne!(second.context_generation, first.context_generation);
    assert!(!first.current());
    assert!(second.current());
    assert!(watch.has_changed().unwrap());
    watch.borrow_and_update();

    // Corrupting the cert file causes atomic rollback: cache & generation stay untouched,
    // and the returned error carries redacted profile+stage context without raw key paths.
    std::fs::write(&cert_path, b"corrupted pem").unwrap();
    let reload_err = endpoints
        .reload_security(&config)
        .expect_err("corrupted cert must fail reload");
    let err_text = reload_err.to_string();
    assert!(err_text.contains("reload-prof"), "{err_text}");
    assert!(err_text.contains("trust_or_crl_parse"), "{err_text}");
    assert!(
        !err_text.contains(&key_path.display().to_string()),
        "private key path leaked: {err_text}"
    );
    assert!(
        !err_text.contains(&cert_path.display().to_string()),
        "cert path leaked: {err_text}"
    );
    assert!(second.current());
    assert_eq!(
        endpoints
            .security_profile(&profile)
            .unwrap()
            .context_generation,
        second.context_generation
    );
    assert!(!watch.has_changed().unwrap());
    endpoints.prepare(&EffectiveConfig::default()).unwrap();
}

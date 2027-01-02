use super::doc;
use crate::*;

#[test]
fn allowed_subscriber_addresses_are_scoped_to_one_sd_domain() {
    for (local, address, valid) in [
        ("127.0.0.1", "127.0.0.2", true),
        ("127.0.0.1", "239.1.2.3", true),
        ("127.0.0.1", "0.0.0.0", false),
        ("127.0.0.1", "127.0.0.1", false),
        ("127.0.0.1", "255.255.255.255", false),
        ("127.0.0.1", "::2", false),
        ("::1", "::2", true),
    ] {
        let target = if local == "::1" {
            "[ff02::1234]:30490"
        } else {
            "239.1.2.3:30490"
        };
        let t = format!(
            "schema_version=1\n[[domains]]\nname='test'\ninterface='lo'\naddress='{local}'\n[domains.discovery]\ntarget='{target}'\nallowed_subscriber_addresses=['{address}']"
        );
        let doc = ConfigDocument::parse("test", &t).unwrap();
        let mut store = ConfigStore::new();
        let result = store.attach("test", vec![doc]);
        assert_eq!(result.is_ok(), valid, "{address}: {result:?}");
    }
}
#[test]
fn domain_protocol_policies_default_to_tc8_receive_behavior() {
    let base = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n";
    let config = ConfigDocument::parse("test", base).unwrap();
    assert_eq!(
        config.domains[0].protocol,
        ProtocolOptions {
            find_without_unicast_flag: FindWithoutUnicastFlag::MulticastReply,
            someip_receive_return_code: ReceiveReturnCode::Low6Bits,
        }
    );
    let strict = ConfigDocument::parse("test", &format!("{base}[domains.protocol]\nfind_without_unicast_flag='ignore'\nsomeip_receive_return_code='full_byte'\n")).unwrap();
    assert_eq!(
        strict.domains[0].protocol.find_without_unicast_flag,
        FindWithoutUnicastFlag::Ignore
    );
    assert_eq!(
        strict.domains[0].protocol.someip_receive_return_code,
        ReceiveReturnCode::FullByte
    );
    let configured = ConfigDocument::parse("test",&format!("{base}[domains.protocol]\nfind_without_unicast_flag='multicast_reply'\nsomeip_receive_return_code='low_6_bits'\n")).unwrap();
    assert_eq!(
        configured.domains[0].protocol.find_without_unicast_flag,
        FindWithoutUnicastFlag::MulticastReply
    );
    assert_eq!(
        configured.domains[0].protocol.someip_receive_return_code,
        ReceiveReturnCode::Low6Bits
    );
    for item in [
        "find_response='unicast'",
        "someip_receive_return_code='other'",
        "find_without_unicast_flag='accept_all'",
    ] {
        assert!(
            ConfigDocument::parse("test", &format!("{base}[domains.protocol]\n{item}\n")).is_err()
        );
    }
}
#[test]
fn borrowed_definitions_survive_only_their_active_dependents() {
    let mut a = doc("a.toml", 3000);
    a.security_profiles.push(SecurityProfile {
        name: "secure".into(),
        trust_file: "ca.pem".into(),
        crl_file: None,
        certificate_file: None,
        private_key_file: None,
        private_key_uri: None,
        openssl_providers: Vec::new(),
        openssl_property_query: None,
        require_client_auth: false,
        allowed_client_names: Vec::new(),
        server_name: Some("localhost".into()),
        handshake_timeout_ms: 1000,
    });
    let mut b = doc("b.toml", 3001);
    b.domains.clear();
    b.services[0].service_id = 2;
    b.services[0].security = Some("secure".into());
    b.services[0].methods = vec![Method {
        e2e: None,
        id: 1,
        transport: Transport::Dtls,
        fire_and_forget: false,
        tp_separation_time_us: None,
    }];
    let a_key = a.services[0].key();
    let b_key = b.services[0].key();
    let mut store = ConfigStore::new();
    store.attach("a", vec![a.clone()]).unwrap();
    store.attach("b", vec![b.clone()]).unwrap();
    let bound_domain = store.effective.domains["d"].clone();
    let bound_profile = store.effective.security_profiles["secure"].clone();
    assert_eq!(store.owners["b"].dependencies.len(), 1);
    assert!(store.detach("a").unwrap());
    assert!(!store.owners.contains_key("a"));
    assert!(!store.effective.services.contains_key(&a_key));
    assert!(store.effective.services.contains_key(&b_key));
    assert_eq!(store.effective.domains["d"], bound_domain);
    assert_eq!(store.effective.security_profiles["secure"], bound_profile);
    assert!(
        store
            .effective
            .sources
            .values()
            .flatten()
            .all(|source| source != "a.toml")
    );
    assert!(
        store
            .effective
            .sources
            .values()
            .flatten()
            .any(|source| source == "b (shared definitions)")
    );
    // A new owner can depend on the still-live accepted binding too.
    let mut c = b.clone();
    c.services[0].service_id = 3;
    c.services[0].udp_port = Some(3002);
    store.attach("c", vec![c]).unwrap();
    store.detach("b").unwrap();
    assert!(!store.effective.services.contains_key(&b_key));
    assert_eq!(store.effective.domains["d"], bound_domain);
    assert_eq!(store.effective.security_profiles["secure"], bound_profile);
    let revision = store.effective.revision;
    let mut changed = a.clone();
    changed.domains[0].address = "127.0.0.2".parse().unwrap();
    assert!(store.attach("a", vec![changed]).is_err());
    assert_eq!(store.effective.revision, revision);
    assert!(!store.owners.contains_key("a"));
    // Reusing the departed owner name does not leak owner slots or services.
    store.attach("a", vec![a]).unwrap();
    store.detach("a").unwrap();
    store.detach("c").unwrap();
    assert!(store.owners.is_empty());
    assert!(store.effective.domains.is_empty());
    assert!(store.effective.security_profiles.is_empty());
    assert!(store.effective.services.is_empty());
    assert!(store.effective.sources.is_empty());
    assert!(!store.detach("a").unwrap());
    assert!(store.attach("missing", vec![b]).is_err());
    assert!(store.owners.is_empty());
}
#[test]
fn dependency_snapshots_count_against_the_active_document_limit() {
    let mut store = ConfigStore::new();
    store
        .attach("declarer", vec![doc("domain.toml", 3000)])
        .unwrap();
    let empty = ConfigDocument::parse("empty", "schema_version=1").unwrap();
    for index in 0..4 {
        store
            .attach(format!("empty-{index}"), vec![empty.clone(); 63])
            .unwrap();
    }
    let mut dependent = doc("dependent.toml", 3001);
    dependent.domains.clear();
    dependent.services[0].service_id = 2;
    store.attach("dependent", vec![dependent.clone()]).unwrap();
    // 253 declared documents plus this owner's document and snapshot = 255.
    let before = store.effective.revision;
    dependent.services[0].service_id = 3;
    dependent.services[0].udp_port = Some(3002);
    let error = store.attach("over-limit", vec![dependent]).unwrap_err();
    assert_eq!(error.field, "capacity");
    assert_eq!(store.effective.revision, before);
    assert!(!store.owners.contains_key("over-limit"));
    store.detach("declarer").unwrap();
    assert!(store.effective.domains.contains_key("d"));
    store.detach("dependent").unwrap();
    assert!(!store.effective.domains.contains_key("d"));
    assert_eq!(store.owners.len(), 4);
}
#[test]
fn owner_document_limit_accepts_the_boundary_and_rejects_before_compilation() {
    let empty = ConfigDocument::parse("empty", "schema_version=1").unwrap();
    let mut store = ConfigStore::new();
    store
        .attach("maximum", vec![empty.clone(); MAX_OWNER_DOCUMENTS])
        .unwrap();
    let revision = store.effective().revision;
    let mut invalid = empty;
    invalid.schema_version = 0;
    let error = store
        .attach("too-many", vec![invalid; MAX_OWNER_DOCUMENTS + 1])
        .unwrap_err();
    assert_eq!(error.field, "capacity");
    assert_eq!(store.effective().revision, revision);
    assert!(!store.owners.contains_key("too-many"));
    store.detach("maximum").unwrap();
    assert!(store.owners.is_empty());
}
#[cfg(unix)]
#[test]
fn opened_file_type_is_checked_without_fifo_waiting_and_symlinks_are_valid() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let dir = std::env::temp_dir().join(format!(
        "sx-regular-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let ordinary = dir.join("ordinary");
    std::fs::write(&ordinary, b"schema_version=1").unwrap();
    let link = dir.join("symlink");
    symlink(&ordinary, &link).unwrap();
    assert_eq!(read_config_file(&link).unwrap(), "schema_version=1");
    let fifo = dir.join("fifo");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert_eq!(
        read_config_file(&fifo).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        read_config_file(&dir).unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    assert_eq!(
        read_config_file("/dev/null").unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn type_and_variant_errors_omit_values_but_keep_schema_expectations() {
    let secret = "SECRET, expected INJECTED_VALUE";
    for text in [
        format!(
            "schema_version=1\n[[security_profiles]]\nname='s'\ntrust_file='ca.pem'\nhandshake_timeout_ms='{secret}'\n"
        ),
        format!(
            "schema_version=1\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='{secret}'\n"
        ),
    ] {
        let error = ConfigDocument::parse("sensitive.toml", &text).unwrap_err();
        assert!(error.field.starts_with("byte "));
        assert!(error.reason.contains("expected"), "{}", error.reason);
        assert!(!error.to_string().contains("SECRET"));
        assert!(!error.to_string().contains("INJECTED_VALUE"));
    }
}
#[test]
fn parse_errors_preserve_location_without_exporting_configuration_lines() {
    let text = "schema_version=1\n[[security_profiles]]\nprivate_key_file=\"PRIVATE_CONFIGURATION_SECRET\" trailing\n";
    let error = ConfigDocument::parse("sensitive.toml", text).unwrap_err();
    let display = error.to_string();
    assert!(display.contains("sensitive.toml:byte "));
    assert!(!display.contains("PRIVATE_CONFIGURATION_SECRET"));
    assert!(!error.reason.is_empty());
}
#[test]
fn configuration_file_reader_bounds_raw_bytes_and_preserves_path_errors() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!(
        "sx-config-limit-{}-{}.toml",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let prefix = "schema_version=1\n#";
    let allowed = format!("{prefix}{}", "x".repeat(MAX_DOCUMENT_BYTES - prefix.len()));
    std::fs::write(&path, allowed.as_bytes()).unwrap();
    let text = read_config_file(&path).unwrap();
    assert_eq!(text, allowed);
    assert!(ConfigDocument::parse("boundary", &text).is_ok());
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let error = read_config_file(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains(path.to_str().unwrap()));
    assert!(error.to_string().contains("1 MiB"));
    std::fs::write(&path, [0xff]).unwrap();
    let error = read_config_file(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("UTF-8"));
    assert!(error.to_string().contains(path.to_str().unwrap()));
    std::fs::remove_file(&path).unwrap();
    let error = read_config_file(&path).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(error.to_string().contains(path.to_str().unwrap()));
}
#[test]
fn local_and_remote_business_addresses_are_unicast_and_failed_attach_is_atomic() {
    let mut store = ConfigStore::new();
    store.attach("valid", vec![doc("valid", 3000)]).unwrap();
    let original = format!("{:?}", store.effective());
    for address in ["0.0.0.0", "239.1.2.3", "255.255.255.255", "::", "ff02::114"] {
        let mut invalid = doc("bad-local", 3001);
        invalid.domains[0].name = "other".into();
        invalid.domains[0].address = address.parse().unwrap();
        invalid.services[0].domain = "other".into();
        let error = store.attach("bad-local", vec![invalid]).unwrap_err();
        assert_eq!(error.field, "domains", "{address}");
        assert_eq!(format!("{:?}", store.effective()), original);
    }
    for address in ["0.0.0.0", "239.1.2.3", "255.255.255.255"] {
        let mut invalid = doc("bad-remote", 3001);
        let mut interface = invalid.services.pop().unwrap();
        interface.service_id = 2;
        invalid.remote_services.push(ConsumedServiceConfig {
            contract: interface.contract,
            static_subscription: None,
            address: Some(address.parse().unwrap()),
        });
        let error = store.attach("bad-remote", vec![invalid]).unwrap_err();
        assert_eq!(error.field, "remote_services.address", "{address}");
        assert_eq!(format!("{:?}", store.effective()), original);
    }
    // Validation is about address type, not present interface availability.
    let mut offline = doc("offline", 3000);
    offline.domains[0].address = "192.0.2.55".parse().unwrap();
    offline.domains[0].interface = "offline-interface".into();
    ConfigStore::new().attach("offline", vec![offline]).unwrap();
}
#[test]
fn static_sd_peer_validation_and_row_lifetimes_are_atomic_and_partitioned() {
    let mut document = doc("static-peer", 3000);
    let service = &mut document.services[0];
    service.groups = Some(vec![1]);
    service.events = vec![Event {
        e2e: None,
        id: 32769,
        transport: Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    }];
    let row = StaticSubscriber {
        group: 1,
        endpoint: "127.0.0.1:3001".parse().unwrap(),
        sd_peer: Some("127.0.0.1:30490".parse().unwrap()),
    };
    service.static_subscribers = vec![row.clone()];
    let key = service.key();
    let mut store = ConfigStore::new();
    store.attach("provider", vec![document.clone()]).unwrap();
    let generation = store.effective().static_subscriber_generations[&key][&row];
    store
        .attach("unrelated", Vec::<ConfigDocument>::new())
        .unwrap();
    assert_eq!(
        store.effective().static_subscriber_generations[&key][&row],
        generation
    );
    let worker = domain_worker(&key.domain, 2);
    assert_eq!(
        store
            .partition(worker, 2)
            .effective()
            .static_subscriber_generations[&key][&row],
        generation
    );
    assert!(
        store
            .partition(1 - worker, 2)
            .effective()
            .static_subscriber_generations
            .is_empty()
    );
    for peer in [
        "0.0.0.0:30490",
        "239.1.2.3:30490",
        "255.255.255.255:30490",
        "127.0.0.1:0",
        "[::1]:30490",
    ] {
        let mut invalid = document.clone();
        invalid.services[0].service_id = 2;
        invalid.services[0].udp_port = Some(3002);
        invalid.services[0].static_subscribers[0].sd_peer = Some(peer.parse().unwrap());
        assert!(store.attach("invalid", vec![invalid]).is_err(), "{peer}");
        assert_eq!(
            store.effective().static_subscriber_generations[&key][&row],
            generation
        );
    }
    let mut duplicate = document.clone();
    duplicate.services[0]
        .static_subscribers
        .push(StaticSubscriber {
            endpoint: "127.0.0.1:3003".parse().unwrap(),
            ..row.clone()
        });
    assert!(
        ConfigStore::new()
            .attach("duplicate", vec![duplicate])
            .is_err()
    );
    store.detach("provider").unwrap();
    assert!(store.effective().static_subscriber_generations.is_empty());
    store.attach("provider", vec![document]).unwrap();
    assert_ne!(
        store.effective().static_subscriber_generations[&key][&row],
        generation,
        "even a worker that missed the empty configuration sees a new row lifetime"
    );
}
#[test]
fn multicast_threshold_defaults_to_fixed_server_and_accepts_all_explicit_modes() {
    let value = "group=1\nendpoint='239.1.2.3:30500'\n";
    let fixed: MulticastGroup = toml::from_str(value).unwrap();
    assert_eq!(fixed.threshold, 1);
    for threshold in [0, 1, 2, u32::MAX] {
        let group: MulticastGroup =
            toml::from_str(&format!("{value}threshold={threshold}")).unwrap();
        assert_eq!(group.threshold, threshold);
        let encoded = toml::to_string(&group).unwrap();
        assert_eq!(toml::from_str::<MulticastGroup>(&encoded).unwrap(), group);
    }
}
#[test]
fn multicast_and_static_endpoints_follow_the_domain_address_family() {
    for (address, unicast, multicast) in [
        ("127.0.0.1", "127.0.0.1:3001", "239.1.2.3:3002"),
        ("::1", "[::1]:3001", "[ff02::114]:3002"),
    ] {
        let mut document = doc("endpoints", 3000);
        document.domains[0].address = address.parse().unwrap();
        let service = &mut document.services[0];
        service.groups = Some(vec![1]);
        service.events = vec![Event {
            e2e: None,
            id: 0x8001,
            transport: Transport::Udp,
            groups: vec![1],
            tp_separation_time_us: None,
        }];
        service.multicast_groups = vec![MulticastGroup {
            group: 1,
            endpoint: multicast.parse().unwrap(),
            threshold: 1,
        }];
        service.static_subscribers = vec![StaticSubscriber {
            group: 1,
            endpoint: unicast.parse().unwrap(),
            sd_peer: None,
        }];
        document.remote_services.push(ConsumedServiceConfig {
            contract: service.contract.clone(),
            address: Some(address.parse().unwrap()),
            static_subscription: Some(StaticSubscription {
                groups: vec![1],
                local_endpoint: unicast.parse().unwrap(),
            }),
        });
        assert!(
            ConfigStore::new()
                .attach("valid", vec![document.clone()])
                .is_ok()
        );
        document.domains[0].address = if address == "::1" { "127.0.0.1" } else { "::1" }
            .parse()
            .unwrap();
        assert!(
            ConfigStore::new()
                .attach("wrong-family", vec![document])
                .is_err()
        );
    }
}
#[test]
fn declared_eventgroup_must_contain_an_event() {
    let mut document = doc("groups", 3000);
    document.services[0].groups = Some(vec![1, 2]);
    document.services[0].events = vec![Event {
        e2e: None,
        id: 0x8001,
        transport: Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    }];
    let error = ConfigStore::new()
        .attach("invalid", vec![document.clone()])
        .unwrap_err();
    assert_eq!(
        error.reason,
        "eventgroup 2 must contain at least one event or Field notifier"
    );
    document.services[0].events[0].groups.push(2);
    assert!(ConfigStore::new().attach("valid", vec![document]).is_ok());
}
#[test]
fn method_and_event_id_boundaries_agree_with_runtime_registration() {
    let text = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[[services]]\nudp_port=3000\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\ngroups=[1]\n";
    for method in [1, 0x7ffe] {
        for event in [0x8001, 0xfffe] {
            let source = format!(
                "{text}[[services.methods]]\nid={method}\ntransport='udp'\n[[services.events]]\nid={event}\ntransport='udp'\ngroups=[1]\n"
            );
            let document = ConfigDocument::parse("boundary", &source).unwrap();
            assert!(
                ConfigStore::new()
                    .attach("valid", vec![document.clone()])
                    .is_ok()
            );
            for reserved in [0, 0x7fff, 0x8000, 0xffff] {
                let mut invalid = document.clone();
                invalid.services[0].methods[0].id = reserved;
                assert!(
                    ConfigStore::new()
                        .attach("invalid-method", vec![invalid])
                        .is_err()
                );
                let mut invalid = document.clone();
                invalid.services[0].events[0].id = reserved;
                assert!(
                    ConfigStore::new()
                        .attach("invalid-event", vec![invalid])
                        .is_err()
                );
            }
        }
    }
}
#[test]
fn client_id_prefix_is_strict_bounded_and_merged_atomically() {
    let base = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n";
    let parse = |suffix: &str| ConfigDocument::parse("prefix", &format!("{base}{suffix}"));
    assert_eq!(
        parse("").unwrap().domains[0].client_id_prefix,
        ClientIdPrefix::default()
    );
    for (bits, value, first, last) in [
        (0, 0, 1, 65535),
        (8, 0x12, 0x1200, 0x12ff),
        (15, 0x7fff, 0xfffe, 0xffff),
    ] {
        let document = parse(&format!("client_id_prefix={{value={value},bits={bits}}}\n")).unwrap();
        assert_eq!(
            document.domains[0].client_id_prefix.bounds(),
            Some((first, last))
        );
        assert!(ConfigStore::new().attach("prefix", vec![document]).is_ok());
    }
    for (bits, value) in [(0, 1), (8, 256), (15, 32768), (16, 0)] {
        let document = parse(&format!("client_id_prefix={{value={value},bits={bits}}}\n")).unwrap();
        assert!(ConfigStore::new().attach("prefix", vec![document]).is_err());
    }
    assert!(parse("client_id_prefix={value=1,bits=8,typo=0}\n").is_err());
    assert!(parse("client_id_prefix={value=1}\n").is_err());
    let mut store = ConfigStore::new();
    store.attach("one", vec![parse("").unwrap()]).unwrap();
    let before = store.effective().clone();
    assert!(
        store
            .attach(
                "two",
                vec![parse("client_id_prefix={value=1,bits=8}\n").unwrap()]
            )
            .is_err()
    );
    assert_eq!(store.effective().revision, before.revision);
    assert_eq!(store.effective().domains, before.domains);
    assert_eq!(store.effective().sources, before.sources);
    assert!(store.attach("two", vec![parse("").unwrap()]).is_ok());
}

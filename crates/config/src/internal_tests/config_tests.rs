use super::*;
fn doc(source: &str, port: u16) -> ConfigDocument {
    ConfigDocument::parse(source,&format!("schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[[services]]\nudp_port={port}\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n")).unwrap()
}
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
#[test]
fn service_keys_reject_unknown_fields_for_both_service_roles() {
    let domain = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n";
    let key = "domain='d'\nservice_id=1\ninstance_id=1\nmajor=1";
    for service in [
        format!("[[services]]\nudp_port=3000\n{key}\n"),
        format!("[[remote_services]]\naddress='127.0.0.1'\nudp_port=3000\n{key}\n"),
    ] {
        let valid = format!("{domain}{service}");
        ConfigStore::new()
            .attach(
                "valid",
                vec![ConfigDocument::parse("valid.toml", &valid).unwrap()],
            )
            .unwrap();
        // A valid service identity must not hide a misspelled extra key.
        let invalid = valid.replace("major=1", "major=1\ninstance=9");
        let error = ConfigDocument::parse("typo.toml", &invalid).unwrap_err();
        assert_eq!(error.source_name, "typo.toml");
        assert!(error.reason.starts_with("unknown configuration field"));
        assert!(error.reason.contains("instance_id"));
        assert!(error.field.starts_with("byte "));
    }
}
#[test]
fn sd_active_configuration_requires_same_family_multicast_with_nonzero_ports() {
    for (address, target, accepted) in [
        ("127.0.0.1", "239.255.43.11:30490", true),
        ("::1", "[ff02::1234]:30490", true),
        ("127.0.0.1", "127.0.0.1:30490", false),
        ("::1", "[::1]:30490", false),
        ("127.0.0.1", "239.255.43.11:30491", true),
        ("::1", "[ff02::1234]:30491", true),
        ("127.0.0.1", "[ff02::1234]:30490", false),
    ] {
        let mut document = doc("sd-policy", 3000);
        document.domains[0].address = address.parse().unwrap();
        document.domains[0].discovery = Some(Discovery {
            allowed_subscriber_addresses: Default::default(),
            local_port: Some(30490),
            target: target.parse().unwrap(),
            offer: OfferTiming::default(),
            find: None,
            subscription: SubscriptionTiming::default(),
        });
        let mut store = ConfigStore::new();
        let before = store.effective().revision;
        let result = store.attach("sd-policy", vec![document]);
        assert_eq!(result.is_ok(), accepted, "{address} {target}");
        if !accepted {
            assert_eq!(store.effective().revision, before);
            assert!(store.effective().domains.is_empty());
        }
    }
}
#[test]
fn offer_ttl_covers_the_effective_cyclic_interval_only_for_sd_providers() {
    let make = |cycle, ttl| {
        let mut d = doc("ttl.toml", 3000);
        d.services[0].ttl_seconds = ttl;
        d.domains[0].discovery = Some(Discovery {
            allowed_subscriber_addresses: Default::default(),
            local_port: Some(30490),
            target: "239.255.1.1:30490".parse().unwrap(),
            offer: OfferTiming {
                cyclic_offer_ms: cycle,
                ..OfferTiming::default()
            },
            find: None,
            subscription: SubscriptionTiming::default(),
        });
        d
    };
    for (cycle, ttl, accepted) in [
        (2999, 3, true),
        (3000, 3, true),
        (3001, 3, false),
        (60_000, 59, false),
        (60_000, 60, true),
        (86_400_000, 0xffffff, true),
    ] {
        let mut store = ConfigStore::new();
        let result = store.attach("provider", vec![make(cycle, ttl)]);
        assert_eq!(result.is_ok(), accepted, "cycle={cycle} ttl={ttl}");
        assert_eq!(store.effective().revision, u64::from(accepted));
        if let Err(error) = result {
            assert!(error.field.ends_with(".ttl_seconds"));
        }
    }
    let mut overridden = make(1000, 3);
    overridden.services[0].offer_timing = Some(OfferTimingOverride {
        cyclic_offer_ms: Some(4000),
        ..Default::default()
    });
    assert!(
        ConfigStore::new()
            .attach("provider", vec![overridden.clone()])
            .is_err()
    );
    let mut shorter_override = make(60_000, 3);
    shorter_override.services[0].offer_timing = Some(OfferTimingOverride {
        cyclic_offer_ms: Some(1000),
        ..Default::default()
    });
    ConfigStore::new()
        .attach("shorter-override", vec![shorter_override])
        .unwrap();
    overridden.domains[0].discovery = None;
    ConfigStore::new()
        .attach("static", vec![overridden])
        .unwrap();
    let mut consumer = make(60_000, 1);
    consumer.remote_services.push(ConsumedServiceConfig {
        contract: consumer.services.remove(0).contract,
        static_subscription: None,
        address: Some("127.0.0.1".parse().unwrap()),
    });
    ConfigStore::new()
        .attach("consumer", vec![consumer])
        .unwrap();
}
#[test]
fn port_conflicts_report_both_file_sources_without_committing() {
    let a = doc("provider-a.toml", 3000);
    let mut b = doc("provider-b.toml", 3000);
    b.services[0].instance_id = 2;
    for reverse in [false, true] {
        let documents = if reverse {
            vec![b.clone(), a.clone()]
        } else {
            vec![a.clone(), b.clone()]
        };
        let mut store = ConfigStore::new();
        let error = store.attach("providers", documents).unwrap_err();
        let text = error.to_string();
        assert!(
            text.contains("provider-a.toml") && text.contains("provider-b.toml"),
            "{text}"
        );
        assert!(error.field.ends_with(".ports"));
        assert_eq!(store.effective().revision, 0);
        assert!(store.effective().services.is_empty());
    }
}
#[test]
fn discovery_address_and_port_defaults_are_resolved_in_the_declared_domain() {
    let domains = "schema_version=1\n[[domains]]\nname='fixed'\ninterface='lo'\naddress='127.0.0.1'\n[[domains]]\nname='sd'\ninterface='lo'\naddress='127.0.0.2'\n[domains.discovery]\ntarget='239.1.2.3:30490'\n";
    let consumer = "[[remote_services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\nmethods=[{id=1,transport='udp'}]\n";
    let mut store = ConfigStore::new();
    let parse = |source, text: &str| ConfigDocument::parse(source, text).unwrap();
    store
        .attach("domains", vec![parse("domains", domains)])
        .unwrap();
    store
        .attach(
            "client",
            vec![parse("client", &format!("schema_version=1\n{consumer}"))],
        )
        .unwrap();
    let sd = store.effective().domains["sd"].discovery.as_ref().unwrap();
    assert_eq!(sd.bind_port(), 30490);
    let remote = store.effective().remote_services.values().next().unwrap();
    assert_eq!((remote.address, remote.udp_port), (None, None));
    let explicit_port = domains.replace("target=", "local_port=30490\ntarget=");
    store
        .attach("same domain", vec![parse("explicit", &explicit_port)])
        .unwrap();
    for invalid in [
        domains.replace("target=", "local_port=0\ntarget="),
        domains.replace(":30490", ":0"),
    ] {
        assert!(
            ConfigStore::new()
                .attach("invalid", vec![parse("invalid", &invalid)])
                .is_err()
        );
    }
    let fixed = format!(
        "schema_version=1\n{}",
        consumer.replace("domain='sd'", "domain='fixed'")
    );
    let revision = store.effective().revision;
    assert_eq!(
        store
            .attach("missing address", vec![parse("consumer", &fixed)])
            .unwrap_err()
            .field,
        "remote_services.address"
    );
    assert_eq!(store.effective().revision, revision);
    let fixed = fixed.replace("domain=", "address='127.0.0.2'\nudp_port=30500\ndomain=");
    store
        .attach("fixed client", vec![parse("consumer", &fixed)])
        .unwrap();
}

#[test]
fn omitted_groups_and_unnamed_fields_merge_like_their_explicit_contract() {
    let mut a = doc("inferred", 3000);
    let s = &mut a.services[0];
    s.events = [0x8001, 0x8002]
        .into_iter()
        .map(|id| Event {
            e2e: None,
            id,
            transport: Transport::Udp,
            groups: vec![2, 1],
            tp_separation_time_us: None,
        })
        .collect();
    s.fields = s
        .events
        .iter()
        .map(|e| Field {
            e2e: None,
            name: None,
            getter: None,
            setter: None,
            notifier: Some(e.id),
        })
        .collect();
    let mut b = a.clone();
    b.source = "explicit".into();
    b.services[0].groups = Some(vec![2, 1]);
    b.services[0].fields.reverse();
    let mut store = ConfigStore::new();
    store.attach("a", vec![a]).unwrap();
    store.attach("b", vec![b.clone()]).unwrap();
    assert_eq!(
        store.effective().services.values().next().unwrap().groups,
        Some(vec![1, 2])
    );
    for invalid in [vec![], vec![1], vec![1, 2, 2]] {
        b.services[0].groups = Some(invalid);
        assert!(
            ConfigStore::new()
                .attach("invalid", vec![b.clone()])
                .is_err()
        );
    }
    b.services[0].groups = None;
    for field in &mut b.services[0].fields {
        field.name = Some("speed".into());
    }
    assert!(
        ConfigStore::new()
            .attach("duplicate name", vec![b])
            .is_err()
    );
}

#[test]
fn service_declarations_reject_nested_identities_and_wrong_role_fields() {
    let identity = "domain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n";
    for (table, fields) in [
        (
            "remote_services",
            vec![
                "offer_timing={}",
                "static_subscribers=[]",
                "multicast_groups=[]",
                "interface={}",
            ],
        ),
        (
            "services",
            vec!["address='127.0.0.1'", "static_subscription={}", "key={}"],
        ),
    ] {
        for field in fields {
            let text = format!("schema_version=1\n[[{table}]]\n{identity}{field}\n");
            assert!(
                ConfigDocument::parse("wrong role", &text).is_err(),
                "{field}"
            );
        }
    }
}

#[test]
fn static_multicast_cannot_reserve_an_empty_eventgroup() {
    let mut document = doc("static multicast", 3000);
    document.services[0].multicast_groups.push(MulticastGroup {
        group: 1,
        endpoint: "239.1.1.1:3001".parse().unwrap(),
        threshold: 1,
    });
    assert!(
        ConfigStore::new()
            .attach("missing group", vec![document.clone()])
            .is_err()
    );
    document.services[0].groups = Some(vec![1]);
    let consumer = ConsumedServiceConfig {
        address: Some("127.0.0.2".parse().unwrap()),
        contract: document.services[0].contract.clone(),
        static_subscription: Some(StaticSubscription {
            groups: vec![1],
            local_endpoint: "239.1.1.1:3001".parse().unwrap(),
        }),
    };
    assert!(
        ConfigStore::new()
            .attach("provider", vec![document.clone()])
            .unwrap_err()
            .reason
            .contains("eventgroup 1")
    );
    document.services.clear();
    document.remote_services.push(consumer);
    assert!(
        ConfigStore::new()
            .attach("consumer", vec![document])
            .unwrap_err()
            .reason
            .contains("eventgroup 1")
    );
}

#[test]
fn provided_instances_use_distinct_protocol_ports_across_domains_and_ip_families() {
    fn provider(
        source: &str,
        domain: &str,
        address: &str,
        instance: u16,
        transport: &str,
    ) -> ConfigDocument {
        let port = if transport == "udp" {
            "udp_port"
        } else {
            "tcp_port"
        };
        ConfigDocument::parse(source,&format!("schema_version=1\n[[domains]]\nname='{domain}'\ninterface='lo0'\naddress='{address}'\n[[services]]\ndomain='{domain}'\nservice_id=1\ninstance_id={instance}\nmajor=1\n{port}=3000\n[[services.methods]]\nid=1\ntransport='{transport}'\n")).unwrap()
    }
    for transport in ["udp", "tcp"] {
        for (a_address, b_address) in [
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.1", "::1"),
            ("::1", "127.0.0.1"),
            ("::1", "::1"),
        ] {
            let a = provider("provider-a.toml", "a", a_address, 1, transport);
            let b = provider("provider-b.toml", "b", b_address, 2, transport);
            for (first, mut second) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
                let mut store = ConfigStore::new();
                store.attach("first", vec![first]).unwrap();
                let before = store.effective().clone();
                let error = store.attach("second", vec![second.clone()]).unwrap_err();
                let diagnostic = error.to_string();
                assert!(
                    diagnostic.contains("provider-a.toml")
                        && diagnostic.contains("provider-b.toml"),
                    "{diagnostic}"
                );
                assert!(error.field.ends_with(".ports"));
                let after = store.effective();
                assert_eq!(after.revision, before.revision);
                assert_eq!(after.domains, before.domains);
                assert_eq!(after.services, before.services);
                assert_eq!(after.remote_services, before.remote_services);
                assert_eq!(after.security_profiles, before.security_profiles);
                assert_eq!(after.sources, before.sources);
                assert_eq!(
                    after.static_subscriber_generations,
                    before.static_subscriber_generations
                );
                if transport == "udp" {
                    second.services[0].udp_port = Some(3001);
                } else {
                    second.services[0].tcp_port = Some(3001);
                }
                store.attach("second", vec![second]).unwrap();
                assert_eq!(
                    store.effective().services.len(),
                    2,
                    "the rejected source must not leave ownership behind"
                );
            }
        }
        let mut a = provider("same-instance-a.toml", "a", "127.0.0.1", 1, transport);
        let b = provider("same-instance-b.toml", "b", "::1", 1, transport);
        ConfigStore::new()
            .attach("same-instance", vec![a.clone(), b])
            .unwrap();
        let mut other = provider("other-service.toml", "a", "127.0.0.1", 2, transport);
        other.services[0].service_id = 2;
        ConfigStore::new()
            .attach("shared-service-port", vec![a.clone(), other])
            .unwrap();
        // UDP and TCP are independent transport-port namespaces.
        let other_transport = if transport == "udp" { "tcp" } else { "udp" };
        let mixed = provider("other-protocol.toml", "b", "::1", 2, other_transport);
        a.services[0].instance_id = 1;
        ConfigStore::new()
            .attach("protocol-ports", vec![a, mixed])
            .unwrap();
    }
}
#[test]
fn static_receiver_conflicts_report_both_file_sources() {
    let mut a = doc("consumer-a.toml", 3000);
    let mut interface = a.services.remove(0);
    interface.groups = Some(vec![1]);
    interface.events = vec![Event {
        e2e: None,
        id: 0x8001,
        transport: Transport::Udp,
        groups: vec![1],
        tp_separation_time_us: None,
    }];
    let static_subscription = Some(StaticSubscription {
        groups: vec![1],
        local_endpoint: "127.0.0.1:3002".parse().unwrap(),
    });
    a.remote_services.push(ConsumedServiceConfig {
        contract: interface.contract,
        static_subscription,
        address: Some("127.0.0.1".parse().unwrap()),
    });
    let mut b = a.clone();
    b.source = "consumer-b.toml".into();
    b.remote_services[0].service_id = 2;
    let mut store = ConfigStore::new();
    let error = store.attach("consumers", vec![a, b]).unwrap_err();
    let text = error.to_string();
    assert!(
        text.contains("consumer-a.toml") && text.contains("consumer-b.toml"),
        "{text}"
    );
    assert_eq!(error.field, "static_subscription.local_endpoint");
    assert_eq!(store.effective().revision, 0);
}
#[test]
fn tp_timeout_configuration_is_validated_and_visible() {
    for value in [1, 80, 240, 86_400_000] {
        let text = format!(
            "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\ntp_reassembly_timeout_ms={value}\n"
        );
        let document = ConfigDocument::parse("timeout", &text).unwrap();
        let mut store = ConfigStore::new();
        store.attach("test", vec![document]).unwrap();
        let effective = toml::Value::try_from(&store.effective().domains["d"]).unwrap();
        assert_eq!(
            effective["tp_reassembly_timeout_ms"].as_integer().unwrap() as u64,
            value
        );
    }
    for value in [0, 86_400_001] {
        let text = format!(
            "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\ntp_reassembly_timeout_ms={value}\n"
        );
        let mut store = ConfigStore::new();
        let error = store
            .attach(
                "test",
                vec![ConfigDocument::parse("invalid-timeout", &text).unwrap()],
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("domains.tp_reassembly_timeout_ms")
        );
        assert_eq!(store.effective().revision, 0);
    }
    let mut store = ConfigStore::new();
    store.attach("test", vec![doc("default", 3000)]).unwrap();
    assert_eq!(
        toml::Value::try_from(&store.effective().domains["d"]).unwrap()["tp_reassembly_timeout_ms"]
            .as_integer()
            .unwrap(),
        1000
    );
    let mut conflict = doc("conflicting-timeout", 3000);
    conflict.domains[0].tp_reassembly_timeout_ms = 240;
    assert!(store.attach("other", vec![conflict]).is_err());
    assert_eq!(store.effective().revision, 1);
    assert_eq!(
        store.effective().domains["d"].tp_reassembly_timeout_ms,
        1000
    );
}
#[test]
fn execution_partitions_keep_each_domain_and_service_on_one_worker() {
    let mut store = ConfigStore::new();
    for index in 0..8 {
        let mut document = doc(&format!("source-{index}"), 3000 + index);
        let name = format!("domain-{index}");
        document.domains[0].name = name.clone();
        document.services[0].domain = name;
        store
            .attach(format!("owner-{index}"), vec![document])
            .unwrap();
    }
    let mut found = BTreeSet::new();
    for worker in 0..4 {
        let partition = store.partition(worker, 4);
        assert!(partition.owners.is_empty());
        assert_eq!(partition.effective.revision, store.effective.revision);
        assert!(!partition.effective.domains.is_empty());
        for (name, _) in partition.effective.domains {
            assert!(found.insert(name.clone()));
            assert!(
                partition
                    .effective
                    .services
                    .keys()
                    .any(|key| key.domain == name)
            );
            assert!(
                store
                    .partition(worker, 4)
                    .effective
                    .domains
                    .contains_key(&name)
            );
        }
    }
    assert_eq!(found.len(), 8);
    assert_eq!(store.owners.len(), 8);
    assert_eq!(store.partition(0, 1).effective.services.len(), 8);
}
#[test]
fn remote_order_does_not_create_a_conflict() {
    let mut a = doc("a", 3000);
    let mut service = a.services.remove(0);
    service.methods = vec![
        Method {
            e2e: None,
            id: 2,
            transport: Transport::Udp,
            fire_and_forget: false,
            tp_separation_time_us: None,
        },
        Method {
            e2e: None,
            id: 1,
            transport: Transport::Udp,
            fire_and_forget: false,
            tp_separation_time_us: None,
        },
    ];
    a.remote_services.push(ConsumedServiceConfig {
        contract: service.contract,
        static_subscription: None,
        address: Some("127.0.0.1".parse().unwrap()),
    });
    let mut b = a.clone();
    b.source = "b".into();
    b.remote_services[0].methods.reverse();
    let mut store = ConfigStore::new();
    store.attach("a", vec![a]).unwrap();
    store.attach("b", vec![b]).unwrap();
    assert_eq!(store.effective().remote_services.len(), 1);
}
#[test]
fn all_service_member_orders_are_canonical_without_dropping_duplicates() {
    let mut a = doc("a", 3000);
    let service = &mut a.services[0];
    service.groups = Some(vec![2, 1]);
    service.methods = vec![
        Method {
            e2e: None,
            id: 2,
            transport: Transport::Udp,
            fire_and_forget: false,
            tp_separation_time_us: None,
        },
        Method {
            e2e: None,
            id: 1,
            transport: Transport::Udp,
            fire_and_forget: false,
            tp_separation_time_us: None,
        },
    ];
    service.events = vec![
        Event {
            e2e: None,
            id: 0x8002,
            transport: Transport::Udp,
            groups: vec![2, 1],
            tp_separation_time_us: None,
        },
        Event {
            e2e: None,
            id: 0x8001,
            transport: Transport::Udp,
            groups: vec![1, 2],
            tp_separation_time_us: None,
        },
    ];
    service.fields = vec![
        Field {
            e2e: None,
            name: Some("b".into()),
            getter: Some(2),
            setter: None,
            notifier: Some(0x8002),
        },
        Field {
            e2e: None,
            name: Some("a".into()),
            getter: Some(1),
            setter: None,
            notifier: Some(0x8001),
        },
    ];
    let mut b = a.clone();
    b.source = "b".into();
    let service = &mut b.services[0];
    service.groups.as_mut().unwrap().reverse();
    service.methods.reverse();
    service.events.reverse();
    service.fields.reverse();
    for e in &mut service.events {
        e.groups.reverse();
    }
    let mut store = ConfigStore::new();
    store.attach("a", vec![a]).unwrap();
    store.attach("b", vec![b.clone()]).unwrap();
    b.services[0].events[0].groups.push(1);
    assert!(store.attach("duplicate", vec![b]).is_err());
    assert_eq!(store.effective().revision, 2);
}
#[test]
fn oversized_strings_and_collections_do_not_commit() {
    let mut store = ConfigStore::new();
    let mut d = doc("quota", 3000);
    d.domains[0].name = "x".repeat(129);
    assert!(store.attach("name", vec![d]).is_err());
    let mut d = doc("quota", 3000);
    d.domains[0].interface = "x".repeat(65);
    assert!(store.attach("interface", vec![d]).is_err());
    let mut d = doc("quota", 3000);
    d.services[0].fields = vec![
        Field {
            e2e: None,
            name: Some("f".into()),
            getter: None,
            setter: None,
            notifier: None
        };
        1025
    ];
    assert!(store.attach("fields", vec![d]).is_err());
    let mut d = doc("quota", 3000);
    d.services[0].methods = vec![
        Method {
            e2e: None,
            id: 1,
            transport: Transport::Udp,
            fire_and_forget: false,
            tp_separation_time_us: None,
        };
        4097
    ];
    assert!(store.attach("methods", vec![d]).is_err());
    assert_eq!(store.effective().revision, 0);
}
#[test]
fn transaction_conflict_preserves_state() {
    let mut s = ConfigStore::new();
    s.attach("a", vec![doc("a", 3000)]).unwrap();
    assert!(s.attach("b", vec![doc("b", 3001)]).is_err());
    assert_eq!(s.effective().revision, 1);
    assert_eq!(s.effective().services.len(), 1);
}
#[test]
fn identical_merge_shared_lifetime() {
    let mut s = ConfigStore::new();
    s.attach("a", vec![doc("a", 3000)]).unwrap();
    s.attach("b", vec![doc("b", 3000)]).unwrap();
    s.detach("a").unwrap();
    assert_eq!(s.effective().services.len(), 1);
    s.detach("b").unwrap();
    assert!(s.effective().services.is_empty());
}
#[test]
fn segmentation_policy_is_internal_and_removed_options_are_rejected() {
    let base = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n";
    for option in ["mtu=1500", "mtu=1280"] {
        assert!(ConfigDocument::parse("old-domain", &format!("{base}{option}\n")).is_err());
    }
    let service = "[[services]]\nudp_port=3000\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n";
    for member in [
        "[[services.methods]]\nid=1\ntransport='udp'\n",
        "groups=[1]\n[[services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n",
    ] {
        let text = format!("{base}{service}{member}");
        let document = ConfigDocument::parse("automatic", &text).unwrap();
        ConfigStore::new().attach("app", vec![document]).unwrap();
        for option in ["max_payload=0", "max_payload=524288", "tp=true", "tp=false"] {
            assert!(ConfigDocument::parse("old-member", &format!("{text}{option}\n")).is_err());
        }
    }
    assert!(
        ConfigDocument::parse(
            "old-security",
            &format!("{base}[[security_profiles]]\nname='secure'\ntrust_file='ca.pem'\nrecord_overhead=64\n")
        )
        .is_err()
    );
}

#[test]
fn e2e_validation_covers_profiles_offsets_source_ids_and_conflicts() {
    let base = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n";
    let method_ok = format!(
        "{base}[[remote_services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\naddress='127.0.0.1'\n\
        [[remote_services.methods]]\nid=1\ntransport='udp'\n\
        e2e={{profile='p04m',data_id=33,min_data_length=128,max_data_length=256,max_delta_counter=1,source_id=5}}\n"
    );
    let doc_a = ConfigDocument::parse("a.toml", &method_ok).unwrap();
    let mut store = ConfigStore::new();
    store.attach("a", vec![doc_a]).unwrap();

    // Duplicate source_id across apps is rejected.
    let dup = ConfigDocument::parse("b.toml", &method_ok).unwrap();
    assert!(store.attach("b", vec![dup]).is_err());

    // Distinct source_id with matching wire contract is accepted.
    let other =
        ConfigDocument::parse("b.toml", &method_ok.replace("source_id=5", "source_id=6")).unwrap();
    store.attach("b", vec![other]).unwrap();

    // Out-of-range source_id (> 28 bits) is rejected.
    assert!(
        ConfigDocument::parse(
            "bad-src",
            &method_ok.replace("source_id=5", "source_id=268435456")
        )
        .is_err()
            || ConfigStore::new()
                .attach(
                    "bad-src",
                    vec![
                        ConfigDocument::parse(
                            "bad-src",
                            &method_ok.replace("source_id=5", "source_id=268435456")
                        )
                        .unwrap()
                    ]
                )
                .is_err()
    );

    // Ordinary profile with offset < 64 bits is rejected.
    let bad_offset = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\n\
        [[services.methods]]\nid=2\ntransport='udp'\n\
        e2e={{profile='p04',data_id=33,offset=0,min_data_length=160,max_data_length=256,max_delta_counter=1}}\n"
    );
    let bad_offset_doc = ConfigDocument::parse("bad-off", &bad_offset).unwrap();
    assert!(
        ConfigStore::new()
            .attach("bad-off", vec![bad_offset_doc])
            .is_err()
    );

    // Ordinary profile with mismatched wire config between provider and consumer is rejected.
    let prov = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\n\
        [[services.methods]]\nid=2\ntransport='udp'\n\
        e2e={{profile='p04',data_id=33,min_data_length=160,max_data_length=256,max_delta_counter=1}}\n"
    );
    let cons = format!(
        "{base}[[remote_services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\naddress='127.0.0.1'\n\
        [[remote_services.methods]]\nid=2\ntransport='udp'\n\
        e2e={{profile='p04',data_id=99,min_data_length=160,max_data_length=256,max_delta_counter=1}}\n"
    );
    let mut conflict_store = ConfigStore::new();
    conflict_store
        .attach("prov", vec![ConfigDocument::parse("prov", &prov).unwrap()])
        .unwrap();
    assert!(
        conflict_store
            .attach("cons", vec![ConfigDocument::parse("cons", &cons).unwrap()])
            .is_err()
    );

    // Duplicate Field + member E2E declaration is rejected.
    let dup_field = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\ngroups=[1]\n\
        [[services.methods]]\nid=3\ntransport='udp'\ne2e={{profile='p04',data_id=1,data_length=168,max_delta_counter=1}}\n\
        [[services.fields]]\ngetter=3\ne2e={{profile='p04',data_id=1,data_length=168,max_delta_counter=1}}\n"
    );
    let dup_field_doc = ConfigDocument::parse("dup-field", &dup_field).unwrap();
    assert!(
        ConfigStore::new()
            .attach("dup-field", vec![dup_field_doc])
            .is_err()
    );

    // Valid P22 with data_id_list passes; missing data_id_list fails.
    let p22_ok = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\ngroups=[1]\n\
        [[services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n\
        e2e={{profile='p22',data_id_list=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],data_length=88,max_delta_counter=1}}\n"
    );
    let p22_doc = ConfigDocument::parse("p22-ok", &p22_ok).unwrap();
    ConfigStore::new().attach("p22-ok", vec![p22_doc]).unwrap();
    let p22_bad = p22_ok.replace("data_id_list=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16],", "");
    assert!(
        ConfigDocument::parse("p22-bad", &p22_bad).is_err()
            || ConfigStore::new()
                .attach(
                    "p22-bad",
                    vec![ConfigDocument::parse("p22-bad", &p22_bad).unwrap()]
                )
                .is_err()
    );

    // Event with on_error='reply' or method profile is rejected.
    let bad_event = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\ngroups=[1]\n\
        [[services.events]]\nid=32769\ntransport='udp'\ngroups=[1]\n\
        e2e={{profile='p04m',data_id=1,data_length=160,max_delta_counter=1}}\n"
    );
    let bad_event_doc = ConfigDocument::parse("bad-event", &bad_event).unwrap();
    assert!(
        ConfigStore::new()
            .attach("bad-event", vec![bad_event_doc])
            .is_err()
    );

    // Invalid state_machine thresholds (min_ok + max_error > window_size) are rejected.
    let bad_sm = format!(
        "{base}[[services]]\ndomain='d'\nservice_id=4660\ninstance_id=1\nmajor=1\nudp_port=30500\n\
        [[services.methods]]\nid=1\ntransport='udp'\n\
        e2e={{profile='p04m',data_id=1,data_length=160,max_delta_counter=1,\
        state_machine={{window_size_valid=2,window_size_init=2,window_size_invalid=2,\
        min_ok_state_valid=2,min_ok_state_init=2,min_ok_state_invalid=2,\
        max_error_state_valid=1,max_error_state_init=0,max_error_state_invalid=0}}}}\n"
    );
    let bad_sm_doc = ConfigDocument::parse("bad-sm", &bad_sm).unwrap();
    assert!(
        ConfigStore::new()
            .attach("bad-sm", vec![bad_sm_doc])
            .is_err()
    );
}
#[test]
fn empty_attach_and_detach_skip_recompile_and_preserve_revision() {
    let mut store = ConfigStore::new();
    let rev = store.attach("provider", vec![doc("p.toml", 3000)]).unwrap();
    assert_eq!(rev, 1);
    let mut validated_called = false;
    let empty_rev = store
        .attach_validated("empty-app", Vec::<AttachedDocument>::new(), |_| {
            validated_called = true;
            Ok::<(), ()>(())
        })
        .unwrap();
    assert!(!validated_called, "empty attach must skip validation hook");
    assert_eq!(empty_rev, rev);
    assert_eq!(store.effective().revision, rev);
    assert!(
        store
            .attach("empty-app", Vec::<AttachedDocument>::new())
            .is_err(),
        "duplicate empty owner must still be rejected"
    );
    assert!(store.detach("empty-app").unwrap());
    assert_eq!(store.effective().revision, rev);
    assert!(!store.detach("empty-app").unwrap());
}
#[test]
fn attach_validated_rolls_back_owner_and_budgets_on_validation_failure() {
    let mut store = ConfigStore::new();
    let before_rev = store.attach("base", vec![doc("base.toml", 3000)]).unwrap();
    let before_docs = store.total_documents;
    let before_bytes = store.total_bytes;
    let mut second = doc("second.toml", 3001);
    second.domains.clear();
    second.services[0].service_id = 2;
    let error = store
        .attach_validated("failing", vec![second], |_| Err("bind failed"))
        .unwrap_err();
    assert!(matches!(
        error,
        ConfigAttachError::Validation("bind failed")
    ));
    assert_eq!(store.effective().revision, before_rev);
    assert_eq!(store.total_documents, before_docs);
    assert_eq!(store.total_bytes, before_bytes);
    assert!(!store.owners.contains_key("failing"));
    assert_eq!(store.effective().services.len(), 1);
}
#[test]
fn parsed_source_byte_length_enforces_store_byte_budget_without_reserializing() {
    let mut store = ConfigStore::new();
    // 1 MiB source document filled with comments so parsed AST is tiny while raw bytes are 1 MiB.
    let prefix = "schema_version=1\n#";
    let text = format!("{prefix}{}", "a".repeat(MAX_DOCUMENT_BYTES - prefix.len()));
    assert_eq!(text.len(), MAX_DOCUMENT_BYTES);
    let parsed = AttachedDocument::parse("padded.toml", &text).unwrap();
    assert_eq!(parsed.bytes, MAX_DOCUMENT_BYTES);
    // 16 * 1 MiB fits within the 16 MiB store budget.
    for index in 0..16 {
        store
            .attach(format!("owner-{index}"), vec![parsed.clone()])
            .unwrap();
    }
    assert_eq!(store.total_bytes, 16 * MAX_DOCUMENT_BYTES);
    // The 17th MiB must fail capacity even though the AST has no domains/services.
    let err = store.attach("owner-16", vec![parsed]).unwrap_err();
    assert_eq!(err.field, "capacity");
    assert!(!store.owners.contains_key("owner-16"));
    // Detaching reclaims the tracked bytes.
    store.detach("owner-0").unwrap();
    assert_eq!(store.total_bytes, 15 * MAX_DOCUMENT_BYTES);
}

#[test]
fn platform_config_lock_rejects_app_domains_and_profiles_before_validation() {
    let mut store = ConfigStore::new();
    store.set_platform_config_locked(true);
    let mut deployment = doc("deployment.toml", 3000);
    deployment.services.clear();
    deployment.security_profiles.push(SecurityProfile {
        name: "preloaded-tls".into(),
        trust_file: "/nonexistent/ca.pem".into(),
        crl_file: None,
        server_name: None,
        certificate_file: None,
        private_key_file: None,
        private_key_uri: None,
        openssl_providers: Vec::new(),
        openssl_property_query: None,
        require_client_auth: false,
        allowed_client_names: Vec::new(),
        handshake_timeout_ms: 5000,
    });
    // Deployment owner may still load domains and security_profiles while locked.
    store
        .attach(ConfigOwner::Deployment, vec![deployment])
        .unwrap();

    let mut with_domain = doc("app-domain.toml", 3001);
    let mut validate_called = false;
    let err = store
        .attach_validated("app1", vec![with_domain.clone()], |_| {
            validate_called = true;
            Ok::<(), ()>(())
        })
        .unwrap_err();
    assert!(
        !validate_called,
        "domain rejection must happen before validate"
    );
    assert!(matches!(err, ConfigAttachError::Config(e) if e.field == "domains"));
    assert!(!store.owners.contains_key("app1"));

    with_domain.domains.clear();
    with_domain.security_profiles.push(SecurityProfile {
        name: "rogue".into(),
        trust_file: "/etc/shadow".into(),
        crl_file: None,
        server_name: None,
        certificate_file: None,
        private_key_file: None,
        private_key_uri: None,
        openssl_providers: Vec::new(),
        openssl_property_query: None,
        require_client_auth: false,
        allowed_client_names: Vec::new(),
        handshake_timeout_ms: 5000,
    });
    let err = store
        .attach_validated("app2", vec![with_domain], |_| {
            validate_called = true;
            Ok::<(), ()>(())
        })
        .unwrap_err();
    assert!(
        !validate_called,
        "security_profiles rejection must happen before validate"
    );
    assert!(matches!(err, ConfigAttachError::Config(e) if e.field == "security_profiles"));
    assert!(!store.owners.contains_key("app2"));

    // Two independent applications referencing only preloaded domain and security profile succeed.
    let app_a = ConfigDocument::parse(
        "app-a.toml",
        "schema_version = 1\n[[services]]\ndomain = 'd'\nservice_id = 10\ninstance_id = 1\nmajor = 1\nudp_port = 30100\n[[services.methods]]\nid = 1\ntransport = 'udp'\n",
    )
    .unwrap();
    let app_b = ConfigDocument::parse(
        "app-b.toml",
        "schema_version = 1\n[[remote_services]]\ndomain = 'd'\nservice_id = 10\ninstance_id = 1\nmajor = 1\nsecurity = 'preloaded-tls'\naddress = '127.0.0.1'\ntcp_port = 30101\n[[remote_services.methods]]\nid = 1\ntransport = 'tls'\n",
    )
    .unwrap();
    store.attach("app-a", vec![app_a]).unwrap();
    store.attach("app-b", vec![app_b]).unwrap();
    assert_eq!(store.effective().services.len(), 1);
    assert_eq!(store.effective().remote_services.len(), 1);
}

#[test]
fn qos_validates_bounds_inherits_defaults_and_rejects_shared_port_conflicts() {
    let valid = ConfigDocument::parse(
        "qos.toml",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[domains.qos.discovery]\ndscp = 48\nso_priority = 6\n[domains.qos.transport]\ndscp = 26\nso_priority = 3\n[domains.qos.udp]\ndscp = 34\n[[services]]\ndomain = 'd'\nservice_id = 1\ninstance_id = 1\nmajor = 1\nudp_port = 31001\ntcp_port = 31002\n[[services.methods]]\nid = 1\ntransport = 'udp'\n[[services.methods]]\nid = 2\ntransport = 'tcp'\n[[services]]\ndomain = 'd'\nservice_id = 2\ninstance_id = 1\nmajor = 1\nudp_port = 31003\n[services.qos]\ndscp = 46\n[[services.methods]]\nid = 1\ntransport = 'udp'\n",
    )
    .unwrap();
    let mut store = ConfigStore::new();
    store.attach("qos", vec![valid]).unwrap();
    let domain = &store.effective().domains["d"];
    assert_eq!(domain.qos.discovery().dscp, Some(48));
    assert_eq!(domain.qos.discovery().so_priority, Some(6));
    assert_eq!(domain.qos.udp().dscp, Some(34));
    assert_eq!(domain.qos.udp().so_priority, Some(3));
    assert_eq!(domain.qos.tcp().dscp, Some(26));
    assert_eq!(domain.qos.tcp().so_priority, Some(3));

    for bad in [
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[domains.qos.udp]\ndscp = 64\n",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[domains.qos.discovery]\nso_priority = 2147483648\n",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[domains.qos.udp]\nunknown = 1\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad.toml", bad)
                .and_then(|d| s.attach("bad", vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }

    let conflict = ConfigDocument::parse(
        "conflict.toml",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[[services]]\ndomain = 'd'\nservice_id = 1\ninstance_id = 1\nmajor = 1\nudp_port = 31010\n[services.qos]\ndscp = 10\n[[services.methods]]\nid = 1\ntransport = 'udp'\n[[services]]\ndomain = 'd'\nservice_id = 2\ninstance_id = 1\nmajor = 1\nudp_port = 31010\n[services.qos]\ndscp = 20\n[[services.methods]]\nid = 1\ntransport = 'udp'\n",
    )
    .unwrap();
    let mut s = ConfigStore::new();
    let err = s.attach("conflict", vec![conflict]).unwrap_err();
    assert!(err.reason.contains("QoS"), "{err}");
}

#[test]
fn security_profile_validates_mtls_and_store_uri_options() {
    let valid = ConfigDocument::parse(
        "sec.toml",
        r#"
schema_version = 1
[[security_profiles]]
name = "hsm"
trust_file = "/tmp/ca.pem"
certificate_file = "/tmp/client.pem"
private_key_uri = "pkcs11:token=ecu;object=someip"
openssl_providers = ["default", "pkcs11", "default"]
openssl_property_query = "?provider=pkcs11"
require_client_auth = true
allowed_client_names = ["b.ecu.local", "a.ecu.local", "b.ecu.local"]
"#,
    )
    .unwrap();
    let mut store = ConfigStore::new();
    store.attach("sec", vec![valid]).unwrap();
    let profile = &store.effective().security_profiles["hsm"];
    assert_eq!(profile.openssl_providers, vec!["default", "pkcs11"]);
    assert_eq!(
        profile.allowed_client_names,
        vec!["a.ecu.local", "b.ecu.local"]
    );
    assert!(profile.require_client_auth);

    for bad in [
        // Both private_key_file and private_key_uri.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\ncertificate_file='c'\nprivate_key_file='k'\nprivate_key_uri='file:k'\n",
        // URI without certificate_file.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\nprivate_key_uri='file:k'\n",
        // Invalid URI scheme/format.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\ncertificate_file='c'\nprivate_key_uri='not-a-uri'\n",
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\ncertificate_file='c'\nprivate_key_uri=':missing-scheme'\n",
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\ncertificate_file='c'\nprivate_key_uri='file:'\n",
        // allowed_client_names without require_client_auth.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\nallowed_client_names=['peer.local']\n",
        // require_client_auth without server certificate/key identity.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\nrequire_client_auth=true\n",
        // Bad provider name (whitespace).
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\nopenssl_providers=['bad name']\n",
        // Empty property query.
        "schema_version = 1\n[[security_profiles]]\nname='s'\ntrust_file='ca'\nopenssl_property_query=''\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad.toml", bad)
                .and_then(|d| s.attach("bad", vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn deployment_logging_merges_validates_and_isolates_application_overrides() {
    let deploy_a = ConfigDocument::parse(
        "deploy-a.toml",
        r#"
schema_version = 1
[logging]
level = "warn"
file = "/tmp/someipxd.log"
max_bytes = 65536
keep_files = 4
rate_limit = "protocol=30/250ms,data=10/1s"
[logging.filters]
"network.sd" = "debug"
"#,
    )
    .unwrap();
    let app_doc = ConfigDocument::parse(
        "app.toml",
        r#"
schema_version = 1
[logging]
level = "off"
file = "/tmp/hijack.log"
"#,
    )
    .unwrap();

    let mut store = ConfigStore::new();
    store
        .attach(ConfigOwner::Deployment, vec![deploy_a.clone()])
        .unwrap();
    // An application sharing or supplying its own top-level [logging] must not alter daemon logging.
    store.attach("app-1", vec![app_doc]).unwrap();
    let effective = store.effective().logging.as_ref().unwrap();
    assert_eq!(effective.level.as_deref(), Some("warn"));
    assert_eq!(effective.file.as_deref(), Some("/tmp/someipxd.log"));
    assert_eq!(effective.max_bytes, Some(65536));
    assert_eq!(effective.keep_files, Some(4));
    assert_eq!(
        effective.rate_limit.as_deref(),
        Some("protocol=30/250ms,data=10/1s")
    );
    assert_eq!(
        effective.filters.get("network.sd").map(String::as_str),
        Some("debug")
    );

    // Conflicting deployment [logging] is rejected atomically.
    let deploy_b = ConfigDocument::parse(
        "deploy-b.toml",
        "schema_version = 1\n[logging]\nlevel = 'debug'\n",
    )
    .unwrap();
    let mut conflict = ConfigStore::new();
    assert!(
        conflict
            .attach(ConfigOwner::Deployment, vec![deploy_a, deploy_b])
            .is_err()
    );

    // Invalid [logging] options fail validation.
    for bad in [
        "schema_version = 1\n[logging]\nlevel = 'bogus'\n",
        "schema_version = 1\n[logging]\nmax_bytes = 65536\n",
        "schema_version = 1\n[logging]\nkeep_files = 2\n",
        "schema_version = 1\n[logging]\nfile = '/tmp/a.log'\nmax_bytes = 1024\n",
        "schema_version = 1\n[logging]\nfile = '/tmp/a.log'\nkeep_files = 0\n",
        "schema_version = 1\n[logging]\nrate_limit = '0/500ms'\n",
        "schema_version = 1\n[logging]\nunknown_key = 1\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad-log.toml", bad)
                .and_then(|d| s.attach(ConfigOwner::Deployment, vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn domain_tcp_keepalive_multicast_ttl_and_tp_separation_validate_bounds() {
    let valid = ConfigDocument::parse(
        "tuning.toml",
        r#"
schema_version = 1
[[domains]]
name = "ecu"
interface = "lo"
address = "127.0.0.1"
multicast_ttl = 16
tp_separation_time_us = 250
[domains.tcp_keepalive]
enabled = true
idle_secs = 15
interval_secs = 5
probes = 3
user_timeout_ms = 20000
"#,
    )
    .unwrap();
    let mut store = ConfigStore::new();
    store.attach("tuning", vec![valid]).unwrap();
    let domain = &store.effective().domains["ecu"];
    assert_eq!(domain.multicast_ttl, Some(16));
    assert_eq!(domain.tp_separation_time_us, 250);
    assert!(domain.tcp_keepalive.enabled);
    assert_eq!(domain.tcp_keepalive.idle_secs, Some(15));
    assert_eq!(domain.tcp_keepalive.interval_secs, Some(5));
    assert_eq!(domain.tcp_keepalive.probes, Some(3));
    assert_eq!(domain.tcp_keepalive.user_timeout_ms, Some(20_000));

    // user_timeout_ms is valid even when keepalive probes are disabled.
    let timeout_only = ConfigDocument::parse(
        "timeout-only.toml",
        "schema_version = 1\n[[domains]]\nname = 'd'\ninterface = 'lo'\naddress = '127.0.0.1'\n[domains.tcp_keepalive]\nuser_timeout_ms = 5000\n",
    )
    .unwrap();
    let mut s = ConfigStore::new();
    s.attach("timeout", vec![timeout_only]).unwrap();
    assert!(!s.effective().domains["d"].tcp_keepalive.enabled);
    assert_eq!(
        s.effective().domains["d"].tcp_keepalive.user_timeout_ms,
        Some(5000)
    );

    for bad in [
        // multicast_ttl = 0 rejected.
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\nmulticast_ttl = 0\n",
        // tp_separation_time_us > 1_000_000 rejected.
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\ntp_separation_time_us = 1000001\n",
        // keepalive tuning without enabled = true rejected.
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nidle_secs = 10\n",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nenabled = true\nidle_secs = 0\n",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nenabled = true\ninterval_secs = 86401\n",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nenabled = true\nprobes = 128\n",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nuser_timeout_ms = 0\n",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[domains.tcp_keepalive]\nunknown = 1\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad-tuning.toml", bad)
                .and_then(|d| s.attach("bad", vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }
}

#[test]
fn cyclic_offer_zero_requires_infinite_ttl_in_sd_domains() {
    let sd_domain = "schema_version = 1\n\
        [[domains]]\nname='sd'\ninterface='lo'\naddress='127.0.0.1'\n\
        [domains.discovery]\ntarget='239.255.1.1:30490'\n\
        [domains.discovery.offer]\ncyclic_offer_ms = 0\n";

    // Domain cyclic_offer_ms = 0 + infinite TTL succeeds.
    let ok_doc = ConfigDocument::parse(
        "ok-cyclic-zero.toml",
        &format!(
            "{sd_domain}[[services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nttl_seconds=16777215\n[[services.methods]]\nid=1\ntransport='udp'\n"
        ),
    )
    .unwrap();
    let mut store = ConfigStore::new();
    store.attach("ok", vec![ok_doc]).unwrap();
    assert_eq!(
        store
            .effective()
            .services
            .values()
            .next()
            .unwrap()
            .offer_timing
            .cyclic_offer_ms,
        0
    );

    // Domain cyclic_offer_ms = 0 + finite TTL is rejected.
    let bad_finite = ConfigDocument::parse(
        "bad-finite.toml",
        &format!(
            "{sd_domain}[[services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nttl_seconds=3\n[[services.methods]]\nid=1\ntransport='udp'\n"
        ),
    )
    .unwrap();
    let err = ConfigStore::new()
        .attach("bad-finite", vec![bad_finite])
        .unwrap_err();
    assert!(err.field.ends_with(".ttl_seconds"), "{err}");

    // Service override cyclic_offer_ms = 0 + finite TTL is rejected, infinite TTL accepted.
    let bad_override = ConfigDocument::parse(
        "bad-override.toml",
        "schema_version = 1\n\
         [[domains]]\nname='sd'\ninterface='lo'\naddress='127.0.0.1'\n\
         [domains.discovery]\ntarget='239.255.1.1:30490'\n\
         [[services]]\ndomain='sd'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nttl_seconds=16777214\n\
         [services.offer_timing]\ncyclic_offer_ms = 0\n\
         [[services.methods]]\nid=1\ntransport='udp'\n",
    )
    .unwrap();
    assert!(
        ConfigStore::new()
            .attach("bad-override", vec![bad_override])
            .unwrap_err()
            .field
            .ends_with(".ttl_seconds")
    );

    // Non-SD domain with cyclic_offer_ms = 0 and finite TTL still succeeds.
    let static_doc = ConfigDocument::parse(
        "static-cyclic-zero.toml",
        "schema_version = 1\n\
         [[domains]]\nname='st'\ninterface='lo'\naddress='127.0.0.1'\n\
         [[services]]\ndomain='st'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nttl_seconds=3\n\
         [services.offer_timing]\ncyclic_offer_ms = 0\n\
         [[services.methods]]\nid=1\ntransport='udp'\n",
    )
    .unwrap();
    ConfigStore::new()
        .attach("static", vec![static_doc])
        .unwrap();
}

#[test]
fn service_and_member_tp_separation_precedence_shared_port_and_validation() {
    let text = "schema_version = 1\n\
        [[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\ntp_separation_time_us = 500\n\
        [[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\ntp_separation_time_us = 200\n\
        [[services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us = 0\n\
        [[services.methods]]\nid=2\ntransport='udp'\n\
        [[services.events]]\nid=0x8001\ngroups=[1]\ntransport='udp'\ntp_separation_time_us = 1000\n\
        [[services]]\ndomain='d'\nservice_id=2\ninstance_id=1\nmajor=1\nudp_port=30500\ntp_separation_time_us = 0\n\
        [[services.methods]]\nid=1\ntransport='udp'\n\
        [[remote_services]]\ndomain='d'\nservice_id=3\ninstance_id=1\nmajor=1\naddress='127.0.0.2'\nudp_port=30501\ntp_separation_time_us = 300\n\
        [[remote_services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us = 50\n\
        [[remote_services.methods]]\nid=2\ntransport='udp'\n";
    let doc = ConfigDocument::parse("tp-overrides.toml", text).unwrap();
    let mut store = ConfigStore::new();
    store.attach("tp", vec![doc]).unwrap();
    let eff = store.effective();
    let domain_tp = eff.domains["d"].tp_separation_time_us;
    assert_eq!(domain_tp, 500);
    let svc1 = eff.services.values().find(|s| s.service_id == 1).unwrap();
    // Precedence: member > service > domain (including explicit 0 override)
    assert_eq!(svc1.effective_tp_separation_time_us(1, domain_tp), 0);
    assert_eq!(svc1.effective_tp_separation_time_us(2, domain_tp), 200);
    assert_eq!(
        svc1.effective_tp_separation_time_us(0x8001, domain_tp),
        1000
    );
    // Shared UDP port with distinct service tp_separation_time_us is allowed
    let svc2 = eff.services.values().find(|s| s.service_id == 2).unwrap();
    assert_eq!(svc2.effective_tp_separation_time_us(1, domain_tp), 0);
    // Remote service overrides
    let rem = eff.remote_services.values().next().unwrap();
    assert_eq!(rem.effective_tp_separation_time_us(1, domain_tp), 50);
    assert_eq!(rem.effective_tp_separation_time_us(2, domain_tp), 300);

    // Reject pure TCP service / TCP member / out-of-range values
    for bad in [
        // Pure TCP service with service-level tp_separation_time_us
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\ntcp_port=30500\ntp_separation_time_us=100\n[[services.methods]]\nid=1\ntransport='tcp'\n",
        // TCP method on mixed service with member-level tp_separation_time_us
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\ntcp_port=30501\n[[services.methods]]\nid=1\ntransport='udp'\n[[services.methods]]\nid=2\ntransport='tcp'\ntp_separation_time_us=100\n",
        // TCP event with member-level tp_separation_time_us
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\ntcp_port=30501\n[[services.events]]\nid=0x8001\ngroups=[1]\ntransport='tcp'\ntp_separation_time_us=100\n",
        // Out of range (> 1_000_000) on service
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\ntp_separation_time_us=1000001\n[[services.methods]]\nid=1\ntransport='udp'\n",
        // Out of range (> 1_000_000) on remote method
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[remote_services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\naddress='127.0.0.2'\nudp_port=30500\n[[remote_services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us=1000001\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad-tp.toml", bad)
                .and_then(|d| s.attach("bad", vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }

    // Multi-file merge conflict on differing member tp_separation_time_us
    let f1 = ConfigDocument::parse(
        "f1.toml",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\n[[services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us=100\n",
    )
    .unwrap();
    let f2 = ConfigDocument::parse(
        "f2.toml",
        "schema_version = 1\n[[domains]]\nname='d'\ninterface='lo'\naddress='127.0.0.1'\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\n[[services.methods]]\nid=1\ntransport='udp'\ntp_separation_time_us=200\n",
    )
    .unwrap();
    let mut s = ConfigStore::new();
    assert!(s.attach("conflict", vec![f1, f2]).is_err());
}

#[test]
fn runtime_limits_deployment_only_validation_and_conflict() {
    let valid = "schema_version = 1\n\
        [runtime]\n\
        max_sessions = 64\n\
        centralized_memory_bytes = 262144\n\
        max_session_memory_bytes = 65536\n\
        max_session_pending_calls = 32\n";
    let doc = ConfigDocument::parse("deploy.toml", valid).unwrap();
    let mut deploy_store = ConfigStore::new();
    deploy_store
        .attach(ConfigOwner::Deployment, vec![doc.clone()])
        .unwrap();
    let rt = deploy_store.effective().runtime;
    assert_eq!(rt.max_sessions, 64);
    assert_eq!(rt.centralized_memory_bytes, 262_144);
    assert_eq!(rt.max_session_memory_bytes, 65_536);
    assert_eq!(rt.max_session_pending_calls, 32);

    // Attaching applications MUST be rejected if they declare [runtime],
    // even when platform_config_locked is false!
    for locked in [false, true] {
        let mut store = ConfigStore::new();
        store.set_platform_config_locked(locked);
        let err = store
            .attach(ConfigOwner::Application("app-1".into()), vec![doc.clone()])
            .unwrap_err();
        assert_eq!(err.field, "runtime", "locked={locked}: {err}");
    }

    // Omitting max_session_memory_bytes caps default to centralized_memory_bytes.
    let small_global = ConfigDocument::parse(
        "small-global.toml",
        "schema_version = 1\n[runtime]\ncentralized_memory_bytes = 131072\n",
    )
    .unwrap();
    let mut small_store = ConfigStore::new();
    small_store
        .attach(ConfigOwner::Deployment, vec![small_global])
        .unwrap();
    assert_eq!(
        small_store.effective().runtime.max_session_memory_bytes,
        131_072
    );

    // Conflicting [runtime] across two deployment files is rejected.
    let other = ConfigDocument::parse(
        "deploy-b.toml",
        "schema_version = 1\n[runtime]\nmax_sessions = 32\n",
    )
    .unwrap();
    let mut conflict = ConfigStore::new();
    assert!(
        conflict
            .attach(ConfigOwner::Deployment, vec![doc, other])
            .is_err()
    );

    // Invalid bounds rejected.
    for bad in [
        "schema_version = 1\n[runtime]\nmax_sessions = 0\n",
        "schema_version = 1\n[runtime]\nmax_sessions = 1025\n",
        "schema_version = 1\n[runtime]\ncentralized_memory_bytes = 1024\n",
        "schema_version = 1\n[runtime]\ncentralized_memory_bytes = 65536\nmax_session_memory_bytes = 131072\n",
        "schema_version = 1\n[runtime]\nmax_session_memory_bytes = 1024\n",
        "schema_version = 1\n[runtime]\nmax_session_pending_calls = 0\n",
        "schema_version = 1\n[runtime]\nmax_session_pending_calls = 65537\n",
    ] {
        let mut s = ConfigStore::new();
        assert!(
            ConfigDocument::parse("bad-rt.toml", bad)
                .and_then(|d| s.attach(ConfigOwner::Deployment, vec![d]).map(|_| ()))
                .is_err(),
            "expected error for {bad}"
        );
    }
}

use super::doc;
use crate::*;
use std::collections::BTreeSet;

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
        for name in partition.effective.domains.keys() {
            assert!(found.insert(name.clone()));
            assert!(
                partition
                    .effective
                    .services
                    .keys()
                    .any(|key| &key.domain == name)
            );
            assert!(
                store
                    .partition(worker, 4)
                    .effective
                    .domains
                    .contains_key(name)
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

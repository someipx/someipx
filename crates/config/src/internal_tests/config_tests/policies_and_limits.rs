use super::doc;
use crate::*;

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

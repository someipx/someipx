//! Multi-document configuration compilation, merging, and cross-service validation.

use crate::{
    document::{ConfigDocument, ConfigError, EffectiveConfig, EffectiveRuntimeLimits},
    service::{
        ConsumedServiceConfig, Domain, EffectiveProvidedService, ProvidedServiceConfig,
        SecurityProfile, unicast_business_address,
    },
    store::OwnerConfiguration,
    validate::{validate_consumer, validate_provider, validate_service},
};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(crate) fn compile(
    owners: &BTreeMap<String, OwnerConfiguration>,
) -> Result<EffectiveConfig, ConfigError> {
    let mut out = EffectiveConfig::default();
    let mut docs: Vec<_> = owners
        .values()
        .flat_map(|owner| owner.documents().map(move |d| (d, owner.deployment)))
        .collect();
    docs.sort_by(|(a, _), (b, _)| a.source.cmp(&b.source));

    let mut logging_source: Option<&str> = None;
    let mut runtime_source: Option<&str> = None;
    let mut resolved_runtime: Option<EffectiveRuntimeLimits> = None;

    for &(d, deployment) in &docs {
        compile_document_header(
            d,
            deployment,
            &mut out,
            &mut logging_source,
            &mut runtime_source,
            &mut resolved_runtime,
        )?;
        for domain in &d.domains {
            compile_domain(domain, d, &mut out)?;
        }
        for profile in &d.security_profiles {
            compile_security_profile(profile, d, &mut out)?;
        }
    }
    if let Some(runtime_limits) = resolved_runtime {
        out.runtime = runtime_limits;
    }
    for &(d, _) in &docs {
        for s in &d.services {
            compile_provided_service(s, d, &mut out)?;
        }
    }
    for &(d, deployment) in &docs {
        for remote in &d.remote_services {
            compile_consumed_service(remote, d, deployment, &mut out)?;
        }
    }
    validate_cross_service_invariants(&out)?;
    Ok(out)
}

fn compile_document_header<'a>(
    d: &'a ConfigDocument,
    deployment: bool,
    out: &mut EffectiveConfig,
    logging_source: &mut Option<&'a str>,
    runtime_source: &mut Option<&'a str>,
    resolved_runtime: &mut Option<EffectiveRuntimeLimits>,
) -> Result<(), ConfigError> {
    if d.schema_version != 1 {
        return Err(d.error("schema_version", "supported version is 1"));
    }
    if let Some(runtime_cfg) = &d.runtime {
        if !deployment {
            return Err(d.error(
                "runtime",
                "[runtime] is a daemon deployment-only configuration section and cannot be declared by attaching applications",
            ));
        }
        let effective = runtime_cfg.resolve(&d.source)?;
        match *resolved_runtime {
            None => {
                *resolved_runtime = Some(effective);
                *runtime_source = Some(&d.source);
            }
            Some(existing) if existing != effective => {
                return Err(ConfigError {
                    source_name: d.source.clone(),
                    field: "runtime".into(),
                    reason: "conflicting [runtime] configuration".into(),
                    other: format!(
                        " (conflicts with {})",
                        runtime_source.unwrap_or("another file")
                    ),
                });
            }
            Some(_) => {}
        }
    }
    if let Some(logging) = &d.logging {
        logging.validate(&d.source)?;
        // Only daemon deployment files govern daemon-wide logging; applications
        // sharing a deployment TOML cannot alter daemon log targets or paths.
        if deployment {
            match &out.logging {
                None => {
                    out.logging = Some(logging.clone());
                    *logging_source = Some(&d.source);
                }
                Some(existing) if existing != logging => {
                    return Err(ConfigError {
                        source_name: d.source.clone(),
                        field: "logging".into(),
                        reason: "conflicting [logging] configuration".into(),
                        other: format!(
                            " (conflicts with {})",
                            logging_source.unwrap_or("another file")
                        ),
                    });
                }
                Some(_) => {}
            }
        }
    }
    if d.domains.len() > 64
        || d.services.len() > 1024
        || d.remote_services.len() > 1024
        || d.security_profiles.len() > 128
    {
        return Err(d.error("capacity", "document collection budget exceeded"));
    }
    Ok(())
}

fn compile_domain(
    domain: &Domain,
    d: &ConfigDocument,
    out: &mut EffectiveConfig,
) -> Result<(), ConfigError> {
    if domain.client_id_prefix.bounds().is_none() {
        return Err(d.error(
            "domains.client_id_prefix",
            "bits must be 0..=15 and value must fit those bits; bits=0 requires value=0",
        ));
    }
    if !(1..=86_400_000).contains(&domain.tp_reassembly_timeout_ms) {
        return Err(d.error(
            "domains.tp_reassembly_timeout_ms",
            "expected 1..=86400000 milliseconds",
        ));
    }
    if domain.tp_separation_time_us > 1_000_000 {
        return Err(d.error(
            "domains.tp_separation_time_us",
            "expected 0..=1000000 microseconds",
        ));
    }
    if domain.multicast_ttl == Some(0) {
        return Err(d.error("domains.multicast_ttl", "expected 1..=255 hops"));
    }
    if let Err(reason) = domain.tcp_keepalive.validate() {
        return Err(d.error("domains.tcp_keepalive", reason));
    }
    let buffers = domain.socket_buffers;
    for (field, size) in [
        ("udp_receive_bytes", Some(buffers.udp_receive_bytes)),
        ("udp_send_bytes", Some(buffers.udp_send_bytes)),
        ("tcp_receive_bytes", buffers.tcp_receive_bytes),
        ("tcp_send_bytes", buffers.tcp_send_bytes),
    ] {
        if size.is_some_and(|size| !(1..=i32::MAX as u32).contains(&size)) {
            return Err(d.error(
                format!("domains.socket_buffers.{field}"),
                "expected 1..=2147483647 bytes",
            ));
        }
    }
    for (field, qos) in [
        ("discovery", &domain.qos.discovery),
        ("transport", &domain.qos.transport),
        ("udp", &domain.qos.udp),
        ("tcp", &domain.qos.tcp),
    ] {
        if let Err(reason) = qos.validate() {
            return Err(d.error(format!("domains.qos.{field}"), reason));
        }
    }
    if let Some(sd) = &domain.discovery
        && sd.allowed_subscriber_addresses.iter().any(|ip| {
            (!unicast_business_address(*ip) && !ip.is_multicast())
                || ip.is_ipv4() != domain.address.is_ipv4()
                || *ip == domain.address
        })
    {
        return Err(d.error(
            "domains.discovery.allowed_subscriber_addresses",
            "expected same-family unicast or multicast addresses, excluding the provider, unspecified and broadcast addresses",
        ));
    }
    if let Some(sd) = &domain.discovery
        && (sd.bind_port() == 0
            || sd.target.port() == 0
            || !sd.target.ip().is_multicast()
            || sd.target.is_ipv4() != domain.address.is_ipv4()
            || !sd.offer.valid()
            || sd.find.as_ref().is_some_and(|timing| !timing.valid())
            || !sd.subscription.valid())
    {
        return Err(d.error(
            "domains.discovery",
            "SD target must be same-family multicast with nonzero ports; invalid endpoint or timing budget",
        ));
    }
    if domain.name.is_empty()
        || domain.name.len() > 128
        || domain.interface.len() > 64
        || domain.interface.is_empty()
        || !unicast_business_address(domain.address)
    {
        return Err(d.error("domains", "invalid interface or unicast source address"));
    }
    let mut domain = domain.clone();
    if let Some(sd) = &mut domain.discovery {
        sd.local_port = Some(sd.bind_port());
    }
    merge(
        &mut out.domains,
        domain.name.clone(),
        domain,
        d,
        "domain",
        &mut out.sources,
    )
}

fn compile_security_profile(
    p: &SecurityProfile,
    d: &ConfigDocument,
    out: &mut EffectiveConfig,
) -> Result<(), ConfigError> {
    if p.name.is_empty()
        || p.name.len() > 128
        || p.trust_file.len() > 4096
        || p.crl_file
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 4096)
        || p.server_name.as_ref().is_some_and(|v| v.len() > 253)
        || p.certificate_file.as_ref().is_some_and(|v| v.len() > 4096)
        || p.private_key_file.as_ref().is_some_and(|v| v.len() > 4096)
        || p.trust_file.is_empty()
        || p.handshake_timeout_ms == 0
        || (p.private_key_file.is_some() && p.private_key_uri.is_some())
        || p.certificate_file.is_some()
            != (p.private_key_file.is_some() || p.private_key_uri.is_some())
    {
        return Err(d.error("security_profiles", "invalid trust, identity or timeout"));
    }
    if let Some(uri) = &p.private_key_uri {
        let valid_scheme = uri.split_once(':').is_some_and(|(scheme, rest)| {
            !scheme.is_empty()
                && !rest.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        });
        if uri.is_empty()
            || uri.len() > 4096
            || uri.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
            || !valid_scheme
        {
            return Err(d.error("security_profiles", "invalid private_key_uri"));
        }
    }
    if p.openssl_providers.len() > 16
        || p.openssl_providers.iter().any(|name| {
            name.is_empty()
                || name.len() > 128
                || name.bytes().any(|b| b == 0 || b <= 0x20 || b == 0x7f)
        })
    {
        return Err(d.error("security_profiles", "invalid openssl_providers"));
    }
    if p.openssl_property_query.as_ref().is_some_and(|q| {
        q.is_empty() || q.len() > 256 || q.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
    }) {
        return Err(d.error("security_profiles", "invalid openssl_property_query"));
    }
    if !p.require_client_auth && !p.allowed_client_names.is_empty() {
        return Err(d.error(
            "security_profiles",
            "allowed_client_names requires require_client_auth = true",
        ));
    }
    if p.require_client_auth && p.certificate_file.is_none() {
        return Err(d.error(
            "security_profiles",
            "require_client_auth requires certificate_file and private_key_file or private_key_uri",
        ));
    }
    if p.allowed_client_names.len() > 256
        || p.allowed_client_names.iter().any(|name| {
            name.is_empty()
                || name.len() > 253
                || name.bytes().any(|b| b == 0 || b <= 0x20 || b == 0x7f)
        })
    {
        return Err(d.error("security_profiles", "invalid allowed_client_names"));
    }
    let mut normalized = p.clone();
    // Deduplicate providers while preserving load order.
    let mut seen_providers = BTreeSet::new();
    normalized
        .openssl_providers
        .retain(|name| seen_providers.insert(name.clone()));
    normalized.allowed_client_names.sort();
    normalized.allowed_client_names.dedup();
    merge(
        &mut out.security_profiles,
        normalized.name.clone(),
        normalized,
        d,
        "security",
        &mut out.sources,
    )
}

fn compile_provided_service(
    s: &ProvidedServiceConfig,
    d: &ConfigDocument,
    out: &mut EffectiveConfig,
) -> Result<(), ConfigError> {
    let mut s = s.clone();
    s.contract.normalize();
    validate_service(&s, out, d, false, "services")?;
    let domain = &out.domains[&s.domain];
    validate_provider(&s, domain, d)?;
    s.contract.remove_application_source_ids();
    let timing = s
        .offer_timing
        .take()
        .unwrap_or_default()
        .resolve(
            domain
                .discovery
                .as_ref()
                .map(|sd| sd.offer.clone())
                .unwrap_or_default(),
        )
        .map_err(|reason| d.error(format!("services.{:?}.offer_timing", s.key()), reason))?;
    s.multicast_groups.sort_by_key(|g| g.group);
    s.static_subscribers.sort_by_key(|s| (s.group, s.endpoint));
    // PRS_SOMEIPSD_00356 / PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422:
    // when cyclic_offer_ms == 0 (no periodic Offers in Main Phase),
    // Offer TTL must be infinite (0xFFFFFF) so consumer leases do not
    // silently expire. Otherwise finite Offer TTL must cover at least
    // one cyclic Offer interval.
    if domain.discovery.is_some() {
        if timing.cyclic_offer_ms == 0 {
            if s.ttl_seconds != someipx_wire::sd::MAX_TTL {
                return Err(d.error(
                    format!("services.{:?}.ttl_seconds", s.key()),
                    "cyclic_offer_ms = 0 requires infinite Offer TTL (ttl_seconds = 16777215 / 0xFFFFFF)",
                ));
            }
        } else if s.ttl_seconds != someipx_wire::sd::MAX_TTL
            && u64::from(s.ttl_seconds) * 1000 < timing.cyclic_offer_ms
        {
            return Err(d.error(
                format!("services.{:?}.ttl_seconds", s.key()),
                "Offer TTL must be greater than or equal to its cyclic Offer interval",
            ));
        }
    }
    merge(
        &mut out.services,
        s.key(),
        EffectiveProvidedService {
            contract: s.contract,
            offer_timing: timing,
            multicast_groups: s.multicast_groups,
            static_subscribers: s.static_subscribers,
        },
        d,
        "service",
        &mut out.sources,
    )
}

fn compile_consumed_service(
    remote: &ConsumedServiceConfig,
    d: &ConfigDocument,
    deployment: bool,
    out: &mut EffectiveConfig,
) -> Result<(), ConfigError> {
    let mut remote = remote.clone();
    remote.contract.normalize();
    let domain = out.domains.get(&remote.domain).ok_or_else(|| {
        d.error(
            format!("remote_services.{:?}.domain", remote.key()),
            "unknown domain",
        )
    })?;
    match remote.address {
        None if domain.discovery.is_none() => {
            return Err(d.error(
                "remote_services.address",
                "a static address is required when discovery is disabled",
            ));
        }
        Some(ip) if !unicast_business_address(ip) || ip.is_ipv4() != domain.address.is_ipv4() => {
            return Err(d.error("remote_services.address", "invalid remote service address"));
        }
        _ => {}
    }
    validate_service(
        &remote,
        out,
        d,
        domain.discovery.is_some(),
        "remote_services",
    )?;
    validate_consumer(&remote, domain, d)?;
    let ids = if deployment {
        &mut out.deployment_e2e_clients
    } else {
        &mut out.e2e_clients
    };
    for id in remote.methods.iter().map(|m| m.id) {
        if let Some(source) = remote.member_e2e(id).and_then(|c| c.source_id)
            && let Some(previous) = ids.insert((remote.key(), id, source), d.source.clone())
        {
            let mut error = d.error(
                "remote_services.methods.e2e.source_id",
                "duplicate E2E client source ID",
            );
            error.other = format!("; conflicts with {previous:?}");
            return Err(error);
        }
    }
    remote.contract.remove_application_source_ids();
    if let Some(sub) = &mut remote.static_subscription {
        sub.groups.sort_unstable();
    }
    merge(
        &mut out.remote_services,
        remote.key(),
        remote,
        d,
        "remote_service",
        &mut out.sources,
    )
}

fn validate_cross_service_invariants(out: &EffectiveConfig) -> Result<(), ConfigError> {
    validate_provider_consumer_e2e_consistency(out)?;
    validate_unique_static_receivers(out)?;
    let services: Vec<_> = out.services.values().collect();
    validate_distinct_instance_ports(&services, out)?;
    validate_shared_endpoint_qos(&services, out)?;
    Ok(())
}

fn validate_provider_consumer_e2e_consistency(out: &EffectiveConfig) -> Result<(), ConfigError> {
    for (key, remote) in &out.remote_services {
        if let Some(provider) = out.services.get(key) {
            for id in remote
                .methods
                .iter()
                .map(|m| m.id)
                .chain(remote.events.iter().map(|e| e.id))
            {
                let a = provider.member_e2e(id).map(|cfg| &cfg.protection);
                let b = remote.member_e2e(id).map(|cfg| &cfg.protection);
                // Delta thresholds are local receiver policy, not part of the transmitted format.
                let same = match (a, b) {
                    (Some(a), Some(b)) => {
                        let mut a = a.clone();
                        a.max_delta_counter = b.max_delta_counter;
                        a == *b
                    }
                    (None, None) => true,
                    _ => false,
                };
                if !same {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("remote_service:{key:?}")].join(", "),
                        field: format!("member {id} e2e"),
                        reason: "inconsistent E2E wire configuration".into(),
                        other: format!(
                            "; conflicts with {:?}",
                            out.sources[&format!("service:{key:?}")]
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

fn validate_unique_static_receivers(out: &EffectiveConfig) -> Result<(), ConfigError> {
    let mut static_receivers = BTreeMap::new();
    for (key, remote) in &out.remote_services {
        if let Some(sub) = &remote.static_subscription
            && let Some(previous) = static_receivers.insert(sub.local_endpoint, key)
        {
            return Err(ConfigError {
                source_name: out.sources[&format!("remote_service:{key:?}")].join(", "),
                field: "static_subscription.local_endpoint".into(),
                reason: "static receiver endpoint shared by distinct services is not supported"
                    .into(),
                other: format!(
                    "; conflicts with {previous:?} in sources {:?}",
                    out.sources[&format!("remote_service:{previous:?}")]
                ),
            });
        }
    }
    Ok(())
}

// FO PRS_SOMEIP_00163 applies to this ECU, not one IP family or domain.
// Distinct server instances of a service use distinct ports per protocol.
fn validate_distinct_instance_ports(
    services: &[&EffectiveProvidedService],
    out: &EffectiveConfig,
) -> Result<(), ConfigError> {
    let mut by_port: HashMap<(u16, bool, u16), &EffectiveProvidedService> =
        HashMap::with_capacity(services.len() * 2);
    for &service in services {
        for (is_tcp, port) in [(false, service.udp_port), (true, service.tcp_port)] {
            let Some(port) = port else { continue };
            if let Some(&first) = by_port.get(&(service.service_id, is_tcp, port)) {
                if first.instance_id != service.instance_id {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("service:{:?}", first.key())].join(", "),
                        field: format!("services.{:?}.ports", first.key()),
                        reason: "distinct provided instances share a port".into(),
                        other: format!(
                            "; conflicts with {:?} in sources {:?}",
                            service.key(),
                            out.sources[&format!("service:{:?}", service.key())]
                        ),
                    });
                }
            } else {
                by_port.insert((service.service_id, is_tcp, port), service);
            }
        }
    }
    Ok(())
}

// Distinct provided services in one domain sharing a UDP/DTLS or TCP/TLS
// endpoint must agree on its effective socket QoS.
fn validate_shared_endpoint_qos(
    services: &[&EffectiveProvidedService],
    out: &EffectiveConfig,
) -> Result<(), ConfigError> {
    let mut by_endpoint: HashMap<(&str, bool, u16), (&EffectiveProvidedService, _)> =
        HashMap::with_capacity(services.len() * 2);
    for &service in services {
        let domain = &out.domains[&service.domain];
        for (is_tcp, port, effective_qos, reason) in [
            (
                false,
                service.udp_port,
                domain.qos.udp().merge_override(service.qos),
                "shared UDP/DTLS endpoint requires identical effective QoS",
            ),
            (
                true,
                service.tcp_port,
                domain.qos.tcp().merge_override(service.qos),
                "shared TCP/TLS endpoint requires identical effective QoS",
            ),
        ] {
            let Some(port) = port else { continue };
            let key = (service.domain.as_str(), is_tcp, port);
            if let Some(&(first, first_qos)) = by_endpoint.get(&key) {
                if first_qos != effective_qos {
                    return Err(ConfigError {
                        source_name: out.sources[&format!("service:{:?}", first.key())].join(", "),
                        field: format!("services.{:?}.qos", first.key()),
                        reason: reason.into(),
                        other: format!(
                            "; conflicts with {:?} in sources {:?}",
                            service.key(),
                            out.sources[&format!("service:{:?}", service.key())]
                        ),
                    });
                }
            } else {
                by_endpoint.insert(key, (service, effective_qos));
            }
        }
    }
    Ok(())
}

fn merge<K: Ord + Clone + std::fmt::Debug, V: PartialEq>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    d: &ConfigDocument,
    kind: &str,
    sources: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), ConfigError> {
    let source_key = format!("{kind}:{key:?}");
    if let Some(old) = map.get(&key) {
        if old != &value {
            let mut e = d.error(&source_key, "conflicting definition");
            e.other = format!("; previous sources {:?}", sources.get(&source_key));
            return Err(e);
        }
    } else {
        map.insert(key, value);
    }
    sources
        .entry(source_key)
        .or_default()
        .push(d.source.clone());
    Ok(())
}

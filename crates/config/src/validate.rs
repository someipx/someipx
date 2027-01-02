//! Service, provider, and consumer contract validation.

use crate::{
    document::{ConfigDocument, ConfigError, EffectiveConfig},
    service::{
        ConsumedServiceConfig, Domain, ProvidedServiceConfig, SecurityProfile, ServiceContract,
        Transport, unicast_business_address, valid_event_id, valid_method_id, valid_service_id,
    },
};
use std::collections::BTreeSet;

pub(crate) fn validate_service(
    s: &ServiceContract,
    c: &EffectiveConfig,
    d: &ConfigDocument,
    discovered_ports: bool,
    collection: &str,
) -> Result<(), ConfigError> {
    let (security, groups) = validate_service_basics(s, c, d, collection)?;
    let mut ids = BTreeSet::new();
    validate_service_methods(s, d, security, discovered_ports, collection, &mut ids)?;
    validate_service_events(
        s,
        d,
        security,
        discovered_ports,
        collection,
        &groups,
        &mut ids,
    )?;
    validate_service_fields(s, d, collection, &groups)?;
    Ok(())
}

fn validate_service_basics<'a>(
    s: &ServiceContract,
    c: &'a EffectiveConfig,
    d: &ConfigDocument,
    collection: &str,
) -> Result<(Option<&'a SecurityProfile>, BTreeSet<u16>), ConfigError> {
    if s.domain.len() > 128 || s.security.as_ref().is_some_and(|v| v.len() > 128) {
        return Err(d.error(
            format!("{collection}.domain"),
            "service reference string budget exceeded",
        ));
    }
    let err = |reason| d.error(format!("{collection}.{:?}", s.key()), reason);
    s.qos
        .validate()
        .map_err(|reason| d.error(format!("{collection}.{:?}.qos", s.key()), reason))?;
    if s.methods.len() > 4096
        || s.events.len() > 4096
        || s.fields.len() > 1024
        || s.groups.as_deref().unwrap_or_default().len() > 1024
    {
        return Err(err("service collection budget exceeded"));
    }
    c.domains
        .get(&s.domain)
        .ok_or_else(|| err("unknown domain"))?;
    if !valid_service_id(s.service_id)
        || s.instance_id == 0
        || s.instance_id == 65535
        || s.major == 255
        || s.ttl_seconds == 0
        || s.ttl_seconds > 0xffffff
        || s.udp_port == Some(0)
        || s.tcp_port == Some(0)
    {
        return Err(err("reserved identifier, invalid port or TTL"));
    }
    let security = s
        .security
        .as_ref()
        .map(|name| {
            c.security_profiles
                .get(name)
                .ok_or_else(|| err("unknown security profile"))
        })
        .transpose()?;
    // A single endpoint cannot ambiguously accept plaintext and secure records.
    let transports: Vec<_> = s
        .methods
        .iter()
        .map(|m| &m.transport)
        .chain(s.events.iter().map(|e| &e.transport))
        .collect();
    if (transports.contains(&&Transport::Udp) && transports.contains(&&Transport::Dtls))
        || (transports.contains(&&Transport::Tcp) && transports.contains(&&Transport::Tls))
    {
        return Err(err(
            "plaintext and secure members cannot share a transport endpoint",
        ));
    }
    let groups: BTreeSet<_> = s.groups.iter().flatten().copied().collect();
    if groups.len() != s.groups.as_deref().unwrap_or_default().len()
        || groups.contains(&0)
        || groups.contains(&65535)
    {
        return Err(err("invalid or duplicate eventgroup"));
    }
    if let Some(us) = s.tp_separation_time_us {
        if us > 1_000_000 {
            return Err(d.error(
                format!("{collection}.{:?}.tp_separation_time_us", s.key()),
                "expected 0..=1000000 microseconds",
            ));
        }
        let has_datagram_member = s
            .methods
            .iter()
            .any(|m| matches!(m.transport, Transport::Udp | Transport::Dtls))
            || s.events
                .iter()
                .any(|e| matches!(e.transport, Transport::Udp | Transport::Dtls));
        let has_any_member = !s.methods.is_empty() || !s.events.is_empty();
        if !has_datagram_member && (has_any_member || s.udp_port.is_none()) {
            return Err(d.error(
                format!("{collection}.{:?}.tp_separation_time_us", s.key()),
                "tp_separation_time_us is only valid for services with UDP/DTLS members (PRS_SOMEIP_00731)",
            ));
        }
    }
    Ok((security, groups))
}

fn validate_member_tp_separation(
    us: Option<u32>,
    transport: &Transport,
    field_path: impl FnOnce() -> String,
    d: &ConfigDocument,
) -> Result<(), ConfigError> {
    if let Some(us) = us {
        if us > 1_000_000 {
            return Err(d.error(field_path(), "expected 0..=1000000 microseconds"));
        }
        if !matches!(transport, Transport::Udp | Transport::Dtls) {
            return Err(d.error(
                field_path(),
                "tp_separation_time_us is only valid for UDP/DTLS members (PRS_SOMEIP_00731)",
            ));
        }
    }
    Ok(())
}

fn validate_service_methods(
    s: &ServiceContract,
    d: &ConfigDocument,
    security: Option<&SecurityProfile>,
    discovered_ports: bool,
    collection: &str,
    ids: &mut BTreeSet<u16>,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("{collection}.{:?}", s.key()), reason);
    for m in &s.methods {
        if !valid_method_id(m.id) || !ids.insert(m.id) {
            return Err(err("invalid or duplicate method ID"));
        }
        validate_member_tp_separation(
            m.tp_separation_time_us,
            &m.transport,
            || {
                format!(
                    "{collection}.{:?}.methods.{}.tp_separation_time_us",
                    s.key(),
                    m.id
                )
            },
            d,
        )?;
        if let Some(e) = &m.e2e {
            e.validate(false, collection == "remote_services")
                .map_err(err)?;
        }
        validate_transport(&m.transport, s, security, discovered_ports).map_err(err)?;
    }
    Ok(())
}

fn validate_service_events(
    s: &ServiceContract,
    d: &ConfigDocument,
    security: Option<&SecurityProfile>,
    discovered_ports: bool,
    collection: &str,
    groups: &BTreeSet<u16>,
    ids: &mut BTreeSet<u16>,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("{collection}.{:?}", s.key()), reason);
    for e in &s.events {
        if !valid_event_id(e.id)
            || !ids.insert(e.id)
            || e.groups.is_empty()
            || e.groups.len() > 1024
            || e.groups.iter().any(|g| !groups.contains(g))
            || e.groups.iter().copied().collect::<BTreeSet<_>>().len() != e.groups.len()
        {
            return Err(err("invalid event ID or eventgroup reference"));
        }
        validate_member_tp_separation(
            e.tp_separation_time_us,
            &e.transport,
            || {
                format!(
                    "{collection}.{:?}.events.{}.tp_separation_time_us",
                    s.key(),
                    e.id
                )
            },
            d,
        )?;
        if let Some(c) = &e.e2e {
            c.validate(true, collection == "remote_services")
                .map_err(err)?;
        }
        validate_transport(&e.transport, s, security, discovered_ports).map_err(err)?;
    }
    Ok(())
}

fn validate_service_fields(
    s: &ServiceContract,
    d: &ConfigDocument,
    collection: &str,
    groups: &BTreeSet<u16>,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("{collection}.{:?}", s.key()), reason);
    let mut field_names = BTreeSet::new();
    let mut field_ids = BTreeSet::new();
    for f in &s.fields {
        if let Some(c) = &f.e2e {
            c.validate(f.notifier.is_some(), collection == "remote_services")
                .map_err(err)?;
            if s.methods
                .iter()
                .any(|m| [f.getter, f.setter].contains(&Some(m.id)) && m.e2e.is_some())
                || s.events
                    .iter()
                    .any(|e| Some(e.id) == f.notifier && e.e2e.is_some())
            {
                return Err(err(
                    "declare Field E2E either on the Field or on its members",
                ));
            }
        }
        if f.name
            .as_ref()
            .is_some_and(|name| name.is_empty() || name.len() > 128 || !field_names.insert(name))
            || [f.getter, f.setter, f.notifier].iter().all(Option::is_none)
        {
            return Err(err("invalid Field definition"));
        }
        for id in [f.getter, f.setter].into_iter().flatten() {
            if !field_ids.insert(id) || !s.methods.iter().any(|m| m.id == id && !m.fire_and_forget)
            {
                return Err(err("Field accessor must reference a unique RR method"));
            }
        }
        if let Some(id) = f.notifier
            && (!field_ids.insert(id) || !s.events.iter().any(|e| e.id == id))
        {
            return Err(err("Field notifier must reference a unique event"));
        }
    }
    // PRS_SOMEIP_00365: a Field notifier is itself a declared event.
    let referenced: BTreeSet<_> = s
        .events
        .iter()
        .flat_map(|e| e.groups.iter().copied())
        .collect();
    if let Some(empty) = groups.difference(&referenced).next() {
        return Err(d.error(
            format!("{collection}.{:?}.groups", s.key()),
            format!("eventgroup {empty} must contain at least one event or Field notifier"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_provider(
    s: &ProvidedServiceConfig,
    domain: &Domain,
    d: &ConfigDocument,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("services.{:?}", s.key()), reason);
    let groups = s.groups.as_deref().unwrap_or_default();
    if s.static_subscribers.len() > 4096 || s.multicast_groups.len() > 1024 {
        return Err(err("service collection budget exceeded"));
    }
    let mut static_targets = BTreeSet::new();
    let mut static_peers = BTreeSet::new();
    for subscriber in &s.static_subscribers {
        if !groups.contains(&subscriber.group)
            || !static_targets.insert((subscriber.group, subscriber.endpoint))
            || subscriber.sd_peer.is_some_and(|peer| {
                !static_peers.insert((subscriber.group, peer))
                    || peer.port() == 0
                    || peer.is_ipv4() != domain.address.is_ipv4()
                    || !unicast_business_address(peer.ip())
            })
            || subscriber.endpoint.port() == 0
            || subscriber.endpoint.is_ipv4() != domain.address.is_ipv4()
            || subscriber.endpoint.ip().is_unspecified()
            || s.events
                .iter()
                .filter(|e| e.groups.contains(&subscriber.group))
                .any(|e| e.transport != Transport::Udp)
        {
            return Err(err(
                "static subscribers require known UDP group, concrete same-family target, and unique same-family unicast SD peer with nonzero port",
            ));
        }
    }
    let mut multicast_ids = BTreeSet::new();
    for m in &s.multicast_groups {
        if !groups.contains(&m.group)
            || !s
                .events
                .iter()
                .any(|e| e.groups.contains(&m.group) && e.transport == Transport::Udp)
            || !multicast_ids.insert(m.group)
            || m.endpoint.is_ipv4() != domain.address.is_ipv4()
            || !m.endpoint.ip().is_multicast()
            || m.endpoint.port() == 0
            || s.events
                .iter()
                .filter(|e| e.groups.contains(&m.group))
                .any(|e| e.transport == Transport::Dtls)
        {
            return Err(err(
                "invalid multicast eventgroup: requires unique known group, multicast endpoint matching the domain address family, UDP members",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_consumer(
    s: &ConsumedServiceConfig,
    domain: &Domain,
    d: &ConfigDocument,
) -> Result<(), ConfigError> {
    let err = |reason| d.error(format!("remote_services.{:?}", s.key()), reason);
    let groups = s.groups.as_deref().unwrap_or_default();
    if s.address.is_none() && s.static_subscription.is_some() {
        return Err(err("static subscription requires the provider address"));
    }
    if s.static_subscription.is_some() && s.udp_port.is_none() {
        return Err(err("static subscription requires the provider UDP port"));
    }
    if let Some(subscription) = &s.static_subscription
        && (subscription.groups.is_empty()
            || subscription
                .groups
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .len()
                != subscription.groups.len()
            || (!subscription.local_endpoint.ip().is_multicast()
                && subscription.local_endpoint.ip() != domain.address)
            || subscription.local_endpoint.port() == 0
            || subscription.local_endpoint.is_ipv4() != domain.address.is_ipv4()
            || subscription.local_endpoint.ip().is_unspecified()
            || subscription.groups.iter().any(|g| !groups.contains(g))
            || s.events
                .iter()
                .filter(|e| e.groups.iter().any(|g| subscription.groups.contains(g)))
                .any(|e| e.transport != Transport::Udp))
    {
        return Err(err(
            "static subscription requires UDP groups and concrete local endpoint matching the domain address family",
        ));
    }
    Ok(())
}

fn validate_transport(
    t: &Transport,
    s: &ServiceContract,
    sec: Option<&SecurityProfile>,
    discovered_ports: bool,
) -> Result<(), &'static str> {
    let udp = matches!(t, Transport::Udp | Transport::Dtls);
    if !discovered_ports && ((udp && s.udp_port.is_none()) || (!udp && s.tcp_port.is_none())) {
        return Err("missing transport port");
    }
    if matches!(t, Transport::Tls | Transport::Dtls) && sec.is_none() {
        return Err("secure transport requires security profile");
    }
    Ok(())
}

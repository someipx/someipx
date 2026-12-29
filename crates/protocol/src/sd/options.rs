//! Pure SOME/IP-SD option validation, sender resolution, and endpoint helpers.
//!
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.

use someipx_wire::Error as WireError;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{Entry, OptionValue, Packet, entry_type, option_type};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

/// Scope a link-local IPv6 address to `interface_index`; leave all other addresses unscoped.
#[inline]
pub fn scope_endpoint(ip: IpAddr, port: u16, interface_index: u32) -> SocketAddr {
    let mut addr = SocketAddr::new(ip, port);
    if let SocketAddr::V6(v6) = &mut addr
        && v6.ip().is_unicast_link_local()
    {
        v6.set_scope_id(interface_index);
    }
    addr
}

/// PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00231: validate each Entry's two runs,
/// discard unsupported discardable Options, and collapse redundancy.
pub fn entry_options(packet: &Packet, e: &Entry) -> Result<Vec<OptionValue>, WireError> {
    let mut out: Vec<OptionValue> = Vec::new();
    for (index, count) in [
        (e.first_option, e.first_count),
        (e.second_option, e.second_count),
    ] {
        // PRS_SOMEIPSD_00342, PRS_SOMEIPSD_00834: an empty run ignores
        // even a nonzero index.
        if count == 0 {
            continue;
        }
        // PRS_SOMEIPSD_00341: each run is index plus count, not a byte offset.
        let run = packet
            .options
            .get(index as usize..index as usize + count as usize)
            .ok_or(WireError::InvalidOption)?;
        for option in run {
            // PRS_SOMEIPSD_00857, PRS_SOMEIPSD_00859: never business endpoints.
            if matches!(
                option.kind,
                option_type::IPV4_SD_ENDPOINT | option_type::IPV6_SD_ENDPOINT
            ) {
                continue;
            }
            let endpoint = matches!(
                option.kind,
                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
            );
            let multicast = matches!(
                option.kind,
                option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
            );
            // PRS_SOMEIPSD_00529, PRS_SOMEIPSD_00232: Find ignores these
            // Options without interpreting their endpoint contents.
            if e.kind == entry_type::FIND_SERVICE && (endpoint || multicast) {
                continue;
            }
            if option.kind == option_type::CONFIGURATION {
                // PRS_SOMEIPSD_00497/00498 and 00583: Configuration is
                // supported for every Entry role. The service does not use
                // its arbitrary strings for routing (00231), but malformed
                // strings still fail the Entry's checks (00130). Decode each
                // Option separately: 00844 forbids merging conflicting keys.
                option.configuration_items()?;
                continue;
            }
            // PRS_SOMEIPSD_00231: unsupported received Options may be
            // discarded only when their discardable flag is set.
            let discardable = option.data.first().is_some_and(|flag| flag & 0x80 != 0);
            // Other extension Options are not interpreted by this product.
            if !endpoint && !multicast {
                if discardable {
                    continue;
                }
                return Err(WireError::InvalidOption);
            }
            // PRS_SOMEIPSD_00583: allowed Options depend on Entry role.
            let allowed = match e.kind {
                entry_type::OFFER_SERVICE => endpoint,
                entry_type::SUBSCRIBE_EVENTGROUP => endpoint || multicast,
                entry_type::SUBSCRIBE_EVENTGROUP_ACK => multicast && e.ttl != 0,
                _ => false,
            };
            if !allowed {
                if discardable {
                    continue;
                }
                return Err(WireError::InvalidOption);
            }
            let (ip, port, protocol) = option.endpoint()?;
            if port == 0
                || !matches!(protocol, ip_protocol::TCP | ip_protocol::UDP)
                || ip.is_unspecified()
                || (multicast && (!ip.is_multicast() || protocol != ip_protocol::UDP))
                || (endpoint
                    && (ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())))
            {
                return Err(WireError::InvalidOption);
            }
            let mut redundant = false;
            for previous in &out {
                let old = previous.endpoint()?;
                if previous.kind == option.kind && (multicast || old.2 == protocol) {
                    if old != (ip, port, protocol) {
                        return Err(WireError::InvalidOption);
                    }
                    redundant = true;
                }
            }
            if !redundant {
                out.push(option.clone());
            }
        }
    }
    // PRS_SOMEIPSD_00583: count distinct, non-discarded Options across both
    // IP families/runs after redundant Options have been removed.
    let endpoints = out
        .iter()
        .filter(|option| {
            matches!(
                option.kind,
                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
            )
        })
        .count();
    let multicast = out.len() - endpoints;
    if endpoints > 2 || multicast > 1 {
        return Err(WireError::InvalidOption);
    }
    // PRS_SOMEIPSD_00387: both runs describe one IP family, with at most one
    // endpoint per transport. IPv4/IPv6 cannot be combined to evade conflicts
    // between two UDP (or two TCP) endpoints.
    if matches!(
        e.kind,
        entry_type::OFFER_SERVICE | entry_type::SUBSCRIBE_EVENTGROUP
    ) {
        let mut family = None;
        let mut protocols = BTreeSet::new();
        for option in &out {
            let (ip, _, protocol) = option.endpoint()?;
            if family
                .replace(ip.is_ipv4())
                .is_some_and(|v4| v4 != ip.is_ipv4())
            {
                return Err(WireError::InvalidOption);
            }
            if matches!(
                option.kind,
                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
            ) && !protocols.insert(protocol)
            {
                return Err(WireError::InvalidOption);
            }
        }
    }
    // PRS_SOMEIPSD_00357: Offer must reference a reachable service endpoint.
    if e.kind == entry_type::OFFER_SERVICE && out.is_empty() {
        return Err(WireError::InvalidOption);
    }
    Ok(out)
}

/// PRS_SOMEIPSD_00549, PRS_SOMEIPSD_00556: first, same-IP-family SD Endpoint
/// Option identifies the reply/reboot relationship independently of Entries.
pub fn resolve_sender(packet: &Packet, source: SocketAddr, interface: u32) -> SocketAddr {
    // PRS_SOMEIPSD_00854, PRS_SOMEIPSD_00855: only the first Option.
    // PRS_SOMEIPSD_00856, PRS_SOMEIPSD_00860: only the received IP family.
    packet
        .options
        .first()
        .filter(|option| {
            option.kind
                == if source.is_ipv4() {
                    option_type::IPV4_SD_ENDPOINT
                } else {
                    option_type::IPV6_SD_ENDPOINT
                }
        })
        .and_then(|option| option.endpoint().ok())
        .filter(|(ip, port, protocol)| {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
                && *port != 0
                && *protocol == ip_protocol::UDP
        })
        .map_or(source, |(ip, port, _)| {
            let mut endpoint = SocketAddr::new(ip, port);
            if let SocketAddr::V6(address) = &mut endpoint
                && address.ip().is_unicast_link_local()
            {
                // The Option has no zone on the wire. Preserve the receive
                // interface so adding this Option cannot split one peer's
                // Session/Reboot history into scoped and unscoped peers.
                let zone = match source {
                    SocketAddr::V6(source) if source.scope_id() != 0 => source.scope_id(),
                    _ => interface,
                };
                address.set_scope_id(zone);
            }
            endpoint
        })
}

/// Select the client's regular notification delivery options.
///
/// A client's multicast destination carries regular UDP events while its
/// ordinary UDP endpoint remains available for unicast Field initial values.
pub fn client_delivery(endpoints: &[OptionValue]) -> Vec<OptionValue> {
    let multicast = endpoints.iter().any(|option| {
        matches!(
            option.kind,
            option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
        )
    });
    endpoints
        .iter()
        .filter(|option| {
            !multicast
                || !matches!(
                    option.kind,
                    option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                )
                || option
                    .endpoint()
                    .is_ok_and(|(_, _, protocol)| protocol != ip_protocol::UDP)
        })
        .cloned()
        .collect()
}

//! Retained socket preparation: failed configuration leaves the old pool intact.
use someipx_config::{EffectiveConfig, SocketBufferSizes, SocketBuffers, Transport};
use std::{
    collections::BTreeMap,
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{Mutex, OnceLock},
};
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Udp,
    Dtls,
    Tcp,
    Tls,
    Discovery,
    StaticReceiver,
}
impl Kind {
    fn buffers(self, config: SocketBuffers) -> SocketBufferSizes {
        match self {
            Self::Tcp | Self::Tls => config.tcp(),
            Self::Udp | Self::Dtls | Self::StaticReceiver => config.udp(),
            Self::Discovery => SocketBufferSizes::default(),
        }
    }
}
enum Endpoint {
    Udp(UdpSocket),
    Discovery(someipx_transport::datagram::DatagramSocket),
    Tcp(TcpListener),
}
impl Endpoint {
    #[cfg(target_os = "macos")]
    fn matches_interface(&self, address: SocketAddr, interface: &str) -> bool {
        if let Self::Discovery(socket) = self {
            return someipx_platform::interface_index(interface)
                .ok()
                .is_some_and(|index| socket.bound_to_interface(index).unwrap_or(false));
        }
        let bound = match self {
            Self::Discovery(_) => unreachable!(),
            Self::Udp(socket) => someipx_platform::macos_bound_interface(socket, address),
            Self::Tcp(socket) => someipx_platform::macos_bound_interface(socket, address),
        };
        bound
            .ok()
            .flatten()
            .map(std::num::NonZeroU32::get)
            .zip(someipx_platform::interface_index(interface).ok())
            .is_some_and(|(bound, expected)| bound == expected)
    }
    fn duplicate(&self) -> io::Result<Self> {
        match self {
            Self::Udp(s) => Ok(Self::Udp(s.try_clone()?)),
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
            Self::Discovery(socket) => socket
                .try_clone()
                .map(Self::Discovery)
                .map_err(transport_error),
        }
    }
}
struct Prepared {
    endpoint: Endpoint,
    buffers: SocketBufferSizes,
    interface: String,
    address: std::net::IpAddr,
    network_generation: u64,
    epoch: u64,
}
impl Prepared {
    fn duplicate(&self) -> io::Result<Self> {
        Ok(Self {
            endpoint: self.endpoint.duplicate()?,
            buffers: self.buffers,
            interface: self.interface.clone(),
            address: self.address,
            network_generation: self.network_generation,
            epoch: self.epoch,
        })
    }
    fn current(&self) -> bool {
        crate::host::network_generation(&self.interface, self.address)
            == Some(self.network_generation)
    }
    fn matches_network(
        &self,
        snapshot: &crate::host::NetworkSnapshot,
        domain: &someipx_config::Domain,
    ) -> bool {
        self.interface == domain.interface
            && self.address == domain.address
            && snapshot.generation(&domain.interface, domain.address)
                == Some(self.network_generation)
    }
    #[cfg(target_os = "macos")]
    fn matches_interface(&self, address: SocketAddr, interface: &str) -> bool {
        self.endpoint.matches_interface(address, interface)
    }
}
type Pool = BTreeMap<(SocketAddr, Kind), Prepared>;
fn pool() -> &'static Mutex<Pool> {
    static POOL: OnceLock<Mutex<Pool>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(BTreeMap::new()))
}
pub fn generation(addr: SocketAddr, udp: bool, secure: bool) -> Option<u64> {
    let kind = match (udp, secure) {
        (true, false) => Kind::Udp,
        (true, true) => Kind::Dtls,
        (false, false) => Kind::Tcp,
        (false, true) => Kind::Tls,
    };
    pool()
        .lock()
        .unwrap()
        .get(&(addr, kind))
        .filter(|entry| entry.current())
        .map(|entry| entry.epoch)
}
#[derive(Clone)]
pub struct SecurityContexts {
    pub definition: someipx_config::SecurityProfile,
    pub context_generation: u64,
    input_bytes: usize,
    certificate_count: usize,
    pub tls_client: someipx_platform::async_security::ClientContext,
    pub tls_server: Option<someipx_platform::async_security::ServerContext>,
    #[cfg(unix)]
    pub dtls_client: someipx_platform::async_dtls::Context,
    #[cfg(unix)]
    pub dtls_server: Option<someipx_platform::async_dtls::Context>,
}
fn profile_cache() -> &'static Mutex<BTreeMap<String, SecurityContexts>> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, SecurityContexts>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}
fn binding_changes_sender() -> &'static tokio::sync::watch::Sender<u64> {
    static CHANGES: OnceLock<tokio::sync::watch::Sender<u64>> = OnceLock::new();
    CHANGES.get_or_init(|| tokio::sync::watch::channel(0).0)
}
pub(crate) fn binding_changes() -> tokio::sync::watch::Receiver<u64> {
    binding_changes_sender().subscribe()
}
/// Wake on actual network observations or prepared endpoint/context changes.
/// Callers still decide validity from their precise captured identities.
pub(crate) async fn wait_invalidated(current: impl Fn() -> bool) {
    let mut network = crate::host::changes();
    let mut prepared = binding_changes();
    loop {
        if !current() {
            return;
        }
        tokio::select! { _ = network.changed() => {}, _ = prepared.changed() => {} }
    }
}
impl SecurityContexts {
    pub fn current(&self) -> bool {
        profile_cache()
            .lock()
            .unwrap()
            .get(&self.definition.name)
            .is_some_and(|current| current.context_generation == self.context_generation)
    }
}
pub fn security_profile(
    definition: &someipx_config::SecurityProfile,
) -> io::Result<SecurityContexts> {
    profile_cache()
        .lock()
        .unwrap()
        .get(&definition.name)
        .filter(|context| context.definition == *definition)
        .cloned()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "security context not prepared for this profile",
            )
        })
}
fn build_profiles(config: &EffectiveConfig) -> io::Result<BTreeMap<String, SecurityContexts>> {
    use someipx_platform::security_material::{
        IdentityMaterial, MAX_SECURITY_FILE_BYTES, MAX_SECURITY_SETUP_BYTES,
        MAX_SECURITY_SETUP_CERTIFICATES, TrustMaterial,
    };
    let previous = profile_cache().lock().unwrap().clone();
    let mut contexts = BTreeMap::new();
    let mut bytes = 0usize;
    let mut certificates = 0usize;
    let read = |path: &str, used: &mut usize| -> io::Result<Vec<u8>> {
        let remaining = MAX_SECURITY_SETUP_BYTES.saturating_sub(*used);
        if remaining == 0 {
            return Err(invalid("security setup exceeds 32 MiB input budget"));
        }
        let data =
            someipx_config::read_bounded_regular_file(path, MAX_SECURITY_FILE_BYTES.min(remaining))
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("security setup (4 MiB per file, 32 MiB total): {error}"),
                    )
                })?;
        *used += data.len();
        Ok(data)
    };
    for (name, p) in &config.security_profiles {
        if let Some(contexts_for_profile) = previous
            .get(name)
            .filter(|existing| existing.definition == *p)
        {
            if contexts_for_profile.input_bytes > MAX_SECURITY_SETUP_BYTES.saturating_sub(bytes) {
                return Err(invalid("security setup exceeds 32 MiB input budget"));
            }
            bytes += contexts_for_profile.input_bytes;
            certificates += contexts_for_profile.certificate_count;
            if certificates > MAX_SECURITY_SETUP_CERTIFICATES {
                return Err(invalid("security setup exceeds 4096 certificate budget"));
            }
            contexts.insert(name.clone(), contexts_for_profile.clone());
            continue;
        }
        let start_bytes = bytes;
        let crl = p
            .crl_file
            .as_deref()
            .map(|path| read(path, &mut bytes))
            .transpose()?;
        let trust = TrustMaterial::from_pem(&read(&p.trust_file, &mut bytes)?, crl.as_deref())?;
        let identity = match (&p.certificate_file, &p.private_key_file) {
            (Some(cert), Some(key)) => Some(IdentityMaterial::from_pem(
                &read(cert, &mut bytes)?,
                &read(key, &mut bytes)?,
            )?),
            _ => None,
        };
        let certificate_count = trust.certificate_count()
            + identity
                .as_ref()
                .map_or(0, IdentityMaterial::certificate_count);
        certificates += certificate_count;
        if certificates > MAX_SECURITY_SETUP_CERTIFICATES {
            return Err(invalid("security setup exceeds 4096 certificate budget"));
        }
        let tls_client = someipx_platform::async_security::client_context(&trust)?;
        let tls_server = identity
            .as_ref()
            .map(someipx_platform::security::tls_acceptor)
            .transpose()?;
        #[cfg(unix)]
        let dtls_client = someipx_platform::async_dtls::client_context(&trust)?;
        #[cfg(unix)]
        let dtls_server = identity
            .as_ref()
            .map(someipx_platform::async_dtls::server_context)
            .transpose()?;
        static NEXT_CONTEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let context_generation = NEXT_CONTEXT
            .try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |next| next.checked_add(1),
            )
            .map_err(|_| io::Error::other("security context generation exhausted"))?;
        contexts.insert(
            name.clone(),
            SecurityContexts {
                definition: p.clone(),
                context_generation,
                input_bytes: bytes - start_bytes,
                certificate_count,
                tls_client,
                tls_server,
                #[cfg(unix)]
                dtls_client,
                #[cfg(unix)]
                dtls_server,
            },
        );
    }
    Ok(contexts)
}
fn transport_error(error: someipx_transport::Error) -> io::Error {
    match error {
        someipx_transport::Error::Io(error) => error,
        error => io::Error::other(error.to_string()),
    }
}
fn invalid(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s)
}
pub fn prepare(config: &EffectiveConfig) -> io::Result<()> {
    let profiles = build_profiles(config)?;
    let snapshot = crate::host::sample_interfaces()?;
    prepare_endpoints(config, &snapshot, profiles, false).map(|_| ())
}
/// Reconcile network changes on the configuration thread without reloading
/// certificate files or changing the application's configuration ownership.
pub fn refresh(
    config: &EffectiveConfig,
    snapshot: &crate::host::NetworkSnapshot,
) -> io::Result<Vec<(SocketAddr, io::ErrorKind)>> {
    let profiles = profile_cache().lock().unwrap().clone();
    prepare_endpoints(config, snapshot, profiles, true)
}
fn prepare_endpoints(
    config: &EffectiveConfig,
    snapshot: &crate::host::NetworkSnapshot,
    profiles: BTreeMap<String, SecurityContexts>,
    refreshing: bool,
) -> io::Result<Vec<(SocketAddr, io::ErrorKind)>> {
    let interfaces = &snapshot.interfaces;
    // Config worker serializes preparation and refresh. A valid local address
    // may be absent while offline; keep its declaration, not a failed bind.
    let mut online = BTreeMap::new();
    let mut present = BTreeMap::new();
    for domain in config.domains.values() {
        let exists = someipx_platform::interface_index(&domain.interface).is_ok();
        if !exists && !refreshing {
            return Err(invalid("network domain interface does not exist"));
        }
        present.insert(&domain.name, exists);
        online.insert(
            domain.name.clone(),
            interfaces
                .iter()
                .any(|i| i.interface == domain.interface && i.address == domain.address && i.up),
        );
    }
    let mut next = Pool::new();
    static NEXT_EPOCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mut desired = BTreeMap::new();
    let mut discovery_groups = BTreeMap::new();
    let mut identities = BTreeMap::new();
    let mut domains = BTreeMap::new();
    for service in config.services.values() {
        let domain = config
            .domains
            .get(&service.domain)
            .ok_or_else(|| invalid("missing endpoint domain"))?;
        if !present[&domain.name] {
            continue;
        }
        for endpoint in service
            .static_subscribers
            .iter()
            .flat_map(|s| std::iter::once(s.endpoint).chain(s.sd_peer))
            .chain(service.multicast_groups.iter().map(|g| g.endpoint))
        {
            someipx_platform::scope_socket_addr(endpoint, &domain.interface)?;
        }
        for transport in service
            .methods
            .iter()
            .map(|m| &m.transport)
            .chain(service.events.iter().map(|e| &e.transport))
        {
            let (kind, port) = match transport {
                Transport::Udp => (Kind::Udp, service.udp_port),
                Transport::Dtls => (Kind::Dtls, service.udp_port),
                Transport::Tcp => (Kind::Tcp, service.tcp_port),
                Transport::Tls => (Kind::Tls, service.tcp_port),
            };
            let addr = someipx_platform::scope_socket_addr(
                SocketAddr::new(
                    domain.address,
                    port.ok_or_else(|| invalid("missing endpoint port"))?,
                ),
                &domain.interface,
            )?;
            if let Some(previous) = domains.insert((addr, kind), &domain.name)
                && previous != &domain.name
            {
                return Err(invalid(
                    "distinct network domains cannot share an undifferentiated local endpoint",
                ));
            }
            if matches!(kind, Kind::Tls | Kind::Dtls) {
                let profile = service
                    .security
                    .as_ref()
                    .and_then(|n| config.security_profiles.get(n))
                    .ok_or_else(|| invalid("missing endpoint security profile"))?;
                if let Some(previous) = identities.insert((addr, kind), profile)
                    && previous != profile
                {
                    return Err(invalid(
                        "shared secure endpoint requires identical security profile",
                    ));
                }
                if profiles
                    .get(&profile.name)
                    .and_then(|c| c.tls_server.as_ref())
                    .is_none()
                {
                    return Err(invalid("server identity missing"));
                }
            }
            desired.insert((addr, kind), false);
        }
    }
    for domain in config.domains.values() {
        if !present[&domain.name] {
            continue;
        }
        if let Some(sd) = &domain.discovery {
            let address = someipx_platform::scope_socket_addr(
                SocketAddr::new(domain.address, sd.bind_port()),
                &domain.interface,
            )?;
            someipx_platform::scope_socket_addr(sd.target, &domain.interface)?;
            if let Some(previous) = domains.insert((address, Kind::Discovery), &domain.name)
                && previous != &domain.name
            {
                return Err(invalid(
                    "distinct network domains cannot share an undifferentiated SD endpoint",
                ));
            }
            desired.insert((address, Kind::Discovery), sd.target.ip().is_multicast());
            discovery_groups.insert(address, sd.target.ip());
        }
    }
    for remote in config.remote_services.values() {
        if let Some(sub) = &remote.static_subscription {
            let domain = &config.domains[&remote.domain];
            if !present[&domain.name] {
                continue;
            }
            let address =
                someipx_platform::scope_socket_addr(sub.local_endpoint, &domain.interface)?;
            domains.insert((address, Kind::StaticReceiver), &domain.name);
            desired.insert(
                (address, Kind::StaticReceiver),
                sub.local_endpoint.ip().is_multicast(),
            );
        }
    }
    // Network changes are not configuration transactions. Withdraw known
    // offline endpoints even if another domain cannot be rebound yet.
    if refreshing {
        pool().lock().unwrap().retain(|key, endpoint| {
            if !desired.contains_key(key) || !online[domains[key]] {
                return false;
            }
            if !endpoint.matches_network(snapshot, &config.domains[domains[key]]) {
                return false;
            }
            #[cfg(target_os = "macos")]
            {
                endpoint.matches_interface(key.0, &config.domains[domains[key]].interface)
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = endpoint;
                true
            }
        });
    }
    let current: Pool = pool()
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| Ok((*k, v.duplicate()?)))
        .collect::<io::Result<_>>()?;
    let mut endpoint_kinds = BTreeMap::new();
    let mut failures = Vec::new();
    for ((addr, kind), multicast) in desired {
        // A transport cannot silently alias plaintext, secure, or discovery sockets.
        let datagram = matches!(
            kind,
            Kind::Udp | Kind::Dtls | Kind::Discovery | Kind::StaticReceiver
        );
        if endpoint_kinds.insert((addr, datagram), kind).is_some() {
            return Err(invalid("incompatible endpoint kinds share address"));
        }
        if !online[domains[&(addr, kind)]] {
            continue;
        }
        let domain = &config.domains[domains[&(addr, kind)]];
        let interface = &domain.interface;
        let buffers = kind.buffers(domain.socket_buffers);
        let existing = current
            .get(&(addr, kind))
            .filter(|entry| entry.matches_network(snapshot, domain));
        #[cfg(target_os = "macos")]
        let existing = existing.filter(|endpoint| endpoint.matches_interface(addr, interface));
        let bind = || -> io::Result<Endpoint> {
            let endpoint = if let Some(existing) = existing {
                // Cloned descriptors share kernel options. Never modify a
                // published socket while validating a new configuration.
                if existing.buffers != buffers {
                    return Err(invalid("active endpoint socket buffers cannot change"));
                }
                if let Endpoint::Discovery(socket) = &existing.endpoint
                    && socket.group() != discovery_groups.get(&addr).copied()
                {
                    Endpoint::Discovery(
                        socket
                            .with_group(discovery_groups.get(&addr).copied())
                            .map_err(transport_error)?,
                    )
                } else {
                    existing.endpoint.duplicate()?
                }
            } else {
                match kind {
                    Kind::Tcp | Kind::Tls => {
                        Endpoint::Tcp(someipx_platform::bind_domain_tcp(addr, interface, buffers)?)
                    }
                    Kind::Udp => {
                        Endpoint::Udp(someipx_platform::bind_domain_udp(addr, interface, buffers)?)
                    }
                    Kind::StaticReceiver if multicast => {
                        let socket =
                            someipx_platform::bind_multicast_udp(addr, interface, buffers)?;
                        let domain = config
                            .remote_services
                            .values()
                            .find(|r| {
                                r.static_subscription.as_ref().is_some_and(|s| {
                                    config.domains.get(&r.domain).is_some_and(|d| {
                                        someipx_platform::scope_socket_addr(
                                            s.local_endpoint,
                                            &d.interface,
                                        )
                                        .ok()
                                            == Some(addr)
                                    })
                                })
                            })
                            .and_then(|r| config.domains.get(&r.domain))
                            .ok_or_else(|| invalid("static multicast domain missing"))?;
                        someipx_platform::join_multicast_group(
                            &socket,
                            addr.ip(),
                            someipx_platform::scope_socket_addr(
                                SocketAddr::new(domain.address, 0),
                                &domain.interface,
                            )?,
                        )?;
                        Endpoint::Udp(socket)
                    }
                    Kind::Discovery => Endpoint::Discovery(
                        someipx_transport::datagram::DatagramSocket::prepare(
                            addr,
                            discovery_groups.get(&addr).copied(),
                            someipx_platform::interface_index(interface)?,
                        )
                        .map_err(transport_error)?,
                    ),
                    Kind::StaticReceiver => Endpoint::Udp(someipx_platform::bind_reusable_udp(
                        addr, interface, buffers,
                    )?),
                    Kind::Dtls => {
                        #[cfg(unix)]
                        {
                            Endpoint::Udp(someipx_platform::bind_reusable_udp(
                                addr, interface, buffers,
                            )?)
                        }
                        #[cfg(not(unix))]
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::Unsupported,
                                "DTLS listener unavailable on this platform",
                            ));
                        }
                    }
                }
            };
            Ok(endpoint)
        };
        let endpoint = match bind() {
            Ok(endpoint) => endpoint,
            Err(error)
                if error.kind() == io::ErrorKind::AddrNotAvailable
                    && (refreshing || kind != Kind::Discovery) =>
            {
                // The interface can change between enumeration and bind.
                failures.push((addr, error.kind()));
                continue;
            }
            Err(error) if refreshing => {
                failures.push((addr, error.kind()));
                continue;
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("endpoint {addr}: {error}"),
                ));
            }
        };
        let existing = existing.filter(|entry| match &entry.endpoint {
            Endpoint::Discovery(socket) => socket.group() == discovery_groups.get(&addr).copied(),
            _ => true,
        });
        let epoch = match existing {
            Some(entry) => entry.epoch,
            None => NEXT_EPOCH
                .try_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |next| next.checked_add(1),
                )
                .map_err(|_| io::Error::other("endpoint generation exhausted"))?,
        };
        next.insert(
            (addr, kind),
            Prepared {
                endpoint,
                buffers,
                epoch,
                interface: domain.interface.clone(),
                address: domain.address,
                network_generation: snapshot
                    .generation(&domain.interface, domain.address)
                    .ok_or_else(|| invalid("endpoint network is offline"))?,
            },
        );
    }
    let mut sockets = pool().lock().unwrap();
    let endpoints_changed = sockets.len() != next.len()
        || sockets
            .iter()
            .any(|(key, old)| next.get(key).is_none_or(|new| new.epoch != old.epoch));
    *sockets = next;
    let mut current = profile_cache().lock().unwrap();
    let changed = endpoints_changed
        || current.len() != profiles.len()
        || current.iter().any(|(name, old)| {
            profiles
                .get(name)
                .is_none_or(|next| old.context_generation != next.context_generation)
        });
    *current = profiles;
    if changed {
        // This is only a wake, not an association identity. Unchanged profile
        // contexts survive unrelated configuration commits without interruption.
        binding_changes_sender().send_modify(|revision| {
            *revision = revision
                .checked_add(1)
                .expect("prepared binding observation exhausted")
        });
    }
    Ok(failures)
}
pub fn udp(addr: SocketAddr, secure: bool) -> io::Result<UdpSocket> {
    udp_kind(addr, if secure { Kind::Dtls } else { Kind::Udp })
}
pub fn static_receiver(addr: SocketAddr) -> io::Result<UdpSocket> {
    udp_kind(addr, Kind::StaticReceiver)
}
pub fn discovery(addr: SocketAddr) -> io::Result<someipx_transport::datagram::DatagramSocket> {
    let sockets = pool().lock().unwrap();
    match sockets
        .get(&(addr, Kind::Discovery))
        .filter(|entry| entry.current())
        .map(|entry| &entry.endpoint)
    {
        Some(Endpoint::Discovery(socket)) => socket.try_clone().map_err(transport_error),
        _ => Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "discovery endpoint unavailable",
        )),
    }
}
fn udp_kind(addr: SocketAddr, kind: Kind) -> io::Result<UdpSocket> {
    match pool()
        .lock()
        .unwrap()
        .get(&(addr, kind))
        .filter(|entry| entry.current())
        .map(|entry| &entry.endpoint)
    {
        Some(Endpoint::Udp(s)) => s.try_clone(),
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "UDP endpoint not prepared",
        )),
    }
}
pub fn tcp(addr: SocketAddr, secure: bool) -> io::Result<TcpListener> {
    match pool()
        .lock()
        .unwrap()
        .get(&(addr, if secure { Kind::Tls } else { Kind::Tcp }))
        .filter(|entry| entry.current())
        .map(|entry| &entry.endpoint)
    {
        Some(Endpoint::Tcp(s)) => s.try_clone(),
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "TCP endpoint not prepared",
        )),
    }
}

#[cfg(test)]
pub(crate) static TEST_POOL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
#[path = "internal_tests/endpoint_pool_tests.rs"]
mod tests;

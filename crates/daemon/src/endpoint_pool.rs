//! Retained socket preparation: failed configuration leaves the old pool intact.
use crate::host::{HostMonitor, NetworkGeneration, NetworkSnapshot};
use parking_lot::Mutex;
use someipx_config::{
    EffectiveConfig, SocketBufferSizes, SocketBuffers, SocketQos, SocketTuning, Transport,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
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
}

/// Lock-free validity token for one prepared local endpoint epoch.
/// Flipped atomically when the owning `EndpointPool` retires/replaces the
/// endpoint or when its underlying network observation changes.
#[derive(Clone, Debug)]
pub struct EndpointHandle {
    epoch: u64,
    live: Arc<AtomicBool>,
    network: NetworkGeneration,
}

impl EndpointHandle {
    #[inline]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    #[inline]
    pub fn is_valid(&self) -> bool {
        self.live.load(Ordering::Acquire) && self.network.is_live()
    }
}

struct Prepared {
    endpoint: Endpoint,
    tuning: SocketTuning,
    interface: String,
    address: std::net::IpAddr,
    network: NetworkGeneration,
    epoch: u64,
    live: Arc<AtomicBool>,
}

impl Drop for Prepared {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
    }
}

impl Prepared {
    #[inline]
    fn current(&self) -> bool {
        self.live.load(Ordering::Acquire) && self.network.is_live()
    }
    fn handle(&self) -> EndpointHandle {
        EndpointHandle {
            epoch: self.epoch,
            live: Arc::clone(&self.live),
            network: self.network.clone(),
        }
    }
    fn matches_network(&self, snapshot: &NetworkSnapshot, domain: &someipx_config::Domain) -> bool {
        self.interface == domain.interface
            && self.address == domain.address
            && snapshot.generation(&domain.interface, domain.address)
                == Some(self.network.generation())
    }
    #[cfg(target_os = "macos")]
    fn matches_interface(&self, address: SocketAddr, interface: &str) -> bool {
        self.endpoint.matches_interface(address, interface)
    }
}

type Pool = BTreeMap<(SocketAddr, Kind), Prepared>;

#[derive(Clone)]
pub struct SecurityContexts {
    pub definition: someipx_config::SecurityProfile,
    pub context_generation: u64,
    live: Arc<AtomicBool>,
    input_bytes: usize,
    certificate_count: usize,
    pub tls_client: someipx_platform::async_security::ClientContext,
    pub tls_server: Option<someipx_platform::async_security::ServerContext>,
    #[cfg(unix)]
    pub dtls_client: someipx_platform::async_dtls::Context,
    #[cfg(unix)]
    pub dtls_server: Option<someipx_platform::async_dtls::Context>,
}

impl SecurityContexts {
    /// Lock-free validity check: flipped to `false` atomically when the owning
    /// `EndpointPool` replaces or removes this profile generation.
    pub fn current(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
}

/// Daemon-scoped endpoint & security-profile pool replacing process-wide statics.
pub struct EndpointPool {
    host: Arc<HostMonitor>,
    sockets: Mutex<Pool>,
    profiles: Mutex<BTreeMap<String, SecurityContexts>>,
    changes: tokio::sync::watch::Sender<u64>,
    next_context: AtomicU64,
    next_epoch: AtomicU64,
}

impl EndpointPool {
    pub fn new(host: Arc<HostMonitor>) -> Self {
        Self {
            host,
            sockets: Mutex::new(BTreeMap::new()),
            profiles: Mutex::new(BTreeMap::new()),
            changes: tokio::sync::watch::channel(0).0,
            next_context: AtomicU64::new(1),
            next_epoch: AtomicU64::new(1),
        }
    }

    pub fn host(&self) -> &Arc<HostMonitor> {
        &self.host
    }

    #[cfg(test)]
    pub fn discovery_socket_count(&self) -> usize {
        self.sockets
            .lock()
            .keys()
            .filter(|(_, kind)| *kind == Kind::Discovery)
            .count()
    }

    pub fn generation(&self, addr: SocketAddr, udp: bool, secure: bool) -> Option<u64> {
        self.endpoint_handle(addr, udp, secure)
            .map(|handle| handle.epoch)
    }

    pub fn endpoint_handle(
        &self,
        addr: SocketAddr,
        udp: bool,
        secure: bool,
    ) -> Option<EndpointHandle> {
        let kind = match (udp, secure) {
            (true, false) => Kind::Udp,
            (true, true) => Kind::Dtls,
            (false, false) => Kind::Tcp,
            (false, true) => Kind::Tls,
        };
        self.sockets
            .lock()
            .get(&(addr, kind))
            .filter(|entry| entry.current())
            .map(Prepared::handle)
    }

    pub(crate) fn binding_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn binding_revision(&self) -> u64 {
        *self.changes.borrow()
    }

    pub(crate) fn notify_binding_change(&self) {
        self.changes.send_modify(|revision| {
            *revision = revision
                .checked_add(1)
                .expect("prepared binding observation exhausted")
        });
    }

    /// Wake on actual network observations or prepared endpoint/context changes.
    /// Callers still decide validity from their precise captured identities.
    pub(crate) async fn wait_invalidated(&self, current: impl Fn() -> bool) {
        let mut network = self.host.changes();
        let mut prepared = self.binding_changes();
        loop {
            if !current() {
                return;
            }
            tokio::select! {
                _ = network.changed() => {},
                _ = prepared.changed() => {},
            }
        }
    }

    pub fn security_profile(
        &self,
        definition: &someipx_config::SecurityProfile,
    ) -> io::Result<SecurityContexts> {
        self.profiles
            .lock()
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

    fn build_profiles(
        &self,
        config: &EffectiveConfig,
    ) -> io::Result<BTreeMap<String, SecurityContexts>> {
        self.build_profiles_inner(config, false)
    }

    fn build_profiles_inner(
        &self,
        config: &EffectiveConfig,
        force_reload: bool,
    ) -> io::Result<BTreeMap<String, SecurityContexts>> {
        use someipx_platform::security_material::{
            IdentityMaterial, MAX_SECURITY_FILE_BYTES, MAX_SECURITY_SETUP_BYTES,
            MAX_SECURITY_SETUP_CERTIFICATES, ServerAuthPolicy, TrustMaterial,
        };
        let previous = if force_reload {
            BTreeMap::new()
        } else {
            self.profiles.lock().clone()
        };
        let mut contexts = BTreeMap::new();
        let mut bytes = 0usize;
        let mut certificates = 0usize;
        let redact_reason = |stage: &'static str, err: &io::Error| -> &'static str {
            let msg = err.to_string();
            if msg.contains("ordinary file") {
                "ordinary file required"
            } else if msg.contains("encrypted private keys") {
                "encrypted private keys are not supported"
            } else if msg.contains("32 MiB") {
                "security setup exceeds 32 MiB input budget"
            } else if msg.contains("4096") {
                "security setup exceeds 4096 certificate budget"
            } else if matches!(
                stage,
                "crl_read" | "trust_read" | "cert_read" | "private_key_read"
            ) && (msg.contains("4 MiB") || msg.contains("exceeds"))
            {
                "security file exceeds 4 MiB limit (32 MiB total budget)"
            } else if msg.contains("OpenSSL provider") {
                "failed to load OpenSSL provider"
            } else if msg.contains("OSSL_STORE") {
                "OSSL_STORE private key load failed"
            } else if msg.contains("CRL") || msg.contains("crl") {
                "invalid CRL"
            } else {
                ""
            }
        };
        let profile_err = |profile: &str, stage: &'static str, err: io::Error| -> io::Error {
            let kind = err.kind();
            let safe_reason = redact_reason(stage, &err);
            if safe_reason.is_empty() {
                log::warn!(
                    target: "runtime.config",
                    "event=security_profile_failed profile={profile} stage={stage} kind={kind:?}"
                );
                io::Error::new(
                    kind,
                    format!("security profile '{profile}' {stage} failed ({kind:?})"),
                )
            } else {
                log::warn!(
                    target: "runtime.config",
                    "event=security_profile_failed profile={profile} stage={stage} kind={kind:?} reason={safe_reason}"
                );
                io::Error::new(
                    kind,
                    format!("security profile '{profile}' {stage} failed: {safe_reason}"),
                )
            }
        };
        let read = |profile: &str,
                    stage: &'static str,
                    path: &str,
                    used: &mut usize|
         -> io::Result<Vec<u8>> {
            let remaining = MAX_SECURITY_SETUP_BYTES.saturating_sub(*used);
            if remaining == 0 {
                return Err(profile_err(
                    profile,
                    "input_budget",
                    invalid("security setup exceeds 32 MiB input budget"),
                ));
            }
            let data = someipx_config::read_bounded_regular_file(
                path,
                MAX_SECURITY_FILE_BYTES.min(remaining),
            )
            .map_err(|error| profile_err(profile, stage, error))?;
            *used += data.len();
            Ok(data)
        };
        for (name, p) in &config.security_profiles {
            if !force_reload
                && let Some(contexts_for_profile) = previous
                    .get(name)
                    .filter(|existing| existing.definition == *p)
            {
                if contexts_for_profile.input_bytes > MAX_SECURITY_SETUP_BYTES.saturating_sub(bytes)
                {
                    return Err(profile_err(
                        name,
                        "input_budget",
                        invalid("security setup exceeds 32 MiB input budget"),
                    ));
                }
                bytes += contexts_for_profile.input_bytes;
                certificates += contexts_for_profile.certificate_count;
                if certificates > MAX_SECURITY_SETUP_CERTIFICATES {
                    return Err(profile_err(
                        name,
                        "certificate_budget",
                        invalid("security setup exceeds 4096 certificate budget"),
                    ));
                }
                contexts.insert(name.clone(), contexts_for_profile.clone());
                continue;
            }
            let start_bytes = bytes;
            let crl = p
                .crl_file
                .as_deref()
                .map(|path| read(name, "crl_read", path, &mut bytes))
                .transpose()?;
            let trust_pem = read(name, "trust_read", &p.trust_file, &mut bytes)?;
            let trust = TrustMaterial::from_pem(&trust_pem, crl.as_deref())
                .map_err(|e| profile_err(name, "trust_or_crl_parse", e))?;
            let identity = match (&p.certificate_file, &p.private_key_file, &p.private_key_uri) {
                (Some(cert), Some(key), None) => {
                    let cert_pem = read(name, "cert_read", cert, &mut bytes)?;
                    let key_pem = read(name, "private_key_read", key, &mut bytes)?;
                    Some(
                        IdentityMaterial::from_pem(&cert_pem, &key_pem)
                            .map_err(|e| profile_err(name, "identity_parse", e))?,
                    )
                }
                (Some(cert), None, Some(key_uri)) => {
                    let cert_pem = read(name, "cert_read", cert, &mut bytes)?;
                    Some(
                        IdentityMaterial::from_pem_and_store_uri(
                            &cert_pem,
                            key_uri,
                            &p.openssl_providers,
                            p.openssl_property_query.as_deref(),
                        )
                        .map_err(|e| profile_err(name, "identity_store_load", e))?,
                    )
                }
                _ => None,
            };
            let certificate_count = trust.certificate_count()
                + identity
                    .as_ref()
                    .map_or(0, IdentityMaterial::certificate_count);
            certificates += certificate_count;
            if certificates > MAX_SECURITY_SETUP_CERTIFICATES {
                return Err(profile_err(
                    name,
                    "certificate_budget",
                    invalid("security setup exceeds 4096 certificate budget"),
                ));
            }
            let client_auth = p.require_client_auth.then_some(ServerAuthPolicy {
                trust: &trust,
                allowed_client_names: &p.allowed_client_names,
            });
            let tls_client =
                someipx_platform::async_security::client_context(&trust, identity.as_ref())
                    .map_err(|e| profile_err(name, "tls_client_context", e))?;
            let tls_server = identity
                .as_ref()
                .map(|id| someipx_platform::security_material::tls_acceptor(id, client_auth))
                .transpose()
                .map_err(|e| profile_err(name, "tls_server_context", e))?;
            #[cfg(unix)]
            let dtls_client =
                someipx_platform::async_dtls::client_context(&trust, identity.as_ref())
                    .map_err(|e| profile_err(name, "dtls_client_context", e))?;
            #[cfg(unix)]
            let dtls_server = identity
                .as_ref()
                .map(|id| {
                    let policy = p.require_client_auth.then_some(ServerAuthPolicy {
                        trust: &trust,
                        allowed_client_names: &p.allowed_client_names,
                    });
                    someipx_platform::async_dtls::server_context(id, policy)
                })
                .transpose()
                .map_err(|e| profile_err(name, "dtls_server_context", e))?;
            let context_generation = self
                .next_context
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    next.checked_add(1)
                })
                .map_err(|_| {
                    profile_err(
                        name,
                        "generation_exhausted",
                        io::Error::other("security context generation exhausted"),
                    )
                })?;
            contexts.insert(
                name.clone(),
                SecurityContexts {
                    definition: p.clone(),
                    context_generation,
                    live: Arc::new(AtomicBool::new(true)),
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

    fn replace_profiles(&self, profiles: BTreeMap<String, SecurityContexts>) -> bool {
        let mut current = self.profiles.lock();
        let mut changed = current.len() != profiles.len();
        for (name, old) in current.iter() {
            let replaced = profiles
                .get(name)
                .is_none_or(|next| old.context_generation != next.context_generation);
            if replaced {
                old.live.store(false, Ordering::Release);
                changed = true;
            }
        }
        *current = profiles;
        changed
    }

    /// Atomically rebuild every configured security profile from disk/URI and bump
    /// `context_generation` on success. On any error the existing profile cache and
    /// in-flight connections remain untouched.
    pub fn reload_security(&self, config: &EffectiveConfig) -> io::Result<BTreeMap<String, u64>> {
        let profiles = self.build_profiles_inner(config, true)?;
        for service in config.services.values() {
            let secure = service
                .methods
                .iter()
                .map(|m| &m.transport)
                .chain(service.events.iter().map(|e| &e.transport))
                .any(|t| matches!(t, Transport::Tls | Transport::Dtls));
            if !secure {
                continue;
            }
            let name = service
                .security
                .as_deref()
                .ok_or_else(|| invalid("missing endpoint security profile"))?;
            let ctx = profiles
                .get(name)
                .ok_or_else(|| invalid("missing endpoint security profile"))?;
            if ctx.tls_server.is_none() {
                return Err(invalid("server identity missing"));
            }
            #[cfg(unix)]
            if ctx.dtls_server.is_none() {
                return Err(invalid("server identity missing"));
            }
        }
        let generations: BTreeMap<String, u64> = profiles
            .iter()
            .map(|(name, ctx)| (name.clone(), ctx.context_generation))
            .collect();
        let any_nonempty = !profiles.is_empty();
        let changed = self.replace_profiles(profiles) || any_nonempty;
        if changed {
            self.notify_binding_change();
        }
        Ok(generations)
    }

    pub fn prepare(&self, config: &EffectiveConfig) -> io::Result<()> {
        let profiles = self.build_profiles(config)?;
        let snapshot = self.host.sample_interfaces()?;
        let failures = self.prepare_endpoints(config, &snapshot, profiles, false)?;
        if let Some((addr, kind)) = failures.first() {
            log::warn!(
                target: "runtime.config",
                "event=endpoint_bind_deferred count={} first_endpoint={addr} kind={kind:?}",
                failures.len()
            );
        }
        Ok(())
    }

    /// Reconcile network changes on the configuration thread without reloading
    /// certificate files or changing the application's configuration ownership.
    pub(crate) fn refresh(
        &self,
        config: &EffectiveConfig,
        snapshot: &NetworkSnapshot,
    ) -> io::Result<Vec<(SocketAddr, io::ErrorKind)>> {
        let profiles = self.profiles.lock().clone();
        self.prepare_endpoints(config, snapshot, profiles, true)
    }

    fn prepare_endpoints(
        &self,
        config: &EffectiveConfig,
        snapshot: &NetworkSnapshot,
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
                interfaces.iter().any(|i| {
                    i.interface == domain.interface && i.address == domain.address && i.up
                }),
            );
        }
        let mut desired = BTreeMap::new();
        let mut discovery_groups = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut domains = BTreeMap::new();
        let mut qos_map: BTreeMap<(SocketAddr, Kind), SocketQos> = BTreeMap::new();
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
                let effective_qos = domain
                    .qos
                    .for_transport(transport)
                    .merge_override(service.qos);
                if let Some(previous) = qos_map.insert((addr, kind), effective_qos)
                    && previous != effective_qos
                {
                    return Err(invalid("shared endpoint requires identical effective QoS"));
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
                qos_map.insert(
                    (address, Kind::StaticReceiver),
                    domain.qos.udp().merge_override(remote.qos),
                );
                desired.insert(
                    (address, Kind::StaticReceiver),
                    sub.local_endpoint.ip().is_multicast(),
                );
            }
        }
        // Pure in-memory validation before touching or binding any descriptors:
        // a transport cannot silently alias plaintext, secure, or discovery sockets.
        let mut endpoint_kinds = BTreeMap::new();
        for &(addr, kind) in desired.keys() {
            let datagram = matches!(
                kind,
                Kind::Udp | Kind::Dtls | Kind::Discovery | Kind::StaticReceiver
            );
            if endpoint_kinds.insert((addr, datagram), kind).is_some() {
                return Err(invalid("incompatible endpoint kinds share address"));
            }
        }
        // Network changes are not configuration transactions. Withdraw known
        // offline endpoints even if another domain cannot be rebound yet.
        let mut removed_during_refresh = false;
        if refreshing {
            let mut sockets = self.sockets.lock();
            sockets.retain(|key, endpoint| {
                let keep = desired.contains_key(key)
                    && online[domains[key]]
                    && endpoint.matches_network(snapshot, &config.domains[domains[key]])
                    && {
                        #[cfg(target_os = "macos")]
                        {
                            endpoint
                                .matches_interface(key.0, &config.domains[domains[key]].interface)
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            true
                        }
                    };
                if !keep {
                    endpoint.live.store(false, Ordering::Release);
                    removed_during_refresh = true;
                }
                keep
            });
        }

        // Inspect existing sockets in place (zero `dup()` syscalls for unchanged
        // endpoints) and collect only new or group-changed entries to bind.
        enum BindAction<'a> {
            Fresh {
                addr: SocketAddr,
                kind: Kind,
                multicast: bool,
                domain: &'a someipx_config::Domain,
                tuning: SocketTuning,
            },
            DiscoveryGroup {
                addr: SocketAddr,
                domain: &'a someipx_config::Domain,
                tuning: SocketTuning,
                source: someipx_transport::datagram::DatagramSocket,
                group: Option<std::net::IpAddr>,
            },
        }
        let mut keep_keys: BTreeSet<(SocketAddr, Kind)> = BTreeSet::new();
        let mut to_bind: Vec<BindAction<'_>> = Vec::new();
        {
            let sockets = self.sockets.lock();
            for ((addr, kind), multicast) in desired {
                if !online[domains[&(addr, kind)]] {
                    continue;
                }
                let domain = &config.domains[domains[&(addr, kind)]];
                let buffers = kind.buffers(domain.socket_buffers);
                let qos = if kind == Kind::Discovery {
                    domain.qos.discovery()
                } else {
                    qos_map.get(&(addr, kind)).copied().unwrap_or_default()
                };
                let tuning = SocketTuning::new(buffers, qos)
                    .with_tcp_keepalive(if matches!(kind, Kind::Tcp | Kind::Tls) {
                        domain.tcp_keepalive
                    } else {
                        Default::default()
                    })
                    .with_multicast_ttl(
                        if matches!(kind, Kind::Udp | Kind::Dtls | Kind::Discovery) {
                            domain.multicast_ttl
                        } else {
                            None
                        },
                    );
                let existing = sockets
                    .get(&(addr, kind))
                    .filter(|entry| entry.matches_network(snapshot, domain));
                #[cfg(target_os = "macos")]
                let existing =
                    existing.filter(|endpoint| endpoint.matches_interface(addr, &domain.interface));
                if let Some(existing) = existing {
                    // Cloned descriptors share kernel options. Never modify a
                    // published socket while validating a new configuration.
                    if existing.tuning != tuning {
                        return Err(invalid(
                            "active endpoint socket buffers or QoS cannot change",
                        ));
                    }
                    if let Endpoint::Discovery(socket) = &existing.endpoint
                        && socket.group() != discovery_groups.get(&addr).copied()
                    {
                        to_bind.push(BindAction::DiscoveryGroup {
                            addr,
                            domain,
                            tuning,
                            source: socket.try_clone().map_err(transport_error)?,
                            group: discovery_groups.get(&addr).copied(),
                        });
                    } else {
                        keep_keys.insert((addr, kind));
                    }
                } else {
                    to_bind.push(BindAction::Fresh {
                        addr,
                        kind,
                        multicast,
                        domain,
                        tuning,
                    });
                }
            }
        }

        // Bind only new or changed sockets outside the pool lock. If any bind
        // fails, dropping `newly_bound` rolls back automatically.
        let mut newly_bound = Pool::new();
        let mut failures = Vec::new();
        for action in to_bind {
            let (addr, kind, domain, tuning, bind_res) = match action {
                BindAction::DiscoveryGroup {
                    addr,
                    domain,
                    tuning,
                    source,
                    group,
                } => {
                    let res = source
                        .with_group(group, tuning.qos)
                        .map(Endpoint::Discovery)
                        .map_err(transport_error);
                    (addr, Kind::Discovery, domain, tuning, res)
                }
                BindAction::Fresh {
                    addr,
                    kind,
                    multicast,
                    domain,
                    tuning,
                } => {
                    let interface = &domain.interface;
                    let res = match kind {
                        Kind::Tcp | Kind::Tls => {
                            someipx_platform::bind_domain_tcp(addr, interface, tuning)
                                .map(Endpoint::Tcp)
                        }
                        Kind::Udp => someipx_platform::bind_domain_udp(addr, interface, tuning)
                            .map(Endpoint::Udp),
                        Kind::StaticReceiver if multicast => (|| -> io::Result<Endpoint> {
                            let socket =
                                someipx_platform::bind_multicast_udp(addr, interface, tuning)?;
                            someipx_platform::join_multicast_group(
                                &socket,
                                addr.ip(),
                                someipx_platform::scope_socket_addr(
                                    SocketAddr::new(domain.address, 0),
                                    &domain.interface,
                                )?,
                            )?;
                            Ok(Endpoint::Udp(socket))
                        })(),
                        Kind::Discovery => (|| -> io::Result<Endpoint> {
                            Ok(Endpoint::Discovery(
                                someipx_transport::datagram::DatagramSocket::prepare(
                                    addr,
                                    discovery_groups.get(&addr).copied(),
                                    someipx_platform::interface_index(interface)?,
                                    tuning.qos,
                                    tuning.multicast_ttl,
                                )
                                .map_err(transport_error)?,
                            ))
                        })(),
                        Kind::StaticReceiver => {
                            someipx_platform::bind_reusable_udp(addr, interface, tuning)
                                .map(Endpoint::Udp)
                        }
                        Kind::Dtls => {
                            #[cfg(unix)]
                            {
                                someipx_platform::bind_reusable_udp(addr, interface, tuning)
                                    .map(Endpoint::Udp)
                            }
                            #[cfg(not(unix))]
                            {
                                Err(io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "DTLS listener unavailable on this platform",
                                ))
                            }
                        }
                    };
                    (addr, kind, domain, tuning, res)
                }
            };
            let endpoint = match bind_res {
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
                    log::warn!(
                        target: "runtime.config",
                        "event=endpoint_bind_failed addr={addr} kind={:?} error={error}",
                        error.kind()
                    );
                    return Err(io::Error::new(
                        error.kind(),
                        format!("endpoint {addr}: {error}"),
                    ));
                }
            };
            let epoch = self
                .next_epoch
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    next.checked_add(1)
                })
                .map_err(|_| io::Error::other("endpoint generation exhausted"))?;
            let network = snapshot
                .handle(&domain.interface, domain.address)
                .ok_or_else(|| invalid("endpoint network is offline"))?;
            newly_bound.insert(
                (addr, kind),
                Prepared {
                    endpoint,
                    tuning,
                    epoch,
                    interface: domain.interface.clone(),
                    address: domain.address,
                    network,
                    live: Arc::new(AtomicBool::new(true)),
                },
            );
        }

        let mut sockets = self.sockets.lock();
        let mut endpoints_changed = removed_during_refresh || !newly_bound.is_empty();
        sockets.retain(|key, old| {
            let keep = keep_keys.contains(key);
            if !keep {
                old.live.store(false, Ordering::Release);
                endpoints_changed = true;
            }
            keep
        });
        sockets.extend(newly_bound);
        drop(sockets);
        let profiles_changed = self.replace_profiles(profiles);
        if endpoints_changed || profiles_changed {
            // This is only a wake, not an association identity. Unchanged profile
            // contexts survive unrelated configuration commits without interruption.
            self.notify_binding_change();
        }
        Ok(failures)
    }

    pub fn udp(&self, addr: SocketAddr, secure: bool) -> io::Result<UdpSocket> {
        self.udp_kind(addr, if secure { Kind::Dtls } else { Kind::Udp })
    }

    pub fn static_receiver(&self, addr: SocketAddr) -> io::Result<UdpSocket> {
        self.udp_kind(addr, Kind::StaticReceiver)
    }

    pub fn discovery(
        &self,
        addr: SocketAddr,
    ) -> io::Result<someipx_transport::datagram::DatagramSocket> {
        let sockets = self.sockets.lock();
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

    fn udp_kind(&self, addr: SocketAddr, kind: Kind) -> io::Result<UdpSocket> {
        match self
            .sockets
            .lock()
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

    pub fn tcp(&self, addr: SocketAddr, secure: bool) -> io::Result<TcpListener> {
        match self
            .sockets
            .lock()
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

#[cfg(test)]
#[path = "internal_tests/endpoint_pool_tests.rs"]
mod tests;

//! Explicit interface observation source; actors retain its network generation.
#[cfg(unix)]
use crate::context::DaemonContext;
use crate::context::WorkerContext;
use parking_lot::{Mutex, RwLock};
use someipx_config::{ConfigStore, Domain};
use someipx_platform::InterfaceAddress;
#[cfg(unix)]
use someipx_runtime::limits::INTERFACE_POLL;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io,
    net::IpAddr,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Lock-free liveness token for one observed `(interface, address, index, up)`
/// network generation. Flipped to `false` atomically before `HostMonitor`
/// publishes a snapshot where the observation changed or disappeared.
#[derive(Clone, Debug)]
pub struct NetworkGeneration {
    generation: u64,
    live: Arc<AtomicBool>,
}

impl NetworkGeneration {
    #[cfg(test)]
    pub(crate) fn inactive() -> Self {
        Self {
            generation: 0,
            live: Arc::new(AtomicBool::new(false)),
        }
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[inline]
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
}

#[derive(Clone, Debug)]
struct Observation {
    index: u32,
    up: bool,
    generation: u64,
    live: Arc<AtomicBool>,
}

impl PartialEq for Observation {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index && self.up == other.up && self.generation == other.generation
    }
}

impl Eq for Observation {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkSnapshot {
    pub interfaces: Vec<InterfaceAddress>,
    pub revision: u64,
    // TP writers check each fragment against this snapshot. Look up the
    // borrowed interface name without allocating a compound key per send.
    observations: BTreeMap<String, BTreeMap<IpAddr, Observation>>,
}

impl NetworkSnapshot {
    fn observation(&self, interface: &str, address: IpAddr) -> Option<&Observation> {
        self.observations.get(interface)?.get(&address)
    }
    pub fn generation(&self, interface: &str, address: IpAddr) -> Option<u64> {
        self.observation(interface, address)
            .filter(|state| state.up)
            .map(|state| state.generation)
    }
    pub fn handle(&self, interface: &str, address: IpAddr) -> Option<NetworkGeneration> {
        self.observation(interface, address)
            .filter(|state| state.up)
            .map(|state| NetworkGeneration {
                generation: state.generation,
                live: Arc::clone(&state.live),
            })
    }
}

struct Observations {
    snapshot: NetworkSnapshot,
    next: u64,
}

impl Default for Observations {
    fn default() -> Self {
        Self {
            snapshot: NetworkSnapshot::default(),
            next: 1,
        }
    }
}

impl Observations {
    fn observe(&mut self, mut interfaces: Vec<InterfaceAddress>) -> io::Result<NetworkSnapshot> {
        interfaces.sort();
        interfaces.dedup();
        if interfaces == self.snapshot.interfaces {
            return Ok(self.snapshot.clone());
        }
        let mut next = self.next;
        let mut allocate = || {
            let id = next;
            next = next
                .checked_add(1)
                .ok_or_else(|| io::Error::other("network generation exhausted"))?;
            Ok::<_, io::Error>(id)
        };
        let mut observations: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
        for interface in &interfaces {
            let (generation, live) = match self
                .snapshot
                .observation(&interface.interface, interface.address)
            {
                Some(previous)
                    if previous.index == interface.index && previous.up == interface.up =>
                {
                    (previous.generation, Arc::clone(&previous.live))
                }
                _ => (allocate()?, Arc::new(AtomicBool::new(interface.up))),
            };
            observations
                .entry(interface.interface.clone())
                .or_default()
                .insert(
                    interface.address,
                    Observation {
                        index: interface.index,
                        up: interface.up,
                        generation,
                        live,
                    },
                );
        }
        // Invalidate every replaced or removed observation atomically before
        // publishing the new snapshot and waking watch listeners.
        for (iface, addrs) in &self.snapshot.observations {
            for (addr, prev) in addrs {
                let kept = observations
                    .get(iface)
                    .and_then(|next_addrs| next_addrs.get(addr))
                    .is_some_and(|next| Arc::ptr_eq(&prev.live, &next.live));
                if !kept {
                    prev.live.store(false, Ordering::Release);
                }
            }
        }
        let revision = allocate()?;
        self.next = next;
        self.snapshot = NetworkSnapshot {
            interfaces,
            revision,
            observations,
        };
        Ok(self.snapshot.clone())
    }
}

/// Daemon-scoped interface state monitor replacing process-wide statics.
pub struct HostMonitor {
    observations: RwLock<Observations>,
    changes: tokio::sync::watch::Sender<u64>,
    sampling: Mutex<()>,
    native: AtomicBool,
}

impl Default for HostMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl HostMonitor {
    pub fn new() -> Self {
        Self {
            observations: RwLock::new(Observations::default()),
            changes: tokio::sync::watch::channel(0).0,
            sampling: Mutex::new(()),
            native: AtomicBool::new(false),
        }
    }

    pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    pub(crate) fn revision(&self) -> u64 {
        *self.changes.borrow()
    }

    fn publish_interfaces(&self, interfaces: Vec<InterfaceAddress>) -> io::Result<NetworkSnapshot> {
        let mut state = self.observations.write();
        let snapshot = state.observe(interfaces)?;
        // Notify while the observation lock still excludes readers: a sender
        // cannot observe a new binding without the corresponding wake being ready.
        self.changes.send_if_modified(|revision| {
            if *revision == snapshot.revision {
                false
            } else {
                *revision = snapshot.revision;
                true
            }
        });
        Ok(snapshot)
    }

    /// Serialize enumeration, not configuration work. Publish only while holding a
    /// short snapshot lock, so reactors never wait for certificate loading or binds.
    pub(crate) fn sample_interfaces(&self) -> io::Result<NetworkSnapshot> {
        let _sample = self.sampling.lock();
        match someipx_platform::interfaces() {
            Ok(interfaces) => self.publish_interfaces(interfaces),
            Err(error) => {
                self.publish_interfaces(Vec::new())?;
                Err(error)
            }
        }
    }

    pub(crate) fn interface_snapshot(&self) -> NetworkSnapshot {
        self.observations.read().snapshot.clone()
    }

    pub(crate) fn network_generation(&self, interface: &str, address: IpAddr) -> Option<u64> {
        self.observations
            .read()
            .snapshot
            .generation(interface, address)
    }

    pub(crate) fn network_handle(
        &self,
        interface: &str,
        address: IpAddr,
    ) -> Option<NetworkGeneration> {
        self.observations.read().snapshot.handle(interface, address)
    }

    pub fn generation(&self, domain: &Domain) -> Option<u64> {
        self.network_generation(&domain.interface, domain.address)
    }

    pub fn handle(&self, domain: &Domain) -> Option<NetworkGeneration> {
        self.network_handle(&domain.interface, domain.address)
    }

    pub fn online(&self, domain: &Domain) -> bool {
        self.generation(domain).is_some()
    }

    pub fn monitor_name(&self) -> &'static str {
        if !self.native.load(Ordering::Relaxed) {
            "50ms polling"
        } else if cfg!(target_os = "macos") {
            "PF_ROUTE"
        } else {
            "NETLINK_ROUTE"
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_for_test(&self, interfaces: Vec<InterfaceAddress>) -> NetworkSnapshot {
        let _sample = self.sampling.lock();
        self.publish_interfaces(interfaces).unwrap()
    }
}

pub fn start(
    ctx: Rc<WorkerContext>,
    configs: Rc<RefCell<ConfigStore>>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut network = ctx.host().changes();
        let mut previous: BTreeMap<String, Option<u64>> = BTreeMap::new();
        while !*stop.borrow() {
            let effective = configs.borrow().effective().clone();
            let snapshot = ctx.host().interface_snapshot();
            let next: BTreeMap<_, _> = effective
                .domains
                .values()
                .map(|domain| {
                    (
                        domain.name.clone(),
                        snapshot.generation(&domain.interface, domain.address),
                    )
                })
                .collect();
            let prev = std::mem::replace(&mut previous, next.clone());
            for (domain, generation) in &next {
                if prev.get(domain) != Some(generation) {
                    let runtime = ctx.runtime();
                    // Invalidate previous network work even if a busy reactor
                    // observes only the final online state after down/up.
                    if generation.is_some() && prev.get(domain).is_some_and(Option::is_some) {
                        runtime.set_domain_online(domain, false);
                    }
                    runtime.set_domain_online(domain, generation.is_some());
                    #[cfg(all(test, unix))]
                    if domain == "q04" && generation.is_none() {
                        ctx.record_latency_applied();
                    }
                }
            }
            for domain in prev.keys().filter(|domain| !next.contains_key(*domain)) {
                ctx.runtime().forget_domain(domain);
            }
            tokio::select! {
                _ = stop.changed() => break,
                _ = network.changed() => {},
                _ = config_changes.changed() => {},
            }
        }
    })
}

#[cfg(unix)]
pub fn monitor(
    daemon: Arc<DaemonContext>,
    configuration: crate::Configuration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let host = Arc::clone(daemon.host());
        // Subscribe before the first enumeration to close the startup race.
        let mut events = someipx_platform::interface_events::InterfaceEvents::open()
            .inspect_err(|e| {
                log::warn!(
                    target: "runtime.domain",
                    "interface notifications unavailable error={e} mode=polling"
                )
            })
            .ok();
        host.native.store(events.is_some(), Ordering::Relaxed);
        let mut failed = false;
        let mut retry = tokio::time::interval(INTERFACE_POLL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let sample_host = Arc::clone(&host);
            let result = tokio::task::spawn_blocking(move || sample_host.sample_interfaces()).await;
            match result {
                Ok(Ok(_)) => {
                    if failed {
                        log::info!(target: "runtime.domain", "interface enumeration recovered");
                    }
                    failed = false;
                }
                Err(join_err) => {
                    if !failed {
                        log::warn!(
                            target: "runtime.domain",
                            "interface enumeration failed outcome=task_failed cancelled={} error={join_err}",
                            join_err.is_cancelled()
                        );
                    }
                    failed = true;
                    if let Err(err) = host.publish_interfaces(Vec::new()) {
                        log::warn!(
                            target: "runtime.domain",
                            "interface snapshot clear failed error={err}"
                        );
                    }
                }
                Ok(Err(io_err)) => {
                    if !failed {
                        log::warn!(
                            target: "runtime.domain",
                            "interface enumeration failed outcome=platform_error kind={:?} error={io_err}",
                            io_err.kind()
                        );
                    }
                    failed = true;
                }
            }
            configuration.refresh_network();
            let Some(source) = &events else {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = tokio::time::sleep(INTERFACE_POLL) => continue,
                }
            };
            let audit = tokio::time::sleep(std::time::Duration::from_secs(2));
            tokio::pin!(audit);
            loop {
                tokio::select! {
                    _ = stop.changed() => return,
                    _ = &mut audit => break,
                    // Keep retrying failed endpoint binds independently of enumeration.
                    _ = retry.tick(), if configuration.needs_endpoint_retry() => configuration.refresh_network(),
                    changed = source.changed() => {
                        if let Err(e) = changed {
                            log::warn!(
                                target: "runtime.domain",
                                "interface notifications stopped error={e} mode=polling"
                            );
                            host.native.store(false, Ordering::Relaxed);
                            events = None;
                        }
                        break;
                    }
                }
            }
        }
    })
}

/// One receive interpretation per network domain, shared by all transports.
pub fn receive_return_code(domain: &Domain) -> someipx_wire::ReceiveReturnCode {
    match domain.protocol.someip_receive_return_code {
        someipx_config::ReceiveReturnCode::FullByte => someipx_wire::ReceiveReturnCode::FullByte,
        someipx_config::ReceiveReturnCode::Low6Bits => someipx_wire::ReceiveReturnCode::Low6Bits,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn address(name: &str, index: u32, up: bool) -> InterfaceAddress {
        InterfaceAddress {
            interface: name.into(),
            address: "127.0.0.1".parse().unwrap(),
            index,
            up,
        }
    }
    #[test]
    fn withdrawing_one_address_preserves_its_neighbour_on_the_same_interface() {
        let mut state = Observations::default();
        let a = address("a", 1, true);
        let b = InterfaceAddress {
            address: "127.0.0.2".parse().unwrap(),
            ..a.clone()
        };
        let both = state.observe(vec![a.clone(), b.clone()]).unwrap();
        let second = both.generation("a", b.address).unwrap();
        assert_ne!(both.generation("a", a.address).unwrap(), second);
        let remaining = state.observe(vec![b.clone()]).unwrap();
        assert_eq!(remaining.generation("a", a.address), None);
        assert_eq!(remaining.generation("a", b.address), Some(second));
    }
    #[test]
    fn network_generation_survives_missed_states_and_is_scoped_and_bounded() {
        let mut state = Observations::default();
        let a = address("a", 1, true);
        let b = address("b", 2, true);
        let first = state.observe(vec![a.clone(), b.clone()]).unwrap();
        let ga = first.generation("a", a.address).unwrap();
        let gb = first.generation("b", b.address).unwrap();
        assert_eq!(
            state.observe(vec![b.clone(), a.clone()]).unwrap(),
            first,
            "enumeration ordering is not a network change"
        );
        state
            .observe(vec![address("a", 1, false), b.clone()])
            .unwrap();
        let restored = state.observe(vec![a.clone(), b.clone()]).unwrap();
        assert_ne!(restored.revision, first.revision);
        assert_ne!(restored.generation("a", a.address), Some(ga));
        assert_eq!(restored.generation("b", b.address), Some(gb));
        assert_eq!(restored.interfaces, first.interfaces);
        let changed = state
            .observe(vec![address("a", 3, true), b.clone()])
            .unwrap();
        assert_ne!(
            changed.generation("a", a.address),
            restored.generation("a", a.address)
        );
        state.observe(vec![b.clone()]).unwrap();
        assert_eq!(state.snapshot.observations.len(), 1);
        let reappeared = state.observe(vec![a, b]).unwrap();
        assert_ne!(
            reappeared.generation("a", "127.0.0.1".parse().unwrap()),
            Some(ga)
        );
        assert_eq!(reappeared.observations.len(), 2);
    }
}

#[cfg(all(test, unix))]
#[path = "host_latency_test.rs"]
pub(crate) mod latency;

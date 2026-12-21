//! One process-wide interface observation source; actors retain its network generation.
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
    sync::{Mutex, OnceLock, RwLock},
};
#[derive(Clone, Debug, PartialEq, Eq)]
struct Observation {
    index: u32,
    up: bool,
    generation: u64,
}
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
            let generation = match self
                .snapshot
                .observation(&interface.interface, interface.address)
            {
                Some(previous)
                    if previous.index == interface.index && previous.up == interface.up =>
                {
                    previous.generation
                }
                _ => allocate()?,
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
                    },
                );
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
fn observations() -> &'static RwLock<Observations> {
    static STATE: OnceLock<RwLock<Observations>> = OnceLock::new();
    STATE.get_or_init(Default::default)
}
fn changes_sender() -> &'static tokio::sync::watch::Sender<u64> {
    static CHANGES: OnceLock<tokio::sync::watch::Sender<u64>> = OnceLock::new();
    CHANGES.get_or_init(|| tokio::sync::watch::channel(0).0)
}
pub(crate) fn changes() -> tokio::sync::watch::Receiver<u64> {
    changes_sender().subscribe()
}
fn publish_interfaces(interfaces: Vec<InterfaceAddress>) -> io::Result<NetworkSnapshot> {
    let mut state = observations().write().unwrap();
    let snapshot = state.observe(interfaces)?;
    // Notify while the observation lock still excludes readers: a sender
    // cannot observe a new binding without the corresponding wake being ready.
    changes_sender().send_if_modified(|revision| {
        if *revision == snapshot.revision {
            false
        } else {
            *revision = snapshot.revision;
            true
        }
    });
    Ok(snapshot)
}
fn sampling() -> &'static Mutex<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    &LOCK
}
/// Serialize enumeration, not configuration work. Publish only while holding a
/// short snapshot lock, so reactors never wait for certificate loading or binds.
pub(crate) fn sample_interfaces() -> io::Result<NetworkSnapshot> {
    let _sample = sampling().lock().unwrap();
    match someipx_platform::interfaces() {
        Ok(interfaces) => publish_interfaces(interfaces),
        Err(error) => {
            publish_interfaces(Vec::new())?;
            Err(error)
        }
    }
}
pub(crate) fn interface_snapshot() -> NetworkSnapshot {
    observations().read().unwrap().snapshot.clone()
}
pub(crate) fn network_generation(interface: &str, address: IpAddr) -> Option<u64> {
    observations()
        .read()
        .unwrap()
        .snapshot
        .generation(interface, address)
}
pub fn generation(domain: &Domain) -> Option<u64> {
    network_generation(&domain.interface, domain.address)
}
pub fn online(domain: &Domain) -> bool {
    generation(domain).is_some()
}
thread_local! {static STATES:RefCell<BTreeMap<String,Option<u64>>>=const{RefCell::new(BTreeMap::new())};}
pub fn start(
    runtime: crate::execution::SharedState,
    configs: Rc<RefCell<ConfigStore>>,
    mut config_changes: tokio::sync::watch::Receiver<u64>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        let mut network = changes();
        while !*stop.borrow() {
            let effective = configs.borrow().effective().clone();
            let snapshot = interface_snapshot();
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
            let previous =
                STATES.with(|states| std::mem::replace(&mut *states.borrow_mut(), next.clone()));
            for (domain, generation) in &next {
                if previous.get(domain) != Some(generation) {
                    let mut state = runtime.borrow_mut();
                    // Invalidate previous network work even if a busy reactor
                    // observes only the final online state after down/up.
                    if generation.is_some() && previous.get(domain).is_some_and(Option::is_some) {
                        state.set_domain_online(domain, false);
                    }
                    state.set_domain_online(domain, generation.is_some());
                    #[cfg(all(test, unix))]
                    if domain == "q04" && generation.is_none() {
                        latency::APPLIED.set(Some(std::time::Instant::now()));
                    }
                }
            }
            for domain in previous.keys().filter(|domain| !next.contains_key(*domain)) {
                runtime.borrow_mut().forget_domain(domain);
            }
            tokio::select! {_=stop.changed()=>break,_=network.changed()=>{},_=config_changes.changed()=>{}}
        }
    })
}
static NATIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn monitor_name() -> &'static str {
    if !NATIVE.load(std::sync::atomic::Ordering::Relaxed) {
        "50ms polling"
    } else if cfg!(target_os = "macos") {
        "PF_ROUTE"
    } else {
        "NETLINK_ROUTE"
    }
}
#[cfg(unix)]
pub fn monitor(
    configuration: crate::Configuration,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_local(async move {
        // Subscribe before the first enumeration to close the startup race.
        let mut events = someipx_platform::interface_events::InterfaceEvents::open()
            .inspect_err(|e| log::warn!("interface notifications unavailable: {e}; polling"))
            .ok();
        NATIVE.store(events.is_some(), std::sync::atomic::Ordering::Relaxed);
        let mut failed = false;
        let mut retry = tokio::time::interval(INTERFACE_POLL);
        retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let result = tokio::task::spawn_blocking(sample_interfaces).await;
            match result {
                Ok(Ok(_)) => {
                    if failed {
                        log::info!("interface enumeration recovered");
                    }
                    failed = false;
                }
                failure => {
                    if !failed {
                        log::warn!(
                            "interface enumeration failed; configured domains become offline outcome={}",
                            if failure.is_err() {
                                "task_failed"
                            } else {
                                "platform_error"
                            }
                        );
                    }
                    failed = true;
                    if failure.is_err() {
                        let _ = publish_interfaces(Vec::new());
                    }
                }
            }
            configuration.refresh_network();
            let Some(source) = &events else {
                tokio::select! { _=stop.changed()=>return, _=tokio::time::sleep(INTERFACE_POLL)=>continue }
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
                            log::warn!("interface notifications stopped: {e}; polling");
                            NATIVE.store(false, std::sync::atomic::Ordering::Relaxed);
                            events = None;
                        }
                        break;
                    }
                }
            }
        }
    })
}
#[cfg(test)]
pub(crate) fn observe_for_test(interfaces: Vec<InterfaceAddress>) -> NetworkSnapshot {
    let _sample = sampling().lock().unwrap();
    publish_interfaces(interfaces).unwrap()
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

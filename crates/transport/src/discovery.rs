//! Stateful SD service discovery over real UDP. Network ownership and application delivery stay in runtime.
//! Protocol references use AUTOSAR Foundation R24-11 SOME/IP Service Discovery Protocol.
use crate::Error;
use someipx_observability::{KeyedRateLimiter, Suppressed};
#[cfg(test)]
use someipx_wire::Message;

static SD_RATE: KeyedRateLimiter<12> = KeyedRateLimiter::protocol();
const RATE_ACK_DOWNGRADE: usize = 0;
const RATE_TRANSMIT: usize = 1;
const RATE_DECODE: usize = 2;
const RATE_PEER_CAP: usize = 3;
const RATE_OFFER: usize = 4;
const RATE_SUBSCRIBE_NACK: usize = 5;
const RATE_ACK_REJECT: usize = 6;
const RATE_ENTRY_DROP: usize = 7;
const RATE_PEER_REBOOT: usize = 8;
const RATE_BAD_OPTIONS: usize = 9;
const RATE_RETRY_EXHAUSTED: usize = 10;
const RATE_ACK_MISMATCH: usize = 11;
use someipx_wire::protocol::ip_protocol;
use someipx_wire::sd::{
    DecodeError, Entry, Lease, OfferScheduler, OfferTiming, OfferTrigger, OptionValue, Packet,
    RebootTracker,
};
use someipx_wire::sd::{entry_type, option_type};
use someipx_wire::{Error as WireError, decode_datagram};
#[cfg(test)]
use std::net::UdpSocket;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    rc::Rc,
    time::{Duration, Instant},
};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceKey {
    pub service: u16,
    pub instance: u16,
    pub major: u8,
}
#[derive(Debug, Clone)]
pub struct RemoteService {
    pub key: ServiceKey,
    pub minor: u32,
    pub peer: SocketAddr,
    pub endpoints: Vec<OptionValue>,
    pub lease: Lease,
    pub multicast_offer: bool,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionState {
    Pending,
    Active,
    Rejected(SubscriptionRejection),
    Expired,
    Recovering,
    Closed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubscriptionRejection {
    PeerNack,
    InvalidAck,
    LocalEventCapacity,
}
#[derive(Debug, Clone)]
pub enum Event {
    Available(RemoteService),
    Unavailable {
        key: ServiceKey,
        peer: SocketAddr,
        cause: RemoteLoss,
    },
    PeerRestarted(SocketAddr),
    MulticastEndpoint {
        key: ServiceKey,
        group: u16,
        endpoint: Option<SocketAddr>,
    },
    Subscription {
        key: ServiceKey,
        group: u16,
        state: SubscriptionState,
    },
    Subscribed {
        registration: ProviderRegistration,
        endpoints: Vec<OptionValue>,
        initial: bool,
    },
    InitialValueRetry {
        registration: ProviderRegistration,
        endpoints: Vec<OptionValue>,
    },
    Unsubscribed {
        key: ServiceKey,
        group: u16,
        peer: SocketAddr,
    },
}
/// One continuous provider-side registration. A Stop, expiry or provider
/// withdrawal ends it even if the peer later reuses every protocol field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderRegistration {
    pub key: ServiceKey,
    pub group: u16,
    pub peer: SocketAddr,
    pub counter: u8,
    generation: u64,
}
impl ProviderRegistration {
    fn identity(self) -> (ServiceKey, u16, SocketAddr, u8) {
        (self.key, self.group, self.peer, self.counter)
    }
}
struct Offered {
    withdrawing: bool,
    minor: u32,
    ttl: u32,
    endpoints: Vec<OptionValue>,
    groups: Vec<u16>,
    multicast: HashMap<u16, MulticastDelivery>,
    schedule: OfferScheduler,
    response_range: (u64, u64),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum SubscriptionClose {
    Pending,
    Queued,
    Sent,
}
#[derive(Clone, Copy)]
struct MulticastDelivery {
    endpoint: SocketAddr,
    threshold: u32,
}
struct WantedSubscription {
    peer: SocketAddr,
    group: u16,
    counter: u8,
    ttl: u32,
    endpoints: Vec<OptionValue>,
    state: SubscriptionState,
    lease: Lease,
    next_retry: Option<u64>,
    sent_once: bool,
    retries: u32,
    retry_exhausted_logged: bool,
    awaiting_ack: bool,
    monitor_ack: bool,
    initial_requested: bool,
    closing: Option<SubscriptionClose>,
    multicast_endpoint: Option<SocketAddr>,
}
struct StaticSubscriberBinding {
    generation: u64,
    overridden: bool,
}
/// Current validity of one accepted registration, captured by queued writes.
/// Its state is never reused by a later registration with identical wire fields.
#[derive(Clone)]
pub struct SubscriptionValidity(Rc<RegistrationValidity>);
struct RegistrationValidity {
    live: Cell<bool>,
    lease: Cell<Lease>,
    origin: Cell<Instant>,
    virtual_clock: Option<Rc<Cell<u64>>>,
    association: RefCell<Option<SubscriptionLifetime>>,
}
impl SubscriptionValidity {
    fn new(
        origin: Instant,
        virtual_clock: Option<Rc<Cell<u64>>>,
        lease: Lease,
        association: Option<SubscriptionLifetime>,
    ) -> Self {
        Self(Rc::new(RegistrationValidity {
            live: Cell::new(true),
            lease: Cell::new(lease),
            origin: Cell::new(origin),
            virtual_clock,
            association: RefCell::new(association),
        }))
    }
    fn valid_at(&self, now: u64) -> bool {
        self.0.live.get()
            && self.0.lease.get().valid(now)
            && self
                .0
                .association
                .borrow()
                .as_ref()
                .is_none_or(|valid| valid())
    }
    pub fn is_valid(&self) -> bool {
        let now = match &self.0.virtual_clock {
            Some(clock) => clock.get(),
            None => self
                .0
                .origin
                .get()
                .elapsed()
                .as_millis()
                .min(u64::MAX as u128) as u64,
        };
        self.valid_at(now)
    }
    /// Report an actual failure of a write involving this registration.
    pub fn fail(&self) {
        self.0.live.set(false);
    }
    fn renew(&self, origin: Instant, lease: Lease, association: Option<SubscriptionLifetime>) {
        self.0.origin.set(origin);
        self.0.lease.set(lease);
        *self.0.association.borrow_mut() = association;
    }
}
struct ProviderSubscription {
    registration: ProviderRegistration,
    validity: SubscriptionValidity,
    initial_retry_at: Option<u64>,
    endpoints: Vec<OptionValue>,
}
impl ProviderSubscription {
    fn valid(&self, now: u64) -> bool {
        self.validity.valid_at(now)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteLoss {
    Expired,
    Withdrawn,
    Rebooted,
    Released,
}
type FindIdentity = (u16, u16, u8, u32);
enum Delayed {
    Offer(ServiceKey, SocketAddr, bool),
    Subscribe(ServiceKey, u16, u8, bool),
}
/// Inclusive, unbiased delay selection; invalid ranges never become traffic.
pub fn random_delay(min: u64, max: u64) -> Result<u64, Error> {
    if min > max || max > 60_000 {
        return Err(WireError::Configuration.into());
    }
    if min == max {
        return Ok(min);
    }
    let width = max - min + 1;
    loop {
        let mut bytes = [0; 8];
        getrandom::fill(&mut bytes).map_err(|e| io::Error::other(e.to_string()))?;
        let value = u64::from_ne_bytes(bytes);
        let limit = u64::MAX - u64::MAX % width;
        if value < limit {
            return Ok(min + value % width);
        }
    }
}
type FindSchedule = (u64, u32, u64, u32);
/// An actual provider transport association's lifetime, not its queue capacity.
pub type SubscriptionLifetime = Box<dyn Fn() -> bool>;
pub type SubscriptionValidator =
    Box<dyn Fn(ServiceKey, u16, &[OptionValue]) -> Option<SubscriptionLifetime>>;
pub type AcknowledgementValidator = Box<dyn Fn(ServiceKey, u16, &[OptionValue]) -> bool>;
pub type OfferValidator = Box<dyn Fn(ServiceKey, &[OptionValue]) -> bool>;
/// Offer scheduling and multicast-Find response policy for one service instance.
pub struct OfferConfig {
    pub schedule: OfferTiming,
    pub response_min_ms: u64,
    pub response_max_ms: u64,
}
enum SentTimer {
    Offer(ServiceKey, OfferTrigger),
    Find(FindIdentity, FindSchedule),
    Subscribe(ServiceKey, u16, u8, bool),
    StopSubscribe(ServiceKey, u16, u8),
}
struct PendingPacket {
    target: SocketAddr,
    reply: bool,
    packet: Packet,
    after_send: Vec<Event>,
    timers: Vec<(usize, SentTimer)>,
    registrations: Vec<(usize, ProviderRegistration)>,
}
impl PendingPacket {
    fn retain_entries(&mut self, mut keep: impl FnMut(usize, &Entry) -> bool) {
        let mut positions = vec![None; self.packet.entries.len()];
        let mut old = 0;
        let mut new = 0;
        self.packet.entries.retain(|entry| {
            let retained = keep(old, entry);
            if retained {
                positions[old] = Some(new);
                new += 1;
            }
            old += 1;
            retained
        });
        self.timers.retain_mut(|(index, _)| {
            if let Some(position) = positions[*index] {
                *index = position;
                true
            } else {
                false
            }
        });
        self.registrations.retain_mut(|(index, _)| {
            if let Some(position) = positions[*index] {
                *index = position;
                true
            } else {
                false
            }
        });
    }
}
#[derive(Debug, Clone, Copy)]
struct SendSession {
    next: u16,
    reboot: bool,
    sent: bool,
    retry_at: Option<u64>,
}
impl Default for SendSession {
    fn default() -> Self {
        Self {
            next: 1,
            reboot: true,
            sent: false,
            retry_at: None,
        }
    }
}
impl SendSession {
    fn sent(&mut self) {
        self.sent = true;
        self.retry_at = None;
        if self.next == u16::MAX {
            self.next = 1;
            self.reboot = false;
        } else {
            self.next += 1;
        }
    }
}
#[derive(Default)]
struct Peer {
    send: SendSession,
    history: [RebootTracker; 2],
    received: bool,
}
/// Per-domain control resources. A peer is the logical SD IP/port endpoint,
/// including an applicable SD Endpoint Option, not a business-data endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryStatus {
    pub peer_capacity: usize,
    pub peers: usize,
    pub pending_replies: usize,
    pub queued_packets: usize,
    pub peer_capacity_drops: u64,
    pub receive_paused: bool,
    pub send_errors: u64,
}
// An input UDP datagram contains at most this many 16-byte SD Entries.
// Each accepted Subscribe produces one ACK/NACK, optionally referencing one
// Multicast Option (maximum 24 encoded bytes for IPv6). Charging a complete
// SOME/IP/SD header for every Entry also covers one reply per output packet.
const DATAGRAM_REPLY_ENTRIES: usize = 65535 / someipx_wire::sd::ENTRY_BYTES;
const MAX_ACK_REPLY_BYTES: usize =
    someipx_wire::protocol::HEADER_BYTES + 12 + someipx_wire::sd::ENTRY_BYTES + 24;
const DATAGRAM_REPLY_BYTES: usize = DATAGRAM_REPLY_ENTRIES * MAX_ACK_REPLY_BYTES;
const REPLY_ENTRIES_CAPACITY: usize = 2 * DATAGRAM_REPLY_ENTRIES;
const REPLY_BYTES_CAPACITY: usize = 2 * DATAGRAM_REPLY_BYTES;
#[derive(Default, Debug, PartialEq, Eq)]
struct ReplyUsage {
    packets: usize,
    entries: usize,
    bytes: usize,
}
/// Each instance is one interface/domain. Use separate instances for different VLAN/IP bindings.
#[cfg(unix)]
struct DatagramReadiness {
    unicast: tokio::io::unix::AsyncFd<std::net::UdpSocket>,
    multicast: Option<tokio::io::unix::AsyncFd<std::net::UdpSocket>>,
}
#[derive(Clone, Copy)]
struct Sender {
    datagram_ip: IpAddr,
    sd: SocketAddr,
}
enum TransportBackend {
    Socket(crate::datagram::DatagramSocket),
    Simulated {
        local: SocketAddr,
        interface: u32,
        sent: RefCell<VecDeque<(SocketAddr, Vec<u8>)>>,
    },
}
impl TransportBackend {
    #[inline]
    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::Socket(socket) => socket.local_addr(),
            Self::Simulated { local, .. } => *local,
        }
    }
    #[inline]
    fn interface_index(&self) -> u32 {
        match self {
            Self::Socket(socket) => socket.interface_index(),
            Self::Simulated { interface, .. } => *interface,
        }
    }
    fn send_to(&self, bytes: &[u8], target: SocketAddr) -> Result<(), Error> {
        match self {
            Self::Socket(socket) => socket.send_to(bytes, target),
            Self::Simulated { sent, .. } => {
                sent.borrow_mut().push_back((target, bytes.to_vec()));
                Ok(())
            }
        }
    }
    fn recv(&self, timeout: Duration) -> Result<crate::datagram::Datagram, Error> {
        match self {
            Self::Socket(socket) => socket.recv(timeout),
            Self::Simulated { .. } => Err(Error::Timeout),
        }
    }
    fn try_recv(&self) -> Result<crate::datagram::Datagram, Error> {
        match self {
            Self::Socket(socket) => socket.try_recv(),
            Self::Simulated { .. } => Err(Error::Timeout),
        }
    }
    #[cfg(any(unix, test))]
    fn nonblocking_descriptors(
        &self,
    ) -> Result<(std::net::UdpSocket, Option<std::net::UdpSocket>), Error> {
        match self {
            Self::Socket(socket) => socket.nonblocking_descriptors(),
            Self::Simulated { .. } => Err(WireError::Configuration.into()),
        }
    }
}
/// Read-only structural and lease snapshot of [`DiscoveryEngine`] for deterministic verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryInspection {
    pub now_ms: u64,
    pub peer_capacity: usize,
    pub peers: usize,
    pub peer_capacity_drops: u64,
    pub multicast_next_session: u16,
    pub multicast_reboot: bool,
    pub active_offers: usize,
    pub withdrawing_offers: usize,
    pub active_remotes: usize,
    pub expired_unreported_remotes: usize,
    pub wanted_subscriptions: usize,
    pub active_wanted_subscriptions: usize,
    pub expired_active_wanted_subscriptions: usize,
    pub provided_subscriptions: usize,
    pub expired_provided_subscriptions: usize,
    pub delayed_actions: usize,
    pub scheduled_finds: usize,
    pub queued_events: usize,
    pub outbound_packets: usize,
}
pub struct DiscoveryEngine {
    domain: String,
    udp: TransportBackend,
    #[cfg(unix)]
    readiness: Option<DatagramReadiness>,
    nonblocking: bool,
    outbound: VecDeque<PendingPacket>,
    batching: bool,
    target: SocketAddr,
    origin: Instant,
    virtual_clock: Option<Rc<Cell<u64>>>,
    delay_rng: Option<u64>,
    peers: HashMap<SocketAddr, Peer>,
    multicast_session: SendSession,
    peer_capacity_drops: u64,
    send_errors: u64,
    offered: HashMap<ServiceKey, Offered>,
    remote: HashMap<ServiceKey, RemoteService>,
    remote_losses: HashMap<ServiceKey, RemoteLoss>,
    wanted: HashMap<(ServiceKey, u16), WantedSubscription>,
    provided: HashMap<(ServiceKey, u16, SocketAddr, u8), ProviderSubscription>,
    provider_subscription_revision: u64,
    next_provider_registration: Option<u64>,
    static_subscribers: HashMap<(ServiceKey, u16, SocketAddr), StaticSubscriberBinding>,
    finds: Vec<(u16, u16, u8, u32)>,
    find_schedule: HashMap<FindIdentity, FindSchedule>,
    find_timing: Option<(u64, u64, u64, u32)>,
    events: VecDeque<Event>,
    max_objects: usize,
    retry_delay_ms: u64,
    retry_max: u32,
    subscription_validator: Option<SubscriptionValidator>,
    offer_validator: Option<OfferValidator>,
    ack_validator: Option<AcknowledgementValidator>,
    subscription_response_range: (u64, u64),
    allowed_subscriber_addresses: BTreeSet<IpAddr>,
    reply_to_find_without_unicast_flag: bool,
    has_more_inbound: bool,
    delayed: VecDeque<(u64, Delayed)>,
    #[cfg(test)]
    send_failures: VecDeque<io::ErrorKind>,
}
impl Drop for DiscoveryEngine {
    fn drop(&mut self) {
        for subscription in self.provided.values() {
            subscription.validity.fail();
        }
    }
}
impl DiscoveryEngine {
    pub fn bind(local: SocketAddr, target: SocketAddr, max_objects: usize) -> Result<Self, Error> {
        if max_objects == 0 {
            return Err(WireError::Configuration.into());
        }
        let udp = crate::datagram::DatagramSocket::bind(
            local,
            target.ip().is_multicast().then_some(target.ip()),
        )?;
        Self::with_datagram(udp, target, max_objects)
    }
    pub fn with_datagram(
        udp: crate::datagram::DatagramSocket,
        target: SocketAddr,
        max_objects: usize,
    ) -> Result<Self, Error> {
        if max_objects == 0
            || udp.group() != target.ip().is_multicast().then_some(target.ip())
            || udp.local_addr().is_ipv4() != target.is_ipv4()
        {
            return Err(WireError::Configuration.into());
        }
        Ok(Self {
            domain: "-".to_owned(),
            udp: TransportBackend::Socket(udp),
            #[cfg(unix)]
            readiness: None,
            nonblocking: false,
            outbound: VecDeque::new(),
            batching: false,
            target,
            origin: Instant::now(),
            virtual_clock: None,
            delay_rng: None,
            peers: HashMap::new(),
            multicast_session: SendSession::default(),
            peer_capacity_drops: 0,
            send_errors: 0,
            offered: HashMap::new(),
            remote: HashMap::new(),
            remote_losses: HashMap::new(),
            wanted: HashMap::new(),
            provided: HashMap::new(),
            provider_subscription_revision: 0,
            next_provider_registration: Some(1),
            static_subscribers: HashMap::new(),
            finds: vec![],
            find_schedule: HashMap::new(),
            find_timing: None,
            events: VecDeque::new(),
            max_objects,
            retry_delay_ms: 500,
            retry_max: 3,
            subscription_validator: None,
            offer_validator: None,
            ack_validator: None,
            subscription_response_range: (0, 0),
            allowed_subscriber_addresses: BTreeSet::new(),
            reply_to_find_without_unicast_flag: true,
            has_more_inbound: false,
            delayed: VecDeque::new(),
            #[cfg(test)]
            send_failures: VecDeque::new(),
        })
    }
    /// Construct an in-memory virtual-clock SOME/IP-SD engine starting at `0 ms`
    /// with deterministic seeded jitter selection and zero OS UDP sockets.
    pub fn simulated(
        local: SocketAddr,
        target: SocketAddr,
        max_objects: usize,
        seed: u64,
    ) -> Result<Self, Error> {
        if max_objects == 0
            || local.ip().is_unspecified()
            || local.ip().is_multicast()
            || local.port() == 0
            || local.is_ipv4() != target.is_ipv4()
        {
            return Err(WireError::Configuration.into());
        }
        Ok(Self {
            domain: "-".to_owned(),
            udp: TransportBackend::Simulated {
                local,
                interface: 0,
                sent: RefCell::new(VecDeque::new()),
            },
            #[cfg(unix)]
            readiness: None,
            nonblocking: false,
            outbound: VecDeque::new(),
            batching: false,
            target,
            origin: Instant::now(),
            virtual_clock: Some(Rc::new(Cell::new(0))),
            delay_rng: Some(seed ^ 0x9e37_79b9_7f4a_7c15),
            peers: HashMap::new(),
            multicast_session: SendSession::default(),
            peer_capacity_drops: 0,
            send_errors: 0,
            offered: HashMap::new(),
            remote: HashMap::new(),
            remote_losses: HashMap::new(),
            wanted: HashMap::new(),
            provided: HashMap::new(),
            provider_subscription_revision: 0,
            next_provider_registration: Some(1),
            static_subscribers: HashMap::new(),
            finds: vec![],
            find_schedule: HashMap::new(),
            find_timing: None,
            events: VecDeque::new(),
            max_objects,
            retry_delay_ms: 500,
            retry_max: 3,
            subscription_validator: None,
            offer_validator: None,
            ack_validator: None,
            subscription_response_range: (0, 0),
            allowed_subscriber_addresses: BTreeSet::new(),
            reply_to_find_without_unicast_flag: true,
            has_more_inbound: false,
            delayed: VecDeque::new(),
            #[cfg(test)]
            send_failures: VecDeque::new(),
        })
    }
    pub fn set_domain(&mut self, domain: impl Into<String>) {
        let name = domain.into();
        self.domain = if name.is_empty() {
            "-".to_owned()
        } else {
            name
        };
    }

    fn sample_delay(&mut self, min: u64, max: u64) -> Result<u64, Error> {
        if min > max || max > 60_000 {
            return Err(WireError::Configuration.into());
        }
        if min == max {
            return Ok(min);
        }
        if let Some(state) = &mut self.delay_rng {
            let width = max - min + 1;
            loop {
                *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = *state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                let value = z ^ (z >> 31);
                let limit = u64::MAX - u64::MAX % width;
                if value < limit {
                    return Ok(min + value % width);
                }
            }
        }
        random_delay(min, max)
    }
    pub fn clock_ms(&self) -> u64 {
        self.now()
    }
    /// Advance the virtual monotonic clock by `delta_ms` and drive all due SD
    /// timers and ready outbound transmissions.
    pub fn advance_clock(&mut self, delta_ms: u64) -> Result<(), Error> {
        let Some(clock) = &self.virtual_clock else {
            return Err(WireError::Configuration.into());
        };
        clock.set(clock.get().saturating_add(delta_ms));
        self.flush_all_ready()?;
        let tick_res = self.tick();
        let flush_res = self.flush_all_ready();
        tick_res.and(flush_res)
    }
    /// Feed an inbound UDP datagram into the simulated SD engine and flush
    /// resulting outbound transmissions.
    pub fn inject_datagram(&mut self, datagram: crate::datagram::Datagram) -> Result<(), Error> {
        if self.virtual_clock.is_none() {
            return Err(WireError::Configuration.into());
        }
        let recv_res = self.receive_datagram(datagram);
        let flush_res = self.flush_all_ready();
        recv_res.and(flush_res)
    }
    fn flush_all_ready(&mut self) -> Result<(), Error> {
        let max_passes = self.outbound.len() / 32 + 2;
        for _ in 0..max_passes {
            if self.next_send_index().is_none() {
                break;
            }
            self.flush_outbound()?;
        }
        Ok(())
    }
    /// Pop the oldest transmitted raw wire datagram `(target, bytes)` in simulated mode.
    pub fn pop_outbound(&mut self) -> Option<(SocketAddr, Vec<u8>)> {
        match &self.udp {
            TransportBackend::Socket(_) => None,
            TransportBackend::Simulated { sent, .. } => sent.borrow_mut().pop_front(),
        }
    }
    /// Check whether `peer` holds an admitted logical peer slot.
    pub fn has_peer(&self, peer: SocketAddr) -> bool {
        self.peers.contains_key(&peer)
    }
    /// Inspect `(next_session_id, reboot_flag)` for multicast `target` or an admitted unicast `peer`.
    pub fn outbound_session(&self, target: SocketAddr) -> Option<(u16, bool)> {
        if target == self.target || target.ip().is_multicast() {
            Some((self.multicast_session.next, self.multicast_session.reboot))
        } else {
            self.peers
                .get(&target)
                .map(|peer| (peer.send.next, peer.send.reboot))
        }
    }
    /// Capture a read-only structural and lease snapshot at the current clock instant.
    pub fn inspect(&self) -> DiscoveryInspection {
        let now = self.now();
        let active_offers = self.offered.values().filter(|o| !o.withdrawing).count();
        let withdrawing_offers = self.offered.values().filter(|o| o.withdrawing).count();
        let active_remotes = self.remote.values().filter(|r| r.lease.valid(now)).count();
        let expired_unreported_remotes =
            self.remote.values().filter(|r| !r.lease.valid(now)).count();
        let wanted_subscriptions = self.wanted.len();
        let active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && s.lease.valid(now))
            .count();
        let expired_active_wanted_subscriptions = self
            .wanted
            .values()
            .filter(|s| s.state == SubscriptionState::Active && !s.lease.valid(now))
            .count();
        let provided_subscriptions = self.provided.len();
        let expired_provided_subscriptions =
            self.provided.values().filter(|s| !s.valid(now)).count();
        DiscoveryInspection {
            now_ms: now,
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            multicast_next_session: self.multicast_session.next,
            multicast_reboot: self.multicast_session.reboot,
            active_offers,
            withdrawing_offers,
            active_remotes,
            expired_unreported_remotes,
            wanted_subscriptions,
            active_wanted_subscriptions,
            expired_active_wanted_subscriptions,
            provided_subscriptions,
            expired_provided_subscriptions,
            delayed_actions: self.delayed.len(),
            scheduled_finds: self.find_schedule.len(),
            queued_events: self.events.len() + self.deferred_events(),
            outbound_packets: self.outbound.len(),
        }
    }
    /// Trusted deployment alternatives to the IP source of the Subscribe datagram.
    pub fn set_allowed_subscriber_addresses(&mut self, addresses: BTreeSet<IpAddr>) {
        self.allowed_subscriber_addresses = addresses;
    }
    /// Explicit interoperability behavior for Find only; other U=0 Entries
    /// retain R24-11 rejection, including subscriptions and Offers.
    pub fn set_find_without_unicast_flag_reply(&mut self, enabled: bool) {
        self.reply_to_find_without_unicast_flag = enabled;
    }
    fn send_find_offer(
        &mut self,
        key: ServiceKey,
        peer: SocketAddr,
        force_multicast: bool,
    ) -> Result<(), Error> {
        let multicast = force_multicast
            || self
                .offered
                .get(&key)
                .is_some_and(|offer| offer.schedule.multicast_find_response(self.now()));
        self.send_offer(
            key,
            if multicast {
                OfferTrigger::MulticastFindResponse
            } else {
                OfferTrigger::UnicastFindResponse
            },
            if multicast { self.target } else { peer },
        )
    }
    pub fn configure_subscription_response_delay(
        &mut self,
        min: u64,
        max: u64,
    ) -> Result<(), Error> {
        random_delay(min, max)?;
        self.subscription_response_range = (min, max);
        Ok(())
    }
    fn defer(&mut self, action: Delayed) -> Result<u64, Error> {
        if self.delayed.len() >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        let range = match &action {
            Delayed::Offer(key, _, _) => {
                self.offered
                    .get(key)
                    .ok_or(WireError::Configuration)?
                    .response_range
            }
            Delayed::Subscribe(..) => self.subscription_response_range,
        };
        let delay = self.sample_delay(range.0, range.1)?;
        self.delayed
            .push_back((self.now().saturating_add(delay), action));
        Ok(delay)
    }
    pub fn set_subscription_validator(&mut self, validator: SubscriptionValidator) {
        self.subscription_validator = Some(validator);
    }
    /// Check required transports and supported addresses before caching an Offer.
    pub fn set_offer_validator(&mut self, validator: OfferValidator) {
        self.offer_validator = Some(validator);
    }
    /// Check application transport capabilities before accepting an ACK. In
    /// particular, UDP on the wire does not imply DTLS supports multicast.
    pub fn set_ack_validator(&mut self, validator: AcknowledgementValidator) {
        self.ack_validator = Some(validator);
    }
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        Ok(self.udp.local_addr())
    }
    pub fn configure_retry(&mut self, delay_ms: u64, max: u32) -> Result<(), Error> {
        if delay_ms == 0 {
            return Err(WireError::Configuration.into());
        }
        self.retry_delay_ms = delay_ms;
        self.retry_max = max;
        Ok(())
    }
    fn now(&self) -> u64 {
        match &self.virtual_clock {
            Some(clock) => clock.get(),
            None => self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }
    fn deferred_events(&self) -> usize {
        self.outbound
            .iter()
            .map(|packet| packet.after_send.len())
            .sum()
    }
    fn emit(&mut self, event: Event) -> Result<(), Error> {
        if self.events.len() + self.deferred_events() >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        self.events.push_back(event);
        Ok(())
    }
    // PRS_SOMEIPSD_00464: publish initial-value work only after its ACK's
    // actual datagram send completes. Events and deferred work share one cap.
    fn emit_after_send(&mut self, target: SocketAddr, event: Event) -> Result<(), Error> {
        if self.events.len() + self.deferred_events() >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        if let Some(packet) = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == target)
        {
            packet.after_send.push(event);
            Ok(())
        } else {
            self.emit(event)
        }
    }
    fn client_delivery(endpoints: &[OptionValue]) -> Vec<OptionValue> {
        // A client's multicast destination carries regular UDP events; its
        // ordinary UDP endpoint remains available for unicast Field initials.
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
                        .is_ok_and(|(_, _, protocol)| protocol != 17)
            })
            .cloned()
            .collect()
    }
    fn multicast_delivery(&self, key: ServiceKey, group: u16) -> Option<SocketAddr> {
        let policy = self.offered.get(&key)?.multicast.get(&group)?;
        match policy.threshold {
            0 => None,
            1 => Some(policy.endpoint),
            threshold => {
                // PRS_SOMEIPSD_00851: renewals and parallel Counters with the
                // same UDP destination do not count as different clients.
                let endpoints: HashSet<_> = self
                    .provided
                    .iter()
                    .filter(|((service, eventgroup, _, _), subscription)| {
                        *service == key && *eventgroup == group && subscription.valid(self.now())
                    })
                    .flat_map(|(_, subscription)| Self::client_delivery(&subscription.endpoints))
                    .filter_map(|option| option.endpoint().ok())
                    .filter(|(_, _, protocol)| *protocol == 17)
                    .collect();
                (endpoints.len() >= threshold as usize).then_some(policy.endpoint)
            }
        }
    }
    pub fn provider_subscription_revision(&self) -> u64 {
        self.provider_subscription_revision
    }
    pub fn has_multicast_group(&self, key: ServiceKey) -> bool {
        self.offered
            .get(&key)
            .is_some_and(|offer| !offer.multicast.is_empty())
    }
    pub fn subscribers(
        &self,
        key: ServiceKey,
        group: u16,
    ) -> Vec<(ProviderRegistration, Vec<OptionValue>)> {
        let multicast = self.multicast_delivery(key, group);
        self.provided
            .iter()
            .filter(|((service, eventgroup, _, _), subscription)| {
                *service == key && *eventgroup == group && subscription.valid(self.now())
            })
            .map(|(_, subscription)| {
                let options = if let Some(address) = multicast {
                    let mut endpoints: Vec<_> = subscription
                        .endpoints
                        .iter()
                        .filter(|option| {
                            option
                                .endpoint()
                                .is_ok_and(|(_, _, protocol)| protocol == 6)
                        })
                        .cloned()
                        .collect();
                    endpoints.push(OptionValue::ip(address.ip(), address.port(), false, true));
                    endpoints
                } else {
                    Self::client_delivery(&subscription.endpoints)
                };
                (subscription.registration, options)
            })
            .collect()
    }
    /// Declare the exact implicit relationships eligible for SD replacement.
    /// Unknown peers never allocate a slot. Provider stop/reoffer and remote
    /// Stop/expiry do not reset a relationship that SD has already superseded.
    pub fn configure_static_subscribers(
        &mut self,
        bindings: impl IntoIterator<Item = (ServiceKey, u16, SocketAddr, u64)>,
    ) {
        let previous = std::mem::take(&mut self.static_subscribers);
        let active: HashSet<_> = self
            .provided
            .iter()
            .filter(|(_, subscription)| subscription.valid(self.now()))
            .map(|((key, group, peer, _), _)| (*key, *group, *peer))
            .collect();
        self.static_subscribers = bindings
            .into_iter()
            .map(|(key, group, peer, generation)| {
                let identity = (key, group, peer);
                let overridden = previous
                    .get(&identity)
                    .is_some_and(|old| old.generation == generation && old.overridden)
                    || active.contains(&identity);
                (
                    identity,
                    StaticSubscriberBinding {
                        generation,
                        overridden,
                    },
                )
            })
            .collect();
    }
    pub fn static_subscriber_active(&self, key: ServiceKey, group: u16, peer: SocketAddr) -> bool {
        self.static_subscribers
            .get(&(key, group, peer))
            .is_some_and(|binding| !binding.overridden)
    }
    pub fn provider_subscription_active(&self, registration: ProviderRegistration) -> bool {
        self.provided
            .get(&registration.identity())
            .is_some_and(|subscription| {
                subscription.registration == registration && subscription.valid(self.now())
            })
    }
    /// Capture exactly this registration for asynchronous target sends. Its
    /// validity includes Stop/expiry, the original association, and real send
    /// errors; queue admission pressure does not revoke it.
    pub fn provider_subscription_validity(
        &self,
        registration: ProviderRegistration,
    ) -> Option<SubscriptionValidity> {
        self.provided
            .get(&registration.identity())
            .filter(|subscription| {
                subscription.registration == registration && subscription.valid(self.now())
            })
            .map(|subscription| subscription.validity.clone())
    }
    /// Report failed Field initial delivery for exactly this still-live
    /// registration. Late failures cannot schedule work for its replacement.
    pub fn retry_initial_value(&mut self, registration: ProviderRegistration) {
        let now = self.now();
        if let Some(subscription) = self.provided.get_mut(&registration.identity())
            && subscription.registration == registration
            && subscription.valid(now)
        {
            let deadline = now.saturating_add(self.retry_delay_ms);
            subscription.initial_retry_at = Some(
                subscription
                    .initial_retry_at
                    .map_or(deadline, |at| at.min(deadline)),
            );
        }
    }
    /// The current accepted Offer, excluding expired or withdrawn instances
    /// whose loss notification may still be waiting for event queue capacity.
    pub fn remote_service(&self, key: ServiceKey) -> Option<&RemoteService> {
        self.remote
            .get(&key)
            .filter(|remote| remote.lease.valid(self.now()))
    }
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }
    fn reply_usage(&self) -> ReplyUsage {
        let mut usage = ReplyUsage::default();
        for pending in self.outbound.iter().filter(|packet| packet.reply) {
            usage.packets += 1;
            usage.entries += pending.packet.entries.len();
            usage.bytes += someipx_wire::protocol::HEADER_BYTES
                + 12
                + pending.packet.entries.len() * someipx_wire::sd::ENTRY_BYTES
                + pending
                    .packet
                    .options
                    .iter()
                    .map(|option| 3 + option.data.len())
                    .sum::<usize>();
        }
        usage
    }
    pub fn status(&self) -> DiscoveryStatus {
        let replies = self.reply_usage();
        DiscoveryStatus {
            peer_capacity: self.max_objects,
            peers: self.peers.len(),
            pending_replies: replies.packets,
            queued_packets: self.outbound.len(),
            peer_capacity_drops: self.peer_capacity_drops,
            receive_paused: replies.entries > REPLY_ENTRIES_CAPACITY - DATAGRAM_REPLY_ENTRIES
                || replies.bytes > REPLY_BYTES_CAPACITY - DATAGRAM_REPLY_BYTES,
            send_errors: self.send_errors,
        }
    }
    fn admit_peer(&mut self, target: SocketAddr) -> bool {
        if self.peers.contains_key(&target) {
            return true;
        }
        if self.peers.len() >= self.max_objects {
            return false;
        }
        self.peers.insert(target, Peer::default());
        true
    }
    fn send(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
    ) -> Result<(), Error> {
        self.queue_packet(entries, options, target, false)
    }
    fn queue_packet(
        &mut self,
        entries: Vec<Entry>,
        options: Vec<OptionValue>,
        target: SocketAddr,
        reply: bool,
    ) -> Result<(), Error> {
        if reply {
            let usage = self.reply_usage();
            if entries.len() > REPLY_ENTRIES_CAPACITY.saturating_sub(usage.entries)
                || entries.len() * MAX_ACK_REPLY_BYTES
                    > REPLY_BYTES_CAPACITY.saturating_sub(usage.bytes)
            {
                return Err(Error::ResourceExhausted);
            }
        }
        // Only the newest packet for this peer can absorb work, preserving its
        // FIFO. Normal and reply packets have independent bounds: never move
        // normal traffic into reply capacity (or release its normal position).
        if let Some(pending) = self.outbound.iter_mut().rev().find(|p| p.target == target)
            && pending.reply == reply
            && pending
                .packet
                .try_append(&entries, &options, someipx_wire::sd::MAX_PAYLOAD_BYTES)?
        {
            if !self.nonblocking && !self.batching {
                self.flush_outbound()?;
            }
            return Ok(());
        }
        let normal_packets = self.outbound.iter().filter(|packet| !packet.reply).count();
        if !reply && normal_packets >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        let mut packet = Packet {
            reboot: true,
            unicast: true,
            entries: vec![],
            options: vec![],
        };
        if !packet.try_append(&entries, &options, someipx_wire::sd::MAX_PAYLOAD_BYTES)? {
            return Err(WireError::TooLarge.into());
        }
        if !target.ip().is_multicast() && !self.admit_peer(target) {
            return Err(Error::ResourceExhausted);
        }
        self.outbound.push_back(PendingPacket {
            target,
            reply,
            packet,
            after_send: vec![],
            timers: vec![],
            registrations: vec![],
        });
        if !self.nonblocking && !self.batching {
            self.flush_outbound()?;
        }
        Ok(())
    }
    fn track_send(&mut self, target: SocketAddr, action: SentTimer) {
        let pending = self
            .outbound
            .iter_mut()
            .rev()
            .find(|packet| packet.target == target)
            .expect("batched timer entry was queued");
        pending
            .timers
            .push((pending.packet.entries.len() - 1, action));
    }
    fn send_offer(
        &mut self,
        key: ServiceKey,
        trigger: OfferTrigger,
        target: SocketAddr,
    ) -> Result<(), Error> {
        self.in_batch(|engine| {
            let Some(offer) = engine.offered.get(&key).filter(|offer| !offer.withdrawing) else {
                return Ok(());
            };
            let mut entry = Entry::service(
                entry_type::OFFER_SERVICE,
                key.service,
                key.instance,
                key.major,
                offer.minor,
                offer.ttl,
            );
            entry.first_count = offer.endpoints.len() as u8;
            engine.send(vec![entry], offer.endpoints.clone(), target)?;
            engine.track_send(target, SentTimer::Offer(key, trigger));
            if trigger == OfferTrigger::Scheduled {
                engine.offered.get_mut(&key).unwrap().schedule.queued();
            }
            Ok(())
        })
    }
    fn cancel_scheduled_offer(&mut self, key: ServiceKey) {
        for pending in &mut self.outbound {
            let cancelled: Vec<_> = pending.timers.iter().filter_map(|(index, timer)| {
                matches!(timer, SentTimer::Offer(service, OfferTrigger::Scheduled) if *service == key).then_some(*index)
            }).collect();
            if !cancelled.is_empty() {
                pending.retain_entries(|index, _| !cancelled.contains(&index));
            }
        }
        self.outbound
            .retain(|pending| !pending.packet.entries.is_empty());
    }
    fn timer_sent(&mut self, timer: SentTimer, now: u64) {
        match timer {
            SentTimer::Offer(key, trigger) => {
                if trigger == OfferTrigger::MulticastFindResponse {
                    self.cancel_scheduled_offer(key);
                }
                if let Some(offer) = self.offered.get_mut(&key) {
                    offer.schedule.sent(now, trigger);
                }
            }
            SentTimer::StopSubscribe(key, group, counter) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.counter == counter
                    && wanted.closing == Some(SubscriptionClose::Queued)
                {
                    wanted.closing = Some(SubscriptionClose::Sent);
                }
            }
            SentTimer::Subscribe(key, group, counter, retry) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.counter == counter
                    && wanted.awaiting_ack
                {
                    wanted.sent_once = true;
                    if retry {
                        wanted.retries = wanted.retries.saturating_add(1);
                    }
                    wanted.next_retry = Some(now.saturating_add(self.retry_delay_ms));
                }
            }
            SentTimer::Find(query, (_, sent, base, repetitions)) => {
                if sent < repetitions && self.finds.contains(&query) {
                    self.find_schedule.insert(
                        query,
                        (
                            now.saturating_add(base.saturating_mul(1 << sent)),
                            sent + 1,
                            base,
                            repetitions,
                        ),
                    );
                }
            }
        }
    }
    fn timer_failed(&mut self, timer: SentTimer) {
        // Retry local write failures without consuming a protocol repetition
        // or busy-looping on a permanently unavailable destination.
        let retry_at = self.now().saturating_add(50);
        match timer {
            SentTimer::Offer(key, OfferTrigger::Scheduled) => {
                if let Some(offer) = self.offered.get_mut(&key) {
                    offer.schedule.send_failed(retry_at);
                }
            }
            SentTimer::StopSubscribe(key, group, counter) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.counter == counter
                    && wanted.closing == Some(SubscriptionClose::Queued)
                {
                    wanted.closing = Some(SubscriptionClose::Pending);
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Subscribe(key, group, counter, _) => {
                if let Some(wanted) = self.wanted.get_mut(&(key, group))
                    && wanted.counter == counter
                    && wanted.awaiting_ack
                {
                    wanted.next_retry = Some(retry_at);
                }
            }
            SentTimer::Find(query, (_, sent, base, repetitions)) if self.finds.contains(&query) => {
                self.find_schedule
                    .insert(query, (retry_at, sent, base, repetitions));
            }
            _ => {}
        }
    }
    fn transmit(&mut self, bytes: &[u8], target: SocketAddr) -> Result<(), Error> {
        #[cfg(test)]
        if let Some(error) = self.send_failures.pop_front() {
            return Err(io::Error::from(error).into());
        }
        self.udp.send_to(bytes, target)
    }
    fn next_send_index(&self) -> Option<usize> {
        let now = self.now();
        let mut seen = HashSet::new();
        self.outbound.iter().position(|packet| {
            if !seen.insert(packet.target) {
                return false;
            }
            packet.target.ip().is_multicast()
                || self.peers[&packet.target]
                    .send
                    .retry_at
                    .is_none_or(|at| now >= at)
        })
    }
    fn send_retry_delay(&self, maximum: Duration) -> Duration {
        self.peers
            .values()
            .filter_map(|peer| peer.send.retry_at)
            .fold(maximum, |delay, at| {
                delay.min(Duration::from_millis(at.saturating_sub(self.now())))
            })
    }
    fn flush_outbound(&mut self) -> Result<(), Error> {
        let mut first_error = None;
        for _ in 0..32 {
            let Some(index) = self.next_send_index() else {
                break;
            };
            // Coalesced multicast Find and periodic Offers carry one Entry per
            // instance. The reply timer resets the interval only after a write.
            if let Some(pending) = self.outbound.get_mut(index) {
                let replies: HashSet<_> = pending
                    .timers
                    .iter()
                    .filter_map(|(_, timer)| {
                        if let SentTimer::Offer(key, OfferTrigger::MulticastFindResponse) = timer {
                            Some(*key)
                        } else {
                            None
                        }
                    })
                    .collect();
                let superseded: HashSet<_> = pending
                    .timers
                    .iter()
                    .filter_map(|(entry, timer)| match timer {
                        SentTimer::Offer(key, OfferTrigger::Scheduled) if replies.contains(key) => {
                            Some(*entry)
                        }
                        _ => None,
                    })
                    .collect();
                if !superseded.is_empty() {
                    pending.retain_entries(|entry, _| !superseded.contains(&entry));
                }
            }
            // An ACK delayed by transport backpressure must not announce a
            // registration that expired or was withdrawn while it was queued.
            let now = self.now();
            if let Some(pending) = self.outbound.get_mut(index)
                && pending.reply
            {
                let mut cancelled = Vec::new();
                for (index, entry) in pending.packet.entries.iter_mut().enumerate() {
                    if entry.kind != entry_type::SUBSCRIBE_EVENTGROUP_ACK || entry.ttl == 0 {
                        continue;
                    }
                    let key = ServiceKey {
                        service: entry.service,
                        instance: entry.instance,
                        major: entry.major,
                    };
                    let identity = (key, entry.group(), pending.target, entry.counter());
                    let expected =
                        pending
                            .registrations
                            .iter()
                            .find_map(|(entry, registration)| {
                                (*entry == index).then_some(*registration)
                            });
                    let valid = self.provided.get(&identity).is_some_and(|registration| {
                        Some(registration.registration) == expected && registration.valid(now)
                    });
                    if !valid {
                        if let Some(suppressed) = SD_RATE.check(RATE_ACK_DOWNGRADE) {
                            log::warn!(
                                target: "network.sd",
                                "event=ack_downgraded_to_nack domain={} local={} peer={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} counter={}{}",
                                self.domain,
                                self.udp.local_addr(),
                                pending.target,
                                key.service,
                                key.instance,
                                key.major,
                                entry.group(),
                                entry.counter(),
                                Suppressed(suppressed)
                            );
                        }
                        if let Some(registration) = self.provided.get_mut(&identity)
                            && Some(registration.registration) == expected
                        {
                            registration.validity.fail();
                            self.provider_subscription_revision =
                                self.provider_subscription_revision.wrapping_add(1);
                        }
                        entry.ttl = 0;
                        entry.first_count = 0;
                        entry.second_count = 0;
                        if let Some(registration) = expected {
                            cancelled.push(registration);
                        }
                    }
                }
                pending.after_send.retain(|event| match event {
                    Event::Subscribed { registration, .. } => !cancelled.contains(registration),
                    _ => true,
                });
            }
            let Some(pending) = self.outbound.get(index) else {
                break;
            };
            let target = pending.target;
            let session = if target.ip().is_multicast() {
                self.multicast_session
            } else {
                self.peers[&target].send
            };
            let mut packet = pending.packet.clone();
            packet.reboot = session.reboot;
            let bytes = packet.encode(session.next)?.encode()?;
            match self.transmit(&bytes, target) {
                Ok(()) => {
                    // PRS_SOMEIPSD_00157/00158/00255: advance only for an
                    // actually sent message. Failed writes never consume IDs.
                    if target.ip().is_multicast() {
                        self.multicast_session.sent();
                    } else {
                        self.peers.get_mut(&target).unwrap().send.sent();
                    }
                    let sent = self.outbound.remove(index).unwrap();
                    let now = self.now();
                    for (_, timer) in sent.timers {
                        self.timer_sent(timer, now);
                    }
                    for entry in &sent.packet.entries {
                        if entry.kind == entry_type::OFFER_SERVICE && entry.ttl == 0 {
                            let key = ServiceKey {
                                service: entry.service,
                                instance: entry.instance,
                                major: entry.major,
                            };
                            if self
                                .offered
                                .get(&key)
                                .is_some_and(|offer| offer.withdrawing)
                            {
                                self.offered.remove(&key);
                                self.provider_subscription_revision =
                                    self.provider_subscription_revision.wrapping_add(1);
                            }
                        }
                    }
                    for mut event in sent.after_send {
                        if let Event::Subscribed {
                            registration,
                            endpoints,
                            initial,
                        } = &mut event
                        {
                            let Some(subscription) = self
                                .provided
                                .get_mut(&registration.identity())
                                .filter(|subscription| {
                                    subscription.registration == *registration
                                        && subscription.valid(now)
                                })
                            else {
                                continue;
                            };
                            // A valid renewal can replace endpoints while the first
                            // ACK is blocked; use the current destination, not its snapshot.
                            *endpoints = subscription.endpoints.clone();
                            if *initial {
                                subscription.initial_retry_at = None;
                            }
                        }
                        self.emit(event)?;
                    }
                }
                Err(Error::Timeout) if self.nonblocking => break,
                Err(error) => {
                    self.send_errors = self.send_errors.saturating_add(1);
                    let is_reply = self.outbound.get(index).is_some_and(|packet| packet.reply);
                    if let Some(suppressed) = SD_RATE.check(RATE_TRANSMIT) {
                        log::warn!(
                            target: "network.sd",
                            "event=transmit_failed domain={} local={} peer={target} reply={is_reply} error={error}{}",
                            self.domain,
                            self.udp.local_addr(),
                            Suppressed(suppressed)
                        );
                    }
                    // A reply is an obligation of an already admitted request.
                    // Keep its content, order, and Session ID across IO failure.
                    if is_reply {
                        let at = self.now().saturating_add(50);
                        self.peers.get_mut(&target).unwrap().send.retry_at = Some(at);
                        first_error.get_or_insert(error);
                        continue;
                    }
                    let failed = self.outbound.remove(index).unwrap();
                    for (_, timer) in failed.timers {
                        self.timer_failed(timer);
                    }
                    if !target.ip().is_multicast()
                        && self
                            .peers
                            .get(&target)
                            .is_some_and(|peer| !peer.received && !peer.send.sent)
                        && !self.outbound.iter().any(|packet| packet.target == target)
                    {
                        self.peers.remove(&target);
                    }
                    first_error.get_or_insert(error);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    fn in_batch(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let previous = std::mem::replace(&mut self.batching, true);
        let result = operation(self);
        self.batching = previous;
        if !previous && !self.nonblocking {
            let flushed = self.flush_outbound();
            result.and(flushed)
        } else {
            result
        }
    }
    fn check_multicast_policy(&self) -> Result<(), Error> {
        let local = self.udp.local_addr();
        if !self.target.ip().is_multicast()
            || self.target.is_ipv4() != local.is_ipv4()
            || self.target.port() == 0
        {
            return Err(WireError::Configuration.into());
        }
        Ok(())
    }
    pub fn provide(
        &mut self,
        key: ServiceKey,
        minor: u32,
        ttl: u32,
        endpoints: Vec<OptionValue>,
        groups: Vec<u16>,
        config: OfferConfig,
    ) -> Result<(), Error> {
        // SD 00500/00600/00601: active announcements use the configured
        // multicast group. Deployments use its port for the source by default.
        self.check_multicast_policy()?;
        // PRS_SOMEIPSD_00356 / PRS_SOMEIPSD_00421 / PRS_SOMEIPSD_00422:
        // finite Offer TTL covers the cyclic interval; when cyclic_ms == 0
        // (silent Main Phase), TTL must be MAX_TTL (0xFFFFFF) so consumers do
        // not silently expire leases without periodic Offers.
        if ttl == 0
            || ttl > someipx_wire::sd::MAX_TTL
            || (config.schedule.cyclic_ms == 0 && ttl != someipx_wire::sd::MAX_TTL)
            || (config.schedule.cyclic_ms > 0
                && ttl != someipx_wire::sd::MAX_TTL
                && u64::from(ttl) * 1000 < config.schedule.cyclic_ms)
            || endpoints.len() > 15
        {
            return Err(WireError::Configuration.into());
        }
        // PRS_SOMEIPSD_00357: formal sender admission must not generate an
        // endpoint-less or otherwise invalid Offer, even for direct callers.
        let mut entry = Entry::service(
            entry_type::OFFER_SERVICE,
            key.service,
            key.instance,
            key.major,
            minor,
            ttl,
        );
        entry.first_count = endpoints.len() as u8;
        let endpoints = Self::entry_options(
            &Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: endpoints,
            },
            &entry,
        )?;
        if self.offered.contains_key(&key) {
            return Err(WireError::Configuration.into());
        }
        if self.offered.len() >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        random_delay(config.response_min_ms, config.response_max_ms)?;
        let mut schedule = OfferScheduler::new(config.schedule)?;
        schedule.start(self.now());
        self.offered.insert(
            key,
            Offered {
                withdrawing: false,
                minor,
                ttl,
                endpoints,
                groups,
                multicast: HashMap::new(),
                schedule,
                response_range: (config.response_min_ms, config.response_max_ms),
            },
        );
        self.provider_subscription_revision = self.provider_subscription_revision.wrapping_add(1);
        Ok(())
    }
    /// Update capabilities without restarting Offer scheduling.
    pub fn set_multicast(
        &mut self,
        key: ServiceKey,
        group: u16,
        endpoint: SocketAddr,
        threshold: u32,
    ) -> Result<(), Error> {
        if endpoint.is_ipv4() != self.udp.local_addr().is_ipv4()
            || !endpoint.ip().is_multicast()
            || endpoint.port() == 0
        {
            return Err(WireError::Configuration.into());
        }
        if let Some(o) = self.offered.get_mut(&key) {
            o.multicast.insert(
                group,
                MulticastDelivery {
                    endpoint,
                    threshold,
                },
            );
        }
        Ok(())
    }
    pub fn update_groups(&mut self, key: ServiceKey, groups: Vec<u16>) {
        if let Some(offered) = self.offered.get_mut(&key) {
            offered.groups = groups;
        }
    }
    pub fn withdraw(&mut self, key: ServiceKey) -> Result<(), Error> {
        // PRS_SOMEIPSD_00434: service-down leaves Ready and sends only
        // StopOffer. An unsent scheduled Offer or queued Find response must
        // not advertise availability after this transition. Keep unrelated
        // coalesced Entries and their timer/registration positions intact.
        for pending in &mut self.outbound {
            pending.retain_entries(|_, entry| {
                !(entry.kind == entry_type::OFFER_SERVICE
                    && entry.ttl != 0
                    && (entry.service, entry.instance, entry.major)
                        == (key.service, key.instance, key.major))
            });
        }
        let events = &mut self.events;
        self.outbound.retain_mut(|pending| {
            if pending.packet.entries.is_empty() {
                // Cleanup may have been deferred behind this peer's Offer.
                // Its event position was already reserved; transfer it rather
                // than lose it with the cancelled packet (no new capacity).
                events.extend(pending.after_send.drain(..));
                false
            } else {
                true
            }
        });
        self.delayed
            .retain(|(_, a)| !matches!(a, Delayed::Offer(k,_,_) if *k==key));
        if let Some(o) = self.offered.get_mut(&key) {
            // Withdrawal takes effect locally even if StopOffer cannot yet be
            // queued or transmitted. Retain the original Offer only to retry
            // that Stop, and release its bounded position after actual send.
            o.withdrawing = true;
            o.schedule.stop();
        }
        self.provided.retain(|(s, _, _, _), subscription| {
            if *s == key {
                subscription.validity.fail();
                false
            } else {
                true
            }
        });
        self.provider_subscription_revision = self.provider_subscription_revision.wrapping_add(1);
        if self.outbound.iter().any(|pending| {
            pending.target == self.target
                && pending.packet.entries.iter().any(|entry| {
                    entry.kind == entry_type::OFFER_SERVICE
                        && entry.ttl == 0
                        && (entry.service, entry.instance, entry.major)
                            == (key.service, key.instance, key.major)
                })
        }) {
            return Ok(());
        }
        if let Some(o) = self.offered.get(&key) {
            // PRS_SOMEIPSD_00364, PRS_SOMEIPSD_00840: StopOffer preserves
            // the offered identity and Options, changing only TTL to zero.
            let mut e = Entry::service(
                entry_type::OFFER_SERVICE,
                key.service,
                key.instance,
                key.major,
                o.minor,
                0,
            );
            e.first_count = o.endpoints.len() as u8;
            self.send(vec![e], o.endpoints.clone(), self.target)?;
        }
        Ok(())
    }
    /// None retains passive query intent without transmitting Find. Changing
    /// the policy cancels old queued Finds before starting the new Initial Wait.
    pub fn configure_find(&mut self, timing: Option<(u64, u64, u64, u32)>) -> Result<(), Error> {
        if timing.is_some() {
            // SD 00501: active Find is multicast, not a configured unicast peer.
            self.check_multicast_policy()?;
        }
        if let Some((minimum, maximum, base, repetitions)) = timing
            && (minimum > maximum || maximum > 60_000 || base == 0 || repetitions > 16)
        {
            return Err(WireError::Configuration.into());
        }
        self.find_timing = timing;
        for query in self.finds.clone() {
            self.cancel_find(query);
            if !self.remote.iter().any(|(key, remote)| {
                remote.lease.valid(self.now()) && Self::offer_identity_matches(query, *key)
            }) {
                self.start_find(query)?;
            }
        }
        Ok(())
    }
    fn start_find(&mut self, query: FindIdentity) -> Result<(), Error> {
        if let Some((minimum, maximum, base, repetitions)) = self.find_timing {
            let delay = self.sample_delay(minimum, maximum)?;
            self.find_schedule.insert(
                query,
                (self.now().saturating_add(delay), 0, base, repetitions),
            );
        }
        Ok(())
    }
    pub fn find(
        &mut self,
        service: u16,
        instance: u16,
        major: u8,
        minor: u32,
    ) -> Result<(), Error> {
        let query = (service, instance, major, minor);
        if !self.finds.contains(&query) && self.finds.len() >= self.max_objects {
            return Err(Error::ResourceExhausted);
        }
        if !self.finds.contains(&query) {
            self.finds.push(query);
            self.start_find(query)?;
        }
        let known: Vec<_> = self
            .remote
            .iter()
            .filter(|(k, r)| r.lease.valid(self.now()) && Self::offer_identity_matches(query, **k))
            .map(|(_, r)| r.clone())
            .collect();
        for remote in known {
            self.emit(Event::Available(remote))?;
        }
        Ok(())
    }
    pub fn forget_query(&mut self, query: (u16, u16, u8, u32)) {
        self.finds.retain(|q| *q != query);
        self.cancel_find(query);
    }
    fn cancel_find(&mut self, query: FindIdentity) {
        self.find_schedule.remove(&query);
        // A Find queued before Offer/StopOffer must not escape after the client
        // has left Searching. Other Entries retain their order and options.
        for pending in &mut self.outbound {
            pending.retain_entries(|_, entry| {
                entry.kind != entry_type::FIND_SERVICE
                    || (
                        entry.service,
                        entry.instance,
                        entry.major,
                        u32::from_be_bytes(entry.tail),
                    ) != query
            });
        }
        self.outbound
            .retain(|pending| !pending.packet.entries.is_empty());
    }
    fn stop_finding(&mut self, key: ServiceKey) {
        let queries: Vec<_> = self
            .finds
            .iter()
            .copied()
            .filter(|query| Self::offer_identity_matches(*query, key))
            .collect();
        for query in queries {
            self.cancel_find(query);
        }
    }
    pub fn release_service(&mut self, key: ServiceKey) -> Result<(), Error> {
        let groups: Vec<_> = self
            .wanted
            .keys()
            .filter(|(k, _)| *k == key)
            .map(|(_, g)| *g)
            .collect();
        for group in groups {
            self.unsubscribe(key, group)?;
        }
        if !self
            .finds
            .iter()
            .any(|query| Self::offer_identity_matches(*query, key))
            && self.remote.contains_key(&key)
        {
            self.lose_remote(key, RemoteLoss::Released)?;
        }
        Ok(())
    }
    pub fn has_subscription(&self, key: ServiceKey, group: u16) -> bool {
        self.wanted
            .get(&(key, group))
            .is_some_and(|subscription| subscription.closing.is_none())
    }
    /// Bind an event group to local receive endpoints for this remote boot.
    /// After a reboot, wait for Available and verify the new receive endpoints
    /// before binding again, even if the service still advertises the same IP.
    pub fn subscribe(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        ttl: u32,
        endpoints: Vec<OptionValue>,
    ) -> Result<(), Error> {
        if ttl == 0 || ttl > 0xffffff || counter > 15 || endpoints.len() > 15 {
            return Err(WireError::Configuration.into());
        }
        let remote = self
            .remote
            .get(&key)
            .filter(|remote| remote.lease.valid(self.now()))
            .ok_or(WireError::Configuration)?;
        let peer = remote.peer;
        let monitor_ack = remote.multicast_offer;
        // Each caller supplies the complete eventgroup endpoint set. Transport
        // readiness is coordinated before this call, never by incrementally
        // merging partially ready receivers into a live subscription.
        if self.wanted.contains_key(&(key, group)) {
            return Err(WireError::Configuration.into());
        }
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            key.service,
            key.instance,
            key.major,
            group,
            counter,
            ttl,
        )?;
        entry.first_count = endpoints.len() as u8;
        let endpoints = Self::entry_options(
            &Packet {
                reboot: true,
                unicast: true,
                entries: vec![],
                options: endpoints,
            },
            &entry,
        )?;
        if self.wanted.len() >= self.max_objects
            || self.events.len() + self.deferred_events() >= self.max_objects
        {
            return Err(Error::ResourceExhausted);
        }
        self.wanted.insert(
            (key, group),
            WantedSubscription {
                peer,
                group,
                counter,
                ttl,
                endpoints,
                state: SubscriptionState::Pending,
                lease: Lease::Expired,
                next_retry: Some(self.now()),
                sent_once: false,
                retries: 0,
                retry_exhausted_logged: false,
                awaiting_ack: true,
                monitor_ack,
                initial_requested: false,
                closing: None,
                multicast_endpoint: None,
            },
        );
        if let Err(error) = self.trigger_subscription(key, group, false, monitor_ack) {
            self.wanted.remove(&(key, group));
            self.delayed.retain(|(_, action)| {
                !matches!(action,
                Delayed::Subscribe(k, g, _, _) if *k == key && *g == group)
            });
            return Err(error);
        }
        self.emit(Event::Subscription {
            key,
            group,
            state: SubscriptionState::Pending,
        })
    }
    fn trigger_subscription(
        &mut self,
        key: ServiceKey,
        group: u16,
        initial: bool,
        multicast: bool,
    ) -> Result<(), Error> {
        self.wanted
            .get_mut(&(key, group))
            .ok_or(WireError::Configuration)?
            .initial_requested = initial;
        if multicast && self.subscription_response_range != (0, 0) {
            let counter = self
                .wanted
                .get(&(key, group))
                .ok_or(WireError::Configuration)?
                .counter;
            if let Some((_, Delayed::Subscribe(_, _, _, pending_initial))) = self.delayed.iter_mut().find(|(_, a)| matches!(a, Delayed::Subscribe(k,g,c,_) if *k==key && *g==group && *c==counter)) {
                *pending_initial |= initial;
                self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
                return Ok(());
            }
            self.delayed
                .retain(|(_, a)| !matches!(a, Delayed::Subscribe(k,g,_,_) if *k==key && *g==group));
            self.defer(Delayed::Subscribe(key, group, counter, initial))?;
            self.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
            Ok(())
        } else {
            self.send_subscription(key, group, initial, false)
        }
    }
    fn send_subscription(
        &mut self,
        key: ServiceKey,
        group: u16,
        initial: bool,
        retry: bool,
    ) -> Result<(), Error> {
        if self
            .remote
            .get(&key)
            .is_none_or(|remote| !remote.lease.valid(self.now()))
        {
            return Err(WireError::Configuration.into());
        }
        let s = self
            .wanted
            .get(&(key, group))
            .ok_or(WireError::Configuration)?;
        let peer = s.peer;
        let opts = s.endpoints.clone();
        let mut entry = Entry::eventgroup(
            entry_type::SUBSCRIBE_EVENTGROUP,
            key.service,
            key.instance,
            key.major,
            s.group,
            s.counter,
            s.ttl,
        )?;
        entry.first_count = opts.len() as u8;
        // PRS_SOMEIPSD_00463: recovery uses one ordered Stop/Subscribe pair.
        let entries = if initial {
            let mut stop = entry.clone();
            stop.ttl = 0;
            vec![stop, entry]
        } else {
            vec![entry]
        };
        let counter = s.counter;
        self.in_batch(|engine| {
            engine.send(entries, opts, peer)?;
            engine.track_send(peer, SentTimer::Subscribe(key, group, counter, retry));
            engine.wanted.get_mut(&(key, group)).unwrap().next_retry = None;
            Ok(())
        })
    }
    pub fn request_initial_value(&mut self, key: ServiceKey, group: u16) -> Result<(), Error> {
        // PRS_SOMEIPSD_00122/00463: a tracked Stop/Subscribe exchange.
        let now = self.now();
        let s = self
            .wanted
            .get_mut(&(key, group))
            .filter(|wanted| wanted.closing.is_none())
            .ok_or(WireError::Configuration)?;
        let previous = (
            s.awaiting_ack,
            s.retries,
            s.next_retry,
            s.sent_once,
            s.initial_requested,
        );
        let (counter, peer) = (s.counter, s.peer);
        s.awaiting_ack = true;
        s.retries = 0;
        s.retry_exhausted_logged = false;
        s.sent_once = false;
        s.initial_requested = true;
        s.next_retry = Some(now);
        self.cancel_queued_subscription(key, group, counter, peer);
        self.delayed.retain(|(_, action)| {
            !matches!(action,
            Delayed::Subscribe(k,g,_,_) if *k == key && *g == group)
        });
        if let Err(error) = self.send_subscription(key, group, true, false) {
            let s = self.wanted.get_mut(&(key, group)).unwrap();
            (
                s.awaiting_ack,
                s.retries,
                s.next_retry,
                s.sent_once,
                s.initial_requested,
            ) = previous;
            if s.awaiting_ack && s.next_retry.is_none() {
                s.next_retry = Some(now.saturating_add(50));
            }
            return Err(error);
        }
        Ok(())
    }
    fn cancel_queued_subscription(
        &mut self,
        key: ServiceKey,
        group: u16,
        counter: u8,
        peer: SocketAddr,
    ) {
        for pending in &mut self.outbound {
            if pending.target != peer {
                continue;
            }
            let paired_stops: Vec<_> = pending.timers.iter().filter_map(|(index, timer)| {
                if matches!(timer, SentTimer::Subscribe(k,g,c,_) if *k == key && *g == group && *c == counter)
                    && *index > 0 {
                    let previous = &pending.packet.entries[index - 1];
                    if previous.kind == entry_type::SUBSCRIBE_EVENTGROUP && previous.ttl == 0
                        && previous.service == key.service && previous.instance == key.instance
                        && previous.major == key.major && previous.group() == group && previous.counter() == counter {
                        return Some(index - 1);
                    }
                }
                None
            }).collect();
            pending.retain_entries(|index, entry| {
                !paired_stops.contains(&index)
                    && !(entry.kind == entry_type::SUBSCRIBE_EVENTGROUP
                        && entry.ttl != 0
                        && entry.service == key.service
                        && entry.instance == key.instance
                        && entry.major == key.major
                        && entry.group() == group
                        && entry.counter() == counter)
            });
        }
        self.outbound
            .retain(|pending| !pending.packet.entries.is_empty());
    }
    fn begin_unsubscribe(&mut self, key: ServiceKey, group: u16) {
        let Some(wanted) = self.wanted.get_mut(&(key, group)) else {
            return;
        };
        if wanted.closing.is_some() {
            return;
        }
        wanted.closing = Some(SubscriptionClose::Pending);
        wanted.awaiting_ack = false;
        wanted.next_retry = None;
        wanted.lease = Lease::Expired;
        wanted.multicast_endpoint = None;
        wanted.state = SubscriptionState::Closed;
        let (counter, peer) = (wanted.counter, wanted.peer);
        self.delayed.retain(|(_, action)| {
            !matches!(action,
            Delayed::Subscribe(k,g,_,_) if *k == key && *g == group)
        });
        self.cancel_queued_subscription(key, group, counter, peer);
    }
    fn finish_unsubscribe(
        &mut self,
        key: ServiceKey,
        group: u16,
        notify: bool,
    ) -> Result<(), Error> {
        let Some(wanted) = self.wanted.get(&(key, group)) else {
            return Ok(());
        };
        if wanted.closing == Some(SubscriptionClose::Pending)
            && wanted.next_retry.is_none_or(|at| self.now() >= at)
        {
            let (peer, counter, endpoints) =
                (wanted.peer, wanted.counter, wanted.endpoints.clone());
            let mut entry = Entry::eventgroup(
                entry_type::SUBSCRIBE_EVENTGROUP,
                key.service,
                key.instance,
                key.major,
                group,
                counter,
                0,
            )?;
            entry.first_count = endpoints.len() as u8;
            self.in_batch(|engine| {
                engine.send(vec![entry], endpoints, peer)?;
                engine.track_send(peer, SentTimer::StopSubscribe(key, group, counter));
                let wanted = engine.wanted.get_mut(&(key, group)).unwrap();
                wanted.closing = Some(SubscriptionClose::Queued);
                wanted.next_retry = None;
                Ok(())
            })?;
        }
        if self
            .wanted
            .get(&(key, group))
            .is_some_and(|wanted| wanted.closing == Some(SubscriptionClose::Sent))
        {
            if notify {
                self.emit(Event::Subscription {
                    key,
                    group,
                    state: SubscriptionState::Closed,
                })?;
            }
            self.wanted.remove(&(key, group));
        }
        Ok(())
    }
    pub fn unsubscribe(&mut self, key: ServiceKey, group: u16) -> Result<(), Error> {
        // End reception immediately, but retain this bounded slot until the
        // Stop actually leaves the socket and its local status can be queued.
        // Queue admission or write failure must not erase a protocol obligation.
        self.begin_unsubscribe(key, group);
        self.finish_unsubscribe(key, group, true)
    }
    /// Drive protocol timers then receive at most one datagram. Timeout is normal progress.
    pub fn poll(&mut self, timeout: Duration) -> Result<(), Error> {
        self.flush_outbound()?;
        let timer_error = self.tick().err();
        if self.status().receive_paused {
            return timer_error.map_or(Ok(()), Err);
        }
        let result = match self.udp.recv(timeout) {
            Ok(d) => self.receive_datagram(d),
            Err(Error::Timeout) => {
                self.tick()?;
                Ok(())
            }
            Err(e) => Err(e),
        };
        timer_error.map_or(result, Err)
    }

    fn receive_datagram(&mut self, d: crate::datagram::Datagram) -> Result<(), Error> {
        self.in_batch(|engine| engine.receive_datagram_entries(d))
    }
    fn receive_datagram_entries(&mut self, d: crate::datagram::Datagram) -> Result<(), Error> {
        // A local loopback route may use an OS alias interface rather than the
        // interface owning 127.0.0.1. The kernel's
        // loopback source and destination identify this local-only scope.
        let local_loopback = self.udp.local_addr().ip().is_loopback()
            && d.source.ip().is_loopback()
            && d.destination.is_loopback();
        if !local_loopback
            && d.interface != 0
            && self.udp.interface_index() != 0
            && d.interface != self.udp.interface_index()
        {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::debug!(
                    target: "network.sd",
                    "event=datagram_filtered reason=interface_mismatch domain={} local={} peer={} expected_if={} actual_if={}{}",
                    self.domain,
                    self.udp.local_addr(),
                    d.source,
                    self.udp.interface_index(),
                    d.interface,
                    Suppressed(suppressed)
                );
            }
            return Ok(());
        }
        if d.destination != self.udp.local_addr().ip() && d.destination != self.target.ip() {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::debug!(
                    target: "network.sd",
                    "event=datagram_filtered reason=destination_mismatch domain={} local={} peer={} dst={}{}",
                    self.domain,
                    self.udp.local_addr(),
                    d.source,
                    d.destination,
                    Suppressed(suppressed)
                );
            }
            return Ok(());
        }
        // SD arrays may exceed the ordinary 1400-byte business payload policy.
        // The received UDP datagram bounds temporary parsing. Persistent
        // service/peer/subscription limits must not reject an entire legal SD
        // message before each positive Subscribe can receive its ACK/NACK.
        let mut first_error = None;
        for message in decode_datagram(&d.bytes, d.bytes.len(), Default::default()) {
            let result = match message {
                Err(error) => {
                    if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                        log::warn!(
                            target: "network.sd",
                            "event=decode_discard stage=someip_header domain={} local={} peer={} error={error:?}{}",
                            self.domain,
                            self.udp.local_addr(),
                            d.source,
                            Suppressed(suppressed)
                        );
                    }
                    Err(Error::from(error))
                }
                Ok(m) => {
                    // Twelve bytes are SD flags and the two array lengths. Each
                    // Entry occupies 16 bytes; even an invalid Option needs its
                    // two-byte Length and one-byte Type before Entry-level checks.
                    let array_bytes = m.payload.len().saturating_sub(12);
                    match Packet::decode(
                        &m,
                        array_bytes / someipx_wire::sd::ENTRY_BYTES,
                        array_bytes / 3,
                    ) {
                        Err(DecodeError::Discard(error)) => {
                            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                                log::warn!(
                                    target: "network.sd",
                                    "event=decode_discard domain={} local={} peer={} ses=0x{:04x} error={error:?}{}",
                                    self.domain,
                                    self.udp.local_addr(),
                                    d.source,
                                    m.session_id,
                                    Suppressed(suppressed)
                                );
                            }
                            Err(error.into())
                        }
                        Ok(packet) => {
                            // PRS_SOMEIPSD_00462/00463: a new Offer can cause a
                            // second Stop/Subscribe while the previous ACK is still
                            // queued. Send writable replies before that Stop retires
                            // their registrations; batching input must not create a
                            // NACK on an otherwise healthy link. Actual backpressure
                            // still retains the reply and its registration guard.
                            if !d.destination.is_multicast()
                                && packet.unicast
                                && packet.entries.iter().any(|entry| {
                                    entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl == 0
                                })
                                && let Err(error) = self.flush_outbound()
                            {
                                first_error.get_or_insert(error);
                            }
                            self.receive(
                                packet,
                                d.source,
                                m.session_id,
                                d.destination.is_multicast(),
                            )
                        }
                        Err(DecodeError::RejectSubscriptions(replies)) => {
                            if d.destination.is_multicast() || d.source == self.udp.local_addr() {
                                return Ok(());
                            }
                            self.reserve_subscribe_replies(replies.len())?;
                            if !self.admit_peer(d.source) {
                                self.peer_capacity_drops =
                                    self.peer_capacity_drops.saturating_add(1);
                                if let Some(suppressed) = SD_RATE.check(RATE_PEER_CAP) {
                                    log::warn!(
                                        target: "network.sd",
                                        "event=peer_capacity_drop domain={} local={} peer={} peers={} limit={}{}",
                                        self.domain,
                                        self.udp.local_addr(),
                                        d.source,
                                        self.peers.len(),
                                        self.max_objects,
                                        Suppressed(suppressed)
                                    );
                                }
                                return Ok(());
                            }
                            if let Some(suppressed) = SD_RATE.check(RATE_DECODE) {
                                log::warn!(
                                    target: "network.sd",
                                    "event=malformed_subscribe_nack domain={} local={} peer={} count={}{}",
                                    self.domain,
                                    self.udp.local_addr(),
                                    d.source,
                                    replies.len(),
                                    Suppressed(suppressed)
                                );
                            }
                            for nack in replies {
                                self.queue_packet(vec![nack], vec![], d.source, true)?;
                            }
                            Ok(())
                        }
                    }
                }
            };
            if let Err(error) = result {
                // A known message boundary permits later messages to be handled;
                // the decoder itself stops on an untrustworthy length boundary.
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    pub fn enable_async(&mut self) -> Result<(), Error> {
        #[cfg(unix)]
        {
            let (unicast, multicast) = self.udp.nonblocking_descriptors()?;
            self.readiness = Some(DatagramReadiness {
                unicast: tokio::io::unix::AsyncFd::new(unicast)?,
                multicast: multicast.map(tokio::io::unix::AsyncFd::new).transpose()?,
            });
            self.nonblocking = true;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "asynchronous SD metadata backend",
            )))
        }
    }
    /// Bounded reactor step; no blocking receive, sleeps, or handshake work.
    pub fn poll_step(&mut self) -> Result<(), Error> {
        if !self.nonblocking {
            return Err(WireError::Configuration.into());
        }
        self.flush_outbound()?;
        let mut first_error = self.tick().err();
        let mut exhausted = false;
        for _ in 0..32 {
            // Never read an input datagram without reserving its entire
            // worst-case reply space. Backoff of one peer does not stop others.
            if self.status().receive_paused {
                break;
            }
            match self.udp.try_recv() {
                Ok(datagram) => {
                    if let Err(error) = self.receive_datagram(datagram) {
                        first_error.get_or_insert(error);
                    }
                }
                Err(Error::Timeout) => {
                    exhausted = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        self.has_more_inbound = !exhausted && !self.status().receive_paused;
        let result = self.flush_outbound();
        first_error.map_or(result, Err)
    }
    pub async fn close_async(&mut self, timeout: Duration) -> Result<(), Error> {
        let subscriptions: Vec<_> = self.wanted.keys().copied().collect();
        for (key, group) in subscriptions {
            self.begin_unsubscribe(key, group);
        }
        let offered: Vec<_> = self.offered.keys().copied().collect();
        for key in offered {
            // withdraw records the obligation before attempting queue admission.
            let _ = self.withdraw(key);
        }
        tokio::time::timeout(timeout, async {
            loop {
                let closing: Vec<_> = self.wanted.keys().copied().collect();
                for (key, group) in closing {
                    // The domain worker has stopped consuming engine events.
                    // Its caller projects domain loss, so only the remaining
                    // wire obligations must complete during this final flush.
                    let _ = self.finish_unsubscribe(key, group, false);
                }
                let offered: Vec<_> = self.offered.keys().copied().collect();
                for key in offered {
                    let _ = self.withdraw(key);
                }
                let _ = self.flush_outbound();
                if self.outbound.is_empty() && self.wanted.is_empty() && self.offered.is_empty() {
                    return Ok(());
                }
                self.wait_ready(Duration::from_millis(1)).await?;
            }
        })
        .await
        .map_err(|_| Error::Timeout)?
    }
    pub fn next_delay(&self, maximum: Duration) -> Duration {
        let mut deadline = self.now().saturating_add(maximum.as_millis() as u64);
        deadline = deadline.min(
            self.now()
                .saturating_add(self.send_retry_delay(maximum).as_millis() as u64),
        );
        // A full ordinary queue can only make progress through socket writes.
        // Its overdue scheduling work is retained, but must not turn a blocked
        // socket into a zero-delay timer loop. Writable/readable readiness can
        // still wake the reactor; scheduling resumes as soon as space returns.
        let send_capacity =
            self.outbound.iter().filter(|packet| !packet.reply).count() < self.max_objects;
        for offered in self.offered.values() {
            if offered.withdrawing {
                return Duration::ZERO;
            }
            if send_capacity && let Some(at) = offered.schedule.deadline() {
                deadline = deadline.min(at);
            }
        }
        if send_capacity {
            for (at, _) in &self.delayed {
                deadline = deadline.min(*at);
            }
            for (at, _, _, _) in self.find_schedule.values() {
                deadline = deadline.min(*at);
            }
        }
        for remote in self.remote.values() {
            if let Lease::Until(at) = remote.lease {
                deadline = deadline.min(at);
            }
        }
        for subscription in self.provided.values() {
            if let Some(at) = subscription.initial_retry_at {
                deadline = deadline.min(at);
            }
            if let Lease::Until(at) = subscription.validity.0.lease.get() {
                deadline = deadline.min(at);
            }
        }
        for (key, wanted) in &self.wanted {
            if send_capacity
                && wanted.closing == Some(SubscriptionClose::Pending)
                && let Some(at) = wanted.next_retry
            {
                deadline = deadline.min(at);
            }
            if send_capacity
                && wanted.awaiting_ack
                && (!wanted.sent_once || wanted.retries < self.retry_max)
                && self.remote.contains_key(&key.0)
                && let Some(at) = wanted.next_retry
            {
                deadline = deadline.min(at);
            }
        }
        Duration::from_millis(deadline.saturating_sub(self.now()))
    }
    pub async fn wait_ready(&self, maximum: Duration) -> Result<(), Error> {
        if self.has_more_inbound && !self.status().receive_paused {
            tokio::task::yield_now().await;
            return Ok(());
        }
        // When all queued targets are backing off, stale send timers must
        // not busy-loop. Other peers remain readable if reply space permits.
        let send_ready = self.next_send_index().is_some();
        let delay = if !self.outbound.is_empty() && !send_ready {
            self.send_retry_delay(maximum)
        } else if self.status().receive_paused {
            maximum
        } else {
            self.next_delay(maximum)
        };
        #[cfg(unix)]
        {
            let readiness = self.readiness.as_ref().ok_or(WireError::Configuration)?;
            tokio::select! {
                _=tokio::time::sleep(delay)=>Ok(()),
                ready=readiness.unicast.readable(), if !self.status().receive_paused=>{ready?.clear_ready();Ok(())},
                ready=async {match &readiness.multicast {Some(socket)=>socket.readable().await,None=>std::future::pending().await}}, if !self.status().receive_paused=>{ready?.clear_ready();Ok(())},
                ready=readiness.unicast.writable(), if send_ready=>{ready?.clear_ready();Ok(())},
            }
        }
        #[cfg(not(unix))]
        {
            tokio::time::sleep(delay).await;
            Ok(())
        }
    }

    fn lose_remote(&mut self, key: ServiceKey, cause: RemoteLoss) -> Result<(), Error> {
        let Some(remote) = self.remote.get_mut(&key) else {
            return Ok(());
        };
        let peer = remote.peer;
        let first_loss = !self.remote_losses.contains_key(&key);
        let recorded = self.remote_losses.entry(key).or_insert(cause);
        if cause != RemoteLoss::Expired {
            *recorded = cause;
        }
        let cause = *recorded;
        // Keep an unusable record until every required notification has been
        // queued. Otherwise a full event queue would permanently lose the
        // only record from which runtime's stale route can be invalidated.
        remote.lease = Lease::Expired;
        // AUTOSAR R24-11 SD 00430/00435: withdrawal and reboot enter
        // Stopped; only TTL expiry starts Searching again. Record this before
        // notifications, whose bounded queue may require another timer pass.
        if cause != RemoteLoss::Expired {
            self.stop_finding(key);
        } else if first_loss {
            self.restart_find(key)?;
        }
        let groups: Vec<_> = self
            .wanted
            .keys()
            .filter(|(k, group)| *k == key && self.wanted[&(*k, *group)].closing.is_none())
            .map(|(_, group)| *group)
            .collect();
        self.delayed.retain(|(_, action)| {
            !matches!(action,
            Delayed::Subscribe(k,_,_,_) if *k == key)
        });
        for group in &groups {
            let previous = &self.wanted[&(key, *group)];
            let (counter, peer) = (previous.counter, previous.peer);
            self.cancel_queued_subscription(key, *group, counter, peer);
            if let Some(s) = self.wanted.get_mut(&(key, *group)) {
                s.lease = Lease::Expired;
                s.multicast_endpoint = None;
                s.awaiting_ack = false;
            }
        }
        for group in groups {
            if self.wanted[&(key, group)].state == SubscriptionState::Recovering {
                continue;
            }
            self.emit(Event::Subscription {
                key,
                group,
                state: SubscriptionState::Recovering,
            })?;
            self.wanted.get_mut(&(key, group)).unwrap().state = SubscriptionState::Recovering;
        }
        self.emit(Event::Unavailable { key, peer, cause })?;
        if cause == RemoteLoss::Rebooted {
            // A new boot may advertise a different endpoint in this very datagram.
            // Runtime still owns the application's interest. It must select a
            // receiver for the new Offer before we advertise its local port.
            self.wanted
                .retain(|(service, _), binding| *service != key || binding.closing.is_some());
        }
        self.remote.remove(&key);
        self.remote_losses.remove(&key);
        Ok(())
    }

    fn restart_find(&mut self, key: ServiceKey) -> Result<(), Error> {
        let queries: Vec<_> = self
            .finds
            .iter()
            .copied()
            .filter(|query| Self::offer_identity_matches(*query, key))
            .collect();
        for query in queries {
            self.start_find(query)?;
        }
        Ok(())
    }
    fn tick(&mut self) -> Result<(), Error> {
        self.in_batch(Self::tick_due)
    }
    fn tick_due(&mut self) -> Result<(), Error> {
        let now = self.now();
        let closing: Vec<_> = self
            .wanted
            .iter()
            .filter(|(_, wanted)| wanted.closing.is_some())
            .map(|(identity, _)| *identity)
            .collect();
        for (key, group) in closing {
            self.finish_unsubscribe(key, group, true)?;
        }
        let gone: Vec<_> = self
            .remote
            .iter()
            .filter(|(_, r)| !r.lease.valid(now))
            .map(|(k, _)| *k)
            .collect();
        for key in gone {
            self.lose_remote(key, RemoteLoss::Expired)?;
        }
        self.remove_inactive_provider_subscriptions(now)?;
        let withdrawing: Vec<_> = self
            .offered
            .iter()
            .filter(|(_, offer)| offer.withdrawing)
            .map(|(key, _)| *key)
            .collect();
        for key in withdrawing {
            self.withdraw(key)?;
        }
        for _ in 0..self.delayed.len() {
            let (at, action) = self.delayed.pop_front().unwrap();
            if at > now {
                self.delayed.push_back((at, action));
                continue;
            }
            match action {
                Delayed::Offer(key, peer, force_multicast) => {
                    if let Err(error) = self.send_find_offer(key, peer, force_multicast) {
                        self.delayed
                            .push_back((at, Delayed::Offer(key, peer, force_multicast)));
                        return Err(error);
                    }
                }
                Delayed::Subscribe(key, group, counter, initial) => {
                    if self
                        .wanted
                        .get(&(key, group))
                        .is_some_and(|s| s.counter == counter && s.awaiting_ack)
                        && self.remote.get(&key).is_some_and(|r| r.lease.valid(now))
                        && let Err(error) = self.send_subscription(key, group, initial, false)
                    {
                        self.delayed
                            .push_back((at, Delayed::Subscribe(key, group, counter, initial)));
                        return Err(error);
                    }
                }
            }
        }
        let due: Vec<_> = self
            .find_schedule
            .iter()
            .filter(|(_, (deadline, _, _, _))| *deadline <= now)
            .map(|(q, _)| *q)
            .collect();
        for q in due {
            if self
                .remote
                .iter()
                .any(|(k, r)| r.lease.valid(now) && Self::offer_identity_matches(q, *k))
            {
                self.find_schedule.remove(&q);
                continue;
            }
            let schedule = self.find_schedule[&q];
            self.send(
                vec![Entry::service(
                    entry_type::FIND_SERVICE,
                    q.0,
                    q.1,
                    q.2,
                    q.3,
                    someipx_wire::sd::FIND_TTL_PLACEHOLDER,
                )],
                vec![],
                self.target,
            )?;
            self.track_send(self.target, SentTimer::Find(q, schedule));
            self.find_schedule.remove(&q);
        }
        let offers: Vec<_> = self
            .offered
            .iter()
            .filter(|(_, offer)| offer.schedule.due(now))
            .map(|(key, _)| *key)
            .collect();
        for key in offers {
            self.send_offer(key, OfferTrigger::Scheduled, self.target)?;
        }
        let initials: Vec<_> = self
            .provided
            .values()
            .filter_map(|subscription| {
                subscription
                    .initial_retry_at
                    .filter(|at| *at <= now)
                    .map(|_| (subscription.registration, subscription.endpoints.clone()))
            })
            .collect();
        for (registration, endpoints) in initials {
            self.emit(Event::InitialValueRetry {
                registration,
                endpoints,
            })?;
            if let Some(subscription) = self.provided.get_mut(&registration.identity()) {
                subscription.initial_retry_at = None;
            }
        }
        let mut retry = vec![];
        let mut expired_client = vec![];
        for ((key, group), s) in &mut self.wanted {
            if s.state == SubscriptionState::Active && !s.lease.valid(now) {
                expired_client.push((*key, *group));
            }
            // PRS_SOMEIPSD_00808: the limit counts retransmissions, not the
            // initial send; exhaustion alone is not a NACK and accepts a late
            // matching ACK while the same Offer/intent remain valid.
            if self.remote.contains_key(key)
                && s.awaiting_ack
                && s.next_retry.is_some_and(|at| now >= at)
            {
                if !s.sent_once || s.retries < self.retry_max {
                    let initial = s.initial_requested || (s.sent_once && s.monitor_ack);
                    retry.push((*key, *group, initial, s.sent_once));
                } else if !s.retry_exhausted_logged {
                    s.retry_exhausted_logged = true;
                    if let Some(suppressed) = SD_RATE.check(RATE_RETRY_EXHAUSTED) {
                        log::warn!(
                            target: "network.sd",
                            "event=subscribe_retries_exhausted domain={} local={} peer={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x} retries={}{}",
                            self.domain,
                            self.udp.local_addr(),
                            s.peer,
                            key.service,
                            key.instance,
                            key.major,
                            group,
                            s.retries,
                            Suppressed(suppressed)
                        );
                    }
                }
            }
        }
        for (key, group) in expired_client {
            self.emit(Event::Subscription {
                key,
                group,
                state: SubscriptionState::Expired,
            })?;
            // The lease is already unusable. Record the reported state only
            // after queue admission, so resource pressure cannot lose expiry.
            self.wanted.get_mut(&(key, group)).unwrap().state = SubscriptionState::Expired;
        }
        for (key, group, initial, repeated) in retry {
            self.send_subscription(key, group, initial, repeated)?
        }
        Ok(())
    }
    // PRS_SOMEIPSD_00454 and SD §5.1.6: an expired registration or a lost
    // required association cannot occupy capacity between timer ticks. Queue the removal
    // notification before deleting its record so bounded event pressure cannot
    // silently lose the event needed to remove runtime's forwarding state.
    fn remove_inactive_provider_subscriptions(&mut self, now: u64) -> Result<(), Error> {
        let expired: Vec<_> = self
            .provided
            .iter()
            .filter(|(_, s)| !s.valid(now))
            .map(|(k, _)| *k)
            .collect();
        for (key, group, peer, counter) in expired {
            self.emit_after_send(peer, Event::Unsubscribed { key, group, peer })?;
            if let Some(subscription) = self.provided.remove(&(key, group, peer, counter)) {
                subscription.validity.fail();
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
        }
        Ok(())
    }
    /// PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00231: validate each Entry's two
    /// runs, discard unsupported discardable Options and collapse redundancy.
    fn entry_options(packet: &Packet, e: &Entry) -> Result<Vec<OptionValue>, WireError> {
        let mut out: Vec<OptionValue> = vec![];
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
                        && (ip.is_multicast()
                            || matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())))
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
        // PRS_SOMEIPSD_00387: both runs describe one IP family, with at
        // most one endpoint per transport. IPv4/IPv6 cannot be combined to
        // evade conflicts between two UDP (or two TCP) endpoints.
        if matches!(
            e.kind,
            entry_type::OFFER_SERVICE | entry_type::SUBSCRIBE_EVENTGROUP
        ) {
            let mut family = None;
            let mut protocols = HashSet::new();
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
    /// PRS_SOMEIPSD_00549, PRS_SOMEIPSD_00556: first, same-IP-family SD
    /// Endpoint identifies the reply/reboot relationship, independently of Entries.
    fn sender(packet: &Packet, source: SocketAddr, interface: u32) -> SocketAddr {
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
                    && !matches!(ip, std::net::IpAddr::V4(ip) if ip.is_broadcast())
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
    fn initial_offer_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (s, i, major, min) = query;
        (s == key.service)
            && (i == 0xffff || i == key.instance)
            && (major == 0xff || major == key.major)
            && (min == 0xffffffff || minor == min)
    }
    // PRS_SOMEIPSD_00827: after initial admission the instance identity,
    // not its current Minor Version, owns subsequent Offers and StopOffers.
    fn offer_identity_matches(query: (u16, u16, u8, u32), key: ServiceKey) -> bool {
        query.0 == key.service
            && (query.1 == 0xffff || query.1 == key.instance)
            && (query.2 == 0xff || query.2 == key.major)
    }
    // PRS_SOMEIPSD_00825: a received Find is exact except for explicit wildcards.
    fn find_matches(query: (u16, u16, u8, u32), key: ServiceKey, minor: u32) -> bool {
        let (service, instance, major, requested_minor) = query;
        (service == 0xffff || service == key.service)
            && (instance == 0xffff || instance == key.instance)
            && (major == 0xff || major == key.major)
            && (requested_minor == u32::MAX || requested_minor == minor)
    }
    fn receive(
        &mut self,
        packet: Packet,
        source: SocketAddr,
        session: u16,
        multicast: bool,
    ) -> Result<(), Error> {
        self.in_batch(|engine| engine.receive_packet(packet, source, session, multicast))
    }
    fn reserve_subscribe_replies(&self, replies: usize) -> Result<(), Error> {
        let usage = self.reply_usage();
        if replies > REPLY_ENTRIES_CAPACITY.saturating_sub(usage.entries)
            || replies * MAX_ACK_REPLY_BYTES > REPLY_BYTES_CAPACITY.saturating_sub(usage.bytes)
        {
            return Err(Error::ResourceExhausted);
        }
        Ok(())
    }
    fn receive_packet(
        &mut self,
        packet: Packet,
        source: SocketAddr,
        session: u16,
        multicast: bool,
    ) -> Result<(), Error> {
        let now = self.now();
        let sender = Sender {
            datagram_ip: source.ip(),
            sd: Self::sender(&packet, source, self.udp.interface_index()),
        };
        let source = sender.sd;
        // SD 00549/00556: an applicable first SD Endpoint Option replaces
        // the physical source for sender identity, including loop suppression.
        // A local source alone cannot discard a distinct logical peer.
        if source == self.udp.local_addr() {
            return Ok(());
        }
        // PRS_SOMEIPSD_00843: no Entry from a peer without unicast support
        // may trigger a unicast response. Header reboot detection remains valid
        // for an existing relation, but ignored Entries do not create new peers.
        let accept_flag_zero_find = self.reply_to_find_without_unicast_flag
            && packet
                .entries
                .iter()
                .any(|entry| entry.kind == entry_type::FIND_SERVICE);
        if !packet.unicast && !accept_flag_zero_find && !self.peers.contains_key(&source) {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::debug!(
                    target: "network.sd",
                    "event=packet_ignored reason=unicast_flag_zero domain={} local={} peer={source} multicast={multicast}{}",
                    self.domain,
                    self.udp.local_addr(),
                    Suppressed(suppressed)
                );
            }
            return Ok(());
        }
        let replies = if multicast || !packet.unicast {
            0
        } else {
            packet
                .entries
                .iter()
                .filter(|entry| entry.kind == entry_type::SUBSCRIBE_EVENTGROUP && entry.ttl != 0)
                .count()
        };
        self.reserve_subscribe_replies(replies)?;
        // Reserve both receive histories and the outgoing counter together.
        // Capacity is a peer admission boundary, not a reason to lose a reply
        // after accepting a known peer's Subscribe (product PR-021/059).
        if !self.admit_peer(source) {
            self.peer_capacity_drops = self.peer_capacity_drops.saturating_add(1);
            if let Some(suppressed) = SD_RATE.check(RATE_PEER_CAP) {
                log::warn!(
                    target: "network.sd",
                    "event=peer_capacity_drop domain={} local={} peer={source} multicast={multicast} peers={} limit={}{}",
                    self.domain,
                    self.udp.local_addr(),
                    self.peers.len(),
                    self.max_objects,
                    Suppressed(suppressed)
                );
            }
            return Ok(());
        }
        let peer = self.peers.get_mut(&source).unwrap();
        peer.received = true;
        let mut first_error = None;
        if peer.history[usize::from(multicast)].observe(packet.reboot, session)? {
            self.delayed.retain(|(_, action)| match action {
                Delayed::Offer(_, peer, _) => *peer != source,
                Delayed::Subscribe(k, g, _, _) => {
                    self.wanted.get(&(*k, *g)).is_none_or(|s| s.peer != source)
                }
            });
            let gone: Vec<_> = self
                .remote
                .iter()
                .filter(|(_, r)| r.peer == source)
                .map(|(k, _)| *k)
                .collect();
            let gone_count = gone.len();
            // PRS_SOMEIPSD_00449: reboot has the same recovery effects as
            // StopOffer before any Entries from the new boot are processed.
            for key in gone {
                if let Err(error) = self.lose_remote(key, RemoteLoss::Rebooted) {
                    first_error.get_or_insert(error);
                }
            }
            let mut revoked_subs = 0usize;
            self.provided.retain(|(_, _, peer, _), subscription| {
                if *peer == source {
                    subscription.validity.fail();
                    revoked_subs += 1;
                    false
                } else {
                    true
                }
            });
            if gone_count > 0 || revoked_subs > 0 {
                log::info!(
                    target: "network.sd",
                    "event=peer_rebooted domain={} local={} peer={source} multicast={multicast} ses=0x{session:04x} lost_offers={gone_count} revoked_subs={revoked_subs}",
                    self.domain,
                    self.udp.local_addr()
                );
            } else if let Some(suppressed) = SD_RATE.check(RATE_PEER_REBOOT) {
                log::info!(
                    target: "network.sd",
                    "event=peer_rebooted domain={} local={} peer={source} multicast={multicast} ses=0x{session:04x} lost_offers=0 revoked_subs=0{}",
                    self.domain,
                    self.udp.local_addr(),
                    Suppressed(suppressed)
                );
            }
            if revoked_subs > 0 {
                self.provider_subscription_revision =
                    self.provider_subscription_revision.wrapping_add(1);
            }
            if let Err(error) = self.emit(Event::PeerRestarted(source)) {
                first_error.get_or_insert(error);
            }
        }
        if !packet.unicast && !accept_flag_zero_find {
            return first_error.map_or(Ok(()), Err);
        }
        let mut stopped = vec![];
        for entry in &packet.entries {
            if !packet.unicast && entry.kind != entry_type::FIND_SERVICE {
                continue;
            }
            if let Err(error) =
                self.receive_entry(&packet, entry, sender, multicast, now, &mut stopped)
            {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
    fn receive_entry(
        &mut self,
        packet: &Packet,
        e: &Entry,
        sender: Sender,
        multicast: bool,
        now: u64,
        stopped: &mut Vec<(ServiceKey, u16, SocketAddr, u8)>,
    ) -> Result<(), Error> {
        let source = sender.sd;
        // PRS_SOMEIPSD_00472: subscription Entries received over multicast
        // have no subscription effect, including Stops, ACKs and NACKs.
        if multicast
            && matches!(
                e.kind,
                entry_type::SUBSCRIBE_EVENTGROUP | entry_type::SUBSCRIBE_EVENTGROUP_ACK
            )
        {
            if let Some(suppressed) = SD_RATE.check(RATE_ENTRY_DROP) {
                log::debug!(
                    target: "network.sd",
                    "event=entry_ignored reason=multicast_subscription domain={} local={} peer={source} kind=0x{:02x} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{:04x}{}",
                    self.domain,
                    self.udp.local_addr(),
                    e.kind,
                    e.service,
                    e.instance,
                    e.major,
                    e.group(),
                    Suppressed(suppressed)
                );
            }
            return Ok(());
        }
        let options = Self::entry_options(packet, e);
        let key = ServiceKey {
            service: e.service,
            instance: e.instance,
            major: e.major,
        };
        match e.kind {
            entry_type::FIND_SERVICE => {
                if let Err(err) = options {
                    if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                        log::warn!(
                            target: "network.sd",
                            "event=find_ignored reason=invalid_options domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} error={err:?}{}",
                            self.domain,
                            self.udp.local_addr(),
                            key.service,
                            key.instance,
                            key.major,
                            Suppressed(suppressed)
                        );
                    }
                    return Ok(());
                } // PRS_SOMEIPSD_00232
                let minor = u32::from_be_bytes(e.tail);
                let matches: Vec<_> = self
                    .offered
                    .iter()
                    .filter(|(k, o)| {
                        // PRS_SOMEIPSD_00839: ignore Find throughout Initial Wait.
                        !o.withdrawing
                            && !o.schedule.in_initial_wait()
                            && Self::find_matches(
                                (e.service, e.instance, e.major, minor),
                                **k,
                                o.minor,
                            )
                    })
                    .map(|(key, _)| *key)
                    .collect();
                for key in matches {
                    if multicast {
                        self.defer(Delayed::Offer(key, source, !packet.unicast))?;
                    } else {
                        self.send_find_offer(key, source, !packet.unicast)?;
                    }
                }
            }
            entry_type::OFFER_SERVICE => {
                let options = match options {
                    Ok(options) => options,
                    Err(err) => {
                        if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                            log::warn!(
                                target: "network.sd",
                                "event=offer_ignored reason=invalid_options domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} ttl={} error={err:?}{}",
                                self.domain,
                                self.udp.local_addr(),
                                key.service,
                                key.instance,
                                key.major,
                                e.ttl,
                                Suppressed(suppressed)
                            );
                        }
                        return Ok(());
                    }
                }; // PRS_SOMEIPSD_00233
                if e.ttl == 0 {
                    if self
                        .remote
                        .get(&key)
                        .is_none_or(|remote| remote.peer == source)
                    {
                        self.stop_finding(key);
                        self.lose_remote(key, RemoteLoss::Withdrawn)?;
                    }
                    return Ok(());
                }
                // PRS_SOMEIPSD_00130, PRS_SOMEIPSD_00233: a structurally
                // valid but unusable Offer must not replace cached endpoints,
                // refresh their TTL, or start subscriptions.
                if self
                    .offer_validator
                    .as_ref()
                    .is_some_and(|check| !check(key, &options))
                {
                    return Ok(());
                }
                // A refreshed Offer must not overwrite a pending expiry or
                // withdrawal notification. Finish that loss first; if event
                // space is still full, the peer's next Offer can retry.
                if self
                    .remote
                    .get(&key)
                    .is_some_and(|remote| !remote.lease.valid(now))
                {
                    self.lose_remote(key, RemoteLoss::Expired)?;
                }
                let minor = u32::from_be_bytes(e.tail);
                if !self.remote.contains_key(&key)
                    && !self
                        .finds
                        .iter()
                        .any(|q| Self::initial_offer_matches(*q, key, minor))
                {
                    return Ok(());
                }
                if !self.remote.contains_key(&key) && self.remote.len() >= self.max_objects {
                    if let Some(suppressed) = SD_RATE.check(RATE_OFFER) {
                        log::warn!(
                            target: "network.sd",
                            "event=offer_rejected reason=remote_capacity domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} limit={}{}",
                            self.domain,
                            self.udp.local_addr(),
                            key.service,
                            key.instance,
                            key.major,
                            self.max_objects,
                            Suppressed(suppressed)
                        );
                    }
                    return Err(Error::ResourceExhausted);
                }
                if let Some(existing) = self.remote.get(&key).filter(|r| r.peer != source) {
                    if let Some(suppressed) = SD_RATE.check(RATE_OFFER) {
                        log::warn!(
                            target: "network.sd",
                            "event=offer_rejected reason=peer_conflict domain={} local={} peer={source} existing_peer={} svc=0x{:04x} inst=0x{:04x} major={}{}",
                            self.domain,
                            self.udp.local_addr(),
                            existing.peer,
                            key.service,
                            key.instance,
                            key.major,
                            Suppressed(suppressed)
                        );
                    }
                    return Err(WireError::Configuration.into());
                }
                let r = RemoteService {
                    key,
                    minor,
                    peer: source,
                    endpoints: options,
                    lease: Lease::from_ttl(now, e.ttl)?,
                    multicast_offer: multicast,
                };
                let changed = self.remote.get(&key).is_none_or(|previous| {
                    previous.minor != r.minor || previous.endpoints != r.endpoints
                });
                // Do not commit endpoints/TTL when the corresponding
                // availability change cannot be delivered to runtime.
                if changed && self.events.len() + self.deferred_events() >= self.max_objects {
                    return Err(Error::ResourceExhausted);
                }
                self.remote.insert(key, r.clone());
                self.stop_finding(key);
                if changed {
                    self.emit(Event::Available(r))?
                }
                let groups: Vec<_> = self
                    .wanted
                    .keys()
                    .filter(|(k, group)| *k == key && self.wanted[&(*k, *group)].closing.is_none())
                    .map(|(_, g)| *g)
                    .collect();
                for group in groups {
                    let previous = &self.wanted[&(key, group)];
                    let (counter, peer) = (previous.counter, previous.peer);
                    self.cancel_queued_subscription(key, group, counter, peer);
                    let s = self.wanted.get_mut(&(key, group)).unwrap();
                    // PRS_SOMEIPSD_00449: every Offer renews requested groups.
                    // PRS_SOMEIPSD_00577: a unicast-triggered attempt does not
                    // cause a Stop pair on the first following multicast Offer.
                    let initial = s.awaiting_ack
                        && (s.initial_requested || (s.sent_once && multicast && s.monitor_ack));
                    s.monitor_ack = multicast;
                    s.peer = source;
                    s.awaiting_ack = true;
                    s.retries = 0;
                    s.retry_exhausted_logged = false;
                    s.sent_once = false;
                    s.next_retry = Some(now);
                    self.trigger_subscription(key, group, initial, multicast)?;
                }
            }
            entry_type::SUBSCRIBE_EVENTGROUP => {
                let group = e.group();
                let counter = e.counter();
                let sk = (key, group, source, counter);
                let options_valid = options.is_ok();
                let mut opts = options.unwrap_or_default();
                if e.ttl == 0 {
                    if !options_valid {
                        if let Some(suppressed) = SD_RATE.check(RATE_BAD_OPTIONS) {
                            log::warn!(
                                target: "network.sd",
                                "event=stop_subscribe_ignored reason=invalid_options domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                                self.domain,
                                self.udp.local_addr(),
                                key.service,
                                key.instance,
                                key.major,
                                Suppressed(suppressed)
                            );
                        }
                        return Ok(());
                    }
                    if let Some(subscription) = self.provided.get_mut(&sk) {
                        subscription.validity.fail();
                        self.provider_subscription_revision =
                            self.provider_subscription_revision.wrapping_add(1);
                    }
                    stopped.push(sk);
                    self.remove_inactive_provider_subscriptions(now)?;
                    return Ok(());
                }
                // PRS_SOMEIPSD_00234: bad referenced Options produce NACK.
                // PRS_SOMEIPSD_00126, PRS_SOMEIPSD_00127,
                // PRS_SOMEIPSD_00128, PRS_SOMEIPSD_00129: an unknown
                // service/instance/major/group cannot acquire a subscription.
                // An SD Endpoint Option can select the ACK destination, but cannot
                // authorize forwarding events to a different business address.
                let fixed_multicast = self
                    .offered
                    .get(&key)
                    .and_then(|o| o.multicast.get(&group))
                    .is_some_and(|m| m.threshold == 1);
                let trusted = opts.iter().all(|option| {
                    option.endpoint().is_ok_and(|(ip, _, _)| {
                        (ip.is_multicast() && fixed_multicast)
                            || ip == sender.datagram_ip
                            || (ip != self.udp.local_addr().ip()
                                && self.allowed_subscriber_addresses.contains(&ip))
                    })
                });
                let offered = self
                    .offered
                    .get(&key)
                    .is_some_and(|o| !o.withdrawing && o.groups.contains(&group));
                let has_endpoint =
                    match self.offered.get(&key).and_then(|o| o.multicast.get(&group)) {
                        Some(policy) if policy.threshold == 1 => true,
                        Some(_) => opts.iter().any(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                            ) && option
                                .endpoint()
                                .is_ok_and(|(_, _, protocol)| protocol == 17)
                        }),
                        None => opts.iter().any(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_ENDPOINT | option_type::IPV6_ENDPOINT
                            )
                        }),
                    };
                let pre_valid = options_valid && trusted && offered && has_endpoint;
                let lifetime = pre_valid
                    .then(|| match &self.subscription_validator {
                        Some(check) => check(key, group, &opts).filter(|valid| valid()).map(Some),
                        None => Some(None),
                    })
                    .flatten();
                let valid = lifetime.is_some();
                // Reclaim expired registrations before checking acceptance.
                // If the bounded event queue is full, keep their records for
                // a later pass but still send the mandatory negative ACK.
                let _ = self.remove_inactive_provider_subscriptions(now);
                let previous_registration = self
                    .provided
                    .get(&sk)
                    .filter(|subscription| subscription.valid(now))
                    .map(|subscription| subscription.registration);
                let registration = previous_registration.or_else(|| {
                    self.next_provider_registration
                        .map(|generation| ProviderRegistration {
                            key,
                            group,
                            peer: source,
                            counter,
                            generation,
                        })
                });
                let capacity = (self.provided.contains_key(&sk)
                    || self.provided.len() < self.max_objects)
                    && self.events.len() + self.deferred_events() < self.max_objects
                    && registration.is_some();
                if !(valid && capacity)
                    && let Some(suppressed) = SD_RATE.check(RATE_SUBSCRIBE_NACK)
                {
                    let reason = if !options_valid {
                        "invalid_options"
                    } else if !trusted {
                        "untrusted_peer"
                    } else if !offered {
                        "service_or_group_unavailable"
                    } else if !has_endpoint {
                        "missing_endpoint"
                    } else if !valid {
                        "validator_rejected"
                    } else {
                        "capacity_exhausted"
                    };
                    log::warn!(
                        target: "network.sd",
                        "event=subscribe_nack reason={reason} domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={counter}{}",
                        self.domain,
                        self.udp.local_addr(),
                        key.service,
                        key.instance,
                        key.major,
                        Suppressed(suppressed)
                    );
                }
                // PRS_SOMEIPSD_00462: one ACK/NACK for each positive Subscribe.
                let mut ack = Entry::eventgroup(
                    entry_type::SUBSCRIBE_EVENTGROUP_ACK,
                    key.service,
                    key.instance,
                    key.major,
                    group,
                    counter,
                    if valid && capacity { e.ttl } else { 0 },
                )?;
                let mut ack_options = vec![];
                if valid
                    && capacity
                    && let Some(address) = self
                        .offered
                        .get(&key)
                        .and_then(|o| o.multicast.get(&group))
                        .filter(|policy| policy.threshold != 0)
                {
                    // Announce a potentially used server multicast endpoint
                    // before crossing the threshold, so existing clients are
                    // already listening when a later subscriber changes fanout.
                    ack_options.push(OptionValue::ip(
                        address.endpoint.ip(),
                        address.endpoint.port(),
                        false,
                        true,
                    ));
                }
                ack.first_count = ack_options.len() as u8;
                self.queue_packet(vec![ack], ack_options, source, true)?;
                // PRS_SOMEIPSD_00571: each group registration owns its initial.
                // PRS_SOMEIPSD_00572: optional cross-group deduplication is not selected.
                if valid && capacity {
                    // An ignored client multicast option must not become a destination
                    // later if the configured provider threshold changes.
                    if fixed_multicast {
                        opts.retain(|o| {
                            !matches!(
                                o.kind,
                                option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                            )
                        });
                    }
                    let registration = registration.unwrap();
                    let lease = Lease::from_ttl(now, e.ttl)?;
                    let association = lifetime.unwrap();
                    let validity = if let Some(previous) = self
                        .provided
                        .get(&sk)
                        .filter(|subscription| subscription.valid(now))
                    {
                        previous.validity.renew(self.origin, lease, association);
                        previous.validity.clone()
                    } else {
                        SubscriptionValidity::new(
                            self.origin,
                            self.virtual_clock.clone(),
                            lease,
                            association,
                        )
                    };
                    if previous_registration.is_none() {
                        self.next_provider_registration = registration.generation.checked_add(1);
                    }
                    let pending = self
                        .outbound
                        .iter_mut()
                        .rev()
                        .find(|packet| packet.target == source)
                        .expect("accepted ACK is queued");
                    pending
                        .registrations
                        .push((pending.packet.entries.len() - 1, registration));
                    if let Some(binding) = self.static_subscribers.get_mut(&(key, group, source)) {
                        binding.overridden = true;
                    }
                    let initial = self.provided.get(&sk).is_none_or(|s| !s.valid(now))
                        || stopped.contains(&sk);
                    // PRS_SOMEIPSD_00121, PRS_SOMEIPSD_00122: consume
                    // preceding Stops once. A further valid renewal in this
                    // message must not replay Field initial values again.
                    stopped.retain(|previous| previous != &sk);
                    let initial_retry_at = if initial {
                        None
                    } else {
                        self.provided.get(&sk).and_then(|s| s.initial_retry_at)
                    };
                    self.provided.insert(
                        sk,
                        ProviderSubscription {
                            registration,
                            validity,
                            initial_retry_at,
                            endpoints: opts.clone(),
                        },
                    );
                    self.provider_subscription_revision =
                        self.provider_subscription_revision.wrapping_add(1);
                    self.emit_after_send(
                        source,
                        Event::Subscribed {
                            registration,
                            endpoints: opts,
                            initial,
                        },
                    )?;
                }
            }
            entry_type::SUBSCRIBE_EVENTGROUP_ACK => {
                let group = e.group();
                // PRS_SOMEIPSD_00449: an expired/withdrawn Offer cannot
                // authorize a late ACK, even before the next expiry tick.
                if self
                    .remote
                    .get(&key)
                    .is_none_or(|remote| remote.peer != source || !remote.lease.valid(now))
                {
                    if let Some(suppressed) = SD_RATE.check(RATE_ACK_MISMATCH) {
                        log::debug!(
                            target: "network.sd",
                            "event=subscribe_ack_ignored reason=unknown_or_expired_remote domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={}{}",
                            self.domain,
                            self.udp.local_addr(),
                            key.service,
                            key.instance,
                            key.major,
                            e.counter(),
                            Suppressed(suppressed)
                        );
                    }
                    return Ok(());
                }
                // Validate before changing any state or publishing an endpoint.
                // PRS_SOMEIPSD_00235: a bad ACK is processed as unsuccessful.
                let usable = options.as_ref().is_ok_and(|options| {
                    self.ack_validator
                        .as_ref()
                        .is_none_or(|check| check(key, group, options))
                        && options.iter().all(|option| {
                            matches!(
                                option.kind,
                                option_type::IPV4_MULTICAST | option_type::IPV6_MULTICAST
                            ) && option.endpoint().is_ok_and(|(ip, _, _)| {
                                ip.is_ipv4() == self.udp.local_addr().is_ipv4()
                            }) && self.wanted.get(&(key, group)).is_some_and(|wanted| {
                                wanted.endpoints.iter().any(|e| {
                                    e.endpoint().is_ok_and(|(_, _, p)| p == ip_protocol::UDP)
                                })
                            })
                        })
                });
                let Some(wanted) = self.wanted.get(&(key, group)) else {
                    return Ok(());
                };
                if wanted.peer != source
                    || wanted.counter != e.counter()
                    || !wanted.awaiting_ack
                    || !wanted.sent_once
                {
                    if let Some(suppressed) = SD_RATE.check(RATE_ACK_MISMATCH) {
                        log::debug!(
                            target: "network.sd",
                            "event=subscribe_ack_ignored reason=state_or_counter_mismatch domain={} local={} peer={source} expected_peer={} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={} expected_counter={} awaiting_ack={} sent_once={}{}",
                            self.domain,
                            self.udp.local_addr(),
                            wanted.peer,
                            key.service,
                            key.instance,
                            key.major,
                            e.counter(),
                            wanted.counter,
                            wanted.awaiting_ack,
                            wanted.sent_once,
                            Suppressed(suppressed)
                        );
                    }
                    return Ok(());
                }
                // PRS_SOMEIPSD_00132, PRS_SOMEIPSD_00235: reserve room
                // for the entire ACK outcome before publishing an endpoint
                // or marking the subscription Active. A multicast endpoint
                // and its status must never be only partially committed.
                let free_events = self
                    .max_objects
                    .saturating_sub(self.events.len() + self.deferred_events());
                if free_events == 0 {
                    return Err(Error::ResourceExhausted);
                }
                let multicast_endpoint = options
                    .as_ref()
                    .ok()
                    .and_then(|options| options.first())
                    .and_then(|option| option.endpoint().ok())
                    .map(|(ip, port, _)| SocketAddr::new(ip, port));
                // A valid unicast ACK also withdraws a prior multicast address.
                // Reserve both the route change and the status before committing.
                let endpoint_event =
                    multicast_endpoint.is_some() || wanted.multicast_endpoint.is_some();
                let rejection = if e.ttl == 0 {
                    Some(SubscriptionRejection::PeerNack)
                } else if !usable {
                    Some(SubscriptionRejection::InvalidAck)
                } else if usize::from(endpoint_event) >= free_events {
                    Some(SubscriptionRejection::LocalEventCapacity)
                } else {
                    None
                };
                if let Some(reason) = rejection
                    && let Some(suppressed) = SD_RATE.check(RATE_ACK_REJECT)
                {
                    let reason_str = match reason {
                        SubscriptionRejection::PeerNack => "peer_nack",
                        SubscriptionRejection::InvalidAck => "invalid_ack",
                        SubscriptionRejection::LocalEventCapacity => "local_event_capacity",
                    };
                    log::warn!(
                        target: "network.sd",
                        "event=subscribe_rejected reason={reason_str} domain={} local={} peer={source} svc=0x{:04x} inst=0x{:04x} major={} eg=0x{group:04x} counter={}{}",
                        self.domain,
                        self.udp.local_addr(),
                        key.service,
                        key.instance,
                        key.major,
                        e.counter(),
                        Suppressed(suppressed)
                    );
                }
                let usable = rejection.is_none();
                self.cancel_queued_subscription(key, group, e.counter(), source);
                if let Some(s) = self.wanted.get_mut(&(key, group)) {
                    s.awaiting_ack = false;
                    s.initial_requested = false;
                    s.next_retry = None;
                    s.lease = if usable {
                        Lease::from_ttl(now, e.ttl)?
                    } else {
                        Lease::Expired
                    };
                    s.state = if let Some(reason) = rejection {
                        SubscriptionState::Rejected(reason)
                    } else {
                        SubscriptionState::Active
                    };
                    let state = s.state.clone();
                    s.multicast_endpoint = if e.ttl > 0 && usable {
                        multicast_endpoint
                    } else {
                        None
                    };
                    if e.ttl > 0 && usable && endpoint_event {
                        self.emit(Event::MulticastEndpoint {
                            key,
                            group,
                            endpoint: multicast_endpoint,
                        })?;
                    }
                    self.emit(Event::Subscription { key, group, state })?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/support/sd_peer.rs"]
mod test_peer;
#[cfg(test)]
use crate::datagram::DatagramSocket;

#[cfg(test)]
fn lost_event(key: ServiceKey) -> Event {
    Event::Unavailable {
        key,
        peer: "127.0.0.1:30490".parse().unwrap(),
        cause: RemoteLoss::Expired,
    }
}
#[cfg(test)]
#[path = "internal_tests/discovery_delay_tests.rs"]
mod delay_tests;

#[cfg(test)]
#[path = "internal_tests/discovery_option_audit_tests.rs"]
mod option_audit_tests;

#[cfg(test)]
#[path = "internal_tests/discovery_subscription_audit_tests.rs"]
mod subscription_audit_tests;

#[cfg(test)]
#[path = "internal_tests/discovery_recheck61_tests.rs"]
mod recheck61_tests;
#[cfg(test)]
#[path = "../tests/support/subscription_input.rs"]
mod subscription_input;

#[cfg(all(test, unix))]
#[path = "internal_tests/discovery_dual_descriptor_tests.rs"]
mod dual_descriptor_tests;

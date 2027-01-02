use crate::id::{
    DomainServiceKey, EventgroupDemandPeriod, HandleId, LocalOfferPeriod, ProvidePeriod,
    PublicationOrigin, RemoteInterestPeriod, ServiceIncarnation, ServiceKey, SessionId,
};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of distinct events permitted in a single subscription request.
pub const MAX_EVENTS_PER_SUBSCRIPTION: usize = 1024;

/// Borrowed reference to a domain-scoped SOME/IP service instance.
///
/// Allows zero-allocation lookups against [`super::ServiceRegistry`] without
/// cloning domain `String`s on hot paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ServiceRef<'a> {
    pub domain: &'a str,
    pub service: ServiceKey,
}

impl<'a> ServiceRef<'a> {
    #[inline]
    pub const fn new(domain: &'a str, service: ServiceKey) -> Self {
        Self { domain, service }
    }

    #[inline]
    pub fn to_owned(self) -> DomainServiceKey {
        DomainServiceKey {
            domain: self.domain.to_owned(),
            service: self.service,
        }
    }
}

impl<'a> From<&'a DomainServiceKey> for ServiceRef<'a> {
    #[inline]
    fn from(key: &'a DomainServiceKey) -> Self {
        Self {
            domain: &key.domain,
            service: key.service,
        }
    }
}

impl<'a> From<(&'a str, ServiceKey)> for ServiceRef<'a> {
    #[inline]
    fn from((domain, service): (&'a str, ServiceKey)) -> Self {
        Self { domain, service }
    }
}

impl PartialEq<DomainServiceKey> for ServiceRef<'_> {
    #[inline]
    fn eq(&self, other: &DomainServiceKey) -> bool {
        self.service == other.service && self.domain == other.domain
    }
}

impl PartialEq<ServiceRef<'_>> for DomainServiceKey {
    #[inline]
    fn eq(&self, other: &ServiceRef<'_>) -> bool {
        self.service == other.service && self.domain == other.domain
    }
}

/// Role of a connected application or internal proxy session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionRole {
    Local,
    RemoteProxy {
        service: DomainServiceKey,
        period: RemoteInterestPeriod,
    },
    NetworkIngress,
}

/// Normalized Field accessor signature (without transport or config-file metadata).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FieldSpec {
    pub getter: Option<u16>,
    pub setter: Option<u16>,
    pub notifier: Option<u16>,
}

impl FieldSpec {
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.getter.is_none() && self.setter.is_none() && self.notifier.is_none()
    }

    #[inline]
    pub const fn requires_initial_value(self) -> bool {
        self.getter.is_some() || self.notifier.is_some()
    }
}

/// Normalized service contract facts declared by a session for one service instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredServiceContract {
    pub minor: u32,
    pub required_methods: BTreeSet<u16>,
    pub required_fields: BTreeSet<FieldSpec>,
    /// True if at least one declared event is not a Field notifier.
    pub has_ordinary_events: bool,
    /// True if any event is declared (used for remote proxy capability).
    pub has_any_events: bool,
}

/// Pure protocol discovery query.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DiscoveryQuery {
    pub domain: String,
    pub service_id: u16,
    pub instance_id: Option<u16>,
    pub major: Option<u8>,
    pub minor: Option<u32>,
}

impl DiscoveryQuery {
    #[inline]
    pub fn matches(&self, service: &DomainServiceKey, minor: u32) -> bool {
        self.matches_ref(ServiceRef::from(service), minor)
    }

    #[inline]
    pub fn matches_ref(&self, service: ServiceRef<'_>, minor: u32) -> bool {
        self.domain == service.domain
            && self.service_id == service.service.service
            && self
                .instance_id
                .is_none_or(|id| id == service.service.instance)
            && self.major.is_none_or(|v| v == service.service.major)
            && self.minor.is_none_or(|v| minor >= v)
    }
}

/// Application-observable subscription state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SubscriptionStatus {
    WaitingService,
    PendingAck,
    Active,
    Rejected,
    Expired,
    Recovering,
    Closed,
}

/// Key for a publication lifetime signal (registration, provider cycle, or local offer cycle).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LifetimeKey {
    Registration(HandleId),
    Provide(ProvidePeriod),
    LocalOffer(LocalOfferPeriod),
}

/// Reason a service access token ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenEndReason {
    Released,
    IncarnationChanged,
    DomainRemoved,
}

/// Reason remote proxy calls must be terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RemoteCallFailReason {
    ServiceWithdrawn,
    DomainOffline,
    DomainPaused,
}

/// Reason domain direct grants must be revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DomainRevokeReason {
    Offline,
    Paused,
}

/// Protocol-level error for registration, token access, Field, and discovery transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    AlreadyReleased,
    NotOwner,
    InvalidHandle,
    StaleServiceIncarnation,
    ServiceUnavailable,
    MethodConflict,
    EventConflict,
    FieldConflict,
    FieldNeedsCapability,
    FieldIdentifiersConflict,
    FieldSetterPending,
    FieldSetterBusy,
    FieldUninitialized,
    FieldAccessorRequiresRr,
    GetterPayloadMustBeEmpty,
    PublisherNotProviding,
    InvalidEventSelection,
    DiscoveryCacheFull,
}

/// Active setter call slot bound to one specific registered Field handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetterSlot {
    pub call_token: u64,
    pub owner: SessionId,
    pub field_e2e: bool,
}

/// Protocol registration kinds owned by a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationKind {
    Find(DiscoveryQuery),
    Provide(DomainServiceKey),
    Use(DomainServiceKey),
    Method {
        service: DomainServiceKey,
        method: u16,
    },
    Event {
        service: DomainServiceKey,
        event: u16,
    },
    Subscribe {
        service: DomainServiceKey,
        events: BTreeSet<u16>,
        groups: BTreeSet<u16>,
        parent_token: Option<HandleId>,
    },
    Field {
        service: DomainServiceKey,
        field_id: u16,
        spec: FieldSpec,
        initialized: bool,
        has_e2e: bool,
        active_setter: Option<SetterSlot>,
    },
}

impl RegistrationKind {
    pub fn service(&self) -> Option<&DomainServiceKey> {
        match self {
            Self::Provide(s)
            | Self::Use(s)
            | Self::Method { service: s, .. }
            | Self::Event { service: s, .. }
            | Self::Subscribe { service: s, .. }
            | Self::Field { service: s, .. } => Some(s),
            Self::Find(_) => None,
        }
    }
}

/// One registered resource record owned by a session, carrying optional opaque
/// execution-layer metadata `H` inline to eliminate shadow handle maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration<H = ()> {
    pub owner: SessionId,
    pub kind: RegistrationKind,
    pub meta: H,
}

/// Deterministic observable actions emitted by [`super::ServiceRegistry`] transitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAction {
    LifetimeStarted(LifetimeKey),
    LifetimeEnded(LifetimeKey),
    TokenEnded {
        token: HandleId,
        owner: SessionId,
        reason: TokenEndReason,
    },
    SubscriptionClosed {
        handle: HandleId,
        owner: SessionId,
        cause: &'static str,
    },
    SubscriptionStateChanged {
        handle: HandleId,
        owner: SessionId,
        state: SubscriptionStatus,
    },
    DeliverLocalFieldInitial {
        subscription: HandleId,
        owner: SessionId,
        scoped_subscription: Option<HandleId>,
        service: DomainServiceKey,
        field_handle: HandleId,
        event_id: u16,
    },
    Discovered {
        owner: SessionId,
        service: DomainServiceKey,
        minor: u32,
        available: bool,
    },
    RemoteInterestEnded {
        service: DomainServiceKey,
        period: RemoteInterestPeriod,
    },
    ServiceStateChanged {
        service: DomainServiceKey,
        discovered: bool,
    },
    FailRemoteServiceCalls {
        service: DomainServiceKey,
        reason: RemoteCallFailReason,
    },
    FailRemoteDomainCalls {
        domain: String,
        reason: RemoteCallFailReason,
    },
    RevokeDomainDirectGrants {
        domain: String,
        reason: DomainRevokeReason,
    },
    ControlChanged,
}

/// Decision for a Field Getter invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldGetterDecision {
    RouteToE2eProvider {
        handler: SessionId,
        field_handle: HandleId,
    },
    ReturnCached {
        field_handle: HandleId,
    },
}

/// Decision for starting a Field Setter invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSetterStart {
    pub handler: SessionId,
    pub field_handle: HandleId,
    pub field_e2e: bool,
}

/// Decision when a Field Setter reply arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldSetterCommit {
    /// Commit value into centralized cache and publish notification with this origin.
    CommitAndNotify {
        service: DomainServiceKey,
        notifier: u16,
        origin: PublicationOrigin,
    },
    /// Commit value into centralized cache without sending notification (e.g. cooperative
    /// offer temporarily incomplete, or Field has no notifier).
    CommitSilent,
    /// Do not modify centralized cache (stale registration, timeout, non-zero return code, or E2E deferred).
    DoNotCommit,
}

/// Decision for an explicit `UpdateField` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldUpdateDecision {
    pub service: DomainServiceKey,
    pub became_initialized: bool,
    pub notify_event: Option<u16>,
    pub deliver_local: bool,
    pub origin: Option<PublicationOrigin>,
}

/// Outcome of releasing a non-token or token handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseOutcome {
    pub released: RegistrationKind,
    pub was_token: bool,
    pub provider_withdrawn: Option<DomainServiceKey>,
    pub affected_service: Option<DomainServiceKey>,
    pub removed_handles: Vec<(HandleId, SessionId, RegistrationKind, &'static str)>,
}

/// Outcome of disconnecting a session on this registry shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectOutcome {
    pub removed_handles: Vec<(HandleId, SessionId, RegistrationKind)>,
    pub affected_services: BTreeSet<DomainServiceKey>,
}

/// Decision for routing an ordinary Method or Field accessor call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodTargetDecision {
    Method {
        handler: SessionId,
        handle: HandleId,
    },
    FieldGetter(FieldGetterDecision),
    FieldSetter(FieldSetterStart),
}

/// Resolution result for a service's minor version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MinorResolution {
    Resolved(u32),
    /// Neither locally offered nor in the dynamic discovery cache; caller may
    /// inspect static-domain contracts across live sessions.
    CheckStaticContracts,
}

/// Active consumer subscription intent for a remote service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionIntent {
    pub handle: HandleId,
    pub service: DomainServiceKey,
    pub events: Vec<u16>,
}

/// One Field initial value eligible for network delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldInitialTarget {
    pub field_handle: HandleId,
    pub service: DomainServiceKey,
    pub event_id: u16,
    pub origin: PublicationOrigin,
}

/// One local subscriber eligible to receive a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationRecipient {
    pub handle: HandleId,
    pub owner: SessionId,
    pub scoped_subscription: Option<HandleId>,
}

/// Service access token state bound to creation-time incarnation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenState {
    pub owner: SessionId,
    pub service: DomainServiceKey,
    pub incarnation: ServiceIncarnation,
    pub invalidated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GroupDemandEntry {
    pub(super) count: usize,
    /// `0` while the service is locally offered; non-zero `EventgroupDemandPeriod`
    /// while demanded on a remote service instance. Stored inline so local-to-remote
    /// transitions never require extra heap allocations.
    pub(super) period_raw: u64,
}

impl GroupDemandEntry {
    #[inline]
    pub(super) fn period(self) -> Option<EventgroupDemandPeriod> {
        (self.period_raw != 0).then_some(EventgroupDemandPeriod(self.period_raw))
    }
}

#[derive(Debug, Clone)]
pub(super) struct SessionEntry {
    pub(super) alive: bool,
    pub(super) role: SessionRole,
    pub(super) provided_contracts: BTreeMap<String, BTreeMap<ServiceKey, DeclaredServiceContract>>,
    pub(super) event_groups: BTreeMap<String, BTreeMap<ServiceKey, BTreeMap<u16, BTreeSet<u16>>>>,
}

impl SessionEntry {
    #[inline]
    pub(super) fn provided_contract(
        &self,
        svc: ServiceRef<'_>,
    ) -> Option<&DeclaredServiceContract> {
        self.provided_contracts
            .get(svc.domain)
            .and_then(|by_svc| by_svc.get(&svc.service))
    }

    #[inline]
    pub(super) fn event_groups_for(
        &self,
        svc: ServiceRef<'_>,
    ) -> Option<&BTreeMap<u16, BTreeSet<u16>>> {
        self.event_groups
            .get(svc.domain)
            .and_then(|by_svc| by_svc.get(&svc.service))
    }
}

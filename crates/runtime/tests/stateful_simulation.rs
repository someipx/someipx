//! Deterministic virtual-clock multi-shard state-machine simulation for `someipx-runtime`.
//!
//! Exercises multi-application lifecycle, collaborative `Provide` / `StopProvide`,
//! Method & Field registration/caching, shared eventgroup subscriptions across
//! local and remote endpoints, local `DirectAttach` / `DirectDetach` grants,
//! cross-shard Request-Response (RR) and Fire-and-Forget (FF) calls, `Cancel`,
//! virtual-clock deadline timeouts, `PauseDomain` / `ResumeDomain`, and
//! `ShardedQuota` byte-quota saturation and release.
//!
//! Protocol references follow AUTOSAR Foundation R24-11 SOME/IP Protocol
//! (`PRS_SOMEIP_00191` response/error return-code rules).

use someipx_config::ConfigDocument;
use someipx_ipc::local_auth::PeerIdentity;
use someipx_ipc::{
    Command, DirectGrant, Error, ErrorCode, Event, GrantKey, Payload, Reply, Request,
    RequestOrigin, ResourceCause, ServerMessage, ServiceKey, SubscriptionState, TerminationReason,
};
use someipx_runtime::{
    AuthorizationContext, Authorizer, DirectGrantContext, Runtime, RuntimeConfig, RuntimeReceiver,
    SessionHandle, runtime_channel,
};
use someipx_sim::{
    Prng, ReplayRecorder, SharedVirtualClock, SimConfig, TieOrder, TraceEntry, TraceLog,
};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

/// Select `shards` distinct domain names mapping 1:1 onto `0..shards`, plus one
/// extra sibling domain sharing shard 0 to exercise multi-domain-per-shard isolation.
fn shard_mapped_domains(shards: usize) -> Vec<String> {
    let mut primary = vec![None; shards];
    let mut extra_shard0 = None;
    for idx in 0..20_000 {
        let name = format!("ecu-dom-{idx}");
        let worker = someipx_config::domain_worker(&name, shards);
        if primary[worker].is_none() {
            primary[worker] = Some(name);
        } else if worker == 0 && extra_shard0.is_none() {
            extra_shard0 = Some(name);
        }
        if primary.iter().all(Option::is_some)
            && let Some(extra) = extra_shard0
        {
            let mut out: Vec<String> = primary.into_iter().map(Option::unwrap).collect();
            out.push(extra);
            return out;
        }
    }
    panic!("failed to map domains across {shards} shards");
}

const METHOD_RR_1: u16 = 1;
const METHOD_FF_2: u16 = 2;
const METHOD_RR_3: u16 = 3;
const FIELD_ID_1: u16 = 1;
const FIELD_GETTER: u16 = 0x0100;
const FIELD_SETTER: u16 = 0x0101;
const EVENT_1: u16 = 0x8001;
const FIELD_NOTIFIER: u16 = 0x8002;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppKind {
    /// Configured single local provider eligible for local `socketpair` direct bypass.
    SoleProvider { domain_idx: usize },
    /// Part A of a collaborative 2-application local provider (`Method 1` + `Event 0x8001`).
    CollabProviderA { domain_idx: usize },
    /// Part B of a collaborative 2-application local provider (`Method 3` + `Field 1`).
    CollabProviderB { domain_idx: usize },
    /// Multi-domain consumer configured to consume all services across all domains.
    Consumer,
    /// Unconfigured dynamic local session capable of ad-hoc operations across domains.
    DynamicLocal,
}

#[derive(Clone)]
struct SimContracts {
    domains: Vec<String>,
    /// Per-domain single-provider service (`0x1100 + dom_idx`).
    sole_services: Vec<ServiceKey>,
    /// Per-domain collaborative two-provider service (`0x2200 + dom_idx`).
    collab_services: Vec<ServiceKey>,
    /// Per-domain remote-endpoint service (`0x3300 + dom_idx`).
    remote_services: Vec<ServiceKey>,
    sole_provider_docs: Vec<ConfigDocument>,
    collab_a_docs: Vec<ConfigDocument>,
    collab_b_docs: Vec<ConfigDocument>,
    remote_proxy_docs: Vec<ConfigDocument>,
    consumer_doc: ConfigDocument,
}

impl SimContracts {
    fn build(domains: Vec<String>) -> Self {
        let mut sole_services = Vec::with_capacity(domains.len());
        let mut collab_services = Vec::with_capacity(domains.len());
        let mut remote_services = Vec::with_capacity(domains.len());
        let mut sole_provider_docs = Vec::with_capacity(domains.len());
        let mut collab_a_docs = Vec::with_capacity(domains.len());
        let mut collab_b_docs = Vec::with_capacity(domains.len());
        let mut remote_proxy_docs = Vec::with_capacity(domains.len());

        let mut consumer_toml = String::from("schema_version = 1\n");
        for (i, dom) in domains.iter().enumerate() {
            let ip_last = 10 + i;
            consumer_toml.push_str(&format!(
                "[[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n"
            ));

            let sole_id = 0x1100 + i as u16;
            let collab_id = 0x2200 + i as u16;
            let remote_id = 0x3300 + i as u16;

            sole_services.push(ServiceKey {
                domain: dom.clone(),
                service_id: sole_id,
                instance_id: 1,
                major: 1,
            });
            collab_services.push(ServiceKey {
                domain: dom.clone(),
                service_id: collab_id,
                instance_id: 1,
                major: 1,
            });
            remote_services.push(ServiceKey {
                domain: dom.clone(),
                service_id: remote_id,
                instance_id: 1,
                major: 1,
            });

            let sole_toml = format!(
                "schema_version = 1\n\
                 [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                 [[services]]\ndomain = '{dom}'\nservice_id = {sole_id}\ninstance_id = 1\nmajor = 1\nminor = 2\ngroups = [1]\n\
                 [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                 [[services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                 [[services.methods]]\nid = {FIELD_GETTER}\ntransport = 'tcp'\n\
                 [[services.methods]]\nid = {FIELD_SETTER}\ntransport = 'tcp'\n\
                 [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n\
                 [[services.events]]\nid = {FIELD_NOTIFIER}\ngroups = [1]\ntransport = 'udp'\n\
                 [[services.fields]]\nname = 'state'\ngetter = {FIELD_GETTER}\nsetter = {FIELD_SETTER}\nnotifier = {FIELD_NOTIFIER}\n"
            );
            sole_provider_docs.push(ConfigDocument::parse("sole.toml", &sole_toml).unwrap());

            let collab_a_toml = format!(
                "schema_version = 1\n\
                 [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                 [[services]]\ndomain = '{dom}'\nservice_id = {collab_id}\ninstance_id = 1\nmajor = 1\nminor = 1\ngroups = [1]\n\
                 [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                 [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
            );
            collab_a_docs.push(ConfigDocument::parse("collab_a.toml", &collab_a_toml).unwrap());

            let collab_b_toml = format!(
                "schema_version = 1\n\
                 [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                 [[services]]\ndomain = '{dom}'\nservice_id = {collab_id}\ninstance_id = 1\nmajor = 1\nminor = 1\ngroups = [1]\n\
                 [[services.methods]]\nid = {METHOD_RR_3}\ntransport = 'tcp'\n\
                 [[services.methods]]\nid = {FIELD_GETTER}\ntransport = 'tcp'\n\
                 [[services.methods]]\nid = {FIELD_SETTER}\ntransport = 'tcp'\n\
                 [[services.events]]\nid = {FIELD_NOTIFIER}\ngroups = [1]\ntransport = 'udp'\n\
                 [[services.fields]]\nname = 'shared_field'\ngetter = {FIELD_GETTER}\nsetter = {FIELD_SETTER}\nnotifier = {FIELD_NOTIFIER}\n"
            );
            collab_b_docs.push(ConfigDocument::parse("collab_b.toml", &collab_b_toml).unwrap());

            let remote_proxy_toml = format!(
                "schema_version = 1\n\
                 [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                 [[services]]\ndomain = '{dom}'\nservice_id = {remote_id}\ninstance_id = 1\nmajor = 1\nminor = 3\ngroups = [1]\n\
                 [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'udp'\n\
                 [[services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                 [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
            );
            remote_proxy_docs
                .push(ConfigDocument::parse("remote_proxy.toml", &remote_proxy_toml).unwrap());

            consumer_toml.push_str(&format!(
                "[[remote_services]]\ndomain = '{dom}'\nservice_id = {sole_id}\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n\
                 [[remote_services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                 [[remote_services.methods]]\nid = {FIELD_GETTER}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {FIELD_SETTER}\ntransport = 'tcp'\n\
                 [[remote_services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n\
                 [[remote_services.events]]\nid = {FIELD_NOTIFIER}\ngroups = [1]\ntransport = 'udp'\n\
                 [[remote_services.fields]]\nname = 'state'\ngetter = {FIELD_GETTER}\nsetter = {FIELD_SETTER}\nnotifier = {FIELD_NOTIFIER}\n\
                 [[remote_services]]\ndomain = '{dom}'\nservice_id = {collab_id}\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n\
                 [[remote_services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {METHOD_RR_3}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {FIELD_GETTER}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {FIELD_SETTER}\ntransport = 'tcp'\n\
                 [[remote_services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n\
                 [[remote_services.events]]\nid = {FIELD_NOTIFIER}\ngroups = [1]\ntransport = 'udp'\n\
                 [[remote_services.fields]]\nname = 'shared_field'\ngetter = {FIELD_GETTER}\nsetter = {FIELD_SETTER}\nnotifier = {FIELD_NOTIFIER}\n\
                 [[remote_services]]\ndomain = '{dom}'\nservice_id = {remote_id}\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n\
                 [[remote_services.methods]]\nid = {METHOD_RR_1}\ntransport = 'udp'\n\
                 [[remote_services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                 [[remote_services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
            ));
        }
        let consumer_doc = ConfigDocument::parse("consumer.toml", &consumer_toml).unwrap();

        Self {
            domains,
            sole_services,
            collab_services,
            remote_services,
            sole_provider_docs,
            collab_a_docs,
            collab_b_docs,
            remote_proxy_docs,
            consumer_doc,
        }
    }
}

struct ToggleAuthorizer {
    allow_direct: Arc<AtomicBool>,
}

impl Authorizer for ToggleAuthorizer {
    fn authorize(
        &self,
        _command: &Command,
        _context: &AuthorizationContext<'_>,
    ) -> Result<(), Error> {
        Ok(())
    }

    fn authorize_direct(&self, _context: &DirectGrantContext<'_>) -> Result<(), Error> {
        if self.allow_direct.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorCode::NotOwner,
                "direct grant denied by policy",
            ))
        }
    }
}

#[derive(Clone, Debug)]
struct ReceivedInvocation {
    token: u64,
    payload: Payload,
    fire_and_forget: bool,
}

struct AppState {
    handle: SessionHandle,
    rx: RuntimeReceiver,
    kind: AppKind,
    next_op_id: u64,
    provide_handles: Vec<(ServiceKey, u64)>,
    method_handles: Vec<(ServiceKey, u16, u64)>,
    event_handles: Vec<(ServiceKey, u16, u64)>,
    field_handles: Vec<(ServiceKey, u16, u64)>,
    find_handles: Vec<u64>,
    use_handles: Vec<(ServiceKey, u64)>,
    token_handles: Vec<(ServiceKey, u64)>,
    sub_handles: Vec<(ServiceKey, u64)>,
    direct_grants: HashMap<GrantKey, Box<DirectGrant>>,
    invocations: Vec<ReceivedInvocation>,
    in_flight_calls: BTreeSet<u64>,
    notifications_received: u64,
}

impl AppState {
    fn next_op(&mut self) -> u64 {
        let id = self.next_op_id;
        self.next_op_id += 1;
        id
    }
}

struct RemoteProxyState {
    handle: SessionHandle,
    rx: RuntimeReceiver,
    next_op_id: u64,
    invocations: Vec<ReceivedInvocation>,
}

#[derive(Default)]
struct CallLedger {
    /// All calls submitted on alive sessions: `(session_id, op_id) -> caller_abruptly_closed`.
    submitted: BTreeMap<(u64, u64), bool>,
    /// Terminal outcomes observed on caller `RuntimeReceiver`s.
    completed: BTreeMap<(u64, u64), Result<Reply, Error>>,
    quota_rejections: u64,
    direct_attaches_observed: u64,
    direct_detaches_observed: u64,
}

impl CallLedger {
    fn record_call_submitted(&mut self, session_id: u64, op_id: u64) {
        let prev = self.submitted.insert((session_id, op_id), false);
        assert!(
            prev.is_none(),
            "duplicate call operation ID ({session_id}, {op_id}) generated by harness"
        );
    }

    fn record_result(&mut self, session_id: u64, op_id: u64, result: Result<Reply, Error>) {
        if let Err(err) = &result
            && err.code == ErrorCode::ResourceExhausted
            && err.resource_cause == Some(ResourceCause::BytesExhausted)
        {
            self.quota_rejections += 1;
        }
        if self.submitted.contains_key(&(session_id, op_id)) {
            let duplicate = self.completed.insert((session_id, op_id), result);
            assert!(
                duplicate.is_none(),
                "call ({session_id}, {op_id}) completed more than once!"
            );
        }
    }

    fn mark_caller_disconnected(&mut self, session_id: u64) {
        for ((sid, _), disconnected) in &mut self.submitted {
            if *sid == session_id {
                *disconnected = true;
            }
        }
    }

    fn assert_all_live_calls_terminated(&self) {
        for (&key, &caller_disconnected) in &self.submitted {
            if !caller_disconnected {
                assert!(
                    self.completed.contains_key(&key),
                    "call {key:?} for live session never received a terminal outcome!"
                );
            }
        }
    }
}

struct SimWorld {
    runtime: Arc<Runtime>,
    contracts: SimContracts,
    clock: SharedVirtualClock,
    allow_direct: Arc<AtomicBool>,
    apps: Vec<AppState>,
    network_sessions: Vec<(SessionHandle, RuntimeReceiver, u64)>,
    remote_proxies: HashMap<ServiceKey, RemoteProxyState>,
    discovered_remotes: HashSet<ServiceKey>,
    next_app_seq: u64,
    ledger: CallLedger,
    trace: TraceLog,
}

impl SimWorld {
    fn new(
        boot: u64,
        contracts: SimContracts,
        registry_quota_bytes: usize,
        calls_quota_bytes: usize,
        quota_chunk_bytes: usize,
    ) -> Self {
        let base = Instant::now();
        let clock = SharedVirtualClock::new();
        let allow_direct = Arc::new(AtomicBool::new(true));
        let runtime = Arc::new(Runtime::with_config(
            boot,
            RuntimeConfig {
                worker_count: 4,
                registry_quota_bytes,
                calls_quota_bytes,
                quota_chunk_bytes,
                clock: Some(clock.instant_adapter(base)),
                ..RuntimeConfig::default()
            },
        ));
        runtime.set_authorizer(Box::new(ToggleAuthorizer {
            allow_direct: Arc::clone(&allow_direct),
        }));
        Self {
            runtime,
            contracts,
            clock,
            allow_direct,
            apps: Vec::new(),
            network_sessions: Vec::new(),
            remote_proxies: HashMap::new(),
            discovered_remotes: HashSet::new(),
            next_app_seq: 1,
            ledger: CallLedger::default(),
            trace: TraceLog::new(),
        }
    }

    fn advance_time(&self, delta_ms: u64) {
        self.clock.advance_ms(delta_ms);
    }

    fn record_trace_step(&mut self, step: usize, action: &str) {
        let snap = self.runtime.inspect();
        self.trace.record(TraceEntry {
            step,
            node: "runtime".into(),
            time: self.clock.now(),
            identity: format!("apps={}", self.apps.len()),
            action: action.to_owned(),
            outcome: format!(
                "calls={}/{} qrej={}",
                self.ledger.completed.len(),
                self.ledger.submitted.len(),
                self.ledger.quota_rejections
            ),
            resources: BTreeMap::from([
                ("active_sessions".into(), snap.active_sessions as u64),
                (
                    "registry_used".into(),
                    snap.registry_quota.total_shard_used_bytes as u64,
                ),
                (
                    "calls_used".into(),
                    snap.calls_quota.total_shard_used_bytes as u64,
                ),
                ("discovered".into(), snap.discovered_count as u64),
            ]),
        });
    }

    fn peer_identity(seq: u64) -> PeerIdentity {
        let mut token = [0u8; 32];
        token[..8].copy_from_slice(&seq.to_le_bytes());
        token[8..16].copy_from_slice(&(!seq).to_le_bytes());
        token[16..24].copy_from_slice(&seq.rotate_left(17).to_le_bytes());
        token[24..].copy_from_slice(&(!seq).rotate_right(13).to_le_bytes());
        PeerIdentity {
            uid: 1000,
            gid: 1000,
            pid: Some(20_000 + (seq as u32)),
            instance_token: Some(token),
        }
    }

    fn send_command(runtime: &Runtime, session: &SessionHandle, id: u64, command: Command) {
        let attachments = runtime.handle(
            session,
            Request {
                id,
                session: Some(session.session()),
                command,
            },
        );
        for plan in attachments {
            let pair = plan.socket_pair();
            runtime.finish_direct_attachment(plan, pair);
        }
    }

    fn drain_all_receivers(&mut self) {
        // First let runtime evict any session whose outbound queue overflowed.
        self.runtime.drain_failed_sessions();

        for app in &mut self.apps {
            let sid = app.handle.id();
            while let Ok(msg) = app.rx.try_recv() {
                match msg {
                    ServerMessage::Result { id, result } => {
                        app.in_flight_calls.remove(&id);
                        self.ledger.record_result(sid, id, result);
                    }
                    ServerMessage::Event(event) => match event {
                        Event::Invocation {
                            token,
                            payload,
                            fire_and_forget,
                            ..
                        } => {
                            app.invocations.push(ReceivedInvocation {
                                token,
                                payload,
                                fire_and_forget,
                            });
                        }
                        Event::DirectAttach { grant, .. } => {
                            self.ledger.direct_attaches_observed += 1;
                            app.direct_grants.insert(grant.key, grant);
                        }
                        Event::DirectDetach { key, .. } => {
                            self.ledger.direct_detaches_observed += 1;
                            app.direct_grants.remove(&key);
                        }
                        Event::Notification { .. } => {
                            app.notifications_received += 1;
                        }
                        Event::InspectCallback { token } => {
                            let op = app.next_op();
                            Self::send_command(
                                &self.runtime,
                                &app.handle,
                                op,
                                Command::CallbackObservation {
                                    token,
                                    state: someipx_ipc::CallbackState::NotTracked,
                                },
                            );
                        }
                        _ => {}
                    },
                }
            }
        }

        for (net_handle, net_rx, _) in &mut self.network_sessions {
            let sid = net_handle.id();
            while let Ok(msg) = net_rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }

        for proxy in self.remote_proxies.values_mut() {
            let sid = proxy.handle.id();
            while let Ok(msg) = proxy.rx.try_recv() {
                match msg {
                    ServerMessage::Result { id, result } => {
                        self.ledger.record_result(sid, id, result);
                    }
                    ServerMessage::Event(Event::Invocation {
                        token,
                        payload,
                        fire_and_forget,
                        ..
                    }) => {
                        proxy.invocations.push(ReceivedInvocation {
                            token,
                            payload,
                            fire_and_forget,
                        });
                    }
                    _ => {}
                }
            }
        }

        self.runtime.drain_failed_sessions();
    }

    fn exec_sync(
        runtime: &Runtime,
        app: &mut AppState,
        ledger: &mut CallLedger,
        command: Command,
    ) -> Option<Result<Reply, Error>> {
        let op = app.next_op();
        let sid = app.handle.id();
        Self::send_command(runtime, &app.handle, op, command);
        let mut outcome = None;
        while let Ok(msg) = app.rx.try_recv() {
            match msg {
                ServerMessage::Result { id, result } => {
                    app.in_flight_calls.remove(&id);
                    if id == op {
                        if let Err(err) = &result
                            && err.code == ErrorCode::ResourceExhausted
                            && err.resource_cause == Some(ResourceCause::BytesExhausted)
                        {
                            ledger.quota_rejections += 1;
                        }
                        outcome = Some(result);
                    } else {
                        ledger.record_result(sid, id, result);
                    }
                }
                ServerMessage::Event(event) => match event {
                    Event::Invocation {
                        token,
                        payload,
                        fire_and_forget,
                        ..
                    } => {
                        app.invocations.push(ReceivedInvocation {
                            token,
                            payload,
                            fire_and_forget,
                        });
                    }
                    Event::DirectAttach { grant, .. } => {
                        ledger.direct_attaches_observed += 1;
                        app.direct_grants.insert(grant.key, grant);
                    }
                    Event::DirectDetach { key, .. } => {
                        ledger.direct_detaches_observed += 1;
                        app.direct_grants.remove(&key);
                    }
                    Event::Notification { .. } => {
                        app.notifications_received += 1;
                    }
                    _ => {}
                },
            }
        }
        outcome
    }

    fn assert_step_invariants(&mut self, context: &str) {
        self.drain_all_receivers();
        let snap = self.runtime.inspect();

        assert_eq!(
            snap.orphan_in_flight_ops, 0,
            "[{context}] mismatch between SessionRecord.admission.in_flight_ops and DomainShard.calls: {snap:?}"
        );
        assert_eq!(
            snap.registry_quota.total_shard_used_bytes,
            snap.registry_quota.exact_live_charged_bytes,
            "[{context}] registry quota used bytes diverged from live resource reservations: {snap:?}"
        );
        assert_eq!(
            snap.registry_quota.global_leased_bytes, snap.registry_quota.total_shard_reserved_bytes,
            "[{context}] global registry ShardedQuota leased diverged from shard reservations: {snap:?}"
        );
        assert!(
            snap.registry_quota.global_leased_bytes <= snap.registry_quota.limit_bytes,
            "[{context}] registry ShardedQuota exceeded ceiling: {snap:?}"
        );

        assert_eq!(
            snap.calls_quota.total_shard_used_bytes, snap.calls_quota.exact_live_charged_bytes,
            "[{context}] calls quota used bytes diverged from live pending calls: {snap:?}"
        );
        assert_eq!(
            snap.calls_quota.global_leased_bytes, snap.calls_quota.total_shard_reserved_bytes,
            "[{context}] global calls ShardedQuota leased diverged from shard reservations: {snap:?}"
        );
        assert!(
            snap.calls_quota.global_leased_bytes <= snap.calls_quota.limit_bytes,
            "[{context}] calls ShardedQuota exceeded ceiling: {snap:?}"
        );

        for shard in &snap.shards {
            assert_eq!(
                shard.registry_used_bytes, shard.exact_resource_charged_bytes,
                "[{context}] shard {} registry_lease.used mismatch",
                shard.shard_id
            );
            assert!(shard.registry_used_bytes <= shard.registry_reserved_bytes);
            if shard.registry_used_bytes == 0 {
                assert_eq!(
                    shard.registry_reserved_bytes, 0,
                    "[{context}] shard {} retained reserved registry chunk with 0 used bytes",
                    shard.shard_id
                );
            }
            assert_eq!(
                shard.calls_used_bytes, shard.exact_call_charged_bytes,
                "[{context}] shard {} calls_lease.used mismatch",
                shard.shard_id
            );
            assert!(shard.calls_used_bytes <= shard.calls_reserved_bytes);
            if shard.calls_used_bytes == 0 {
                assert_eq!(
                    shard.calls_reserved_bytes, 0,
                    "[{context}] shard {} retained reserved calls chunk with 0 used bytes",
                    shard.shard_id
                );
            }
            assert_eq!(
                shard.zombie_session_references, 0,
                "[{context}] shard {} contains zombie session references: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.dangling_token_references, 0,
                "[{context}] shard {} contains residual dangling token references: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.orphan_direct_grants, 0,
                "[{context}] shard {} contains orphan direct grants: {shard:?}",
                shard.shard_id
            );
            assert_eq!(
                shard.index_inconsistencies, 0,
                "[{context}] shard {} internal routing/provider/subscription index inconsistency: {shard:?}",
                shard.shard_id
            );
        }
    }

    fn attach_app_with_kind(&mut self, kind: AppKind, with_peer_identity: bool, rng: &mut Prng) {
        if self.apps.len() >= 14 {
            return;
        }
        let seq = self.next_app_seq;
        self.next_app_seq += 1;
        let (tx, rx) = runtime_channel(256);
        let name = format!("sim-app-{seq}");
        let attached = match kind {
            AppKind::SoleProvider { domain_idx } => self.runtime.attach_configured(
                name,
                tx,
                &self.contracts.sole_provider_docs[domain_idx],
            ),
            AppKind::CollabProviderA { domain_idx } => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.collab_a_docs[domain_idx])
            }
            AppKind::CollabProviderB { domain_idx } => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.collab_b_docs[domain_idx])
            }
            AppKind::Consumer => {
                self.runtime
                    .attach_configured(name, tx, &self.contracts.consumer_doc)
            }
            AppKind::DynamicLocal => self.runtime.attach(name, tx),
        };
        if let Ok(handle) = attached {
            if with_peer_identity {
                self.runtime
                    .set_peer_identity(&handle, Self::peer_identity(seq));
            }
            let mut app = AppState {
                handle,
                rx,
                kind,
                next_op_id: 1,
                provide_handles: Vec::new(),
                method_handles: Vec::new(),
                event_handles: Vec::new(),
                field_handles: Vec::new(),
                find_handles: Vec::new(),
                use_handles: Vec::new(),
                token_handles: Vec::new(),
                sub_handles: Vec::new(),
                direct_grants: HashMap::new(),
                invocations: Vec::new(),
                in_flight_calls: BTreeSet::new(),
                notifications_received: 0,
            };
            if matches!(kind, AppKind::Consumer) && rng.bool_pct(30) {
                let _ = Self::exec_sync(
                    &self.runtime,
                    &mut app,
                    &mut self.ledger,
                    Command::RequireServiceTokens,
                );
            }
            self.apps.push(app);
        }
    }

    fn attach_random_app(&mut self, rng: &mut Prng) {
        let dom_idx = rng.range(self.contracts.domains.len());
        let kind = match rng.range(5) {
            0 => AppKind::SoleProvider {
                domain_idx: dom_idx,
            },
            1 => AppKind::CollabProviderA {
                domain_idx: dom_idx,
            },
            2 => AppKind::CollabProviderB {
                domain_idx: dom_idx,
            },
            3 => AppKind::Consumer,
            _ => AppKind::DynamicLocal,
        };
        let with_identity = rng.bool_pct(90);
        self.attach_app_with_kind(kind, with_identity, rng);
    }

    fn disconnect_random_app(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        let idx = rng.range(self.apps.len());
        let mut removed = self.apps.swap_remove(idx);
        let sid = removed.handle.id();
        if rng.bool_pct(25) {
            // Graceful Command::Close via control plane.
            let op = removed.next_op();
            Self::send_command(&self.runtime, &removed.handle, op, Command::Close);
        } else {
            let reason = if rng.bool_pct(50) {
                TerminationReason::ControlDisconnect
            } else {
                TerminationReason::GracefulShutdown
            };
            self.runtime.disconnect_with_reason(&removed.handle, reason);
        }
        while let Ok(msg) = removed.rx.try_recv() {
            if let ServerMessage::Result { id, result } = msg {
                self.ledger.record_result(sid, id, result);
            }
        }
        self.ledger.mark_caller_disconnected(sid);
    }

    fn provider_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            self.attach_random_app(rng);
            return;
        }
        let idx = rng.range(self.apps.len());
        let kind = self.apps[idx].kind;
        match kind {
            AppKind::SoleProvider { domain_idx } => {
                let svc = self.contracts.sole_services[domain_idx].clone();
                match rng.range(7) {
                    0 => {
                        // Complete all required sole-provider capabilities in one turn so
                        // local DirectAttach grants are regularly established and stressed.
                        for method in [METHOD_RR_1, METHOD_FF_2] {
                            if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::RegisterMethod {
                                    service: svc.clone(),
                                    method,
                                },
                            ) {
                                self.apps[idx]
                                    .method_handles
                                    .push((svc.clone(), method, handle));
                            }
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx]
                                .event_handles
                                .push((svc.clone(), EVENT_1, handle));
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial: Some(Payload::from(vec![0x42, 0x11])),
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx]
                                .field_handles
                                .push((svc.clone(), FIELD_ID_1, handle));
                        }
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    1 => {
                        let method = if rng.bool_pct(65) {
                            METHOD_RR_1
                        } else {
                            METHOD_FF_2
                        };
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method,
                            },
                        ) {
                            self.apps[idx].method_handles.push((svc, method, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx].event_handles.push((svc, EVENT_1, handle));
                        }
                    }
                    3 => {
                        let initial = rng.bool_pct(85).then(|| Payload::from(vec![0x42, 0x11]));
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial,
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx].field_handles.push((svc, FIELD_ID_1, handle));
                        }
                    }
                    4 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    5 => {
                        if !self.apps[idx].field_handles.is_empty() {
                            let f_idx = rng.range(self.apps[idx].field_handles.len());
                            let handle = self.apps[idx].field_handles[f_idx].2;
                            let notify = rng.bool_pct(70);
                            let byte = (rng.next_u64() & 0xff) as u8;
                            let _ = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::UpdateField {
                                    handle,
                                    payload: Payload::from(vec![byte; 4]),
                                    notify,
                                    wire_prefix: None,
                                },
                            );
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::CollabProviderA { domain_idx } => {
                let svc = self.contracts.collab_services[domain_idx].clone();
                match rng.range(4) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: METHOD_RR_1,
                            },
                        ) {
                            self.apps[idx]
                                .method_handles
                                .push((svc, METHOD_RR_1, handle));
                        }
                    }
                    1 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterEvent {
                                service: svc.clone(),
                                event: EVENT_1,
                            },
                        ) {
                            self.apps[idx].event_handles.push((svc, EVENT_1, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::CollabProviderB { domain_idx } => {
                let svc = self.contracts.collab_services[domain_idx].clone();
                match rng.range(5) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: METHOD_RR_3,
                            },
                        ) {
                            self.apps[idx]
                                .method_handles
                                .push((svc, METHOD_RR_3, handle));
                        }
                    }
                    1 => {
                        let initial = rng.bool_pct(70).then(|| Payload::from(vec![0x99, 0x77]));
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterField {
                                service: svc.clone(),
                                field: FIELD_ID_1,
                                getter: Some(FIELD_GETTER),
                                setter: Some(FIELD_SETTER),
                                notifier: Some(FIELD_NOTIFIER),
                                initial,
                                initial_wire_prefix: None,
                            },
                        ) {
                            self.apps[idx].field_handles.push((svc, FIELD_ID_1, handle));
                        }
                    }
                    2 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    3 => {
                        if !self.apps[idx].field_handles.is_empty() {
                            let f_idx = rng.range(self.apps[idx].field_handles.len());
                            let handle = self.apps[idx].field_handles[f_idx].2;
                            let _ = Self::exec_sync(
                                &self.runtime,
                                &mut self.apps[idx],
                                &mut self.ledger,
                                Command::UpdateField {
                                    handle,
                                    payload: Payload::from(vec![0x55; 3]),
                                    notify: rng.bool_pct(80),
                                    wire_prefix: None,
                                },
                            );
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::DynamicLocal => {
                let dom_idx = rng.range(self.contracts.domains.len());
                // Occasionally join a sole service to force automatic collaborative revocation
                // of active DirectGrants; primarily target collaborative services.
                let svc = if rng.bool_pct(15) {
                    self.contracts.sole_services[dom_idx].clone()
                } else {
                    self.contracts.collab_services[dom_idx].clone()
                };
                match rng.range(3) {
                    0 => {
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::Provide {
                                service: svc.clone(),
                            },
                        ) {
                            self.apps[idx].provide_handles.push((svc, handle));
                        }
                    }
                    1 => {
                        let m = [METHOD_RR_1, METHOD_FF_2, METHOD_RR_3][rng.range(3)];
                        if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                            &self.runtime,
                            &mut self.apps[idx],
                            &mut self.ledger,
                            Command::RegisterMethod {
                                service: svc.clone(),
                                method: m,
                            },
                        ) {
                            self.apps[idx].method_handles.push((svc, m, handle));
                        }
                    }
                    _ => self.release_provider_capability(idx, rng),
                }
            }
            AppKind::Consumer => self.consumer_step(rng),
        }
    }

    fn release_provider_capability(&mut self, idx: usize, rng: &mut Prng) {
        let app = &mut self.apps[idx];
        let handle = match rng.range(4) {
            0 if !app.provide_handles.is_empty() => {
                let i = rng.range(app.provide_handles.len());
                Some(app.provide_handles.swap_remove(i).1)
            }
            1 if !app.method_handles.is_empty() => {
                let i = rng.range(app.method_handles.len());
                Some(app.method_handles.swap_remove(i).2)
            }
            2 if !app.event_handles.is_empty() => {
                let i = rng.range(app.event_handles.len());
                Some(app.event_handles.swap_remove(i).2)
            }
            3 if !app.field_handles.is_empty() => {
                let i = rng.range(app.field_handles.len());
                Some(app.field_handles.swap_remove(i).2)
            }
            _ => None,
        };
        if let Some(handle) = handle {
            let _ = Self::exec_sync(
                &self.runtime,
                &mut self.apps[idx],
                &mut self.ledger,
                Command::Release { handle },
            );
        }
    }

    fn pick_any_service(&self, rng: &mut Prng) -> (ServiceKey, u32) {
        let dom_idx = rng.range(self.contracts.domains.len());
        match rng.range(3) {
            0 => (self.contracts.sole_services[dom_idx].clone(), 2),
            1 => (self.contracts.collab_services[dom_idx].clone(), 1),
            _ => (self.contracts.remote_services[dom_idx].clone(), 3),
        }
    }

    fn consumer_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        // Prefer Consumer/DynamicLocal sessions for consumer actions so declared interfaces match.
        let mut idx = rng.range(self.apps.len());
        if !matches!(
            self.apps[idx].kind,
            AppKind::Consumer | AppKind::DynamicLocal
        ) && let Some(c_idx) = self
            .apps
            .iter()
            .position(|a| matches!(a.kind, AppKind::Consumer))
        {
            idx = c_idx;
        }
        let (svc, minor) = self.pick_any_service(rng);
        match rng.range(6) {
            0 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::Find {
                        domain: svc.domain.clone(),
                        service_id: svc.service_id,
                        instance_id: rng.bool_pct(75).then_some(svc.instance_id),
                        major: rng.bool_pct(75).then_some(svc.major),
                        minor: None,
                    },
                ) {
                    self.apps[idx].find_handles.push(handle);
                }
            }
            1 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::Use {
                        service: svc.clone(),
                    },
                ) {
                    self.apps[idx].use_handles.push((svc, handle));
                }
            }
            2 => {
                if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                    &self.runtime,
                    &mut self.apps[idx],
                    &mut self.ledger,
                    Command::AcquireService {
                        service: svc.clone(),
                        minor,
                    },
                ) {
                    self.apps[idx].token_handles.push((svc, handle));
                }
            }
            3 => {
                let events = match rng.range(3) {
                    0 => vec![EVENT_1],
                    1 => vec![FIELD_NOTIFIER],
                    _ => vec![EVENT_1, FIELD_NOTIFIER],
                };
                if !self.apps[idx].token_handles.is_empty() && rng.bool_pct(65) {
                    let t_idx = rng.range(self.apps[idx].token_handles.len());
                    let (tok_svc, tok_handle) = self.apps[idx].token_handles[t_idx].clone();
                    let evs = if self.contracts.remote_services.contains(&tok_svc) {
                        vec![EVENT_1]
                    } else {
                        events
                    };
                    if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::SubscribeWithToken {
                            handle: tok_handle,
                            events: evs,
                        },
                    ) {
                        self.apps[idx].sub_handles.push((tok_svc, handle));
                    }
                } else {
                    let evs = if self.contracts.remote_services.contains(&svc) {
                        vec![EVENT_1]
                    } else {
                        events
                    };
                    if let Some(Ok(Reply::Handle { handle })) = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::Subscribe {
                            service: svc.clone(),
                            events: evs,
                        },
                    ) {
                        self.apps[idx].sub_handles.push((svc, handle));
                    }
                }
            }
            4 => {
                let app = &mut self.apps[idx];
                let handle = match rng.range(4) {
                    0 if !app.sub_handles.is_empty() => {
                        let i = rng.range(app.sub_handles.len());
                        Some(app.sub_handles.swap_remove(i).1)
                    }
                    1 if !app.token_handles.is_empty() => {
                        let i = rng.range(app.token_handles.len());
                        Some(app.token_handles.swap_remove(i).1)
                    }
                    2 if !app.use_handles.is_empty() => {
                        let i = rng.range(app.use_handles.len());
                        Some(app.use_handles.swap_remove(i).1)
                    }
                    3 if !app.find_handles.is_empty() => {
                        let i = rng.range(app.find_handles.len());
                        Some(app.find_handles.swap_remove(i))
                    }
                    _ => None,
                };
                if let Some(handle) = handle {
                    let _ = Self::exec_sync(
                        &self.runtime,
                        &mut self.apps[idx],
                        &mut self.ledger,
                        Command::Release { handle },
                    );
                }
            }
            _ => {
                // Publish an event from any app holding an event handle, and drain network publications.
                for app in &mut self.apps {
                    if !app.event_handles.is_empty() {
                        let e_idx = rng.range(app.event_handles.len());
                        let handle = app.event_handles[e_idx].2;
                        let cmd = if rng.bool_pct(80) {
                            Command::Publish {
                                handle,
                                payload: Payload::from(vec![0xab; 8]),
                                wire_prefix: None,
                            }
                        } else {
                            Command::PublishRemaining {
                                handle,
                                payload: Payload::from(vec![0xcd; 8]),
                                wire_prefix: None,
                                delivered: Vec::new(),
                            }
                        };
                        let op = app.next_op();
                        Self::send_command(&self.runtime, &app.handle, op, cmd);
                        break;
                    }
                }
                let dom = &self.contracts.domains[rng.range(self.contracts.domains.len())];
                let _ = self.runtime.take_network_publications(dom, 8, usize::MAX);
                let _ = self
                    .runtime
                    .field_initial_values(&svc, &[EVENT_1, FIELD_NOTIFIER]);
            }
        }
    }

    fn call_step(&mut self, rng: &mut Prng) {
        if self.apps.is_empty() {
            return;
        }
        let idx = rng.range(self.apps.len());
        let timeout_ms = [15u64, 40, 120, 400][rng.range(4)];
        let use_token = !self.apps[idx].token_handles.is_empty() && rng.bool_pct(55);

        let command = if use_token {
            let t_idx = rng.range(self.apps[idx].token_handles.len());
            let (svc, handle) = self.apps[idx].token_handles[t_idx].clone();
            let method = if self.contracts.sole_services.contains(&svc) {
                [METHOD_RR_1, METHOD_FF_2, FIELD_GETTER, FIELD_SETTER][rng.range(4)]
            } else if self.contracts.collab_services.contains(&svc) {
                [METHOD_RR_1, METHOD_RR_3, FIELD_GETTER, FIELD_SETTER][rng.range(4)]
            } else {
                [METHOD_RR_1, METHOD_FF_2][rng.range(2)]
            };
            let payload = if method == FIELD_GETTER {
                Payload::new()
            } else {
                Payload::from(vec![(rng.next_u64() & 0xff) as u8; 6])
            };
            Command::CallWithToken {
                handle,
                method,
                payload,
                timeout_ms,
                wire_prefix: None,
            }
        } else {
            let (svc, _) = self.pick_any_service(rng);
            let (method, fire_and_forget) = if self.contracts.sole_services.contains(&svc) {
                match rng.range(4) {
                    0 => (METHOD_RR_1, false),
                    1 => (METHOD_FF_2, true),
                    2 => (FIELD_GETTER, false),
                    _ => (FIELD_SETTER, false),
                }
            } else if self.contracts.collab_services.contains(&svc) {
                match rng.range(4) {
                    0 => (METHOD_RR_1, false),
                    1 => (METHOD_RR_3, false),
                    2 => (FIELD_GETTER, false),
                    _ => (FIELD_SETTER, false),
                }
            } else if rng.bool_pct(65) {
                (METHOD_RR_1, false)
            } else {
                (METHOD_FF_2, true)
            };
            let payload = if method == FIELD_GETTER {
                Payload::new()
            } else {
                Payload::from(vec![(rng.next_u64() & 0xff) as u8; 6])
            };
            Command::Call {
                service: svc,
                method,
                payload,
                timeout_ms,
                fire_and_forget,
                wire_prefix: None,
            }
        };

        let op = self.apps[idx].next_op();
        let sid = self.apps[idx].handle.id();
        self.ledger.record_call_submitted(sid, op);
        self.apps[idx].in_flight_calls.insert(op);
        Self::send_command(&self.runtime, &self.apps[idx].handle, op, command);
    }

    fn reply_or_cancel_step(&mut self, rng: &mut Prng) {
        if rng.bool_pct(45) {
            // Cancel an in-flight call (or exercise stale/out-of-order cancel).
            for offset in 0..self.apps.len() {
                let idx = (offset + rng.range(self.apps.len().max(1))) % self.apps.len();
                if let Some(&target_op) = self.apps[idx].in_flight_calls.iter().next() {
                    let cancel_op = self.apps[idx].next_op();
                    let deadline_elapsed = rng.bool_pct(35);
                    Self::send_command(
                        &self.runtime,
                        &self.apps[idx].handle,
                        cancel_op,
                        Command::Cancel {
                            operation: target_op,
                            deadline_elapsed,
                        },
                    );
                    return;
                }
            }
        }

        // Reply to a queued local invocation.
        for offset in 0..self.apps.len() {
            let idx = (offset + rng.range(self.apps.len().max(1))) % self.apps.len();
            if !self.apps[idx].invocations.is_empty() {
                let inv_idx = rng.range(self.apps[idx].invocations.len());
                let inv = self.apps[idx].invocations.swap_remove(inv_idx);
                if inv.fire_and_forget && rng.bool_pct(80) {
                    return;
                }
                let (msg_type, rc) = match rng.range(6) {
                    0..=2 => (message_type::RESPONSE, return_code::OK),
                    3 => (message_type::ERROR, return_code::NOT_OK),
                    4 => (message_type::ERROR, return_code::OK),
                    // PRS_SOMEIP_00191: TIMEOUT/NOT_REACHABLE are rejected as application replies.
                    _ => (message_type::RESPONSE, return_code::TIMEOUT),
                };
                let op = self.apps[idx].next_op();
                self.apps[idx].handle.record_ipc_written(inv.token);
                Self::send_command(
                    &self.runtime,
                    &self.apps[idx].handle,
                    op,
                    Command::Reply {
                        confirm: rng.bool_pct(50),
                        sdk_failure: None,
                        timing: None,
                        token: inv.token,
                        message_type: msg_type,
                        return_code: rc,
                        payload: inv.payload,
                        wire_prefix: None,
                    },
                );
                return;
            }
        }
    }

    fn direct_grant_step(&mut self, rng: &mut Prng) {
        match rng.range(6) {
            0 => {
                // Acknowledge (valid, duplicate, or wrong peer) or detach an active direct grant.
                for idx in 0..self.apps.len() {
                    if let Some((&key, grant)) = self.apps[idx].direct_grants.iter().next() {
                        let generation = grant.generation;
                        let roll = rng.range(4);
                        if roll == 0 && self.apps.len() > 1 {
                            // Wrong-participant DirectAttachAck must be safely ignored.
                            let other = (idx + 1) % self.apps.len();
                            let op = self.apps[other].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[other].handle,
                                op,
                                Command::DirectAttachAck { key, generation },
                            );
                        } else if roll <= 2 {
                            let op = self.apps[idx].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[idx].handle,
                                op,
                                Command::DirectAttachAck { key, generation },
                            );
                        } else {
                            self.apps[idx].direct_grants.remove(&key);
                            let op = self.apps[idx].next_op();
                            Self::send_command(
                                &self.runtime,
                                &self.apps[idx].handle,
                                op,
                                Command::DirectDetach {
                                    key,
                                    generation,
                                    reason: Error::new(
                                        ErrorCode::Cancelled,
                                        "simulated peer detach",
                                    ),
                                },
                            );
                        }
                        break;
                    }
                }
            }
            1 => {
                let next = !self.allow_direct.load(Ordering::Acquire);
                self.allow_direct.store(next, Ordering::Release);
                self.runtime
                    .revalidate_direct_grants("policy toggled during simulation");
            }
            2 => {
                let target_dom =
                    self.contracts.domains[rng.range(self.contracts.domains.len())].clone();
                self.runtime.revoke_direct_grants(
                    move |info| info.service.domain == target_dom,
                    "selective",
                );
            }
            3 => {
                // Exercise trace `--include-direct` soft-drain + automatic resume on drop.
                let svc =
                    &self.contracts.sole_services[rng.range(self.contracts.sole_services.len())];
                if let Ok(win) =
                    self.runtime
                        .start_request_trace(svc.service_id, METHOD_RR_1, 1, true)
                {
                    let _ = win.finish();
                }
            }
            4 => {
                // Exercise simulated socketpair failure during attachment plan finish.
                let dom_idx = rng.range(self.contracts.domains.len());
                let (_, plans) = self.runtime.resume_domain(&self.contracts.domains[dom_idx]);
                for plan in plans {
                    self.runtime.finish_direct_attachment(
                        plan,
                        Err(std::io::Error::other("simulated socketpair failure")),
                    );
                }
            }
            _ => {
                self.allow_direct.store(true, Ordering::Release);
                self.runtime.set_authorizer(Box::new(ToggleAuthorizer {
                    allow_direct: Arc::clone(&self.allow_direct),
                }));
            }
        }
    }

    fn remote_and_network_step(&mut self, rng: &mut Prng) {
        let dom_idx = rng.range(self.contracts.domains.len());
        let remote_svc = self.contracts.remote_services[dom_idx].clone();

        match rng.range(6) {
            0 => {
                // Announce or withdraw remote service discovery & transport readiness.
                let avail = rng.bool_pct(70);
                if self
                    .runtime
                    .discovered(remote_svc.clone(), 3, avail)
                    .is_ok()
                {
                    if avail {
                        self.discovered_remotes.insert(remote_svc.clone());
                    } else {
                        self.discovered_remotes.remove(&remote_svc);
                    }
                }
                self.runtime.discovery_status(remote_svc.clone(), avail);
                self.runtime
                    .set_transport_ready(remote_svc, avail && rng.bool_pct(85));
            }
            1 => {
                // Reconcile remote proxy session when local interest exists.
                if let Some(period) = self.runtime.used_service_period(&remote_svc)
                    && !self.remote_proxies.contains_key(&remote_svc)
                {
                    let (tx, rx) = runtime_channel(256);
                    let seq = self.next_app_seq;
                    self.next_app_seq += 1;
                    if let Ok(proxy_handle) = self.runtime.attach_remote_proxy(
                        format!("remote-proxy-{seq}"),
                        tx,
                        &self.contracts.remote_proxy_docs[dom_idx],
                        period,
                    ) {
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            1,
                            Command::RegisterMethod {
                                service: remote_svc.clone(),
                                method: METHOD_RR_1,
                            },
                        );
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            2,
                            Command::RegisterMethod {
                                service: remote_svc.clone(),
                                method: METHOD_FF_2,
                            },
                        );
                        Self::send_command(
                            &self.runtime,
                            &proxy_handle,
                            3,
                            Command::Provide {
                                service: remote_svc.clone(),
                            },
                        );
                        self.remote_proxies.insert(
                            remote_svc,
                            RemoteProxyState {
                                handle: proxy_handle,
                                rx,
                                next_op_id: 4,
                                invocations: Vec::new(),
                            },
                        );
                    }
                } else if rng.bool_pct(30)
                    && let Some(proxy) = self.remote_proxies.remove(&remote_svc)
                {
                    self.ledger.mark_caller_disconnected(proxy.handle.id());
                    self.runtime.disconnect(&proxy.handle);
                }
            }
            2 => {
                // Complete or fail a pending remote proxy call.
                if let Some(proxy) = self.remote_proxies.get_mut(&remote_svc)
                    && let Some(inv) = proxy.invocations.pop()
                {
                    if inv.fire_and_forget {
                        let outcome = if rng.bool_pct(80) {
                            Ok(())
                        } else {
                            Err(Error::new(ErrorCode::Unavailable, "simulated UDP drop"))
                        };
                        self.runtime.complete_send(inv.token, outcome);
                    } else if rng.bool_pct(75) {
                        let op = proxy.next_op_id;
                        proxy.next_op_id += 1;
                        Self::send_command(
                            &self.runtime,
                            &proxy.handle,
                            op,
                            Command::Reply {
                                confirm: false,
                                sdk_failure: None,
                                timing: None,
                                token: inv.token,
                                message_type: message_type::RESPONSE,
                                return_code: return_code::OK,
                                payload: inv.payload,
                                wire_prefix: None,
                            },
                        );
                    } else {
                        self.runtime.fail_request(
                            inv.token,
                            Error::new(ErrorCode::Disconnected, "remote TCP reset"),
                        );
                    }
                }
            }
            3 => {
                // Drive remote subscription status and deliver inbound remote notification.
                let state = if rng.bool_pct(75) {
                    SubscriptionState::Active
                } else {
                    SubscriptionState::WaitingService
                };
                self.runtime
                    .network_subscription_status(&remote_svc, &[EVENT_1], state, None);
                if state == SubscriptionState::Active {
                    self.runtime.deliver_network_notification(
                        remote_svc,
                        EVENT_1,
                        None,
                        Payload::from(vec![0x7e; 5]),
                        None,
                    );
                }
            }
            4 => {
                // Attach or disconnect a NetworkIngress adapter session and dispatch an inbound call.
                if self.network_sessions.len() < 3 && rng.bool_pct(65) {
                    let (tx, rx) = runtime_channel(128);
                    let seq = self.next_app_seq;
                    self.next_app_seq += 1;
                    if let Ok(net) = self.runtime.attach_network(format!("net-in-{seq}"), tx) {
                        self.network_sessions.push((net, rx, 1));
                    }
                }
                if !self.network_sessions.is_empty() {
                    let n_idx = rng.range(self.network_sessions.len());
                    let target_svc = self.contracts.sole_services[dom_idx].clone();
                    let op = self.network_sessions[n_idx].2;
                    self.network_sessions[n_idx].2 += 1;
                    let sid = self.network_sessions[n_idx].0.id();
                    self.ledger.record_call_submitted(sid, op);
                    let _ = self.runtime.handle_inbound(
                        &self.network_sessions[n_idx].0,
                        Request {
                            id: op,
                            session: Some(self.network_sessions[n_idx].0.session()),
                            command: Command::Call {
                                service: target_svc,
                                method: METHOD_RR_1,
                                payload: Payload::from(vec![0x33; 4]),
                                timeout_ms: 80,
                                fire_and_forget: false,
                                wire_prefix: None,
                            },
                        },
                        RequestOrigin::Network {
                            transport: someipx_ipc::RequestTransport::Udp,
                            peer: "127.0.0.1:30509".parse().unwrap(),
                            client_id: 0x0102,
                            session_id: (op as u16).max(1),
                        },
                        None,
                    );
                }
            }
            _ => {
                if !self.network_sessions.is_empty() {
                    let n_idx = rng.range(self.network_sessions.len());
                    let (net, mut rx, _) = self.network_sessions.swap_remove(n_idx);
                    let sid = net.id();
                    self.runtime.disconnect(&net);
                    while let Ok(msg) = rx.try_recv() {
                        if let ServerMessage::Result { id, result } = msg {
                            self.ledger.record_result(sid, id, result);
                        }
                    }
                    self.ledger.mark_caller_disconnected(sid);
                }
            }
        }
    }

    fn domain_pause_resume_step(&mut self, rng: &mut Prng) {
        let dom = self.contracts.domains[rng.range(self.contracts.domains.len())].clone();
        match rng.range(4) {
            0 => {
                let _ = self.runtime.pause_domain(&dom);
                assert!(self.runtime.is_domain_paused(&dom));
            }
            1 => {
                let (_changed, plans) = self.runtime.resume_domain(&dom);
                for plan in plans {
                    let pair = plan.socket_pair();
                    self.runtime.finish_direct_attachment(plan, pair);
                }
                assert!(!self.runtime.is_domain_paused(&dom));
            }
            2 => self.runtime.set_domain_online(&dom, false),
            _ => self.runtime.set_domain_online(&dom, true),
        }
    }

    fn quota_saturation_burst_step(&mut self, rng: &mut Prng) {
        // Temporarily attach a burst session (or use an existing dynamic session) and
        // allocate resources across all 4 shards until registry ShardedQuota saturates,
        // then release the burst handles and confirm clean recovery.
        let (tx, mut rx) = runtime_channel(256);
        let seq = self.next_app_seq;
        self.next_app_seq += 1;
        let Ok(burst) = self.runtime.attach(format!("quota-burst-{seq}"), tx) else {
            return;
        };
        let mut allocated = Vec::new();
        let mut op = 1u64;
        for step in 0..64usize {
            let dom = &self.contracts.domains[step % self.contracts.domains.len()];
            let svc = ServiceKey {
                domain: dom.clone(),
                service_id: 0x6000 + (step as u16),
                instance_id: 1,
                major: 1,
            };
            Self::send_command(
                &self.runtime,
                &burst,
                op,
                Command::Use {
                    service: svc.clone(),
                },
            );
            op += 1;
            let mut hit_saturation = false;
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result { result, .. } = msg {
                    match result {
                        Ok(Reply::Handle { handle }) => allocated.push(handle),
                        Err(err)
                            if err.code == ErrorCode::ResourceExhausted
                                && err.resource_cause == Some(ResourceCause::BytesExhausted) =>
                        {
                            self.ledger.quota_rejections += 1;
                            hit_saturation = true;
                        }
                        _ => {}
                    }
                }
            }
            if hit_saturation {
                break;
            }
        }
        // Check invariants right at peak byte-quota saturation!
        self.assert_step_invariants("peak_quota_saturation");

        if rng.bool_pct(50) {
            for handle in allocated {
                Self::send_command(&self.runtime, &burst, op, Command::Release { handle });
                op += 1;
                while rx.try_recv().is_ok() {}
            }
        }
        self.runtime.disconnect(&burst);
    }

    fn virtual_clock_step(&mut self, rng: &mut Prng) {
        let delta = [5u64, 25, 90, 350, 5_100][rng.range(5)];
        self.advance_time(delta);
        if rng.bool_pct(70) {
            self.runtime.expire();
        } else {
            let shard = rng.range(self.runtime.shard_count());
            self.runtime.expire_shard(shard);
        }
        let _ = self.runtime.observer_snapshot(1);
    }

    fn final_drain_and_verify(&mut self) {
        // 1. Advance virtual clock well past all pending call deadlines and DIRECT_ATTACH_FD_HOLD,
        //    expire all shards, and drain every live session's receiver so we can verify that
        //    100% of admitted calls on live sessions reached ONE and ONLY ONE terminal outcome.
        self.advance_time(120_000);
        self.runtime.expire();
        self.drain_all_receivers();
        self.ledger.assert_all_live_calls_terminated();

        // 2. Resume/online all domains and withdraw any discovered remote entries.
        for dom in self.contracts.domains.clone() {
            let (_, plans) = self.runtime.resume_domain(&dom);
            for plan in plans {
                let pair = plan.socket_pair();
                self.runtime.finish_direct_attachment(plan, pair);
            }
            self.runtime.set_domain_online(&dom, true);
        }
        for svc in self.discovered_remotes.drain().collect::<Vec<_>>() {
            let _ = self.runtime.discovered(svc.clone(), 3, false);
            self.runtime.discovery_status(svc, false);
        }

        // 3. Disconnect all remaining local apps, remote proxies, and network ingress sessions.
        for mut app in self.apps.drain(..) {
            let sid = app.handle.id();
            self.runtime.disconnect(&app.handle);
            while let Ok(msg) = app.rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }
        for (_, mut proxy) in self.remote_proxies.drain() {
            let sid = proxy.handle.id();
            self.runtime.disconnect(&proxy.handle);
            while let Ok(msg) = proxy.rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }
        for (net, mut rx, _) in self.network_sessions.drain(..) {
            let sid = net.id();
            self.runtime.disconnect(&net);
            while let Ok(msg) = rx.try_recv() {
                if let ServerMessage::Result { id, result } = msg {
                    self.ledger.record_result(sid, id, result);
                }
            }
        }

        // 4. Drain any queued network publications across all domains and run final expiry.
        for dom in &self.contracts.domains {
            let _ = self
                .runtime
                .take_network_publications(dom, usize::MAX, usize::MAX);
        }
        self.advance_time(10_000);
        self.runtime.expire();

        // 5. Assert complete zero-state across GlobalState and every DomainShard.
        let snap = self.runtime.inspect();
        assert_eq!(snap.active_sessions, 0, "leaked application sessions");
        assert_eq!(snap.active_network_sessions, 0, "leaked network sessions");
        assert_eq!(
            snap.total_in_flight_ops_recorded, 0,
            "leaked in-flight operations"
        );
        assert_eq!(snap.orphan_in_flight_ops, 0, "orphan in-flight operations");
        assert_eq!(
            snap.retained_field_bytes_total, 0,
            "leaked retained Field bytes"
        );
        assert_eq!(snap.discovered_count, 0, "leaked discovered service count");

        assert_eq!(
            snap.registry_quota.global_leased_bytes, 0,
            "registry ShardedQuota leaked leased bytes after drain: {snap:?}"
        );
        assert_eq!(snap.registry_quota.total_shard_reserved_bytes, 0);
        assert_eq!(snap.registry_quota.total_shard_used_bytes, 0);
        assert_eq!(snap.registry_quota.exact_live_charged_bytes, 0);

        assert_eq!(
            snap.calls_quota.global_leased_bytes, 0,
            "calls ShardedQuota leaked leased bytes after drain: {snap:?}"
        );
        assert_eq!(snap.calls_quota.total_shard_reserved_bytes, 0);
        assert_eq!(snap.calls_quota.total_shard_used_bytes, 0);
        assert_eq!(snap.calls_quota.exact_live_charged_bytes, 0);

        for shard in &snap.shards {
            assert_eq!(shard.resource_count, 0);
            assert_eq!(shard.pending_call_count, 0);
            assert_eq!(shard.call_deadline_heap_len, 0);
            assert_eq!(shard.access_token_count, 0);
            assert_eq!(shard.access_child_count, 0);
            assert_eq!(shard.direct_grant_count, 0);
            assert_eq!(shard.unacked_direct_fd_count, 0);
            assert_eq!(shard.network_publication_items, 0);
            assert_eq!(shard.network_publication_bytes, 0);
            assert_eq!(shard.zombie_session_references, 0);
            assert_eq!(shard.dangling_token_references, 0);
            assert_eq!(shard.orphan_direct_grants, 0);
            assert_eq!(shard.index_inconsistencies, 0);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct SeededRuntimeRun {
    seed: u64,
    boot: u64,
    base_dom: usize,
    collab_dom: usize,
    reg_quota: usize,
    calls_quota: usize,
    trace: TraceLog,
    submitted_calls: usize,
    quota_rejections: u64,
    direct_attaches: u64,
}

fn run_seeded_runtime_simulation(
    seed: u64,
    steps: usize,
    tie_order: TieOrder,
    contracts: &SimContracts,
) -> SeededRuntimeRun {
    // Derive every initial topology, boot, and quota parameter strictly from `seed`
    // (never from loop index `seed_idx`) so single-seed replay (`SOMEIPX_SIM_REPLAY_SEED`)
    // reproduces batch execution bit-for-bit, including exact PRNG consumption.
    let mut setup_rng = Prng::new(seed ^ 0x517c_c1b7_2722_0a95);
    let boot = 1000 + (setup_rng.next_u64() % 100_000);
    let tight_quota = (setup_rng.next_u64() & 1) == 0;
    let (reg_quota, calls_quota) = if tight_quota {
        (4096 + setup_rng.range(3072), 3584 + setup_rng.range(3072))
    } else {
        (16 * 1024, 12 * 1024)
    };
    let base_dom = setup_rng.range(contracts.domains.len());
    let collab_dom = (base_dom + 1) % contracts.domains.len();

    let mut rng = Prng::new(seed);
    let mut replay = ReplayRecorder::new(seed, tie_order);
    let mut world = SimWorld::new(boot, contracts.clone(), reg_quota, calls_quota, 1024);

    // Seed initial multi-role topology across shards (sole provider + collaborative pair + consumers)
    // so direct bypass grants, collaborative offers, and cross-shard calls start active immediately.
    world.attach_app_with_kind(
        AppKind::SoleProvider {
            domain_idx: base_dom,
        },
        true,
        &mut rng,
    );
    world.attach_app_with_kind(
        AppKind::CollabProviderA {
            domain_idx: collab_dom,
        },
        true,
        &mut rng,
    );
    world.attach_app_with_kind(
        AppKind::CollabProviderB {
            domain_idx: collab_dom,
        },
        true,
        &mut rng,
    );
    world.attach_app_with_kind(AppKind::Consumer, true, &mut rng);
    world.attach_app_with_kind(AppKind::Consumer, true, &mut rng);
    world.assert_step_invariants(&format!("seed=0x{seed:016x} initial_attach"));
    world.record_trace_step(0, "initial_attach");

    for step in 0..steps {
        let roll = rng.range(100);
        let label = match roll {
            0..=9 => {
                world.attach_random_app(&mut rng);
                "attach_random_app"
            }
            10..=15 => {
                world.disconnect_random_app(&mut rng);
                "disconnect_random_app"
            }
            16..=37 => {
                world.provider_step(&mut rng);
                "provider_step"
            }
            38..=54 => {
                world.consumer_step(&mut rng);
                "consumer_step"
            }
            55..=70 => {
                world.call_step(&mut rng);
                "call_step"
            }
            71..=81 => {
                world.reply_or_cancel_step(&mut rng);
                "reply_or_cancel_step"
            }
            82..=86 => {
                world.direct_grant_step(&mut rng);
                "direct_grant_step"
            }
            87..=92 => {
                world.remote_and_network_step(&mut rng);
                "remote_and_network_step"
            }
            93..=95 => {
                world.domain_pause_resume_step(&mut rng);
                "domain_pause_resume_step"
            }
            96..=97 => {
                world.quota_saturation_burst_step(&mut rng);
                "quota_saturation_burst_step"
            }
            _ => {
                world.virtual_clock_step(&mut rng);
                "virtual_clock_step"
            }
        };
        replay.push(step, world.clock.now(), format!("{label}(roll={roll})"));
        let ctx = format!("seed=0x{seed:016x} step={step} action={label}");
        world.assert_step_invariants(&ctx);
        world.record_trace_step(step + 1, label);
    }

    replay.assert_or_report(
        world.trace.len() == steps + 1,
        "trace entry count diverged from executed steps",
    );
    world.final_drain_and_verify();
    SeededRuntimeRun {
        seed,
        boot,
        base_dom,
        collab_dom,
        reg_quota,
        calls_quota,
        trace: world.trace,
        submitted_calls: world.ledger.submitted.len(),
        quota_rejections: world.ledger.quota_rejections,
        direct_attaches: world.ledger.direct_attaches_observed,
    }
}

#[test]
fn multi_shard_seeded_virtual_clock_stateful_simulation() {
    let config = SimConfig::from_env(24, 400);
    let domains = shard_mapped_domains(4);
    let contracts = SimContracts::build(domains);

    let mut total_calls = 0usize;
    let mut total_quota_rejections = 0u64;
    #[cfg(unix)]
    let mut total_direct_attaches = 0u64;

    for seed in config.seeds(0x534f_4d45_4950_0000, 0x9e37) {
        let outcome =
            run_seeded_runtime_simulation(seed, config.steps, config.tie_order, &contracts);
        total_calls += outcome.submitted_calls;
        total_quota_rejections += outcome.quota_rejections;
        #[cfg(unix)]
        {
            total_direct_attaches += outcome.direct_attaches;
        }
    }

    if config.replay_seed.is_none() && config.seed_count >= 4 {
        assert!(
            total_calls > 100,
            "simulation must exercise substantial cross-shard call volume (got {total_calls})"
        );
        assert!(
            total_quota_rejections > 0,
            "simulation must exercise ShardedQuota byte-quota saturation rejections"
        );
        #[cfg(unix)]
        assert!(
            total_direct_attaches > 0,
            "simulation must exercise local DirectAttach grant lifecycles"
        );
    }
}

#[test]
fn collaborative_provide_field_cache_shared_subscriptions_and_calls_quota_saturation() {
    let domains = shard_mapped_domains(4);
    let contracts = SimContracts::build(domains);
    // Tight `calls_quota_bytes = 2560` (`chunk = 1024`) forces pending-call ShardedQuota
    // saturation across shards after ~7 concurrent pending RR calls, while allowing registry setup.
    let mut world = SimWorld::new(777, contracts.clone(), 64 * 1024, 2560, 1024);

    // 1. Collaborative two-application provider on Shard 1 (`collab_services[1]`):
    //    App A registers Method 1 + Event 0x8001; App B registers Method 3 + Field 1 (cached initial).
    let (tx_a, rx_a) = runtime_channel(128);
    let handle_a = world
        .runtime
        .attach_configured("collab-a".into(), tx_a, &contracts.collab_a_docs[1])
        .unwrap();
    let (tx_b, rx_b) = runtime_channel(128);
    let handle_b = world
        .runtime
        .attach_configured("collab-b".into(), tx_b, &contracts.collab_b_docs[1])
        .unwrap();
    let (tx_c1, rx_c1) = runtime_channel(128);
    let handle_c1 = world
        .runtime
        .attach_configured("cons-1".into(), tx_c1, &contracts.consumer_doc)
        .unwrap();
    let (tx_c2, rx_c2) = runtime_channel(128);
    let handle_c2 = world
        .runtime
        .attach_configured("cons-2".into(), tx_c2, &contracts.consumer_doc)
        .unwrap();
    for (idx, h) in [&handle_a, &handle_b, &handle_c1, &handle_c2]
        .into_iter()
        .enumerate()
    {
        world
            .runtime
            .set_peer_identity(h, SimWorld::peer_identity(100 + idx as u64));
    }

    let mk_app = |handle: SessionHandle, rx: RuntimeReceiver, kind: AppKind| AppState {
        handle,
        rx,
        kind,
        next_op_id: 1,
        provide_handles: Vec::new(),
        method_handles: Vec::new(),
        event_handles: Vec::new(),
        field_handles: Vec::new(),
        find_handles: Vec::new(),
        use_handles: Vec::new(),
        token_handles: Vec::new(),
        sub_handles: Vec::new(),
        direct_grants: HashMap::new(),
        invocations: Vec::new(),
        in_flight_calls: BTreeSet::new(),
        notifications_received: 0,
    };
    world.apps.push(mk_app(
        handle_a,
        rx_a,
        AppKind::CollabProviderA { domain_idx: 1 },
    ));
    world.apps.push(mk_app(
        handle_b,
        rx_b,
        AppKind::CollabProviderB { domain_idx: 1 },
    ));
    world.apps.push(mk_app(handle_c1, rx_c1, AppKind::Consumer));
    world.apps.push(mk_app(handle_c2, rx_c2, AppKind::Consumer));

    let collab_svc = contracts.collab_services[1].clone();

    // App A provides alone first (missing Event/Method -> not offered yet; then completes A's half).
    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[0],
        &mut world.ledger,
        Command::RegisterMethod {
            service: collab_svc.clone(),
            method: METHOD_RR_1,
        },
    );
    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[0],
        &mut world.ledger,
        Command::RegisterEvent {
            service: collab_svc.clone(),
            event: EVENT_1,
        },
    );
    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[0],
        &mut world.ledger,
        Command::Provide {
            service: collab_svc.clone(),
        },
    );
    assert!(
        world
            .runtime
            .offered_services()
            .iter()
            .any(|(k, _)| k == &collab_svc),
        "A's own declared capabilities are complete before B joins"
    );

    // App B joins `Provide` BEFORE registering its required Method 3 & Field 1 -> collaborative
    // instance immediately withdraws until B's capabilities and Field initial value are complete!
    let Some(Ok(Reply::Handle { handle: b_provide })) = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[1],
        &mut world.ledger,
        Command::Provide {
            service: collab_svc.clone(),
        },
    ) else {
        panic!("B provide must succeed");
    };
    assert!(
        !world
            .runtime
            .offered_services()
            .iter()
            .any(|(k, _)| k == &collab_svc),
        "collaborative service must stop offering while B's required Method/Field are missing"
    );

    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[1],
        &mut world.ledger,
        Command::RegisterMethod {
            service: collab_svc.clone(),
            method: METHOD_RR_3,
        },
    );
    let Some(Ok(Reply::Handle { handle: b_field })) = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[1],
        &mut world.ledger,
        Command::RegisterField {
            service: collab_svc.clone(),
            field: FIELD_ID_1,
            getter: Some(FIELD_GETTER),
            setter: Some(FIELD_SETTER),
            notifier: Some(FIELD_NOTIFIER),
            initial: Some(Payload::from(vec![0x10, 0x20])),
            initial_wire_prefix: None,
        },
    ) else {
        panic!("B field registration must succeed");
    };
    assert!(
        world
            .runtime
            .offered_services()
            .iter()
            .any(|(k, _)| k == &collab_svc),
        "collaborative service must offer once both A and B complete all capabilities"
    );

    // Consumers C1 and C2 both subscribe to shared eventgroup `[EVENT_1, FIELD_NOTIFIER]`
    // and immediately receive the cached Field initial notification `[0x10, 0x20]`.
    for c_idx in [2usize, 3] {
        let _ = SimWorld::exec_sync(
            &world.runtime,
            &mut world.apps[c_idx],
            &mut world.ledger,
            Command::Use {
                service: collab_svc.clone(),
            },
        );
        let _ = SimWorld::exec_sync(
            &world.runtime,
            &mut world.apps[c_idx],
            &mut world.ledger,
            Command::Subscribe {
                service: collab_svc.clone(),
                events: vec![EVENT_1, FIELD_NOTIFIER],
            },
        );
    }
    world.assert_step_invariants("collab_shared_subscribe");
    assert!(world.apps[2].notifications_received >= 1);
    assert!(world.apps[3].notifications_received >= 1);

    // Cached Field Getter returns `[0x10, 0x20]` synchronously without queueing an invocation.
    let getter_res = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[2],
        &mut world.ledger,
        Command::Call {
            service: collab_svc.clone(),
            method: FIELD_GETTER,
            payload: Payload::new(),
            timeout_ms: 100,
            fire_and_forget: false,
            wire_prefix: None,
        },
    );
    assert!(matches!(
        getter_res,
        Some(Ok(Reply::Response { payload, .. })) if payload.as_slice() == [0x10, 0x20]
    ));

    // Saturate `calls_quota` (2560 bytes) with concurrent unanswered RR calls across C1 and C2,
    // asserting `ResourceExhausted (BytesExhausted)` rejection, then advance virtual clock past
    // deadline to verify 100% single-timeout completion and quota release back to 0!
    let mut call_reject_seen = false;
    for round in 0..20u64 {
        let c_idx = if round % 2 == 0 { 2 } else { 3 };
        let m = if round % 2 == 0 {
            METHOD_RR_1
        } else {
            METHOD_RR_3
        };
        let op = world.apps[c_idx].next_op();
        let sid = world.apps[c_idx].handle.id();
        world.ledger.record_call_submitted(sid, op);
        SimWorld::send_command(
            &world.runtime,
            &world.apps[c_idx].handle,
            op,
            Command::Call {
                service: collab_svc.clone(),
                method: m,
                payload: Payload::from(vec![round as u8; 4]),
                timeout_ms: 50,
                fire_and_forget: false,
                wire_prefix: None,
            },
        );
        world.assert_step_invariants("calls_quota_burst");
        if world.ledger.quota_rejections > 0 {
            call_reject_seen = true;
            break;
        }
    }
    assert!(
        call_reject_seen,
        "calls ShardedQuota must reject once pending call bytes saturate 2560-byte ceiling"
    );

    // Advance virtual clock by 60ms -> all admitted pending calls time out cleanly!
    world.advance_time(60);
    world.runtime.expire();
    world.assert_step_invariants("after_virtual_clock_timeout");
    assert_eq!(
        world.runtime.inspect().calls_quota.total_shard_used_bytes,
        0
    );

    // Release B's field and provide handles, verify clean teardown in final drain.
    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[1],
        &mut world.ledger,
        Command::Release { handle: b_field },
    );
    let _ = SimWorld::exec_sync(
        &world.runtime,
        &mut world.apps[1],
        &mut world.ledger,
        Command::Release { handle: b_provide },
    );
    world.final_drain_and_verify();
}

#[test]
fn single_seed_replay_matches_batch_run_topology_quotas_and_trace() {
    let domains = shard_mapped_domains(4);
    let contracts = SimContracts::build(domains);
    let batch_config = SimConfig {
        seed_count: 4,
        steps: 80,
        replay_seed: None,
        tie_order: TieOrder::Fifo,
    };
    let batch_seeds = batch_config.seeds(0x534f_4d45_4950_0000, 0x9e37);
    let batch_runs: Vec<_> = batch_seeds
        .iter()
        .map(|&seed| {
            run_seeded_runtime_simulation(
                seed,
                batch_config.steps,
                batch_config.tie_order,
                &contracts,
            )
        })
        .collect();

    // Verify non-zero-index seeds (including index 1 = 0x534f4d4549509e37 and index 3)
    // produce identical boot, domains, quotas, and step-by-step traces under single-seed replay.
    for idx in [1usize, 2, 3] {
        let seed = batch_seeds[idx];
        let replay_config = SimConfig {
            seed_count: 24,
            steps: 80,
            replay_seed: Some(seed),
            tie_order: TieOrder::Fifo,
        };
        let replay_seeds = replay_config.seeds(0x534f_4d45_4950_0000, 0x9e37);
        assert_eq!(replay_seeds, vec![seed]);
        let replay_run = run_seeded_runtime_simulation(
            replay_seeds[0],
            replay_config.steps,
            replay_config.tie_order,
            &contracts,
        );
        assert_eq!(
            batch_runs[idx], replay_run,
            "single-seed replay diverged from batch index {idx} for seed 0x{seed:016x}"
        );
    }
}

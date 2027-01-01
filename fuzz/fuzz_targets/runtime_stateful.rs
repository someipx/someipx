#![no_main]
//! Stateful virtual-clock `cargo-fuzz` target for `someipx-runtime`.
//!
//! Decodes arbitrary fuzzer bytes into bounded multi-shard operation sequences
//! and virtual monotonic clock advances, asserting step-by-step and post-drain
//! quota, routing, direct-grant, single-terminal-outcome, and zombie-session
//! invariants.

use libfuzzer_sys::fuzz_target;
use someipx_config::ConfigDocument;
use someipx_ipc::local_auth::PeerIdentity;
use someipx_ipc::{
    CallbackState, Command, DirectGrant, Error, ErrorCode, Event, GrantKey, Payload, Reply,
    Request, RequestOrigin, RequestTransport, ServerMessage, ServiceKey, SubscriptionState,
    TerminationReason,
};
use someipx_runtime::{
    AuthorizationContext, Authorizer, DirectGrantContext, Runtime, RuntimeConfig, RuntimeReceiver,
    SessionHandle, runtime_channel,
};
use someipx_wire::protocol::{message_type, return_code};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

const METHOD_RR_1: u16 = 1;
const METHOD_FF_2: u16 = 2;
const METHOD_RR_3: u16 = 3;
const FIELD_ID_1: u16 = 1;
const FIELD_GETTER: u16 = 0x0100;
const FIELD_SETTER: u16 = 0x0101;
const EVENT_1: u16 = 0x8001;
const FIELD_NOTIFIER: u16 = 0x8002;

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn next_u8(&mut self) -> u8 {
        if self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            b
        } else {
            0
        }
    }

    fn next_u16(&mut self) -> u16 {
        u16::from_le_bytes([self.next_u8(), self.next_u8()])
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        for slot in &mut buf {
            *slot = self.next_u8();
        }
        u64::from_le_bytes(buf)
    }

    fn choose(&mut self, len: usize) -> usize {
        if len == 0 {
            0
        } else {
            usize::from(self.next_u8()) % len
        }
    }
}

struct FuzzContracts {
    domains: Vec<String>,
    sole_services: Vec<ServiceKey>,
    collab_services: Vec<ServiceKey>,
    remote_services: Vec<ServiceKey>,
    sole_docs: Vec<ConfigDocument>,
    collab_a_docs: Vec<ConfigDocument>,
    collab_b_docs: Vec<ConfigDocument>,
    remote_proxy_docs: Vec<ConfigDocument>,
    consumer_doc: ConfigDocument,
}

fn contracts() -> &'static FuzzContracts {
    static CONTRACTS: OnceLock<FuzzContracts> = OnceLock::new();
    CONTRACTS.get_or_init(|| {
        let mut domains = vec![None; 4];
        for i in 0..10_000 {
            let candidate = format!("fuzz-dom-{i}");
            let s = someipx_config::domain_worker(&candidate, 4);
            if domains[s].is_none() {
                domains[s] = Some(candidate);
                if domains.iter().all(Option::is_some) {
                    break;
                }
            }
        }
        let domains: Vec<String> = domains.into_iter().map(Option::unwrap).collect();

        let mut sole_services = Vec::new();
        let mut collab_services = Vec::new();
        let mut remote_services = Vec::new();
        let mut sole_docs = Vec::new();
        let mut collab_a_docs = Vec::new();
        let mut collab_b_docs = Vec::new();
        let mut remote_proxy_docs = Vec::new();
        let mut consumer_toml = String::from("schema_version = 1\n");

        for (i, dom) in domains.iter().enumerate() {
            let ip_last = 10 + i;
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

            sole_docs.push(
                ConfigDocument::parse(
                    "sole.toml",
                    &format!(
                        "schema_version = 1\n\
                         [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                         [[services]]\ndomain = '{dom}'\nservice_id = {sole_id}\ninstance_id = 1\nmajor = 1\nminor = 2\ngroups = [1]\n\
                         [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                         [[services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                         [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
                    ),
                )
                .unwrap(),
            );

            collab_a_docs.push(
                ConfigDocument::parse(
                    "collab_a.toml",
                    &format!(
                        "schema_version = 1\n\
                         [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                         [[services]]\ndomain = '{dom}'\nservice_id = {collab_id}\ninstance_id = 1\nmajor = 1\nminor = 1\ngroups = [1]\n\
                         [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                         [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
                    ),
                )
                .unwrap(),
            );

            collab_b_docs.push(
                ConfigDocument::parse(
                    "collab_b.toml",
                    &format!(
                        "schema_version = 1\n\
                         [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                         [[services]]\ndomain = '{dom}'\nservice_id = {collab_id}\ninstance_id = 1\nmajor = 1\nminor = 1\ngroups = [1]\n\
                         [[services.methods]]\nid = {METHOD_RR_3}\ntransport = 'tcp'\n\
                         [[services.methods]]\nid = {FIELD_GETTER}\ntransport = 'tcp'\n\
                         [[services.methods]]\nid = {FIELD_SETTER}\ntransport = 'tcp'\n\
                         [[services.events]]\nid = {FIELD_NOTIFIER}\ngroups = [1]\ntransport = 'udp'\n\
                         [[services.fields]]\nname = 'shared_field'\ngetter = {FIELD_GETTER}\nsetter = {FIELD_SETTER}\nnotifier = {FIELD_NOTIFIER}\n"
                    ),
                )
                .unwrap(),
            );

            remote_proxy_docs.push(
                ConfigDocument::parse(
                    "remote.toml",
                    &format!(
                        "schema_version = 1\n\
                         [[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                         [[services]]\ndomain = '{dom}'\nservice_id = {remote_id}\ninstance_id = 1\nmajor = 1\nminor = 3\ngroups = [1]\n\
                         [[services.methods]]\nid = {METHOD_RR_1}\ntransport = 'udp'\n\
                         [[services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                         [[services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n"
                    ),
                )
                .unwrap(),
            );

            consumer_toml.push_str(&format!(
                "[[domains]]\nname = '{dom}'\ninterface = 'lo'\naddress = '127.0.0.{ip_last}'\n\
                 [[remote_services]]\ndomain = '{dom}'\nservice_id = {sole_id}\ninstance_id = 1\nmajor = 1\nminor = 0\ngroups = [1]\n\
                 [[remote_services.methods]]\nid = {METHOD_RR_1}\ntransport = 'tcp'\n\
                 [[remote_services.methods]]\nid = {METHOD_FF_2}\ntransport = 'udp'\nfire_and_forget = true\n\
                 [[remote_services.events]]\nid = {EVENT_1}\ngroups = [1]\ntransport = 'udp'\n\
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
        FuzzContracts {
            domains,
            sole_services,
            collab_services,
            remote_services,
            sole_docs,
            collab_a_docs,
            collab_b_docs,
            remote_proxy_docs,
            consumer_doc,
        }
    })
}

struct FuzzAuthorizer {
    allow_direct: Arc<AtomicBool>,
}

impl Authorizer for FuzzAuthorizer {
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
            Err(Error::new(ErrorCode::NotOwner, "direct grant denied"))
        }
    }
}

#[derive(Clone, Copy)]
enum AppRoleKind {
    Sole(usize),
    CollabA(usize),
    CollabB(usize),
    Consumer,
    Dynamic,
}

struct FuzzApp {
    handle: SessionHandle,
    rx: RuntimeReceiver,
    role: AppRoleKind,
    next_op: u64,
    handles: Vec<u64>,
    tokens: Vec<u64>,
    fields: Vec<u64>,
    events: Vec<u64>,
    grants: HashMap<GrantKey, Box<DirectGrant>>,
    invocations: Vec<(u64, Payload, bool)>,
    in_flight: BTreeSet<u64>,
}

impl FuzzApp {
    fn alloc_op(&mut self) -> u64 {
        let id = self.next_op;
        self.next_op += 1;
        id
    }
}

struct FuzzProxy {
    handle: SessionHandle,
    rx: RuntimeReceiver,
    next_op: u64,
    invocations: Vec<(u64, Payload, bool)>,
}

fn peer_id(seq: u64) -> PeerIdentity {
    let mut tok = [0u8; 32];
    tok[..8].copy_from_slice(&seq.to_le_bytes());
    tok[8..16].copy_from_slice(&(!seq).to_le_bytes());
    PeerIdentity {
        uid: 1000,
        gid: 1000,
        pid: Some(10_000 + seq as u32),
        instance_token: Some(tok),
    }
}

fn dispatch_cmd(runtime: &Runtime, session: &SessionHandle, id: u64, command: Command) {
    let plans = runtime.handle(
        session,
        Request {
            id,
            session: Some(session.session()),
            command,
        },
    );
    for plan in plans {
        let pair = plan.socket_pair();
        runtime.finish_direct_attachment(plan, pair);
    }
}

fn drain_and_check_invariants(
    runtime: &Runtime,
    apps: &mut [FuzzApp],
    proxies: &mut HashMap<ServiceKey, FuzzProxy>,
    net_sessions: &mut [(SessionHandle, RuntimeReceiver, u64)],
    submitted_calls: &BTreeMap<(u64, u64), bool>,
    completed_calls: &mut BTreeMap<(u64, u64), Result<Reply, Error>>,
) {
    runtime.drain_failed_sessions();

    for app in apps.iter_mut() {
        let sid = app.handle.id();
        while let Ok(msg) = app.rx.try_recv() {
            match msg {
                ServerMessage::Result { id, result } => {
                    app.in_flight.remove(&id);
                    if submitted_calls.contains_key(&(sid, id)) {
                        let dup = completed_calls.insert((sid, id), result);
                        assert!(dup.is_none(), "double completion for call ({sid}, {id})");
                    } else if let Ok(Reply::Handle { handle }) = result {
                        app.handles.push(handle);
                    }
                }
                ServerMessage::Event(ev) => match ev {
                    Event::Invocation {
                        token,
                        payload,
                        fire_and_forget,
                        ..
                    } => {
                        app.invocations.push((token, payload, fire_and_forget));
                    }
                    Event::DirectAttach { grant, .. } => {
                        app.grants.insert(grant.key, grant);
                    }
                    Event::DirectDetach { key, .. } => {
                        app.grants.remove(&key);
                    }
                    Event::InspectCallback { token } => {
                        let op = app.alloc_op();
                        dispatch_cmd(
                            runtime,
                            &app.handle,
                            op,
                            Command::CallbackObservation {
                                token,
                                state: CallbackState::NotTracked,
                            },
                        );
                    }
                    _ => {}
                },
            }
        }
    }

    for proxy in proxies.values_mut() {
        let sid = proxy.handle.id();
        while let Ok(msg) = proxy.rx.try_recv() {
            match msg {
                ServerMessage::Result { id, result } => {
                    if submitted_calls.contains_key(&(sid, id)) {
                        let dup = completed_calls.insert((sid, id), result);
                        assert!(
                            dup.is_none(),
                            "double completion for proxy call ({sid}, {id})"
                        );
                    }
                }
                ServerMessage::Event(Event::Invocation {
                    token,
                    payload,
                    fire_and_forget,
                    ..
                }) => {
                    proxy.invocations.push((token, payload, fire_and_forget));
                }
                _ => {}
            }
        }
    }

    for (handle, rx, _) in net_sessions.iter_mut() {
        let sid = handle.id();
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Result { id, result } = msg
                && submitted_calls.contains_key(&(sid, id))
            {
                let dup = completed_calls.insert((sid, id), result);
                assert!(
                    dup.is_none(),
                    "double completion for inbound call ({sid}, {id})"
                );
            }
        }
    }

    runtime.drain_failed_sessions();

    let snap = runtime.inspect();
    assert_eq!(snap.orphan_in_flight_ops, 0);
    assert_eq!(
        snap.registry_quota.total_shard_used_bytes,
        snap.registry_quota.exact_live_charged_bytes
    );
    assert_eq!(
        snap.registry_quota.global_leased_bytes,
        snap.registry_quota.total_shard_reserved_bytes
    );
    assert!(snap.registry_quota.global_leased_bytes <= snap.registry_quota.limit_bytes);
    assert_eq!(
        snap.calls_quota.total_shard_used_bytes,
        snap.calls_quota.exact_live_charged_bytes
    );
    assert_eq!(
        snap.calls_quota.global_leased_bytes,
        snap.calls_quota.total_shard_reserved_bytes
    );
    assert!(snap.calls_quota.global_leased_bytes <= snap.calls_quota.limit_bytes);

    for shard in &snap.shards {
        assert_eq!(
            shard.registry_used_bytes,
            shard.exact_resource_charged_bytes
        );
        assert!(shard.registry_used_bytes <= shard.registry_reserved_bytes);
        if shard.registry_used_bytes == 0 {
            assert_eq!(shard.registry_reserved_bytes, 0);
        }
        assert_eq!(shard.calls_used_bytes, shard.exact_call_charged_bytes);
        assert!(shard.calls_used_bytes <= shard.calls_reserved_bytes);
        if shard.calls_used_bytes == 0 {
            assert_eq!(shard.calls_reserved_bytes, 0);
        }
        assert_eq!(shard.zombie_session_references, 0);
        assert_eq!(shard.dangling_token_references, 0);
        assert_eq!(shard.orphan_direct_grants, 0);
        assert_eq!(shard.index_inconsistencies, 0);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let c = contracts();
    let worker_count = 1 + usize::from(data[0] % 4);
    let quota_chunk_bytes = 512 * (1 + usize::from(data[1] % 4));
    let registry_quota_bytes = 1536 + usize::from(u16::from_le_bytes([data[2], data[3]]) % 12_288);
    let calls_quota_bytes = 1536 + usize::from(u16::from_le_bytes([data[4], data[5]]) % 12_288);

    let base = Instant::now();
    let clock_ms = Arc::new(AtomicU64::new(0));
    let clock_reader = Arc::clone(&clock_ms);
    let allow_direct = Arc::new(AtomicBool::new(true));

    let runtime = Arc::new(Runtime::with_config(
        42,
        RuntimeConfig {
            worker_count,
            max_sessions: 32,
            registry_quota_bytes,
            calls_quota_bytes,
            max_session_memory_bytes: (registry_quota_bytes + calls_quota_bytes)
                .clamp(4096, 64 * 1024),
            max_session_pending_calls: 64,
            quota_chunk_bytes,
            clock: Some(Arc::new(move || {
                base + Duration::from_millis(clock_reader.load(Ordering::Acquire))
            })),
        },
    ));
    runtime.set_authorizer(Box::new(FuzzAuthorizer {
        allow_direct: Arc::clone(&allow_direct),
    }));

    let mut apps: Vec<FuzzApp> = Vec::new();
    let mut proxies: HashMap<ServiceKey, FuzzProxy> = HashMap::new();
    let mut net_sessions: Vec<(SessionHandle, RuntimeReceiver, u64)> = Vec::new();
    let mut discovered_remotes: HashSet<ServiceKey> = HashSet::new();
    let mut submitted_calls: BTreeMap<(u64, u64), bool> = BTreeMap::new();
    let mut completed_calls: BTreeMap<(u64, u64), Result<Reply, Error>> = BTreeMap::new();
    let mut next_seq = 1u64;

    let mut cursor = ByteCursor::new(&data[6..]);
    for _ in 0..80 {
        if cursor.is_empty() {
            break;
        }
        let op_tag = cursor.next_u8() % 16;
        match op_tag {
            0 => {
                if apps.len() < 8 {
                    let dom_idx = cursor.choose(c.domains.len());
                    let role = match cursor.choose(5) {
                        0 => AppRoleKind::Sole(dom_idx),
                        1 => AppRoleKind::CollabA(dom_idx),
                        2 => AppRoleKind::CollabB(dom_idx),
                        3 => AppRoleKind::Consumer,
                        _ => AppRoleKind::Dynamic,
                    };
                    let (tx, rx) = runtime_channel(128);
                    let seq = next_seq;
                    next_seq += 1;
                    let name = format!("fapp-{seq}");
                    let res = match role {
                        AppRoleKind::Sole(d) => {
                            runtime.attach_configured(name, tx, &c.sole_docs[d])
                        }
                        AppRoleKind::CollabA(d) => {
                            runtime.attach_configured(name, tx, &c.collab_a_docs[d])
                        }
                        AppRoleKind::CollabB(d) => {
                            runtime.attach_configured(name, tx, &c.collab_b_docs[d])
                        }
                        AppRoleKind::Consumer => {
                            runtime.attach_configured(name, tx, &c.consumer_doc)
                        }
                        AppRoleKind::Dynamic => runtime.attach(name, tx),
                    };
                    if let Ok(handle) = res {
                        if cursor.next_u8() & 1 == 0 {
                            runtime.set_peer_identity(&handle, peer_id(seq));
                        }
                        let mut app = FuzzApp {
                            handle,
                            rx,
                            role,
                            next_op: 1,
                            handles: Vec::new(),
                            tokens: Vec::new(),
                            fields: Vec::new(),
                            events: Vec::new(),
                            grants: HashMap::new(),
                            invocations: Vec::new(),
                            in_flight: BTreeSet::new(),
                        };
                        if cursor.next_u8() & 7 == 0 {
                            let id = app.alloc_op();
                            dispatch_cmd(&runtime, &app.handle, id, Command::RequireServiceTokens);
                        }
                        apps.push(app);
                    }
                }
            }
            1 => {
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let mut app = apps.swap_remove(idx);
                    let sid = app.handle.id();
                    if cursor.next_u8() & 3 == 0 {
                        let id = app.alloc_op();
                        dispatch_cmd(&runtime, &app.handle, id, Command::Close);
                    } else {
                        runtime.disconnect_with_reason(
                            &app.handle,
                            TerminationReason::ControlDisconnect,
                        );
                    }
                    while let Ok(msg) = app.rx.try_recv() {
                        if let ServerMessage::Result { id, result } = msg
                            && submitted_calls.contains_key(&(sid, id))
                        {
                            let dup = completed_calls.insert((sid, id), result);
                            assert!(dup.is_none());
                        }
                    }
                    for ((s, _), disc) in &mut submitted_calls {
                        if *s == sid {
                            *disc = true;
                        }
                    }
                }
            }
            2 => {
                // Provider registrations (Provide, Method, Event, Field).
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let dom_idx = cursor.choose(c.domains.len());
                    let (svc, sub_action) = match apps[idx].role {
                        AppRoleKind::Sole(d) => (c.sole_services[d].clone(), cursor.choose(4)),
                        AppRoleKind::CollabA(d) => (c.collab_services[d].clone(), cursor.choose(3)),
                        AppRoleKind::CollabB(d) => {
                            (c.collab_services[d].clone(), 10 + cursor.choose(3))
                        }
                        _ => (c.collab_services[dom_idx].clone(), cursor.choose(3)),
                    };
                    let id = apps[idx].alloc_op();
                    let cmd = match sub_action {
                        0 => Command::Provide { service: svc },
                        1 => Command::RegisterMethod {
                            service: svc,
                            method: if cursor.next_u8() & 1 == 0 {
                                METHOD_RR_1
                            } else {
                                METHOD_FF_2
                            },
                        },
                        2 => Command::RegisterEvent {
                            service: svc,
                            event: EVENT_1,
                        },
                        3 => {
                            // Complete sole service in one sequence for direct grant exercise.
                            dispatch_cmd(
                                &runtime,
                                &apps[idx].handle,
                                id,
                                Command::RegisterMethod {
                                    service: svc.clone(),
                                    method: METHOD_RR_1,
                                },
                            );
                            let id2 = apps[idx].alloc_op();
                            dispatch_cmd(
                                &runtime,
                                &apps[idx].handle,
                                id2,
                                Command::RegisterMethod {
                                    service: svc.clone(),
                                    method: METHOD_FF_2,
                                },
                            );
                            let id3 = apps[idx].alloc_op();
                            dispatch_cmd(
                                &runtime,
                                &apps[idx].handle,
                                id3,
                                Command::RegisterEvent {
                                    service: svc.clone(),
                                    event: EVENT_1,
                                },
                            );
                            let id4 = apps[idx].alloc_op();
                            Command::Provide { service: svc }.pipe_with(
                                &runtime,
                                &apps[idx].handle,
                                id4,
                            );
                            drain_and_check_invariants(
                                &runtime,
                                &mut apps,
                                &mut proxies,
                                &mut net_sessions,
                                &submitted_calls,
                                &mut completed_calls,
                            );
                            continue;
                        }
                        10 => Command::RegisterMethod {
                            service: svc,
                            method: METHOD_RR_3,
                        },
                        11 => Command::RegisterField {
                            service: svc,
                            field: FIELD_ID_1,
                            getter: Some(FIELD_GETTER),
                            setter: Some(FIELD_SETTER),
                            notifier: Some(FIELD_NOTIFIER),
                            initial: (cursor.next_u8() & 1 == 0)
                                .then(|| Payload::from(vec![0x11, 0x22])),
                            initial_wire_prefix: None,
                        },
                        _ => Command::Provide { service: svc },
                    };
                    let is_field = matches!(cmd, Command::RegisterField { .. });
                    let is_event = matches!(cmd, Command::RegisterEvent { .. });
                    dispatch_cmd(&runtime, &apps[idx].handle, id, cmd);
                    while let Ok(ServerMessage::Result { id: rid, result }) =
                        apps[idx].rx.try_recv()
                    {
                        let sid = apps[idx].handle.id();
                        apps[idx].in_flight.remove(&rid);
                        if submitted_calls.contains_key(&(sid, rid)) {
                            let dup = completed_calls.insert((sid, rid), result);
                            assert!(dup.is_none());
                        } else if let Ok(Reply::Handle { handle }) = result {
                            apps[idx].handles.push(handle);
                            if rid == id && is_field {
                                apps[idx].fields.push(handle);
                            }
                            if rid == id && is_event {
                                apps[idx].events.push(handle);
                            }
                        }
                    }
                }
            }
            3 => {
                // Consumer Find / Use / AcquireService / Subscribe / SubscribeWithToken.
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let dom_idx = cursor.choose(c.domains.len());
                    let (svc, minor) = match cursor.choose(3) {
                        0 => (c.sole_services[dom_idx].clone(), 2),
                        1 => (c.collab_services[dom_idx].clone(), 1),
                        _ => (c.remote_services[dom_idx].clone(), 3),
                    };
                    let action = cursor.choose(5);
                    let id = apps[idx].alloc_op();
                    let is_token = action == 2;
                    let cmd = match action {
                        0 => Command::Find {
                            domain: svc.domain,
                            service_id: svc.service_id,
                            instance_id: Some(1),
                            major: Some(1),
                            minor: None,
                        },
                        1 => Command::Use { service: svc },
                        2 => Command::AcquireService {
                            service: svc,
                            minor,
                        },
                        3 if !apps[idx].tokens.is_empty() => {
                            let tok = apps[idx].tokens[cursor.choose(apps[idx].tokens.len())];
                            Command::SubscribeWithToken {
                                handle: tok,
                                events: vec![EVENT_1],
                            }
                        }
                        _ => Command::Subscribe {
                            service: svc,
                            events: vec![EVENT_1, FIELD_NOTIFIER],
                        },
                    };
                    dispatch_cmd(&runtime, &apps[idx].handle, id, cmd);
                    while let Ok(ServerMessage::Result { id: rid, result }) =
                        apps[idx].rx.try_recv()
                    {
                        let sid = apps[idx].handle.id();
                        apps[idx].in_flight.remove(&rid);
                        if submitted_calls.contains_key(&(sid, rid)) {
                            let dup = completed_calls.insert((sid, rid), result);
                            assert!(dup.is_none());
                        } else if let Ok(Reply::Handle { handle }) = result {
                            apps[idx].handles.push(handle);
                            if rid == id && is_token {
                                apps[idx].tokens.push(handle);
                            }
                        }
                    }
                }
            }
            4 => {
                // Release a registered handle (or forged fuzzer handle).
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let handle = if !apps[idx].handles.is_empty() && cursor.next_u8() & 3 != 0 {
                        let h_idx = cursor.choose(apps[idx].handles.len());
                        let h = apps[idx].handles.swap_remove(h_idx);
                        apps[idx].tokens.retain(|&x| x != h);
                        apps[idx].fields.retain(|&x| x != h);
                        apps[idx].events.retain(|&x| x != h);
                        h
                    } else {
                        cursor.next_u64()
                    };
                    let id = apps[idx].alloc_op();
                    dispatch_cmd(&runtime, &apps[idx].handle, id, Command::Release { handle });
                }
            }
            5 => {
                // UpdateField or Publish / PublishRemaining + take_network_publications.
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    if !apps[idx].fields.is_empty() && cursor.next_u8() & 1 == 0 {
                        let h = apps[idx].fields[cursor.choose(apps[idx].fields.len())];
                        let notify = cursor.next_u8() & 1 == 0;
                        let val = cursor.next_u8();
                        let id = apps[idx].alloc_op();
                        dispatch_cmd(
                            &runtime,
                            &apps[idx].handle,
                            id,
                            Command::UpdateField {
                                handle: h,
                                payload: Payload::from(vec![val; 3]),
                                notify,
                                wire_prefix: None,
                            },
                        );
                    } else if !apps[idx].events.is_empty() {
                        let h = apps[idx].events[cursor.choose(apps[idx].events.len())];
                        let val = cursor.next_u8();
                        let id = apps[idx].alloc_op();
                        let cmd = if cursor.next_u8() & 1 == 0 {
                            Command::Publish {
                                handle: h,
                                payload: Payload::from(vec![val; 4]),
                                wire_prefix: None,
                            }
                        } else {
                            Command::PublishRemaining {
                                handle: h,
                                payload: Payload::from(vec![val; 4]),
                                wire_prefix: None,
                                delivered: Vec::new(),
                            }
                        };
                        dispatch_cmd(&runtime, &apps[idx].handle, id, cmd);
                    }
                    let dom = &c.domains[cursor.choose(c.domains.len())];
                    let _ = runtime.take_network_publications(dom, 4, usize::MAX);
                }
            }
            6 | 7 => {
                // Cross-shard Call or CallWithToken (RR, FF, Field Getter, Field Setter, or forged).
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let timeout_ms = 10 + u64::from(cursor.next_u8()) * 2;
                    let cmd = if !apps[idx].tokens.is_empty() && cursor.next_u8() & 1 == 0 {
                        let tok = apps[idx].tokens[cursor.choose(apps[idx].tokens.len())];
                        let method = [
                            METHOD_RR_1,
                            METHOD_FF_2,
                            METHOD_RR_3,
                            FIELD_GETTER,
                            FIELD_SETTER,
                        ][cursor.choose(5)];
                        let payload = if method == FIELD_GETTER {
                            Payload::new()
                        } else {
                            Payload::from(vec![cursor.next_u8(); 4])
                        };
                        Command::CallWithToken {
                            handle: tok,
                            method,
                            payload,
                            timeout_ms,
                            wire_prefix: None,
                        }
                    } else {
                        let dom_idx = cursor.choose(c.domains.len());
                        let svc = match cursor.choose(3) {
                            0 => c.sole_services[dom_idx].clone(),
                            1 => c.collab_services[dom_idx].clone(),
                            _ => c.remote_services[dom_idx].clone(),
                        };
                        let (method, ff) = match cursor.choose(5) {
                            0 => (METHOD_RR_1, false),
                            1 => (METHOD_FF_2, true),
                            2 => (METHOD_RR_3, false),
                            3 => (FIELD_GETTER, false),
                            _ => (FIELD_SETTER, false),
                        };
                        let payload = if method == FIELD_GETTER {
                            Payload::new()
                        } else {
                            Payload::from(vec![cursor.next_u8(); 4])
                        };
                        Command::Call {
                            service: svc,
                            method,
                            payload,
                            timeout_ms,
                            fire_and_forget: ff,
                            wire_prefix: None,
                        }
                    };
                    let id = apps[idx].alloc_op();
                    let sid = apps[idx].handle.id();
                    submitted_calls.insert((sid, id), false);
                    apps[idx].in_flight.insert(id);
                    dispatch_cmd(&runtime, &apps[idx].handle, id, cmd);
                }
            }
            8 => {
                // Reply to an invocation (including fuzzed message_type/return_code pairs).
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let (token, payload) = if !apps[idx].invocations.is_empty() {
                        let inv_idx = cursor.choose(apps[idx].invocations.len());
                        let (tok, pay, _) = apps[idx].invocations.swap_remove(inv_idx);
                        (tok, pay)
                    } else {
                        (cursor.next_u64(), Payload::from(vec![0x01]))
                    };
                    let (msg_type, rc) = match cursor.choose(4) {
                        0 => (message_type::RESPONSE, return_code::OK),
                        1 => (message_type::ERROR, return_code::NOT_OK),
                        _ => (cursor.next_u8(), cursor.next_u8()),
                    };
                    let confirm = cursor.next_u8() & 1 == 0;
                    let id = apps[idx].alloc_op();
                    dispatch_cmd(
                        &runtime,
                        &apps[idx].handle,
                        id,
                        Command::Reply {
                            confirm,
                            sdk_failure: None,
                            timing: None,
                            token,
                            message_type: msg_type,
                            return_code: rc,
                            payload,
                            wire_prefix: None,
                        },
                    );
                }
            }
            9 => {
                // Cancel an in-flight call or pre-cancel a future operation ID within reorder window.
                if !apps.is_empty() {
                    let idx = cursor.choose(apps.len());
                    let target_op = if let Some(&inflight) = apps[idx].in_flight.iter().next()
                        && cursor.next_u8() & 1 == 0
                    {
                        inflight
                    } else {
                        apps[idx]
                            .next_op
                            .saturating_add(u64::from(cursor.next_u8() % 8))
                            .saturating_sub(2)
                            .max(1)
                    };
                    let deadline_elapsed = cursor.next_u8() & 1 == 0;
                    let id = apps[idx].alloc_op();
                    dispatch_cmd(
                        &runtime,
                        &apps[idx].handle,
                        id,
                        Command::Cancel {
                            operation: target_op,
                            deadline_elapsed,
                        },
                    );
                }
            }
            10 => {
                // Direct grant ack / detach / soft-drain / policy toggle / simulated socketpair fail.
                match cursor.choose(5) {
                    0 => {
                        for app in &mut apps {
                            if let Some((&key, grant)) = app.grants.iter().next() {
                                let generation = grant.generation;
                                let id = app.alloc_op();
                                let cmd = if cursor.next_u8() & 1 == 0 {
                                    Command::DirectAttachAck { key, generation }
                                } else {
                                    app.grants.remove(&key);
                                    Command::DirectDetach {
                                        key,
                                        generation,
                                        reason: Error::new(ErrorCode::Cancelled, "fuzz detach"),
                                    }
                                };
                                dispatch_cmd(&runtime, &app.handle, id, cmd);
                                break;
                            }
                        }
                    }
                    1 => {
                        let next = !allow_direct.load(Ordering::Acquire);
                        allow_direct.store(next, Ordering::Release);
                        runtime.revalidate_direct_grants("fuzz toggle");
                    }
                    2 => {
                        let dom_idx = cursor.choose(c.domains.len());
                        let svc = &c.sole_services[dom_idx];
                        if let Ok(win) =
                            runtime.start_request_trace(svc.service_id, METHOD_RR_1, 1, true)
                        {
                            let _ = win.finish();
                        }
                    }
                    3 => {
                        let dom = &c.domains[cursor.choose(c.domains.len())];
                        let (_, plans) = runtime.resume_domain(dom);
                        for plan in plans {
                            runtime.finish_direct_attachment(
                                plan,
                                Err(std::io::Error::other("fuzz socketpair failure")),
                            );
                        }
                    }
                    _ => {
                        runtime.revoke_all_direct_grants("fuzz revoke all");
                    }
                }
            }
            11 | 12 => {
                // Remote discovery, remote proxy, and inbound network sessions.
                let dom_idx = cursor.choose(c.domains.len());
                let remote_svc = c.remote_services[dom_idx].clone();
                match cursor.choose(5) {
                    0 => {
                        let avail = cursor.next_u8() & 1 == 0;
                        if runtime.discovered(remote_svc.clone(), 3, avail).is_ok() {
                            if avail {
                                discovered_remotes.insert(remote_svc.clone());
                            } else {
                                discovered_remotes.remove(&remote_svc);
                            }
                        }
                        runtime.discovery_status(remote_svc.clone(), avail);
                        runtime.set_transport_ready(remote_svc, avail);
                    }
                    1 => {
                        if let Some(period) = runtime.used_service_period(&remote_svc)
                            && !proxies.contains_key(&remote_svc)
                        {
                            let (tx, rx) = runtime_channel(64);
                            let seq = next_seq;
                            next_seq += 1;
                            if let Ok(ph) = runtime.attach_remote_proxy(
                                format!("fproxy-{seq}"),
                                tx,
                                &c.remote_proxy_docs[dom_idx],
                                period,
                            ) {
                                dispatch_cmd(
                                    &runtime,
                                    &ph,
                                    1,
                                    Command::RegisterMethod {
                                        service: remote_svc.clone(),
                                        method: METHOD_RR_1,
                                    },
                                );
                                dispatch_cmd(
                                    &runtime,
                                    &ph,
                                    2,
                                    Command::RegisterMethod {
                                        service: remote_svc.clone(),
                                        method: METHOD_FF_2,
                                    },
                                );
                                dispatch_cmd(
                                    &runtime,
                                    &ph,
                                    3,
                                    Command::Provide {
                                        service: remote_svc.clone(),
                                    },
                                );
                                proxies.insert(
                                    remote_svc,
                                    FuzzProxy {
                                        handle: ph,
                                        rx,
                                        next_op: 4,
                                        invocations: Vec::new(),
                                    },
                                );
                            }
                        } else if let Some(proxy) = proxies.remove(&remote_svc) {
                            let sid = proxy.handle.id();
                            runtime.disconnect(&proxy.handle);
                            for ((s, _), disc) in &mut submitted_calls {
                                if *s == sid {
                                    *disc = true;
                                }
                            }
                        }
                    }
                    2 => {
                        if let Some(proxy) = proxies.get_mut(&remote_svc)
                            && let Some((tok, pay, ff)) = proxy.invocations.pop()
                        {
                            if ff {
                                runtime.complete_send(tok, Ok(()));
                            } else if cursor.next_u8() & 1 == 0 {
                                let op = proxy.next_op;
                                proxy.next_op += 1;
                                dispatch_cmd(
                                    &runtime,
                                    &proxy.handle,
                                    op,
                                    Command::Reply {
                                        confirm: false,
                                        sdk_failure: None,
                                        timing: None,
                                        token: tok,
                                        message_type: message_type::RESPONSE,
                                        return_code: return_code::OK,
                                        payload: pay,
                                        wire_prefix: None,
                                    },
                                );
                            } else {
                                runtime.fail_request(
                                    tok,
                                    Error::new(ErrorCode::Disconnected, "fuzz remote fail"),
                                );
                            }
                        }
                    }
                    3 => {
                        runtime.network_subscription_status(
                            &remote_svc,
                            &[EVENT_1],
                            SubscriptionState::Active,
                            None,
                        );
                        runtime.deliver_network_notification(
                            remote_svc,
                            EVENT_1,
                            None,
                            Payload::from(vec![0xaa; 2]),
                            None,
                        );
                    }
                    _ => {
                        if net_sessions.len() < 2 {
                            let (tx, rx) = runtime_channel(64);
                            let seq = next_seq;
                            next_seq += 1;
                            if let Ok(nh) = runtime.attach_network(format!("fnet-{seq}"), tx) {
                                net_sessions.push((nh, rx, 1));
                            }
                        }
                        if !net_sessions.is_empty() {
                            let n_idx = cursor.choose(net_sessions.len());
                            let op = net_sessions[n_idx].2;
                            net_sessions[n_idx].2 += 1;
                            let sid = net_sessions[n_idx].0.id();
                            submitted_calls.insert((sid, op), false);
                            let _ = runtime.handle_inbound(
                                &net_sessions[n_idx].0,
                                Request {
                                    id: op,
                                    session: Some(net_sessions[n_idx].0.session()),
                                    command: Command::Call {
                                        service: c.sole_services[dom_idx].clone(),
                                        method: METHOD_RR_1,
                                        payload: Payload::from(vec![0x55]),
                                        timeout_ms: 40,
                                        fire_and_forget: false,
                                        wire_prefix: None,
                                    },
                                },
                                RequestOrigin::Network {
                                    transport: RequestTransport::Udp,
                                    peer: "127.0.0.1:30501".parse().unwrap(),
                                    client_id: 1,
                                    session_id: (op as u16).max(1),
                                },
                                None,
                            );
                        }
                    }
                }
            }
            13 => {
                // PauseDomain / ResumeDomain / SetDomainOnline.
                let dom = &c.domains[cursor.choose(c.domains.len())];
                match cursor.choose(4) {
                    0 => {
                        let _ = runtime.pause_domain(dom);
                    }
                    1 => {
                        let (_, plans) = runtime.resume_domain(dom);
                        for plan in plans {
                            let pair = plan.socket_pair();
                            runtime.finish_direct_attachment(plan, pair);
                        }
                    }
                    2 => runtime.set_domain_online(dom, false),
                    _ => runtime.set_domain_online(dom, true),
                }
            }
            _ => {
                // Virtual clock advance + expire.
                let delta = u64::from(cursor.next_u16() % 5500) + 1;
                clock_ms.fetch_add(delta, Ordering::AcqRel);
                if cursor.next_u8() & 1 == 0 {
                    runtime.expire();
                } else {
                    runtime.expire_shard(cursor.choose(runtime.shard_count()));
                }
            }
        }

        drain_and_check_invariants(
            &runtime,
            &mut apps,
            &mut proxies,
            &mut net_sessions,
            &submitted_calls,
            &mut completed_calls,
        );
    }

    // Final drain: advance virtual clock past all deadlines, expire, verify every admitted call
    // on live sessions reached exact 1 terminal outcome, then close all sessions and verify 0 bytes/refs.
    clock_ms.fetch_add(200_000, Ordering::AcqRel);
    runtime.expire();
    drain_and_check_invariants(
        &runtime,
        &mut apps,
        &mut proxies,
        &mut net_sessions,
        &submitted_calls,
        &mut completed_calls,
    );

    for (&key, &caller_disconnected) in &submitted_calls {
        if !caller_disconnected {
            assert!(
                completed_calls.contains_key(&key),
                "call {key:?} on live session lacked terminal outcome after drain"
            );
        }
    }

    for dom in &c.domains {
        let (_, plans) = runtime.resume_domain(dom);
        for plan in plans {
            let pair = plan.socket_pair();
            runtime.finish_direct_attachment(plan, pair);
        }
        runtime.set_domain_online(dom, true);
    }
    for svc in discovered_remotes {
        let _ = runtime.discovered(svc.clone(), 3, false);
        runtime.discovery_status(svc, false);
    }
    for app in apps {
        runtime.disconnect(&app.handle);
    }
    for proxy in proxies.into_values() {
        runtime.disconnect(&proxy.handle);
    }
    for (nh, _, _) in net_sessions {
        runtime.disconnect(&nh);
    }
    for dom in &c.domains {
        let _ = runtime.take_network_publications(dom, usize::MAX, usize::MAX);
    }
    clock_ms.fetch_add(10_000, Ordering::AcqRel);
    runtime.expire();

    let final_snap = runtime.inspect();
    assert_eq!(final_snap.active_sessions, 0);
    assert_eq!(final_snap.active_network_sessions, 0);
    assert_eq!(final_snap.total_in_flight_ops_recorded, 0);
    assert_eq!(final_snap.orphan_in_flight_ops, 0);
    assert_eq!(final_snap.retained_field_bytes_total, 0);
    assert_eq!(final_snap.discovered_count, 0);
    assert_eq!(final_snap.registry_quota.global_leased_bytes, 0);
    assert_eq!(final_snap.registry_quota.total_shard_used_bytes, 0);
    assert_eq!(final_snap.calls_quota.global_leased_bytes, 0);
    assert_eq!(final_snap.calls_quota.total_shard_used_bytes, 0);
    for shard in &final_snap.shards {
        assert_eq!(shard.resource_count, 0);
        assert_eq!(shard.pending_call_count, 0);
        assert_eq!(shard.direct_grant_count, 0);
        assert_eq!(shard.unacked_direct_fd_count, 0);
        assert_eq!(shard.zombie_session_references, 0);
        assert_eq!(shard.dangling_token_references, 0);
        assert_eq!(shard.orphan_direct_grants, 0);
        assert_eq!(shard.index_inconsistencies, 0);
    }
});

trait CommandPipe {
    fn pipe_with(self, runtime: &Runtime, session: &SessionHandle, id: u64);
}

impl CommandPipe for Command {
    fn pipe_with(self, runtime: &Runtime, session: &SessionHandle, id: u64) {
        dispatch_cmd(runtime, session, id, self);
    }
}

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

mod actions;
mod network_and_drain;
mod world_core;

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

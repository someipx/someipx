use super::super::*;
use crate::id::{
    EventgroupDemandPeriod, HandleId, LocalOfferPeriod, ProvidePeriod, ProviderRegistration,
    ProviderTransport, PublicationOrigin, RemoteInterestPeriod, SdSubscriptionAttempt,
    SdSubscriptionGeneration, ServiceKey, SubscriptionPeriod,
};
use crate::sd::{
    SdSubscriptionAttemptState, SubscriptionRejection, SubscriptionState as SdSubscriptionState,
};
use crate::service::SubscriptionStatus;
use crate::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[test]
fn provider_initial_tracker_retries_only_failed_notifiers_and_stops_on_withdrawal() {
    let mut tracker = ProviderInitialTracker::new();
    let svc = ServiceKey {
        service: 0x1234,
        instance: 1,
        major: 1,
    };
    let reg = ProviderRegistration::with_generation(
        svc,
        1,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30500),
        0,
        1,
    );
    let plan = tracker.take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], false);
    assert_eq!(plan, vec![0x8001, 0x8002, 0x8003]);
    assert!(tracker.record_dynamic_failures(svc, reg, BTreeSet::from([0x8002])));

    // Retry returns ONLY failed notifier 0x8002.
    let retry_plan = tracker.take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], true);
    assert_eq!(retry_plan, vec![0x8002]);
    assert!(tracker.record_dynamic_failures(svc, reg, BTreeSet::from([0x8002])));

    // Registration withdrawn -> pending cleared immediately; stale retry produces empty plan.
    tracker.retain_dynamic(&BTreeSet::from([svc]), &BTreeSet::new());
    assert_eq!(tracker.pending_dynamic_count(), 0);
    assert!(
        tracker
            .take_dynamic_plan(svc, reg, &[0x8001, 0x8002, 0x8003], true)
            .is_empty()
    );

    // Static initial tracking deduplicates per PublicationOrigin and re-sends on new offer.
    let origin1 = PublicationOrigin {
        registration: HandleId(10),
        provide_period: ProvidePeriod(1),
        local_offer_period: LocalOfferPeriod(1),
    };
    let origin2 = PublicationOrigin {
        registration: HandleId(10),
        provide_period: ProvidePeriod(1),
        local_offer_period: LocalOfferPeriod(2),
    };
    assert!(tracker.needs_static_initial(svc, 0x8001, 7, 1, origin1));
    tracker.mark_static_initial_sent(svc, 0x8001, 7, 1, origin1);
    assert!(!tracker.needs_static_initial(svc, 0x8001, 7, 1, origin1));
    assert!(tracker.needs_static_initial(svc, 0x8001, 7, 1, origin2));
}

#[test]
fn pending_sample_is_bound_to_admission_consumers_and_never_reaches_successors_or_removed_handles()
{
    let members = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8003,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8004,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
    ];
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let demand = BTreeMap::from([
        (1, EventgroupDemandPeriod(1)),
        (2, EventgroupDemandPeriod(2)),
    ]);
    let mut actions = Vec::new();

    // H1 and H2 subscribe to 0x8001; H3 subscribes to sibling 0x8003 (keeps group 1 alive).
    let initial_consumers = BTreeMap::from([
        (HandleId(1), vec![0x8001]),
        (HandleId(2), vec![0x8001]),
        (HandleId(3), vec![0x8003]),
    ]);
    let live_1 = BTreeSet::from([HandleId(1), HandleId(2), HandleId(3)]);
    ledger.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001, 0x8003]),
        &BTreeSet::from([1]),
        &demand,
        &live_1,
        &mut actions,
    );
    ledger.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(10),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );

    // Pre-ACK sample arrives -> bound strictly to {H1, H2}.
    actions.clear();
    ledger.on_notification(
        MonoTime::ZERO,
        &members[0],
        8,
        &initial_consumers,
        &mut actions,
    );
    assert_eq!(
        actions,
        vec![ConsumerAction::StorePendingSample { event_id: 0x8001 }]
    );

    // H1 releases, successor H4 joins 0x8001; H2 & sibling H3 stay alive.
    let live_2 = BTreeSet::from([HandleId(2), HandleId(3), HandleId(4)]);
    actions.clear();
    ledger.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001, 0x8003]),
        &BTreeSet::from([1]),
        &demand,
        &live_2,
        &mut actions,
    );
    assert_eq!(ledger.pending_sample_count(), 1);

    // ACK arrives -> FlushPendingSample MUST target ONLY {H2} (neither removed H1 nor successor H4!).
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(10),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live_2,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::FlushPendingSample {
            event_id: 0x8001,
            recipients,
            ..
        } if recipients == &BTreeSet::from([HandleId(2)])
    )));

    // Case 2: Sole consumer H10 subscribes to multi-group 0x8004 (G1 & G2) before ACK.
    let mut ledger2 =
        ConsumerGroupLedger::new(RemoteInterestPeriod(2), SubscriptionPeriod(2), false, 65536);
    let live_a = BTreeSet::from([HandleId(10), HandleId(11)]);
    let consumers_a = BTreeMap::from([(HandleId(10), vec![0x8004]), (HandleId(11), vec![0x8003])]);
    ledger2.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8003, 0x8004]),
        &BTreeSet::from([1, 2]),
        &demand,
        &live_a,
        &mut actions,
    );
    ledger2.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(20),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    ledger2.bind_dynamic_group(
        2,
        EventgroupDemandPeriod(2),
        SdSubscriptionGeneration(21),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    actions.clear();
    ledger2.on_notification(MonoTime::ZERO, &members[2], 4, &consumers_a, &mut actions);
    assert_eq!(ledger2.pending_sample_count(), 1);

    // G1 NACK removes G1 from admitted_groups while G2 remains eligible.
    actions.clear();
    ledger2.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(20),
        SdSubscriptionAttempt(2),
        SdSubscriptionState::Rejected(SubscriptionRejection::PeerNack),
        &live_a,
        &mut actions,
    );
    assert_eq!(ledger2.pending_sample_count(), 1);

    // H10 releases and successor H12 subscribes BEFORE sync_groups_and_events runs;
    // G2 ACK sees live_b = {H11, H12} (H10 absent) -> MUST emit DropPendingSamples, NEVER Flush!
    let live_b = BTreeSet::from([HandleId(11), HandleId(12)]);
    actions.clear();
    ledger2.on_sd_subscription_state(
        &members,
        2,
        SdSubscriptionGeneration(21),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live_b,
        &mut actions,
    );
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ConsumerAction::FlushPendingSample { .. })),
        "stale sample must never flush to successor handle"
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::DropPendingSamples { event_ids } if event_ids == &vec![0x8004]
    )));
    assert_eq!(ledger2.pending_sample_count(), 0);
}

#[test]
fn superseded_attempt_pending_sample_is_dropped_and_never_flushed_by_replacement_ack() {
    let members = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
    ];
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let consumers = BTreeMap::from([(HandleId(64), vec![0x8001, 0x8002])]);
    let live = BTreeSet::from([HandleId(64)]);
    let demand = BTreeMap::from([
        (1, EventgroupDemandPeriod(1)),
        (2, EventgroupDemandPeriod(2)),
    ]);
    let mut actions = Vec::new();
    ledger.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001, 0x8002]),
        &BTreeSet::from([1, 2]),
        &demand,
        &live,
        &mut actions,
    );
    // Bind G1 (gen=10, attempt=1, pre_ack_eligible=true) and G2 (gen=20, attempt=1, pre_ack_eligible=true).
    ledger.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(10),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    ledger.bind_dynamic_group(
        2,
        EventgroupDemandPeriod(2),
        SdSubscriptionGeneration(20),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );

    // Path A: Both 0x8001 (G1 only) and 0x8002 (G1 & G2) are admitted on attempt 1.
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
    ledger.on_notification(MonoTime::ZERO, &members[1], 5, &consumers, &mut actions);
    assert_eq!(ledger.pending_sample_count(), 2);

    // New Offer replaces G1 attempt 1 -> attempt 2 (pre_ack_eligible=false).
    // sync_group_attempt MUST drop 0x8001 immediately while preserving 0x8002 (still covered by G2)!
    actions.clear();
    ledger.sync_group_attempt(
        1,
        SdSubscriptionGeneration(10),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(2),
            pre_ack_eligible: false,
        }),
        &mut actions,
    );
    assert_eq!(
        actions,
        vec![ConsumerAction::DropPendingSamples {
            event_ids: vec![0x8001]
        }]
    );
    assert_eq!(ledger.pending_sample_count(), 1);

    // Sample before attempt 2 completes wire send -> dropped.
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
    assert!(actions.is_empty());

    // Attempt 2 completes wire send -> VALID sample admitted and flushed on attempt 2 ACK!
    ledger.sync_group_attempt(
        1,
        SdSubscriptionGeneration(10),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(2),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
    assert_eq!(
        actions,
        vec![ConsumerAction::StorePendingSample { event_id: 0x8001 }]
    );
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(10),
        SdSubscriptionAttempt(2),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::FlushPendingSample {
            event_id: 0x8001,
            ..
        }
    )));
    // 0x8002 was NOT flushed by G1 attempt 2 ACK, and still flushes on G2 attempt 1 ACK!
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        2,
        SdSubscriptionGeneration(20),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::FlushPendingSample {
            event_id: 0x8002,
            ..
        }
    )));

    // Path B: Active(attempt=2) arrives BEFORE sync_group_attempt ran after an Offer replacement.
    let mut ledger_b =
        ConsumerGroupLedger::new(RemoteInterestPeriod(2), SubscriptionPeriod(2), false, 65536);
    ledger_b.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001]),
        &BTreeSet::from([1]),
        &demand,
        &live,
        &mut actions,
    );
    ledger_b.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(30),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    actions.clear();
    ledger_b.on_notification(MonoTime::ZERO, &members[0], 5, &consumers, &mut actions);
    assert_eq!(ledger_b.pending_sample_count(), 1);

    // Replacement attempt 2 ACK arrives directly -> MUST drop attempt 1 sample, NEVER flush it!
    actions.clear();
    assert!(ledger_b.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(30),
        SdSubscriptionAttempt(2),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ConsumerAction::FlushPendingSample { .. })),
        "sample from superseded attempt 1 must never flush on attempt 2 ACK"
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::DropPendingSamples { event_ids } if event_ids == &vec![0x8001]
    )));
    assert_eq!(ledger_b.pending_sample_count(), 0);
}

#[test]
fn project_consumers_reactivates_recovered_event_on_existing_multi_event_handle() {
    // HandleId(1) subscribes to both 0x8001 (G1) and 0x8002 (G1, G2).
    // When G1 is temporarily dropped by budget-rejected config expansion, HandleId(1)
    // remains active via 0x8002 on G2. Once 0x8001 is restored into G1/G2,
    // project_consumers MUST re-emit SetStatus::Active for 0x8001.
    let members_initial = vec![
        EventMemberSpec {
            id: 0x8001,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        },
        EventMemberSpec {
            id: 0x8002,
            transport: ProviderTransport::Tcp,
            groups: BTreeSet::from([1, 2]),
            is_field_notifier: false,
        },
    ];
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let demand = BTreeMap::from([
        (1, EventgroupDemandPeriod(1)),
        (2, EventgroupDemandPeriod(1)),
    ]);
    let live = BTreeSet::from([HandleId(1)]);
    let mut actions = Vec::new();
    ledger.sync_groups_and_events(
        &members_initial,
        BTreeSet::from([0x8001, 0x8002]),
        &BTreeSet::from([1, 2]),
        &demand,
        &live,
        &mut actions,
    );
    ledger.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(1),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    ledger.bind_dynamic_group(
        2,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(2),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    assert!(ledger.on_sd_subscription_state(
        &members_initial,
        1,
        SdSubscriptionGeneration(1),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(ledger.on_sd_subscription_state(
        &members_initial,
        2,
        SdSubscriptionGeneration(2),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));

    // Initial projection activates both 0x8001 and 0x8002 on HandleId(1).
    actions.clear();
    let mut consumers = BTreeMap::from([(HandleId(1), vec![0x8001, 0x8002])]);
    ledger.project_consumers(&members_initial, &consumers, &mut actions);
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            events,
            recipients: Some(r),
        } if events.contains(&0x8001) && r.contains(&HandleId(1))
    )));

    // Budget-rejected config expansion temporarily drops 0x8001 from admitted events
    // while HandleId(1) remains present via 0x8002.
    actions.clear();
    consumers.insert(HandleId(1), vec![0x8002]);
    ledger.project_consumers(&members_initial, &consumers, &mut actions);

    // Config shrinks / recovers 0x8001 on HandleId(1) while G1 is already Active:
    // project_consumers MUST re-project SetStatus::Active for 0x8001!
    actions.clear();
    consumers.insert(HandleId(1), vec![0x8001, 0x8002]);
    ledger.project_consumers(&members_initial, &consumers, &mut actions);
    assert!(
        actions.iter().any(|a| matches!(
            a,
            ConsumerAction::SetStatus {
                state: SubscriptionStatus::Active,
                events,
                recipients: Some(r),
            } if events.contains(&0x8001) && r.contains(&HandleId(1))
        )),
        "recovered event 0x8001 on already-seen multi-event handle must re-emit Active: {actions:?}"
    );
}

#[test]
fn b1_subscription_cache_32_pending_2mib_static_8mib_dynamic_and_recovery() {
    // 1) Exact 32-entry pending buffer boundary and recovery after ACK flush.
    let members: Vec<EventMemberSpec> = (0..33u16)
        .map(|i| EventMemberSpec {
            id: 0x8100 + i,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: false,
        })
        .collect();
    let all_events: BTreeSet<u16> = members.iter().map(|m| m.id).collect();
    let consumers = BTreeMap::from([(HandleId(1), all_events.iter().copied().collect())]);
    let live = BTreeSet::from([HandleId(1)]);

    let mut dyn_ledger = ConsumerGroupLedger::new(
        RemoteInterestPeriod(1),
        SubscriptionPeriod(1),
        false,
        8 * 1024 * 1024,
    );
    let mut actions = Vec::new();
    dyn_ledger.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(1),
        SdSubscriptionGeneration(1),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    dyn_ledger.sync_groups_and_events(
        &members,
        all_events.clone(),
        &BTreeSet::from([1]),
        &BTreeMap::from([(1, EventgroupDemandPeriod(1))]),
        &live,
        &mut actions,
    );
    actions.clear();

    for (i, member) in members.iter().enumerate().take(MAX_PENDING_SAMPLES) {
        dyn_ledger.on_notification(
            MonoTime::from_micros(i as u64),
            member,
            64,
            &consumers,
            &mut actions,
        );
    }
    assert_eq!(dyn_ledger.pending_sample_count(), 32);
    assert!(
        !actions
            .iter()
            .any(|a| matches!(a, ConsumerAction::PendingBufferExhausted { .. }))
    );

    // 33rd distinct event triggers PendingBufferExhausted + Rejected for affected consumer.
    actions.clear();
    dyn_ledger.on_notification(
        MonoTime::from_micros(100),
        &members[32],
        64,
        &consumers,
        &mut actions,
    );
    assert_eq!(dyn_ledger.pending_sample_count(), 32);
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::PendingBufferExhausted { event_id: 0x8120 }
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Rejected,
            events,
            recipients: Some(r),
        } if events == &[0x8120] && r.contains(&HandleId(1))
    )));

    // ACK flushes all 32 pending samples and drops count back to 0.
    actions.clear();
    assert!(dyn_ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(1),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert_eq!(dyn_ledger.pending_sample_count(), 0);
    let flushed = actions
        .iter()
        .filter(|a| matches!(a, ConsumerAction::FlushPendingSample { .. }))
        .count();
    assert_eq!(flushed, 32);

    // 2) Static Field cache exact 2 MiB boundary with 128 B/entry overhead,
    //    checked arithmetic overflow rejection, and recovery on fitting update.
    let field_members = vec![
        EventMemberSpec {
            id: 0x8201,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8202,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        },
    ];
    let mut static_ledger = ConsumerGroupLedger::new(
        RemoteInterestPeriod(1),
        SubscriptionPeriod(1),
        true,
        8 * 1024 * 1024,
    );
    let mut actions = Vec::new();
    static_ledger.sync_groups_and_events(
        &field_members,
        BTreeSet::from([0x8201, 0x8202]),
        &BTreeSet::from([1]),
        &BTreeMap::new(),
        &BTreeSet::from([HandleId(10)]),
        &mut actions,
    );
    static_ledger.reconcile_static(
        &field_members,
        BTreeSet::from([1]),
        &BTreeMap::from([(HandleId(10), vec![0x8201, 0x8202])]),
        &mut actions,
    );
    actions.clear();

    // Exact 2 MiB: two entries of (1 MiB - 128 B) + 128 B overhead each = 2,097,152 B.
    let half = 1024 * 1024 - STATIC_FIELD_CACHE_ENTRY_BYTES;
    static_ledger.record_cache_field(0x8201, half, &mut actions);
    static_ledger.record_cache_field(0x8202, half, &mut actions);
    assert_eq!(
        static_ledger.cached_field_ids(),
        BTreeSet::from([0x8201, 0x8202])
    );
    assert!(static_ledger.uncached_fields().is_empty());

    // +1 byte on 0x8202 overflows 2 MiB -> FieldCacheExhausted & uncached.
    actions.clear();
    static_ledger.record_cache_field(0x8202, half + 1, &mut actions);
    assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8202 }));
    assert!(static_ledger.uncached_fields().contains(&0x8202));
    assert_eq!(static_ledger.cached_field_ids(), BTreeSet::from([0x8201]));

    // Arithmetic overflow (usize::MAX) must reject cleanly without panic.
    actions.clear();
    static_ledger.record_cache_field(0x8201, usize::MAX, &mut actions);
    assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8201 }));
    assert!(static_ledger.cached_field_ids().is_empty());

    // New consumer HandleId(11) gets Rejected while Fields are uncached;
    // fresh fitting notifications restore HandleId(11) to Active!
    actions.clear();
    let both_consumers = BTreeMap::from([
        (HandleId(10), vec![0x8201, 0x8202]),
        (HandleId(11), vec![0x8201, 0x8202]),
    ]);
    static_ledger.project_consumers(&field_members, &both_consumers, &mut actions);
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Rejected,
            recipients: Some(r),
            ..
        } if r.contains(&HandleId(11))
    )));

    actions.clear();
    static_ledger.on_notification(
        MonoTime::from_micros(200),
        &field_members[0],
        512,
        &both_consumers,
        &mut actions,
    );
    static_ledger.on_notification(
        MonoTime::from_micros(201),
        &field_members[1],
        512,
        &both_consumers,
        &mut actions,
    );
    assert!(static_ledger.missing_initials().is_empty());
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            recipients: Some(r),
            ..
        } if r.contains(&HandleId(11))
    )));

    // 3) Dynamic 8 MiB Field recovery cache evicts completely once missing_initials clears.
    let mut dyn_field = ConsumerGroupLedger::new(
        RemoteInterestPeriod(2),
        SubscriptionPeriod(2),
        false,
        8 * 1024 * 1024,
    );
    let mut actions = Vec::new();
    dyn_field.record_cache_field(0x8201, 8 * 1024 * 1024, &mut actions);
    assert_eq!(dyn_field.cached_field_ids(), BTreeSet::from([0x8201]));
    actions.clear();
    dyn_field.record_cache_field(0x8202, 1, &mut actions);
    assert!(actions.contains(&ConsumerAction::FieldCacheExhausted { event_id: 0x8202 }));
    actions.clear();
    dyn_field.mark_consumer_restored(HandleId(99), &mut actions);
    assert!(dyn_field.cached_field_ids().is_empty());
    assert!(actions.contains(&ConsumerAction::EvictCachedFields {
        event_ids: vec![0x8201]
    }));
}

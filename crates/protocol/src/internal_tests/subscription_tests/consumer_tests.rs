use super::super::*;
use super::mixed_members;
use crate::id::{
    EventgroupDemandPeriod, HandleId, ProviderTransport, RemoteInterestPeriod,
    SdSubscriptionAttempt, SdSubscriptionGeneration, SubscriptionPeriod,
};
use crate::sd::{
    SdSubscriptionAttemptState, SubscriptionRejection, SubscriptionState as SdSubscriptionState,
};
use crate::service::SubscriptionStatus;
use crate::time::MonoTime;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn eventgroup_selection_never_expands_recursively_and_preserves_mixed_transports() {
    let members = mixed_members();
    let selected = BTreeSet::from([0x8001]);
    let (udp_events, udp_groups) =
        select_transport_events(&members, &selected, ProviderTransport::Udp);
    let (tcp_events, tcp_groups) =
        select_transport_events(&members, &selected, ProviderTransport::Tcp);
    assert_eq!(udp_groups, BTreeSet::from([1]));
    assert_eq!(tcp_groups, BTreeSet::from([1]));
    assert_eq!(udp_events, BTreeSet::from([0x8001]));
    assert_eq!(tcp_events, BTreeSet::from([0x8002]));

    let plan = selected_groups_and_transports(&members, &selected);
    assert_eq!(
        plan.get(&1),
        Some(&BTreeSet::from([
            ProviderTransport::Udp,
            ProviderTransport::Tcp
        ]))
    );
    assert!(!plan.contains_key(&2));
}

#[test]
fn stale_closed_and_gap_samples_are_rejected_while_post_send_pre_ack_initial_is_delivered() {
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
            groups: BTreeSet::from([2]),
            is_field_notifier: false,
        },
    ];
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let supported = BTreeSet::from([0x8001, 0x8002]);
    let consumers = BTreeMap::from([(HandleId(64), vec![0x8001]), (HandleId(96), vec![0x8002])]);
    let live: BTreeSet<HandleId> = consumers.keys().copied().collect();
    let demand_v1 = BTreeMap::from([
        (1, EventgroupDemandPeriod(1)),
        (2, EventgroupDemandPeriod(2)),
    ]);
    let mut actions = Vec::new();
    ledger.sync_groups_and_events(
        &members,
        supported.clone(),
        &BTreeSet::from([1, 2]),
        &demand_v1,
        &live,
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
    ledger.bind_dynamic_group(
        2,
        EventgroupDemandPeriod(2),
        SdSubscriptionGeneration(11),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    assert!(ledger.on_sd_subscription_state(
        &members,
        2,
        SdSubscriptionGeneration(11),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));

    // Release(64) + Subscribe(176) -> group 1 demand period changes 1 -> 3 while group 2 stays 2!
    let consumers_v2 =
        BTreeMap::from([(HandleId(96), vec![0x8002]), (HandleId(176), vec![0x8001])]);
    let live_v2: BTreeSet<HandleId> = consumers_v2.keys().copied().collect();
    let demand_v2 = BTreeMap::from([
        (1, EventgroupDemandPeriod(3)),
        (2, EventgroupDemandPeriod(2)),
    ]);
    actions.clear();
    ledger.sync_groups_and_events(
        &members,
        supported,
        &BTreeSet::from([1, 2]),
        &demand_v2,
        &live_v2,
        &mut actions,
    );
    // Group 1 binding retired; group 2 stays active!
    assert!(ledger.group_binding(1).is_none());
    assert!(ledger.active_groups().contains(&2));

    // Late Closed from old generation 10 arrives -> MUST BE IGNORED (no Closed on handle 176)!
    actions.clear();
    assert!(!ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(10),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Closed,
        &live_v2,
        &mut actions,
    ));
    assert!(actions.is_empty());

    // GAP sample arrives before replacement Subscribe is even bound -> MUST BE DROPPED!
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[0], 3, &consumers_v2, &mut actions);
    assert!(actions.is_empty());
    assert_eq!(ledger.pending_sample_count(), 0);

    // Replacement Subscribe admitted in SdMachine (gen=12) but NOT YET sent!
    ledger.bind_dynamic_group(
        1,
        EventgroupDemandPeriod(3),
        SdSubscriptionGeneration(12),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: false,
        }),
        &mut actions,
    );
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[0], 3, &consumers_v2, &mut actions);
    assert!(
        actions.is_empty(),
        "stale sample before Subscribe wire transmission must be dropped"
    );
    assert_eq!(ledger.pending_sample_count(), 0);

    // Replacement Subscribe ACTUALLY sent on the wire -> legitimate pre-ACK initial IS buffered!
    actions.clear();
    ledger.sync_group_attempt(
        1,
        SdSubscriptionGeneration(12),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    actions.clear();
    ledger.on_notification(
        MonoTime::from_micros(1000),
        &members[0],
        4,
        &consumers_v2,
        &mut actions,
    );
    assert!(matches!(
        actions.as_slice(),
        [ConsumerAction::StorePendingSample { event_id: 0x8001 }]
    ));

    // Late ACK from old gen 10 -> ignored!
    actions.clear();
    assert!(!ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(10),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live_v2,
        &mut actions,
    ));
    assert!(actions.is_empty());

    // Matching ACK for gen 12 -> Active + legitimate pre-ACK initial flushed!
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(12),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live_v2,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            ..
        }
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::FlushPendingSample {
            event_id: 0x8001,
            ..
        }
    )));
}

#[test]
fn consumer_ledger_rejects_pending_overflow_and_recovers_on_fresh_sample() {
    let members: Vec<EventMemberSpec> = (0u16..33)
        .map(|i| EventMemberSpec {
            id: 0x8001 + i,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([1]),
            is_field_notifier: true,
        })
        .collect();
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let supported: BTreeSet<u16> = members.iter().map(|m| m.id).collect();
    let consumers = BTreeMap::from([
        (HandleId(1), vec![0x8001 + 32]),
        (HandleId(2), (0u16..32).map(|i| 0x8001 + i).collect()),
    ]);
    let live = BTreeSet::from([HandleId(1), HandleId(2)]);
    let demand = BTreeMap::from([(1, EventgroupDemandPeriod(1))]);
    let mut actions = Vec::new();
    ledger.sync_groups_and_events(
        &members,
        supported,
        &BTreeSet::from([1]),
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
    // Fill all 32 pre-ACK pending sample slots after Subscribe is wire-sent.
    for member in &members[..32] {
        actions.clear();
        ledger.on_notification(MonoTime::ZERO, member, 16, &consumers, &mut actions);
        assert!(
            actions
                .iter()
                .any(|a| matches!(a, ConsumerAction::StorePendingSample { .. }))
        );
    }
    // 33rd sample overflows pending buffer -> Rejected + recorded in missing_initials.
    actions.clear();
    ledger.on_notification(MonoTime::ZERO, &members[32], 16, &consumers, &mut actions);
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::PendingBufferExhausted { event_id } if *event_id == 0x8001 + 32
    )));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Rejected,
            ..
        }
    )));
    assert!(ledger.missing_initials().contains_key(&HandleId(1)));

    // Group ACK arrives -> unaffected HandleId(2) becomes Active while missing_initials HandleId(1) does NOT!
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(1),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            recipients: Some(r),
            ..
        } if r == &BTreeSet::from([HandleId(2)])
    )));

    // Fresh notification for the missing field arrives -> consumer restored to Active!
    actions.clear();
    ledger.on_notification(
        MonoTime::from_micros(50_000),
        &members[32],
        16,
        &consumers,
        &mut actions,
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            state: SubscriptionStatus::Active,
            recipients: Some(r),
            ..
        } if r.contains(&HandleId(1))
    )));
    assert!(ledger.missing_initials().is_empty());
    assert!(ledger.cached_field_ids().is_empty());
}

#[test]
fn consumer_ledger_multicast_failure_rejects_group_without_dropping_other_active_group() {
    let members = mixed_members();
    let mut ledger =
        ConsumerGroupLedger::new(RemoteInterestPeriod(1), SubscriptionPeriod(1), false, 65536);
    let live = BTreeSet::from([HandleId(1)]);
    let demand = BTreeMap::from([
        (1, EventgroupDemandPeriod(1)),
        (2, EventgroupDemandPeriod(2)),
    ]);
    let mut actions = Vec::new();
    ledger.sync_groups_and_events(
        &members,
        BTreeSet::from([0x8001, 0x8002, 0x8003]),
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
        EventgroupDemandPeriod(2),
        SdSubscriptionGeneration(2),
        Some(SdSubscriptionAttemptState {
            attempt: SdSubscriptionAttempt(1),
            pre_ack_eligible: true,
        }),
        &mut actions,
    );
    assert!(ledger.on_sd_subscription_state(
        &members,
        2,
        SdSubscriptionGeneration(2),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(ledger.active_groups().contains(&2));
    assert!(ledger.confirmed_events().contains(&0x8002));

    // Multicast failed on group 1 -> ACK for group 1 rejects 0x8001 only,
    // preserving 0x8002 because group 2 is still active!
    ledger.mark_multicast_failed(1);
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        1,
        SdSubscriptionGeneration(1),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Active,
        &live,
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ConsumerAction::SetStatus {
            events,
            state: SubscriptionStatus::Rejected,
            ..
        } if events == &vec![0x8001]
    )));
    assert!(ledger.confirmed_events().contains(&0x8002));

    // Peer NACK on group 2 clears 0x8002 and 0x8003.
    actions.clear();
    assert!(ledger.on_sd_subscription_state(
        &members,
        2,
        SdSubscriptionGeneration(2),
        SdSubscriptionAttempt(1),
        SdSubscriptionState::Rejected(SubscriptionRejection::PeerNack),
        &live,
        &mut actions,
    ));
    assert!(ledger.active_groups().is_empty());
    assert!(ledger.confirmed_events().is_empty());
}

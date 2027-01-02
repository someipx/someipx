use super::super::*;
use super::{contract, svc};
use crate::id::{HandleId, SessionId};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn cooperative_offer_and_distinct_lifecycles_follow_protocol_invariants() {
    let mut reg = ServiceRegistry::new(64);
    let service = svc("ecu-a", 0x1234);
    let field_spec = FieldSpec {
        getter: Some(2),
        setter: Some(3),
        notifier: Some(0x8001),
    };
    let c = contract(1, &[1, 2, 3], &[field_spec], false);
    let a = SessionId(1);
    let b = SessionId(2);
    let consumer = SessionId(3);
    reg.ensure_session(
        a,
        SessionRole::Local,
        BTreeMap::from([(service.clone(), c.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        b,
        SessionRole::Local,
        BTreeMap::from([(service.clone(), c)]),
        BTreeMap::new(),
    );
    reg.ensure_session(
        consumer,
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );

    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut removed = Vec::new();

    // Provide declaration may precede capability registration.
    reg.register_provide(
        HandleId(10),
        a,
        service.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&service));
    assert!(reg.service_incarnation(&service).is_some());

    // Exclusive method ownership: duplicate registration rejected without polluting state.
    reg.register(
        HandleId(11),
        a,
        RegistrationKind::Method {
            service: service.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert_eq!(
        reg.register(
            HandleId(12),
            b,
            RegistrationKind::Method {
                service: service.clone(),
                method: 1,
            },
            &empty,
            &empty,
            &mut actions,
        ),
        Err(ServiceError::MethodConflict)
    );
    assert_eq!(
        reg.registered_method_owner(&service, 1),
        Some((HandleId(11), a))
    );

    // Register uninitialized field on provider B -> still incomplete.
    reg.register_provide(
        HandleId(13),
        b,
        service.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(14),
        b,
        RegistrationKind::Field {
            service: service.clone(),
            field_id: 1,
            spec: field_spec,
            initialized: false,
            has_e2e: false,
            active_setter: None,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&service));

    // Initializing the field completes the local offer.
    let update = reg
        .commit_field_update(b, HandleId(14), true, &mut actions)
        .unwrap();
    assert!(update.became_initialized);
    assert!(reg.local_available(&service));
    let first_offer = reg.local_offer_period(&service).unwrap();
    let first_inc = reg.service_incarnation(&service).unwrap();

    // Subsequent value update preserves LocalOfferPeriod and ServiceIncarnation.
    let update2 = reg
        .commit_field_update(b, HandleId(14), true, &mut actions)
        .unwrap();
    assert!(!update2.became_initialized);
    assert_eq!(reg.local_offer_period(&service), Some(first_offer));
    assert_eq!(reg.service_incarnation(&service), Some(first_inc));

    // Consumer subscribes and acquires token.
    let tok_inc = reg
        .acquire_service_token(
            HandleId(20),
            consumer,
            service.clone(),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
    assert_eq!(tok_inc, first_inc);
    actions.clear();
    let sub_state = reg
        .register_subscription(
            HandleId(21),
            consumer,
            service.clone(),
            BTreeSet::from([0x8001]),
            BTreeSet::new(),
            Some(HandleId(20)),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
    assert_eq!(sub_state, SubscriptionStatus::Active);
    assert!(actions.iter().any(|a| matches!(
        a,
        ServiceAction::DeliverLocalFieldInitial {
            subscription: HandleId(21),
            event_id: 0x8001,
            ..
        }
    )));

    // Scene B: start setter on B, then A releases required method 1 -> offer drops,
    // setter still commits silently, restoring method 1 creates new LocalOfferPeriod
    // and delivers initial value once.
    let target = reg
        .resolve_method_target(&service, 3, false, false, 900)
        .unwrap();
    assert!(matches!(target, MethodTargetDecision::FieldSetter(_)));
    reg.release(a, HandleId(11), &empty, &empty, &mut actions)
        .unwrap();
    assert!(!reg.local_available(&service));
    assert_eq!(reg.local_offer_period(&service), None);
    assert_eq!(reg.service_incarnation(&service), Some(first_inc));

    let commit = reg.complete_field_setter(HandleId(14), 900, b, 0, false);
    assert_eq!(commit, FieldSetterCommit::CommitSilent);

    // Re-register method 1 -> new LocalOfferPeriod, same ServiceIncarnation.
    actions.clear();
    reg.register(
        HandleId(15),
        a,
        RegistrationKind::Method {
            service: service.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert!(reg.local_available(&service));
    let second_offer = reg.local_offer_period(&service).unwrap();
    assert_ne!(second_offer, first_offer);
    assert_eq!(reg.service_incarnation(&service), Some(first_inc));
    actions.clear();
    reg.notify_service(&service, &mut actions);
    assert_eq!(
        actions
            .iter()
            .filter(|a| matches!(a, ServiceAction::DeliverLocalFieldInitial { .. }))
            .count(),
        1
    );

    // Disconnect all sessions -> zero accumulated history.
    reg.disconnect_session(a, &empty, &empty, &mut actions);
    reg.disconnect_session(b, &empty, &empty, &mut actions);
    reg.disconnect_session(consumer, &empty, &empty, &mut actions);
    assert!(reg.local_offers().next().is_none());
    assert!(reg.provider_periods().next().is_none());
    assert!(reg.service_incarnations().next().is_none());
    assert!(reg.service_interests().next().is_none());
    assert!(reg.registrations().is_empty());
    assert!(reg.access_tokens().is_empty());
    assert!(reg.access_children().is_empty());
}

#[test]
fn deterministic_batch_token_and_subscription_closure_order() {
    let mut reg = ServiceRegistry::new(64);
    let service = svc("demo", 0x1234);
    let p = SessionId(1);
    let c = SessionId(2);
    let contract = contract(0, &[], &[], true);
    reg.ensure_session(
        p,
        SessionRole::Local,
        BTreeMap::from([(service.clone(), contract)]),
        BTreeMap::new(),
    );
    reg.ensure_session(c, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut removed = Vec::new();
    reg.register_provide(
        HandleId(10),
        p,
        service.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();

    // One token with 3 child subscriptions -> release produces ascending HandleId order.
    reg.acquire_service_token(
        HandleId(96),
        c,
        service.clone(),
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    for (h, ev) in [(144, 0x8001), (176, 0x8002), (208, 0x8003)] {
        reg.register_subscription(
            HandleId(h),
            c,
            service.clone(),
            BTreeSet::from([ev]),
            BTreeSet::new(),
            Some(HandleId(96)),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
    }
    actions.clear();
    reg.release(c, HandleId(96), &empty, &empty, &mut actions)
        .unwrap();
    let closed: Vec<u64> = actions
        .iter()
        .filter_map(|a| match a {
            ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![144, 176, 208]);

    // Three tokens -> last provider withdrawal closes children in strictly ascending order.
    for (tok, sub, ev) in [(300, 400, 0x8001), (310, 410, 0x8002), (320, 420, 0x8003)] {
        reg.acquire_service_token(
            HandleId(tok),
            c,
            service.clone(),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
        reg.register_subscription(
            HandleId(sub),
            c,
            service.clone(),
            BTreeSet::from([ev]),
            BTreeSet::new(),
            Some(HandleId(tok)),
            &empty,
            &empty,
            &mut actions,
        )
        .unwrap();
    }
    actions.clear();
    reg.release(p, HandleId(10), &empty, &empty, &mut actions)
        .unwrap();
    let closed: Vec<u64> = actions
        .iter()
        .filter_map(|a| match a {
            ServiceAction::SubscriptionClosed { handle, .. } => Some(handle.raw()),
            _ => None,
        })
        .collect();
    assert_eq!(closed, vec![400, 410, 420]);

    // Re-providing creates a new incarnation; old invalidated tokens never revive.
    reg.register_provide(
        HandleId(500),
        p,
        service.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    for tok in [300, 310, 320] {
        assert_eq!(
            reg.validate_access_token(c, HandleId(tok)),
            Err(ServiceError::StaleServiceIncarnation)
        );
    }
}

#[test]
fn last_unsubscribe_and_immediate_resubscribe_advances_subscription_period_while_use_remains() {
    let mut reg = ServiceRegistry::new(64);
    let service = svc("remote", 0x2000);
    let user = SessionId(1);
    let sub = SessionId(2);
    let ev_groups = BTreeMap::from([(
        service.clone(),
        BTreeMap::from([
            (0x8001, BTreeSet::from([1])),
            (0x8002, BTreeSet::from([2])),
            (0x8003, BTreeSet::from([1])),
        ]),
    )]);
    reg.ensure_session(user, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    reg.ensure_session(sub, SessionRole::Local, BTreeMap::new(), ev_groups);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();

    // Keep Use alive throughout.
    reg.register(
        HandleId(1),
        user,
        RegistrationKind::Use(service.clone()),
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let interest_p1 = reg.service_interest(&service).unwrap();

    // Subscribe event 0x8001 (group 1) -> SubscriptionPeriod SP1 + GroupDemandPeriod GP1.
    let g = reg.resolve_subscription_groups(sub, &service, &BTreeSet::from([0x8001]));
    reg.register_subscription(
        HandleId(2),
        sub,
        service.clone(),
        BTreeSet::from([0x8001]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let sp1 = reg.service_subscription_period(&service).unwrap();
    let gp1 = reg.eventgroup_demand_period(&service, 1).unwrap();
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);

    // Unsubscribe last subscriber while Use remains -> RemoteInterestPeriod unchanged,
    // SubscriptionPeriod AND EventgroupDemandPeriod cleared immediately!
    reg.release(sub, HandleId(2), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.service_interest(&service), Some(interest_p1));
    assert_eq!(reg.service_subscription_period(&service), None);
    assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);

    // Immediate resubscribe -> strictly distinct SP2 and GP2!
    let g = reg.resolve_subscription_groups(sub, &service, &BTreeSet::from([0x8001]));
    reg.register_subscription(
        HandleId(3),
        sub,
        service.clone(),
        BTreeSet::from([0x8001]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let sp2 = reg.service_subscription_period(&service).unwrap();
    let gp2 = reg.eventgroup_demand_period(&service, 1).unwrap();
    assert_eq!(reg.service_interest(&service), Some(interest_p1));
    assert_ne!(sp2, sp1);
    assert_ne!(gp2, gp1);
}

#[test]
fn continuous_eventgroup_demand_distinguishes_overlap_from_zero_gap_and_handles_multi_group() {
    let mut reg = ServiceRegistry::new(64);
    let service = svc("remote", 0x2001);
    let app1 = SessionId(1);
    let app2 = SessionId(2);
    // Group 1 = {A=0x8001, C=0x8003}, Group 2 = {B=0x8002, X=0x8004}, X also in Group 1.
    let ev_groups = BTreeMap::from([(
        service.clone(),
        BTreeMap::from([
            (0x8001, BTreeSet::from([1])),
            (0x8002, BTreeSet::from([2])),
            (0x8003, BTreeSet::from([1])),
            (0x8004, BTreeSet::from([1, 2])),
        ]),
    )]);
    reg.ensure_session(app1, SessionRole::Local, BTreeMap::new(), ev_groups.clone());
    reg.ensure_session(app2, SessionRole::Local, BTreeMap::new(), ev_groups);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();

    // A -> A+C -> C while B keeps group 2 alive: group 1 demand is 1 -> 2 -> 1 (NEVER 0!).
    let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8001]));
    reg.register_subscription(
        HandleId(10),
        app1,
        service.clone(),
        BTreeSet::from([0x8001]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8002]));
    reg.register_subscription(
        HandleId(11),
        app1,
        service.clone(),
        BTreeSet::from([0x8002]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let g1_p1 = reg.eventgroup_demand_period(&service, 1).unwrap();
    let g2_p1 = reg.eventgroup_demand_period(&service, 2).unwrap();
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);

    // Subscribe C -> group 1 demand becomes 2, period UNCHANGED!
    let g = reg.resolve_subscription_groups(app1, &service, &BTreeSet::from([0x8003]));
    reg.register_subscription(
        HandleId(12),
        app1,
        service.clone(),
        BTreeSet::from([0x8003]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 2);
    assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(g1_p1));

    // Release A -> group 1 demand becomes 1, period MUST REMAIN g1_p1!
    reg.release(app1, HandleId(10), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);
    assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(g1_p1));
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

    // Now C -> empty -> A (zero gap on group 1 while group 2 stays active!).
    reg.release(app1, HandleId(12), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);
    assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

    // Immediate resubscribe on A -> strictly NEW group 1 period g1_p2; group 2 still g2_p1!
    let g = reg.resolve_subscription_groups(app2, &service, &BTreeSet::from([0x8004]));
    reg.register_subscription(
        HandleId(13),
        app2,
        service.clone(),
        BTreeSet::from([0x8004]),
        g,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let g1_p2 = reg.eventgroup_demand_period(&service, 1).unwrap();
    assert_ne!(g1_p2, g1_p1);
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 1);
    assert_eq!(reg.eventgroup_demand_count(&service, 2), 2);

    // Disconnect app2 -> group 1 drops to 0 (cleared), group 2 drops to 1 (preserved!).
    reg.disconnect_session(app2, &empty, &empty, &mut actions);
    assert_eq!(reg.eventgroup_demand_count(&service, 1), 0);
    assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
    assert_eq!(reg.eventgroup_demand_count(&service, 2), 1);
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));
}

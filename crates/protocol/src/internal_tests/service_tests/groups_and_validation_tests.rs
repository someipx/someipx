use super::super::*;
use super::{contract, svc};
use crate::id::{DomainServiceKey, HandleId, SessionId};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn field_registration_validation_is_single_authoritative_check() {
    let mut reg = ServiceRegistry::new(64);
    let s1 = svc("dom-a", 0x1000);
    let s2 = svc("dom-b", 0x1000);
    let p = SessionId(1);
    reg.ensure_session(p, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    let empty = BTreeSet::new();
    let mut actions = Vec::new();

    // Empty capability -> FieldNeedsCapability.
    assert_eq!(
        reg.validate_field_registration(
            &s1,
            1,
            FieldSpec {
                getter: None,
                setter: None,
                notifier: None,
            }
        ),
        Err(ServiceError::FieldNeedsCapability)
    );
    // Getter == Setter -> FieldIdentifiersConflict.
    assert_eq!(
        reg.validate_field_registration(
            &s1,
            1,
            FieldSpec {
                getter: Some(5),
                setter: Some(5),
                notifier: None,
            }
        ),
        Err(ServiceError::FieldIdentifiersConflict)
    );
    // Register method 10 and event 0x8010.
    reg.register(
        HandleId(1),
        p,
        RegistrationKind::Method {
            service: s1.clone(),
            method: 10,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(2),
        p,
        RegistrationKind::Event {
            service: s1.clone(),
            event: 0x8010,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert_eq!(
        reg.validate_field_registration(
            &s1,
            1,
            FieldSpec {
                getter: Some(10),
                setter: None,
                notifier: None,
            }
        ),
        Err(ServiceError::FieldIdentifiersConflict)
    );
    assert_eq!(
        reg.validate_field_registration(
            &s1,
            1,
            FieldSpec {
                getter: None,
                setter: None,
                notifier: Some(0x8010),
            }
        ),
        Err(ServiceError::FieldIdentifiersConflict)
    );
    // Valid Field registration succeeds on s1 and identically numbered Field succeeds on s2.
    let spec = FieldSpec {
        getter: Some(20),
        setter: Some(21),
        notifier: Some(0x8020),
    };
    assert_eq!(reg.validate_field_registration(&s1, 1, spec), Ok(()));
    reg.register(
        HandleId(3),
        p,
        RegistrationKind::Field {
            service: s1.clone(),
            field_id: 1,
            spec,
            initialized: true,
            has_e2e: false,
            active_setter: None,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert_eq!(
        reg.validate_field_registration(&s1, 1, spec),
        Err(ServiceError::FieldConflict)
    );
    assert_eq!(reg.validate_field_registration(&s2, 1, spec), Ok(()));
}

#[test]
fn remote_proxy_cannot_complete_local_offer_and_domains_are_isolated() {
    let mut reg = ServiceRegistry::new(64);
    let s_a = svc("dom-a", 0x1000);
    let s_b = svc("dom-b", 0x1000);
    let local_p = SessionId(1);
    let user = SessionId(2);
    let proxy = SessionId(3);
    let c = contract(1, &[1, 2], &[], false);
    reg.ensure_session(
        local_p,
        SessionRole::Local,
        BTreeMap::from([(s_a.clone(), c.clone()), (s_b.clone(), c.clone())]),
        BTreeMap::new(),
    );
    reg.ensure_session(user, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut removed = Vec::new();

    reg.register(
        HandleId(1),
        user,
        RegistrationKind::Use(s_a.clone()),
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let period = reg.service_interests()[&s_a];
    reg.ensure_session(
        proxy,
        SessionRole::RemoteProxy {
            service: s_a.clone(),
            period,
        },
        BTreeMap::from([(s_a.clone(), c)]),
        BTreeMap::new(),
    );

    // Local provides method 1 only; proxy registers method 2 and provides.
    reg.register(
        HandleId(2),
        local_p,
        RegistrationKind::Method {
            service: s_a.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_provide(
        HandleId(3),
        local_p,
        s_a.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(4),
        proxy,
        RegistrationKind::Method {
            service: s_a.clone(),
            method: 2,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_provide(
        HandleId(5),
        proxy,
        s_a.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    assert!(!reg.local_available(&s_a));

    // Domain B is completely isolated from Domain A offline/forget.
    reg.register(
        HandleId(6),
        local_p,
        RegistrationKind::Method {
            service: s_b.clone(),
            method: 1,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register(
        HandleId(7),
        local_p,
        RegistrationKind::Method {
            service: s_b.clone(),
            method: 2,
        },
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_provide(
        HandleId(8),
        local_p,
        s_b.clone(),
        &empty,
        &empty,
        &mut removed,
        &mut actions,
    )
    .unwrap();
    assert!(reg.local_available(&s_b));

    reg.forget_domain("dom-a", &empty, &empty, &mut removed, &mut actions);
    assert!(reg.local_available(&s_b));
    assert!(!reg.domain_effectively_offline("dom-b"));
}

#[test]
fn effective_event_groups_drive_unconfigured_session_demand_periods_and_reclaim_on_forget_domain() {
    let mut reg = ServiceRegistry::new(64);
    let service = svc("platform", 0x1234);
    let unconfigured = SessionId(1);
    let bystander = SessionId(2);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();
    let mut removed = Vec::new();

    // Unconfigured app attaches with empty per-session event_groups;
    // another session has a different mapping and must NOT be accidentally used.
    reg.ensure_session(
        unconfigured,
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );
    reg.ensure_session(
        bystander,
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::from([(
            service.clone(),
            BTreeMap::from([(0x8001, BTreeSet::from([99]))]),
        )]),
    );
    // Without effective_event_groups, unconfigured session resolves empty (does not borrow bystander).
    assert!(
        reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]))
            .is_empty()
    );

    // Sync authoritative platform effective_event_groups: G1={0x8001, 0x8003}, G2={0x8002}.
    let updates = reg.set_effective_event_groups(
        BTreeMap::from([(
            service.clone(),
            BTreeMap::from([
                (0x8001, BTreeSet::from([1])),
                (0x8002, BTreeSet::from([2])),
                (0x8003, BTreeSet::from([1])),
            ]),
        )]),
        &mut actions,
    );
    assert!(updates.is_empty());

    let g1 = reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]));
    let g2 = reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8002]));
    assert_eq!(g1, BTreeSet::from([1]));
    assert_eq!(g2, BTreeSet::from([2]));
    reg.register_subscription(
        HandleId(10),
        unconfigured,
        service.clone(),
        BTreeSet::from([0x8001]),
        g1,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_subscription(
        HandleId(11),
        unconfigured,
        service.clone(),
        BTreeSet::from([0x8002]),
        g2,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let g1_p1 = reg.eventgroup_demand_period(&service, 1).unwrap();
    let g2_p1 = reg.eventgroup_demand_period(&service, 2).unwrap();

    // Zero gap on group 1 while group 2 stays active -> group 1 period advances, group 2 unchanged.
    reg.release(unconfigured, HandleId(10), &empty, &empty, &mut actions)
        .unwrap();
    assert_eq!(reg.eventgroup_demand_period(&service, 1), None);
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

    let g1_again =
        reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]));
    reg.register_subscription(
        HandleId(12),
        unconfigured,
        service.clone(),
        BTreeSet::from([0x8001]),
        g1_again,
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    let g1_p2 = reg.eventgroup_demand_period(&service, 1).unwrap();
    assert_ne!(g1_p2, g1_p1);
    assert_eq!(reg.eventgroup_demand_period(&service, 2), Some(g2_p1));

    // Domain removal reclaims effective_event_groups and demand periods.
    reg.forget_domain("platform", &empty, &empty, &mut removed, &mut actions);
    assert!(reg.service_group_demand_periods(&service).is_empty());
    assert!(
        reg.resolve_subscription_groups(unconfigured, &service, &BTreeSet::from([0x8001]))
            .is_empty()
    );
}

#[test]
fn late_effective_event_groups_reconciles_live_subscriptions_and_handles_replace_and_removal() {
    let mut reg = ServiceRegistry::new(64);
    let unconfigured = SessionId(1);
    let service = DomainServiceKey::new("secure", 0x1234, 1, 1);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();

    reg.ensure_session(
        unconfigured,
        SessionRole::Local,
        BTreeMap::new(),
        BTreeMap::new(),
    );
    // Subscribe BEFORE contract arrives -> accepted with empty groups and no demand period.
    reg.register_subscription(
        HandleId(64),
        unconfigured,
        service.clone(),
        BTreeSet::from([0x8001]),
        BTreeSet::new(),
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    assert!(reg.service_group_demand_periods(&service).is_empty());
    assert_eq!(reg.group_demand_footprint(), (0, 0, 0));

    // 1. Late effective config arrives: Event 0x8001 -> groups {1, 2}.
    actions.clear();
    let updates = reg.set_effective_event_groups(
        BTreeMap::from([(
            service.clone(),
            BTreeMap::from([(0x8001, BTreeSet::from([1, 2]))]),
        )]),
        &mut actions,
    );
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].handle, HandleId(64));
    assert_eq!(updates[0].added_groups, BTreeSet::from([1, 2]));
    assert!(reg.apply_subscription_group_additions(
        updates[0].handle,
        updates[0].added_groups.clone(),
        &mut actions,
    ));
    assert!(actions.contains(&ServiceAction::ControlChanged));
    let p1_initial = reg.eventgroup_demand_period(&service, 1).unwrap();
    let p2_initial = reg.eventgroup_demand_period(&service, 2).unwrap();
    assert_eq!(reg.group_demand_footprint(), (1, "secure".len(), 2));

    // Mark handle Active over network for 0x8001.
    actions.clear();
    reg.network_subscription_status(
        &service,
        &[0x8001],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );

    // 2. Replace contract: Event 0x8001 -> groups {1, 3}.
    // Group 1 MUST preserve p1_initial; group 2 MUST end immediately; group 3 gets fresh period.
    actions.clear();
    let updates = reg.set_effective_event_groups(
        BTreeMap::from([(
            service.clone(),
            BTreeMap::from([(0x8001, BTreeSet::from([1, 3]))]),
        )]),
        &mut actions,
    );
    assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(p1_initial));
    assert_eq!(reg.eventgroup_demand_period(&service, 2), None);
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].added_groups, BTreeSet::from([3]));
    assert!(reg.apply_subscription_group_additions(
        updates[0].handle,
        updates[0].added_groups.clone(),
        &mut actions,
    ));
    assert_eq!(reg.eventgroup_demand_period(&service, 1), Some(p1_initial));
    let p3 = reg.eventgroup_demand_period(&service, 3).unwrap();
    assert_ne!(p3, p2_initial);

    // 3. Remove contract completely -> groups {1, 3} end, demand footprint drops to 0,
    // and stale Active network status transitions back to WaitingService.
    actions.clear();
    let updates = reg.set_effective_event_groups(BTreeMap::new(), &mut actions);
    assert!(updates.is_empty());
    assert!(reg.service_group_demand_periods(&service).is_empty());
    assert_eq!(reg.group_demand_footprint(), (0, 0, 0));
    assert!(actions.contains(&ServiceAction::ControlChanged));
    assert!(actions.iter().any(|a| matches!(
        a,
        ServiceAction::SubscriptionStateChanged {
            handle: HandleId(64),
            state: SubscriptionStatus::WaitingService,
            ..
        }
    )));

    // 4. Re-attach contract -> group 1 gets a brand new EventgroupDemandPeriod != p1_initial.
    actions.clear();
    let updates = reg.set_effective_event_groups(
        BTreeMap::from([(
            service.clone(),
            BTreeMap::from([(0x8001, BTreeSet::from([1]))]),
        )]),
        &mut actions,
    );
    assert!(reg.apply_subscription_group_additions(
        updates[0].handle,
        updates[0].added_groups.clone(),
        &mut actions,
    ));
    let p1_reborn = reg.eventgroup_demand_period(&service, 1).unwrap();
    assert_ne!(p1_reborn, p1_initial);
}

#[test]
fn rejected_config_expansion_excludes_handle_from_intents_status_and_delivery_until_recovered() {
    let mut reg = ServiceRegistry::new(64);
    let s1 = SessionId(1);
    let s2 = SessionId(2);
    let service = DomainServiceKey::new("secure", 0x1234, 1, 1);
    let empty = BTreeSet::new();
    let mut actions = Vec::new();

    reg.ensure_session(s1, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    reg.ensure_session(s2, SessionRole::Local, BTreeMap::new(), BTreeMap::new());
    reg.register_subscription(
        HandleId(64),
        s1,
        service.clone(),
        BTreeSet::from([0x8001]),
        BTreeSet::new(),
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();
    reg.register_subscription(
        HandleId(128),
        s2,
        service.clone(),
        BTreeSet::from([0x8001]),
        BTreeSet::new(),
        None,
        &empty,
        &empty,
        &mut actions,
    )
    .unwrap();

    let contract = BTreeMap::from([(
        service.clone(),
        BTreeMap::from([(0x8001, (1u16..=80).collect::<BTreeSet<u16>>())]),
    )]);
    actions.clear();
    let updates = reg.set_effective_event_groups(contract.clone(), &mut actions);
    assert_eq!(updates.len(), 2);
    assert_eq!(updates[0].handle, HandleId(64));
    assert_eq!(updates[1].handle, HandleId(128));

    // Admit H1 (64), reject H2 (128) due to budget exhaustion.
    assert!(reg.apply_subscription_group_additions(
        updates[0].handle,
        updates[0].added_groups.clone(),
        &mut actions,
    ));
    reg.reject_subscription_group_expansion(updates[1].handle, &mut actions);
    assert!(actions.iter().any(|a| matches!(
        a,
        ServiceAction::SubscriptionStateChanged {
            handle: HandleId(128),
            state: SubscriptionStatus::Rejected,
            ..
        }
    )));

    // subscription_intents MUST include ONLY H1 (64).
    let intents: Vec<HandleId> = reg
        .subscription_intents()
        .into_iter()
        .map(|i| i.handle)
        .collect();
    assert_eq!(intents, vec![HandleId(64)]);

    // Network Active projection MUST activate ONLY H1 (64), never H2 (128).
    actions.clear();
    reg.network_subscription_status(
        &service,
        &[0x8001],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        ServiceAction::SubscriptionStateChanged {
            handle: HandleId(64),
            state: SubscriptionStatus::Active,
            ..
        }
    )));
    assert!(!actions.iter().any(|a| matches!(
        a,
        ServiceAction::SubscriptionStateChanged {
            handle: HandleId(128),
            ..
        }
    )));

    // Network notification delivery MUST reach ONLY H1 (64).
    let recips: Vec<HandleId> = reg
        .network_notification_recipients(&service, 0x8001, None)
        .into_iter()
        .map(|r| r.handle)
        .collect();
    assert_eq!(recips, vec![HandleId(64)]);

    // Release H1 -> shared group demand drops to 0 cleanly; H2 still excluded.
    actions.clear();
    reg.release(s1, HandleId(64), &empty, &empty, &mut actions)
        .unwrap();
    assert!(reg.service_group_demand_periods(&service).is_empty());
    assert!(reg.subscription_intents().is_empty());

    // Subsequent effective config sync once capacity is free recovers H2 cleanly.
    actions.clear();
    let retry = reg.set_effective_event_groups(contract, &mut actions);
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].handle, HandleId(128));
    assert!(reg.apply_subscription_group_additions(
        retry[0].handle,
        retry[0].added_groups.clone(),
        &mut actions,
    ));
    assert!(actions.iter().any(|a| matches!(
        a,
        ServiceAction::SubscriptionStateChanged {
            handle: HandleId(128),
            state: SubscriptionStatus::WaitingService,
            ..
        }
    )));
    assert_eq!(reg.service_group_demand_periods(&service).len(), 80);
    assert_eq!(
        reg.subscription_intents()
            .into_iter()
            .map(|i| i.handle)
            .collect::<Vec<_>>(),
        vec![HandleId(128)]
    );
    actions.clear();
    reg.network_subscription_status(
        &service,
        &[0x8001],
        SubscriptionStatus::Active,
        None,
        &mut actions,
    );
    assert_eq!(
        reg.network_notification_recipients(&service, 0x8001, None)
            .into_iter()
            .map(|r| r.handle)
            .collect::<Vec<_>>(),
        vec![HandleId(128)]
    );
}

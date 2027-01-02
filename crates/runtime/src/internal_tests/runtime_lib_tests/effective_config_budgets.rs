use super::*;

#[test]
fn effective_config_expansion_shared_index_budget_and_local_to_remote_transition() {
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let make_doc = |groups: &[u16]| -> someipx_config::ConfigDocument {
        let cfg = format!(
            r#"schema_version=1
[[domains]]
name="secure"
interface="{iface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port=30280
ttl_seconds=60
groups={groups:?}
[[remote_services.events]]
id=32769
transport="udp"
groups={groups:?}
"#
        );
        someipx_config::ConfigDocument::parse("test", &cfg).unwrap()
    };
    let make_effective = |groups: &[u16]| -> someipx_config::EffectiveConfig {
        let mut store = someipx_config::ConfigStore::new();
        if !groups.is_empty() {
            store.attach("cfg", vec![make_doc(groups)]).unwrap();
        }
        store.effective().clone()
    };
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let invoke_handle = |rt: &Runtime,
                         s: &SessionHandle,
                         rx: &mut crate::RuntimeReceiver,
                         id: u64,
                         command: Command|
     -> Result<u64, Error> {
        rt.handle(
            s,
            Request {
                id,
                session: Some(s.session()),
                command,
            },
        );
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Result { id: rid, result } = msg
                && rid == id
            {
                return match result {
                    Ok(Reply::Handle { handle }) => Ok(handle),
                    Ok(other) => panic!("unexpected reply: {other:?}"),
                    Err(e) => Err(e),
                };
            }
        }
        panic!("missing reply for {id}")
    };
    let invoke_ok = |rt: &Runtime,
                     s: &SessionHandle,
                     rx: &mut crate::RuntimeReceiver,
                     id: u64,
                     command: Command| {
        rt.handle(
            s,
            Request {
                id,
                session: Some(s.session()),
                command,
            },
        );
        while let Ok(msg) = rx.try_recv() {
            if let ServerMessage::Result { id: rid, result } = msg
                && rid == id
            {
                result.unwrap();
                return;
            }
        }
        panic!("missing reply for {id}")
    };
    let used = |rt: &Runtime| -> u64 {
        let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
            panic!()
        };
        value["capacity"]["registry_bytes_used"].as_u64().unwrap()
    };

    // 1. 8 KiB budget admits 1-group subscription cleanly and rejects 128- and 1024-group subscriptions.
    for count in [1u16, 128, 1024] {
        let groups: Vec<u16> = (1..=count).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx, mut rx) = crate::runtime_channel(32);
        let s = rt.attach_configured("app".into(), tx, &doc).unwrap();
        let _use_h = invoke_handle(
            &rt,
            &s,
            &mut rx,
            1,
            Command::Use {
                service: svc.clone(),
            },
        )
        .unwrap();
        let base = used(&rt);
        let res = invoke_handle(
            &rt,
            &s,
            &mut rx,
            2,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        );
        if count == 1 {
            let h = res.unwrap();
            assert_eq!(rt.service_group_demand_periods(&svc).len(), 1);
            assert!(used(&rt) > base);
            invoke_ok(&rt, &s, &mut rx, 3, Command::Release { handle: h });
            assert_eq!(used(&rt), base);
            assert!(rt.service_group_demand_periods(&svc).is_empty());
        } else {
            assert!(matches!(
                res,
                Err(Error {
                    code: ErrorCode::ResourceExhausted,
                    resource_cause: Some(ResourceCause::SingleItemTooLarge),
                    ..
                })
            ));
            assert_eq!(used(&rt), base);
            assert!(rt.service_group_demand_periods(&svc).is_empty());
        }
        rt.disconnect(&s);
        assert_eq!(used(&rt), 0);
    }

    // 2. Late effective config expansion hitting 8 KiB budget keeps handle & billing consistent.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx, mut rx) = crate::runtime_channel(32);
        let s = rt.attach("unconfigured".into(), tx).unwrap();
        let h = invoke_handle(
            &rt,
            &s,
            &mut rx,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let before_expand = used(&rt);
        assert!(rt.service_group_demand_periods(&svc).is_empty());

        let huge_groups: Vec<u16> = (1..=1024).collect();
        let err = rt
            .sync_effective_event_groups(&make_effective(&huge_groups))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
        assert_eq!(used(&rt), before_expand);
        assert!(rt.service_group_demand_periods(&svc).is_empty());

        // Small contract expansion succeeds, then replacement preserves group 1, then removal reclaims all.
        rt.sync_effective_event_groups(&make_effective(&[1, 2]))
            .unwrap();
        let p1 = rt.service_group_demand_periods(&svc)[&1];
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 2);
        assert!(used(&rt) > before_expand);

        rt.sync_effective_event_groups(&make_effective(&[1, 3]))
            .unwrap();
        let periods_after_replace = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_after_replace.get(&1), Some(&p1));
        assert!(!periods_after_replace.contains_key(&2));
        assert!(periods_after_replace.contains_key(&3));

        rt.sync_effective_event_groups(&make_effective(&[]))
            .unwrap();
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        assert_eq!(used(&rt), before_expand);

        invoke_ok(&rt, &s, &mut rx, 2, Command::Release { handle: h });
        assert_eq!(used(&rt), 0);
        rt.disconnect(&s);
    }

    // 3. Shared group demand index budget is owned by group lifecycle (not bound to 1st subscriber)
    // and survives releasing the 1st subscriber before disconnecting the 2nd.
    {
        let groups: Vec<u16> = (1..=128).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 256 * 1024,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (tx1, mut rx1) = crate::runtime_channel(32);
        let (tx2, mut rx2) = crate::runtime_channel(32);
        let s1 = rt.attach_configured("c1".into(), tx1, &doc).unwrap();
        let s2 = rt.attach_configured("c2".into(), tx2, &doc).unwrap();
        let h1 = invoke_handle(
            &rt,
            &s1,
            &mut rx1,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let after_first = used(&rt);
        let periods_first = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_first.len(), 128);

        let h2 = invoke_handle(
            &rt,
            &s2,
            &mut rx2,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        let after_second = used(&rt);
        let second_handle_only = after_second - after_first;
        // Second subscriber pays only its own handle metadata + BTreeSet<u16>, NOT a duplicate shared index!
        assert!(second_handle_only < after_first);

        // Release 1st subscriber FIRST -> only 1st handle metadata is freed; shared index & periods remain intact!
        invoke_ok(&rt, &s1, &mut rx1, 2, Command::Release { handle: h1 });
        assert_eq!(used(&rt), after_first);
        assert_eq!(rt.service_group_demand_periods(&svc), periods_first);

        // Disconnect 2nd subscriber -> both 2nd handle and shared index are reclaimed cleanly.
        let _ = h2;
        rt.disconnect(&s2);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&s1);
    }

    // 4. Local-to-remote transition assigns EventgroupDemandPeriods inline without extra quota consumption.
    {
        let groups: Vec<u16> = (1..=64).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 256 * 1024,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let (ptx, mut prx) = crate::runtime_channel(32);
        let (ctx, mut crx) = crate::runtime_channel(32);
        let prov = rt.attach("provider".into(), ptx).unwrap();
        let cons = rt.attach_configured("consumer".into(), ctx, &doc).unwrap();
        let provide_h = invoke_handle(
            &rt,
            &prov,
            &mut prx,
            1,
            Command::Provide {
                service: svc.clone(),
            },
        )
        .unwrap();
        let _event_h = invoke_handle(
            &rt,
            &prov,
            &mut prx,
            2,
            Command::RegisterEvent {
                service: svc.clone(),
                event: 32769,
            },
        )
        .unwrap();
        let sub_h = invoke_handle(
            &rt,
            &cons,
            &mut crx,
            1,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        // Locally offered -> no remote demand periods yet, but group demand index is already budgeted.
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        let used_with_provider = used(&rt);

        // Provider withdraws -> service becomes remote and all 64 groups receive fresh periods with zero extra charge.
        invoke_ok(
            &rt,
            &prov,
            &mut prx,
            3,
            Command::Release { handle: provide_h },
        );
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 64);
        assert!(used(&rt) < used_with_provider);

        invoke_ok(&rt, &cons, &mut crx, 2, Command::Release { handle: sub_h });
        rt.disconnect(&prov);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&cons);
    }
}

#[test]
fn partial_effective_config_expansion_isolates_rejected_consumer_and_recovers_after_capacity_frees()
{
    let iface = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let groups: Vec<u16> = (1..=80).collect();
    let cfg = format!(
        r#"schema_version=1
[[domains]]
name="secure"
interface="{iface}"
address="127.0.0.1"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port=30280
ttl_seconds=60
groups={groups:?}
[[remote_services.events]]
id=32769
transport="udp"
groups={groups:?}
"#
    );
    let doc = someipx_config::ConfigDocument::parse("test", &cfg).unwrap();
    let mut store = someipx_config::ConfigStore::new();
    store.attach("cfg", vec![doc]).unwrap();
    let effective = store.effective().clone();
    let svc = ServiceKey {
        domain: "secure".into(),
        service_id: 4660,
        instance_id: 1,
        major: 1,
    };
    let used = |rt: &Runtime| -> u64 {
        let Reply::Snapshot { value } = rt.observer_snapshot(1).unwrap() else {
            panic!()
        };
        value["capacity"]["registry_bytes_used"].as_u64().unwrap()
    };

    // 1. Tight 8 KiB budget: first app expands (80 groups), second app is budget-rejected,
    // receives Rejected (never Active or Notification), and recovers after first app releases.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 8192,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let mut apps = Vec::new();
        for name in ["one", "two"] {
            let (tx, mut rx) = crate::runtime_channel(32);
            let s = rt.attach(name.into(), tx).unwrap();
            let mut sub = 0;
            for (id, cmd) in [
                (
                    1,
                    Command::Use {
                        service: svc.clone(),
                    },
                ),
                (
                    2,
                    Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                ),
            ] {
                rt.handle(
                    &s,
                    Request {
                        id,
                        session: Some(s.session()),
                        command: cmd,
                    },
                );
                while let Ok(m) = rx.try_recv() {
                    if let ServerMessage::Result {
                        id: 2,
                        result: Ok(Reply::Handle { handle }),
                    } = m
                    {
                        sub = handle;
                    }
                }
            }
            apps.push((s, rx, sub));
        }
        let err = rt.sync_effective_event_groups(&effective).unwrap_err();
        assert!(rt.global.registry_quota.rejections.has_active());
        assert!(!rt.global.calls_quota.rejections.has_active());
        assert_eq!(err.code, ErrorCode::ResourceExhausted);
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 80);

        let intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(intents, std::collections::BTreeSet::from([apps[0].2]));

        rt.network_subscription_status(&svc, &[32769], SubscriptionState::Active, Some(&intents));
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![42].into(), None);

        let drain_events = |rx: &mut crate::RuntimeReceiver| -> (Vec<SubscriptionState>, usize) {
            let mut states = Vec::new();
            let mut notifs = 0;
            while let Ok(m) = rx.try_recv() {
                match m {
                    ServerMessage::Event(Event::Subscription { state, .. }) => states.push(state),
                    ServerMessage::Event(Event::Notification { .. }) => notifs += 1,
                    _ => {}
                }
            }
            (states, notifs)
        };
        let (s1, n1) = drain_events(&mut apps[0].1);
        let (s2, n2) = drain_events(&mut apps[1].1);
        assert!(s1.contains(&SubscriptionState::Active));
        assert_eq!(n1, 1);
        assert_eq!(s2, vec![SubscriptionState::Rejected]);
        assert_eq!(n2, 0);

        // Release app 1 -> demand drops to 0 and frees registry budget; re-syncing effective
        // config cleanly recovers app 2 (Rejected -> WaitingService -> Active + Notification).
        let h1 = apps[0].2;
        rt.handle(
            &apps[0].0,
            Request {
                id: 3,
                session: Some(apps[0].0.session()),
                command: Command::Release { handle: h1 },
            },
        );
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.sync_effective_event_groups(&effective).unwrap();
        assert!(!rt.global.registry_quota.rejections.has_active());
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 80);
        let recovered_intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(
            recovered_intents,
            std::collections::BTreeSet::from([apps[1].2])
        );
        rt.network_subscription_status(
            &svc,
            &[32769],
            SubscriptionState::Active,
            Some(&recovered_intents),
        );
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![99].into(), None);
        let (s2_rec, n2_rec) = drain_events(&mut apps[1].1);
        assert!(s2_rec.contains(&SubscriptionState::WaitingService));
        assert!(s2_rec.contains(&SubscriptionState::Active));
        assert_eq!(n2_rec, 1);

        for (s, _, _) in apps {
            rt.disconnect(&s);
        }
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
    }

    // 2. Ample 16 KiB budget: both consumers expand, both receive Active + Notification,
    // and releasing consumer 1 preserves all 80 demand periods and consumer 2 delivery.
    {
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                registry_quota_bytes: 16384,
                quota_chunk_bytes: 128,
                ..RuntimeConfig::default()
            },
        );
        let mut apps = Vec::new();
        for name in ["one", "two"] {
            let (tx, mut rx) = crate::runtime_channel(32);
            let s = rt.attach(name.into(), tx).unwrap();
            let mut sub = 0;
            for (id, cmd) in [
                (
                    1,
                    Command::Use {
                        service: svc.clone(),
                    },
                ),
                (
                    2,
                    Command::Subscribe {
                        service: svc.clone(),
                        events: vec![32769],
                    },
                ),
            ] {
                rt.handle(
                    &s,
                    Request {
                        id,
                        session: Some(s.session()),
                        command: cmd,
                    },
                );
                while let Ok(m) = rx.try_recv() {
                    if let ServerMessage::Result {
                        id: 2,
                        result: Ok(Reply::Handle { handle }),
                    } = m
                    {
                        sub = handle;
                    }
                }
            }
            apps.push((s, rx, sub));
        }
        rt.sync_effective_event_groups(&effective).unwrap();
        let periods = rt.service_group_demand_periods(&svc);
        assert_eq!(periods.len(), 80);
        let intents: std::collections::BTreeSet<u64> = rt
            .subscription_intents()
            .into_iter()
            .filter(|(_, s, evs)| s == &svc && evs.contains(&32769))
            .map(|(h, _, _)| h)
            .collect();
        assert_eq!(
            intents,
            std::collections::BTreeSet::from([apps[0].2, apps[1].2])
        );
        rt.network_subscription_status(&svc, &[32769], SubscriptionState::Active, Some(&intents));
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![42].into(), None);
        for (_, rx, _) in &mut apps {
            let mut got = 0;
            while let Ok(m) = rx.try_recv() {
                if matches!(m, ServerMessage::Event(Event::Notification { .. })) {
                    got += 1;
                }
            }
            assert_eq!(got, 1);
        }
        // Release consumer 1 -> periods unchanged, consumer 2 continues receiving notifications!
        let h1 = apps[0].2;
        rt.handle(
            &apps[0].0,
            Request {
                id: 3,
                session: Some(apps[0].0.session()),
                command: Command::Release { handle: h1 },
            },
        );
        assert_eq!(rt.service_group_demand_periods(&svc), periods);
        rt.deliver_network_notification(svc.clone(), 32769, None, vec![77].into(), None);
        let mut got2 = 0;
        while let Ok(m) = apps[1].1.try_recv() {
            if matches!(m, ServerMessage::Event(Event::Notification { .. })) {
                got2 += 1;
            }
        }
        assert_eq!(got2, 1);

        for (s, _, _) in apps {
            rt.disconnect(&s);
        }
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
    }
}

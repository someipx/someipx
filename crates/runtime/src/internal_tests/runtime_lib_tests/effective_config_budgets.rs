use super::*;

#[test]
fn effective_config_expansion_shared_index_and_local_to_remote_transition() {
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
    let make_effective = |groups: &[u16]| -> std::sync::Arc<someipx_config::EffectiveConfig> {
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
        value["capacity"]["registrations_used"].as_u64().unwrap()
    };

    // 1. Registration count ceiling admits within cap and rejects excess cleanly.
    for count in [1u16, 128, 1024] {
        let groups: Vec<u16> = (1..=count).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::with_config(
            1,
            RuntimeConfig {
                max_registrations: 2,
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
        assert_eq!(base, 1);
        let h = invoke_handle(
            &rt,
            &s,
            &mut rx,
            2,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        )
        .unwrap();
        assert_eq!(
            rt.service_group_demand_periods(&svc).len(),
            usize::from(count)
        );
        assert_eq!(used(&rt), base + 1);
        let extra = invoke_handle(
            &rt,
            &s,
            &mut rx,
            3,
            Command::Subscribe {
                service: svc.clone(),
                events: vec![32769],
            },
        );
        assert!(matches!(
            extra,
            Err(Error {
                code: ErrorCode::ResourceExhausted,
                resource_cause: Some(ResourceCause::ItemsExhausted),
                ..
            })
        ));
        invoke_ok(&rt, &s, &mut rx, 4, Command::Release { handle: h });
        assert_eq!(used(&rt), base);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&s);
        assert_eq!(used(&rt), 0);
    }

    // 2. Late effective config expansion, replacement, and removal update demand periods atomically.
    {
        let rt = Runtime::new(1);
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
        assert_eq!(used(&rt), 1);
        assert!(rt.service_group_demand_periods(&svc).is_empty());

        rt.sync_effective_event_groups(&make_effective(&[1, 2]))
            .unwrap();
        let p1 = rt.service_group_demand_periods(&svc)[&1];
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 2);

        rt.sync_effective_event_groups(&make_effective(&[1, 3]))
            .unwrap();
        let periods_after_replace = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_after_replace.get(&1), Some(&p1));
        assert!(!periods_after_replace.contains_key(&2));
        assert!(periods_after_replace.contains_key(&3));

        rt.sync_effective_event_groups(&make_effective(&[]))
            .unwrap();
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        assert_eq!(used(&rt), 1);

        invoke_ok(&rt, &s, &mut rx, 2, Command::Release { handle: h });
        assert_eq!(used(&rt), 0);
        rt.disconnect(&s);
    }

    // 3. Shared group demand index survives releasing the 1st subscriber before disconnecting the 2nd.
    {
        let groups: Vec<u16> = (1..=128).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::new(1);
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
        let periods_first = rt.service_group_demand_periods(&svc);
        assert_eq!(periods_first.len(), 128);
        assert_eq!(used(&rt), 1);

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
        assert_eq!(used(&rt), 2);

        invoke_ok(&rt, &s1, &mut rx1, 2, Command::Release { handle: h1 });
        assert_eq!(used(&rt), 1);
        assert_eq!(rt.service_group_demand_periods(&svc), periods_first);

        let _ = h2;
        rt.disconnect(&s2);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&s1);
    }

    // 4. Local-to-remote transition assigns EventgroupDemandPeriods cleanly without leaking handles.
    {
        let groups: Vec<u16> = (1..=64).collect();
        let doc = make_doc(&groups);
        let rt = Runtime::new(1);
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
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        assert_eq!(used(&rt), 3);

        invoke_ok(
            &rt,
            &prov,
            &mut prx,
            3,
            Command::Release { handle: provide_h },
        );
        assert_eq!(rt.service_group_demand_periods(&svc).len(), 64);
        assert_eq!(used(&rt), 2);

        invoke_ok(&rt, &cons, &mut crx, 2, Command::Release { handle: sub_h });
        rt.disconnect(&prov);
        assert_eq!(used(&rt), 0);
        assert!(rt.service_group_demand_periods(&svc).is_empty());
        rt.disconnect(&cons);
    }
}

#[test]
fn effective_config_expansion_activates_multiple_consumers_and_preserves_periods_on_release() {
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
        value["capacity"]["registrations_used"].as_u64().unwrap()
    };

    let rt = Runtime::new(1);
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
    rt.deliver_network_notification(svc.clone(), 32769, None, vec![7].into(), None);
    let mut c2_got = 0;
    while let Ok(m) = apps[1].1.try_recv() {
        if matches!(m, ServerMessage::Event(Event::Notification { .. })) {
            c2_got += 1;
        }
    }
    assert_eq!(c2_got, 1);
    for (s, _, _) in apps {
        rt.disconnect(&s);
    }
    assert_eq!(used(&rt), 0);
    assert!(rt.service_group_demand_periods(&svc).is_empty());
}

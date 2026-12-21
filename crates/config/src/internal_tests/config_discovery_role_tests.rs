use super::*;
#[test]
fn omitted_client_timings_are_passive_and_subscribe_without_delay() {
    let document = ConfigDocument::parse("passive", DOMAIN).unwrap();
    let sd = document.domains[0].discovery.as_ref().unwrap();
    assert!(sd.find.is_none());
    assert_eq!(sd.subscription.request_response_min_ms, 0);
    assert_eq!(sd.subscription.request_response_max_ms, 0);
    ConfigStore::new()
        .attach("passive", vec![document])
        .unwrap();
    let document =
        ConfigDocument::parse("active", &format!("{DOMAIN}[domains.discovery.find]\n")).unwrap();
    let timing = document.domains[0]
        .discovery
        .as_ref()
        .unwrap()
        .find
        .as_ref()
        .unwrap();
    assert_eq!(timing, &FindTiming::default());
    ConfigStore::new().attach("active", vec![document]).unwrap();
}
const DOMAIN: &str = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.discovery]\nlocal_port=30490\ntarget='239.255.43.11:30490'\n";
#[test]
fn offer_overrides_validate_and_merge_by_effective_value() {
    let domain = format!(
        "{DOMAIN}[domains.discovery.offer]\ninitial_delay_min_ms=300\ninitial_delay_max_ms=900\nrepetitions=7\ncyclic_offer_ms=4000\n"
    );
    let service = "[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\nttl_seconds=4\n[services.offer_timing]\ninitial_delay_min_ms=600\n";
    let text = format!("{domain}{service}");
    let doc = |name, text: &str| ConfigDocument::parse(name, text).unwrap();
    let mut store = ConfigStore::new();
    store.attach("first", vec![doc("partial", &text)]).unwrap();
    store
        .attach(
            "second",
            vec![doc("explicit", &format!("{text}repetitions=7\n"))],
        )
        .unwrap();
    let timing = &store
        .effective()
        .services
        .values()
        .next()
        .unwrap()
        .offer_timing;
    assert_eq!(
        (
            timing.initial_delay_min_ms,
            timing.initial_delay_max_ms,
            timing.repetitions,
            timing.repetition_base_ms
        ),
        (600, 900, 7, OfferTiming::default().repetition_base_ms)
    );
    for (invalid, field) in [
        (text.replace("=600", "=901"), "offer_timing"),
        (
            text.replace("ttl_seconds=4", "ttl_seconds=3"),
            "ttl_seconds",
        ),
        (format!("{text}repetitions=17\n"), "offer_timing"),
    ] {
        let error = ConfigStore::new()
            .attach("invalid", vec![doc("invalid", &invalid)])
            .unwrap_err();
        assert!(error.field.ends_with(field), "{error}");
    }
}
#[test]
fn role_policies_are_independent_and_service_override_is_offer_only() {
    let text = format!(
        "{DOMAIN}[domains.discovery.find]\ninitial_delay_min_ms=700\ninitial_delay_max_ms=700\n[domains.discovery.offer]\ncyclic_offer_ms=400\n[domains.discovery.subscription]\nretry_delay_ms=900\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\nudp_port=30500\n[services.offer_timing]\ncyclic_offer_ms=800\n"
    );
    let doc = ConfigDocument::parse("roles", &text).unwrap();
    let sd = doc.domains[0].discovery.as_ref().unwrap();
    assert_eq!(sd.find.as_ref().unwrap().initial_delay_min_ms, 700);
    assert_eq!(sd.offer.cyclic_offer_ms, 400);
    assert_eq!(sd.subscription.retry_delay_ms, 900);
    assert_eq!(
        doc.services[0]
            .offer_timing
            .as_ref()
            .unwrap()
            .cyclic_offer_ms,
        Some(800)
    );
    ConfigStore::default().attach("roles", vec![doc]).unwrap();
    // No flat or mixed-role configuration remains accepted.
    for field in [
        "cyclic_offer_ms=100",
        "initial_delay_min_ms=1",
        "retry_max=2",
    ] {
        assert!(ConfigDocument::parse("flat", &format!("{DOMAIN}{field}\n")).is_err());
    }
    for table in ["find", "subscription"] {
        assert!(
            ConfigDocument::parse(
                "wrong-role",
                &format!("{DOMAIN}[domains.discovery.{table}]\ncyclic_offer_ms=100\n")
            )
            .is_err()
        );
    }
    assert!(
        ConfigDocument::parse(
            "removed",
            &text.replace("services.offer_timing", "services.discovery_timing")
        )
        .is_err()
    );
}

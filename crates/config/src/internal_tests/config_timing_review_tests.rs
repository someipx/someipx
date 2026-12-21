use super::*;
#[test]
fn discovery_ranges_reject_inverted_bounds_and_removed_fixed_delay() {
    let base = "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[domains.discovery]\nlocal_port=30490\ntarget='224.244.224.245:30490'\n";
    let validate = |text: String| {
        let doc = ConfigDocument::parse("range", &text)?;
        let mut store = ConfigStore::default();
        store.attach("range", vec![doc])
    };
    assert!(validate(format!("{base}[domains.discovery.offer]\ninitial_delay_min_ms=40\ninitial_delay_max_ms=50\nrequest_response_min_ms=10\nrequest_response_max_ms=20\n")).is_ok());
    assert!(
        validate(format!(
            "{base}[domains.discovery.find]\ninitial_delay_min_ms=60\ninitial_delay_max_ms=50\n"
        ))
        .is_err()
    );
    assert!(
        validate(format!(
            "{base}[domains.discovery.subscription]\nrequest_response_min_ms=21\nrequest_response_max_ms=20\n"
        ))
        .is_err()
    );
    assert!(ConfigDocument::parse("old", &format!("{base}initial_delay_ms=0\n")).is_err());
}

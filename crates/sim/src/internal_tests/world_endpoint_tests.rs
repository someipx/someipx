use super::types::{UDP_RETIRED_LIFETIME_US, UdpEndpoint};
use someipx_protocol::time::{MonoDuration, MonoTime};

#[test]
fn rotation_is_atomic_until_quarantine_expires() {
    let mut endpoint = UdpEndpoint::new();
    let start = MonoTime::from_micros(1);
    let expiry = start.saturating_add(MonoDuration::from_micros(UDP_RETIRED_LIFETIME_US));
    for _ in 0..32 {
        endpoint.rotate(start).unwrap();
    }
    let lease = (endpoint.port, endpoint.client_id);
    assert_eq!(endpoint.association.retired_count(), 32);
    assert_eq!(
        endpoint.rotate(MonoTime::from_micros(expiry.as_micros() - 1)),
        Err("retired_transport_quota")
    );
    assert!(endpoint.rotation_pending);
    assert_eq!((endpoint.port, endpoint.client_id), lease);
    assert!(endpoint.ids.allocate_at(lease.1, lease.1, start).is_err());
    endpoint.rotate(expiry).unwrap();
    assert!(!endpoint.rotation_pending);
    assert_eq!(endpoint.client_id, 0x100);
    assert_eq!(endpoint.association.retired_count(), 1);
    endpoint.reclaim(expiry.saturating_add(MonoDuration::from_micros(UDP_RETIRED_LIFETIME_US)));
    assert_eq!(endpoint.association.retired_count(), 0);
}

#[test]
fn id_exhaustion_keeps_old_lease_reserved_without_retiring_it_twice() {
    let now = MonoTime::ZERO;
    let mut endpoint = UdpEndpoint::new();
    for id in 0x101..=0x1ff {
        assert_eq!(endpoint.ids.allocate_at(id, id, now), Ok(id));
    }
    for _ in 0..2 {
        assert_eq!(endpoint.rotate(now), Err("client_id_exhausted"));
        assert!(endpoint.rotation_pending);
        assert_eq!(endpoint.association.retired_count(), 0);
        assert!(endpoint.ids.allocate_at(0x100, 0x100, now).is_err());
    }
    endpoint.ids.release_at(0x1ff, None, now);
    endpoint.rotate(now).unwrap();
    assert_eq!(endpoint.client_id, 0x1ff);
    assert_eq!(endpoint.association.retired_count(), 1);
}

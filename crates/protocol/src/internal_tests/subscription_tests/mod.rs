mod consumer_tests;
mod provider_and_cache_tests;

use super::*;
use crate::id::ProviderTransport;
use std::collections::BTreeSet;

fn mixed_members() -> Vec<EventMemberSpec> {
    vec![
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
            is_field_notifier: true,
        },
        EventMemberSpec {
            id: 0x8003,
            transport: ProviderTransport::Udp,
            groups: BTreeSet::from([2]),
            is_field_notifier: false,
        },
    ]
}

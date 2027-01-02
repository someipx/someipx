mod groups_and_validation_tests;
mod lifecycle_tests;

use super::*;
use crate::id::DomainServiceKey;

fn svc(domain: &str, id: u16) -> DomainServiceKey {
    DomainServiceKey::new(domain, id, 1, 1)
}

fn contract(
    minor: u32,
    methods: &[u16],
    fields: &[FieldSpec],
    ordinary_events: bool,
) -> DeclaredServiceContract {
    DeclaredServiceContract {
        minor,
        required_methods: methods.iter().copied().collect(),
        required_fields: fields.iter().copied().collect(),
        has_ordinary_events: ordinary_events,
        has_any_events: ordinary_events || fields.iter().any(|f| f.notifier.is_some()),
    }
}

use super::*;
fn service() -> ServiceKey {
    ServiceKey {
        domain: "d".into(),
        service_id: 1,
        instance_id: 1,
        major: 1,
    }
}

mod call_budget;
mod publication_budget;
mod registration_budget;

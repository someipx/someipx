use super::*;

pub(super) fn doc(source: &str, port: u16) -> ConfigDocument {
    ConfigDocument::parse(
        source,
        &format!(
            "schema_version=1\n[[domains]]\nname='d'\ninterface='lo0'\naddress='127.0.0.1'\n[[services]]\nudp_port={port}\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n"
        ),
    )
    .unwrap()
}

mod policies_and_limits;
mod services_and_discovery;
mod store_and_io;

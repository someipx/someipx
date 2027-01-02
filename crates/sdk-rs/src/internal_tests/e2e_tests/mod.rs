#![allow(unused_imports)]
use super::*;
use someipx_config::ConfigDocument;
use someipx_ipc::RequestOrigin;
use someipx_wire::e2e::{ProfileCheckStatus, SmState};

const SM_TOML: &str = "state_machine={window_size_valid=3,window_size_init=2,window_size_invalid=2,min_ok_state_valid=1,min_ok_state_init=1,min_ok_state_invalid=1,max_error_state_init=0,max_error_state_valid=0,max_error_state_invalid=0}";

fn service_id() -> ServiceId {
    ServiceId {
        service_id: 0x1234,
        instance_id: 1,
        major: 1,
        minor: 0,
    }
}

fn contract(toml: &str, remote: bool) -> ServiceContract {
    let doc = ConfigDocument::parse("e2e-test.toml", toml).unwrap();
    if remote {
        doc.remote_services[0].contract.clone()
    } else {
        doc.services[0].contract.clone()
    }
}

fn member_cfg(iface: &ServiceContract, id: u16) -> Arc<E2eConfig> {
    Arc::new(iface.member_e2e(id).unwrap().clone())
}

fn sample_contract(
    profile: &str,
    source_id: Option<u32>,
    remote: bool,
    on_error: &str,
) -> ServiceContract {
    let role = if remote {
        "remote_services"
    } else {
        "services"
    };
    let addr = if remote {
        "address = '127.0.0.1'\n"
    } else {
        ""
    };
    let src = source_id.map_or(String::new(), |s| format!(", source_id = {s}"));
    let min_bits = match profile {
        "p04" => 160,
        "p04m" => 128,
        "p07" => 224,
        "p07m" => 192,
        _ => 160,
    };
    let max_bits = min_bits + 8 * 16;
    let text = format!(
        "schema_version = 1\n\
        [[domains]]\nname = 'local'\ninterface = 'lo'\naddress = '127.0.0.1'\n\
        [[{role}]]\ndomain = 'local'\nservice_id = 4660\ninstance_id = 1\nmajor = 1\nudp_port = 30500\n{addr}\
        groups = [1]\n\
        [[{role}.methods]]\nid = 1\ntransport = 'udp'\n\
        e2e = {{ profile = '{profile}', data_id = 77, min_data_length = {min_bits}, max_data_length = {max_bits}, max_delta_counter = 2, on_error = '{on_error}', {SM_TOML}{src} }}\n\
        [[{role}.methods]]\nid = 2\ntransport = 'udp'\nfire_and_forget = true\n\
        e2e = {{ profile = '{profile}', data_id = 78, min_data_length = {min_bits}, max_data_length = {max_bits}, max_delta_counter = 2, on_error = '{on_error}', {SM_TOML}{src} }}\n\
        [[{role}.events]]\nid = 0x8001\ntransport = 'udp'\ngroups = [1]\n\
        e2e = {{ profile = 'p04', data_id = 79, min_data_length = 160, max_data_length = 288, max_delta_counter = 2, {SM_TOML} }}\n"
    );
    contract(&text, remote)
}

mod profiles_and_fields;
mod wire_and_direct;

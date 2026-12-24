#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_wire::protocol::{message_type, return_code};
use someipx_wire::{Message, sd};

fuzz_target!(|data: &[u8]| {
    let message = Message {
        service_id: sd::SERVICE_ID,
        method_id: sd::METHOD_ID,
        client_id: 0,
        session_id: 1,
        interface_version: sd::INTERFACE_VERSION,
        message_type: message_type::NOTIFICATION,
        return_code: return_code::OK,
        payload: data.to_vec().into(),
    };
    if let Ok(packet) = sd::Packet::decode(&message, 128, 256) {
        for option in &packet.options {
            let _ = option.endpoint();
            let _ = option.configuration_items();
        }
        let _ = packet.encode(1);
    }
});

//! SOME/IP wire assignments (AUTOSAR Foundation R24-11).
//! Keep raw octets representable for validation, reserved values and malformed-input tests.
//! Call sites use semantic names; only this module owns assigned numeric values.
pub const HEADER_BYTES: usize = 16;
pub const LENGTH_FIELD_OVERHEAD: usize = 8;
pub const PROTOCOL_VERSION: u8 = 1;

pub mod message_type {
    pub const REQUEST: u8 = 0x00;
    pub const REQUEST_NO_RETURN: u8 = 0x01;
    pub const NOTIFICATION: u8 = 0x02;
    pub const RESPONSE: u8 = 0x80;
    pub const ERROR: u8 = 0x81;
    pub const TP_FLAG: u8 = 0x20;
}
pub mod return_code {
    pub const OK: u8 = 0x00;
    pub const NOT_OK: u8 = 0x01;
    pub const UNKNOWN_SERVICE: u8 = 0x02;
    pub const UNKNOWN_METHOD: u8 = 0x03;
    pub const NOT_READY: u8 = 0x04;
    pub const NOT_REACHABLE: u8 = 0x05;
    pub const TIMEOUT: u8 = 0x06;
    pub const WRONG_PROTOCOL_VERSION: u8 = 0x07;
    pub const WRONG_INTERFACE_VERSION: u8 = 0x08;
    pub const MALFORMED_MESSAGE: u8 = 0x09;
    pub const WRONG_MESSAGE_TYPE: u8 = 0x0a;
    pub const E2E_REPEATED: u8 = 0x0b;
    pub const E2E_WRONG_SEQUENCE: u8 = 0x0c;
    pub const E2E: u8 = 0x0d;
    pub const E2E_NOT_AVAILABLE: u8 = 0x0e;
    pub const E2E_NO_NEW_DATA: u8 = 0x0f;
}
pub mod ip_protocol {
    pub const TCP: u8 = 6;
    pub const UDP: u8 = 17;
}

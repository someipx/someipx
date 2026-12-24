#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_ipc::{MAX_FRAME, Request, ServerMessage, read_frame};
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    let mut req_reader = Cursor::new(data);
    let _ = read_frame::<Request>(&mut req_reader, MAX_FRAME);
    let mut msg_reader = Cursor::new(data);
    let _ = read_frame::<ServerMessage>(&mut msg_reader, MAX_FRAME);
});

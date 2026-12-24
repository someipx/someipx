#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_wire::{Message, Reassembler, ReceiveReturnCode};

fuzz_target!(|data: &[u8]| {
    let mut reassembler: Reassembler<u16> = Reassembler::new(16 * 1024, 16, 100);
    let mut cursor = data;
    let mut now = 0u64;
    while cursor.len() >= 4 {
        let peer = u16::from_be_bytes([cursor[0], cursor[1]]);
        let len = usize::from(u16::from_be_bytes([cursor[2], cursor[3]]))
            .min(cursor.len().saturating_sub(4));
        let frame = &cursor[4..4 + len];
        cursor = &cursor[4 + len..];
        if let Ok(message) = Message::decode(frame, 16 * 1024, ReceiveReturnCode::Low6Bits) {
            let _ = reassembler.push(peer, message, now);
        }
        now = now.saturating_add(15);
        reassembler.expire(now);
    }
    reassembler.expire(now.saturating_add(10_000));
    assert_eq!(reassembler.usage(), (0, 0));
});

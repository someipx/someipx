#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_wire::{Message, ReceiveReturnCode, TcpDecoder, decode_datagram};

fuzz_target!(|data: &[u8]| {
    for mode in [ReceiveReturnCode::Low6Bits, ReceiveReturnCode::FullByte] {
        let _ = Message::decode(data, 64 * 1024, mode);
        let _ = decode_datagram(data, 64 * 1024, mode);
    }
    let mut decoder = TcpDecoder::new(64 * 1024, ReceiveReturnCode::Low6Bits);
    let split = data.first().copied().unwrap_or(0) as usize % (data.len().max(1));
    let _ = decoder.push(&data[..split]);
    let _ = decoder.push(&data[split..]);
});

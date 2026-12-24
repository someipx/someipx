#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_config::{ConfigDocument, ConfigStore};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(doc) = ConfigDocument::parse("fuzz.toml", text)
    {
        let mut store = ConfigStore::new();
        let _ = store.attach("fuzz", vec![doc]);
    }
});

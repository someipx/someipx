#![no_main]
use libfuzzer_sys::fuzz_target;
use someipx_wire::e2e::{DataIdMode, MethodHeader, MethodKind, Profile, ProfileConfig, Stamp};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let profiles = [
        Profile::P04,
        Profile::P05,
        Profile::P06,
        Profile::P07,
        Profile::P08,
        Profile::P11,
        Profile::P22,
        Profile::P44,
        Profile::P04m,
        Profile::P07m,
        Profile::P08m,
        Profile::P44m,
    ];
    let profile = profiles[usize::from(data[0]) % profiles.len()];
    let counter = u32::from(data[1]) % (profile.counter_max().min(255) + 1);
    let body = &data[4..];
    let prefix = [0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x00, 0x00];
    let offset = if profile.method() { 0 } else { 64 };
    let fixed = matches!(profile, Profile::P05 | Profile::P11 | Profile::P22);
    let total_bits = ((if profile.method() { 0 } else { 8 }) + profile.header_bytes() + body.len())
        .min(if profile == Profile::P11 { 32 } else { 4096 }) as u64
        * 8;
    let cfg = ProfileConfig {
        profile,
        data_id: (profile != Profile::P22).then_some(0x0123),
        data_id_mode: (profile == Profile::P11).then_some(DataIdMode::Both),
        data_id_list: (profile == Profile::P22)
            .then_some([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]),
        offset,
        data_length: fixed.then_some(total_bits),
        min_data_length: (!fixed).then_some(u64::from(offset) + profile.header_bytes() as u64 * 8),
        max_data_length: (!fixed).then_some(4096 * 8),
        max_delta_counter: 1,
    };
    if cfg.validate().is_err() {
        return;
    }
    if profile.method() {
        let _ = cfg.inspect_with_prefix(None, body, Some(MethodKind::Request));
        let stamp = Stamp {
            counter,
            method: Some(MethodHeader {
                kind: MethodKind::Request,
                source_id: 0x0001_0002,
            }),
        };
        if let Ok(protected) = cfg.protect_with_prefix(None, body, stamp) {
            let checked = cfg
                .inspect_with_prefix(None, &protected, Some(MethodKind::Request))
                .expect("freshly protected method payload must verify");
            assert_eq!(checked.2, stamp);
        }
    } else {
        let _ = cfg.inspect_with_prefix(Some(&prefix), body, None);
        let stamp = Stamp::ordinary(counter);
        if let Ok(protected) = cfg.protect_with_prefix(Some(&prefix), body, stamp) {
            let checked = cfg
                .inspect_with_prefix(Some(&prefix), &protected, None)
                .expect("freshly protected ordinary payload must verify");
            assert_eq!(checked.2, stamp);
        }
    }
});

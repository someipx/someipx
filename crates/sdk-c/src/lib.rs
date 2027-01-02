//! Typed C Application API. Business payloads remain opaque bytes.
#[cfg(unix)]
unsafe fn input<'a>(pointer: *const u8, len: usize) -> Result<&'a str, ()> {
    if pointer.is_null() || len > 4 * 1024 * 1024 {
        return Err(());
    }
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, len) }).map_err(|_| ())
}

mod abi;

#[cfg(unix)]
mod app_support;
#[cfg(unix)]
mod application;
#[cfg(not(unix))]
#[path = "application_unsupported.rs"]
mod application;

// Compile and exercise the same ABI stubs on the native test host, without
// exporting their duplicate symbols into the native library.
#[cfg(all(unix, test))]
#[path = "application_unsupported.rs"]
mod platform_contract_tests;
#[cfg(all(unix, test))]
mod platform_tests {
    use super::{abi::*, platform_contract_tests::*};
    #[test]
    fn unavailable_platform_uses_the_same_error_and_clears_outputs() {
        unsafe {
            let mut connected = 99;
            assert_eq!(
                sx_app_is_connected(std::ptr::null_mut(), &mut connected),
                SX_UNSUPPORTED
            );
            assert_eq!(connected, 0);
            let mut state = 99;
            assert_eq!(
                sx_app_control_state(std::ptr::null_mut(), &mut state),
                SX_UNSUPPORTED
            );
            assert_eq!(state, 0);
            let mut path = SxMethodPathStatus {
                route: 99,
                reason: 99,
            };
            assert_eq!(
                sx_app_method_path(std::ptr::null_mut(), std::ptr::null_mut(), 1, &mut path),
                SX_UNSUPPORTED
            );
            assert_eq!(path.route, 3);
            assert_eq!(path.reason, 1);
            let mut event_path = SxEventPathStatus {
                route: 99,
                reason: 99,
            };
            assert_eq!(
                sx_app_event_path(
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    32769,
                    &mut event_path
                ),
                SX_UNSUPPORTED
            );
            assert_eq!(event_path.route, 3);
            assert_eq!(event_path.reason, 1);
            let mut app = std::ptr::dangling_mut();
            assert_eq!(
                sx_app_connect(
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    std::ptr::null(),
                    0,
                    &mut app
                ),
                SX_UNSUPPORTED
            );
            assert!(app.is_null());
            let mut watch = 99;
            let query = SxServiceMatch {
                service_id: 0,
                instance_id: 0,
                major: 0,
                instance_is_any: 1,
                minor_match: 1,
                minor: 0,
                domain: std::ptr::null(),
                domain_len: 0,
            };
            assert_eq!(
                sx_app_watch_service(
                    std::ptr::null_mut(),
                    query,
                    None,
                    std::ptr::null_mut(),
                    &mut watch
                ),
                SX_UNSUPPORTED
            );
            assert_eq!(watch, 0);
        }
    }
}

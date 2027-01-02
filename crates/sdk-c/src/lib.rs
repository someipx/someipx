//! Typed C Application API. Application payloads remain opaque bytes.
unsafe fn input<'a>(pointer: *const u8, len: usize) -> Result<&'a str, ()> {
    if pointer.is_null() || len > 4 * 1024 * 1024 {
        return Err(());
    }
    std::str::from_utf8(unsafe { std::slice::from_raw_parts(pointer, len) }).map_err(|_| ())
}

mod abi;
mod app_support;
mod application;

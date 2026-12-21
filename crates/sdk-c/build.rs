fn main() {
    // Consumers supply their own rpath. Recording Cargo's release/deps path
    // here would make a copied SDK silently load the developer's build.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo::rustc-link-arg-cdylib=-Wl,-install_name,@rpath/libsomeipx_sdk_c.dylib");
    }
}

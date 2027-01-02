//! Parsed PEM material, shared by TLS/DTLS context construction. No OpenSSL
//! context opens a path or uses the interactive default password callback.
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    error::ErrorStack,
    pkey::{PKey, Private},
    ssl::SslContextBuilder,
    x509::{X509, X509Crl, X509VerifyResult, verify::X509VerifyFlags},
};
use openssl_sys as ffi;
use std::{
    collections::BTreeMap,
    ffi::CString,
    io,
    net::IpAddr,
    ptr,
    sync::{Mutex, OnceLock},
};

#[repr(C)]
struct OsslProvider {
    _private: [u8; 0],
}
#[repr(C)]
struct OsslStoreCtx {
    _private: [u8; 0],
}
#[repr(C)]
struct OsslStoreInfo {
    _private: [u8; 0],
}
#[repr(C)]
struct UiMethod {
    _private: [u8; 0],
}

const OSSL_STORE_INFO_PKEY: libc::c_int = 4;
const X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS: libc::c_uint = 0x4;

unsafe extern "C" {
    fn OSSL_PROVIDER_try_load(
        libctx: *mut libc::c_void,
        name: *const libc::c_char,
        retain_fallbacks: libc::c_int,
    ) -> *mut OsslProvider;
    fn OSSL_PROVIDER_load(
        libctx: *mut libc::c_void,
        name: *const libc::c_char,
    ) -> *mut OsslProvider;
    fn UI_null() -> *const UiMethod;
    fn OSSL_STORE_open_ex(
        uri: *const libc::c_char,
        libctx: *mut libc::c_void,
        propq: *const libc::c_char,
        ui_method: *const UiMethod,
        ui_data: *mut libc::c_void,
        params: *const libc::c_void,
        post_process: *const libc::c_void,
        post_process_data: *mut libc::c_void,
    ) -> *mut OsslStoreCtx;
    fn OSSL_STORE_expect(ctx: *mut OsslStoreCtx, expected_type: libc::c_int) -> libc::c_int;
    fn OSSL_STORE_load(ctx: *mut OsslStoreCtx) -> *mut OsslStoreInfo;
    fn OSSL_STORE_eof(ctx: *mut OsslStoreCtx) -> libc::c_int;
    fn OSSL_STORE_error(ctx: *mut OsslStoreCtx) -> libc::c_int;
    fn OSSL_STORE_close(ctx: *mut OsslStoreCtx) -> libc::c_int;
    fn OSSL_STORE_INFO_get_type(info: *const OsslStoreInfo) -> libc::c_int;
    fn OSSL_STORE_INFO_get1_PKEY(info: *const OsslStoreInfo) -> *mut ffi::EVP_PKEY;
    fn OSSL_STORE_INFO_free(info: *mut OsslStoreInfo);
    fn X509_check_host(
        x: *const ffi::X509,
        chk: *const libc::c_char,
        chklen: usize,
        flags: libc::c_uint,
        peername: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn X509_check_ip_asc(
        x: *const ffi::X509,
        ipasc: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

struct ProviderHandle(#[allow(dead_code)] *mut OsslProvider);
// SAFETY: OpenSSL provider handles remain loaded for process lifetime in the
// global cache and are never unloaded or mutated across threads.
unsafe impl Send for ProviderHandle {}

fn loaded_providers() -> &'static Mutex<BTreeMap<String, ProviderHandle>> {
    static PROVIDERS: OnceLock<Mutex<BTreeMap<String, ProviderHandle>>> = OnceLock::new();
    PROVIDERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn ensure_providers(names: &[String]) -> io::Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    ffi::init();
    let mut cache = loaded_providers().lock().unwrap_or_else(|e| e.into_inner());
    // Ensure the built-in default provider remains loaded alongside custom
    // providers (e.g. PKCS#11) so standard TLS/DTLS ciphers stay available.
    if !cache.contains_key("default") {
        let ptr = unsafe { OSSL_PROVIDER_try_load(ptr::null_mut(), c"default".as_ptr(), 1) };
        if !ptr.is_null() {
            cache.insert("default".to_owned(), ProviderHandle(ptr));
        } else {
            let _ = ErrorStack::get();
        }
    }
    for name in names {
        if cache.contains_key(name) {
            continue;
        }
        let cname = CString::new(name.as_str())
            .map_err(|_| invalid("openssl provider name contains NUL byte"))?;
        let ptr = unsafe { OSSL_PROVIDER_load(ptr::null_mut(), cname.as_ptr()) };
        if ptr.is_null() {
            let errors = ErrorStack::get();
            return Err(invalid(&format!(
                "failed to load OpenSSL provider '{name}': {errors}"
            )));
        }
        cache.insert(name.clone(), ProviderHandle(ptr));
    }
    Ok(())
}

struct StoreCtxGuard(*mut OsslStoreCtx);
impl Drop for StoreCtxGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                OSSL_STORE_close(self.0);
            }
        }
    }
}

struct StoreInfoGuard(*mut OsslStoreInfo);
impl Drop for StoreInfoGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                OSSL_STORE_INFO_free(self.0);
            }
        }
    }
}

pub const MAX_SECURITY_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Sum of material input bytes charged per profile, including repeated paths.
pub const MAX_SECURITY_SETUP_BYTES: usize = 32 * 1024 * 1024;
/// Certificate occurrences charged per profile, including repeated bundles.
pub const MAX_SECURITY_SETUP_CERTIFICATES: usize = 4096;
fn invalid(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}
fn crypto(error: ErrorStack) -> io::Error {
    invalid(&format!("invalid PEM material: {error}"))
}
fn check_size(pem: &[u8]) -> io::Result<()> {
    if pem.len() > MAX_SECURITY_FILE_BYTES {
        Err(invalid("security material exceeds 4 MiB input budget"))
    } else {
        Ok(())
    }
}
unsafe extern "C" {
    fn X509_STORE_add_crl(store: *mut ffi::X509_STORE, crl: *mut ffi::X509_CRL) -> libc::c_int;
    // The AUX reader preserves trusted-certificate purpose annotations used by
    // OpenSSL CA files, as well as ordinary CERTIFICATE PEM blocks.
    fn PEM_read_bio_X509_AUX(
        bio: *mut ffi::BIO,
        out: *mut *mut ffi::X509,
        callback: ffi::pem_password_cb,
        user: *mut libc::c_void,
    ) -> *mut ffi::X509;
}
unsafe extern "C" fn reject_password(
    _: *mut libc::c_char,
    _: libc::c_int,
    _: libc::c_int,
    user: *mut libc::c_void,
) -> libc::c_int {
    if !user.is_null() {
        unsafe {
            *user.cast::<bool>() = true;
        }
    }
    0
}
struct PemBio<'a> {
    pointer: *mut ffi::BIO,
    _bytes: &'a [u8],
}
impl Drop for PemBio<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.pointer);
        }
    }
}
fn certificates(pem: &[u8]) -> io::Result<Vec<X509>> {
    check_size(pem)?;
    ffi::init();
    let pointer = unsafe { ffi::BIO_new_mem_buf(pem.as_ptr().cast(), pem.len() as i32) };
    if pointer.is_null() {
        return Err(crypto(ErrorStack::get()));
    }
    let bio = PemBio {
        pointer,
        _bytes: pem,
    };
    let mut certs = Vec::new();
    loop {
        let mut password_requested = false;
        let raw = unsafe {
            PEM_read_bio_X509_AUX(
                bio.pointer,
                std::ptr::null_mut(),
                Some(reject_password),
                (&mut password_requested as *mut bool).cast(),
            )
        };
        let certificate = if raw.is_null() {
            None
        } else {
            Some(unsafe { X509::from_ptr(raw) })
        };
        if password_requested {
            return Err(invalid("encrypted PEM certificates are unsupported"));
        }
        if let Some(certificate) = certificate {
            if certs.len() >= MAX_SECURITY_SETUP_CERTIFICATES {
                return Err(invalid("certificate count exceeds security setup budget"));
            }
            certs.push(certificate);
        } else {
            let errors = ErrorStack::get();
            if errors.errors().last().is_some_and(|error| {
                error.library_code() == ffi::ERR_LIB_PEM
                    && error.reason_code() == ffi::PEM_R_NO_START_LINE
            }) {
                break;
            }
            return Err(crypto(errors));
        }
    }
    if certs.is_empty() {
        return Err(invalid("certificate PEM contains no certificates"));
    }
    Ok(certs)
}
pub struct TrustMaterial {
    crl: Option<X509Crl>,
    certificates: Vec<X509>,
}
impl TrustMaterial {
    pub fn from_pem(pem: &[u8], crl: Option<&[u8]>) -> io::Result<Self> {
        let crl = crl
            .map(|bytes| {
                check_size(bytes)?;
                let begin = b"-----BEGIN X509 CRL-----";
                let end = b"-----END X509 CRL-----";
                let pem = bytes.trim_ascii();
                if !pem.starts_with(begin)
                    || !pem.ends_with(end)
                    || pem.windows(end.len()).filter(|w| *w == end).count() != 1
                    || pem.windows(begin.len()).filter(|w| *w == begin).count() != 1
                {
                    return Err(invalid("expected a single PEM CRL"));
                }
                X509Crl::from_pem(pem).map_err(crypto)
            })
            .transpose()?;
        Ok(Self {
            crl,
            certificates: certificates(pem)?,
        })
    }
    pub fn certificate_count(&self) -> usize {
        self.certificates.len()
    }
}
pub struct IdentityMaterial {
    certificates: Vec<X509>,
    key: PKey<Private>,
}
fn decode_uri_path(raw: &str) -> io::Result<std::ffi::OsString> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(invalid("invalid percent-encoding in file: private_key_uri"));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(invalid("invalid percent-encoding in file: private_key_uri"));
            };
            let decoded = ((hi << 4) | lo) as u8;
            if decoded == 0 {
                return Err(invalid("file: private_key_uri contains NUL byte"));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(out)
            .map(std::ffi::OsString::from)
            .map_err(|_| invalid("file: private_key_uri path is not valid UTF-8"))
    }
}

/// Validate `file:` `private_key_uri` targets before handing them to OpenSSL `OSSL_STORE`.
/// Opens with `O_NONBLOCK` on Unix so FIFOs cannot stall the configuration thread,
/// and rejects non-regular files and inputs exceeding `MAX_SECURITY_FILE_BYTES`.
fn validate_store_file_uri(uri: &str) -> io::Result<()> {
    if uri.len() < 5 || !uri[..5].eq_ignore_ascii_case("file:") {
        return Ok(());
    }
    let rest = &uri[5..];
    let raw_path = if rest.starts_with("///") {
        &rest[2..]
    } else if let Some(after_slashes) = rest.strip_prefix("//") {
        if after_slashes.len() >= 10 && after_slashes[..10].eq_ignore_ascii_case("localhost/") {
            &after_slashes[9..]
        } else {
            return Err(invalid(
                "file: private_key_uri with non-local authority is unsupported",
            ));
        }
    } else {
        rest
    };
    let path = std::path::PathBuf::from(decode_uri_path(raw_path)?);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options
        .open(&path)
        .map_err(|e| io::Error::new(e.kind(), "failed to open file: private_key_uri"))?;
    let metadata = file
        .metadata()
        .map_err(|e| io::Error::new(e.kind(), "failed to inspect file: private_key_uri"))?;
    if !metadata.is_file() {
        return Err(invalid(
            "file: private_key_uri must reference a regular file",
        ));
    }
    if metadata.len() > MAX_SECURITY_FILE_BYTES as u64 {
        return Err(invalid("file: private_key_uri exceeds 4 MiB input budget"));
    }
    Ok(())
}

impl IdentityMaterial {
    pub fn from_pem(chain: &[u8], key: &[u8]) -> io::Result<Self> {
        check_size(key)?;
        let certificates = certificates(chain)?;
        let mut password_requested = false;
        let parsed = PKey::private_key_from_pem_callback(key, |_| {
            password_requested = true;
            Err(ErrorStack::get())
        });
        if password_requested {
            return Err(invalid(
                "encrypted private keys are unsupported; no passphrase is configured",
            ));
        }
        Ok(Self {
            certificates,
            key: parsed.map_err(crypto)?,
        })
    }
    pub fn from_pem_and_store_uri(
        chain: &[u8],
        key_uri: &str,
        providers: &[String],
        property_query: Option<&str>,
    ) -> io::Result<Self> {
        let certificates = certificates(chain)?;
        validate_store_file_uri(key_uri)?;
        ensure_providers(providers)?;
        ffi::init();
        let c_uri =
            CString::new(key_uri).map_err(|_| invalid("private_key_uri contains NUL byte"))?;
        let c_propq = property_query
            .map(|q| {
                CString::new(q).map_err(|_| invalid("openssl_property_query contains NUL byte"))
            })
            .transpose()?;
        let propq_ptr = c_propq.as_ref().map_or(ptr::null(), |s| s.as_ptr());
        // SAFETY: `c_uri` and optional `c_propq` are NUL-terminated for the call;
        // `UI_null()` enforces strictly non-interactive loading (never prompts on tty).
        let ctx_ptr = unsafe {
            OSSL_STORE_open_ex(
                c_uri.as_ptr(),
                ptr::null_mut(),
                propq_ptr,
                UI_null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
            )
        };
        if ctx_ptr.is_null() {
            let errors = ErrorStack::get();
            return Err(invalid(&format!(
                "failed to open private key via OSSL_STORE: {errors}"
            )));
        }
        let ctx = StoreCtxGuard(ctx_ptr);
        if unsafe { OSSL_STORE_expect(ctx.0, OSSL_STORE_INFO_PKEY) } != 1 {
            let errors = ErrorStack::get();
            return Err(invalid(&format!(
                "OSSL_STORE_expect(PKEY) failed: {errors}"
            )));
        }
        let mut found_key: Option<PKey<Private>> = None;
        for _ in 0..64 {
            if unsafe { OSSL_STORE_eof(ctx.0) } != 0 {
                break;
            }
            let info_ptr = unsafe { OSSL_STORE_load(ctx.0) };
            if info_ptr.is_null() {
                if unsafe { OSSL_STORE_eof(ctx.0) } != 0 {
                    break;
                }
                if unsafe { OSSL_STORE_error(ctx.0) } != 0 {
                    let errors = ErrorStack::get();
                    return Err(invalid(&format!(
                        "OSSL_STORE failed to load private key (non-interactive): {errors}"
                    )));
                }
                continue;
            }
            let info = StoreInfoGuard(info_ptr);
            if unsafe { OSSL_STORE_INFO_get_type(info.0) } == OSSL_STORE_INFO_PKEY {
                let pkey_ptr = unsafe { OSSL_STORE_INFO_get1_PKEY(info.0) };
                if pkey_ptr.is_null() {
                    let errors = ErrorStack::get();
                    return Err(invalid(&format!(
                        "OSSL_STORE_INFO_get1_PKEY returned null: {errors}"
                    )));
                }
                // SAFETY: `OSSL_STORE_INFO_get1_PKEY` returns an owned reference.
                found_key = Some(unsafe { PKey::from_ptr(pkey_ptr) });
                break;
            }
        }
        let key = found_key.ok_or_else(|| {
            invalid("OSSL_STORE URI did not yield a private key without interactive input")
        })?;
        Ok(Self { certificates, key })
    }
    pub fn certificate_count(&self) -> usize {
        self.certificates.len()
    }
}

/// Server-side mutual TLS/DTLS verification policy.
pub struct ServerAuthPolicy<'a> {
    pub trust: &'a TrustMaterial,
    pub allowed_client_names: &'a [String],
}

fn cert_matches_allowed_name(cert: &openssl::x509::X509Ref, allowed: &[String]) -> bool {
    for name in allowed {
        let Ok(c_name) = CString::new(name.as_str()) else {
            continue;
        };
        let matched = if name.parse::<IpAddr>().is_ok() {
            unsafe { X509_check_ip_asc(cert.as_ptr(), c_name.as_ptr(), 0) }
        } else {
            unsafe {
                X509_check_host(
                    cert.as_ptr(),
                    c_name.as_ptr(),
                    name.len(),
                    X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS,
                    ptr::null_mut(),
                )
            }
        };
        if matched == 1 {
            return true;
        }
    }
    false
}

pub(crate) fn install_server_client_auth(
    context: &mut SslContextBuilder,
    policy: &ServerAuthPolicy<'_>,
) -> io::Result<()> {
    use openssl::ssl::SslVerifyMode;
    install_trust(context, policy.trust)?;
    for certificate in &policy.trust.certificates {
        context.add_client_ca(certificate).map_err(crypto)?;
    }
    let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
    if policy.allowed_client_names.is_empty() {
        context.set_verify(mode);
    } else {
        let allowed = policy.allowed_client_names.to_vec();
        context.set_verify_callback(mode, move |preverify_ok, store_ctx| {
            if !preverify_ok {
                return false;
            }
            if store_ctx.error_depth() > 0 {
                return true;
            }
            let matched = store_ctx
                .current_cert()
                .is_some_and(|cert| cert_matches_allowed_name(cert, &allowed));
            if !matched {
                store_ctx.set_error(X509VerifyResult::APPLICATION_VERIFICATION);
            }
            matched
        });
    }
    Ok(())
}

pub(crate) fn format_verify_error(verify: X509VerifyResult) -> Option<String> {
    if verify == X509VerifyResult::OK {
        None
    } else if verify == X509VerifyResult::APPLICATION_VERIFICATION {
        Some("client_name_not_allowed".to_string())
    } else {
        Some(verify.error_string().to_string())
    }
}
pub(crate) fn install_trust(
    context: &mut SslContextBuilder,
    trust: &TrustMaterial,
) -> io::Result<()> {
    if let Some(crl) = &trust.crl {
        let store = context.cert_store_mut();
        // OpenSSL takes its own reference on success. The parsed CRL and store
        // remain alive for the call; no configuration path is opened here.
        if unsafe { X509_STORE_add_crl(store.as_ptr(), crl.as_ptr()) } != 1 {
            return Err(crypto(ErrorStack::get()));
        }
        store
            .set_flags(X509VerifyFlags::CRL_CHECK)
            .map_err(crypto)?;
    }
    for certificate in &trust.certificates {
        context
            .cert_store_mut()
            .add_cert(certificate.clone())
            .map_err(crypto)?;
    }
    Ok(())
}
pub(crate) fn install_identity(
    context: &mut SslContextBuilder,
    identity: &IdentityMaterial,
) -> io::Result<()> {
    context
        .set_certificate(&identity.certificates[0])
        .map_err(crypto)?;
    for certificate in &identity.certificates[1..] {
        context
            .add_extra_chain_cert(certificate.clone())
            .map_err(crypto)?;
    }
    context.set_private_key(&identity.key).map_err(crypto)?;
    context.check_private_key().map_err(crypto)
}

pub(crate) const CIPHER_LIST: &str =
    "DEFAULT:!aNULL:!eNULL:!MD5:!3DES:!DES:!RC4:!IDEA:!SEED:!aDSS:!SRP:!PSK";

pub(crate) fn apply_cipher_policy(context: &mut SslContextBuilder) -> io::Result<()> {
    context.set_cipher_list(CIPHER_LIST).map_err(crypto)
}

fn apply_tls_defaults(context: &mut SslContextBuilder) -> io::Result<()> {
    use openssl::ssl::{SslMode, SslOptions, SslVersion};
    context
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(crypto)?;
    context.set_options(
        (SslOptions::ALL
            | SslOptions::NO_COMPRESSION
            | SslOptions::NO_SSLV2
            | SslOptions::NO_SSLV3)
            & !SslOptions::DONT_INSERT_EMPTY_FRAGMENTS,
    );
    context.set_mode(
        SslMode::AUTO_RETRY | SslMode::ACCEPT_MOVING_WRITE_BUFFER | SslMode::ENABLE_PARTIAL_WRITE,
    );
    apply_cipher_policy(context)
}

/// Build a TLS 1.2+ server acceptor sharing the unified cipher and mode policy
/// with TLS clients and DTLS contexts.
pub fn tls_acceptor(
    identity: &IdentityMaterial,
    client_auth: Option<ServerAuthPolicy<'_>>,
) -> io::Result<openssl::ssl::SslAcceptor> {
    use openssl::ssl::{SslAcceptor, SslMethod};
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls_server())
        .map_err(|e| io::Error::other(e.to_string()))?;
    apply_tls_defaults(&mut acceptor)?;
    install_identity(&mut acceptor, identity)?;
    if let Some(policy) = client_auth {
        install_server_client_auth(&mut acceptor, &policy)?;
    }
    Ok(acceptor.build())
}

pub(crate) fn tls_client_context(
    trust: &TrustMaterial,
    identity: Option<&IdentityMaterial>,
) -> io::Result<openssl::ssl::SslContext> {
    use openssl::ssl::{SslContext, SslMethod, SslVerifyMode};
    let mut context = SslContext::builder(SslMethod::tls_client()).map_err(crypto)?;
    apply_tls_defaults(&mut context)?;
    install_trust(&mut context, trust)?;
    if let Some(identity) = identity {
        install_identity(&mut context, identity)?;
    }
    context.set_verify(SslVerifyMode::PEER);
    Ok(context.build())
}
pub(crate) fn verified_client_ssl(
    context: &openssl::ssl::SslContextRef,
    server_name: &str,
) -> io::Result<openssl::ssl::Ssl> {
    use openssl::{ssl::Ssl, x509::verify::X509CheckFlags};
    if server_name.is_empty() {
        return Err(invalid("server identity is required"));
    }
    let mut ssl = Ssl::new(context).map_err(crypto)?;
    ssl.param_mut()
        .set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
    if let Ok(ip) = server_name.parse::<std::net::IpAddr>() {
        ssl.param_mut().set_ip(ip).map_err(crypto)?;
    } else {
        ssl.set_hostname(server_name).map_err(crypto)?;
        ssl.param_mut().set_host(server_name).map_err(crypto)?;
    }
    ssl.set_connect_state();
    Ok(ssl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{
        asn1::Asn1Time, hash::MessageDigest, rsa::Rsa, symm::Cipher, x509::X509NameBuilder,
    };
    fn pem() -> (Vec<u8>, PKey<Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "test").unwrap();
        let name = name.build();
        let mut certificate = X509::builder().unwrap();
        certificate.set_version(2).unwrap();
        certificate.set_subject_name(&name).unwrap();
        certificate.set_issuer_name(&name).unwrap();
        certificate.set_pubkey(&key).unwrap();
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        certificate.sign(&key, MessageDigest::sha256()).unwrap();
        (certificate.build().to_pem().unwrap(), key)
    }
    #[test]
    fn configured_revocation_list_is_not_optional_on_parse_failure() {
        let (certificate, _) = pem();
        for bad in [
            b"".as_slice(),
            &certificate,
            b"-----BEGIN X509 CRL-----\nAA==\n-----END X509 CRL-----",
        ] {
            assert!(TrustMaterial::from_pem(&certificate, Some(bad)).is_err());
        }
        let trust = TrustMaterial::from_pem(&certificate, None).unwrap();
        let context = tls_client_context(&trust, None).unwrap();
        assert!(verified_client_ssl(&context, "").is_err());
    }
    #[test]
    fn ossl_store_uri_loads_pem_key_and_rejects_encrypted_missing_mismatch_and_unknown_provider() {
        let dir = std::env::temp_dir().join(format!(
            "sx-ossl-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(dir.clone());
        let (cert, key) = pem();
        let (other_cert, _) = pem();
        let key_path = dir.join("key.pem");
        let enc_path = dir.join("enc.pem");
        std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        std::fs::write(
            &enc_path,
            key.private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"secret")
                .unwrap(),
        )
        .unwrap();
        let key_uri = format!("file:{}", key_path.display());
        let enc_uri = format!("file:{}", enc_path.display());
        let missing_uri = format!("file:{}/missing.pem", dir.display());

        let loaded = IdentityMaterial::from_pem_and_store_uri(&cert, &key_uri, &[], None).unwrap();
        assert_eq!(loaded.certificate_count(), 1);
        let mut ctx = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls()).unwrap();
        install_identity(&mut ctx, &loaded).unwrap();

        // Mismatched certificate fails check_private_key().
        let mismatched =
            IdentityMaterial::from_pem_and_store_uri(&other_cert, &key_uri, &[], None).unwrap();
        let mut mismatch_ctx =
            openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls()).unwrap();
        assert!(install_identity(&mut mismatch_ctx, &mismatched).is_err());

        // Encrypted key is rejected non-interactively via UI_null().
        assert!(IdentityMaterial::from_pem_and_store_uri(&cert, &enc_uri, &[], None).is_err());

        // Nonexistent URI fails closed.
        assert!(IdentityMaterial::from_pem_and_store_uri(&cert, &missing_uri, &[], None).is_err());

        // Unknown OpenSSL provider fails closed without leaking key URI.
        let err = IdentityMaterial::from_pem_and_store_uri(
            &cert,
            &key_uri,
            &["nonexistent_provider_xyz".to_owned()],
            None,
        )
        .err()
        .unwrap();
        assert!(
            err.to_string().contains("nonexistent_provider_xyz"),
            "{err}"
        );

        // Scheme case-insensitivity and localhost authority forms are accepted.
        for uri in [
            format!("FILE:{}", key_path.display()),
            format!("file://{}", key_path.display()),
            format!("file://localhost{}", key_path.display()),
        ] {
            let loaded = IdentityMaterial::from_pem_and_store_uri(&cert, &uri, &[], None).unwrap();
            assert_eq!(loaded.certificate_count(), 1);
        }

        // Non-local file: authority is rejected without exposing raw URI.
        let err = IdentityMaterial::from_pem_and_store_uri(
            &cert,
            "file://example.com/secret.pem",
            &[],
            None,
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("non-local authority"), "{err}");
        assert!(!err.to_string().contains("secret.pem"), "{err}");

        // Directory is rejected.
        let dir_uri = format!("file:{}", dir.display());
        let err = IdentityMaterial::from_pem_and_store_uri(&cert, &dir_uri, &[], None)
            .err()
            .unwrap();
        assert!(err.to_string().contains("regular file"), "{err}");

        // Oversized file (> 4 MiB) is rejected.
        let big_path = dir.join("big.pem");
        std::fs::write(&big_path, vec![b'A'; MAX_SECURITY_FILE_BYTES + 1]).unwrap();
        let big_uri = format!("file:{}", big_path.display());
        let err = IdentityMaterial::from_pem_and_store_uri(&cert, &big_uri, &[], None)
            .err()
            .unwrap();
        assert!(err.to_string().contains("4 MiB"), "{err}");

        // FIFO is rejected immediately without blocking on open().
        #[cfg(unix)]
        {
            let fifo_path = dir.join("pipe.pem");
            let c_fifo = CString::new(fifo_path.to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
            let fifo_uri = format!("file:{}", fifo_path.display());
            let err = IdentityMaterial::from_pem_and_store_uri(&cert, &fifo_uri, &[], None)
                .err()
                .unwrap();
            assert!(err.to_string().contains("regular file"), "{err}");
        }
    }
    #[test]
    fn certificate_occurrences_are_bounded_before_context_creation() {
        let (certificate, _) = pem();
        let bundle = certificate.repeat(MAX_SECURITY_SETUP_CERTIFICATES + 1);
        assert!(bundle.len() <= MAX_SECURITY_FILE_BYTES);
        assert!(
            TrustMaterial::from_pem(&bundle, None)
                .err()
                .unwrap()
                .to_string()
                .contains("certificate count")
        );
    }
    #[test]
    fn all_certificates_are_parsed_and_encrypted_keys_never_get_a_default_password_callback() {
        let (certificate, key) = pem();
        let bundle = [certificate.clone(), certificate.clone()].concat();
        assert_eq!(
            TrustMaterial::from_pem(&bundle, None)
                .unwrap()
                .certificate_count(),
            2
        );
        let identity =
            IdentityMaterial::from_pem(&bundle, &key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        assert_eq!(identity.certificate_count(), 2);
        for password in [b"test".as_slice(), b"".as_slice()] {
            let encrypted = key
                .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), password)
                .unwrap();
            let error = IdentityMaterial::from_pem(&certificate, &encrypted)
                .err()
                .unwrap();
            assert!(
                error
                    .to_string()
                    .contains("encrypted private keys are unsupported")
            );
        }
    }
    #[test]
    fn direct_material_input_is_bounded_even_without_a_file_loader() {
        assert!(
            TrustMaterial::from_pem(&vec![0; MAX_SECURITY_FILE_BYTES + 1], None)
                .err()
                .unwrap()
                .to_string()
                .contains("4 MiB")
        );
    }
    #[test]
    fn tls_acceptor_and_client_apply_unified_cipher_policy() {
        unsafe extern "C" {
            fn SSL_get_cipher_list(s: *const ffi::SSL, n: libc::c_int) -> *const libc::c_char;
        }
        let (cert, key) = pem();
        let trust = TrustMaterial::from_pem(&cert, None).unwrap();
        let id =
            IdentityMaterial::from_pem(&cert, &key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let client_ctx = tls_client_context(&trust, None).unwrap();
        let server_acceptor = tls_acceptor(&id, None).unwrap();
        for ctx in [client_ctx.as_ref(), server_acceptor.context()] {
            let ssl = openssl::ssl::Ssl::new(ctx).unwrap();
            let mut ciphers = Vec::new();
            let mut idx = 0;
            loop {
                let raw = unsafe { SSL_get_cipher_list(ssl.as_ptr(), idx) };
                if raw.is_null() {
                    break;
                }
                ciphers.push(
                    unsafe { std::ffi::CStr::from_ptr(raw) }
                        .to_string_lossy()
                        .into_owned(),
                );
                idx += 1;
            }
            assert!(!ciphers.is_empty(), "TLS cipher list must not be empty");
            for name in &ciphers {
                for forbidden in [
                    "NULL", "ADH", "AECDH", "MD5", "3DES", "DES-", "RC4", "IDEA", "SEED", "DSS",
                    "SRP", "PSK",
                ] {
                    assert!(
                        !name.contains(forbidden),
                        "disallowed cipher {name} present in TLS context"
                    );
                }
            }
        }
    }
}

//! Parsed PEM material, shared by TLS/DTLS context construction. No OpenSSL
//! context opens a path or uses the interactive default password callback.
use foreign_types::{ForeignType, ForeignTypeRef};
use openssl::{
    error::ErrorStack,
    pkey::{PKey, Private},
    ssl::SslContextBuilder,
    x509::{X509, X509Crl, verify::X509VerifyFlags},
};
use openssl_sys as ffi;
use std::io;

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
    pub fn certificate_count(&self) -> usize {
        self.certificates.len()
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

pub(crate) fn tls_client_context(trust: &TrustMaterial) -> io::Result<openssl::ssl::SslContext> {
    use openssl::ssl::{SslContext, SslMethod, SslMode, SslOptions, SslVerifyMode, SslVersion};
    let mut context = SslContext::builder(SslMethod::tls_client()).map_err(crypto)?;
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
        SslMode::AUTO_RETRY
            | SslMode::ACCEPT_MOVING_WRITE_BUFFER
            | SslMode::ENABLE_PARTIAL_WRITE
            | SslMode::RELEASE_BUFFERS,
    );
    apply_cipher_policy(&mut context)?;
    install_trust(&mut context, trust)?;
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
        let context = tls_client_context(&trust).unwrap();
        assert!(verified_client_ssl(&context, "").is_err());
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
}

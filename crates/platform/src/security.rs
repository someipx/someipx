//! TLS server acceptor construction (TLS 1.2+ with Mozilla Intermediate ciphers).
//! Async TLS/DTLS connections use `async_security` and `async_dtls`.

use openssl::ssl::{SslAcceptor, SslMethod, SslMode, SslVersion};
use std::io;

fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

pub fn tls_acceptor(
    identity: &crate::security_material::IdentityMaterial,
    client_auth: Option<crate::security_material::ServerAuthPolicy<'_>>,
) -> io::Result<SslAcceptor> {
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls_server()).map_err(error)?;
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .map_err(error)?;
    acceptor.set_mode(
        SslMode::AUTO_RETRY | SslMode::ACCEPT_MOVING_WRITE_BUFFER | SslMode::ENABLE_PARTIAL_WRITE,
    );
    crate::security_material::install_identity(&mut acceptor, identity)?;
    if let Some(policy) = client_auth {
        crate::security_material::install_server_client_auth(&mut acceptor, &policy)?;
    }
    Ok(acceptor.build())
}

//! Reactor-driven TLS; no blocking socket waits and no blocking-pool adapters.
use openssl::ssl::{Ssl, SslAcceptor, SslContext};
use std::{io, net::SocketAddr, pin::Pin, time::Duration};
pub type ClientContext = SslContext;
pub type ServerContext = SslAcceptor;
pub type TlsStream = tokio_openssl::SslStream<tokio::net::TcpStream>;
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
pub fn client_context(
    trust: &crate::security_material::TrustMaterial,
    identity: Option<&crate::security_material::IdentityMaterial>,
) -> io::Result<ClientContext> {
    crate::security_material::tls_client_context(trust, identity)
}
pub async fn tls_connect_bound_with_context(
    local: SocketAddr,
    interface: &str,
    tuning: someipx_config::SocketTuning,
    addr: SocketAddr,
    server_name: &str,
    context: &ClientContext,
    timeout: Duration,
) -> io::Result<TlsStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let ssl = crate::security_material::verified_client_ssl(context, server_name)?;
    let socket = crate::bind_async_tcp_client(local, interface, tuning)?;
    let socket = tokio::time::timeout_at(deadline, socket.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS connect deadline"))??;
    crate::configure_async_tcp_stream(&socket, tuning)?;
    let mut stream = TlsStream::new(ssl, socket).map_err(error)?;
    tokio::time::timeout_at(deadline, Pin::new(&mut stream).connect())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake deadline"))?
        .map_err(error)?;
    Ok(stream)
}
pub async fn tls_accept(
    acceptor: &SslAcceptor,
    socket: tokio::net::TcpStream,
    tuning: someipx_config::SocketTuning,
    timeout: Duration,
) -> io::Result<TlsStream> {
    crate::configure_async_tcp_stream(&socket, tuning)?;
    let ssl = Ssl::new(acceptor.context()).map_err(error)?;
    let mut stream = TlsStream::new(ssl, socket).map_err(error)?;
    tokio::time::timeout(timeout, Pin::new(&mut stream).accept())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake deadline"))?
        .map_err(error)?;
    Ok(stream)
}

//! Rate-limited structured diagnostics emitted by [`DiscoveryDriver`].

use super::{DiscoveryDriver, SdSocket};
use someipx_observability::{KeyedRateLimiter, Suppressed};
use someipx_protocol::sd::{SdDiagnostic, SdDiagnosticBucket, SdDiagnosticLevel};
use std::net::SocketAddr;

static SD_RATE: KeyedRateLimiter<{ SdDiagnosticBucket::COUNT }> = KeyedRateLimiter::protocol();

impl<S: SdSocket> DiscoveryDriver<S> {
    pub(super) fn emit_diagnostics(&mut self) {
        let local = self.socket.local_addr();
        let domain = self.domain.as_str();
        for diagnostic in self.machine.drain_diagnostics() {
            emit_diagnostic(domain, local, &diagnostic);
        }
    }
}

fn emit_diagnostic(domain: &str, local: SocketAddr, diagnostic: &SdDiagnostic) {
    let (level, bucket) = diagnostic.log_meta();
    let Some(suppressed) = SD_RATE.check(bucket as usize) else {
        return;
    };
    let message = format_args!(
        "{diagnostic} domain={domain} local={local}{}",
        Suppressed(suppressed)
    );
    match level {
        SdDiagnosticLevel::Debug => log::debug!(target: "network.sd", "{message}"),
        SdDiagnosticLevel::Warn => log::warn!(target: "network.sd", "{message}"),
    }
}

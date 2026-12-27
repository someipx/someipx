//! Daemon process modules: worker pool, configuration worker, IPC sessions,
//! interface monitoring, endpoint pool, and network actors.
// Non-Unix builds ship the unsupported IPC entry points in `someipxd`/`someipxctl`.
// Keep the daemon modules in test builds for their platform-independent tests.
#[cfg(any(unix, test))]
mod async_gateway;
#[cfg(any(unix, test))]
pub mod config_worker;
#[cfg(any(unix, test))]
pub mod context;
#[cfg(any(unix, test))]
mod discovery;
#[cfg(any(unix, test))]
pub mod endpoint_pool;
#[cfg(any(unix, test))]
mod event_bridge;
#[cfg(any(unix, test))]
pub mod execution;
#[cfg(any(unix, test))]
pub mod host;
#[cfg(unix)]
pub mod ipc_session;
#[cfg(any(unix, test))]
mod outbound;
#[cfg(any(unix, test))]
mod remote;
#[cfg(unix)]
pub mod server;
#[cfg(any(unix, test))]
mod stream_send;
#[cfg(any(unix, test))]
mod udp_diagnostics;

#[cfg(unix)]
pub use config_worker::{ConfigWorker, Configuration};
#[cfg(any(unix, test))]
pub use config_worker::{attach_configuration, detach_configuration, report_config_error};
#[cfg(any(unix, test))]
pub use context::{DaemonContext, WorkerContext};
#[cfg(unix)]
pub use server::{DaemonBuilder, DaemonHandle, DaemonReadyInfo, ReadyHook, sd_notify};

/// Remember the bound pathname identity for startup-error cleanup. Normal
/// shutdown skips completed replacements instead of unlinking unconditionally.
/// Operators must still stop the owner before replacing a live IPC path.
#[cfg(unix)]
pub struct BoundSocketPath {
    path: Option<std::path::PathBuf>,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl BoundSocketPath {
    pub fn capture(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let path = path.as_ref();
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.file_type().is_socket() {
            return Err(std::io::Error::other(
                "IPC socket path replaced during startup",
            ));
        }
        Ok(Self {
            path: Some(path.into()),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn remove_owned(&mut self) -> std::io::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let Some(path) = self.path.take() else {
            return Ok(());
        };
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn remove(mut self) -> std::io::Result<()> {
        self.remove_owned()
    }
}

#[cfg(unix)]
impl Drop for BoundSocketPath {
    fn drop(&mut self) {
        let path_display = self.path.as_ref().map(|p| p.to_string_lossy().into_owned());
        if let Err(error) = self.remove_owned() {
            log::warn!(
                target: "runtime.lifecycle",
                "IPC socket path cleanup failed path={} error={error}",
                path_display.as_deref().unwrap_or("-")
            );
        }
    }
}

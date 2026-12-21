//! Device-wide file policy, independent of the daemon and application network configuration.
use crate::FileSink;
use serde::Deserialize;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

pub const MAX_FILES: u8 = 64;
const SYSTEM_CONFIG: &str = "/etc/someipx/logging.toml";
const SYSTEM_LOGS: &str = "/var/log/someipx";
fn env_dir(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}
fn user_dir(xdg: &str, suffix: &str) -> Option<PathBuf> {
    env_dir(xdg).or_else(|| env_dir("HOME").map(|home| home.join(suffix)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    logging: FilePolicy,
}
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilePolicy {
    directory: PathBuf,
    max_file_bytes: u64,
    keep_files: u8,
}
impl Default for FilePolicy {
    fn default() -> Self {
        Self {
            directory: user_dir("XDG_STATE_HOME", ".local/state")
                .map_or_else(|| PathBuf::from(SYSTEM_LOGS), |p| p.join("someipx/log")),
            max_file_bytes: 16 * 1024 * 1024,
            keep_files: 2,
        }
    }
}
impl FilePolicy {
    pub fn load() -> io::Result<Self> {
        let user_file =
            user_dir("XDG_CONFIG_HOME", ".config").map(|p| p.join("someipx/logging.toml"));
        for path in user_file
            .iter()
            .map(PathBuf::as_path)
            .chain([Path::new(SYSTEM_CONFIG)])
        {
            let bytes = match someipx_config::read_bounded_regular_file(path, 64 * 1024) {
                Ok(text) => text,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let invalid = |msg: &str| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {msg}", path.display()),
                )
            };
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| invalid("logging configuration must be UTF-8"))?;
            let policy = toml::from_str::<Document>(text)
                .map_err(|e| invalid(&someipx_config::safe_parse_reason(&e)))?
                .logging;
            if !policy.directory.is_absolute() {
                return Err(invalid("logging.directory must be absolute"));
            }
            if policy.max_file_bytes < 64 * 1024 {
                return Err(invalid("logging.max_file_bytes must be at least 65536"));
            }
            if !(1..=MAX_FILES).contains(&policy.keep_files) {
                return Err(invalid(
                    "logging.keep_files must be 1..64 (including the current file)",
                ));
            }
            return Ok(policy);
        }
        Ok(Self::default())
    }
    pub fn daemon(&self) -> io::Result<FileSink> {
        self.automatic("someipxd")
    }
    pub fn application(&self) -> io::Result<FileSink> {
        let exe = env::current_exe()?;
        let name = exe
            .file_name()
            .ok_or_else(|| io::Error::other("application executable has no name"))?;
        // Keep generated names in a separate namespace; '~' is reserved for the
        // instance suffix. Names that normalize alike still get distinct live slots.
        let mut stem: String = name
            .to_string_lossy()
            .chars()
            .take(48)
            .map(|ch| {
                if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        if stem.as_bytes() != name.as_encoded_bytes() {
            // Retain a stable disambiguator when escaping or shortening a name.
            let id = name
                .as_encoded_bytes()
                .iter()
                .fold(0xcbf29ce484222325u64, |hash, &byte| {
                    (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
                });
            stem.push_str(&format!("~{id:016x}"));
        }
        self.automatic(&format!("app-{stem}"))
    }
    /// Explicit daemon destination for captures or device sinks such as /dev/full.
    pub fn at(&self, path: &Path) -> io::Result<FileSink> {
        FileSink::open(path, self.max_file_bytes, self.keep_files, None)
    }
    fn automatic(&self, stem: &str) -> io::Result<FileSink> {
        fs::create_dir_all(&self.directory)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.directory.display())))?;
        for slot in 1..=u32::MAX {
            let filename = if slot == 1 {
                format!("{stem}.log")
            } else {
                format!("{stem}~{slot}.log")
            };
            let path = self.directory.join(&filename);
            // The lock must not move with the active file at rotation. Never unlink
            // it: two open descriptors for different lock inodes would both win.
            let lockpath = self.directory.join(format!(".{filename}.lock"));
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let lock = match options.open(&lockpath) {
                Ok(file) => file,
                // Another service account can own an earlier instance's files.
                // Do not attempt to append to or rotate that account's history.
                #[cfg(unix)]
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        && lockpath.symlink_metadata().is_ok_and(|m| {
                            use std::os::unix::fs::MetadataExt;
                            m.is_file() && m.uid() != unsafe { libc::geteuid() }
                        }) =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{}: {e}", lockpath.display()),
                    ));
                }
            };
            if !lock.metadata()?.is_file() {
                return Err(io::Error::other(format!(
                    "{}: expected regular lock file",
                    lockpath.display()
                )));
            }
            match lock.try_lock() {
                Ok(()) => {
                    return FileSink::open(&path, self.max_file_bytes, self.keep_files, Some(lock));
                }
                Err(fs::TryLockError::WouldBlock) => continue,
                Err(fs::TryLockError::Error(e)) => return Err(e),
            }
        }
        Err(io::Error::other("all log file slots are in use"))
    }
}

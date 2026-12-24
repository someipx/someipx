// Non-Unix builds ship the unsupported IPC entry point below.
#[cfg(unix)]
use someipx_daemon::server::{DaemonBuilder, parse_socket_mode, resolve_socket_group};
#[cfg(unix)]
use someipx_runtime::limits::{LOG_FLUSH_TIMEOUT, MAX_REACTORS};

#[cfg(unix)]
fn main() -> std::io::Result<()> {
    run_cli().inspect_err(|_| {
        // Failed startup has no normal shutdown sequence to drain its diagnostic records.
        someipx_observability::flush(LOG_FLUSH_TIMEOUT);
    })
}

#[cfg(unix)]
fn run_cli() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os()
        .map(|argument| {
            argument.into_string().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "arguments must be UTF-8")
            })
        })
        .collect::<std::io::Result<_>>()?;
    if args.iter().any(|x| x == "--help") {
        println!(
            "someipxd [--socket PATH] [--socket-mode MODE] [--socket-group GROUP] [--admin-socket PATH] [--admin-uid UID ...] [--lock-platform-config] [--config FILE ...] [--allow-unconfigured] [--workers 1..16]\nSee doc/progress.md for implementation status."
        );
        return Ok(());
    }
    let mut cursor = 1;
    let mut config_files = 0;
    while cursor < args.len() {
        match args[cursor].as_str() {
            "--allow-unconfigured" | "--lock-platform-config" => cursor += 1,
            "--socket" | "--socket-mode" | "--socket-group" | "--admin-socket" | "--admin-uid"
            | "--config" | "--workers" => {
                if args.get(cursor + 1).is_none_or(|v| v.starts_with("--")) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "missing option value",
                    ));
                }
                if args[cursor] == "--config" {
                    config_files += 1;
                    if config_files > someipx_config::MAX_OWNER_DOCUMENTS {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "at most {} startup configuration files are allowed",
                                someipx_config::MAX_OWNER_DOCUMENTS
                            ),
                        ));
                    }
                }
                cursor += 2;
            }
            other => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unknown option: {other}"),
                ));
            }
        }
    }
    let value = |flag: &str| {
        args.windows(2)
            .find(|a| a[0] == flag)
            .map(|a| a[1].as_str())
    };
    let mut builder = DaemonBuilder::new()
        .allow_unconfigured(args.iter().any(|a| a == "--allow-unconfigured"))
        .lock_platform_config(args.iter().any(|a| a == "--lock-platform-config"))
        .install_signal_handlers(true)
        .configure_logging(true)
        .notify_systemd(true);
    if let Some(path) = value("--socket") {
        builder = builder.socket_path(path);
    }
    if let Some(mode) = value("--socket-mode") {
        builder = builder.socket_mode(parse_socket_mode(mode)?);
    }
    if let Some(group) = value("--socket-group") {
        builder = builder.socket_group(Some(resolve_socket_group(group)?));
    }
    if let Some(admin_socket) = value("--admin-socket") {
        builder = builder.admin_socket_path(admin_socket);
    }
    if let Some(raw_workers) = value("--workers") {
        let count = raw_workers.parse::<usize>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid worker count")
        })?;
        if !(1..=MAX_REACTORS).contains(&count) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "workers must be 1..16",
            ));
        }
        builder = builder.workers(count);
    }
    for pair in args.windows(2).filter(|a| a[0] == "--admin-uid") {
        let uid = pair[1].parse::<u32>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --admin-uid")
        })?;
        builder = builder.admin_uid(uid);
    }
    for pair in args.windows(2).filter(|a| a[0] == "--config") {
        builder = builder.config_file(&pair[1]);
    }
    let (_tx, rx) = tokio::sync::watch::channel(false);
    builder.run_with_shutdown(rx)
}

#[cfg(not(unix))]
fn main() {
    eprintln!("local transport backend unavailable on this build");
    std::process::exit(1);
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use someipx_daemon::{BoundSocketPath, server::generate_boot_id};

    #[test]
    fn captured_socket_path_cleanup_skips_completed_replacements() {
        use std::os::unix::{fs::symlink, net::UnixListener};
        let directory = std::env::temp_dir().join(format!(
            "sx-owned-ipc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("ipc");
        let failed_startup = || -> std::io::Result<()> {
            let _listener = UnixListener::bind(&path)?;
            let _owned_path = BoundSocketPath::capture(&path)?;
            Err(std::io::Error::other("later startup step failed"))
        };
        assert!(failed_startup().is_err());
        assert!(!path.exists(), "startup failure retained its socket path");
        for replacement in ["listener", "file", "symlink"] {
            let listener = UnixListener::bind(&path).unwrap();
            let owned_path = BoundSocketPath::capture(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            let replacement_listener = if replacement == "listener" {
                Some(UnixListener::bind(&path).unwrap())
            } else {
                if replacement == "file" {
                    std::fs::write(&path, b"new owner").unwrap();
                } else {
                    symlink("new-owner-target", &path).unwrap();
                }
                None
            };
            owned_path.remove().unwrap();
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{replacement}");
            drop((replacement_listener, listener));
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn parse_socket_mode_validates_octal_bounds_and_owner_rw() {
        for (input, expected) in [
            ("0600", 0o600),
            ("600", 0o600),
            ("0660", 0o660),
            ("660", 0o660),
            ("0666", 0o666),
            ("0770", 0o770),
        ] {
            assert_eq!(parse_socket_mode(input).unwrap(), expected, "{input}");
        }
        for bad in [
            "", "0000", "0400", "0500", "0888", "01660", "4777", "abc", "-0600", "00600",
        ] {
            assert!(parse_socket_mode(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn resolve_socket_group_handles_numeric_named_and_missing_groups() {
        assert_eq!(resolve_socket_group("0").unwrap(), 0);
        assert_eq!(resolve_socket_group("42").unwrap(), 42);
        assert!(resolve_socket_group("").is_err());
        assert!(resolve_socket_group("bad\0name").is_err());
        assert_eq!(
            resolve_socket_group("someipx_nonexistent_group_xyz")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );

        let egid = unsafe { libc::getegid() };
        let mut group = unsafe { std::mem::zeroed::<libc::group>() };
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::group = std::ptr::null_mut();
        let rc = unsafe {
            libc::getgrgid_r(
                egid,
                &mut group,
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 && !result.is_null() && !group.gr_name.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(group.gr_name) }
                .to_str()
                .unwrap();
            assert_eq!(resolve_socket_group(name).unwrap(), egid);
        }
    }

    #[test]
    fn generate_boot_id_is_nonzero_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let id = generate_boot_id().unwrap();
            assert_ne!(id, 0);
            assert!(seen.insert(id), "duplicate boot id {id}");
        }
    }
}

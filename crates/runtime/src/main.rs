// Non-Unix builds ship the unsupported IPC entry point below. Keep the
// daemon modules in test builds for their platform-independent tests.
#[cfg(any(unix, test))]
use someipx_runtime::limits::*;
#[cfg(any(unix, test))]
mod discovery;
#[cfg(any(unix, test))]
mod endpoint_pool;
#[cfg(any(unix, test))]
mod event_bridge;
#[cfg(any(unix, test))]
mod execution;
#[cfg(any(unix, test))]
mod host;
#[cfg(unix)]
mod ipc_session;
#[cfg(any(unix, test))]
mod network;
#[cfg(any(unix, test))]
mod outbound;
#[cfg(any(unix, test))]
mod remote;
#[cfg(any(unix, test))]
mod secure_network;
#[cfg(any(unix, test))]
mod stream_send;
#[cfg(any(unix, test))]
fn report_config_error(e: someipx_config::ConfigError) -> String {
    log::warn!(target: "runtime.config",
        "configuration rejected source={} field={} reason={}{}", e.source_name, e.field, e.reason, e.other);
    e.to_string()
}
#[cfg(any(unix, test))]
fn attach_configuration<D: Into<someipx_config::AttachedDocument>>(
    store: &mut someipx_config::ConfigStore,
    owner: someipx_config::ConfigOwner,
    documents: Vec<D>,
) -> Result<bool, String> {
    let source = match &owner {
        someipx_config::ConfigOwner::Application(name) => name.as_str(),
        someipx_config::ConfigOwner::Deployment => "daemon",
    }
    .to_owned();
    let before_revision = store.effective().revision;
    let existing_domains: std::collections::BTreeSet<String> = if documents.is_empty() {
        std::collections::BTreeSet::new()
    } else {
        store.effective().domains.keys().cloned().collect()
    };
    store
        .attach_validated(owner, documents, |effective| {
            endpoint_pool::prepare(effective).map_err(|e| {
                // The OS or TLS library can include a key path in its error text.
                log::warn!(target: "runtime.config",
                    "configuration rejected source={source} stage=endpoint_preparation reason={:?}", e.kind());
                format!("endpoint preparation: {e}")
            })
        })
        .map_err(|error| match error {
            someipx_config::ConfigAttachError::Config(e) => report_config_error(e),
            someipx_config::ConfigAttachError::Validation(message) => message,
        })?;
    let changed = store.effective().revision != before_revision;
    if changed {
        for (name, domain) in &store.effective().domains {
            if !existing_domains.contains(name)
                && let Some(warning) = domain.sd_port_warning()
            {
                log::warn!(target: "runtime.config", "{warning}");
            }
        }
    }
    Ok(changed)
}
#[cfg(any(unix, test))]
fn detach_configuration(store: &mut someipx_config::ConfigStore, source: &str) -> bool {
    let before_revision = store.effective().revision;
    match store.detach(source) {
        Ok(true) if store.effective().revision != before_revision => {
            if let Err(e) = endpoint_pool::prepare(store.effective()) {
                log::warn!("endpoint cleanup: {e}");
            }
            true
        }
        Ok(_) => false,
        Err(e) => {
            log::warn!("configuration cleanup: {e}");
            false
        }
    }
}
#[cfg(test)]
mod configuration_cleanup_tests {
    use super::*;
    use std::io::{Read, Write};
    #[cfg(unix)]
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
    fn departing_declarer_releases_its_endpoint_without_disrupting_a_dependent() {
        let _pool = endpoint_pool::TEST_POOL.blocking_lock();
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a_address = a.local_addr().unwrap();
        let b_address = b.local_addr().unwrap();
        drop((a, b));
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let text = format!(
            "schema_version=1\n[[domains]]\nname='shared'\ninterface='{interface}'\naddress='127.0.0.1'\n[[services]]\ndomain='shared'\nservice_id=1\ninstance_id=1\nmajor=1\ntcp_port={}\n[[services.methods]]\nid=1\ntransport='tcp'\n",
            a_address.port()
        );
        let a = someipx_config::ConfigDocument::parse("a.toml", &text).unwrap();
        let mut b = a.clone();
        b.source = "b.toml".into();
        b.domains.clear();
        b.services[0].service_id = 2;
        b.services[0].tcp_port = Some(b_address.port());
        let mut store = someipx_config::ConfigStore::new();
        attach_configuration(&mut store, "a".into(), vec![a]).unwrap();
        attach_configuration(&mut store, "b".into(), vec![b]).unwrap();
        let b_generation = endpoint_pool::generation(b_address, false, false).unwrap();
        detach_configuration(&mut store, "a");
        assert_eq!(store.effective().services.len(), 1);
        assert!(
            store
                .effective()
                .services
                .keys()
                .all(|key| key.service_id == 2)
        );
        assert!(store.effective().domains.contains_key("shared"));
        assert_eq!(endpoint_pool::generation(a_address, false, false), None);
        let released = std::net::TcpListener::bind(a_address).unwrap();
        assert_eq!(
            endpoint_pool::generation(b_address, false, false),
            Some(b_generation)
        );
        let mut client = std::net::TcpStream::connect(b_address).unwrap();
        client.write_all(b"still active").unwrap();
        let listener = endpoint_pool::tcp(b_address, false).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        let mut bytes = [0; 12];
        accepted.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"still active");
        drop((accepted, client, listener, released));
        detach_configuration(&mut store, "b");
        assert!(store.effective().domains.is_empty());
        assert!(store.effective().services.is_empty());
        assert_eq!(endpoint_pool::generation(b_address, false, false), None);
        std::net::TcpListener::bind(b_address).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn accept_backoff_error_classifies_resource_exhaustion() {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(is_accept_backoff_error(&err), "code={code}");
        }
        for code in [libc::ECONNABORTED, libc::ECONNRESET, libc::EINTR] {
            let err = std::io::Error::from_raw_os_error(code);
            assert!(!is_accept_backoff_error(&err), "code={code}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn config_worker_joins_cleanly_after_configuration_handles_drop() {
        let state = State::new(someipx_runtime::Runtime::new(7));
        let (configuration, worker) =
            Configuration::new(someipx_config::ConfigStore::new(), state).unwrap();
        let clone = configuration.clone();
        drop(clone);
        drop(configuration);
        worker.join().unwrap();
    }
    #[test]
    fn empty_configuration_attach_skips_endpoint_prepare_and_revision_bump() {
        let _pool = endpoint_pool::TEST_POOL.blocking_lock();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let interface = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        let text = format!(
            "schema_version=1\n[[domains]]\nname='empty-test'\ninterface='{interface}'\naddress='127.0.0.1'\n[[services]]\ndomain='empty-test'\nservice_id=1\ninstance_id=1\nmajor=1\ntcp_port={}\n[[services.methods]]\nid=1\ntransport='tcp'\n",
            address.port()
        );
        let doc = someipx_config::AttachedDocument::parse("a.toml", &text).unwrap();
        let mut store = someipx_config::ConfigStore::new();
        assert!(attach_configuration(&mut store, "a".into(), vec![doc]).unwrap());
        let rev = store.effective().revision;
        let generation = endpoint_pool::generation(address, false, false).unwrap();
        assert!(
            !attach_configuration(
                &mut store,
                "empty".into(),
                Vec::<someipx_config::AttachedDocument>::new(),
            )
            .unwrap()
        );
        assert_eq!(store.effective().revision, rev);
        assert_eq!(
            endpoint_pool::generation(address, false, false),
            Some(generation)
        );
        assert!(!detach_configuration(&mut store, "empty"));
        assert_eq!(store.effective().revision, rev);
        assert!(detach_configuration(&mut store, "a"));
    }
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn committed_configuration_is_visible_in_diagnostics_immediately() {
        let _pool = endpoint_pool::TEST_POOL.lock().await;
        let state = State::new(someipx_runtime::Runtime::new(1));
        let (configuration, worker) =
            Configuration::new(someipx_config::ConfigStore::new(), state.clone()).unwrap();
        execution::publish_runtime_diagnostics(&state, 2);
        state
            .borrow_mut()
            .set_sd_diagnostics("d", Some(serde_json::json!({"peers": 1})));
        let snapshot = || {
            state
                .borrow()
                .capture_observer_snapshot(1, None)
                .unwrap()
                .into_value()
        };
        let initial = snapshot();
        assert_eq!(initial["diagnostics"]["configuration_revision"], 0);
        assert_eq!(
            initial["diagnostics"]["security_profiles"],
            serde_json::json!([])
        );
        struct Directory(std::path::PathBuf);
        impl Drop for Directory {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = Directory(std::env::temp_dir().join(format!(
            "sx-config-diag-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir(&directory.0).unwrap();
        let trust = directory.0.join("ca.pem");
        let pem = {
            use openssl::{
                asn1::Asn1Time,
                bn::BigNum,
                hash::MessageDigest,
                pkey::PKey,
                rsa::Rsa,
                x509::{X509, X509NameBuilder, extension::BasicConstraints},
            };
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut subject = X509NameBuilder::new().unwrap();
            subject.append_entry_by_text("CN", "diag-test-ca").unwrap();
            let subject = subject.build();
            let mut cert = X509::builder().unwrap();
            cert.set_version(2).unwrap();
            cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            cert.set_subject_name(&subject).unwrap();
            cert.set_issuer_name(&subject).unwrap();
            cert.set_pubkey(&key).unwrap();
            cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            cert.sign(&key, MessageDigest::sha256()).unwrap();
            cert.build().to_pem().unwrap()
        };
        std::fs::write(&trust, &pem).unwrap();
        let text = format!(
            "schema_version=1\n[[security_profiles]]\nname=\"peer\"\ntrust_file=\"{}\"\n",
            trust.display()
        );
        configuration
            .change("application:owner:1", Some(text))
            .await
            .unwrap();
        // Visible right after commit without waiting for any reactor worker.
        let attached = snapshot();
        assert_eq!(attached["diagnostics"]["configuration_revision"], 1);
        assert_eq!(
            attached["diagnostics"]["security_profiles"],
            serde_json::json!(["peer"])
        );
        assert_eq!(attached["diagnostics"]["execution_workers"], 2);
        assert_eq!(attached["diagnostics"]["sd"]["d"]["peers"], 1);

        // Periodic runtime telemetry refresh must not clobber configuration fields.
        execution::publish_runtime_diagnostics(&state, 2);
        let after_telemetry = snapshot();
        assert_eq!(after_telemetry["diagnostics"]["configuration_revision"], 1);
        assert_eq!(
            after_telemetry["diagnostics"]["security_profiles"],
            serde_json::json!(["peer"])
        );
        assert_eq!(after_telemetry["diagnostics"]["sd"]["d"]["peers"], 1);

        configuration
            .change("application:owner:1", None)
            .await
            .unwrap();
        let detached = snapshot();
        assert_eq!(detached["diagnostics"]["configuration_revision"], 2);
        assert_eq!(
            detached["diagnostics"]["security_profiles"],
            serde_json::json!([])
        );
        drop(configuration);
        worker.join().unwrap();
    }
    #[cfg(unix)]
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
    #[cfg(unix)]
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
    #[cfg(unix)]
    #[test]
    fn generate_boot_id_is_nonzero_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let id = generate_boot_id().unwrap();
            assert_ne!(id, 0);
            assert!(seen.insert(id), "duplicate boot id {id}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn daemon_thread_start_hook_fires_for_config_and_reactors() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                someipx_runtime::set_thread_start_hook(None);
            }
        }
        let seen = std::sync::Arc::new(parking_lot::Mutex::new(Vec::<(
            someipx_runtime::DaemonThreadRole,
            usize,
            String,
        )>::new()));
        let sink = seen.clone();
        someipx_runtime::set_thread_start_hook(Some(std::sync::Arc::new(move |info| {
            sink.lock()
                .push((info.role, info.index, info.name.to_owned()));
        })));
        let _reset = Reset;
        let state = State::new(someipx_runtime::Runtime::new(9));
        let (configuration, config_worker) =
            Configuration::new(someipx_config::ConfigStore::new(), state.clone()).unwrap();
        let (stopping, shutdown) = tokio::sync::watch::channel(false);
        let pool = execution::WorkerPool::start(
            2,
            state,
            configuration.clone(),
            ipc_session::AdminPolicy::for_current_user(),
            true,
            shutdown,
        )
        .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while seen.lock().len() < 3 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = stopping.send(true);
        pool.join().unwrap();
        drop(configuration);
        config_worker.join().unwrap();
        let mut entries = seen.lock().clone();
        entries.sort_by_key(|(role, index, _)| (*role as u8, *index));
        entries.dedup();
        assert_eq!(
            entries,
            vec![
                (
                    someipx_runtime::DaemonThreadRole::Reactor,
                    0,
                    "someipx-io-0".into()
                ),
                (
                    someipx_runtime::DaemonThreadRole::Reactor,
                    1,
                    "someipx-io-1".into()
                ),
                (
                    someipx_runtime::DaemonThreadRole::Configuration,
                    0,
                    "someipx-config".into()
                ),
            ]
        );
    }
}
#[cfg(unix)]
fn generate_boot_id() -> std::io::Result<u64> {
    let mut bytes = [0u8; 8];
    loop {
        getrandom::fill(&mut bytes)
            .map_err(|e| std::io::Error::other(format!("boot id CSPRNG failed: {e}")))?;
        let boot = u64::from_ne_bytes(bytes);
        if boot != 0 {
            return Ok(boot);
        }
    }
}
#[cfg(unix)]
fn parse_socket_mode(value: &str) -> std::io::Result<u32> {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket mode must be 1..4 octal digits (0600..0777)",
        ));
    }
    let mode = u32::from_str_radix(value, 8).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket mode")
    })?;
    if !(0o600..=0o777).contains(&mode) || (mode & 0o600) != 0o600 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket mode must be in 0600..0777 and preserve owner read/write",
        ));
    }
    Ok(mode)
}
#[cfg(unix)]
fn resolve_socket_group(value: &str) -> std::io::Result<libc::gid_t> {
    if value.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket group must not be empty",
        ));
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse::<libc::gid_t>().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid numeric socket group",
            )
        });
    }
    let name = std::ffi::CString::new(value).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid socket group name",
        )
    })?;
    let initial = {
        let hinted = unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) };
        if hinted > 0 {
            (hinted as usize).clamp(1024, 65536)
        } else {
            1024
        }
    };
    let mut buffer = vec![0u8; initial];
    let mut group: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    loop {
        // SAFETY: `getgrnam_r` is thread-safe and writes into `group` and `buffer`.
        let rc = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut group,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("socket group not found: {value}"),
                ));
            }
            return Ok(group.gr_gid);
        }
        if rc == libc::ERANGE && buffer.len() < 1024 * 1024 {
            buffer.resize((buffer.len() * 2).min(1024 * 1024), 0);
            continue;
        }
        return Err(std::io::Error::from_raw_os_error(rc));
    }
}
#[cfg(any(unix, test))]
pub(crate) type State = execution::SharedState;
#[cfg(unix)]
type ConfigurationResult = Result<Option<someipx_config::ConfigDocument>, String>;
#[cfg(unix)]
enum ConfigCommand {
    Change {
        source: String,
        text: Option<String>,
        reply: tokio::sync::oneshot::Sender<ConfigurationResult>,
    },
    ReloadSecurity {
        reply:
            tokio::sync::oneshot::Sender<Result<std::collections::BTreeMap<String, u64>, String>>,
    },
    Refresh,
}
#[cfg(unix)]
pub(crate) struct ConfigWorker {
    join: std::thread::JoinHandle<()>,
}
#[cfg(unix)]
impl ConfigWorker {
    pub(crate) fn join(self) -> std::io::Result<()> {
        if self.join.join().is_err() {
            log::error!("configuration thread panicked");
            Err(std::io::Error::other("configuration thread failed"))
        } else {
            Ok(())
        }
    }
}
#[cfg(unix)]
#[derive(Clone)]
pub(crate) struct Configuration {
    sender: tokio::sync::mpsc::Sender<ConfigCommand>,
    snapshots: tokio::sync::watch::Sender<someipx_config::ConfigStore>,
    refresh_pending: std::sync::Arc<std::sync::atomic::AtomicBool>,
    retry_needed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
#[cfg(unix)]
impl Configuration {
    fn new(
        initial: someipx_config::ConfigStore,
        state: State,
    ) -> std::io::Result<(Self, ConfigWorker)> {
        state
            .borrow_mut()
            .expect_task(MAX_REACTORS, "configuration", false);
        execution::publish_config_diagnostics(&state, &initial);
        let (snapshots, _) = tokio::sync::watch::channel(initial.effective_view());
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<ConfigCommand>(CONFIG_INBOX_ITEMS);
        let publications = snapshots.clone();
        let refresh_pending = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let retry_needed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pending = refresh_pending.clone();
        let retry_flag = retry_needed.clone();
        let join = std::thread::Builder::new()
            .name("someipx-config".into())
            .spawn(move || {
                someipx_runtime::invoke_thread_start_hook(
                    someipx_runtime::DaemonThreadRole::Configuration,
                    0,
                    "someipx-config",
                );
                let _guard =
                    execution::CriticalThread::new(state.clone(), MAX_REACTORS, "configuration");
                let mut store = initial;
                let mut last_network_revision = None;
                let mut retry = false;
                let mut refresh_failed = false;
                let mut endpoint_failures = Vec::new();
                while let Some(command) = receiver.blocking_recv() {
                    let (source, text, reply) = match command {
                        ConfigCommand::Change {
                            source,
                            text,
                            reply,
                        } => (source, text, reply),
                        ConfigCommand::ReloadSecurity { reply } => {
                            let res = endpoint_pool::reload_security(store.effective()).map_err(
                                |error| {
                                    // Avoid echoing raw private key paths/URIs in IPC replies.
                                    log::warn!(
                                        target: "runtime.config",
                                        "security reload rejected reason={:?}",
                                        error.kind()
                                    );
                                    format!("security reload failed: {:?}", error.kind())
                                },
                            );
                            if let Ok(generations) = &res {
                                log::info!(
                                    target: "runtime.config",
                                    "security reloaded profiles={:?}",
                                    generations
                                );
                            }
                            let _ = reply.send(res);
                            continue;
                        }
                        ConfigCommand::Refresh => {
                            let interfaces = host::interface_snapshot();
                            if last_network_revision != Some(interfaces.revision) || retry {
                                match endpoint_pool::refresh(store.effective(), &interfaces) {
                                    Ok(failures) => {
                                        if failures != endpoint_failures {
                                            if let Some((address, kind)) = failures.first() {
                                                log::warn!("network endpoint preparation pending count={} first_endpoint={address} kind={kind:?}", failures.len());
                                            } else {
                                                log::info!("network endpoints prepared");
                                            }
                                            endpoint_failures = failures;
                                        }
                                        if refresh_failed {
                                            log::info!("network endpoint preparation recovered");
                                        }
                                        refresh_failed = false;
                                        retry = !endpoint_failures.is_empty();
                                        retry_flag
                                            .store(retry, std::sync::atomic::Ordering::Release);
                                        last_network_revision = Some(interfaces.revision);
                                    }
                                    Err(error) => {
                                        if !refresh_failed {
                                            log::warn!(
                                                "network endpoint preparation failed: {error}"
                                            );
                                        }
                                        refresh_failed = true;
                                        retry = true;
                                        retry_flag.store(true, std::sync::atomic::Ordering::Release);
                                    }
                                }
                            }
                            pending.store(false, std::sync::atomic::Ordering::Release);
                            continue;
                        }
                    };
                    let attaching = text.is_some();
                    let mut effective_changed = false;
                    let result: ConfigurationResult = (|| {
                        let declaration = if let Some(text) = text {
                            if text.is_empty() {
                                effective_changed = attach_configuration(
                                    &mut store,
                                    source.clone().into(),
                                    Vec::<someipx_config::AttachedDocument>::new(),
                                )?;
                                None
                            } else {
                                let attached =
                                    someipx_config::AttachedDocument::parse(&source, &text)
                                        .map_err(report_config_error)?;
                                let mut declaration = attached.document.clone();
                                effective_changed = attach_configuration(
                                    &mut store,
                                    source.clone().into(),
                                    vec![attached],
                                )?;
                                // When an application references preloaded domains without
                                // declaring them inline, attach the resolved domain entries
                                // so runtime E2E/Client-ID and discovery checks match deployment.
                                let effective = store.effective();
                                let mut needed: std::collections::BTreeSet<String> = declaration
                                    .contracts()
                                    .map(|s| s.domain.clone())
                                    .collect();
                                for existing in &declaration.domains {
                                    needed.remove(&existing.name);
                                }
                                for name in needed {
                                    if let Some(domain) = effective.domains.get(&name) {
                                        declaration.domains.push(domain.clone());
                                    }
                                }
                                Some(declaration)
                            }
                        } else {
                            effective_changed = detach_configuration(&mut store, &source);
                            None
                        };
                        Ok(declaration)
                    })();
                    if result.is_ok() && effective_changed {
                        last_network_revision = None;
                        log::info!("configuration committed revision={} attaching={attaching} source={source:?}", store.effective().revision);
                        // Publish config diagnostics before replying so an immediate Snapshot
                        // after Attach/Detach never observes stale configuration fields.
                        execution::publish_config_diagnostics(&state, &store);
                        publications.send_replace(store.effective_view());
                    }
                    if let Err(Ok(_)) = reply.send(result)
                        && attaching
                        && detach_configuration(&mut store, &source)
                    {
                        last_network_revision = None;
                        execution::publish_config_diagnostics(&state, &store);
                        publications.send_replace(store.effective_view());
                    }
                }
            })?;
        Ok((
            Self {
                sender,
                snapshots,
                refresh_pending,
                retry_needed,
            },
            ConfigWorker { join },
        ))
    }
    pub(crate) fn needs_endpoint_retry(&self) -> bool {
        self.retry_needed.load(std::sync::atomic::Ordering::Acquire)
    }
    pub(crate) fn sole_domain(&self) -> Option<String> {
        let store = self.snapshots.borrow();
        let domains = &store.effective().domains;
        if domains.len() == 1 {
            domains.keys().next().cloned()
        } else {
            None
        }
    }
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<someipx_config::ConfigStore> {
        self.snapshots.subscribe()
    }
    // Coalesce network changes without blocking interface observation on a
    // busy configuration thread. The worker reads the latest snapshot.
    pub(crate) fn refresh_network(&self) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        if !self.refresh_pending.swap(true, AcqRel)
            && self.sender.try_send(ConfigCommand::Refresh).is_err()
        {
            self.refresh_pending.store(false, Release);
        }
    }
    pub(crate) fn has_domain(&self, domain: &str) -> bool {
        self.snapshots
            .borrow()
            .effective()
            .domains
            .contains_key(domain)
    }
    pub(crate) async fn reload_security(
        &self,
    ) -> Result<std::collections::BTreeMap<String, u64>, String> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.sender
            .send(ConfigCommand::ReloadSecurity { reply })
            .await
            .map_err(|_| "configuration worker stopped")?;
        result.await.map_err(|_| "configuration worker stopped")?
    }
    pub(crate) async fn change(
        &self,
        source: &str,
        text: Option<String>,
    ) -> Result<Option<someipx_config::ConfigDocument>, String> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.sender
            .send(ConfigCommand::Change {
                source: source.into(),
                text,
                reply,
            })
            .await
            .map_err(|_| "configuration worker stopped")?;
        let declaration = result.await.map_err(|_| "configuration worker stopped")??;
        Ok(declaration)
    }
}
/// Remember the bound pathname identity for startup-error cleanup. Normal
/// shutdown skips completed replacements instead of unlinking unconditionally.
/// Operators must still stop the owner before replacing a live IPC path.
#[cfg(unix)]
struct BoundSocketPath {
    path: Option<std::path::PathBuf>,
    device: u64,
    inode: u64,
}
#[cfg(unix)]
impl BoundSocketPath {
    fn capture(path: impl AsRef<std::path::Path>) -> std::io::Result<Self> {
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
    fn remove(mut self) -> std::io::Result<()> {
        self.remove_owned()
    }
}
#[cfg(unix)]
impl Drop for BoundSocketPath {
    fn drop(&mut self) {
        if let Err(error) = self.remove_owned() {
            log::warn!("IPC socket path cleanup failed: {error}");
        }
    }
}
#[cfg(unix)]
fn is_accept_backoff_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}
#[cfg(unix)]
fn main() -> std::io::Result<()> {
    run_daemon().inspect_err(|_| {
        // Failed startup has no normal shutdown sequence to drain its diagnostic records.
        someipx_observability::flush(LOG_FLUSH_TIMEOUT);
    })
}
#[cfg(unix)]
static SIGHUP_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

#[cfg(unix)]
unsafe fn errno_ptr() -> *mut libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe {
        libc::__error()
    }
    #[cfg(target_os = "nto")]
    unsafe {
        libc::__get_errno_ptr()
    }
}

#[cfg(unix)]
extern "C" fn handle_sighup(_: libc::c_int) {
    let fd = SIGHUP_WRITE_FD.load(std::sync::atomic::Ordering::Relaxed);
    if fd >= 0 {
        // Save and restore thread-local errno so interrupting a syscall never corrupts it.
        let saved = unsafe { *errno_ptr() };
        let byte = 1u8;
        // Async-signal-safe non-blocking write to self-pipe.
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast(), 1);
            *errno_ptr() = saved;
        }
    }
}

#[cfg(unix)]
struct SighupPipe {
    read: std::os::unix::net::UnixStream,
    _write: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl SighupPipe {
    fn install() -> std::io::Result<Self> {
        use std::os::fd::AsRawFd;
        let (read, write) = std::os::unix::net::UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        SIGHUP_WRITE_FD.store(write.as_raw_fd(), std::sync::atomic::Ordering::SeqCst);
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle_sighup as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut()) != 0 {
                SIGHUP_WRITE_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(Self {
            read,
            _write: write,
        })
    }
}

#[cfg(unix)]
impl Drop for SighupPipe {
    fn drop(&mut self) {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(libc::SIGHUP, &action, std::ptr::null_mut());
        }
        SIGHUP_WRITE_FD.store(-1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn run_daemon() -> std::io::Result<()> {
    let args: Vec<_> = std::env::args_os()
        .map(|argument| {
            argument.into_string().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "arguments must be UTF-8")
            })
        })
        .collect::<std::io::Result<_>>()?;
    if args.iter().any(|x| x == "--help") {
        println!(
            "someipxd [--socket PATH] [--socket-mode MODE] [--socket-group GROUP] [--admin-socket PATH] [--admin-uid UID ...] [--lock-platform-config] [--config FILE ...] [--log-level LEVEL] [--log-console | --log-file FILE | --log-udp IP:PORT] [--log-filter TARGET=LEVEL] [--allow-unconfigured] [--workers 1..16]\nSee doc/progress.md for implementation status."
        );
        return Ok(());
    }
    let mut cursor = 1;
    let mut config_files = 0;
    while cursor < args.len() {
        match args[cursor].as_str() {
            "--allow-unconfigured" | "--log-console" | "--lock-platform-config" => cursor += 1,
            "--socket" | "--socket-mode" | "--socket-group" | "--admin-socket" | "--admin-uid"
            | "--config" | "--log-level" | "--log-file" | "--log-udp" | "--log-filter"
            | "--workers" => {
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
    use someipx_observability as logging;
    let value = |flag: &str| {
        args.windows(2)
            .find(|a| a[0] == flag)
            .map(|a| a[1].as_str())
    };
    let mut log_config = logging::Config::default();
    if let Some(level) = value("--log-level") {
        log_config.level = level
            .parse()
            .map_err(|_| std::io::Error::other("invalid log level"))?;
    }
    for filter in args.windows(2).filter(|a| a[0] == "--log-filter") {
        let (target, level) = filter[1].split_once('=').ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "log filter requires target=level",
            )
        })?;
        log_config.target_levels.insert(
            target.into(),
            level
                .parse()
                .map_err(|_| std::io::Error::other("invalid log filter level"))?,
        );
    }
    let console = args.iter().any(|x| x == "--log-console");
    if [
        console,
        value("--log-file").is_some(),
        value("--log-udp").is_some(),
    ]
    .into_iter()
    .filter(|yes| *yes)
    .count()
        > 1
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "choose one log destination",
        ));
    }
    let sink: Box<dyn logging::Sink> = if let Some(path) = value("--log-file") {
        Box::new(logging::FilePolicy::load()?.at(std::path::Path::new(path))?)
    } else if let Some(addr) = value("--log-udp") {
        Box::new(logging::UdpSink::new(addr.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid log UDP address")
        })?)?)
    } else if console {
        Box::new(logging::ConsoleSink)
    } else {
        Box::new(logging::FilePolicy::load()?.daemon()?)
    };
    logging::install_global(logging::Logger::new(log_config, sink)?)?;
    let allow_unconfigured = args.iter().any(|a| a == "--allow-unconfigured");
    let lock_platform_config = args.iter().any(|a| a == "--lock-platform-config");
    let socket_mode = value("--socket-mode")
        .map(parse_socket_mode)
        .transpose()?
        .unwrap_or(0o600);
    let socket_group = value("--socket-group")
        .map(resolve_socket_group)
        .transpose()?;
    let worker_count = value("--workers")
        .map(str::parse::<usize>)
        .transpose()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid worker count"))?
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(usize::from)
                .unwrap_or(1)
                .min(DEFAULT_REACTORS)
        });
    if !(1..=MAX_REACTORS).contains(&worker_count) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "workers must be 1..16",
        ));
    }
    let path = args
        .windows(2)
        .find(|a| a[0] == "--socket")
        .map(|a| a[1].clone())
        .unwrap_or_else(|| "/tmp/someipxd.sock".into());
    let admin_socket_arg = value("--admin-socket").map(str::to_owned);
    if admin_socket_arg.as_deref() == Some(path.as_str()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "--admin-socket must differ from --socket",
        ));
    }
    let mut admin_uids = std::collections::BTreeSet::new();
    for pair in args.windows(2).filter(|a| a[0] == "--admin-uid") {
        let uid = pair[1].parse::<u32>().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid --admin-uid")
        })?;
        admin_uids.insert(uid);
    }
    if admin_uids.is_empty() {
        admin_uids.insert(unsafe { libc::geteuid() });
    }
    let admin_policy = ipc_session::AdminPolicy {
        allowed_uids: admin_uids,
        require_admin_socket: admin_socket_arg.is_some(),
    };
    let mut initial = someipx_config::ConfigStore::new();
    let mut load_startup = || -> std::io::Result<()> {
        let mut documents = Vec::new();
        for pair in args.windows(2).filter(|a| a[0] == "--config") {
            let source = &pair[1];
            let text = someipx_config::read_config_file(source).inspect_err(|e| {
                log::warn!(target: "runtime.config", "configuration rejected source={source} stage=read reason={e}");
            })?;
            documents.push(
                someipx_config::AttachedDocument::parse(source, &text)
                    .map_err(report_config_error)
                    .map_err(std::io::Error::other)?,
            );
        }
        if !documents.is_empty() {
            attach_configuration(
                &mut initial,
                someipx_config::ConfigOwner::Deployment,
                documents,
            )
            .map_err(std::io::Error::other)?;
        }
        Ok(())
    };
    load_startup()?;
    if lock_platform_config {
        initial.set_platform_config_locked(true);
    }
    let listener = std::os::unix::net::UnixListener::bind(&path).inspect_err(|e| {
        log::error!(target:"runtime.lifecycle","stage=ipc_listen path={path:?} error={:?}",e.kind());
    })?;
    let socket_path = BoundSocketPath::capture(&path)?;
    if let Some(gid) = socket_group {
        let cpath = std::ffi::CString::new(path.as_str()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket path")
        })?;
        // SAFETY: `cpath` is NUL-terminated; `uid = u32::MAX` (-1) leaves owner unchanged.
        if unsafe { libc::chown(cpath.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(socket_mode))?;
    listener.set_nonblocking(true)?;
    let (admin_listener, admin_socket_path) = if let Some(admin_path) = &admin_socket_arg {
        let admin = std::os::unix::net::UnixListener::bind(admin_path)?;
        let guard = BoundSocketPath::capture(admin_path)?;
        std::fs::set_permissions(admin_path, std::fs::Permissions::from_mode(0o600))?;
        admin.set_nonblocking(true)?;
        (Some(admin), Some(guard))
    } else {
        (None, None)
    };
    let sighup_pipe = SighupPipe::install()?;
    let boot = generate_boot_id()?;
    let runtime = someipx_runtime::Runtime::new(boot);
    let state = State::new(runtime);
    let ipc_listener =
        state
            .borrow()
            .connections()
            .register(someipx_runtime::connections::Identity {
                domain: String::new(),
                services: Vec::new(),
                role: "ipc_listener",
                transport: "unix",
                local: None,
                peer: None,
                recoverable: false,
            });
    ipc_listener.ready(None, None);
    let (configuration, config_worker) = Configuration::new(initial, state.clone())?;
    let (stopping, shutdown) = tokio::sync::watch::channel(false);
    let (signal, mut requested) = tokio::sync::watch::channel(false);
    ctrlc::set_handler(move || {
        let _ = signal.send(true);
    })
    .map_err(std::io::Error::other)?;
    let mut pool = execution::WorkerPool::start(
        worker_count,
        state.clone(),
        configuration.clone(),
        admin_policy.clone(),
        allow_unconfigured,
        shutdown.clone(),
    )?;
    let reactor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = reactor.block_on(async {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::UnixListener::from_std(listener)?;
        let admin_listener = admin_listener
            .map(tokio::net::UnixListener::from_std)
            .transpose()?;
        let mut sighup_rx = tokio::net::UnixStream::from_std(sighup_pipe.read.try_clone()?)?;
        let mut sighup_buf = [0u8; 64];
        let mut sighup_open = true;
        let mut reload_task: Option<tokio::task::JoinHandle<()>> = None;
        let mut reload_queued = false;
        let mut observers = tokio::task::JoinSet::new();
        let mut stop = shutdown;
        let spawn_reload = |cfg: Configuration| {
            tokio::spawn(async move {
                log::info!(target: "runtime.config", "SIGHUP received; reloading security profiles");
                if let Err(error) = cfg.reload_security().await {
                    log::warn!(target: "runtime.config", "SIGHUP security reload rejected: {error}");
                }
            })
        };
        log::info!("someipxd async runtime ready: {path}; workers={worker_count} boot={boot}");
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = requested.changed() => break,
                read = sighup_rx.read(&mut sighup_buf), if sighup_open => {
                    match read {
                        Ok(0) => {
                            log::warn!(target: "runtime.config", "SIGHUP self-pipe closed; disabling SIGHUP reload");
                            sighup_open = false;
                            continue;
                        }
                        Err(error) => {
                            log::warn!(target: "runtime.config", "SIGHUP self-pipe read failed: {error}; disabling SIGHUP reload");
                            sighup_open = false;
                            continue;
                        }
                        Ok(_) => {}
                    }
                    // Coalesce queued SIGHUP bytes and run reloads single-flight off the accept loop.
                    while sighup_rx.try_read(&mut sighup_buf).is_ok_and(|n| n > 0) {}
                    if reload_task.is_some() {
                        reload_queued = true;
                    } else {
                        reload_task = Some(spawn_reload(configuration.clone()));
                    }
                }
                done = async { reload_task.as_mut().unwrap().await }, if reload_task.is_some() => {
                    if let Err(error) = done {
                        log::warn!(target: "runtime.config", "SIGHUP reload task failed cancelled={}", error.is_cancelled());
                    }
                    if reload_queued {
                        reload_queued = false;
                        reload_task = Some(spawn_reload(configuration.clone()));
                    } else {
                        reload_task = None;
                    }
                }
                Some(done) = observers.join_next(), if !observers.is_empty() => {
                    if let Err(error) = done {
                        log::warn!(target: "runtime.lifecycle", "observer task failed cancelled={}", error.is_cancelled());
                    }
                }
                accepted = async {
                    match &admin_listener {
                        Some(l) => l.accept().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match accepted {
                        Ok((stream, _)) => {
                            if observers.len() < OBSERVER_SLOTS {
                                observers.spawn(ipc_session::serve_admin(
                                    stream,
                                    state.clone(),
                                    configuration.clone(),
                                    admin_policy.clone(),
                                    stop.clone(),
                                ));
                            }
                        }
                        Err(error) => {
                            log::warn!(target: "runtime.lifecycle", "admin IPC accept failed: {error}");
                            if is_accept_backoff_error(&error) {
                                tokio::select! {
                                    _ = stop.changed() => break,
                                    _ = requested.changed() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                }
                            }
                        }
                    }
                }
                accepted = listener.accept() => {
                    let stream = match accepted {
                        Ok((stream, _)) => stream,
                        Err(error) => {
                            log::warn!(target: "runtime.lifecycle", "IPC accept failed: {error}");
                            if is_accept_backoff_error(&error) {
                                tokio::select! {
                                    _ = stop.changed() => break,
                                    _ = requested.changed() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                                }
                            }
                            continue;
                        }
                    };
                    let std_stream = match stream.into_std() {
                        Ok(stream) => stream,
                        Err(error) => {
                            log::warn!(target: "runtime.lifecycle", "IPC stream conversion failed: {error}");
                            continue;
                        }
                    };
                    if let Err(stream) = pool.dispatch(std_stream)
                        && observers.len() < OBSERVER_SLOTS
                    {
                        match tokio::net::UnixStream::from_std(stream) {
                            Ok(stream) => {
                                observers.spawn(ipc_session::serve_reserved(
                                    stream,
                                    state.clone(),
                                    configuration.clone(),
                                    admin_policy.clone(),
                                    stop.clone(),
                                ));
                            }
                            Err(error) => {
                                log::warn!(target: "runtime.lifecycle", "observer stream conversion failed: {error}");
                            }
                        }
                    }
                }
            }
        }
        if let Some(task) = reload_task.take() {
            task.abort();
            let _ = task.await;
        }
        observers.shutdown().await;
        Ok::<(), std::io::Error>(())
    });
    state.borrow_mut().shutdown();
    let _ = stopping.send(true);
    let joined = pool.join();
    drop(configuration);
    let config_joined = config_worker.join();
    log::info!("reactor lock metrics: {}", state.metrics());
    drop(sighup_pipe);
    let removed = socket_path.remove();
    let admin_removed = admin_socket_path.map_or(Ok(()), BoundSocketPath::remove);
    if let Err(error) = &removed {
        log::warn!("IPC socket path cleanup failed: {error}");
    }
    if let Err(error) = &admin_removed {
        log::warn!("admin IPC socket path cleanup failed: {error}");
    }
    log::info!("daemon stopped resources_released=true");
    if !someipx_observability::flush(LOG_FLUSH_TIMEOUT) {
        // The sink itself may be blocked. Reporting synchronously to stderr
        // would bypass the deadline and can prevent process termination.
        // Network tasks, IPC cleanup and worker joins have already completed.
        std::process::exit(1);
    }
    result
        .and(joined)
        .and(config_joined)
        .and(removed)
        .and(admin_removed)
}
#[cfg(not(unix))]
fn main() {
    eprintln!("local transport backend unavailable on this build");
    std::process::exit(1);
}

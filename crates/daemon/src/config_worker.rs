#[cfg(unix)]
use crate::context::DaemonContext;
use crate::endpoint_pool::EndpointPool;
#[cfg(unix)]
use crate::execution;
#[cfg(unix)]
use someipx_runtime::limits::*;
#[cfg(unix)]
use std::sync::Arc;

pub fn report_config_error(e: someipx_config::ConfigError) -> String {
    log::warn!(target: "runtime.config",
        "configuration rejected source={} field={} reason={}{}", e.source_name, e.field, e.reason, e.other);
    e.to_string()
}

pub fn attach_configuration<D: Into<someipx_config::AttachedDocument>>(
    store: &mut someipx_config::ConfigStore,
    endpoints: &EndpointPool,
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
            endpoints.prepare(effective).map_err(|e| {
                // `EndpointPool` emits sanitized stage/profile errors without key paths.
                log::warn!(
                    target: "runtime.config",
                    "configuration rejected source={source} stage=endpoint_preparation reason={:?} detail={e}",
                    e.kind()
                );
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

pub fn detach_configuration(
    store: &mut someipx_config::ConfigStore,
    endpoints: &EndpointPool,
    source: &str,
) -> bool {
    let before_revision = store.effective().revision;
    match store.detach(source) {
        Ok(true) if store.effective().revision != before_revision => {
            if let Err(e) = endpoints.prepare(store.effective()) {
                log::warn!(
                    target: "runtime.config",
                    "endpoint cleanup failed source={source} error={e}"
                );
            }
            true
        }
        Ok(_) => false,
        Err(e) => {
            log::warn!(
                target: "runtime.config",
                "configuration cleanup failed source={source} error={e}"
            );
            false
        }
    }
}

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
pub struct ConfigWorker {
    join: std::thread::JoinHandle<()>,
}

#[cfg(unix)]
impl ConfigWorker {
    pub fn join(self) -> std::io::Result<()> {
        if self.join.join().is_err() {
            log::error!(target: "runtime.lifecycle", "configuration thread panicked");
            Err(std::io::Error::other("configuration thread failed"))
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
#[derive(Clone)]
pub struct Configuration {
    sender: tokio::sync::mpsc::Sender<ConfigCommand>,
    snapshots: tokio::sync::watch::Sender<someipx_config::ConfigStore>,
    refresh_pending: Arc<std::sync::atomic::AtomicBool>,
    retry_needed: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(unix)]
impl Configuration {
    pub fn new(
        initial: someipx_config::ConfigStore,
        daemon: Arc<DaemonContext>,
    ) -> std::io::Result<(Self, ConfigWorker)> {
        daemon
            .runtime()
            .expect_task(MAX_REACTORS, "configuration", false);
        execution::publish_config_diagnostics(daemon.runtime(), &initial);
        let (snapshots, _) = tokio::sync::watch::channel(initial.effective_view());
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<ConfigCommand>(CONFIG_INBOX_ITEMS);
        let publications = snapshots.clone();
        let refresh_pending = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let retry_needed = Arc::new(std::sync::atomic::AtomicBool::new(false));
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
                let _guard = execution::CriticalThread::new(
                    Arc::clone(daemon.runtime()),
                    MAX_REACTORS,
                    "configuration",
                );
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
                            let res =
                                daemon
                                    .endpoints()
                                    .reload_security(store.effective())
                                    .map_err(|error| {
                                        // `EndpointPool` returns redacted stage/profile summaries without key paths.
                                        log::warn!(
                                            target: "runtime.config",
                                            "security reload rejected reason={:?} detail={error}",
                                            error.kind()
                                        );
                                        format!("security reload failed: {error}")
                                    });
                            match &res {
                                Ok(generations) => {
                                    daemon.runtime().record_flight_event(
                                        "security",
                                        "reloaded",
                                        None,
                                        None,
                                        None,
                                        format!("profiles={}", generations.len()),
                                    );
                                    log::info!(
                                        target: "runtime.config",
                                        "security reloaded profiles={:?}",
                                        generations
                                    );
                                }
                                Err(detail) => {
                                    daemon.runtime().record_flight_event(
                                        "security",
                                        "reload_rejected",
                                        None,
                                        None,
                                        None,
                                        format!("rollback detail={detail}"),
                                    );
                                }
                            }
                            let _ = reply.send(res);
                            continue;
                        }
                        ConfigCommand::Refresh => {
                            let interfaces = daemon.host().interface_snapshot();
                            if last_network_revision != Some(interfaces.revision) || retry {
                                match daemon.endpoints().refresh(store.effective(), &interfaces) {
                                    Ok(failures) => {
                                        if failures != endpoint_failures {
                                            if let Some((address, kind)) = failures.first() {
                                                log::warn!(
                                                    target: "runtime.config",
                                                    "network endpoint preparation pending count={} first_endpoint={address} kind={kind:?}",
                                                    failures.len()
                                                );
                                            } else {
                                                log::info!(target: "runtime.config", "network endpoints prepared");
                                            }
                                            endpoint_failures = failures;
                                        }
                                        if refresh_failed {
                                            log::info!(target: "runtime.config", "network endpoint preparation recovered");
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
                                                target: "runtime.config",
                                                "network endpoint preparation failed error={error}"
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
                                    daemon.endpoints(),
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
                                    daemon.endpoints(),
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
                            effective_changed =
                                detach_configuration(&mut store, daemon.endpoints(), &source);
                            None
                        };
                        Ok(declaration)
                    })();
                    if result.is_ok() && effective_changed {
                        last_network_revision = None;
                        log::info!(
                            target: "runtime.config",
                            "configuration committed revision={} attaching={attaching} source={source}",
                            store.effective().revision
                        );
                        // Publish config diagnostics before replying so an immediate Snapshot
                        // after Attach/Detach never observes stale configuration fields.
                        execution::publish_config_diagnostics(daemon.runtime(), &store);
                        publications.send_replace(store.effective_view());
                    }
                    if let Err(Ok(_)) = reply.send(result)
                        && attaching
                        && detach_configuration(&mut store, daemon.endpoints(), &source)
                    {
                        log::info!(
                            target: "runtime.config",
                            "configuration reverted source={source} reason=caller_disconnected revision={}",
                            store.effective().revision
                        );
                        last_network_revision = None;
                        execution::publish_config_diagnostics(daemon.runtime(), &store);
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
            && let Err(err) = self.sender.try_send(ConfigCommand::Refresh)
        {
            self.refresh_pending.store(false, Release);
            static REFRESH_DROP_RATE: someipx_observability::RateLimiter =
                someipx_observability::RateLimiter::protocol();
            if let Some(suppressed) = REFRESH_DROP_RATE.check() {
                let reason = match err {
                    tokio::sync::mpsc::error::TrySendError::Full(_) => "queue_full",
                    tokio::sync::mpsc::error::TrySendError::Closed(_) => "worker_closed",
                };
                log::warn!(
                    target: "runtime.config",
                    "event=network_refresh_dropped reason={reason}{}",
                    someipx_observability::Suppressed(suppressed)
                );
            }
        }
    }
    pub(crate) fn has_domain(&self, domain: &str) -> bool {
        self.snapshots
            .borrow()
            .effective()
            .domains
            .contains_key(domain)
    }
    pub async fn reload_security(&self) -> Result<std::collections::BTreeMap<String, u64>, String> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.sender
            .send(ConfigCommand::ReloadSecurity { reply })
            .await
            .map_err(|_| "configuration worker stopped")?;
        result.await.map_err(|_| "configuration worker stopped")?
    }
    pub async fn change(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostMonitor;
    use std::io::{Read, Write};
    use std::sync::Arc;

    #[test]
    fn departing_declarer_releases_its_endpoint_without_disrupting_a_dependent() {
        let host = Arc::new(HostMonitor::new());
        let endpoints = EndpointPool::new(host);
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
        attach_configuration(&mut store, &endpoints, "a".into(), vec![a]).unwrap();
        attach_configuration(&mut store, &endpoints, "b".into(), vec![b]).unwrap();
        let b_generation = endpoints.generation(b_address, false, false).unwrap();
        detach_configuration(&mut store, &endpoints, "a");
        assert_eq!(store.effective().services.len(), 1);
        assert!(
            store
                .effective()
                .services
                .keys()
                .all(|key| key.service_id == 2)
        );
        assert!(store.effective().domains.contains_key("shared"));
        assert_eq!(endpoints.generation(a_address, false, false), None);
        let released = std::net::TcpListener::bind(a_address).unwrap();
        assert_eq!(
            endpoints.generation(b_address, false, false),
            Some(b_generation)
        );
        let mut client = std::net::TcpStream::connect(b_address).unwrap();
        client.write_all(b"still active").unwrap();
        let listener = endpoints.tcp(b_address, false).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        let mut bytes = [0; 12];
        accepted.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"still active");
        drop((accepted, client, listener, released));
        detach_configuration(&mut store, &endpoints, "b");
        assert!(store.effective().domains.is_empty());
        assert!(store.effective().services.is_empty());
        assert_eq!(endpoints.generation(b_address, false, false), None);
        std::net::TcpListener::bind(b_address).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn config_worker_joins_cleanly_after_configuration_handles_drop() {
        let daemon = DaemonContext::new(Arc::new(someipx_runtime::Runtime::new(7)));
        let (configuration, worker) =
            Configuration::new(someipx_config::ConfigStore::new(), daemon).unwrap();
        let clone = configuration.clone();
        drop(clone);
        drop(configuration);
        worker.join().unwrap();
    }

    #[test]
    fn empty_configuration_attach_skips_endpoint_prepare_and_revision_bump() {
        let host = Arc::new(HostMonitor::new());
        let endpoints = EndpointPool::new(host);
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
        assert!(attach_configuration(&mut store, &endpoints, "a".into(), vec![doc]).unwrap());
        let rev = store.effective().revision;
        let generation = endpoints.generation(address, false, false).unwrap();
        assert!(
            !attach_configuration(
                &mut store,
                &endpoints,
                "empty".into(),
                Vec::<someipx_config::AttachedDocument>::new(),
            )
            .unwrap()
        );
        assert_eq!(store.effective().revision, rev);
        assert_eq!(
            endpoints.generation(address, false, false),
            Some(generation)
        );
        assert!(!detach_configuration(&mut store, &endpoints, "empty"));
        assert_eq!(store.effective().revision, rev);
        assert!(detach_configuration(&mut store, &endpoints, "a"));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn committed_configuration_is_visible_in_diagnostics_immediately() {
        let daemon = DaemonContext::new(Arc::new(someipx_runtime::Runtime::new(1)));
        let (configuration, worker) =
            Configuration::new(someipx_config::ConfigStore::new(), Arc::clone(&daemon)).unwrap();
        execution::publish_runtime_diagnostics(&daemon, 2);
        daemon
            .runtime()
            .set_sd_diagnostics("d", Some(serde_json::json!({"peers": 1})));
        let snapshot = || {
            daemon
                .runtime()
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
        execution::publish_runtime_diagnostics(&daemon, 2);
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
    fn daemon_thread_start_hook_fires_for_config_and_reactors() {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                someipx_runtime::set_thread_start_hook(None);
            }
        }
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<(
            someipx_runtime::DaemonThreadRole,
            usize,
            String,
        )>::new()));
        let sink = seen.clone();
        someipx_runtime::set_thread_start_hook(Some(Arc::new(move |info| {
            sink.lock()
                .push((info.role, info.index, info.name.to_owned()));
        })));
        let _reset = Reset;
        let daemon = DaemonContext::new(Arc::new(someipx_runtime::Runtime::new(9)));
        let (configuration, config_worker) =
            Configuration::new(someipx_config::ConfigStore::new(), Arc::clone(&daemon)).unwrap();
        let (stopping, shutdown) = tokio::sync::watch::channel(false);
        let pool = execution::WorkerPool::start(
            2,
            daemon,
            configuration.clone(),
            crate::ipc_session::AdminPolicy::for_current_user(),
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

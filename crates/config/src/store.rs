//! Transactional multi-owner configuration store and byte/document accounting.

use crate::{
    compile::compile,
    document::{ConfigDocument, ConfigError, EffectiveConfig, domain_worker},
    io::MAX_OWNER_DOCUMENTS,
    service::ServiceContract,
};
use std::collections::{BTreeMap, BTreeSet};

/// Deployment documents describe routes but do not themselves send requests.
pub enum ConfigOwner {
    Application(String),
    Deployment,
}
impl<T: Into<String>> From<T> for ConfigOwner {
    fn from(name: T) -> Self {
        Self::Application(name.into())
    }
}

/// A configuration document paired with its charged byte size.
/// Parsed documents retain their raw UTF-8 source byte length so `ConfigStore`
/// can enforce the total byte budget without re-serializing to TOML.
#[derive(Debug, Clone)]
pub struct AttachedDocument {
    pub document: ConfigDocument,
    pub bytes: usize,
}
impl AttachedDocument {
    pub fn parse(source: impl Into<String>, text: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            document: ConfigDocument::parse(source, text)?,
            bytes: text.len(),
        })
    }
    pub fn from_document(document: ConfigDocument) -> Self {
        let bytes = estimate_document_bytes(&document);
        Self { document, bytes }
    }
}
impl From<ConfigDocument> for AttachedDocument {
    fn from(document: ConfigDocument) -> Self {
        Self::from_document(document)
    }
}

fn estimate_service_bytes(contract: &ServiceContract) -> usize {
    let mut total = 128 + contract.domain.len() + contract.security.as_ref().map_or(0, String::len);
    total = total.saturating_add(contract.methods.len().saturating_mul(64));
    for event in &contract.events {
        total = total.saturating_add(48 + event.groups.len().saturating_mul(8));
    }
    for field in &contract.fields {
        total = total.saturating_add(80 + field.name.as_ref().map_or(0, String::len));
    }
    if let Some(groups) = &contract.groups {
        total = total.saturating_add(groups.len().saturating_mul(8));
    }
    total
}

fn estimate_document_bytes(doc: &ConfigDocument) -> usize {
    let mut total = 32usize.saturating_add(doc.source.len());
    for domain in &doc.domains {
        total = total.saturating_add(128 + domain.name.len() + domain.interface.len());
        if let Some(sd) = &domain.discovery {
            total = total
                .saturating_add(128 + sd.allowed_subscriber_addresses.len().saturating_mul(40));
        }
    }
    for service in &doc.services {
        total = total.saturating_add(estimate_service_bytes(&service.contract));
        total = total.saturating_add(service.static_subscribers.len().saturating_mul(64));
        total = total.saturating_add(service.multicast_groups.len().saturating_mul(48));
    }
    for remote in &doc.remote_services {
        total = total.saturating_add(estimate_service_bytes(&remote.contract));
        if let Some(static_sub) = &remote.static_subscription {
            total = total.saturating_add(48 + static_sub.groups.len().saturating_mul(8));
        }
    }
    for profile in &doc.security_profiles {
        total = total.saturating_add(
            128 + profile.name.len()
                + profile.trust_file.len()
                + profile.crl_file.as_ref().map_or(0, String::len)
                + profile.server_name.as_ref().map_or(0, String::len)
                + profile.certificate_file.as_ref().map_or(0, String::len)
                + profile.private_key_file.as_ref().map_or(0, String::len)
                + profile.private_key_uri.as_ref().map_or(0, String::len)
                + profile
                    .openssl_property_query
                    .as_ref()
                    .map_or(0, String::len)
                + profile
                    .openssl_providers
                    .iter()
                    .map(|s| 16 + s.len())
                    .sum::<usize>()
                + profile
                    .allowed_client_names
                    .iter()
                    .map(|s| 16 + s.len())
                    .sum::<usize>(),
        );
    }
    total
}

/// Error returned by [`ConfigStore::attach_validated`].
#[derive(Debug)]
pub enum ConfigAttachError<E> {
    Config(ConfigError),
    Validation(E),
}

#[derive(Clone)]
pub(crate) struct OwnerConfiguration {
    pub(crate) deployment: bool,
    pub(crate) documents: Vec<ConfigDocument>,
    // Accepted references bind these definitions to the dependent owner, not
    // the lifetime of the application that originally declared them.
    pub(crate) dependencies: Vec<ConfigDocument>,
    pub(crate) charged_bytes: usize,
}
impl OwnerConfiguration {
    pub(crate) fn documents(&self) -> impl Iterator<Item = &ConfigDocument> {
        self.documents.iter().chain(&self.dependencies)
    }
    fn document_count(&self) -> usize {
        self.documents.len() + self.dependencies.len()
    }
    fn new(
        owner: &str,
        deployment: bool,
        attached: Vec<AttachedDocument>,
        effective: &EffectiveConfig,
    ) -> Self {
        let mut documents = Vec::with_capacity(attached.len());
        let mut charged_bytes = 0usize;
        for entry in attached {
            charged_bytes = charged_bytes.saturating_add(entry.bytes);
            documents.push(entry.document);
        }
        let declared_domains: BTreeSet<_> = documents
            .iter()
            .flat_map(|d| &d.domains)
            .map(|d| &d.name)
            .collect();
        let declared_profiles: BTreeSet<_> = documents
            .iter()
            .flat_map(|d| &d.security_profiles)
            .map(|p| &p.name)
            .collect();
        let services = || documents.iter().flat_map(ConfigDocument::contracts);
        let domains: BTreeSet<_> = services().map(|s| &s.domain).collect();
        let profiles: BTreeSet<_> = services().filter_map(|s| s.security.as_ref()).collect();
        let mut domains = domains
            .into_iter()
            .filter(|name| !declared_domains.contains(name))
            .filter_map(|name| effective.domains.get(name).cloned());
        let mut profiles = profiles
            .into_iter()
            .filter(|name| !declared_profiles.contains(name))
            .filter_map(|name| effective.security_profiles.get(name).cloned());
        let mut dependencies = Vec::new();
        loop {
            // Keep the same per-document row limits and count dependency
            // documents/bytes against the central store's existing limits.
            let domains: Vec<_> = domains.by_ref().take(64).collect();
            let security_profiles: Vec<_> = profiles.by_ref().take(128).collect();
            if domains.is_empty() && security_profiles.is_empty() {
                break;
            }
            let dependency = ConfigDocument {
                schema_version: 1,
                logging: None,
                runtime: None,
                domains,
                security_profiles,
                services: Vec::new(),
                remote_services: Vec::new(),
                source: format!("{owner} (shared definitions)"),
            };
            charged_bytes = charged_bytes.saturating_add(estimate_document_bytes(&dependency));
            dependencies.push(dependency);
        }
        drop(domains);
        drop(profiles);
        Self {
            deployment,
            documents,
            dependencies,
            charged_bytes,
        }
    }
}

#[derive(Clone, Default)]
pub struct ConfigStore {
    pub(crate) owners: BTreeMap<String, OwnerConfiguration>,
    pub(crate) effective: EffectiveConfig,
    pub(crate) total_documents: usize,
    pub(crate) total_bytes: usize,
    platform_config_locked: bool,
}

impl ConfigStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_platform_config_locked(&mut self, locked: bool) {
        self.platform_config_locked = locked;
    }
    pub fn platform_config_locked(&self) -> bool {
        self.platform_config_locked
    }
    pub fn effective(&self) -> &EffectiveConfig {
        &self.effective
    }
    /// Read-only view containing only the compiled effective configuration (no owner table).
    pub fn effective_view(&self) -> Self {
        Self {
            owners: BTreeMap::new(),
            effective: self.effective.clone(),
            total_documents: 0,
            total_bytes: 0,
            platform_config_locked: self.platform_config_locked,
        }
    }
    /// Read-only execution view. Ownership and validation remain in the central store.
    pub fn partition(&self, worker: usize, workers: usize) -> Self {
        assert!(workers > 0 && worker < workers);
        let mut result = Self {
            owners: BTreeMap::new(),
            effective: self.effective.clone(),
            total_documents: 0,
            total_bytes: 0,
            platform_config_locked: self.platform_config_locked,
        };
        result
            .effective
            .domains
            .retain(|name, _| domain_worker(name, workers) == worker);
        result
            .effective
            .services
            .retain(|key, _| result.effective.domains.contains_key(&key.domain));
        result
            .effective
            .remote_services
            .retain(|key, _| result.effective.domains.contains_key(&key.domain));
        result
            .effective
            .static_subscriber_generations
            .retain(|key, _| result.effective.services.contains_key(key));
        result
    }
    fn preserve_static_subscriber_generations(&self, next: &mut EffectiveConfig) {
        for (service, config) in &next.services {
            if config.static_subscribers.is_empty() {
                continue;
            }
            let rows = next
                .static_subscriber_generations
                .entry(service.clone())
                .or_default();
            for subscriber in &config.static_subscribers {
                let generation = self
                    .effective
                    .static_subscriber_generations
                    .get(service)
                    .and_then(|rows| rows.get(subscriber))
                    .copied()
                    .unwrap_or(next.revision);
                rows.insert(subscriber.clone(), generation);
            }
        }
    }
    pub fn attach<D: Into<AttachedDocument>>(
        &mut self,
        owner: impl Into<ConfigOwner>,
        documents: Vec<D>,
    ) -> Result<u64, ConfigError> {
        match self.attach_validated(owner, documents, |_| Ok::<(), std::convert::Infallible>(())) {
            Ok(revision) => Ok(revision),
            Err(ConfigAttachError::Config(error)) => Err(error),
            Err(ConfigAttachError::Validation(never)) => match never {},
        }
    }
    /// Transactionally attach documents and run a post-compile validation hook
    /// (such as endpoint preparation) without cloning the owner table.
    /// Empty document sets register the owner without recompiling or running `validate`.
    pub fn attach_validated<D: Into<AttachedDocument>, E>(
        &mut self,
        owner: impl Into<ConfigOwner>,
        documents: Vec<D>,
        validate: impl FnOnce(&EffectiveConfig) -> Result<(), E>,
    ) -> Result<u64, ConfigAttachError<E>> {
        let (owner, deployment) = match owner.into() {
            ConfigOwner::Application(name) => (name, false),
            ConfigOwner::Deployment => ("daemon".into(), true),
        };
        if self.owners.contains_key(&owner) {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "owner".into(),
                reason: "already attached".into(),
                other: String::new(),
            }));
        }
        if owner.len() > 4096 || documents.len() > MAX_OWNER_DOCUMENTS || self.owners.len() >= 1024
        {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "capacity".into(),
                reason: "configuration owner/document budget exhausted".into(),
                other: String::new(),
            }));
        }
        if documents.is_empty() {
            self.owners.insert(
                owner,
                OwnerConfiguration {
                    deployment,
                    documents: Vec::new(),
                    dependencies: Vec::new(),
                    charged_bytes: 0,
                },
            );
            return Ok(self.effective.revision);
        }
        let attached: Vec<AttachedDocument> = documents.into_iter().map(Into::into).collect();
        if self.platform_config_locked && !deployment {
            for entry in &attached {
                if !entry.document.domains.is_empty() {
                    return Err(ConfigAttachError::Config(entry.document.error(
                        "domains",
                        "platform configuration is locked; applications may only reference preloaded domains",
                    )));
                }
                if !entry.document.security_profiles.is_empty() {
                    return Err(ConfigAttachError::Config(entry.document.error(
                        "security_profiles",
                        "platform configuration is locked; applications may only reference preloaded security_profiles",
                    )));
                }
            }
        }
        let configuration = OwnerConfiguration::new(&owner, deployment, attached, &self.effective);
        let added_documents = configuration.document_count();
        let added_bytes = configuration.charged_bytes;
        let next_documents = self.total_documents.saturating_add(added_documents);
        let next_bytes = self.total_bytes.saturating_add(added_bytes);
        if next_documents > 256 || next_bytes > 16 * 1024 * 1024 {
            return Err(ConfigAttachError::Config(ConfigError {
                source_name: owner,
                field: "capacity".into(),
                reason: "configuration owner/document budget exhausted".into(),
                other: String::new(),
            }));
        }
        self.owners.insert(owner.clone(), configuration);
        let mut effective = match compile(&self.owners) {
            Ok(effective) => effective,
            Err(error) => {
                self.owners.remove(&owner);
                return Err(ConfigAttachError::Config(error));
            }
        };
        effective.revision = self
            .effective
            .revision
            .checked_add(1)
            .expect("configuration revision exhausted");
        self.preserve_static_subscriber_generations(&mut effective);
        if let Err(error) = validate(&effective) {
            self.owners.remove(&owner);
            return Err(ConfigAttachError::Validation(error));
        }
        self.total_documents = next_documents;
        self.total_bytes = next_bytes;
        self.effective = effective;
        Ok(self.effective.revision)
    }
    pub fn detach(&mut self, owner: &str) -> Result<bool, ConfigError> {
        let Some(removed) = self.owners.remove(owner) else {
            return Ok(false);
        };
        let removed_documents = removed.document_count();
        let removed_bytes = removed.charged_bytes;
        if removed_documents == 0 {
            return Ok(true);
        }
        let mut effective = match compile(&self.owners) {
            Ok(effective) => effective,
            Err(error) => {
                self.owners.insert(owner.into(), removed);
                return Err(error);
            }
        };
        effective.revision = self.effective.revision + 1;
        self.preserve_static_subscriber_generations(&mut effective);
        self.total_documents = self.total_documents.saturating_sub(removed_documents);
        self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
        self.effective = effective;
        Ok(true)
    }
}

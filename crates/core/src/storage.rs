//! Profile persistence.
//!
//! Profiles are stored as a pretty-printed JSON document in the platform configuration directory,
//! or in memory for tests. Secrets are never persisted here; only keyring entry names are.

use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, CoreResult};
use crate::profile::{ConnectionProfile, PROFILE_SCHEMA_VERSION, SecretKey};
use crate::secrets::SecretStore;

/// Persistence for connection profiles.
pub trait ProfileStore: Send + Sync + 'static {
    /// Returns every stored profile.
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>>;

    /// Inserts a new profile or replaces the existing one with the same id.
    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()>;

    /// Removes the profile with the given id.
    fn remove(&self, id: Uuid) -> CoreResult<()>;
}

/// In-memory [`ProfileStore`], useful for tests and as a fallback when the config directory is
/// unavailable.
#[derive(Default)]
pub struct InMemoryProfileStore {
    profiles: Mutex<Vec<ConnectionProfile>>,
}

impl InMemoryProfileStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<ConnectionProfile>> {
        self.profiles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ProfileStore for InMemoryProfileStore {
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        Ok(self.lock().clone())
    }

    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()> {
        let mut profiles = self.lock();
        match profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            Some(slot) => *slot = profile,
            None => profiles.push(profile),
        }
        Ok(())
    }

    fn remove(&self, id: Uuid) -> CoreResult<()> {
        let mut profiles = self.lock();
        let before = profiles.len();
        profiles.retain(|profile| profile.id != id);
        if profiles.len() == before {
            return Err(CoreError::ProfileNotFound(id));
        }
        Ok(())
    }
}

/// JSON file backed [`ProfileStore`] with atomic writes.
///
/// The whole read-modify-write cycle is serialized by an internal mutex, and writes go to a
/// temporary file in the same directory before being renamed over the target, so a crash can never
/// leave a half-written profile list.
pub struct JsonProfileStore {
    path: PathBuf,
    lock: Mutex<()>,
}

impl JsonProfileStore {
    /// Opens the default profile file inside the platform configuration directory.
    pub fn open_default() -> CoreResult<Self> {
        let project_dirs = ProjectDirs::from("dev", "kestrel", "kestrel")
            .ok_or(CoreError::ConfigDirUnavailable)?;
        Ok(Self::with_path(
            project_dirs.config_dir().join("profiles.json"),
        ))
    }

    /// Creates a store backed by an explicit file path.
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    /// Path of the JSON file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn tmp_path(&self) -> PathBuf {
        let file_name = self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("profiles.json");
        self.path.with_file_name(format!("{file_name}.tmp"))
    }

    fn read_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        match std::fs::read_to_string(&self.path) {
            Ok(raw) => {
                if raw.trim().is_empty() {
                    return Ok(Vec::new());
                }
                let file: ProfilesFile = serde_json::from_str(&raw)?;
                if file.version > PROFILE_SCHEMA_VERSION {
                    tracing::warn!(
                        file_version = file.version,
                        supported_version = PROFILE_SCHEMA_VERSION,
                        path = %self.path.display(),
                        "profiles file was written by a newer Kestrel version; loading it anyway"
                    );
                }
                Ok(file.profiles)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(err.into()),
        }
    }

    fn write_all(&self, profiles: &[ConnectionProfile]) -> CoreResult<()> {
        let parent = self.path.parent().ok_or_else(|| {
            CoreError::Internal(format!(
                "profile file path has no parent directory: {}",
                self.path.display()
            ))
        })?;
        std::fs::create_dir_all(parent)?;

        let document = ProfilesFile {
            version: PROFILE_SCHEMA_VERSION,
            profiles: profiles.to_vec(),
        };
        let bytes = serde_json::to_vec_pretty(&document)?;

        let tmp_path = self.tmp_path();
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_path, &self.path)
        })();

        if let Err(err) = write_result {
            // Best effort cleanup so a failed write does not leave a stale `.tmp` file behind.
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }

        Ok(())
    }
}

impl ProfileStore for JsonProfileStore {
    fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
        let _guard = self.lock();
        self.read_all()
    }

    fn upsert(&self, profile: ConnectionProfile) -> CoreResult<()> {
        let _guard = self.lock();
        let mut profiles = self.read_all()?;
        match profiles
            .iter_mut()
            .find(|existing| existing.id == profile.id)
        {
            Some(slot) => *slot = profile,
            None => profiles.push(profile),
        }
        self.write_all(&profiles)
    }

    fn remove(&self, id: Uuid) -> CoreResult<()> {
        let _guard = self.lock();
        let mut profiles = self.read_all()?;
        let before = profiles.len();
        profiles.retain(|profile| profile.id != id);
        if profiles.len() == before {
            return Err(CoreError::ProfileNotFound(id));
        }
        self.write_all(&profiles)
    }
}

/// On-disk document format.
#[derive(Debug, Serialize, Deserialize)]
struct ProfilesFile {
    #[serde(default = "default_schema_version")]
    version: u32,
    profiles: Vec<ConnectionProfile>,
}

fn default_schema_version() -> u32 {
    PROFILE_SCHEMA_VERSION
}

/// Change to apply to one secret entry while saving a profile.
#[derive(Clone, PartialEq, Eq, Default)]
pub enum SecretChange {
    /// Leave the existing secret untouched.
    #[default]
    Keep,
    /// Store a new secret value.
    Set(String),
    /// Delete the existing secret.
    Clear,
}

impl fmt::Debug for SecretChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keep => f.write_str("Keep"),
            Self::Clear => f.write_str("Clear"),
            Self::Set(_) => f.write_str("Set(\"[REDACTED]\")"),
        }
    }
}

/// Secret updates applied alongside a profile save.
///
/// `primary` targets the service credential key and `ssh` targets the SSH tunnel secret (password
/// or private key passphrase), when the profile's authentication method uses one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileSecretChanges {
    /// Change for the primary service credential.
    pub primary: SecretChange,
    /// Change for the SSH tunnel credential.
    pub ssh: SecretChange,
}

struct AppliedSecretChange {
    key: SecretKey,
    previous: Option<String>,
}

fn rollback_secret_changes(secrets: &dyn SecretStore, applied: &[AppliedSecretChange]) {
    for change in applied.iter().rev() {
        let result = match &change.previous {
            Some(value) => secrets.set(&change.key, value),
            None => secrets.delete(&change.key),
        };
        if let Err(err) = result {
            tracing::warn!(
                error = %err,
                secret_key = %change.key,
                "failed to roll back secret after profile save failure"
            );
        }
    }
}

/// High level profile operations combining a [`ProfileStore`] with a [`SecretStore`].
pub struct ProfileService {
    store: Arc<dyn ProfileStore>,
    secrets: Arc<dyn SecretStore>,
}

impl ProfileService {
    /// Creates a service over the given store and secret backend.
    pub fn new(store: Arc<dyn ProfileStore>, secrets: Arc<dyn SecretStore>) -> Self {
        Self { store, secrets }
    }

    /// Lists all stored profiles.
    pub fn list(&self) -> CoreResult<Vec<ConnectionProfile>> {
        self.store.load_all()
    }

    /// Validates and persists a profile, optionally storing a new secret for it.
    ///
    /// The secret is written before the profile so a failed keyring write never leaves a profile
    /// pointing at a missing secret. When the profile no longer uses its previous secret (for
    /// example after switching from credentials to Windows authentication) the old keyring entry
    /// is deleted once the profile has been persisted.
    pub fn save(&self, profile: ConnectionProfile, new_secret: Option<String>) -> CoreResult<()> {
        self.save_with_secret_removal(profile, new_secret, false)
    }

    /// Validates and persists a profile, optionally storing a new secret or removing the stored
    /// secret when the profile connects without a password.
    ///
    /// A typed secret takes precedence over `remove_existing_secret`: when `new_secret` is
    /// `Some`, the new value is stored and the existing entry is kept. When it is `None` and
    /// `remove_existing_secret` is true, the secret referenced by the profile is deleted from the
    /// secret store before the profile is persisted, so a deletion failure never leaves the
    /// profile pointing at a stale password.
    pub fn save_with_secret_removal(
        &self,
        profile: ConnectionProfile,
        new_secret: Option<String>,
        remove_existing_secret: bool,
    ) -> CoreResult<()> {
        let primary = match new_secret {
            Some(secret) => SecretChange::Set(secret),
            None if remove_existing_secret => SecretChange::Clear,
            None => SecretChange::Keep,
        };
        self.save_with_secrets(
            profile,
            ProfileSecretChanges {
                primary,
                ssh: SecretChange::Keep,
            },
        )?;
        Ok(())
    }

    /// Validates and persists a profile together with atomic secret changes for the service
    /// credential and the SSH tunnel credential.
    ///
    /// Previously existing values for modified entries are captured first. If applying a later
    /// secret change or persisting the profile fails, all already-applied secret changes are
    /// rolled back as best as possible so the keyring stays consistent with the old profile.
    /// After a successful save, keyring entries referenced by the previous profile but no longer
    /// referenced by the new one (for example after disabling SSH or switching its auth method)
    /// are deleted best-effort.
    pub fn save_with_secrets(
        &self,
        profile: ConnectionProfile,
        changes: ProfileSecretChanges,
    ) -> CoreResult<ConnectionProfile> {
        profile.validate()?;

        let previous = self
            .store
            .load_all()?
            .into_iter()
            .find(|existing| existing.id == profile.id);

        let mut operations: Vec<(SecretKey, SecretChange)> = Vec::new();
        if changes.primary != SecretChange::Keep
            && let Some(key) = profile.auth.secret_key()
        {
            operations.push((key.clone(), changes.primary.clone()));
        }
        if changes.ssh != SecretChange::Keep
            && let Some(key) = profile.ssh.as_ref().and_then(|ssh| ssh.secret_key())
            && !operations.iter().any(|(existing, _)| existing == key)
        {
            operations.push((key.clone(), changes.ssh.clone()));
        }

        let mut applied: Vec<AppliedSecretChange> = Vec::with_capacity(operations.len());
        for (key, change) in &operations {
            let previous_value = match self.secrets.get(key) {
                Ok(value) => value,
                Err(err) => {
                    rollback_secret_changes(self.secrets.as_ref(), &applied);
                    return Err(err);
                }
            };
            let outcome = match change {
                SecretChange::Keep => Ok(()),
                SecretChange::Set(secret) => self.secrets.set(key, secret),
                SecretChange::Clear => self.secrets.delete(key),
            };
            match outcome {
                Ok(()) => applied.push(AppliedSecretChange {
                    key: key.clone(),
                    previous: previous_value,
                }),
                Err(err) => {
                    rollback_secret_changes(self.secrets.as_ref(), &applied);
                    return Err(err);
                }
            }
        }

        if let Err(err) = self.store.upsert(profile.clone()) {
            rollback_secret_changes(self.secrets.as_ref(), &applied);
            return Err(err);
        }

        if let Some(previous) = previous {
            let new_keys = profile.secret_keys();
            for old_key in previous.secret_keys() {
                if !new_keys.contains(&old_key)
                    && let Err(err) = self.secrets.delete(old_key)
                {
                    // The profile is already persisted; a failed cleanup must not fail the save.
                    // A stale keyring entry is preferable to losing the user's edits.
                    tracing::warn!(
                        error = %err,
                        secret_key = %old_key,
                        "failed to remove orphaned secret after authentication or SSH change"
                    );
                }
            }
        }

        Ok(profile)
    }

    /// Removes a profile and its associated secrets (if any).
    pub fn delete(&self, id: Uuid) -> CoreResult<()> {
        let profile = self
            .store
            .load_all()?
            .into_iter()
            .find(|profile| profile.id == id)
            .ok_or(CoreError::ProfileNotFound(id))?;

        self.store.remove(id)?;

        let mut first_error = None;
        for key in profile.secret_keys() {
            if let Err(err) = self.secrets.delete(key) {
                if first_error.is_none() {
                    tracing::warn!(
                        error = %err,
                        secret_key = %key,
                        "failed to delete profile secret"
                    );
                    first_error = Some(err);
                } else {
                    tracing::warn!(
                        error = %err,
                        secret_key = %key,
                        "failed to delete additional profile secret"
                    );
                }
            }
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{AuthMethod, Environment, SecretKey, ServiceKind, SshAuth, SshTunnel};
    use crate::secrets::InMemorySecretStore;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_profile(name: &str) -> ConnectionProfile {
        ConnectionProfile::new(
            name,
            ServiceKind::Postgres,
            Environment::Dev,
            "localhost",
            AuthMethod::Credentials {
                username: "app".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        )
    }

    fn temp_store() -> (tempfile::TempDir, JsonProfileStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = JsonProfileStore::with_path(dir.path().join("profiles.json"));
        (dir, store)
    }

    fn directory_entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn missing_file_loads_empty() {
        let (_dir, store) = temp_store();
        assert!(store.load_all().unwrap().is_empty());
        assert!(!store.path().exists());
    }

    #[test]
    fn upsert_inserts_and_updates() {
        let (_dir, store) = temp_store();
        let mut profile = sample_profile("first");
        let id = profile.id;

        store.upsert(profile.clone()).unwrap();
        assert_eq!(store.load_all().unwrap(), vec![profile.clone()]);

        profile.name = "renamed".to_string();
        store.upsert(profile.clone()).unwrap();
        let loaded = store.load_all().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].name, "renamed");

        assert_eq!(store.remove(id).unwrap(), ());
        assert!(store.load_all().unwrap().is_empty());
    }

    #[test]
    fn remove_unknown_profile_fails() {
        let (_dir, store) = temp_store();
        let id = Uuid::new_v4();
        assert!(matches!(
            store.remove(id),
            Err(CoreError::ProfileNotFound(missing)) if missing == id
        ));
    }

    #[test]
    fn writes_versioned_document_without_leaving_tmp_files() {
        let (dir, store) = temp_store();
        let profile = sample_profile("first");
        store.upsert(profile.clone()).unwrap();

        let raw = std::fs::read_to_string(store.path()).unwrap();
        let document: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(document["version"], PROFILE_SCHEMA_VERSION);
        assert_eq!(document["profiles"][0]["name"], "first");

        // Update path also has to clean up its temporary file.
        let mut renamed = profile;
        renamed.name = "second".to_string();
        store.upsert(renamed).unwrap();

        let entries = directory_entries(dir.path());
        assert_eq!(entries, vec!["profiles.json".to_string()]);
        assert!(entries.iter().all(|name| !name.ends_with(".tmp")));
    }

    #[test]
    fn corrupt_json_returns_serde_error_and_preserves_file() {
        let (dir, store) = temp_store();
        let corrupt = "{ \"version\": 1, \"profiles\": [ { \"id\": ";
        std::fs::write(store.path(), corrupt).unwrap();

        let err = store.load_all().unwrap_err();
        assert!(matches!(err, CoreError::Serde(_)));

        // An upsert must not overwrite the corrupt file either.
        let err = store.upsert(sample_profile("first")).unwrap_err();
        assert!(matches!(err, CoreError::Serde(_)));

        assert_eq!(std::fs::read_to_string(store.path()).unwrap(), corrupt);
        assert_eq!(
            directory_entries(dir.path()),
            vec!["profiles.json".to_string()]
        );
    }

    #[test]
    fn open_default_uses_profiles_json_in_config_dir() {
        let store = JsonProfileStore::open_default().unwrap();
        assert_eq!(store.path().file_name().unwrap(), "profiles.json");
    }

    #[test]
    fn in_memory_store_roundtrips() {
        let store = InMemoryProfileStore::new();
        let profile = sample_profile("first");
        store.upsert(profile.clone()).unwrap();
        assert_eq!(store.load_all().unwrap(), vec![profile.clone()]);
        store.remove(profile.id).unwrap();
        assert!(store.load_all().unwrap().is_empty());
    }

    #[test]
    fn save_persists_profile_without_secret_material_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let store = Arc::new(JsonProfileStore::with_path(&path));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let key = profile.auth.secret_key().unwrap().clone();
        let secret = "s3cr3t-value-that-must-not-leak";

        service
            .save(profile.clone(), Some(secret.to_string()))
            .unwrap();

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains(secret), "secret leaked into profiles.json");
        assert!(raw.contains(key.as_str()));
        assert_eq!(
            secrets.get(&key).unwrap().as_deref(),
            Some(secret),
            "secret must be stored in the secret backend"
        );

        let loaded = service.list().unwrap();
        assert_eq!(loaded, vec![profile]);
        assert!(
            directory_entries(dir.path())
                .iter()
                .all(|name| !name.ends_with(".tmp"))
        );
    }

    #[test]
    fn save_rejects_invalid_profile_without_persisting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let service = ProfileService::new(
            Arc::new(JsonProfileStore::with_path(&path)),
            Arc::new(InMemorySecretStore::new()),
        );

        let mut profile = sample_profile("primary");
        profile.name = "   ".to_string();

        let err = service.save(profile, None).unwrap_err();
        assert!(matches!(err, CoreError::InvalidProfile(_)));
        assert!(!path.exists());
    }

    #[test]
    fn save_stores_secret_before_persisting_profile() {
        struct FailingSecretStore;

        impl SecretStore for FailingSecretStore {
            fn set(&self, _key: &SecretKey, _secret: &str) -> CoreResult<()> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }

            fn get(&self, _key: &SecretKey) -> CoreResult<Option<String>> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }

            fn delete(&self, _key: &SecretKey) -> CoreResult<()> {
                Err(CoreError::Secret("keyring offline".to_string()))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let store = Arc::new(JsonProfileStore::with_path(&path));
        let service = ProfileService::new(store, Arc::new(FailingSecretStore));

        let err = service
            .save(sample_profile("primary"), Some("secret".to_string()))
            .unwrap_err();
        assert!(matches!(err, CoreError::Secret(_)));
        assert!(
            !path.exists(),
            "profile must not persist if secret write failed"
        );
    }

    #[test]
    fn delete_removes_profile_and_secret() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(JsonProfileStore::with_path(
            dir.path().join("profiles.json"),
        ));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let id = profile.id;
        let key = profile.auth.secret_key().unwrap().clone();
        service.save(profile, Some("secret".to_string())).unwrap();

        service.delete(id).unwrap();
        assert!(service.list().unwrap().is_empty());
        assert_eq!(secrets.get(&key).unwrap(), None);
    }

    #[test]
    fn switching_to_secretless_auth_removes_the_old_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let mut profile = ConnectionProfile::new(
            "primary",
            ServiceKind::Mssql,
            Environment::Dev,
            "sql.internal",
            AuthMethod::Credentials {
                username: "app".to_string(),
                secret_key: SecretKey::for_profile(Uuid::new_v4()),
            },
        );
        let old_key = profile.auth.secret_key().unwrap().clone();
        service
            .save(profile.clone(), Some("secret".to_string()))
            .unwrap();
        assert_eq!(secrets.get(&old_key).unwrap().as_deref(), Some("secret"));

        profile.auth = AuthMethod::WindowsAuth;
        service.save(profile.clone(), None).unwrap();

        assert_eq!(
            secrets.get(&old_key).unwrap(),
            None,
            "the orphaned keyring entry must be deleted"
        );
        assert_eq!(service.list().unwrap(), vec![profile]);
    }

    #[test]
    fn switching_secret_keys_removes_the_previous_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let mut profile = sample_profile("primary");
        let old_key = profile.auth.secret_key().unwrap().clone();
        service
            .save(profile.clone(), Some("old".to_string()))
            .unwrap();

        let new_key = SecretKey::for_profile(profile.id);
        profile.auth = AuthMethod::Credentials {
            username: "app".to_string(),
            secret_key: new_key.clone(),
        };
        service
            .save(profile.clone(), Some("new".to_string()))
            .unwrap();

        assert_eq!(secrets.get(&old_key).unwrap(), None);
        assert_eq!(secrets.get(&new_key).unwrap().as_deref(), Some("new"));
    }
    #[test]
    fn delete_unknown_profile_fails() {
        let service = ProfileService::new(
            Arc::new(InMemoryProfileStore::new()),
            Arc::new(InMemorySecretStore::new()),
        );
        let id = Uuid::new_v4();
        assert!(matches!(
            service.delete(id),
            Err(CoreError::ProfileNotFound(missing)) if missing == id
        ));
    }

    #[test]
    fn save_with_secret_removal_deletes_the_stored_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let key = profile.auth.secret_key().unwrap().clone();
        service
            .save(profile.clone(), Some("secret".to_string()))
            .unwrap();
        assert_eq!(secrets.get(&key).unwrap().as_deref(), Some("secret"));

        service
            .save_with_secret_removal(profile.clone(), None, true)
            .unwrap();
        assert_eq!(secrets.get(&key).unwrap(), None);
        assert_eq!(service.list().unwrap(), vec![profile.clone()]);

        // Deleting an already missing secret must stay idempotent.
        service
            .save_with_secret_removal(
                ConnectionProfile {
                    name: "primary-renamed".to_string(),
                    ..profile
                },
                None,
                true,
            )
            .unwrap();
    }

    #[test]
    fn save_with_secret_removal_prefers_a_new_secret() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = sample_profile("primary");
        let key = profile.auth.secret_key().unwrap().clone();
        service
            .save_with_secret_removal(profile, Some("fresh".to_string()), true)
            .unwrap();
        assert_eq!(secrets.get(&key).unwrap().as_deref(), Some("fresh"));
    }

    #[test]
    fn save_without_new_secret_leaves_secret_backend_untouched() {
        struct CountingSecretStore {
            sets: AtomicUsize,
            deletes: AtomicUsize,
        }

        impl SecretStore for CountingSecretStore {
            fn set(&self, _key: &SecretKey, _secret: &str) -> CoreResult<()> {
                self.sets.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn get(&self, _key: &SecretKey) -> CoreResult<Option<String>> {
                Ok(None)
            }

            fn delete(&self, _key: &SecretKey) -> CoreResult<()> {
                self.deletes.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let secrets = Arc::new(CountingSecretStore {
            sets: AtomicUsize::new(0),
            deletes: AtomicUsize::new(0),
        });
        let service = ProfileService::new(Arc::new(InMemoryProfileStore::new()), secrets.clone());

        service.save(sample_profile("primary"), None).unwrap();
        assert_eq!(secrets.sets.load(Ordering::SeqCst), 0);
        assert_eq!(secrets.deletes.load(Ordering::SeqCst), 0);
    }

    fn ssh_profile_with_password(name: &str) -> ConnectionProfile {
        let mut profile = sample_profile(name);
        let id = profile.id;
        profile.ssh = Some(SshTunnel {
            host: "bastion.internal".to_string(),
            port: 22,
            username: "tunnel".to_string(),
            auth: SshAuth::Password {
                secret_key: SecretKey::for_ssh_password(id),
            },
        });
        profile
    }

    struct FailingUpsertStore {
        existing: Mutex<Vec<ConnectionProfile>>,
    }

    impl FailingUpsertStore {
        fn with_existing(profiles: Vec<ConnectionProfile>) -> Self {
            Self {
                existing: Mutex::new(profiles),
            }
        }
    }

    impl ProfileStore for FailingUpsertStore {
        fn load_all(&self) -> CoreResult<Vec<ConnectionProfile>> {
            Ok(self.existing.lock().unwrap().clone())
        }

        fn upsert(&self, _profile: ConnectionProfile) -> CoreResult<()> {
            Err(CoreError::Internal(
                "simulated profile write failure".to_string(),
            ))
        }

        fn remove(&self, _id: Uuid) -> CoreResult<()> {
            Ok(())
        }
    }

    #[test]
    fn secret_change_debug_always_redacts_values() {
        let secret = "super-secret-ssh-password";
        let change = SecretChange::Set(secret.to_string());
        let debug = format!("{change:?}");
        assert_eq!(debug, "Set(\"[REDACTED]\")");
        assert!(!debug.contains(secret), "{debug}");
        assert_eq!(format!("{:?}", SecretChange::Keep), "Keep");
        assert_eq!(format!("{:?}", SecretChange::Clear), "Clear");

        let changes = ProfileSecretChanges {
            primary: SecretChange::Set("db-password".to_string()),
            ssh: SecretChange::Set(secret.to_string()),
        };
        let debug = format!("{changes:?}");
        assert!(!debug.contains(secret), "{debug}");
        assert!(!debug.contains("db-password"), "{debug}");
        assert_eq!(debug.matches("[REDACTED]").count(), 2, "{debug}");
    }

    #[test]
    fn save_with_secrets_rolls_back_overwritten_secret_when_upsert_fails() {
        let profile = ssh_profile_with_password("primary");
        let same_profile = profile.clone();
        let store = Arc::new(FailingUpsertStore::with_existing(vec![same_profile]));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let primary_key = profile.auth.secret_key().unwrap().clone();
        let ssh_key = SecretKey::for_ssh_password(profile.id);
        secrets.set(&primary_key, "old-primary").unwrap();
        secrets.set(&ssh_key, "old-ssh").unwrap();

        let error = service
            .save_with_secrets(
                profile,
                ProfileSecretChanges {
                    primary: SecretChange::Set("new-primary".to_string()),
                    ssh: SecretChange::Set("new-ssh".to_string()),
                },
            )
            .unwrap_err();
        assert!(matches!(error, CoreError::Internal(_)));
        assert_eq!(
            secrets.get(&primary_key).unwrap().as_deref(),
            Some("old-primary")
        );
        assert_eq!(secrets.get(&ssh_key).unwrap().as_deref(), Some("old-ssh"));
    }

    #[test]
    fn save_with_secrets_rolls_back_newly_created_secret_when_upsert_fails() {
        let profile = ssh_profile_with_password("primary");
        let store = Arc::new(FailingUpsertStore::with_existing(vec![]));
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let passphrase_key = SecretKey::for_ssh_passphrase(profile.id);
        let mut updated = profile.clone();
        updated.ssh = Some(SshTunnel {
            host: "bastion.internal".to_string(),
            port: 22,
            username: "tunnel".to_string(),
            auth: SshAuth::PrivateKey {
                path: "/keys/id_ed25519".to_string(),
                passphrase_secret_key: Some(passphrase_key.clone()),
            },
        });

        service
            .save_with_secrets(
                updated,
                ProfileSecretChanges {
                    primary: SecretChange::Set("new-primary".to_string()),
                    ssh: SecretChange::Set("new-passphrase".to_string()),
                },
            )
            .unwrap_err();

        assert_eq!(secrets.get(&passphrase_key).unwrap(), None);
        let primary_key = profile.auth.secret_key().unwrap().clone();
        assert_eq!(secrets.get(&primary_key).unwrap(), None);
    }

    #[test]
    fn save_with_secrets_cleans_up_orphaned_ssh_secrets() {
        let store = Arc::new(InMemoryProfileStore::new());
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(store, secrets.clone());

        let profile = ssh_profile_with_password("primary");
        let primary_key = profile.auth.secret_key().unwrap().clone();
        let ssh_password_key = SecretKey::for_ssh_password(profile.id);

        service
            .save_with_secrets(
                profile.clone(),
                ProfileSecretChanges {
                    primary: SecretChange::Set("db-secret".to_string()),
                    ssh: SecretChange::Set("ssh-secret".to_string()),
                },
            )
            .unwrap();
        assert_eq!(
            secrets.get(&ssh_password_key).unwrap().as_deref(),
            Some("ssh-secret")
        );

        // Disabling SSH removes the orphaned SSH password after a successful save.
        let mut disabled = profile.clone();
        disabled.ssh = None;
        let saved = service
            .save_with_secrets(disabled, ProfileSecretChanges::default())
            .unwrap();
        assert_eq!(saved.ssh, None);
        assert_eq!(secrets.get(&ssh_password_key).unwrap(), None);
        assert_eq!(
            secrets.get(&primary_key).unwrap().as_deref(),
            Some("db-secret")
        );

        // Switching Password -> PrivateKey with a passphrase replaces the old SSH secret.
        service
            .save_with_secrets(
                profile.clone(),
                ProfileSecretChanges {
                    primary: SecretChange::Keep,
                    ssh: SecretChange::Set("ssh-secret".to_string()),
                },
            )
            .unwrap();
        let passphrase_key = SecretKey::for_ssh_passphrase(profile.id);
        let mut key_profile = profile;
        key_profile.ssh = Some(SshTunnel {
            host: "bastion.internal".to_string(),
            port: 22,
            username: "tunnel".to_string(),
            auth: SshAuth::PrivateKey {
                path: "/keys/id_ed25519".to_string(),
                passphrase_secret_key: Some(passphrase_key.clone()),
            },
        });
        service
            .save_with_secrets(
                key_profile.clone(),
                ProfileSecretChanges {
                    primary: SecretChange::Keep,
                    ssh: SecretChange::Set("passphrase".to_string()),
                },
            )
            .unwrap();
        assert_eq!(secrets.get(&ssh_password_key).unwrap(), None);
        assert_eq!(
            secrets.get(&passphrase_key).unwrap().as_deref(),
            Some("passphrase")
        );

        // Clearing the SSH secret removes the stored passphrase.
        let saved = service
            .save_with_secrets(
                key_profile,
                ProfileSecretChanges {
                    primary: SecretChange::Keep,
                    ssh: SecretChange::Clear,
                },
            )
            .unwrap();
        assert!(saved.ssh.is_some());
        assert_eq!(secrets.get(&passphrase_key).unwrap(), None);
    }

    #[test]
    fn delete_attempts_every_profile_secret_key() {
        struct RecordingDeleteStore {
            inner: InMemorySecretStore,
            fail_key: SecretKey,
            attempts: Mutex<Vec<SecretKey>>,
        }

        impl SecretStore for RecordingDeleteStore {
            fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
                self.inner.set(key, secret)
            }

            fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
                self.inner.get(key)
            }

            fn delete(&self, key: &SecretKey) -> CoreResult<()> {
                self.attempts.lock().unwrap().push(key.clone());
                if key == &self.fail_key {
                    return Err(CoreError::Secret("keyring busy".to_string()));
                }
                self.inner.delete(key)
            }
        }

        let profile = ssh_profile_with_password("primary");
        let primary_key = profile.auth.secret_key().unwrap().clone();
        let ssh_key = SecretKey::for_ssh_password(profile.id);
        let secrets = Arc::new(RecordingDeleteStore {
            inner: InMemorySecretStore::new(),
            fail_key: primary_key.clone(),
            attempts: Mutex::new(Vec::new()),
        });
        secrets.set(&primary_key, "db").unwrap();
        secrets.set(&ssh_key, "ssh").unwrap();

        let profile_store = Arc::new(InMemoryProfileStore::new());
        let service = ProfileService::new(profile_store.clone(), secrets.clone());
        service.save(profile.clone(), None).unwrap();

        let error = service.delete(profile.id).unwrap_err();
        assert!(matches!(error, CoreError::Secret(_)));
        assert!(service.list().unwrap().is_empty());

        let attempts = secrets.attempts.lock().unwrap().clone();
        assert_eq!(attempts.len(), 2, "{attempts:?}");
        assert!(attempts.contains(&primary_key));
        assert!(attempts.contains(&ssh_key));
        assert_eq!(
            secrets.inner.get(&ssh_key).unwrap(),
            None,
            "the remaining secret key must still be deleted after the first failure"
        );
    }

    #[test]
    fn delete_removes_primary_and_ssh_secrets() {
        let profile = ssh_profile_with_password("primary");
        let id = profile.id;
        let primary_key = profile.auth.secret_key().unwrap().clone();
        let ssh_key = SecretKey::for_ssh_password(id);
        let secrets = Arc::new(InMemorySecretStore::new());
        let service = ProfileService::new(Arc::new(InMemoryProfileStore::new()), secrets.clone());
        service
            .save_with_secrets(
                profile,
                ProfileSecretChanges {
                    primary: SecretChange::Set("db".to_string()),
                    ssh: SecretChange::Set("ssh".to_string()),
                },
            )
            .unwrap();

        service.delete(id).unwrap();
        assert_eq!(secrets.get(&primary_key).unwrap(), None);
        assert_eq!(secrets.get(&ssh_key).unwrap(), None);
    }
}

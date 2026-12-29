//! Secret storage abstraction.
//!
//! Production code stores secrets in the operating system keyring through
//! [`KeyringSecretStore`]. Tests and degraded environments can use [`InMemorySecretStore`].
//! [`OverlaySecretStore`] layers a single unsaved secret over another store for "test connection"
//! flows.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use keyring::Entry;

use crate::error::{CoreError, CoreResult};
use crate::profile::SecretKey;

/// Stores and retrieves secret values. Implementations must be safe to share across threads.
pub trait SecretStore: Send + Sync + 'static {
    /// Creates or replaces the secret stored under `key`.
    fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()>;

    /// Returns the secret stored under `key`, or `None` when it does not exist.
    fn get(&self, key: &SecretKey) -> CoreResult<Option<String>>;

    /// Deletes the secret stored under `key`. Deleting a missing secret succeeds.
    fn delete(&self, key: &SecretKey) -> CoreResult<()>;
}

/// [`SecretStore`] backed by the operating system keyring
/// (Windows Credential Manager, macOS Keychain or Linux Secret Service).
pub struct KeyringSecretStore {
    service: String,
}

impl KeyringSecretStore {
    /// Creates a store that writes entries under the given keyring service name.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &SecretKey) -> CoreResult<Entry> {
        Entry::new(&self.service, key.as_str()).map_err(|err| CoreError::Secret(err.to_string()))
    }
}

impl Default for KeyringSecretStore {
    fn default() -> Self {
        Self::new("kestrel")
    }
}

impl SecretStore for KeyringSecretStore {
    fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
        // TODO: wrap returned secrets with Zeroize
        self.entry(key)?
            .set_password(secret)
            .map_err(|err| CoreError::Secret(err.to_string()))
    }

    fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
        // TODO: wrap returned secrets with Zeroize
        match self.entry(key)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(CoreError::Secret(err.to_string())),
        }
    }

    fn delete(&self, key: &SecretKey) -> CoreResult<()> {
        match self.entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(CoreError::Secret(err.to_string())),
        }
    }
}

/// In-memory [`SecretStore`] for tests and as a fallback when the OS keyring is unavailable.
#[derive(Default)]
pub struct InMemorySecretStore {
    inner: Mutex<HashMap<SecretKey, String>>,
}

impl InMemorySecretStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<SecretKey, String>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl SecretStore for InMemorySecretStore {
    fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
        self.lock().insert(key.clone(), secret.to_string());
        Ok(())
    }

    fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
        Ok(self.lock().get(key).cloned())
    }

    fn delete(&self, key: &SecretKey) -> CoreResult<()> {
        self.lock().remove(key);
        Ok(())
    }
}

/// [`SecretStore`] that overlays in-memory secrets on top of another store.
///
/// The UI uses it for "test connection": a password the user typed but did not save yet is
/// resolved through this store while every other key falls back to the persisted secret backend.
/// Several secrets can be overlaid (for example the service password and an SSH tunnel password).
pub struct OverlaySecretStore {
    inner: Arc<dyn SecretStore>,
    overrides: HashMap<SecretKey, Option<String>>,
}

impl OverlaySecretStore {
    /// Wraps `inner` without overriding any secret.
    pub fn new(inner: Arc<dyn SecretStore>) -> Self {
        Self {
            inner,
            overrides: HashMap::new(),
        }
    }

    /// Wraps `inner` and resolves `key` to `secret` until the overlay is dropped.
    pub fn with_secret(
        inner: Arc<dyn SecretStore>,
        key: SecretKey,
        secret: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            overrides: HashMap::from([(key, Some(secret.into()))]),
        }
    }

    /// Wraps `inner` and hides `key` as if no secret were stored, without deleting it.
    ///
    /// Used by "test connection" when the form asks to clear a stored password before the
    /// profile is saved.
    pub fn without_secret(inner: Arc<dyn SecretStore>, key: SecretKey) -> Self {
        Self {
            inner,
            overrides: HashMap::from([(key, None)]),
        }
    }

    /// Adds another overridden secret to this overlay.
    pub fn and_secret(mut self, key: SecretKey, secret: impl Into<String>) -> Self {
        self.overrides.insert(key, Some(secret.into()));
        self
    }

    /// Hides another key as if no secret were stored, without deleting it.
    pub fn and_hidden(mut self, key: SecretKey) -> Self {
        self.overrides.insert(key, None);
        self
    }
}

impl SecretStore for OverlaySecretStore {
    fn set(&self, key: &SecretKey, secret: &str) -> CoreResult<()> {
        self.inner.set(key, secret)
    }

    fn get(&self, key: &SecretKey) -> CoreResult<Option<String>> {
        if let Some(secret) = self.overrides.get(key) {
            return Ok(secret.clone());
        }
        self.inner.get(key)
    }

    fn delete(&self, key: &SecretKey) -> CoreResult<()> {
        self.inner.delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn set_get_and_replace_secret() {
        let store = InMemorySecretStore::new();
        let key = SecretKey::for_profile(Uuid::new_v4());

        store.set(&key, "first").unwrap();
        assert_eq!(store.get(&key).unwrap().as_deref(), Some("first"));

        store.set(&key, "second").unwrap();
        assert_eq!(store.get(&key).unwrap().as_deref(), Some("second"));
    }

    #[test]
    fn missing_key_returns_none() {
        let store = InMemorySecretStore::new();
        let key = SecretKey::for_profile(Uuid::new_v4());
        assert_eq!(store.get(&key).unwrap(), None);
    }

    #[test]
    fn delete_removes_secret_and_is_idempotent() {
        let store = InMemorySecretStore::new();
        let key = SecretKey::for_profile(Uuid::new_v4());

        store.set(&key, "secret").unwrap();
        store.delete(&key).unwrap();
        assert_eq!(store.get(&key).unwrap(), None);

        // Deleting again (or deleting a key that never existed) must succeed.
        store.delete(&key).unwrap();
    }

    #[test]
    fn keys_are_isolated_from_each_other() {
        let store = InMemorySecretStore::new();
        let first = SecretKey::for_profile(Uuid::new_v4());
        let second = SecretKey::for_profile(Uuid::new_v4());

        store.set(&first, "one").unwrap();
        store.set(&second, "two").unwrap();

        assert_eq!(store.get(&first).unwrap().as_deref(), Some("one"));
        assert_eq!(store.get(&second).unwrap().as_deref(), Some("two"));
    }

    #[test]
    fn keyring_store_default_uses_kestrel_service() {
        let store = KeyringSecretStore::default();
        assert_eq!(store.service, "kestrel");

        let custom = KeyringSecretStore::new("kestrel-test");
        assert_eq!(custom.service, "kestrel-test");
    }

    #[test]
    fn overlay_resolves_the_typed_secret_and_falls_back() {
        let inner = Arc::new(InMemorySecretStore::new());
        let key = SecretKey::for_profile(Uuid::new_v4());
        let other = SecretKey::for_profile(Uuid::new_v4());
        inner.set(&key, "stored").unwrap();

        let overlay = OverlaySecretStore::with_secret(inner.clone(), key.clone(), "typed");
        assert_eq!(overlay.get(&key).unwrap().as_deref(), Some("typed"));
        assert_eq!(overlay.get(&other).unwrap(), None);

        let fallback = OverlaySecretStore::new(inner.clone());
        assert_eq!(fallback.get(&key).unwrap().as_deref(), Some("stored"));
    }

    #[test]
    fn overlay_without_secret_hides_the_key_without_deleting_it() {
        let inner = Arc::new(InMemorySecretStore::new());
        let key = SecretKey::for_profile(Uuid::new_v4());
        inner.set(&key, "stored").unwrap();

        let overlay = OverlaySecretStore::without_secret(inner.clone(), key.clone());
        assert_eq!(overlay.get(&key).unwrap(), None);
        assert_eq!(
            inner.get(&key).unwrap().as_deref(),
            Some("stored"),
            "hiding a secret must not delete the persisted entry"
        );
    }

    #[test]
    fn overlay_set_and_delete_delegate_to_the_inner_store() {
        let inner = Arc::new(InMemorySecretStore::new());
        let key = SecretKey::for_profile(Uuid::new_v4());
        let overlay = OverlaySecretStore::with_secret(inner.clone(), key.clone(), "typed");

        overlay.set(&key, "persisted").unwrap();
        assert_eq!(inner.get(&key).unwrap().as_deref(), Some("persisted"));

        overlay.delete(&key).unwrap();
        assert_eq!(inner.get(&key).unwrap(), None);
    }

    #[test]
    fn overlay_supports_chained_secrets_and_hidden_keys() {
        let inner = Arc::new(InMemorySecretStore::new());
        let primary = SecretKey::for_profile(Uuid::new_v4());
        let ssh_password = SecretKey::for_ssh_password(Uuid::new_v4());
        let ssh_passphrase = SecretKey::for_ssh_passphrase(Uuid::new_v4());
        inner.set(&primary, "stored-primary").unwrap();
        inner.set(&ssh_password, "stored-ssh").unwrap();
        inner.set(&ssh_passphrase, "stored-passphrase").unwrap();

        let overlay = OverlaySecretStore::with_secret(inner.clone(), primary.clone(), "typed")
            .and_secret(ssh_password.clone(), "typed-ssh")
            .and_hidden(ssh_passphrase.clone());

        assert_eq!(overlay.get(&primary).unwrap().as_deref(), Some("typed"));
        assert_eq!(
            overlay.get(&ssh_password).unwrap().as_deref(),
            Some("typed-ssh")
        );
        assert_eq!(overlay.get(&ssh_passphrase).unwrap(), None);

        // Hidden entries must remain intact in the wrapped store.
        assert_eq!(
            inner.get(&ssh_passphrase).unwrap().as_deref(),
            Some("stored-passphrase")
        );
    }
}

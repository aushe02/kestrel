//! Provider factory and connection provider wrappers that transparently establish SSH tunnels.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kestrel_core::{
    CiCdProvider, ConnectionProfile, ConnectionProvider, CoreError, CoreResult, DocumentProvider,
    KeyValueProvider, LogStreamProvider, ObjectStorageProvider, ProfileField, ProviderFactory,
    QueueProvider, ResourceProvider, SecretStore, ServiceKind, ShellContext, SqlAdminProvider,
    SqlProvider, SshStage,
};
use uuid::Uuid;

use crate::manager::{TunnelLease, TunnelManager};

/// [`ProviderFactory`] wrapper that routes SSH-enabled profiles through a local tunnel.
pub struct TunneledFactory {
    inner: Arc<dyn ProviderFactory>,
    tunnels: Arc<TunnelManager>,
}

impl TunneledFactory {
    /// Wraps `inner`, tunneling profiles that configure SSH through `tunnels`.
    pub fn new(inner: Arc<dyn ProviderFactory>, tunnels: Arc<TunnelManager>) -> Self {
        Self { inner, tunnels }
    }

    /// Underlying provider factory.
    pub fn inner(&self) -> &Arc<dyn ProviderFactory> {
        &self.inner
    }

    /// Tunnel manager used for SSH-enabled profiles.
    pub fn tunnels(&self) -> &Arc<TunnelManager> {
        &self.tunnels
    }
}

#[async_trait]
impl ProviderFactory for TunneledFactory {
    fn kind(&self) -> ServiceKind {
        self.inner.kind()
    }

    fn supports(&self, profile: &ConnectionProfile) -> bool {
        self.inner.supports(profile)
    }

    fn suggestions(
        &self,
        field: ProfileField,
        draft: &ConnectionProfile,
    ) -> CoreResult<Vec<String>> {
        self.inner.suggestions(field, draft)
    }

    fn shell_context(
        &self,
        profile: &ConnectionProfile,
        secrets: &dyn SecretStore,
        namespace: Option<&str>,
    ) -> CoreResult<ShellContext> {
        self.inner.shell_context(profile, secrets, namespace)
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<Arc<dyn ConnectionProvider>> {
        if profile.ssh.is_none() {
            return self.inner.connect(profile, secrets).await;
        }

        let lease = self.tunnels.acquire(profile, secrets.clone()).await?;
        let forward_error_generation = lease.tunnel().forward_error_generation();
        let dial_addr = lease.local_addr();
        let mut tunneled_profile = profile.clone();
        tunneled_profile.dial_addr = Some(dial_addr);

        let provider = match self.inner.connect(&tunneled_profile, secrets).await {
            Ok(provider) => provider,
            Err(err) => {
                let error = match lease.tunnel().forward_error_since(forward_error_generation) {
                    Some(message) => CoreError::Ssh {
                        stage: SshStage::Forward,
                        message,
                    },
                    None => err,
                };
                drop(lease);
                return Err(error);
            }
        };
        Ok(Arc::new(TunneledProvider::new(provider, lease)))
    }
}

/// [`ConnectionProvider`] wrapper that keeps the SSH tunnel lease alive for the connection.
pub struct TunneledProvider {
    inner: Arc<dyn ConnectionProvider>,
    lease: Mutex<Option<TunnelLease>>,
}

impl TunneledProvider {
    /// Wraps `inner` and keeps `lease` alive until disconnect or drop.
    pub fn new(inner: Arc<dyn ConnectionProvider>, lease: TunnelLease) -> Self {
        Self {
            inner,
            lease: Mutex::new(Some(lease)),
        }
    }

    /// Underlying provider.
    pub fn inner(&self) -> &Arc<dyn ConnectionProvider> {
        &self.inner
    }

    fn take_lease(&self) -> Option<TunnelLease> {
        self.lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

#[async_trait]
impl ConnectionProvider for TunneledProvider {
    fn id(&self) -> Uuid {
        self.inner.id()
    }

    fn kind(&self) -> ServiceKind {
        self.inner.kind()
    }

    fn read_only(&self) -> bool {
        self.inner.read_only()
    }

    async fn test_connection(&self) -> CoreResult<()> {
        let tunnel = self
            .lease
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(|lease| lease.tunnel().clone());
        let forward_error_generation = tunnel
            .as_ref()
            .map(|tunnel| tunnel.forward_error_generation());
        let result = self.inner.test_connection().await;
        match (result, tunnel, forward_error_generation) {
            (Err(err), Some(tunnel), Some(generation)) => {
                match tunnel.forward_error_since(generation) {
                    Some(message) => Err(CoreError::Ssh {
                        stage: SshStage::Forward,
                        message,
                    }),
                    None => Err(err),
                }
            }
            (result, _, _) => result,
        }
    }

    async fn disconnect(&self) -> CoreResult<()> {
        let outcome = tokio::time::timeout(Duration::from_secs(5), self.inner.disconnect()).await;
        drop(self.take_lease());
        match outcome {
            Ok(result) => result,
            Err(_) => Err(CoreError::Timeout),
        }
    }

    fn as_sql(self: Arc<Self>) -> Option<Arc<dyn SqlProvider>> {
        self.inner.clone().as_sql()
    }

    fn as_sql_admin(self: Arc<Self>) -> Option<Arc<dyn SqlAdminProvider>> {
        self.inner.clone().as_sql_admin()
    }

    fn as_document(self: Arc<Self>) -> Option<Arc<dyn DocumentProvider>> {
        self.inner.clone().as_document()
    }

    fn as_kv(self: Arc<Self>) -> Option<Arc<dyn KeyValueProvider>> {
        self.inner.clone().as_kv()
    }

    fn as_queue(self: Arc<Self>) -> Option<Arc<dyn QueueProvider>> {
        self.inner.clone().as_queue()
    }

    fn as_object(self: Arc<Self>) -> Option<Arc<dyn ObjectStorageProvider>> {
        self.inner.clone().as_object()
    }

    fn as_resources(self: Arc<Self>) -> Option<Arc<dyn ResourceProvider>> {
        self.inner.clone().as_resources()
    }

    fn as_logs(self: Arc<Self>) -> Option<Arc<dyn LogStreamProvider>> {
        self.inner.clone().as_logs()
    }

    fn as_cicd(self: Arc<Self>) -> Option<Arc<dyn CiCdProvider>> {
        self.inner.clone().as_cicd()
    }
}

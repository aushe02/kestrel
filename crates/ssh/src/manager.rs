//! SSH tunnel reuse and lease management.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Weak};

use kestrel_core::{ConnectionProfile, CoreError, CoreResult, SecretStore, SshAuth, SshTunnel};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::auth;
use crate::known_hosts::KnownHostsStore;
use crate::tunnel::Tunnel;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AuthIdentity {
    Password,
    PrivateKey { path: String, has_passphrase: bool },
    Agent,
}

impl AuthIdentity {
    fn from_auth(auth: &SshAuth) -> Self {
        match auth {
            SshAuth::Password { .. } => Self::Password,
            SshAuth::PrivateKey {
                path,
                passphrase_secret_key,
            } => Self::PrivateKey {
                path: path.trim().to_string(),
                has_passphrase: passphrase_secret_key.is_some(),
            },
            SshAuth::Agent => Self::Agent,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TunnelKey {
    profile_id: Uuid,
    ssh_host: String,
    ssh_port: u16,
    ssh_username: String,
    auth: AuthIdentity,
    remote_host: String,
    remote_port: u16,
    secret_digest: [u8; 32],
}

impl TunnelKey {
    fn new(
        profile_id: Uuid,
        ssh: &SshTunnel,
        remote_target: &(String, u16),
        secret_digest: [u8; 32],
    ) -> Self {
        Self {
            profile_id,
            ssh_host: normalize_host_key(&ssh.host),
            ssh_port: ssh.port,
            ssh_username: ssh.username.trim().to_string(),
            auth: AuthIdentity::from_auth(&ssh.auth),
            remote_host: normalize_host_key(&remote_target.0),
            remote_port: remote_target.1,
            secret_digest,
        }
    }
}

fn normalize_host_key(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.to_ascii_lowercase()
}

struct TunnelManagerInner {
    known_hosts: Arc<KnownHostsStore>,
    salt: [u8; 32],
    tunnels: Mutex<HashMap<TunnelKey, Weak<Tunnel>>>,
}

/// Reuses live SSH tunnels for identical profiles and credentials and hands out RAII leases.
#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<TunnelManagerInner>,
}

impl TunnelManager {
    /// Creates a manager that verifies host keys through `known_hosts`.
    pub fn new(known_hosts: Arc<KnownHostsStore>) -> Self {
        Self {
            inner: Arc::new(TunnelManagerInner {
                known_hosts,
                salt: random_salt(),
                tunnels: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Opens or reuses a tunnel for `profile` and returns an RAII lease.
    ///
    /// The tunnel key includes a salted in-memory digest of the resolved SSH secret, so a "test
    /// connection" with a different password never reuses an existing tunnel opened with another
    /// credential.
    pub async fn acquire(
        &self,
        profile: &ConnectionProfile,
        secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<TunnelLease> {
        profile.validate()?;
        let ssh = profile.ssh.clone().ok_or_else(|| {
            CoreError::InvalidProfile("profile does not configure an SSH tunnel".to_string())
        })?;
        let remote_target = profile.network_target()?;
        let secret = auth::resolve_secret(&ssh.auth, secrets.as_ref())?;
        let digest = digest_secret(&self.inner.salt, secret.as_deref());
        let key = TunnelKey::new(profile.id, &ssh, &remote_target, digest);

        {
            let mut tunnels = self.inner.tunnels.lock().await;
            tunnels.retain(|_, weak| weak.strong_count() > 0);
            if let Some(existing) = tunnels.get(&key).and_then(Weak::upgrade) {
                if existing.try_add_lease() {
                    return Ok(TunnelLease { tunnel: existing });
                }
                tunnels.remove(&key);
            }
        }

        let (tunnel, _address) =
            Tunnel::connect(ssh, remote_target, secrets, self.inner.known_hosts.clone()).await?;

        let mut tunnels = self.inner.tunnels.lock().await;
        tunnels.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = tunnels.get(&key).and_then(Weak::upgrade)
            && existing.try_add_lease()
        {
            tunnel.shutdown();
            return Ok(TunnelLease { tunnel: existing });
        }
        if !tunnel.try_add_lease() {
            return Err(CoreError::Ssh {
                stage: kestrel_core::SshStage::Connect,
                message: "SSH tunnel closed before a lease could be acquired".to_string(),
            });
        }
        tunnels.insert(key, Arc::downgrade(&tunnel));
        Ok(TunnelLease { tunnel })
    }
}

/// RAII lease for a shared SSH tunnel.
///
/// When the last lease is dropped the tunnel's listener and SSH session are shut down.
pub struct TunnelLease {
    tunnel: Arc<Tunnel>,
}

impl TunnelLease {
    /// Loopback address of the tunnel's local listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.tunnel.local_addr()
    }

    /// Underlying tunnel handle.
    pub fn tunnel(&self) -> &Arc<Tunnel> {
        &self.tunnel
    }
}

impl std::fmt::Debug for TunnelLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelLease")
            .field("local_addr", &self.local_addr())
            .finish()
    }
}

impl Drop for TunnelLease {
    fn drop(&mut self) {
        if self.tunnel.release_lease() {
            self.tunnel.shutdown();
        }
    }
}

fn digest_secret(salt: &[u8; 32], secret: Option<&str>) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(salt);
    match secret {
        Some(secret) => {
            context.update(b"secret:");
            context.update(secret.as_bytes());
        }
        None => context.update(b"none"),
    }
    let digest = context.finish();
    let mut output = [0u8; 32];
    output.copy_from_slice(digest.as_ref());
    output
}

fn random_salt() -> [u8; 32] {
    use ring::rand::SecureRandom;

    let mut salt = [0u8; 32];
    let rng = ring::rand::SystemRandom::new();
    if rng.fill(&mut salt).is_err() {
        // Extremely unlikely fallback so tunnel keys stay salted per instance even when the OS
        // random generator is unavailable. This digest only isolates in-memory cache entries.
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        salt[..16].copy_from_slice(first.as_bytes());
        salt[16..].copy_from_slice(second.as_bytes());
    }
    salt
}

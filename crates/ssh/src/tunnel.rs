//! SSH tunnel session lifecycle, local listener and TCP forwarding.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use kestrel_core::{CoreError, CoreResult, SecretStore, SshStage, SshTunnel};
use russh::client::{self, Handle};
use russh::keys::PublicKeyOrCertificate;
use russh::keys::ssh_key::{Algorithm, HashAlg};
use russh::{Disconnect, Preferred};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::auth;
use crate::error::{HandlerError, russh_error};
use crate::known_hosts::KnownHostsStore;

const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_AUTH_TIMEOUT: Duration = Duration::from_secs(30);
const CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_LOCAL_BYTES: usize = 64 * 1024;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const KEEPALIVE_MAX: usize = 3;
const SESSION_POLL_INTERVAL: Duration = Duration::from_millis(200);
const BACKOFF_BASE_MS: u64 = 200;
const BACKOFF_MAX_MS: u64 = 2_000;

/// russh client handler that verifies the bastion host key against [`KnownHostsStore`].
struct SshClientHandler {
    host: String,
    port: u16,
    known_hosts: Arc<KnownHostsStore>,
}

impl client::Handler for SshClientHandler {
    type Error = HandlerError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if server_public_key.certificate().is_some() {
            return Err(HandlerError(CoreError::Ssh {
                stage: SshStage::Handshake,
                message: "SSH host certificates are not supported; trust the bare host key instead"
                    .to_string(),
            }));
        }
        let key = server_public_key.public_key();
        match self.known_hosts.verify(&self.host, self.port, &key) {
            Ok(()) => Ok(true),
            Err(err) => Err(HandlerError(err)),
        }
    }
}

struct SessionSlot {
    client: Arc<Handle<SshClientHandler>>,
    cancel: CancellationToken,
}

type SharedSessionResult = Result<Arc<SessionSlot>, Arc<CoreError>>;

struct InflightConnect {
    id: u64,
    receiver: watch::Receiver<Option<SharedSessionResult>>,
}

#[derive(Default)]
struct BackoffState {
    consecutive_failures: u32,
    last_failure: Option<Instant>,
}

#[derive(Default)]
struct ForwardErrorState {
    generation: u64,
    message: Option<String>,
}

struct TunnelState {
    ssh: SshTunnel,
    remote_host: String,
    remote_port: u16,
    secrets: Arc<dyn SecretStore>,
    known_hosts: Arc<KnownHostsStore>,
    local_addr: SocketAddr,
    shutdown: CancellationToken,
    session: Mutex<Option<Arc<SessionSlot>>>,
    inflight_connect: Mutex<Option<InflightConnect>>,
    next_connect_id: AtomicU64,
    backoff: Mutex<BackoffState>,
    forward_error: Mutex<ForwardErrorState>,
}

struct LeaseState {
    count: usize,
    closed: bool,
}

/// A local loopback SSH tunnel forwarding to one remote service target.
pub struct Tunnel {
    state: Arc<TunnelState>,
    leases: Mutex<LeaseState>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
}

impl Tunnel {
    /// Connects to the bastion, verifies its host key, authenticates and starts a loopback
    /// listener on `127.0.0.1:0`.
    pub(crate) async fn connect(
        ssh: SshTunnel,
        remote_target: (String, u16),
        secrets: Arc<dyn SecretStore>,
        known_hosts: Arc<KnownHostsStore>,
    ) -> CoreResult<(Arc<Self>, SocketAddr)> {
        let client = connect_ssh_client(&ssh, &secrets, &known_hosts).await?;

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|err| {
            russh_error(
                SshStage::Connect,
                format!("failed to bind local tunnel listener: {err}"),
            )
        })?;
        let local_addr = listener.local_addr()?;
        let shutdown = CancellationToken::new();
        let state = Arc::new(TunnelState {
            ssh,
            remote_host: remote_target.0,
            remote_port: remote_target.1,
            secrets,
            known_hosts,
            local_addr,
            shutdown: shutdown.clone(),
            session: Mutex::new(None),
            inflight_connect: Mutex::new(None),
            next_connect_id: AtomicU64::new(0),
            backoff: Mutex::new(BackoffState::default()),
            forward_error: Mutex::new(ForwardErrorState::default()),
        });

        let cancel = shutdown.child_token();
        let slot = Arc::new(SessionSlot { client, cancel });
        *state.session.lock().unwrap() = Some(slot.clone());
        spawn_session_monitor(Arc::downgrade(&state), slot, shutdown);

        let accept_state = state.clone();
        let accept_task = tokio::spawn(async move {
            accept_loop(accept_state, listener).await;
        });

        let tunnel = Arc::new(Self {
            state,
            leases: Mutex::new(LeaseState {
                count: 0,
                closed: false,
            }),
            accept_task: Mutex::new(Some(accept_task)),
        });
        Ok((tunnel, local_addr))
    }

    /// Loopback address of the local listener.
    pub fn local_addr(&self) -> SocketAddr {
        self.state.local_addr
    }

    /// Most recent forwarding failure (opening a channel or re-establishing the SSH session).
    pub fn last_forward_error(&self) -> Option<String> {
        self.state
            .forward_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .message
            .clone()
    }

    pub(crate) fn forward_error_generation(&self) -> u64 {
        self.state
            .forward_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .generation
    }

    pub(crate) fn forward_error_since(&self, generation: u64) -> Option<String> {
        let state = self
            .state
            .forward_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.generation != generation {
            state.message.clone()
        } else {
            None
        }
    }

    pub(crate) fn try_add_lease(&self) -> bool {
        let mut leases = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if leases.closed {
            return false;
        }
        leases.count += 1;
        true
    }

    /// Releases one lease; returns `true` when the last lease was dropped.
    pub(crate) fn release_lease(&self) -> bool {
        let mut leases = self
            .leases
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        leases.count = leases.count.saturating_sub(1);
        if leases.count == 0 {
            leases.closed = true;
            true
        } else {
            false
        }
    }

    pub(crate) fn shutdown(&self) {
        self.state.shutdown.cancel();
        if let Some(slot) = self
            .state
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            slot.cancel.cancel();
            let client = slot.client.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        client.disconnect(Disconnect::ByApplication, "", "en"),
                    )
                    .await;
                });
            }
        }
        if let Some(task) = self
            .accept_task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            task.abort();
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn connect_ssh_client(
    ssh: &SshTunnel,
    secrets: &Arc<dyn SecretStore>,
    known_hosts: &Arc<KnownHostsStore>,
) -> CoreResult<Arc<Handle<SshClientHandler>>> {
    connect_ssh_client_with(
        ssh,
        secrets,
        known_hosts,
        SSH_HANDSHAKE_TIMEOUT,
        SSH_AUTH_TIMEOUT,
    )
    .await
}

async fn connect_ssh_client_with(
    ssh: &SshTunnel,
    secrets: &Arc<dyn SecretStore>,
    known_hosts: &Arc<KnownHostsStore>,
    handshake_timeout: Duration,
    auth_timeout: Duration,
) -> CoreResult<Arc<Handle<SshClientHandler>>> {
    let host = strip_brackets(ssh.host.trim());
    let stream = match tokio::time::timeout(
        TCP_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), ssh.port)),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            return Err(russh_error(
                SshStage::Connect,
                format!(
                    "failed to connect to SSH host {}:{}: {err}",
                    ssh.host.trim(),
                    ssh.port
                ),
            ));
        }
        Err(_) => {
            return Err(russh_error(
                SshStage::Connect,
                format!(
                    "timed out connecting to SSH host {}:{}",
                    ssh.host.trim(),
                    ssh.port
                ),
            ));
        }
    };
    if let Err(err) = stream.set_nodelay(true) {
        tracing::debug!(error = %err, "failed to set TCP_NODELAY on SSH socket");
    }

    let mut config = client::Config::default();
    config.nodelay = true;
    config.keepalive_interval = Some(KEEPALIVE_INTERVAL);
    config.keepalive_max = KEEPALIVE_MAX;
    config.preferred.key = preferred_host_key_algos(known_hosts, &ssh.host, ssh.port);

    let handler = SshClientHandler {
        host: ssh.host.trim().to_string(),
        port: ssh.port,
        known_hosts: known_hosts.clone(),
    };
    let mut handle = match tokio::time::timeout(
        handshake_timeout,
        client::connect_stream(Arc::new(config), stream, handler),
    )
    .await
    {
        Ok(result) => result.map_err(|err| err.into_core())?,
        Err(_) => {
            return Err(russh_error(
                SshStage::Handshake,
                format!(
                    "timed out waiting for the SSH handshake with {}:{}",
                    ssh.host.trim(),
                    ssh.port
                ),
            ));
        }
    };

    match tokio::time::timeout(
        auth_timeout,
        auth::authenticate(
            &mut handle,
            ssh.username.trim(),
            &ssh.auth,
            secrets.as_ref(),
        ),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            return Err(russh_error(
                SshStage::Auth,
                format!(
                    "timed out authenticating to SSH host {}:{}",
                    ssh.host.trim(),
                    ssh.port
                ),
            ));
        }
    }

    Ok(Arc::new(handle))
}

impl TunnelState {
    fn current_session(&self) -> Option<Arc<SessionSlot>> {
        let mut guard = self
            .session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let slot = guard.clone()?;
        if slot.client.is_closed() {
            slot.cancel.cancel();
            *guard = None;
            return None;
        }
        Some(slot)
    }

    async fn ensure_session(self: &Arc<Self>) -> SharedSessionResult {
        if let Some(slot) = self.current_session() {
            return Ok(slot);
        }

        let mut receiver = {
            let mut inflight = self
                .inflight_connect
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(slot) = self.current_session() {
                return Ok(slot);
            }
            if let Some(existing) = inflight.as_ref() {
                existing.receiver.clone()
            } else {
                let id = self.next_connect_id.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = watch::channel(None);
                *inflight = Some(InflightConnect {
                    id,
                    receiver: rx.clone(),
                });
                let state = self.clone();
                tokio::spawn(async move {
                    let result = state.connect_shared().await;
                    {
                        let mut inflight = state
                            .inflight_connect
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        if inflight.as_ref().is_some_and(|entry| entry.id == id) {
                            *inflight = None;
                        }
                    }
                    let _ = tx.send(Some(result));
                });
                rx
            }
        };

        loop {
            let outcome = receiver.borrow().clone();
            if let Some(result) = outcome {
                return result;
            }
            if receiver.changed().await.is_err() {
                if let Some(slot) = self.current_session() {
                    return Ok(slot);
                }
                return Err(Arc::new(russh_error(
                    SshStage::Connect,
                    "SSH reconnect ended without a result",
                )));
            }
        }
    }

    async fn connect_shared(self: &Arc<Self>) -> SharedSessionResult {
        let wait = self.backoff_delay();
        if !wait.is_zero() {
            tokio::select! {
                _ = self.shutdown.cancelled() => return Err(Arc::new(shutdown_error())),
                _ = tokio::time::sleep(wait) => {}
            }
        }
        if self.shutdown.is_cancelled() {
            return Err(Arc::new(shutdown_error()));
        }

        let result = tokio::select! {
            _ = self.shutdown.cancelled() => return Err(Arc::new(shutdown_error())),
            result = connect_ssh_client(&self.ssh, &self.secrets, &self.known_hosts) => result,
        };
        match result {
            Ok(client) => {
                self.reset_backoff();
                let cancel = self.shutdown.child_token();
                let slot = Arc::new(SessionSlot { client, cancel });
                *self
                    .session
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(slot.clone());
                spawn_session_monitor(Arc::downgrade(self), slot.clone(), self.shutdown.clone());
                Ok(slot)
            }
            Err(err) => {
                self.record_failure();
                Err(Arc::new(err))
            }
        }
    }

    fn backoff_delay(&self) -> Duration {
        let backoff = self
            .backoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(last_failure) = backoff.last_failure else {
            return Duration::ZERO;
        };
        let exponent = backoff.consecutive_failures.saturating_sub(1).min(4);
        let delay_ms = (BACKOFF_BASE_MS << exponent).min(BACKOFF_MAX_MS);
        Duration::from_millis(delay_ms).saturating_sub(last_failure.elapsed())
    }

    fn record_failure(&self) {
        let mut backoff = self
            .backoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        backoff.consecutive_failures = backoff.consecutive_failures.saturating_add(1);
        backoff.last_failure = Some(Instant::now());
    }

    fn reset_backoff(&self) {
        *self
            .backoff
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = BackoffState::default();
    }

    fn record_forward_error(&self, message: String) {
        let mut state = self
            .forward_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.message = Some(message);
    }
}

fn spawn_session_monitor(
    state: Weak<TunnelState>,
    slot: Arc<SessionSlot>,
    shutdown: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            if shutdown.is_cancelled() || slot.cancel.is_cancelled() {
                break;
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = slot.cancel.cancelled() => break,
                _ = tokio::time::sleep(SESSION_POLL_INTERVAL) => {}
            }
            if slot.client.is_closed() {
                slot.cancel.cancel();
                if let Some(state) = state.upgrade() {
                    let mut guard = state
                        .session
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if guard
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, &slot))
                    {
                        *guard = None;
                    }
                }
                break;
            }
        }
    });
}

async fn accept_loop(state: Arc<TunnelState>, listener: TcpListener) {
    loop {
        let accepted = tokio::select! {
            _ = state.shutdown.cancelled() => break,
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, _peer)) => {
                if let Err(err) = stream.set_nodelay(true) {
                    tracing::debug!(error = %err, "failed to set TCP_NODELAY on local tunnel socket");
                }
                let state = state.clone();
                tokio::spawn(async move {
                    forward_connection(state, stream).await;
                });
            }
            Err(err) => {
                tracing::warn!(error = %err, "SSH tunnel listener accept failed");
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }
    }
}

async fn forward_connection(state: Arc<TunnelState>, mut local: TcpStream) {
    enum WaitStep {
        Session(SharedSessionResult),
        LocalRead(std::io::Result<usize>),
        Shutdown,
    }

    let mut pending_local = Vec::new();
    let mut reading_local = true;
    let session_result = loop {
        if !reading_local {
            tokio::select! {
                result = state.ensure_session() => break result,
                _ = state.shutdown.cancelled() => return,
            }
        }
        let mut buffer = [0u8; 4096];
        let step = tokio::select! {
            result = state.ensure_session() => WaitStep::Session(result),
            result = local.read(&mut buffer) => WaitStep::LocalRead(result),
            _ = state.shutdown.cancelled() => WaitStep::Shutdown,
        };
        match step {
            WaitStep::Session(result) => break result,
            WaitStep::Shutdown => return,
            WaitStep::LocalRead(Ok(0) | Err(_)) => return,
            WaitStep::LocalRead(Ok(read)) => {
                pending_local.extend_from_slice(&buffer[..read]);
                if pending_local.len() >= MAX_PENDING_LOCAL_BYTES {
                    reading_local = false;
                }
            }
        }
    };
    let session = match session_result {
        Ok(session) => session,
        Err(err) => {
            state.record_forward_error(format!("failed to establish SSH tunnel: {}", err.as_ref()));
            tracing::warn!(
                error = %err.as_ref(),
                "SSH tunnel failed to establish a session"
            );
            return;
        }
    };

    let origin = local.peer_addr().ok();
    let (origin_address, origin_port) = match origin {
        Some(addr) => (addr.ip().to_string(), u32::from(addr.port())),
        None => ("127.0.0.1".to_string(), 0),
    };

    let channel = match tokio::time::timeout(
        CHANNEL_OPEN_TIMEOUT,
        session.client.channel_open_direct_tcpip(
            state.remote_host.clone(),
            u32::from(state.remote_port),
            origin_address,
            origin_port,
        ),
    )
    .await
    {
        Ok(Ok(channel)) => channel,
        Ok(Err(err)) => {
            state.record_forward_error(format!(
                "failed to open SSH forwarding channel to {}:{}: {err}",
                state.remote_host, state.remote_port
            ));
            return;
        }
        Err(_) => {
            state.record_forward_error(format!(
                "timed out opening SSH forwarding channel to {}:{}",
                state.remote_host, state.remote_port
            ));
            return;
        }
    };

    let mut channel = channel.into_stream();
    if !pending_local.is_empty()
        && let Err(err) = channel.write_all(&pending_local).await
    {
        state.record_forward_error(format!(
            "failed to forward buffered data over the SSH channel to {}:{}: {err}",
            state.remote_host, state.remote_port
        ));
        return;
    }
    tokio::select! {
        _ = state.shutdown.cancelled() => {}
        _ = session.cancel.cancelled() => {}
        result = tokio::io::copy_bidirectional(&mut local, &mut channel) => {
            if let Err(err) = result {
                tracing::debug!(error = %err, "SSH forwarding connection ended with an error");
            }
        }
    }
}

fn preferred_host_key_algos(
    known_hosts: &KnownHostsStore,
    host: &str,
    port: u16,
) -> Cow<'static, [Algorithm]> {
    let default_keys: Vec<Algorithm> = Preferred::DEFAULT
        .key
        .iter()
        .filter(|algorithm| !matches!(algorithm, Algorithm::Rsa { hash: None }))
        .cloned()
        .collect();
    let known = match known_hosts.known_algorithms(host, port) {
        Ok(known) => known,
        Err(err) => {
            tracing::debug!(error = %err, "failed to read known host key algorithms");
            Vec::new()
        }
    };

    let mut algorithms: Vec<Algorithm> = Vec::new();
    for algorithm in known {
        match algorithm {
            Algorithm::Rsa { .. } => {
                for rsa in [
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha512),
                    },
                    Algorithm::Rsa {
                        hash: Some(HashAlg::Sha256),
                    },
                ] {
                    if default_keys.contains(&rsa) && !algorithms.contains(&rsa) {
                        algorithms.push(rsa);
                    }
                }
            }
            other => {
                if default_keys.contains(&other) && !algorithms.contains(&other) {
                    algorithms.push(other);
                }
            }
        }
    }
    for algorithm in &default_keys {
        if !algorithms.contains(algorithm) {
            algorithms.push(algorithm.clone());
        }
    }
    Cow::Owned(algorithms)
}

fn strip_brackets(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

fn shutdown_error() -> CoreError {
    russh_error(SshStage::Connect, "SSH tunnel is shutting down")
}

#[cfg(test)]
mod tests {
    use super::*;
    use kestrel_core::{InMemorySecretStore, SecretStore, SshAuth};

    #[tokio::test]
    async fn handshake_times_out_against_silent_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let Ok((_stream, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(60)).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let known_hosts = Arc::new(KnownHostsStore::without_user_known_hosts(
            dir.path().join("known_hosts"),
        ));
        let secrets: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        let ssh = SshTunnel {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            username: "tunnel".to_string(),
            auth: SshAuth::Agent,
        };

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            connect_ssh_client_with(
                &ssh,
                &secrets,
                &known_hosts,
                Duration::from_millis(100),
                Duration::from_secs(1),
            ),
        )
        .await
        .expect("handshake timeout must fire before the outer deadline");
        let error = match result {
            Ok(_) => panic!("silent listener must fail the handshake"),
            Err(err) => err,
        };
        match error {
            CoreError::Ssh {
                stage: SshStage::Handshake,
                message,
            } => assert!(message.contains("timed out"), "{message}"),
            other => panic!("expected handshake timeout error, got {other:?}"),
        }

        accept_task.abort();
    }

    #[test]
    fn preferred_host_key_algos_never_offer_sha1_rsa() {
        let dir = tempfile::tempdir().unwrap();
        let known_hosts = KnownHostsStore::without_user_known_hosts(dir.path().join("known_hosts"));
        let algorithms = preferred_host_key_algos(&known_hosts, "db.example.test", 22);
        assert!(
            !algorithms
                .iter()
                .any(|algorithm| matches!(algorithm, Algorithm::Rsa { hash: None })),
            "{algorithms:?}"
        );
        assert!(algorithms.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha512),
        }));
        assert!(algorithms.contains(&Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        }));
    }
}

use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use kestrel_core::*;
use russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};
use russh::server::{
    self, Auth, ChannelOpenHandle, Msg as ServerMsg, Response, Server as _,
    Session as ServerSession, VerifiedPublicKey,
};
use russh::{Channel, Disconnect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::TunneledFactory;
use crate::known_hosts::KnownHostsStore;
use crate::manager::TunnelManager;

fn new_key() -> PrivateKey {
    let mut rng = russh::keys::key::safe_rng();
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

fn write_key(dir: &tempfile::TempDir, name: &str, key: &PrivateKey) -> PathBuf {
    let path = dir.path().join(name);
    let openssh = key.to_openssh(LineEnding::LF).unwrap();
    std::fs::write(&path, openssh.as_bytes()).unwrap();
    path
}

fn write_encrypted_key(
    dir: &tempfile::TempDir,
    name: &str,
    key: &PrivateKey,
    passphrase: &str,
) -> PathBuf {
    let path = dir.path().join(name);
    let mut rng = russh::keys::key::safe_rng();
    let encrypted = key.encrypt(&mut rng, passphrase).unwrap();
    let openssh = encrypted.to_openssh(LineEnding::LF).unwrap();
    std::fs::write(&path, openssh.as_bytes()).unwrap();
    path
}

struct EchoServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_echo_server() -> EchoServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    EchoServer { addr, task }
}

#[derive(Clone)]
enum TestAuth {
    Password {
        username: String,
        password: String,
    },
    KeyboardInteractive {
        username: String,
        password: String,
    },
    KeyboardInteractiveTwoFactor {
        username: String,
        password: String,
    },
    PasswordPartialSuccess {
        username: String,
        password: String,
        kb_called: Arc<AtomicBool>,
    },
    PublicKey {
        username: String,
        public_key: PublicKey,
    },
}

struct TestServerImpl {
    auth: TestAuth,
    sessions: Arc<Mutex<Vec<server::Handle>>>,
    refuse_forwarding: bool,
}

impl server::Server for TestServerImpl {
    type Handler = TestHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestHandler {
            auth: self.auth.clone(),
            sessions: self.sessions.clone(),
            refuse_forwarding: self.refuse_forwarding,
        }
    }
}

struct TestHandler {
    auth: TestAuth,
    sessions: Arc<Mutex<Vec<server::Handle>>>,
    refuse_forwarding: bool,
}

impl server::Handler for TestHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        match &self.auth {
            TestAuth::Password {
                username,
                password: expected,
            } if user == username && password == expected => Ok(Auth::Accept),
            TestAuth::PasswordPartialSuccess {
                username,
                password: expected,
                ..
            } if user == username && password == expected => Ok(Auth::Reject {
                proceed_with_methods: Some(russh::MethodSet::from(
                    &[russh::MethodKind::KeyboardInteractive][..],
                )),
                partial_success: true,
            }),
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match &self.auth {
            TestAuth::PublicKey {
                username,
                public_key,
            } if user == username && key.public_key.key_data() == public_key.key_data() => {
                Ok(Auth::Accept)
            }
            _ => Ok(Auth::reject()),
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let (username, password, two_factor) = match &self.auth {
            TestAuth::KeyboardInteractive { username, password } => (username, password, false),
            TestAuth::KeyboardInteractiveTwoFactor { username, password } => {
                (username, password, true)
            }
            TestAuth::PasswordPartialSuccess { kb_called, .. } => {
                kb_called.store(true, Ordering::SeqCst);
                return Ok(Auth::reject());
            }
            _ => return Ok(Auth::reject()),
        };
        if user != username {
            return Ok(Auth::reject());
        }
        let Some(mut response) = response else {
            return Ok(Auth::Partial {
                name: Cow::Borrowed("Password"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            });
        };
        let answer = match response.next() {
            Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            None => String::new(),
        };
        if two_factor {
            if answer != *password {
                return Ok(Auth::reject());
            }
            return Ok(Auth::Partial {
                name: Cow::Borrowed("OTP"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Verification code: "), false)]),
            });
        }
        if answer == *password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_succeeded(&mut self, session: &mut ServerSession) -> Result<(), Self::Error> {
        self.sessions.lock().unwrap().push(session.handle());
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<ServerMsg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut ServerSession,
    ) -> Result<(), Self::Error> {
        if self.refuse_forwarding {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;
        let host = host_to_connect.to_string();
        let port = port_to_connect as u16;
        tokio::spawn(async move {
            if let Ok(mut target) = TcpStream::connect((host.as_str(), port)).await {
                let mut channel = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut channel, &mut target).await;
            }
        });
        Ok(())
    }
}

struct TestSshServer {
    addr: SocketAddr,
    public_key: PublicKey,
    sessions: Arc<Mutex<Vec<server::Handle>>>,
    shutdown: Option<server::RunningServerHandle>,
    task: tokio::task::JoinHandle<std::io::Result<()>>,
}

impl TestSshServer {
    async fn start(host_key: &PrivateKey, auth: TestAuth) -> Self {
        Self::start_with_options(host_key, auth, false).await
    }

    async fn start_refusing_forwarding(host_key: &PrivateKey, auth: TestAuth) -> Self {
        Self::start_with_options(host_key, auth, true).await
    }

    async fn start_with_options(
        host_key: &PrivateKey,
        auth: TestAuth,
        refuse_forwarding: bool,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let public_key = host_key.public_key().clone();
        let sessions = Arc::new(Mutex::new(Vec::new()));

        let mut config = server::Config::default();
        config.keys = vec![host_key.clone()];
        config.auth_rejection_time = Duration::from_millis(0);
        config.auth_rejection_time_initial = Some(Duration::from_millis(0));
        config.inactivity_timeout = Some(Duration::from_secs(60));
        config.nodelay = true;
        let config = Arc::new(config);

        let server_sessions = sessions.clone();
        let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut server = TestServerImpl {
                auth,
                sessions: server_sessions,
                refuse_forwarding,
            };
            let running = server.run_on_socket(config, &listener);
            let _ = handle_tx.send(running.handle());
            running.await
        });
        let shutdown = handle_rx.await.unwrap();
        Self {
            addr,
            public_key,
            sessions,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    async fn disconnect_clients(&self) {
        let handles: Vec<server::Handle> = {
            let mut sessions = self.sessions.lock().unwrap();
            std::mem::take(&mut *sessions)
        };
        for handle in handles {
            let _ = handle
                .disconnect(
                    Disconnect::ByApplication,
                    "test".to_string(),
                    "en".to_string(),
                )
                .await;
        }
    }
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            shutdown.shutdown("test finished".to_string());
        }
        self.task.abort();
    }
}

fn trust_server_host_key(store: &KnownHostsStore, server: &TestSshServer) {
    let host_key = crate::describe_host_key("127.0.0.1", server.port(), &server.public_key);
    store.trust(&host_key).unwrap();
}

fn base_profile(
    id: Uuid,
    ssh: SshTunnel,
    remote_host: &str,
    remote_port: u16,
) -> ConnectionProfile {
    let mut profile = ConnectionProfile::new(
        "tunnel-test",
        ServiceKind::Postgres,
        Environment::Dev,
        remote_host,
        AuthMethod::Credentials {
            username: "postgres".to_string(),
            secret_key: SecretKey::for_profile(id),
        },
    );
    profile.id = id;
    profile.port = Some(remote_port);
    profile.ssh = Some(ssh);
    profile
}

fn ssh_password_tunnel(ssh_port: u16, username: &str, password_key: SecretKey) -> SshTunnel {
    SshTunnel {
        host: "127.0.0.1".to_string(),
        port: ssh_port,
        username: username.to_string(),
        auth: SshAuth::Password {
            secret_key: password_key,
        },
    }
}

async fn echo_roundtrip(addr: SocketAddr, payload: &[u8]) {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream.write_all(payload).await.unwrap();
    let mut received = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, payload);
}

async fn wait_until_listener_closed(addr: SocketAddr) {
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if TcpStream::connect(addr).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(closed.is_ok(), "tunnel listener at {addr} did not close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_auth_and_concurrent_tcp_echo_forwarding() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let echo = start_echo_server().await;
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "hunter2").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        echo.addr.port(),
    );

    let manager = TunnelManager::new(store);
    let lease = manager.acquire(&profile, secrets).await.unwrap();
    let local_addr = lease.local_addr();
    assert!(local_addr.ip().is_loopback());
    assert_ne!(local_addr.port(), 0);

    let mut tasks = Vec::new();
    for index in 0..6usize {
        let addr = local_addr;
        tasks.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..32 * 1024)
                .map(|n| ((n + index * 37) % 251) as u8)
                .collect();
            echo_roundtrip(addr, &payload).await;
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }

    drop(lease);
    wait_until_listener_closed(local_addr).await;
}

#[tokio::test]
async fn keyboard_interactive_fallback_uses_single_password_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let echo = start_echo_server().await;
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::KeyboardInteractive {
            username: "tunnel".to_string(),
            password: "keyboard-secret".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "keyboard-secret").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        echo.addr.port(),
    );

    let manager = TunnelManager::new(store);
    let lease = manager.acquire(&profile, secrets).await.unwrap();
    echo_roundtrip(lease.local_addr(), b"keyboard interactive").await;
}

#[tokio::test]
async fn keyboard_interactive_two_factor_prompt_is_rejected_without_resending_password() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::KeyboardInteractiveTwoFactor {
            username: "tunnel".to_string(),
            password: "keyboard-secret".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "keyboard-secret").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        5432,
    );

    let manager = TunnelManager::new(store);
    let error = match manager.acquire(&profile, secrets).await {
        Ok(_) => panic!("2FA challenge must fail"),
        Err(err) => err,
    };
    match error {
        CoreError::Ssh {
            stage: SshStage::Auth,
            message,
        } => {
            assert!(message.contains("2FA/OTP"), "{message}");
            assert!(message.contains("not supported"), "{message}");
        }
        other => panic!("expected auth error, got {other:?}"),
    }
}

#[tokio::test]
async fn password_partial_success_rejects_without_falling_back_to_keyboard_interactive() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let host_key = new_key();
    let kb_called = Arc::new(AtomicBool::new(false));
    let server = TestSshServer::start(
        &host_key,
        TestAuth::PasswordPartialSuccess {
            username: "tunnel".to_string(),
            password: "first-factor-secret".to_string(),
            kb_called: kb_called.clone(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "first-factor-secret").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        5432,
    );

    let manager = TunnelManager::new(store);
    let error = match manager.acquire(&profile, secrets).await {
        Ok(_) => panic!("partial_success 2FA challenge must fail"),
        Err(err) => err,
    };
    match error {
        CoreError::Ssh {
            stage: SshStage::Auth,
            message,
        } => {
            assert!(message.contains("2FA/OTP"), "{message}");
            assert!(message.contains("not supported"), "{message}");
        }
        other => panic!("expected auth error, got {other:?}"),
    }
    assert!(
        !kb_called.load(Ordering::SeqCst),
        "must not start keyboard-interactive after password partial_success"
    );
}

#[tokio::test]
async fn private_key_auth_ed25519_and_passphrase_encrypted_key() {
    let dir = tempfile::tempdir().unwrap();
    let echo = start_echo_server().await;
    let host_key = new_key();

    // Unencrypted ed25519 key.
    let plain_key = new_key();
    let plain_path = write_key(&dir, "id_ed25519", &plain_key);
    let server = TestSshServer::start(
        &host_key,
        TestAuth::PublicKey {
            username: "tunnel".to_string(),
            public_key: plain_key.public_key().clone(),
        },
    )
    .await;
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts-plain"),
    ));
    trust_server_host_key(&store, &server);
    let profile_id = Uuid::new_v4();
    let profile = base_profile(
        profile_id,
        SshTunnel {
            host: "127.0.0.1".to_string(),
            port: server.port(),
            username: "tunnel".to_string(),
            auth: SshAuth::PrivateKey {
                path: plain_path.to_string_lossy().into_owned(),
                passphrase_secret_key: None,
            },
        },
        "127.0.0.1",
        echo.addr.port(),
    );
    let manager = TunnelManager::new(store);
    let secrets = Arc::new(InMemorySecretStore::new());
    let lease = manager.acquire(&profile, secrets.clone()).await.unwrap();
    echo_roundtrip(lease.local_addr(), b"plain ed25519").await;
    drop(lease);

    // Passphrase-encrypted ed25519 key with the passphrase read from the secret store.
    let encrypted_key = new_key();
    let encrypted_path = write_encrypted_key(&dir, "id_ed25519_enc", &encrypted_key, "key-pass");
    let server = TestSshServer::start(
        &host_key,
        TestAuth::PublicKey {
            username: "tunnel".to_string(),
            public_key: encrypted_key.public_key().clone(),
        },
    )
    .await;
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts-enc"),
    ));
    trust_server_host_key(&store, &server);
    let profile_id = Uuid::new_v4();
    let passphrase_key = SecretKey::for_ssh_passphrase(profile_id);
    secrets.set(&passphrase_key, "key-pass").unwrap();
    let profile = base_profile(
        profile_id,
        SshTunnel {
            host: "127.0.0.1".to_string(),
            port: server.port(),
            username: "tunnel".to_string(),
            auth: SshAuth::PrivateKey {
                path: encrypted_path.to_string_lossy().into_owned(),
                passphrase_secret_key: Some(passphrase_key.clone()),
            },
        },
        "127.0.0.1",
        echo.addr.port(),
    );
    let manager = TunnelManager::new(store);
    let lease = manager.acquire(&profile, secrets.clone()).await.unwrap();
    echo_roundtrip(lease.local_addr(), b"encrypted ed25519").await;
    drop(lease);

    // Wrong passphrase fails without leaking the supplied passphrase in the error.
    secrets
        .set(&passphrase_key, "wrong-passphrase-value")
        .unwrap();
    let error = manager.acquire(&profile, secrets).await.unwrap_err();
    assert!(matches!(
        &error,
        CoreError::Ssh {
            stage: SshStage::Auth,
            ..
        }
    ));
    assert!(!error.to_string().contains("wrong-passphrase-value"));
}

#[tokio::test]
async fn unknown_host_key_requires_trust_then_connects() {
    let dir = tempfile::tempdir().unwrap();
    let managed = dir.path().join("known_hosts");
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(&managed));
    let echo = start_echo_server().await;
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "hunter2").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        echo.addr.port(),
    );
    let manager = TunnelManager::new(store.clone());

    let error = manager
        .acquire(&profile, secrets.clone())
        .await
        .unwrap_err();
    let display = error.to_string();
    assert!(!display.contains("127.0.0.1"), "{display}");
    let details = match error {
        CoreError::SshHostKeyUnknown(details) => *details,
        other => panic!("expected unknown host key, got {other:?}"),
    };
    assert_eq!(details.host, "127.0.0.1");
    assert_eq!(details.port, server.port());
    assert_eq!(details.algorithm, "ssh-ed25519");
    assert!(details.fingerprint_sha256.starts_with("SHA256:"));
    assert_eq!(
        details.public_key_openssh,
        server.public_key.to_openssh().unwrap()
    );

    store.trust(&details).unwrap();
    let lease = manager.acquire(&profile, secrets).await.unwrap();
    echo_roundtrip(lease.local_addr(), b"trusted now").await;
}

#[tokio::test]
async fn changed_host_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let managed = dir.path().join("known_hosts");
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(&managed));
    let echo = start_echo_server().await;
    let server_key = new_key();
    let trusted_key = new_key();
    let server = TestSshServer::start(
        &server_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    let trusted = crate::describe_host_key("127.0.0.1", server.port(), trusted_key.public_key());
    store.trust(&trusted).unwrap();

    let profile_id = Uuid::new_v4();
    let profile = base_profile(
        profile_id,
        SshTunnel {
            host: "127.0.0.1".to_string(),
            port: server.port(),
            username: "tunnel".to_string(),
            auth: SshAuth::Agent,
        },
        "127.0.0.1",
        echo.addr.port(),
    );
    let manager = TunnelManager::new(store);
    let error = manager
        .acquire(&profile, Arc::new(InMemorySecretStore::new()))
        .await
        .unwrap_err();
    match error {
        CoreError::SshHostKeyChanged { file, line } => {
            assert_eq!(file, managed.display().to_string());
            assert_eq!(line, 1);
        }
        other => panic!("expected changed host key, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_shared_by_leases_and_reconnects_after_session_drop() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let echo = start_echo_server().await;
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "hunter2").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        echo.addr.port(),
    );
    let manager = TunnelManager::new(store);

    let first = manager.acquire(&profile, secrets.clone()).await.unwrap();
    let second = manager.acquire(&profile, secrets.clone()).await.unwrap();
    assert_eq!(first.local_addr(), second.local_addr());
    let local_addr = first.local_addr();

    echo_roundtrip(local_addr, b"before session drop").await;
    server.disconnect_clients().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    echo_roundtrip(local_addr, b"after lazy reconnect").await;

    drop(first);
    echo_roundtrip(local_addr, b"still alive with one lease").await;

    // A wrong password must not reuse the tunnel keyed by the valid secret.
    let wrong_key = SecretKey::for_ssh_password(profile_id);
    let wrong_secrets = Arc::new(InMemorySecretStore::new());
    wrong_secrets.set(&wrong_key, "wrong-password").unwrap();
    let error = manager.acquire(&profile, wrong_secrets).await.unwrap_err();
    assert!(matches!(
        &error,
        CoreError::Ssh {
            stage: SshStage::Auth,
            ..
        }
    ));

    drop(second);
    wait_until_listener_closed(local_addr).await;
}

struct MockProvider {
    id: Uuid,
    kind: ServiceKind,
    read_only: bool,
    disconnected: Arc<AtomicBool>,
    dial_addr: Option<SocketAddr>,
}

async fn probe_tunnel_connection(addr: SocketAddr) -> CoreResult<()> {
    let mut stream = TcpStream::connect(addr)
        .await
        .map_err(|err| CoreError::Connection(format!("driver connection failed: {err}")))?;
    stream
        .write_all(b"probe")
        .await
        .map_err(|err| CoreError::Connection(format!("driver write failed: {err}")))?;
    let mut response = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut response))
        .await
        .map_err(|_| CoreError::Connection("driver read timed out".to_string()))?
        .map_err(|err| CoreError::Connection(format!("driver read failed: {err}")))?;
    Ok(())
}

#[async_trait]
impl ConnectionProvider for MockProvider {
    fn id(&self) -> Uuid {
        self.id
    }

    fn kind(&self) -> ServiceKind {
        self.kind
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    async fn test_connection(&self) -> CoreResult<()> {
        if let Some(addr) = self.dial_addr {
            probe_tunnel_connection(addr).await?;
        }
        Ok(())
    }

    async fn disconnect(&self) -> CoreResult<()> {
        self.disconnected.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn as_sql(self: Arc<Self>) -> Option<Arc<dyn SqlProvider>> {
        Some(self)
    }

    fn as_sql_admin(self: Arc<Self>) -> Option<Arc<dyn SqlAdminProvider>> {
        Some(self)
    }

    fn as_document(self: Arc<Self>) -> Option<Arc<dyn DocumentProvider>> {
        Some(self)
    }

    fn as_kv(self: Arc<Self>) -> Option<Arc<dyn KeyValueProvider>> {
        Some(self)
    }

    fn as_queue(self: Arc<Self>) -> Option<Arc<dyn QueueProvider>> {
        Some(self)
    }

    fn as_object(self: Arc<Self>) -> Option<Arc<dyn ObjectStorageProvider>> {
        Some(self)
    }

    fn as_resources(self: Arc<Self>) -> Option<Arc<dyn ResourceProvider>> {
        Some(self)
    }

    fn as_logs(self: Arc<Self>) -> Option<Arc<dyn LogStreamProvider>> {
        Some(self)
    }

    fn as_cicd(self: Arc<Self>) -> Option<Arc<dyn CiCdProvider>> {
        Some(self)
    }
}

#[async_trait]
impl SqlProvider for MockProvider {
    async fn list_databases(&self) -> CoreResult<Vec<String>> {
        Ok(vec!["mock".to_string()])
    }

    async fn list_tables(&self, _schema: Option<&str>) -> CoreResult<Vec<TableRef>> {
        Ok(Vec::new())
    }

    async fn describe_table(&self, _table: &TableRef) -> CoreResult<Vec<ColumnMeta>> {
        Ok(Vec::new())
    }

    async fn execute(&self, _request: QueryRequest) -> CoreResult<TabularResult> {
        Ok(TabularResult::empty())
    }
}

#[async_trait]
impl SqlAdminProvider for MockProvider {
    fn admin_object_kinds(&self) -> &'static [AdminObjectKind] {
        &[]
    }

    async fn list_admin_objects(&self, _kind: AdminObjectKind) -> CoreResult<AdminObjectList> {
        Err(CoreError::Unsupported("mock"))
    }
}

#[async_trait]
impl DocumentProvider for MockProvider {
    async fn list_databases(&self) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn list_collections(&self, _database: &str) -> CoreResult<Vec<CollectionRef>> {
        Ok(Vec::new())
    }

    async fn list_indexes(
        &self,
        _database: &str,
        _collection: &str,
    ) -> CoreResult<Vec<CollectionIndexInfo>> {
        Ok(Vec::new())
    }

    async fn find_documents(&self, _request: DocumentFindRequest) -> CoreResult<DocumentPage> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn aggregate(&self, _request: DocumentAggregateRequest) -> CoreResult<DocumentPage> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn insert_document(
        &self,
        _database: &str,
        _collection: &str,
        _doc_json: &str,
    ) -> CoreResult<String> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn replace_document(
        &self,
        _database: &str,
        _collection: &str,
        _id_ejson: &str,
        _doc_json: &str,
    ) -> CoreResult<()> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn delete_document(
        &self,
        _database: &str,
        _collection: &str,
        _id_ejson: &str,
    ) -> CoreResult<bool> {
        Err(CoreError::Unsupported("mock"))
    }
}

#[async_trait]
impl KeyValueProvider for MockProvider {
    async fn list_databases(&self) -> CoreResult<Vec<KvDatabase>> {
        Ok(Vec::new())
    }

    async fn for_database(&self, _index: u32) -> CoreResult<Arc<dyn KeyValueProvider>> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn scan(
        &self,
        _pattern: &str,
        _cursor: Option<String>,
        _limit: usize,
    ) -> CoreResult<KeyScanPage> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn get(&self, _key: &str, _max_bytes: Option<usize>) -> CoreResult<Option<KvValue>> {
        Ok(None)
    }

    async fn set(&self, _key: &str, _value: String, _ttl: KvTtl) -> CoreResult<()> {
        Ok(())
    }

    async fn delete(&self, _keys: &[String]) -> CoreResult<u64> {
        Ok(0)
    }
}

#[async_trait]
impl QueueProvider for MockProvider {
    async fn list_vhosts(&self) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn list_queues(&self, _vhost: &str) -> CoreResult<Vec<QueueInfo>> {
        Ok(Vec::new())
    }

    async fn list_exchanges(&self, _vhost: &str) -> CoreResult<Vec<ExchangeInfo>> {
        Ok(Vec::new())
    }

    async fn peek_messages(
        &self,
        _vhost: &str,
        _queue: &str,
        _count: usize,
    ) -> CoreResult<Vec<PeekedMessage>> {
        Ok(Vec::new())
    }

    async fn publish_message(
        &self,
        _vhost: &str,
        _exchange: &str,
        _request: PublishRequest,
    ) -> CoreResult<PublishOutcome> {
        Ok(PublishOutcome { routed: true })
    }
}

#[async_trait]
impl ObjectStorageProvider for MockProvider {
    async fn list_buckets(&self) -> CoreResult<Vec<String>> {
        Ok(Vec::new())
    }

    async fn list_objects(
        &self,
        _bucket: &str,
        _prefix: Option<&str>,
        _cursor: Option<&str>,
        _limit: usize,
    ) -> CoreResult<(Vec<ObjectEntry>, Option<String>)> {
        Ok((Vec::new(), None))
    }

    async fn get_object(
        &self,
        _bucket: &str,
        _key: &str,
        _max_bytes: Option<u64>,
    ) -> CoreResult<ObjectData> {
        Err(CoreError::Unsupported("mock"))
    }

    async fn put_object(
        &self,
        _bucket: &str,
        _key: &str,
        _bytes: Vec<u8>,
        _content_type: Option<&str>,
    ) -> CoreResult<()> {
        Ok(())
    }

    async fn delete_object(&self, _bucket: &str, _key: &str) -> CoreResult<()> {
        Ok(())
    }
}

#[async_trait]
impl ResourceProvider for MockProvider {
    fn root_kinds(&self) -> &[ResourceKind] {
        &[]
    }

    fn child_kinds(&self, _parent: &ResourceKind) -> &[ResourceKind] {
        &[]
    }

    async fn list(
        &self,
        _kind: &ResourceKind,
        _namespace: Option<&str>,
    ) -> CoreResult<Vec<ResourceSummary>> {
        Ok(Vec::new())
    }

    async fn inspect(&self, _reference: &ResourceRef) -> CoreResult<ResourceDetail> {
        Err(CoreError::Unsupported("mock"))
    }
}

#[async_trait]
impl LogStreamProvider for MockProvider {
    async fn stream_logs(
        &self,
        _request: LogRequest,
    ) -> CoreResult<kestrel_core::provider::mpsc::Receiver<CoreResult<LogLine>>> {
        Err(CoreError::Unsupported("mock"))
    }
}

#[async_trait]
impl CiCdProvider for MockProvider {
    async fn list_jobs(&self, _folder: Option<&str>) -> CoreResult<Vec<JobSummary>> {
        Ok(Vec::new())
    }

    async fn list_builds(&self, _job_path: &str, _limit: usize) -> CoreResult<Vec<BuildSummary>> {
        Ok(Vec::new())
    }

    async fn trigger_build(&self, _job_path: &str) -> CoreResult<TriggerOutcome> {
        Ok(TriggerOutcome { queue_url: None })
    }
}

struct MockFactory {
    kind: ServiceKind,
    disconnected: Arc<AtomicBool>,
    seen_profiles: Arc<Mutex<Vec<ConnectionProfile>>>,
    dial: bool,
}

#[async_trait]
impl ProviderFactory for MockFactory {
    fn kind(&self) -> ServiceKind {
        self.kind
    }

    fn supports(&self, profile: &ConnectionProfile) -> bool {
        profile.kind == self.kind
    }

    fn suggestions(
        &self,
        _field: ProfileField,
        _draft: &ConnectionProfile,
    ) -> CoreResult<Vec<String>> {
        Ok(vec!["suggested".to_string()])
    }

    fn shell_context(
        &self,
        profile: &ConnectionProfile,
        _secrets: &dyn SecretStore,
        namespace: Option<&str>,
    ) -> CoreResult<ShellContext> {
        Ok(ShellContext {
            kubeconfig: "{}".to_string(),
            context: profile.name.clone(),
            namespace: namespace.unwrap_or("default").to_string(),
            warnings: Vec::new(),
        })
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        _secrets: Arc<dyn SecretStore>,
    ) -> CoreResult<Arc<dyn ConnectionProvider>> {
        self.seen_profiles.lock().unwrap().push(profile.clone());
        if self.dial
            && let Some(addr) = profile.dial_addr
        {
            probe_tunnel_connection(addr).await?;
        }
        Ok(Arc::new(MockProvider {
            id: profile.id,
            kind: profile.kind,
            read_only: profile.read_only,
            disconnected: self.disconnected.clone(),
            dial_addr: if self.dial { profile.dial_addr } else { None },
        }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunneled_factory_forwards_accessors_and_disconnect_closes_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let echo = start_echo_server().await;
    let host_key = new_key();
    let server = TestSshServer::start(
        &host_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "hunter2").unwrap();
    let mut profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        echo.addr.port(),
    );
    profile.read_only = true;

    let disconnected = Arc::new(AtomicBool::new(false));
    let seen_profiles = Arc::new(Mutex::new(Vec::new()));
    let inner_factory = Arc::new(MockFactory {
        kind: ServiceKind::Postgres,
        disconnected: disconnected.clone(),
        seen_profiles: seen_profiles.clone(),
        dial: false,
    });
    let manager = Arc::new(TunnelManager::new(store));

    // Non-SSH profiles delegate untouched.
    let plain_profile = ConnectionProfile::new(
        "plain",
        ServiceKind::Postgres,
        Environment::Dev,
        "localhost",
        AuthMethod::Credentials {
            username: "postgres".to_string(),
            secret_key: SecretKey::for_profile(Uuid::new_v4()),
        },
    );
    let tunneled = TunneledFactory::new(inner_factory, manager);
    let plain_provider = tunneled
        .connect(&plain_profile, secrets.clone())
        .await
        .unwrap();
    assert_eq!(plain_provider.id(), plain_profile.id);
    plain_provider.disconnect().await.unwrap();
    assert_eq!(seen_profiles.lock().unwrap()[0].dial_addr, None);
    assert!(disconnected.load(Ordering::SeqCst));
    disconnected.store(false, Ordering::SeqCst);

    assert_eq!(tunneled.kind(), ServiceKind::Postgres);
    assert!(tunneled.supports(&profile));
    assert_eq!(
        tunneled
            .suggestions(ProfileField::Database, &profile)
            .unwrap(),
        vec!["suggested".to_string()]
    );
    assert_eq!(
        tunneled
            .shell_context(&profile, secrets.as_ref(), Some("db"))
            .unwrap()
            .namespace,
        "db"
    );

    let provider = tunneled.connect(&profile, secrets).await.unwrap();
    let dial_addr = {
        let seen = seen_profiles.lock().unwrap();
        let seen_profile = seen.last().unwrap();
        assert_eq!(seen_profile.id, profile.id);
        assert!(seen_profile.ssh.is_some());
        let dial_addr = seen_profile
            .dial_addr
            .expect("tunnel factory must set dial_addr");
        assert!(dial_addr.ip().is_loopback());
        dial_addr
    };
    echo_roundtrip(dial_addr, b"through tunneled provider").await;

    assert_eq!(provider.id(), profile_id);
    assert_eq!(provider.kind(), ServiceKind::Postgres);
    assert!(provider.read_only());
    provider.test_connection().await.unwrap();
    assert!(provider.clone().as_sql().is_some());
    assert!(provider.clone().as_sql_admin().is_some());
    assert!(provider.clone().as_document().is_some());
    assert!(provider.clone().as_kv().is_some());
    assert!(provider.clone().as_queue().is_some());
    assert!(provider.clone().as_object().is_some());
    assert!(provider.clone().as_resources().is_some());
    assert!(provider.clone().as_logs().is_some());
    assert!(provider.clone().as_cicd().is_some());

    provider.disconnect().await.unwrap();
    assert!(disconnected.load(Ordering::SeqCst));
    wait_until_listener_closed(dial_addr).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_errors_are_propagated_when_bastion_refuses_direct_tcpip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(KnownHostsStore::without_user_known_hosts(
        dir.path().join("known_hosts"),
    ));
    let host_key = new_key();
    let server = TestSshServer::start_refusing_forwarding(
        &host_key,
        TestAuth::Password {
            username: "tunnel".to_string(),
            password: "hunter2".to_string(),
        },
    )
    .await;
    trust_server_host_key(&store, &server);

    let profile_id = Uuid::new_v4();
    let ssh_key = SecretKey::for_ssh_password(profile_id);
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets.set(&ssh_key, "hunter2").unwrap();
    let profile = base_profile(
        profile_id,
        ssh_password_tunnel(server.port(), "tunnel", ssh_key),
        "127.0.0.1",
        5432,
    );

    let inner_factory = Arc::new(MockFactory {
        kind: ServiceKind::Postgres,
        disconnected: Arc::new(AtomicBool::new(false)),
        seen_profiles: Arc::new(Mutex::new(Vec::new())),
        dial: true,
    });
    let manager = Arc::new(TunnelManager::new(store));
    let factory = TunneledFactory::new(inner_factory, manager.clone());

    let error = match factory.connect(&profile, secrets.clone()).await {
        Ok(_) => panic!("connect must fail when direct-tcpip is refused"),
        Err(err) => err,
    };
    match error {
        CoreError::Ssh {
            stage: SshStage::Forward,
            message,
        } => assert!(
            message.contains("failed to open SSH forwarding channel"),
            "{message}"
        ),
        other => panic!("expected forwarding error, got {other:?}"),
    }

    let lease = manager.acquire(&profile, secrets).await.unwrap();
    let dial_addr = lease.local_addr();
    let provider = Arc::new(MockProvider {
        id: profile_id,
        kind: ServiceKind::Postgres,
        read_only: false,
        disconnected: Arc::new(AtomicBool::new(false)),
        dial_addr: Some(dial_addr),
    });
    let tunneled_provider = crate::TunneledProvider::new(provider, lease);
    let error = tunneled_provider.test_connection().await.unwrap_err();
    match error {
        CoreError::Ssh {
            stage: SshStage::Forward,
            message,
        } => assert!(
            message.contains("failed to open SSH forwarding channel"),
            "{message}"
        ),
        other => panic!("expected forwarding error, got {other:?}"),
    }
}

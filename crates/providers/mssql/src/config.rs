//! Translation of a Kestrel [`ConnectionProfile`] into a `tiberius` configuration.
//!
//! Named instances (`host\INSTANCE`) are passed to tiberius' SQL Browser support: the host is
//! split, the instance name is set and tiberius resolves the dynamic port over SSRP (UDP 1434).

use std::fmt;
use std::net::SocketAddr;
use std::ops::Deref;

use kestrel_core::{
    AuthMethod, ConnectionProfile, CoreError, CoreResult, SecretStore, ServiceKind, TlsMode,
};
use tiberius::{AuthMethod as TiberiusAuth, Config, EncryptionLevel};

/// `tiberius` configuration together with the loopback dial target of an active SSH tunnel.
///
/// `config` always keeps the original database host so TLS certificate and SPN validation use
/// the real name; `dial_addr` only redirects the TCP socket to the tunnel listener.
#[derive(Clone)]
pub struct MssqlConfig {
    config: Config,
    dial_addr: Option<SocketAddr>,
}

impl MssqlConfig {
    /// Wraps a direct tiberius configuration that dials `config.get_addr()`.
    pub fn new(config: Config) -> Self {
        Self {
            config,
            dial_addr: None,
        }
    }

    /// Underlying tiberius configuration, preserving the original database hostname.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Loopback SSH tunnel address to dial instead of `config.get_addr()`.
    pub fn dial_addr(&self) -> Option<SocketAddr> {
        self.dial_addr
    }
}

impl From<Config> for MssqlConfig {
    fn from(config: Config) -> Self {
        Self::new(config)
    }
}

impl Deref for MssqlConfig {
    type Target = Config;

    fn deref(&self) -> &Self::Target {
        &self.config
    }
}

// The tiberius configuration contains the password, so it must never be printed.
impl fmt::Debug for MssqlConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MssqlConfig")
            .field("addr", &self.config.get_addr())
            .field("dial_addr", &self.dial_addr)
            .finish_non_exhaustive()
    }
}

/// Default SQL Server port.
pub const DEFAULT_PORT: u16 = 1433;

/// Default SQL Browser port used for named instances.
pub const DEFAULT_BROWSER_PORT: u16 = 1434;

/// Splits `host\INSTANCE` into the network host and the optional instance name.
///
/// Whitespace around both parts is trimmed and an empty instance name is treated as absent.
pub fn split_host(host: &str) -> (String, Option<String>) {
    match host.split_once('\\') {
        Some((host, instance)) => {
            let instance = instance.trim();
            (
                host.trim().to_string(),
                (!instance.is_empty()).then(|| instance.to_string()),
            )
        }
        None => (host.trim().to_string(), None),
    }
}

/// Maps a profile TLS mode to tiberius' encryption level.
pub fn encryption_level(mode: TlsMode) -> EncryptionLevel {
    match mode {
        TlsMode::Disable => EncryptionLevel::NotSupported,
        TlsMode::Prefer => EncryptionLevel::On,
        TlsMode::Require | TlsMode::VerifyFull => EncryptionLevel::Required,
    }
}

/// Whether the server certificate should be accepted without validation.
///
/// `VerifyFull` is the only mode that validates the chain.
pub fn trust_server_certificate(mode: TlsMode) -> bool {
    matches!(mode, TlsMode::Prefer | TlsMode::Require)
}

/// Builds a `tiberius` configuration from a profile and its secret store.
///
/// Only MSSQL profiles are accepted. SQL authentication reads the password from `secrets`;
/// integrated (Windows) authentication is only available on Windows.
pub fn build_config(
    profile: &ConnectionProfile,
    secrets: &dyn SecretStore,
) -> CoreResult<MssqlConfig> {
    if profile.kind != ServiceKind::Mssql {
        return Err(CoreError::InvalidProfile(format!(
            "the MSSQL provider cannot connect {} profiles",
            profile.kind.label()
        )));
    }

    let (parsed_host, instance) = split_host(&profile.host);
    if parsed_host.is_empty() {
        return Err(CoreError::InvalidProfile(
            "host must not be empty".to_string(),
        ));
    }

    let dial_addr = profile.dial_target()?;
    // Parse through `network_target` for tunneled profiles so TLS certificate and SPN validation
    // receive a clean host without IPv6 brackets or an embedded port.
    let host = if dial_addr.is_some() {
        profile.network_target()?.0
    } else {
        parsed_host
    };

    let mut config = Config::new();
    config.host(&host);
    config.application_name("Kestrel");
    config.encryption(encryption_level(profile.tls));
    if trust_server_certificate(profile.tls) {
        config.trust_cert();
    }

    // A named instance resolves its dynamic port through the SQL Browser. The profile's default
    // port (1433) is not an explicit override in that case, so it must not replace the browser
    // lookup port (1434).
    let explicit_port = profile.port.filter(|port| *port != DEFAULT_PORT);
    match (instance.as_deref(), explicit_port) {
        // A named instance without an explicit port lets the SQL Browser resolve the port
        // (tiberius defaults its lookup port to 1434).
        (Some(instance), None) => config.instance_name(instance),
        (Some(instance), Some(port)) => {
            config.instance_name(instance);
            config.port(port);
        }
        (None, Some(port)) => config.port(port),
        (None, None) => config.port(profile.port.unwrap_or(DEFAULT_PORT)),
    };

    if let Some(database) = profile
        .database
        .as_deref()
        .map(str::trim)
        .filter(|database| !database.is_empty())
    {
        config.database(database);
    }

    config.authentication(resolve_auth(profile, secrets)?);
    Ok(MssqlConfig { config, dial_addr })
}

/// Resolves the tiberius authentication method for a profile.
fn resolve_auth(
    profile: &ConnectionProfile,
    secrets: &dyn SecretStore,
) -> CoreResult<TiberiusAuth> {
    match &profile.auth {
        AuthMethod::Credentials {
            username,
            secret_key,
        } => {
            let password = secrets.get(secret_key)?.unwrap_or_default();
            Ok(TiberiusAuth::sql_server(username, password))
        }
        AuthMethod::WindowsAuth => windows_auth(),
        other => Err(CoreError::InvalidProfile(format!(
            "MSSQL does not support {} authentication",
            other.kind().label()
        ))),
    }
}

#[cfg(windows)]
fn windows_auth() -> CoreResult<TiberiusAuth> {
    Ok(TiberiusAuth::Integrated)
}

#[cfg(not(windows))]
fn windows_auth() -> CoreResult<TiberiusAuth> {
    Err(CoreError::Unsupported(
        "Windows Authentication is only supported on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use kestrel_core::{Environment, InMemorySecretStore, SecretKey, SshAuth, SshTunnel};
    use uuid::Uuid;

    use super::*;

    fn credentials(username: &str) -> AuthMethod {
        AuthMethod::Credentials {
            username: username.to_string(),
            secret_key: SecretKey::for_profile(Uuid::new_v4()),
        }
    }

    fn ssh_tunnel() -> SshTunnel {
        SshTunnel {
            host: "bastion.internal".to_string(),
            port: 22,
            username: "ops".to_string(),
            auth: SshAuth::Agent,
        }
    }

    fn profile(host: &str) -> ConnectionProfile {
        let mut profile = ConnectionProfile::new(
            "sql",
            ServiceKind::Mssql,
            Environment::Dev,
            host,
            credentials("sa"),
        );
        profile.database = Some("app".to_string());
        profile
    }

    #[test]
    fn splits_named_instances() {
        assert_eq!(
            split_host("sql.internal\\SQLEXPRESS"),
            ("sql.internal".to_string(), Some("SQLEXPRESS".to_string()))
        );
        assert_eq!(
            split_host("  sql.internal \\ INSTANCE  "),
            ("sql.internal".to_string(), Some("INSTANCE".to_string()))
        );
        assert_eq!(
            split_host("sql.internal"),
            ("sql.internal".to_string(), None)
        );
        assert_eq!(
            split_host("sql.internal\\"),
            ("sql.internal".to_string(), None)
        );
        assert_eq!(
            split_host("sql.internal\\   "),
            ("sql.internal".to_string(), None)
        );
        assert_eq!(
            split_host("sql.internal\\A\\B"),
            ("sql.internal".to_string(), Some("A\\B".to_string()))
        );
    }

    #[test]
    fn maps_tls_modes_to_encryption_and_trust() {
        assert_eq!(
            encryption_level(TlsMode::Disable),
            EncryptionLevel::NotSupported
        );
        assert_eq!(encryption_level(TlsMode::Prefer), EncryptionLevel::On);
        assert_eq!(
            encryption_level(TlsMode::Require),
            EncryptionLevel::Required
        );
        assert_eq!(
            encryption_level(TlsMode::VerifyFull),
            EncryptionLevel::Required
        );

        assert!(!trust_server_certificate(TlsMode::Disable));
        assert!(trust_server_certificate(TlsMode::Prefer));
        assert!(trust_server_certificate(TlsMode::Require));
        assert!(!trust_server_certificate(TlsMode::VerifyFull));
    }

    #[test]
    fn builds_default_port_and_database() {
        let config = build_config(&profile("sql.internal"), &InMemorySecretStore::new())
            .expect("config must build");
        assert_eq!(config.get_addr(), "sql.internal:1433");
    }

    #[test]
    fn named_instance_uses_sql_browser_port() {
        let config = build_config(
            &profile("sql.internal\\SQLEXPRESS"),
            &InMemorySecretStore::new(),
        )
        .expect("config must build");
        assert_eq!(config.get_addr(), "sql.internal:1434");
    }

    #[test]
    fn explicit_port_overrides_defaults() {
        let mut profile = profile("sql.internal");
        profile.port = Some(15433);
        let config =
            build_config(&profile, &InMemorySecretStore::new()).expect("config must build");
        assert_eq!(config.get_addr(), "sql.internal:15433");

        let mut named = profile;
        named.host = "sql.internal\\SQLEXPRESS".to_string();
        named.port = Some(15434);
        let config = build_config(&named, &InMemorySecretStore::new()).expect("config must build");
        assert_eq!(config.get_addr(), "sql.internal:15434");
    }

    #[test]
    fn rejects_non_mssql_profiles() {
        let mut profile = profile("sql.internal");
        profile.kind = ServiceKind::Postgres;
        assert!(matches!(
            build_config(&profile, &InMemorySecretStore::new()),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn rejects_blank_host() {
        let profile = profile("  \\INSTANCE ");
        assert!(matches!(
            build_config(&profile, &InMemorySecretStore::new()),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[test]
    fn rejects_unsupported_authentication() {
        let mut profile = profile("sql.internal");
        profile.auth = AuthMethod::Kubeconfig {
            path: None,
            context: "default".to_string(),
        };
        assert!(matches!(
            build_config(&profile, &InMemorySecretStore::new()),
            Err(CoreError::InvalidProfile(_))
        ));
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_auth_fails_cleanly_off_windows() {
        let mut profile = profile("sql.internal");
        profile.auth = AuthMethod::WindowsAuth;
        match build_config(&profile, &InMemorySecretStore::new()) {
            Err(CoreError::Unsupported(message)) => {
                assert_eq!(
                    message,
                    "Windows Authentication is only supported on Windows"
                );
            }
            other => panic!("expected Unsupported, got {other:?}"),
        }
    }

    #[test]
    fn credentials_read_the_password_from_the_secret_store() {
        let mut profile = profile("sql.internal");
        let key = SecretKey::for_profile(profile.id);
        profile.auth = AuthMethod::Credentials {
            username: "sa".to_string(),
            secret_key: key.clone(),
        };
        let secrets = InMemorySecretStore::new();
        secrets.set(&key, "s3cret").expect("store secret");
        let config = build_config(&profile, &secrets).expect("config must build");
        assert_eq!(config.get_addr(), "sql.internal:1433");
    }

    #[test]
    fn missing_secret_is_treated_as_an_empty_password() {
        let profile = profile("sql.internal");
        let config = build_config(&profile, &InMemorySecretStore::new())
            .expect("config must build without a stored secret");
        assert_eq!(config.get_addr(), "sql.internal:1433");
    }

    #[test]
    fn ssh_profile_without_dial_addr_fails_closed() {
        let mut profile = profile("sql.internal");
        profile.ssh = Some(ssh_tunnel());

        match build_config(&profile, &InMemorySecretStore::new()) {
            Err(CoreError::InvalidProfile(message)) => {
                assert!(message.contains("SSH tunnel"), "{message}");
            }
            other => panic!("expected a fail-closed invalid profile error, got {other:?}"),
        }
    }

    #[test]
    fn verify_full_over_tunnel_keeps_original_host_and_dials_loopback() {
        let mut profile = profile("sql.internal");
        profile.tls = TlsMode::VerifyFull;
        profile.ssh = Some(ssh_tunnel());
        let dial_addr: SocketAddr = "127.0.0.1:51433".parse().expect("loopback address");
        profile.dial_addr = Some(dial_addr);

        let config = build_config(&profile, &InMemorySecretStore::new()).expect("config builds");

        // tiberius uses `config.get_host()` for TLS certificate and SPN validation; only the
        // TCP socket is redirected to the SSH tunnel listener carried alongside it.
        assert_eq!(config.config().get_addr(), "sql.internal:1433");
        assert_eq!(config.dial_addr(), Some(dial_addr));
    }

    #[test]
    fn tunneled_hostname_strips_brackets_and_embedded_ports() {
        for (raw, expected_host) in [
            ("[::1]", "::1"),
            ("[::1]:1433", "::1"),
            ("sql.internal:5433", "sql.internal"),
        ] {
            let mut profile = profile(raw);
            profile.tls = TlsMode::VerifyFull;
            profile.ssh = Some(ssh_tunnel());
            let dial_addr: SocketAddr = "127.0.0.1:51433".parse().expect("loopback address");
            profile.dial_addr = Some(dial_addr);

            let config =
                build_config(&profile, &InMemorySecretStore::new()).expect("config builds");

            // `Config::get_addr` formats `<host>:<port>`, so this asserts the TLS host has no
            // brackets and no embedded port from the profile input.
            assert_eq!(
                config.config().get_addr(),
                format!("{expected_host}:{}", DEFAULT_PORT),
                "{raw}"
            );
            assert_eq!(config.dial_addr(), Some(dial_addr), "{raw}");
        }
    }
}

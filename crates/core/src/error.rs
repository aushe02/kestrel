//! Error types shared by every Kestrel crate.

use uuid::Uuid;

use crate::profile::ServiceKind;
use crate::ssh::{SshHostKey, SshStage};

/// Errors raised by `kestrel-core` and by provider implementations.
///
/// The type is `Send + Sync + 'static` so it can travel across task and thread boundaries
/// (Tokio tasks, GPUI callbacks). Variants that carry context must never include secret
/// material; only non-sensitive identifiers belong in `Secret` messages.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Filesystem failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON (de)serialization failure.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Secret store failure. Messages must never contain secret values.
    #[error("secret store error: {0}")]
    Secret(String),

    /// The requested secret does not exist in the secret store.
    #[error("secret not found: {0}")]
    SecretNotFound(String),

    /// No profile with the given id exists.
    #[error("profile not found: {0}")]
    ProfileNotFound(Uuid),

    /// The profile failed validation.
    #[error("invalid profile: {0}")]
    InvalidProfile(String),

    /// The platform configuration directory could not be resolved.
    #[error("configuration directory is unavailable")]
    ConfigDirUnavailable,

    /// A configuration or import input file is missing or invalid.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// No provider factory is registered for the service kind.
    #[error("provider unavailable: {0}")]
    ProviderUnavailable(ServiceKind),

    /// The requested feature is not implemented or not supported.
    #[error("unsupported: {0}")]
    Unsupported(&'static str),

    /// Network or transport level failure.
    #[error("connection error: {0}")]
    Connection(String),

    /// Authentication or authorization failure.
    #[error("authentication error: {0}")]
    Auth(String),

    /// The remote service rejected the query.
    #[error("query error: {0}")]
    Query(String),

    /// A provider (management API, object storage, queue, CI server, ...) reported a failure.
    #[error("provider error: {0}")]
    Provider(String),

    /// The operation was blocked because the connection/profile is read-only.
    #[error("operation blocked: {0}")]
    ReadOnlyViolation(String),

    /// An optimistic-concurrency edit matched an unexpected number of rows.
    #[error(
        "edit conflict on row {row}: expected 1 row, but {matched} matched (the row changed \
         concurrently or no longer exists)"
    )]
    EditConflict { row: usize, matched: u64 },

    /// The connection was lost during COMMIT, so the transaction outcome is unknown.
    #[error(
        "commit outcome unknown: {0}; the transaction may or may not have been committed, re-run \
         the query before retrying"
    )]
    CommitUnknown(String),

    /// The operation was cancelled by the caller.
    #[error("operation cancelled")]
    Cancelled,

    /// The operation exceeded its deadline.
    #[error("operation timed out")]
    Timeout,

    /// The SSH bastion presented a host key that is not yet trusted.
    ///
    /// The display text deliberately omits the bastion hostname so error messages surfaced to
    /// Kestrel Copilot never reveal SSH infrastructure details.
    #[error("SSH host key is not trusted; connect from the explorer to verify the host key")]
    SshHostKeyUnknown(Box<SshHostKey>),

    /// The SSH bastion presented a different host key than the trusted entry.
    #[error("SSH host key changed (recorded in {file}:{line}); connection refused")]
    SshHostKeyChanged {
        /// Known-hosts file containing the conflicting entry.
        file: String,
        /// One-based line number of the conflicting entry.
        line: usize,
    },

    /// An SSH tunnel failure at a specific stage.
    #[error("SSH {stage} failed: {message}")]
    Ssh {
        /// Lifecycle stage that failed.
        stage: SshStage,
        /// Human readable failure description without secret material.
        message: String,
    },

    /// Unexpected invariant violation.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience alias for fallible core operations.
pub type CoreResult<T> = Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_error_is_send_sync_static() {
        fn assert_send_sync_static<T: Send + Sync + 'static>() {}
        assert_send_sync_static::<CoreError>();
    }

    #[test]
    fn provider_unavailable_message_uses_kind_label() {
        let err = CoreError::ProviderUnavailable(ServiceKind::Postgres);
        assert_eq!(err.to_string(), "provider unavailable: PostgreSQL");
    }

    #[test]
    fn io_errors_convert_into_core_error() {
        let err: CoreError = std::io::Error::new(std::io::ErrorKind::NotFound, "missing").into();
        assert!(matches!(err, CoreError::Io(_)));
    }

    #[test]
    fn serde_errors_convert_into_core_error() {
        let err: CoreError = serde_json::from_str::<serde_json::Value>("{ nope }")
            .unwrap_err()
            .into();
        assert!(matches!(err, CoreError::Serde(_)));
    }

    #[test]
    fn ssh_host_key_unknown_display_omits_the_bastion_hostname() {
        let err = CoreError::SshHostKeyUnknown(Box::new(SshHostKey {
            host: "bastion.secret.example".to_string(),
            port: 22,
            algorithm: "ssh-ed25519".to_string(),
            fingerprint_sha256: "SHA256:abc".to_string(),
            public_key_openssh: "ssh-ed25519 AAAA".to_string(),
        }));
        let message = err.to_string();
        assert!(!message.contains("bastion"), "{message}");
        assert!(!message.contains("secret.example"), "{message}");
        assert!(message.contains("not trusted"), "{message}");
    }

    #[test]
    fn ssh_error_display_includes_stage_and_message() {
        let err = CoreError::Ssh {
            stage: SshStage::Auth,
            message: "authentication failed".to_string(),
        };
        assert_eq!(
            err.to_string(),
            "SSH authentication failed: authentication failed"
        );
    }

    #[test]
    fn ssh_host_key_changed_display_includes_file_and_line() {
        let err = CoreError::SshHostKeyChanged {
            file: "/tmp/known_hosts".to_string(),
            line: 7,
        };
        let message = err.to_string();
        assert!(message.contains("/tmp/known_hosts:7"), "{message}");
    }
}

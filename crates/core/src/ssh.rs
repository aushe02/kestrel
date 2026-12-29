//! SSH tunnel types shared between the UI, the core profile model and the SSH crate.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::CoreResult;

/// Stage of an SSH tunnel lifecycle that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshStage {
    /// Opening the TCP connection to the bastion.
    Connect,
    /// SSH key exchange and host key verification.
    Handshake,
    /// User authentication against the bastion.
    Auth,
    /// Opening or relaying a forwarded connection.
    Forward,
}

impl fmt::Display for SshStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::Auth => "authentication",
            Self::Forward => "forwarding",
        })
    }
}

/// Public identity of an SSH bastion host key.
///
/// This type intentionally carries no secret material: it is shown to the user so they can verify
/// the fingerprint before trusting a previously unknown host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshHostKey {
    /// Host name of the bastion as entered in the profile.
    pub host: String,
    /// SSH port of the bastion.
    pub port: u16,
    /// Public key algorithm (for example `ssh-ed25519`).
    pub algorithm: String,
    /// SHA-256 fingerprint in OpenSSH format (`SHA256:...`).
    pub fingerprint_sha256: String,
    /// Full public key in OpenSSH format (`<algorithm> <base64>`).
    pub public_key_openssh: String,
}

/// Persists a trusted SSH host key after the user explicitly verified it.
pub trait SshHostKeyStore: Send + Sync {
    /// Records `key` as trusted for its host and port.
    fn trust(&self, key: &SshHostKey) -> CoreResult<()>;
}

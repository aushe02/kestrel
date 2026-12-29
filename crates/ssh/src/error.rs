//! Conversion of transport errors into `kestrel_core::CoreError`.
//!
//! Error messages in this module must never contain secrets (passwords, passphrases or private
//! key material). Only non-sensitive descriptions and identifiers are included.

use std::fmt;

use kestrel_core::{CoreError, SshStage};

/// Error type carried by the russh client handler.
///
/// The handler mostly fails because of host-key verification, which produces a rich
/// [`CoreError`] (for example [`CoreError::SshHostKeyUnknown`]); this wrapper preserves that value
/// through russh's generic `Handler::Error` channel.
#[derive(Debug)]
pub(crate) struct HandlerError(pub CoreError);

impl HandlerError {
    pub(crate) fn into_core(self) -> CoreError {
        self.0
    }
}

impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for HandlerError {}

impl From<russh::Error> for HandlerError {
    fn from(err: russh::Error) -> Self {
        Self(russh_error(SshStage::Handshake, err))
    }
}

/// Maps any displayable SSH transport error to [`CoreError::Ssh`] at `stage`.
pub(crate) fn russh_error(stage: SshStage, err: impl fmt::Display) -> CoreError {
    CoreError::Ssh {
        stage,
        message: err.to_string(),
    }
}

/// Builds an authentication-stage error with an explicit, secret-free message.
pub(crate) fn auth_error(message: impl Into<String>) -> CoreError {
    CoreError::Ssh {
        stage: SshStage::Auth,
        message: message.into(),
    }
}

/// Maps a russh error raised while authenticating, adding a clear hint when the server closed the
/// connection or rejected the last available method (for example after exceeding its maximum
/// number of authentication attempts).
pub(crate) fn auth_russh_error(err: russh::Error) -> CoreError {
    let message = match err {
        russh::Error::Disconnect
        | russh::Error::NotAuthenticated
        | russh::Error::NoAuthMethod
        | russh::Error::HUP => "authentication failed or the server reached its maximum number \
             of authentication attempts"
            .to_string(),
        other => other.to_string(),
    };
    auth_error(message)
}

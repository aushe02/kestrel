//! SSH user authentication for password, private-key and agent methods.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use kestrel_core::{CoreError, CoreResult, SecretStore, SshAuth};
use russh::MethodKind;
use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::AgentIdentity;
use russh::keys::agent::client::AgentClient;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg};

use crate::error::{auth_error, auth_russh_error};

const AGENT_IDENTITY_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolves the secret referenced by an SSH authentication method, if any.
///
/// Password authentication requires a stored secret; private-key passphrases and agent
/// authentication are optional. The returned value must never be logged or included in errors.
pub(crate) fn resolve_secret(
    auth: &SshAuth,
    secrets: &dyn SecretStore,
) -> CoreResult<Option<String>> {
    match auth {
        SshAuth::Password { secret_key } => match secrets.get(secret_key)? {
            Some(secret) => Ok(Some(secret)),
            None => Err(CoreError::SecretNotFound(secret_key.to_string())),
        },
        SshAuth::PrivateKey {
            passphrase_secret_key,
            ..
        } => match passphrase_secret_key {
            Some(key) => secrets.get(key),
            None => Ok(None),
        },
        SshAuth::Agent => Ok(None),
    }
}

/// Authenticates `handle` as `username` using the configured SSH authentication method.
pub(crate) async fn authenticate<H: russh::client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    auth: &SshAuth,
    secrets: &dyn SecretStore,
) -> CoreResult<()> {
    match auth {
        SshAuth::Password { .. } => authenticate_password(handle, username, auth, secrets).await,
        SshAuth::PrivateKey { path, .. } => {
            authenticate_private_key(handle, username, path, auth, secrets).await
        }
        SshAuth::Agent => authenticate_agent(handle, username).await,
    }
}

async fn authenticate_password<H: russh::client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    auth: &SshAuth,
    secrets: &dyn SecretStore,
) -> CoreResult<()> {
    let Some(password) = resolve_secret(auth, secrets)? else {
        return Err(auth_error(
            "SSH password authentication requires a stored password",
        ));
    };

    let result = handle
        .authenticate_password(username, password.clone())
        .await
        .map_err(auth_russh_error)?;
    match &result {
        AuthResult::Success => return Ok(()),
        AuthResult::Failure {
            partial_success: true,
            ..
        } => {
            return Err(auth_error(
                "SSH server requested additional authentication \
                 (for example 2FA/OTP), which is not supported",
            ));
        }
        AuthResult::Failure {
            remaining_methods, ..
        } if remaining_methods.contains(&MethodKind::KeyboardInteractive) => {}
        AuthResult::Failure { .. } => {
            return Err(auth_error("SSH password authentication failed"));
        }
    }

    // Some bastions only offer keyboard-interactive (for example with a single password prompt).
    let mut response = handle
        .authenticate_keyboard_interactive_start(username, None::<String>)
        .await
        .map_err(auth_russh_error)?;
    let mut password_sent = false;
    for _ in 0..8 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => break,
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = if prompts.is_empty() {
                    Vec::new()
                } else if password_sent || prompts.len() > 1 {
                    return Err(auth_error(
                        "SSH server requested additional keyboard-interactive verification \
                         (for example 2FA/OTP), which is not supported",
                    ));
                } else if prompts.len() == 1 && !prompts[0].echo {
                    password_sent = true;
                    vec![password.clone()]
                } else {
                    return Err(auth_error(
                        "SSH server requested an unsupported keyboard-interactive prompt",
                    ));
                };
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(auth_russh_error)?;
            }
        }
    }

    Err(auth_error("SSH password authentication failed"))
}

async fn authenticate_private_key<H: russh::client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
    path: &str,
    auth: &SshAuth,
    secrets: &dyn SecretStore,
) -> CoreResult<()> {
    let passphrase = resolve_secret(auth, secrets)?;
    let trimmed_path = path.trim();
    let key_path = resolve_private_key_path(trimmed_path);
    let key = russh::keys::load_secret_key(&key_path, passphrase.as_deref())
        .map_err(|err| map_private_key_error(trimmed_path, err))?;
    let is_rsa = key.algorithm().is_rsa();
    let hash_alg = rsa_hash_alg(handle, is_rsa).await?;
    let result = handle
        .authenticate_publickey(
            username,
            PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
        )
        .await
        .map_err(auth_russh_error)?;
    if result.success() {
        Ok(())
    } else {
        Err(auth_error("SSH private key authentication failed"))
    }
}

/// Picks a SHA-2 RSA signature algorithm and never falls back to legacy SHA-1 `ssh-rsa`.
async fn rsa_hash_alg<H: russh::client::Handler>(
    handle: &Handle<H>,
    is_rsa: bool,
) -> CoreResult<Option<HashAlg>> {
    if !is_rsa {
        return Ok(None);
    }
    match handle
        .best_supported_rsa_hash()
        .await
        .map_err(auth_russh_error)?
    {
        Some(Some(hash)) => Ok(Some(hash)),
        // The server did not advertise `server-sig-algs`; try modern RSA SHA-2 directly.
        None => Ok(Some(HashAlg::Sha512)),
        Some(None) => Err(auth_error(
            "SSH server only offers legacy SHA-1 RSA authentication, which is not supported",
        )),
    }
}

fn map_private_key_error(path: &str, err: russh::keys::Error) -> CoreError {
    match err {
        russh::keys::Error::KeyIsEncrypted => auth_error(format!(
            "SSH private key {path} is encrypted; provide a passphrase"
        )),
        other => auth_error(format!("failed to load SSH private key {path}: {other}")),
    }
}

fn user_home_dir() -> Option<PathBuf> {
    let primary = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let secondary = if cfg!(windows) { "HOME" } else { "USERPROFILE" };
    std::env::var_os(primary)
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os(secondary).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .or_else(|| {
            directories::BaseDirs::new().map(|directories| directories.home_dir().to_path_buf())
        })
}

fn resolve_private_key_path(path: &str) -> PathBuf {
    if (path == "~" || path.starts_with("~/") || path.starts_with("~\\"))
        && let Some(home) = user_home_dir()
    {
        return expand_tilde_with_home(path, &home);
    }
    PathBuf::from(path)
}

fn expand_tilde_with_home(path: &str, home: &Path) -> PathBuf {
    if path == "~" {
        return home.to_path_buf();
    }
    let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) else {
        return PathBuf::from(path);
    };
    let mut expanded = home.to_path_buf();
    for component in rest.split(['/', '\\']).filter(|part| !part.is_empty()) {
        expanded.push(component);
    }
    expanded
}

#[cfg(unix)]
async fn authenticate_agent<H: russh::client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
) -> CoreResult<()> {
    let mut agent = AgentClient::connect_env().await.map_err(|err| match err {
        russh::keys::Error::EnvVar("SSH_AUTH_SOCK") => {
            auth_error("SSH agent is not available: SSH_AUTH_SOCK is not set")
        }
        russh::keys::Error::BadAuthSock => auth_error(
            "SSH agent is not available: SSH_AUTH_SOCK does not point to a running agent",
        ),
        other => auth_error(format!("failed to connect to SSH agent: {other}")),
    })?;
    authenticate_with_agent(handle, username, &mut agent).await
}

#[cfg(windows)]
async fn authenticate_agent<H: russh::client::Handler>(
    handle: &mut Handle<H>,
    username: &str,
) -> CoreResult<()> {
    const AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";
    let named_pipe = tokio::time::timeout(
        Duration::from_secs(5),
        AgentClient::connect_named_pipe(AGENT_PIPE),
    )
    .await;
    if let Ok(Ok(mut agent)) = named_pipe {
        let identities = request_agent_identities(&mut agent).await?;
        if !identities.is_empty() {
            return authenticate_with_identities(handle, username, &mut agent, &identities).await;
        }
        // An empty OpenSSH named-pipe agent should not prevent trying Pageant.
    }

    let mut agent = AgentClient::connect_pageant().await.map_err(|err| {
        auth_error(format!(
            "SSH agent is not available: failed to connect to the OpenSSH agent pipe or Pageant: \
             {err}"
        ))
    })?;
    authenticate_with_agent(handle, username, &mut agent).await
}

#[cfg(not(any(unix, windows)))]
async fn authenticate_agent<H: russh::client::Handler>(
    _handle: &mut Handle<H>,
    _username: &str,
) -> CoreResult<()> {
    Err(auth_error(
        "SSH agent authentication is not supported on this platform",
    ))
}

async fn request_agent_identities<S>(agent: &mut AgentClient<S>) -> CoreResult<Vec<AgentIdentity>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    tokio::time::timeout(AGENT_IDENTITY_TIMEOUT, agent.request_identities())
        .await
        .map_err(|_| auth_error("timed out listing SSH agent identities"))?
        .map_err(|err| auth_error(format!("failed to list SSH agent identities: {err}")))
}

async fn authenticate_with_agent<S, H>(
    handle: &mut Handle<H>,
    username: &str,
    agent: &mut AgentClient<S>,
) -> CoreResult<()>
where
    H: russh::client::Handler,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let identities = request_agent_identities(agent).await?;
    authenticate_with_identities(handle, username, agent, &identities).await
}

async fn authenticate_with_identities<S, H>(
    handle: &mut Handle<H>,
    username: &str,
    agent: &mut AgentClient<S>,
    identities: &[AgentIdentity],
) -> CoreResult<()>
where
    H: russh::client::Handler,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    if identities.is_empty() {
        return Err(auth_error(
            "SSH agent has no identities; add a key with ssh-add",
        ));
    }

    let any_rsa = identities.iter().any(|identity| match identity {
        AgentIdentity::PublicKey { key, .. } => key.algorithm().is_rsa(),
        AgentIdentity::Certificate { certificate, .. } => certificate.algorithm().is_rsa(),
    });
    let rsa_hash = if any_rsa {
        match handle
            .best_supported_rsa_hash()
            .await
            .map_err(auth_russh_error)?
        {
            Some(Some(hash)) => Some(hash),
            // The server did not advertise `server-sig-algs`; try modern RSA SHA-2 directly.
            None => Some(HashAlg::Sha512),
            // The server only advertises legacy SHA-1 `ssh-rsa`; skip RSA identities instead of
            // aborting and try any remaining identities (for example Ed25519).
            Some(None) => None,
        }
    } else {
        None
    };

    let mut attempted = false;
    for identity in identities {
        let is_rsa = match identity {
            AgentIdentity::PublicKey { key, .. } => key.algorithm().is_rsa(),
            AgentIdentity::Certificate { certificate, .. } => certificate.algorithm().is_rsa(),
        };
        let hash_alg = if is_rsa {
            match rsa_hash {
                Some(hash) => Some(hash),
                None => continue,
            }
        } else {
            None
        };
        attempted = true;
        let result = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                handle
                    .authenticate_publickey_with(username, key.clone(), hash_alg, &mut *agent)
                    .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                handle
                    .authenticate_certificate_with(
                        username,
                        certificate.clone(),
                        hash_alg,
                        &mut *agent,
                    )
                    .await
            }
        };
        match result {
            Ok(auth) if auth.success() => return Ok(()),
            Ok(_) => continue,
            Err(err) => {
                return Err(auth_error(format!(
                    "SSH agent authentication failed: {err}"
                )));
            }
        }
    }

    if !attempted {
        return Err(auth_error(
            "SSH agent authentication failed: the server only accepts legacy SHA-1 RSA \
             signatures, which are not supported",
        ));
    }

    Err(auth_error(
        "SSH agent authentication failed: none of the agent's keys were accepted (the server may \
         have reached its maximum number of authentication attempts)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_expands_home_directory_prefix() {
        let home = Path::new("home-dir");
        assert_eq!(
            expand_tilde_with_home("~/.ssh/id_ed25519", home),
            home.join(".ssh").join("id_ed25519")
        );
        assert_eq!(
            expand_tilde_with_home(r"~\.ssh\id_ed25519", home),
            home.join(".ssh").join("id_ed25519")
        );
        assert_eq!(expand_tilde_with_home("~", home), home);
        assert_eq!(
            expand_tilde_with_home("/absolute/id_ed25519", home),
            PathBuf::from("/absolute/id_ed25519")
        );
        assert_eq!(
            expand_tilde_with_home("~other/id_ed25519", home),
            PathBuf::from("~other/id_ed25519")
        );
    }
}

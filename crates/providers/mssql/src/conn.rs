//! TCP/TDS connection setup and driver error mapping.
//!
//! tiberius is runtime independent and expects a `futures` `AsyncRead`/`AsyncWrite`. A Tokio
//! `TcpStream` wrapped with `compat_write()` provides both. Named instances are resolved through
//! the SQL Browser service by `TcpStream::connect_named`.

use std::net::SocketAddr;
use std::time::Duration;

use kestrel_core::{CoreError, CoreResult};
use tiberius::error::Error as TiberiusError;
use tiberius::{Client, Config, SqlBrowser};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use crate::config::MssqlConfig;

/// Client type used throughout the provider.
pub type MssqlClient = Client<Compat<TcpStream>>;

/// Deadline for TCP and TDS connection setup.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Opens a TDS connection, following a single direct server routing redirect.
pub async fn connect(config: &MssqlConfig) -> CoreResult<MssqlClient> {
    let mut current = config.config().clone();
    let dial_addr = config.dial_addr();
    let mut direct = false;

    for attempt in 0..2 {
        let stream = connect_tcp(&current, dial_addr, direct).await?;
        let result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            Client::connect(current.clone(), stream.compat_write()),
        )
        .await
        .map_err(|_| CoreError::Timeout)?;

        match result {
            Ok(client) => return Ok(client),
            Err(TiberiusError::Routing { host, port }) => {
                apply_routing_redirect(&mut current, dial_addr, attempt, host, port)?;
                // `Config` has no public way to clear `instance_name`; connect directly to the
                // routed address instead of asking the SQL Browser again.
                direct = true;
            }
            Err(err) => return Err(map_tiberius_error(err)),
        }
    }

    Err(CoreError::Connection(
        "SQL Server requested more than one routing redirect".to_string(),
    ))
}

/// Applies or rejects a SQL Server routing redirect.
///
/// A redirected connection must never leave an SSH tunnel: the redirect carries the server's
/// internal host and port, so following it would dial outside the tunnel.
fn apply_routing_redirect(
    current: &mut Config,
    dial_addr: Option<SocketAddr>,
    attempt: usize,
    host: String,
    port: u16,
) -> CoreResult<()> {
    if dial_addr.is_some() {
        return Err(CoreError::Connection(format!(
            "SQL Server requested a routing redirect to {host}:{port}; routing redirects \
             (such as Azure SQL or Availability Group listeners) are not supported over SSH \
             tunnels"
        )));
    }
    if attempt > 0 {
        return Err(CoreError::Connection(format!(
            "SQL Server requested a connection to {host}:{port}"
        )));
    }
    tracing::info!(%host, port, "SQL Server redirected the connection");
    current.host(host);
    current.port(port);
    Ok(())
}

/// Opens the raw TCP stream for the first connection or a routed retry.
async fn connect_tcp(
    config: &Config,
    dial_addr: Option<SocketAddr>,
    direct: bool,
) -> CoreResult<TcpStream> {
    let stream = if let Some(addr) = dial_addr {
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(|err| CoreError::Connection(format!("could not connect to {addr}: {err}")))?
    } else if direct {
        let address = config.get_addr();
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address.as_str()))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(|err| {
                CoreError::Connection(format!("could not connect to {address}: {err}"))
            })?
    } else {
        // `connect_named` is also the plain path when no instance name is configured; it resolves
        // the host, skips the SQL Browser lookup and disables Nagle's algorithm.
        tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect_named(config))
            .await
            .map_err(|_| CoreError::Timeout)?
            .map_err(map_tiberius_error)?
    };

    stream
        .set_nodelay(true)
        .map_err(|err| CoreError::Connection(format!("could not configure the socket: {err}")))?;
    Ok(stream)
}

/// Maps a tiberius error to a [`CoreError`] without leaking credentials.
pub fn map_tiberius_error(err: TiberiusError) -> CoreError {
    match err {
        TiberiusError::Server(token) => {
            let message = token.message().to_string();
            match token.code() {
                18456 | 18452 | 4060 => {
                    CoreError::Auth(format!("SQL Server authentication failed: {message}"))
                }
                229 | 230 | 916 => {
                    CoreError::Auth(format!("SQL Server permission denied: {message}"))
                }
                code => CoreError::Query(format!("{message} (SQL Server error {code})")),
            }
        }
        TiberiusError::Tls(message) => CoreError::Connection(format!("TLS error: {message}")),
        TiberiusError::Routing { host, port } => CoreError::Connection(format!(
            "SQL Server requested a connection to {host}:{port}"
        )),
        other => CoreError::Connection(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_and_protocol_errors_are_connection_failures() {
        assert!(matches!(
            map_tiberius_error(TiberiusError::Routing {
                host: "other".to_string(),
                port: 1433,
            }),
            CoreError::Connection(_)
        ));
        assert!(matches!(
            map_tiberius_error(TiberiusError::Protocol("bad packet".into())),
            CoreError::Connection(_)
        ));
    }

    #[test]
    fn tls_errors_are_connection_failures() {
        assert!(matches!(
            map_tiberius_error(TiberiusError::Tls("handshake failed".to_string())),
            CoreError::Connection(_)
        ));
    }

    #[test]
    fn routing_redirect_over_ssh_tunnel_is_rejected_with_a_clear_error() {
        let mut config = Config::new();
        config.host("sql.internal");
        let dial_addr: SocketAddr = "127.0.0.1:50143".parse().expect("loopback address");

        let err = apply_routing_redirect(
            &mut config,
            Some(dial_addr),
            0,
            "redirected.database.windows.net".to_string(),
            1433,
        )
        .expect_err("routing redirects must not be followed over a tunnel");

        match err {
            CoreError::Connection(message) => {
                assert!(message.contains("routing redirect"), "{message}");
                assert!(message.contains("SSH tunnel"), "{message}");
                assert!(
                    message.contains("redirected.database.windows.net:1433"),
                    "{message}"
                );
            }
            other => panic!("expected a connection error, got {other:?}"),
        }
        assert_eq!(config.get_addr(), "sql.internal:1433");
    }

    #[test]
    fn direct_routing_redirect_is_still_followed_once() {
        let mut config = Config::new();
        config.host("sql.internal");

        apply_routing_redirect(&mut config, None, 0, "node.internal".to_string(), 15433)
            .expect("first direct redirect is followed");
        assert_eq!(config.get_addr(), "node.internal:15433");

        let err =
            apply_routing_redirect(&mut config, None, 1, "another.internal".to_string(), 15434)
                .expect_err("only one redirect is followed");
        assert!(
            matches!(err, CoreError::Connection(ref message) if message.contains("another.internal:15434"))
        );
    }
}

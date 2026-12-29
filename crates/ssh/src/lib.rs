//! SSH tunnel support for Kestrel connections.
//!
//! The crate connects to an SSH bastion, verifies its host key against OpenSSH-compatible
//! `known_hosts` files, authenticates with password, private key or agent credentials, and exposes
//! a loopback-only local listener that providers dial instead of the remote service.

mod auth;
mod error;
mod factory;
mod known_hosts;
mod manager;
mod tunnel;

#[cfg(test)]
mod tests;

pub use factory::{TunneledFactory, TunneledProvider};
pub use known_hosts::{KnownHostsStore, describe_host_key};
pub use manager::{TunnelLease, TunnelManager};
pub use tunnel::Tunnel;

//! A PostgreSQL client for the work of a storage binding: protocol 3 over the TLS of rsnetwork, SCRAM-SHA-256 with
//! channel binding, the extended query with binary values, and transactions.
//!
//! - **One engine.** [`Engine`] runs the protocol with no I/O. [`Client`] awaits each exchange of it on the TLS stream
//!   of a runtime binding of rsnetwork: [`tokio::start`] with the `tokio` feature, and `rsasync::start_local` and
//!   `rsasync::start_movable` with the `rsasync` feature, on Linux and macOS.
//! - **TLS always.** The client sends no byte of the protocol in the clear. [`Entry::Request`] asks each server for
//!   TLS with the SSLRequest, and refuses a server that answers no ([`Error::TlsRefused`]). [`Entry::Direct`] starts
//!   TLS at once, with the ALPN `postgresql`, for PostgreSQL 17 and later. The trust roots of [`Tls`] check the
//!   certificate of the server and its name.
//! - **Key exchange.** The default TLS profile offers X25519MLKEM768, X25519, and P-256.
//!   The client sends a key share for the first two groups.
//!   PostgreSQL 19 selects X25519 by default (`ssl_groups`). PostgreSQL 15 has only P-256 (`ssl_ecdh_curve`), so its
//!   handshake takes one more round trip for the P-256 share.
//! - **SCRAM-SHA-256 only, with channel binding.** The client refuses each other method, and a server that does not
//!   prove that it knows the verifier of the password. [`ChannelBinding::Required`], the default, binds the
//!   exchange to the certificate of the TLS connection (`SCRAM-SHA-256-PLUS`), so a party that relays the exchange
//!   to the server cannot authenticate. A password is ASCII ([`Password`]).
//! - **Bounds.** [`Limits`] bound each message, the rows and bytes of each result, the work of SCRAM, and the time of
//!   each answer.
//! - **The primary only.** The client refuses a standby ([`Error::Standby`]).
//! - **Pool.** [`Pool`] bounds the connections to one database, which each store of a server shares.
//! - **Errors.** Each refusal is a typed [`Error`]. A serialization failure or a deadlock is [`Error::Conflict`]. No
//!   error and no `Debug` output holds a byte of the password.
//!
//! A lost reply leaves the outcome of its call unknown. The client runs nothing again by itself.

mod client;
mod engine;
mod error;
mod message;
mod pool;
#[cfg(all(
    feature = "rsasync",
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod rsasync;
mod scram;
#[cfg(any(
    feature = "tokio",
    all(
        feature = "rsasync",
        any(target_os = "linux", target_os = "macos"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod start;
#[cfg(feature = "tokio")]
pub mod tokio;
mod value;

use core::time::Duration;

pub use client::{Client, Transaction};
pub use engine::{Engine, Response, Status};
pub use error::{Bound, Error, SqlState};
pub use pool::{Connect, Pool, Pooled};
pub use scram::{PASSWORD_BYTES_MAX, Password};
#[cfg(any(
    feature = "tokio",
    all(
        feature = "rsasync",
        any(target_os = "linux", target_os = "macos"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
pub use start::Tls;
pub use value::{Decode, PARAMETERS_MAX, Param, Row, Rows, Type};

/// The ALPN name of PostgreSQL.
pub const ALPN: &[u8] = b"postgresql";
/// How the client starts TLS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Entry {
    /// The SSLRequest of protocol 3, which each version of PostgreSQL answers.
    #[default]
    Request,
    /// TLS at once, with the ALPN `postgresql`: PostgreSQL 17 and later, with `sslnegotiation=direct`.
    Direct,
}

/// Whether SCRAM must bind to the TLS connection (`SCRAM-SHA-256-PLUS` with `tls-server-end-point`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChannelBinding {
    /// Refuse a server that does not bind ([`Error::ChannelBinding`]). Only then can no party that holds a certificate
    /// for the name relay the exchange.
    #[default]
    Required,
    /// Bind when the server offers it and its certificate has a hash for it. Else authenticate with no binding. Choose
    /// it only for a pooler with no channel binding, or a certificate signed with Ed25519 or ML-DSA.
    Offered,
}

/// The isolation of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// Serializable: a commit that two transactions could not both make in some order gives [`Error::Conflict`].
    Serializable,
    /// Repeatable read.
    RepeatableRead,
    /// Read committed.
    ReadCommitted,
}

/// The bounds of the messages and the results of one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes of one message of the server after its type and length, such as one row. A larger message
    /// closes the connection.
    pub message_bytes_max: u32,
    /// The most rows of one result.
    pub rows_max: u32,
    /// The most bytes of the rows of one result.
    pub result_bytes_max: u32,
    /// The most iterations of PBKDF2 that a server can ask SCRAM for.
    pub scram_iterations_max: u32,
    /// The most time of one exchange, such as a statement and its answer. A server that is gone gives no sign, so a
    /// longer exchange closes the connection ([`Error::Timeout`]). A [`tokio::Connector`] opens each connection in
    /// this time.
    pub reply_time_max: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            message_bytes_max: 1 << 20,
            rows_max: 10_000,
            result_bytes_max: 16 << 20,
            scram_iterations_max: 1_000_000,
            reply_time_max: Duration::from_secs(30),
        }
    }
}

/// The settings of one connection.
#[derive(Clone, Copy, Debug)]
pub struct Options<'a> {
    /// The name that the certificate of the server must hold: a DNS name or an IP address.
    pub server: &'a str,
    /// How the client starts TLS.
    pub entry: Entry,
    /// The role.
    pub user: &'a str,
    /// The database.
    pub database: &'a str,
    /// The password of the role.
    pub password: &'a Password,
    /// Whether SCRAM must bind to the TLS connection.
    pub channel_binding: ChannelBinding,
    /// The bounds of the connection.
    pub limits: Limits,
}

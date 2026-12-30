//! The typed errors of the client.

use core::fmt;

/// The cause of a refused call.
///
/// No error holds a byte of the password or of a value of a query.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The TCP or TLS transport failed: for example a certificate that the trust roots do not verify, or a reset.
    /// The connection is closed.
    Transport(rsnetwork::drive::Error),
    /// The trust roots hold no certificate in PEM, or a section that is not valid PEM.
    Roots,
    /// The TCP socket failed before TLS, with this kind. The connection is closed.
    Io(std::io::ErrorKind),
    /// The server refused TLS: it answered `N` to the SSLRequest. The client sends nothing in the clear. Turn TLS on
    /// at the server.
    TlsRefused,
    /// The server of a direct TLS connection selected no ALPN `postgresql`.
    Alpn,
    /// The server asked for an authentication other than SCRAM-SHA-256, or it said that authentication completed
    /// before SCRAM did. Set `scram-sha-256` for the role in `pg_hba.conf`.
    Method,
    /// [`ChannelBinding::Required`](crate::ChannelBinding::Required) found no channel binding: the server did not
    /// offer `SCRAM-SHA-256-PLUS`, or the signature algorithm of its certificate has no hash for
    /// `tls-server-end-point`, as Ed25519 and ML-DSA have none. Connect to the server directly, or give it an RSA or
    /// ECDSA certificate. [`ChannelBinding::Offered`](crate::ChannelBinding::Offered) permits such a server.
    ChannelBinding,
    /// The server refused the password or the role (SQLSTATE 28P01 or 28000).
    Authentication,
    /// The server did not prove that it knows the password: its SCRAM signature was wrong, or its SCRAM messages
    /// broke the protocol. The client sends nothing more.
    ServerProof,
    /// The password is empty, longer than [`PASSWORD_BYTES_MAX`](crate::PASSWORD_BYTES_MAX), or holds a byte that is
    /// not ASCII or is NUL. A password that is not ASCII needs SASLprep, which this client does not have.
    Password,
    /// A message or a result passed its bound. The connection is closed after a message over its bound.
    Bound(Bound),
    /// The server broke the protocol: a malformed message, or a message that the state does not permit. The
    /// connection is closed.
    Protocol,
    /// The server asked for a part of the protocol that this client does not have, such as `COPY`. The connection is
    /// closed.
    Unsupported,
    /// The transaction failed with a serialization failure or a deadlock (SQLSTATE 40001 or 40P01) and committed
    /// nothing. The caller can run it again as a new operation.
    Conflict(SqlState),
    /// A statement of the transaction failed before the commit, so the commit rolled it back.
    Aborted,
    /// Another error of the server, with its SQLSTATE and the first part of its message.
    Server(SqlState, Box<str>),
    /// A query that the protocol cannot carry: a NUL in its text, or more parameters than
    /// [`PARAMETERS_MAX`](crate::PARAMETERS_MAX).
    Request,
    /// The column is not in the row, has another type, or is NULL for a type with no NULL.
    Value,
    /// The connection ended.
    Closed,
    /// The server gave no answer within [`Limits::reply_time_max`](crate::Limits::reply_time_max), so the outcome of the
    /// call is unknown. The connection is closed.
    Timeout,
    /// The server is a standby. After a failover, the name of the server can give the earlier primary for some time.
    /// Connect again later.
    Standby,
}

/// The bound that a message or a result passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bound {
    /// [`Limits::message_bytes_max`](crate::Limits::message_bytes_max).
    Message,
    /// [`Limits::rows_max`](crate::Limits::rows_max).
    Rows,
    /// [`Limits::result_bytes_max`](crate::Limits::result_bytes_max).
    ResultBytes,
    /// [`Limits::scram_iterations_max`](crate::Limits::scram_iterations_max).
    Iterations,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "the transport failed: {error}"),
            Self::Roots => f.write_str("the trust roots hold no valid certificate in PEM"),
            Self::Io(kind) => write!(f, "the socket failed before TLS: {kind}"),
            Self::TlsRefused => f.write_str("the server refused TLS"),
            Self::Alpn => f.write_str("the server selected no ALPN `postgresql`"),
            Self::Method => f.write_str("the server asked for an authentication other than SCRAM-SHA-256"),
            Self::ChannelBinding => f.write_str("the server gave no SCRAM channel binding"),
            Self::Authentication => f.write_str("the server refused the password or the role"),
            Self::ServerProof => f.write_str("the server did not prove that it knows the password"),
            Self::Password => f.write_str("the password is not 1 to 1024 bytes of ASCII with no NUL"),
            Self::Bound(bound) => write!(f, "a message or a result passed its bound: {bound:?}"),
            Self::Protocol => f.write_str("the server broke the protocol"),
            Self::Unsupported => {
                f.write_str("the server asked for a part of the protocol that the client does not have")
            }
            Self::Conflict(code) => write!(f, "the transaction conflicted ({code}) and committed nothing"),
            Self::Aborted => f.write_str("a statement of the transaction failed, so the commit rolled it back"),
            Self::Server(code, message) => write!(f, "the server refused ({code}): {message}"),
            Self::Request => f.write_str("the query holds a NUL or too many parameters"),
            Self::Value => f.write_str("the column is not in the row, has another type, or is NULL"),
            Self::Closed => f.write_str("the connection ended"),
            Self::Timeout => f.write_str("the server gave no answer in time"),
            Self::Standby => f.write_str("the server is a standby and not the primary"),
        }
    }
}

impl core::error::Error for Error {}

/// The SQLSTATE code of an error of the server: five ASCII letters and digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SqlState([u8; 5]);

impl SqlState {
    /// `40001`, a serialization failure.
    pub const SERIALIZATION_FAILURE: Self = Self(*b"40001");
    /// `40P01`, a deadlock.
    pub const DEADLOCK_DETECTED: Self = Self(*b"40P01");
    /// `28P01`, a wrong password.
    pub const INVALID_PASSWORD: Self = Self(*b"28P01");
    /// `28000`, a role that the server refuses.
    pub const INVALID_AUTHORIZATION: Self = Self(*b"28000");

    /// The code of `text`, or `None` unless it is five ASCII letters and digits.
    #[must_use]
    pub fn new(text: &[u8]) -> Option<Self> {
        let code: [u8; 5] = text.try_into().ok()?;
        code.iter().all(u8::is_ascii_alphanumeric).then_some(Self(code))
    }

    /// The code as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Each byte is ASCII, by `new`.
        core::str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl fmt::Display for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for SqlState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SqlState({})", self.as_str())
    }
}

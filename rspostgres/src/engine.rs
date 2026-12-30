//! The engine of one connection, with no I/O: it writes the bytes that the client sends, and it reads the bytes that
//! the server sends, after TLS.

use rscrypto::ChaCha20Rng;

use crate::message::{self, HEADER, Reader};
use crate::scram::Scram;
use crate::value::{PARAMETERS_MAX, Param, Rows};
use crate::{Error, Isolation, Limits, Options, SqlState, error::Bound};

/// The most bytes of the message of an error of the server that [`Error::Server`] keeps.
const SERVER_MESSAGE_BYTES_MAX: usize = 256;

/// The transaction state that the server reported at the end of the last exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No transaction.
    Idle,
    /// In a transaction.
    Transaction,
    /// In a transaction that failed: each statement refuses until its end.
    Failed,
}

/// The result of an exchange.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    /// The rows of a query, empty for a statement that gives none.
    pub rows: Rows,
    /// The rows that the statement inserted, updated, deleted, or selected, by its command tag.
    pub affected: u64,
}

/// The engine of one connection.
///
/// Give it the bytes of the server with [`receive`](Self::receive), send what [`transmit`](Self::transmit) gives,
/// and take the result of each exchange with [`outcome`](Self::outcome). The startup is the first exchange: its
/// outcome is an empty [`Response`]. Then start one exchange at a time: [`query`](Self::query),
/// [`begin`](Self::begin), [`commit`](Self::commit), or [`rollback`](Self::rollback). Each exchange ends at the
/// ReadyForQuery of the server, so an error leaves the protocol in step. An error of [`receive`](Self::receive)
/// closes the engine, and each later call refuses with [`Error::Closed`].
#[derive(Debug)]
pub struct Engine {
    state: State,
    /// The received bytes that do not yet form a whole message.
    input: Vec<u8>,
    output: Vec<u8>,
    limits: Limits,
    status: Status,
    exchange: Option<Exchange>,
    outcome: Option<Result<Response, Error>>,
}

#[derive(Debug)]
enum State {
    /// The exchange of SCRAM, until AuthenticationOk.
    Authenticating(Box<Scram>),
    /// After AuthenticationOk, until the first ReadyForQuery.
    Starting,
    Open,
    Closed,
}

/// The exchange in flight, which collects its result until its ReadyForQuery.
#[derive(Debug)]
struct Exchange {
    kind: Kind,
    response: Response,
    tag: Option<Vec<u8>>,
    /// The first error of the exchange. The server skips the rest of it until the Sync.
    error: Option<Error>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Query,
    Begin,
    Commit,
    Rollback,
}

impl Engine {
    /// The engine of a connection whose TLS handshake completed, with `certificate`, the DER of the certificate of the
    /// server, for channel binding. It writes the StartupMessage at once.
    ///
    /// # Errors
    ///
    /// [`Error::Request`] when the user or the database holds a NUL.
    pub fn start(options: &Options<'_>, certificate: Option<&[u8]>, random: &mut ChaCha20Rng) -> Result<Self, Error> {
        let scram = Scram::new(
            options.password,
            options.channel_binding,
            certificate,
            random,
            &options.limits,
        )?;
        let mut output = Vec::new();
        message::startup(
            &mut output,
            &[
                ("user", options.user),
                ("database", options.database),
                ("client_encoding", "UTF8"),
            ],
        )?;
        Ok(Self {
            state: State::Authenticating(Box::new(scram)),
            input: Vec::new(),
            output,
            limits: options.limits,
            status: Status::Idle,
            exchange: None,
            outcome: None,
        })
    }

    /// The bytes to send, or `None` when there are none.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        (!self.output.is_empty()).then(|| core::mem::take(&mut self.output))
    }

    /// The result of the exchange that ended, once.
    pub fn outcome(&mut self) -> Option<Result<Response, Error>> {
        self.outcome.take()
    }

    /// Whether an exchange runs: the startup, or a call whose result did not come.
    #[must_use]
    pub fn busy(&self) -> bool {
        self.exchange.is_some() || matches!(self.state, State::Authenticating(_) | State::Starting)
    }

    /// Whether the engine is closed: each later call refuses.
    #[must_use]
    pub fn closed(&self) -> bool {
        matches!(self.state, State::Closed)
    }

    /// The transaction state at the end of the last exchange.
    #[must_use]
    pub const fn status(&self) -> Status {
        self.status
    }

    /// Starts a query: `sql` with `params` in the extended protocol, each value in the binary format.
    ///
    /// # Errors
    ///
    /// [`Error::Request`] for a NUL in `sql` or more than [`PARAMETERS_MAX`] parameters, and [`Error::Closed`] when
    /// the engine is closed or an exchange runs.
    pub fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<(), Error> {
        self.idle()?;
        if params.len() > PARAMETERS_MAX {
            return Err(Error::Request);
        }
        let count = u16::try_from(params.len()).map_err(|_| Error::Request)?.to_be_bytes();
        let mut out = Vec::new();
        message::frame(&mut out, b'P', |out| {
            out.push(0);
            message::text(out, sql)?;
            out.extend_from_slice(&count);
            for param in params {
                out.extend_from_slice(&param.kind().0.to_be_bytes());
            }
            Ok(())
        })?;
        message::frame(&mut out, b'B', |out| {
            // The unnamed portal and statement, and the binary format for each parameter and each column.
            out.extend_from_slice(&[0, 0, 0, 1, 0, 1]);
            out.extend_from_slice(&count);
            for param in params {
                param.write(out)?;
            }
            out.extend_from_slice(&[0, 1, 0, 1]);
            Ok(())
        })?;
        message::frame(&mut out, b'D', |out| {
            out.extend_from_slice(b"P\0");
            Ok(())
        })?;
        message::frame(&mut out, b'E', |out| {
            out.extend_from_slice(&[0, 0, 0, 0, 0]);
            Ok(())
        })?;
        message::frame(&mut out, b'S', |_| Ok(()))?;
        self.start_exchange(Kind::Query, &out);
        Ok(())
    }

    /// Starts a transaction at `isolation`.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] when the engine is closed or an exchange runs.
    pub fn begin(&mut self, isolation: Isolation) -> Result<(), Error> {
        let sql = match isolation {
            Isolation::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
            Isolation::RepeatableRead => "BEGIN ISOLATION LEVEL REPEATABLE READ",
            Isolation::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED",
        };
        self.simple(Kind::Begin, sql)
    }

    /// Commits the transaction. Its outcome is [`Error::Aborted`] when the server rolled it back, because a statement
    /// of it failed, and [`Error::Conflict`] when its commit conflicted.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] when the engine is closed or an exchange runs.
    pub fn commit(&mut self) -> Result<(), Error> {
        self.simple(Kind::Commit, "COMMIT")
    }

    /// Rolls the transaction back.
    ///
    /// # Errors
    ///
    /// [`Error::Closed`] when the engine is closed or an exchange runs.
    pub fn rollback(&mut self) -> Result<(), Error> {
        self.simple(Kind::Rollback, "ROLLBACK")
    }

    /// Writes the Terminate message and closes the engine.
    pub fn terminate(&mut self) {
        self.output.extend_from_slice(&[b'X', 0, 0, 0, 4]);
        self.state = State::Closed;
    }

    fn simple(&mut self, kind: Kind, sql: &str) -> Result<(), Error> {
        self.idle()?;
        let mut out = Vec::new();
        message::frame(&mut out, b'Q', |out| message::text(out, sql))?;
        self.start_exchange(kind, &out);
        Ok(())
    }

    fn idle(&self) -> Result<(), Error> {
        let idle = matches!(self.state, State::Open) && self.exchange.is_none() && self.outcome.is_none();
        idle.ok_or(Error::Closed)
    }

    fn start_exchange(&mut self, kind: Kind, out: &[u8]) {
        self.output.extend_from_slice(out);
        self.exchange = Some(Exchange {
            kind,
            response: Response::default(),
            tag: None,
            error: None,
        });
    }

    /// Reads `bytes` from the server, and handles each whole message.
    ///
    /// # Errors
    ///
    /// The error that closes the connection: a message over its bound, a message that breaks the protocol, a failure
    /// of the startup or of SCRAM, or a fatal error of the server. An error of a query is its outcome instead, and the
    /// connection stays open.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }
        self.input.extend_from_slice(bytes);
        let input = core::mem::take(&mut self.input);
        let mut rest = input.as_slice();
        let result = loop {
            match self.next(&mut rest) {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(error) => break Err(error),
            }
        };
        match result {
            Ok(()) => {
                // A part of a large message stays in place, so its bytes copy one time.
                self.input = if rest.len() == input.len() {
                    input
                } else {
                    rest.to_vec()
                };
                Ok(())
            }
            Err(error) => {
                self.state = State::Closed;
                self.exchange = None;
                Err(error)
            }
        }
    }

    /// Handles the next whole message of `rest`. Gives `false` when `rest` holds no whole message.
    fn next(&mut self, rest: &mut &[u8]) -> Result<bool, Error> {
        let Some((&[kind, a, b, c, d], body)) = rest.split_first_chunk::<HEADER>() else {
            return Ok(false);
        };
        let length = usize::try_from(i32::from_be_bytes([a, b, c, d]))
            .ok()
            .and_then(|length| length.checked_sub(4))
            .ok_or(Error::Protocol)?;
        if length > usize::try_from(self.limits.message_bytes_max).unwrap_or(usize::MAX) {
            return Err(Error::Bound(Bound::Message));
        }
        let Some((body, after)) = body.split_at_checked(length) else {
            return Ok(false);
        };
        *rest = after;
        self.handle(kind, body)?;
        Ok(true)
    }

    fn handle(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        match (kind, &mut self.state) {
            // A standby has old rows and refuses each write. The name of a server can give one after a failover.
            (b'S', State::Starting) if body == b"in_hot_standby\0on\0" => Err(Error::Standby),
            // NoticeResponse, ParameterStatus, and NotificationResponse can come at each time.
            (b'N' | b'S' | b'A', _) => Ok(()),
            (b'E', State::Authenticating(_) | State::Starting) => Err(server_error(body)?.0),
            (b'R', State::Authenticating(scram)) => {
                let mut reader = Reader::new(body);
                match reader.i32()? {
                    0 if scram.proven() => {
                        reader.end()?;
                        self.state = State::Starting;
                        Ok(())
                    }
                    0 if scram.begun() => Err(Error::ServerProof),
                    10 => {
                        let mut mechanisms = Vec::new();
                        loop {
                            match reader.text()? {
                                [] => break,
                                mechanism => mechanisms.push(mechanism),
                            }
                        }
                        reader.end()?;
                        let (mechanism, first) = scram.first(&mechanisms)?;
                        message::frame(&mut self.output, b'p', |out| {
                            message::text(out, mechanism)?;
                            message::bytes(out, &first)
                        })
                    }
                    11 => {
                        let last = scram.proof(reader.rest())?;
                        message::frame(&mut self.output, b'p', |out| {
                            out.extend_from_slice(&last);
                            Ok(())
                        })
                    }
                    12 => scram.verify(reader.rest()),
                    _ => Err(Error::Method),
                }
            }
            // BackendKeyData: this client sends no CancelRequest.
            (b'K', State::Starting) => Ok(()),
            (b'Z', State::Starting) => {
                self.status = status(body)?;
                self.state = State::Open;
                self.outcome = Some(Ok(Response::default()));
                Ok(())
            }
            (_, State::Open) => self.exchange_message(kind, body),
            _ => Err(Error::Protocol),
        }
    }

    fn exchange_message(&mut self, kind: u8, body: &[u8]) -> Result<(), Error> {
        let exchange = self.exchange.as_mut().ok_or(Error::Protocol)?;
        match kind {
            // ParseComplete, BindComplete, NoData, and EmptyQueryResponse.
            b'1' | b'2' | b'n' | b'I' => Reader::new(body).end(),
            b'T' => exchange.response.rows.describe(body),
            b'D' if exchange.error.is_some() => Ok(()),
            b'D' => match exchange.response.rows.push(body, &self.limits) {
                // The server sends the rest of the rows: skip them, and keep the connection.
                Err(Error::Bound(bound)) => {
                    exchange.error = Some(Error::Bound(bound));
                    Ok(())
                }
                other => other,
            },
            b'C' => {
                let tag = Reader::new(body).text()?;
                exchange.response.affected = tag
                    .rsplit(|&byte| byte == b' ')
                    .next()
                    .and_then(|count| core::str::from_utf8(count).ok()?.parse().ok())
                    .unwrap_or(0);
                exchange.tag = Some(tag.to_vec());
                Ok(())
            }
            b'E' => {
                let (error, fatal) = server_error(body)?;
                if fatal {
                    return Err(error);
                }
                exchange.error.get_or_insert(error);
                Ok(())
            }
            b'Z' => {
                self.status = status(body)?;
                let exchange = self.exchange.take().ok_or(Error::Protocol)?;
                self.outcome = Some(exchange.end());
                Ok(())
            }
            // CopyInResponse, CopyOutResponse, CopyBothResponse, CopyData, and CopyDone.
            b'G' | b'H' | b'W' | b'd' | b'c' => Err(Error::Unsupported),
            _ => Err(Error::Protocol),
        }
    }
}

impl Exchange {
    fn end(self) -> Result<Response, Error> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let tag = self.tag.as_deref();
        match (self.kind, tag) {
            (Kind::Query, _) | (Kind::Begin, Some(b"BEGIN")) | (Kind::Commit, Some(b"COMMIT")) => Ok(self.response),
            (Kind::Rollback, Some(b"ROLLBACK")) => Ok(self.response),
            (Kind::Commit, Some(b"ROLLBACK")) => Err(Error::Aborted),
            _ => Err(Error::Protocol),
        }
    }
}

/// The status of a ReadyForQuery.
fn status(body: &[u8]) -> Result<Status, Error> {
    match body {
        b"I" => Ok(Status::Idle),
        b"T" => Ok(Status::Transaction),
        b"E" => Ok(Status::Failed),
        _ => Err(Error::Protocol),
    }
}

/// The error of an ErrorResponse, and whether it ends the session (FATAL or PANIC). It keeps only the SQLSTATE and
/// the first bytes of the message: the detail, the hint, and the query can hold values.
fn server_error(body: &[u8]) -> Result<(Error, bool), Error> {
    let mut reader = Reader::new(body);
    let (mut code, mut message, mut fatal) = (None, &b""[..], false);
    loop {
        match reader.byte()? {
            0 => break,
            field => {
                let value = reader.text()?;
                match field {
                    b'C' => code = SqlState::new(value),
                    b'M' => message = value,
                    b'V' => fatal = matches!(value, b"FATAL" | b"PANIC"),
                    _ => {}
                }
            }
        }
    }
    reader.end()?;
    let code = code.ok_or(Error::Protocol)?;
    let error = match code {
        SqlState::SERIALIZATION_FAILURE | SqlState::DEADLOCK_DETECTED => Error::Conflict(code),
        SqlState::INVALID_PASSWORD | SqlState::INVALID_AUTHORIZATION => Error::Authentication,
        _ => {
            let kept = message.get(..SERVER_MESSAGE_BYTES_MAX).unwrap_or(message);
            Error::Server(code, String::from_utf8_lossy(kept).into())
        }
    };
    Ok((error, fatal))
}

//! The Tokio binding: a client on a connected Tokio TCP stream.
//!
//! ```no_run
//! use core::alloc::Layout;
//! use core::num::{NonZeroU32, NonZeroU64};
//! use std::sync::Arc;
//!
//! use rscrypto::ChaCha20Rng;
//! use rsnetwork::capacity::Budget;
//! use rsnetwork::host::Pools;
//! use rsnetwork::tls::{self, CertificateDer, ClientOptions, DefaultTimeProvider, Entropy, Resumption};
//! use rspostgres::{ChannelBinding, Entry, Error, Isolation, Limits, Options, Param, Password, Tls};
//!
//! /// The TLS of the clients of one process, which trusts only `ca`, the DER of the root of the server certificate.
//! fn tls(ca: Vec<u8>) -> Result<Tls, Box<dyn core::error::Error>> {
//!     let budget = Budget::new(NonZeroU64::new(64 << 20).ok_or("a budget of zero")?);
//!     // Each stream decrypts a record in place in a slot, so a slot holds the largest record.
//!     let slot = Layout::array::<u8>(tls::RECORD_BYTES_MAX)?;
//!     let pools = Pools::new(&budget, NonZeroU32::new(16).ok_or("no slot")?, slot);
//!     let options = ClientOptions {
//!         roots: &[CertificateDer::from(ca)],
//!         identity: None,
//!         protocols: &[],
//!         resumption: Resumption::Off,
//!         budget: &budget,
//!         clock: Arc::new(DefaultTimeProvider),
//!         entropy: Entropy::System,
//!         diagnostics: Default::default(),
//!     };
//!     Ok(Tls::new(options, pools)?)
//! }
//!
//! /// Moves `amount` from one account to another in a serializable transaction. `random` gives the nonce of SCRAM.
//! async fn transfer(tls: &Tls, password: &Password, random: &mut ChaCha20Rng, amount: i64) -> Result<(), Error> {
//!     let options = Options {
//!         server: "db.example.com",
//!         entry: Entry::Request,
//!         user: "app",
//!         database: "bank",
//!         password,
//!         channel_binding: ChannelBinding::Required,
//!         limits: Limits::default(),
//!     };
//!     let tcp = tokio::net::TcpStream::connect("db.example.com:5432")
//!         .await
//!         .map_err(|error| Error::Io(error.kind()))?;
//!     let mut client = rspostgres::tokio::start(tcp, tls, &options, random).await?;
//!     let mut transaction = client.transaction(Isolation::Serializable).await?;
//!     let rows = transaction.query("SELECT balance FROM account WHERE id = $1", &[Param::I64(1)]).await?;
//!     let balance: i64 = rows.get(0).ok_or(Error::Value)?.get(0)?;
//!     if balance >= amount {
//!         let change = "UPDATE account SET balance = balance + $2 WHERE id = $1";
//!         transaction.execute(change, &[Param::I64(1), Param::I64(-amount)]).await?;
//!         transaction.execute(change, &[Param::I64(2), Param::I64(amount)]).await?;
//!     }
//!     // Error::Conflict: another transaction won, and this one committed nothing. Run it again as a new operation.
//!     transaction.commit().await?;
//!     client.close().await
//! }
//! ```

use rscrypto::ChaCha20Rng;
use tokio::net::TcpStream;

use crate::start::SSL_REQUEST;
use crate::{Entry, Error, Options, Tls};

/// A client on the Tokio binding.
pub type Client = crate::Client<rsnetwork_tokio::Socket<rsnetwork::tls::Stream>>;

/// Starts a client on `tcp`, a TCP stream connected to the server: TLS as [`Options::entry`] says, then the startup
/// and SCRAM, as [`Client::start`](crate::Client::start) does.
///
/// # Errors
///
/// [`Error::TlsRefused`] when the server answers no to the SSLRequest, [`Error::Io`] when the socket fails before
/// TLS, and each error of [`Client::start`](crate::Client::start).
pub async fn start(
    tcp: TcpStream,
    tls: &Tls,
    options: &Options<'_>,
    random: &mut ChaCha20Rng,
) -> Result<Client, Error> {
    if options.entry == Entry::Request {
        request(&tcp).await?;
    }
    let core = tls.stream(options.server, rsnetwork_tokio::Clock.domain())?;
    let stream =
        rsnetwork_tokio::tls::Stream::new(core, tcp, tls.pools.clone()).map_err(|error| Error::Io(error.kind()))?;
    crate::Client::start(stream, options, random).await
}

/// Sends the SSLRequest, and reads its answer.
async fn request(tcp: &TcpStream) -> Result<(), Error> {
    let io = |error: std::io::Error| Error::Io(error.kind());
    let mut sent = 0;
    while let Some(rest) = SSL_REQUEST.get(sent..).filter(|rest| !rest.is_empty()) {
        tcp.writable().await.map_err(io)?;
        match tcp.try_write(rest) {
            Ok(count) => sent += count,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(io(error)),
        }
    }
    // One byte more than the answer, so a byte after it refuses.
    let mut answer = [0; 2];
    loop {
        tcp.readable().await.map_err(io)?;
        match tcp.try_read(&mut answer) {
            Ok(count) => return crate::start::answer(&answer[..count]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(io(error)),
        }
    }
}

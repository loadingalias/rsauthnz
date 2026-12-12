//! The rsasync binding: a client on a connected TCP stream of rsasync, of a local worker or of the movable pool. It
//! has the calls of the [Tokio binding](crate::tokio).

use std::io::ErrorKind;

use rsasync::buffer::{Backing, Buffer as _, Lease};
use rsasync::{local, movable};
use rscrypto::ChaCha20Rng;
use rsnetwork_rsasync::Tcp;

use crate::start::SSL_REQUEST;
use crate::{Entry, Error, Options, Tls};

/// A client on a TCP stream `S` of rsasync.
pub type Client<S> = crate::Client<rsnetwork_rsasync::Socket<S, rsnetwork::tls::Stream>>;

/// Starts a client on `tcp`, a TCP stream of the local worker of this thread that is connected to the server, as
/// [`tokio::start`](crate::tokio::start) does.
///
/// # Errors
///
/// As [`tokio::start`](crate::tokio::start). [`Error::Io`] with [`ErrorKind::Other`] when the driver refuses the
/// SSLRequest.
pub async fn start_local(
    mut tcp: local::TcpStream,
    tls: &Tls,
    options: &Options<'_>,
    random: &mut ChaCha20Rng,
) -> Result<Client<local::TcpStream>, Error> {
    if options.entry == Entry::Request {
        let (sent, _) = tcp.send_all(request()).map_err(driver)?.await.map_err(driver)?;
        sent.map_err(io)?;
        let (received, buffer) = tcp.recv(answer()).map_err(driver)?.await.map_err(driver)?;
        crate::start::answer(buffer.bytes().get(..received.map_err(io)?).ok_or(Error::Protocol)?)?;
    }
    start(tcp, tls, options, random).await
}

/// Starts a client on `tcp`, a movable TCP stream that is connected to the server, as
/// [`tokio::start`](crate::tokio::start) does. The client is `Send`.
///
/// # Errors
///
/// As [`start_local`].
pub async fn start_movable(
    mut tcp: movable::TcpStream,
    tls: &Tls,
    options: &Options<'_>,
    random: &mut ChaCha20Rng,
) -> Result<Client<movable::TcpStream>, Error> {
    if options.entry == Entry::Request {
        let mut sent = 0;
        // Each send takes at least one byte, so the loop ends after at most one send for each byte.
        while let Some(rest) = SSL_REQUEST.get(sent..).filter(|rest| !rest.is_empty()) {
            let (count, _) = tcp
                .send(Lease::from(rest.to_vec()))
                .map_err(driver)?
                .await
                .map_err(driver)?;
            sent += count.map_err(io)?.max(1);
        }
        let (received, buffer) = tcp.recv(answer()).map_err(driver)?.await.map_err(driver)?;
        crate::start::answer(buffer.bytes().get(..received.map_err(io)?).ok_or(Error::Protocol)?)?;
    }
    start(tcp, tls, options, random).await
}

async fn start<S: Tcp>(tcp: S, tls: &Tls, options: &Options<'_>, random: &mut ChaCha20Rng) -> Result<Client<S>, Error> {
    let core = tls.stream(options.server, rsnetwork_rsasync::Clock.domain())?;
    let stream = rsnetwork_rsasync::tls::Stream::new(core, tcp, tls.pools.clone()).map_err(io)?;
    crate::Client::start(stream, options, random).await
}

fn request() -> Lease {
    Lease::from(SSL_REQUEST.to_vec())
}

/// The buffer of the answer: one byte more than the answer, so a byte after it refuses.
fn answer() -> Backing {
    Backing::from(Vec::with_capacity(2))
}

fn io(error: std::io::Error) -> Error {
    Error::Io(error.kind())
}

/// A refusal of the driver, or a driver that ended.
fn driver<T>(_: T) -> Error {
    Error::Io(ErrorKind::Other)
}

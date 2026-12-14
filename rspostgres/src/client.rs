//! The client on the TLS stream of a runtime binding: the calls of [`Engine`], each of which awaits its exchange.

use rscrypto::ChaCha20Rng;
use rsnetwork::bind::{Transport, tls::Stream};
use rsnetwork::body::Part;
use rsnetwork::buffer::{Buffer as _, Lease};
use rsnetwork::tls;

use crate::engine::{Engine, Response, Status};
use crate::value::{Param, Rows};
use crate::{ALPN, Entry, Error, Isolation, Options};

/// One connection to a server, on the TLS stream of a runtime binding.
///
/// Each call awaits its exchange. A future that drops before its end leaves the exchange in flight: the next call
/// first reads its end and drops its result, so the outcome of that call is unknown. Nothing runs again by itself.
#[derive(Debug)]
pub struct Client<B: Transport<Connection = tls::Stream>> {
    stream: Stream<B>,
    engine: Engine,
    /// The bytes that the engine wrote and the stream did not yet take.
    unsent: Option<Lease>,
    /// A [`Transaction`] dropped before its end: the next call rolls it back first.
    abandoned: bool,
    /// The stream failed or ended, so each later call fails.
    broken: bool,
}

impl<B: Transport<Connection = tls::Stream>> Client<B> {
    /// Runs the TLS handshake on `stream`, and then the startup and SCRAM. A binding calls it after it started TLS as
    /// [`Options::entry`] says. The trust roots of the TLS configuration
    /// check the certificate of the server and its name.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`] for a failed handshake, [`Error::Alpn`] for a direct connection with no ALPN
    /// `postgresql`, and each error of the startup, such as [`Error::Authentication`], [`Error::ChannelBinding`], and
    /// [`Error::ServerProof`].
    pub async fn start(mut stream: Stream<B>, options: &Options<'_>, random: &mut ChaCha20Rng) -> Result<Self, Error> {
        let negotiated = stream.handshake().await.map_err(Error::Transport)?;
        if options.entry == Entry::Direct && negotiated.protocol != Some(ALPN) {
            return Err(Error::Alpn);
        }
        let engine = Engine::start(options, negotiated.peer.map(|peer| peer.certificate), random)?;
        let mut client = Self {
            stream,
            engine,
            unsent: None,
            abandoned: false,
            broken: false,
        };
        client.exchange().await?;
        Ok(client)
    }

    /// Runs `sql` with `params`, and gives its rows.
    ///
    /// # Errors
    ///
    /// The error of the server, such as [`Error::Server`], [`Error::Bound`] for a result over its limits, and each error
    /// of the connection.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Rows, Error> {
        self.settle().await?;
        self.engine.query(sql, params)?;
        Ok(self.exchange().await?.rows)
    }

    /// Runs `sql` with `params`, and gives the count of rows that it changed.
    ///
    /// # Errors
    ///
    /// As [`query`](Self::query).
    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.settle().await?;
        self.engine.query(sql, params)?;
        Ok(self.exchange().await?.affected)
    }

    /// Starts a transaction at `isolation`. A transaction that drops before its commit or its rollback rolls back at
    /// the next call of the client.
    ///
    /// # Errors
    ///
    /// Each error of the connection.
    pub async fn transaction(&mut self, isolation: Isolation) -> Result<Transaction<'_, B>, Error> {
        self.settle().await?;
        self.engine.begin(isolation)?;
        self.exchange().await?;
        Ok(Transaction {
            client: self,
            ended: false,
        })
    }

    /// Whether the connection is closed: its stream failed or ended, or the protocol closed it. Each later call fails,
    /// so a [`Pool`](crate::Pool) drops it.
    #[must_use]
    pub fn closed(&self) -> bool {
        self.broken || self.engine.closed()
    }

    /// Sends the Terminate message, and closes the TLS stream.
    ///
    /// # Errors
    ///
    /// Each error of the connection.
    pub async fn close(mut self) -> Result<(), Error> {
        self.send().await?;
        self.engine.terminate();
        self.send().await?;
        self.stream.close().await.map_err(Error::Transport)
    }

    /// Ends what an earlier call left: its unsent bytes, its exchange, and an abandoned transaction.
    async fn settle(&mut self) -> Result<(), Error> {
        if self.engine.busy() {
            drop(self.exchange().await);
        }
        drop(self.engine.outcome());
        if core::mem::take(&mut self.abandoned) && self.engine.status() != Status::Idle {
            self.engine.rollback()?;
            self.exchange().await?;
        }
        Ok(())
    }

    /// Sends what the engine wrote, and reads until the exchange ends.
    async fn exchange(&mut self) -> Result<Response, Error> {
        loop {
            self.send().await?;
            if let Some(outcome) = self.engine.outcome() {
                return outcome;
            }
            let part = self.stream.next().await.map_err(Error::Transport);
            match part.inspect_err(|_| self.broken = true)? {
                Part::Data(view) => self.engine.receive(view.bytes())?,
                Part::End(_) => {
                    self.broken = true;
                    return Err(Error::Closed);
                }
            }
        }
    }

    /// Gives the stream the bytes that the engine wrote. A dropped call keeps them for the next one.
    async fn send(&mut self) -> Result<(), Error> {
        if self.unsent.is_none() {
            self.unsent = self.engine.transmit().map(Lease::from);
        }
        if let Some(lease) = &self.unsent {
            let written = self.stream.write(lease).await.map_err(Error::Transport);
            written.inspect_err(|_| self.broken = true)?;
            self.unsent = None;
        }
        Ok(())
    }
}

/// A transaction of a [`Client`]. End it with [`commit`](Self::commit) or [`rollback`](Self::rollback).
#[derive(Debug)]
pub struct Transaction<'c, B: Transport<Connection = tls::Stream>> {
    client: &'c mut Client<B>,
    ended: bool,
}

impl<B: Transport<Connection = tls::Stream>> Transaction<'_, B> {
    /// Runs `sql` with `params` in the transaction, and gives its rows.
    ///
    /// # Errors
    ///
    /// As [`Client::query`], and [`Error::Conflict`] for a serialization failure or a deadlock.
    pub async fn query(&mut self, sql: &str, params: &[Param<'_>]) -> Result<Rows, Error> {
        self.client.query(sql, params).await
    }

    /// Runs `sql` with `params` in the transaction, and gives the count of rows that it changed.
    ///
    /// # Errors
    ///
    /// As [`query`](Self::query).
    pub async fn execute(&mut self, sql: &str, params: &[Param<'_>]) -> Result<u64, Error> {
        self.client.execute(sql, params).await
    }

    /// Commits the transaction.
    ///
    /// # Errors
    ///
    /// [`Error::Conflict`] when the commit conflicted, and [`Error::Aborted`] when a statement of the transaction
    /// failed, so the server rolled it back. Either way the transaction committed nothing. A lost reply leaves the
    /// outcome unknown.
    pub async fn commit(mut self) -> Result<(), Error> {
        self.client.settle().await?;
        self.client.engine.commit()?;
        self.ended = true;
        self.client.exchange().await.map(drop)
    }

    /// Rolls the transaction back.
    ///
    /// # Errors
    ///
    /// Each error of the connection.
    pub async fn rollback(mut self) -> Result<(), Error> {
        self.client.settle().await?;
        self.client.engine.rollback()?;
        self.ended = true;
        self.client.exchange().await.map(drop)
    }
}

impl<B: Transport<Connection = tls::Stream>> Drop for Transaction<'_, B> {
    fn drop(&mut self) {
        if !self.ended {
            self.client.abandoned = true;
        }
    }
}

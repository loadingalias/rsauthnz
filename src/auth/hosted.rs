//! The workload trust of the hosted agents of an [`Auth`]: the key sets of its platforms ([`Builder::platform`]) and the
//! snapshots of its workload authority ([`Builder::workloads`]). The host gives a fetch of each with its own I/O, and
//! the request that finds a value due fetches it, one fetch at a time.
//!
//! [`Builder::platform`]: super::Builder::platform
//! [`Builder::workloads`]: super::Builder::workloads

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::pin::Pin;
use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::{Auth, Error};
use crate::agent::{self, Bootstrap, KEY_BYTES, Platform, Workload};
use crate::id::{Audience, Authority, Id};
use crate::store::{Journal, Store};
use crate::time::Reading;
use crate::trust::{self, Refresh, Ticket, Trust};

/// A fetch of the host: the complete body, or `None` for a failure.
type Fetch = Box<dyn Fn() -> Pin<Box<dyn Future<Output = Option<Vec<u8>>> + Send>> + Send + Sync>;

/// A value that the host fetches: the key set of a platform, or the snapshots of a workload authority.
pub(super) trait Source {
    fn refresh(&mut self, now: Reading) -> Result<Refresh, trust::Error>;
    fn install(&mut self, ticket: Ticket, bytes: &[u8], now: Reading) -> Result<(), trust::Error>;
    fn fail(&mut self, ticket: Ticket);
}

impl Source for Platform {
    fn refresh(&mut self, now: Reading) -> Result<Refresh, trust::Error> {
        self.keys.refresh(now)
    }

    fn install(&mut self, ticket: Ticket, bytes: &[u8], now: Reading) -> Result<(), trust::Error> {
        self.keys.install(ticket, bytes, now)
    }

    fn fail(&mut self, ticket: Ticket) {
        self.keys.fail(ticket);
    }
}

impl Source for Trust {
    fn refresh(&mut self, now: Reading) -> Result<Refresh, trust::Error> {
        Self::refresh(self, now)
    }

    fn install(&mut self, ticket: Ticket, bytes: &[u8], now: Reading) -> Result<(), trust::Error> {
        Self::install(self, ticket, bytes, now)
    }

    fn fail(&mut self, ticket: Ticket) {
        Self::fail(self, ticket);
    }
}

/// A fetched value and the fetch of the host. Each check takes the value under a read lock. Only a refresh, an install,
/// and a failure take the write lock, and never across the fetch.
pub(super) struct Fetched<T> {
    value: RwLock<T>,
    fetch: Fetch,
}

impl<T: Source> Fetched<T> {
    pub(super) fn new<F, R>(value: T, fetch: F) -> Self
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        Self {
            value: RwLock::new(value),
            fetch: Box::new(move || Box::pin(fetch())),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, T> {
        self.value.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.value.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fetches and installs the value when it is due at a reading of `clock`. A body that does not install keeps the
    /// installed value and counts as a failed fetch: its refusal is the cause of a check that then finds no fresh value.
    async fn refresh(&self, clock: impl Fn() -> Reading) -> Result<(), trust::Error> {
        let Refresh::Fetch(ticket) = self.write().refresh(clock())? else {
            return Ok(());
        };
        match (self.fetch)().await {
            Some(bytes) => self.write().install(ticket, &bytes, clock()),
            None => {
                self.write().fail(ticket);
                Ok(())
            }
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for Fetched<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Fetched").field(&self.value).finish()
    }
}

/// The workload authority of hosted agents ([`Builder::workloads`](super::Builder::workloads)).
#[derive(Debug)]
pub(super) struct Workloads {
    pub(super) trust: Fetched<Trust>,
    pub(super) issuer: Id<Authority>,
    pub(super) audience: Id<Audience>,
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The verified workload of the bootstrap `bootstrap` of the agent key `key`: a token of the platform of its
    /// issuer, or a workload credential of the workload authority. It first fetches the key set or the snapshot when it
    /// is due.
    pub(super) async fn workload(
        &self,
        bootstrap: &Bootstrap,
        key: &[u8; KEY_BYTES],
    ) -> Result<Workload, Error<<S as Store>::Error>> {
        let clock = || self.now();
        match bootstrap {
            Bootstrap::Token(token) => {
                let platforms = &self.inner.platforms;
                let platform = platforms.iter().find(|platform| platform.read().is_issuer_of(token));
                let platform = platform.ok_or(Error::Workload)?;
                let refreshed = platform.refresh(clock).await;
                let verified = platform.read().verify(token, key, self.now());
                Ok(verified.map_err(|error| match error {
                    agent::Error::Trust(error) => agent::Error::Trust(refreshed.err().unwrap_or(error)),
                    error => error,
                })?)
            }
            Bootstrap::Credential { credential, proof } => {
                let workloads = self.inner.workloads.as_deref().ok_or(Error::Workload)?;
                let refreshed = workloads.trust.refresh(clock).await;
                let now = self.now();
                let trust = workloads.trust.read();
                let view = trust
                    .view(now)
                    .map_err(|error| agent::Error::Trust(refreshed.err().unwrap_or(error)))?;
                let issuer = view.issuer(&workloads.issuer).ok_or(agent::Error::Admission)?;
                let profile = issuer.profile(&workloads.audience, self.inner.limits);
                let profile = profile.map_err(|_| agent::Error::Admission)?;
                Ok(Workload::credential(&view, &profile, credential, proof, key, now)?)
            }
        }
    }
}

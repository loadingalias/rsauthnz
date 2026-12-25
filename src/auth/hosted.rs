//! The workload trust of an [`Auth`]: the key sets of the platforms of its hosted agents ([`Builder::platform`]) and the
//! snapshots of its workload authority ([`Builder::workloads`]), which hosted agents and backends present credentials
//! of. The host gives a fetch of each with its own I/O, and the request that finds a value due fetches it, one fetch at
//! a time.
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
use crate::authz::{self, Checked, Stated};
use crate::evidence::Evidence;
use crate::id::{Action, Audience, Authority, Id, Principal, Resource};
use crate::limits::SignatureBudget;
use crate::session::{self, assertion};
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

/// The workload authority of hosted agents and backends ([`Builder::workloads`](super::Builder::workloads)).
#[derive(Debug)]
pub(super) struct Workloads {
    pub(super) trust: Fetched<Trust>,
    pub(super) issuer: Id<Authority>,
    pub(super) audience: Id<Audience>,
}

/// The challenge of the proof of a backend for the call `call` ([`Auth::backend`]): the SHA-256 digest of
/// `"rsauthnz.backend.call.1"` and `call`, so a proof serves only that call.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn call_challenge(call: &[u8]) -> [u8; 32] {
    crate::crypto::sha256_parts(&[b"rsauthnz.backend.call.1", call])
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The assertion keys of the `Auth` for a backend in another process, after [`Auth::backend`] with
    /// [`assertion::KEYS_CHALLENGE`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The checks of [`Auth::backend`], and at most two HKDF
    /// derivations. No store read.
    ///
    /// # Errors
    ///
    /// The errors of [`Auth::backend`].
    pub async fn backend_keys(
        &self,
        credential: &[u8],
        proof: &[u8],
    ) -> Result<assertion::Keys, Error<<S as Store>::Error>> {
        self.backend(credential, proof, assertion::KEYS_CHALLENGE).await?;
        let assertions = self.inner.sessions.assertions.as_ref();
        let assertions = assertions.expect("the short path configures its assertion issuer");
        assertions
            .keys(self.now())
            .map_err(|error| Error::Session(session::Error::Time(error)))
    }

    /// Checks a call of a backend of the application in another process. The backend gives its workload credential
    /// `credential` for the assertion audience ([`Builder::assertions`](super::Builder::assertions)) from the workload
    /// authority ([`Builder::workloads`](super::Builder::workloads)). It also gives a proof `proof` by the `cnf` key of
    /// the credential over `challenge`, whose `iat` is in the window of a DPoP proof: bind `challenge` to the call, such
    /// as the digest of its body, so a proof serves no other call. A fresh snapshot of the authority must admit the
    /// credential, so a revocation ends the access of the backend at the next snapshot. The request that finds the
    /// snapshot due fetches it first.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The signature checks of the credential and of the proof.
    /// No store read.
    ///
    /// # Errors
    ///
    /// [`Error::Workload`] for an `Auth` with no workload authority, for an issuer that the snapshot does not hold or
    /// that has no assertion audience, and for a credential that the snapshot does not admit. [`Error::Trust`] while no
    /// fresh snapshot serves. [`Error::Credential`] for each refusal of the credential or the proof, such as a
    /// credential of another audience or a [`Stale`](crate::credential::Error::Stale) proof.
    pub async fn backend(
        &self,
        credential: &[u8],
        proof: &[u8],
        challenge: &[u8],
    ) -> Result<(), Error<<S as Store>::Error>> {
        let workloads = self.inner.workloads.as_deref().ok_or(Error::Workload)?;
        let refreshed = workloads.trust.refresh(|| self.now()).await;
        let now = self.now();
        let trust = workloads.trust.read();
        let view = trust
            .view(now)
            .map_err(|error| Error::Trust(refreshed.err().unwrap_or(error)))?;
        let assertions = self.inner.sessions.assertions.as_ref();
        let assertions = assertions.expect("the short path configures its assertion issuer");
        let issuer = view.issuer(&workloads.issuer).ok_or(Error::Workload)?;
        let limits = self.inner.limits;
        let profile = issuer.profile(assertions.audience(), limits);
        let profile = profile.map_err(|_| Error::Workload)?;
        let verified = profile.verify(credential, now, &mut SignatureBudget::new(&limits))?;
        view.admits(&verified).map_err(|_| Error::Workload)?;
        verified.fresh_possession(proof, challenge, now, &mut SignatureBudget::new(&limits))?;
        Ok(())
    }

    /// Whether `secret` is the secret of an enforcement point of the site
    /// ([`Builder::enforcement`](super::Builder::enforcement)), or `None` for a site with no enforcement point.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One SHA-256 digest.
    #[must_use]
    pub fn enforcement_point(&self, secret: &[u8]) -> Option<bool> {
        let held = &self.inner.enforcement;
        (!held.is_empty()).then(|| super::holds(held, secret))
    }

    /// The decision of the authorization policy for an enforcement point in another process, such as the evaluation
    /// endpoints of AuthZEN: whether the policy permits `principal` the `action` on `resource` now, under the
    /// authentication that the enforcement point states ([`authz::evaluate`]). Authenticate the enforcement point
    /// first ([`Self::enforcement_point`]).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of the decision.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Authorization`] if the policy refuses.
    pub async fn evaluate(
        &self,
        principal: &Principal,
        action: &Id<Action>,
        resource: &Id<Resource>,
        stated: Stated,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let request = authz::Request {
            principal,
            action,
            resource,
        };
        Ok(authz::evaluate(&mut self.store(), &request, stated, policy, self.now()).await?)
    }

    /// The check of the subject of `evidence`, a person or a workload, for `action` on `resource` under the
    /// authorization policy ([`authz::check_stored`]). An operation of the application enforces the scope with
    /// [`Self::enforce`], and gates its proposal with [`Checked::gate`].
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of the decision.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Authorization`] if the check refuses.
    pub async fn check(
        &self,
        evidence: &Evidence,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<Checked, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        Ok(authz::check_stored(&mut self.store(), evidence, action, resource, policy, self.now()).await?)
    }

    /// The use of `scope` for `action` on `resource` now ([`Checked::enforce_stored`]). Call it at each use: a rule
    /// change, or a change of a record that the decision read, refuses the next use.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). At most one read.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, and [`Error::Authorization`] if the use refuses.
    pub async fn enforce(
        &self,
        scope: &Checked,
        action: &Id<Action>,
        resource: &Id<Resource>,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        Ok(scope
            .enforce_stored(&mut self.store(), action, resource, policy, self.now())
            .await?)
    }

    /// The verified workload of the bootstrap `bootstrap` of the agent key `key`: a token of the platform of its
    /// issuer, or a workload credential of the workload authority. It first fetches the key set or the snapshot when it
    /// is due.
    pub(super) async fn workload(
        &self,
        bootstrap: &Bootstrap,
        key: &[u8; KEY_BYTES],
    ) -> Result<Workload, Error<<S as Store>::Error>> {
        match bootstrap {
            Bootstrap::Token(token) => {
                let verify = |platform: &Platform, now| platform.verify(token, key, now);
                self.platform(token, verify).await
            }
            Bootstrap::Credential { credential, proof } => {
                let workloads = self.inner.workloads.as_deref().ok_or(Error::Workload)?;
                let refreshed = workloads.trust.refresh(|| self.now()).await;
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

    /// The result of the check `check` of the token `token` by the platform of its issuer. It first fetches the key set
    /// of the platform when it is due.
    pub(super) async fn platform<T>(
        &self,
        token: &str,
        check: impl FnOnce(&Platform, Reading) -> Result<T, agent::Error>,
    ) -> Result<T, Error<<S as Store>::Error>> {
        let platforms = &self.inner.platforms;
        let platform = platforms.iter().find(|platform| platform.read().is_issuer_of(token));
        let platform = platform.ok_or(Error::Workload)?;
        let refreshed = platform.refresh(|| self.now()).await;
        let checked = check(&platform.read(), self.now());
        Ok(checked.map_err(|error| match error {
            agent::Error::Trust(error) => agent::Error::Trust(refreshed.err().unwrap_or(error)),
            error => error,
        })?)
    }

    /// Whether a platform of the site serves the runs of a workload of `issuer`.
    pub(super) fn serves(&self, issuer: &str) -> bool {
        self.inner
            .platforms
            .iter()
            .any(|platform| platform.read().serves(issuer))
    }
}

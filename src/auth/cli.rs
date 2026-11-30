//! The CLI approval of an [`Auth`]: the local authority of its CLI bindings, and the issuer key that signs each CLI
//! credential. A person approves a CLI in the browser with a passkey session, and the CLI then proves its key on each
//! call ([`crate::local`]).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rscrypto::{ChaCha20Rng, SecretVec};

use super::{Auth, Error, manage, site_id};
use crate::account::{Account, FRESH_MAX, Fresh};
use crate::agent::{DeviceCode, Loopback, RedirectCode, UserCode};
use crate::cli::Call;
use crate::credential::Serial;
use crate::custody::{Custody, Handle};
use crate::id::{Human, Id};
use crate::local::enroll::{CliId, Request, Status};
use crate::local::{self, Admitted, Offer};
use crate::passkey;
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{OperationId, Outcome, Recovery};

/// The issuer key of the CLI authority of an [`Auth`] in its custody ([`Builder::cli`](super::Builder::cli)).
pub(super) struct Issuer {
    pub(super) custody: Box<dyn Custody + Send + Sync>,
    pub(super) handle: Handle,
}

impl fmt::Debug for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Issuer").field(&self.handle).finish()
    }
}

impl Issuer {
    /// The signature of `message` by the issuer key.
    fn sign<E>(&self, message: &[u8], random: &mut ChaCha20Rng) -> Result<Vec<u8>, Error<E>> {
        let algorithm = self.handle.algorithm();
        self.custody
            .sign(&self.handle, algorithm, message, random)
            .map_err(Error::Custody)
    }
}

/// The CLI authority of an [`Auth`]: the local authority of its CLI bindings, and its issuer.
pub(super) struct Cli {
    pub(super) authority: local::Authority,
    pub(super) issuer: Issuer,
}

/// The host grant of the CLI authority of an [`Auth`]: the owner and the origin `rsauthnz:site`.
pub(super) fn grant() -> local::HostGrant {
    local::HostGrant {
        owner: site_id(),
        origin: site_id(),
    }
}

/// The identifier of the CLI authority of an [`Auth`]: `rsauthnz:cli`.
pub(super) fn authority() -> Id<crate::id::Authority> {
    Id::new("rsauthnz", "cli").expect("a valid identifier")
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The CLI request of the user code `code`, for the review of the account of `access`: the name and the key
    /// fingerprint of the CLI. Its commit counts the check of the code, so a guess of a code ends the request after
    /// [`ATTEMPTS_MAX`](crate::agent::ATTEMPTS_MAX) checks.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a code that is not an open request. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_request(&self, access: &Access, code: &UserCode) -> Result<Request, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, plan, checked) = cli.authority.request(store, access, code, now, random).await?;
        let receipt = slot.commit(proposal, plan, now).await?;
        checked
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Restart))
    }

    /// The approval of the CLI request `code` by the account of `access`, with a fresh user verification. For a request
    /// of a loopback listener, the address of that listener with the redirect code, where the page sends the browser.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority, and [`Error::Account`] with no fresh user verification. [`Error::Local`]
    /// for a code that is not an open request. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn cli_approve(
        &self,
        access: &Access,
        code: &UserCode,
    ) -> Result<Option<String>, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let serial = Serial(driver.allocate().map_err(Error::Driver)?);
        let (proposal, plan, checked) = cli.authority.approve(store, &fresh, code, serial, now, random).await?;
        let outcome = Outcome::Accepted(slot.commit(proposal, plan, now).await?);
        let loopback = checked.release(&outcome).ok_or(Error::Outcome(Recovery::Restart))?;
        let (Some(loopback), Outcome::Accepted(receipt)) = (loopback, &outcome) else {
            return Ok(None);
        };
        // The receipt gives the redirect code, which the browser takes to the listener of the CLI.
        let code = receipt.artifact().and_then(|code| code.try_into().ok());
        let code = code.ok_or(Error::Outcome(Recovery::Lookup))?;
        Ok(Some(loopback.redirect(&RedirectCode::from_bytes(code))))
    }

    /// A new CLI request of the CLI `name` with the key `holder` (its encoded public key), and the loopback listener of
    /// the CLI if it has one. It gives the user code that the CLI shows to the person, and the device code that only
    /// the CLI keeps.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a name or a key that is not valid. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_enroll(
        &self,
        holder: &[u8; 1984],
        name: &str,
        loopback: Option<&Loopback>,
    ) -> Result<(UserCode, SecretVec), Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (_, _, random) = slot.parts();
        let (proposal, plan, code) = cli.authority.enroll(holder, name, loopback, now, random)?;
        let device = manage::artifact(&mut slot, (proposal, plan), now, manage::secret).await?;
        Ok((code, device))
    }

    /// The state of the CLI request `code` with its device code `device` and its redirect code: `None` while it waits,
    /// or the identity of the CLI binding and its account after the approval.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of the request and of the account.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a code that is not an open request, or another
    /// device code. [`Error::Store`] if a read fails.
    pub async fn cli_poll(
        &self,
        code: &UserCode,
        device: &DeviceCode,
        redirect: Option<&RedirectCode>,
    ) -> Result<Option<(CliId, Account)>, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let mut store = self.store();
        let status = cli
            .authority
            .poll(&mut store, code, device, redirect, self.now())
            .await?;
        let Status::Approved(id) = status else {
            return Ok(None);
        };
        let account = self.inner.rp.account(&mut store, &id.account).await?;
        Ok(Some((id, account.ok_or(passkey::Error::Account)?)))
    }

    /// The finish of the approved CLI request `code`: the credential of the CLI for the account `account`, after its
    /// commit. The issuer key signs it.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request, one signature of custody, and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a request that no account approved, or another
    /// account. [`Error::Custody`] if the custody refuses the signature. [`Error::Outcome`] with [`Recovery::Lookup`]
    /// when a lost reply leaves a receipt with no credential. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn cli_finish(
        &self,
        code: &UserCode,
        device: &DeviceCode,
        redirect: Option<&RedirectCode>,
        account: &Id<Human>,
    ) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let draft = cli
            .authority
            .finish(store, code, device, redirect, account, now)
            .await?;
        let signature = cli.issuer.sign(&draft.to_be_signed(), random)?;
        let (proposal, plan) = draft.finish(&signature, OperationId::random(random))?;
        let receipt = slot.commit(proposal, plan, now).await?;
        receipt
            .artifact()
            .map(<[u8]>::to_vec)
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// A new credential of the bound CLI `id` with the key `holder`. It commits nothing.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of the binding and one signature of custody.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a binding that ended or another key.
    /// [`Error::Custody`] if the custody refuses the signature. [`Error::Fork`] in a copy of the process that a fork
    /// made.
    pub async fn cli_credential(&self, id: &CliId, holder: &[u8; 1984]) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let draft = cli
            .authority
            .account_credential(&mut self.store(), id, holder, self.now())
            .await?;
        let signature = cli.issuer.sign(&draft.to_be_signed(), &mut self.random()?)?;
        Ok(draft.finish(&signature)?)
    }

    /// The challenge of the next call of the bound CLI `id` with the key `holder`: the open one, or a new one after its
    /// commit.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the binding, and one commit for a new
    /// challenge.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for a binding that ended or another key. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_challenge(&self, id: &CliId, holder: &[u8; 1984]) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let operation = OperationId::random(random);
        let offer = cli
            .authority
            .account_challenge(store, id, holder, now, random, operation)
            .await?;
        match offer {
            Offer::Open(challenge) => Ok(challenge.to_bytes().to_vec()),
            Offer::New(proposal, plan) => {
                manage::artifact(&mut slot, (proposal, plan), now, |bytes| Some(bytes.to_vec())).await
            }
        }
    }

    /// The admission of the call `call` of a bound CLI, with its credential `credential` and its proof `proof`, for a
    /// route of the application. Its commit consumes the challenge of the call, so a call runs once.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of the credential and the proof, and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::Cli`] with no CLI authority. [`Error::Local`] for each refusal of the credential, the proof, or the
    /// call. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn admit_cli(
        &self,
        credential: &[u8],
        proof: &[u8],
        call: &Call,
    ) -> Result<Admitted, Error<<S as Store>::Error>> {
        let cli = self.cli()?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let (proposal, admission) = cli.authority.admit(store, credential, proof, call, now, random).await?;
        let receipt = slot.commit(proposal, Plan::default(), now).await?;
        admission
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Restart))
    }

    /// The CLI authority, or [`Error::Cli`].
    fn cli(&self) -> Result<&Cli, Error<<S as Store>::Error>> {
        self.inner.cli.as_ref().ok_or(Error::Cli)
    }
}

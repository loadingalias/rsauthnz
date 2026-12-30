//! The CLI approval of an [`Auth`]: the local authority of its CLI bindings, and the issuer key that signs each CLI
//! credential. A person approves a CLI in the browser with a passkey session, and the CLI then proves its key on each
//! call ([`crate::local`]).

use alloc::string::String;
use alloc::vec::Vec;

use rscrypto::SecretVec;

use super::agents::answer;
use super::{Auth, CHECKS_MAX, Error, issuer, manage, site_id};
use crate::account::{Account, FRESH_MAX, Fresh};
use crate::agent::{DeviceCode, Loopback, RedirectCode, UserCode};
use crate::cli::Call;
use crate::credential::Serial;
use crate::id::{Human, Id};
use crate::local::enroll::{CliId, Device, Request, Status};
use crate::local::{self, Admitted, Offer};
use crate::passkey;
use crate::session::Access;
use crate::store::driver::Plan;
use crate::store::{Journal, Store};
use crate::transition::{OperationId, Outcome, Recovery};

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
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a code that is not an open request. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_request(&self, access: &Access, code: &UserCode) -> Result<Request, Error<<S as Store>::Error>> {
        let cli = &self.verifiers()?.cli;
        let mut slot = self.slot().await?;
        for _ in 0..CHECKS_MAX {
            let now = self.now();
            let (store, _, random) = slot.parts();
            let (proposal, plan, checked) = cli.request(store, access, code, now, random).await?;
            if let Some(answer) = answer(checked, slot.commit(proposal, plan, now).await) {
                return answer;
            }
        }
        Err(Error::Outcome(Recovery::Restart))
    }

    /// The approval of the CLI request `code` by the account of `access`, with a fresh user verification. For a request
    /// of a loopback listener, the address of that listener with the redirect code, where the page sends the browser.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, and [`Error::Account`] with no fresh user verification. [`Error::Local`]
    /// for a code that is not an open request. The errors of [`Auth::slot`] and
    /// [`Slot::commit`](super::Slot::commit).
    pub async fn cli_approve(
        &self,
        access: &Access,
        code: &UserCode,
    ) -> Result<Option<String>, Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        let cli = &loaded.cli;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let serial = Serial(driver.allocate()?);
        let (proposal, plan, checked) = cli.approve(store, &fresh, code, serial, now, random).await?;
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

    /// The end of the CLI request `code` by the account of `access`, who declines it. It needs no fresh user
    /// verification. Then the request refuses each approval, and its CLI gets no credential.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the request and one commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::cli_request`].
    pub async fn cli_decline(&self, access: &Access, code: &UserCode) -> Result<(), Error<<S as Store>::Error>> {
        let cli = &self.verifiers()?.cli;
        let mut slot = self.slot().await?;
        for _ in 0..CHECKS_MAX {
            let now = self.now();
            let (store, _, random) = slot.parts();
            let (proposal, plan, checked) = cli.decline(store, access, code, now, random).await?;
            if let Some(answer) = answer(checked, slot.commit(proposal, plan, now).await) {
                return answer;
            }
        }
        Err(Error::Outcome(Recovery::Restart))
    }

    /// A new CLI request of the CLI `name` with the key `holder` (its encoded public key), and the loopback listener of
    /// the CLI if it has one. It gives the user code that the CLI shows to the person, and the device code that only
    /// the CLI keeps.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a name or a key that is not valid. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_enroll(
        &self,
        holder: &[u8; 2017],
        name: &str,
        loopback: Option<&Loopback>,
    ) -> Result<(UserCode, SecretVec), Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        let cli = &loaded.cli;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (_, _, random) = slot.parts();
        let (proposal, plan, code) = cli.enroll(holder, name, loopback, now, random)?;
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
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a code that is not an open request, or another
    /// device code. [`Error::Store`] if a read fails.
    pub async fn cli_poll(
        &self,
        code: &UserCode,
        device: &DeviceCode,
        redirect: Option<&RedirectCode>,
    ) -> Result<Option<(CliId, Account)>, Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        let cli = &loaded.cli;
        let mut store = self.store();
        let status = cli.poll(&mut store, code, device, redirect, self.now()).await?;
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
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a request that no account approved, or another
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
        let now = self.now();
        let loaded = self.signing(now).await?;
        let mut store = self.store();
        let draft = loaded.cli.finish(&mut store, code, device, redirect, account, now);
        let draft = draft.await?;
        // The signature comes before the driver: a custody that waits holds no place of the pool.
        let signature = self.sign(&loaded.signer, &draft.to_be_signed()).await?;
        let mut slot = self.take(None, now).await?;
        let (_, _, random) = slot.parts();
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
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a binding that ended or another key.
    /// [`Error::Custody`] if the custody refuses the signature. [`Error::Fork`] in a copy of the process that a fork
    /// made.
    pub async fn cli_credential(&self, id: &CliId, holder: &[u8; 2017]) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let now = self.now();
        let loaded = self.signing(now).await?;
        let draft = loaded
            .cli
            .account_credential(&mut self.store(), id, holder, now)
            .await?;
        let signature = self.sign(&loaded.signer, &draft.to_be_signed()).await?;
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
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for a binding that ended or another key. The errors of
    /// [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn cli_challenge(&self, id: &CliId, holder: &[u8; 2017]) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        let cli = &loaded.cli;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let operation = OperationId::random(random);
        let offer = cli.account_challenge(store, id, holder, now, random, operation).await?;
        match offer {
            Offer::Open(challenge) => Ok(challenge.to_bytes().to_vec()),
            Offer::New(proposal, plan) => {
                manage::artifact(&mut slot, (proposal, plan), now, |bytes| Some(bytes.to_vec())).await
            }
        }
    }

    /// The connected CLIs of the account of `access`, on one bounded page.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One paired session read and one page of at most 17 records.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] if the session ended or a record is not valid.
    /// [`Error::Store`] if a read fails.
    pub async fn clis(&self, access: &Access) -> Result<Vec<Device>, Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        Ok(loaded.cli.account_clis(&mut self.store(), access, self.now()).await?)
    }

    /// The end of the CLI `serial` of the account of `access`, with a fresh user verification. The account keeps its
    /// other CLIs, and the next call of the ended CLI refuses.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One paired read and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key, and [`Error::Account`] with no fresh user verification. [`Error::Local`]
    /// if the account has no such live CLI. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn disconnect_cli(&self, access: &Access, serial: Serial) -> Result<(), Error<<S as Store>::Error>> {
        let loaded = self.verifiers()?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let operation = OperationId::random(random);
        let (proposal, plan) = loaded.cli.disconnect(store, &fresh, serial, now, operation).await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The admission of the call `call` of a bound CLI, with its credential `credential` and its proof `proof`, for a
    /// route of the application. Its commit consumes the challenge of the call, so a call runs once.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The checks of the credential and the proof, and one
    /// commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoIssuer`] with no issuer key. [`Error::Local`] for each refusal of the credential, the proof, or the
    /// call. The errors of [`Auth::slot`] and [`Slot::commit`](super::Slot::commit).
    pub async fn admit_cli(
        &self,
        credential: &[u8],
        proof: &[u8],
        call: &Call,
    ) -> Result<Admitted, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, _, random) = slot.parts();
        let admitted = self
            .verifiers()?
            .cli
            .admit(store, credential, proof, call, now, random)
            .await;
        let (proposal, admission) = match admitted {
            Err(local::Failure::Refused(local::Error::Credential(error)))
                if issuer::unknown(&error) && self.reload_issuer().await? =>
            {
                self.verifiers()?
                    .cli
                    .admit(store, credential, proof, call, now, random)
                    .await?
            }
            admitted => admitted?,
        };
        let receipt = slot.commit(proposal, Plan::default(), now).await?;
        admission
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Restart))
    }
}

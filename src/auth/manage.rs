//! The account operations of an [`Auth`]: the passkeys, the names, invitations, and recovery. Each one that commits
//! takes a driver of the pool, and it releases its artifact, such as an invitation or a session, only after its commit.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::{SecretString, SecretVec};

use super::{Auth, Error, Slot, cli, site_id};
use crate::account::{
    self, Account, Activity, FRESH_MAX, Fresh, INVITATION_BYTES, Invite, Issuer, Link, Name, Recent, Records,
};
use crate::authz;
use crate::cose;
use crate::grant::{Ack, Listed};
use crate::id::{Action, Human, Id, Principal, Resource};
use crate::local::enroll::Device;
use crate::passkey::{self, Decision, Response, UserHandle};
use crate::receipt::{self, Proof};
use crate::recovery::{Code, Methods};
use crate::retire::{self, Retired, Retirement, Retirements};
use crate::session::{Access, Opened, Session};
use crate::store::driver::Plan;
use crate::store::{Journal, Kind, Store};
use crate::time::Reading;
use crate::transition::{Key, Outcome, Proposal, Recovery};

/// The lifetime of an invitation of an [`Auth`]: 24 hours. An invitation is a bearer value that makes an account, so
/// its life is short, and the inviter can send a new one.
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The action that an [`Auth`] asks the policy of invitations to permit at the issue and at the activation of an
/// invitation: `rsauthnz:account.invite`.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn invite_action() -> Id<Action> {
    Id::new("rsauthnz", "account.invite").expect("a valid identifier")
}

/// The resource of [`invite_action`]: `rsauthnz:site`.
///
/// Cost class: [`Parse`](crate::limits::Class::Parse).
#[must_use]
pub fn invite_resource() -> Id<Resource> {
    site_id()
}

/// The most commits of the deletion of an account before the answer of [`Auth::erase_account`].
const PASSES_MAX: usize = 64;

/// The sign-in that permits a passkey of its account.
enum Adds {
    Any(Fresh),
    First(Recent),
}

impl Adds {
    const fn decision(&self) -> Decision<'_> {
        match self {
            Self::Any(fresh) => Decision::Add(fresh, &[]),
            Self::First(recent) => Decision::First(recent, &[]),
        }
    }
}

/// One page of the data that the site holds about an account ([`Auth::export_account`]). It holds no secret and no
/// digest of one.
#[derive(Clone, Debug, Default)]
pub struct AccountExport {
    /// The passkeys, on the first page only.
    pub passkeys: Vec<account::Passkey>,
    /// The provider identities, on the first page only.
    pub links: Vec<Link>,
    /// The connected CLIs, on the first page only.
    pub clis: Vec<Device>,
    /// The sessions that did not end.
    pub sessions: Vec<Session>,
    /// The agents, each with its grant that did not end.
    pub agents: Vec<Listed>,
    /// The activity, the newest first.
    pub activity: Vec<(Key, Activity)>,
    /// The key after which the next page starts, or `None` on the last page.
    pub next: Option<Key>,
}

impl<S: Store + Journal + Clone> Auth<S> {
    /// The parts of the site that hold the records of its accounts.
    pub(super) fn records(&self) -> Records<'_> {
        Records {
            rp: &self.inner.rp,
            sessions: &self.inner.sessions,
            clis: cli::authority(),
            grants: &self.inner.grants,
        }
    }

    /// The passkeys of `account`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One recovery revision and one page of credentials
    /// ([`RelyingParty::passkeys`](crate::passkey::RelyingParty::passkeys)).
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] if a record has no valid form, and [`Error::Store`] if a read fails.
    pub async fn passkeys(&self, account: &Account) -> Result<Vec<account::Passkey>, Error<<S as Store>::Error>> {
        Ok(self.inner.rp.passkeys(&mut self.store(), &account.handle()).await?)
    }

    /// The sign-in of `access` that permits a passkey at `now`.
    fn adds(&self, access: &Access, now: Reading) -> Result<Adds, account::Error> {
        match Fresh::check(access, FRESH_MAX, now) {
            Err(account::Error::Unverified) => Recent::check(access, self.identity_providers(), now).map(Adds::First),
            fresh => fresh.map(Adds::Any),
        }
    }

    /// The options of another passkey of the account of `access`, for
    /// `PublicKeyCredential.parseCreationOptionsFromJSON()`. It needs a fresh user verification, or for the first passkey
    /// a [recent sign-in](Recent) at a provider.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads and the commit of the pending registration.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with [`account::Error::Stale`] for an older sign-in, and [`Error::Passkey`] with
    /// [`passkey::Error::Fresh`] for a sign-in at a provider when the account has a passkey. The errors of [`Auth::slot`]
    /// and [`Slot::commit`].
    pub async fn add_passkey_options(
        &self,
        access: &Access,
        account: &Account,
    ) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let now = self.now();
        let adds = self.adds(access, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let user = account.user();
        let start = self.inner.rp.start(store, &user, adds.decision(), now, random, driver);
        let proposal = start.await?;
        artifact(&mut slot, proposal, now, |bytes| Some(bytes.to_vec())).await
    }

    /// Another passkey of the account of `access`, from `response`, the response of `navigator.credentials.create()`.
    /// The sign-in of [`Self::add_passkey_options`] must still hold at the commit.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The verification of the registration and one commit.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::add_passkey_options`], and [`Error::Passkey`] for each refusal of the registration.
    pub async fn add_passkey(&self, access: &Access, response: &Response) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let adds = self.adds(access, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let registration = self.inner.rp.finish(store, response, now, driver).await?;
        let (proposal, plan) = registration.propose(adds.decision())?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// A new name `name` of the passkey `id` (its credential ID) of the account of `access`. It needs the session only.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of the passkeys and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] with [`passkey::Error::Credential`] if the account has no passkey `id`, and with
    /// [`passkey::Error::Name`] for a name that is not valid. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn rename_passkey(
        &self,
        access: &Access,
        account: &Account,
        id: &[u8],
        name: &str,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let passkey = self.passkey(account, id).await?;
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (_, driver, random) = slot.parts();
        let (proposal, plan) = self.inner.rp.rename(access, &passkey, name, now, random, driver)?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The removal of the passkey `id` of the account of `access`. It needs a fresh user verification. The server never
    /// accepts the passkey again, so the page then tells the provider to forget it (`signalUnknownCredential`).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The read of the passkeys, the reads of the removal, and
    /// one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification. [`Error::Passkey`] with [`passkey::Error::Credential`] if
    /// the account has no passkey `id`, and with each refusal of
    /// [`RelyingParty::remove`](crate::passkey::RelyingParty::remove), such as the last passkey of an account with no
    /// recovery code. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn remove_passkey(
        &self,
        access: &Access,
        account: &Account,
        id: &[u8],
    ) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let removed = self.passkey(account, id).await?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (proposal, plan) = self
            .inner
            .rp
            .remove(store, &fresh, &removed, now, random, driver)
            .await?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The names of the account of `access`: the account name `name` and the display name `display_name`. A new account
    /// name needs a fresh user verification, because the name finds the account at a recovery. A new display name only
    /// needs the session.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of a rename and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification for a new account name. [`Error::Passkey`] with
    /// [`passkey::Error::Taken`] if another account holds `name`, and with [`passkey::Error::Name`] for a display name
    /// that is not valid. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn rename_account(
        &self,
        access: &Access,
        account: &Account,
        name: &Name,
        display_name: &str,
    ) -> Result<(), Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = (account.name() != name)
            .then(|| Fresh::check(access, FRESH_MAX, now))
            .transpose()?;
        let rp = &self.inner.rp;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (proposal, plan) = match &fresh {
            None => rp.set_display_name(access, account, display_name, now, random, driver)?,
            Some(fresh) => {
                rp.rename_account(store, fresh, name, display_name, now, random, driver)
                    .await?
            }
        };
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The activity of the account of `access`, the newest first: the page after `after`, or the first page, of at most
    /// 64 changes, each with its key, and the key after which the next page starts. A site keeps each change for
    /// [`ACTIVITY_LIFETIME`](account::ACTIVITY_LIFETIME).
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One range read of at most 64 records.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] if a record has no valid form, and [`Error::Store`] if the read fails.
    pub async fn activity(
        &self,
        access: &Access,
        after: Option<&Key>,
    ) -> Result<(Vec<(Key, Activity)>, Option<Key>), Error<<S as Store>::Error>> {
        Ok(account::activity(&mut self.store(), access.session().account(), after).await?)
    }

    /// The proof of the change `key` of [`Auth::activity`] of `account`, which its person keeps: a text that the site signs
    /// now. Anybody checks it with the keys of [`Auth::receipt_keys`] ([`Verifier::proof`](receipt::Verifier::proof)).
    /// Nothing records that the person took it.
    ///
    /// Cost class: [`External`](crate::limits::Class::External). One keyed read, and one signature of custody, which takes
    /// the place of one commit in the budget of [`Admission::budget`](super::Admission::budget).
    ///
    /// # Errors
    ///
    /// [`Error::Receipt`] with [`receipt::Error::Unknown`] for no such change of the account. [`Error::Overload`] over the
    /// budget, [`Error::NoIssuer`] for a site with no issuer key, [`Error::Custody`] if the custody refuses the signature,
    /// and [`Error::Store`] if a read fails.
    pub async fn activity_proof(&self, account: &Account, key: &Key) -> Result<String, Error<<S as Store>::Error>> {
        let now = self.now();
        let change = account::change(&mut self.store(), account.account(), key).await;
        let change = change.map_err(Error::Store)?.ok_or(receipt::Error::Unknown)?;
        self.inner.pool.charge(now.estimate()).map_err(|_| Error::Overload)?;
        let signer = &self.signing(now).await?.signer;
        let trusted = signer.trusted().ok_or(Error::Issuer)?;
        let header = Proof::header(self.inner.rp.origin(), account, now.estimate(), &trusted);
        let signature = self.sign(signer, &cose::to_be_signed(&header, &change.data)).await?;
        Ok(Proof::text(&header, &change.data, &signature))
    }

    /// The page after `after`, or the first page, of the data that the site holds about `account`, the account of
    /// `access`. It needs a fresh user verification. The names are those of `account`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of [`Auth::passkeys`],
    /// [`Auth::provider_links`], and [`Auth::clis`] for the first page, and of at most one page of sessions, one page of
    /// agents, and one page of activity ([`Auth::list`], [`Auth::agents`], [`Auth::activity`]).
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification. [`Error::Passkey`] with [`passkey::Error::Credential`] if
    /// `access` is of another account. The errors of the lists.
    pub async fn export_account(
        &self,
        access: &Access,
        account: &Account,
        mut after: Option<&Key>,
    ) -> Result<AccountExport, Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        (fresh.account() == account.account()).ok_or(passkey::Error::Credential)?;
        let mut export = AccountExport::default();
        if after.is_none() {
            export.passkeys = self.passkeys(account).await?;
            export.links = self.provider_links(account).await?;
            export.clis = match self.clis(access).await {
                Err(Error::NoIssuer) => Vec::new(),
                clis => clis?,
            };
        }
        let mut store = self.store();
        let part = after.and_then(Kind::of);
        if !matches!(part, Some(Kind::Grant | Kind::Activity)) {
            let page = self.inner.sessions.list(&mut store, access, after, now).await?;
            (export.sessions, export.next) = (page.sessions, page.next);
            after = None;
        }
        if export.next.is_none() && part != Some(Kind::Activity) {
            let page = self.inner.grants.list(&mut store, access, after, now).await?;
            (export.agents, export.next) = (page.agents, page.next);
            after = None;
        }
        if export.next.is_none() {
            (export.activity, export.next) = self.activity(access, after).await?;
        }
        Ok(export)
    }

    /// The erasure of `account`, the account of `access`. It needs a fresh user verification, and it cannot be undone. Its
    /// first commit ends each passkey, provider link, session, CLI, and agent of the account, and frees its name. The next
    /// commits delete the records of the account before the answer. When one of them fails, the next requests of the site
    /// continue the deletion, on each server. It gives the acknowledgement of the end of the agents ([`Auth::pending`] with
    /// `None`). Show it now, because the person has no session for a later lookup.
    ///
    /// Then tell the provider of the passkeys that the account has none (`signalAllAcceptedCredentials`).
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The commit of [`Records::erase`], one commit of
    /// [`Records::purge`] for each 10 sessions or passkeys, at most 64 before the answer, and the reads of
    /// [`Auth::pending`].
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification, and [`Error::Passkey`] for each refusal of
    /// [`Records::erase`]. The errors of [`Auth::slot`], [`Slot::commit`], and [`Auth::pending`]. After each error, the
    /// account is complete or erased, never a part of it.
    pub async fn erase_account(&self, access: &Access, account: &Account) -> Result<Ack, Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let (proposal, plan) = self.records().erase(store, &fresh, now, random, driver).await?;
        slot.commit(proposal, plan, now).await?;
        for _ in 0..PASSES_MAX {
            let pass = slot.purge(Some(&account.handle()), self.now()).await;
            if !matches!(pass, Ok(true)) {
                break;
            }
        }
        drop(slot);
        self.pending(access, None).await
    }

    /// An invitation of a new account with the name `name`, from the session of `access`. The authorization policy
    /// ([`Builder::authorization`](super::Builder::authorization)) must permit [`invite_action`] on [`invite_resource`].
    /// Only the accepted commit gives the invitation: the base64url text that the link of the recipient holds. The
    /// recipient activates it within [`INVITATION_LIFETIME`], and the activation claims the name.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The decision of the policy, with one read for each step that
    /// reads records, one read of the name, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy. [`Error::Passkey`] with [`passkey::Error::Taken`] if an
    /// account holds `name`, and [`Error::Authorization`] if the policy refuses. The errors of
    /// [`Auth::slot`] and [`Slot::commit`].
    pub async fn invite(&self, access: &Access, name: &Name) -> Result<SecretString, Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let (evidence, action, resource) = (access.session().evidence(), invite_action(), invite_resource());
        let checked = authz::check_stored(&mut self.store(), evidence, &action, &resource, policy, now).await?;
        self.invite_by(Issuer::Person(&checked), name, now).await
    }

    /// An invitation as [`Self::invite`] gives it, from the operator of the site, with no session and no policy: for the
    /// first account of a site with [`SignUp::InvitationOnly`](super::SignUp::InvitationOnly), or for a new administrator
    /// when each one lost access. Call it from the program of the operator, never for a request.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One read of the name, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] with [`passkey::Error::Taken`] if an account holds `name`. The errors of [`Auth::slot`] and
    /// [`Slot::commit`].
    pub async fn operator_invite(&self, name: &Name) -> Result<SecretString, Error<<S as Store>::Error>> {
        let operator = Principal::Workload(site_id());
        self.invite_by(Issuer::Operator(&operator), name, self.now()).await
    }

    /// The accepted invitation of an account with the name `name` by `issuer` at `now`.
    async fn invite_by(
        &self,
        issuer: Issuer<'_>,
        name: &Name,
        now: Reading,
    ) -> Result<SecretString, Error<<S as Store>::Error>> {
        // The activation claims the name. This read only refuses a name that an account holds already.
        let held = self.inner.rp.find(&mut self.store(), name).await?;
        held.is_none().ok_or(passkey::Error::Taken)?;
        let mut slot = self.take(None, now).await?;
        let (_, driver, random) = slot.parts();
        let (recipient, handle) = draft(random);
        let invite = Invite {
            recipient: &recipient,
            handle,
            name,
            display_name: name.as_str(),
            action: &invite_action(),
            resource: &invite_resource(),
            lifetime: INVITATION_LIFETIME,
        };
        let proposal = self.inner.rp.invite(issuer, &invite, now, random, driver)?;
        artifact(&mut slot, proposal, now, |value| {
            let mut text = vec![0; Url.encoded_len(value.len())?];
            let encoded = rscodec::with_dit(|dit| Url.encode_secret(dit, value, &mut text).map(drop));
            encoded.ok()?.ok()?;
            Some(SecretString::from_string(String::from_utf8(text).ok()?))
        })
        .await
    }

    /// The retirement of `retirement` by the person of `access`, with a fresh user verification: the authorization
    /// policy must permit the person [`retire::action`] on [`invite_resource`], the site. The commit writes the
    /// retired set of the site. Each passkey, session, CLI, and agent request of the site that depends only on the
    /// retired primitive then refuses at its next check, and the registration options no longer offer it. A retirement
    /// only removes authority, and it cannot be undone.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One policy decision, with one read for each step that reads
    /// records, one keyed lookup, and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::NoPolicy`] with no authorization policy, [`Error::Account`] with no fresh user verification, and
    /// [`Error::Authorization`] if the policy does not permit the person. [`Error::Retire`] for a primitive that the
    /// site retired already, or a time of compromise in the future. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn retire(&self, access: &Access, retirement: Retirement) -> Result<(), Error<<S as Store>::Error>> {
        let policy = &*self.authorization().await?;
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let evidence = access.session().evidence();
        let (action, resource) = (retire::action(), invite_resource());
        let checked = authz::check_stored(&mut self.store(), evidence, &action, &resource, policy, now).await?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let retirements = Retirements::new(self.inner.rp.authority.clone(), self.inner.limits);
        let (mut proposal, plan) = retirements
            .retire(store, &checked, retirement, now, random, driver)
            .await?;
        fresh.gate(&mut proposal)?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// The retired set of the site, for the account page and the page of the operator.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed lookup.
    ///
    /// # Errors
    ///
    /// [`Error::Retire`] for a record with no valid form, and [`Error::Store`] if the read fails.
    pub async fn retired(&self) -> Result<Retired, Error<<S as Store>::Error>> {
        let retirements = Retirements::new(self.inner.rp.authority.clone(), self.inner.limits);
        Ok(retirements.read(&mut self.store()).await?)
    }

    /// The options of the activation of the invitation with the text `value`, with the names of its recipient, for
    /// `PublicKeyCredential.parseCreationOptionsFromJSON()`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The reads of
    /// [`RelyingParty::activation_options`](crate::passkey::RelyingParty::activation_options).
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] with [`passkey::Error::Invitation`] for a value that is not an open invitation.
    /// [`Error::Fork`] in a copy of the process that a fork made.
    pub async fn activation_options(&self, value: &str) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let mut bytes = [0; INVITATION_BYTES];
        let exact = Url.decoded_len(value.as_bytes()) == Ok(INVITATION_BYTES);
        (exact && Url.decode(value.as_bytes(), &mut bytes).is_ok()).ok_or(passkey::Error::Invitation)?;
        let mut random = self.random()?;
        let options = self
            .inner
            .rp
            .activation_options(&mut self.store(), &bytes, self.now(), &mut random)
            .await?;
        Ok(options)
    }

    /// The activation of an invitation with `response`: the first passkey of its account and the name of its
    /// recipient, in one commit that consumes the invitation. The authorization policy must still permit the action of a
    /// person who issued it. Then the recipient signs in.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The verification of the registration and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] for each refusal of [`RelyingParty::activate`](crate::passkey::RelyingParty::activate), such as
    /// [`passkey::Error::Issuer`] when the policy no longer permits it. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn activate(&self, response: &Response) -> Result<(), Error<<S as Store>::Error>> {
        let policy = match self.authorization().await {
            Err(Error::NoPolicy) => None,
            policy => Some(policy?),
        };
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, _) = slot.parts();
        let activate = self.inner.rp.activate(store, response, policy.as_deref(), now, driver);
        let activation = activate.await?;
        let (proposal, plan) = activation.propose(&[])?;
        slot.commit(proposal, plan, now).await?;
        Ok(())
    }

    /// A new recovery code of the account of `access`, which ends the earlier one. It needs a fresh user verification.
    /// Only the accepted commit gives the text of the code; show it to the person once.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The reads of the code and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Account`] with no fresh user verification. [`Error::Outcome`] with [`Recovery::Restart`] when a lost
    /// reply leaves a receipt with no code: ask for a new code. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn recovery_code(
        &self,
        access: &Access,
        account: &Account,
    ) -> Result<SecretString, Error<<S as Store>::Error>> {
        let now = self.now();
        let fresh = Fresh::check(access, FRESH_MAX, now)?;
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let proposal = self
            .inner
            .rp
            .recovery_code(store, &fresh, &account.handle(), now, random, driver)
            .await?;
        artifact(&mut slot, proposal, now, secret_text).await
    }

    /// The options of a recovery of the account with the name `name`, with its recovery code `code`, for
    /// `PublicKeyCredential.parseCreationOptionsFromJSON()`.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). The read of the name and the reads of
    /// [`RelyingParty::recovery_options`](crate::passkey::RelyingParty::recovery_options).
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] with [`passkey::Error::Account`] if no account has the name, and with
    /// [`passkey::Error::Code`] for a code that is not the code of the account. [`Error::Fork`] in a copy of the
    /// process that a fork made.
    pub async fn recovery_options(&self, name: &Name, code: &Code) -> Result<Vec<u8>, Error<<S as Store>::Error>> {
        let mut store = self.store();
        let account = self.inner.rp.find(&mut store, name).await?;
        let account = account.ok_or(passkey::Error::Account)?;
        let mut random = self.random()?;
        let options = self
            .inner
            .rp
            .recovery_options(&mut store, &account.user(), code, self.now(), &mut random)
            .await?;
        Ok(options)
    }

    /// A recovery with `response`: one commit consumes the code, writes the new passkey, ends each other passkey and
    /// each session of the account, and opens a new session. Only the accepted commit gives the session. Offer a new
    /// recovery code at once: the recovery consumed the old one.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). The verification of the registration and one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Passkey`] for each refusal of the recovery. [`Error::Outcome`] with [`Recovery::Lookup`] when the
    /// outcome stays unknown: no session. The errors of [`Auth::slot`] and [`Slot::commit`].
    pub async fn recover(&self, response: &Response) -> Result<Opened, Error<<S as Store>::Error>> {
        let now = self.now();
        let mut slot = self.take(None, now).await?;
        let (store, driver, random) = slot.parts();
        let attempt = self
            .inner
            .rp
            .recover(store, response, &self.inner.sessions, Methods::End, now, random, driver)
            .await?;
        let (proposal, plan, opening) = attempt.propose(&[])?;
        let receipt = slot.commit(proposal, plan, now).await?;
        opening
            .release(&Outcome::Accepted(receipt))
            .ok_or(Error::Outcome(Recovery::Lookup))
    }

    /// The passkey `id` of `account`.
    async fn passkey(&self, account: &Account, id: &[u8]) -> Result<account::Passkey, Error<<S as Store>::Error>> {
        let passkeys = self.passkeys(account).await?;
        let passkey = passkeys.into_iter().find(|passkey| passkey.credential().id() == id);
        Ok(passkey.ok_or(passkey::Error::Credential)?)
    }
}

/// The identifier and the user handle of a new account, both random, so two servers never draw one. Only the committed
/// sign-up or activation claims its name.
pub(super) fn draft(random: &mut rscrypto::ChaCha20Rng) -> (Id<Human>, UserHandle) {
    let account = Id::new(
        "rsauthnz",
        &alloc::format!("account-{:016x}{:016x}", random.next_u64(), random.next_u64()),
    )
    .expect("a valid identifier");
    (account, UserHandle::random(random))
}

/// A copy of the secret `bytes` in its owner, which clears it, or `None` if the allocation fails.
pub(super) fn secret(bytes: &[u8]) -> Option<SecretVec> {
    let filled = SecretVec::try_fill_with(bytes.len(), |out| {
        out.copy_from_slice(bytes);
        Ok::<_, !>(())
    });
    filled.ok()
}

/// A copy of the secret text `bytes` in its owner, which clears it.
pub(super) fn secret_text(bytes: &[u8]) -> Option<SecretString> {
    let text = core::str::from_utf8(bytes).ok()?;
    Some(SecretString::from_string(String::from(text)))
}

/// Commits `proposal` on `slot`, and gives `take` of the artifact of its receipt: creation options, an invitation, or
/// the text of a recovery code. `take` puts a secret straight into its owner, which clears it. A receipt after a lost reply
/// has no artifact, so the client starts again.
pub(super) async fn artifact<S: Store + Journal + Clone, T>(
    slot: &mut Slot<'_, S>,
    (proposal, plan): (Proposal, Plan),
    now: Reading,
    take: impl FnOnce(&[u8]) -> Option<T>,
) -> Result<T, Error<<S as Store>::Error>> {
    let receipt = slot.commit(proposal, plan, now).await?;
    receipt
        .artifact()
        .and_then(take)
        .ok_or(Error::Outcome(Recovery::Restart))
}

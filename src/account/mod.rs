//! Accounts: invitations, the passkeys of an account, and the gate of a fresh user verification.
//!
//! An invitation lets one recipient activate one account. [`RelyingParty::invite`] checks the authority of the issuer
//! with the policy of the application, and it proposes the invitation record. Only the accepted commit releases the
//! invitation value: [`INVITATION_BYTES`] random bytes, such as in the link that the issuer sends. The store keeps only
//! a digest of the value, so a read of the store gives no usable invitation.
//!
//! The invitation is the registration ceremony of its activation:
//!
//! 1. [`RelyingParty::activation_options`] reads the invitation and gives the options of the first passkey of the
//!    recipient. It writes nothing: the challenge holds the invitation key and its time under an HMAC-SHA256 tag of
//!    the key of the relying party.
//! 2. [`RelyingParty::activate`] checks the response, the recipient, and the current authority of the issuer. Its
//!    commit consumes the invitation and writes the passkey. The plan names the passkey as a sign-in method of the
//!    account, so a restore completes an activation that a crash left in doubt.
//!
//! A sensitive change needs a fresh user verification ([`Fresh`]): the evidence of the session has user
//! verification, and it is at most [`FRESH_MAX`] old at the commit. The sensitive changes are an additional passkey
//! ([`Decision::Add`](crate::passkey::Decision::Add)), the removal of a passkey ([`RelyingParty::remove`]), a new
//! recovery code ([`RelyingParty::recovery_code`]), the approval of a CLI
//! ([`local::Authority::approve`](crate::local::Authority::approve)), the end of another session of the account
//! ([`Revoker::Fresh`](crate::session::Revoker::Fresh)), the link and the unlink of a provider identity
//! ([`RelyingParty::link`], [`RelyingParty::unlink`]), and the erasure of the account ([`Records::erase`]). A rename of a
//! passkey needs only the session of the account ([`RelyingParty::rename`]).
//!
//! A sign-in at some providers states no user verification. When it is [`Recent`], it permits only the first passkey of an
//! account that has none ([`Decision::First`](crate::passkey::Decision::First)).
//!
//! The example asks for the options of an activation on the memory binding of `rsauthnz-conformance`. A value that
//! is not an open invitation refuses after one keyed read. An issue needs the evidence of a signed-in issuer, and a
//! finish needs a browser and an authenticator.
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use core::time::Duration;
//!
//! use rsauthnz::account::INVITATION_BYTES;
//! use rsauthnz::id::Id;
//! use rsauthnz::limits::Limits;
//! use rsauthnz::passkey::{Error, Failure, Keys, RelyingParty};
//! use rsauthnz::store::driver::Driver;
//! use rsauthnz::store::{Profile, Store};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//!
//! /// The output of a future of the memory binding, which is ready at its first poll.
//! fn ready<T>(future: impl Future<Output = T>) -> T {
//!     let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
//!         unreachable!("the memory binding does no I/O");
//!     };
//!     output
//! }
//!
//! let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let mut memory = Memory::new(Schedule::None);
//! let mut random = rsauthnz::random::system();
//! let mut driver = Driver::new(Profile::new(memory.declaration())?, Limits::default(), &mut random)?;
//! driver.start(now);
//! ready(driver.run(&mut memory))?;
//! let keys = Keys { challenges: [3; 32], names: [4; 32] };
//! let rp = RelyingParty::new(Id::new("acme", "auth")?, "app.example", "https://app.example", "Acme", keys, Limits::default())?;
//!
//! // Bob opens the link of an invitation with a value that the store does not hold.
//! let refused = ready(rp.activation_options(&mut memory, &[1; INVITATION_BYTES], now, &mut random));
//! assert!(matches!(refused, Err(Failure::Refused(Error::Invitation))));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

mod activity;
mod directory;
mod erasure;
pub(crate) mod generation;
mod link;

pub use activity::{ACTIVITY_LIFETIME, Activity};
pub(crate) use activity::{change, list as activity, note};
pub use directory::{ACCOUNT_NAME_BYTES_MAX, Account, Name};
pub use erasure::{ENDS_MAX, Records};
pub use link::{LINKS_MAX, Link};

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;

use rscrypto::ChaCha20Rng;

use crate::authz::{self, Policy};
use crate::cbor::{self, Value};
use crate::client::Client;
use crate::crypto;
use crate::id::{Action, AuthorityVersion, Human, Id, Principal, Resource};
use crate::oidc;
use crate::passkey::{self, Credential, Failure, RelyingParty, Response, User, UserHandle};
use crate::session::{Access, Generation};
use crate::store::driver::{Driver, Plan};
use crate::store::journal::Role;
use crate::store::{Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Cause, Dependency, Key, OperationId, Prepared, Proposal, Recover, Recovery};

/// The most time from the user verification of a session to the commit of a sensitive change: 300 seconds. An
/// application can only make it shorter ([`Fresh::check`]).
pub const FRESH_MAX: Duration = Duration::from_secs(300);

/// The lifetime of the removal mark of a passkey: 400 days. Until it ends, a sign-in with the removed passkey answers
/// [`Recovery::Forget`], so a provider that no Signals call reached at the removal forgets it. After it, the sign-in
/// refuses, and the `signalAllAcceptedCredentials` call of the next sign-in hides the passkey.
pub const REMOVAL_MARK_LIFETIME: Duration = Duration::from_secs(400 * 24 * 60 * 60);

/// The longest lifetime of an invitation: 7 days.
pub const INVITATION_LIFETIME_MAX: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The bytes of an invitation value: 32 random bytes.
pub const INVITATION_BYTES: usize = 32;

/// The record form of an invitation, and the domain of the digest of its value.
const INVITATION_FORM: &str = "rsauthnz.invitation.2";

/// The record form of a removal mark.
const REMOVAL_FORM: &str = "rsauthnz.passkey.removal.1";

/// The domain of the tag of an activation challenge, and of the operation identity of an activation.
const ACTIVATION_FORM: &str = "rsauthnz.passkey.activation.1";

/// The audit actions.
const INVITE: &str = "invitation.issue";
const ACTIVATE: &str = "invitation.activate";
const RENAME: &str = "passkey.rename";
const REMOVE: &str = "passkey.remove";

/// A fresh user verification of a signed-in account: a session whose evidence has user verification and is at most
/// [`FRESH_MAX`] old. A fresh verification is a sign-in that replaces the session: a passkey sign-in
/// ([`SignIn::open`](crate::passkey::SignIn::open) with the current session), or a provider sign-in whose start asked
/// for a `max_age` of at most [`FRESH_MAX`] ([`RelyingParty::provider_sign_in`]). A sensitive change takes it: its
/// commit reads the session at its version, so a revocation or a renewal of the session conflicts, and its deadline is
/// the end of the verification.
#[derive(Clone, Debug)]
pub struct Fresh {
    pub(crate) epoch: generation::Epoch,
    session: Key,
    version: AuthorityVersion,
    account: Id<Human>,
    client: Client,
    deadline: Duration,
}

impl Fresh {
    /// Checks that `access`, the session of a request, has a fresh user verification at `now`: its evidence has user
    /// verification, and its earliest time is less than `max_age` before the latest time of `now`. `max_age` is at most
    /// [`FRESH_MAX`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Unverified`] if the evidence has no user verification, and [`Error::Stale`] if it is older than `max_age`:
    /// verify the user again. [`Error::Replaced`] if `access` holds the replaced generation. [`Error::Window`] if
    /// `max_age` is longer than [`FRESH_MAX`], and [`Error::Time`] if a reading has no bound.
    pub fn check(access: &Access, max_age: Duration, now: Reading) -> Result<Self, Error> {
        (max_age <= FRESH_MAX).ok_or(Error::Window)?;
        access.session().evidence().user_verified().ok_or(Error::Unverified)?;
        Self::within(access, max_age, now)
    }

    /// The session of `access`, if its sign-in is less than `max_age` before `now`.
    fn within(access: &Access, max_age: Duration, now: Reading) -> Result<Self, Error> {
        (access.generation() == Generation::Current).ok_or(Error::Replaced)?;
        let session = access.session();
        let signed_in = session.evidence().time().earliest()?;
        let deadline = signed_in
            .checked_add(max_age)
            .ok_or(TimeError::Overflow)?
            .min(session.end());
        (now.latest()? < deadline).ok_or(Error::Stale)?;
        Ok(Self {
            epoch: session.epoch.clone(),
            session: session.key().clone(),
            version: session.version().clone(),
            account: session.account().clone(),
            client: session.client(),
            deadline,
        })
    }

    /// The account of the verification.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The end of the verification, as the time since the Unix epoch: the earliest of its time plus the maximum age,
    /// and the end of its session. A commit at or after it refuses.
    #[must_use]
    pub const fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Requires the session, its account revision, and the verification deadline in the commit of `proposal`.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// Returns [`transition::Error`] if the dependencies exceed the proposal limits or conflict.
    pub fn gate(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.read(self.epoch.dependency())?;
        proposal.read(Dependency::Version(self.session.clone(), self.version.clone()))?;
        proposal.until(self.deadline);
        proposal.client = Some(self.client);
        Ok(())
    }
}

/// A sign-in in a browser at a provider, at most [`FRESH_MAX`] ago. Its provider can sign a person in with no user
/// verification, so it permits only the first passkey of an account that has none
/// ([`Decision::First`](crate::passkey::Decision::First)). Its deadline and its reads are those of a [`Fresh`].
#[derive(Clone, Debug)]
pub struct Recent(pub(crate) Fresh);

impl Recent {
    /// Checks that a client of `issuers`, the configured issuers of the site ([`oidc::RelyingParty::issuers`]), opened the
    /// session of `access` less than [`FRESH_MAX`] before the latest time of `now`. A public client does not count: it can
    /// sign in on a device, and another person can start that sign-in.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] for an older sign-in, and for a session that no such client opened: sign in at the provider again.
    /// [`Error::Replaced`] and [`Error::Time`] as for [`Fresh::check`].
    pub fn check(access: &Access, issuers: &[oidc::Issuer], now: Reading) -> Result<Self, Error> {
        let issuer = access.session().issuer(issuers);
        issuer.is_some_and(|issuer| !issuer.public()).ok_or(Error::Stale)?;
        Fresh::within(access, FRESH_MAX, now).map(Self)
    }
}

/// Who issues an invitation ([`RelyingParty::invite`]).
#[derive(Clone, Copy, Debug)]
pub enum Issuer<'a> {
    /// A person with the scope of the action of the invitation on its resource ([`authz::check`] or
    /// [`authz::check_stored`]). The policy decides it at the issue and again at the activation.
    Person(&'a authz::Checked),
    /// The operator of the site, whom the audit names. No policy decides it, so no request can reach it.
    Operator(&'a Principal),
}

/// The invitation of [`RelyingParty::invite`].
#[derive(Clone, Copy, Debug)]
pub struct Invite<'a> {
    /// The account that the invitation activates.
    pub recipient: &'a Id<Human>,
    /// The user handle of the account, which each passkey of the account has. Draw it for a new account.
    pub handle: UserHandle,
    /// The name of the account, which its activation claims.
    pub name: &'a Name,
    /// The display name of the account, with 1 to [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX) bytes.
    pub display_name: &'a str,
    /// The action of the issuer, such as `acme:team.invite`. The policy must permit it on `resource` at the issue and at
    /// the activation.
    pub action: &'a Id<Action>,
    /// The resource of the action, such as the team that the recipient joins.
    pub resource: &'a Id<Resource>,
    /// The time from the issue to the end of the invitation: more than zero, and at most
    /// [`INVITATION_LIFETIME_MAX`].
    pub lifetime: Duration,
}

/// A checked activation that waits for the decision of the application: the account, its first passkey, the action of
/// the issuer, and the commit that [`RelyingParty::activate`] made.
pub struct Activation {
    account: Id<Human>,
    credential: Credential,
    action: Id<Action>,
    resource: Id<Resource>,
    proposal: Proposal,
    plan: Plan,
}

impl Activation {
    /// The account that the invitation activates.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The first passkey of the account.
    #[must_use]
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }

    /// The action of the issuer of the invitation.
    #[must_use]
    pub const fn action(&self) -> &Id<Action> {
        &self.action
    }

    /// The resource of the action of the issuer, such as the team that the recipient joins.
    #[must_use]
    pub const fn resource(&self) -> &Id<Resource> {
        &self.resource
    }

    /// The commit of the activation, with the reads of `decision`, the decision of the application, such as the state
    /// of the account in the records of the application. Submit the proposal with the plan. After a lost response,
    /// look up the operation of the proposal.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Transition`] if `decision` reads a record of the activation with another result, or reads more records
    /// than the limits permit.
    pub fn propose(mut self, decision: &[Dependency]) -> Result<(Proposal, Plan), passkey::Error> {
        passkey::decide(&mut self.proposal, decision)?;
        Ok((self.proposal, self.plan))
    }
}

impl fmt::Debug for Activation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Activation")
            .field("account", &self.account)
            .field("credential", &self.credential)
            .field("action", &self.action)
            .field("resource", &self.resource)
            .finish_non_exhaustive()
    }
}

/// A passkey of an account as the store holds it ([`RelyingParty::passkeys`]).
#[derive(Clone, Debug)]
pub struct Passkey {
    key: Key,
    version: AuthorityVersion,
    account: Id<Human>,
    handle: UserHandle,
    credential: Credential,
}

impl Passkey {
    /// The key of the credential record.
    #[must_use]
    pub const fn key(&self) -> &Key {
        &self.key
    }

    /// The account of the passkey.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        &self.account
    }

    /// The credential: its ID, its algorithm, its counter, its backup state, and its name.
    #[must_use]
    pub const fn credential(&self) -> &Credential {
        &self.credential
    }
}

/// A credential record of the passkeys of one account, with its record.
pub(crate) struct Stored {
    pub(crate) passkey: Passkey,
    pub(crate) record: Record,
}

impl RelyingParty {
    /// Proposes an invitation of `invite` by `issuer`. The commit reads the scope of a person ([`authz::Checked::gate`])
    /// and writes the invitation record, which ends after the lifetime, and only the accepted commit releases the
    /// invitation value as the artifact of the receipt. The operation identity is new: after a lost
    /// response, issue again, because the receipt of a lookup has no artifact, and the earlier invitation ends unused.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Lifetime`] for a lifetime that is zero or longer than [`INVITATION_LIFETIME_MAX`],
    /// [`passkey::Error::Name`] for a display name that is empty, too long, or fails the [text check](crate::text::check), and
    /// [`passkey::Error::Authorization`] with [`authz::Refusal::Scope`] for a scope of another action or resource.
    /// [`passkey::Error::Time`] if the end overflows,
    /// [`passkey::Error::Driver`] if the driver does not serve, and [`passkey::Error::Transition`] for the proposal.
    pub fn invite(
        &self,
        issuer: Issuer<'_>,
        invite: &Invite<'_>,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), passkey::Error> {
        (!invite.lifetime.is_zero() && invite.lifetime <= INVITATION_LIFETIME_MAX).ok_or(passkey::Error::Lifetime)?;
        passkey::name_valid(invite.display_name)?;
        let (actor, checked) = match issuer {
            Issuer::Person(checked) => (checked.evidence().subject(), Some(checked)),
            Issuer::Operator(operator) => (operator, None),
        };
        let scope = checked
            .map(authz::Checked::permit)
            .is_none_or(|permit| permit.action == *invite.action && permit.resource == *invite.resource);
        scope.ok_or(passkey::Error::Authorization(authz::Refusal::Scope))?;
        let mut value = vec![0; INVITATION_BYTES];
        random.fill_bytes(&mut value);
        let key = self.invitation_key(&value);
        let end = now.estimate().checked_add(invite.lifetime).ok_or(TimeError::Overflow)?;
        let request = Value::Array(vec![
            invite.recipient.to_cbor(),
            invite.action.to_cbor(),
            invite.resource.to_cbor(),
        ]);
        let mut proposal = self.proposal_by(OperationId::random(random), actor.clone(), INVITE, &request, now)?;
        checked.map_or(Ok(()), |checked| checked.gate(&mut proposal))?;
        let version = self.version(driver.allocate()?);
        let data = cbor::form([
            Value::Text(INVITATION_FORM),
            invite.recipient.to_cbor(),
            Value::Bytes(&invite.handle.to_bytes()),
            checked.map_or(Value::Null, |_| actor.to_cbor()),
            invite.action.to_cbor(),
            invite.resource.to_cbor(),
            Value::Text(invite.name.as_str()),
            Value::Text(invite.display_name),
        ]);
        proposal.write(key.clone(), None, version.clone(), Some(end), data)?;
        proposal.prepare(Prepared::new(value, key, version))?;
        Ok((proposal, Plan::default()))
    }

    /// The options of the first passkey of the recipient of the invitation with the value `value`, with the names of the
    /// invitation:
    /// `PublicKeyCredentialCreationOptionsJSON`, for `PublicKeyCredential.parseCreationOptionsFromJSON()`. The options
    /// require what the options of a registration require, and they exclude no credential. The start writes nothing:
    /// the challenge holds the invitation key and the earliest time of `now` under an HMAC-SHA256 tag of the key of the
    /// relying party. It serves for [`REGISTRATION_LIFETIME`](crate::passkey::REGISTRATION_LIFETIME) from that time,
    /// and the activation consumes the invitation, so it serves one activation.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One invitation lookup, one account revision lookup, and one page of up to
    /// [`CREDENTIALS_MAX`](crate::passkey::CREDENTIALS_MAX) credential records.
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Invitation`] if the store has no open invitation with the value, also after its end or its activation.
    /// [`passkey::Error::Activated`] if the account has a passkey: an authenticator would replace it. [`passkey::Error::Taken`]
    /// if another account holds the name of the invitation. [`passkey::Error::Record`] if a record has no valid form, and
    /// [`passkey::Error::Time`] if `now` has no bound. [`passkey::Error::Dit`] if this build on this CPU cannot encode the
    /// challenge with data-independent timing. [`Failure::Store`] if a read fails.
    pub async fn activation_options<S: Store>(
        &self,
        store: &mut S,
        value: &[u8],
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<Vec<u8>, Failure<S::Error>> {
        (value.len() == INVITATION_BYTES).ok_or(passkey::Error::Invitation)?;
        let key = self.invitation_key(value);
        let (_, invitation) = self.invitation(store, &key, now).await?;
        let epoch = self.epoch(store, &invitation.handle).await?;
        self.unregistered(store, &epoch).await?;
        self.free(store, &invitation.name).await?;
        let retired = self.retired(store).await?;
        let challenge = self.bound_challenge(ACTIVATION_FORM, &key.as_bytes()[1..], now, random)?;
        Ok(self.options(&invitation.user(), &challenge, &[], &retired)?)
    }

    /// Checks the registration `response` of an activation, and gives the [`Activation`] of the recipient of its
    /// invitation. The check
    /// refuses a challenge that the key of the relying party did not make, or that is older than
    /// [`REGISTRATION_LIFETIME`](crate::passkey::REGISTRATION_LIFETIME), before any read. Then it reads the invitation of
    /// the challenge, checks that the recipient has no passkey, and checks the response as
    /// [`Self::verify`] does. `policy` must still permit the action of a person who issued it: its permit, and its policy
    /// version, are a read of the commit. With no policy, only an invitation of the operator serves.
    ///
    /// The commit consumes the invitation, writes the credential record of the first passkey of the account, and claims
    /// the name of the invitation for the account. Its plan names the passkey as a sign-in method and the name records
    /// as anchors, so a restore completes an activation that a crash left in doubt.
    /// The operation identity is a digest of the invitation and the credential key, so the same response again gets
    /// the receipt of the first commit, and two passkeys for one invitation are two operations that the read of the
    /// invitation orders: one commits, and the other conflicts. The deadline is the earliest of the end of the
    /// challenge, of the invitation, and of the permit of the issuer.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Registration verification, the invitation, both revisions, and one passkey page.
    /// The application supplies `policy`, and each step of its decision that reads records is one more read. The commit
    /// reads each of these records.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::verify`]. [`passkey::Error::Challenge`] if the challenge is not an activation challenge of the key,
    /// or it ended. [`passkey::Error::Invitation`] if the store has no open invitation of the challenge, also after its end or
    /// its activation. [`passkey::Error::Activated`] if the account has a passkey. [`passkey::Error::Issuer`] if the current policy does not permit the action of the issuer.
    /// [`passkey::Error::Authorization`] with [`authz::Refusal::Undecided`] for a decision over the bounds of its steps.
    /// [`passkey::Error::Record`] if a record has no valid form, [`passkey::Error::Time`] if `now` has no bound, [`passkey::Error::Driver`] if the
    /// driver does not serve, and [`passkey::Error::Transition`] for the proposal. [`Failure::Store`] if a read fails.
    pub async fn activate<S: Store>(
        &self,
        store: &mut S,
        response: &Response,
        policy: Option<&(impl Policy + ?Sized)>,
        now: Reading,
        driver: &mut Driver,
    ) -> Result<Activation, Failure<S::Error>> {
        let challenge = response.challenge();
        let (bound, expires) = self.bound_end(ACTIVATION_FORM, challenge, 32, now)?;
        let key = Kind::Invitation.key(bound).expect("a key of 33 bytes is valid");
        let (record, invitation) = self.invitation(store, &key, now).await?;
        let end = record.end.ok_or(passkey::Error::Record)?;
        let recipient = &invitation.recipient;
        let epoch = self.epoch(store, &invitation.handle).await?;
        let enrollments = epoch.enrollments(store).await?;
        self.unregistered(store, &epoch).await?;
        if let Some(dead) = self.free(store, &invitation.name).await? {
            driver.observe(&dead);
        }
        let mut credential = self.verify(response, challenge)?;
        credential.made(now);
        let retired = self.retired(store).await?;
        let (mut permitted, mut reads) = (end, Vec::new());
        if let Some(issuer) = &invitation.issuer {
            let request = authz::Request {
                principal: issuer,
                action: &invitation.action,
                resource: &invitation.resource,
            };
            let policy = policy.ok_or(passkey::Error::Issuer)?;
            let (decision, read) = authz::decide(store, policy, &request).await?;
            let latest = now.latest()?;
            permitted = decision.valid(&request, latest).ok_or(passkey::Error::Issuer)?.expires;
            reads.push(Dependency::Policy(decision.version.clone()));
            reads.extend(authz::dependencies(&read));
        }

        let credential_key = epoch.credential(credential.id());
        let data = credential.record(recipient, &invitation.handle);
        let id = crypto::sha256_parts(&[ACTIVATION_FORM.as_bytes(), key.as_bytes(), credential_key.as_bytes()]);
        let operation = OperationId::new(&id).expect("32 bytes are a valid operation identity");
        let request = Value::Array(vec![Value::Bytes(key.as_bytes()), Value::Bytes(&data)]);
        let mut proposal = self.proposal(operation, recipient, ACTIVATE, &request, now)?;
        proposal.read(epoch.dependency())?;
        proposal.end(key, record.version)?;
        reads.into_iter().try_for_each(|read| proposal.read(read))?;
        proposal.until(expires.min(end).min(permitted));
        let mut plan = Plan::default();
        let passkey = (recipient, &invitation.handle, &credential);
        let record = (credential_key, data);
        let version = self.enroll(passkey, record, &retired, &mut proposal, &mut plan, driver)?;
        self.claim(&invitation.user(), &version, &mut proposal, &mut plan)?;
        let role = Role::AccountState;
        enrollments.write(recipient, role, version, Box::default(), &mut proposal, &mut plan)?;
        Ok(Activation {
            account: invitation.recipient,
            credential,
            action: invitation.action,
            resource: invitation.resource,
            proposal,
            plan,
        })
    }

    /// Lists the current passkeys of the account with user handle `handle`, in key order.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One recovery revision and one page of up to [`CREDENTIALS_MAX`](crate::passkey::CREDENTIALS_MAX) credentials.
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Record`] if a record has no valid form. [`Failure::Store`] if the read fails.
    pub async fn passkeys<S: Store>(
        &self,
        store: &mut S,
        handle: &UserHandle,
    ) -> Result<Vec<Passkey>, Failure<S::Error>> {
        let epoch = self.epoch(store, handle).await?;
        let stored = self.stored(store, &epoch).await?;
        Ok(stored.into_iter().map(|stored| stored.passkey).collect())
    }

    /// Proposes the name `name` of `passkey`, a passkey of the account of `access`, such as "Work laptop". The commit
    /// reads the session and the credential record at their versions, so a change of either one conflicts: read the
    /// passkeys again. A rename is not a sensitive change, so it needs no fresh user verification. Add the reads of the
    /// decision of the application to the proposal before the submission.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Name`] if `name` is empty, longer than [`NAME_BYTES_MAX`](crate::passkey::NAME_BYTES_MAX), or
    /// fails the [text check](crate::text::check), and [`passkey::Error::Credential`] if the passkey is of another account. [`passkey::Error::Driver`] if the driver does not serve, and
    /// [`passkey::Error::Transition`] for the proposal.
    pub fn rename(
        &self,
        access: &Access,
        passkey: &Passkey,
        name: &str,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), passkey::Error> {
        passkey::name_valid(name)?;
        let session = access.session();
        (*session.account() == passkey.account
            && session.epoch.scope == self.scope(&passkey.handle)
            && session.epoch.credential(passkey.credential.id()) == passkey.key)
            .ok_or(passkey::Error::Credential)?;
        let tag = self.tag(RENAME, name.as_bytes());
        let request = Value::Array(vec![Value::Bytes(passkey.key.as_bytes()), Value::Bytes(&tag)]);
        let mut proposal = self.proposal(OperationId::random(random), &passkey.account, RENAME, &request, now)?;
        access.gate(&mut proposal)?;
        let mut credential = passkey.credential.clone();
        credential.name = name.into();
        let version = self.version(driver.allocate_after(Some(&passkey.version))?);
        proposal.write(
            passkey.key.clone(),
            Some(&passkey.version),
            version,
            None,
            credential.record(&passkey.account, &passkey.handle),
        )?;
        Ok((proposal, Plan::default()))
    }

    /// Proposes the removal of `passkey`, a listed passkey of the account ([`Self::passkeys`]), after a fresh user
    /// verification of the account. The commit ends the credential record, and it reads another sign-in method of the
    /// account at its version, a passkey or a provider link ([`Self::links`]), so the account keeps one, also when two
    /// removals run at once. Its plan holds each sign-in method of the account, so the commit driver refuses the removal
    /// of the last one that the restore journal records as live. A recovery value is no sign-in method. Add the reads of
    /// the decision of the application to the proposal before the submission.
    ///
    /// The commit also writes the removal mark of the passkey ([`Kind::Removal`]), which ends after
    /// [`REMOVAL_MARK_LIFETIME`]. Until then, a sign-in with the passkey refuses with [`passkey::Error::Removed`], whose
    /// recovery is [`Recovery::Forget`], and no registration writes the passkey again.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One range read of at most
    /// [`CREDENTIALS_MAX`](crate::passkey::CREDENTIALS_MAX) credential records and one of at most [`LINKS_MAX`] links.
    ///
    /// # Errors
    ///
    /// [`passkey::Error::Credential`] if the store holds `passkey` for no account or for another account than the one of
    /// `fresh`, and [`passkey::Error::Transition`]
    /// with [`transition::Error::LastAnchor`] if it is the last sign-in method of the account. [`passkey::Error::Record`] if a record
    /// has no valid form, [`passkey::Error::Time`] if the end of the mark overflows, [`passkey::Error::Driver`] if the
    /// driver does not serve, and [`passkey::Error::Transition`] for the proposal. [`Failure::Store`] if the read fails.
    pub async fn remove<S: Store>(
        &self,
        store: &mut S,
        fresh: &Fresh,
        passkey: &Passkey,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan), Failure<S::Error>> {
        (fresh.epoch.scope == self.scope(&passkey.handle) && passkey.account == fresh.account)
            .ok_or(passkey::Error::Credential)?;
        let held = self.methods(store, &fresh.epoch, &fresh.account).await?;
        let target = held
            .iter()
            .find(|anchor| anchor.key == passkey.key)
            .ok_or(passkey::Error::Credential)?;
        let survivor = held
            .iter()
            .find(|anchor| anchor.key != passkey.key)
            .ok_or(passkey::Error::Transition(transition::Error::LastAnchor))?;
        let request = Value::Bytes(passkey.key.as_bytes());
        let mut proposal = self.proposal(OperationId::random(random), &fresh.account, REMOVE, &request, now)?;
        fresh.gate(&mut proposal)?;
        proposal.read(Dependency::Version(survivor.key.clone(), survivor.version.clone()))?;
        proposal.end(target.key.clone(), target.version.clone())?;
        proposal.credential(("user", &fresh.account), passkey.credential.kind(), "revoke");
        let mark = self.removal_key(&passkey.handle, passkey.credential.id());
        let end = now
            .estimate()
            .checked_add(REMOVAL_MARK_LIFETIME)
            .ok_or(TimeError::Overflow)?;
        let version = self.version(driver.allocate()?);
        proposal.write(mark, None, version, Some(end), cbor::form([Value::Text(REMOVAL_FORM)]))?;
        let plan = Plan {
            held,
            ..Plan::default()
        };
        Ok((proposal, plan))
    }

    /// The credential records of the account with the user handle `handle`, from one range read of `store`.
    pub(crate) async fn stored<S: Store>(
        &self,
        store: &mut S,
        epoch: &generation::Epoch,
    ) -> Result<Vec<Stored>, Failure<S::Error>> {
        let records = store
            .range(&epoch.passkey_prefix(), None, passkey::CREDENTIALS)
            .await
            .map_err(Failure::Store)?;
        let mut stored = Vec::with_capacity(records.len());
        for (key, record) in records {
            let (account, handle, credential) = passkey::credential_form(&record.data, self.limits)?;
            stored.push(Stored {
                passkey: Passkey {
                    key,
                    version: record.version.clone(),
                    account,
                    handle,
                    credential,
                },
                record,
            });
        }
        Ok(stored)
    }

    /// Refuses an activation of the account with the user handle `handle` when the account has a passkey.
    async fn unregistered<S: Store>(&self, store: &mut S, epoch: &generation::Epoch) -> Result<(), Failure<S::Error>> {
        let records = store
            .range(&epoch.passkey_prefix(), None, passkey::CREDENTIALS)
            .await
            .map_err(Failure::Store)?;
        (records.is_empty() && epoch.number == 0).ok_or(passkey::Error::Activated)?;
        Ok(())
    }

    /// The record and the invitation at `key`, while it is open at `now`.
    async fn invitation<S: Store>(
        &self,
        store: &mut S,
        key: &Key,
        now: Reading,
    ) -> Result<(Record, Invitation), Failure<S::Error>> {
        let record = passkey::read(store, key).await?.ok_or(passkey::Error::Invitation)?;
        let end = record.end.ok_or(passkey::Error::Record)?;
        (now.latest()? < end).ok_or(passkey::Error::Invitation)?;
        let invitation = Invitation::decode(&record.data, self)?;
        Ok((record, invitation))
    }

    /// The key of the invitation record of the value `value`: [`Kind::Invitation`] with the SHA-256 digest of the CBOR
    /// form `["rsauthnz.invitation.2", authority, relying party ID, value]`.
    fn invitation_key(&self, value: &[u8]) -> Key {
        Kind::Invitation.hash_key(&self.digest(INVITATION_FORM, value))
    }
}

/// The invitation record form `["rsauthnz.invitation.2", recipient, user handle, issuer, action, resource, name,
/// display name]`, with null for the issuer of an invitation of the operator.
struct Invitation {
    recipient: Id<Human>,
    handle: UserHandle,
    issuer: Option<Principal>,
    action: Id<Action>,
    resource: Id<Resource>,
    name: Name,
    display_name: alloc::string::String,
}

impl Invitation {
    /// The recipient and the names that the authenticator shows.
    fn user(&self) -> User<'_> {
        User {
            account: &self.recipient,
            handle: self.handle,
            name: &self.name,
            display_name: &self.display_name,
        }
    }

    fn decode(data: &[u8], rp: &RelyingParty) -> Result<Self, passkey::Error> {
        let form = crate::cbor::decode(data, rp.limits).map_err(|_| passkey::Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(passkey::Error::Record);
        };
        let [
            Value::Text(INVITATION_FORM),
            recipient,
            Value::Bytes(handle),
            issuer,
            action,
            resource,
            Value::Text(name),
            Value::Text(display_name),
        ] = items.as_slice()
        else {
            return Err(passkey::Error::Record);
        };
        passkey::name_bounded(display_name).map_err(|_| passkey::Error::Record)?;
        Ok(Self {
            recipient: Id::from_cbor(recipient).map_err(|_| passkey::Error::Record)?,
            handle: UserHandle::from_bytes(<[u8; 32]>::try_from(*handle).map_err(|_| passkey::Error::Record)?),
            issuer: match issuer {
                Value::Null => None,
                issuer => Some(Principal::from_cbor(issuer).map_err(|_| passkey::Error::Record)?),
            },
            action: Id::from_cbor(action).map_err(|_| passkey::Error::Record)?,
            resource: Id::from_cbor(resource).map_err(|_| passkey::Error::Record)?,
            name: Name::new(name).map_err(|_| passkey::Error::Record)?,
            display_name: (*display_name).into(),
        })
    }
}

/// The hash at the end of `key`: the key of a name, of a provider pair, or of a provider link.
fn key_hash(key: &Key) -> [u8; 32] {
    *key.as_bytes()
        .last_chunk()
        .expect("each of these keys ends with a hash")
}

/// The records of one page of names or of provider links under another key of the names
/// ([`Keys::names`](passkey::Keys::names)).
#[derive(Default)]
pub(crate) struct Rekeyed {
    /// Each new record, with its role and its data.
    pub(crate) writes: BTreeMap<Key, (Role, Box<[u8]>)>,
    /// Each earlier record. End it after the commit of the new ones, so an account always has its name and its way in.
    pub(crate) ends: Vec<(Key, AuthorityVersion)>,
}

/// The cause of a refused [`Fresh::check`] or [`Recent::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The evidence of the session has no user verification, and another sign-in at the same provider gives none. Sign in
    /// with a passkey that verifies the user. A person with no passkey adds one first ([`Recent`]).
    Unverified,
    /// The sign-in of the session is older than the maximum age. Sign in again, with a sign-in that replaces the session.
    Stale,
    /// The identifier holds the replaced generation of its session. The next request holds the current one.
    Replaced,
    /// The maximum age is longer than [`FRESH_MAX`].
    Window,
    /// A time reading has no bound, or a time overflows.
    Time(TimeError),
}

crate::store::converts!(Error: Time(TimeError));

impl Recover for Error {
    /// The recovery of the caller: verify the user again after [`Error::Unverified`] and [`Error::Stale`], and send the
    /// request again with the current identifier after [`Error::Replaced`]. Refuse each other request.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Unverified | Self::Stale => Recovery::Verify,
            Self::Replaced => Recovery::Restart,
            Self::Window | Self::Time(_) => Recovery::Refuse,
        }
    }

    fn cause(&self) -> Option<Cause> {
        matches!(self, Self::Unverified).then_some(Cause::PasskeyRequired)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified => f.write_str("the sign-in of the session verified no user"),
            Self::Stale => f.write_str("the sign-in of the session is too old"),
            Self::Replaced => f.write_str("the identifier holds a replaced generation"),
            Self::Window => f.write_str("the maximum age of a user verification is too long"),
            Self::Time(error) => write!(f, "the time reading gave no value: {error}"),
        }
    }
}

impl core::error::Error for Error {}

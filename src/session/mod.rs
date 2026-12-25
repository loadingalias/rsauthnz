//! Browser sessions: an opaque identifier in a cookie, a server-side record of each session family, renewal that
//! rotates the identifier, inspection, and revocation.
//!
//! A sign-in opens a session family ([`passkey::SignIn::open`](crate::passkey::SignIn::open)): the commit that
//! consumes the challenge also writes the record of the family. Only the accepted commit releases the identifier
//! ([`Opening::release`]). A sign-in that presents the current session of the browser ends that family in the same
//! commit, so the identifier changes at each sign-in and at each fresh user verification, and the old one refuses.
//!
//! The identifier carries the account locator, family number, passkey scope, recovery number, and 32 secret bytes.
//! The cookie holds [`IDENTIFIER_CHARS`] base64url characters. The record stores an HMAC-SHA256 tag of the family key.
//! [`Sessions::check`] reads the family and recovery records together and compares the tag in constant time.
//!
//! A [`Policy`] gives three times. A family ends at its lifetime after its sign-in, and no renewal extends it. Each
//! generation ends after the idle time, and a renewal is due after half of it ([`Access::renewal_due`]).
//! [`Sessions::renew`] consumes the generation and writes the next one in one commit. After a renewal, the replaced
//! identifier serves its requests for the grace time, so a request that raced the renewal does not fail, and it cannot
//! renew. A use after the grace time is a sign of a stolen identifier: [`Sessions::check`] gives the commit that ends
//! the family ([`Check::Reused`]).
//!
//! [`Sessions::list`] reads the sessions of an account from one range read, [`Sessions::revoke`] ends one, and
//! [`Sessions::confirm`] checks that a session still holds, for example before each part of a stream. A sign-out ends
//! the own session of a request. The end of another session of the account is a sensitive change, so it needs a
//! fresh user verification ([`Revoker`]).
//!
//! ```
//! use core::pin::pin;
//! use core::task::{Context, Poll, Waker};
//! use core::time::Duration;
//!
//! use rsauthnz::id::Id;
//! use rsauthnz::limits::Limits;
//! use rsauthnz::session::{Error, Failure, Identifier, Policy, Sessions};
//! use rsauthnz::store::driver::Driver;
//! use rsauthnz::store::{Profile, Store};
//! use rsauthnz::time::{Reading, ReadingSource};
//! use rsauthnz_conformance::memory::{Memory, Schedule};
//! use rscrypto::ChaCha20Rng;
//!
//! /// The output of a future of the memory binding, which is ready at its first poll.
//! fn ready<T>(future: impl Future<Output = T>) -> T {
//!     let Poll::Ready(output) = pin!(future).poll(&mut Context::from_waker(Waker::noop())) else {
//!         unreachable!("the memory binding does no I/O");
//!     };
//!     output
//! }
//!
//! // A family ends 30 days after its sign-in, and a session with no request for 2 days ends.
//! let policy = Policy {
//!     lifetime: Duration::from_secs(30 * 24 * 60 * 60),
//!     idle: Duration::from_secs(2 * 24 * 60 * 60),
//!     grace: Duration::from_secs(30),
//! };
//! let sessions = Sessions::new(Id::new("acme", "auth")?, Id::new("acme", "app")?, policy, Limits::default())?;
//!
//! // A cookie that is not an identifier refuses before a read.
//! assert_eq!(Identifier::parse(b"c2Vzc2lvbg").err(), Some(Error::Identifier));
//!
//! // The store serves after the start of its commit driver.
//! let now = Reading::new(Duration::from_secs(1_800_000_000), Some(Duration::from_secs(1)), ReadingSource::Caller);
//! let mut memory = Memory::new(Schedule::None);
//! let mut driver = Driver::new(Profile::new(memory.declaration())?, Limits::default(), &mut ChaCha20Rng::from_seed([1; 32]))?;
//! driver.start(now);
//! ready(driver.run(&mut memory))?;
//!
//! // An identifier of no session refuses after one read.
//! let stranger = Identifier::parse(&[b'A'; rsauthnz::session::IDENTIFIER_CHARS])?;
//! let refused = ready(sessions.check(&mut memory, &stranger, now)).unwrap_err();
//! assert_eq!(refused, Failure::Refused(Error::Unknown));
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::num::NonZeroUsize;
use core::time::Duration;

use rscodec::base64::Profile::Url;
use rscrypto::{ChaCha20Rng, SecretBytes};

use crate::account::Fresh;
use crate::account::generation::{self, Epoch};
use crate::cbor::{self, Value};
use crate::clear::cleared;
use crate::client::Client;
use crate::crypto::{self, Primitive};
use crate::event::Type;
use crate::evidence::Evidence;
use crate::id::{Audience, Authority, AuthorityVersion, Human, Id, Principal};
use crate::jose;
use crate::limits::Limits;
use crate::store::driver::{self, Driver, Plan, Stamp};
use crate::store::{self, Kind, Record, Store};
use crate::time::{Reading, TimeError};
use crate::transition::{self, Audit, Dependency, Key, OperationId, Outcome, Proposal, Recover, Recovery};

pub mod assertion;
mod provider;
use provider::Provider;

/// The bytes for the locator, family, account scope, recovery revision, and bearer secret.
pub const IDENTIFIER_BYTES: usize = 104;

/// The base64url characters of an identifier, with no padding.
pub const IDENTIFIER_CHARS: usize = 139;

/// The most records of one page of [`Sessions::list`].
pub const PAGE_MAX: usize = 64;

/// The records of one range read of [`Sessions::list`].
const PAGE: NonZeroUsize = NonZeroUsize::new(PAGE_MAX).expect("the bound is not zero");

/// The name of the record form, the domain of each digest, and the domain of the tags.
const FORM: &str = "rsauthnz.session.5";

/// The audit actions.
const RENEW: &str = "session.renew";
const REVOKE: &str = "session.revoke";
const REUSE: &str = "session.reuse";

/// The times of the sessions of a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    /// The time from the sign-in of a family to its end. No renewal extends it.
    pub lifetime: Duration,
    /// The time from the start of a generation to its end. A session with no renewal in this time ends, and a renewal
    /// is due after half of it.
    pub idle: Duration,
    /// The time after a renewal in which the replaced identifier serves its requests and cannot renew. After it, a use
    /// of that identifier ends the family. Zero ends the family at the first use after the renewal.
    pub grace: Duration,
}

impl Policy {
    /// The reauthentication times of AAL2 in NIST SP 800-63B-4, section 2.2.3: a lifetime of 24 hours and an idle time
    /// of 1 hour. The grace time after a renewal is 30 seconds. A synchronized passkey is allowed at AAL2, so a new
    /// sign-in is one touch.
    pub const AAL2: Self = Self {
        lifetime: Duration::from_secs(24 * 60 * 60),
        idle: Duration::from_secs(60 * 60),
        grace: Duration::from_secs(30),
    };
}

/// The sessions of one audience, whose records one authority owns.
#[derive(Clone, Debug)]
pub struct Sessions {
    authority: Id<Authority>,
    /// The key of the retired set of the authority ([`crate::retire`]), which each check reads.
    retired: Key,
    audience: Id<Audience>,
    namespace: [u8; 32],
    pub(crate) assertions: Option<assertion::Issuer>,
    pub(crate) seal: Option<alloc::sync::Arc<crate::seal::SiteSeal>>,
    policy: Policy,
    limits: Limits,
}

impl Sessions {
    /// The sessions of `audience`, the service that accepts them, with records of `authority` and the times of
    /// `policy`. A session of another audience never serves this one, also in the same store. `limits` bound the CBOR
    /// of each record.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] if the idle time is zero or longer than the lifetime, or the grace time is not shorter than
    /// the idle time. [`Error::Dit`] if this build on this CPU cannot encode an identifier with data-independent
    /// timing, as on an AArch64 target where rscodec cannot detect DIT.
    pub fn new(
        authority: Id<Authority>,
        audience: Id<Audience>,
        policy: Policy,
        limits: Limits,
    ) -> Result<Self, Error> {
        let valid = !policy.idle.is_zero() && policy.idle <= policy.lifetime && policy.grace < policy.idle;
        valid.ok_or(Error::Policy)?;
        rscodec::with_dit(|_| ()).map_err(|_| Error::Dit)?;
        let form = Value::Array(vec![Value::Text(FORM), authority.to_cbor(), audience.to_cbor()]);
        let namespace = crypto::sha256(&cbor::encode(&form, Limits::FORM).map_err(|_| Error::Record)?);
        Ok(Self {
            retired: crate::retire::key(&authority),
            authority,
            audience,
            namespace,
            assertions: None,
            seal: None,
            policy,
            limits,
        })
    }

    /// The session of `identifier` at `now`, after one read of `store`: [`Check::Active`] for the current
    /// generation, and for the replaced generation within the grace time. [`Check::Reused`] for the replaced generation
    /// after the grace time: submit its proposal, which ends the family, and clear the cookie. The evidence of the
    /// session names the remaining guarantee of its sign-in under the retired set of the authority.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). Three keyed lookups in one store call, one SHA-256 digest,
    /// and at most two HMAC-SHA256 tags.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] if no session of this audience has the identifier, also after a revocation or a sign-in that
    /// replaced the family. [`Error::Ended`] after recovery, idle expiry, or lifetime expiry. [`Error::Retired`] if the
    /// authority retired the algorithm of the sign-in, with no time of compromise or one at or before the sign-in. [`Error::Record`] if
    /// the record has no valid form, and [`Error::Time`] if `now` has no bound.
    /// [`Failure::Store`] if the read fails.
    pub async fn check<S: Store>(
        &self,
        store: &mut S,
        identifier: &Identifier,
        now: Reading,
    ) -> Result<Check, Failure<S::Error>> {
        let latest = now.latest()?;
        let key = self.key(identifier.locator(), identifier.family());
        let (scope, number) = identifier.recovery();
        let [record, generation, retired] = store
            .read_keys([&key, &generation::key(scope, number), &self.retired])
            .await
            .map_err(Failure::Store)?;
        let record = record.ok_or(Error::Unknown)?;
        let (mut session, previous) = self.session(key, &record)?;
        (session.epoch.scope == *scope && session.epoch.number == number && session.epoch.holds(generation.as_ref()))
            .ok_or(Error::Ended)?;
        let signed = tagged(&session.key);
        let (current, replaced) = cleared(|| {
            let current = crypto::hmac_sha256_verify(identifier.secret(), &signed, &session.tag);
            let replaced =
                !current && previous.is_some_and(|tag| crypto::hmac_sha256_verify(identifier.secret(), &signed, &tag));
            (current, replaced)
        });
        (current || replaced).ok_or(Error::Unknown)?;
        (latest < session.end).ok_or(Error::Ended)?;
        self.retirement(&mut session, retired.as_ref())?;
        let (generation, deadline) = if current {
            (Generation::Current, session.end)
        } else {
            let grace_end = add(session.issued, self.policy.grace)?.min(session.end);
            if latest >= grace_end {
                let (proposal, plan) = self.reused(&session, now)?;
                return Ok(Check::Reused(proposal, plan));
            }
            (Generation::Replaced, grace_end)
        };
        Ok(Check::Active(Access {
            session,
            generation,
            deadline,
            family: *identifier.family(),
        }))
    }

    /// Proposes the renewal of the current generation of `access` at `now`: the commit consumes the generation and
    /// writes the next one, with a new identifier, in the same family. The family keeps its sign-in and its lifetime.
    /// Submit the proposal with the plan, and give its outcome to [`Renewal::release`]. Two renewals of one generation
    /// commit once: the other one conflicts, and its identifier is then the replaced one.
    ///
    /// Cost class: [`Mutate`](crate::limits::Class::Mutate). One digest and one tag.
    /// Only a provider session reads its subject entry and reseals the hint.
    ///
    /// # Errors
    ///
    /// [`Error::Replaced`] if `access` has the replaced generation, [`Error::Ended`] if the session ends at `now`,
    /// [`Error::Time`] if `now` has no bound, [`Error::Driver`] if the driver does not serve, and
    /// [`Error::Transition`] for the proposal.
    pub async fn renew<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        now: Reading,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<(Proposal, Plan, Renewal), Failure<S::Error>> {
        (access.generation == Generation::Current).ok_or(Error::Replaced)?;
        let session = &access.session;
        (*session.locator() == self.locator(&session.epoch)).ok_or(Error::Unknown)?;
        let earliest = now.earliest()?;
        (now.latest()? < session.end).ok_or(Error::Ended)?;
        let (identifier, tag) =
            Identifier::draw(session.locator(), &access.family, &session.epoch, &session.key, random);
        let mut proposal = self.proposal(OperationId::random(random), session.account(), RENEW, &session.key, now)?;
        access.gate(&mut proposal)?;
        let end = add(earliest, self.policy.idle)?.min(session.expires);
        let times = (session.started, earliest);
        let data = self.record(
            &session.evidence,
            session.client,
            &session.epoch,
            times,
            (&tag, Some(&session.tag)),
            session.provider.as_deref(),
        )?;
        let issued = self.issued(identifier, &session.key, &session.evidence, end, now)?;
        let version = self.version(driver.allocate_after(Some(&session.version))?);
        let mut plan = Plan {
            replaced: vec![session.key.clone()],
            ..Plan::default()
        };
        if let Some(provider) = &session.provider {
            let token = self.hint(store, session).await?;
            plan.replaced.extend(provider.keys(&session.key));
            self.index(
                provider,
                (&session.key, Some(&session.version), &version, end),
                token.as_ref(),
                &mut proposal,
                random,
            )?;
        }
        proposal.write(session.key.clone(), Some(&session.version), version, Some(end), data)?;
        let renewal = Renewal {
            operation: proposal.operation().id.clone(),
            issued,
        };
        Ok((proposal, plan, renewal))
    }

    /// Proposes the end of `session` by `by`: the sign-out of the session of a request, the account of the session with
    /// a fresh user verification, or another principal, such as an administrator. `decision` holds the reads of the
    /// decision of the application that `by` can end the session, and the commit reads each one. A stream of the
    /// session stops at its next [`Self::confirm`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Fresh`] for a [`Revoker::Own`] of another session, a [`Revoker::Fresh`] of another account, and a
    /// [`Revoker::Other`] that is the account of the session: the end of another session of the account needs a fresh
    /// user verification. [`Error::Transition`] for the proposal, also for a `decision` that reads more records than
    /// the limits permit.
    pub fn revoke(
        &self,
        session: &Session,
        by: Revoker<'_>,
        decision: &[Dependency],
        now: Reading,
        random: &mut ChaCha20Rng,
    ) -> Result<(Proposal, Plan), Error> {
        (*session.locator() == self.locator(&session.epoch)).ok_or(Error::Unknown)?;
        let account = Principal::Human(session.account().clone());
        let (actor, fresh) = match by {
            Revoker::Own(access) => {
                (access.session.key == session.key).ok_or(Error::Fresh)?;
                (account, None)
            }
            Revoker::Fresh(fresh) => {
                (fresh.account() == session.account() && fresh.epoch == session.epoch).ok_or(Error::Fresh)?;
                (account, Some(fresh))
            }
            Revoker::Other(actor) => {
                (actor != account).ok_or(Error::Fresh)?;
                (actor, None)
            }
        };
        let audit = Audit::of(actor, REVOKE, now);
        let request = self.request(&session.key);
        let mut proposal = Proposal::new(OperationId::random(random), audit, &request, self.limits)?;
        // A sign-out: the session that ends is the one that acts.
        proposal.client = Some(session.client);
        if let Some(fresh) = fresh {
            fresh.gate(&mut proposal)?;
        }
        decision.iter().try_for_each(|read| proposal.read(read.clone()))?;
        end(&mut proposal, session)?;
        Ok((proposal, Plan::default()))
    }

    /// Lists live sessions of the account and passkey site of `access`. The page starts after `after`, or at the first key.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One paired read and one range read of at most [`PAGE_MAX`] records.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if a record has no valid form, and [`Error::Time`] if `now` has no bound. [`Failure::Store`]
    /// if the read fails.
    pub async fn list<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        after: Option<&Key>,
        now: Reading,
    ) -> Result<Page, Failure<S::Error>> {
        let latest = now.latest()?;
        self.confirm(store, access.session(), now).await?;
        let owner = access.session();
        let prefix = self.families(&owner.epoch);
        let records = store.range(&prefix, after, PAGE).await.map_err(Failure::Store)?;
        let next = if records.len() == PAGE_MAX {
            records.last().map(|(key, _)| key.clone())
        } else {
            None
        };
        let mut sessions = Vec::with_capacity(records.len());
        for (key, record) in &records {
            sessions.extend(self.sibling(owner, key, record, latest)?);
        }
        Ok(Page { sessions, next })
    }

    /// The session with the key `key` of the account of `access`, as [`Self::list`] gives it, or `None`. The key can come
    /// from a request.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One keyed read.
    ///
    /// # Errors
    ///
    /// [`Error::Record`] if the record has no valid form, and [`Error::Time`] if `now` has no bound. [`Failure::Store`]
    /// if the read fails.
    pub async fn find<S: Store>(
        &self,
        store: &mut S,
        access: &Access,
        key: &Key,
        now: Reading,
    ) -> Result<Option<Session>, Failure<S::Error>> {
        let (owner, latest) = (access.session(), now.latest()?);
        if !key.as_bytes().starts_with(self.families(&owner.epoch).as_bytes()) {
            return Ok(None);
        }
        let record = store.read(key).await.map_err(Failure::Store)?;
        let session = record.map(|record| self.sibling(owner, key, &record, latest));
        Ok(session.transpose()?.flatten())
    }

    /// The session of `record` at `key`, or `None` if it ended at `latest`, or is not of the account of `owner`. Two
    /// accounts can share a locator only by a collision of 128 bits: the record names its account.
    fn sibling(&self, owner: &Session, key: &Key, record: &Record, latest: Duration) -> Result<Option<Session>, Error> {
        let (session, _) = self.session(key.clone(), record)?;
        let live = session.account() == owner.account() && session.epoch == owner.epoch && latest < session.end;
        Ok(live.then_some(session))
    }

    /// The prefix of the families of the account revision `epoch`.
    pub(crate) fn families(&self, epoch: &Epoch) -> Key {
        store::prefix(Kind::Session, &self.locator(epoch))
    }

    /// The keys of the provider entries of the family `record` at `key`. A record with no valid form has none.
    pub(crate) fn indexes(&self, key: &Key, record: &Record) -> Vec<Key> {
        let provider = self
            .session(key.clone(), record)
            .ok()
            .and_then(|(session, _)| session.provider);
        provider.map_or_else(Vec::new, |provider| provider.keys(key).collect())
    }

    /// Checks that the family of `session` still holds at `now`: its record is in `store`, and it did not end. A renewal
    /// keeps the family, so a stream that started before it continues. Call it before each part of a stream and before
    /// queued output.
    ///
    /// Cost class: [`Verify`](crate::limits::Class::Verify). One read of the family, its account recovery number, and
    /// the retired set.
    ///
    /// # Errors
    ///
    /// [`Error::Ended`] after account recovery, revocation, a sign-in that replaced the family, idle expiry, or lifetime expiry.
    /// [`Error::Retired`] after a retirement of the algorithm of the sign-in, as for [`Self::check`].
    /// [`Error::Record`] if the record has no valid form, and [`Error::Time`] if `now` has no bound. [`Failure::Store`]
    /// if the read fails.
    pub async fn confirm<S: Store>(
        &self,
        store: &mut S,
        session: &Session,
        now: Reading,
    ) -> Result<(), Failure<S::Error>> {
        let latest = now.latest()?;
        (*session.locator() == self.locator(&session.epoch)).ok_or(Error::Ended)?;
        let [record, guard, retired] = store
            .read_keys([&session.key, &session.epoch.key(), &self.retired])
            .await
            .map_err(Failure::Store)?;
        let record = record.ok_or(Error::Ended)?;
        session.epoch.holds(guard.as_ref()).ok_or(Error::Ended)?;
        let (mut current, _) = self.session(session.key.clone(), &record)?;
        (current.account() == session.account() && latest < current.end).ok_or(Error::Ended)?;
        Ok(self.retirement(&mut current, retired.as_ref())?)
    }

    /// Checks the algorithm of the sign-in of `session` against the retired set of the record `retired`, and narrows
    /// its evidence to the remaining guarantee. The sign-in established the session at the latest time of its reading,
    /// so a sign-in that can be after a time of compromise counts as after it.
    fn retirement(&self, session: &mut Session, retired: Option<&Record>) -> Result<(), Error> {
        let retired = crate::retire::read(retired, self.limits).map_err(|_| Error::Record)?;
        let established = session.evidence.time().latest().ok();
        session
            .evidence
            .retirement(&retired, established)
            .map_err(Error::Retired)
    }

    /// Adds a new family of the subject of `evidence` to `proposal`, the proposal of a sign-in, and ends the family of
    /// `replaces`. The family starts at the time of the audit of `proposal`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the proposal, the evidence, the client label, the provider sign-in, the epoch, the replaced session, the random source, and the driver are each one input of one sign-in"
    )]
    pub(crate) fn open(
        &self,
        proposal: &mut Proposal,
        evidence: Evidence,
        client: Client,
        sign_in: Option<&crate::oidc::SignIn>,
        epoch: &Epoch,
        replaces: Option<&Access>,
        random: &mut ChaCha20Rng,
        driver: &mut Driver,
    ) -> Result<Opening, Error> {
        let Principal::Human(account) = evidence.subject() else {
            return Err(Error::Principal);
        };
        if let Some(replaced) = replaces {
            let session = &replaced.session;
            (*session.locator() == self.locator(&session.epoch)).ok_or(Error::Unknown)?;
            end(proposal, session)?;
        }
        let started = proposal.audit().time.earliest()?;
        let mut family = [0; 16];
        random.fill_bytes(&mut family);
        let locator = self.locator(epoch);
        let key = self.key(&locator, &family);
        let (identifier, tag) = Identifier::draw(&locator, &family, epoch, &key, random);
        let end = add(started, self.policy.idle)?;
        let provider = sign_in.map(Provider::new);
        let data = self.record(
            &evidence,
            client,
            epoch,
            (started, started),
            (&tag, None),
            provider.as_ref(),
        )?;
        let issued = self.issued(identifier, &key, &evidence, end, proposal.audit().time)?;
        let version = self.version(driver.allocate()?);
        if let Some((provider, sign_in)) = provider.zip(sign_in) {
            self.index(
                &provider,
                (&key, None, &version, end),
                sign_in.id_token.as_ref(),
                proposal,
                random,
            )?;
        }
        let name = jose::encode(key.as_bytes());
        proposal.event(Type::SessionEstablished, &[("user", account), ("session", &name)]);
        proposal.client = Some(client);
        proposal.write(key, None, version, Some(end), data)?;
        Ok(Opening {
            operation: proposal.operation().id.clone(),
            evidence,
            issued,
        })
    }

    fn issued(
        &self,
        identifier: Identifier,
        key: &Key,
        evidence: &Evidence,
        end: Duration,
        now: Reading,
    ) -> Result<Issued, Error> {
        let assertion = self
            .assertions
            .as_ref()
            .map(|issuer| issuer.issue(key, &identifier, evidence, end, now))
            .transpose()?;
        Ok(Issued {
            identifier,
            end,
            assertion,
        })
    }

    /// The proposal that ends the family of `session`, whose replaced identifier came after the grace time. Its
    /// operation identity is a digest of the record at its version, so two checks of one use propose one commit.
    fn reused(&self, session: &Session, now: Reading) -> Result<(Proposal, Plan), Error> {
        let version = cbor::encode(&session.version.to_cbor(), Limits::FORM).map_err(|_| Error::Record)?;
        let id = crypto::sha256_parts(&[FORM.as_bytes(), REUSE.as_bytes(), session.key.as_bytes(), &version]);
        let operation = OperationId::new(&id).expect("32 bytes are a valid operation identity");
        let mut proposal = self.proposal(operation, session.account(), REUSE, &session.key, now)?;
        end(&mut proposal, session)?;
        Ok((proposal, Plan::default()))
    }

    /// A proposal of `account` for `action` on the session `key`.
    fn proposal(
        &self,
        operation: OperationId,
        account: &Id<Human>,
        action: &str,
        key: &Key,
        now: Reading,
    ) -> Result<Proposal, Error> {
        let audit = Audit::of(Principal::Human(account.clone()), action, now);
        Ok(Proposal::new(operation, audit, &self.request(key), self.limits)?)
    }

    /// The request of a transition of the session `key`: `[authority, audience, key]`.
    fn request<'k>(&'k self, key: &'k Key) -> Value<'k> {
        Value::Array(vec![
            self.authority.to_cbor(),
            self.audience.to_cbor(),
            Value::Bytes(key.as_bytes()),
        ])
    }

    /// The record form: `[FORM, evidence, epoch, started, issued, tag, previous tag or null, client, provider or null]`.
    /// The two times are the starts of the family and generation in nanoseconds since the Unix epoch.
    fn record(
        &self,
        evidence: &Evidence,
        client: Client,
        epoch: &Epoch,
        (started, issued): (Duration, Duration),
        (tag, previous): (&[u8; 32], Option<&[u8; 32]>),
        provider: Option<&Provider>,
    ) -> Result<Box<[u8]>, Error> {
        let nanos = |time: Duration| u64::try_from(time.as_nanos()).map_err(|_| Error::Time(TimeError::Overflow));
        let items = vec![
            Value::Text(FORM),
            evidence.to_cbor(),
            epoch.form(),
            Value::Unsigned(nanos(started)?),
            Value::Unsigned(nanos(issued)?),
            Value::Bytes(tag),
            previous.map_or(Value::Null, |tag| Value::Bytes(tag)),
            Value::Unsigned(client.number()),
            provider.map_or(Value::Null, Provider::form),
        ];
        let data = cbor::encode(&Value::Array(items), self.limits).map_err(|_| Error::Record)?;
        Ok(data.into_boxed_slice())
    }

    /// The session of the record `record` under `key`, and the tag of its replaced generation.
    fn session(&self, key: Key, record: &Record) -> Result<(Session, Option<[u8; 32]>), Error> {
        (key.as_bytes().len() == 33).ok_or(Error::Record)?;
        let form = cbor::decode(&record.data, self.limits).map_err(|_| Error::Record)?;
        let Value::Array(items) = &form else {
            return Err(Error::Record);
        };
        let [
            Value::Text(FORM),
            evidence,
            epoch,
            Value::Unsigned(started),
            Value::Unsigned(issued),
            Value::Bytes(tag),
            previous,
            Value::Unsigned(client),
            provider,
        ] = items.as_slice()
        else {
            return Err(Error::Record);
        };
        let provider = match provider {
            Value::Null => None,
            provider => Some(Box::new(Provider::parse(provider)?)),
        };
        let previous = match previous {
            Value::Null => None,
            Value::Bytes(previous) => Some(<[u8; 32]>::try_from(*previous).map_err(|_| Error::Record)?),
            _ => return Err(Error::Record),
        };
        let (started, issued) = (Duration::from_nanos(*started), Duration::from_nanos(*issued));
        let expires = add(started, self.policy.lifetime)?;
        let evidence = Evidence::from_cbor(evidence).map_err(|_| Error::Record)?;
        human(&evidence).ok_or(Error::Record)?;
        let session = Session {
            epoch: Epoch::parse(epoch).ok_or(Error::Record)?,
            key,
            version: record.version.clone(),
            evidence,
            client: Client::from_number(*client),
            provider,
            started,
            issued,
            end: add(issued, self.policy.idle)?
                .min(expires)
                .min(record.end.ok_or(Error::Record)?),
            renew: add(issued, self.policy.idle / 2)?,
            expires,
            tag: <[u8; 32]>::try_from(*tag).map_err(|_| Error::Record)?,
        };
        Ok((session, previous))
    }

    /// The account scope and recovery number select one page prefix within the session issuer and audience.
    fn locator(&self, epoch: &Epoch) -> [u8; 16] {
        let hash = crypto::sha256_parts(&[&self.namespace, &epoch.scope, &epoch.number.to_be_bytes()]);
        *hash.first_chunk().expect("a digest has 32 bytes")
    }

    /// One issuer and audience can look up only their own families.
    fn key(&self, locator: &[u8; 16], family: &[u8; 16]) -> Key {
        let digest = crypto::sha256_parts(&[&self.namespace, family]);
        let mut bytes = [0; 32];
        bytes[..16].copy_from_slice(locator);
        bytes[16..].copy_from_slice(&digest[..16]);
        Kind::Session.key(&bytes).expect("a session key has 33 bytes")
    }

    /// The version of a write: the authority and `stamp`, a new stamp of the driver.
    fn version(&self, stamp: Stamp) -> AuthorityVersion {
        stamp.version(self.authority.clone())
    }
}

/// Reads `session` at its version and ends it.
fn end(proposal: &mut Proposal, session: &Session) -> Result<(), Error> {
    proposal.read(session.epoch.dependency())?;
    end_family(proposal, session)
}

// Verified provider logout also ends families that an account recovery already invalidated.
fn end_family(proposal: &mut Proposal, session: &Session) -> Result<(), Error> {
    let mut remove = |key: Key| proposal.end(key, session.version.clone());
    remove(session.key.clone())?;
    if let Some(provider) = &session.provider {
        for index in provider.keys(&session.key) {
            remove(index)?;
        }
    }
    let name = jose::encode(session.key.as_bytes());
    proposal.event(Type::SessionRevoked, &[("user", session.account()), ("session", &name)]);
    Ok(())
}

/// The bytes that the tag of a generation covers: the form and the key of the family. Thus a secret serves no other
/// family.
fn tagged(key: &Key) -> Vec<u8> {
    [FORM.as_bytes(), key.as_bytes()].concat()
}

/// `time` plus `duration`.
fn add(time: Duration, duration: Duration) -> Result<Duration, Error> {
    time.checked_add(duration).ok_or(Error::Time(TimeError::Overflow))
}

/// The identifier of a session: the value of its cookie. It is a bearer secret, so `Debug` shows nothing of it, and its
/// memory is cleared when it drops.
pub struct Identifier(SecretBytes<IDENTIFIER_BYTES>);

impl Identifier {
    /// The identifier of the cookie value `text`: [`IDENTIFIER_CHARS`] base64url characters, with no padding. The
    /// decoder has data-independent timing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Identifier`] if `text` is not the base64url text of [`IDENTIFIER_BYTES`] bytes, and [`Error::Dit`] if
    /// this build on this CPU cannot decode with data-independent timing ([`Sessions::new`] refuses such a build).
    pub fn parse(text: &[u8]) -> Result<Self, Error> {
        (text.len() == IDENTIFIER_CHARS).ok_or(Error::Identifier)?;
        cleared(|| {
            let bytes = SecretBytes::try_fill_with(|bytes: &mut [u8; IDENTIFIER_BYTES]| {
                match rscodec::with_dit(|dit| Url.decode_secret(dit, text, bytes).map(|_| ())) {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(Error::Identifier),
                    Err(_) => Err(Error::Dit),
                }
            })?;
            Ok(Self(bytes))
        })
    }

    /// The cookie value: [`IDENTIFIER_CHARS`] base64url characters, in memory that is cleared when it drops. The encoder
    /// has data-independent timing.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// [`Error::Dit`] if this build on this CPU cannot encode with data-independent timing ([`Sessions::new`] refuses
    /// such a build).
    pub fn encode(&self) -> Result<SecretBytes<IDENTIFIER_CHARS>, Error> {
        cleared(|| {
            SecretBytes::try_fill_with(|text: &mut [u8; IDENTIFIER_CHARS]| {
                rscodec::with_dit(|dit| {
                    Url.encode_secret(dit, self.0.as_bytes(), text)
                        .map(|_| ())
                        .expect("the output has IDENTIFIER_CHARS bytes");
                })
                .map_err(|_| Error::Dit)
            })
        })
    }

    /// A new identifier of the family `family` of the locator `locator`, with a secret from `random`, and the tag of
    /// the key `key` under the secret.
    fn draw(
        locator: &[u8; 16],
        family: &[u8; 16],
        epoch: &Epoch,
        key: &Key,
        random: &mut ChaCha20Rng,
    ) -> (Self, [u8; 32]) {
        cleared(|| {
            let Ok(bytes) = SecretBytes::try_fill_with(|bytes: &mut [u8; IDENTIFIER_BYTES]| -> Result<(), !> {
                bytes[..16].copy_from_slice(locator);
                bytes[16..32].copy_from_slice(family);
                bytes[32..64].copy_from_slice(&epoch.scope);
                bytes[64..72].copy_from_slice(&epoch.number.to_be_bytes());
                random.fill_bytes(&mut bytes[72..]);
                Ok(())
            });
            let identifier = Self(bytes);
            let tag = crypto::hmac_sha256(identifier.secret(), &tagged(key));
            (identifier, tag)
        })
    }

    fn locator(&self) -> &[u8; 16] {
        self.0
            .as_bytes()
            .first_chunk()
            .expect("an identifier has IDENTIFIER_BYTES bytes")
    }

    fn family(&self) -> &[u8; 16] {
        self.0.as_bytes()[16..32]
            .try_into()
            .expect("an identifier has IDENTIFIER_BYTES bytes")
    }

    fn recovery(&self) -> (&[u8; 32], u64) {
        let bytes = self.0.as_bytes();
        (
            bytes[32..64].try_into().expect("the identifier holds the scope"),
            u64::from_be_bytes(bytes[64..72].try_into().expect("the identifier holds a revision")),
        )
    }

    fn secret(&self) -> &[u8; 32] {
        self.0
            .as_bytes()
            .last_chunk()
            .expect("an identifier has IDENTIFIER_BYTES bytes")
    }
}

impl fmt::Debug for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identifier(..)")
    }
}

const fn human(evidence: &Evidence) -> Option<&Id<Human>> {
    match evidence.subject() {
        Principal::Human(account) => Some(account),
        _ => None,
    }
}

/// A session family as its record holds it: its account, the evidence of its sign-in, and its times.
#[derive(Clone, Debug)]
pub struct Session {
    pub(crate) epoch: Epoch,
    key: Key,
    version: AuthorityVersion,
    evidence: Evidence,
    client: Client,
    provider: Option<Box<Provider>>,
    started: Duration,
    issued: Duration,
    end: Duration,
    renew: Duration,
    expires: Duration,
    /// The tag of the current generation. It proves nothing without the secret, so it is no secret.
    tag: [u8; 32],
}

impl Session {
    /// The key of the record of the family. It is no secret: it names the family in a listing and in a revocation.
    #[must_use]
    pub const fn key(&self) -> &Key {
        &self.key
    }

    /// The account.
    #[must_use]
    pub const fn account(&self) -> &Id<Human> {
        human(&self.evidence).expect("a session record requires human evidence")
    }

    /// The evidence of the sign-in of the family, such as its method, its time, and its user verification.
    #[must_use]
    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The version of the record of the family. A renewal changes it.
    pub(crate) const fn version(&self) -> &AuthorityVersion {
        &self.version
    }

    /// The client label of the sign-in, [`Client::UNKNOWN`] when its request had none.
    #[must_use]
    pub const fn client(&self) -> Client {
        self.client
    }

    /// The time of the sign-in, since the Unix epoch.
    #[must_use]
    pub const fn started(&self) -> Duration {
        self.started
    }

    /// The time of the start of the current generation: the sign-in, or the last renewal. A renewal is due after half of
    /// the idle time, so it is the last use of the session within that time.
    #[must_use]
    pub const fn issued(&self) -> Duration {
        self.issued
    }

    /// The end of the session with no renewal: the end of the current generation, or the end of the family when that
    /// is earlier.
    #[must_use]
    pub const fn end(&self) -> Duration {
        self.end
    }

    /// The end of the family: its sign-in plus the lifetime. No renewal extends it.
    #[must_use]
    pub const fn expires(&self) -> Duration {
        self.expires
    }

    /// The locator in the key.
    fn locator(&self) -> &[u8; 16] {
        self.key.as_bytes()[1..17]
            .try_into()
            .expect("a session key has 33 bytes")
    }
}

/// Which generation of its family an identifier holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Generation {
    /// The current generation.
    Current,
    /// The generation that the last renewal replaced, within the grace time. It serves the request, and it cannot
    /// renew: the browser has the current identifier, or gets it from the response of the renewal.
    Replaced,
}

/// A checked session of one request.
#[derive(Clone)]
pub struct Access {
    session: Session,
    generation: Generation,
    deadline: Duration,
    /// The family number of the identifier, which the identifier of a renewal keeps. It is part of a bearer value, so
    /// `Debug` does not show it.
    family: [u8; 16],
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Access")
            .field("session", &self.session)
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Access {
    /// Requires this session and its account revision at commit. The proposal expires when this identifier stops serving.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    ///
    /// # Errors
    ///
    /// Returns [`transition::Error`] if the dependencies exceed the proposal limits or conflict.
    pub fn gate(&self, proposal: &mut Proposal) -> Result<(), transition::Error> {
        proposal.read(self.session.epoch.dependency())?;
        proposal.read(Dependency::Version(
            self.session.key.clone(),
            self.session.version.clone(),
        ))?;
        proposal.until(self.deadline);
        proposal.client = Some(self.session.client);
        Ok(())
    }

    pub(crate) const fn assertion_deadline(&self) -> Duration {
        self.deadline
    }

    /// The session.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.session
    }

    /// The generation of the identifier.
    #[must_use]
    pub const fn generation(&self) -> Generation {
        self.generation
    }

    /// Whether a renewal is due at `now`: the identifier holds the current generation, and half of the idle time
    /// passed. Renew with [`Sessions::renew`], then send the new cookie with the response.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn renewal_due(&self, now: Reading) -> bool {
        self.generation == Generation::Current && now.estimate() >= self.session.renew
    }
}

/// Who ends a session ([`Sessions::revoke`]).
#[derive(Clone, Debug)]
pub enum Revoker<'a> {
    /// The sign-out of the session of the request: `access` is the session that ends.
    Own(&'a Access),
    /// The account of the session, with a fresh user verification, such as at the end of a session of another device.
    /// The commit reads the session of the verification at its version, and its deadline is the end of the
    /// verification.
    Fresh(&'a Fresh),
    /// Another principal, such as an administrator, under the decision of the application. It is never the account of
    /// the session.
    Other(Principal),
}

/// The result of [`Sessions::check`].
#[derive(Debug)]
pub enum Check {
    /// The session serves the request.
    Active(Access),
    /// The identifier is a replaced generation after the grace time: another holder renewed first, so the identifier
    /// can be stolen. Submit the proposal with the plan: it ends the family. Then clear the cookie, and refuse the
    /// request.
    Reused(Proposal, Plan),
}

/// One page of the sessions of an account.
#[derive(Clone, Debug)]
pub struct Page {
    /// The sessions that did not end.
    pub sessions: Vec<Session>,
    /// The key after which the next page starts, or `None` when no records remain.
    pub next: Option<Key>,
}

/// A new identifier and the end of its generation.
pub struct Issued {
    assertion: Option<assertion::Assertion>,
    identifier: Identifier,
    end: Duration,
}

impl Issued {
    /// The application assertion when the short path issued this session.
    #[must_use]
    pub const fn assertion(&self) -> Option<&assertion::Assertion> {
        self.assertion.as_ref()
    }

    /// The identifier.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The end of its generation, since the Unix epoch.
    #[must_use]
    pub const fn end(&self) -> Duration {
        self.end
    }

    /// The `Max-Age` of its cookie at `now`: the time from the estimate of `now` to the end of the generation.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub const fn max_age(&self, now: Reading) -> Duration {
        self.end.saturating_sub(now.estimate())
    }
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued").field("end", &self.end).finish_non_exhaustive()
    }
}

/// The session of a proposed sign-in, which only the accepted commit of the proposal releases.
pub struct Opening {
    operation: OperationId,
    evidence: Evidence,
    issued: Issued,
}

impl Opening {
    /// The evidence of the sign-in and its session, if `outcome` is the accepted commit of the proposal, also the
    /// receipt of a lookup of its operation after a lost response. A conflict, a refusal, and an unknown outcome release
    /// nothing. Give the receipt of a lookup as [`Outcome::Accepted`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn release(self, outcome: &Outcome) -> Option<Opened> {
        match outcome {
            Outcome::Accepted(receipt) if *receipt.operation() == self.operation => Some(Opened {
                evidence: self.evidence,
                session: self.issued,
            }),
            _ => None,
        }
    }
}

impl fmt::Debug for Opening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opening")
            .field("operation", &self.operation)
            .field("issued", &self.issued)
            .finish_non_exhaustive()
    }
}

/// An accepted sign-in: its evidence, and the identifier of its session.
#[derive(Debug)]
pub struct Opened {
    /// The evidence of the sign-in.
    pub evidence: Evidence,
    /// The session. Send its identifier in the cookie of the response.
    pub session: Issued,
}

/// The next generation of a proposed renewal, which only the accepted commit of the proposal releases.
pub struct Renewal {
    operation: OperationId,
    issued: Issued,
}

impl Renewal {
    /// The next generation, if `outcome` is the accepted commit of the proposal, also the receipt of a lookup of its
    /// operation after a lost response. Otherwise nothing: after a conflict, check the identifier again.
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse).
    #[must_use]
    pub fn release(self, outcome: &Outcome) -> Option<Issued> {
        match outcome {
            Outcome::Accepted(receipt) if *receipt.operation() == self.operation => Some(self.issued),
            _ => None,
        }
    }
}

impl fmt::Debug for Renewal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Renewal")
            .field("operation", &self.operation)
            .field("issued", &self.issued)
            .finish()
    }
}

/// The cause of a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The idle time of the policy is zero or longer than the lifetime, or the grace time is not shorter than the idle
    /// time.
    Policy,
    /// This build on this CPU cannot encode or decode an identifier with data-independent timing. Build with
    /// `-C target-feature=+dit` for a CPU with DIT, on an AArch64 target where rscodec cannot detect it.
    Dit,
    /// The assertion cookie could not fit in memory.
    Capacity,
    /// The cookie value is not the base64url text of an identifier.
    Identifier,
    /// No session of this audience has the identifier. Treat the request as signed out, and clear the cookie.
    Unknown,
    /// The session expired or account recovery ended it. A revocation or a new sign-in also ends its family. Treat the request as signed out, and clear the cookie.
    Ended,
    /// The authority retired the primitive of the algorithm of the sign-in ([`crate::retire`]). Treat the request as
    /// signed out, and clear the cookie. The person signs in with a passkey of an accepted algorithm, or recovers.
    Retired(Primitive),
    /// The identifier holds the replaced generation, so it cannot renew. Serve the request with no renewal.
    Replaced,
    /// The subject of the evidence of a sign-in is not a human.
    Principal,
    /// A record has no valid form.
    Record,
    /// The time reading has no bound, or a time overflows.
    Time(TimeError),
    /// The commit driver gave no value.
    Driver(driver::Error),
    /// The proposal refuses.
    Transition(transition::Error),
    /// The end of another session of the account needs a fresh user verification of the account ([`Revoker::Fresh`]).
    Fresh,
}

crate::store::converts!(Error: Time(TimeError), Driver(driver::Error), Transition(transition::Error));

impl Recover for Error {
    /// The recovery of the caller: the recovery of the proposal after [`Error::Transition`], and a new user
    /// verification after [`Error::Fresh`]. Refuse each other request: after [`Error::Unknown`] and [`Error::Ended`], as
    /// a request that is signed out.
    fn recovery(&self) -> Recovery {
        match self {
            Self::Transition(error) => error.recovery(),
            Self::Fresh => Recovery::Verify,
            Self::Capacity => Recovery::Restart,
            _ => Recovery::Refuse,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity => f.write_str("the session assertion could not fit in memory"),
            Self::Policy => f.write_str("the times of the session policy are not valid"),
            Self::Dit => f.write_str("this build cannot handle a session identifier with data-independent timing"),
            Self::Identifier => f.write_str("the cookie value is not a session identifier"),
            Self::Unknown => f.write_str("no session has the identifier"),
            Self::Ended => f.write_str("the session ended"),
            Self::Retired(primitive) => write!(f, "the authority retired {primitive:?}, the algorithm of the sign-in"),
            Self::Replaced => f.write_str("the identifier holds a replaced generation"),
            Self::Principal => f.write_str("the subject of a sign-in is not a human"),
            Self::Record => f.write_str("a record has no valid form"),
            Self::Time(error) => write!(f, "the time reading gave no value: {error}"),
            Self::Driver(error) => write!(f, "the commit driver gave no value: {error}"),
            Self::Transition(error) => write!(f, "the proposal refuses: {error}"),
            Self::Fresh => f.write_str("the end of another session of the account needs a fresh user verification"),
        }
    }
}

impl core::error::Error for Error {}

/// The failure of an operation that reads the store: a refusal, or a failed read.
pub type Failure<E> = crate::store::Failure<Error, E>;
